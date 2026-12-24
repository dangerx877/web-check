"""E-mail security: SPF, DMARC, DKIM (common selectors), MX / null MX, MTA-STS, TLS-RPT, BIMI, DANE (TLSA)
and, only for authorised active scans, an SMTP STARTTLS check of the MX hosts.

Severity reflects real-world impact: problems that let anyone forge the visible From: domain (no or
unenforced DMARC, ``+all``) or that break SPF for all mail (permerror) rank highest; reporting and
hardening extras (TLS-RPT, BIMI, rua authorisation) are informational. DNS failures (timeouts,
SERVFAIL) are recorded in ``data['lookup_errors']`` and never reported as a missing record.

Rules follow RFC 7208 (SPF), RFC 7489 / RFC 9989 (DMARC), RFC 6376 + RFC 8301 (DKIM), RFC 8461 (MTA-STS),
RFC 8460 (TLS-RPT), RFC 7505 (null MX), RFC 7672 (SMTP DANE); behaviour was compared with checkdmarc
(https://github.com/domainaware/checkdmarc, Apache-2.0). Parsers live in ``_email_parsers``.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from webcheck_pro.core.context import BlockedRequest, ScanCancelled, ip_is_non_public
from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register

from ._common import safe_request
from ._email_parsers import (
    dmarc_enforced,
    is_dmarc_record,
    is_ip_literal,
    is_null_mx,
    is_spf_record,
    normalize_domain,
    org_domain,
    parse_bimi,
    parse_dkim,
    parse_dmarc,
    parse_mx,
    parse_spf,
    parse_sts_policy,
    parse_sts_txt,
    parse_tags,
    parse_tlsa,
    parse_tlsrpt,
    sts_mx_matches,
    tlsa_matches,
    txt_join,
)
from ._smtp_probe import starttls_probe

__all__ = ["EmailSecurity", "count_spf_lookups", "get_txt", "parse_spf", "parse_sts_policy", "parse_tags",
           "spoofability", "txt_join"]

# Short, documented list of well-known DKIM selectors (no brute force). Sources: provider setup docs —
# Google Workspace "google"; Microsoft 365 "selector1"/"selector2"; SendGrid "s1"/"s2"; Mailchimp/Mandrill
# "k1"-"k3"/"mandrill"; Mailgun "smtp"/"krs"; Fastmail "fm1"-"fm3"; Proton "protonmail", "protonmail2",
# "protonmail3"; iCloud custom domains "sig1"; Zoho "zmail"; Mailjet "mailjet"; Klaviyo "kl"/"kl2";
# Campaign Monitor "cm"; generic defaults used by cPanel/Plesk/OpenDKIM: "default", "dkim", "mail".
DKIM_SELECTORS = (
    "google", "selector1", "selector2", "default", "dkim", "mail", "smtp", "k1", "k2", "k3", "s1", "s2",
    "mandrill", "mailjet", "krs", "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "sig1",
    "zmail", "cm", "kl", "kl2",
)
LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")
REF_SPF = "https://datatracker.ietf.org/doc/html/rfc7208"
REF_DMARC = "https://datatracker.ietf.org/doc/html/rfc7489"
REF_DKIM = "https://datatracker.ietf.org/doc/html/rfc8301"
REF_STS = "https://datatracker.ietf.org/doc/html/rfc8461"
REF_NULLMX = "https://datatracker.ietf.org/doc/html/rfc7505"
REF_DANE = "https://datatracker.ietf.org/doc/html/rfc7672"
REF_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Email_Security_Cheat_Sheet.html"
REF_M3AAWG = "https://www.m3aawg.org/sites/default/files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf"

DNSFunc = Callable[[str, str], list[str]]


def get_txt(dns: DNSFunc, name: str, prefix: str) -> list[str]:
    """TXT records of ``name`` that are SPF / DMARC / other records starting with ``prefix``.

    SPF and DMARC use exact version matching (``v=spf10`` is not SPF)."""
    recs = [txt_join(x) for x in dns(name, "TXT")]
    p = prefix.lower()
    if p == "v=spf1":
        return [t for t in recs if is_spf_record(t)]
    if p == "v=dmarc1":
        return [t for t in recs if is_dmarc_record(t)]
    return [t for t in recs if t.lower().replace(" ", "").startswith(p)]


# --------------------------------------------------------------------------- SPF walk --
class _SPFWalk:
    """Static evaluation of the DNS cost of an SPF policy (RFC 7208 §4.6.4).

    Counts every term that needs a DNS query (include, a, mx, ptr, exists, redirect) across the whole
    include / redirect tree. A domain included twice is counted twice (receivers evaluate it twice);
    only a domain that includes one of its own ancestors is a loop. Void lookups (NXDOMAIN / no data)
    of include, a, mx and exists targets are counted against the RFC limit of 2."""

    def __init__(self, dns: DNSFunc, cap: int):
        self.dns = dns
        self.cap = cap
        self.total = 0
        self.cache: dict[str, dict[str, Any]] = {}

    def _query(self, name: str, rtype: str, errors: list[str]) -> list[str] | None:
        try:
            return self.dns(name, rtype)
        except ScanCancelled:
            raise
        except Exception as e:  # noqa: BLE001
            errors.append(f"{name} {rtype}: lookup failed ({type(e).__name__}) - temperror")
            return None

    def _void_check(self, mech: str, target: str, res: dict[str, Any]) -> None:
        if "%{" in target or self.total > self.cap:
            return
        if mech == "mx":
            recs = self._query(target, "MX", res["errors"])
            if recs is None:
                return
            if not recs:
                res["void"] += 1
            elif len(recs) > 10:
                res["permerrors"].append(f"{target} has {len(recs)} MX records (an mx term may need at most 10)")
            return
        recs = self._query(target, "A", res["errors"])
        if recs == []:
            recs = self._query(target, "AAAA", res["errors"])
        if recs == []:
            res["void"] += 1

    def walk(self, domain: str, ancestors: tuple[str, ...] = (), depth: int = 0) -> dict[str, Any]:
        res: dict[str, Any] = {"count": 0, "void": 0, "errors": [], "permerrors": [], "domain": domain,
                               "children": [], "all": None, "macros": False, "found": True}
        if depth > 10:
            res["permerrors"].append(f"include/redirect nesting deeper than 10 at {domain}")
            return res
        if domain in ancestors:
            res["permerrors"].append(f"loop detected at {domain}")
            return res
        recs_raw = self._query(domain, "TXT", res["errors"])
        if recs_raw is None:
            return res
        recs = [t for t in (txt_join(x) for x in recs_raw) if is_spf_record(t)]
        if not recs:
            res["found"] = False
            if not recs_raw:
                res["void"] += 1
            if depth:
                res["permerrors"].append(f"{domain}: no SPF record (include/redirect target -> permerror)")
            return res
        if len(recs) > 1:
            res["permerrors"].append(f"{domain}: {len(recs)} SPF records (permerror)")
        spf = parse_spf(recs[0])
        res["record"] = recs[0][:500]
        res["all"] = spf["all"]
        if depth:
            res["permerrors"] += [f"{domain}: {e}" for e in spf["errors"]]
        targets: list[tuple[str, str]] = []
        for m in spf["mechanisms"]:
            if m["mech"] not in LOOKUP_MECHS:
                continue
            res["count"] += 1
            self.total += 1
            target = m["value"] or domain
            if "%{" in target:
                res["macros"] = True
            if m["mech"] == "include":
                targets.append(("include", target))
            elif m["mech"] in ("a", "mx", "exists"):
                self._void_check(m["mech"], target, res)
        redirect = spf["modifiers"].get("redirect")
        if redirect and spf["all"] is None:
            res["count"] += 1
            self.total += 1
            targets.append(("redirect", redirect))
        for kind, t in targets:
            if "%{" in t:
                res["macros"] = True
                continue
            if self.total >= self.cap:
                res["errors"].append(f"stopped expanding at {self.cap} lookups")
                break
            key = t.lower().rstrip(".")
            if key in self.cache and key not in ancestors and key != domain:
                child = self.cache[key]
                self.total += child["count"]
            else:
                child = self.walk(key, ancestors + (domain,), depth + 1)
                self.cache.setdefault(key, child)
                res["errors"] += child["errors"]
                res["permerrors"] += child["permerrors"]
            res["count"] += child["count"]
            res["void"] += child["void"]
            res["macros"] = res["macros"] or child["macros"]
            res["children"].append({"domain": t, "via": kind, "count": child["count"]})
            if kind == "redirect":
                res["all"] = child["all"]
        return res


def count_spf_lookups(domain: str, dns: DNSFunc, depth: int = 0, visited: set | None = None,
                      cap: int = 30) -> dict[str, Any]:
    """Count DNS-querying SPF terms recursively (RFC 7208 §4.6.4).

    Returns {count, void, errors[], permerrors[], all (effective, following redirect=), macros, tree}.
    ``errors`` contains every problem (permerrors included) for backwards compatibility. ``visited`` is
    accepted for API compatibility and seeds the ancestor set."""
    walker = _SPFWalk(dns, cap)
    res = walker.walk(normalize_domain(domain), tuple(visited or ()), depth)
    res["errors"] = (res["permerrors"] + res["errors"])[:50]
    return res


# --------------------------------------------------------------------------- verdict --
def spoofability(spf_all: str | None, dmarc: dict[str, Any] | None) -> str:
    """One-line verdict on whether the visible From: domain can be forged.

    ``dmarc`` is a ``parse_dmarc`` result or a raw tag dict (``{"p": "reject", "pct": "50"}``)."""
    if dmarc and "policy" not in dmarc:
        dmarc = parse_dmarc("; ".join(f"{k}={v}" for k, v in dmarc.items()))
    if spf_all == "+":
        return "spoofable (SPF +all lets any server pass SPF, which also satisfies DMARC alignment)"
    if dmarc_enforced(dmarc):
        return "protected"
    if dmarc and dmarc.get("policy") in ("quarantine", "reject"):
        return "partially protected"
    if spf_all == "-":
        return "weak (SPF -all only: without an enforced DMARC policy the visible From: is not protected)"
    return "spoofable"


# --------------------------------------------------------------------------- module --
@register
class EmailSecurity(BaseModule):
    name = "email_security"
    label = "Email Security (SPF/DMARC/DKIM)"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = ("Evaluates SPF (incl. the 10-lookup and void-lookup limits), DMARC, DKIM keys of common "
                   "selectors, null MX, MTA-STS, TLS-RPT, BIMI and DANE to judge spoofing and transport "
                   "protection. Authorised active scans also test STARTTLS on the MX hosts.")
    order = 120

    SMTP_PORT = 25
    SMTP_TIMEOUT = 8.0
    MAX_SMTP_HOSTS = 3
    MAX_DANE_HOSTS = 5
    MAX_REPORT_CHECKS = 5

    # ------------------------------------------------------------------ helpers --
    def _q(self, name: str, rtype: str) -> list[str] | None:
        """DNS lookup that records failures instead of raising (None = unknown, [] = no data)."""
        try:
            return self.ctx.dns(name, rtype)
        except ScanCancelled:
            raise
        except Exception as e:  # noqa: BLE001
            self._lookup_errors.append(f"{rtype} {name}: {type(e).__name__}")
            return None

    def _txt(self, name: str, check: Callable[[str], bool]) -> list[str] | None:
        recs = self._q(name, "TXT")
        return None if recs is None else [t for t in (txt_join(x) for x in recs) if check(t)]

    def run(self):
        t = self.ctx.target
        if t.is_ip or t.is_private:
            raise Skip("email checks need a public domain name")
        domain = t.apex
        self._lookup_errors: list[str] = []
        data: dict[str, Any] = {"domain": domain}
        if t.host != domain:
            data["note"] = (f"Checked the organisational domain {domain}; receivers fall back to its DMARC "
                            f"policy for {t.host}.")

        mx = self._check_mx(domain, data)
        receives_mail = bool(mx) and not data.get("null_mx")
        dmarc = self._check_dmarc(domain, data)
        spf_all = self._check_spf(domain, data, dmarc)
        self._check_dkim(domain, data)
        sts_policy = self._check_mta_sts(domain, data, mx, receives_mail)
        self._check_tlsrpt(domain, data)
        self._check_bimi(domain, data, dmarc)
        dane = self._check_dane(data, mx, receives_mail)
        self._check_starttls(data, mx, receives_mail, sts_policy, dane)
        if (receives_mail and not data["mta_sts"]["txt"] and not data["mta_sts"]["lookup_failed"]
                and not any(d["records"] for d in dane)):
            self.add("No MTA-STS or DANE for inbound mail", Severity.INFO,
                     "Mail servers delivering to this domain use opportunistic STARTTLS, which an attacker on "
                     "the path can strip or downgrade. MTA-STS or DANE tells senders to insist on TLS.",
                     evidence=f"TXT _mta-sts.{domain}: (none); no TLSA at _25._tcp of the MX hosts",
                     recommendation="Publish an MTA-STS policy (start in mode: testing) and a TLS-RPT record.",
                     references=[REF_STS, REF_OWASP])
        data["spoofable"] = spoofability(spf_all, dmarc)
        data["lookup_errors"] = self._lookup_errors[:30]
        return data

    # ------------------------------------------------------------------ MX --
    def _check_mx(self, domain: str, data: dict[str, Any]) -> list[tuple[int, str]]:
        raw = self._q(domain, "MX")
        data["mx"] = raw or []
        mx = parse_mx(raw or [])
        data["mx_hosts"] = [h for _, h in mx if h][:20]
        data["null_mx"] = is_null_mx(mx)
        if raw is not None and not mx:
            data["mx_note"] = "No MX record: senders fall back to the domain's A/AAAA record (implicit MX)."
        if data["null_mx"] and len(mx) > 1:
            self.add("Null MX mixed with other MX records", Severity.LOW,
                     "RFC 7505 requires a null MX ('0 .') to be the only MX record. Combined with real MX hosts "
                     "senders behave inconsistently.", evidence="\n".join(raw or [])[:500],
                     recommendation="Remove the '0 .' record if the domain receives mail, otherwise remove the "
                                    "other MX records.", references=[REF_NULLMX])
        ip_hosts = [h for _, h in mx if h and is_ip_literal(h)]
        if ip_hosts:
            self.add("MX record points to an IP address", Severity.LOW,
                     "An MX exchange must be a host name; many senders refuse to deliver to an IP literal.",
                     evidence=", ".join(ip_hosts[:5]), recommendation="Point the MX at a host name with A/AAAA.",
                     references=["https://datatracker.ietf.org/doc/html/rfc5321#section-5.1"])
        if not data["null_mx"]:
            dangling = []
            for _, host in mx[:5]:
                if not host or is_ip_literal(host):
                    continue
                a = self._q(host, "A")
                if a == []:
                    a = self._q(host, "AAAA")
                if a == []:
                    dangling.append(host)
            if dangling:
                self.add("MX host does not resolve", Severity.LOW,
                         "Mail routed to this MX host cannot be delivered (no A/AAAA record).",
                         evidence=", ".join(dangling), recommendation="Fix or remove the MX record.",
                         references=["https://datatracker.ietf.org/doc/html/rfc5321#section-5.1"])
        return mx

    # ------------------------------------------------------------------ SPF --
    def _check_spf(self, domain: str, data: dict[str, Any], dmarc: dict[str, Any] | None) -> str | None:
        spf_recs = self._txt(domain, is_spf_record)
        data["spf"] = spf_recs or []
        if spf_recs is None:
            return None
        enforced = dmarc_enforced(dmarc)
        if not spf_recs:
            self.add("No SPF record", Severity.LOW if enforced else Severity.MEDIUM,
                     f"{domain} publishes no SPF policy, so receivers cannot tell which servers may send its mail"
                     + (" (the enforced DMARC policy still blocks forged From: addresses)." if enforced else "."),
                     evidence=f"TXT {domain}: no v=spf1 record",
                     recommendation="Publish an SPF record ending in -all (or 'v=spf1 -all' if the domain sends "
                                    "no mail).", references=[REF_SPF, REF_OWASP])
            return None
        if len(spf_recs) > 1:
            self.add("Multiple SPF records", Severity.MEDIUM,
                     "More than one v=spf1 record is a permanent error: receivers treat the domain as having no "
                     "valid SPF, and DMARC can then only pass through DKIM.",
                     evidence="\n".join(spf_recs)[:800], recommendation="Merge them into a single SPF record.",
                     references=[REF_SPF + "#section-4.5"])
        spf = parse_spf(spf_recs[0])
        lookups = count_spf_lookups(domain, self.ctx.dns)
        # the effective 'all' of a record that ends in redirect= is the target record's 'all'
        follows_redirect = spf["all"] is None and "redirect" in spf["modifiers"]
        spf_all = lookups["all"] if follows_redirect else spf["all"]
        data.update(spf_parsed={k: spf[k] for k in ("mechanisms", "modifiers", "all")},
                    spf_effective_all=spf_all, spf_lookups=lookups["count"], spf_void_lookups=lookups["void"],
                    spf_errors=lookups["errors"][:20], spf_warnings=spf["warnings"][:10],
                    spf_tree=lookups["children"][:30])
        if lookups["macros"]:
            data["spf_note"] = "Terms with macros cannot be expanded statically; lookup counts are a minimum."
        elif spf_all == "~":
            data["spf_note"] = "~all (softfail): relies on DMARC for enforcement."
        ev = f"TXT {domain}: {spf_recs[0][:400]}"
        if spf_all == "+":
            self.add("SPF allows any sender (+all)", Severity.HIGH,
                     "'+all' authorises every server on the Internet. Forged mail then passes SPF with an aligned "
                     "domain, which also satisfies DMARC - even p=reject does not help.", evidence=ev,
                     recommendation="Replace +all with -all (or ~all while testing).", references=[REF_SPF])
        elif spf_all == "?" or (spf_all is None and not follows_redirect):
            self.add("SPF policy is neutral or has no 'all' mechanism",
                     Severity.LOW if enforced else Severity.MEDIUM,
                     "Mail from servers not listed in SPF gets a 'neutral' result instead of failing "
                     "('?all' or no 'all').", evidence=ev, recommendation="End the record with -all (or ~all).",
                     references=[REF_SPF + "#section-5.1"])
        self._spf_broad_ranges(spf, ev)
        multi = f"{domain}: {len(spf_recs)} SPF records (permerror)"   # already its own finding
        perm = [f"{domain}: {e}" for e in spf["errors"]] + [e for e in lookups["permerrors"] if e != multi]
        perm = list(dict.fromkeys(perm))
        if perm:
            self.add("SPF evaluation ends in a permanent error", Severity.MEDIUM,
                     "Receivers stop evaluating with 'permerror', which DMARC treats as an SPF failure: legitimate "
                     "mail then depends on DKIM alone and some receivers reject it.",
                     evidence=(ev + "\n" + "\n".join(perm[:10]))[:1500],
                     recommendation="Fix the listed terms (typos, includes of domains without SPF, loops).",
                     references=[REF_SPF + "#section-4.6", REF_SPF + "#section-5.2"])
        if lookups["count"] > 10:
            self.add("SPF exceeds 10 DNS lookups", Severity.MEDIUM,
                     f"Evaluating the record needs {lookups['count']} DNS-querying terms (limit 10); receivers "
                     "return permerror, so SPF fails for all mail.", evidence=ev,
                     recommendation="Remove unused includes, replace a/mx with ip4/ip6 or use subdomains per "
                                    "sending service.", references=[REF_SPF + "#section-4.6.4", REF_M3AAWG])
        if lookups["void"] > 2:
            self.add("SPF has more than 2 void DNS lookups", Severity.LOW,
                     f"{lookups['void']} terms point to names that do not exist or have no records; RFC 7208 lets "
                     "receivers return permerror after two.", evidence=ev,
                     recommendation="Remove includes/a/mx terms that point to names without records.",
                     references=[REF_SPF + "#section-4.6.4"])
        if any(m["mech"] == "ptr" for m in spf["mechanisms"]):
            self.add("SPF uses the deprecated ptr mechanism", Severity.INFO,
                     "ptr is slow and unreliable; RFC 7208 says it should not be used and some receivers ignore "
                     "it.", evidence=ev, recommendation="Replace ptr with ip4/ip6 or a terms.",
                     references=[REF_SPF + "#section-5.5"])
        return spf_all

    def _spf_broad_ranges(self, spf: dict[str, Any], ev: str) -> None:
        worst, nets = None, []
        for m in spf["mechanisms"]:
            if m["mech"] not in ("ip4", "ip6") or m["q"] not in ("+",):
                continue
            net = ipaddress.ip_network(m["value"], strict=False)
            huge = net.prefixlen <= (8 if net.version == 4 else 16)
            big = net.prefixlen < (16 if net.version == 4 else 32)
            if huge or big:
                nets.append(m["value"])
                worst = Severity.HIGH if huge or worst == Severity.HIGH else Severity.MEDIUM
        if worst is not None:
            self.add("SPF authorises very large IP ranges", worst,
                     "Networks this large include many hosts the domain does not control; anyone in them can "
                     "send mail that passes SPF (and DMARC alignment).", evidence=ev + "\n" + ", ".join(nets[:10]),
                     recommendation="List only the addresses of your own and your providers' mail servers.",
                     references=[REF_SPF + "#section-5.6"])

    # ------------------------------------------------------------------ DMARC --
    def _check_dmarc(self, domain: str, data: dict[str, Any]) -> dict[str, Any] | None:
        name = f"_dmarc.{domain}"
        recs = self._txt(name, is_dmarc_record)
        data["dmarc"] = recs or []
        data["dmarc_tags"] = None
        if recs is None:
            return None
        if not recs:
            self.add("No DMARC record", Severity.MEDIUM,
                     "Without DMARC, receivers have no policy for mail failing SPF/DKIM and the visible From: "
                     "domain can be spoofed.", evidence=f"TXT {name}: (none)",
                     recommendation="Publish 'v=DMARC1; p=none; rua=mailto:…', review the reports, then move to "
                                    "p=quarantine and p=reject.", references=[REF_DMARC, REF_OWASP])
            return None
        if len(recs) > 1:
            self.add("Multiple DMARC records", Severity.MEDIUM,
                     "With more than one DMARC record receivers apply no DMARC policy at all.",
                     evidence="\n".join(recs)[:800], recommendation="Keep exactly one v=DMARC1 record.",
                     references=[REF_DMARC + "#section-6.6.3"])
            data["dmarc_tags"] = parse_tags(recs[0])
            return None
        d = parse_dmarc(recs[0])
        data["dmarc_tags"] = d["tags"]
        data["dmarc_policy"] = {k: d[k] for k in ("policy", "sp", "np", "pct", "test_mode")}
        ev = f"TXT {name}: {recs[0][:400]}"
        p = d["policy"]
        if p is None:
            self.add("DMARC record invalid", Severity.MEDIUM,
                     "The record has no valid p= tag and no valid rua=, so receivers ignore it.",
                     evidence=ev + "\n" + "; ".join(d["errors"][:5]),
                     recommendation="Publish 'v=DMARC1; p=quarantine; rua=mailto:…'.", references=[REF_DMARC])
            return None
        if d["errors"]:
            self.add("DMARC record has syntax errors", Severity.LOW,
                     "Invalid tags are ignored by receivers, so the record may not do what was intended.",
                     evidence=ev + "\n" + "\n".join(d["errors"][:8]),
                     recommendation="Correct the listed tags.", references=[REF_DMARC + "#section-6.3"])
        if p == "none":
            self.add("DMARC policy not enforced (p=none)", Severity.MEDIUM,
                     "p=none only monitors: mail that fails authentication is still delivered normally.",
                     evidence=ev, recommendation="Move to p=quarantine and then p=reject after reviewing reports.",
                     references=[REF_DMARC])
        else:
            if d["pct"] < 100:
                self.add(f"DMARC applies to only {d['pct']}% of mail", Severity.LOW,
                         "The remaining messages get the next weaker policy.", evidence=ev,
                         recommendation="Set pct=100 (or remove pct).", references=[REF_DMARC + "#section-6.3"])
            if d["test_mode"]:
                self.add("DMARC policy in test mode (t=y)", Severity.LOW,
                         "t=y asks receivers not to apply the published policy in full.", evidence=ev,
                         recommendation="Remove t=y once the reports look clean.",
                         references=["https://datatracker.ietf.org/doc/html/rfc9989"])
            if d["sp"] == "none":
                self.add("DMARC subdomain policy not enforced (sp=none)", Severity.LOW,
                         "Subdomains can be spoofed even though the main domain is protected.", evidence=ev,
                         recommendation="Remove sp=none or set sp=reject.", references=[REF_DMARC])
            elif d["np"] == "none":
                self.add("DMARC policy for non-existent subdomains not enforced (np=none)", Severity.LOW,
                         "Mail from made-up subdomains of the domain is not rejected.", evidence=ev,
                         recommendation="Remove np=none or set np=reject.",
                         references=["https://datatracker.ietf.org/doc/html/rfc9989"])
        if "rua" not in d["tags"]:
            data["dmarc_note"] = "No rua= aggregate reporting address."
        self._check_report_destinations(domain, d, data)
        return d

    def _check_report_destinations(self, domain: str, d: dict[str, Any], data: dict[str, Any]) -> None:
        """RFC 7489 §7.1: an external report domain must publish <domain>._report._dmarc.<dest>."""
        own = org_domain(domain)
        dests, unauthorised = [], []
        for uri in (d["rua"] + d["ruf"]):
            dest = uri["domain"]
            if uri["scheme"] != "mailto" or not dest or org_domain(dest) == own or dest in dests:
                continue
            dests.append(dest)
            if len(dests) > self.MAX_REPORT_CHECKS:
                break
            name = f"{domain}._report._dmarc.{dest}"
            recs = self._txt(name, is_dmarc_record)
            if recs == []:
                unauthorised.append(name)
        data["dmarc_external_destinations"] = dests[:self.MAX_REPORT_CHECKS]
        if unauthorised:
            self.add("DMARC reports go to an unauthorised external domain", Severity.INFO,
                     "Receivers send aggregate/failure reports to another domain only if it publishes an "
                     "authorisation record; without it the reports are dropped.",
                     evidence="TXT missing: " + ", ".join(unauthorised),
                     recommendation="Ask the report provider to publish 'v=DMARC1' at the listed names, or use an "
                                    "address in your own domain.", references=[REF_DMARC + "#section-7.1"])

    # ------------------------------------------------------------------ DKIM --
    def _check_dkim(self, domain: str, data: dict[str, Any]) -> None:
        def probe(sel: str) -> tuple[str, list[str] | None, list[str] | None]:
            name = f"{sel}._domainkey.{domain}"
            txt = self._q(name, "TXT")
            cname = self._q(name, "CNAME") if txt == [] else None
            return sel, txt, cname

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(probe, DKIM_SELECTORS))
        found: dict[str, Any] = {}
        dangling = []
        for sel, txt, cname in results:
            for rec in (txt_join(x) for x in (txt or [])):
                key = parse_dkim(rec)
                if key is not None:
                    found[sel] = {**key, "record": rec[:200]}
                    break
            if cname:
                dangling.append(f"{sel}._domainkey.{domain} CNAME {cname[0][:100]}")
        data["dkim_selectors_found"] = {s: v["record"] for s, v in found.items()}
        data["dkim_keys"] = {s: {k: v[k] for k in ("key_type", "bits", "revoked", "testing", "error")}
                             for s, v in found.items()}
        data["dkim_selectors_checked"] = len(DKIM_SELECTORS)
        if dangling:
            data["dkim_dangling_cnames"] = dangling[:10]
        active = {s: v for s, v in found.items() if not v["revoked"] and not v["error"]}
        data["dkim_note"] = (None if active else
                             "No active key at the common selectors checked; absence does not prove DKIM is missing.")
        weak = {s: v["bits"] for s, v in active.items() if v["key_type"] == "rsa" and v["bits"] and v["bits"] < 1024}
        if weak:
            self.add("DKIM key shorter than 1024 bits", Severity.MEDIUM,
                     "RSA keys below 1024 bits can be factored, letting an attacker sign mail as the domain; RFC "
                     "8301 tells receivers to treat such signatures as invalid.",
                     evidence=", ".join(f"{s}._domainkey: {b}-bit RSA" for s, b in weak.items()),
                     recommendation="Rotate to a 2048-bit RSA (or Ed25519 alongside RSA) key.", references=[REF_DKIM])
        k1024 = [s for s, v in active.items() if v["key_type"] == "rsa" and v["bits"] == 1024]
        if k1024:
            self.add("DKIM uses a 1024-bit RSA key", Severity.INFO,
                     "1024-bit RSA is the minimum allowed; 2048 bits is recommended.",
                     evidence=", ".join(f"{s}._domainkey" for s in k1024),
                     recommendation="Rotate to a 2048-bit key when convenient.", references=[REF_DKIM])
        broken = {s: v["error"] for s, v in found.items() if v["error"]}
        if broken:
            self.add("Malformed DKIM key record", Severity.LOW,
                     "Signatures made with this selector cannot be verified.",
                     evidence="\n".join(f"{s}._domainkey: {e}" for s, e in broken.items()),
                     recommendation="Republish the public key exactly as generated.",
                     references=["https://datatracker.ietf.org/doc/html/rfc6376#section-3.6.1"])

    # ------------------------------------------------------------------ MTA-STS --
    def _check_mta_sts(self, domain: str, data: dict[str, Any], mx: list[tuple[int, str]],
                       receives_mail: bool) -> dict[str, Any] | None:
        sts = self._txt(f"_mta-sts.{domain}", lambda x: x.lower().replace(" ", "").startswith("v=stsv1"))
        data["mta_sts"] = {"txt": sts or [], "policy": None, "lookup_failed": sts is None}
        if not sts:
            return None
        txt_info = parse_sts_txt(sts[0])
        problems = list(txt_info["errors"])
        if len(sts) > 1:
            problems.append(f"{len(sts)} _mta-sts TXT records (senders ignore MTA-STS)")
        if self.ctx.config.max_level < Intrusiveness.SAFE:
            data["mta_sts"]["note"] = "Policy file not fetched (needs the 'standard' profile)."
            return None
        url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
        r = safe_request(self.ctx, "GET", url, max_body=65536, follow_redirects=False)
        if r is None or r.status != 200:
            self.add("MTA-STS record without a reachable policy", Severity.LOW,
                     "The _mta-sts TXT record exists but the policy file could not be fetched over HTTPS with a "
                     "valid certificate (redirects are not allowed), so MTA-STS is not effective.",
                     evidence=f"{url} -> {r.status if r is not None else 'unreachable or TLS error'}",
                     recommendation="Serve the policy at that URL with HTTP 200 and a valid certificate.",
                     references=[REF_STS + "#section-3.3"])
            return None
        policy = parse_sts_policy(r.text)
        ctype = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
        if ctype != "text/plain":
            policy["warnings"].append(f"Content-Type is {ctype or 'missing'!s}, RFC 8461 requires text/plain")
        data["mta_sts"]["policy"] = {k: policy.get(k) for k in ("version", "mode", "max_age", "mx")}
        data["mta_sts"]["warnings"] = policy["warnings"][:10]
        problems += policy["errors"]
        if problems:
            self.add("MTA-STS policy invalid", Severity.LOW,
                     "Senders ignore an invalid MTA-STS record or policy, so inbound TLS is not enforced.",
                     evidence=(f"{url}\n" + "\n".join(problems[:10]))[:1500],
                     recommendation="Fix the policy (version: STSv1, mode, mx, max_age) and the TXT id.",
                     references=[REF_STS + "#section-3.2"])
            return None
        mode = policy["mode"]
        hosts = [h for _, h in mx if h]
        uncovered = [h for h in hosts if not any(sts_mx_matches(h, p) for p in policy["mx"])]
        if uncovered and mode in ("enforce", "testing"):
            self.add("MX hosts not covered by the MTA-STS policy",
                     Severity.MEDIUM if mode == "enforce" else Severity.LOW,
                     "Senders that honour MTA-STS refuse to deliver to MX hosts missing from the policy"
                     + (" - mail to them is lost or delayed." if mode == "enforce" else " (testing mode: reported only)."),
                     evidence=f"not matched: {', '.join(uncovered[:10])}; policy mx: {', '.join(policy['mx'][:10])}",
                     recommendation="Add every MX host (or a matching *.domain pattern) to the policy.",
                     references=[REF_STS + "#section-4.1"])
        if mode in ("testing", "none"):
            self.add(f"MTA-STS policy in {mode} mode", Severity.INFO,
                     "Senders report TLS failures but still deliver over unprotected connections."
                     if mode == "testing" else "mode: none disables MTA-STS.",
                     evidence=f"{url}: mode: {mode}", recommendation="Switch to mode: enforce once TLS-RPT reports "
                                                                     "are clean.", references=[REF_STS])
        return policy

    # ------------------------------------------------------------------ TLS-RPT / BIMI --
    def _check_tlsrpt(self, domain: str, data: dict[str, Any]) -> None:
        name = f"_smtp._tls.{domain}"
        recs = self._txt(name, lambda x: x.lower().replace(" ", "").startswith("v=tlsrptv1"))
        data["tls_rpt"] = recs or []
        if not recs:
            if data["mta_sts"]["txt"]:
                data["tls_rpt_note"] = "MTA-STS without TLS-RPT: TLS failures are not reported to you."
            return
        info = parse_tlsrpt(recs[0])
        errors = info["errors"] + ([f"{len(recs)} TLS-RPT records"] if len(recs) > 1 else [])
        if errors:
            self.add("TLS-RPT record invalid", Severity.INFO, "Senders cannot deliver SMTP TLS reports.",
                     evidence=f"TXT {name}: {recs[0][:300]}\n" + "\n".join(errors[:5]),
                     recommendation="Publish 'v=TLSRPTv1; rua=mailto:tls-reports@…'.",
                     references=["https://datatracker.ietf.org/doc/html/rfc8460#section-3"])

    def _check_bimi(self, domain: str, data: dict[str, Any], dmarc: dict[str, Any] | None) -> None:
        name = f"default._bimi.{domain}"
        recs = self._txt(name, lambda x: x.lower().replace(" ", "").startswith("v=bimi1"))
        data["bimi"] = recs or []
        if not recs:
            return
        info = parse_bimi(recs[0])
        data["bimi_parsed"] = {k: info[k] for k in ("logo", "authority", "declined", "warnings")}
        issues = list(info["errors"])
        if not info["declined"] and not dmarc_enforced(dmarc):
            issues.append("DMARC is not enforced (p=quarantine/reject at 100%): mailbox providers will not show "
                          "the logo")
        if issues:
            self.add("BIMI record will not be honoured", Severity.INFO,
                     "The brand logo will not be displayed.", evidence=f"TXT {name}: {recs[0][:300]}\n"
                     + "\n".join(issues[:5]), recommendation="Fix the listed issues.",
                     references=["https://bimigroup.org/implementation-guide/"])

    # ------------------------------------------------------------------ DANE --
    def _check_dane(self, data: dict[str, Any], mx: list[tuple[int, str]], receives_mail: bool) -> list[dict]:
        out: list[dict[str, Any]] = []
        if not receives_mail:
            data["dane"] = out
            return out
        bad, pkix = [], []
        for _, host in [m for m in mx if m[1] and not is_ip_literal(m[1])][:self.MAX_DANE_HOSTS]:
            recs = self._q(f"_25._tcp.{host}", "TLSA") or []
            parsed = [parse_tlsa(r) for r in recs[:10]]
            out.append({"host": host, "records": parsed})
            for p in parsed:
                if p["errors"]:
                    bad.append(f"_25._tcp.{host}: {'; '.join(p['errors'])}")
                elif p["usage"] in (0, 1):
                    pkix.append(f"_25._tcp.{host}")
        data["dane"] = out
        if any(d["records"] for d in out):
            data["dane_note"] = ("TLSA records found. DNSSEC validation is not performed here; DANE is only "
                                 "effective if the zone is DNSSEC-signed.")
        if bad:
            self.add("Malformed TLSA record for an MX host", Severity.MEDIUM,
                     "DANE-validating senders defer mail to an MX whose TLSA records cannot be used.",
                     evidence="\n".join(bad[:5]), recommendation="Republish the TLSA records (e.g. '3 1 1 <sha256>').",
                     references=[REF_DANE])
        if pkix:
            self.add("TLSA uses PKIX usages (0/1) for SMTP", Severity.INFO,
                     "RFC 7672 says SMTP clients treat usages 0 and 1 as unusable; use DANE-EE (3) or DANE-TA (2).",
                     evidence=", ".join(sorted(set(pkix))[:5]), recommendation="Publish '3 1 1' or '2 1 1' records.",
                     references=[REF_DANE + "#section-3.1.3"])
        return out

    # ------------------------------------------------------------------ STARTTLS (active) --
    def _smtp_target_ip(self, host: str) -> str | None:
        """Resolve an MX host for the probe, applying the scan's scope (SSRF) policy."""
        try:
            self.ctx.check_scope(f"smtp://{host}:{self.SMTP_PORT}/")
            infos = socket.getaddrinfo(host, self.SMTP_PORT, type=socket.SOCK_STREAM)
        except (BlockedRequest, OSError, UnicodeError):
            return None
        ips = [str(i[4][0]) for i in infos]
        ips.sort(key=lambda ip: ":" in ip)         # prefer IPv4 (most scanners lack IPv6)
        allow_private = self.ctx.config.allow_private_redirects
        if allow_private is None:
            allow_private = self.ctx.target.is_private
        if not ips or (not allow_private and any(ip_is_non_public(ip) for ip in ips)):
            return None
        return ips[0]

    def _check_starttls(self, data: dict[str, Any], mx: list[tuple[int, str]], receives_mail: bool,
                        sts_policy: dict[str, Any] | None, dane: list[dict]) -> None:
        cfg = self.ctx.config
        if not receives_mail:
            return
        if not cfg.authorized or cfg.max_level < Intrusiveness.ACTIVE:
            data["starttls_note"] = "STARTTLS of the MX hosts is tested only in authorised active scans."
            return
        results = []
        sts_enforce = bool(sts_policy) and sts_policy.get("mode") == "enforce"
        tlsa_by_host = {d["host"]: d["records"] for d in dane}
        for _, host in [m for m in mx if m[1] and not is_ip_literal(m[1])][:self.MAX_SMTP_HOSTS]:
            self.ctx.check_cancelled()
            ip = self._smtp_target_ip(host)
            if ip is None:
                results.append({"host": host, "error": "not resolvable or outside the scan scope"})
                continue
            r = starttls_probe(ip, host, self.SMTP_PORT, self.SMTP_TIMEOUT)
            matches = [tlsa_matches(t, r.get("cert_der") or b"") for t in tlsa_by_host.get(host, [])]
            r["dane_match"] = None if all(m is None for m in matches) else any(m for m in matches)
            r.pop("cert_der", None)
            results.append(r)
        data["starttls"] = results
        probed = [r for r in results if r.get("connected")]
        if not probed:
            data["starttls_note"] = ("Could not connect to port 25 of any MX host (outbound port 25 is often "
                                     "blocked by ISPs and cloud providers).")
            return
        no_tls = [r["host"] for r in probed if r.get("starttls") is False]
        if no_tls:
            self.add("MX host does not offer STARTTLS", Severity.MEDIUM,
                     "Mail to this server travels unencrypted and can be read or altered in transit.",
                     evidence=", ".join(no_tls), recommendation="Enable STARTTLS with a valid certificate.",
                     references=["https://datatracker.ietf.org/doc/html/rfc3207", REF_OWASP])
        old = [f"{r['host']}: {'no TLS 1.2 or newer offered' if r.get('legacy_tls_only') else r['tls_version']}"
               for r in probed if r.get("legacy_tls_only") or r.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3")]
        if old:
            self.add("MX host negotiates an obsolete TLS version", Severity.LOW,
                     "TLS 1.0/1.1 are deprecated (RFC 8996).", evidence=", ".join(old),
                     recommendation="Enable TLS 1.2 and 1.3 on the mail server.",
                     references=["https://datatracker.ietf.org/doc/html/rfc8996"])
        unverified = [f"{r['host']}: {r.get('verify_error') or 'not verified'}" for r in probed
                      if r.get("cert_verified") is False]
        if unverified:
            self.add("MX certificate not valid for the host name", Severity.MEDIUM if sts_enforce else Severity.INFO,
                     ("MTA-STS is in enforce mode, so compliant senders will not deliver to this host."
                      if sts_enforce else "Opportunistic senders still deliver, but MTA-STS cannot be enforced."),
                     evidence="\n".join(unverified[:5]), recommendation="Install a publicly trusted certificate "
                                                                         "matching the MX host name.",
                     references=[REF_STS + "#section-4.2"])
        mismatch = [r["host"] for r in probed if r.get("dane_match") is False]
        if mismatch:
            self.add("TLSA record does not match the MX certificate", Severity.MEDIUM,
                     "DANE-validating senders will defer mail to this host.", evidence=", ".join(mismatch),
                     recommendation="Update the TLSA records (publish the new key before rotating certificates).",
                     references=[REF_DANE])

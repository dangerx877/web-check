"""Subdomain takeover: dangling CNAMEs to third-party services.

Detection model (compare EdOverflow/can-i-take-over-xyz and nuclei's takeover templates):

1. Follow the CNAME chain of the target host and of the passively discovered subdomains (DNS only).
2. Recognise the provider from the CNAME target (label-boundary suffix match, never a bare substring).
3. Decide with provider-specific evidence:
   * NXDOMAIN-based providers (Azure, region-qualified Elastic Beanstalk, Discourse): the CNAME target
     does not exist -> HIGH.
   * HTTP-based providers: the provider's "unclaimed" page (body / status / header conditions, all
     required) -> HIGH for providers listed as vulnerable, MEDIUM for "edge case" providers. HTTP probes
     are only sent when the scan profile allows SAFE requests.
   * Providers listed as *not vulnerable* (Zendesk, Unbounce, CloudFront, ...) never produce a takeover
     finding; an NXDOMAIN target is reported as a LOW dangling record.
   * CNAME target whose registrable domain is itself unregistered (NXDOMAIN) -> HIGH: anyone can buy it.
   * Other third-party CNAME targets that are NXDOMAIN -> MEDIUM dangling CNAME.
4. Hosts sharing the same dangling target are reported as one finding.

Fingerprint data and licences: see ``_takeover_fingerprints.py``.
"""

from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.exception
import dns.resolver

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.core.target import Target

from ._common import safe_request
from ._takeover_fingerprints import (
    EDGE,
    FINGERPRINTS,
    NOT_VULNERABLE,
    STATUS_LABEL,
    VULNERABLE,
)

MAX_HOSTS = 150
MAX_HTTP_PROBES = 40          # politeness: at most this many subdomains get an HTTP fingerprint request
MAX_HOSTS_PER_FINDING = 20
REFS = ["https://github.com/EdOverflow/can-i-take-over-xyz",
        ("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
         "02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover"),
        "https://learn.microsoft.com/azure/security/fundamentals/subdomain-takeover",
        "https://cwe.mitre.org/data/definitions/350.html"]

_HTTP_KEYS = ("body_any", "body_all", "body_exact", "location_any")
_EB_REGION_RE = re.compile(r"^(?:us|af|ap|ca|eu|me|sa|il|mx)-(?:north|east|west|south|central|northeast|"
                           r"southeast|northwest|southwest)-[0-9]{1,2}$")
_S3_REGIONAL_NS_RE = re.compile(r"-[0-9]{12}-[a-z0-9-]{1,40}-an$")


# ------------------------------------------------------------------ matching (pure) --
def _suffix_match(name: str, suffix: str) -> bool:
    return name == suffix or name.endswith("." + suffix)


def is_s3_hostname(name: str) -> bool:
    """True for AWS S3 REST / website endpoints (bucket.s3.amazonaws.com, b.s3-website-us-east-1..., ...).

    S3 "account regional namespace" buckets (``<name>-<12-digit account>-<region>-an``) are excluded:
    only the owning account can create them (nuclei aws-bucket-takeover)."""
    name = name.lower().rstrip(".")
    if not name.endswith((".amazonaws.com", ".amazonaws.com.cn")) or len(name) > 253:
        return False
    labels = name.split(".")
    for i, lab in enumerate(labels[:-2]):
        if lab == "s3" or lab.startswith("s3-"):
            bucket = ".".join(labels[:i])
            return not (bucket and len(labels[i - 1]) <= 63 and _S3_REGIONAL_NS_RE.search(labels[i - 1]))
    return False


def eb_has_region(name: str) -> bool:
    """<prefix>.<region>.elasticbeanstalk.com: only these can be re-registered (nuclei)."""
    labels = name.lower().rstrip(".").split(".")
    return (len(labels) >= 4 and labels[-2:] == ["elasticbeanstalk", "com"]
            and bool(_EB_REGION_RE.match(labels[-3])))


def service_matches(name: str, fp: dict[str, Any]) -> bool:
    n = name.lower().rstrip(".")
    if fp.get("s3"):
        return is_s3_hostname(n)
    return any(_suffix_match(n, s) for s in fp["cname"])


def match_fingerprints(cname_chain: list[str]) -> list[dict[str, Any]]:
    """All fingerprint entries of the first provider recognised in the chain (pure)."""
    for name in cname_chain:
        hits = [fp for fp in FINGERPRINTS if service_matches(name, fp)]
        if hits:
            return [fp for fp in hits if fp["service"] == hits[0]["service"]]
    return []


def match_fingerprint(cname_chain: list[str]) -> dict[str, Any] | None:
    """The first fingerprint whose CNAME pattern matches a name in the chain (pure)."""
    fps = match_fingerprints(cname_chain)
    return fps[0] if fps else None


def has_http_conditions(fp: dict[str, Any]) -> bool:
    return any(fp.get(k) for k in _HTTP_KEYS)


def _norm_http(http: dict[str, Any] | str | None) -> dict[str, Any] | None:
    if http is None:
        return None
    if isinstance(http, str):   # legacy call style: body text only
        return {"status": None, "body": http, "headers": {}}
    return {"status": http.get("status"), "body": http.get("body") or "",
            "headers": {str(k).lower(): str(v) for k, v in (http.get("headers") or {}).items()}}


def http_matches(fp: dict[str, Any], http: dict[str, Any] | str | None) -> str | None:
    """Evaluate every HTTP condition of ``fp`` (all must hold). Returns the matched evidence or None."""
    h = _norm_http(http)
    if h is None or not has_http_conditions(fp):
        return None
    body = h["body"]
    if fp.get("http_status") is not None and h["status"] != fp["http_status"]:
        return None
    if fp.get("content_type") and fp["content_type"] not in h["headers"].get("content-type", "").lower():
        return None
    if any(s in body for s in fp.get("body_none", [])):
        return None
    evidence = []
    if fp.get("body_any"):
        hit = next((s for s in fp["body_any"] if s in body), None)
        if hit is None:
            return None
        evidence.append(hit)
    if fp.get("body_all"):
        if not all(s in body for s in fp["body_all"]):
            return None
        evidence.extend(fp["body_all"])
    if fp.get("body_exact") is not None:
        if body.strip().lower() != fp["body_exact"]:
            return None
        evidence.append(fp["body_exact"])
    if fp.get("location_any"):
        loc = h["headers"].get("location", "")
        hit = next((s for s in fp["location_any"] if s in loc), None)
        if hit is None:
            return None
        evidence.append(f"Location: {loc[:200]}")
    if fp.get("http_status") is not None:
        evidence.append(f"HTTP {h['status']}")
    return " + ".join(repr(e) for e in evidence)


def registrable_domain(name: str) -> str:
    """Domain registered at a registry (ICANN section of the Public Suffix List): foo.herokuapp.com ->
    herokuapp.com, so an unregistered-domain check never fires on a provider's sub-name."""
    try:
        return Target.parse("http://" + name.strip(".")).icann_apex
    except Exception:  # noqa: BLE001 - odd names from DNS
        return name


def _verdict(severity, title, service, status, reason, kind):
    return {"severity": severity, "title": title, "service": service, "status": status, "reason": reason,
            "kind": kind}


def classify(host: str, chain: list[str], target_nx: bool, http: dict[str, Any] | str | None, apex: str,
             registrable_nx: bool = False) -> dict[str, Any] | None:
    """Decide whether a host looks takeover-able (pure).

    ``http`` is ``{"status", "body", "headers"}`` of the subdomain's response (or a body string, or None
    when no request was made). ``registrable_nx``: the registrable domain of the CNAME target does not exist.
    Returns {severity, title, service, status, reason, kind} or None."""
    if not chain:
        return None
    fps = match_fingerprints(chain)
    svc = fps[0] if fps else None
    service = svc["service"] if svc else None
    status = svc["status"] if svc else None
    final = chain[-1].lower().rstrip(".")
    apex = apex.lower().rstrip(".")
    third_party = not (final == apex or final.endswith("." + apex))

    if svc and status != NOT_VULNERABLE:
        for fp in fps:
            hit = http_matches(fp, http)
            if hit:
                sev = Severity.HIGH if status == VULNERABLE else Severity.MEDIUM
                edge = " (edge case, verify manually)" if status == EDGE else ""
                return _verdict(sev, f"Possible subdomain takeover: {host} ({service}){edge}", service, status,
                                f"response matches the {service} 'unclaimed resource' fingerprint {hit}",
                                "fingerprint")
        if target_nx:
            for fp in fps:
                if fp.get("nx") and (not fp.get("eb_region_required") or any(eb_has_region(c) for c in chain)):
                    return _verdict(Severity.HIGH, f"Possible subdomain takeover: {host} ({service})", service,
                                    status, f"CNAME target {final} does not exist (NXDOMAIN) and {service} lets "
                                    "anyone claim that name", "nxdomain")
    if target_nx and third_party:
        reg = registrable_domain(final)
        if registrable_nx and reg != apex:
            return _verdict(Severity.HIGH, f"CNAME points to an unregistered domain: {host}", service, status,
                            f"the CNAME target's domain {reg} does not exist (NXDOMAIN); anyone who registers "
                            "it controls this subdomain", "unregistered_domain")
        if status == NOT_VULNERABLE:
            return _verdict(Severity.LOW, f"Dangling CNAME: {host} ({service})", service, status,
                            f"CNAME target {final} does not exist (NXDOMAIN); {service} is not known to allow "
                            "takeover, but the record is stale", "dangling")
        return _verdict(Severity.MEDIUM, f"Dangling CNAME: {host}", service, status,
                        f"CNAME target {final} does not exist (NXDOMAIN)", "dangling")
    return None


def group_verdicts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge rows with the same verdict kind, service and CNAME target into one group (pure)."""
    groups: dict[tuple, dict[str, Any]] = {}
    for r in rows:
        v = r.get("_verdict")
        if not v:
            continue
        key = (v["kind"], v["service"], r["chain"][-1], int(v["severity"]))
        g = groups.setdefault(key, {"verdict": v, "rows": []})
        g["rows"].append(r)
    return sorted(groups.values(), key=lambda g: (-int(g["verdict"]["severity"]), g["rows"][0]["host"]))


# ------------------------------------------------------------------ module --
@register
class SubdomainTakeover(BaseModule):
    name = "subdomain_takeover"
    label = "Subdomain Takeover"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    third_party = True
    description = ("Follows CNAME chains of discovered subdomains and checks for dangling records and "
                   "unclaimed third-party resources (can-i-take-over-xyz / nuclei fingerprints).")
    order = 130

    def run(self):
        t = self.ctx.target
        if t.is_ip or t.is_private:
            raise Skip("not applicable to IP / local targets")
        self._probe_lock = threading.Lock()
        self._probes = 0
        hosts = [t.host]
        scope = t.apex
        try:
            from webcheck_pro.modules.recon import subdomains as subdomains_mod
            subs = subdomains_mod.get_subdomains(self.ctx) or []
            scope = subdomains_mod.scope_domain(t)
            source = "recon.subdomains"
        except ImportError:
            subs, source = [], "unavailable (target host only)"
        except Exception as e:  # noqa: BLE001 - subdomain enumeration failure must not kill this check
            subs, source = [], f"subdomain enumeration failed: {type(e).__name__}"
        for s in subs:
            s = str(s).lower().strip().rstrip(".")
            # CT / passive-DNS data is third-party controlled: only hosts inside the scanned domain
            if s and s not in hosts and not s.startswith("*") and (s == scope or s.endswith("." + scope)):
                hosts.append(s)
        truncated = len(hosts) > MAX_HOSTS
        hosts = hosts[:MAX_HOSTS]

        with ThreadPoolExecutor(8) as pool:
            rows = list(pool.map(self._check, hosts))
        self.ctx.check_cancelled()
        for g in group_verdicts(rows):
            v, grp = g["verdict"], g["rows"]
            first = grp[0]
            more = f" (+{len(grp) - 1} more)" if len(grp) > 1 else ""
            hosts_txt = ", ".join(r["host"] for r in grp[:MAX_HOSTS_PER_FINDING])
            if len(grp) > MAX_HOSTS_PER_FINDING:
                hosts_txt += f", ... ({len(grp)} in total)"
            status_txt = f" can-i-take-over-xyz status: {STATUS_LABEL[v['status']]}." if v["status"] else ""
            self.add(v["title"] + more, v["severity"],
                     f"{hosts_txt} point(s) via CNAME to {first['chain'][-1]}: {v['reason']}.{status_txt} "
                     "Whoever claims that resource"
                     f"{' on ' + v['service'] if v['service'] else ''} can serve content on the subdomain "
                     "(phishing, cookie theft for the parent domain, bypass of CSP/CORS allow-lists).",
                     evidence="\n".join(f"{r['host']} CNAME " + " -> ".join(r["chain"])
                                        for r in grp[:MAX_HOSTS_PER_FINDING])
                     + (f"\nHTTP fingerprint: {v['reason']}" if v["kind"] == "fingerprint" else ""),
                     recommendation="Remove the DNS record, or re-claim the resource at the provider before "
                                    "someone else does. Delete DNS records before deprovisioning cloud resources.",
                     references=REFS)
        for r in rows:
            v = r.pop("_verdict", None)
            r["verdict"] = {"severity": v["severity"].label, "kind": v["kind"]} if v else None
        cnamed = [r for r in rows if r["chain"]]
        return {"source": source, "scope": scope, "checked": len(hosts), "truncated": truncated,
                "http_probes": self._probes, "with_cname": cnamed[:150]}

    def _chain(self, host: str) -> list[str]:
        chain, cur = [], host
        for _ in range(8):
            try:
                c = self.ctx.dns(cur, "CNAME")
            except Exception:  # noqa: BLE001
                break
            if not c:
                break
            cur = c[0].rstrip(".").lower()
            if cur in chain or cur == host:
                break
            chain.append(cur)
        return chain

    def _nxdomain(self, name: str, rtype: str = "A") -> bool:
        """True only for an authoritative NXDOMAIN (timeouts / SERVFAIL are not evidence)."""
        def q():
            try:
                self.ctx.resolver.resolve(name, rtype)
                return False
            except dns.resolver.NXDOMAIN:
                return True
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                return False
        try:
            return bool(self.ctx.memo(f"sec:nx:{name}:{rtype}", q))
        except Exception:  # noqa: BLE001
            return False

    def _take_probe(self) -> bool:
        with self._probe_lock:
            if self._probes >= MAX_HTTP_PROBES:
                return False
            self._probes += 1
            return True

    def _http(self, host: str) -> dict[str, Any] | None:
        for scheme in ("https", "http"):
            r = safe_request(self.ctx, "GET", f"{scheme}://{host}/", max_body=65536, follow_redirects=False,
                             verify=False)
            if r is not None:
                return {"status": r.status, "body": r.text,
                        "headers": {"location": r.headers.get("location", ""),
                                    "content-type": r.headers.get("content-type", "")}}
        return None

    def _check(self, host: str) -> dict[str, Any]:
        self.ctx.check_cancelled()
        chain = self._chain(host)
        row: dict[str, Any] = {"host": host, "chain": chain, "service": None, "service_status": None,
                               "target_nxdomain": None}
        if not chain:
            return row
        fps = match_fingerprints(chain)
        row["service"] = fps[0]["service"] if fps else None
        row["service_status"] = fps[0]["status"] if fps else None
        final = chain[-1]
        nx = self._nxdomain(final)
        row["target_nxdomain"] = nx
        apex = self.ctx.target.apex
        reg_nx = False
        if nx and not (final == apex or final.endswith("." + apex)):
            reg = registrable_domain(final)
            reg_nx = reg == final or self._nxdomain(reg, "SOA")
            row["target_domain_nxdomain"] = reg_nx
        http = None
        # HTTP fingerprinting sends requests to the subdomains: only when SAFE probes are allowed
        # (this module is PASSIVE: DNS + third-party data only under the passive profile).
        if (fps and fps[0]["status"] != NOT_VULNERABLE and any(has_http_conditions(f) for f in fps)
                and not nx and self.ctx.config.max_level >= Intrusiveness.SAFE and self._take_probe()):
            http = self._http(host)
            row["http_status"] = http["status"] if http else None
        row["_verdict"] = classify(host, chain, nx, http, apex, registrable_nx=reg_nx)
        return row

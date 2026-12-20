"""Subdomain takeover: dangling CNAMEs to third-party services (fingerprints from docs/RESEARCH.md)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import dns.exception
import dns.resolver

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register

from ._common import safe_request

MAX_HOSTS = 150
REFS = ["https://github.com/EdOverflow/can-i-take-over-xyz",
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
        "https://cwe.mitre.org/data/definitions/350.html"]

# (service, cname suffixes, body fingerprints, nxdomain_is_vulnerable)
FINGERPRINTS: list[dict[str, Any]] = [
    {"service": "GitHub Pages", "cname": ["github.io"], "body": ["There isn't a GitHub Pages site here."], "nx": False},
    {"service": "AWS S3", "cname": ["s3.amazonaws.com", "s3-website", ".s3."],
     "body": ["NoSuchBucket", "The specified bucket does not exist"], "nx": False},
    {"service": "AWS Elastic Beanstalk", "cname": ["elasticbeanstalk.com"], "body": [], "nx": True},
    {"service": "Microsoft Azure", "cname": ["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com",
                                             "trafficmanager.net", "blob.core.windows.net", "azureedge.net",
                                             "azure-api.net", "azurecontainer.io"], "body": [], "nx": True},
    {"service": "Heroku", "cname": ["herokuapp.com", "herokudns.com"], "body": ["No such app"], "nx": False},
    {"service": "Bitbucket", "cname": ["bitbucket.io"], "body": ["Repository not found"], "nx": False},
    {"service": "Pantheon", "cname": ["pantheonsite.io"],
     "body": ["The gods are wise, but do not know of the site which you seek."], "nx": False},
    {"service": "Ghost", "cname": ["ghost.io"], "body": ["Site unavailable", "Failed to resolve DNS path for this host"],
     "nx": False},
    {"service": "Surge.sh", "cname": ["surge.sh"], "body": ["project not found"], "nx": False},
    {"service": "Shopify", "cname": ["myshopify.com"], "body": ["Sorry, this shop is currently unavailable."], "nx": False},
    {"service": "Tumblr", "cname": ["domains.tumblr.com"],
     "body": ["Whatever you were looking for doesn't currently exist at this address"], "nx": False},
    {"service": "Zendesk", "cname": ["zendesk.com"], "body": ["Help Center Closed"], "nx": False},
    {"service": "Unbounce", "cname": ["unbouncepages.com"], "body": ["The requested URL was not found on this server."],
     "nx": False},
    {"service": "WordPress.com", "cname": ["wordpress.com"], "body": ["Do you want to register"], "nx": False},
]


def match_fingerprint(cname_chain: list[str]) -> dict[str, Any] | None:
    """Return the fingerprint whose CNAME pattern matches any name in the chain (pure)."""
    for name in cname_chain:
        n = name.lower().rstrip(".")
        for fp in FINGERPRINTS:
            for pat in fp["cname"]:
                substring = pat.startswith(".") or "." not in pat   # e.g. ".s3.", "s3-website"
                if (substring and pat in n) or n == pat or n.endswith("." + pat):
                    return fp
    return None


def classify(host: str, chain: list[str], target_nx: bool, body: str | None, apex: str) -> dict[str, Any] | None:
    """Decide whether a host looks takeover-able (pure). Returns {severity, title, service, reason} or None."""
    if not chain:
        return None
    fp = match_fingerprint(chain)
    final = chain[-1].lower().rstrip(".")
    third_party = not (final == apex or final.endswith("." + apex))
    if fp:
        if body is not None and any(s in body for s in fp["body"]):
            hit = next(s for s in fp["body"] if s in body)
            return {"severity": Severity.HIGH, "title": f"Possible subdomain takeover: {host} ({fp['service']})",
                    "service": fp["service"], "reason": f"response contains fingerprint {hit!r}"}
        if target_nx and fp["nx"]:
            return {"severity": Severity.HIGH, "title": f"Possible subdomain takeover: {host} ({fp['service']})",
                    "service": fp["service"], "reason": f"CNAME target {final} does not exist (NXDOMAIN)"}
    if target_nx and third_party:
        return {"severity": Severity.MEDIUM, "title": f"Dangling CNAME: {host}",
                "service": fp["service"] if fp else None, "reason": f"CNAME target {final} does not exist (NXDOMAIN)"}
    return None


@register
class SubdomainTakeover(BaseModule):
    name = "subdomain_takeover"
    label = "Subdomain Takeover"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    third_party = True
    description = "Resolves CNAME chains of discovered subdomains and matches dangling third-party services."
    order = 130

    def run(self):
        t = self.ctx.target
        if t.is_ip or t.is_private:
            raise Skip("not applicable to IP / local targets")
        hosts = [t.host]
        try:
            from webcheck_pro.modules.recon.subdomains import get_subdomains
            subs = get_subdomains(self.ctx) or []
            source = "recon.subdomains"
        except ImportError:
            subs, source = [], "unavailable (target host only)"
        except Exception as e:  # noqa: BLE001 - subdomain enumeration failure must not kill this check
            subs, source = [], f"subdomain enumeration failed: {type(e).__name__}"
        for s in subs:
            s = str(s).lower().strip().rstrip(".")
            # CT / passive-DNS data is third-party controlled: only hosts inside the target's domain
            if s and s not in hosts and not s.startswith("*") and (s == t.apex or s.endswith("." + t.apex)):
                hosts.append(s)
        truncated = len(hosts) > MAX_HOSTS
        hosts = hosts[:MAX_HOSTS]

        with ThreadPoolExecutor(8) as pool:
            rows = list(pool.map(self._check, hosts))
        cnamed = [r for r in rows if r["chain"]]
        for r in rows:
            v = r.pop("_verdict", None)
            if v:
                self.add(v["title"], v["severity"],
                         f"{r['host']} points (via CNAME) to {r['chain'][-1]}: {v['reason']}. An attacker who "
                         f"registers that resource{' on ' + v['service'] if v['service'] else ''} can serve "
                         "content (and possibly read cookies) on your subdomain.",
                         evidence=f"{r['host']} CNAME " + " -> ".join(r["chain"])
                         + (f"\nHTTP body fingerprint matched" if "fingerprint" in v["reason"] else ""),
                         recommendation="Remove the DNS record or re-claim the resource at the provider.",
                         references=REFS)
        return {"source": source, "checked": len(hosts), "truncated": truncated,
                "with_cname": [{k: v for k, v in r.items()} for r in cnamed][:150]}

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
            if cur in chain:
                break
            chain.append(cur)
        return chain

    def _nxdomain(self, name: str) -> bool:
        def q():
            try:
                self.ctx.resolver.resolve(name, "A")
                return False
            except dns.resolver.NXDOMAIN:
                return True
            except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
                return False
        try:
            return bool(self.ctx.memo(f"sec:nx:{name}", q))
        except Exception:  # noqa: BLE001
            return False

    def _check(self, host: str) -> dict[str, Any]:
        self.ctx.check_cancelled()
        chain = self._chain(host)
        row: dict[str, Any] = {"host": host, "chain": chain, "service": None, "target_nxdomain": None}
        if not chain:
            return row
        fp = match_fingerprint(chain)
        row["service"] = fp["service"] if fp else None
        nx = self._nxdomain(chain[-1])
        row["target_nxdomain"] = nx
        body = None
        # HTTP fingerprinting sends requests to the subdomains: only when SAFE probes are allowed
        # (this module is PASSIVE: DNS + third-party data only under the passive profile).
        if fp and fp["body"] and not nx and self.ctx.config.max_level >= Intrusiveness.SAFE:
            for scheme in ("https", "http"):
                r = safe_request(self.ctx, "GET", f"{scheme}://{host}/", max_body=65536, follow_redirects=False,
                                 verify=False)
                if r is not None:
                    body = r.text
                    break
        row["_verdict"] = classify(host, chain, nx, body, self.ctx.target.apex)
        return row

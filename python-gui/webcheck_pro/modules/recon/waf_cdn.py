"""Passive CDN / WAF / reverse-proxy detection from response headers and cookies."""

from __future__ import annotations

import re

from webcheck_pro.core.models import Category, Intrusiveness
from webcheck_pro.core.module import BaseModule, register

# name -> (kind, header rules {header: regex ('' = present)}, cookie-name regexes)
PROVIDERS: list[tuple[str, str, dict[str, str], list[str]]] = [
    ("Cloudflare", "CDN + WAF", {"cf-ray": "", "cf-cache-status": "", "server": r"^cloudflare",
                                 "cf-mitigated": ""}, [r"^__cf_bm$", r"^cf_clearance$", r"^__cfruid$"]),
    ("Akamai", "CDN + WAF", {"server": r"AkamaiGHost|AkamaiNetStorage", "x-akamai-transformed": "",
                             "akamai-grn": "", "x-akamai-request-id": "", "akamai-cache-status": ""},
     [r"^ak_bmsc$", r"^bm_sz$", r"^_abck$"]),
    # plain Varnish also sends "Via: 1.1 varnish": that alone is not Fastly
    ("Fastly", "CDN", {"x-fastly-request-id": "", "fastly-debug-digest": "",
                       "x-served-by": r"^cache-[a-z0-9]+-[A-Z]{3}\b"}, []),
    ("Amazon CloudFront", "CDN", {"x-amz-cf-id": "", "x-amz-cf-pop": "", "via": r"CloudFront",
                                  "x-cache": r"cloudfront", "server": r"^CloudFront$"}, []),
    # split: an API Gateway request id or an ALB cookie is not evidence of a WAF
    ("AWS WAF", "WAF", {"x-amzn-waf-action": ""}, [r"^aws-waf-token$"]),
    ("AWS Elastic Load Balancing", "Load balancer", {"server": r"^awselb"}, [r"^AWSALB"]),
    ("AWS API Gateway", "API gateway", {"x-amz-apigw-id": "", "x-amzn-requestid": ""}, []),
    ("Imperva Incapsula", "CDN + WAF", {"x-iinfo": "", "x-cdn": r"Incapsula|Imperva"},
     [r"^incap_ses_", r"^visid_incap_", r"^nlbi_"]),
    ("Sucuri", "WAF", {"x-sucuri-id": "", "x-sucuri-cache": "", "server": r"Sucuri/Cloudproxy"},
     [r"^sucuri_cloudproxy"]),
    ("F5 BIG-IP", "Load balancer / WAF", {"server": r"BigIP|BIG-IP", "x-wa-info": "", "x-cnection": ""},
     [r"^BIGipServer", r"^TS[0-9a-f]{6,8}$", r"^F5_"]),
    ("Azure Front Door", "CDN + WAF", {"x-azure-ref": "", "x-fd-healthprobe": "", "x-msedge-ref": ""}, []),
    ("Azure Application Gateway", "Load balancer / WAF", {"server": r"Microsoft-Azure-Application-Gateway"},
     [r"^ApplicationGatewayAffinity"]),
    ("Google Cloud CDN / LB", "CDN", {"via": r"1\.1 google", "server": r"^Google Frontend"}, []),
    ("Vercel", "CDN / PaaS", {"x-vercel-id": "", "x-vercel-cache": "", "server": r"^Vercel"}, []),
    ("Netlify", "CDN / PaaS", {"x-nf-request-id": "", "server": r"^Netlify"}, []),
    ("GitHub Pages", "CDN / PaaS", {"x-github-request-id": "", "server": r"^GitHub\.com"}, []),
    ("KeyCDN", "CDN", {"server": r"^keycdn"}, []),
    ("BunnyCDN", "CDN", {"server": r"^BunnyCDN", "cdn-pullzone": "", "cdn-requestid": ""}, []),
    ("StackPath", "CDN + WAF", {"x-sp-url": "", "server": r"StackPath"}, []),
    ("Edgio / Limelight", "CDN", {"server": r"^ECAcc|^ECS ", "x-ec-custom-error": ""}, []),
    ("Varnish", "Cache", {"x-varnish": "", "via": r"varnish"}, []),
    ("Barracuda", "WAF", {"server": r"Barracuda"}, [r"^barra_counter_session", r"^BNI__BARRACUDA_LB_COOKIE"]),
    ("Fortinet FortiWeb", "WAF", {"server": r"FortiWeb"}, [r"^FORTIWAFSID"]),
    ("Citrix NetScaler", "Load balancer / WAF", {"via": r"NS-CACHE", "cneonction": ""},
     [r"^ns_af", r"^citrix_ns_id", r"^NSC_"]),
    ("ModSecurity", "WAF", {"server": r"mod_security|NOYB"}, []),
    ("Wordfence", "WAF", {}, [r"^wfvt_", r"^wordfence_verifiedHuman"]),
    ("DDoS-Guard", "CDN + WAF", {"server": r"^ddos-guard"}, [r"^__ddg"]),
    ("Reblaze", "WAF", {"server": r"Reblaze"}, [r"^rbzid"]),
    ("DataDome", "Bot protection", {"x-datadome": "", "x-datadome-cid": ""}, [r"^datadome$"]),
    ("PerimeterX / HUMAN", "Bot protection", {}, [r"^_px(?:hd|vid|3|2)?$"]),
    ("Huawei Cloud WAF", "WAF", {}, [r"^HWWAFSES(?:ID|TIME)$"]),
    ("Qrator", "CDN + WAF", {"server": r"^QRATOR"}, []),
    ("ArvanCloud", "CDN + WAF", {"server": r"^ArvanCloud"}, []),
    ("CDN77", "CDN", {"server": r"^CDN77"}, []),
]

_COMPILED = [(n, k, {h: re.compile(v, re.I) for h, v in hs.items()}, [re.compile(c, re.I) for c in cs])
             for n, k, hs, cs in PROVIDERS]


def detect_waf_cdn(headers: dict[str, str], cookie_names: list[str]) -> list[dict]:
    """headers: lower-case name -> value. Returns [{"name", "type", "evidence": [...]}, ...]."""
    out = []
    for name, kind, hrules, crules in _COMPILED:
        ev = []
        for h, rx in hrules.items():
            if h in headers and rx.search(headers[h][:500]):
                ev.append(f"{h}: {headers[h][:100]}")
        for rx in crules:
            for c in cookie_names[:100]:
                if rx.search(c):
                    ev.append(f"cookie {c}")
                    break
        if ev:
            out.append({"name": name, "type": kind, "evidence": ev[:5]})
    return out


@register
class WafCdn(BaseModule):
    name = "waf_cdn"
    label = "CDN / WAF"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Detects CDNs, WAFs and reverse proxies passively from response headers and cookies."
    order = 60

    def run(self):
        r = self.ctx.main_page()
        headers = {k.lower(): v for k, v in r.headers.items()}
        cookies = [c.split("=", 1)[0].strip() for c in r.cookies_raw if "=" in c]
        found = detect_waf_cdn(headers, cookies)
        return {
            "detected": found,
            "cdn": [f["name"] for f in found if "CDN" in f["type"] or "Cache" in f["type"]],
            "waf": [f["name"] for f in found if "WAF" in f["type"]],
            "behind_proxy": bool(found) or "via" in headers,
            "via": headers.get("via"),
        }

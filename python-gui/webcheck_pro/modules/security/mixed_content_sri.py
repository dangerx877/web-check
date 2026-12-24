"""Mixed content, insecure form targets and Subresource Integrity on cross-site scripts/styles.

Mixed content follows W3C Mixed Content Level 2: <img>, <audio> and <video> (and their <source>)
requests are "upgradeable" (browsers rewrite them to https:// or block them); everything else
(scripts, styles, frames, objects, text tracks, preloads) is "blockable" and never loaded over
http:// from an https:// page. http:// URLs to loopback hosts are potentially trustworthy and not
mixed content. An enforced ``upgrade-insecure-requests`` CSP directive upgrades them all.

SRI follows the Observatory: resources on the same registrable domain need no integrity. A usable
``integrity`` attribute needs a sha256/384/512 digest, and a cross-origin resource with integrity
must be fetched in CORS mode (``crossorigin`` attribute) or the browser refuses to run it.
"""

from __future__ import annotations

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import main_page_parsed, page_resources, resolve, same_origin
from ._headers_util import (
    header_values,
    is_potentially_trustworthy_http,
    same_site,
    valid_integrity,
)

MDN_MIXED = "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"
MDN_SRI = "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"
# Mixed Content Level 2 "upgradeable" content: image / audio / video destinations, except image-set
# (srcset) requests. https://www.w3.org/TR/mixed-content/#category-upgradeable
UPGRADEABLE_KINDS = {"img", "audio", "video", "source", "poster", "input-image", "icon"}


def _is_insecure(url: str) -> bool:
    return url.lower().startswith("http://") and not is_potentially_trustworthy_http(url)


def upgrades_insecure_requests(csp_values: list[str]) -> bool:
    """True if any enforced policy contains upgrade-insecure-requests."""
    for v in csp_values:
        for policy in v.split(","):
            for directive in policy.split(";"):
                tokens = directive.split()
                if tokens and tokens[0].lower() == "upgrade-insecure-requests":
                    return True
    return False


def analyze_page(page, base: str, upgrade: bool = False) -> dict:
    """Pure analysis of a parsed page. Returns lists of active/passive mixed content, insecure forms, no-SRI.

    ``upgrade``: the page enforces upgrade-insecure-requests (mixed content is upgraded, not loaded)."""
    https = base.lower().startswith("https://")
    res = page_resources(page, base)
    for x in res:
        x["active"] = x["kind"] not in UPGRADEABLE_KINDS     # Mixed Content Level 2 classification
    http_res = [x for x in res if _is_insecure(x["url"])]
    active = [x for x in http_res if x["active"]]
    passive = [x for x in http_res if not x["active"]]
    forms = []
    for f in page.forms:
        action = resolve(base, f.action) if f.action else base
        forms.append({"action": action, "method": f.method, "password": f.has_password,
                      "insecure": _is_insecure(action) and not (upgrade and https)})
    cross = [x for x in res if x["kind"] in ("script", "stylesheet") and x["url"].startswith(("http://", "https://"))
             and not same_site(x["url"], base)]
    no_sri = [x for x in cross if not valid_integrity(x["integrity"])]
    bad_integrity = [x for x in cross if x["integrity"].strip() and not valid_integrity(x["integrity"])]
    crossorigin_missing = []
    for t in page.find("script", "link"):
        ref = t.attrs.get("src" if t.name == "script" else "href", "").strip()
        if not ref or not valid_integrity(t.attrs.get("integrity")) or "crossorigin" in t.attrs:
            continue
        url = resolve(base, ref)
        if url.startswith(("http://", "https://")) and not same_origin(url, base):
            crossorigin_missing.append({"tag": t.name, "url": url})
    mixed = https and not upgrade
    return {"https": https, "upgrade_insecure_requests": upgrade,
            "active": active if mixed else [], "passive": passive if mixed else [],
            "upgraded": http_res if (https and upgrade) else [],
            "http_resources": http_res, "forms": forms, "no_sri": no_sri, "bad_integrity": bad_integrity,
            "crossorigin_missing": crossorigin_missing}


@register
class MixedContentSri(BaseModule):
    name = "mixed_content_sri"
    label = "Mixed Content & SRI"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = ("Finds http:// sub-resources on HTTPS pages, forms posting over HTTP, and cross-site "
                   "scripts/styles loaded without (working) Subresource Integrity.")
    order = 90

    def run(self):
        r, page = main_page_parsed(self.ctx)
        csp = header_values(r.headers, "content-security-policy") + page.meta_http_equiv("content-security-policy")
        a = analyze_page(page, r.url, upgrade=upgrades_insecure_requests(csp))
        if a["active"]:
            self.add("Active mixed content", Severity.MEDIUM,
                     "The HTTPS page references scripts/styles/frames/objects over plain HTTP. Browsers block "
                     "them (breaking the page); older browsers that load them let a network attacker inject "
                     "code into the page.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["active"][:15]),
                     recommendation="Load every resource over https:// and add "
                                    "\"Content-Security-Policy: upgrade-insecure-requests\".",
                     references=[MDN_MIXED, "https://cwe.mitre.org/data/definitions/311.html"])
        if a["passive"]:
            self.add("Passive mixed content", Severity.LOW,
                     "Images/media are referenced over plain HTTP. Current browsers upgrade them to https:// "
                     "(or fail to load them); older browsers load them in clear text where they can be "
                     "observed or replaced.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["passive"][:15]),
                     recommendation="Serve the resources over https:// (or use upgrade-insecure-requests).",
                     references=[MDN_MIXED])
        if a["upgraded"]:
            self.add("http:// references upgraded by upgrade-insecure-requests", Severity.INFO,
                     "The page's CSP upgrades these requests to https://; they break if the hosts do not "
                     "serve HTTPS.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["upgraded"][:15]),
                     recommendation="Change the references to https:// URLs.", references=[MDN_MIXED])
        insecure_forms = [f for f in a["forms"] if f["insecure"]]
        pw_forms = [f for f in insecure_forms if f["password"]]
        if pw_forms:
            self.add("Credentials submitted over unencrypted HTTP", Severity.MEDIUM,
                     "A form containing a password field submits to an http:// URL, so credentials travel in "
                     "clear text." + ("" if a["https"] else " The page itself is also served over HTTP."),
                     evidence="\n".join(f"<form method={f['method']} action={f['action']}> (password field)"
                                        for f in pw_forms[:5]),
                     recommendation="Serve the login page and its form target exclusively over HTTPS.",
                     references=["https://cwe.mitre.org/data/definitions/319.html",
                                 "https://owasp.org/www-community/vulnerabilities/Insecure_Transport"])
        elif a["https"] and insecure_forms:
            self.add("Form submits from HTTPS page to HTTP", Severity.MEDIUM,
                     "Form data entered on a secure page is sent unencrypted.",
                     evidence="\n".join(f"<form action={f['action']}>" for f in insecure_forms[:5]),
                     recommendation="Point form actions at https:// URLs.",
                     references=[MDN_MIXED, "https://cwe.mitre.org/data/definitions/319.html"])
        if a["no_sri"]:
            self.add("Cross-origin scripts/styles without Subresource Integrity", Severity.LOW,
                     "If the third-party host/CDN is compromised, modified code runs with full access to this "
                     "site. SRI makes the browser verify a hash of the file."
                     + (" Some tags have an integrity attribute without a usable sha256/384/512 digest, which "
                        "browsers ignore." if a["bad_integrity"] else ""),
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" + (f" integrity={x['integrity'][:40]!r}"
                                                                     if x["integrity"] else "")
                                        for x in a["no_sri"][:15]),
                     recommendation="Add integrity=\"sha384-…\" and crossorigin=\"anonymous\" to cross-origin "
                                    "<script>/<link> tags (or self-host the files).",
                     references=[MDN_SRI, "https://cwe.mitre.org/data/definitions/353.html"])
        if a["crossorigin_missing"]:
            self.add("Integrity-protected cross-origin resource without crossorigin attribute", Severity.LOW,
                     "Without crossorigin the resource is fetched in no-cors mode, the browser cannot check "
                     "its hash and refuses to use it, so the script/style silently fails to load.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["crossorigin_missing"][:15]),
                     recommendation="Add crossorigin=\"anonymous\" to tags that carry an integrity attribute.",
                     references=[MDN_SRI])
        strip = lambda xs: [{"tag": x["tag"], "url": x["url"]} for x in xs]
        return {"https_page": a["https"], "upgrade_insecure_requests": a["upgrade_insecure_requests"],
                "active_mixed": strip(a["active"]), "passive_mixed": strip(a["passive"]),
                "http_resources": strip(a["http_resources"]), "forms": a["forms"],
                "missing_sri": strip(a["no_sri"]), "crossorigin_missing": a["crossorigin_missing"]}

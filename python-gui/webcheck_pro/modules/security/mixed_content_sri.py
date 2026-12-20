"""Mixed content, insecure form targets and Subresource Integrity on cross-origin scripts/styles."""

from __future__ import annotations

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import main_page_parsed, page_resources, resolve, same_origin

MDN_MIXED = "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"
MDN_SRI = "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"


def analyze_page(page, base: str) -> dict:
    """Pure analysis of a parsed page. Returns lists of active/passive mixed content, insecure forms, no-SRI."""
    https = base.startswith("https://")
    res = page_resources(page, base)
    active = [x for x in res if x["active"] and x["url"].startswith("http://")]
    passive = [x for x in res if not x["active"] and x["url"].startswith("http://")]
    forms = []
    for f in page.forms:
        action = resolve(base, f.action) if f.action else base
        forms.append({"action": action, "method": f.method, "password": f.has_password,
                      "insecure": action.startswith("http://")})
    no_sri = [x for x in res if x["kind"] in ("script", "stylesheet") and x["url"].startswith(("http://", "https://"))
              and not same_origin(x["url"], base) and not x["integrity"]]
    return {"https": https, "active": active if https else [], "passive": passive if https else [],
            "http_resources": active + passive, "forms": forms, "no_sri": no_sri}


@register
class MixedContentSri(BaseModule):
    name = "mixed_content_sri"
    label = "Mixed Content & SRI"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = ("Finds http:// sub-resources on HTTPS pages, forms posting over HTTP, and cross-origin "
                   "scripts/styles loaded without Subresource Integrity.")
    order = 90

    def run(self):
        r, page = main_page_parsed(self.ctx)
        a = analyze_page(page, r.url)
        if a["active"]:
            self.add("Active mixed content", Severity.MEDIUM,
                     "The HTTPS page loads scripts/styles/frames over plain HTTP. Browsers block most of it (breaking "
                     "the page); where loaded, a network attacker can inject code into the page.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["active"][:15]),
                     recommendation="Load every resource over https:// and add "
                                    "\"Content-Security-Policy: upgrade-insecure-requests\".",
                     references=[MDN_MIXED, "https://cwe.mitre.org/data/definitions/311.html"])
        if a["passive"]:
            self.add("Passive mixed content", Severity.LOW,
                     "Images/media are loaded over plain HTTP; they can be observed or replaced in transit.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["passive"][:15]),
                     recommendation="Serve the resources over https:// (or use upgrade-insecure-requests).",
                     references=[MDN_MIXED])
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
                     "site. SRI makes the browser verify a hash of the file.",
                     evidence="\n".join(f"<{x['tag']}> {x['url']}" for x in a["no_sri"][:15]),
                     recommendation="Add integrity=\"sha384-…\" and crossorigin=\"anonymous\" to cross-origin "
                                    "<script>/<link> tags (or self-host the files).",
                     references=[MDN_SRI, "https://cwe.mitre.org/data/definitions/353.html"])
        strip = lambda xs: [{"tag": x["tag"], "url": x["url"]} for x in xs]  # noqa: E731
        return {"https_page": a["https"], "active_mixed": strip(a["active"]), "passive_mixed": strip(a["passive"]),
                "http_resources": strip(a["http_resources"]), "forms": a["forms"],
                "missing_sri": strip(a["no_sri"])}

"""Technology fingerprinting with an embedded Wappalyzer-style signature database."""

from __future__ import annotations

import re
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import main_page_html

MAX_HTML_SCAN = 600_000
V = r"v?(\d+(?:\.\d+){0,3})"   # version capture (bounded, no nested quantifiers)

# Each signature: name, cat, and any of headers{name: regex}, cookies[regex on cookie name],
# meta{name: regex}, html[regex], scripts[regex on script src], implies[names]. The first capture
# group of a matching regex is the version.
SIGNATURES: list[dict[str, Any]] = [
    # --- CMS ---
    {"name": "WordPress", "cat": "CMS", "meta": {"generator": r"WordPress ?" + V + "?"},
     "html": [r"/wp-content/", r"/wp-includes/"], "scripts": [r"/wp-(?:content|includes)/.*?ver=" + V],
     "headers": {"link": r"rel=\"https://api\.w\.org/\""}, "implies": ["PHP", "MySQL"]},
    {"name": "Drupal", "cat": "CMS", "meta": {"generator": r"Drupal ?" + V + "?"},
     "headers": {"x-generator": r"Drupal ?" + V + "?", "x-drupal-cache": r"", "x-drupal-dynamic-cache": r""},
     "html": [r"/sites/(?:default|all)/(?:files|themes|modules)/", r"Drupal\.settings"], "implies": ["PHP"]},
    {"name": "Joomla", "cat": "CMS", "meta": {"generator": r"Joomla!? ?" + V + "?"},
     "html": [r"/media/jui/", r"/components/com_"], "implies": ["PHP"]},
    {"name": "Ghost", "cat": "CMS", "meta": {"generator": r"Ghost ?" + V + "?"}, "headers": {"x-ghost-cache-status": r""}},
    {"name": "TYPO3", "cat": "CMS", "meta": {"generator": r"TYPO3 ?" + V + "?"}, "html": [r"/typo3(?:conf|temp)/"],
     "implies": ["PHP"]},
    {"name": "Wix", "cat": "CMS", "meta": {"generator": r"Wix\.com"}, "headers": {"x-wix-request-id": r""},
     "html": [r"static\.wixstatic\.com"]},
    {"name": "Squarespace", "cat": "CMS", "html": [r"static1?\.squarespace\.com"], "headers": {"server": r"Squarespace"}},
    {"name": "Webflow", "cat": "CMS", "meta": {"generator": r"Webflow"}, "html": [r"assets\.website-files\.com"]},
    {"name": "Hugo", "cat": "Static site generator", "meta": {"generator": r"Hugo ?" + V + "?"}},
    {"name": "Jekyll", "cat": "Static site generator", "meta": {"generator": r"Jekyll ?" + V + "?"}},
    {"name": "Gatsby", "cat": "Static site generator", "meta": {"generator": r"Gatsby ?" + V + "?"},
     "html": [r"id=\"___gatsby\""], "implies": ["React"]},
    {"name": "MediaWiki", "cat": "CMS", "meta": {"generator": r"MediaWiki ?" + V + "?"}, "implies": ["PHP"]},
    # --- E-commerce ---
    {"name": "Shopify", "cat": "E-commerce", "headers": {"x-shopid": r"", "x-shopify-stage": r""},
     "html": [r"cdn\.shopify\.com", r"Shopify\.theme"]},
    {"name": "WooCommerce", "cat": "E-commerce", "html": [r"/wp-content/plugins/woocommerce/"],
     "meta": {"generator": r"WooCommerce ?" + V + "?"}, "implies": ["WordPress"]},
    {"name": "Magento", "cat": "E-commerce", "cookies": [r"^frontend$", r"^mage-"], "html": [r"Mage\.Cookies", r"/static/version\d+/frontend/"],
     "implies": ["PHP"]},
    {"name": "PrestaShop", "cat": "E-commerce", "meta": {"generator": r"PrestaShop"}, "cookies": [r"^PrestaShop-"],
     "implies": ["PHP"]},
    {"name": "BigCommerce", "cat": "E-commerce", "html": [r"cdn\d*\.bigcommerce\.com"]},
    # --- Web servers ---
    {"name": "Apache", "cat": "Web server", "headers": {"server": r"Apache(?:/" + V + ")?"}},
    {"name": "nginx", "cat": "Web server", "headers": {"server": r"nginx(?:/" + V + ")?"}},
    {"name": "Microsoft IIS", "cat": "Web server", "headers": {"server": r"Microsoft-IIS(?:/" + V + ")?"},
     "implies": ["Windows Server"]},
    {"name": "LiteSpeed", "cat": "Web server", "headers": {"server": r"LiteSpeed"}},
    {"name": "Caddy", "cat": "Web server", "headers": {"server": r"Caddy"}},
    {"name": "OpenResty", "cat": "Web server", "headers": {"server": r"openresty(?:/" + V + ")?"}},
    {"name": "Apache Tomcat", "cat": "Web server", "headers": {"server": r"Apache-Coyote|Tomcat(?:/" + V + ")?"},
     "implies": ["Java"]},
    {"name": "Gunicorn", "cat": "Web server", "headers": {"server": r"gunicorn(?:/" + V + ")?"}, "implies": ["Python"]},
    {"name": "Kestrel", "cat": "Web server", "headers": {"server": r"Kestrel"}, "implies": ["ASP.NET"]},
    {"name": "Envoy", "cat": "Web server", "headers": {"server": r"envoy", "x-envoy-upstream-service-time": r""}},
    # --- Languages / frameworks ---
    {"name": "PHP", "cat": "Programming language", "headers": {"x-powered-by": r"PHP(?:/" + V + ")?",
                                                              "server": r"PHP/" + V},
     "cookies": [r"^PHPSESSID$"]},
    {"name": "ASP.NET", "cat": "Web framework", "headers": {"x-aspnet-version": V, "x-powered-by": r"ASP\.NET",
                                                           "x-aspnetmvc-version": V},
     "cookies": [r"^ASP\.NET_SessionId$", r"^\.AspNetCore\."], "html": [r"name=\"__VIEWSTATE\""]},
    {"name": "Java", "cat": "Programming language", "cookies": [r"^JSESSIONID$"]},
    {"name": "Python", "cat": "Programming language", "headers": {"server": r"Python/" + V}},
    {"name": "Express", "cat": "Web framework", "headers": {"x-powered-by": r"^Express"}, "implies": ["Node.js"]},
    {"name": "Node.js", "cat": "Programming language", "headers": {"x-powered-by": r"Node\.?js"}},
    {"name": "Next.js", "cat": "Web framework", "headers": {"x-powered-by": r"Next\.js ?" + V + "?"},
     "html": [r"id=\"__next\"", r"/_next/static/"], "implies": ["React", "Node.js"]},
    {"name": "Nuxt.js", "cat": "Web framework", "html": [r"id=\"__nuxt\"", r"/_nuxt/", r"window\.__NUXT__"],
     "implies": ["Vue.js"]},
    {"name": "Django", "cat": "Web framework", "cookies": [r"^csrftoken$", r"^django_language$"],
     "html": [r"name=\"csrfmiddlewaretoken\""], "implies": ["Python"]},
    {"name": "Flask", "cat": "Web framework", "headers": {"server": r"Werkzeug(?:/" + V + ")?"}, "implies": ["Python"]},
    {"name": "Ruby on Rails", "cat": "Web framework", "cookies": [r"^_[a-z0-9_]+_session$"],
     "meta": {"csrf-param": r"authenticity_token"}, "headers": {"x-runtime": r"^\d"}, "implies": ["Ruby"]},
    {"name": "Laravel", "cat": "Web framework", "cookies": [r"^laravel_session$", r"^XSRF-TOKEN$"], "implies": ["PHP"]},
    {"name": "Symfony", "cat": "Web framework", "headers": {"x-debug-token": r""}, "implies": ["PHP"]},
    {"name": "Spring", "cat": "Web framework", "headers": {"x-application-context": r""}, "implies": ["Java"]},
    {"name": "CodeIgniter", "cat": "Web framework", "cookies": [r"^ci_session$"], "implies": ["PHP"]},
    # --- JavaScript libraries / frameworks ---
    {"name": "jQuery", "cat": "JavaScript library",
     "scripts": [r"jquery[.-]" + r"(\d+\.\d+(?:\.\d+)?)(?:\.min|\.slim)?\.js", r"/jquery/(\d+\.\d+(?:\.\d+)?)/",
                 r"jquery(?:\.min)?\.js\?ver=(\d+\.\d+(?:\.\d+)?)", r"jquery(?:\.min)?\.js"]},
    {"name": "jQuery UI", "cat": "JavaScript library", "scripts": [r"jquery[.-]ui[.-]?(\d+\.\d+(?:\.\d+)?)?"]},
    {"name": "AngularJS", "cat": "JavaScript framework",
     "scripts": [r"angular(?:\.min)?\.js\?v=(\d+\.\d+(?:\.\d+)?)", r"/angular\.?js/(\d+\.\d+(?:\.\d+)?)/",
                 r"angular[.-](\d+\.\d+\.\d+)(?:\.min)?\.js", r"angular(?:\.min)?\.js"],
     "html": [r"\sng-app[=\s>]"]},
    {"name": "Angular", "cat": "JavaScript framework", "html": [r"\sng-version=\"(\d+(?:\.\d+){0,2})\""]},
    {"name": "React", "cat": "JavaScript framework",
     "scripts": [r"react(?:\.production)?(?:\.min)?\.js", r"/react/(\d+\.\d+(?:\.\d+)?)/", r"react-dom"],
     "html": [r"data-reactroot", r"data-reactid"]},
    {"name": "Vue.js", "cat": "JavaScript framework",
     "scripts": [r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js", r"/vue@?(\d+\.\d+(?:\.\d+)?)/"],
     "html": [r"\sdata-v-[0-9a-f]{8}", r"id=\"app\" data-v-app"]},
    {"name": "Svelte", "cat": "JavaScript framework", "html": [r"class=\"[^\"]{0,200}svelte-[a-z0-9]{5,8}"]},
    {"name": "Bootstrap", "cat": "UI framework",
     "scripts": [r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)?(?:\.bundle)?(?:\.min)?\.js", r"/bootstrap/(\d+\.\d+(?:\.\d+)?)/"],
     "html": [r"bootstrap(?:\.min)?\.css"]},
    {"name": "Tailwind CSS", "cat": "UI framework", "html": [r"tailwind(?:\.min)?\.css", r"cdn\.tailwindcss\.com"]},
    {"name": "Font Awesome", "cat": "Font script", "html": [r"font-?awesome(?:[./-](\d+\.\d+(?:\.\d+)?))?", r"kit\.fontawesome\.com"]},
    {"name": "Lodash", "cat": "JavaScript library", "scripts": [r"lodash(?:\.min)?\.js", r"/lodash\.js/(\d+\.\d+\.\d+)/"]},
    {"name": "Moment.js", "cat": "JavaScript library", "scripts": [r"moment(?:\.min)?\.js", r"/moment\.js/(\d+\.\d+\.\d+)/"]},
    {"name": "core-js", "cat": "JavaScript library", "html": [r"core-js"]},
    {"name": "Modernizr", "cat": "JavaScript library", "scripts": [r"modernizr[.-]?(\d+\.\d+(?:\.\d+)?)?"]},
    {"name": "Alpine.js", "cat": "JavaScript framework", "scripts": [r"alpine(?:js)?(?:\.min)?\.js", r"alpinejs@(\d+\.\d+\.\d+)"]},
    {"name": "htmx", "cat": "JavaScript library", "scripts": [r"htmx(?:\.org)?@?(\d+\.\d+\.\d+)?"]},
    # --- Analytics / marketing ---
    {"name": "Google Analytics", "cat": "Analytics",
     "html": [r"google-analytics\.com/(?:ga|analytics)\.js", r"googletagmanager\.com/gtag/js", r"\bga\('create'"]},
    {"name": "Google Tag Manager", "cat": "Tag manager", "html": [r"googletagmanager\.com/gtm\.js", r"GTM-[A-Z0-9]{4,8}"]},
    {"name": "Facebook Pixel", "cat": "Analytics", "html": [r"connect\.facebook\.net/[a-zA-Z_]+/fbevents\.js"]},
    {"name": "Hotjar", "cat": "Analytics", "html": [r"static\.hotjar\.com", r"hotjar\.com/c/hotjar-"]},
    {"name": "Matomo", "cat": "Analytics", "html": [r"matomo\.js", r"piwik\.js", r"_paq\.push"]},
    {"name": "Plausible", "cat": "Analytics", "html": [r"plausible\.io/js/"]},
    {"name": "Segment", "cat": "Analytics", "html": [r"cdn\.segment\.com/analytics\.js"]},
    {"name": "HubSpot", "cat": "Marketing automation", "html": [r"js\.hs-scripts\.com", r"js\.hsforms\.net"]},
    {"name": "Google reCAPTCHA", "cat": "Security", "html": [r"google\.com/recaptcha/", r"recaptcha/api\.js"]},
    {"name": "hCaptcha", "cat": "Security", "html": [r"hcaptcha\.com/1/api\.js"]},
    {"name": "Cloudflare Turnstile", "cat": "Security", "html": [r"challenges\.cloudflare\.com/turnstile"]},
    {"name": "Stripe", "cat": "Payment processor", "html": [r"js\.stripe\.com"]},
    {"name": "PayPal", "cat": "Payment processor", "html": [r"paypal\.com/sdk/js", r"paypalobjects\.com"]},
    {"name": "Intercom", "cat": "Live chat", "html": [r"widget\.intercom\.io", r"js\.intercomcdn\.com"]},
    {"name": "Zendesk", "cat": "Live chat", "html": [r"static\.zdassets\.com"]},
    {"name": "Sentry", "cat": "Monitoring", "html": [r"browser\.sentry-cdn\.com", r"js\.sentry-cdn\.com"]},
    {"name": "New Relic", "cat": "Monitoring", "html": [r"js-agent\.newrelic\.com", r"NREUM"]},
    {"name": "Google Fonts", "cat": "Font script", "html": [r"fonts\.googleapis\.com"]},
    # --- CDN / hosting / PaaS ---
    {"name": "Cloudflare", "cat": "CDN", "headers": {"cf-ray": r"", "server": r"^cloudflare"}, "cookies": [r"^__cf_bm$", r"^__cfduid$"]},
    {"name": "Fastly", "cat": "CDN", "headers": {"x-fastly-request-id": r"", "x-served-by": r"cache-[a-z]{3}"}},
    {"name": "Amazon CloudFront", "cat": "CDN", "headers": {"x-amz-cf-id": r"", "via": r"CloudFront"}},
    {"name": "Akamai", "cat": "CDN", "headers": {"x-akamai-transformed": r"", "server": r"AkamaiGHost"}},
    {"name": "jsDelivr", "cat": "CDN", "html": [r"cdn\.jsdelivr\.net"]},
    {"name": "cdnjs", "cat": "CDN", "html": [r"cdnjs\.cloudflare\.com"]},
    {"name": "unpkg", "cat": "CDN", "html": [r"unpkg\.com/"]},
    {"name": "Vercel", "cat": "PaaS", "headers": {"x-vercel-id": r"", "server": r"^Vercel"}},
    {"name": "Netlify", "cat": "PaaS", "headers": {"x-nf-request-id": r"", "server": r"^Netlify"}},
    {"name": "GitHub Pages", "cat": "PaaS", "headers": {"server": r"^GitHub\.com", "x-github-request-id": r""}},
    {"name": "Heroku", "cat": "PaaS", "headers": {"via": r"vegur"}},
    {"name": "Amazon S3", "cat": "Hosting", "headers": {"server": r"AmazonS3", "x-amz-request-id": r""}},
    {"name": "Google Cloud", "cat": "Hosting", "headers": {"server": r"^(?:gws|Google Frontend|GSE)", "x-goog-generation": r""}},
    {"name": "Microsoft Azure", "cat": "Hosting", "headers": {"x-ms-request-id": r"", "x-azure-ref": r""}},
    {"name": "Varnish", "cat": "Cache", "headers": {"x-varnish": r"", "via": r"varnish"}},
    # --- Security / WAF ---
    {"name": "Sucuri", "cat": "WAF", "headers": {"x-sucuri-id": r"", "server": r"Sucuri"}},
    {"name": "Imperva Incapsula", "cat": "WAF", "headers": {"x-iinfo": r"", "x-cdn": r"Incapsula"},
     "cookies": [r"^incap_ses_", r"^visid_incap_"]},
    {"name": "F5 BIG-IP", "cat": "Load balancer", "cookies": [r"^BIGipServer"], "headers": {"server": r"BigIP"}},
    # --- Databases / OS (implied) ---
    {"name": "MySQL", "cat": "Database"},
    {"name": "Ruby", "cat": "Programming language"},
    {"name": "Windows Server", "cat": "Operating system"},
    {"name": "CentOS", "cat": "Operating system", "headers": {"server": r"\(CentOS\)"}},
    {"name": "Ubuntu", "cat": "Operating system", "headers": {"server": r"\(Ubuntu\)"}},
    {"name": "Debian", "cat": "Operating system", "headers": {"server": r"\(Debian\)"}},
    {"name": "OpenSSL", "cat": "Library", "headers": {"server": r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)"}},
]

_COMPILED: list[dict] | None = None


def _compile() -> list[dict]:
    global _COMPILED
    if _COMPILED is None:
        out = []
        for s in SIGNATURES:
            c = dict(s)
            c["headers"] = {k: re.compile(v, re.I) for k, v in s.get("headers", {}).items()}
            c["meta"] = {k: re.compile(v, re.I) for k, v in s.get("meta", {}).items()}
            for key in ("cookies", "html", "scripts"):
                c[key] = [re.compile(p, re.I) for p in s.get(key, [])]
            out.append(c)
        _COMPILED = out
    return _COMPILED


def _ver(m: re.Match) -> str | None:
    for g in m.groups():
        if g:
            return g
    return None


def cookie_names(set_cookies: list[str]) -> list[str]:
    return [c.split("=", 1)[0].strip() for c in set_cookies[:100] if "=" in c]


def detect_technologies(headers: dict[str, str], cookies: list[str], meta: dict[str, str],
                        script_srcs: list[str], html: str) -> list[dict]:
    """Match signatures. headers: lower-case name -> value; cookies: cookie names. Returns sorted list."""
    html = (html or "")[:MAX_HTML_SCAN]
    found: dict[str, dict] = {}

    def hit(sig, version, evidence):
        e = found.setdefault(sig["name"], {"name": sig["name"], "category": sig["cat"], "version": None,
                                           "evidence": []})
        if version and not e["version"]:
            e["version"] = version
        if len(e["evidence"]) < 3 and evidence not in e["evidence"]:
            e["evidence"].append(evidence[:200])

    for sig in _compile():
        for h, rx in sig["headers"].items():
            if h in headers:
                m = rx.search(headers[h][:2000])
                if m:
                    hit(sig, _ver(m), f"header {h}: {headers[h][:120]}")
        for rx in sig["cookies"]:
            for c in cookies:
                if rx.search(c):
                    hit(sig, None, f"cookie {c}")
                    break
        for name, rx in sig["meta"].items():
            if name in meta:
                m = rx.search(meta[name][:500])
                if m:
                    hit(sig, _ver(m), f"meta {name}: {meta[name][:120]}")
        for rx in sig["scripts"]:
            for src in script_srcs[:300]:
                m = rx.search(src[:1000])
                if m:
                    hit(sig, _ver(m), f"script {src[:150]}")
                    break
        for rx in sig["html"]:
            m = rx.search(html)
            if m:
                hit(sig, _ver(m), f"html …{m.group(0)[:80]}…")
    # implied technologies
    by_name = {s["name"]: s for s in SIGNATURES}
    for _ in range(3):
        for e in list(found.values()):
            for imp in by_name.get(e["name"], {}).get("implies", []):
                if imp not in found and imp in by_name:
                    found[imp] = {"name": imp, "category": by_name[imp]["cat"], "version": None,
                                  "evidence": [f"implied by {e['name']}"]}
    for e in found.values():
        e["label"] = f"{e['name']} {e['version']}" if e["version"] else e["name"]
    return sorted(found.values(), key=lambda e: (e["category"], e["name"]))


_VERSION_IN_HEADER = re.compile(r"[A-Za-z][\w.+-]{0,40}/\d+(?:\.\d+){0,3}|\b\d+\.\d+(?:\.\d+){0,2}\b")
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                      "x-runtime-version")


def version_disclosures(headers: dict[str, str]) -> list[tuple[str, str]]:
    out = []
    for h in DISCLOSURE_HEADERS:
        v = headers.get(h, "")
        if v and _VERSION_IN_HEADER.search(v[:300]):
            out.append((h, v[:300]))
    return out


@register
class TechStack(BaseModule):
    name = "tech_stack"
    label = "Technology Stack"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "CMS, frameworks, JS libraries, analytics, CDN, servers and languages with versions."
    order = 55

    def run(self):
        r = self.ctx.main_page()
        page = main_page_html(self.ctx)
        headers = {k.lower(): v for k, v in r.headers.items()}
        techs = detect_technologies(headers, cookie_names(r.cookies_raw), page["meta"],
                                    [s["src"] for s in page["scripts"]], r.text)
        for h, v in version_disclosures(headers):
            nice = {"server": "Server", "x-powered-by": "X-Powered-By"}.get(h, h)
            self.add(f"{nice} version disclosed" if h == "server" else f"Version disclosed in {nice} header",
                     Severity.LOW,
                     "The response reveals exact software versions, helping attackers pick known exploits "
                     "for that version.",
                     evidence=f"{nice}: {v}",
                     recommendation="Remove or genericise the header (e.g. Apache `ServerTokens Prod`, "
                                    "nginx `server_tokens off`, PHP `expose_php = Off`).",
                     references=["https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/01-Information_Gathering/"
                                 "02-Fingerprint_Web_Server", "https://cwe.mitre.org/data/definitions/200.html"])
        by_cat: dict[str, list[str]] = {}
        for t in techs:
            by_cat.setdefault(t["category"], []).append(t["label"])
        return {"count": len(techs), "by_category": by_cat, "technologies": techs}

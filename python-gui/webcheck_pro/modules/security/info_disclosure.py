"""Information disclosure: version banners, verbose errors, revealing comments, secrets in page/JS,
exposed JavaScript source maps, debug headers and private IP addresses.

Rule ideas follow the OWASP ZAP passive scan rules (Apache-2.0; "Application Error Disclosure" 90022,
"Information Disclosure - Suspicious Comments" 10027, "Private IP Disclosure" 2, "X-Debug-Token
Information Leak" 10056, "Source Code Disclosure"), https://github.com/zaproxy/zap-extensions .
Several secret formats come from gitleaks (MIT licence, (c) 2019 Zachary Rice,
https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml), rewritten with bounded
quantifiers so they stay linear on hostile input.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import (
    fetch_script,
    main_page_parsed,
    mask_secret,
    rand_token,
    resolve,
    safe_request,
    same_origin,
    same_origin_scripts,
)

VERSION_RE = re.compile(r"\d{1,12}\.\d")   # bounded: \d+\.\d+ is quadratic on long digit runs
BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                  "x-drupal-cache", "x-runtime", "x-version", "x-owa-version", "liferay-portal")

# (name, regex, strong). A *strong* signature is specific to a framework's debug/error page and is
# reported wherever it appears. Weak ones (a stack-trace line, an ORA- code) also occur in articles and
# documentation, so on a normal 2xx page they are only reported for the error-provoking probes.
ERROR_PATTERNS = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)"), False),
    ("Java stack trace", re.compile(r"Exception in thread \"|\n[ \t]*at (java|javax|org\.springframework|"
                                    r"org\.apache|com\.sun)\.[\w$.]+\("), False),
    (".NET stack trace", re.compile(r"(Server Error in '[^'\n]{0,200}' Application|System\.[A-Za-z.]{1,200}Exception:|"
                                    r"\[[A-Za-z.]{1,200}Exception\]:|Stack Trace:\s*</b>)"), True),
    ("PHP error", re.compile(r"(<b>(Warning|Fatal error|Parse error|Notice|Deprecated)</b>:.{0,300} on line <b>\d+</b>|"
                             r"(Warning|Fatal error|Parse error): .{0,300} in /[\w/.-]+\.php on line \d+)"), True),
    ("Oracle DB error", re.compile(r"\bORA-\d{5}\b"), False),
    ("SQL error", re.compile(r"(You have an error in your SQL syntax|SQLSTATE\[|Microsoft OLE DB Provider|"
                             r"Unclosed quotation mark after the character string|PG::SyntaxError|"
                             r"SQLite3::|psycopg2\.errors\.|\[Microsoft\]\[ODBC|pg_query\(\): Query failed|"
                             r"supplied argument is not a valid MySQL|Warning</b>: mysqli?_)"), True),
    ("Generic stack trace", re.compile(r"(?i)<h\d>\s*stack trace\s*</h\d>|\bstack trace:\s*\n"), False),
    ("Ruby/Rails error", re.compile(r"(ActionController::RoutingError|ActiveRecord::\w{1,100}Error|\.rb:\d+:in `|"
                                    r"Action Controller: Exception caught)"), True),
    ("Node.js stack trace", re.compile(r"\n[ \t]*at [\w.<>]{1,300} \((/[\w./-]+|node:internal/[\w/]+)\.js:\d+:\d+\)"),
     False),
    ("Django debug page", re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>"), True),
    ("Laravel/Symfony debug", re.compile(r"(Whoops! There was an error|Symfony\\Component\\[\w\\]{1,200}Exception|"
                                         r"<title>[^<]{0,100}Ignition[^<]{0,40}</title>)"), True),
    ("Werkzeug debugger", re.compile(r"(<title>[^<]{0,200}// Werkzeug Debugger</title>|__debugger__=yes)"), True),
    ("Spring Whitelabel error page", re.compile(r"Whitelabel Error Page</h1>.{0,400}There was an unexpected error",
                                                re.S), True),
    ("Go panic", re.compile(r"\bgoroutine \d{1,9} \[running\]:"), False),
    ("ASP/VBScript error", re.compile(r"Microsoft VBScript runtime error|ADODB\.(Recordset|Connection) error"), True),
    ("ColdFusion error",
     re.compile(r"(The error occurred in <b>[^<]{1,300}</b>|coldfusion\.runtime\.\w{1,100}Exception)"), True),
]

COMMENT_RE = re.compile(r"\b(password|passwd|pwd|secret|api[_-]?key|token|todo|fixme|debug|hack|credentials?)\b",
                        re.I)
# the subset that points at credentials (LOW); developer notes only (TODO/FIXME/debug) are INFO, as in ZAP 10027
COMMENT_SECRET_RE = re.compile(r"\b(password|passwd|pwd|secret|api[_-]?key|credentials?)\b", re.I)

# RFC 1918 IPv4 in text (ZAP "Private IP Disclosure"). Octets are validated afterwards; the look-arounds
# reject version strings such as 1.10.0.12.5 and dotted numbers inside longer tokens.
PRIVATE_IP_RE = re.compile(r"(?<![\w.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
                           r"192\.168\.\d{1,3}\.\d{1,3})(?![\w.]?\d)")
SOURCEMAP_RE = re.compile(r"[#@][ \t]sourceMappingURL=([^\s'\"*]{1,500})")

SECRET_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.HIGH),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"), Severity.MEDIUM),
    ("Slack token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,80})"), Severity.HIGH),
    ("GitHub token", re.compile(r"\b(ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{60,90}|gh[ousr]_[0-9A-Za-z]{36})\b"),
     Severity.HIGH),
    ("Stripe live secret key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,99})\b"), Severity.HIGH),
    ("Private key block", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"),
     Severity.HIGH),
    ("JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),
     Severity.MEDIUM),
    # formats below: gitleaks (MIT), bounded
    ("Slack webhook URL", re.compile(r"(https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56})"),
     Severity.MEDIUM),
    ("SendGrid API key", re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"), Severity.HIGH),
    ("GitLab personal access token", re.compile(r"\b(glpat-[\w-]{20})(?![\w-])"), Severity.HIGH),
    ("npm access token", re.compile(r"\b(npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])"), Severity.HIGH),
    ("PyPI upload token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[\w-]{50,1000})"), Severity.HIGH),
    ("Shopify access token", re.compile(r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"), Severity.HIGH),
    ("Anthropic API key", re.compile(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,100}AA)(?![A-Za-z0-9_-])"),
     Severity.HIGH),
    ("OpenAI API key", re.compile(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}T3BlbkFJ[A-Za-z0-9_-]{20,200}|"
                                  r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})(?![A-Za-z0-9_-])"), Severity.HIGH),
]


def find_secrets(text: str, limit: int = 20) -> list[dict]:
    """Find secret-looking tokens. Returns [{type, masked, severity}] (deduped, values masked)."""
    out, seen = [], set()
    for name, rx, sev in SECRET_PATTERNS:
        for m in rx.finditer(text[:3_000_000]):
            val = m.group(1)
            if val in seen:
                continue
            seen.add(val)
            masked = val if name == "Private key block" else mask_secret(val, 6 if name != "JSON Web Token" else 10)
            start = max(0, m.start() - 40)
            ctx_snip = text[start:m.start()].replace("\n", " ")[-40:]
            for _n, rx2, _s in SECRET_PATTERNS:   # never leak a neighbouring secret through the context
                ctx_snip = rx2.sub(lambda mm: mask_secret(mm.group(1), 6), ctx_snip)
            out.append({"type": name, "masked": masked, "severity": sev, "context": ctx_snip + masked})
            if len(out) >= limit:
                return out
    return out


def find_errors(text: str, strong_only: bool = False) -> list[tuple[str, str]]:
    out = []
    for name, rx, strong in ERROR_PATTERNS:
        if strong_only and not strong:
            continue
        m = rx.search(text[:500_000])
        if m:
            s = max(0, m.start() - 60)
            out.append((name, text[s:m.end() + 140].strip()))
    return out


def find_private_ips(text: str, limit: int = 10) -> list[str]:
    out: list[str] = []
    for m in PRIVATE_IP_RE.finditer(text[:2_000_000]):
        ip = m.group(1)
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if ip not in out:
            out.append(ip)
            if len(out) >= limit:
                break
    return out


def sourcemap_ref(script_url: str, text: str, headers) -> str | None:
    """URL of the source map a script declares (SourceMap / X-SourceMap header or the last
    //# sourceMappingURL= comment). data: URIs (inline maps) are not fetched."""
    ref = (headers.get("sourcemap") or headers.get("x-sourcemap") or "").strip() if headers is not None else ""
    if not ref:
        tail = text[-4000:]
        ms = list(SOURCEMAP_RE.finditer(tail))
        ref = ms[-1].group(1) if ms else ""
    if not ref or ref.startswith("data:"):
        return None
    u = resolve(script_url, ref)
    return u if u.startswith(("http://", "https://")) else None


def check_sourcemap(text: str) -> dict | None:
    """Validate a source map v3 body; returns {sources, has_content} or None."""
    from .sensitive_files import sig_sourcemap
    sev = sig_sourcemap(b"", text)
    if not sev:
        return None
    m = re.search(r'"sources"\s*:\s*\[([^\]]{0,20000})', text[:500_000])
    sources = re.findall(r'"([^"\\]{1,300})"', m.group(1)) if m else []
    return {"sources": sources[:20], "source_count": len(sources), "has_content": sev == Severity.MEDIUM}


def banner_versions(headers) -> dict[str, str]:
    out = {}
    for h in BANNER_HEADERS:
        v = headers.get(h)
        if v and (VERSION_RE.search(v) or h in ("x-aspnet-version", "x-aspnetmvc-version")):
            out[h] = v[:200]
    return out


@register
class InfoDisclosure(BaseModule):
    name = "info_disclosure"
    label = "Information Disclosure"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Version banners, verbose error pages/stack traces, revealing HTML comments and hard-coded "
                   "secrets in the page and same-origin JavaScript.")
    order = 70

    def run(self):
        ctx = self.ctx
        r, page = main_page_parsed(ctx)
        data: dict = {}

        # 1. version banners --------------------------------------------------------------
        banners = banner_versions(r.headers)
        data["banners"] = banners
        # Server / X-Powered-By versions are reported by recon.tech_stack; avoid duplicate findings.
        reportable = {k: v for k, v in banners.items() if k not in ("server", "x-powered-by")}
        if reportable:
            self.add("Server/framework version disclosed in headers", Severity.LOW,
                     "Exact software versions help attackers pick matching exploits.",
                     evidence="\n".join(f"{k}: {v}" for k, v in reportable.items()),
                     recommendation="Remove version details (Apache: ServerTokens Prod/ServerSignature Off; PHP: "
                                    "expose_php=Off; nginx: server_tokens off; remove X-Powered-By/X-AspNet-Version).",
                     references=["https://cwe.mitre.org/data/definitions/200.html",
                                 "https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/01-Information_Gathering/"
                                 "02-Fingerprint_Web_Server"])
        gens = [g for g in page.meta("generator") if VERSION_RE.search(g)]
        data["generator"] = page.meta("generator")
        if gens:
            self.add("Software version disclosed in meta generator", Severity.LOW,
                     "The page advertises the CMS/generator and its version.",
                     evidence=f'<meta name="generator" content="{gens[0][:200]}">',
                     recommendation="Remove the generator meta tag (e.g. remove_action('wp_head','wp_generator')).",
                     references=["https://cwe.mitre.org/data/definitions/200.html"])

        # 2. verbose errors ------------------------------------------------------------------
        probes = [("main page", r.url, r)]
        rnd = ctx.url(f"/wcp-{rand_token(10)}-notfound")
        probes.append(("random path", rnd, safe_request(ctx, "GET", rnd, follow_redirects=False, max_body=200_000)))
        marker = rand_token(6)
        q = urllib.parse.quote(f"<script>wcp{marker}</script>'\"", safe="")
        err_url = ctx.url(f"/wcp-{rand_token(8)}.php") + f"?wcp_debug={q}&id=%27"
        probes.append(("malformed parameter", err_url,
                       safe_request(ctx, "GET", err_url, follow_redirects=False, max_body=200_000)))
        errors = []
        for label, url, resp in probes:
            if resp is None:
                continue
            # the main page is ordinary content: only framework-specific debug pages count there
            strong_only = label == "main page" and resp.status < 400
            for kind, snip in find_errors(resp.text, strong_only=strong_only):
                errors.append({"probe": label, "url": url, "status": resp.status, "type": kind, "snippet": snip[:300]})
            if label == "random path" and resp.status >= 400:
                sig = re.search(r"(Apache|nginx|Microsoft-IIS|LiteSpeed|Jetty|Tomcat|lighttpd|openresty)"
                                r"[/ ]v?(\d+\.\d+[\w.]*)[^<]{0,80}", resp.text[:20000])
                if sig:
                    data["error_page_signature"] = sig.group(0)[:200]
        data["verbose_errors"] = errors
        seen_types = set()
        for e in errors:
            if e["type"] in seen_types:
                continue
            seen_types.add(e["type"])
            self.add(f"Verbose error / stack trace disclosed ({e['type']})", Severity.MEDIUM,
                     f"The {e['probe']} response contains internal error details (file paths, code, queries), "
                     "which aid further attacks.",
                     evidence=f"GET {e['url']} -> {e['status']}\n{e['snippet']}",
                     recommendation="Disable debug mode and show generic error pages; log details server-side.",
                     references=["https://cwe.mitre.org/data/definitions/209.html",
                                 "https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/"
                                 "01-Testing_For_Improper_Error_Handling"])
        if data.get("error_page_signature") and not banners:
            self.add("Server version disclosed on error pages", Severity.LOW,
                     "The default error page reveals the server software and version.",
                     evidence=data["error_page_signature"],
                     recommendation="Use custom error pages and disable server signatures.",
                     references=["https://cwe.mitre.org/data/definitions/200.html"])

        # 3. HTML comments ---------------------------------------------------------------------
        sus = [c.strip() for c in page.comments if COMMENT_RE.search(c) and not c.strip().startswith(("[if", "<![endif"))]
        data["suspicious_comments"] = [c[:200] for c in sus[:20]]
        if sus:
            secretish = any(COMMENT_SECRET_RE.search(c) for c in sus)
            self.add("Revealing HTML comments", Severity.LOW if secretish else Severity.INFO,
                     ("HTML comments mention passwords, keys or credentials and are visible to everyone."
                      if secretish else "HTML comments contain developer notes (TODO/FIXME/debug) that are "
                                        "visible to everyone; review them for sensitive details."),
                     evidence="\n".join(f"<!-- {c[:150]} -->" for c in sus[:5]),
                     recommendation="Strip developer comments from production HTML (build-time minification).",
                     references=["https://cwe.mitre.org/data/definitions/615.html"])

        # 4. secrets in page + same-origin JS ---------------------------------------------------
        sources = [(r.url, r.text)]
        scripts = same_origin_scripts(ctx, page, r.url, limit=10)
        for u in scripts:
            resp = fetch_script(ctx, u)
            if resp is not None and resp.status == 200:
                sources.append((u, resp.text))
        found = []
        for url, text in sources:
            for s in find_secrets(text):
                found.append({**s, "url": url})
        data["scripts_scanned"] = scripts
        data["secrets"] = [{k: (v.name if k == "severity" else v) for k, v in s.items()} for s in found]
        by_type: dict[str, list] = {}
        for s in found:
            by_type.setdefault(s["type"], []).append(s)
        for typ, items in by_type.items():
            sev = items[0]["severity"]
            extra = (" Browser Google API keys are often meant to be public, but must be restricted by HTTP "
                     "referrer and API." if typ == "Google API key" else
                     " Tokens in pages may be short-lived or test tokens; verify." if typ == "JSON Web Token" else "")
            self.add(f"Hard-coded secret in client-side code: {typ}", sev,
                     f"A value matching the format of a {typ} is embedded in content delivered to every visitor."
                     + extra,
                     evidence="\n".join(f"{s['url']}: …{s['context']}" for s in items[:5]),
                     recommendation="Remove the secret from client code, revoke/rotate it, and proxy privileged "
                                    "API calls through the backend.",
                     references=["https://cwe.mitre.org/data/definitions/798.html",
                                 "https://cwe.mitre.org/data/definitions/312.html"])

        # 5. debug headers (Symfony profiler token, ZAP 10056) ----------------------------------
        dbg = {h: r.headers.get(h)[:200] for h in ("x-debug-token", "x-debug-token-link") if r.headers.get(h)}
        data["debug_headers"] = dbg
        if dbg:
            self.add("Debug profiler enabled (X-Debug-Token header)", Severity.MEDIUM,
                     "The response carries a Symfony profiler token: the application runs in debug mode and the "
                     "profiler (requests, configuration, sometimes credentials) is probably reachable.",
                     evidence="\n".join(f"{k}: {v}" for k, v in dbg.items()),
                     recommendation="Disable the debug mode / web profiler in production (APP_ENV=prod, APP_DEBUG=0).",
                     references=["https://cwe.mitre.org/data/definitions/489.html",
                                 "https://www.zaproxy.org/docs/alerts/10056/"])

        # 6. private IP addresses (ZAP rule 2) — pointless when the target itself is internal ---------
        if not ctx.target.is_private:
            hdr_text = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
            ips = find_private_ips(hdr_text + "\n" + r.text)
            data["private_ips"] = ips
            if ips:
                self.add("Private IP address disclosed", Severity.LOW,
                         "The response reveals internal (RFC 1918) addresses, which map the internal network for "
                         "an attacker.",
                         evidence=", ".join(ips),
                         recommendation="Remove internal addresses from headers, markup and comments (proxies often "
                                        "add them, e.g. X-Backend-Server, Via).",
                         references=["https://www.zaproxy.org/docs/alerts/2/",
                                     "https://cwe.mitre.org/data/definitions/200.html"])

        # 7. JavaScript source maps --------------------------------------------------------------
        maps = []
        for u in scripts[:5]:
            resp = fetch_script(ctx, u)
            if resp is None or resp.status != 200:
                continue
            ref = sourcemap_ref(u, resp.text, resp.headers)
            declared = ref is not None
            if ref is None:
                ref = u.split("?", 1)[0] + ".map"     # common build default even without the comment
            if not same_origin(ref, r.url):
                continue
            mresp = safe_request(ctx, "GET", ref, follow_redirects=False, max_body=2_000_000)
            if mresp is None or mresp.status != 200:
                continue
            info = check_sourcemap(mresp.text)
            if info:
                maps.append({"script": u, "map": ref, "declared": declared, **info})
        data["source_maps"] = maps
        if maps:
            full = any(m["has_content"] for m in maps)
            self.add("JavaScript source maps exposed", Severity.MEDIUM if full else Severity.LOW,
                     "Source maps reconstruct the original, unminified client-side source"
                     + (" — these embed the complete source text (sourcesContent)," if full else ",")
                     + " including file layout, comments and sometimes internal endpoints or secrets.",
                     evidence="\n".join(f"{m['map']} ({m['source_count']} sources, e.g. "
                                        f"{', '.join(m['sources'][:3])})" for m in maps[:5]),
                     recommendation="Do not deploy .map files to production, or restrict them to internal users.",
                     references=["https://cwe.mitre.org/data/definitions/540.html",
                                 "https://developer.mozilla.org/en-US/docs/Glossary/Source_map"])
        return data

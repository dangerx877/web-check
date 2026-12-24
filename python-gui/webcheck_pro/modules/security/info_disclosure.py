"""Information disclosure: version banners, verbose errors, revealing comments, secrets in page/JS."""

from __future__ import annotations

import re
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import fetch_script, main_page_parsed, mask_secret, rand_token, safe_request, same_origin_scripts

VERSION_RE = re.compile(r"\d{1,12}\.\d")   # bounded: \d+\.\d+ is quadratic on long digit runs
BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator",
                  "x-drupal-cache", "x-runtime", "x-version", "x-owa-version", "liferay-portal")

ERROR_PATTERNS = [
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    ("Java stack trace", re.compile(r"Exception in thread \"|\n[ \t]*at (java|javax|org\.springframework|"
                                    r"org\.apache|com\.sun)\.[\w$.]+\(")),
    (".NET stack trace", re.compile(r"(Server Error in '/' Application|System\.[A-Za-z.]{1,200}Exception:|"
                                    r"\[[A-Za-z.]{1,200}Exception\]:|Stack Trace:\s*</b>)")),
    ("PHP error", re.compile(r"(<b>(Warning|Fatal error|Parse error|Notice)</b>:.{0,300} on line <b>\d+</b>|"
                             r"(Warning|Fatal error|Parse error): .{0,300} in /[\w/.-]+\.php on line \d+)")),
    ("Oracle DB error", re.compile(r"\bORA-\d{5}\b")),
    ("SQL error", re.compile(r"(You have an error in your SQL syntax|SQLSTATE\[|Microsoft OLE DB Provider|"
                             r"Unclosed quotation mark after the character string|PG::SyntaxError|"
                             r"SQLite3::|psycopg2\.errors\.)")),
    ("Generic stack trace", re.compile(r"(?i)<h\d>\s*stack trace\s*</h\d>|\bstack trace:\s*\n")),
    ("Ruby/Rails error", re.compile(r"(ActionController::RoutingError|ActiveRecord::\w{1,100}Error|\.rb:\d+:in `)")),
    ("Node.js stack trace", re.compile(r"\n[ \t]*at [\w.<>]{1,300} \((/[\w./-]+|node:internal/[\w/]+)\.js:\d+:\d+\)")),
    ("Django debug page", re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>")),
    ("Laravel/Symfony debug", re.compile(r"(Whoops! There was an error|Symfony\\Component\\[\w\\]{1,200}Exception)")),
]

COMMENT_RE = re.compile(r"\b(password|passwd|pwd|secret|api[_-]?key|token|todo|fixme|debug|hack|credentials?)\b",
                        re.I)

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


def find_errors(text: str) -> list[tuple[str, str]]:
    out = []
    for name, rx in ERROR_PATTERNS:
        m = rx.search(text[:500_000])
        if m:
            s = max(0, m.start() - 60)
            out.append((name, text[s:m.end() + 140].strip()))
    return out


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
            for kind, snip in find_errors(resp.text):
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
            self.add("Revealing HTML comments", Severity.LOW,
                     "HTML comments mention passwords, keys, TODOs or debug notes and are visible to everyone.",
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
        return data

"""HTTP security headers graded like the Mozilla HTTP Observatory (see docs/RESEARCH.md)."""

from __future__ import annotations

import re
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import OWASP_HEADERS, main_page_parsed, page_resources, safe_request, same_origin
from .cookies import analyze_cookies, parse_set_cookie

MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
OBSERVATORY = "https://developer.mozilla.org/en-US/observatory/docs/tests_and_scoring"

FETCH_DIRECTIVES = {"default-src", "script-src", "script-src-elem", "script-src-attr", "style-src",
                    "style-src-elem", "style-src-attr", "img-src", "font-src", "connect-src", "media-src",
                    "object-src", "frame-src", "child-src", "worker-src", "manifest-src", "prefetch-src"}
KNOWN_DIRECTIVES = FETCH_DIRECTIVES | {
    "base-uri", "form-action", "frame-ancestors", "sandbox", "report-uri", "report-to",
    "upgrade-insecure-requests", "block-all-mixed-content", "require-trusted-types-for", "trusted-types",
    "plugin-types", "navigate-to", "require-sri-for", "referrer", "fenced-frame-src"}
PASSIVE_DIRECTIVES = ("img-src", "media-src", "font-src")
BROAD_SOURCES = {"*", "http:", "https:", "data:", "blob:", "filesystem:", "ftp:", "ws:", "wss:"}

GRADES = ((100, "A+"), (90, "A"), (85, "A-"), (80, "B+"), (70, "B"), (65, "B-"), (60, "C+"), (50, "C"),
          (45, "C-"), (40, "D+"), (30, "D"), (25, "D-"))


def grade_for(score: int) -> str:
    for limit, g in GRADES:
        if score >= limit:
            return g
    return "F"


# ------------------------------------------------------------------------------------ CSP --
def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a CSP header into {directive: [sources]} (first occurrence of a directive wins).

    Multiple policies (comma separated) are merged by keeping the first definition, which is a
    simplification. Raises ValueError on an empty / unparseable policy."""
    policy: dict[str, list[str]] = {}
    for part in re.split(r"[;,]", value or ""):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
            raise ValueError(f"invalid directive name {tokens[0]!r}")
        if name not in policy:
            policy[name] = [t for t in tokens[1:]]
    if not policy:
        raise ValueError("empty policy")
    return policy


def _effective(policy: dict[str, list[str]], directive: str) -> list[str] | None:
    if directive in policy:
        return policy[directive]
    if directive in FETCH_DIRECTIVES and directive != "default-src":
        return policy.get("default-src")
    return None


def _lower(sources: list[str] | None) -> list[str]:
    return [s.lower() for s in (sources or [])]


def _is_insecure_source(src: str, broad: bool) -> bool:
    s = src.lower()
    if s.startswith(("http://", "ftp://")) or s in ("http:", "ftp:"):
        return True
    if broad and (s in BROAD_SOURCES or s in ("http://*", "https://*")):
        return True
    return False


def analyze_csp(value: str | None, from_meta: bool = False) -> dict[str, Any]:
    """Grade a CSP per Observatory rules. Returns {result, modifier, pass, issues[], missing[], policy}."""
    out: dict[str, Any] = {"result": "", "modifier": 0, "pass": False, "issues": [], "missing": [],
                           "policy": {}, "source": "meta" if from_meta else "header"}
    if not value:
        out.update(result="csp-not-implemented", modifier=-25)
        return out
    try:
        policy = parse_csp(value)
    except ValueError as e:
        out.update(result="csp-header-invalid", modifier=-25, issues=[f"Invalid policy: {e}"])
        return out
    out["policy"] = policy
    unknown = [d for d in policy if d not in KNOWN_DIRECTIVES]
    if unknown:
        out["issues"].append(f"Unknown directives ignored: {', '.join(unknown[:10])}")

    script = _lower(_effective(policy, "script-src"))
    obj = _lower(_effective(policy, "object-src"))
    style = _lower(_effective(policy, "style-src"))
    script_set = policy.get("script-src") is not None or policy.get("default-src") is not None

    has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
    strict_dynamic = "'strict-dynamic'" in script
    # CSP2+: nonces/hashes make 'unsafe-inline' ignored; CSP3 'strict-dynamic' ignores host/scheme sources
    script_inline = "'unsafe-inline'" in script and not has_nonce_or_hash
    script_eval = "'unsafe-eval'" in script
    script_broad = (not strict_dynamic) and any(_is_insecure_source(s, broad=True) for s in script)
    obj_unsafe = "'unsafe-inline'" in obj or any(_is_insecure_source(s, broad=True) for s in obj)
    style_inline = "'unsafe-inline'" in style
    passive_insecure = any(_is_insecure_source(s, broad=False)
                           for d in PASSIVE_DIRECTIVES for s in _lower(_effective(policy, d)))

    if not script_set:
        out["issues"].append("No script-src / default-src: scripts are unrestricted")
    if not script_set or script_inline or script_broad or obj_unsafe:
        out.update(result="csp-implemented-with-unsafe-inline", modifier=-20)
        if script_inline:
            out["issues"].append("'unsafe-inline' allowed for scripts (no nonce/hash)")
        if script_broad:
            out["issues"].append("Overly broad / insecure source in script-src: "
                                 + ", ".join(s for s in script if _is_insecure_source(s, True)))
        if obj_unsafe:
            out["issues"].append("Unsafe source in object-src")
    elif script_eval:
        out.update(result="csp-implemented-with-unsafe-eval", modifier=-10)
        out["issues"].append("'unsafe-eval' allowed for scripts")
    elif passive_insecure:
        out.update(result="csp-implemented-with-insecure-scheme-in-passive-content", modifier=-10)
        out["issues"].append("Insecure (http:) source for passive content (img/media/font)")
    elif style_inline:
        out.update(result="csp-implemented-with-unsafe-inline-in-style-src-only", modifier=0, **{"pass": True})
    elif _lower(policy.get("default-src")) == ["'none'"]:
        out.update(result="csp-implemented-with-no-unsafe-default-src-none", modifier=10, **{"pass": True})
    else:
        out.update(result="csp-implemented-with-no-unsafe", modifier=5, **{"pass": True})

    # Recommended directives that do NOT fall back to default-src (or object-src fallback weak)
    if obj in ([], None) or not (set(obj) <= {"'none'", "'self'"}):
        if "object-src" not in policy and _lower(policy.get("default-src")) not in (["'none'"], ["'self'"]):
            out["missing"].append("object-src")
    for d in ("base-uri", "frame-ancestors", "form-action"):
        if d not in policy:
            out["missing"].append(d)
    if from_meta and "frame-ancestors" in policy:
        out["issues"].append("frame-ancestors is ignored in <meta> policies")
    return out


# ------------------------------------------------------------------------------- headers --
def analyze_hsts(value: str | None, scheme: str) -> dict[str, Any]:
    if scheme != "https":
        return {"result": "hsts-not-applicable-http", "modifier": 0, "pass": True, "applicable": False,
                "note": "Target is plain HTTP; HSTS is only honoured over HTTPS (see redirection test)."}
    if not value:
        return {"result": "hsts-not-implemented", "modifier": -20, "pass": False, "applicable": True}
    m = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    if not m:
        return {"result": "hsts-header-invalid", "modifier": -20, "pass": False, "applicable": True}
    max_age = int(m.group(1))
    info = {"max_age": max_age, "include_subdomains": bool(re.search(r"includesubdomains", value, re.I)),
            "preload": bool(re.search(r"\bpreload\b", value, re.I)), "applicable": True}
    if max_age < 15552000:
        return {"result": "hsts-implemented-max-age-less-than-six-months", "modifier": -10, "pass": False, **info}
    return {"result": "hsts-implemented-max-age-at-least-six-months", "modifier": 0, "pass": True,
            "note": "HSTS preload-list membership is not verified (needs a third-party lookup).", **info}


def analyze_xfo(value: str | None, csp: dict[str, Any]) -> dict[str, Any]:
    policy = csp.get("policy") or {}
    if csp.get("source") == "header" and "frame-ancestors" in policy:
        return {"result": "x-frame-options-implemented-via-csp", "modifier": 5, "pass": True}
    if not value:
        return {"result": "x-frame-options-not-implemented", "modifier": -20, "pass": False}
    v = value.strip().upper()
    if v in ("DENY", "SAMEORIGIN"):
        return {"result": "x-frame-options-sameorigin-or-deny", "modifier": 0, "pass": True}
    return {"result": "x-frame-options-header-invalid", "modifier": -20, "pass": False}


def analyze_xcto(value: str | None) -> dict[str, Any]:
    if value and value.strip().lower() == "nosniff":
        return {"result": "x-content-type-options-nosniff", "modifier": 0, "pass": True}
    if not value:
        return {"result": "x-content-type-options-not-implemented", "modifier": -5, "pass": False}
    return {"result": "x-content-type-options-header-invalid", "modifier": -5, "pass": False}


REFERRER_PRIVATE = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
REFERRER_UNSAFE = {"origin", "origin-when-cross-origin", "unsafe-url"}
REFERRER_VALID = REFERRER_PRIVATE | REFERRER_UNSAFE | {"no-referrer-when-downgrade"}


def analyze_referrer(value: str | None) -> dict[str, Any]:
    if not value:
        return {"result": "referrer-policy-not-implemented", "modifier": 0, "pass": True,
                "note": "Browsers default to strict-origin-when-cross-origin."}
    # The last recognised token wins (fallback syntax)
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    valid = [t for t in tokens if t in REFERRER_VALID]
    if not valid:
        return {"result": "referrer-policy-header-invalid", "modifier": -5, "pass": False}
    eff = valid[-1]
    if eff in REFERRER_PRIVATE:
        return {"result": "referrer-policy-private", "modifier": 5, "pass": True, "effective": eff}
    if eff == "no-referrer-when-downgrade":
        return {"result": "referrer-policy-no-referrer-when-downgrade", "modifier": 0, "pass": True, "effective": eff}
    return {"result": "referrer-policy-unsafe", "modifier": -5, "pass": False, "effective": eff}


def analyze_cookie_score(cookies: list[dict[str, Any]], hsts: bool) -> dict[str, Any]:
    if not cookies:
        return {"result": "cookies-not-found", "modifier": 0, "pass": True}
    sess = [c for c in cookies if c["session"]]
    if any(c["samesite_invalid"] for c in cookies):
        worst = ("cookies-samesite-flag-invalid", -20)
    else:
        worst = None
    candidates = []
    if any(not c["secure"] for c in sess):
        candidates.append(("cookies-session-without-secure-flag-but-protected-by-hsts", -10) if hsts
                          else ("cookies-session-without-secure-flag", -40))
    if any(not c["httponly"] for c in sess):
        candidates.append(("cookies-session-without-httponly-flag", -30))
    if worst:
        candidates.append(worst)
    if any(not c["secure"] for c in cookies if not c["session"]):
        candidates.append(("cookies-without-secure-flag-but-protected-by-hsts", -5) if hsts
                          else ("cookies-without-secure-flag", -20))
    if candidates:
        r, m = min(candidates, key=lambda x: x[1])
        return {"result": r, "modifier": m, "pass": False}
    if all(c["samesite"] for c in cookies):
        return {"result": "cookies-secure-with-httponly-sessions-and-samesite", "modifier": 5, "pass": True}
    return {"result": "cookies-secure-with-httponly-sessions", "modifier": 0, "pass": True}


def analyze_sri(resources: list[dict[str, Any]], base: str) -> dict[str, Any]:
    scripts = [r for r in resources if r["kind"] == "script" and r["url"].startswith(("http://", "https://"))]
    if not scripts:
        return {"result": "sri-not-implemented-but-no-scripts-loaded", "modifier": 0, "pass": True}
    external = [r for r in scripts if not same_origin(r["url"], base)]
    if not external:
        return {"result": "sri-not-implemented-but-all-scripts-loaded-from-secure-origin", "modifier": 0,
                "pass": True}
    insecure = [r for r in external if r["url"].startswith("http://")]
    with_sri = [r for r in external if r["integrity"]]
    missing = [r["url"] for r in external if not r["integrity"]]
    if insecure:
        if len(with_sri) == len(external):
            return {"result": "sri-implemented-but-external-scripts-not-loaded-securely", "modifier": -20,
                    "pass": False, "missing": missing}
        return {"result": "sri-not-implemented-and-external-scripts-not-loaded-securely", "modifier": -50,
                "pass": False, "missing": missing}
    if not missing:
        return {"result": "sri-implemented-and-external-scripts-loaded-securely", "modifier": 5, "pass": True}
    return {"result": "sri-not-implemented-but-external-scripts-loaded-securely", "modifier": -5,
            "pass": False, "missing": missing}


def analyze_cors_header(acao: str | None, acac: str | None, probe_origin: str | None = None) -> dict[str, Any]:
    creds = (acac or "").strip().lower() == "true"
    if acao and probe_origin and acao.strip() == probe_origin and creds:
        return {"result": "cross-origin-resource-sharing-implemented-with-universal-access", "modifier": -50,
                "pass": False}
    if acao and acao.strip() == "*":
        return {"result": "cross-origin-resource-sharing-implemented-with-public-access", "modifier": 0,
                "pass": True}
    if acao:
        return {"result": "cross-origin-resource-sharing-implemented-with-restricted-access", "modifier": 0,
                "pass": True}
    return {"result": "cross-origin-resource-sharing-not-implemented", "modifier": 0, "pass": True}


def total_score(tests: dict[str, dict[str, Any]]) -> int:
    """Baseline 100; penalties first; bonuses only if the score is still >= 90. Range 0..145."""
    penalties = sum(t["modifier"] for t in tests.values() if t["modifier"] < 0)
    bonuses = sum(t["modifier"] for t in tests.values() if t["modifier"] > 0)
    score = 100 + penalties
    if score >= 90:
        score += bonuses
    return max(0, min(145, score))


@register
class SecurityHeaders(BaseModule):
    name = "security_headers"
    label = "Security Headers (Observatory grade)"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = ("Grades CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, cookies, CORS "
                   "and SRI using the Mozilla HTTP Observatory scoring model.")
    order = 10

    def run(self):
        ctx = self.ctx
        r, page = main_page_parsed(ctx)
        h = r.headers
        final_scheme = r.url.split(":", 1)[0].lower()
        tests: dict[str, dict[str, Any]] = {}

        csp_header = h.get("content-security-policy")
        meta_csp = page.meta_http_equiv("content-security-policy")
        csp = analyze_csp(csp_header) if csp_header else analyze_csp(meta_csp[0] if meta_csp else None,
                                                                       from_meta=bool(meta_csp))
        if not csp_header and h.get("content-security-policy-report-only"):
            csp["issues"].append("Only Content-Security-Policy-Report-Only is set (not enforced)")
        tests["content-security-policy"] = csp

        hsts = analyze_hsts(h.get("strict-transport-security"), final_scheme)
        tests["strict-transport-security"] = hsts
        tests["x-frame-options"] = analyze_xfo(h.get("x-frame-options"), csp)
        tests["x-content-type-options"] = analyze_xcto(h.get("x-content-type-options"))
        ref = h.get("referrer-policy") or (page.meta("referrer") or [None])[0]
        tests["referrer-policy"] = analyze_referrer(ref)

        cookies = [parse_set_cookie(c) for c in r.cookies_raw]
        cookie_info = analyze_cookies([c for c in cookies if c], final_scheme == "https")
        hsts_on = bool(hsts.get("pass") and hsts.get("applicable"))
        tests["cookies"] = analyze_cookie_score(cookie_info, hsts_on)
        tests["cookies"]["see"] = "cookies module for per-cookie findings"

        # CORS: passive header view, plus (when the profile allows SAFE probes) one Origin-probe
        probe_origin, probe = None, None
        if ctx.config.max_level >= Intrusiveness.SAFE:
            from ._common import cors_probe
            probe_origin = "https://wcp-observatory.example"
            probe = cors_probe(ctx, probe_origin)
        src = probe.headers if probe is not None else h
        tests["cross-origin-resource-sharing"] = analyze_cors_header(
            src.get("access-control-allow-origin"), src.get("access-control-allow-credentials"), probe_origin)
        tests["cross-origin-resource-sharing"]["see"] = "cors module for findings"

        tests["subresource-integrity"] = analyze_sri(page_resources(page, r.url), r.url)
        tests["subresource-integrity"]["see"] = "mixed_content_sri module for findings"
        tests["redirection"] = self._redirection(r)

        score = total_score(tests)
        grade = grade_for(score)
        self._findings(tests, h, final_scheme, hsts_on)

        optional = {k: h.get(k) for k in ("permissions-policy", "cross-origin-opener-policy",
                                          "cross-origin-resource-policy", "cross-origin-embedder-policy")}
        missing_optional = [k for k, v in optional.items() if not v]
        return {
            "score": score, "grade": grade,
            "tests": {k: {kk: vv for kk, vv in v.items()} for k, v in tests.items()},
            "csp_missing_directives": csp.get("missing", []),
            "optional_headers": optional,
            "optional_headers_missing": missing_optional,
            "headers_present": {k: h.get(k) for k in (
                "content-security-policy", "strict-transport-security", "x-frame-options",
                "x-content-type-options", "referrer-policy") if h.get(k)},
        }

    # ------------------------------------------------------------------------- redirection --
    def _redirection(self, r) -> dict[str, Any]:
        t = self.ctx.target
        if t.scheme == "http":
            if r.url.startswith("https://"):
                first = r.history[0] if r.history else ""
                m = re.search(r"-> (https://[^/\s]+)", first)
                if m and t.host not in m.group(1):
                    return {"result": "redirection-off-host-from-http", "modifier": -5, "pass": False,
                            "chain": r.history}
                return {"result": "redirection-to-https", "modifier": 0, "pass": True, "chain": r.history}
            if t.is_private:
                return {"result": "redirection-not-applicable-private-target", "modifier": 0, "pass": True,
                        "note": "Local/private HTTP target; HTTPS redirect not evaluated."}
            return {"result": "redirection-not-to-https", "modifier": -20, "pass": False, "chain": r.history}
        # https target: check how plain http behaves (only when SAFE probes are allowed)
        if self.ctx.config.max_level < Intrusiveness.SAFE:
            return {"result": "redirection-not-tested", "modifier": 0, "pass": True,
                    "note": "Plain-HTTP redirect check needs the 'standard' profile."}
        http_url = "http://" + t.url.split("://", 1)[1]
        if t.port != 443:
            return {"result": "redirection-not-tested-custom-port", "modifier": 0, "pass": True}
        resp = self.ctx.memo("sec:http-redirect", lambda: safe_request(self.ctx, "GET", http_url, max_body=4096))
        if resp is None:
            return {"result": "redirection-not-needed-no-http", "modifier": 0, "pass": True}
        if resp.url.startswith("https://"):
            first = resp.history[0] if resp.history else ""
            m = re.search(r"-> https?://([^/:\s]+)", first)
            if m and m.group(1).lower() != t.host:
                return {"result": "redirection-off-host-from-http", "modifier": -5, "pass": False,
                        "chain": resp.history}
            return {"result": "redirection-to-https", "modifier": 0, "pass": True, "chain": resp.history}
        return {"result": "redirection-not-to-https", "modifier": -20, "pass": False, "chain": resp.history}

    # ---------------------------------------------------------------------------- findings --
    def _findings(self, tests, h, scheme, hsts_on):
        csp = tests["content-security-policy"]
        if csp["result"] == "csp-not-implemented":
            self.add("Content-Security-Policy not implemented", Severity.MEDIUM,
                     "No CSP header (or <meta> policy) was found. A CSP is the main defence-in-depth control "
                     "against cross-site scripting and data injection.",
                     evidence="Content-Security-Policy: (absent)"
                     + ("; Report-Only present" if h.get("content-security-policy-report-only") else ""),
                     recommendation="Deploy a policy such as \"default-src 'self'; object-src 'none'; base-uri "
                                    "'none'; frame-ancestors 'none'\" and tighten it with nonces/hashes.",
                     references=[MDN + "Content-Security-Policy", "https://cwe.mitre.org/data/definitions/693.html",
                                 OBSERVATORY])
        elif csp["result"] == "csp-header-invalid":
            self.add("Content-Security-Policy is invalid", Severity.MEDIUM, "; ".join(csp["issues"]),
                     evidence=f"Content-Security-Policy: {h.get('content-security-policy', '')[:500]}",
                     recommendation="Fix the policy syntax (directive names, separators).",
                     references=[MDN + "Content-Security-Policy"])
        elif csp["modifier"] < 0:
            sev = Severity.MEDIUM if csp["modifier"] <= -10 and "passive" not in csp["result"] else Severity.LOW
            self.add("Unsafe Content-Security-Policy", sev,
                     "The CSP allows constructs that defeat its XSS protection: " + "; ".join(csp["issues"]),
                     evidence=f"Content-Security-Policy: {(h.get('content-security-policy') or '(meta)')[:500]}",
                     recommendation="Remove 'unsafe-inline'/'unsafe-eval' and broad sources (*, http:, https:, "
                                    "data:) from script-src/object-src; use nonces or hashes (+ 'strict-dynamic').",
                     references=[MDN + "Content-Security-Policy/script-src",
                                 "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"])
        if csp.get("policy") and any(d in csp["missing"] for d in ("object-src", "base-uri")):
            miss = [d for d in csp["missing"] if d in ("object-src", "base-uri", "form-action")]
            self.add("CSP missing recommended directives", Severity.LOW,
                     "These directives do not fall back to default-src (or are effectively unrestricted): "
                     + ", ".join(miss) + ". Missing base-uri allows <base> tag injection; unrestricted "
                     "object-src allows plugin content.",
                     evidence=f"Missing: {', '.join(miss)}",
                     recommendation="Add \"object-src 'none'; base-uri 'none'\" (and form-action) to the policy.",
                     references=[MDN + "Content-Security-Policy/base-uri", MDN + "Content-Security-Policy/object-src"])

        hsts = tests["strict-transport-security"]
        if hsts.get("applicable"):
            if hsts["result"] in ("hsts-not-implemented", "hsts-header-invalid"):
                self.add("Strict-Transport-Security " + ("missing" if hsts["result"].endswith("implemented") else "invalid"),
                         Severity.MEDIUM,
                         "Without HSTS, a network attacker can downgrade the first visit (or a typed http:// "
                         "link) to plain HTTP and strip TLS (SSL-stripping).",
                         evidence=f"Strict-Transport-Security: {h.get('strict-transport-security') or '(absent)'}",
                         recommendation="Send \"Strict-Transport-Security: max-age=63072000; includeSubDomains; "
                                        "preload\" on all HTTPS responses.",
                         references=[MDN + "Strict-Transport-Security",
                                     "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"])
            elif not hsts["pass"]:
                self.add("HSTS max-age shorter than six months", Severity.LOW,
                         "A short max-age lets the protection lapse between visits.",
                         evidence=f"Strict-Transport-Security: {h.get('strict-transport-security')}",
                         recommendation="Use max-age of at least 15552000 (6 months); 2 years is recommended.",
                         references=[MDN + "Strict-Transport-Security"])

        xfo = tests["x-frame-options"]
        if not xfo["pass"]:
            self.add("Clickjacking protection missing (X-Frame-Options / frame-ancestors)", Severity.MEDIUM,
                     "The page can be framed by any site, enabling clickjacking / UI-redress attacks.",
                     evidence=f"X-Frame-Options: {h.get('x-frame-options') or '(absent)'}; CSP frame-ancestors: absent",
                     recommendation="Add \"Content-Security-Policy: frame-ancestors 'none'\" (or 'self') and "
                                    "\"X-Frame-Options: DENY\" for older browsers.",
                     references=[MDN + "X-Frame-Options", "https://owasp.org/www-community/attacks/Clickjacking",
                                 "https://cwe.mitre.org/data/definitions/1021.html"])
        if not tests["x-content-type-options"]["pass"]:
            self.add("X-Content-Type-Options not set to nosniff", Severity.LOW,
                     "Browsers may MIME-sniff responses, which can turn uploaded or reflected content into "
                     "executable script/style.",
                     evidence=f"X-Content-Type-Options: {h.get('x-content-type-options') or '(absent)'}",
                     recommendation="Send \"X-Content-Type-Options: nosniff\" on all responses.",
                     references=[MDN + "X-Content-Type-Options", OWASP_HEADERS])
        refp = tests["referrer-policy"]
        if not refp["pass"]:
            self.add("Unsafe or invalid Referrer-Policy", Severity.LOW,
                     "The policy leaks full URLs (including paths/query strings) to other origins.",
                     evidence=f"Referrer-Policy: {h.get('referrer-policy')}",
                     recommendation="Use strict-origin-when-cross-origin, same-origin or no-referrer.",
                     references=[MDN + "Referrer-Policy"])
        red = tests["redirection"]
        if not red["pass"]:
            sev = Severity.MEDIUM if red["modifier"] <= -20 else Severity.LOW
            self.add("No redirect from HTTP to HTTPS" if red["modifier"] <= -20 else "HTTP redirects off-host first",
                     sev,
                     "Visitors arriving over plain HTTP are not moved to HTTPS on the same host, so traffic can "
                     "be read or modified in transit." if red["modifier"] <= -20 else
                     "The first HTTP redirect goes to a different host, which prevents HSTS being set for this host.",
                     evidence="; ".join(red.get("chain") or []) or "No redirect observed",
                     recommendation="Redirect all HTTP requests (301) to https:// on the same host, then enable HSTS.",
                     references=[OBSERVATORY, "https://cwe.mitre.org/data/definitions/319.html"])

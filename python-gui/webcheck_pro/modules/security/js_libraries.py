"""Outdated / vulnerable JavaScript libraries (retire.js-style embedded database)."""

from __future__ import annotations

import re
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import fetch_script, main_page_parsed, resolve, same_origin, version_in_range

V = r"(\d+\.\d+\.\d+(?:[.-](?:rc|beta|alpha|pre|cr)\.?\d*)?)"
NVD = "https://nvd.nist.gov/vuln/detail/"

# Each vuln: below / at_or_above (retire.js semantics), ids, cvss (best known base score, None = unknown),
# summary. Library flags: eol (end-of-life note applied to every version below `eol_below`).
LIBRARIES: dict[str, dict[str, Any]] = {
    "jquery": {
        "label": "jQuery",
        "url": [rf"/jquery[.-]{V}(?:\.slim)?(?:\.min)?\.js", rf"/jquery/{V}/", rf"/jquery@{V}/"],
        "banner": [rf"jQuery (?:JavaScript Library )?v{V}", rf"jQuery v@?{V}"],
        "vulns": [
            {"below": "1.6.3", "ids": ["CVE-2011-4969"], "cvss": 4.3, "summary": "XSS via location.hash selector"},
            {"below": "1.9.0", "ids": ["CVE-2012-6708"], "cvss": 6.1, "summary": "Selector interpreted as HTML (XSS)"},
            {"below": "1.9.0", "ids": ["CVE-2020-7656"], "cvss": 6.1, "summary": "load() executes scripts (XSS)"},
            {"below": "1.12.0", "at_or_above": "1.4.0", "ids": ["CVE-2015-9251"], "cvss": 6.1,
             "summary": "Cross-domain ajax text/javascript responses executed (XSS)"},
            {"below": "3.0.0", "at_or_above": "1.12.3", "ids": ["CVE-2015-9251"], "cvss": 6.1,
             "summary": "Cross-domain ajax text/javascript responses executed (XSS)"},
            {"below": "3.4.0", "ids": ["CVE-2019-11358"], "cvss": 6.1, "summary": "Prototype pollution in jQuery.extend"},
            {"below": "3.5.0", "at_or_above": "1.2.0", "ids": ["CVE-2020-11022"], "cvss": 6.1,
             "summary": "XSS when passing HTML from untrusted sources to DOM manipulation methods"},
            {"below": "3.5.0", "at_or_above": "1.0.3", "ids": ["CVE-2020-11023"], "cvss": 6.1,
             "summary": "XSS via <option> elements passed to DOM manipulation methods"},
        ],
    },
    "jquery-ui": {
        "label": "jQuery UI",
        "url": [rf"/jquery-ui[.-]{V}(?:\.custom)?(?:\.min)?\.js", rf"/jqueryui/{V}/", rf"/jquery-ui@{V}/",
                rf"/jquery-ui/{V}/"],
        "banner": [rf"jQuery UI (?:- v|v){V}"],
        "vulns": [
            {"below": "1.10.0", "ids": ["CVE-2010-5312"], "cvss": 6.1, "summary": "XSS in dialog title option"},
            {"below": "1.12.0", "ids": ["CVE-2016-7103"], "cvss": 6.1, "summary": "XSS in dialog closeText option"},
            {"below": "1.13.0", "ids": ["CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"], "cvss": 6.1,
             "summary": "XSS via datepicker altField/text options and .position() 'of' option"},
            {"below": "1.13.2", "ids": ["CVE-2022-31160"], "cvss": 6.1,
             "summary": "XSS when refreshing checkboxradio label HTML"},
        ],
    },
    "jquery-migrate": {
        "label": "jQuery Migrate",
        "url": [rf"/jquery-migrate[.-]{V}(?:\.min)?\.js", rf"/jquery-migrate/{V}/", rf"/jquery-migrate@{V}/"],
        "banner": [rf"jQuery Migrate (?:- v|v){V}"],
        "vulns": [
            {"below": "1.2.0", "ids": [], "cvss": None, "summary": "Selector interpreted as HTML (XSS), jquery-migrate issue #36"},
        ],
    },
    "angularjs": {
        "label": "AngularJS",
        "url": [rf"/angular[.-]{V}(?:\.min)?\.js", rf"/angular\.js/{V}/", rf"/angularjs/{V}/", rf"/angular@{V}/",
                rf"/angular(?:\.min)?\.js\?v(?:er|ersion)?={V}"],
        "banner": [rf"AngularJS v{V}", rf"@license AngularJS v{V}"],
        "eol_below": "99.0.0",
        "eol": "AngularJS reached end-of-life on 31 Dec 2021 and receives no security fixes.",
        "vulns": [
            {"below": "1.6.0", "ids": [], "cvss": None,
             "summary": "Expression sandbox escapes allow XSS via template injection (sandbox removed in 1.6)"},
            {"below": "1.7.9", "ids": ["CVE-2019-10768"], "cvss": 7.5, "summary": "Prototype pollution via merge()"},
            {"below": "1.8.0", "ids": ["CVE-2020-7676"], "cvss": 5.4,
             "summary": "XSS via <option> elements in <select> (regex-based input sanitising)"},
            {"below": "99.0.0", "at_or_above": "1.0.0", "ids": ["CVE-2022-25869"], "cvss": 6.1,
             "summary": "XSS via <textarea> in Internet Explorer (unfixed, EOL)"},
            {"below": "99.0.0", "at_or_above": "1.2.21", "ids": ["CVE-2023-26116", "CVE-2023-26118"], "cvss": 5.3,
             "summary": "ReDoS in angular.copy / input[url] (unfixed, EOL)"},
        ],
    },
    "bootstrap": {
        "label": "Bootstrap",
        "url": [rf"/bootstrap[.-]{V}(?:\.bundle)?(?:\.min)?\.js", rf"/bootstrap/{V}/", rf"/bootstrap@{V}/",
                rf"/twitter-bootstrap/{V}/"],
        "banner": [rf"Bootstrap v{V}"],
        "eol_below": "5.0.0",
        "eol": "Bootstrap 3 and 4 are end-of-life (no security fixes).",
        "vulns": [
            {"below": "3.4.0", "at_or_above": "3.0.0", "ids": ["CVE-2018-14040", "CVE-2018-14042"], "cvss": 6.1,
             "summary": "XSS in collapse data-parent and tooltip data-container"},
            {"below": "4.1.2", "at_or_above": "4.0.0", "ids": ["CVE-2018-14040", "CVE-2018-14041", "CVE-2018-14042"],
             "cvss": 6.1, "summary": "XSS in collapse data-parent, scrollspy data-target, tooltip data-container"},
            {"below": "3.4.1", "ids": ["CVE-2019-8331"], "cvss": 6.1, "summary": "XSS in tooltip/popover data-template"},
            {"below": "4.3.1", "at_or_above": "4.0.0", "ids": ["CVE-2019-8331"], "cvss": 6.1,
             "summary": "XSS in tooltip/popover data-template"},
            {"below": "5.0.0", "at_or_above": "4.0.0", "ids": ["CVE-2024-6531"], "cvss": 6.4,
             "summary": "XSS in carousel data-slide / href (unfixed in 4.x)"},
        ],
    },
    "lodash": {
        "label": "Lodash",
        "url": [rf"/lodash[.-]{V}(?:\.min)?\.js", rf"/lodash\.js/{V}/", rf"/lodash@{V}/", rf"/lodash/{V}/"],
        "banner": [rf"(?:lodash|Lodash)[^\n]{{0,80}}?(?:VERSION\s*=\s*|v)['\"]?{V}", rf"\bVERSION\s*=\s*['\"]{V}['\"][\s\S]{{0,200}}lodash"],
        "vulns": [
            {"below": "4.17.5", "ids": ["CVE-2018-3721"], "cvss": 6.5, "summary": "Prototype pollution (merge, mergeWith, defaultsDeep)"},
            {"below": "4.17.11", "ids": ["CVE-2018-16487"], "cvss": 5.6, "summary": "Prototype pollution (merge, mergeWith, defaultsDeep)"},
            {"below": "4.17.12", "ids": ["CVE-2019-10744"], "cvss": 9.1, "summary": "Prototype pollution in defaultsDeep"},
            {"below": "4.17.19", "ids": ["CVE-2020-8203"], "cvss": 7.4, "summary": "Prototype pollution in zipObjectDeep"},
            {"below": "4.17.21", "ids": ["CVE-2021-23337"], "cvss": 7.2, "summary": "Command injection via template()"},
            {"below": "4.17.21", "ids": ["CVE-2020-28500"], "cvss": 5.3, "summary": "ReDoS in toNumber/trim/trimEnd"},
        ],
    },
    "underscore": {
        "label": "Underscore.js",
        "url": [rf"/underscore[.-]{V}(?:\.min)?\.js", rf"/underscore\.js/{V}/", rf"/underscore@{V}/"],
        "banner": [rf"Underscore\.js {V}"],
        "vulns": [
            {"below": "1.12.1", "at_or_above": "1.3.2", "ids": ["CVE-2021-23358"], "cvss": 7.2,
             "summary": "Arbitrary code execution via template() variable option"},
        ],
    },
    "moment": {
        "label": "Moment.js",
        "url": [rf"/moment[.-]{V}(?:\.min)?\.js", rf"/moment\.js/{V}/", rf"/moment@{V}/"],
        "banner": [rf"//! moment\.js\s*\n//! version : {V}", rf"moment\.js[\s\S]{{0,60}}?version\s*:\s*{V}"],
        "vulns": [
            {"below": "2.11.2", "ids": ["CVE-2016-4055"], "cvss": 6.5, "summary": "ReDoS in duration parsing"},
            {"below": "2.19.3", "ids": ["CVE-2017-18214"], "cvss": 7.5, "summary": "ReDoS in date parsing"},
            {"below": "2.29.2", "at_or_above": "1.0.1", "ids": ["CVE-2022-24785"], "cvss": 7.5,
             "summary": "Path traversal in locale loading (server-side usage)"},
            {"below": "2.29.4", "at_or_above": "2.18.0", "ids": ["CVE-2022-31129"], "cvss": 7.5,
             "summary": "ReDoS in RFC 2822 date parsing"},
        ],
    },
    "handlebars": {
        "label": "Handlebars",
        "url": [rf"/handlebars[.-]v?{V}(?:\.min)?\.js", rf"/handlebars\.js/{V}/", rf"/handlebars@{V}/"],
        "banner": [rf"Handlebars(?:\.js)? v{V}", rf"@license handlebars v{V}"],
        "vulns": [
            {"below": "4.0.0", "ids": ["CVE-2015-8861"], "cvss": 6.1, "summary": "XSS via unquoted attribute values"},
            {"below": "4.3.0", "ids": ["CVE-2019-19919"], "cvss": 9.8, "summary": "Prototype pollution leading to RCE"},
            {"below": "4.5.3", "ids": ["CVE-2019-20920"], "cvss": 8.1, "summary": "Arbitrary code execution via lookup helper"},
            {"below": "4.7.7", "ids": ["CVE-2021-23369", "CVE-2021-23383"], "cvss": 9.8,
             "summary": "Remote code execution when compiling untrusted templates / prototype pollution"},
        ],
    },
    "vue": {
        "label": "Vue.js",
        "url": [rf"/vue[.-]{V}(?:\.min)?\.js", rf"/vue/{V}/", rf"/vue@{V}/"],
        "banner": [rf"Vue\.js v{V}"],
        "eol_below": "3.0.0",
        "eol": "Vue 2 reached end-of-life on 31 Dec 2023.",
        "vulns": [
            {"below": "3.0.0", "at_or_above": "2.0.0", "ids": ["CVE-2024-9506"], "cvss": 3.7,
             "summary": "ReDoS in parseHTML (template compiler)"},
        ],
    },
    "react": {
        "label": "React",
        "url": [rf"/react[.-]{V}(?:\.production)?(?:\.min)?\.js", rf"/react/{V}/", rf"/react@{V}/"],
        "banner": [rf"@license React v{V}", rf"React v{V}"],
        "vulns": [
            {"below": "0.14.0", "ids": [], "cvss": None, "summary": "XSS via spoofed React element (JSON-injected elements)"},
        ],
    },
    "dompurify": {
        "label": "DOMPurify",
        "url": [rf"/purify[.-]{V}(?:\.min)?\.js", rf"/dompurify/{V}/", rf"/dompurify@{V}/"],
        "banner": [rf"DOMPurify {V}", rf"@license DOMPurify {V}"],
        "vulns": [
            {"below": "2.0.17", "ids": ["CVE-2020-26870"], "cvss": 6.1, "summary": "Mutation XSS bypass"},
            {"below": "2.4.2", "ids": ["CVE-2024-48910"], "cvss": 9.1, "summary": "Prototype pollution"},
            {"below": "2.5.4", "ids": ["CVE-2024-45801"], "cvss": 7.3, "summary": "Nesting-depth check bypass (XSS)"},
            {"below": "3.1.3", "at_or_above": "3.0.0", "ids": ["CVE-2024-45801"], "cvss": 7.3,
             "summary": "Nesting-depth check bypass (XSS)"},
            {"below": "3.2.4", "ids": ["CVE-2025-26791"], "cvss": 4.5,
             "summary": "mXSS with SAFE_FOR_TEMPLATES (template literal regex)"},
        ],
    },
    "knockout": {
        "label": "Knockout",
        "url": [rf"/knockout[.-]{V}(?:\.min)?\.js", rf"/knockout/{V}/", rf"/knockout@{V}/"],
        "banner": [rf"Knockout JavaScript library v{V}"],
        "vulns": [
            {"below": "3.5.0", "ids": ["CVE-2019-14862"], "cvss": 6.1, "summary": "XSS via attr binding"},
        ],
    },
    "ember": {
        "label": "Ember.js",
        "url": [rf"/ember[.-]{V}(?:\.prod|\.min)*\.js", rf"/ember\.js/{V}/", rf"/ember-source@{V}/"],
        "banner": [rf"Ember - JavaScript Application Framework[\s\S]{{0,300}}?@version\s+{V}"],
        "vulns": [
            {"below": "1.12.2", "at_or_above": "1.12.0", "ids": ["CVE-2015-7565"], "cvss": 6.1, "summary": "XSS"},
            {"below": "1.13.12", "at_or_above": "1.13.0", "ids": ["CVE-2015-7565"], "cvss": 6.1, "summary": "XSS"},
            {"below": "2.0.3", "at_or_above": "2.0.0", "ids": ["CVE-2015-7565"], "cvss": 6.1, "summary": "XSS"},
            {"below": "2.1.2", "at_or_above": "2.1.0", "ids": ["CVE-2015-7565"], "cvss": 6.1, "summary": "XSS"},
            {"below": "2.2.1", "at_or_above": "2.2.0", "ids": ["CVE-2015-7565"], "cvss": 6.1, "summary": "XSS"},
        ],
    },
    "backbone": {
        "label": "Backbone.js",
        "url": [rf"/backbone[.-]{V}(?:\.min)?\.js", rf"/backbone\.js/{V}/", rf"/backbone@{V}/"],
        "banner": [rf"Backbone\.js {V}"],
        "vulns": [
            {"below": "0.5.0", "ids": [], "cvss": None, "summary": "XSS in model escape handling"},
        ],
    },
    "prototype": {
        "label": "Prototype.js",
        "url": [rf"/prototype[.-]{V}(?:\.\d+)?(?:\.min)?\.js", rf"/prototype/{V}(?:\.\d+)?/"],
        "banner": [rf"Prototype JavaScript framework, version {V}"],
        "eol_below": "99.0.0",
        "eol": "Prototype.js is unmaintained since 2015.",
        "vulns": [
            {"below": "1.6.0.2", "ids": ["CVE-2008-7220"], "cvss": 7.5, "summary": "Cross-site ajax request vulnerability"},
            {"below": "99.0.0", "ids": ["CVE-2020-27511"], "cvss": 7.5, "summary": "ReDoS in stripTags/unescapeHTML (unfixed)"},
        ],
    },
}

_COMPILED = {k: {"url": [re.compile(p, re.I) for p in v["url"]],
                 "banner": [re.compile(p) for p in v["banner"]]} for k, v in LIBRARIES.items()}


def detect_from_url(url: str) -> list[tuple[str, str]]:
    """[(lib, version)] detected in a script URL (filename, CDN path, or ?v= on a lib-named file)."""
    out = []
    for lib, c in _COMPILED.items():
        for rx in c["url"]:
            m = rx.search(url)
            if m:
                out.append((lib, m.group(1)))
                break
    # jquery-ui / jquery-migrate URLs also match generic jquery patterns? (they don't: '-ui' breaks \d)
    return out


def detect_from_content(text: str) -> list[tuple[str, str]]:
    out = []
    head = text[:4096]
    for lib, c in _COMPILED.items():
        if lib == "underscore" and "lodash" in head.lower():
            continue
        for rx in c["banner"]:
            m = rx.search(head)
            if m:
                out.append((lib, m.group(1)))
                break
    # jQuery UI / Migrate banners also contain "jQuery v..."? only keep the specific one
    libs = {lib for lib, _ in out}
    if "jquery" in libs and libs & {"jquery-ui", "jquery-migrate"}:
        out = [x for x in out if x[0] != "jquery" or not re.search(r"jQuery (UI|Migrate)", head)]
    return out


def vulnerabilities(lib: str, version: str) -> list[dict[str, Any]]:
    info = LIBRARIES[lib]
    return [v for v in info["vulns"] if version_in_range(version, v.get("below"), v.get("at_or_above"))]


def assess(lib: str, version: str) -> dict[str, Any]:
    """Severity + details for one detected library version (pure)."""
    info = LIBRARIES[lib]
    vulns = vulnerabilities(lib, version)
    eol = bool(info.get("eol_below") and version_in_range(version, info["eol_below"]))
    max_cvss = max((v["cvss"] or 0 for v in vulns), default=0)
    if vulns:
        sev = Severity.HIGH if max_cvss >= 7.0 else Severity.MEDIUM
    elif eol:
        sev = Severity.LOW
    else:
        sev = None
    ids = sorted({i for v in vulns for i in v["ids"]})
    return {"library": info["label"], "key": lib, "version": version, "vulnerable": bool(vulns), "eol": eol,
            "eol_note": info.get("eol") if eol else None, "max_cvss": max_cvss or None, "cves": ids,
            "vulns": vulns, "severity": sev.name if sev else None, "_sev": sev}


@register
class JsLibraries(BaseModule):
    name = "js_libraries"
    label = "Vulnerable JavaScript Libraries"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Detects JavaScript library versions from script URLs and same-origin file banners and matches "
                   "them against an embedded retire.js-style vulnerability database.")
    order = 80

    def run(self):
        r, page = main_page_parsed(self.ctx)
        detections: dict[tuple[str, str], list[str]] = {}
        scripts = []
        for t in page.find("script"):
            src = t.attrs.get("src", "").strip()
            if src:
                scripts.append(resolve(r.url, src))
            elif t.text:
                for lib, ver in detect_from_content(t.text):
                    detections.setdefault((lib, ver), []).append("inline script banner")
        same = []
        for u in scripts[:60]:
            for lib, ver in detect_from_url(u):
                detections.setdefault((lib, ver), []).append(u)
            if u.startswith(("http://", "https://")) and same_origin(u, r.url) and len(same) < 15:
                same.append(u)
        for u in same:
            self.ctx.check_cancelled()
            resp = fetch_script(self.ctx, u)
            if resp is None or resp.status != 200:
                continue
            for lib, ver in detect_from_content(resp.text):
                detections.setdefault((lib, ver), []).append(f"{u} (file banner)")

        results = []
        for (lib, ver), where in sorted(detections.items()):
            a = assess(lib, ver)
            a["sources"] = list(dict.fromkeys(where))[:5]
            sev = a.pop("_sev")
            results.append(a)
            if sev is None:
                continue
            if a["vulnerable"]:
                lines = [f"- {', '.join(v['ids']) or 'no CVE'}"
                         f"{' (CVSS ' + str(v['cvss']) + ')' if v['cvss'] else ''}: {v['summary']}"
                         for v in a["vulns"]]
                self.add(f"Vulnerable JavaScript library: {a['library']} {ver}", sev,
                         f"{a['library']} {ver} is affected by {len(a['vulns'])} known issue(s):\n" + "\n".join(lines)
                         + (f"\n{a['eol_note']}" if a["eol"] else ""),
                         evidence="Detected in: " + "; ".join(a["sources"]),
                         recommendation=f"Upgrade {a['library']} to the latest release"
                                        + (" or migrate to a maintained framework." if a["eol"] else "."),
                         references=[NVD + c for c in a["cves"][:5]]
                         + ["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
                            "https://retirejs.github.io/retire.js/"])
            else:
                self.add(f"End-of-life JavaScript library: {a['library']} {ver}", sev, a["eol_note"] or "",
                         evidence="Detected in: " + "; ".join(a["sources"]),
                         recommendation=f"Plan a migration away from {a['library']} {ver}.",
                         references=["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"])
        for a in results:
            for v in a["vulns"]:
                v.setdefault("at_or_above", None)
        return {"libraries": results, "scripts": scripts[:60], "banners_fetched": same}

"""Outdated / vulnerable JavaScript libraries.

Vulnerability data: the bundled retire.js repository (Apache-2.0, ``data/retirejs/``), matched offline by
``_retire.py`` with retire.js's own version ranges. Detection: retire.js ``uri``/``filename``/``filecontent``/
``hashes`` extractors plus the curated URL and banner patterns below (CDN layouts retire.js does not cover,
e.g. ``/lodash@4.17.15/`` or ``angular.min.js?v=1.5.8``). The curated table also adds end-of-life notes.
"""

from __future__ import annotations

import re
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from . import _retire
from ._common import fetch_script, main_page_parsed, resolve, same_origin, version_in_range

V = r"(\d+\.\d+\.\d+(?:[.-](?:rc|beta|alpha|pre|cr)\.?\d*)?)"
NVD = "https://nvd.nist.gov/vuln/detail/"

# Curated detection patterns. "retire" = component name in the retire.js repository (default: the key).
# eol: end-of-life note applied to every version below `eol_below`.
LIBRARIES: dict[str, dict[str, Any]] = {
    "jquery": {
        "label": "jQuery",
        "url": [rf"/jquery[.-]{V}(?:\.slim)?(?:\.min)?\.js", rf"/jquery/{V}/", rf"/jquery@{V}/"],
        "banner": [rf"jQuery (?:JavaScript Library )?v{V}", rf"jQuery v@?{V}"],
    },
    "jquery-ui": {
        "label": "jQuery UI",
        "url": [rf"/jquery-ui[.-]{V}(?:\.custom)?(?:\.min)?\.js", rf"/jqueryui/{V}/", rf"/jquery-ui@{V}/",
                rf"/jquery-ui/{V}/"],
        "banner": [rf"jQuery UI (?:- v|v){V}"],
    },
    "jquery-migrate": {
        "label": "jQuery Migrate",
        "url": [rf"/jquery-migrate[.-]{V}(?:\.min)?\.js", rf"/jquery-migrate/{V}/", rf"/jquery-migrate@{V}/"],
        "banner": [rf"jQuery Migrate (?:- v|v){V}"],
    },
    "angularjs": {
        "label": "AngularJS",
        "url": [rf"/angular[.-]{V}(?:\.min)?\.js", rf"/angular\.js/{V}/", rf"/angularjs/{V}/", rf"/angular@{V}/",
                rf"/angular(?:\.min)?\.js\?v(?:er|ersion)?={V}"],
        "banner": [rf"AngularJS v{V}", rf"@license AngularJS v{V}"],
        "eol_below": "99.0.0",
        "eol": "AngularJS reached end-of-life on 31 Dec 2021 and receives no security fixes.",
    },
    "bootstrap": {
        "label": "Bootstrap",
        "url": [rf"/bootstrap[.-]{V}(?:\.bundle)?(?:\.min)?\.js", rf"/bootstrap/{V}/", rf"/bootstrap@{V}/",
                rf"/twitter-bootstrap/{V}/"],
        "banner": [rf"Bootstrap v{V}"],
        "eol_below": "5.0.0",
        "eol": "Bootstrap 3 and 4 are end-of-life (no security fixes).",
    },
    "lodash": {
        "label": "Lodash",
        "url": [rf"/lodash[.-]{V}(?:\.min)?\.js", rf"/lodash\.js/{V}/", rf"/lodash@{V}/", rf"/lodash/{V}/"],
        "banner": [rf"(?:lodash|Lodash)[^\n]{{0,80}}?(?:VERSION\s*=\s*|v)['\"]?{V}", rf"\bVERSION\s*=\s*['\"]{V}['\"][\s\S]{{0,200}}lodash"],
    },
    "underscore": {
        "retire": "underscore.js",
        "label": "Underscore.js",
        "url": [rf"/underscore[.-]{V}(?:\.min)?\.js", rf"/underscore\.js/{V}/", rf"/underscore@{V}/"],
        "banner": [rf"Underscore\.js {V}"],
    },
    "moment": {
        "retire": "moment.js",
        "label": "Moment.js",
        "url": [rf"/moment[.-]{V}(?:\.min)?\.js", rf"/moment\.js/{V}/", rf"/moment@{V}/"],
        "banner": [rf"//! moment\.js\s*\n//! version : {V}", rf"moment\.js[\s\S]{{0,60}}?version\s*:\s*{V}"],
    },
    "handlebars": {
        "label": "Handlebars",
        "url": [rf"/handlebars[.-]v?{V}(?:\.min)?\.js", rf"/handlebars\.js/{V}/", rf"/handlebars@{V}/"],
        "banner": [rf"Handlebars(?:\.js)? v{V}", rf"@license handlebars v{V}"],
    },
    "vue": {
        "label": "Vue.js",
        "url": [rf"/vue[.-]{V}(?:\.min)?\.js", rf"/vue/{V}/", rf"/vue@{V}/"],
        "banner": [rf"Vue\.js v{V}"],
        "eol_below": "3.0.0",
        "eol": "Vue 2 reached end-of-life on 31 Dec 2023.",
    },
    "react": {
        "label": "React",
        "url": [rf"/react[.-]{V}(?:\.production)?(?:\.min)?\.js", rf"/react/{V}/", rf"/react@{V}/"],
        "banner": [rf"@license React v{V}", rf"React v{V}"],
    },
    "dompurify": {
        "retire": "DOMPurify",
        "label": "DOMPurify",
        "url": [rf"/purify[.-]{V}(?:\.min)?\.js", rf"/dompurify/{V}/", rf"/dompurify@{V}/"],
        "banner": [rf"DOMPurify {V}", rf"@license DOMPurify {V}"],
    },
    "knockout": {
        "label": "Knockout",
        "url": [rf"/knockout[.-]{V}(?:\.min)?\.js", rf"/knockout/{V}/", rf"/knockout@{V}/"],
        "banner": [rf"Knockout JavaScript library v{V}"],
    },
    "ember": {
        "label": "Ember.js",
        "url": [rf"/ember[.-]{V}(?:\.prod|\.min)*\.js", rf"/ember\.js/{V}/", rf"/ember-source@{V}/"],
        "banner": [rf"Ember - JavaScript Application Framework[\s\S]{{0,300}}?@version\s+{V}"],
    },
    "backbone": {
        "retire": "backbone.js",
        "label": "Backbone.js",
        "url": [rf"/backbone[.-]{V}(?:\.min)?\.js", rf"/backbone\.js/{V}/", rf"/backbone@{V}/"],
        "banner": [rf"Backbone\.js {V}"],
    },
    "prototype": {
        "retire": "prototypejs",
        "label": "Prototype.js",
        "url": [rf"/prototype[.-]{V}(?:\.\d+)?(?:\.min)?\.js", rf"/prototype/{V}(?:\.\d+)?/"],
        "banner": [rf"Prototype JavaScript framework, version {V}"],
        "eol_below": "99.0.0",
        "eol": "Prototype.js is unmaintained since 2015.",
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


_KEY_BY_RETIRE = {v.get("retire", k): k for k, v in LIBRARIES.items()}
_SEVERITY = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH,
             "critical": Severity.HIGH}   # client-side exposure: capped at HIGH (retire.js value kept in data)
_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def retire_name(lib: str) -> str:
    return LIBRARIES.get(lib, {}).get("retire", lib)


def _normalise(lib_or_component: str) -> str:
    """Our key for a curated library, else the retire.js component name."""
    return lib_or_component if lib_or_component in LIBRARIES else _KEY_BY_RETIRE.get(lib_or_component, lib_or_component)


def detect_all_from_url(url: str) -> list[tuple[str, str, str]]:
    """[(key, version, detection)] from curated patterns and retire.js uri/filename extractors."""
    out = [(lib, v, "url") for lib, v in detect_from_url(url)]
    out += [(_normalise(d["component"]), d["version"], d["detection"]) for d in _retire.repository().scan_uri(url)]
    return _dedupe(out)


def detect_all_from_content(text: str) -> list[tuple[str, str, str]]:
    out = [(lib, v, "banner") for lib, v in detect_from_content(text)]
    out += [(_normalise(d["component"]), d["version"], d["detection"]) for d in _retire.repository().scan_content(text)]
    return _dedupe(out)


def _dedupe(items: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    seen, out = set(), []
    for lib, v, how in items:
        if (lib, v) not in seen:
            seen.add((lib, v))
            out.append((lib, v, how))
    return out


def vulnerabilities(lib: str, version: str) -> list[dict[str, Any]]:
    """Affecting retire.js entries, normalised: ids, severity, summary, below, at_or_above, cwe, info."""
    out = []
    for v in _retire.repository().vulnerabilities(retire_name(lib), version):
        ident = v.get("identifiers") or {}
        ids = list(ident.get("CVE") or [])
        if not ids and ident.get("githubID"):
            ids = [ident["githubID"]]
        out.append({"ids": ids, "severity": v.get("severity") or "medium",
                    "summary": str(ident.get("summary") or "see references")[:300],
                    "below": v.get("below"), "at_or_above": v.get("atOrAbove"), "cwe": v.get("cwe") or [],
                    "ghsa": ident.get("githubID"), "info": (v.get("info") or [])[:5]})
    return out


def assess(lib: str, version: str) -> dict[str, Any]:
    """Severity + details for one detected library version (pure)."""
    lib = _normalise(lib)
    info = LIBRARIES.get(lib, {})
    vulns = vulnerabilities(lib, version)
    eol = bool(info.get("eol_below") and version_in_range(version, info["eol_below"]))
    worst = max((v["severity"] for v in vulns), key=lambda x: _SEV_RANK.get(x, 2), default=None)
    if vulns:
        sev = _SEVERITY.get(worst, Severity.MEDIUM)
    elif eol:
        sev = Severity.LOW
    else:
        sev = None
    ids = sorted({i for v in vulns for i in v["ids"] if i.startswith("CVE-")})
    return {"library": info.get("label", retire_name(lib)), "key": lib, "component": retire_name(lib),
            "npm": _retire.repository().npm_name(retire_name(lib)), "version": version,
            "vulnerable": bool(vulns), "eol": eol, "eol_note": info.get("eol") if eol else None,
            "max_severity": worst, "max_cvss": None, "cves": ids, "vulns": vulns,
            "severity": sev.name if sev else None, "_sev": sev}


@register
class JsLibraries(BaseModule):
    name = "js_libraries"
    label = "Vulnerable JavaScript Libraries"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Detects JavaScript library versions from script URLs and same-origin file banners and matches "
                   "them offline against the bundled retire.js vulnerability database.")
    order = 80

    def run(self):
        r, page = main_page_parsed(self.ctx)
        detections: dict[tuple[str, str], list[str]] = {}
        methods: dict[tuple[str, str], set[str]] = {}

        def note(lib: str, ver: str, how: str, where: str) -> None:
            detections.setdefault((lib, ver), []).append(where)
            methods.setdefault((lib, ver), set()).add(how)

        scripts = []
        for t in page.find("script"):
            src = t.attrs.get("src", "").strip()
            if src:
                scripts.append(resolve(r.url, src))
            elif t.text:
                for lib, ver, how in detect_all_from_content(t.text):
                    note(lib, ver, how, "inline script")
        same = []
        for u in scripts[:60]:
            for lib, ver, how in detect_all_from_url(u):
                note(lib, ver, how, u)
            if u.startswith(("http://", "https://")) and same_origin(u, r.url) and len(same) < 15:
                same.append(u)
        for u in same:
            self.ctx.check_cancelled()
            resp = fetch_script(self.ctx, u)
            if resp is None or resp.status != 200:
                continue
            for lib, ver, how in detect_all_from_content(resp.text):
                note(lib, ver, how, f"{u} (file content)")

        results = []
        for (lib, ver), where in sorted(detections.items()):
            a = assess(lib, ver)
            a["sources"] = list(dict.fromkeys(where))[:5]
            a["detection"] = sorted(methods[(lib, ver)])
            sev = a.pop("_sev")
            results.append(a)
            if sev is None:
                continue
            if a["vulnerable"]:
                lines = [f"- {', '.join(v['ids']) or 'no identifier'} ({v['severity']}): {v['summary']}"
                         for v in a["vulns"][:25]]
                more = len(a["vulns"]) - 25
                refs = [NVD + c for c in a["cves"][:5]]
                refs += [x for v in a["vulns"] for x in v["info"][:1] if x.startswith("https://")][:3]
                self.add(f"Vulnerable JavaScript library: {a['library']} {ver}", sev,
                         f"{a['library']} {ver} is affected by {len(a['vulns'])} known issue(s) "
                         f"(retire.js database):\n" + "\n".join(lines)
                         + (f"\n... and {more} more" if more > 0 else "")
                         + (f"\n{a['eol_note']}" if a["eol"] else ""),
                         evidence="Detected in: " + "; ".join(a["sources"]),
                         recommendation=f"Upgrade {a['library']} to the latest release"
                                        + (" or migrate to a maintained framework." if a["eol"] else "."),
                         references=list(dict.fromkeys(refs))
                         + ["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
                            "https://github.com/RetireJS/retire.js"])
            else:
                self.add(f"End-of-life JavaScript library: {a['library']} {ver}", sev, a["eol_note"] or "",
                         evidence="Detected in: " + "; ".join(a["sources"]),
                         recommendation=f"Plan a migration away from {a['library']} {ver}.",
                         references=["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"])
        return {"libraries": results, "scripts": scripts[:60], "banners_fetched": same,
                "database": {"source": "retire.js jsrepository.json (Apache-2.0)",
                             "components": _retire.stats()["components"]}}

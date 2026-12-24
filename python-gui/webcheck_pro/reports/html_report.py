"""Self-contained HTML report. No JavaScript; all target-derived content is escaped.

The page carries a strict Content-Security-Policy: no scripts, no external loads, no inline ``style``
attributes; the single ``<style>`` block is allowed by its SHA-256 hash (CSP Level 2), so injected markup
could neither run code nor restyle the page even if escaping ever failed. ``base-uri``/``form-action``
are locked to ``'none'`` as well (``frame-ancestors`` cannot be set from a ``<meta>`` policy; the REST API
sends a ``sandbox`` CSP header with HTML downloads)."""

from __future__ import annotations

import base64
import hashlib
import html
import re
import urllib.parse
from typing import Any

from .. import __version__
from ._common import (GRADE_COLORS, MAX_DEPTH, MAX_ITEMS, SEV_COLORS, SEVERITIES, norm_sev, strip_controls,
                      to_report_dict, truncate)

_URL_RE = re.compile(r"^https?://[^\s<>\"'`\x00-\x1f\x7f]{1,2048}$", re.I)


def esc(v: Any) -> str:
    return html.escape(strip_controls(str(v)), quote=True)


def safe_link(url: Any, text: Any = None) -> str:
    """<a> only for well-formed http(s) URLs; anything else is rendered as escaped text."""
    s = str(url).strip()
    label = esc(truncate(text if text is not None else s, 300))
    if _URL_RE.match(s):
        try:
            p = urllib.parse.urlsplit(s)
        except ValueError:
            return label
        if p.scheme.lower() in ("http", "https") and p.netloc:
            return f'<a href="{esc(s)}" rel="noopener noreferrer nofollow" target="_blank">{label}</a>'
    return label


def _value(v: Any, depth: int = 0) -> str:
    if depth > MAX_DEPTH:
        return '<span class="muted">… (nesting too deep)</span>'
    if v is None:
        return '<span class="muted">—</span>'
    if isinstance(v, bool):
        return f'<span class="bool">{"yes" if v else "no"}</span>'
    if isinstance(v, (int, float)):
        return esc(v)
    if isinstance(v, str):
        if not v:
            return '<span class="muted">(empty)</span>'
        if _URL_RE.match(v.strip()):
            return safe_link(v)
        t = truncate(v)
        cls = ' class="pre"' if "\n" in t or len(t) > 120 else ""
        return f"<span{cls}>{esc(t)}</span>"
    if isinstance(v, dict):
        if not v:
            return '<span class="muted">(none)</span>'
        items = list(v.items())
        rows = "".join(f"<tr><th>{esc(truncate(k, 200))}</th><td>{_value(val, depth + 1)}</td></tr>"
                       for k, val in items[:MAX_ITEMS])
        more = (f'<tr><td colspan="2" class="muted">… {len(items) - MAX_ITEMS} more keys</td></tr>'
                if len(items) > MAX_ITEMS else "")
        return f'<table class="kv">{rows}{more}</table>'
    if isinstance(v, (list, tuple, set)):
        v = list(v)
        if not v:
            return '<span class="muted">(none)</span>'
        if all(isinstance(x, dict) for x in v[:MAX_ITEMS]) and len(v) > 1:
            keys: list[str] = []
            for x in v[:MAX_ITEMS]:
                for k in x:
                    if k not in keys and len(keys) < 12:
                        keys.append(k)
            head = "".join(f"<th>{esc(truncate(k, 200))}</th>" for k in keys)
            body = "".join("<tr>" + "".join(f"<td>{_value(x.get(k), depth + 1)}</td>" for k in keys) + "</tr>"
                           for x in v[:MAX_ITEMS])
            more = (f'<tr><td colspan="{len(keys)}" class="muted">… {len(v) - MAX_ITEMS} more rows</td></tr>'
                    if len(v) > MAX_ITEMS else "")
            return f'<div class="scroll"><table class="grid"><tr>{head}</tr>{body}{more}</table></div>'
        lis = "".join(f"<li>{_value(x, depth + 1)}</li>" for x in v[:MAX_ITEMS])
        more = f'<li class="muted">… {len(v) - MAX_ITEMS} more items</li>' if len(v) > MAX_ITEMS else ""
        return f"<ul>{lis}{more}</ul>"
    return esc(truncate(v))


def _sev_badge(sev: str) -> str:
    return f'<span class="sev sev-{sev.lower()}">{esc(sev.capitalize())}</span>'


def _finding_row(f: dict) -> str:
    sev = norm_sev(f.get("severity"))
    parts = []
    for key, label in (("description", "Description"), ("recommendation", "Recommendation")):
        if f.get(key):
            parts.append(f"<p><b>{label}:</b> {esc(truncate(f[key]))}</p>")
    if f.get("evidence"):
        parts.append(f'<p><b>Evidence:</b></p><pre>{esc(truncate(f["evidence"]))}</pre>')
    refs = f.get("references") or []
    if isinstance(refs, list) and refs:
        parts.append("<p><b>References:</b></p><ul>" +
                     "".join(f"<li>{safe_link(r)}</li>" for r in refs[:50]) + "</ul>")
    body = "".join(parts) or '<p class="muted">No further details.</p>'
    return (f"<tr><td>{_sev_badge(sev)}</td><td>{esc(truncate(f.get('module', ''), 100))}</td>"
            f"<td><details><summary>{esc(truncate(f.get('title', ''), 500))}</summary>{body}</details></td></tr>")


_CSS = """
:root{--bg:#f6f8fa;--card:#fff;--fg:#1f2328;--muted:#656d76;--border:#d0d7de;--accent:#0969da;--th:#f0f3f6}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#161b22;--fg:#e6edf3;--muted:#8d96a0;
--border:#30363d;--accent:#4493f8;--th:#1c2128}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1200px;margin:0 auto;padding:24px}
header{display:flex;gap:24px;align-items:center;flex-wrap:wrap;background:var(--card);border:1px solid var(--border);
border-radius:12px;padding:20px 24px}
header h1{margin:0 0 4px;font-size:22px}.meta{color:var(--muted);font-size:13px}.meta b{color:var(--fg)}
.grade{width:88px;height:88px;border-radius:50%;display:flex;flex-direction:column;align-items:center;
justify-content:center;color:#fff;font-weight:700;flex:none}.grade .g{font-size:36px;line-height:1}
.grade .s{font-size:12px;opacity:.9}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:12px 16px;
border-top:4px solid var(--c)}.card .n{font-size:26px;font-weight:700}.card .l{color:var(--muted)}
section{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 20px;margin:16px 0}
h2{font-size:18px;margin:0 0 12px}h3{font-size:15px;margin:0}
table{border-collapse:collapse;width:100%}th,td{border:1px solid var(--border);padding:6px 8px;text-align:left;
vertical-align:top;overflow-wrap:anywhere}th{background:var(--th);font-weight:600}
table.kv>tbody>tr>th,table.kv>tr>th{width:22%;white-space:nowrap}
.findings td:first-child{width:90px}.findings td:nth-child(2){width:150px}
.sev{display:inline-block;color:#fff;border-radius:999px;padding:1px 10px;font-size:12px;font-weight:600}
details summary{cursor:pointer;font-weight:500}details[open] summary{margin-bottom:6px}
pre,.pre{white-space:pre-wrap;word-break:break-word;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:var(--th);padding:8px;border-radius:6px;margin:4px 0;max-height:400px;overflow:auto}
ul{margin:0;padding-left:20px}.muted{color:var(--muted)}.scroll{overflow-x:auto}a{color:var(--accent)}
.mod{border:1px solid var(--border);border-radius:10px;margin:10px 0}
.mod>summary{padding:10px 14px;display:flex;gap:10px;align-items:center}.mod>div{padding:0 14px 14px}
.tag{font-size:11px;border:1px solid var(--border);border-radius:999px;padding:0 8px;color:var(--muted)}
.err{color:#da3633}footer{color:var(--muted);font-size:12px;text-align:center;margin:24px 0}
.grade-x{background:#6e7781}
"""
# colour classes instead of inline style attributes (which a hash-based CSP would block)
_CSS += "".join(f".sev-{s.lower()}{{background:{c}}}.card-{s.lower()}{{--c:{c}}}" for s, c in SEV_COLORS.items())
_CSS += "".join(f".grade-{g.lower()}{{background:{c}}}" for g, c in GRADE_COLORS.items()) + "\n"
STYLE_HASH = "sha256-" + base64.b64encode(hashlib.sha256(_CSS.encode("utf-8")).digest()).decode("ascii")
CSP = f"default-src 'none'; style-src '{STYLE_HASH}'; img-src data:; base-uri 'none'; form-action 'none'"


def render_html(report: Any) -> str:
    d = to_report_dict(report)
    grade = d["grade"]
    counts = d["severity_counts"]
    findings = d["findings"]
    results = d["results"]

    cards = "".join(
        f'<div class="card card-{s.lower()}"><div class="n">{int(counts.get(s, 0))}</div>'
        f'<div class="l">{s.capitalize()}</div></div>' for s in SEVERITIES)

    if findings:
        ftable = ('<table class="findings"><tr><th>Severity</th><th>Module</th><th>Finding</th></tr>' +
                  "".join(_finding_row(f) for f in findings[:2000]) + "</table>")
    else:
        ftable = '<p class="muted">No findings.</p>'

    ok_mods, skipped, errored = [], [], []
    for r in results:
        if r.get("error"):
            errored.append(r)
        elif r.get("skipped"):
            skipped.append(r)
        else:
            ok_mods.append(r)

    def mod_section(r: dict) -> str:
        label = r.get("label") or r.get("module") or "?"
        nf = len(r.get("findings") or [])
        dur = r.get("duration")
        dur_s = f"{dur:.2f}s" if isinstance(dur, (int, float)) and not isinstance(dur, bool) else ""
        data = r.get("data")
        body = _value(data) if data else '<span class="muted">No data.</span>'
        return (f'<details class="mod" open><summary><h3>{esc(truncate(label, 200))}</h3>'
                f'<span class="tag">{esc(truncate(r.get("category", ""), 50))}</span>'
                f'<span class="tag">{nf} finding{"s" if nf != 1 else ""}</span>'
                f'<span class="tag">{esc(dur_s)}</span></summary><div>{body}</div></details>')

    def by_cat(cat: str) -> str:
        mods = [r for r in ok_mods if str(r.get("category", "")) == cat]
        return "".join(mod_section(r) for r in mods)

    other = [r for r in ok_mods if str(r.get("category", "")) not in ("recon", "security")]
    mods_html = ""
    for title, content in (("Reconnaissance", by_cat("recon")), ("Security", by_cat("security")),
                           ("Other", "".join(mod_section(r) for r in other))):
        if content:
            mods_html += f"<section><h2>{title}</h2>{content}</section>"

    def status_list(items: list[dict], key: str, cls: str) -> str:
        return "<table><tr><th>Module</th><th>Reason</th></tr>" + "".join(
            f'<tr><td>{esc(truncate(r.get("label") or r.get("module", ""), 200))}</td>'
            f'<td class="{cls}">{esc(truncate(r.get(key, ""), 500))}</td></tr>' for r in items) + "</table>"

    extra = ""
    if errored:
        extra += f"<section><h2>Errored modules ({len(errored)})</h2>{status_list(errored, 'error', 'err')}</section>"
    if skipped:
        extra += f"<section><h2>Skipped modules ({len(skipped)})</h2>{status_list(skipped, 'skipped', 'muted')}</section>"

    title = f"WebCheck Pro report – {truncate(d['host'] or d['target'], 200)}"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{esc(title)}</title>
<style>{_CSS}</style>
</head>
<body><div class="wrap">
<header>
<div class="grade grade-{grade.lower() if grade in GRADE_COLORS else 'x'}"><span class="g">{esc(grade)}</span>
<span class="s">{int(d['score'])}/100</span></div>
<div><h1>WebCheck Pro security report</h1>
<div class="meta"><b>Target:</b> {esc(truncate(d['target'], 500))} &nbsp;·&nbsp; <b>Host:</b> {esc(truncate(d['host'], 300))}
&nbsp;·&nbsp; <b>Profile:</b> {esc(truncate(d['profile'], 50))}</div>
<div class="meta"><b>Started:</b> {esc(truncate(d['started_at'], 50))} &nbsp;·&nbsp; <b>Finished:</b> {esc(truncate(d['finished_at'], 50))}
&nbsp;·&nbsp; <b>Modules:</b> {len(results)} ({len(ok_mods)} ok, {len(errored)} errored, {len(skipped)} skipped)</div>
</div>
</header>
<div class="cards">{cards}</div>
<section><h2>Findings ({len(findings)})</h2>{ftable}</section>
{mods_html}
{extra}
<footer>Generated by WebCheck Pro {esc(__version__)}. Only scan systems you own or are explicitly authorised to test.
Results are automated and may contain false positives – verify before acting.</footer>
</div></body>
</html>
"""

"""Report rendering tests – especially escaping of attacker-controlled content."""

from __future__ import annotations

import json
import re

import pytest

from webcheck_pro import reports
from webcheck_pro.reports import html_report
from webcheck_pro.core.models import Category, Finding, ModuleResult, ScanReport, Severity

XSS = '<script>alert("x")</script><img src=x onerror=alert(1)>'
ATTR = '" onmouseover="alert(1)'


def make_report() -> ScanReport:
    f1 = Finding(title=f"Reflected {XSS}", severity=Severity.HIGH, description=f"desc {XSS}",
                 evidence=f"GET /?q={XSS} {ATTR}", recommendation="Fix | it `now`",
                 references=["javascript:alert(1)", "https://owasp.org/x?a=1&b=2", f"https://e.com/{ATTR}"],
                 module="xss")
    f2 = Finding(title="Weak | pipe `tick` <b>bold</b>", severity=Severity.CRITICAL, module="xss")
    f3 = Finding(title="Info thing", severity=Severity.INFO, module="hdr")
    data = {
        XSS: XSS,
        "link_js": "javascript:alert(document.cookie)",
        "link_data": "data:text/html,<script>alert(1)</script>",
        "link_ok": "https://example.com/?a=1&b=<2>",
        "nested": {"list": [XSS, {"k": ATTR}], "deep": {"a": {"b": {"c": [1, 2, True, None]}}}},
        "rows": [{"name": XSS, "v": 1}, {"name": "b", "v": 2}],
        "long": "A" * 10000,
        "many": list(range(1000)),
    }
    return ScanReport(
        target=f"https://evil.test/{XSS}", host=f"evil.test{ATTR}", profile="standard",
        started_at="2026-01-01T00:00:00", finished_at="2026-01-01T00:01:00",
        results=[
            ModuleResult("xss", f"XSS {XSS}", Category.SECURITY, data=data, findings=[f1, f2], duration=1.2),
            ModuleResult("hdr", "Headers", Category.RECON, data={"server": "nginx"}, findings=[f3]),
            ModuleResult("err", "Errored", Category.RECON, error=f"boom {XSS}"),
            ModuleResult("skp", "Skipped", Category.SECURITY, skipped=f"nope {XSS}"),
        ])


def _no_raw_payload(text: str) -> None:
    low = text.lower()
    assert "<script" not in low
    assert "<img" not in low
    assert 'href="javascript:' not in low and "href='javascript:" not in low
    assert 'href="data:' not in low
    assert ' onmouseover="alert' not in low


@pytest.mark.parametrize("as_dict", [False, True])
def test_html_escapes_everything(as_dict):
    rep = make_report()
    out = reports.render_html(rep.to_dict() if as_dict else rep)
    _no_raw_payload(out)
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in out
    # CSP present, no javascript at all
    assert f'<meta http-equiv="Content-Security-Policy" content="{html_report.CSP}">' in out
    assert "'unsafe-inline'" not in html_report.CSP
    tags = re.findall(r"<[a-zA-Z][^>]*>", out)
    for t in tags:
        assert not re.search(r"\son[a-z]+\s*=", t, re.I), t
        assert not re.search(r"\sstyle\s*=", t, re.I), t          # hash-based CSP: no inline styles
    # safe links only for http(s)
    hrefs = re.findall(r'href="([^"]*)"', out)
    assert hrefs, "expected https links to be rendered"
    assert all(h.startswith(("http://", "https://")) for h in hrefs)
    assert 'href="https://owasp.org/x?a=1&amp;b=2"' in out
    assert "javascript:alert(1)" in out          # shown as text
    # structure
    for s in ("Critical", "High", "Medium", "Low", "Info"):
        assert s in out
    assert out.index("Weak | pipe") < out.index("Reflected")      # sorted by severity
    assert "<details" in out and "Skipped modules" in out and "Errored modules" in out
    assert "truncated" in out and "more items" in out
    assert "authorised" in out
    assert out.count("<html") == 1


def test_html_handles_hostile_dict_shapes():
    out = reports.render_html({"target": XSS, "results": [
        {"module": XSS, "label": None, "category": XSS, "data": {"a": [[[[[[[[[[["deep"]]]]]]]]]]]},
         "findings": [{"title": XSS, "severity": "BOGUS", "references": "notalist"}], "duration": "x"},
        "notadict"], "findings": None, "score": "100", "grade": XSS})
    _no_raw_payload(out)
    assert "nesting too deep" in out
    assert ">F<" in out or ">A<" in out


def test_markdown_escaping():
    md = reports.render_markdown(make_report())
    # outside fenced code blocks (which are literal) no raw HTML may appear
    outside = re.sub(r"^(`{3,})text\n.*?\n\1$", "", md, flags=re.M | re.S)
    assert "<script" not in outside.lower() and "<b>" not in outside and "<img" not in outside
    assert "&lt;script&gt;" in md
    table_rows = [ln for ln in md.splitlines() if ln.startswith("| ") and "Weak" in ln]
    assert table_rows
    row = table_rows[0]
    # unescaped pipes only as column separators: 3 columns -> 4 separators
    assert len(re.findall(r"(?<!\\)\|", row)) == 4
    assert "\\`tick\\`" in row
    assert "Critical" in row
    # code fences survive backticks in evidence
    md2 = reports.render_markdown({"target": "t", "results": [{"module": "m", "findings": [
        {"title": "t", "severity": "LOW", "evidence": "```\n# injected heading\n```"}]}]})
    fences = re.findall(r"^(`{3,})text$", md2, re.M)
    assert fences and len(fences[0]) > 3


def test_json_roundtrip(tmp_path):
    rep = make_report()
    s = reports.to_json(rep)
    assert json.loads(s) == json.loads(json.dumps(rep.to_dict()))
    p = tmp_path / "r.json"
    reports.export(rep, str(p), "json")
    loaded = reports.load_json(str(p))
    assert loaded == json.loads(s)
    assert loaded["grade"] == rep.grade() and loaded["score"] == rep.score()
    # dicts render the same as the report object
    assert reports.render_html(loaded) == reports.render_html(rep)
    assert reports.render_markdown(loaded) == reports.render_markdown(rep)


@pytest.mark.parametrize("content", [
    "[1, 2, 3]", '"string"', "null", "42", "{not json", '{"target": "x"}', '{"results": []}',
    '{"target": "x", "results": "nope"}', '{"target": "x", "results": [1]}',
    '{"target": 5, "results": []}', '{"target": "x", "results": [], "findings": {}}', "",
])
def test_load_json_rejects_invalid(tmp_path, content):
    p = tmp_path / "bad.json"
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        reports.load_json(str(p))


def test_load_json_rejects_oversized_and_binary(tmp_path):
    p = tmp_path / "big.json"
    p.write_text('{"target": "x", "results": [], "pad": "' + "a" * 2000 + '"}', encoding="utf-8")
    with pytest.raises(ValueError, match="too large"):
        reports.load_json(str(p), max_bytes=1000)
    assert reports.load_json(str(p))["target"] == "x"
    b = tmp_path / "bin.json"
    b.write_bytes(b"\xff\xfe\x00garbage")
    with pytest.raises(ValueError):
        reports.load_json(str(b))
    with pytest.raises(ValueError):
        reports.load_json(str(tmp_path / "missing.json"))
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    with pytest.raises(ValueError):
        reports.load_json(str(deep))
    assert reports.MAX_JSON_BYTES == 50 * 1024 * 1024


def test_export_picks_format(tmp_path):
    rep = make_report()
    for name, marker in (("r.html", "<!DOCTYPE html>"), ("r.htm", "<!DOCTYPE html>"),
                         ("r.md", "# WebCheck Pro report"), ("r.json", '"target"'), ("r.txt", '"target"')):
        p = tmp_path / name
        reports.export(rep, str(p))
        assert marker in p.read_text(encoding="utf-8")
    p = tmp_path / "forced.json"
    reports.export(rep, str(p), "md")
    assert p.read_text(encoding="utf-8").startswith("# WebCheck Pro report")
    with pytest.raises(ValueError):
        reports.export(rep, str(tmp_path / "x"), "exe")
    # utf-8 output
    u = tmp_path / "u.html"
    reports.export({"target": "https://bücher.de/€", "results": []}, str(u))
    assert "bücher.de/€" in u.read_text(encoding="utf-8")


def test_rejects_non_report():
    with pytest.raises(TypeError):
        reports.render_html(["not", "a", "report"])
    with pytest.raises(TypeError):
        reports.to_json(42)

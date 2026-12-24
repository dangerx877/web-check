"""Every HTML-parsing module uses the bundled, fixed CPython tokenizer (webcheck_pro/_vendor/cpython_html), so
python.org's older 3.11/3.12 Windows/macOS builds (unfixed CVE-2025-6069: quadratic parsing of malformed
markup) cannot be used to stall scans."""

from __future__ import annotations

import pathlib
import time

import webcheck_pro
from webcheck_pro._vendor.cpython_html import HTMLParser

ROOT = pathlib.Path(webcheck_pro.__file__).parent


def test_no_module_uses_the_stdlib_html_parser():
    offenders = [str(p.relative_to(ROOT)) for p in ROOT.rglob("*.py")
                 if "_vendor" not in p.parts and "from html.parser import" in p.read_text(encoding="utf-8")]
    assert offenders == []


def test_bundled_parser_is_linear_on_malformed_markup():
    for unit in ("<a ", "<!--", "<a href='x'>", "</", "<![CDATA[", "<!", "<?"):
        def cost(n: int) -> float:
            p = HTMLParser()
            t = time.perf_counter()
            p.feed(unit * n + "!")
            p.close()
            return time.perf_counter() - t
        small, big = min(cost(5_000) for _ in range(2)), min(cost(20_000) for _ in range(2))
        assert big < 0.25 or big < 8 * small, (unit, small, big)


def test_bundled_parser_still_parses_normal_html():
    seen = []

    class P(HTMLParser):
        def handle_starttag(self, tag, attrs):
            seen.append((tag, attrs))
    p = P(convert_charrefs=True)
    p.feed('<p><a href="/x?a=1&amp;b=2">x</a><img src=i.png alt="caf&eacute;"></p>')
    p.close()
    assert seen == [("p", []), ("a", [("href", "/x?a=1&b=2")]), ("img", [("src", "i.png"), ("alt", "café")])]


def test_licence_is_bundled():
    d = ROOT / "_vendor" / "cpython_html"
    assert "PYTHON SOFTWARE FOUNDATION LICENSE" in (d / "LICENSE.txt").read_text(encoding="utf-8")

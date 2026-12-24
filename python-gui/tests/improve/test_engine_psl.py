"""Public Suffix List based registrable-domain detection (core/psl.py, Target.apex)."""

from __future__ import annotations

import pathlib
import re

import pytest

from webcheck_pro.core.psl import parse_psl, public_suffix, registrable_domain
from webcheck_pro.core.target import Target

VECTORS = pathlib.Path(__file__).parent / "engine" / "test_psl.txt"
_CALL = re.compile(r"^checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);")


def _vectors():
    out = []
    for line in VECTORS.read_text(encoding="utf-8").splitlines():
        m = _CALL.match(line.strip())
        if m:
            a, b = (None if g == "null" else g.strip("'") for g in m.groups())
            out.append((a, b))
    return out


def _official(domain):
    """The test file's semantics: input may be mixed case / unicode; leading dot is invalid."""
    if domain is None or domain.startswith("."):
        return None
    try:
        host = Target.parse(domain).host
    except ValueError:
        return None
    return registrable_domain(host)


@pytest.mark.parametrize("domain,expected", _vectors())
def test_official_vectors(domain, expected):
    exp = None
    if expected is not None:
        exp = Target.parse(expected).host if not expected.isascii() else expected.lower()
    assert _official(domain) == exp


@pytest.mark.parametrize("host,apex,icann,suffix", [
    ("alice.github.io", "alice.github.io", "github.io", "github.io"),
    ("github.io", "github.io", "github.io", "github.io"),
    ("www.example.co.uk", "example.co.uk", "example.co.uk", "co.uk"),
    ("a.b.example.com.au", "example.com.au", "example.com.au", "com.au"),
    ("foo.bar.org", "bar.org", "bar.org", "org"),
    ("bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com", "amazonaws.com", "s3.amazonaws.com"),
    ("co.uk", "co.uk", "co.uk", "co.uk"),
    ("www.city.kawasaki.jp", "city.kawasaki.jp", "city.kawasaki.jp", "kawasaki.jp"),   # exception rule
    ("a.b.kawasaki.jp", "a.b.kawasaki.jp", "a.b.kawasaki.jp", "b.kawasaki.jp"),     # wildcard rule
    ("intranet.test", "intranet.test", "intranet.test", "test"),                     # default rule
    ("www.bücher.de", "xn--bcher-kva.de", "xn--bcher-kva.de", "de"),
])
def test_target_apex(host, apex, icann, suffix):
    t = Target.parse(host)
    assert (t.apex, t.icann_apex, t.public_suffix) == (apex, icann, suffix)


def test_ips_and_single_labels():
    assert Target.parse("1.2.3.4").apex == "1.2.3.4" and Target.parse("1.2.3.4").public_suffix == ""
    assert Target.parse("localhost").apex == "localhost"


def test_parser_sections_and_idn_rules():
    rules = parse_psl("// ===BEGIN ICANN DOMAINS===\ncom\n*.ck\n!www.ck\n公司.cn\n// ===END ICANN DOMAINS===\n"
                      "// ===BEGIN PRIVATE DOMAINS===\nblogspot.com\n// ===END PRIVATE DOMAINS===\n")
    assert registrable_domain("a.b.blogspot.com", rules=rules) == "b.blogspot.com"
    assert registrable_domain("a.b.blogspot.com", include_private=False, rules=rules) == "blogspot.com"
    assert public_suffix("x.y.ck", rules=rules) == "y.ck" and public_suffix("www.ck", rules=rules) == "ck"
    assert public_suffix("a.xn--55qx5d.cn", rules=rules) == "xn--55qx5d.cn"
    assert registrable_domain("com", rules=rules) is None


def test_bundled_list_is_complete():
    text = (pathlib.Path(__import__("webcheck_pro").__file__).parent / "core" / "data" /
            "public_suffix_list.txt").read_text(encoding="utf-8")
    assert "===BEGIN PRIVATE DOMAINS===" in text and "Mozilla Public" in text
    assert len(parse_psl(text).normal) > 9000

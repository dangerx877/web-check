"""Subdomain discovery: CT parsing, scope, passive sources, wildcard filtering, wordlist gating (offline)."""

from __future__ import annotations

import json
import threading
import time

import httpx
import pytest

from webcheck_pro.core.context import Response, ScanConfig
from webcheck_pro.core.models import Intrusiveness
from webcheck_pro.core.target import Target
from webcheck_pro.modules.recon import subdomains as sd


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(sd, "polite_sleep", lambda ctx, s: None)
    monkeypatch.setattr("webcheck_pro.modules._util._sleep", lambda ctx, s: None)


# ------------------------------------------------------------------ fake scan context --
class FakeCtx:
    """Minimal ScanContext stand-in: canned HTTP responses by URL prefix and a DNS table."""

    def __init__(self, url="https://www.example.com/", http=None, dns_table=None, wildcard=None,
                 config=None):
        self.target = Target.parse(url)
        self.config = config or ScanConfig()
        self.cancel_event = threading.Event()
        self.http = http or {}
        self.dns_table = dns_table or {}
        self.wildcard = wildcard or {}       # zone -> {"A": [...]} answer for any unknown name under zone
        self.urls: list[str] = []
        self.dns_queries: list[tuple[str, str]] = []
        self._memo: dict = {}
        self._lock = threading.Lock()

    def check_cancelled(self):
        pass

    def log(self, msg):
        pass

    def memo(self, key, factory):
        with self._lock:
            if key in self._memo:
                return self._memo[key]
        v = factory()
        with self._lock:
            return self._memo.setdefault(key, v)

    def get(self, url, headers=None, max_body=None, verify=None, **kw):
        with self._lock:
            self.urls.append(url)
        for prefix, (status, body) in self.http.items():
            if url.startswith(prefix):
                text = body if isinstance(body, str) else json.dumps(body)
                return Response(url=url, status=status, headers=httpx.Headers({}), text=text,
                                content=text.encode(), elapsed_ms=1.0)
        raise httpx.ConnectError("blocked in test")

    def dns(self, name, rtype):
        with self._lock:
            self.dns_queries.append((name, rtype))
        rec = self.dns_table.get(name)
        if rec is not None:
            return list(rec.get(rtype, []))
        for zone, ans in self.wildcard.items():
            if name.endswith("." + zone):
                return list(ans.get(rtype, []))
        return []


CRTSH = [
    {"common_name": "www.example.com", "name_value": "example.com\nwww.example.com"},
    {"common_name": "*.dev.example.com", "name_value": "*.dev.example.com\r\nAPI.Example.com."},
    {"common_name": "mail.example.com",
     "name_value": "mail.example.com\nhostmaster@example.com\nevil.com\nexample.com.evil.net\nbad_*x.example.com"},
    {"common_name": "x", "name_value": "a.b.*.example.com\n10.0.0.1\nwww.example.com"},
]


# ------------------------------------------------------------------ parsing --
def test_crtsh_parsing_handles_wildcards_crlf_emails_and_scope():
    names = sd.parse_crtsh(CRTSH, "example.com")
    assert names == ["api.example.com", "dev.example.com", "mail.example.com", "www.example.com"]
    assert not any("@" in n for n in names)          # e-mail SANs never become hosts


def test_crtsh_rejects_non_list_and_caps_rows():
    with pytest.raises(RuntimeError):
        sd.parse_crtsh({"error": "x"}, "example.com")
    rows = [{"name_value": f"h{i}.example.com"} for i in range(sd.MAX_RAW_ROWS + 50)]
    assert len(sd.parse_crtsh(rows, "example.com")) == sd.MAX_NAMES


def test_idn_names_are_converted_to_punycode():
    assert sd.normalize_names(["bücher.example.com"], "example.com") == ["xn--bcher-kva.example.com"]


def test_name_list_parser_for_anubis_and_subdomain_center():
    assert sd.parse_name_list(["A.example.com", "x.other.org", 5, "*.b.example.com"], "example.com", "anubis") \
        == ["a.example.com", "b.example.com"]
    assert sd.parse_name_list(None, "example.com") == []
    with pytest.raises(RuntimeError, match="anubis: rate limited"):
        sd.parse_name_list({"error": "rate limited"}, "example.com", "anubis")
    with pytest.raises(RuntimeError):
        sd.parse_name_list("oops", "example.com")


def test_certspotter_ignores_malformed_rows():
    data = [{"dns_names": "not-a-list"}, {"dns_names": ["a.example.com"]}, "junk"]
    assert sd.parse_certspotter(data, "example.com") == ["a.example.com"]


def test_merge_sources_keeps_provenance():
    names, prov = sd.merge_sources({"crt.sh": ["a.example.com", "b.example.com"],
                                    "anubis": ["b.example.com", "c.example.com"]}, "example.com")
    assert names == ["a.example.com", "b.example.com", "c.example.com"]
    assert prov["b.example.com"] == ["anubis", "crt.sh"] and prov["a.example.com"] == ["crt.sh"]


def test_normalize_is_linear_on_hostile_input():
    t = time.perf_counter()
    sd.normalize_names(["a" * 200_000, "-" * 200_000 + ".example.com", ("x." * 100_000) + "example.com",
                        "\n" * 200_000], "example.com")
    assert time.perf_counter() - t < 2.0


# ------------------------------------------------------------------ scope --
@pytest.mark.parametrize("url,scope", [
    ("https://www.example.com", "example.com"),
    ("https://shop.example.co.uk", "example.co.uk"),
    ("https://alice.github.io", "alice.github.io"),
    ("https://docs.alice.github.io", "alice.github.io"),
    ("https://my-app.herokuapp.com", "my-app.herokuapp.com"),
    ("https://github.io", "github.io"),
])
def test_scope_domain_on_shared_hosting(url, scope):
    assert sd.scope_domain(Target.parse(url)) == scope


# ------------------------------------------------------------------ wildcard --
def test_is_wildcard_answer():
    wild = {"a": ["192.0.2.10"], "cname": []}
    assert sd.is_wildcard_answer({"a": ["192.0.2.10"], "cname": []}, wild)
    assert not sd.is_wildcard_answer({"a": ["192.0.2.11"], "cname": []}, wild)
    assert not sd.is_wildcard_answer({"a": [], "cname": []}, wild)
    assert not sd.is_wildcard_answer({"a": ["192.0.2.10"], "cname": []}, None)
    wc = {"a": ["198.51.100.1"], "cname": ["lb.provider.test"]}
    assert sd.is_wildcard_answer({"a": ["198.51.100.7"], "cname": ["lb.provider.test"]}, wc)
    assert not sd.is_wildcard_answer({"a": ["198.51.100.1"], "cname": ["own.example.com"]}, wc)


def test_resolve_names_marks_wildcard_answers():
    ctx = FakeCtx(dns_table={"real.example.com": {"A": ["192.0.2.1"]},
                             "dev.example.com": {"CNAME": ["app.paas.test."], "A": ["203.0.113.5"]}},
                  wildcard={"example.com": {"A": ["192.0.2.99"]}})
    res = sd.resolve_names(ctx, ["real.example.com", "dev.example.com", "ghost.example.com"])
    assert not res["real.example.com"].get("wildcard")
    assert not res["dev.example.com"].get("wildcard")
    assert res["ghost.example.com"]["a"] == ["192.0.2.99"] and res["ghost.example.com"]["wildcard"]


def test_resolve_without_wildcard_and_aaaa_only():
    ctx = FakeCtx(dns_table={"v6.example.com": {"AAAA": ["2001:db8::1"]}, "a.example.com": {"A": ["192.0.2.1"]}})
    res = sd.resolve_names(ctx, ["v6.example.com", "a.example.com", "gone.example.com"])
    assert res["v6.example.com"]["aaaa"] == ["2001:db8::1"] and not res["v6.example.com"].get("wildcard")
    assert res["gone.example.com"] == {"a": [], "cname": []}


# ------------------------------------------------------------------ collection --
def _sources_ok():
    return {
        "https://crt.sh/": (200, CRTSH),
        "https://api.hackertarget.com/": (200, "ns1.example.com,192.0.2.53\nexample.com,192.0.2.1\n"),
        "https://anubisdb.com/": (200, ["shop.example.com", "unrelated.test"]),
        "https://api.subdomain.center/": (200, ["status.example.com"]),
    }


def test_collect_uses_all_keyless_sources_and_records_provenance():
    ctx = FakeCtx(http=_sources_ok())
    info = sd.collect_subdomains(ctx)
    assert info["applicable"] and info["scope"] == "example.com"
    assert set(info["sources"]) == {"crt.sh", "hackertarget", "anubis", "subdomain.center"}
    assert {"ns1.example.com", "shop.example.com", "status.example.com", "www.example.com"} <= set(info["names"])
    assert "unrelated.test" not in info["names"]
    assert info["provenance"]["shop.example.com"] == ["anubis"]
    assert not any("certspotter" in u for u in ctx.urls)      # only a fallback for crt.sh
    crt = next(u for u in ctx.urls if u.startswith("https://crt.sh/"))
    assert "q=%25.example.com" in crt and "output=json" in crt and "deduplicate=Y" in crt
    assert info["wordlist_used"] is False
    assert not any(q[0].startswith("www.example.com") for q in ctx.dns_queries)   # no brute force


def test_certspotter_fallback_when_crtsh_fails():
    http = _sources_ok()
    http["https://crt.sh/"] = (503, "busy")
    http["https://api.certspotter.com/"] = (200, [{"dns_names": ["cs.example.com"]}])
    ctx = FakeCtx(http=http)
    info = sd.collect_subdomains(ctx)
    assert "crt.sh" in info["errors"] and info["sources"]["certspotter"] == 1
    assert "cs.example.com" in info["names"]


def test_shared_hosting_target_is_scoped_to_own_site():
    http = {"https://crt.sh/": (200, [{"name_value": "alice.github.io\nwww.alice.github.io\nbob.github.io"}])}
    ctx = FakeCtx(url="https://alice.github.io/", http=http)
    info = sd.collect_subdomains(ctx)
    assert info["scope"] == "alice.github.io" and info["names"] == ["www.alice.github.io"]
    assert any("q=%25.alice.github.io" in u for u in ctx.urls)


def test_ip_target_not_applicable():
    ctx = FakeCtx(url="http://192.0.2.1/")
    assert sd.get_subdomains(ctx) == [] and not sd.collect_subdomains(ctx)["applicable"]


def test_wordlist_only_when_authorised_and_active():
    table = {"vpn.example.com": {"A": ["192.0.2.20"]}, "api.example.com": {"A": ["192.0.2.21"]}}
    for cfg, expect in ((ScanConfig.for_profile("active", authorized=False), False),
                        (ScanConfig.for_profile("standard", authorized=True), False),
                        (ScanConfig.for_profile("active", authorized=True), True)):
        ctx = FakeCtx(http={"https://crt.sh/": (200, [])}, dns_table=table, config=cfg)
        info = sd.collect_subdomains(ctx)
        assert info["wordlist_used"] is expect
        assert ("vpn.example.com" in info["names"]) is expect
        if not expect:
            assert not any(q[0] == "vpn.example.com" for q in ctx.dns_queries)


def test_wordlist_drops_wildcard_answers():
    cfg = ScanConfig.for_profile("active", authorized=True)
    ctx = FakeCtx(http={"https://crt.sh/": (200, [])}, config=cfg,
                  dns_table={"vpn.example.com": {"A": ["192.0.2.20"]}},
                  wildcard={"example.com": {"A": ["192.0.2.99"]}})
    info = sd.collect_subdomains(ctx)
    assert info["names"] == ["vpn.example.com"]
    assert len(sd.WORDLIST) <= 100 and len(set(sd.WORDLIST)) == len(sd.WORDLIST)


def test_module_output_counts_live_without_wildcards():
    ctx = FakeCtx(http={"https://crt.sh/": (200, [{"name_value": "real.example.com\nold.example.com"}])},
                  dns_table={"real.example.com": {"A": ["192.0.2.1"]}},
                  wildcard={"example.com": {"A": ["192.0.2.99"]}})
    mod = sd.Subdomains(ctx)
    out = mod.run()
    assert out["count"] == 2 and out["live_count"] == 1 and out["wildcard_zones"] == ["example.com"]
    rows = {r["name"]: r for r in out["subdomains"]}
    assert rows["old.example.com"]["wildcard"] and rows["real.example.com"]["sources"] == ["crt.sh"]
    json.dumps(out)


def test_module_errors_when_every_source_fails():
    ctx = FakeCtx(http={}, config=ScanConfig())
    assert ctx.config.max_level == Intrusiveness.SAFE
    with pytest.raises(RuntimeError, match="all sources failed"):
        sd.Subdomains(ctx).run()

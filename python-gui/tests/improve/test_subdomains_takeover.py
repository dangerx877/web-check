"""Subdomain takeover detection: fingerprint accuracy, false-positive guards, grouping, politeness (offline)."""

from __future__ import annotations

import threading

import dns.resolver
import httpx
import pytest

from webcheck_pro.core.context import Response, ScanConfig
from webcheck_pro.core.models import Severity
from webcheck_pro.core.target import Target
from webcheck_pro.modules.security import subdomain_takeover as st
from webcheck_pro.modules.security._takeover_fingerprints import (
    EDGE,
    FINGERPRINTS,
    NOT_VULNERABLE,
    VULNERABLE,
)

A = "example.com"


def http(body="", status=200, **headers):
    return {"status": status, "body": body, "headers": {k.replace("_", "-"): v for k, v in headers.items()}}


# ------------------------------------------------------------------ fingerprint table --
def test_fingerprint_table_is_consistent():
    for fp in FINGERPRINTS:
        assert fp["status"] in (VULNERABLE, EDGE, NOT_VULNERABLE), fp
        assert fp["cname"] or fp.get("s3"), fp
        for c in fp["cname"]:
            assert c == c.lower().strip(".") and "." in c and " " not in c, c
        if fp.get("nx"):
            assert fp["status"] == VULNERABLE
        if fp["status"] == NOT_VULNERABLE:
            assert not st.has_http_conditions(fp) and not fp.get("nx")
        else:
            assert fp.get("nx") or st.has_http_conditions(fp), fp["service"]


@pytest.mark.parametrize("name,service", [
    ("foo.github.io", "GitHub Pages"),
    ("bucket.s3.amazonaws.com", "AWS S3"),
    ("bucket.s3-website-us-east-1.amazonaws.com", "AWS S3"),
    ("bucket.s3.eu-west-1.amazonaws.com", "AWS S3"),
    ("bucket.s3-website.eu-central-1.amazonaws.com", "AWS S3"),
    ("my-lb-123.us-east-1.elb.amazonaws.com", "AWS Elastic Load Balancing"),
    ("app.azurewebsites.net", "Microsoft Azure"),
    ("x.trafficmanager.net", "Microsoft Azure"),
    ("acme.zendesk.com", "Zendesk"),
    ("d111.cloudfront.net", "AWS CloudFront"),
    ("x.herokudns.com", "Heroku"),
])
def test_provider_recognition(name, service):
    assert st.match_fingerprint([name])["service"] == service


@pytest.mark.parametrize("name", [
    "cdn.s3.mycorp.com",                 # used to match the old ".s3." substring rule
    "s3-backup.example.com",             # used to match the old "s3-website"-style substring rules
    "notgithub.io.example.com", "github.io.evil.test", "mygithub.io", "www.example.com",
    "bucket-123456789012-us-east-1-an.s3.us-east-1.amazonaws.com",   # S3 account regional namespace
])
def test_no_substring_false_matches(name):
    assert st.match_fingerprint([name]) is None


def test_elastic_beanstalk_region_rule():
    assert st.eb_has_region("myapp.eu-west-1.elasticbeanstalk.com")
    assert not st.eb_has_region("myapp.elasticbeanstalk.com")
    assert not st.eb_has_region("eu-west-1.elasticbeanstalk.com")


# ------------------------------------------------------------------ classify --
def test_not_vulnerable_services_never_report_takeover():
    # Zendesk / Unbounce error pages were HIGH before; both are "Not vulnerable" upstream.
    assert st.classify("help.example.com", ["acme.zendesk.com"], False, http("Help Center Closed"), A) is None
    assert st.classify("lp.example.com", ["x.unbouncepages.com"], False,
                       http("The requested URL was not found on this server.", 404), A) is None
    v = st.classify("old.example.com", ["gone-123.us-east-1.elb.amazonaws.com"], True, None, A)
    assert v["severity"] == Severity.LOW and v["kind"] == "dangling" and v["status"] == NOT_VULNERABLE


def test_s3_needs_both_strings_and_404():
    body = "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>"
    chain = ["files.example.com.s3.amazonaws.com"]
    assert st.classify("files.example.com", chain, False, http(body, 404), A)["severity"] == Severity.HIGH
    assert st.classify("files.example.com", chain, False, http(body, 200), A) is None
    assert st.classify("files.example.com", chain, False, http("<Code>NoSuchBucket</Code>", 404), A) is None
    assert st.classify("files.example.com", chain, False, http(body, 404, content_type="x"), A)["status"] == VULNERABLE


def test_edge_case_services_are_medium():
    v = st.classify("docs.example.com", ["acme.github.io"], False, http("There isn't a GitHub Pages site here.", 404), A)
    assert v["severity"] == Severity.MEDIUM and "edge case" in v["title"]
    v = st.classify("app.example.com", ["foo.herokudns.com"], False, http("<title>No such app</title>", 404), A)
    assert v["severity"] == Severity.MEDIUM


def test_header_and_negative_conditions():
    chain = ["acme.bitbucket.io"]
    assert st.classify("b.example.com", chain, False, http("Repository not found", 404, content_type="text/html"),
                       A) is None
    assert st.classify("b.example.com", chain, False,
                       http("Repository not found", 404, content_type="text/plain; charset=utf-8"), A)
    wp = "Do you want to register <em>x.wordpress.com</em> doesn&#8217;t&nbsp;exist"
    assert st.classify("w.example.com", ["x.wordpress.com"], False, http(wp), A)["severity"] == Severity.HIGH
    assert st.classify("w.example.com", ["x.wordpress.com"], False, http(wp + " cannot be registered"), A) is None
    assert st.classify("s.example.com", ["x.surge.sh"], False, http("project not found", 200), A) is None
    assert st.classify("s.example.com", ["x.surge.sh"], False, http("project not found", 404), A)
    ghost = http("", 302, location="https://offline.ghost.org/")
    assert st.classify("g.example.com", ["x.ghost.io"], False, ghost, A)["severity"] == Severity.HIGH
    up = ["stats.uptimerobot.com"]
    assert st.classify("u.example.com", up, False, http("page not found\n", 404), A)
    assert st.classify("u.example.com", up, False, http("<h1>page not found</h1> welcome", 404), A) is None
    tilda = "Please go to the site settings and put the domain name in the Domain tab."
    assert st.classify("t.example.com", ["x.tilda.ws"], False, http(tilda), A)
    assert st.classify("t.example.com", ["x.tilda.ws"], False,
                       http("<title>Please renew your subscription</title>" + tilda), A) is None


def test_nxdomain_rules():
    assert st.classify("a.example.com", ["gone.cloudapp.net"], True, None, A)["severity"] == Severity.HIGH
    eb = st.classify("a.example.com", ["app.us-east-1.elasticbeanstalk.com"], True, None, A)
    assert eb["severity"] == Severity.HIGH and eb["kind"] == "nxdomain"
    eb_old = st.classify("a.example.com", ["app.elasticbeanstalk.com"], True, None, A)
    assert eb_old["severity"] == Severity.MEDIUM and eb_old["kind"] == "dangling"
    # Azure without NXDOMAIN is fine
    assert st.classify("a.example.com", ["live.azurewebsites.net"], False, None, A) is None
    # internal dangling CNAME is not a third-party takeover
    assert st.classify("a.example.com", ["b.example.com"], True, None, A) is None


def test_unregistered_target_domain_is_high():
    v = st.classify("a.example.com", ["cdn.expired-vendor.test"], True, None, A, registrable_nx=True)
    assert v["severity"] == Severity.HIGH and v["kind"] == "unregistered_domain" and "expired-vendor.test" in v["reason"]
    v = st.classify("a.example.com", ["cdn.expired-vendor.test"], True, None, A)
    assert v["severity"] == Severity.MEDIUM


def test_registrable_domain():
    assert st.registrable_domain("a.b.vendor.co.uk") == "vendor.co.uk"
    assert st.registrable_domain("x.vendor.com.") == "vendor.com"


def test_legacy_string_body_still_supported():
    v = st.classify("d.example.com", ["x.pantheonsite.io"], False, "404 error unknown site!", A)
    assert v["severity"] == Severity.HIGH


# ------------------------------------------------------------------ module with a fake context --
class FakeResolver:
    def __init__(self, nx):
        self.nx = nx

    def resolve(self, name, rtype="A", **kw):
        if name in self.nx:
            raise dns.resolver.NXDOMAIN()
        return object()


class FakeCtx:
    def __init__(self, url, cnames, nx=(), pages=None, config=None):
        self.target = Target.parse(url)
        self.config = config or ScanConfig()
        self.cancel_event = threading.Event()
        self.cnames = cnames
        self.resolver = FakeResolver(set(nx))
        self.pages = pages or {}
        self.requests: list[str] = []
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

    def dns(self, name, rtype):
        return [self.cnames[name] + "."] if rtype == "CNAME" and name in self.cnames else []

    def request(self, method, url, **kw):
        with self._lock:
            self.requests.append(url)
        host = url.split("://", 1)[1].split("/", 1)[0]
        if host not in self.pages:
            raise httpx.ConnectError("unreachable")
        status, body, headers = self.pages[host]
        return Response(url=url, status=status, headers=httpx.Headers(headers), text=body, content=body.encode(),
                        elapsed_ms=1.0)


def _run(monkeypatch, ctx, subs):
    from webcheck_pro.modules.recon import subdomains
    monkeypatch.setattr(subdomains, "get_subdomains", lambda c: list(subs))
    mod = st.SubdomainTakeover(ctx)
    return mod, mod.run()


def test_module_groups_shared_dangling_target(monkeypatch):
    cnames = {f"h{i}.example.com": "gone.cloudapp.net" for i in range(5)}
    ctx = FakeCtx("https://www.example.com", cnames, nx={"gone.cloudapp.net"})
    mod, out = _run(monkeypatch, ctx, list(cnames))
    assert len(mod.findings) == 1
    f = mod.findings[0]
    assert f.severity == Severity.HIGH and "(+4 more)" in f.title and "Microsoft Azure" in f.title
    assert f.evidence.count("CNAME") == 5
    assert len(out["with_cname"]) == 5 and out["with_cname"][0]["verdict"]["kind"] == "nxdomain"


def test_module_http_probe_only_when_safe_allowed(monkeypatch):
    cnames = {"docs.example.com": "acme.github.io"}
    pages = {"docs.example.com": (404, "There isn't a GitHub Pages site here.", {})}
    passive = FakeCtx("https://www.example.com", cnames, pages=pages, config=ScanConfig.for_profile("passive"))
    mod, out = _run(monkeypatch, passive, ["docs.example.com"])
    assert passive.requests == [] and mod.findings == [] and out["http_probes"] == 0
    std = FakeCtx("https://www.example.com", cnames, pages=pages, config=ScanConfig.for_profile("standard"))
    mod, out = _run(monkeypatch, std, ["docs.example.com"])
    assert std.requests == ["https://docs.example.com/"]
    assert len(mod.findings) == 1 and mod.findings[0].severity == Severity.MEDIUM


def test_module_does_not_probe_not_vulnerable_services_and_caps_probes(monkeypatch):
    cnames = {"help.example.com": "acme.zendesk.com"}
    cnames.update({f"s{i}.example.com": f"s{i}.surge.sh" for i in range(st.MAX_HTTP_PROBES + 10)})
    ctx = FakeCtx("https://www.example.com", cnames)
    _mod, out = _run(monkeypatch, ctx, list(cnames))
    assert not any("help.example.com" in u for u in ctx.requests)
    assert out["http_probes"] == st.MAX_HTTP_PROBES
    assert len({u.split("://")[1] for u in ctx.requests}) == st.MAX_HTTP_PROBES   # https then http fallback


def test_module_ignores_out_of_scope_names(monkeypatch):
    cnames = {"evil.test": "gone.cloudapp.net", "a.example.com": "x.example.com"}
    ctx = FakeCtx("https://www.example.com", cnames, nx={"gone.cloudapp.net"})
    mod, out = _run(monkeypatch, ctx, ["evil.test", "*.example.com", "a.example.com"])
    assert mod.findings == [] and out["checked"] == 2


def test_module_reports_unregistered_vendor_domain(monkeypatch):
    cnames = {"cdn.example.com": "assets.defunct-cdn.test"}
    ctx = FakeCtx("https://www.example.com", cnames, nx={"assets.defunct-cdn.test", "defunct-cdn.test"})
    mod, out = _run(monkeypatch, ctx, ["cdn.example.com"])
    assert [f.severity for f in mod.findings] == [Severity.HIGH]
    assert "unregistered domain" in mod.findings[0].title
    assert out["with_cname"][0]["target_domain_nxdomain"] is True


def test_module_skips_ip_targets():
    from webcheck_pro.core.module import Skip
    with pytest.raises(Skip):
        st.SubdomainTakeover(FakeCtx("http://192.0.2.1", {})).run()

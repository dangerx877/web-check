"""Technology fingerprinting: retire.js matcher, tech_stack accuracy, CDN/WAF detection (agent 06-tech)."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.modules.recon import tech_stack, waf_cdn
from webcheck_pro.modules.security import _retire as R
from webcheck_pro.modules.security import js_libraries as jl
from webcheck_pro.modules.security import waf_probe


# ------------------------------------------------------------------------------------ retire.js --
def test_bundled_repository_loads_with_licence_and_notice():
    st = R.stats()
    assert st["components"] >= 70 and st["vulnerabilities"] >= 500
    assert st["filecontent_patterns"] >= 150 and st["uri_patterns"] >= 50
    assert len(st["skipped_patterns"]) <= 5          # only patterns Python's re cannot express
    d = R.DATA_FILE.parent
    assert "Apache License" in (d / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License 2.0" in (d / "NOTICE").read_text(encoding="utf-8")


@pytest.mark.parametrize("a,b,expected", [
    ("1.9.0", "1.9.0b1", True), ("1.9.0b1", "1.9.0", False), ("3.0.0-rc.1", "3.0.0", False),
    ("1.8.3-1", "1.8.3", False), ("1.8.3+1", "1.8.3", True), ("1.12", "1.12.0", True), ("2.10.0", "2.9.9", True),
])
def test_retire_version_order(a, b, expected):
    assert R.is_at_or_above(a, b) is expected


def test_retire_affects_ranges_and_excludes():
    v = {"atOrAbove": "1.2.0", "below": "1.4.0", "excludes": ["1.3.1"]}
    assert R.affects(v, "1.2.0") and R.affects(v, "1.3.9")
    assert not R.affects(v, "1.4.0") and not R.affects(v, "1.1.9") and not R.affects(v, "1.3.1")


def test_split_pattern_keeps_semantics():
    segs = R.split_pattern(r'[^a-z]f="(V)",.*[^a-z]jquery:f,')
    assert [g for _, g, _ in segs] == [None, "line"]
    segs = R.split_pattern(r"a[\s\S]*b(?:.|\r|\n)+c")
    assert [(s, g, m) for s, g, m in segs] == [("a", None, 0), ("b", "any", 0), ("c", "any", 1)]
    # a wildcard after a quantified group stays inline (bounded) so the engine can backtrack into the group
    segs = R.split_pattern("x(.*\n){1,3}.*y")
    assert len(segs) == 1 and "{0,1000}" in segs[0][0]


def test_retire_uri_filename_and_content_detection():
    repo = R.repository()
    assert {"component": "jquery", "version": "1.8.3", "detection": "uri"} in \
        repo.scan_uri("https://ajax.googleapis.com/ajax/libs/jquery/1.8.3/jquery.min.js")
    assert repo.scan_uri("https://code.jquery.com/jquery-3.4.1.min.js")[0]["version"] == "3.4.1"
    assert repo.scan_uri("/js/svelte-890f984e77ad.js") == []          # bundler hash is not a version
    assert repo.scan_uri("/static/app.js?v=1.2.3") == []
    minified = 'x;var f="3.3.1",w=function(e,t){return new w.fn.init(e,t)};w.fn=w.prototype={jquery:f,c:w'
    assert ("jquery", "3.3.1") in {(d["component"], d["version"]) for d in repo.scan_content(minified)}
    # the line-gap must not cross a newline
    assert not [d for d in repo.scan_content('var f="3.3.1",\nx\nxjquery:f,') if d["component"] == "jquery"]
    multi = "/*! jQuery UI - v1.10.4 - 2014-01-17\n* http://jqueryui.com\n* Includes: jquery.ui.core.js, jquery.ui.dialog.js\n"
    comps = {d["component"] for d in repo.scan_content(multi)}
    assert {"jquery-ui", "jquery-ui-dialog"} <= comps


def _adversarial_inputs(n: int) -> list[str]:
    units = ["\n", " ", " \n", "1", "a", "<", 'f="1.2.3",', 'f="1.2.3",\n', ".__vue_app__=", '"dojox"',
             "// Version: v1.2.3\n", "apiVersion: '1.2.3',data,password,disableAutoFetch,", "/*! jQuery UI - v1.2.3\n",
             "[\t var c3 = ", "/*   PDFObject v", "Copyright 2010-2020 Three.js "]
    return [(u * (n // len(u) + 1))[:n] for u in units]


def test_retire_content_scan_is_linear_on_hostile_input():
    repo = R.repository()
    for small, big in zip(_adversarial_inputs(30_000), _adversarial_inputs(300_000)):
        t0 = time.perf_counter()
        repo.scan_content(small)
        t1 = time.perf_counter()
        repo.scan_content(big)
        t2 = time.perf_counter()
        assert t2 - t1 < 3.0, (big[:20], t2 - t1)
        # 10x input must not cost ~100x (quadratic); generous factor for noisy CI machines
        assert (t2 - t1) < max(0.25, 30 * (t1 - t0)), (big[:20], t1 - t0, t2 - t1)


# --------------------------------------------------------------------------------- js_libraries --
def test_js_assess_uses_retire_data():
    a = jl.assess("jquery", "3.4.1")
    assert a["severity"] == "MEDIUM" and "CVE-2020-11023" in a["cves"] and a["component"] == "jquery"
    assert jl.assess("jquery", "3.5.0")["severity"] is None
    an = jl.assess("angularjs", "1.5.8")
    assert an["severity"] == "HIGH" and an["eol"] and "CVE-2019-10768" in an["cves"]
    # legacy keys and retire.js component names map to the same library
    assert jl.assess("moment.js", "2.19.0")["key"] == "moment"
    assert jl.assess("DOMPurify", "2.0.0")["library"] == "DOMPurify"
    # a library only retire.js knows (no curated entry) is still assessed
    ax = jl.assess("axios", "0.21.0")
    assert ax["vulnerable"] and ax["library"] == "axios"


def test_js_detection_merges_curated_and_retire():
    found = jl.detect_all_from_url("https://cdn.jsdelivr.net/npm/lodash@4.17.15/lodash.min.js")
    assert ("lodash", "4.17.15") in {(a, b) for a, b, _ in found}
    found = jl.detect_all_from_url("https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment.min.js")
    assert [(a, b) for a, b, _ in found] == [("moment", "2.29.1")]          # deduplicated across sources
    found = jl.detect_all_from_content("/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */")
    assert ("jquery", "1.12.4") in {(a, b) for a, b, _ in found}


class _ScriptSite(BaseHTTPRequestHandler):
    PAGES = {
        "/": ("text/html", '<html><head><script src="/assets/vendor.js"></script>'
                           '<script src="/assets/app.js"></script></head><body>hi</body></html>'),
        "/assets/vendor.js": ("application/javascript",
                              '!function(){var f="3.3.1",w=function(e,t){return new w.fn.init(e,t)};'
                              'w.fn=w.prototype={jquery:f,constructor:w}}();'),
        "/assets/app.js": ("application/javascript", "console.log('jQuery v9 is mentioned in a comment');"),
    }

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        ctype, body = self.PAGES.get(path, ("text/plain", "not found"))
        data = body.encode()
        self.send_response(200 if path in self.PAGES else 404)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


@pytest.fixture()
def script_site():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ScriptSite)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


def test_js_module_detects_minified_bundle_without_banner(script_site):
    rep = Scanner(script_site, ScanConfig.for_profile("standard", timeout=5), modules=["js_libraries"]).run()
    r = rep.results[0]
    assert r.error is None, r.error
    libs = {(x["key"], x["version"]): x for x in r.data["libraries"]}
    assert ("jquery", "3.3.1") in libs and "filecontent" in libs[("jquery", "3.3.1")]["detection"]
    assert not any(k[1] == "9" for k in libs)
    assert any("jQuery 3.3.1" in f.title for f in r.findings)


# ---------------------------------------------------------------------------------- tech_stack --
def _names(techs):
    return {t["name"]: t for t in techs}


def test_tech_tomcat_is_not_apache_httpd_and_werkzeug_is_not_flask_version():
    t = _names(tech_stack.detect_technologies({"server": "Apache-Coyote/1.1"}, [], {}, [], ""))
    assert "Apache Tomcat" in t and "Apache" not in t
    t = _names(tech_stack.detect_technologies({"server": "Werkzeug/2.3.7 Python/3.11.4"}, [], {}, [], ""))
    assert t["Werkzeug"]["version"] == "2.3.7" and t["Python"]["version"] == "3.11.4"
    assert t["Flask"]["version"] is None and t["Flask"]["confidence"] == 50 and t["Flask"]["implied"]


def test_tech_wordpress_version_not_taken_from_bundled_jquery():
    srcs = ["/wp-includes/js/jquery/jquery.min.js?ver=3.7.1", "/wp-content/plugins/x/a.js?ver=9.9"]
    t = _names(tech_stack.detect_technologies({}, [], {}, srcs, ""))
    assert t["WordPress"]["version"] is None and t["jQuery"]["version"] == "3.7.1"
    t = _names(tech_stack.detect_technologies({}, [], {"generator": "WordPress 6.4.2"}, srcs, ""))
    assert t["WordPress"]["version"] == "6.4.2"


def test_tech_text_mentions_do_not_fingerprint():
    html = "<p>How to move files out of /wp-content/uploads/ and use Drupal.settings or cdn.shopify.com</p>"
    t = _names(tech_stack.detect_technologies({}, [], {}, [], html, urls=[], inline_js=[]))
    assert not {"WordPress", "Drupal", "Shopify"} & set(t)


def test_tech_confidence_for_generic_indicators():
    t = _names(tech_stack.detect_technologies({"x-runtime": "0.012"}, ["_myapp_session"], {}, [], ""))
    assert t["Ruby on Rails"]["confidence"] == 50
    t = _names(tech_stack.detect_technologies({}, [], {"csrf-param": "authenticity_token"}, [], ""))
    assert t["Ruby on Rails"]["confidence"] == 100
    assert "Ruby on Rails" not in _names(tech_stack.detect_technologies(
        {"x-runtime": "0.012"}, [], {}, [], "", min_confidence=50))


def test_tech_excludes_and_os_hints():
    t = _names(tech_stack.detect_technologies({}, [], {}, [], '<app-root ng-version="17.1.0" ng-app></app-root>'))
    assert t["Angular"]["version"] == "17.1.0" and "AngularJS" not in t
    t = _names(tech_stack.detect_technologies({"x-powered-by": "PHP/8.1.2-1ubuntu2.14"}, [], {}, [], ""))
    assert t["PHP"]["version"] == "8.1.2" and "Ubuntu" in t
    t = _names(tech_stack.detect_technologies({"x-aspnetmvc-version": "5.2", "x-aspnet-version": "4.0.30319"},
                                              [], {}, [], ""))
    assert t["ASP.NET MVC"]["version"] == "5.2" and t["ASP.NET"]["version"] == "4.0.30319"


# ------------------------------------------------------------------------------------- CDN / WAF --
def test_waf_cdn_plain_varnish_is_not_fastly_and_api_gateway_is_not_waf():
    found = waf_cdn.detect_waf_cdn({"via": "1.1 varnish (Varnish/6.0)", "x-varnish": "123"}, [])
    assert [f["name"] for f in found] == ["Varnish"]
    found = waf_cdn.detect_waf_cdn({"x-served-by": "cache-lhr7345-LHR", "x-fastly-request-id": "a"}, [])
    assert found[0]["name"] == "Fastly"
    found = waf_cdn.detect_waf_cdn({"x-amzn-requestid": "abc"}, ["AWSALB"])
    kinds = {f["name"]: f["type"] for f in found}
    assert kinds == {"AWS Elastic Load Balancing": "Load balancer", "AWS API Gateway": "API gateway"}
    assert {f["name"] for f in waf_cdn.detect_waf_cdn({}, ["datadome", "_pxhd"])} == {"DataDome", "PerimeterX / HUMAN"}


def test_waf_probe_signature_already_on_baseline_is_not_a_block():
    page = "<html>Our blog: how ModSecurity works</html>"
    assert not waf_probe.detect_waf(200, 200, page, {}, page)["blocked"]
    assert waf_probe.detect_waf(200, 403, "<title>Attention Required! | Cloudflare</title>", {}, "ok")["vendor"] == "Cloudflare"
    challenge = '<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/jsch/v1"></script>'
    assert waf_probe.body_vendor(challenge) == "Cloudflare"

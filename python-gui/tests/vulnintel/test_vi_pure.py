"""Pure layers: CVSS, versions, CPE, purl, archives (no DB, no network)."""

from __future__ import annotations

import io
import zipfile

import pytest

from webcheck_pro.vulnintel import cvss as C
from webcheck_pro.vulnintel import versions as V
from webcheck_pro.vulnintel.archives import ArchiveLimits, UnsafeArchive, gunzip_bounded, iter_zip
from webcheck_pro.vulnintel.cpe import Cpe, CpeError, attr_matches, match_criteria
from webcheck_pro.vulnintel.purl import PackageURL, PurlError, normalize_package_name, purl_for


# ------------------------------------------------------------------- CVSS --
@pytest.mark.parametrize("vector,score,sev", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),   # CVE-2021-44228
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),     # typical XSS
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "medium"),     # Heartbleed-like (CVE-2014-0160 v3)
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, "high"),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "low"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
    ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4, "medium"),
])
def test_cvss_v3_base(vector, score, sev):
    r = C.parse_v3(vector)
    assert r.base_score == score and r.base_severity == sev


def test_cvss_v31_roundup_and_env():
    assert C.roundup_v31(4.000000000000001) == 4.0
    assert C.roundup_v31(4.02) == 4.1
    r = C.parse_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C")
    assert r.temporal_score == 8.8
    r = C.parse_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L/MAV:L")
    assert r.environmental_score is not None and r.environmental_score < 7.0


def test_cvss_v2_and_v4():
    assert C.parse_v2("AV:N/AC:M/Au:N/C:C/I:C/A:C").base_score == 9.3     # CVE-2021-44228 v2
    assert C.parse_v2("(AV:N/AC:L/Au:N/C:P/I:P/A:P)").base_score == 7.5
    r = C.parse_v4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3)
    assert r.base_score == 9.3 and r.base_severity == "critical" and r.computed   # v4.0 now scored
    with pytest.raises(C.CvssError):
        C.parse_v4("CVSS:4.0/AV:N/AC:L")
    with pytest.raises(C.CvssError):
        C.parse_v3("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    with pytest.raises(C.CvssError):
        C.parse_v3("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_metric_entry_mismatch_and_best():
    e = C.metric_entry("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", score=9.0)
    assert e["computed_score"] == 10.0 and e["score_mismatch"]
    assert C.metric_entry("garbage") is None
    best = C.best_metric([C.metric_entry("AV:N/AC:M/Au:N/C:C/I:C/A:C", score=9.3),
                          C.metric_entry("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", score=10.0)])
    assert best["version"] == "3.1"


# --------------------------------------------------------------- versions --
@pytest.mark.parametrize("scheme,a,b,res", [
    ("semver", "1.0.0-alpha", "1.0.0-alpha.1", -1), ("semver", "1.0.0-alpha.beta", "1.0.0-beta", -1),
    ("semver", "1.0.0-beta.11", "1.0.0-rc.1", -1), ("semver", "1.0.0-rc.1", "1.0.0", -1),
    ("semver", "v2.0.0", "2.0.0", 0), ("semver", "1.0.0+build", "1.0.0", 0), ("semver", "1.10.0", "1.9.9", 1),
    ("pep440", "1.0.dev1", "1.0a1", -1), ("pep440", "1.0rc1", "1.0", -1), ("pep440", "1.0.post1", "1.0", 1),
    ("pep440", "1!0.1", "2.0", 1), ("pep440", "1.0", "1.0.0", 0), ("pep440", "1.0-1", "1.0.post1", 0),
    ("maven", "1.0-alpha1", "1.0", -1), ("maven", "1.0-SNAPSHOT", "1.0", -1), ("maven", "1.0.RELEASE", "1.0", 0),
    ("maven", "1.0-sp1", "1.0", 1), ("maven", "2.0-beta9", "2.0", -1), ("maven", "1.0-rc1", "1.0-cr1", 0),
    ("maven", "2.14.1", "2.15.0", -1), ("maven", "1-1", "1.1", -1),
    ("debian", "1.0~rc1", "1.0", -1), ("debian", "1:1.0", "2.0", 1), ("debian", "1.0-1", "1.0-2", -1),
    ("debian", "2.4.49-1+deb11u1", "2.4.49-1", 1),
    ("rpm", "1.0~rc1", "1.0", -1), ("rpm", "1.0^git1", "1.0", 1), ("rpm", "1.10", "1.9", 1), ("rpm", "1.0a", "1.0", 1),
    ("rubygems", "1.0.0.pre", "1.0.0", -1), ("rubygems", "1.0", "1.0.0", 0),
    ("generic", "2.4.49", "2.4.50", -1), ("generic", "1.0", "1.0.0.1", -1), ("generic", "1.1.1k", "1.1.1j", 1),
])
def test_version_compare(scheme, a, b, res):
    assert V.compare(a, b, scheme) == res
    assert V.compare(b, a, scheme) == -res


def test_pep440_matches_packaging():
    packaging = pytest.importorskip("packaging.version")
    vs = ["1.0", "1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0.post1", "1.0.post1.dev2", "1!0.5", "1.0+abc.1",
          "1.0+5", "0.9", "1.1.dev0", "1.0a1.post1", "2.0.0"]
    for a in vs:
        for b in vs:
            pa, pb = packaging.Version(a), packaging.Version(b)
            assert V.compare(a, b, "pep440") == (pa > pb) - (pa < pb), (a, b)


@pytest.mark.parametrize("ver,rng,ok", [
    ("1.2.3", "^1.0.0", True), ("2.0.0", "^1.0.0", False), ("0.2.5", "^0.2.3", True), ("0.3.0", "^0.2.3", False),
    ("1.2.3", "~1.2.0", True), ("1.3.0", "~1.2.0", False), ("1.2.3", "1.2.x || >=3", True),
    ("3.1.0", "1.2.x || >=3", True), ("2.5.0", "1.2.x || >=3", False), ("1.4.9", "1.2 - 1.4", True),
    ("1.5.0", "1.2 - 1.4", False), ("1.2.3-beta", ">=1.2.3-alpha <1.3", True), ("1.2.4-beta", ">=1.2.3 <1.3", False),
    ("1.0.0", "*", True), ("1.0.0", ">= 1.0.0 < 2", True), ("4.17.20", "<4.17.21", True),
])
def test_npm_ranges(ver, rng, ok):
    assert V.npm_satisfies(ver, rng) is ok


def test_osv_range_semantics():
    aff = {"package": {"ecosystem": "Maven", "name": "x"},
           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]},
                      {"type": "ECOSYSTEM", "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.3.1"}]}]}
    assert V.osv_affected("2.14.1", aff)[0]
    assert V.osv_affected("2.0-beta9", aff)[0]
    assert not V.osv_affected("2.15.0", aff)[0]
    assert not V.osv_affected("2.3.1", aff)[0]
    assert not V.osv_affected("1.2.17", aff)[0]
    sem = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.4.0"}]}]}
    assert V.osv_affected("1.4.0", sem)[0] and not V.osv_affected("1.4.1", sem)[0]
    lim = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"limit": "2.0.0"}]}]}
    assert V.osv_affected("1.5.0", lim)[0] and not V.osv_affected("2.1.0", lim)[0]
    git = {"versions": ["v1.2"], "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}, {"fixed": "def"}]}]}
    assert V.osv_affected("v1.2", git)[0] and not V.osv_affected("v1.3", git)[0]
    assert V.fixed_versions(aff) == ["2.15.0", "2.3.1"]


def test_nvd_range_and_ghsa_and_cve5():
    m = {"versionStartIncluding": "2.4.0", "versionEndExcluding": "2.12.2"}
    assert V.in_nvd_range("2.12.1", m) and not V.in_nvd_range("2.12.2", m) and not V.in_nvd_range("2.3.9", m)
    assert V.in_nvd_range("2.4.0", m)
    assert V.in_nvd_range("1.5", {"versionEndIncluding": "1.5"}) and not V.in_nvd_range("1.5", {"versionStartExcluding": "1.5"})
    assert V.ghsa_range_affected("2.14.1", ">= 2.13.0, < 2.15.0", "maven")
    assert not V.ghsa_range_affected("2.15.0", ">= 2.13.0, < 2.15.0", "maven")
    aff = {"defaultStatus": "unaffected", "versions": [{"version": "2.0-beta9", "status": "affected", "lessThan": "2.15.0",
                                                        "versionType": "maven", "changes": [{"at": "2.3.1", "status": "unaffected"},
                                                                                            {"at": "2.4", "status": "affected"}]}]}
    assert V.cve5_version_affected("2.14.1", aff)[0]
    assert not V.cve5_version_affected("2.3.2", aff)[0]
    assert not V.cve5_version_affected("2.16.0", aff)[0]


# --------------------------------------------------------------------- CPE --
def test_cpe_parse_and_bindings():
    c = Cpe.parse("cpe:2.3:a:joomla:joomla\\!:3.9.0:*:*:*:*:*:*:*")
    assert c.key == ("joomla", "joomla!") and c.version == "3.9.0"
    assert Cpe.parse(c.to_fs()) == c
    u = Cpe.parse("cpe:/a:microsoft:internet_explorer:8.0.6001:beta")
    assert u.vendor == "microsoft" and u.update == "beta"
    assert Cpe.from_parts("a", "Apache", "HTTP Server", "2.4.49").to_fs() == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    for bad in ("cpe:2.3:a:x", "foo", "cpe:2.3:z:a:b:c:*:*:*:*:*:*:*"):
        with pytest.raises(CpeError):
            Cpe.parse(bad)


def test_cpe_attribute_matching():
    assert attr_matches("*", "x") and attr_matches("-", "-") and not attr_matches("-", "x")
    assert attr_matches("http_serv*", "http_server") and attr_matches("2.4.?9", "2.4.49")
    assert not attr_matches("x", "*")


@pytest.mark.parametrize("crit,target,ver,ok", [
    ({"criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.13.0", "versionEndExcluding": "2.15.0"},
     "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", None, True),
    ({"criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.13.0", "versionEndExcluding": "2.15.0"},
     "cpe:2.3:a:apache:log4j:2.15.0:*:*:*:*:*:*:*", None, False),
    ({"criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionStartExcluding": "2.0", "versionEndIncluding": "2.3"},
     "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "2.3", True),
    ({"criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*"}, "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "2.0-beta9", True),
    ({"criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*"}, "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "2.0", False),
    ({"criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", None, True),
    ({"criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*", None, False),
    ({"criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}, "cpe:2.3:a:apache:tomcat:2.4.49:*:*:*:*:*:*:*", None, False),
    ({"criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.15.0"},
     "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", None, False),   # no version known -> no assertion
    ({"criteria": "cpe:2.3:a:vendor:prod:*:*:*:*:*:*:*:*"}, "cpe:2.3:a:vendor:prod:1.0:*:*:*:*:*:*:*", None, True),
    ({"criteria": "cpe:2.3:a:vendor:prod:*:*:*:*:*:windows:*:*"}, "cpe:2.3:a:vendor:prod:1.0:*:*:*:*:linux:*:*", None, False),
])
def test_cpe_criteria(crit, target, ver, ok):
    assert match_criteria(crit, target, ver)[0] is ok


# -------------------------------------------------------------------- purl --
@pytest.mark.parametrize("raw,canonical,eco,name", [
    ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
     "Maven", "org.apache.logging.log4j:log4j-core"),
    ("pkg:npm/%40angular/animation@12.3.1", "pkg:npm/%40angular/animation@12.3.1", "npm", "@angular/animation"),
    ("pkg:pypi/Django_package@1.11.1.dev1", "pkg:pypi/django-package@1.11.1.dev1", "PyPI", "django-package"),
    ("pkg:golang/google.golang.org/genproto#googleapis/api/annotations",
     "pkg:golang/google.golang.org/genproto#googleapis/api/annotations", "Go", "google.golang.org/genproto"),
    ("pkg:deb/debian/curl@7.50.3-1?distro=jessie&arch=i386", "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
     "Debian", "curl"),
    ("pkg:docker/customer/dockerimage@sha256%3A244fd47e07d10?repository_url=gcr.io",   # purl-spec canonical form keeps ":" unencoded
     "pkg:docker/customer/dockerimage@sha256:244fd47e07d10?repository_url=gcr.io", None, "customer/dockerimage"),
    ("pkg:GITHUB/Package-url/purl-spec@244fd47e07d1004f0aed9c", "pkg:github/package-url/purl-spec@244fd47e07d1004f0aed9c",
     "GitHub Actions", "package-url/purl-spec"),
    ("pkg:nuget/EnterpriseLibrary.Common@6.0.1304", "pkg:nuget/EnterpriseLibrary.Common@6.0.1304", "NuGet",
     "EnterpriseLibrary.Common"),
    ("pkg:gem/jruby-launcher@1.1.2?Platform=java", "pkg:gem/jruby-launcher@1.1.2?platform=java", "RubyGems", "jruby-launcher"),
])
def test_purl_spec_examples(raw, canonical, eco, name):
    p = PackageURL.parse(raw)
    assert str(p) == canonical
    assert p.ecosystem == eco and p.package_name == name
    assert PackageURL.parse(str(p)) == p


@pytest.mark.parametrize("bad", ["", "maven/org/x", "pkg:/name", "pkg:maven", "pkg:n&m/x@1", "pkg:npm/x?bad key=1"])
def test_purl_invalid(bad):
    with pytest.raises(PurlError):
        PackageURL.parse(bad)


def test_purl_helpers():
    assert normalize_package_name("PyPI", "Django_Rest.Framework") == "django-rest-framework"
    assert str(purl_for("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")) == \
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"


# ---------------------------------------------------------------- archives --
def _zip(members: dict[str, bytes], method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for n, d in members.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_zip_reading_ok():
    data = _zip({"a/1.json": b"{}", "b/2.json": b"[]", "dir/": b""})
    assert [n for n, _ in iter_zip(data)] == ["a/1.json", "b/2.json"]


@pytest.mark.parametrize("name", ["../evil.json", "/etc/passwd", "a/../../x.json", "C:/win.json", "..\\..\\x.json"])
def test_zip_slip_rejected(name):
    with pytest.raises(UnsafeArchive):
        list(iter_zip(_zip({"ok.json": b"{}", name: b"x"})))


def test_zip_bomb_rejected():
    bomb = _zip({"bomb.json": b"0" * (3 * 1024 * 1024)})
    with pytest.raises(UnsafeArchive):
        list(iter_zip(bomb, limits=ArchiveLimits(max_member_bytes=1024 * 1024)))
    with pytest.raises(UnsafeArchive):          # ratio check (3 MB of zeros compresses ~1000:1)
        list(iter_zip(bomb, limits=ArchiveLimits(max_ratio=50)))
    with pytest.raises(UnsafeArchive):
        list(iter_zip(_zip({f"{i}.json": b"{}" for i in range(20)}), limits=ArchiveLimits(max_members=10)))
    with pytest.raises(UnsafeArchive):
        list(iter_zip(b"not a zip"))
    import gzip
    with pytest.raises(UnsafeArchive):
        gunzip_bounded(gzip.compress(b"0" * 5_000_000), limit=1_000_000)

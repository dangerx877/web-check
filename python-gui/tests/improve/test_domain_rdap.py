"""RDAP / WHOIS: bootstrap, referrals, RFC 9537 redaction, EPP status, people-data policy (no network)."""

from __future__ import annotations

import copy
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "domain"))
from fakectx import make_ctx  # noqa: E402

from webcheck_pro.core.models import Severity  # noqa: E402
from webcheck_pro.modules.recon import _rdap_bootstrap as boot  # noqa: E402
from webcheck_pro.modules.recon import whois_rdap as w  # noqa: E402

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 24, tzinfo=UTC)

# Test fixture modelled on the ICANN gTLD RDAP response profile (structure only; values invented).
REGISTRY = {
    "objectClassName": "domain", "ldhName": "EXAMPLE-SHOP.COM", "handle": "1_DOMAIN_COM-VRSN",
    "rdapConformance": ["rdap_level_0", "icann_rdap_response_profile_1", "redacted"],
    "status": ["client transfer prohibited", "server delete prohibited", "server update prohibited",
               "server transfer prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "2001-03-01T10:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2028-03-01T10:00:00Z"},
               {"eventAction": "last changed", "eventDate": "2025-01-01T00:00:00Z"},
               {"eventAction": "last update of RDAP database", "eventDate": "2026-12-24T00:00:00Z"}],
    "links": [{"rel": "self", "href": "https://rdap.verisign.com/com/v1/domain/EXAMPLE-SHOP.COM",
               "type": "application/rdap+json"},
              {"rel": "related", "href": "https://rdap.registrar.test/domain/EXAMPLE-SHOP.COM",
               "type": "application/rdap+json"}],
    "entities": [{"objectClassName": "entity", "roles": ["registrar"], "handle": "9999",
                  "publicIds": [{"type": "IANA Registrar ID", "identifier": "9999"}],
                  "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Registrar Test LLC"]]],
                  "entities": [{"objectClassName": "entity", "roles": ["abuse"],
                                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", ""],
                                                         ["tel", {"type": "voice"}, "uri", "tel:+1.5555550100"],
                                                         ["email", {}, "text", "abuse@registrar.test"]]]}]}],
    "nameservers": [{"ldhName": "NS1.EXAMPLE-SHOP.COM."}, {"ldhName": "ns2.example-shop.com"}],
    "secureDNS": {"delegationSigned": True, "dsData": [{"keyTag": 1, "algorithm": 13, "digestType": 2,
                                                         "digest": "AB"}]},
}
REGISTRAR = {
    "objectClassName": "domain", "ldhName": "example-shop.com",
    "events": [{"eventAction": "expiration", "eventDate": "2028-03-01T10:00:00Z"}],
    "entities": [
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Jane Person"],
                                                          ["org", {}, "text", "Example Shop GmbH"],
                                                          ["email", {}, "text", "jane@example-shop.com"],
                                                          ["tel", {}, "uri", "tel:+49.1234567"],
                                                          ["adr", {}, "text", ["", "", "Street 1", "City"]]]]},
        {"roles": ["technical"], "vcardArray": ["vcard", [["fn", {}, "text", "Tech Person"],
                                                         ["email", {}, "text", "tech.person@example-shop.com"]]]},
    ],
    "redacted": [{"name": {"type": "Registrant Name"}, "prePath": "$.entities[?(@.roles[0]=='registrant')]",
                  "method": "removal", "reason": {"type": "Server policy"}},
                 {"name": {"type": "Tech Email"}, "method": "replacementValue"}],
}


@pytest.fixture(autouse=True)
def _fresh_bootstrap():
    boot.reset()
    yield
    boot.reset()


def _json(obj, status=200):
    return (status, {"content-type": "application/rdap+json"}, json.dumps(obj))


# --------------------------------------------------------------------------- bootstrap --
def test_bundled_bootstrap_is_valid_and_maps_tlds():
    data, src = boot.load()
    assert src in ("bundled snapshot", "user cache")
    assert boot.validate(data) is data
    assert boot.publication(data) is not None
    assert boot.base_urls("example.com", data) == ["https://rdap.verisign.com/com/v1/"]
    assert boot.base_urls("www.Example.ORG.", data)[0].startswith("https://")
    assert boot.base_urls("example.invalid-tld-xyz", data) == []


def test_bootstrap_longest_match_and_https_preference():
    data = {"publication": "2026-01-01T00:00:00Z", "services": [
        [["uk"], ["http://plain.test/", "https://secure.test/rdap"]],
        [["co.uk"], ["https://co.test/"]],
    ] + [[[f"t{i}"], [f"https://r{i}.test/"]] for i in range(120)]}
    assert boot.base_urls("shop.example.co.uk", data) == ["https://co.test/"]
    assert boot.base_urls("example.uk", data) == ["https://secure.test/rdap/", "http://plain.test/"]


def test_bootstrap_validation_rejects_garbage():
    for bad in (None, [], {"services": "x"}, {"services": [[["com"], ["https://x/"]]]}):
        with pytest.raises(ValueError):
            boot.validate(bad)


def test_bootstrap_refresh_only_when_stale_and_newer(monkeypatch, tmp_path):
    monkeypatch.setattr(boot, "_cache_path", lambda: tmp_path / "rdap_dns.json")
    data, _ = boot.load()
    pub = boot.publication(data)
    # fresh snapshot: no request at all
    ctx = make_ctx("https://example.com", {})
    assert boot.maybe_refresh(ctx, now=pub + dt.timedelta(days=5)) == "fresh"
    assert ctx.calls == []
    # stale + IANA returns a newer valid file -> used and cached
    newer = copy.deepcopy(data)
    newer["publication"] = (pub + dt.timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ctx = make_ctx("https://example.com", {boot.IANA_URL: (200, {}, json.dumps(newer))})
    assert boot.maybe_refresh(ctx, now=pub + dt.timedelta(days=199)) == "refreshed"
    assert boot.load()[1] == "IANA (live)"
    assert (tmp_path / "rdap_dns.json").is_file()
    # only one attempt per process
    boot.reset()
    monkeypatch.setattr(boot, "_cache_path", lambda: None)
    ctx = make_ctx("https://example.com", {boot.IANA_URL: (200, {}, "not json")})
    far = pub + dt.timedelta(days=400)
    assert boot.maybe_refresh(ctx, now=far).startswith("stale (refresh failed")
    assert boot.maybe_refresh(ctx, now=far) == "stale (refresh already attempted)"
    assert boot.load()[1] == "bundled snapshot"


# ------------------------------------------------------------------------ EPP status --
def test_status_normalisation():
    assert w.normalise_status("client transfer prohibited") == "clientTransferProhibited"
    assert w.normalise_status("clientTransferProhibited https://icann.org/epp#clientTransferProhibited") \
        == "clientTransferProhibited"
    assert w.normalise_status("SERVER_HOLD") == "serverHold"
    assert w.normalise_status("active") == "ok"
    assert w.normalise_status("redemption period") == "redemptionPeriod"
    assert w.normalise_status("connect") == "connect"     # registry-specific value kept
    d = {x["code"]: x for x in w.describe_statuses(["client hold", "clientHold", "weird"])}
    assert d["clientHold"]["set_by"] == "registrar" and "DNS" in d["clientHold"]["meaning"]
    assert d["weird"]["meaning"] == "Registry-specific status."


def test_whois_spaced_status_not_truncated():
    # bug fix: 'Domain Status: client transfer prohibited' used to become 'client'
    r = w.parse_whois("Domain Status: client transfer prohibited\nDomain Status: ok https://icann.org/epp#ok\n")
    assert r["status"] == ["clientTransferProhibited", "ok"]


# ---------------------------------------------------------------------------- parsing --
def test_parse_rdap_registry_and_policy():
    reg = w.parse_rdap(copy.deepcopy(REGISTRY))
    assert reg["registrar"] == "Registrar Test LLC" and reg["registrar_iana_id"] == "9999"
    assert reg["abuse_contact"] == "abuse@registrar.test" and reg["abuse_phone"] == "+1.5555550100"
    assert reg["nameservers"] == ["ns1.example-shop.com", "ns2.example-shop.com"]
    assert reg["dnssec_delegation"] is True and reg["ds_records"] == 1
    assert reg["registrar_rdap_link"] == "https://rdap.registrar.test/domain/EXAMPLE-SHOP.COM"
    assert reg["rdap_db_updated"].startswith("2026")
    assert "redacted" in reg["rdap_conformance"]


def test_parse_rdap_never_extracts_personal_contacts():
    reg = w.parse_rdap(copy.deepcopy(REGISTRAR))
    blob = json.dumps(reg)
    for personal in ("Jane Person", "jane@example-shop.com", "+49.1234567", "Street 1", "Tech Person",
                     "tech.person@"):
        assert personal not in blob
    assert reg["registrant_organization"] == "Example Shop GmbH"
    assert reg["registrant_redacted"] is True
    assert {"field": "Registrant Name", "method": "removal", "reason": "Server policy"} in reg["redacted_fields"]
    assert {"field": "Tech Email", "method": "replacementValue", "reason": ""} in reg["redacted_fields"]


def test_privacy_proxy_org_is_not_reported_as_registrant():
    data = {"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text",
                                                                              "Domains By Proxy, LLC"]]]}]}
    reg = w.parse_rdap(data)
    assert reg["registrant_organization"] == "" and reg["privacy_proxy"] is True


def test_parse_rdap_hostile_input_is_bounded():
    deep = {"roles": ["x"]}
    for _ in range(50):
        deep = {"roles": ["x"], "entities": [deep]}
    data = {"entities": [deep] * 100, "events": [{"eventAction": "x"}] * 10_000, "status": ["a"] * 10_000,
            "redacted": [{"name": "notadict"}, 5] * 1000, "links": "nope", "secureDNS": "x"}
    reg = w.parse_rdap(data)
    assert len(reg["status"]) == 30 and reg["dnssec_delegation"] is None
    with pytest.raises(ValueError):
        w.parse_rdap(["not", "an", "object"])


def test_redact_whois_keeps_registration_drops_contacts():
    raw = ("Domain Name: EXAMPLE.ORG\nRegistrar: Example Registrar, Inc.\n"
           "Registrar Abuse Contact Email: abuse@registrar.test\nCreation Date: 2000-01-01T00:00:00Z\n"
           "Registrant Name: Jane Person\nRegistrant Email: jane@example.org\nRegistrant Phone: +1.555\n"
           "Admin Street: 1 Main St\nTech Email: t@example.org\nName Server: NS1.EXAMPLE.ORG\n"
           "% legal text\n\nRegistrant:\n    John Smith\n    10 Downing Street\n\nRegistrar:\n"
           "    Nominet Test Ltd\n")
    out = w.redact_whois(raw)
    for kept in ("Domain Name: EXAMPLE.ORG", "Registrar: Example Registrar", "abuse@registrar.test",
                 "Creation Date", "Name Server", "Nominet Test Ltd"):
        assert kept in out
    for gone in ("Jane", "jane@", "+1.555", "Main St", "t@example.org", "John Smith", "Downing", "legal"):
        assert gone not in out


def test_parse_whois_abuse_contact():
    r = w.parse_whois("Registrar Abuse Contact Email: abuse@reg.test\nRegistrar Abuse Contact Phone: +1.5\n")
    assert r["abuse_contact"] == "abuse@reg.test" and r["abuse_phone"] == "+1.5"


# ------------------------------------------------------------------------- assessment --
def _titles(reg, now=NOW):
    return {t[0]: t[1] for t in w.assess(reg, now)}


def test_assess_holds_deletion_grace_and_transfer():
    base = {"source": "rdap", "domain": "x.com", "expires": "2027-06-01T00:00:00Z",
            "created": "2010-01-01T00:00:00Z"}
    t = _titles(dict(base, status=["client hold", "client transfer prohibited"]))
    assert t["Domain is on hold"] == Severity.HIGH and "Domain transfer lock not enabled" not in t
    t = _titles(dict(base, status=["redemption period"]))
    assert t["Domain is being deleted"] == Severity.HIGH and "Domain transfer lock not enabled" not in t
    t = _titles(dict(base, expires="2026-12-01T00:00:00Z", status=["auto renew period",
                                                                    "client transfer prohibited"]))
    assert t["Domain past its expiry date (renewal grace period)"] == Severity.MEDIUM
    assert "Domain registration expired" not in t
    t = _titles(dict(base, status=["pending transfer"]))
    assert t["Domain transfer pending"] == Severity.MEDIUM


def test_assess_transfer_lock_cctld_without_epp_locks_is_not_flagged():
    reg = {"source": "rdap", "domain": "example.de", "status": ["active"]}
    assert "Domain transfer lock not enabled" not in _titles(reg)
    assert reg["transfer_lock"] is None
    reg = {"source": "rdap", "domain": "example.de", "status": ["active", "client update prohibited"]}
    assert _titles(reg)["Domain transfer lock not enabled"] == Severity.LOW
    reg = {"source": "rdap", "domain": "example.com", "status": ["active"]}
    assert _titles(reg)["Domain transfer lock not enabled"] == Severity.LOW


def test_assess_age_registry_lock_and_recent_registration():
    reg = w.parse_rdap(copy.deepcopy(REGISTRY))
    reg["domain"] = "example-shop.com"
    assert _titles(reg) == {}
    assert reg["registry_lock"] is True and reg["transfer_lock"] is True and reg["age_days"] > 9000
    assert reg["days_until_expiry"] > 400
    young = {"source": "rdap", "domain": "n.com", "created": "2026-12-20T00:00:00Z",
             "status": ["client transfer prohibited"]}
    assert _titles(young)["Recently registered domain (4 days old)"] == Severity.INFO


# --------------------------------------------------------------------- module (fake HTTP) --
def test_module_uses_bootstrap_server_and_follows_registrar_referral():
    reg_url = "https://rdap.verisign.com/com/v1/domain/example-shop.com"
    ctx = make_ctx("https://www.example-shop.com", {
        reg_url: _json(REGISTRY),
        "https://rdap.registrar.test/domain/EXAMPLE-SHOP.COM": _json(REGISTRAR),
    })
    mod = w.WhoisRdap(ctx)
    data = mod.run()
    assert data["rdap_server"] == reg_url and data["domain"] == "example-shop.com"
    assert data["registrar_rdap"] == {"url": "https://rdap.registrar.test/domain/EXAMPLE-SHOP.COM", "ok": True}
    assert data["registrant_organization"] == "Example Shop GmbH" and data["registrar_expires"].startswith("2028")
    assert data["bootstrap"]["registry_servers"] == ["https://rdap.verisign.com/com/v1/"]
    assert all("rdap.org" not in c[1] for c in ctx.calls)
    first_rdap = next(c for c in ctx.calls if c[1] == reg_url)
    assert first_rdap[2]["Accept"].startswith("application/rdap+json")
    assert "Jane" not in json.dumps(data)
    json.dumps(data)


def test_module_registry_404_does_not_fall_through_to_rdap_org(monkeypatch):
    ctx = make_ctx("https://example-shop.com", {
        "https://rdap.verisign.com/com/v1/domain/example-shop.com": (404, {}, "{}")})
    mod = w.WhoisRdap(ctx)
    monkeypatch.setattr(mod, "_whois_chain", lambda d: ("Domain Name: EXAMPLE-SHOP.COM\nRegistrant Name: Jane\n"
                                                         "Registrar: R Inc\n", "whois.test"))
    data = mod.run()
    assert data["source"] == "whois" and "not found in the registry" in data["rdap_error"]
    assert "Jane" not in data["raw"] and "R Inc" in data["raw"]
    assert all("rdap.org" not in c[1] for c in ctx.calls)


def test_module_falls_back_to_rdap_org_when_registry_unreachable():
    ctx = make_ctx("https://example-shop.com", {
        "https://rdap.org/domain/example-shop.com": _json(REGISTRY)})
    data = w.WhoisRdap(ctx).run()
    assert data["rdap_server"] == "https://rdap.org/domain/example-shop.com"
    # the registrar referral host had no route: recorded, not fatal
    assert "error" in data["registrar_rdap"]


def test_module_referral_blocked_by_scope_guard():
    ctx = make_ctx("https://example-shop.com", {
        "https://rdap.verisign.com/com/v1/domain/example-shop.com": _json(REGISTRY)},
        blocked={"rdap.registrar.test"})
    data = w.WhoisRdap(ctx).run()
    assert "BlockedRequest" in data["registrar_rdap"]["error"] or "refusing" in data["registrar_rdap"]["error"]

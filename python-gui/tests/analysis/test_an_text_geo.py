import pytest

from webcheck_pro.analysis import geo
from webcheck_pro.analysis.text import (fold, metaphone, name_similarity, normalize_org_name, nysiis,
                                        org_similarity, phonetic_match, soundex, spelling_variants)


@pytest.mark.parametrize("a,b", [("Smith", "Smyth"), ("Müller", "Mueller"), ("Catherine", "Kathryn"),
                                 ("Philips", "Phillips"), ("Muller", "Mueller")])
def test_phonetic_alternative_spellings(a, b):
    assert phonetic_match(a, b)
    assert name_similarity(a, b).score >= 0.8


def test_phonetic_codes_known_values():
    assert soundex("Robert") == soundex("Rupert") == "R163"
    assert soundex("Tymczak") == "T522"
    assert soundex("Pfister") == "P236"
    assert metaphone("Smith") == metaphone("Smyth") == "SM0"
    assert metaphone("Knight") == "NT"
    assert metaphone("Catherine") == metaphone("Kathryn") == "K0RN"
    assert nysiis("Müller") == nysiis("Mueller")
    assert not phonetic_match("Smith", "Jones")
    assert name_similarity("Catherine", "Robert").score < 0.7


def test_folding_and_variants():
    assert fold("Müller") == "muller"
    assert fold("Müller", german=True) == "mueller"
    assert fold("Straße Øresund Łódź") == "strasse oresund lodz"
    assert spelling_variants("Müller") & spelling_variants("Mueller")


def test_org_normalisation():
    a = normalize_org_name("Intl Business Machines Corp")
    b = normalize_org_name("International Business Machines Corporation")
    assert a.name == b.name == "international business machines"
    assert a.legal_form == "corporation"
    assert org_similarity("Intl Business Machines Corp", "International Business Machines Corporation").score == 1.0
    assert normalize_org_name("Siemens AG").name == "siemens"
    assert normalize_org_name("Johnson & Johnson").name == normalize_org_name("Johnson and Johnson").name
    assert normalize_org_name("Acme Holdings Pty. Ltd.").name == "acme"
    assert normalize_org_name("Carrefour S.A.").legal_form == "sa"
    assert normalize_org_name("The Coca-Cola Company").name == "coca cola"
    assert org_similarity("Apple Inc", "Alphabet Inc").score < 0.75


def test_haversine_and_bbox():
    assert geo.haversine_km(51.5074, -0.1278, 48.8566, 2.3522) == pytest.approx(343.5, abs=1)
    assert geo.haversine_km(0, 0, 0, 0) == 0
    b = geo.BBox(50, -1, 52, 1)
    assert b.contains(51.5, -0.12) and not b.contains(48.8, 2.35)
    anti = geo.BBox(-10, 170, 10, -170)
    assert anti.contains(0, 175) and anti.contains(0, -175) and not anti.contains(0, 0)
    around = geo.BBox.around(51.5, -0.12, 10)
    assert around.contains(51.55, -0.1)
    assert geo.parse_distance("500m") == 0.5
    with pytest.raises(ValueError):
        geo.parse_point("91,0")


def test_iso_lookups():
    assert geo.normalize_country("Germany") == geo.normalize_country("DEU") == geo.normalize_country("276") == "DE"
    assert geo.normalize_country("United Kingdom") == geo.normalize_country("UK") == "GB"
    assert geo.normalize_country("Korea, Republic of") == geo.normalize_country("South Korea") == "KR"
    assert geo.normalize_country("Côte d'Ivoire") == "CI"
    assert geo.normalize_country("Narnia") is None
    assert geo.normalize_subdivision("California", "US") == geo.normalize_subdivision("CA", "USA") == "US-CA"
    assert geo.normalize_subdivision("Ontario", "Canada") == "CA-ON"
    assert geo.normalize_subdivision("New South Wales", "AU") == geo.normalize_subdivision("NSW", "AU") == "AU-NSW"
    assert geo.normalize_subdivision("Bavaria", "DE") == geo.normalize_subdivision("Bayern", "DE") == "DE-BY"
    assert geo.normalize_subdivision("Scotland", "GB") == "GB-SCT"
    assert geo.normalize_subdivision("GB-ENG") == "GB-ENG"
    assert len(geo.subdivisions("US")) >= 50


def test_record_accessors():
    f = {"address": {"city": "Munich", "region": "Bavaria", "country": "Germany"}, "geo": {"lat": 48.1, "lon": 11.6}}
    assert geo.record_country(f) == "DE"
    assert geo.record_subdivision(f) == "DE-BY"
    assert geo.record_city(f) == "munich"
    assert geo.record_point(f) == (48.1, 11.6)
    assert geo.record_point({"location": "1.5,2.5"}) == (1.5, 2.5)
    assert geo.record_point({"lat": "x", "lon": 1}) is None

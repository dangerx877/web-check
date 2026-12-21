import datetime as dt

import pytest

from webcheck_pro.analysis.anomaly import change_points, outliers, robust_zscores
from webcheck_pro.analysis.scoring import (Assertion, admiralty_base, effective_reliability, noisy_or,
                                           recency_weight, value_confidence)

NOW = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)


def A(src="s", r=0.8, days=0, ver="unconfirmed"):
    return Assertion(src, r, NOW - dt.timedelta(days=days), ver)


def test_admiralty_mapping():
    assert admiralty_base("A", 1) == pytest.approx(0.95)
    assert admiralty_base("A", 1) > admiralty_base("B", 2) > admiralty_base("C", 3) > admiralty_base("E", 5)
    assert admiralty_base("F", 6) == pytest.approx(0.5)
    with pytest.raises(ValueError):
        admiralty_base("G", 1)
    with pytest.raises(ValueError):
        admiralty_base("A", 7)


def test_effective_reliability_monotone():
    base = 0.6
    assert effective_reliability(base) == base
    prev = base
    for a in range(1, 20):
        cur = effective_reliability(base, agree=a)
        assert cur >= prev
        prev = cur
    prev = base
    for d in range(1, 20):
        cur = effective_reliability(base, disagree=d)
        assert cur <= prev
        prev = cur


def test_confidence_monotonicity():
    c = lambda *a, **k: value_confidence(list(a), now=NOW, **k).value  # noqa: E731
    # higher reliability -> higher confidence
    assert c(A(r=0.9)) > c(A(r=0.6)) > c(A(r=0.3))
    # more corroborating sources -> higher
    assert c(A("a"), A("b"), A("c")) > c(A("a"), A("b")) > c(A("a"))
    # the same source twice does not count as corroboration
    assert c(A("a"), A("a")) == c(A("a"))
    # older -> lower
    assert c(A(days=0)) > c(A(days=400)) > c(A(days=2000)) >= c(A(days=5000))
    # conflict -> lower; stronger competition -> lower still
    alone = c(A("a"))
    assert value_confidence([A("a")], [A("b", 0.4)], now=NOW).value < alone
    assert value_confidence([A("a")], [A("b", 0.9)], now=NOW).value < value_confidence([A("a")], [A("b", 0.4)], now=NOW).value
    # verification
    assert c(A(r=0.3, ver="verified")) >= 0.95
    assert c(A(ver="disputed")) < c(A())
    assert c(A(ver="retracted")) == 0
    # resolution
    assert value_confidence([A()], [A("b")], resolution="picked", now=NOW).value >= 0.95
    assert value_confidence([A()], [A("b")], resolution="rejected", now=NOW).value < c(A())
    assert value_confidence([A()], [A("b")], resolution="all_valid", now=NOW).value == c(A())


def test_confidence_explanation():
    conf = value_confidence([A("gleif", 0.9), A("wikidata", 0.6, 100)], [A("x", 0.5)], now=NOW)
    b = conf.breakdown
    assert b["corroborating_sources"] == 2 and b["competing_sources"] == 1
    assert {s["source"] for s in b["sources"]} == {"gleif", "wikidata"}
    assert 0 < conf.value < 1 and "formula" in b


def test_helpers():
    assert noisy_or([0.5, 0.5]) == 0.75
    assert recency_weight(NOW, NOW) == 1.0
    assert recency_weight(NOW - dt.timedelta(days=365), NOW) == pytest.approx(0.5)
    assert recency_weight(None, NOW) == 0.25


def test_anomaly_helpers():
    vals = [10, 11, 9, 10, 12, 10, 11, 95, 10, 9]
    o = outliers(vals)
    assert [x.index for x in o] == [7]
    assert robust_zscores([1, 1, 1]) == [0.0, 0.0, 0.0]
    series = [10, 11, 10, 9, 10, 11, 10, 50, 51, 49, 50, 52, 50, 51]
    cps = change_points(series, window=4)
    assert len(cps) == 1 and 6 <= cps[0].index <= 8
    assert change_points([5] * 20) == []

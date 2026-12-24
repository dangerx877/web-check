"""ctx.dns / ctx.dns_lookup: NXDOMAIN vs NODATA, no caching of transient failures (fake resolver)."""

from __future__ import annotations

import dns.exception
import dns.resolver
import pytest

from webcheck_pro.core.context import ScanContext
from webcheck_pro.core.target import Target


class _Rec:
    def __init__(self, t):
        self.t = t

    def to_text(self):
        return self.t


class _Ans:
    def __init__(self, recs):
        self.rrset = [_Rec(r) for r in recs] if recs is not None else None


class FakeResolver:
    def __init__(self, script):
        self.script = script
        self.calls = []

    def resolve(self, name, rtype, raise_on_no_answer=True):
        self.calls.append((name, rtype))
        item = self.script[(name, rtype)].pop(0)
        if isinstance(item, Exception):
            raise item
        return _Ans(item)


@pytest.fixture
def ctx():
    c = ScanContext(Target.parse("http://127.0.0.1:9"))
    yield c
    c.close()


def test_nxdomain_vs_nodata(ctx):
    ctx.resolver = FakeResolver({("gone.example", "A"): [dns.resolver.NXDOMAIN()],
                                 ("mail.example", "MX"): [None], ("ok.example", "A"): [["1.2.3.4"]]})
    nx, nodata, ok = (ctx.dns_lookup("gone.example", "A"), ctx.dns_lookup("mail.example", "MX"),
                      ctx.dns_lookup("ok.example", "A"))
    assert (nx.status, nx.exists) == ("nxdomain", False)
    assert (nodata.status, nodata.exists, nodata.records) == ("nodata", True, ())
    assert ok.records == ("1.2.3.4",)
    assert ctx.dns("gone.example", "A") == [] and ctx.dns("ok.example", "A") == ["1.2.3.4"]   # cached
    assert len(ctx.resolver.calls) == 3


def test_transient_failures_not_cached(ctx):
    ctx.resolver = FakeResolver({("flaky.example", "TXT"): [dns.exception.Timeout(),
                                                            dns.resolver.NoNameservers(), ["\"v=spf1 -all\""]]})
    with pytest.raises(dns.exception.Timeout):
        ctx.dns("flaky.example", "TXT")
    with pytest.raises(dns.resolver.NoNameservers):
        ctx.dns("flaky.example", "TXT")
    assert ctx.dns("flaky.example", "TXT") == ['"v=spf1 -all"']
    assert ctx.dns("FLAKY.example.", "txt") == ['"v=spf1 -all"'] and len(ctx.resolver.calls) == 3

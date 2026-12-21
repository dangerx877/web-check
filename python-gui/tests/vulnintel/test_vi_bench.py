"""Ingest + matching performance. The 5,000 OSV-format records are generated HERE as test data only
(clearly fake package names, temporary database) – the application never contains synthetic data."""

from __future__ import annotations

import time

from webcheck_pro.vulnintel.parsers import feeds as P
from webcheck_pro.vulnintel.store import VulnStore


def _records(n: int) -> list[dict]:
    return [{"id": f"TEST-BENCH-{i:05d}", "modified": "2026-01-01T00:00:00Z", "published": "2025-01-01T00:00:00Z",
             "summary": f"benchmark record {i}", "details": "synthetic benchmark data " * 5,
             "affected": [{"package": {"ecosystem": "PyPI", "name": f"wcp-bench-pkg-{i % 500}"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f"1.{i % 50}.0"}]}]}],
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
            for i in range(n)]


def test_bench_ingest_5000_and_match(splatform):
    from webcheck_pro.vulnintel import VulnIntelService
    store = VulnStore(splatform)
    advs = [P.parse_osv(r, source="osv") for r in _records(5000)]
    t0 = time.perf_counter()
    for i in range(0, len(advs), 500):
        with splatform.db.session_scope() as s:
            store.upsert(s, advs[i:i + 500])
    ingest = time.perf_counter() - t0
    t1 = time.perf_counter()
    for i in range(0, len(advs), 500):           # idempotent re-ingest is cheap (hash skip)
        with splatform.db.session_scope() as s:
            st = store.upsert(s, advs[i:i + 500])
            assert st["unchanged"] == len(advs[i:i + 500])
    reingest = time.perf_counter() - t1
    svc = VulnIntelService(splatform)
    a = svc.add_asset("bench", authorization_note="benchmark asset in a temporary test database")
    for k in range(50):
        svc.add_component(a["id"], purl=f"pkg:pypi/wcp-bench-pkg-{k}@0.5.0", match=False)
    t2 = time.perf_counter()
    stats = svc.run_matching(a["id"], notify=False)
    match = time.perf_counter() - t2
    print(f"\ningest 5000: {ingest:.1f}s ({5000 / ingest:.0f}/s), re-ingest: {reingest:.1f}s, "
          f"match 50 components: {match:.2f}s, matches: {stats['active']}")
    assert stats["active"] == 500                  # 10 records per package, all affect 0.5.0 (fixed >= 1.0.0)
    assert ingest < 300 and reingest < ingest and match < 30
    assert svc.search("benchmark")["total"] == 5000

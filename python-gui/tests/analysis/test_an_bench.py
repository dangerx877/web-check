"""Performance benchmarks (pytest-benchmark). Synthetic data is generated here, in the test only."""

import random
import time

import pytest

from webcheck_pro.analysis.resolution import ERRecord, find_candidates
from webcheck_pro.platform.search import Document

pytestmark = pytest.mark.benchmark

WORDS = ["alpha", "beta", "gamma", "delta", "orion", "vega", "nova", "terra", "lumen", "quant", "apex", "zenith",
         "harbor", "summit", "pioneer", "atlas", "cedar", "maple", "falcon", "crest", "vertex", "sierra", "polar",
         "ember", "onyx", "cobalt", "aurora", "nimbus", "solace", "tundra"]
SUFFIX = ["Ltd", "Limited", "Inc", "GmbH", "LLC", "plc", "Corp", "S.A."]
SECTOR = ["Logistics", "Analytics", "Foods", "Energy", "Systems", "Holdings", "Partners", "Labs", "Media", "Health"]
COUNTRIES = ["GB", "US", "DE", "FR", "NL", "AU", "CA"]


def synthetic_orgs(n, seed=7):
    rnd = random.Random(seed)
    base = []
    for i in range(n // 2):
        name = f"{rnd.choice(WORDS).title()} {rnd.choice(WORDS).title()} {rnd.choice(SECTOR)} {i}"
        base.append((name, rnd.choice(COUNTRIES), f"P{rnd.randint(1000, 9999)}"))
    recs = []
    rid = 0
    for name, cc, pc in base:
        rid += 1
        recs.append(ERRecord(rid, "src_a", f"{name} {rnd.choice(SUFFIX)}", {}, cc, pc))
        rid += 1
        variant = name.upper() if rnd.random() < 0.5 else name.replace("a", "e", 1)
        ident = {"lei": f"L{rid:019d}"} if rnd.random() < 0.1 else {}
        recs.append(ERRecord(rid, "src_b", f"{variant} {rnd.choice(SUFFIX)}", ident, cc, pc if rnd.random() < 0.7 else ""))
    return recs


def test_resolve_20k_records_with_blocking(benchmark):
    recs = synthetic_orgs(20_000)

    def run():
        for r in recs:
            r._norm = None
        return find_candidates(recs)
    t0 = time.perf_counter()
    pairs = benchmark.pedantic(run, rounds=1, iterations=1)
    elapsed = time.perf_counter() - t0
    assert elapsed < 60, f"resolution took {elapsed:.1f}s"
    assert len(pairs) >= 5_000                     # most planted duplicates are found
    assert all(p.decision in ("review", "auto_link") for p in pairs)


def test_search_latency_50k_docs(an_sqlite, benchmark):
    """50k documents over a 5000-word synthetic vocabulary (realistic term selectivity)."""
    p, svc = an_sqlite
    rnd = random.Random(3)
    vocab = [f"{rnd.choice(WORDS)}{i}" for i in range(5000)]
    docs = []
    for i in range(50_000):
        words = " ".join(rnd.choice(vocab) for _ in range(40))
        docs.append(Document("bench", str(i), f"{rnd.choice(WORDS).title()} {rnd.choice(SECTOR)} {i}", words,
                             {"country": rnd.choice(COUNTRIES), "epss": round(rnd.random(), 3)}))
    for i in range(0, len(docs), 5000):
        p.search.index_many(docs[i:i + 5000])
    assert p.search.count("bench") == 50_000
    q = f"({vocab[10]} OR {vocab[20]} OR {vocab[30]}) country:DE epss:>0.3"
    res = benchmark(lambda: svc.search(q, ["bench"], page_size=20))
    assert res["total"] > 0
    assert all(r["fields"]["country"] == "DE" and r["fields"]["epss"] > 0.3 for r in res["results"])
    assert benchmark.stats.stats.median < 2.0

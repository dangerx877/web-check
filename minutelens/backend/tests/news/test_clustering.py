"""Clustering of duplicate, syndicated, late and updated stories. All stories are synthetic."""
import datetime as dt

from minutelens_api.clustering import assign, canonical_url, decide, is_revision, primary_of, similarity

UTC = dt.timezone.utc


def S(sid, headline, *, url=None, provider="p1", publisher="Pub", pid=None, pub="2026-03-09T14:00:00Z",
      precision="second", recv=None, kind="general", cluster=None):
    pub_dt = dt.datetime.fromisoformat(pub.replace("Z", "+00:00"))
    recv_dt = dt.datetime.fromisoformat(recv.replace("Z", "+00:00")) if recv else pub_dt + dt.timedelta(seconds=30)
    return {"story_id": sid, "cluster_id": cluster, "headline": headline, "provider": provider,
            "publisher": publisher, "provider_story_id": pid or sid, "kind": kind,
            "url": url or f"https://{publisher.lower()}.example.com/{sid}",
            "published_at": {"utc": pub_dt, "precision": precision}, "first_received_at": recv_dt}


def store(*stories):
    out = []
    for s in stories:
        s["cluster_id"] = assign(s, out)
        out.append(s)
    return out


def test_new_story_gets_its_own_cluster():
    a = S("a", "Example Widgets raises full-year outlook")
    assert assign(a, []) == "a"
    assert decide(a, []).relation == "new"


def test_syndicated_copies_share_cluster_and_keep_own_links():
    a = S("a", "Example Widgets raises full-year outlook after strong quarter - Reuters", publisher="Reuters",
          provider="gdelt")
    b = S("b", "Example Widgets Raises Full-Year Outlook After Strong Quarter | Yahoo Finance", publisher="Yahoo",
          provider="gdelt", pub="2026-03-09T14:20:00Z")
    c = S("c", "UPDATE 1-Example Widgets raises full year outlook after strong quarter", publisher="Marketscreener",
          provider="p2", pub="2026-03-09T15:00:00Z")
    stored = store(a, b, c)
    assert {s["cluster_id"] for s in stored} == {"a"}
    assert len({s["url"] for s in stored}) == 3           # every copy keeps its own link
    assert decide(c, stored[:2]).relation == "syndicated"


def test_same_canonical_url_is_duplicate_across_providers():
    a = S("a", "Headline one here today", url="https://www.news.example.com/story/123?utm_source=x#top")
    b = S("b", "Completely different wording", provider="p2", url="https://news.example.com/story/123/")
    stored = store(a, b)
    assert stored[1]["cluster_id"] == "a" and decide(b, stored[:1]).relation == "duplicate"
    assert canonical_url("https://www.news.example.com/story/123/?b=2&utm_medium=y&a=1#f") == \
        "https://news.example.com/story/123?a=1&b=2"


def test_late_duplicate_joins_existing_cluster_and_earliest_received_is_primary():
    early = S("early", "Example Widgets recalls 10,000 units over battery fault", publisher="WireA",
              recv="2026-03-09T14:00:10Z")
    late = S("late", "Example Widgets recalls 10,000 units over battery fault", publisher="WireB", provider="p2",
             recv="2026-03-10T09:00:00Z")        # arrives the next morning
    stored = store(early, late)
    assert stored[1]["cluster_id"] == "early"
    assert primary_of(stored)["story_id"] == "early"
    # even if the late copy had been stored first, the earliest-received copy is primary
    assert primary_of([late, early])["story_id"] == "early"
    assert decide(late, [early]).primary_story_id == "early"


def test_update_of_same_item_is_a_revision_not_a_new_copy():
    a = S("a", "Example Widgets CEO to step down", pid="X1")
    a2 = S("a2", "Example Widgets CEO to step down; successor named", pid="X1", pub="2026-03-09T14:40:00Z")
    stored = store(a)
    d = decide(a2, stored)
    assert d.relation == "update" and d.cluster_id == "a"
    assert is_revision(a2, a)
    assert not is_revision(S("z", "x", provider="other", pid="X1"), a)


def test_different_numbers_do_not_cluster():
    a = S("a", "US consumer prices rise 0.3% in November", publisher="A")
    b = S("b", "US consumer prices rise 0.4% in November", publisher="B", provider="p2")
    stored = store(a, b)
    assert stored[1]["cluster_id"] == "b"


def test_distinct_filings_never_cluster():
    a = S("a", "Example Widgets Corp files Form 8-K: Item 8.01 Other Events", kind="filing", provider="sec_edgar",
          publisher="SEC EDGAR")
    b = S("b", "Example Widgets Corp files Form 8-K: Item 8.01 Other Events", kind="filing", provider="sec_edgar",
          publisher="SEC EDGAR", pub="2026-03-09T16:00:00Z")
    stored = store(a, b)
    assert stored[1]["cluster_id"] == "b"


def test_far_apart_in_time_does_not_cluster():
    a = S("a", "Example Widgets announces new product line for retail", publisher="A")
    b = S("b", "Example Widgets announces new product line for retail", publisher="B", provider="p2",
          pub="2026-03-20T14:00:00Z")
    assert store(a, b)[1]["cluster_id"] == "b"


def test_date_only_story_clusters_within_its_day():
    a = S("a", "Example Widgets opens new headquarters in Austin", publisher="A")
    b = S("b", "Example Widgets opens new headquarters in Austin", publisher="B", provider="p2",
          pub="2026-03-09T00:00:00Z", precision="day")
    assert store(a, b)[1]["cluster_id"] == "a"


def test_short_headlines_need_exact_match():
    a = S("a", "Stocks fall", publisher="A")
    b = S("b", "Stocks fall sharply", publisher="B", provider="p2")
    assert store(a, b)[1]["cluster_id"] == "b"


def test_similarity_is_case_and_publisher_suffix_insensitive():
    assert similarity("Fed holds rates steady - CNBC", "FED HOLDS RATES STEADY | Reuters") == 1.0
    assert similarity("Fed holds rates steady", "Oil prices climb on supply fears") < 0.5


def test_works_with_rawstory_like_objects():
    from minutelens_api.providers.base import RawStory, Stamp
    r = RawStory(provider="p", provider_story_id="9", headline="Example headline about widgets and gadgets",
                 publisher="P", url="https://example.com/9",
                 published_at=Stamp(dt.datetime(2026, 3, 9, 14, tzinfo=UTC), "second"), kind="general")
    cid = assign(r, [])
    assert cid.startswith("c_")

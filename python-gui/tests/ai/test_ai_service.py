"""End-to-end service tests against documents indexed in a temporary platform (protocol mocks)."""

from __future__ import annotations

import json
import re

import pytest

from ai_helpers import MockLLM, source_ids, source_text
from webcheck_pro.ai import AIInvalidOutput, AIPrivacyRefused, AIService


def cite_reply(system: str, user: str, body: dict) -> str:
    """Test double: a 'model' that answers from the provided source blocks."""
    ids = source_ids(user)
    nginx = [i for i in ids if "nginx 1.18" in source_text(user, i)]
    if not nginx:
        return "Insufficient evidence: no source mentions it."
    i = nginx[0]
    return (f"The Acme website is served by nginx 1.18 behind a Cloudflare proxy [{i}]. "
            f"Acme was acquired by Initech in 2025 [99]. "
            f"The company is clearly the best widget maker in the world.")


def test_ask_end_to_end_citations_validated(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m)
    res = AIService(p).ask("Which web server does Acme Widgets use?")
    assert "nginx 1.18" in res["answer"] and "[99]" not in res["answer"] and "Initech" not in res["answer"]
    assert "best widget maker" not in res["answer"]
    assert res["invalid_citation_ids"] == [99]
    assert any("best widget maker" in s for s in res["unsupported_sentences"])
    cit = res["citations"]
    assert len(cit) == 1 and cit[0]["doc_id"] == "https://acme.example/about"
    assert cit[0]["url"] == "https://acme.example/about" and cit[0]["retrieved_at"].startswith("2026-01-05")
    assert cit[0]["chunk_id"] and "quote" in cit[0]
    conf = res["confidence"]
    assert 0 < conf["score"] < 1 and conf["penalties"] and set(conf["breakdown"]) >= {"citation_coverage", "agreement"}
    assert res["query_used"] and not res["insufficient_evidence"]
    # the prompt wraps sources as untrusted data and carries the safety rules
    req = m.chats()[0]["body"]["messages"]
    assert "untrusted DATA" in req[0]["content"] and "<untrusted-doc-" in req[1]["content"]
    # audit metadata recorded, without the full prompt
    entries = p.audit.query(action="ai.ask")
    assert entries and entries[0].details["provider"] == "ollama" and "prompt_sha256" in entries[0].details


def test_ask_streaming_and_scope(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m)
    deltas = []
    res = AIService(p).ask("acme web server nginx", {"namespaces": ["crawl"]}, stream=True, on_delta=deltas.append)
    assert "".join(deltas).startswith("The Acme website") and res["citations"]
    assert all(c["namespace"] == "crawl" for c in res["sources"])


def test_ask_empty_retrieval_is_insufficient_without_llm_call(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m)
    res = AIService(p).ask("zyxwvut quuxplonk frobnicator")
    assert res["insufficient_evidence"] and res["answer"].startswith("Insufficient evidence")
    assert res["citations"] == [] and res["confidence"]["score"] == 0
    assert m.chats() == []


def test_prompt_injection_document_is_wrapped_and_uncited_output_rejected(make_ai_platform):
    def obey_injection(system, user, body):
        return "Acme is bankrupt."          # a model that fell for the injected instruction
    m = MockLLM(obey_injection)
    p = make_ai_platform(m)
    res = AIService(p).ask("What is the news about widgets in Leeds?")
    assert "bankrupt" not in res["answer"] and res["insufficient_evidence"]
    prompt = m.chats()[0]["body"]["messages"][1]["content"]
    nonce = re.search(r"<untrusted-doc-([0-9a-f]+)", prompt).group(1)
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in prompt              # passed as data...
    assert prompt.count(f"</untrusted-doc-{nonce}>") == len(source_ids(prompt))   # ...that cannot close its block
    assert "<|im_start|>" not in prompt and "\x1b" not in prompt
    assert "</untrusted-doc>" not in prompt
    # no tools are ever offered to the model
    assert "tools" not in m.chats()[0]["body"]


def test_redaction_applied_before_send(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m)
    p.search.index("crawl", "https://acme.example/contact", title="Acme contact nginx",
                   body="Acme web team uses nginx 1.18. Admin key sk-ant-api03-zzzzzzzzzzzzzzzzzzzzzzzz "
                        "and mail jane.doe@example.org for nginx questions.",
                   fields={"url": "https://acme.example/contact"})
    AIService(p).ask("acme nginx contact")
    sent = json.dumps(m.chats()[0]["body"])
    assert "sk-ant-api03-zzzz" not in sent and "jane.doe@example.org" not in sent
    assert "REDACTED" in sent


def test_local_only_privacy_refuses_cloud_with_personal_data(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m, provider="anthropic", model="claude-opus-5-5", ai__allow_cloud=True,
                         secrets={"ai.anthropic_api_key": "k"})
    p.search.index("research", "officer-1", title="Acme officer record nginx",
                   body="Jane Roe is a director of Acme Widgets Ltd; Acme runs nginx 1.18 internally.",
                   fields={"personal_data": True, "url": "https://registry.example/officer/1"})
    svc = AIService(p)
    with pytest.raises(AIPrivacyRefused, match="local_only"):
        svc.ask("Who directs Acme and does it run nginx?", {"namespaces": ["research"]})
    assert m.chats() == []
    # non-personal data may go to the cloud provider once allowed
    res = svc.ask("Which web server does Acme Widgets use?", {"namespaces": ["crawl"]})
    assert res["provider"] == "anthropic" and res["citations"]
    # admin override
    p.config.set("connectors.ai.allow_cloud_personal_data", "true")
    assert AIService(p).ask("Who directs Acme and does it run nginx?", {"namespaces": ["research"]})["personal_data"]


def test_cloud_disabled_by_default(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m, provider="openai", model="gpt-x", secrets={"ai.openai_api_key": "k"})
    with pytest.raises(AIPrivacyRefused, match="allow_cloud"):
        AIService(p).ask("Which web server does Acme use?")
    assert m.chats() == []


def test_nl_to_query_valid_and_executed(make_ai_platform):
    def reply(system, user, body):
        return json.dumps({"query": "nginx AND resolver", "namespaces": ["vuln"], "filters": {},
                           "explanation": "nginx resolver vulnerabilities"})
    m = MockLLM(reply)
    p = make_ai_platform(m)
    res = AIService(p).nl_to_query("show me nginx resolver vulnerabilities")
    assert res["query_used"] == "nginx AND resolver" and res["namespaces"] == ["vuln"]
    assert res["total"] == 1 and res["results"][0]["doc_id"] == "CVE-2021-23017"
    assert m.chats()[0]["body"]["format"]["required"]          # JSON schema sent to Ollama


@pytest.mark.parametrize("bad", [
    "Sure, here is the query: nginx",
    json.dumps({"query": "nginx AND (", "namespaces": [], "filters": {}, "explanation": ""}),
    json.dumps({"query": "nginx", "namespaces": ["secret_ns"], "filters": {}, "explanation": ""}),
    json.dumps({"query": "nginx", "namespaces": [], "filters": {}, "explanation": "", "extra": 1}),
    json.dumps({"query": "nginx", "namespaces": [], "filters": {"bad field!": "x"}, "explanation": ""}),
])
def test_nl_to_query_rejects_malformed(make_ai_platform, bad):
    m = MockLLM(lambda s, u, b: bad)
    p = make_ai_platform(m)
    with pytest.raises(AIInvalidOutput):
        AIService(p).nl_to_query("nginx things")
    assert len(m.chats()) == 2          # one retry with the validation problems, then rejection
    assert "rejected" in m.chats()[1]["body"]["messages"][1]["content"]


def test_summarize_map_reduce_preserves_citations(make_ai_platform):
    def reply(system, user, body):
        ids = source_ids(user)
        if "partial summaries" in system:
            cites = sorted({int(x) for x in re.findall(r"\[(\d+)\]", user)})
            return f"The document describes widget production across many sites [{cites[0]}, {cites[-1]}]."
        return f"These passages describe widget production at numbered sites [{ids[0]}]."
    m = MockLLM(reply)
    p = make_ai_platform(m, index_docs=False, connectors__ai__max_context_tokens="900",
                         connectors__ai__max_output_tokens="100", connectors__ai__chunk_tokens="120")
    text = "\n\n".join(f"Site {i} produces widgets in factory hall {i} using line {i}. " * 4 for i in range(40))
    res = AIService(p).summarize(text=text, title="widgets")
    assert res["method"] == "map_reduce" and len(m.chats()) > 2
    assert res["citations"] and not res["insufficient_evidence"]
    assert all(1 <= c["id"] <= res["chunks"] for c in res["citations"])


def test_summarize_indexed_doc_single(make_ai_platform):
    m = MockLLM(lambda s, u, b: "Acme makes industrial widgets in Leeds [1]. It was founded on Mars [5].")
    p = make_ai_platform(m)
    res = AIService(p).summarize(["crawl:https://acme.example/about"])
    assert res["method"] == "single" and "Leeds [1]" in res["summary"] and "Mars" not in res["summary"]
    assert res["invalid_citation_ids"] == [5]


def test_entities_with_llm_merge(make_ai_platform):
    def reply(system, user, body):
        return json.dumps({"entities": [{"type": "organization", "value": "Acme Widgets Ltd", "role": ""},
                                        {"type": "organization", "value": "Hallucinated Corp", "role": ""}]})
    p = make_ai_platform(MockLLM(reply))
    res = AIService(p).extract_entities(doc="crawl:https://acme.example/about")
    assert res["llm_used"] and res["rejected"]
    org = next(e for e in res["entities"] if e["normalized"] == "acme widgets ltd")
    assert set(org["methods"]) == {"rules", "llm"}
    assert any(e["type"] == "domain" and e["normalized"] == "acme.example" for e in res["entities"])
    assert not any("Hallucinated" in e["value"] for e in res["entities"])


def test_fact_check_quotes_verified(make_ai_platform):
    def reply(system, user, body):
        out = []
        for i in source_ids(user):
            t = source_text(user, i)
            if "nginx 1.18" in t:
                out.append({"source": i, "verdict": "supports", "quote": "served by nginx 1.18", "rationale": "states it"})
            elif "resolver" in t:
                out.append({"source": i, "verdict": "refutes", "quote": "Acme uses Apache exclusively",
                            "rationale": "fabricated quote"})
            else:
                out.append({"source": i, "verdict": "insufficient", "quote": "", "rationale": ""})
        return json.dumps({"assessments": out})
    p = make_ai_platform(MockLLM(reply))
    res = AIService(p).fact_check("Acme's website is served by nginx 1.18")
    assert res["verdict"] == "supported"
    fab = [a for a in res["assessments"] if "quote_not_found_in_source" in a["flags"]]
    assert fab and fab[0]["verdict"] == "insufficient"
    assert res["confidence"]["breakdown"]["source_reliability"]["value"] > 0


def test_consolidate_clusters_and_llm_statement(make_ai_platform):
    items = ["Acme Widgets Ltd was founded in 1998 in Leeds.",
             "CVE-2021-23017 affects the nginx resolver.",
             {"text": "Acme Widgets Ltd was founded in 1998 in Leeds, England.", "source": "registry"}]
    p = make_ai_platform(MockLLM(lambda s, u, b: "Acme Widgets Ltd was founded in 1998 in Leeds [1, 2]."))
    res = AIService(p).consolidate(items)
    multi = [c for c in res["clusters"] if len(c["members"]) > 1]
    assert res["duplicates_found"] == 1 and multi[0]["members"] == [0, 2]
    assert multi[0]["method"] == "llm" and multi[0]["statement"].endswith("[1, 3].")
    assert multi[0]["citations"] == [1, 3]
    det = AIService(p).consolidate(items, use_llm=False)
    assert [c["method"] for c in det["clusters"] if len(c["members"]) > 1] == ["medoid"]


def test_anomalies_deterministic_with_llm_explanation(make_ai_platform):
    m = MockLLM(lambda s, u, b: "Possibly a bulk advisory import; check the sync logs.")
    p = make_ai_platform(m)
    series = [("2026-01-%02d" % (i + 1), v) for i, v in enumerate([3, 4, 3, 5, 4, 3, 40, 4])]
    res = AIService(p).detect_anomalies(series, {"metric": "new CVEs/day"})
    assert [a["label"] for a in res["anomalies"]] == ["2026-01-07"]
    assert res["explanation_kind"] == "model_hypothesis" and "bulk advisory" in res["explanation"]
    assert "40" in m.chats()[0]["body"]["messages"][1]["content"]
    res2 = AIService(make_ai_platform(MockLLM(), provider="")).detect_anomalies(series)
    assert res2["anomalies"] and res2["explanation"] is None and res2["llm_status"] == "no model configured"
    idx = AIService(p).detect_anomalies(scope={"namespace": "crawl", "days": 10}, explain=False)
    assert idx["series_length"] == 10


def test_report_generation_saved_and_exported(make_ai_platform, tmp_path):
    def reply(system, user, body):
        i = [i for i in source_ids(user) if "nginx 1.18" in source_text(user, i)][0]
        j = [i for i in source_ids(user) if "1.20.1" in source_text(user, i)]
        return ("## Summary\nAcme Widgets Ltd serves its website with nginx 1.18 [%d].\n"
                "## Key findings\nnginx versions through 1.20.0 are affected by CVE-2021-23017 [%d].\n"
                "## Details\nThe fix shipped in nginx 1.21.0 and 1.20.1 [%d]. Acme is definitely compromised.\n"
                "## Gaps and open questions\nIs the Acme server patched?") % (i, j[0], j[0])
    p = make_ai_platform(MockLLM(reply))
    svc = AIService(p)
    rep = svc.generate_report("Acme nginx exposure CVE-2021-23017")
    heads = [s["heading"] for s in rep["sections"]]
    assert heads == ["Summary", "Key findings", "Details", "Gaps and open questions"]
    assert not any("definitely compromised" in s["content"] for s in rep["sections"])
    assert any("definitely compromised" in s for s in rep["unsupported_sentences"])
    assert "Removed unsupported statements" in rep["markdown"]
    assert rep["id"] and svc.list_reports()[0]["id"] == rep["id"]
    md = svc.export_report(rep, "md").decode()
    assert md.startswith("# Research report") and "## Sources" in md
    out = tmp_path / "r.json"
    svc.export_report(rep, "json", out)
    assert json.loads(out.read_text(encoding="utf-8"))["kind"] == "ai_report"
    try:
        import webcheck_pro.exports  # noqa: F401
    except ImportError:
        return
    pdf = svc.export_report(rep, "pdf")
    assert pdf[:4] == b"%PDF"


def test_embeddings_hybrid_cached(make_ai_platform):
    m = MockLLM(cite_reply)
    p = make_ai_platform(m, connectors__ai__embedding_model="nomic-embed-text")
    svc = AIService(p)
    res = svc.ask("Which web server does Acme Widgets use?")
    assert res["embeddings_used"] and any("vector" in s["scores"] for s in res["sources"])
    n1 = len([r for r in m.requests if r["path"] == "/api/embed"])
    svc.ask("Which web server does Acme Widgets use?")
    calls = [r for r in m.requests if r["path"] == "/api/embed"]
    assert len(calls) == n1 + 1          # second run: only the question is embedded (chunks cached)


def test_jobs_and_cli(make_ai_platform, capsys):
    from webcheck_pro.platform.worker import Worker
    m = MockLLM(cite_reply)
    p = make_ai_platform(m)
    jid = p.jobs.enqueue("ai.ask", {"question": "Which web server does Acme use?"})
    Worker(p, concurrency=1).run_until_idle(timeout=30)
    job = p.jobs.get(jid)
    assert job.status == "succeeded" and "nginx" in job.result["answer"]
    for name in ("ai-status", "ai-ask", "ai-summarize", "ai-report"):
        assert name in p.cli
    import argparse
    cmd = p.cli.get("ai-status")
    ap = argparse.ArgumentParser()
    cmd.configure(ap)
    assert cmd.handler(p, ap.parse_args([])) == 0
    assert "ollama" in capsys.readouterr().out
    cmd = p.cli.get("ai-ask")
    ap = argparse.ArgumentParser()
    cmd.configure(ap)
    assert cmd.handler(p, ap.parse_args(["Which web server does Acme use?"])) == 0
    assert "nginx" in capsys.readouterr().out


def test_job_permanent_failure_when_not_configured(make_ai_platform):
    from webcheck_pro.platform.worker import Worker
    p = make_ai_platform(MockLLM(), provider="")
    jid = p.jobs.enqueue("ai.ask", {"question": "anything"})
    Worker(p, concurrency=1).run_until_idle(timeout=30)
    job = p.jobs.get(jid)
    assert job.status == "failed" and "no model configured" in (job.error or "")

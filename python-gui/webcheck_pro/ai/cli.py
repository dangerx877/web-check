"""CLI commands: ai-status, ai-ask, ai-summarize, ai-report, ai-extract, ai-anomalies."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .errors import AIError


def _actor() -> str:
    from ..platform.cli_registry import cli_actor
    return cli_actor()


def _print(obj: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, indent=2, default=str, ensure_ascii=False))


def _service(platform: Any):
    from .service import AIService
    return AIService(platform)


def _guard(fn):
    def run(platform: Any, args: argparse.Namespace) -> int:
        try:
            return fn(platform, args)
        except (AIError, ValueError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    return run


@_guard
def _status(platform: Any, args: argparse.Namespace) -> int:
    st = _service(platform).status()
    if args.json:
        _print(st, True)
    else:
        print(f"provider : {st['provider'] or '-'}\nmodel    : {st['model'] or '-'}\nlocal    : {st['local']}\n"
              f"privacy  : {st['privacy_mode']} (allow_cloud={st['allow_cloud']})\n"
              f"embedding: {st['embedding_model'] or '-'}\nstatus   : {st.get('message', '')}")
    return 0 if st.get("health") and st["health"].get("ok") else 1


def _cfg_ask(p: argparse.ArgumentParser) -> None:
    p.add_argument("question")
    p.add_argument("--namespace", "-n", action="append", default=None, help="restrict to a search namespace")
    p.add_argument("--stream", action="store_true", help="print tokens as they arrive (preliminary text)")
    p.add_argument("--json", action="store_true")


@_guard
def _ask(platform: Any, args: argparse.Namespace) -> int:
    on_delta = (lambda t: (sys.stdout.write(t), sys.stdout.flush())) if args.stream and not args.json else None
    res = _service(platform).ask(args.question, {"namespaces": args.namespace}, stream=bool(on_delta),
                                 on_delta=on_delta, actor=_actor())
    if args.json:
        _print(res, True)
        return 0
    if on_delta:
        print("\n\n--- validated answer ---")
    print(res["answer"])
    print(f"\nquery: {res['query_used']}   confidence: {res['confidence']['score']:.2f} ({res['confidence']['level']})")
    for c in res["citations"]:
        print(f"[{c['id']}] {c['title'] or c['doc_id']} – {c['url'] or c['namespace'] + ':' + c['doc_id']}")
    if res.get("unsupported_sentences"):
        print(f"\n{len(res['unsupported_sentences'])} uncited statement(s) removed.")
    return 0


def _cfg_sum(p: argparse.ArgumentParser) -> None:
    p.add_argument("--doc", action="append", default=[], help="namespace:doc_id of an indexed document")
    p.add_argument("--file", help="UTF-8 text file to summarise")
    p.add_argument("--words", type=int, default=200)
    p.add_argument("--json", action="store_true")


@_guard
def _summarize(platform: Any, args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8", errors="replace") if args.file else None
    res = _service(platform).summarize(args.doc or None, text, title=Path(args.file).name if args.file else "",
                                       max_words=args.words, actor=_actor())
    if args.json:
        _print(res, True)
    else:
        print(res["summary"])
        print(f"\nconfidence: {res['confidence']['score']:.2f} – {res['chunks']} chunk(s), method {res['method']}")
    return 0


def _cfg_report(p: argparse.ArgumentParser) -> None:
    p.add_argument("topic", nargs="?", default=None)
    p.add_argument("--workspace", default=None)
    p.add_argument("--namespace", "-n", action="append", default=None)
    p.add_argument("--format", "-f", default="md", help="md, json, pdf, xlsx, csv")
    p.add_argument("--output", "-o", default=None, help="output file (default: stdout for md/json)")


@_guard
def _report(platform: Any, args: argparse.Namespace) -> int:
    svc = _service(platform)
    rep = svc.generate_report(args.topic, args.workspace, namespaces=args.namespace, actor=_actor())
    if args.output:
        svc.export_report(rep, args.format, args.output)
        print(f"written {args.output}")
    else:
        data = svc.export_report(rep, args.format if args.format in ("md", "json") else "md")
        sys.stdout.write(data.decode("utf-8"))
    return 0


def _cfg_extract(p: argparse.ArgumentParser) -> None:
    p.add_argument("--file")
    p.add_argument("--doc", help="namespace:doc_id")
    p.add_argument("--no-llm", action="store_true")
    p.add_argument("--json", action="store_true")


@_guard
def _extract(platform: Any, args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8", errors="replace") if args.file else None
    if text is None and not args.doc:
        text = sys.stdin.read()
    res = _service(platform).extract_entities(text, args.doc, use_llm=False if args.no_llm else None, actor=_actor())
    if args.json:
        _print(res, True)
    else:
        for e in res["entities"]:
            print(f"{e['type']:<13} {e['confidence']:.2f}  {e['value']}{'  [personal]' if e['personal_data'] else ''}")
        print(f"\nLLM: {res['llm_status']}")
    return 0


def _cfg_anom(p: argparse.ArgumentParser) -> None:
    p.add_argument("--namespace", required=True)
    p.add_argument("--days", type=int, default=90)
    p.add_argument("--date-field", default=None)
    p.add_argument("--threshold", type=float, default=3.5)
    p.add_argument("--no-explain", action="store_true")
    p.add_argument("--json", action="store_true")


@_guard
def _anomalies(platform: Any, args: argparse.Namespace) -> int:
    res = _service(platform).detect_anomalies(scope={"namespace": args.namespace, "days": args.days,
                                                     "date_field": args.date_field}, threshold=args.threshold,
                                              explain=False if args.no_explain else None, actor=_actor())
    if args.json:
        _print(res, True)
    else:
        for a in res["anomalies"]:
            print(f"{a['label']}: {a['value']} (expected ~{a['expected']}, z={a['score']}, {a['direction']})")
        if not res["anomalies"]:
            print("no anomalies")
        if res["explanation"]:
            print("\nPossible explanations (model hypothesis):\n" + res["explanation"])
    return 0


def register_commands(platform: Any) -> None:
    reg = platform.cli.register_command
    reg("ai-status", lambda p: p.add_argument("--json", action="store_true"), _status,
        help="Show AI provider/model configuration and health")
    reg("ai-ask", _cfg_ask, _ask, help="Ask a question answered from indexed documents with citations")
    reg("ai-summarize", _cfg_sum, _summarize, help="Summarise indexed documents or a text file")
    reg("ai-report", _cfg_report, _report, help="Generate a cited research report for a topic/workspace")
    reg("ai-extract", _cfg_extract, _extract, help="Extract entities (rules + optional LLM)")
    reg("ai-anomalies", _cfg_anom, _anomalies, help="Detect anomalies in daily document counts")

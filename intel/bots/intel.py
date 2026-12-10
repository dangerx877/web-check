#!/usr/bin/env python3
"""Research automation for the evidence register. Standard library only; no AI or paid APIs.

Commands:
  validate   check the register: unique ids, known grades/areas, links point at real items, every item sourced
  metrics    coverage counts by area, grade and link type (written to data/metrics.json)
  links      check source URLs politely (1 request/second, cached for 7 days) -> data/link_status.json
  export     write items.csv, links.csv and graph.graphml to data/exports/
  path A B   shortest documented route between two items, with the reason for each hop
  merge FILE add a staging file ({"items":[...],"links":[...]}) after checking it; nothing is written if it fails
"""
import csv, json, sys, time, urllib.request, urllib.error
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

DATA = Path(__file__).resolve().parent.parent / "data"
REG = DATA / "evidence_register.json"
LINK_TYPES = {"proven_money_flow", "documented_sequence", "timing_or_shared_actors", "alleged_causation"}


def load():
    return json.loads(REG.read_text())


def validate(reg):
    errs, ids = [], Counter(i["id"] for i in reg["items"])
    errs += [f"duplicate item id {k}" for k, v in ids.items() if v > 1]
    for i in reg["items"]:
        if i["grade"] not in reg["grades"]:
            errs.append(f"{i['id']}: unknown grade {i['grade']}")
        if i["area"] not in reg["areas"]:
            errs.append(f"{i['id']}: unknown area {i['area']}")
        if not i["sources"]:
            errs.append(f"{i['id']}: no sources")
        for s in i["sources"]:
            if not s["url"].startswith("https://"):
                errs.append(f"{i['id']}: non-https source {s['url']}")
    for l in reg["links"]:
        for end in (l["from"], l["to"]):
            if end not in ids:
                errs.append(f"{l['id']}: unknown item {end}")
        if l["type"] not in LINK_TYPES:
            errs.append(f"{l['id']}: unknown link type {l['type']}")
        if not l["why"].strip():
            errs.append(f"{l['id']}: no explanation")
    pairs = Counter(tuple(sorted((l["from"], l["to"]))) for l in reg["links"])
    errs += [f"duplicate link {a}-{b}" for (a, b), v in pairs.items() if v > 1]
    for t in reg["threads"]:
        errs += [f"thread '{t['title']}': unknown item {x}" for x in t["items"] if x not in ids]
    return errs


def metrics(reg):
    linked = {e for l in reg["links"] for e in (l["from"], l["to"])}
    m = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "items": len(reg["items"]),
        "links": len(reg["links"]),
        "sources": sum(len(i["sources"]) for i in reg["items"]),
        "unique_source_urls": len({s["url"] for i in reg["items"] for s in i["sources"]}),
        "items_without_links": sorted(i["id"] for i in reg["items"] if i["id"] not in linked),
        "by_area": dict(Counter(reg["areas"][i["area"]] for i in reg["items"])),
        "by_grade": dict(Counter(reg["grades"][i["grade"]] for i in reg["items"])),
        "by_link_type": dict(Counter(l["type"] for l in reg["links"])),
    }
    (DATA / "metrics.json").write_text(json.dumps(m, indent=1))
    return m


def check_links(reg, max_age_days=7):
    cache_file = DATA / "link_status.json"
    cache = json.loads(cache_file.read_text()) if cache_file.exists() else {}
    now = time.time()
    urls = sorted({s["url"] for i in reg["items"] for s in i["sources"]})
    for u in urls:
        if u in cache and now - cache[u]["checked"] < max_age_days * 86400:
            continue
        req = urllib.request.Request(u, method="HEAD", headers={"User-Agent": "evidence-register-link-check/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
        except Exception as e:  # network refusal, timeout, DNS
            status = f"error: {type(e).__name__}"
        cache[u] = {"status": status, "checked": now}
        cache_file.write_text(json.dumps(cache, indent=1))
        time.sleep(1)
    bad = {u: v["status"] for u, v in cache.items() if u in urls and v["status"] not in (200, 301, 302, 403, 405)}
    return len(urls), bad


def export(reg):
    out = DATA / "exports"
    out.mkdir(exist_ok=True)
    with open(out / "items.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "area", "title", "grade", "date", "finding", "response", "sources"])
        for i in reg["items"]:
            w.writerow([i["id"], reg["areas"][i["area"]], i["title"], reg["grades"][i["grade"]], i["date"],
                        i["finding"], i["response"], " | ".join(s["url"] for s in i["sources"])])
    with open(out / "links.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "from", "to", "type", "why"])
        for l in reg["links"]:
            w.writerow([l["id"], l["from"], l["to"], l["type"], l["why"]])
    g = ['<?xml version="1.0" encoding="UTF-8"?>',
         '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
         '<key id="title" for="node" attr.name="title" attr.type="string"/>',
         '<key id="grade" for="node" attr.name="grade" attr.type="string"/>',
         '<key id="area" for="node" attr.name="area" attr.type="string"/>',
         '<key id="type" for="edge" attr.name="type" attr.type="string"/>',
         '<key id="why" for="edge" attr.name="why" attr.type="string"/>',
         '<graph edgedefault="directed">']
    for i in reg["items"]:
        g.append(f'<node id="{escape(i["id"])}"><data key="title">{escape(i["title"])}</data>'
                 f'<data key="grade">{escape(reg["grades"][i["grade"]])}</data><data key="area">{escape(i["area"])}</data></node>')
    for l in reg["links"]:
        g.append(f'<edge id="{l["id"]}" source="{escape(l["from"])}" target="{escape(l["to"])}">'
                 f'<data key="type">{l["type"]}</data><data key="why">{escape(l["why"])}</data></edge>')
    g += ["</graph>", "</graphml>"]
    (out / "graph.graphml").write_text("\n".join(g))
    return out


def path(reg, a, b):
    adj = {}
    for l in reg["links"]:
        adj.setdefault(l["from"], []).append((l["to"], l))
        adj.setdefault(l["to"], []).append((l["from"], l))
    prev, q = {a: None}, deque([a])
    while q:
        n = q.popleft()
        if n == b:
            break
        for m, l in adj.get(n, []):
            if m not in prev:
                prev[m] = (n, l)
                q.append(m)
    if b not in prev:
        return None
    hops, n = [], b
    while prev[n]:
        p, l = prev[n]
        hops.append((p, n, l))
        n = p
    return hops[::-1]


SHORT = {"m": "proven_money_flow", "s": "documented_sequence", "t": "timing_or_shared_actors", "a": "alleged_causation"}
ITEM_KEYS = {"id", "area", "title", "grade", "date", "year", "president", "party", "finding", "response", "sources"}


def merge(reg, path_):
    new = json.loads(Path(path_).read_text())
    for e, label in reg.get("eras", {}).items():
        reg["areas"].setdefault(e, label)
    have = {i["id"] for i in reg["items"]}
    problems, items = [], []
    for i in new["items"]:
        miss = ITEM_KEYS - i.keys()
        if miss:
            problems.append(f"{i.get('id')}: missing {sorted(miss)}")
            continue
        if i["id"] in have:
            problems.append(f"{i['id']}: id already used")
        i.setdefault("subject", "us-presidency")
        i.setdefault("hub", False)
        i["era"] = i["area"]
        items.append(i)
        have.add(i["id"])
    n0 = len(reg["links"])
    links = [{"id": f"L{n0 + k + 1:03d}", "from": l["from"], "to": l["to"],
              "type": SHORT.get(l["type"], l["type"]), "why": l["why"]} for k, l in enumerate(new["links"])]
    trial = dict(reg, items=reg["items"] + items, links=reg["links"] + links)
    errs = problems + validate(trial)
    if errs:
        return errs
    REG.write_text(json.dumps(trial, indent=1, ensure_ascii=False))
    return [f"merged {len(items)} items and {len(links)} links"]


def main(argv):
    reg = load()
    cmd = argv[1] if len(argv) > 1 else "validate"
    if cmd == "validate":
        errs = validate(reg)
        print("\n".join(errs) or f"OK: {len(reg['items'])} items, {len(reg['links'])} links")
        return 1 if errs else 0
    if cmd == "metrics":
        print(json.dumps(metrics(reg), indent=1))
    elif cmd == "links":
        n, bad = check_links(reg)
        print(f"{n} URLs checked; {len(bad)} need attention")
        for u, s in sorted(bad.items()):
            print(f"  {s}  {u}")
    elif cmd == "merge" and len(argv) == 3:
        out = merge(reg, argv[2])
        print("\n".join(out))
        return 0 if out[0].startswith("merged") else 1
    elif cmd == "export":
        print("wrote", export(reg))
    elif cmd == "path" and len(argv) == 4:
        hops = path(reg, argv[2], argv[3])
        if hops is None:
            print("No documented route between these items.")
        for p, n, l in hops or []:
            print(f"{p} -> {n}  [{l['type']}] {l['why']}")
        print("A route is a chain of documented links, not proof that the ends are connected by wrongdoing.")
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

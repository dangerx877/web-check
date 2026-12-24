"""Offline matcher for the retire.js vulnerability repository (``data/retirejs/jsrepository.json``).

The repository is the retire.js project's own data file (Apache-2.0, redistributed unchanged; see
``data/retirejs/NOTICE``). This module re-implements, in Python, the parts of retire.js
(https://github.com/RetireJS/retire.js, ``node/lib/retire.js``) that work without a JavaScript runtime:

* ``uri`` extractors on full script URLs and ``filename`` extractors on the last path segment,
* ``filecontent`` and ``filecontentreplace`` extractors on script bodies,
* ``hashes`` (SHA-1 of the newline-normalised body),
* the version-range check (``atOrAbove`` <= version < ``below``, ``excludes``) with retire.js's own
  version ordering (``isAtOrAbove`` / ``toComparableParts``).

``func`` extractors need a JavaScript engine and are not used.

Safety: script bodies are hostile input and the retire.js regexes were written for a JavaScript engine.
Before compiling, every pattern is rewritten so that no single regex contains an unbounded wildcard:

* top-level ``[\\s\\S]*`` / ``(?:.|\\r|\\n)+`` ("any gap") and top-level ``.*`` / ``.+`` ("line gap") split the
  pattern into segments that are searched one after another (the earliest occurrence of each following
  segment is always the best choice for an unbounded gap, so the result is the same as backtracking);
  a failed search is cached, so many start positions cost linear time, not quadratic;
* ``.*`` inside groups becomes ``[^\\n]{0,1000}``, and ``(.*\\n)*`` repeats at most 50 lines.

Patterns that still do not compile with Python's ``re`` (e.g. a variable-width look-behind) are skipped and
counted in :func:`stats`. Each body scan also has a wall-clock budget.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DATA_FILE = Path(__file__).with_name("data") / "retirejs" / "jsrepository.json"
SOURCE_URL = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json"
VERSION_RX = r"[0-9][0-9.a-z_\\-]+"            # retire.js replaceVersion()
MAX_CONTENT = 600_000                           # characters of a script body scanned
MAX_STARTS = 64                                 # start positions tried per pattern and body
SCAN_BUDGET_S = 2.0                             # wall-clock budget for one body
LINE_WILDCARD = r"[^\n]{0,1000}"
SKIP_COMPONENTS = {"retire-example", "dont check"}

_HASH_LIKE = re.compile(r"^[0-9a-f]{7,}$")
_MIN_SUFFIX = re.compile(r"(\.|-)min$")


# ------------------------------------------------------------------------------------------ versions --
def _parts(version: str) -> list[tuple[int, Any]]:
    """retire.js toComparableParts(): (rank, value); 0 = numeric after '-', 1 = text, 2 = numeric."""
    tokens = re.split(r"([.\-+])", version)
    out: list[tuple[int, Any]] = []
    for i in range(0, len(tokens), 2):
        part = tokens[i]
        sep = tokens[i - 1] if i else ""
        if part.isdigit() and part.isascii():
            out.append((0 if sep == "-" else 2, int(part)))
        else:
            out.append((1, part))
    return out


def is_at_or_above(v1: str, v2: str) -> bool:
    """retire.js isAtOrAbove(v1, v2): True when v1 >= v2."""
    p1, p2 = _parts(v1), _parts(v2)
    zero = (2, 0)
    for i in range(max(len(p1), len(p2))):
        a = p1[i] if i < len(p1) else zero
        b = p2[i] if i < len(p2) else zero
        if a[0] != b[0]:
            return a[0] > b[0]
        if a[1] > b[1]:
            return True
        if a[1] < b[1]:
            return False
    return True


def affects(vuln: dict[str, Any], version: str) -> bool:
    below, above = vuln.get("below"), vuln.get("atOrAbove")
    if below is not None and is_at_or_above(version, below):
        return False
    if above is not None and not is_at_or_above(version, above):
        return False
    return version not in (vuln.get("excludes") or [])


def _clean_version(v: str) -> str:
    return _MIN_SUFFIX.sub("", v or "")


# ------------------------------------------------------------------------------- pattern rewriting --
_ANY_GROUPS = tuple(g.replace("CR", cr).replace("LF", lf)
                    for cr, lf in (("\\r", "\\n"), ("\r", "\n"))
                    for g in ("(?:.|CR|LF)+", "(?:CR|LF|.)+", "(?:.|LF)+", "(?:LF|.)+", "(?:.|CR|LF)*", "(?:.|LF)*"))
_ANY_CLASSES = ("[\\s\\S]*", "[\\s\\S]+", "[\\S\\s]*", "[\\S\\s]+")


def _class_end(p: str, i: int) -> int:
    """Index just after the character class starting at p[i] == '['."""
    j = i + 1
    if j < len(p) and p[j] == "^":
        j += 1
    if j < len(p) and p[j] == "]":
        j += 1
    while j < len(p):
        if p[j] == "\\":
            j += 2
            continue
        if p[j] == "]":
            return j + 1
        j += 1
    return len(p)


def _rewrite_inner(p: str) -> str:
    """Bound line wildcards inside groups: `(.*\\n)*` -> `([^\\n]{0,1000}\\n){0,50}`."""
    nl = r"(?:\\n|\n)"                   # retire.js patterns use both an escaped and a literal newline
    p = re.sub(r"\((\?:)?\.\*" + nl + r"\)\*", lambda m: "(" + (m.group(1) or "") + LINE_WILDCARD + "\\n){0,50}", p)
    p = re.sub(r"\((\?:)?\.\*" + nl + r"\)\+", lambda m: "(" + (m.group(1) or "") + LINE_WILDCARD + "\\n){1,50}", p)
    return p


_LEADING_WS = re.compile(r"^(/\*)?(\[\\s\]|\\s)([+*])")


def _anchor_leading_ws(seg: str) -> str:
    """`[\\s]+foo` is retried at every position of a whitespace run (quadratic): only start at its beginning."""
    m = _LEADING_WS.match(seg)
    if not m:
        return seg
    return ("(?<![\\s/])" if m.group(1) else "(?<!\\s)") + seg


def literal_prefix(seg: str) -> str:
    """Mandatory literal text a segment starts with ('' when unknown). Used to anchor the search."""
    depth, i = 0, 0
    while i < len(seg):                     # top-level alternation: no common prefix
        c = seg[i]
        if c == "\\":
            i += 2
            continue
        if c == "[":
            i = _class_end(seg, i)
            continue
        depth += c == "("
        depth -= c == ")"
        if c == "|" and depth == 0:
            return ""
        i += 1
    out: list[str] = []
    i = 0
    while i < len(seg):
        c = seg[i]
        if c == "\\":
            nxt = seg[i + 1:i + 2]
            if not nxt or nxt.isalnum():
                break
            ch, step = nxt, 2
        elif c in ".^$*+?{}[]()|":
            break
        else:
            ch, step = c, 1
        if seg[i + step:i + step + 1] in ("*", "+", "?", "{"):
            if seg[i + step:i + step + 1] == "+":
                out.append(ch)
            break
        out.append(ch)
        i += step
    return "".join(out)


@dataclass
class Segment:
    regex: re.Pattern[str]
    gap_before: str | None = None      # None (first), "any" or "line"
    gap_min: int = 0
    has_version: bool = False          # holds the first capturing group
    prefix: str = ""                   # mandatory literal start (anchors the first segment)


def split_pattern(p: str) -> list[tuple[str, str | None, int]]:
    """Split a regex at top-level unbounded wildcards. Returns [(segment, gap_before, gap_min)]."""
    p = _rewrite_inner(p)
    segs: list[tuple[str, str | None, int]] = []
    buf: list[str] = []
    gap: str | None = None
    gmin = 0
    depth = 0
    i = 0
    n = len(p)

    def flush(next_gap: str, next_min: int) -> None:
        nonlocal buf, gap, gmin
        segs.append(("".join(buf), gap, gmin))
        buf, gap, gmin = [], next_gap, next_min

    while i < n:
        c = p[i]
        if c == "\\":
            buf.append(p[i:i + 2])
            i += 2
            continue
        if c == "[":
            j = _class_end(p, i)
            cls = p[i:j]
            q = p[j:j + 1]
            if depth == 0 and cls + q in _ANY_CLASSES:
                k = j + 1 + (1 if p[j + 1:j + 2] == "?" else 0)
                flush("any", 1 if q == "+" else 0)
                i = k
                continue
            buf.append(cls)
            i = j
            continue
        if depth == 0 and c == "(":
            hit = next((g for g in _ANY_GROUPS if p.startswith(g, i)), None)
            if hit:
                k = i + len(hit) + (1 if p[i + len(hit):i + len(hit) + 1] == "?" else 0)
                flush("any", 1 if hit.endswith("+") else 0)
                i = k
                continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        if c == "." and p[i + 1:i + 2] in ("*", "+"):
            q = p[i + 1]
            k = i + 2 + (1 if p[i + 2:i + 3] == "?" else 0)
            prev = "".join(buf)
            # after a quantified group the engine must be free to backtrack into it: keep the gap inline
            if depth == 0 and not re.search(r"(\)[*+?]|\)\{\d+(,\d*)?\})$", prev):
                flush("line", 1 if q == "+" else 0)
            else:
                buf.append(LINE_WILDCARD if q == "*" else "[^\\n]{1,1000}")
            i = k
            continue
        buf.append(c)
        i += 1
    segs.append(("".join(buf), gap, gmin))
    # an empty first/last segment only means "anything may precede / follow": drop it
    while len(segs) > 1 and segs[-1][0] == "":
        segs.pop()
    if len(segs) > 1 and segs[0][0] == "":
        first = segs.pop(0)
        segs[0] = (segs[0][0], first[1], 0)
    return segs




def _count_groups(s: str) -> int:
    # good enough for retire.js patterns: counts '(' not followed by '?' outside classes
    count, i = 0, 0
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == "[":
            i = _class_end(s, i)
            continue
        if s[i] == "(" and s[i + 1:i + 2] != "?":
            count += 1
        i += 1
    return count


@dataclass
class Matcher:
    source: str
    segments: list[Segment] = field(default_factory=list)

    @classmethod
    def build(cls, pattern: str) -> "Matcher | None":
        p = pattern.replace("§§version§§", VERSION_RX)
        parts = split_pattern(p)
        segs: list[Segment] = []
        seen_group = False
        for n, (text, gap, gmin) in enumerate(parts):
            if n == 0:
                text = _anchor_leading_ws(text)
            groups = _count_groups(text)
            if seen_group and re.search(r"\\[1-9]", text):
                return None                  # back-reference across a split: not supported
            try:
                rx = re.compile(text)
            except re.error:
                return None
            has_version = not seen_group and groups > 0
            seen_group = seen_group or groups > 0
            segs.append(Segment(rx, gap, gmin, has_version, literal_prefix(text) if n == 0 else ""))
        if not any(s.has_version for s in segs):
            return None
        return cls(pattern, segs)

    def find_all(self, text: str, deadline: float) -> list[str]:
        """Versions captured by every match (retire.js simpleMatch, first capturing group)."""
        first = self.segments[0]
        out: list[str] = []
        fail: list[int | None] = [None] * len(self.segments)   # earliest start known to fail per segment
        starts = 0
        for m in _first_matches(first, text):
            starts += 1
            if starts > MAX_STARTS or time.monotonic() > deadline:
                break
            version = m.group(1) if first.has_version else None
            pos = m.end()
            ok = True
            for idx in range(1, len(self.segments)):
                seg = self.segments[idx]
                start = pos + seg.gap_min
                end = len(text)
                if seg.gap_before == "line":
                    nl = text.find("\n", pos)
                    end = nl if nl >= 0 else len(text)
                f = fail[idx]
                if f is not None and start >= f and (seg.gap_before == "any" or text.find("\n", f, start) < 0):
                    ok = False
                    break
                sm = seg.regex.search(text, start, end) if seg.gap_before == "any" else \
                    _search_line(seg.regex, text, start, end)
                if sm is None:
                    fail[idx] = start
                    ok = False
                    break
                if seg.has_version:
                    version = sm.group(1)
                pos = sm.end()
            if ok and version:
                out.append(version)
        return out


def _first_matches(seg: Segment, text: str):
    """Matches of the first segment. With a literal prefix of 3+ characters only the first MAX_STARTS
    occurrences of that prefix are tried (bounds patterns such as `x=.{0,8000}?y` on hostile input)."""
    if len(seg.prefix) < 3:
        yield from seg.regex.finditer(text)
        return
    pos, tries = 0, 0
    while tries < MAX_STARTS:
        i = text.find(seg.prefix, pos)
        if i < 0:
            return
        tries += 1
        m = seg.regex.match(text, i)
        if m is not None:
            yield m
            pos = max(m.end(), i + 1)
        else:
            pos = i + 1


def _search_line(rx: re.Pattern[str], text: str, start: int, end: int) -> re.Match[str] | None:
    """Search within [start, end) but let the match itself run past `end` only if the segment needs it."""
    m = rx.search(text, start)
    if m is None or m.start() > end:
        return None
    return m


# ------------------------------------------------------------------------------------- repository --
@dataclass
class Repository:
    data: dict[str, Any]
    uri: list[tuple[str, Matcher]] = field(default_factory=list)
    filename: list[tuple[str, Matcher]] = field(default_factory=list)
    filecontent: list[tuple[str, Matcher]] = field(default_factory=list)
    replace: list[tuple[str, re.Pattern[str], str]] = field(default_factory=list)
    hashes: dict[str, tuple[str, str]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    @classmethod
    def from_data(cls, data: dict[str, Any]) -> "Repository":
        if not isinstance(data, dict) or "jquery" not in data:
            raise ValueError("not a retire.js jsrepository.json")
        repo = cls(data)
        for comp, entry in data.items():
            if comp in SKIP_COMPONENTS or not isinstance(entry, dict):
                continue
            ex = entry.get("extractors") or {}
            for kind, target in (("uri", repo.uri), ("filename", repo.filename), ("filecontent", repo.filecontent)):
                for pat in ex.get(kind) or []:
                    p = pat
                    if kind == "filename":
                        p = "^" + pat + "$"          # retire.js splitAndMatchAll()
                    m = Matcher.build(p)
                    if m is None:
                        repo.skipped.append(f"{comp}:{kind}:{pat[:80]}")
                    else:
                        target.append((comp, m))
            for pat in ex.get("filecontentreplace") or []:
                mm = re.match(r"^/(.*[^\\])/([^/]+)/$", pat, re.S)
                if not mm:
                    repo.skipped.append(f"{comp}:filecontentreplace:{pat[:80]}")
                    continue
                body = mm.group(1).replace("§§version§§", VERSION_RX)
                if re.search(r"(?<!\\)(\.\*|\[\\s\\S\]\*)", body):
                    body = re.sub(r"(?<!\\)\.\*", LINE_WILDCARD, body)
                    body = body.replace("[\\s\\S]*", "[\\s\\S]{0,1000}")
                try:
                    rx = re.compile(body)
                except re.error:
                    repo.skipped.append(f"{comp}:filecontentreplace:{pat[:80]}")
                    continue
                repl = re.sub(r"\$(\d)", r"\\g<\1>", mm.group(2))
                repo.replace.append((comp, rx, repl))
            for h, ver in (ex.get("hashes") or {}).items():
                repo.hashes[str(h).lower()] = (comp, str(ver))
        return repo

    # ----------------------------------------------------------------- scanning (pure functions) --
    def scan_uri(self, url: str) -> list[dict[str, Any]]:
        out = []
        url = (url or "")[:4000]
        deadline = time.monotonic() + SCAN_BUDGET_S
        for comp, m in self.uri:
            for v in m.find_all(url, deadline):
                out.append(_det(comp, v, "uri"))
        name = re.split(r"[/\\]", url.split("?", 1)[0].split("#", 1)[0])[-1]
        for comp, m in self.filename:
            for v in m.find_all(name, deadline):
                out.append(_det(comp, v, "filename"))
        return _uniq([d for d in out if not _HASH_LIKE.match(d["version"])])

    def scan_content(self, content: str) -> list[dict[str, Any]]:
        text = (content or "")[:MAX_CONTENT].replace("\r\n", "\n").replace("\r", "\n")
        deadline = time.monotonic() + SCAN_BUDGET_S
        out = []
        for comp, m in self.filecontent:
            if time.monotonic() > deadline:
                break
            for v in m.find_all(text, deadline):
                out.append(_det(comp, v, "filecontent"))
        if not out:
            for comp, rx, repl in self.replace:
                if time.monotonic() > deadline:
                    break
                for i, mm in enumerate(rx.finditer(text)):
                    if i >= MAX_STARTS:
                        break
                    try:
                        out.append(_det(comp, mm.expand(repl), "filecontentreplace"))
                    except (re.error, IndexError):
                        continue
        if not out and self.hashes:
            h = hashlib.sha1(text.encode("utf-8", "surrogatepass"), usedforsecurity=False).hexdigest()
            if h in self.hashes:
                comp, v = self.hashes[h]
                out.append({"component": comp, "version": v, "detection": "hash"})
        return _uniq(out)

    def vulnerabilities(self, component: str, version: str) -> list[dict[str, Any]]:
        entry = self.data.get(component) or {}
        return [v for v in entry.get("vulnerabilities") or [] if affects(v, version)]

    def npm_name(self, component: str) -> str | None:
        return (self.data.get(component) or {}).get("npmname")


def _det(comp: str, version: str, how: str) -> dict[str, Any]:
    return {"component": comp, "version": _clean_version(version), "detection": how}


def _uniq(dets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen, out = set(), []
    for d in dets:
        k = (d["component"], d["version"])
        if d["version"] and k not in seen:
            seen.add(k)
            out.append(d)
    return out


_LOCK = threading.Lock()
_REPO: Repository | None = None


def repository() -> Repository:
    """The bundled repository, parsed and compiled once per process."""
    global _REPO
    with _LOCK:
        if _REPO is None:
            _REPO = Repository.from_data(json.loads(DATA_FILE.read_text(encoding="utf-8")))
        return _REPO


def stats() -> dict[str, Any]:
    r = repository()
    return {"components": len([c for c in r.data if c not in SKIP_COMPONENTS]),
            "vulnerabilities": sum(len(e.get("vulnerabilities") or []) for c, e in r.data.items()
                                   if c not in SKIP_COMPONENTS and isinstance(e, dict)),
            "uri_patterns": len(r.uri), "filename_patterns": len(r.filename),
            "filecontent_patterns": len(r.filecontent), "hashes": len(r.hashes), "skipped_patterns": r.skipped}


def update_snapshot(path: Path = DATA_FILE, url: str = SOURCE_URL, timeout: float = 30.0) -> str:
    """Download a fresh jsrepository.json (developer tool). Validates before replacing. Returns SHA-256."""
    import httpx

    with httpx.Client(timeout=timeout, follow_redirects=True, verify=True) as c:
        r = c.get(url)
        r.raise_for_status()
        raw = r.content
    if len(raw) > 20_000_000:
        raise ValueError("repository too large")
    data = json.loads(raw.decode("utf-8"))
    Repository.from_data(data)              # must parse and compile
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(raw)
    tmp.replace(path)
    return hashlib.sha256(raw).hexdigest()


if __name__ == "__main__":  # pragma: no cover - developer tool
    import sys

    if "--update" in sys.argv:
        print("SHA-256:", update_snapshot())
    print(json.dumps(stats(), indent=1))

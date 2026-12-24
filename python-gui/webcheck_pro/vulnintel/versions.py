"""Version comparison for package ecosystems and OSV / NVD / npm range evaluation.

Schemes
-------
``semver``   Semantic Versioning 2.0.0 (§11 precedence; tolerant of a leading ``v`` and missing minor/patch)
``pep440``   PEP 440 (epoch, release, pre/post/dev, local) – own implementation of the spec's normalisation
``maven``    Maven ``ComparableVersion`` algorithm (qualifier order alpha < beta < milestone < rc < snapshot <
             release < sp, numbers > qualifiers, '-' starts a sub-list)
``debian``   dpkg ``verrevcmp`` (epoch:upstream-revision, ``~`` sorts before everything)
``rpm``      ``rpmvercmp`` (incl. ``~`` and ``^``) with epoch:version-release
``rubygems`` Gem::Version (segments; a letter segment makes it a pre-release)
``generic``  numeric/alpha token comparison with pre-release qualifiers below release (CPE / unknown)

``compare(a, b, scheme)`` returns -1/0/1. ``scheme_for_ecosystem()`` maps OSV ecosystem names.
"""

from __future__ import annotations

import functools
import re
from typing import Any, Callable, Iterable, Sequence

MAX_VERSION_LEN = 200


class VersionError(ValueError):
    pass


def _cmp(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


# =================================================================== generic ===
_PRE_WORDS = {"dev": -6, "snapshot": -5, "alpha": -4, "a": -4, "beta": -3, "b": -3, "milestone": -2, "m": -2,
              "pre": -2, "preview": -2, "rc": -1, "cr": -1, "c": -1}
_POST_WORDS = {"final": 0, "ga": 0, "release": 0, "r": 0, "": 0, "p": 1, "pl": 1, "patch": 1, "sp": 1, "post": 1}
_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")


def _generic_tokens(v: str) -> list[tuple[int, Any]]:
    out: list[tuple[int, Any]] = []
    s = v[:MAX_VERSION_LEN].lower()
    if len(s) > 1 and s[0] == "v" and s[1].isdigit():      # "v1.2.3" == "1.2.3"
        s = s[1:]
    for m in _TOKEN_RE.finditer(s):
        t = m.group()
        if t.isdigit():
            out.append((2, int(t)))
        elif (len(t) == 1 and m.start() > 0 and s[m.start() - 1].isdigit()
              and (m.end() == len(s) or not s[m.end()].isdigit())):
            # a single letter glued to a number and not followed by one is a letter *release* suffix,
            # as in OpenSSL 1.1.1k, NTP 4.2.8 or Alpine 1.2.3a: 1.1.1 < 1.1.1a < 1.1.1b < 1.1.2
            out.append((1, t))
        elif t in _PRE_WORDS:
            out.append((0, _PRE_WORDS[t]))
        elif t in _POST_WORDS:
            out.append((1, _POST_WORDS[t]) if _POST_WORDS[t] else (1, 0))
        else:
            out.append((1, t))
    return out


def compare_generic(a: str, b: str) -> int:
    ta, tb = _generic_tokens(a), _generic_tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x == y:
            continue
        if x is None:   # a ended: a pre-release token on b's side makes b smaller; zeros are neutral
            if y in ((2, 0), (1, 0)):
                continue
            return 1 if y[0] == 0 else -1
        if y is None:
            if x in ((2, 0), (1, 0)):
                continue
            return -1 if x[0] == 0 else 1
        if x[0] != y[0]:
            return _cmp(x[0], y[0])
        if isinstance(x[1], type(y[1])):
            c = _cmp(x[1], y[1])
        else:
            c = _cmp(str(x[1]), str(y[1]))
        if c:
            return c
    return 0


# ==================================================================== semver ===
_SEMVER_RE = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)(?:\.(?P<minor>0|[1-9]\d*))?(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")


def parse_semver(v: str) -> tuple[int, int, int, tuple] | None:
    m = _SEMVER_RE.match((v or "").strip()[:MAX_VERSION_LEN])
    if not m:
        return None
    pre = tuple((0, int(p)) if p.isdigit() else (1, p) for p in m["pre"].split(".")) if m["pre"] else ()
    return int(m["major"]), int(m["minor"] or 0), int(m["patch"] or 0), pre


def compare_semver(a: str, b: str) -> int:
    pa, pb = parse_semver(a), parse_semver(b)
    if pa is None or pb is None:
        return compare_generic(a, b)
    c = _cmp(pa[:3], pb[:3])
    if c:
        return c
    if not pa[3] and not pb[3]:
        return 0
    if not pa[3]:
        return 1
    if not pb[3]:
        return -1
    return _cmp(pa[3], pb[3])


# ==================================================================== PEP 440 ===
_PEP440_RE = re.compile(r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""", re.VERBOSE | re.IGNORECASE)
_INF = (float("inf"),)
_NEG_INF = (float("-inf"),)


@functools.lru_cache(maxsize=65536)
def pep440_key(v: str) -> tuple:
    m = _PEP440_RE.match(v[:MAX_VERSION_LEN])
    if not m:
        raise VersionError(f"invalid PEP 440 version {v!r}")
    epoch = int(m["epoch"] or 0)
    rel = [int(x) for x in m["release"].split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre_l = (m["pre_l"] or "").lower()
    pre_l = {"alpha": "a", "beta": "b", "c": "rc", "pre": "rc", "preview": "rc"}.get(pre_l, pre_l)
    pre = (pre_l, int(m["pre_n"] or 0)) if pre_l else None
    post_n = m["post_n1"] or m["post_n2"]
    post = int(post_n or 0) if (m["post"]) else None
    dev = int(m["dev_n"] or 0) if m["dev"] else None
    # ordering per PEP 440 / packaging: X.devN < X.aN < X.bN < X.rcN < X < X.postN
    if pre is None and post is None and dev is not None:
        k_pre: tuple = _NEG_INF
    elif pre is None:
        k_pre = _INF
    else:
        k_pre = ({"a": 0, "b": 1, "rc": 2}[pre[0]], pre[1])
    k_post = _NEG_INF if post is None else (post,)
    k_dev = _INF if dev is None else (dev,)
    if m["local"]:
        k_local: tuple = tuple((1, int(p), "") if p.isdigit() else (0, 0, p.lower())
                               for p in re.split(r"[-_.]", m["local"]))
    else:
        k_local = ()
    return (epoch, tuple(rel), k_pre, k_post, k_dev, k_local)


def is_pep440(v: str) -> bool:
    return bool(_PEP440_RE.match(v or ""))


def compare_pep440(a: str, b: str) -> int:
    try:
        return _cmp(pep440_key(a), pep440_key(b))
    except VersionError:
        return compare_generic(a, b)


# ===================================================================== Maven ===
_MVN_QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"]
_MVN_ALIASES = {"ga": "", "final": "", "release": "", "cr": "rc"}


class _MList(list):
    pass


def _mvn_string_key(s: str) -> str:
    s = _MVN_ALIASES.get(s, s)
    if s in _MVN_QUALIFIERS:
        return str(_MVN_QUALIFIERS.index(s))
    return f"{len(_MVN_QUALIFIERS)}-{s}"


def _mvn_item(tok: str, digit: bool, followed_by_digit: bool = False) -> Any:
    if digit:
        return int(tok)
    if followed_by_digit and len(tok) == 1:
        tok = {"a": "alpha", "b": "beta", "m": "milestone"}.get(tok, tok)
    return _MVN_ALIASES.get(tok, tok)


def _mvn_parse(v: str) -> _MList:
    """Port of ``ComparableVersion.parseVersion`` (Apache Maven 3.9.x, Apache-2.0)."""
    v = v[:MAX_VERSION_LEN].lower()
    root = _MList()
    lst = root
    stack = [root]
    is_digit = False
    start = 0

    def push() -> None:
        nonlocal lst
        sub = _MList()
        lst.append(sub)
        lst = sub
        stack.append(sub)

    for i, c in enumerate(v):
        if c == ".":
            lst.append(0 if i == start else _mvn_item(v[start:i], is_digit))
            start = i + 1
        elif c == "-":
            lst.append(0 if i == start else _mvn_item(v[start:i], is_digit))
            start = i + 1
            push()
        elif "0" <= c <= "9":
            if not is_digit and i > start:
                if lst:
                    push()
                lst.append(_mvn_item(v[start:i], False, True))
                start = i
                push()
            is_digit = True
        else:
            if is_digit and i > start:
                lst.append(_mvn_item(v[start:i], True))
                start = i
                push()
            is_digit = False
    if len(v) > start:
        if not is_digit and lst:      # 1.0.0.X1 < 1.0.0-X2: treat .X as -X for a string qualifier X
            push()
        lst.append(_mvn_item(v[start:], is_digit))
    for l_ in reversed(stack):
        _mvn_normalize(l_)
    return root


def _mvn_is_null(x: Any) -> bool:
    if isinstance(x, _MList):
        return len(x) == 0
    if isinstance(x, int):
        return x == 0
    return _MVN_ALIASES.get(x, x) == ""


def _mvn_normalize(lst: _MList) -> None:
    i = len(lst) - 1
    while i >= 0:
        x = lst[i]
        if _mvn_is_null(x):
            del lst[i]
        elif not isinstance(x, _MList):
            break
        i -= 1


def _mvn_cmp(a: Any, b: Any) -> int:
    if a is None:
        return -_mvn_cmp(b, None) if b is not None else 0
    if isinstance(a, int):
        if b is None:
            return 0 if a == 0 else 1
        if isinstance(b, int):
            return _cmp(a, b)
        return 1    # int > string, int > list
    if isinstance(a, str):
        if b is None:
            return _cmp(_mvn_string_key(a), _mvn_string_key(""))
        if isinstance(b, int):
            return -1
        if isinstance(b, str):
            return _cmp(_mvn_string_key(a), _mvn_string_key(b))
        return -1   # string < list
    # list
    if b is None:
        for x in a:
            c = _mvn_cmp(x, None)
            if c:
                return c
        return 0
    if isinstance(b, int):
        return -1
    if isinstance(b, str):
        return 1
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else None
        y = b[i] if i < len(b) else None
        c = _mvn_cmp(x, y) if x is not None else (-_mvn_cmp(y, None) if y is not None else 0)
        if c:
            return c
    return 0


def compare_maven(a: str, b: str) -> int:
    return _mvn_cmp(_mvn_parse(a), _mvn_parse(b))


# ==================================================================== Debian ===
def _deb_order(c: str) -> int:
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    if c:
        return ord(c) + 256
    return 0


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _deb_order(a[i]) if i < len(a) else 0
            bc = _deb_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return _cmp(ac, bc)
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = _cmp(a[i], b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _split_evr(v: str, rev_sep: str = "-") -> tuple[int, str, str]:
    v = v.strip()[:MAX_VERSION_LEN]
    epoch = 0
    if ":" in v:
        e, _, v = v.partition(":")
        epoch = int(e) if e.isdigit() else 0
    if rev_sep in v:
        up, _, rev = v.rpartition(rev_sep)
    else:
        up, rev = v, ""
    return epoch, up, rev


def compare_debian(a: str, b: str) -> int:
    ea, ua, ra = _split_evr(a)
    eb, ub, rb = _split_evr(b)
    return _cmp(ea, eb) or _verrevcmp(ua, ub) or _verrevcmp(ra or "0", rb or "0")


# ======================================================================= RPM ===
_RPM_SEG = re.compile(r"(\d+|[a-zA-Z]+|~|\^)")


def rpmvercmp(a: str, b: str) -> int:
    if a == b:
        return 0
    sa, sb = _RPM_SEG.findall(a), _RPM_SEG.findall(b)
    i = 0
    while True:
        x = sa[i] if i < len(sa) else None
        y = sb[i] if i < len(sb) else None
        if x == "~" or y == "~":
            if x != "~":
                return 1
            if y != "~":
                return -1
            i += 1
            continue
        if x == "^" or y == "^":
            if x is None:
                return -1
            if y is None:
                return 1
            if x != "^":
                return 1
            if y != "^":
                return -1
            i += 1
            continue
        if x is None or y is None:
            if x is None and y is None:
                return 0
            return -1 if x is None else 1
        if x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        if x.isdigit():
            c = _cmp(int(x), int(y))
        else:
            c = _cmp(x, y)
        if c:
            return c
        i += 1


def compare_rpm(a: str, b: str) -> int:
    ea, va, ra = _split_evr(a)
    eb, vb, rb = _split_evr(b)
    c = _cmp(ea, eb) or rpmvercmp(va, vb)
    if c or not ra or not rb:
        return c
    return rpmvercmp(ra, rb)


# ================================================================== RubyGems ===
def _gem_segments(v: str) -> list[Any]:
    v = v.strip()[:MAX_VERSION_LEN].replace("-", ".pre.")
    segs: list[Any] = [int(s) if s.isdigit() else s for s in re.findall(r"[0-9]+|[a-z]+", v, re.I)]
    # canonical: strip trailing zeros before the first letter segment
    first_letter = next((i for i, s in enumerate(segs) if isinstance(s, str)), len(segs))
    num, rest = segs[:first_letter], segs[first_letter:]
    while num and num[-1] == 0:
        num.pop()
    return num + rest


def compare_rubygems(a: str, b: str) -> int:
    sa, sb = _gem_segments(a), _gem_segments(b)
    for i in range(max(len(sa), len(sb))):
        x = sa[i] if i < len(sa) else 0
        y = sb[i] if i < len(sb) else 0
        if x == y:
            continue
        if isinstance(x, str) and isinstance(y, int):
            return -1
        if isinstance(x, int) and isinstance(y, str):
            return 1
        return _cmp(x, y)
    return 0


# ==================================================================== Alpine ===
# Alpine / apk version format ``digit{.digit}...{letter}{_suffix{#}}...{~hash}{-r#}`` (also used by Wolfi,
# Chainguard and other apk based distributions). Token order and suffix ranks follow the documented apk
# semantics: alpha < beta < pre < rc < (no suffix) < cvs < svn < git < hg < p; a digit with a leading zero is
# compared as a string; when one version runs out of tokens the longer one is newer, unless its next token is
# a pre-release suffix. Independent implementation (behaviour checked against apk-tools' unit test data).
_APK_SUFFIX = {"alpha": 0, "beta": 1, "pre": 2, "rc": 3, "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9}
_APK_NONE = 4
(_T_INIT, _T_DIGIT, _T_LETTER, _T_SUFFIX, _T_SUFNO, _T_HASH, _T_REV, _T_END, _T_BAD) = range(9)
_APK_DIGITS = re.compile(r"[0-9]+")


def _apk_tokens(v: str) -> list[tuple[int, Any, str]]:
    v = v[:MAX_VERSION_LEN]
    out: list[tuple[int, Any, str]] = []
    m = _APK_DIGITS.match(v)
    if not m:
        return [(_T_BAD, 0, v)]
    out.append((_T_INIT, int(m[0]), m[0]))
    i, last = m.end(), _T_INIT
    while True:
        if i >= len(v):
            out.append((_T_END, 0, ""))
            return out
        c = v[i]
        tok: tuple[int, Any, str] | None = None
        if "a" <= c <= "z" and last <= _T_DIGIT:
            tok, i = (_T_LETTER, ord(c), c), i + 1
        elif (c == "." and last <= _T_DIGIT) or ("0" <= c <= "9" and last in (_T_INIT, _T_DIGIT, _T_SUFFIX)):
            j = i + 1 if c == "." else i
            d = _APK_DIGITS.match(v, j)
            if d:
                typ = _T_SUFNO if last == _T_SUFFIX else _T_DIGIT
                tok, i = (typ, int(d[0]), d[0]), d.end()
        elif c == "_" and last <= _T_SUFNO:
            j = i + 1
            while j < len(v) and "a" <= v[j] <= "z":
                j += 1
            name = v[i + 1:j]
            if name in _APK_SUFFIX:
                tok, i = (_T_SUFFIX, _APK_SUFFIX[name], name), j
        elif c == "~" and last < _T_HASH:
            j = i + 1
            while j < len(v) and v[j] in "0123456789abcdefABCDEF":
                j += 1
            if j > i + 1:
                tok, i = (_T_HASH, 0, v[i + 1:j]), j
        elif c == "-" and last < _T_REV and v.startswith("-r", i):
            d = _APK_DIGITS.match(v, i + 2)
            if d:
                tok, i = (_T_REV, int(d[0]), d[0]), d.end()
        if tok is None:
            out.append((_T_BAD, 0, v[i:]))
            return out
        out.append(tok)
        last = tok[0]


def compare_alpine(a: str, b: str) -> int:
    ta, tb = _apk_tokens(a), _apk_tokens(b)
    n = min(len(ta), len(tb))
    k = 0
    while k < n and ta[k][0] == tb[k][0] and ta[k][0] < _T_END:
        x, y = ta[k], tb[k]
        if x[0] == _T_DIGIT and (x[2].startswith("0") or y[2].startswith("0")):
            c = _cmp(x[2], y[2])
        elif x[0] == _T_HASH:
            c = _cmp(x[2], y[2])
        else:
            c = _cmp(x[1], y[1])
        if c:
            return c
        k += 1
    x = ta[k] if k < len(ta) else (_T_END, 0, "")
    y = tb[k] if k < len(tb) else (_T_END, 0, "")
    if x[0] == y[0]:
        return 0
    if x[0] == _T_SUFFIX and x[1] < _APK_NONE:
        return -1
    if y[0] == _T_SUFFIX and y[1] < _APK_NONE:
        return 1
    return -1 if x[0] > y[0] else 1


# ==================================================================== lookup ===
COMPARATORS: dict[str, Callable[[str, str], int]] = {
    "semver": compare_semver, "pep440": compare_pep440, "maven": compare_maven, "debian": compare_debian,
    "rpm": compare_rpm, "rubygems": compare_rubygems, "alpine": compare_alpine, "generic": compare_generic,
}

_ECOSYSTEM_SCHEMES = {
    "pypi": "pep440", "npm": "semver", "maven": "maven", "go": "semver", "crates.io": "semver",
    "rubygems": "rubygems", "nuget": "semver", "packagist": "generic", "hex": "semver", "pub": "semver",
    "swifturl": "semver", "debian": "debian", "ubuntu": "debian", "red hat": "rpm", "almalinux": "rpm",
    "rocky linux": "rpm", "suse": "rpm", "opensuse": "rpm", "mageia": "rpm", "openeuler": "rpm",
    "azure linux": "rpm", "photon os": "rpm", "alpine": "alpine", "wolfi": "alpine", "chainguard": "alpine",
    "alpaquita": "alpine", "bellsoft hardened containers": "alpine", "minimos": "alpine",
    "github actions": "semver", "cran": "generic", "hackage": "generic", "bitnami": "semver",
}


def scheme_for_ecosystem(ecosystem: str | None) -> str:
    if not ecosystem:
        return "generic"
    base = ecosystem.split(":", 1)[0].strip().lower()   # "Debian:12" -> "debian"
    return _ECOSYSTEM_SCHEMES.get(base, "generic")


def compare(a: str, b: str, scheme: str = "generic") -> int:
    fn = COMPARATORS.get(scheme)
    if fn is None:
        raise VersionError(f"unknown version scheme {scheme!r}")
    a, b = str(a).strip(), str(b).strip()
    if a == b:
        return 0
    return fn(a, b)


def sort_key(scheme: str) -> Callable[[str], Any]:
    return functools.cmp_to_key(lambda x, y: compare(x, y, scheme))


# ======================================================== OSV range evaluation ===
def osv_events_affected(version: str, events: Sequence[dict[str, str]], scheme: str) -> bool:
    """OSV schema "Evaluation" algorithm for SEMVER / ECOSYSTEM ranges."""
    limits = [e["limit"] for e in events if "limit" in e and e["limit"] not in ("*", "")]
    if limits and not any(compare(version, lim, scheme) < 0 for lim in limits):
        return False

    def ev_version(e: dict[str, str]) -> str:
        for k in ("introduced", "fixed", "last_affected"):
            if k in e:
                return e[k]
        return ""

    def key_fn(e: dict[str, str]) -> Any:
        v = ev_version(e)
        return (0, "") if v == "0" else (1, sort_key(scheme)(v))

    evs = sorted((e for e in events if "limit" not in e), key=key_fn)
    affected = False
    for e in evs:
        if "introduced" in e and (e["introduced"] == "0" or compare(version, e["introduced"], scheme) >= 0):
            affected = True
        elif "fixed" in e and compare(version, e["fixed"], scheme) >= 0:
            affected = False
        elif "last_affected" in e and compare(version, e["last_affected"], scheme) > 0:
            affected = False
    return affected


def osv_affected(version: str, affected: dict[str, Any], ecosystem: str | None = None) -> tuple[bool, str]:
    """Is ``version`` affected by one OSV ``affected[]`` entry? Returns (affected, reason)."""
    eco = ecosystem or (affected.get("package") or {}).get("ecosystem") or affected.get("ecosystem")
    scheme = scheme_for_ecosystem(eco)
    versions = affected.get("versions") or []
    if version in versions:
        return True, f"version {version} listed as affected"
    for r in affected.get("ranges") or []:
        typ = (r.get("type") or "").upper()
        if typ == "GIT":
            continue          # commit ranges: matched via the enumerated `versions` list only
        sch = "semver" if typ == "SEMVER" else scheme
        evs = r.get("events") or []
        try:
            if osv_events_affected(version, evs, sch):
                return True, f"{version} within {typ} range {describe_events(evs)}"
        except (VersionError, ValueError, TypeError):
            continue
    # enumerated versions spelled differently (PyPI "1.0" vs "1.0.0", Go "v1.2.3" vs "1.2.3")
    if versions and len(versions) <= 5000:
        for listed in versions:
            try:
                if compare(version, str(listed), scheme) == 0:
                    return True, f"version {version} listed as affected ({listed})"
            except (VersionError, ValueError, TypeError):
                continue
    return False, ""


def distro_release(distro: str) -> str:
    """Release from a purl ``distro`` qualifier: ``debian-12.4`` -> ``12``, ``ubuntu-22.04`` -> ``22.04``,
    ``alpine-3.18.4`` -> ``3.18``, ``bookworm`` -> ``12``. '' when unknown."""
    d = (distro or "").strip().lower()[:64]
    if not d:
        return ""
    if d in _DEBIAN_CODENAMES:
        return _DEBIAN_CODENAMES[d]
    if d in _UBUNTU_CODENAMES:
        return _UBUNTU_CODENAMES[d]
    m = re.match(r"^([a-z]+)[-:]?v?(\d+(?:\.\d+)*)", d)
    if not m:
        return ""
    name, num = m[1], m[2].split(".")
    if name == "debian":
        return num[0]
    if name == "ubuntu":
        return ".".join(num[:2])
    if name in ("alpine", "rhel", "redhat", "centos", "almalinux", "rocky"):
        return ".".join(num[:2]) if name == "alpine" else num[0]
    return ""


_DEBIAN_CODENAMES = {"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
                     "stretch": "9", "jessie": "8"}
_UBUNTU_CODENAMES = {"bionic": "18.04", "focal": "20.04", "jammy": "22.04", "noble": "24.04", "xenial": "16.04",
                     "oracular": "24.10", "plucky": "25.04", "questing": "25.10"}


def release_matches(release: str, ecosystem: str) -> bool:
    """Does an OSV distribution ecosystem (``Debian:12``, ``Ubuntu:22.04:LTS``, ``Ubuntu:Pro:18.04:LTS``,
    ``Alpine:v3.18``) apply to the component's release? True when either side has no release information."""
    if not release or ":" not in (ecosystem or ""):
        return True
    base, _, rest = ecosystem.partition(":")
    b = base.strip().lower()
    if b not in ("debian", "ubuntu", "alpine"):
        return True
    parts = [x.strip().lower().lstrip("v") for x in rest.split(":")]
    nums = [x for x in parts if re.fullmatch(r"\d+(?:\.\d+)*", x)]
    if not nums:
        return True
    if b == "debian":
        return nums[0].split(".")[0] == release
    if b == "alpine":
        return ".".join(nums[0].split(".")[:2]) == release
    return nums[0] == release


def describe_events(events: Iterable[dict[str, str]]) -> str:
    parts = []
    for e in events:
        for k, label in (("introduced", ">="), ("fixed", "<"), ("last_affected", "<="), ("limit", "limit")):
            if k in e:
                parts.append(f"{label}{'0' if e[k] == '0' else e[k]}")
    return " ".join(parts)


def fixed_versions(affected: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for r in affected.get("ranges") or []:
        for e in r.get("events") or []:
            if "fixed" in e and (r.get("type") or "").upper() != "GIT" and e["fixed"] not in out:
                out.append(e["fixed"])
    return out


# ===================================================== NVD CPE version ranges ===
def in_nvd_range(version: str, m: dict[str, Any], scheme: str = "generic") -> bool:
    """versionStartIncluding/Excluding + versionEndIncluding/Excluding semantics (NVD API 2.0)."""
    checks = (("versionStartIncluding", lambda c: c >= 0), ("versionStartExcluding", lambda c: c > 0),
              ("versionEndIncluding", lambda c: c <= 0), ("versionEndExcluding", lambda c: c < 0))
    for k, ok in checks:
        bound = m.get(k)
        if bound not in (None, ""):
            if not ok(compare(version, str(bound), scheme)):
                return False
    return True


def has_nvd_range(m: dict[str, Any]) -> bool:
    return any(m.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                  "versionEndExcluding"))


# ========================================================== npm / node-semver ===
_NPM_PART = r"(?:0|[1-9]\d*|[xX*])"
_NPM_PARTIAL = re.compile(
    rf"^v?=?\s*(?P<maj>{_NPM_PART})(?:\.(?P<min>{_NPM_PART})(?:\.(?P<pat>{_NPM_PART})"
    r"(?:-?(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-.]+)?)?)?$")


class _Cmp:
    __slots__ = ("op", "ver")

    def __init__(self, op: str, ver: tuple[int, int, int, str]):
        self.op, self.ver = op, ver

    def vstr(self) -> str:
        s = f"{self.ver[0]}.{self.ver[1]}.{self.ver[2]}"
        return s + (f"-{self.ver[3]}" if self.ver[3] else "")

    def test(self, v: str) -> bool:
        c = compare_semver(v, self.vstr())
        return {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[self.op]


def _xr(p: str | None) -> bool:
    return p is None or p in ("x", "X", "*")


def _npm_parse_partial(s: str) -> tuple[str | None, str | None, str | None, str]:
    m = _NPM_PARTIAL.match(s.strip())
    if not m:
        raise VersionError(f"invalid npm version/range component {s!r}")
    return m["maj"], m["min"], m["pat"], m["pre"] or ""


def _desugar(tok: str) -> list[_Cmp]:
    tok = tok.strip()
    if tok in ("", "*", "x", "X", "latest"):
        return [_Cmp(">=", (0, 0, 0, ""))]
    op = ""
    for o in (">=", "<=", ">", "<", "=", "~>", "~", "^"):
        if tok.startswith(o):
            op, tok = o, tok[len(o):].strip()
            break
    M, m, p, pre = _npm_parse_partial(tok)
    if op in ("~", "~>"):
        if _xr(M):
            return [_Cmp(">=", (0, 0, 0, ""))]
        Mi = int(M)  # type: ignore[arg-type]
        if _xr(m):
            return [_Cmp(">=", (Mi, 0, 0, "")), _Cmp("<", (Mi + 1, 0, 0, ""))]
        mi = int(m)  # type: ignore[arg-type]
        pi = 0 if _xr(p) else int(p)  # type: ignore[arg-type]
        return [_Cmp(">=", (Mi, mi, pi, pre)), _Cmp("<", (Mi, mi + 1, 0, ""))]
    if op == "^":
        if _xr(M):
            return [_Cmp(">=", (0, 0, 0, ""))]
        Mi = int(M)  # type: ignore[arg-type]
        if _xr(m):
            return [_Cmp(">=", (Mi, 0, 0, "")), _Cmp("<", (Mi + 1, 0, 0, ""))]
        mi = int(m)  # type: ignore[arg-type]
        if _xr(p):
            if Mi == 0:
                return [_Cmp(">=", (Mi, mi, 0, "")), _Cmp("<", (Mi, mi + 1, 0, ""))]
            return [_Cmp(">=", (Mi, mi, 0, "")), _Cmp("<", (Mi + 1, 0, 0, ""))]
        pi = int(p)  # type: ignore[arg-type]
        lo = _Cmp(">=", (Mi, mi, pi, pre))
        if Mi > 0:
            return [lo, _Cmp("<", (Mi + 1, 0, 0, ""))]
        if mi > 0:
            return [lo, _Cmp("<", (0, mi + 1, 0, ""))]
        return [lo, _Cmp("<", (0, 0, pi + 1, ""))]
    # primitives / x-ranges
    if _xr(M):
        return [_Cmp("<", (0, 0, 0, ""))] if op in ("<", ">") else [_Cmp(">=", (0, 0, 0, ""))]
    Mi = int(M)  # type: ignore[arg-type]
    if _xr(m) or _xr(p):
        mi = 0 if _xr(m) else int(m)  # type: ignore[arg-type]
        upper = (Mi + 1, 0, 0, "") if _xr(m) else (Mi, mi + 1, 0, "")
        if op in ("", "="):
            return [_Cmp(">=", (Mi, mi, 0, "")), _Cmp("<", upper)]
        if op == ">":
            return [_Cmp(">=", upper)]
        if op == ">=":
            return [_Cmp(">=", (Mi, mi, 0, ""))]
        if op == "<":
            return [_Cmp("<", (Mi, mi, 0, ""))]
        return [_Cmp("<", upper)]   # "<="
    return [_Cmp(op or "=", (Mi, int(m), int(p), pre))]  # type: ignore[arg-type]


def _npm_parse_set(rng: str) -> list[_Cmp]:
    rng = rng.strip()
    hy = re.match(r"^(\S+)\s+-\s+(\S+)$", rng)
    if hy:
        M1, m1, p1, pre1 = _npm_parse_partial(hy[1])
        M2, m2, p2, pre2 = _npm_parse_partial(hy[2])
        lo = _Cmp(">=", (0 if _xr(M1) else int(M1), 0 if _xr(m1) else int(m1),  # type: ignore[arg-type]
                         0 if _xr(p1) else int(p1), pre1))  # type: ignore[arg-type]
        if _xr(M2):
            return [lo]
        if _xr(m2):
            return [lo, _Cmp("<", (int(M2) + 1, 0, 0, ""))]  # type: ignore[arg-type]
        if _xr(p2):
            return [lo, _Cmp("<", (int(M2), int(m2) + 1, 0, ""))]  # type: ignore[arg-type]
        return [lo, _Cmp("<=", (int(M2), int(m2), int(p2), pre2))]  # type: ignore[arg-type]
    # join operators separated from their versions ("> = 1.2" is invalid, but ">= 1.2" is common)
    rng = re.sub(r"(>=|<=|>|<|=|~>|~|\^)\s+", r"\1", rng)
    out: list[_Cmp] = []
    for tok in rng.split():
        out.extend(_desugar(tok))
    return out or [_Cmp(">=", (0, 0, 0, ""))]


def npm_satisfies(version: str, rng: str, *, include_prerelease: bool = False) -> bool:
    """node-semver ``satisfies()``: ``||`` sets, hyphen ranges, x-ranges, ``~``, ``^`` and comparators.
    Pre-release versions only satisfy a set that has a comparator on the same [major, minor, patch]
    tuple with a pre-release (node-semver rule)."""
    if len(rng) > 1000:
        raise VersionError("range too long")
    pv = parse_semver(version)
    if pv is None:
        raise VersionError(f"invalid semver {version!r}")
    for part in rng.split("||"):
        cmps = _npm_parse_set(part)
        if not all(c.test(version) for c in cmps):
            continue
        if pv[3] and not include_prerelease:
            if not any(c.ver[3] and c.ver[:3] == pv[:3] for c in cmps):
                continue
        return True
    return False


# ====================================================== GHSA vulnerable ranges ===
def ghsa_range_affected(version: str, rng: str, scheme: str) -> bool:
    """GitHub advisory ``vulnerable_version_range`` like ``>= 2.0.0, < 2.15.0`` or ``= 1.2.3``."""
    parts = [p.strip() for p in rng.split(",") if p.strip()]
    if not parts:
        return False
    for p in parts:
        m = re.match(r"^(>=|<=|>|<|=)?\s*(\S+)$", p)
        if not m:
            raise VersionError(f"invalid range component {p!r}")
        op, bound = m[1] or "=", m[2]
        c = compare(version, bound, scheme)
        if not {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[op]:
            return False
    return True


# ================================================== CVE JSON 5 `versions` items ===
def cve5_version_affected(version: str, affected: dict[str, Any], scheme: str = "generic") -> tuple[bool, str]:
    """CVE JSON 5.x ``affected[].versions[]`` evaluation (version / lessThan / lessThanOrEqual / changes)
    with ``defaultStatus``. Returns (affected, reason)."""
    status = (affected.get("defaultStatus") or "unknown").lower()
    reason = ""
    for item in affected.get("versions") or []:
        v0 = str(item.get("version", ""))
        st = (item.get("status") or "").lower()
        lt, lte = item.get("lessThan"), item.get("lessThanOrEqual")
        vtype = (item.get("versionType") or "").lower()
        sch = {"semver": "semver", "maven": "maven", "python": "pep440", "rpm": "rpm"}.get(vtype, scheme)
        try:
            if lt is None and lte is None:
                if v0 in ("*", "") or compare(version, v0, sch) == 0:
                    status, reason = st, f"version {v0} marked {st}"
                continue
            upper = lt if lt is not None else lte
            if isinstance(upper, str) and (upper == "*" or upper.endswith("*")):
                upper_ok = True
            else:
                c_up = compare(version, str(upper), sch)
                upper_ok = c_up < 0 if lt is not None else c_up <= 0
            lower_ok = v0 in ("0", "*", "") or compare(version, v0, sch) >= 0
            if not (upper_ok and lower_ok):
                continue
            cur = st
            for ch in sorted(item.get("changes") or [], key=lambda c: sort_key(sch)(str(c.get("at", "")))):
                if compare(version, str(ch.get("at", "")), sch) >= 0:
                    cur = (ch.get("status") or cur).lower()
            status = cur
            reason = f"{version} within {v0} .. {'<' if lt is not None else '<='}{upper} ({cur})"
        except VersionError:
            continue
    return status == "affected", reason

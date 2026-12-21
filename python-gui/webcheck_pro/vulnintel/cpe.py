"""CPE 2.3 names (NISTIR 7695 naming, NISTIR 7696 matching) – parsing, binding and matching.

* ``Cpe.parse()`` accepts the 2.3 *formatted string* binding (``cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*``,
  backslash escapes such as ``joomla\\!``) and the 2.2 *URI* binding (``cpe:/a:apache:log4j:2.14.1``,
  percent-encoding).
* Attribute values keep their escaped form internally; ``ANY`` is ``*`` and ``NA`` is ``-``.
* ``attr_matches(source, target)`` follows the NISTIR 7696 attribute comparison table: ANY matches
  everything, NA matches NA/ANY, strings compare case-insensitively with ``*``/``?`` wildcards in the
  *source* (criteria).
* ``match_criteria(criteria, component_cpe, version)`` adds the NVD API 2.0 version-range semantics.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, replace
from typing import Any

from . import versions as V

ANY = "*"
NA = "-"
FIELDS = ("part", "vendor", "product", "version", "update", "edition", "language", "sw_edition", "target_sw",
          "target_hw", "other")
MAX_CPE_LEN = 1000


class CpeError(ValueError):
    pass


def _split_fs(s: str) -> list[str]:
    out, cur, esc = [], [], False
    for ch in s:
        if esc:
            cur.append("\\" + ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if esc:
        raise CpeError("dangling escape in CPE")
    out.append("".join(cur))
    return out


_FS_PLAIN = re.compile(r"[A-Za-z0-9_.\-]")


def escape_value(raw: str) -> str:
    """Bind a raw value for the formatted string: every non-alphanumeric char except ``_ . -`` is quoted."""
    raw = (raw or "").strip()
    if raw in ("", ANY):
        return ANY
    if raw == NA:
        return NA
    return "".join(ch if _FS_PLAIN.fullmatch(ch) else "\\" + ch for ch in raw.replace(" ", "_"))


def unescape_value(v: str) -> str:
    return re.sub(r"\\(.)", r"\1", v)


@dataclass(frozen=True)
class Cpe:
    part: str = ANY
    vendor: str = ANY
    product: str = ANY
    version: str = ANY
    update: str = ANY
    edition: str = ANY
    language: str = ANY
    sw_edition: str = ANY
    target_sw: str = ANY
    target_hw: str = ANY
    other: str = ANY

    @classmethod
    def parse(cls, s: str) -> "Cpe":
        s = (s or "").strip()
        if len(s) > MAX_CPE_LEN:
            raise CpeError("CPE too long")
        if s.lower().startswith("cpe:2.3:"):
            parts = _split_fs(s[8:])
            if len(parts) != 11:
                raise CpeError(f"CPE 2.3 formatted string needs 11 components, got {len(parts)}: {s!r}")
            vals = [p if p in (ANY, NA) else p.lower() for p in parts]
            if vals[0] not in ("a", "o", "h", ANY):
                raise CpeError(f"invalid CPE part {vals[0]!r}")
            return cls(*vals)
        if s.lower().startswith("cpe:/"):
            return cls._parse_uri(s)
        raise CpeError(f"not a CPE name: {s!r}")

    @classmethod
    def _parse_uri(cls, s: str) -> "Cpe":
        comps = s[5:].split(":")
        if len(comps) > 7:
            raise CpeError(f"too many components in CPE URI {s!r}")
        vals: list[str] = []
        for i, c in enumerate(comps):
            if i == 5 and c.startswith("~"):  # packed edition
                packed = c[1:].split("~")
                packed += [""] * (5 - len(packed))
                vals.append(_uri_value(packed[0]))
                ext = [_uri_value(p) for p in packed[1:5]]
                vals.extend([_uri_value(comps[6]) if len(comps) > 6 else ANY])  # language
                return cls(*(vals[:6]), vals[6], *ext)  # type: ignore[misc]
            vals.append(_uri_value(c))
        vals += [ANY] * (11 - len(vals))
        if vals[0] not in ("a", "o", "h", ANY):
            raise CpeError(f"invalid CPE part {vals[0]!r}")
        # URI order: part vendor product version update edition language
        return cls(*vals[:7], ANY, ANY, ANY, ANY)

    @classmethod
    def from_parts(cls, part: str = "a", vendor: str = "", product: str = "", version: str = "",
                   update: str = "") -> "Cpe":
        return cls(part or "a", escape_value(vendor.lower()), escape_value(product.lower()),
                   escape_value(version), escape_value(update.lower()) if update else ANY)

    def to_fs(self) -> str:
        return "cpe:2.3:" + ":".join(getattr(self, f) for f in FIELDS)

    def __str__(self) -> str:
        return self.to_fs()

    def raw(self, attr: str) -> str:
        return unescape_value(getattr(self, attr))

    def with_version(self, version: str, update: str | None = None) -> "Cpe":
        return replace(self, version=escape_value(version), update=escape_value(update) if update else self.update)

    @property
    def key(self) -> tuple[str, str]:
        return unescape_value(self.vendor), unescape_value(self.product)


def _uri_value(c: str) -> str:
    if c == "":
        return ANY
    if c == "-":
        return NA
    raw = urllib.parse.unquote(c)
    if raw == "%01":
        return "?"
    return escape_value(raw.lower())


def _wild_to_regex(v: str) -> re.Pattern[str]:
    out, i = [], 0
    while i < len(v):
        ch = v[i]
        if ch == "\\" and i + 1 < len(v):
            out.append(re.escape(v[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    return re.compile("^" + "".join(out) + "$", re.IGNORECASE | re.DOTALL)


def _has_wild(v: str) -> bool:
    return bool(re.search(r"(?<!\\)[*?]", v))


def attr_matches(source: str, target: str) -> bool:
    """NISTIR 7696 attribute comparison (SUPERSET/EQUAL -> True; SUBSET/DISJOINT -> False)."""
    if source == ANY:
        return True
    if source == NA:
        return target in (NA,)
    if target == ANY:
        return False         # source is more specific than target (SUBSET) – not a match
    if target == NA:
        return False
    if _has_wild(source):
        return bool(_wild_to_regex(source).match(unescape_value(target)))
    return unescape_value(source).lower() == unescape_value(target).lower()


def name_matches(source: Cpe, target: Cpe, *, ignore: tuple[str, ...] = ()) -> bool:
    return all(attr_matches(getattr(source, f), getattr(target, f)) for f in FIELDS if f not in ignore)


def match_criteria(criteria: dict[str, Any] | str, target: Cpe | str, version: str | None = None,
                   *, scheme: str = "generic") -> tuple[bool, str]:
    """Does an NVD ``cpeMatch`` entry (``criteria`` + optional version range) cover the component?

    ``target`` is the component CPE; ``version`` overrides its version attribute (e.g. from a scanner).
    Returns (matched, reason).
    """
    if isinstance(criteria, str):
        criteria = {"criteria": criteria}
    crit = Cpe.parse(criteria.get("criteria") or criteria.get("cpe") or "")
    tgt = Cpe.parse(target) if isinstance(target, str) else target
    ver = version if version not in (None, "") else (None if tgt.version in (ANY, NA) else tgt.raw("version"))
    if not (attr_matches(crit.part, tgt.part) or tgt.part == ANY):
        return False, ""
    if not (attr_matches(crit.vendor, tgt.vendor) and attr_matches(crit.product, tgt.product)):
        return False, ""
    for f in ("edition", "language", "sw_edition", "target_sw", "target_hw", "other"):
        cv, tv = getattr(crit, f), getattr(tgt, f)
        if tv == ANY or cv == ANY:
            continue      # component doesn't constrain it / criteria applies to all
        if not attr_matches(cv, tv):
            return False, ""
    if V.has_nvd_range(criteria):
        if not ver:
            return False, ""
        try:
            if not V.in_nvd_range(ver, criteria, scheme):
                return False, ""
        except V.VersionError:
            return False, ""
        rng = []
        for k, lab in (("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
                       ("versionEndIncluding", "<="), ("versionEndExcluding", "<")):
            if criteria.get(k):
                rng.append(f"{lab}{criteria[k]}")
        return True, f"{crit.key[0]}:{crit.key[1]} {ver} in range {' '.join(rng)}"
    if crit.version == ANY:
        if crit.update not in (ANY, NA) and ver is None:
            return False, ""
        return True, f"{crit.key[0]}:{crit.key[1]} (all versions)"
    if crit.version == NA:
        return (tgt.version == NA), f"{crit.key[0]}:{crit.key[1]} (version not applicable)"
    if not ver:
        return False, ""
    cver = crit.raw("version")
    tupd = tgt.raw("update") if tgt.update not in (ANY, NA) else ""
    base = ver
    if crit.update not in (ANY, NA) and not tupd:
        # "2.0-beta9" style component versions carry the CPE update inline
        m = _INLINE_UPDATE.match(ver)
        if m:
            base, tupd = m["base"], m["upd"]
    if _has_wild(crit.version):
        ok = bool(_wild_to_regex(crit.version).match(base))
    else:
        try:
            ok = _norm_eq(base, cver) or V.compare(base, cver, scheme) == 0
        except V.VersionError:
            ok = False
    if not ok:
        return False, ""
    if crit.update not in (ANY, NA):
        if not tupd or not attr_matches(crit.update, escape_value(tupd.lower())):
            return False, ""
    return True, f"{crit.key[0]}:{crit.key[1]} version {cver} exact"


_INLINE_UPDATE = re.compile(
    r"^(?P<base>\d+(?:\.\d+)*)[-._]?(?P<upd>(?:alpha|beta|rc|pre|preview|milestone|m|cr|sp|update|u|p)[-._]?\d*\w*)$",
    re.IGNORECASE)


def _norm_eq(a: str, b: str) -> bool:
    return a.strip().lower().lstrip("v") == b.strip().lower().lstrip("v")

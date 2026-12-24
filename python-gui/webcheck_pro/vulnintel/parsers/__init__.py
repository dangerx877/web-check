"""Pure parsers for the official vulnerability feeds -> normalised :class:`Advisory` payloads.

Every source parser returns ``Advisory`` objects (or plain dicts for EPSS / CWE). No network, no DB.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import asdict, dataclass, field
from typing import Any

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
CWE_RE = re.compile(r"^CWE-\d{1,6}$")


class FeedFormatError(ValueError):
    pass


@dataclass
class Advisory:
    source: str
    id: str
    aliases: list[str] = field(default_factory=list)
    title: str = ""
    description: str = ""
    published: str | None = None
    modified: str | None = None
    status: str = ""
    withdrawn: str | None = None
    cwes: list[str] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)   # {url, tags[], name?}
    cvss: list[dict[str, Any]] = field(default_factory=list)         # cvss.metric_entry dicts
    configurations: list[dict[str, Any]] = field(default_factory=list)   # flattened NVD cpeMatch
    affected: list[dict[str, Any]] = field(default_factory=list)     # OSV-style package entries
    cna_affected: list[dict[str, Any]] = field(default_factory=list) # CVE 5 affected[] (vendor/product)
    kev: dict[str, Any] | None = None
    epss: dict[str, Any] | None = None
    url: str = ""

    def to_payload(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def cve_ids(self) -> list[str]:
        ids = [self.id] if CVE_RE.match(self.id) else []
        return ids + sorted(a for a in self.aliases if CVE_RE.match(a) and a not in ids)

    @property
    def canonical_id(self) -> str:
        c = self.cve_ids
        return c[0] if c else self.id


def iso(value: Any) -> str | None:
    """Normalise timestamps to ISO-8601 UTC ('2021-12-10T10:15:09Z'); None if unparsable."""
    if value in (None, ""):
        return None
    s = str(value).strip()
    try:
        if len(s) == 10:
            d = _dt.datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=_dt.timezone.utc)
        else:
            s2 = s.replace("Z", "+00:00")
            m = re.match(r"^(.*T\d\d:\d\d:\d\d)(\.\d+)?(.*)$", s2)
            if m:
                frac = (m[2] or "")[:7]
                s2 = m[1] + frac + m[3]
            d = _dt.datetime.fromisoformat(s2)
            if d.tzinfo is None:
                d = d.replace(tzinfo=_dt.timezone.utc)
        return d.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def to_datetime(value: str | None) -> _dt.datetime | None:
    s = iso(value)
    return _dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc) if s else None


def clean_text(s: Any, limit: int = 100_000) -> str:
    return str(s or "").replace("\x00", "").strip()[:limit]


def norm_cwe(s: Any) -> str | None:
    s = str(s or "").strip().upper()
    if s.isdigit():
        s = "CWE-" + s
    return s if CWE_RE.match(s) else None


def add_ref(refs: list[dict[str, Any]], url: str, tags: list[str] | None = None, name: str = "") -> None:
    url = str(url or "").strip()
    if not url.startswith(("http://", "https://")) or len(url) > 2000:
        return
    for r in refs:
        if r["url"] == url:
            for t in tags or []:
                if t not in r["tags"]:
                    r["tags"].append(t)
            return
    refs.append({"url": url, "tags": list(dict.fromkeys(tags or [])), "name": clean_text(name, 500)})

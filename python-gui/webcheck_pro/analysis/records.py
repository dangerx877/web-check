"""The generic record interface every domain plugs into the analysis layer.

A :class:`Record` is anything with fields worth searching, de-duplicating and checking for conflicts:
an organisation from the research package, a crawled page, a vulnerability, a finding. Each field can
carry one or several :class:`FieldValue` objects with their own provenance (source, URL, time,
verification status), so per-field attribution survives ingestion.

Producers either call :meth:`AnalysisService.ingest` directly or register a :class:`RecordProvider`
(``service.register_provider(provider)``) whose ``iter_records`` is pulled by the ``analysis.sync`` job.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Mapping, Protocol, runtime_checkable
from urllib.parse import urlsplit

from webcheck_pro.platform.db import utcnow

from .text import fold, normalize_org_name, normalize_text

VERIFICATION_STATES = ("verified", "unconfirmed", "disputed", "retracted")

#: Identifier fields: an exact match on one of these is decisive for entity resolution.
#: ``company_number`` is only decisive together with the same jurisdiction/country.
IDENTIFIER_FIELDS = {"lei", "cik", "company_number", "duns", "ein", "vat", "vat_number", "isin",
                     "opencorporates_id", "wikidata_id", "gleif_id", "ror_id", "orcid", "grid_id",
                     "npi", "cve_id", "cpe", "purl", "uk_company_number", "opencorporates_url",
                     "wikidata_qid", "ror", "openalex_id", "github_login", "grid"}
#: Identifiers that are decisive for linking organisations (persons are never linked).
DECISIVE_IDENTIFIERS = {"lei", "cik", "company_number", "duns", "ein", "vat", "vat_number", "isin",
                        "opencorporates_id", "wikidata_id", "gleif_id", "ror_id", "grid_id",
                        "uk_company_number", "opencorporates_url", "wikidata_qid", "ror", "openalex_id", "grid"}
NAME_FIELDS = {"name", "legal_name", "organisation", "organization", "company_name", "title"}
ADDRESS_FIELDS = {"address", "street", "address_line", "registered_address", "postcode", "postal_code", "zip",
                  "city", "state", "region", "country"}
WEBSITE_FIELDS = {"website", "url", "homepage", "domain"}
#: Fields excluded from conflict detection by default (free text, volatile or derived).
NON_CONFLICT_FIELDS = {"description", "summary", "text", "body", "snippet", "tags", "keywords", "updated_at",
                       "retrieved_at", "fetched_at", "last_seen", "first_seen", "confidence", "score", "lat", "lon",
                       "latitude", "longitude", "employees_estimate", "aliases", "other_names", "previous_names",
                       "parent_orgs", "industry"}


@dataclass
class FieldValue:
    """One asserted value of a field, with provenance."""
    value: Any
    source: str = ""
    url: str = ""
    observed_at: _dt.datetime | None = None
    valid_from: _dt.datetime | None = None
    verification: str = "unconfirmed"
    reliability: float | None = None          # optional per-value override 0..1
    method: str = "api"
    note: str = ""

    def __post_init__(self) -> None:
        if self.verification not in VERIFICATION_STATES:
            raise ValueError(f"verification must be one of {VERIFICATION_STATES}")
        if self.reliability is not None and not 0.0 <= float(self.reliability) <= 1.0:
            raise ValueError("reliability must be within [0, 1]")

    @classmethod
    def coerce(cls, v: Any, default_source: str, default_url: str, observed: _dt.datetime) -> "FieldValue":
        if isinstance(v, FieldValue):
            fv = v
        elif isinstance(v, Mapping) and "value" in v and set(v) <= {"value", "source", "url", "observed_at",
                                                                     "valid_from", "verification", "reliability",
                                                                     "method", "note", "retrieved_at", "source_url"}:
            d = dict(v)
            d.setdefault("url", d.pop("source_url", "") or "")
            if "retrieved_at" in d:
                d.setdefault("observed_at", d.pop("retrieved_at"))
            for k in ("observed_at", "valid_from"):
                if isinstance(d.get(k), str):
                    d[k] = _parse_dt(d[k])
            fv = cls(**{k: d[k] for k in d if k in cls.__dataclass_fields__})
        else:
            fv = cls(v)
        if not fv.source:
            fv.source = default_source
        if not fv.url:
            fv.url = default_url
        if fv.observed_at is None:
            fv.observed_at = observed
        elif fv.observed_at.tzinfo is None:
            fv.observed_at = fv.observed_at.replace(tzinfo=_dt.timezone.utc)
        if fv.valid_from is not None and fv.valid_from.tzinfo is None:
            fv.valid_from = fv.valid_from.replace(tzinfo=_dt.timezone.utc)
        return fv


@dataclass
class Record:
    """Generic record. ``fields`` maps a field name to a plain value, a :class:`FieldValue`, or a list of
    them (multi-valued / multi-source). ``personal_data=True`` marks records describing an individual:
    they are never part of cross-source entity resolution."""
    record_type: str
    key: str
    title: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    source: str = ""
    source_url: str = ""
    personal_data: bool = False
    observed_at: _dt.datetime | None = None
    text: str = ""                              # extra full-text body (description, page text…)

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,39}", self.record_type or ""):
            raise ValueError("record_type: lowercase letters, digits and '_' (max 40)")
        if not self.key or len(str(self.key)) > 255:
            raise ValueError("record key required (max 255 characters)")
        self.key = str(self.key)

    def field_values(self) -> dict[str, list[FieldValue]]:
        """All fields as lists of :class:`FieldValue` with defaults filled in."""
        observed = self.observed_at or utcnow()
        out: dict[str, list[FieldValue]] = {}
        for name, raw in self.fields.items():
            fname = str(name).strip().lower()[:100]
            if not fname or raw is None:
                continue
            items = list(raw) if isinstance(raw, (list, tuple)) else [raw]
            vals = [FieldValue.coerce(x, self.source, self.source_url, observed) for x in items if x is not None]
            vals = [v for v in vals if v.value not in (None, "", [], {})]
            if vals:
                out[fname] = vals
        return out


def _parse_dt(s: str) -> _dt.datetime | None:
    try:
        d = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)


@runtime_checkable
class RecordProvider(Protocol):
    """Adapter that feeds records of one type into the analysis layer (pulled by ``analysis.sync``)."""
    name: str
    record_type: str

    def iter_records(self, platform: Any, since: _dt.datetime | None = None) -> Iterable[Record]: ...


# ------------------------------------------------------------ normalisation --
def host_of(value: str) -> str:
    v = (value or "").strip().lower()
    if not v:
        return ""
    if "//" not in v:
        v = "http://" + v
    try:
        host = urlsplit(v).hostname or ""
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


def normalize_identifier(fieldname: str, value: Any) -> str:
    s = str(value).strip().upper()
    s = re.sub(r"[\s\-./]", "", s) if fieldname not in ("opencorporates_id", "opencorporates_url", "ror", "cpe", "purl",
                                                            "github_login") else s.lower()
    if fieldname == "cik":
        s = s.lstrip("0") or "0"
    if fieldname in ("wikidata_id", "wikidata_qid"):
        s = s if s.startswith("Q") else "Q" + s
    return s[:200]


def normalize_value(fieldname: str, value: Any) -> str:
    """Comparable form of a value (used for history change detection and conflicts)."""
    from .geo import normalize_country
    f = fieldname.lower()
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(float(value))
    if isinstance(value, (_dt.datetime, _dt.date)):
        return value.isoformat()
    if isinstance(value, (list, tuple, set)):
        return json.dumps(sorted(normalize_value(f, v) for v in value))[:1000]
    if isinstance(value, Mapping):
        return json.dumps({k: normalize_value(k, v) for k, v in sorted(value.items())}, sort_keys=True)[:1000]
    s = str(value)
    if f in IDENTIFIER_FIELDS:
        return normalize_identifier(f, s)
    if f in NAME_FIELDS:
        return normalize_org_name(s).name[:1000] or normalize_text(s)[:1000]
    if f in ("country", "country_code"):
        return normalize_country(s) or normalize_text(s)
    if f in WEBSITE_FIELDS:
        return host_of(s)
    if f in ("postcode", "postal_code", "zip"):
        return re.sub(r"\s+", "", fold(s)).upper()
    if f in ("phone", "telephone", "fax"):
        return re.sub(r"[^\d+]", "", s)
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}([T ].*)?", s.strip()):
        return s.strip()[:10] if len(s.strip()) <= 10 or s.strip()[10:] in ("T00:00:00", "T00:00:00Z") else s.strip()
    return normalize_text(s)[:1000]


def field_severity(fieldname: str) -> str:
    f = fieldname.lower()
    if f in IDENTIFIER_FIELDS:
        return "high"
    if f in NAME_FIELDS or f in ADDRESS_FIELDS or f in WEBSITE_FIELDS or f in ("status", "legal_form", "jurisdiction",
                                                                              "incorporation_date", "dissolution_date"):
        return "medium"
    return "low"


def to_jsonable(v: Any) -> Any:
    return json.loads(json.dumps(v, default=str))


def iter_batches(items: Iterable[Any], size: int) -> Iterator[list[Any]]:
    batch: list[Any] = []
    for it in items:
        batch.append(it)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch

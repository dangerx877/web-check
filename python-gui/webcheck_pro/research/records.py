"""Source-neutral research records produced by every research connector.

These dataclasses are the *exchange format* between connectors, :class:`~.service.ResearchService`,
the job queue (``to_dict``/``from_dict`` are JSON-safe), the REST API and the analysis package.

Design rules (see ``docs/PLATFORM_PLAN.md`` rule 5 and ``docs/RESEARCH_SOURCES.md``):

* Research is **organisation-centric**. :class:`OrgRecord` is the primary entity.
* Individuals only appear as :class:`RoleRecord` (a *published professional role tied to an
  organisation or work*: officer, director, person with significant control, Form 3/4 reporting
  owner, licensed provider, publication author, GitHub organisation member / profile). A role record
  is always ``personal_data=True`` and is never merged with role records from other sources.
* Publication authors are :class:`AuthorRef` entries inside a :class:`PublicationRecord` (also
  personal data – stripped when the connector's ``*_people`` companion is not approved).
* Every record carries a :class:`~webcheck_pro.platform.privacy.Provenance` (source, URL,
  retrieval time, method, reliability) and a verification status (``verified`` for authoritative
  official registries, otherwise ``unconfirmed``). Records also reference the raw
  :class:`SourceRecord` (sanitised payload + SHA-256) they were normalised from.

Identifier schemes used in ``identifiers`` dicts (keys are stable – the analysis package relies on them):

``lei`` (ISO 17442), ``cik`` (SEC, 10-digit zero padded), ``company_number`` (+ ``jurisdiction``),
``uk_company_number`` (Companies House), ``opencorporates_url``, ``wikidata_qid`` (``Q…``),
``github_login``, ``ror`` (``https://ror.org/…``), ``openalex_id`` (``I…``), ``npi``, ``isin``,
``ein``, ``ticker``, ``grid``, ``domain`` (website host), ``isni``, ``fundref``, ``opensanctions_id``
(OpenSanctions canonical entity id, ``NK-…`` or source-prefixed).

:func:`normalize_identifier` gives every scheme one canonical spelling (``https://ror.org/<id>`` in
lower case, upper-case QIDs/LEIs, 10-digit CIKs, …) so the same organisation reported by different
sources resolves to one local record.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from ..platform.privacy import Provenance, VerificationStatus

#: identifier schemes that uniquely identify an organisation (used for deterministic merging)
STRONG_ID_SCHEMES = ("lei", "cik", "uk_company_number", "opencorporates_url", "wikidata_qid", "github_login",
                     "ror", "openalex_id", "npi", "company_number", "opensanctions_id")

#: role kinds a RoleRecord may have (anything else is rejected)
ROLE_KINDS = ("officer", "director", "secretary", "psc", "reporting_owner", "licensed_provider",
              "authorized_official", "author", "member", "github_user", "directory_entry", "employment")

#: relationship kinds (always parent -> child direction)
RELATIONSHIP_KINDS = ("direct_parent", "ultimate_parent", "owner", "subsidiary", "parent_organization",
                      "associated", "member_of")

#: address types – residential/home addresses are never stored
ADDRESS_TYPES = ("registered", "headquarters", "business", "mailing", "practice_location", "branch", "other")

EVENT_CATEGORIES = ("founded", "dissolved", "filing", "officer_appointed", "officer_resigned", "name_change",
                    "relationship", "registration", "publication", "other")


_ROR_RE = re.compile(r"^0[0-9a-hjkmnp-tv-z]{6}[0-9]{2}$")
_QID_RE = re.compile(r"^Q[1-9][0-9]{0,11}$")
_OA_RE = re.compile(r"^[WAISCPFT][0-9]{1,12}$")
_OC_RE = re.compile(r"^([a-z]{2}(?:_[a-z0-9]{2,3})?)/([^/?#\s]{1,60})$")


def normalize_jurisdiction(j: Any) -> str:
    """``"us_de"``, ``"US-DE"`` and ``" us-de "`` → ``"us-de"`` (registry jurisdiction key)."""
    return " ".join(str(j or "").split()).lower().replace("_", "-")[:20]


def normalize_identifier(scheme: str, value: Any) -> str:
    """Canonical form of an organisation identifier ('' if the value is not valid for the scheme).

    Different sources spell the same identifier differently (``03vek6s52`` vs ``https://ror.org/03vek6s52``,
    ``320193`` vs ``0000320193``, ``gb/00102498`` vs ``https://opencorporates.com/companies/gb/00102498``);
    merging by identifier only works when every source's value goes through this function first.
    """
    v = " ".join(str(value or "").split())[:500]
    if not v:
        return ""
    if scheme == "ror":
        low = v.lower()
        for pre in ("https://ror.org/", "http://ror.org/", "ror.org/"):
            if low.startswith(pre):
                low = low[len(pre):]
        return f"https://ror.org/{low}" if _ROR_RE.match(low) else ""
    if scheme == "wikidata_qid":
        q = v.rsplit("/", 1)[-1].upper()
        return q if _QID_RE.match(q) else ""
    if scheme == "openalex_id":
        o = v.rsplit("/", 1)[-1].upper()
        return o if _OA_RE.match(o) else ""
    if scheme == "cik":
        c = v.upper().removeprefix("CIK").strip()
        return c.zfill(10) if c.isdigit() and len(c) <= 10 and int(c) > 0 else ""
    if scheme == "lei":
        u = v.upper().replace(" ", "")
        return u if len(u) == 20 and u.isalnum() else ""
    if scheme == "opencorporates_url":
        low = v.lower()
        for pre in ("https://opencorporates.com/companies/", "http://opencorporates.com/companies/",
                    "https://api.opencorporates.com/v0.4/companies/", "opencorporates.com/companies/"):
            if low.startswith(pre):
                low = low[len(pre):]
                break
        m = _OC_RE.match(low.strip("/"))
        return f"https://opencorporates.com/companies/{m.group(1)}/{m.group(2)}" if m else ""
    if scheme == "github_login":
        return v.lower()
    if scheme in ("uk_company_number",):
        u = v.upper().replace(" ", "")
        return u.zfill(8) if u.isdigit() and len(u) < 8 else u
    if scheme in ("npi", "isin", "ein", "grid", "ticker", "bic"):
        return v.upper()
    if scheme == "isni":
        d = v.replace(" ", "").upper()
        return d if len(d) == 16 else ""
    if scheme == "domain":
        return v.lower().removeprefix("www.").rstrip(".")
    return v


def _prov_dict(p: Provenance) -> dict[str, Any]:
    return p.to_dict()


def _prov_from(d: Any) -> Provenance:
    if isinstance(d, Provenance):
        return d
    return Provenance.from_dict(d or {"source": "unknown"})


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def payload_hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


@dataclass
class SourceRecord:
    """A raw (sanitised) record as returned by a source; stored separately from normalised facts."""
    connector: str
    source_id: str
    url: str
    payload: Any
    entity_type: str = "organisation"          # organisation | role | publication | relationship | listing
    retrieved_at: _dt.datetime = field(default_factory=lambda: _dt.datetime.now(_dt.timezone.utc))
    reliability: float = 0.5
    personal_data: bool = False

    @property
    def sha256(self) -> str:
        return payload_hash(self.payload)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["retrieved_at"] = self.retrieved_at.isoformat()
        d["sha256"] = self.sha256
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SourceRecord":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        if isinstance(d.get("retrieved_at"), str):
            d["retrieved_at"] = _dt.datetime.fromisoformat(d["retrieved_at"])
        return cls(**d)


@dataclass
class Address:
    type: str = "business"
    lines: list[str] = field(default_factory=list)
    city: str = ""
    region: str = ""
    postal_code: str = ""
    country: str = ""
    lat: float | None = None
    lon: float | None = None

    def __post_init__(self) -> None:
        if self.type not in ADDRESS_TYPES:
            self.type = "other"
        self.lines = [str(x).strip() for x in self.lines if x and str(x).strip()]

    def one_line(self) -> str:
        parts = [*self.lines, self.city, self.region, self.postal_code, self.country]
        return ", ".join(p for p in (str(x).strip() for x in parts) if p)

    def key(self) -> str:
        return " ".join(self.one_line().casefold().replace(",", " ").split())

    def is_empty(self) -> bool:
        return not self.one_line()


@dataclass
class IndustryCode:
    scheme: str            # sic | naics | nace | uk_sic | taxonomy | wikidata | text
    code: str = ""
    description: str = ""


@dataclass
class OrgRef:
    """Reference to an organisation inside a relationship/role/publication (may not be stored yet)."""
    name: str
    identifiers: dict[str, str] = field(default_factory=dict)
    source: str = ""
    source_id: str = ""
    jurisdiction: str = ""
    country: str = ""


@dataclass
class OrgRecord:
    source: str
    source_id: str
    name: str
    provenance: Provenance
    aliases: list[str] = field(default_factory=list)
    identifiers: dict[str, str] = field(default_factory=dict)
    jurisdiction: str = ""              # ISO-3166 or registry code, e.g. "US-DE", "GB", "gb"
    country: str = ""                   # ISO-3166 alpha-2 where known
    legal_form: str = ""
    status: str = ""                    # active | inactive | dissolved | … (source wording, lower case)
    founded: str = ""                   # ISO date (YYYY, YYYY-MM or YYYY-MM-DD)
    dissolved: str = ""
    industry_codes: list[IndustryCode] = field(default_factory=list)
    addresses: list[Address] = field(default_factory=list)
    websites: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)          # organisation/business numbers only
    emails: list[str] = field(default_factory=list)          # organisation contact addresses only
    description: str = ""
    org_type: str = ""                  # company | education | healthcare_provider | nonprofit | …
    extra: dict[str, Any] = field(default_factory=dict)      # source-specific summary values
    verification: str = VerificationStatus.UNCONFIRMED.value
    source_record: SourceRecord | None = None

    kind = "organisation"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = _prov_dict(self.provenance)
        d["source_record"] = self.source_record.to_dict() if self.source_record else None
        d["kind"] = "organisation"
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "OrgRecord":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        d["provenance"] = _prov_from(d.get("provenance"))
        d["addresses"] = [a if isinstance(a, Address) else Address(**a) for a in d.get("addresses") or []]
        d["industry_codes"] = [c if isinstance(c, IndustryCode) else IndustryCode(**c)
                               for c in d.get("industry_codes") or []]
        sr = d.get("source_record")
        d["source_record"] = SourceRecord.from_dict(sr) if isinstance(sr, dict) else sr
        return cls(**d)

    def ref(self) -> OrgRef:
        return OrgRef(self.name, dict(self.identifiers), self.source, self.source_id, self.jurisdiction, self.country)


@dataclass
class RelationshipRecord:
    """Directed organisation→organisation relationship: *parent* controls/owns/consolidates *child*."""
    parent: OrgRef
    child: OrgRef
    kind: str
    provenance: Provenance
    percentage: float | None = None          # exact percentage if published
    percentage_min: float | None = None      # band lower bound (e.g. Companies House 25-50 %)
    percentage_max: float | None = None
    description: str = ""                    # e.g. "IS_ULTIMATELY_CONSOLIDATED_BY", natures of control
    start: str = ""
    end: str = ""
    verification: str = VerificationStatus.UNCONFIRMED.value
    source_record: SourceRecord | None = None

    kind_ = "relationship"

    def __post_init__(self) -> None:
        if self.kind not in RELATIONSHIP_KINDS:
            raise ValueError(f"unknown relationship kind {self.kind!r}")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = _prov_dict(self.provenance)
        d["source_record"] = self.source_record.to_dict() if self.source_record else None
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RelationshipRecord":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        d["parent"] = OrgRef(**d["parent"]) if isinstance(d["parent"], dict) else d["parent"]
        d["child"] = OrgRef(**d["child"]) if isinstance(d["child"], dict) else d["child"]
        d["provenance"] = _prov_from(d.get("provenance"))
        sr = d.get("source_record")
        d["source_record"] = SourceRecord.from_dict(sr) if isinstance(sr, dict) else sr
        return cls(**d)


@dataclass
class RoleRecord:
    """A person *in a published professional role*. Always personal data.

    ``person_ref`` is the identifier the **same source** uses for the person (Companies House officer
    id, SEC reporting-owner CIK, ORCID iD, GitHub login, NPI) – it is scoped to ``provenance.source``
    and must never be used to join role records across sources.
    """
    person_name: str
    role_title: str
    role_kind: str
    organisation: OrgRef | None
    provenance: Provenance
    appointed_on: str = ""
    resigned_on: str = ""
    person_ref: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    verification: str = VerificationStatus.UNCONFIRMED.value
    source_record: SourceRecord | None = None

    personal_data = True

    def __post_init__(self) -> None:
        if self.role_kind not in ROLE_KINDS:
            raise ValueError(f"unknown role kind {self.role_kind!r}")
        self.person_name = " ".join(str(self.person_name or "").split())[:300]
        if not self.person_name:
            raise ValueError("person_name is required")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = _prov_dict(self.provenance)
        d["source_record"] = self.source_record.to_dict() if self.source_record else None
        d["personal_data"] = True
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RoleRecord":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        if isinstance(d.get("organisation"), dict):
            d["organisation"] = OrgRef(**d["organisation"])
        d["provenance"] = _prov_from(d.get("provenance"))
        sr = d.get("source_record")
        d["source_record"] = SourceRecord.from_dict(sr) if isinstance(sr, dict) else sr
        return cls(**d)


@dataclass
class AuthorRef:
    name: str
    orcid: str = ""
    position: str = ""
    affiliations: list[str] = field(default_factory=list)


@dataclass
class PublicationRecord:
    title: str
    provenance: Provenance
    doi: str = ""
    year: int | None = None
    date: str = ""
    venue: str = ""
    pub_type: str = ""
    url: str = ""
    authors: list[AuthorRef] = field(default_factory=list)       # personal data (stripped if not approved)
    author_count: int = 0
    organisations: list[OrgRef] = field(default_factory=list)
    cited_by: int | None = None
    source_id: str = ""
    verification: str = VerificationStatus.UNCONFIRMED.value
    source_record: SourceRecord | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = _prov_dict(self.provenance)
        d["source_record"] = self.source_record.to_dict() if self.source_record else None
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PublicationRecord":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        d["authors"] = [a if isinstance(a, AuthorRef) else AuthorRef(**a) for a in d.get("authors") or []]
        d["organisations"] = [o if isinstance(o, OrgRef) else OrgRef(**o) for o in d.get("organisations") or []]
        d["provenance"] = _prov_from(d.get("provenance"))
        sr = d.get("source_record")
        d["source_record"] = SourceRecord.from_dict(sr) if isinstance(sr, dict) else sr
        return cls(**d)


@dataclass
class EventRecord:
    """A dated event for timelines (filings, founding, officer changes, name changes …)."""
    date: str
    title: str
    category: str
    provenance: Provenance
    description: str = ""
    url: str = ""
    organisation: OrgRef | None = None
    personal_data: bool = False         # officer appointment/resignation events name a person

    def __post_init__(self) -> None:
        if self.category not in EVENT_CATEGORIES:
            self.category = "other"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["provenance"] = _prov_dict(self.provenance)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "EventRecord":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        if isinstance(d.get("organisation"), dict):
            d["organisation"] = OrgRef(**d["organisation"])
        d["provenance"] = _prov_from(d.get("provenance"))
        return cls(**d)


@dataclass
class OrgBundle:
    """Everything one source returned about one organisation."""
    organisation: OrgRecord | None
    relationships: list[RelationshipRecord] = field(default_factory=list)
    roles: list[RoleRecord] = field(default_factory=list)
    publications: list[PublicationRecord] = field(default_factory=list)
    events: list[EventRecord] = field(default_factory=list)
    related_orgs: list[OrgRecord] = field(default_factory=list)   # e.g. parent records fetched alongside
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"organisation": self.organisation.to_dict() if self.organisation else None,
                "relationships": [r.to_dict() for r in self.relationships],
                "roles": [r.to_dict() for r in self.roles],
                "publications": [p.to_dict() for p in self.publications],
                "events": [e.to_dict() for e in self.events],
                "related_orgs": [o.to_dict() for o in self.related_orgs],
                "warnings": list(self.warnings)}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "OrgBundle":
        return cls(organisation=OrgRecord.from_dict(d["organisation"]) if d.get("organisation") else None,
                   relationships=[RelationshipRecord.from_dict(x) for x in d.get("relationships") or []],
                   roles=[RoleRecord.from_dict(x) for x in d.get("roles") or []],
                   publications=[PublicationRecord.from_dict(x) for x in d.get("publications") or []],
                   events=[EventRecord.from_dict(x) for x in d.get("events") or []],
                   related_orgs=[OrgRecord.from_dict(x) for x in d.get("related_orgs") or []],
                   warnings=list(d.get("warnings") or []))


@dataclass
class SourceResult:
    """Result of one source for a search: ``state`` ok | empty | not_configured | not_approved |
    disabled | error | unsupported. ``records`` is never filled with anything but real source data."""
    source: str
    label: str
    state: str
    message: str = ""
    records: list[Any] = field(default_factory=list)
    total: int | None = None
    elapsed: float = 0.0
    attribution: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "label": self.label, "state": self.state, "message": self.message,
                "records": [r.to_dict() for r in self.records], "total": self.total,
                "elapsed": round(self.elapsed, 3), "attribution": self.attribution}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SourceResult":
        recs = []
        for r in d.get("records") or []:
            recs.append(PublicationRecord.from_dict(r) if r.get("kind") != "organisation" and "title" in r
                        else OrgRecord.from_dict(r))
        return cls(d["source"], d.get("label", d["source"]), d["state"], d.get("message", ""), recs, d.get("total"),
                   float(d.get("elapsed") or 0.0), d.get("attribution", ""))


@dataclass
class SearchOutcome:
    query: str
    filters: dict[str, Any]
    results: dict[str, SourceResult]

    @property
    def records(self) -> list[Any]:
        return [r for res in self.results.values() for r in res.records]

    def to_dict(self) -> dict[str, Any]:
        return {"query": self.query, "filters": dict(self.filters),
                "results": {k: v.to_dict() for k, v in self.results.items()},
                "total_records": len(self.records)}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SearchOutcome":
        return cls(d["query"], dict(d.get("filters") or {}),
                   {k: SourceResult.from_dict(v) for k, v in (d.get("results") or {}).items()})


def dedupe(seq: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for s in seq:
        s = str(s or "").strip()
        k = s.casefold()
        if s and k not in seen:
            seen.add(k)
            out.append(s)
    return out

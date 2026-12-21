"""Adapter from the research package's exchange records to analysis :class:`~.records.Record`.

Works with ``webcheck_pro.research.records.OrgRecord`` / ``RoleRecord`` objects or their ``to_dict()``
form, so it does not depend on research's storage models:

* ``org_to_record(org)`` – organisation → ``Record("organisation", "<source>:<source_id>")`` with every
  field carrying the org's provenance (source, URL, retrieval time, verification).
* ``role_to_record(role)`` – published professional role → ``personal_data=True`` record (never
  resolved across sources).
* :class:`ResearchDBProvider` – reads research's stored organisations (``research_organisations`` +
  per-field ``research_org_facts`` with their own provenance) and yields one record per organisation
  (key ``research:<org id>``) whose fields keep every source's value. Registered automatically when the
  research package is loaded; pulled by the ``analysis.sync`` job (``providers=["research"]``).
* :class:`ResearchProvider` – alternative for a service exposing ``iter_org_records(since)``.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Iterable, Mapping

from .records import FieldValue, Record

#: research identifier scheme -> analysis field name
ID_MAP = {"lei": "lei", "cik": "cik", "uk_company_number": "uk_company_number", "opencorporates_url": "opencorporates_url",
          "wikidata_qid": "wikidata_qid", "ror": "ror", "openalex_id": "openalex_id", "npi": "npi", "isin": "isin",
          "ein": "ein", "grid": "grid", "github_login": "github_login", "duns": "duns", "vat": "vat"}


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _prov(obj: Any) -> dict[str, Any]:
    p = _get(obj, "provenance") or {}
    if not isinstance(p, Mapping):
        p = p.to_dict() if hasattr(p, "to_dict") else {}
    ts = p.get("retrieved_at")
    if isinstance(ts, str):
        try:
            ts = _dt.datetime.fromisoformat(ts)
        except ValueError:
            ts = None
    if isinstance(ts, _dt.datetime) and ts.tzinfo is None:
        ts = ts.replace(tzinfo=_dt.timezone.utc)
    return {"source": p.get("source") or _get(obj, "source", "") or "research", "url": p.get("url", ""),
            "observed_at": ts, "method": p.get("method", "api"), "reliability": p.get("reliability")}


def org_to_record(org: Any) -> Record:
    pv = _prov(org)
    verification = _get(org, "verification", "unconfirmed") or "unconfirmed"
    src = _get(org, "source", "") or pv["source"]

    def fv(value: Any) -> FieldValue:
        return FieldValue(value, source=src, url=pv["url"], observed_at=pv["observed_at"], verification=verification,
                          method=pv["method"] or "api")
    fields: dict[str, Any] = {"name": fv(_get(org, "name"))}
    for k in ("legal_form", "status", "jurisdiction", "org_type"):
        if _get(org, k):
            fields[k] = fv(_get(org, k))
    if _get(org, "founded"):
        fields["incorporation_date"] = fv(_get(org, "founded"))
    if _get(org, "dissolved"):
        fields["dissolution_date"] = fv(_get(org, "dissolved"))
    if _get(org, "country"):
        fields["country"] = fv(_get(org, "country"))
    ids = _get(org, "identifiers") or {}
    for scheme, value in ids.items():
        if not value:
            continue
        if scheme == "company_number":
            j = (_get(org, "jurisdiction") or _get(org, "country") or "").upper()
            fields["company_number"] = fv(f"{j}:{value}" if j else value)
        elif scheme == "domain":
            fields.setdefault("domain", fv(value))
        elif scheme in ID_MAP:
            fields[ID_MAP[scheme]] = fv(value)
    webs = _get(org, "websites") or []
    if webs:
        fields["website"] = [fv(w) for w in webs]
    addrs = _get(org, "addresses") or []
    if addrs:
        a = addrs[0]
        lines = _get(a, "lines") or []
        addr = {"street": ", ".join(lines), "city": _get(a, "city", ""), "region": _get(a, "region", ""),
                "postal_code": _get(a, "postal_code", ""), "country": _get(a, "country", "")}
        fields["address"] = fv({k: v for k, v in addr.items() if v})
        if addr["postal_code"]:
            fields["postcode"] = fv(addr["postal_code"])
        if addr["city"]:
            fields["city"] = fv(addr["city"])
        if addr["region"]:
            fields["state"] = fv(addr["region"])
        if _get(a, "lat") is not None and _get(a, "lon") is not None:
            fields["lat"], fields["lon"] = fv(_get(a, "lat")), fv(_get(a, "lon"))
    phones = _get(org, "phones") or []
    if phones:
        fields["phone"] = [fv(p) for p in phones]             # organisation numbers only (research rule)
    aliases = _get(org, "aliases") or []
    if aliases:
        fields["aliases"] = [fv(x) for x in aliases]
    return Record("organisation", f"{src}:{_get(org, 'source_id')}", title=_get(org, "name") or "", fields=fields,
                  source=src, source_url=pv["url"], personal_data=False, observed_at=pv["observed_at"],
                  text=_get(org, "description", "") or "")


def role_to_record(role: Any) -> Record:
    """A published professional role (``RoleRecord``): always ``personal_data=True``; the key is scoped
    to the source so the same person is never joined across sources."""
    pv = _prov(role)
    src = pv["source"]
    org_ref = _get(role, "organisation")
    fields: dict[str, Any] = {}
    for name, value in (("role_title", _get(role, "role_title")), ("role_kind", _get(role, "role_kind")),
                        ("organisation_name", _get(org_ref, "name") if org_ref else ""),
                        ("appointed_on", _get(role, "appointed_on")), ("resigned_on", _get(role, "resigned_on"))):
        if value:
            fields[name] = FieldValue(value, source=src, url=pv["url"], observed_at=pv["observed_at"],
                                      verification=_get(role, "verification", "unconfirmed") or "unconfirmed")
    name = _get(role, "person_name") or ""
    ref = _get(role, "person_ref") or name
    org_name = _get(org_ref, "name") if org_ref else ""
    return Record("role", f"{src}:{ref}:{org_name}"[:255], title=str(name), fields=fields, source=src,
                  source_url=pv["url"], personal_data=True, observed_at=pv["observed_at"])


class ResearchProvider:
    """Feeds organisations (and roles) from the research service into the analysis layer."""
    name = "research"
    record_type = "organisation"

    def __init__(self, service: Any):
        self.service = service

    def iter_records(self, platform: Any, since: _dt.datetime | None = None) -> Iterable[Record]:
        for org in self.service.iter_org_records(since):
            yield org_to_record(org)
        if hasattr(self.service, "iter_role_records"):
            for role in self.service.iter_role_records(since):
                yield role_to_record(role)


_FACT_FIELDS = {"name": "name", "alias": "aliases", "jurisdiction": "jurisdiction", "country": "country",
                "legal_form": "legal_form", "status": "status", "founded": "incorporation_date",
                "dissolved": "dissolution_date", "org_type": "org_type", "website": "website", "phone": "phone",
                "industry": "industry"}


def facts_to_record(org: Any, facts: Iterable[Any], identifiers: Iterable[Any] = ()) -> Record:
    """Build a record from a ``ResearchOrganisation`` row and its ``ResearchOrgFact`` rows."""
    fields: dict[str, list[FieldValue]] = {}
    text_parts: list[str] = []

    def add(name: str, value: Any, f: Any) -> None:
        if value in (None, "", [], {}):
            return
        ts = f.retrieved_at
        if ts is not None and ts.tzinfo is None:
            ts = ts.replace(tzinfo=_dt.timezone.utc)
        fields.setdefault(name, []).append(FieldValue(value, source=f.source or "research", url=f.source_url or "",
                                                      observed_at=ts, verification=f.verification or "unconfirmed",
                                                      method=f.method or "api"))
    for f in facts:
        if getattr(f, "personal_data", False):
            continue
        v = (f.value or {}).get("v") if isinstance(f.value, Mapping) else f.value
        if f.field in _FACT_FIELDS:
            add(_FACT_FIELDS[f.field], v, f)
        elif f.field == "identifier" and isinstance(v, Mapping):
            scheme, val = v.get("scheme"), v.get("value")
            if scheme == "company_number" and val:
                j = (org.jurisdiction or org.country or "").lower()
                add("company_number", f"{j}:{str(val).upper()}" if j else val, f)
            elif scheme == "domain":
                add("domain", val, f)
            elif scheme in ID_MAP:
                add(ID_MAP[scheme], val, f)
        elif f.field == "address" and isinstance(v, Mapping):
            lines = v.get("lines") or []
            addr = {"street": ", ".join(lines), "city": v.get("city", ""), "region": v.get("region", ""),
                    "postal_code": v.get("postal_code", ""), "country": v.get("country", "")}
            add("address", {k: x for k, x in addr.items() if x}, f)
            add("postcode", addr["postal_code"], f)
            add("city", addr["city"], f)
            add("state", addr["region"], f)
        elif f.field == "coordinates" and isinstance(v, Mapping):
            add("lat", v.get("lat"), f)
            add("lon", v.get("lon"), f)
        elif f.field == "description" and v:
            text_parts.append(str(v))
    src = sorted({fv.source for vals in fields.values() for fv in vals})
    return Record("organisation", f"research:{org.id}", title=org.canonical_name or "", fields=fields,
                  source=src[0] if len(src) == 1 else "research", personal_data=False,
                  text="\n".join(text_parts)[:100_000])


def _aware(ts: Any) -> Any:
    if isinstance(ts, _dt.datetime) and ts.tzinfo is None:
        return ts.replace(tzinfo=_dt.timezone.utc)
    return ts


def _date(v: str) -> Any:
    from .query import parse_date
    return parse_date(v) if v else None


class ResearchDBProvider:
    name = "research"
    record_type = "organisation"

    def iter_records(self, platform: Any, since: _dt.datetime | None = None) -> Iterable[Record]:
        from sqlalchemy import select

        from webcheck_pro.research.models import ResearchOrganisation, ResearchOrgFact, ResearchRelationship
        with platform.db.session_scope(readonly=True) as s:
            q = select(ResearchOrganisation).where(ResearchOrganisation.merged_into_id.is_(None),
                                                   ResearchOrganisation.stub.is_(False))
            if since is not None:
                q = q.where(ResearchOrganisation.updated_at >= since)
            orgs = s.execute(q.order_by(ResearchOrganisation.id)).scalars().all()
            rels: dict[int, list] = {}
            for r in s.execute(select(ResearchRelationship)).scalars():
                rels.setdefault(r.child_id, []).append(r)
            for i in range(0, len(orgs), 200):
                chunk = orgs[i:i + 200]
                facts: dict[int, list] = {}
                for f in s.execute(select(ResearchOrgFact).where(
                        ResearchOrgFact.org_id.in_([o.id for o in chunk]))).scalars():
                    facts.setdefault(f.org_id, []).append(f)
                for o in chunk:
                    rec = facts_to_record(o, facts.get(o.id, []))
                    parents = [FieldValue(f"research:{r.parent_id}", source=r.source or "research",
                                          url=r.source_url or "", observed_at=_aware(r.retrieved_at),
                                          verification=r.verification or "unconfirmed",
                                          valid_from=_date(r.start), note=r.kind)
                               for r in rels.get(o.id, [])]
                    if parents:
                        rec.fields["parent_orgs"] = parents
                    yield rec

    def retired_keys(self, platform: Any) -> list[str]:
        """Keys of organisations merged into another one in research (removed from analysis on sync)."""
        from sqlalchemy import select

        from webcheck_pro.research.models import ResearchOrganisation
        with platform.db.session_scope(readonly=True) as s:
            return [f"research:{i}" for (i,) in s.execute(select(ResearchOrganisation.id).where(
                ResearchOrganisation.merged_into_id.is_not(None)))]


def attach(platform: Any, analysis_service: Any) -> bool:
    """Register the research provider when the research package (and its tables) are available."""
    if getattr(platform, "research", None) is None:
        return False
    svc = platform.research
    if hasattr(svc, "iter_org_records"):
        analysis_service.register_provider(ResearchProvider(svc))
        return True
    try:
        import webcheck_pro.research.models  # noqa: F401
    except Exception:  # noqa: BLE001 - research not installed
        return False
    analysis_service.register_provider(ResearchDBProvider())
    return True

"""ResearchService – organisation-centric business research over approved sources.

Used by the GUI, REST API, CLI and job handlers::

    svc = ResearchService(platform)                     # or platform.research after register()
    outcome = svc.search_organisations("Acme", country="GB")          # SearchOutcome (per-source results)
    bundle = svc.fetch_organisation("companies_house", "01234567")    # OrgBundle
    org_id = svc.save_bundle(bundle)                                  # merge into the local store
    svc.get_organisation(org_id)                                      # facts with provenance + conflicts

People data policy (docs/PLATFORM_PLAN.md rule 5) is enforced here *and* in the connectors:

* there is deliberately **no** method that searches individuals by name/location across sources;
* role records / author names are only returned or stored when the source's ``*_people`` companion
  connector is approved (``platform.connectors.approve("<source>_people")``);
* role records are never merged across sources – only organisations are resolved (by identifiers);
* individual records are subject to retention and erasure handlers (``research.privacy``).
"""

from __future__ import annotations

import concurrent.futures as cf
import time
from typing import Any, Callable, Iterable

from sqlalchemy import delete, func, or_, select

from ..platform.connectors import ConnectorNotReady
from ..platform.db import utcnow
from ..platform.privacy import Provenance, VerificationStatus
from ..platform.security import PermissionDenied, Principal
from ._util import clean, norm_name
from .connectors import ResearchConnector, ResearchError, ResearchInputError
from .connectors.web import DirectorySource
from .models import (ResearchDirectory, ResearchOrganisation, ResearchOrgFact, ResearchOrgIdentifier,
                     ResearchPublication, ResearchRelationship, ResearchRole, ResearchSavedSearch,
                     ResearchSourceRecord, ResearchWorkspace, ResearchWorkspaceItem)
from .records import (STRONG_ID_SCHEMES, OrgBundle, OrgRecord, OrgRef, PublicationRecord, RoleRecord, SearchOutcome,
                      SourceRecord, SourceResult, canonical_json, normalize_identifier, normalize_jurisdiction)

#: identifier schemes used to resolve a record to an existing organisation. Tickers are reassigned after
#: delistings and domains are shared by group companies, so those are kept as facts but never merge.
MATCH_SCHEMES = frozenset((*STRONG_ID_SCHEMES, "isin", "ein", "grid"))
NS_ORG = "research_org"
NS_PUB = "research_pub"
NS_ROLE = "research_role"
SINGLE_VALUED = ("name", "jurisdiction", "country", "legal_form", "status", "founded", "dissolved", "org_type")
WORKSPACE_ITEM_TYPES = ("organisation", "role", "publication", "note", "search", "url", "source_record")
Progress = Callable[[float, str], None]


class WorkspaceAccessDenied(PermissionDenied):
    pass


def _value_key(field: str, v: Any) -> str:
    if isinstance(v, dict):
        if field == "address":
            from .records import Address
            try:
                return Address(**{k: v.get(k) for k in Address.__dataclass_fields__ if k in v}).key()[:600]
            except TypeError:
                pass
        return norm_name(canonical_json(v))[:600]
    return norm_name(v)[:600]


class ResearchService:
    def __init__(self, platform: Any):
        self.platform = platform

    # ================================================================ helpers ==
    def _principal(self, principal: Principal | None) -> Principal:
        return principal or self.platform.security.local_principal()

    def connector(self, name: str) -> ResearchConnector:
        conn = self.platform.connectors.get(name)
        if not isinstance(conn, ResearchConnector):
            raise KeyError(f"{name!r} is not a research connector")
        return conn

    def research_connectors(self) -> list[ResearchConnector]:
        return [c for c in self.platform.connectors.all() if isinstance(c, ResearchConnector)]

    def sources(self, capability: str | None = None) -> list[dict[str, Any]]:
        """Describe research connectors (state, credentials needed, reliability, terms)."""
        return [c.describe() for c in self.research_connectors() if capability is None or capability in c.capabilities]

    # ================================================================ search ==
    def search_organisations(self, query: str, *, jurisdiction: str | None = None, sources: Iterable[str] | None = None,
                             country: str | None = None, state: str | None = None, city: str | None = None,
                             limit: int = 20, principal: Principal | None = None,
                             progress: Progress | None = None, timeout: float = 120.0) -> SearchOutcome:
        """Search organisations in all (or the given) sources in parallel. Sources that are not configured /
        approved are reported with their state – never with invented results."""
        p = self._principal(principal)
        p.require("research:run")
        q = clean(query, 300)
        if not q:
            raise ResearchInputError("query is required")
        names = list(sources) if sources else [c.name for c in self.research_connectors()
                                               if "search_organisations" in c.capabilities]
        filters = {k: v for k, v in (("jurisdiction", jurisdiction), ("country", country), ("state", state),
                                     ("city", city)) if v}
        outcome = SearchOutcome(q, filters, {})

        def run(name: str) -> SourceResult:
            t0 = time.monotonic()
            try:
                conn = self.connector(name)
            except KeyError:
                return SourceResult(name, name, "unsupported", "unknown research source")
            res = SourceResult(name, conn.label, "ok", attribution=conn.attribution)
            if "search_organisations" not in conn.capabilities:
                res.state, res.message = "unsupported", "source does not support organisation search"
                return res
            try:
                recs, total = conn.search_organisations(q, jurisdiction=jurisdiction, country=country, state=state,
                                                        city=city, limit=limit)
                res.records, res.total = recs, total
                res.state = "ok" if recs else "empty"
            except ConnectorNotReady as e:
                res.state, res.message = e.status.state.value, e.status.message
            except ResearchError as e:
                res.state, res.message = "error", str(e)
            except Exception as e:  # noqa: BLE001 - one broken source must not break the search
                res.state, res.message = "error", f"{type(e).__name__}: {e}"
            res.elapsed = time.monotonic() - t0
            return res

        done = 0
        with cf.ThreadPoolExecutor(max_workers=max(1, min(8, len(names)))) as ex:
            futs = {ex.submit(run, n): n for n in names}
            try:
                for fut in cf.as_completed(futs, timeout=timeout):
                    r = fut.result()
                    outcome.results[r.source] = r
                    done += 1
                    if progress:
                        progress(done / len(names), f"{r.label}: {r.state} ({len(r.records)})")
            except cf.TimeoutError:
                for f, n in futs.items():
                    if n not in outcome.results:
                        outcome.results[n] = SourceResult(n, n, "error", "timed out")
        outcome.results = {n: outcome.results[n] for n in names if n in outcome.results}
        self.platform.audit.record(p.username, "research.search", "research_query", "",
                                   {"query": q, "filters": filters, "sources": names,
                                    "hits": {k: len(v.records) for k, v in outcome.results.items()}})
        return outcome

    def search_publications(self, query: str = "", *, affiliation: str | None = None, institution: str | None = None,
                            sources: Iterable[str] | None = None, limit: int = 25,
                            principal: Principal | None = None) -> SearchOutcome:
        """Publications by title/topic and/or organisation affiliation (OpenAlex, Crossref)."""
        p = self._principal(principal)
        p.require("research:run")
        names = list(sources) if sources else [c.name for c in self.research_connectors()
                                               if "search_publications" in c.capabilities]
        outcome = SearchOutcome(clean(query, 300), {k: v for k, v in (("affiliation", affiliation),
                                                                      ("institution", institution)) if v}, {})
        for name in names:
            conn = self.connector(name)
            res = SourceResult(name, conn.label, "ok", attribution=conn.attribution)
            t0 = time.monotonic()
            try:
                res.records = conn.search_publications(query, institution=institution, affiliation=affiliation,
                                                       limit=limit)  # type: ignore[attr-defined]
                res.state = "ok" if res.records else "empty"
            except ConnectorNotReady as e:
                res.state, res.message = e.status.state.value, e.status.message
            except ResearchError as e:
                res.state, res.message = "error", str(e)
            res.elapsed = time.monotonic() - t0
            outcome.results[name] = res
        self.platform.audit.record(p.username, "research.search_publications", "research_query", "",
                                   {"query": query, "affiliation": affiliation, "sources": names})
        return outcome

    # ================================================================= fetch ==
    def fetch_organisation(self, source: str, source_id: str, *, principal: Principal | None = None,
                           **options: Any) -> OrgBundle:
        p = self._principal(principal)
        p.require("research:run")
        conn = self.connector(source)
        if "fetch_organisation" not in conn.capabilities:
            raise ResearchInputError(f"{source} does not support fetching organisations")
        bundle = conn.fetch_organisation(source_id, **options)
        self.enforce_people_policy(bundle)
        self.platform.audit.record(p.username, "research.fetch", "research_source", f"{source}:{source_id}",
                                   {"roles": len(bundle.roles), "relationships": len(bundle.relationships)})
        return bundle

    def enforce_people_policy(self, bundle: OrgBundle) -> OrgBundle:
        """Drop role records, personal events and author names whose source companion is not approved."""
        def allowed(source: str) -> bool:
            try:
                return self.connector(source).people_allowed()
            except KeyError:
                return False
        kept = [r for r in bundle.roles if allowed(r.provenance.source)]
        if len(kept) != len(bundle.roles):
            bundle.warnings.append(f"{len(bundle.roles) - len(kept)} role record(s) removed: people connector not approved")
        bundle.roles = kept
        bundle.events = [e for e in bundle.events if not e.personal_data or allowed(e.provenance.source)]
        for pub in bundle.publications:
            if pub.authors and not allowed(pub.provenance.source):
                pub.author_count = max(pub.author_count, len(pub.authors))
                pub.authors = []
        return bundle

    def verify_provider(self, *, npi: str | None = None, first_name: str | None = None, last_name: str | None = None,
                        state: str | None = None, principal: Principal | None = None) -> list[RoleRecord]:
        """NPPES NPI-1 licence verification (exact NPI, or full name + state). Practice data only."""
        p = self._principal(principal)
        p.require("research:run")
        res = self.connector("nppes").verify_provider(npi=npi, first_name=first_name, last_name=last_name,  # type: ignore[attr-defined]
                                                      state=state)
        self.platform.audit.record(p.username, "research.verify_provider", "research_source", "nppes",
                                   {"by": "npi" if npi else "name+state", "results": len(res)})
        return res

    def fetch_github_user(self, login: str, *, principal: Principal | None = None) -> RoleRecord:
        p = self._principal(principal)
        p.require("research:run")
        rec = self.connector("github").fetch_user(login)  # type: ignore[attr-defined]
        self.platform.audit.record(p.username, "research.fetch_person_profile", "research_source", "github", {})
        return rec

    def fetch_orcid(self, orcid: str, *, principal: Principal | None = None) -> OrgBundle:
        p = self._principal(principal)
        p.require("research:run")
        bundle = self.connector("orcid").fetch_record(orcid)  # type: ignore[attr-defined]
        self.platform.audit.record(p.username, "research.fetch_person_profile", "research_source", "orcid", {})
        return bundle

    # ================================================================== store ==
    def _store_source(self, s: Any, sr: SourceRecord | None) -> int | None:
        if sr is None:
            return None
        sha = sr.sha256
        row = s.execute(select(ResearchSourceRecord).where(
            ResearchSourceRecord.connector == sr.connector, ResearchSourceRecord.source_id == sr.source_id[:512],
            ResearchSourceRecord.sha256 == sha)).scalar_one_or_none()
        if row is None:
            row = ResearchSourceRecord(connector=sr.connector, source_id=sr.source_id[:512], entity_type=sr.entity_type,
                                       url=sr.url, retrieved_at=sr.retrieved_at, sha256=sha, reliability=sr.reliability,
                                       personal_data=sr.personal_data,
                                       payload=sr.payload if isinstance(sr.payload, dict) else {"data": sr.payload})
            s.add(row)
            s.flush()
        else:
            row.retrieved_at = sr.retrieved_at
        return row.id

    @staticmethod
    def _id_pairs(identifiers: dict[str, str], jurisdiction: str = "") -> list[tuple[str, str]]:
        out = []
        for scheme, value in identifiers.items():
            v = clean(value, 500)
            if not v:
                continue
            if scheme == "company_number":
                jur = normalize_jurisdiction(jurisdiction)
                if not jur:
                    continue
                v = f"{jur}:{v.upper()}"
            else:
                # one spelling per scheme, so e.g. a ROR id from OpenAlex, Wikidata and ROR itself (or a CIK
                # from SEC and Wikidata) resolves to the same organisation; invalid values are not used
                v = normalize_identifier(scheme, v)
                if not v:
                    continue
            out.append((scheme, v))
        return out

    def _resolve(self, s: Any, name: str, identifiers: dict[str, str], *, jurisdiction: str = "", source: str = "",
                 source_id: str = "", stub: bool, actor: str = "") -> ResearchOrganisation:
        pairs = self._id_pairs(identifiers, jurisdiction)
        if source and source_id:
            pairs.append((f"src:{source}", source_id[:500]))
        if not pairs and source:
            pairs.append((f"ref:{source}", norm_name(name)[:500] or "?"))
        org = None
        for scheme, value in pairs:
            if scheme not in MATCH_SCHEMES and not scheme.startswith(("src:", "ref:")):
                continue        # weak identifiers (ticker, domain, …) are stored but never used to merge
            row = s.execute(select(ResearchOrgIdentifier).where(ResearchOrgIdentifier.scheme == scheme,
                                                                ResearchOrgIdentifier.value == value)).scalar_one_or_none()
            if row is not None:
                org = s.get(ResearchOrganisation, row.org_id)
                break
        hops = 0
        while org is not None and org.merged_into_id and hops < 20:
            org = s.get(ResearchOrganisation, org.merged_into_id)
            hops += 1
        if org is None:
            org = ResearchOrganisation(canonical_name=clean(name, 500) or "(unnamed)", norm_name=norm_name(name)[:500],
                                       stub=stub, identifiers={}, created_by=actor)
            s.add(org)
            s.flush()
        elif not stub and org.stub:
            org.stub = False
        ids = dict(org.identifiers or {})
        for scheme, value in pairs:
            exists = s.execute(select(ResearchOrgIdentifier).where(ResearchOrgIdentifier.scheme == scheme,
                                                                   ResearchOrgIdentifier.value == value)).scalar_one_or_none()
            if exists is None:
                s.add(ResearchOrgIdentifier(org_id=org.id, scheme=scheme, value=value, source=source))
                s.flush()
            if not scheme.startswith(("src:", "ref:")):
                vals = list(ids.get(scheme, []))
                if value not in vals:
                    vals.append(value)
                ids[scheme] = vals
        org.identifiers = ids
        return org

    def _add_fact(self, s: Any, org_id: int, field: str, value: Any, prov: Provenance, verification: str,
                  sr_id: int | None, *, personal: bool = False) -> None:
        if value in (None, "", [], {}):
            return
        key = _value_key(field, value)
        row = s.execute(select(ResearchOrgFact).where(ResearchOrgFact.org_id == org_id, ResearchOrgFact.field == field,
                                                      ResearchOrgFact.value_key == key,
                                                      ResearchOrgFact.source == prov.source)).scalars().first()
        if row is not None:
            row.retrieved_at, row.source_record_id, row.value = prov.retrieved_at, sr_id or row.source_record_id, {"v": value}
            if row.verification != VerificationStatus.RETRACTED.value:
                row.verification = verification
            return
        f = ResearchOrgFact(org_id=org_id, field=field, value={"v": value}, value_key=key, source_record_id=sr_id,
                            verification=verification, personal_data=personal)
        f.set_provenance(prov)
        s.add(f)

    def _store_org_record(self, s: Any, rec: OrgRecord, actor: str, *, stub: bool = False) -> ResearchOrganisation:
        org = self._resolve(s, rec.name, rec.identifiers, jurisdiction=rec.jurisdiction, source=rec.source,
                            source_id=rec.source_id, stub=stub, actor=actor)
        sr_id = self._store_source(s, rec.source_record)
        p, v = rec.provenance, rec.verification
        add = lambda f, val: self._add_fact(s, org.id, f, val, p, v, sr_id)  # noqa: E731
        add("name", rec.name)
        for a in rec.aliases:
            add("alias", a)
        for scheme, val in rec.identifiers.items():
            add("identifier", {"scheme": scheme, "value": val})
        for f in ("jurisdiction", "country", "legal_form", "status", "founded", "dissolved", "description", "org_type"):
            add(f, getattr(rec, f))
        for ic in rec.industry_codes:
            add("industry", ic.__dict__)
        for a in rec.addresses:
            add("address", a.__dict__)
            if a.lat is not None and a.lon is not None:
                add("coordinates", {"lat": a.lat, "lon": a.lon, "address_type": a.type, "address": a.one_line()})
        for w in rec.websites:
            add("website", w)
        for ph in rec.phones:
            add("phone", ph)
        for e in rec.emails:
            add("email", e)
        if rec.extra:
            add("extra", {"source": rec.source, **rec.extra})
        s.flush()
        return org

    def _refresh_org(self, s: Any, org: ResearchOrganisation) -> None:
        facts = list(s.execute(select(ResearchOrgFact).where(ResearchOrgFact.org_id == org.id)).scalars())
        def best(field: str) -> Any:
            cands = [f for f in facts if f.field == field and f.verification != VerificationStatus.RETRACTED.value]
            if not cands:
                return None
            cands.sort(key=lambda f: (f.verification == "verified", f.reliability, f.retrieved_at), reverse=True)
            return cands[0]
        n = best("name")
        if n is not None:
            org.canonical_name = clean(n.value.get("v"), 500)
            org.norm_name = norm_name(org.canonical_name)[:500]
            org.verification = n.verification
        for f in ("country", "jurisdiction", "status", "org_type"):
            b = best(f)
            if b is not None:
                setattr(org, f, clean(b.value.get("v"), 64))
        self._index_org(s, org, facts)

    def _index_org(self, s: Any, org: ResearchOrganisation, facts: list[ResearchOrgFact]) -> None:
        live = [f for f in facts if f.verification != VerificationStatus.RETRACTED.value and not f.personal_data]
        vals = lambda field: [f.value.get("v") for f in live if f.field == field]  # noqa: E731
        addrs = [a for a in vals("address") if isinstance(a, dict)]
        body = " ".join([*map(str, vals("alias")), *map(str, vals("description")),
                         *(" ".join(str(a.get(k) or "") for k in ("city", "region", "country")) for a in addrs),
                         *(str(i.get("description") or "") for i in vals("industry") if isinstance(i, dict))])
        fields = {"type": "organisation", "country": org.country, "jurisdiction": org.jurisdiction, "status": org.status,
                  "source": sorted({f.source for f in live}), "verification": org.verification,
                  "identifier": [f"{k}:{v}" for k, vs in (org.identifiers or {}).items() for v in vs],
                  "city": sorted({a.get("city") for a in addrs if a.get("city")}),
                  "state": sorted({a.get("region") for a in addrs if a.get("region")}),
                  "industry": sorted({str(i.get("code") or i.get("description")) for i in vals("industry")
                                      if isinstance(i, dict)})}
        if org.merged_into_id:
            self.platform.search.delete(NS_ORG, str(org.id), session=s)
        else:
            self.platform.search.index(NS_ORG, str(org.id), title=org.canonical_name, body=body, fields=fields, session=s)

    def save_bundle(self, bundle: OrgBundle, *, workspace_id: int | None = None,
                    principal: Principal | None = None) -> int | None:
        """Persist a bundle: source records, organisation facts (merged by identifiers), relationships,
        roles (only if the people connector is approved), publications and events. Returns the org id."""
        p = self._principal(principal)
        p.require("research:run")
        self.enforce_people_policy(bundle)
        if workspace_id is not None:
            self._require_ws(workspace_id, p, "write")
        actor = p.username
        with self.platform.db.session_scope() as s:
            touched: dict[int, ResearchOrganisation] = {}
            main = self._store_org_record(s, bundle.organisation, actor) if bundle.organisation else None
            if main is not None:
                touched[main.id] = main
            for rel_org in bundle.related_orgs:
                o = self._store_org_record(s, rel_org, actor, stub=False)
                touched[o.id] = o

            def ref_org(ref: OrgRef) -> ResearchOrganisation:
                o = self._resolve(s, ref.name, ref.identifiers, jurisdiction=ref.jurisdiction, source=ref.source,
                                  source_id=ref.source_id, stub=True, actor=actor)
                if o.stub and not s.execute(select(func.count()).select_from(ResearchOrgFact).where(
                        ResearchOrgFact.org_id == o.id, ResearchOrgFact.field == "name")).scalar_one():
                    self._add_fact(s, o.id, "name", ref.name, Provenance(ref.source or "derived", method="derived",
                                                                         reliability=0.4), "unconfirmed", None)
                touched[o.id] = o
                return o

            for rel in bundle.relationships:
                parent, child = ref_org(rel.parent), ref_org(rel.child)
                if parent.id == child.id:
                    continue
                sr_id = self._store_source(s, rel.source_record)
                exists = s.execute(select(ResearchRelationship).where(
                    ResearchRelationship.parent_id == parent.id, ResearchRelationship.child_id == child.id,
                    ResearchRelationship.kind == rel.kind, ResearchRelationship.source == rel.provenance.source,
                    ResearchRelationship.start == rel.start)).scalars().first()
                row = exists or ResearchRelationship(parent_id=parent.id, child_id=child.id, kind=rel.kind, start=rel.start)
                row.percentage, row.percentage_min, row.percentage_max = rel.percentage, rel.percentage_min, rel.percentage_max
                row.description, row.end, row.source_record_id = rel.description[:2000], rel.end, sr_id
                row.set_provenance(rel.provenance)
                row.verification = rel.verification
                if exists is None:
                    s.add(row)
            for role in bundle.roles:
                org = ref_org(role.organisation) if role.organisation and (role.organisation.identifiers or
                                                                           role.organisation.source_id) else main
                self._store_role(s, role, org)
            for pub in bundle.publications:
                self._store_publication(s, pub, [ref_org(o).id for o in pub.organisations[:20]]
                                        + ([main.id] if main is not None else []))
            for ev in bundle.events:
                o = main
                if o is None:
                    continue
                self._add_fact(s, o.id, "event", {"date": ev.date, "title": ev.title, "category": ev.category,
                                                  "description": ev.description, "url": ev.url},
                               ev.provenance, bundle.organisation.verification if bundle.organisation else "unconfirmed",
                               None, personal=ev.personal_data)
            s.flush()
            for o in touched.values():
                self._refresh_org(s, o)
            org_id = main.id if main is not None else None
            if workspace_id is not None and org_id is not None:
                s.add(ResearchWorkspaceItem(workspace_id=workspace_id, item_type="organisation", item_ref=str(org_id),
                                            added_by=actor))
            self.platform.audit.record(actor, "research.save", "research_organisation", str(org_id or ""),
                                       {"source": bundle.organisation.source if bundle.organisation else "",
                                        "roles": len(bundle.roles), "relationships": len(bundle.relationships),
                                        "publications": len(bundle.publications), "workspace": workspace_id}, session=s)
        return org_id

    def _store_role(self, s: Any, role: RoleRecord, org: ResearchOrganisation | None) -> int:
        sr_id = self._store_source(s, role.source_record)
        q = select(ResearchRole).where(ResearchRole.source == role.provenance.source,
                                       ResearchRole.norm_person_name == norm_name(role.person_name)[:300],
                                       ResearchRole.role_title == role.role_title[:300],
                                       ResearchRole.appointed_on == role.appointed_on)
        q = q.where(ResearchRole.org_id == org.id) if org is not None else q.where(ResearchRole.org_id.is_(None))
        row = s.execute(q).scalars().first()
        if row is None:
            row = ResearchRole(org_id=org.id if org else None, person_name=role.person_name,
                               norm_person_name=norm_name(role.person_name)[:300], role_title=role.role_title[:300],
                               role_kind=role.role_kind, appointed_on=role.appointed_on)
            s.add(row)
        row.organisation_name = (role.organisation.name if role.organisation else "")[:500]
        row.person_ref, row.resigned_on, row.details = role.person_ref[:300], role.resigned_on, role.details
        row.source_record_id, row.personal_data = sr_id, True
        row.set_provenance(role.provenance)
        row.verification = role.verification
        s.flush()
        self.platform.search.index(NS_ROLE, str(row.id), title=f"{row.person_name} – {row.role_title}",
                                   body=row.organisation_name, fields={"type": "role", "personal_data": True,
                                                                       "org_id": str(row.org_id or ""),
                                                                       "source": row.source}, session=s)
        return row.id

    def _store_publication(self, s: Any, pub: PublicationRecord, org_ids: list[int]) -> int:
        sr_id = self._store_source(s, pub.source_record)
        row = None
        if pub.doi:
            row = s.execute(select(ResearchPublication).where(ResearchPublication.doi == pub.doi.lower(),
                                                              ResearchPublication.source == pub.provenance.source)).scalars().first()
        if row is None:
            row = ResearchPublication(title=pub.title, doi=pub.doi.lower())
            s.add(row)
        row.year, row.date, row.venue, row.pub_type, row.url = pub.year, pub.date, pub.venue[:500], pub.pub_type, pub.url
        row.authors = [a.__dict__ for a in pub.authors]
        row.author_count = max(pub.author_count, len(pub.authors))
        row.org_ids = sorted(set([*(row.org_ids or []), *org_ids]))
        row.cited_by, row.source_record_id = pub.cited_by, sr_id
        row.set_provenance(pub.provenance)
        row.verification = pub.verification
        s.flush()
        self.platform.search.index(NS_PUB, str(row.id), title=row.title, body=row.venue,
                                   fields={"type": "publication", "doi": row.doi, "year": str(row.year or ""),
                                           "source": row.source, "org_id": [str(i) for i in row.org_ids]}, session=s)
        return row.id

    def save_publications(self, pubs: Iterable[PublicationRecord], *, org_id: int | None = None,
                          principal: Principal | None = None) -> list[int]:
        p = self._principal(principal)
        p.require("research:run")
        bundle = self.enforce_people_policy(OrgBundle(None, publications=list(pubs)))
        with self.platform.db.session_scope() as s:
            ids = [self._store_publication(s, pub, [org_id] if org_id else []) for pub in bundle.publications]
            self.platform.audit.record(p.username, "research.save_publications", "research_publication", "",
                                       {"count": len(ids)}, session=s)
        return ids

    # ================================================================== read ==
    def _live_org(self, s: Any, org_id: int) -> ResearchOrganisation:
        org = s.get(ResearchOrganisation, int(org_id))
        hops = 0
        while org is not None and org.merged_into_id and hops < 20:
            org = s.get(ResearchOrganisation, org.merged_into_id)
            hops += 1
        if org is None:
            raise KeyError(f"organisation {org_id} not found")
        return org

    def get_organisation(self, org_id: int, *, principal: Principal | None = None,
                         include_people: bool = True) -> dict[str, Any]:
        """Organisation with all facts grouped by field (each value with provenance), detected conflicts
        for single-valued fields, relationships and (if permitted) roles."""
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            org = self._live_org(s, org_id)
            facts = list(s.execute(select(ResearchOrgFact).where(ResearchOrgFact.org_id == org.id)
                                   .order_by(ResearchOrgFact.id)).scalars())
            grouped: dict[str, list[dict]] = {}
            for f in facts:
                grouped.setdefault(f.field, []).append({
                    "id": f.id, "value": f.value.get("v"), "source": f.source, "source_url": f.source_url,
                    "retrieved_at": f.retrieved_at.isoformat(), "reliability": f.reliability,
                    "verification": f.verification, "method": f.method, "source_record_id": f.source_record_id,
                    "personal_data": f.personal_data})
            conflicts = []
            for field in SINGLE_VALUED:
                live = [x for x in grouped.get(field, []) if x["verification"] != "retracted"]
                keys = {_value_key(field, x["value"]) for x in live}
                if len(keys) > 1:
                    conflicts.append({"field": field, "values": live})
            if not (include_people and p.has("research:read")):
                grouped["event"] = [e for e in grouped.get("event", []) if not e["personal_data"]]
            rels = self._relationships(s, org.id)
            out = {"id": org.id, "name": org.canonical_name, "country": org.country, "jurisdiction": org.jurisdiction,
                   "status": org.status, "org_type": org.org_type, "verification": org.verification, "stub": org.stub,
                   "identifiers": org.identifiers, "created_at": org.created_at.isoformat(),
                   "updated_at": org.updated_at.isoformat(), "facts": grouped, "conflicts": conflicts,
                   "relationships": rels,
                   "merged_ids": [r for (r,) in s.execute(select(ResearchOrganisation.id).where(
                       ResearchOrganisation.merged_into_id == org.id))]}
            out["roles"] = self._roles(s, org.id) if include_people else []
            out["attributions"] = self.attributions({f.source for f in facts} | {r.get("source", "") for r in rels})
        return out

    def attributions(self, sources: Iterable[str]) -> list[dict[str, str]]:
        """Attribution + licence notice for each source (required by e.g. OGL, ODbL and CC BY-NC data)."""
        out = []
        for name in sorted({x for x in sources if x}):
            try:
                c = self.connector(name)
            except KeyError:
                continue
            out.append({"source": name, "label": c.label, "attribution": c.attribution, "license": c.license,
                        "homepage": c.homepage})
        return out

    def _relationships(self, s: Any, org_id: int) -> list[dict]:
        rows = s.execute(select(ResearchRelationship).where(or_(ResearchRelationship.parent_id == org_id,
                                                                ResearchRelationship.child_id == org_id))).scalars()
        out = []
        for r in rows:
            other = r.child_id if r.parent_id == org_id else r.parent_id
            o = s.get(ResearchOrganisation, other)
            out.append({"id": r.id, "parent_id": r.parent_id, "child_id": r.child_id, "kind": r.kind,
                        "direction": "outgoing" if r.parent_id == org_id else "incoming",
                        "other_id": other, "other_name": o.canonical_name if o else "", "percentage": r.percentage,
                        "percentage_min": r.percentage_min, "percentage_max": r.percentage_max,
                        "description": r.description, "start": r.start, "end": r.end, "source": r.source,
                        "source_url": r.source_url, "reliability": r.reliability, "verification": r.verification,
                        "retrieved_at": r.retrieved_at.isoformat()})
        return out

    def _roles(self, s: Any, org_id: int) -> list[dict]:
        return [role_to_dict(r) for r in s.execute(select(ResearchRole).where(ResearchRole.org_id == org_id)
                                                   .order_by(ResearchRole.resigned_on, ResearchRole.person_name)).scalars()]

    def roles_for_organisation(self, org_id: int, *, principal: Principal | None = None) -> list[dict]:
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            return self._roles(s, self._live_org(s, org_id).id)

    def publications_for_organisation(self, org_id: int, *, principal: Principal | None = None) -> list[dict]:
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            oid = self._live_org(s, org_id).id
            rows = s.execute(select(ResearchPublication).order_by(ResearchPublication.date.desc())).scalars()
            return [pub_to_dict(r) for r in rows if oid in (r.org_ids or [])]

    def list_organisations(self, *, limit: int = 100, offset: int = 0, include_stubs: bool = False,
                           workspace_id: int | None = None, principal: Principal | None = None) -> list[dict]:
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(ResearchOrganisation).where(ResearchOrganisation.merged_into_id.is_(None))
            if not include_stubs:
                q = q.where(ResearchOrganisation.stub.is_(False))
            if workspace_id is not None:
                self._require_ws(workspace_id, p, "read", session=s)
                ids = [int(r) for (r,) in s.execute(select(ResearchWorkspaceItem.item_ref).where(
                    ResearchWorkspaceItem.workspace_id == workspace_id,
                    ResearchWorkspaceItem.item_type == "organisation")) if str(r).isdigit()]
                q = q.where(ResearchOrganisation.id.in_(ids or [-1]))
            rows = s.execute(q.order_by(ResearchOrganisation.canonical_name).limit(limit).offset(offset)).scalars()
            return [{"id": o.id, "name": o.canonical_name, "country": o.country, "jurisdiction": o.jurisdiction,
                     "status": o.status, "verification": o.verification, "identifiers": o.identifiers,
                     "updated_at": o.updated_at.isoformat()} for o in rows]

    def search_records(self, query: str, *, types: Iterable[str] = ("organisation", "publication"),
                       filters: dict | None = None, limit: int = 50, offset: int = 0,
                       principal: Principal | None = None) -> dict[str, Any]:
        """Full-text search of locally stored organisations and publications (boolean query language).
        Role records are not searchable here – they are reached through their organisation."""
        p = self._principal(principal)
        p.require("research:read")
        ns = [{"organisation": NS_ORG, "publication": NS_PUB}[t] for t in types if t in ("organisation", "publication")]
        res = self.platform.search.search(query, namespaces=ns or [NS_ORG], filters=filters, limit=limit, offset=offset)
        return {"total": res.total, "items": [{"type": "organisation" if h.namespace == NS_ORG else "publication",
                                               "id": int(h.doc_id), "title": h.title, "snippet_html": h.snippet_html,
                                               "score": h.score, "fields": h.fields} for h in res.items]}

    # ================================================================= merge ==
    def merge_organisations(self, keep_id: int, merge_id: int, *, principal: Principal | None = None,
                            reason: str = "") -> int:
        """Merge organisation *merge_id* into *keep_id* (human-verified entity resolution). Facts,
        identifiers, relationships, roles and publications move; conflicting facts stay side by side."""
        p = self._principal(principal)
        p.require("research:run")
        if int(keep_id) == int(merge_id):
            raise ResearchInputError("cannot merge an organisation into itself")
        with self.platform.db.session_scope() as s:
            keep, gone = self._live_org(s, keep_id), self._live_org(s, merge_id)
            if keep.id == gone.id:
                return keep.id
            for model in (ResearchOrgFact, ResearchOrgIdentifier, ResearchRole):
                for row in s.execute(select(model).where(model.org_id == gone.id)).scalars():
                    row.org_id = keep.id
            for r in s.execute(select(ResearchRelationship).where(or_(ResearchRelationship.parent_id == gone.id,
                                                                     ResearchRelationship.child_id == gone.id))).scalars():
                if r.parent_id == gone.id:
                    r.parent_id = keep.id
                if r.child_id == gone.id:
                    r.child_id = keep.id
                if r.parent_id == r.child_id:
                    s.delete(r)
            for pub in s.execute(select(ResearchPublication)).scalars():
                if gone.id in (pub.org_ids or []):
                    pub.org_ids = sorted({keep.id if i == gone.id else i for i in pub.org_ids})
            ids = dict(keep.identifiers or {})
            for k, vs in (gone.identifiers or {}).items():
                ids[k] = sorted(set(ids.get(k, [])) | set(vs))
            keep.identifiers, keep.stub = ids, keep.stub and gone.stub
            gone.merged_into_id = keep.id
            s.flush()
            self._refresh_org(s, keep)
            self.platform.search.delete(NS_ORG, str(gone.id), session=s)
            self.platform.audit.record(p.username, "research.merge", "research_organisation", str(keep.id),
                                       {"merged": gone.id, "reason": reason}, session=s)
            return keep.id

    def correct_fact(self, fact_id: int, value: Any, *, principal: Principal | None = None, note: str = "") -> int:
        """Retract a fact and add a manually verified replacement (data correction)."""
        p = self._principal(principal)
        p.require("research:run")
        with self.platform.db.session_scope() as s:
            f = s.get(ResearchOrgFact, int(fact_id))
            if f is None:
                raise KeyError(fact_id)
            f.verification = VerificationStatus.RETRACTED.value
            self._add_fact(s, f.org_id, f.field, value, Provenance("manual", method="manual", reliability=1.0,
                                                                     note=note or f"correction of fact {fact_id}"),
                           VerificationStatus.VERIFIED.value, None)
            s.flush()
            self._refresh_org(s, s.get(ResearchOrganisation, f.org_id))
            self.platform.audit.record(p.username, "research.correct", "research_fact", str(fact_id),
                                       {"field": f.field, "note": note}, session=s)
            return f.org_id

    def set_fact_verification(self, fact_id: int, status: str, *, principal: Principal | None = None) -> None:
        p = self._principal(principal)
        p.require("research:run")
        st = VerificationStatus(status).value
        with self.platform.db.session_scope() as s:
            f = s.get(ResearchOrgFact, int(fact_id))
            if f is None:
                raise KeyError(fact_id)
            f.verification = st
            self.platform.audit.record(p.username, "research.verify_fact", "research_fact", str(fact_id),
                                       {"status": st}, session=s)

    def delete_organisation(self, org_id: int, *, principal: Principal | None = None) -> None:
        p = self._principal(principal)
        p.require("data:delete")
        with self.platform.db.session_scope() as s:
            org = s.get(ResearchOrganisation, int(org_id))
            if org is None:
                raise KeyError(org_id)
            for r in s.execute(select(ResearchRole.id).where(ResearchRole.org_id == org.id)):
                self.platform.search.delete(NS_ROLE, str(r[0]), session=s)
            s.execute(delete(ResearchRole).where(ResearchRole.org_id == org.id))
            s.execute(delete(ResearchRelationship).where(or_(ResearchRelationship.parent_id == org.id,
                                                             ResearchRelationship.child_id == org.id)))
            s.execute(delete(ResearchOrgFact).where(ResearchOrgFact.org_id == org.id))
            s.execute(delete(ResearchOrgIdentifier).where(ResearchOrgIdentifier.org_id == org.id))
            for o in s.execute(select(ResearchOrganisation).where(ResearchOrganisation.merged_into_id == org.id)).scalars():
                o.merged_into_id = None
            s.delete(org)
            self.platform.search.delete(NS_ORG, str(org_id), session=s)
            s.execute(delete(ResearchWorkspaceItem).where(ResearchWorkspaceItem.item_type == "organisation",
                                                          ResearchWorkspaceItem.item_ref == str(org_id)))
            self.platform.audit.record(p.username, "research.delete", "research_organisation", str(org_id), {}, session=s)

    # ========================================================= visualisation ==
    def relationship_graph(self, org_id: int, *, depth: int = 2, include_people: bool = False,
                           principal: Principal | None = None) -> dict[str, Any]:
        """Data for ``viz.build_graph_html(**data)``: ``{"nodes", "edges", "groups"}``."""
        p = self._principal(principal)
        p.require("research:read")
        nodes: dict[str, dict] = {}
        edges: list[dict] = []
        with self.platform.db.session_scope(readonly=True) as s:
            start = self._live_org(s, org_id)
            frontier, seen = [start.id], {start.id}
            for level in range(max(0, depth) + 1):
                nxt = []
                for oid in frontier:
                    o = s.get(ResearchOrganisation, oid)
                    nodes[f"org:{oid}"] = {"id": f"org:{oid}", "label": o.canonical_name,
                                           "group": "focus" if oid == start.id else ("stub" if o.stub else "organisation"),
                                           "details": {"country": o.country, "status": o.status,
                                                       "verification": o.verification,
                                                       "identifiers": {k: ", ".join(v) for k, v in (o.identifiers or {}).items()}}}
                    if level == depth:
                        continue
                    for r in self._relationships(s, oid):
                        if r["other_id"] not in seen:
                            seen.add(r["other_id"])
                            nxt.append(r["other_id"])
                frontier = nxt
            for r in s.execute(select(ResearchRelationship).where(ResearchRelationship.parent_id.in_(seen),
                                                                  ResearchRelationship.child_id.in_(seen))).scalars():
                pct = (f"{r.percentage:g}%" if r.percentage is not None else
                       f"{r.percentage_min:g}-{r.percentage_max:g}%" if r.percentage_min is not None else "")
                edges.append({"source": f"org:{r.parent_id}", "target": f"org:{r.child_id}",
                              "label": " ".join(x for x in (r.kind.replace("_", " "), pct) if x), "arrows": True,
                              "dashed": bool(r.end), "weight": r.percentage or r.percentage_max or 1,
                              "details": {"source": r.source, "start": r.start, "end": r.end,
                                          "verification": r.verification, "description": r.description[:300]}})
            if include_people:
                for r in s.execute(select(ResearchRole).where(ResearchRole.org_id.in_(seen))).scalars():
                    nid = f"role:{r.id}"        # one node per role record – people are never merged
                    nodes[nid] = {"id": nid, "label": r.person_name, "group": "person",
                                  "details": {"role": r.role_title, "source": r.source, "appointed": r.appointed_on,
                                              "resigned": r.resigned_on}}
                    edges.append({"source": nid, "target": f"org:{r.org_id}", "label": r.role_title, "dashed": bool(r.resigned_on)})
        groups = {"focus": {"label": "Selected", "color": "#d97706"}, "organisation": {"label": "Organisation",
                                                                                     "color": "#2563eb"},
                  "stub": {"label": "Referenced organisation", "color": "#94a3b8"},
                  "person": {"label": "Person (published role)", "color": "#16a34a", "shape": "dot"}}
        return {"nodes": list(nodes.values()), "edges": edges, "groups": groups}

    def ownership_tree(self, org_id: int, *, max_depth: int = 6, principal: Principal | None = None) -> dict[str, Any]:
        """Data for ``viz.build_ownership_tree_html(root)``: the top-most known parent with its subsidiaries."""
        p = self._principal(principal)
        p.require("research:read")
        own_kinds = ("direct_parent", "owner", "subsidiary", "parent_organization")
        with self.platform.db.session_scope(readonly=True) as s:
            top = self._live_org(s, org_id).id
            seen = {top}
            for _ in range(max_depth):
                up = s.execute(select(ResearchRelationship.parent_id).where(
                    ResearchRelationship.child_id == top, ResearchRelationship.kind.in_(own_kinds),
                    ResearchRelationship.end == "")).first()
                if up is None or up[0] in seen:
                    break
                top = up[0]
                seen.add(top)

            visited: set[int] = set()

            def node(oid: int, depth: int, rel: ResearchRelationship | None) -> dict:
                o = s.get(ResearchOrganisation, oid)
                n: dict[str, Any] = {"name": o.canonical_name, "jurisdiction": o.jurisdiction or o.country}
                if rel is not None:
                    n["source"] = rel.source
                    if rel.percentage is not None:
                        n["percentage"] = rel.percentage
                    elif rel.percentage_max is not None:
                        n["percentage"] = rel.percentage_max
                        n["percentage_band"] = f"{rel.percentage_min:g}-{rel.percentage_max:g}%"
                if oid == int(org_id):
                    n["selected"] = True
                visited.add(oid)
                if depth < max_depth:
                    kids = []
                    best: dict[int, ResearchRelationship] = {}
                    for r in s.execute(select(ResearchRelationship).where(
                            ResearchRelationship.parent_id == oid, ResearchRelationship.kind.in_(own_kinds),
                            ResearchRelationship.end == "")).scalars():
                        if r.child_id not in visited and (r.child_id not in best or r.reliability > best[r.child_id].reliability):
                            best[r.child_id] = r
                    for cid, r in list(best.items())[:200]:
                        if cid not in visited:
                            kids.append(node(cid, depth + 1, r))
                    if kids:
                        n["children"] = kids
                return n
            return node(top, 0, None)

    def locations(self, org_ids: Iterable[int] | None = None, *, workspace_id: int | None = None,
                  principal: Principal | None = None) -> list[dict[str, Any]]:
        """Points for ``viz.build_map_html(points)`` – organisation coordinates published by sources or
        geocoded from organisation addresses (never individuals)."""
        p = self._principal(principal)
        p.require("research:read")
        ids = list(org_ids or [])
        if workspace_id is not None:
            ids += [o["id"] for o in self.list_organisations(workspace_id=workspace_id, principal=p, limit=10000)]
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(ResearchOrgFact).where(ResearchOrgFact.field == "coordinates",
                                              ResearchOrgFact.verification != "retracted")
            if ids:
                q = q.where(ResearchOrgFact.org_id.in_(ids))
            pts, seen = [], set()
            for f in s.execute(q).scalars():
                v = f.value.get("v") or {}
                key = (f.org_id, round(float(v.get("lat", 0)), 5), round(float(v.get("lon", 0)), 5))
                if key in seen:
                    continue
                seen.add(key)
                o = s.get(ResearchOrganisation, f.org_id)
                pts.append({"lat": v.get("lat"), "lon": v.get("lon"), "label": o.canonical_name if o else "",
                            "category": v.get("address_type") or "location", "address": v.get("address", ""),
                            "details": {"source": f.source, "org_id": f.org_id, "reliability": f.reliability}})
            return pts

    def timeline(self, org_id: int, *, include_people: bool = True, principal: Principal | None = None) -> list[dict]:
        """Events for ``viz.build_timeline_html(events)`` (founded, filings, officer changes, relationships)."""
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            oid = self._live_org(s, org_id).id
            out = []
            for f in s.execute(select(ResearchOrgFact).where(ResearchOrgFact.org_id == oid,
                                                             ResearchOrgFact.field == "event")).scalars():
                if f.personal_data and not include_people:
                    continue
                v = f.value.get("v") or {}
                out.append({"time": v.get("date"), "title": v.get("title"), "category": v.get("category", "other"),
                            "description": v.get("description", ""), "source": f.source,
                            **({"url": v["url"]} if v.get("url") else {})})
            for r in self._relationships(s, oid):
                if r["start"]:
                    out.append({"time": r["start"], "title": f"{r['kind'].replace('_', ' ')}: {r['other_name']}",
                                "category": "relationship", "source": r["source"],
                                **({"end": r["end"]} if r["end"] else {})})
            out.sort(key=lambda e: str(e.get("time") or ""))
            return out

    def relationship_graph_html(self, org_id: int, **kw: Any) -> str:
        from ..viz import build_graph_html
        data = self.relationship_graph(org_id, **{k: v for k, v in kw.items() if k in ("depth", "include_people", "principal")})
        return build_graph_html(data["nodes"], data["edges"], groups=data["groups"], title="Organisation relationships")

    def ownership_tree_html(self, org_id: int, **kw: Any) -> str:
        from ..viz import build_ownership_tree_html
        return build_ownership_tree_html(self.ownership_tree(org_id, **kw))

    def map_html(self, org_ids: Iterable[int] | None = None, **kw: Any) -> str:
        from ..viz import build_map_html
        return build_map_html(self.locations(org_ids, **kw), title="Organisation locations")

    def timeline_html(self, org_id: int, **kw: Any) -> str:
        from ..viz import build_timeline_html
        return build_timeline_html(self.timeline(org_id, **kw), title="Organisation timeline")

    def geocode_organisation(self, org_id: int, *, principal: Principal | None = None, max_addresses: int = 5) -> int:
        """Geocode the organisation's addresses with Nominatim (1 req/s, cached). Returns points added."""
        p = self._principal(principal)
        p.require("research:run")
        nom = self.connector("nominatim")
        with self.platform.db.session_scope(readonly=True) as s:
            oid = self._live_org(s, org_id).id
            addrs = [f.value.get("v") for f in s.execute(select(ResearchOrgFact).where(
                ResearchOrgFact.org_id == oid, ResearchOrgFact.field == "address",
                ResearchOrgFact.verification != "retracted")).scalars()]
            have = {(f.value.get("v") or {}).get("address") for f in s.execute(select(ResearchOrgFact).where(
                ResearchOrgFact.org_id == oid, ResearchOrgFact.field == "coordinates")).scalars()}
        from .records import Address
        added = 0
        for a in addrs[:max_addresses]:
            ad = Address(**{k: a.get(k) for k in Address.__dataclass_fields__ if k in a})
            line = ad.one_line()
            if not line or line in have or ad.lat is not None:
                continue
            hit = nom.geocode(line, country=ad.country if len(ad.country) == 2 else "")  # type: ignore[attr-defined]
            if not hit:
                continue
            with self.platform.db.session_scope() as s:
                self._add_fact(s, oid, "coordinates", {"lat": hit[0], "lon": hit[1], "address_type": ad.type,
                                                       "address": line},
                               nom.provenance("https://nominatim.openstreetmap.org/search", note=hit[2][:200]),
                               "unconfirmed", None)
            added += 1
        if added:
            self.platform.audit.record(p.username, "research.geocode", "research_organisation", str(oid), {"points": added})
        return added

    # ============================================================ workspaces ==
    def _access(self, ws: ResearchWorkspace, p: Principal) -> str | None:
        if ws.owner == p.username or "admin" in p.roles or p.has("*"):
            return "admin"
        level = None
        for e in ws.acl or []:
            who = str(e.get("principal", ""))
            if who == f"user:{p.username}" or (who.startswith("role:") and who[5:] in p.roles):
                if e.get("access") == "write":
                    return "write"
                level = "read"
        return level

    def _require_ws(self, ws_id: int, p: Principal, need: str, *, session: Any = None) -> ResearchWorkspace:
        def check(s: Any) -> ResearchWorkspace:
            ws = s.get(ResearchWorkspace, int(ws_id))
            if ws is None:
                raise KeyError(f"workspace {ws_id} not found")
            have = self._access(ws, p)
            order = {"read": 1, "write": 2, "admin": 3}
            if have is None or order[have] < order[need]:
                raise WorkspaceAccessDenied(f"{p.username} has no {need} access to workspace {ws_id}")
            return ws
        p.require("research:read" if need == "read" else "research:run")
        if session is not None:
            return check(session)
        with self.platform.db.session_scope(readonly=True) as s:
            return check(s)

    def create_workspace(self, name: str, *, description: str = "", purpose: str = "",
                         principal: Principal | None = None) -> int:
        p = self._principal(principal)
        p.require("research:run")
        name = clean(name, 200)
        if not name:
            raise ResearchInputError("workspace name is required")
        with self.platform.db.session_scope() as s:
            ws = ResearchWorkspace(name=name, description=description, purpose=purpose, owner=p.username, acl=[])
            s.add(ws)
            s.flush()
            self.platform.audit.record(p.username, "research.workspace.create", "research_workspace", str(ws.id),
                                       {"name": name}, session=s)
            return ws.id

    def list_workspaces(self, *, principal: Principal | None = None) -> list[dict]:
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            out = []
            for ws in s.execute(select(ResearchWorkspace).order_by(ResearchWorkspace.name)).scalars():
                acc = self._access(ws, p)
                if acc:
                    n = s.execute(select(func.count()).select_from(ResearchWorkspaceItem).where(
                        ResearchWorkspaceItem.workspace_id == ws.id)).scalar_one()
                    out.append({"id": ws.id, "name": ws.name, "description": ws.description, "owner": ws.owner,
                                "access": acc, "items": n, "updated_at": ws.updated_at.isoformat()})
            return out

    def get_workspace(self, ws_id: int, *, principal: Principal | None = None) -> dict:
        p = self._principal(principal)
        with self.platform.db.session_scope(readonly=True) as s:
            ws = self._require_ws(ws_id, p, "read", session=s)
            items = [{"id": i.id, "type": i.item_type, "ref": i.item_ref, "note": i.note, "added_by": i.added_by,
                      "created_at": i.created_at.isoformat()}
                     for i in s.execute(select(ResearchWorkspaceItem).where(ResearchWorkspaceItem.workspace_id == ws.id)
                                        .order_by(ResearchWorkspaceItem.id)).scalars()]
            searches = [{"id": x.id, "name": x.name, "query": x.query, "params": x.params} for x in s.execute(
                select(ResearchSavedSearch).where(ResearchSavedSearch.workspace_id == ws.id)).scalars()]
            return {"id": ws.id, "name": ws.name, "description": ws.description, "purpose": ws.purpose,
                    "owner": ws.owner, "acl": ws.acl, "access": self._access(ws, p), "items": items,
                    "saved_searches": searches}

    def add_to_workspace(self, ws_id: int, item_type: str, item_ref: str = "", *, note: str = "",
                         principal: Principal | None = None) -> int:
        p = self._principal(principal)
        if item_type not in WORKSPACE_ITEM_TYPES:
            raise ResearchInputError(f"item_type must be one of {', '.join(WORKSPACE_ITEM_TYPES)}")
        if item_type == "note" and not clean(note):
            raise ResearchInputError("note text is required")
        with self.platform.db.session_scope() as s:
            self._require_ws(ws_id, p, "write", session=s)
            if item_type == "organisation" and s.get(ResearchOrganisation, int(item_ref)) is None:
                raise KeyError(f"organisation {item_ref} not found")
            it = ResearchWorkspaceItem(workspace_id=int(ws_id), item_type=item_type, item_ref=str(item_ref)[:600],
                                       note=note[:20000], added_by=p.username)
            s.add(it)
            s.flush()
            self.platform.audit.record(p.username, "research.workspace.add", "research_workspace", str(ws_id),
                                       {"type": item_type, "ref": str(item_ref)[:200]}, session=s)
            return it.id

    def remove_from_workspace(self, ws_id: int, item_id: int, *, principal: Principal | None = None) -> None:
        p = self._principal(principal)
        with self.platform.db.session_scope() as s:
            self._require_ws(ws_id, p, "write", session=s)
            s.execute(delete(ResearchWorkspaceItem).where(ResearchWorkspaceItem.id == int(item_id),
                                                          ResearchWorkspaceItem.workspace_id == int(ws_id)))
            self.platform.audit.record(p.username, "research.workspace.remove", "research_workspace", str(ws_id),
                                       {"item": item_id}, session=s)

    def share_workspace(self, ws_id: int, grantee: str, access: str = "read", *,
                        principal: Principal | None = None) -> None:
        """Grant ``user:<name>`` or ``role:<role>`` read/write access (``access="none"`` revokes)."""
        p = self._principal(principal)
        if not (grantee.startswith("user:") or grantee.startswith("role:")) or access not in ("read", "write", "none"):
            raise ResearchInputError("grantee must be 'user:<name>' or 'role:<role>'; access read|write|none")
        with self.platform.db.session_scope() as s:
            ws = self._require_ws(ws_id, p, "admin", session=s)
            acl = [e for e in (ws.acl or []) if e.get("principal") != grantee]
            if access != "none":
                acl.append({"principal": grantee, "access": access})
            ws.acl = acl
            self.platform.audit.record(p.username, "research.workspace.share", "research_workspace", str(ws_id),
                                       {"grantee": grantee, "access": access}, session=s)

    def delete_workspace(self, ws_id: int, *, principal: Principal | None = None) -> None:
        p = self._principal(principal)
        with self.platform.db.session_scope() as s:
            ws = self._require_ws(ws_id, p, "admin", session=s)
            s.execute(delete(ResearchWorkspaceItem).where(ResearchWorkspaceItem.workspace_id == ws.id))
            s.execute(delete(ResearchSavedSearch).where(ResearchSavedSearch.workspace_id == ws.id))
            s.delete(ws)
            self.platform.audit.record(p.username, "research.workspace.delete", "research_workspace", str(ws_id), {},
                                       session=s)

    # -------------------------------------------------------- saved searches --
    SEARCH_PARAMS = ("jurisdiction", "sources", "country", "state", "city", "limit")

    def save_search(self, name: str, query: str, params: dict | None = None, *, workspace_id: int | None = None,
                    principal: Principal | None = None) -> int:
        p = self._principal(principal)
        p.require("research:run")
        params = {k: v for k, v in (params or {}).items() if k in self.SEARCH_PARAMS}
        with self.platform.db.session_scope() as s:
            if workspace_id is not None:
                self._require_ws(workspace_id, p, "write", session=s)
            row = ResearchSavedSearch(name=clean(name, 200) or clean(query, 200), owner=p.username,
                                      workspace_id=workspace_id, query=clean(query, 300), params=params)
            s.add(row)
            s.flush()
            self.platform.audit.record(p.username, "research.saved_search.create", "research_saved_search",
                                       str(row.id), {"query": row.query}, session=s)
            return row.id

    def list_saved_searches(self, *, workspace_id: int | None = None, principal: Principal | None = None) -> list[dict]:
        p = self._principal(principal)
        p.require("research:read")
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(ResearchSavedSearch)
            if workspace_id is not None:
                self._require_ws(workspace_id, p, "read", session=s)
                q = q.where(ResearchSavedSearch.workspace_id == workspace_id)
            else:
                q = q.where(ResearchSavedSearch.owner == p.username)
            return [{"id": r.id, "name": r.name, "query": r.query, "params": r.params, "workspace_id": r.workspace_id,
                     "last_run_at": r.last_run_at.isoformat() if r.last_run_at else None,
                     "last_result_count": r.last_result_count} for r in s.execute(q.order_by(ResearchSavedSearch.name)).scalars()]

    def _saved(self, s: Any, search_id: int, p: Principal, need: str) -> ResearchSavedSearch:
        row = s.get(ResearchSavedSearch, int(search_id))
        if row is None:
            raise KeyError(f"saved search {search_id} not found")
        if row.workspace_id is not None:
            self._require_ws(row.workspace_id, p, need, session=s)
        elif row.owner != p.username and "admin" not in p.roles:
            raise WorkspaceAccessDenied("not your saved search")
        return row

    def run_saved_search(self, search_id: int, *, principal: Principal | None = None,
                         progress: Progress | None = None) -> SearchOutcome:
        p = self._principal(principal)
        with self.platform.db.session_scope(readonly=True) as s:
            row = self._saved(s, search_id, p, "read")
            query, params = row.query, dict(row.params or {})
        out = self.search_organisations(query, principal=p, progress=progress, **params)
        with self.platform.db.session_scope() as s:
            r = s.get(ResearchSavedSearch, int(search_id))
            r.last_run_at, r.last_result_count = utcnow(), len(out.records)
        return out

    def delete_saved_search(self, search_id: int, *, principal: Principal | None = None) -> None:
        p = self._principal(principal)
        with self.platform.db.session_scope() as s:
            row = self._saved(s, search_id, p, "write")
            s.delete(row)
            self.platform.audit.record(p.username, "research.saved_search.delete", "research_saved_search",
                                       str(search_id), {}, session=s)

    # =========================================================== directories ==
    def register_directory(self, name: str, label: str, base_url: str, allowed_paths: list[str],
                           extraction: dict[str, Any], *, reliability: float = 0.6, terms_note: str = "",
                           acknowledge_terms: bool = False, principal: Principal | None = None) -> int:
        """Admin: register an approved directory source (requires ``settings:manage``)."""
        p = self._principal(principal)
        p.require("settings:manage")
        src = DirectorySource(name, clean(label, 200) or name, base_url, list(allowed_paths), dict(extraction),
                              reliability=float(reliability), terms_acknowledged=acknowledge_terms)
        src.validate()
        src.personal_data = src.entity == "person"
        with self.platform.db.session_scope() as s:
            row = s.execute(select(ResearchDirectory).where(ResearchDirectory.name == name)).scalar_one_or_none()
            row = row or ResearchDirectory(name=name, created_by=p.username)
            row.label, row.base_url, row.allowed_paths, row.extraction = src.label, base_url, src.allowed_paths, src.extraction
            row.reliability, row.personal_data, row.terms_note, row.enabled = src.reliability, src.personal_data, terms_note, True
            if acknowledge_terms:
                row.terms_acknowledged_by, row.terms_acknowledged_at = p.username, utcnow()
            s.add(row)
            s.flush()
            self.platform.audit.record(p.username, "research.directory.register", "research_directory", name,
                                       {"base_url": base_url, "paths": src.allowed_paths,
                                        "terms_acknowledged": acknowledge_terms}, session=s)
            return row.id

    def list_directories(self) -> list[dict]:
        with self.platform.db.session_scope(readonly=True) as s:
            return [{"name": d.name, "label": d.label, "base_url": d.base_url, "allowed_paths": d.allowed_paths,
                     "extraction": d.extraction, "reliability": d.reliability, "personal_data": d.personal_data,
                     "enabled": d.enabled, "terms_note": d.terms_note, "terms_acknowledged_by": d.terms_acknowledged_by,
                     "terms_acknowledged_at": d.terms_acknowledged_at.isoformat() if d.terms_acknowledged_at else None}
                    for d in s.execute(select(ResearchDirectory).order_by(ResearchDirectory.name)).scalars()]

    def remove_directory(self, name: str, *, principal: Principal | None = None) -> None:
        p = self._principal(principal)
        p.require("settings:manage")
        with self.platform.db.session_scope() as s:
            s.execute(delete(ResearchDirectory).where(ResearchDirectory.name == name))
            self.platform.audit.record(p.username, "research.directory.remove", "research_directory", name, {}, session=s)

    def directory_source(self, name: str) -> DirectorySource:
        with self.platform.db.session_scope(readonly=True) as s:
            d = s.execute(select(ResearchDirectory).where(ResearchDirectory.name == name)).scalar_one_or_none()
            if d is None:
                raise KeyError(f"directory {name!r} not registered")
            return DirectorySource(d.name, d.label, d.base_url, list(d.allowed_paths), dict(d.extraction),
                                   reliability=d.reliability, personal_data=d.personal_data,
                                   terms_acknowledged=bool(d.terms_acknowledged_at), enabled=d.enabled,
                                   terms_note=d.terms_note)

    def fetch_directory_page(self, name: str, url: str, *, save: bool = True, workspace_id: int | None = None,
                             principal: Principal | None = None) -> dict[str, Any]:
        p = self._principal(principal)
        p.require("research:run")
        src = self.directory_source(name)
        res = self.connector("approved_directory").fetch_page(src, url)  # type: ignore[attr-defined]
        org_ids: list[int] = []
        if save:
            for org in res.organisations:
                oid = self.save_bundle(OrgBundle(org), workspace_id=workspace_id, principal=p)
                if oid:
                    org_ids.append(oid)
            if res.roles:
                self.save_bundle(OrgBundle(None, roles=res.roles), principal=p)
        self.platform.audit.record(p.username, "research.directory.fetch", "research_directory", name,
                                   {"url": res.url, "organisations": len(res.organisations), "roles": len(res.roles)})
        return {"url": res.url, "organisations": [o.to_dict() for o in res.organisations],
                "roles": [r.to_dict() for r in res.roles], "saved_org_ids": org_ids, "warnings": res.warnings}

    # ================================================================= jobs ==
    def enqueue_search(self, query: str, *, principal: Principal | None = None, **params: Any) -> int:
        p = self._principal(principal)
        p.require("research:run")
        payload = {"query": query, **{k: v for k, v in params.items() if k in self.SEARCH_PARAMS}}
        return self.platform.jobs.enqueue("research.search", payload, created_by=p.username)

    def enqueue_fetch(self, source: str, source_id: str, *, save: bool = True, workspace_id: int | None = None,
                      principal: Principal | None = None) -> int:
        p = self._principal(principal)
        p.require("research:run")
        return self.platform.jobs.enqueue("research.fetch", {"source": source, "id": source_id, "save": save,
                                                             "workspace_id": workspace_id}, created_by=p.username,
                                          dedupe_key=f"research.fetch:{source}:{source_id}")


def role_to_dict(r: ResearchRole) -> dict[str, Any]:
    return {"id": r.id, "org_id": r.org_id, "organisation_name": r.organisation_name, "person_name": r.person_name,
            "person_ref": r.person_ref, "role_title": r.role_title, "role_kind": r.role_kind,
            "appointed_on": r.appointed_on, "resigned_on": r.resigned_on, "details": r.details, "source": r.source,
            "source_url": r.source_url, "retrieved_at": r.retrieved_at.isoformat(), "reliability": r.reliability,
            "verification": r.verification, "personal_data": True}


def pub_to_dict(r: ResearchPublication) -> dict[str, Any]:
    return {"id": r.id, "title": r.title, "doi": r.doi, "year": r.year, "date": r.date, "venue": r.venue,
            "type": r.pub_type, "url": r.url, "authors": r.authors, "author_count": r.author_count,
            "org_ids": r.org_ids, "cited_by": r.cited_by, "source": r.source, "source_url": r.source_url,
            "retrieved_at": r.retrieved_at.isoformat(), "reliability": r.reliability, "verification": r.verification}

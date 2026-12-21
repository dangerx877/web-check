"""Privacy handlers for research data (registered in ``register(platform)``).

Data types:

* ``research_roles`` – people in published roles, publication author names and officer events.
  Erasure / correction / access requests match ``request.subject`` (the person's name as published)
  or ``request.identifiers``: ``person_name``, ``person_ref`` (+ optional ``source``), ``role_id``.
* ``research_source_records`` – raw payloads (retention only; personal raw records are erased with roles).

Erasure removes role rows, their search-index entries, their personal source records, personal event
facts mentioning the name, and the author entries in stored publications.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any

from sqlalchemy import delete, select

from ._util import norm_name
from .models import ResearchOrgFact, ResearchPublication, ResearchRole, ResearchSourceRecord
from .service import NS_ROLE, role_to_dict


def _match_roles(session: Any, req: Any) -> list[ResearchRole]:
    ids = req.identifiers or {}
    q = select(ResearchRole)
    if ids.get("role_id"):
        q = q.where(ResearchRole.id == int(ids["role_id"]))
    elif ids.get("person_ref"):
        q = q.where(ResearchRole.person_ref == str(ids["person_ref"]))
        if ids.get("source"):
            q = q.where(ResearchRole.source == str(ids["source"]))
    else:
        name = norm_name(ids.get("person_name") or req.subject)
        if not name:
            return []
        q = q.where(ResearchRole.norm_person_name == name)
    return list(session.execute(q).scalars())


def _subject_names(req: Any, roles: list[ResearchRole]) -> set[str]:
    names = {r.norm_person_name for r in roles}
    ids = req.identifiers or {}
    if not ids.get("role_id") and not ids.get("person_ref"):
        n = norm_name(ids.get("person_name") or req.subject)
        if n:
            names.add(n)
    return names


def _author_matches(a: dict, names: set[str], refs: set[str]) -> bool:
    return norm_name(a.get("name")) in names or (a.get("orcid") and a.get("orcid") in refs)


def erase_roles(platform: Any):
    def handler(session: Any, req: Any) -> int:
        roles = _match_roles(session, req)
        names = _subject_names(req, roles)
        refs = {r.person_ref for r in roles if r.person_ref}
        if (req.identifiers or {}).get("person_ref"):
            refs.add(str(req.identifiers["person_ref"]))
        n = 0
        sr_ids = {r.source_record_id for r in roles if r.source_record_id}
        for r in roles:
            platform.search.delete(NS_ROLE, str(r.id), session=session)
            session.delete(r)
            n += 1
        session.flush()
        for sid in sr_ids:
            still = session.execute(select(ResearchRole.id).where(ResearchRole.source_record_id == sid)).first()
            if still is None:
                session.execute(delete(ResearchSourceRecord).where(ResearchSourceRecord.id == sid,
                                                                   ResearchSourceRecord.personal_data.is_(True)))
        for f in session.execute(select(ResearchOrgFact).where(ResearchOrgFact.personal_data.is_(True))).scalars():
            title = norm_name((f.value.get("v") or {}).get("title"))
            if any(nm and nm in title for nm in names):
                session.delete(f)
                n += 1
        for pub in session.execute(select(ResearchPublication)).scalars():
            authors = pub.authors or []
            kept = [a for a in authors if not _author_matches(a, names, refs)]
            if len(kept) != len(authors):
                pub.authors = kept
                n += len(authors) - len(kept)
        return n
    return handler


def correct_roles(platform: Any):
    """``request.details`` is JSON-ish text ``field=value`` lines; supported fields: person_name,
    role_title, appointed_on, resigned_on. Corrected rows are marked verified/manual."""
    def handler(session: Any, req: Any) -> int:
        changes: dict[str, str] = {}
        for line in (req.details or "").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip() in ("person_name", "role_title", "appointed_on", "resigned_on"):
                changes[k.strip()] = v.strip()
        changes.update({k: str(v) for k, v in (req.identifiers or {}).get("set", {}).items()
                        if k in ("person_name", "role_title", "appointed_on", "resigned_on")})
        if not changes:
            return 0
        roles = _match_roles(session, req)
        for r in roles:
            for k, v in changes.items():
                setattr(r, k, v[:300])
            r.norm_person_name = norm_name(r.person_name)[:300]
            r.method, r.verification = "manual", "verified"
            r.details = {**(r.details or {}), "corrected_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                         "correction_request": req.id}
            platform.search.index(NS_ROLE, str(r.id), title=f"{r.person_name} – {r.role_title}",
                                  body=r.organisation_name, fields={"type": "role", "personal_data": True,
                                                                    "org_id": str(r.org_id or ""), "source": r.source},
                                  session=session)
        return len(roles)
    return handler


def access_roles(session: Any, req: Any) -> list[dict]:
    roles = _match_roles(session, req)
    names = _subject_names(req, roles)
    refs = {r.person_ref for r in roles if r.person_ref}
    out = [{"type": "role", **role_to_dict(r)} for r in roles]
    for pub in session.execute(select(ResearchPublication)).scalars():
        for a in pub.authors or []:
            if _author_matches(a, names, refs):
                out.append({"type": "authorship", "publication_id": pub.id, "title": pub.title, "doi": pub.doi,
                            "author": a, "source": pub.source, "retrieved_at": pub.retrieved_at.isoformat()})
    for f in session.execute(select(ResearchOrgFact).where(ResearchOrgFact.personal_data.is_(True))).scalars():
        v = f.value.get("v") or {}
        if any(nm and nm in norm_name(v.get("title")) for nm in names):
            out.append({"type": "event", "org_id": f.org_id, "event": v, "source": f.source})
    return out


def purge_roles(platform: Any, cutoff: _dt.datetime) -> int:
    with platform.db.session_scope() as s:
        rows = list(s.execute(select(ResearchRole).where(ResearchRole.retrieved_at < cutoff)).scalars())
        for r in rows:
            platform.search.delete(NS_ROLE, str(r.id), session=s)
            s.delete(r)
        s.execute(delete(ResearchOrgFact).where(ResearchOrgFact.personal_data.is_(True),
                                                ResearchOrgFact.retrieved_at < cutoff))
        s.flush()
        s.execute(delete(ResearchSourceRecord).where(ResearchSourceRecord.personal_data.is_(True),
                                                     ResearchSourceRecord.retrieved_at < cutoff))
        for pub in s.execute(select(ResearchPublication).where(ResearchPublication.retrieved_at < cutoff)).scalars():
            if pub.authors:
                pub.authors = []
        return len(rows)


def purge_source_records(platform: Any, cutoff: _dt.datetime) -> int:
    """Drop old raw payloads (facts keep their values; their source_record_id becomes NULL)."""
    with platform.db.session_scope() as s:
        ids = [i for (i,) in s.execute(select(ResearchSourceRecord.id).where(ResearchSourceRecord.retrieved_at < cutoff))]
        for model in (ResearchOrgFact, ResearchRole, ResearchPublication):
            for row in s.execute(select(model).where(model.source_record_id.in_(ids or [-1]))).scalars():
                row.source_record_id = None
        s.flush()
        n = s.execute(delete(ResearchSourceRecord).where(ResearchSourceRecord.id.in_(ids or [-1]))).rowcount
        return int(n or 0)


def register_privacy(platform: Any) -> None:
    pv = platform.privacy
    pv.register_retention_handler("research_roles", purge_roles, "people in published roles, author names, officer events")
    pv.register_retention_handler("research_source_records", purge_source_records, "raw research source payloads")
    pv.register_erasure_handler("research_roles", erase_roles(platform))
    pv.register_correction_handler("research_roles", correct_roles(platform))
    pv.register_access_handler("research_roles", access_roles)
    days = platform.config.privacy.retention_days
    days.setdefault("research_roles", 730)      # default: personal role data kept 2 years unless configured

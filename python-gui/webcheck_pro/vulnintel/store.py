"""Idempotent upserts of source payloads, deterministic multi-source merge, history and search indexing."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

from sqlalchemy import delete, select, text, update
from sqlalchemy.orm import Session

from webcheck_pro.platform.db import utcnow
from webcheck_pro.platform.search import Document

from . import cvss as C
from .normalize import norm_token
from .parsers import Advisory, to_datetime
from .purl import normalize_package_name
from .models import AffectedIndex, Epss, Vuln, VulnAlias, VulnHistory, VulnSource

#: precedence for scalar text fields (first non-empty wins)
DESC_ORDER = ("nvd", "cvelist", "ghsa", "osv", "kev")
TITLE_ORDER = ("cvelist", "ghsa", "osv", "kev", "nvd")
#: fields compared for history / versioning (EPSS is a daily time series kept in vulnintel_epss)
TRACKED = ("aliases", "title", "description", "status", "withdrawn", "published", "modified", "cwe_ids",
           "references", "cvss", "cvss_score", "severity", "kev", "kev_date_added", "kev_due_date", "kev_ransomware",
           "kev_required_action", "kev_name", "configurations", "affected", "cna_affected", "fixed")
SEARCH_NS = "vuln"


def _hash(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _first(payloads: dict[str, dict], order: Iterable[str], key: str) -> str:
    for s in order:
        v = (payloads.get(s) or {}).get(key)
        if v:
            return v
    for p in payloads.values():
        if p.get(key):
            return p[key]
    return ""


def merge(vuln_id: str, by_source: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    """Merge every source payload of one vulnerability into the record's field values."""
    first = {s: ps[0] for s, ps in by_source.items() if ps}
    allp = [p for ps in by_source.values() for p in ps]
    aliases: list[str] = []
    for p in allp:
        for a in [p.get("id"), *(p.get("aliases") or [])]:
            if a and a != vuln_id and a not in aliases:
                aliases.append(a)
    pubs = sorted(p["published"] for p in allp if p.get("published") and p.get("source") != "kev")
    mods = sorted(p["modified"] for p in allp if p.get("modified"))
    cwes: list[str] = []
    refs: dict[str, dict[str, Any]] = {}
    metrics: dict[tuple, dict[str, Any]] = {}
    confs: dict[str, dict[str, Any]] = {}
    affected: dict[tuple, dict[str, Any]] = {}
    cna: list[dict[str, Any]] = []
    for src in sorted(by_source):
        for p in by_source[src]:
            for c in p.get("cwes") or []:
                if c not in cwes:
                    cwes.append(c)
            for r in p.get("references") or []:
                e = refs.setdefault(r["url"], {"url": r["url"], "tags": [], "name": r.get("name", ""), "sources": []})
                for t in r.get("tags") or []:
                    if t not in e["tags"]:
                        e["tags"].append(t)
                if src not in e["sources"]:
                    e["sources"].append(src)
            for m in p.get("cvss") or []:
                metrics.setdefault((m.get("source"), m.get("version"), m.get("vector")), m)
            for c in p.get("configurations") or []:
                confs.setdefault(_hash(c), c)
            # a withdrawn OSV/GHSA advisory must not keep matching through a record that other sources
            # (NVD, CVE List, another OSV id) keep alive
            for a in ([] if p.get("withdrawn") else p.get("affected") or []):
                affected.setdefault((a.get("source"), a.get("ecosystem"), a.get("name"), _hash(a.get("ranges"))), a)
            for a in p.get("cna_affected") or []:
                if a not in cna:
                    cna.append(a)
    cv = sorted(metrics.values(), key=lambda m: (m.get("version", ""), m.get("source", ""), m.get("vector", "")))
    best = C.best_metric(cv)
    severity = best["severity"] if best else "unknown"
    if not best:   # OSV/GHSA database_specific severity when no CVSS vector exists
        for p in allp:
            st = p.get("status") or ""
            if st.startswith("severity:"):
                severity = {"moderate": "medium"}.get(st[9:], st[9:])
                break
    fixed: list[dict[str, Any]] = []
    from .versions import fixed_versions
    for a in affected.values():
        fv = fixed_versions(a) + ([a["fixed"]] if a.get("fixed") else [])
        for v in dict.fromkeys(fv):
            item = {"ecosystem": a.get("ecosystem"), "package": a.get("name"), "version": v, "source": a.get("source")}
            if item not in fixed:
                fixed.append(item)
    kev = ((first.get("kev") or {}).get("kev") or (first.get("nvd") or {}).get("kev")
           or (first.get("cvelist") or {}).get("kev") or None)   # CISA catalog first, then NVD cisa* / CVE ADP
    status = (first.get("nvd") or {}).get("status") or (first.get("cvelist") or {}).get("status") or ""
    # withdrawn only when every advisory-database record is withdrawn (a GHSA withdrawal must not hide the
    # still-valid PYSEC/OSV record of the same CVE) and no CVE source vouches for it
    adv_db = [p for p in allp if p.get("source") in ("osv", "ghsa")]
    withdrawn = bool(adv_db) and all(p.get("withdrawn") for p in adv_db) and not (
        "nvd" in first or "cvelist" in first)
    return {
        "aliases": sorted(aliases), "title": _first(first, TITLE_ORDER, "title")[:500],
        "description": _first(first, DESC_ORDER, "description"),
        "status": status[:64] or ("REJECTED" if status == "REJECTED" else ""), "withdrawn": bool(withdrawn),
        "published": pubs[0] if pubs else ((first.get("kev") or {}).get("published")),
        "modified": mods[-1] if mods else None, "cwe_ids": cwes, "references": list(refs.values())[:500],
        "cvss": cv, "cvss_score": best.get("score") if best else None,
        "cvss_version": best.get("version", "") if best else "", "cvss_vector": (best or {}).get("vector", "")[:300],
        "severity": severity, "kev": bool(kev),
        "kev_date_added": str((kev or {}).get("dateAdded") or "")[:10],
        "kev_due_date": str((kev or {}).get("dueDate") or "")[:10],
        "kev_ransomware": str((kev or {}).get("knownRansomwareCampaignUse") or "")[:16],
        "kev_required_action": str((kev or {}).get("requiredAction") or ""),
        "kev_name": str((kev or {}).get("vulnerabilityName") or "")[:500],
        "configurations": list(confs.values()), "affected": list(affected.values()), "cna_affected": cna,
        "fixed": fixed,
        "sources": {s: {"id": ps[0].get("id"), "modified": ps[0].get("modified"), "url": ps[0].get("url"),
                        "retrieved_at": ps[0].get("_retrieved_at")} for s, ps in by_source.items() if ps},
    }


def _record_value(v: Vuln, f: str) -> Any:
    val = getattr(v, f)
    if f in ("published", "modified") and val is not None:
        return val.strftime("%Y-%m-%dT%H:%M:%SZ")
    return val


def _short(v: Any) -> Any:
    s = json.dumps(v, default=str)
    return v if len(s) <= 2000 else {"summary": f"{type(v).__name__} ({len(s)} bytes)",
                                     "count": len(v) if isinstance(v, (list, dict)) else None}


class VulnStore:
    def __init__(self, platform: Any):
        self.platform = platform

    # ------------------------------------------------------------ upsert --
    def upsert(self, session: Session, advisories: list[Advisory], *, reindex: bool = True) -> dict[str, int]:
        stats = {"created": 0, "updated": 0, "unchanged": 0, "skipped": 0}
        if not advisories:
            return stats
        now = utcnow()
        src_ids = {(a.source, a.id) for a in advisories}
        existing = {}
        for source in {s for s, _ in src_ids}:
            ids = [i for s, i in src_ids if s == source]
            for chunk in range(0, len(ids), 500):
                for row in session.execute(select(VulnSource.source_id, VulnSource.content_hash, VulnSource.vuln_pk)
                                           .where(VulnSource.source == source,
                                                  VulnSource.source_id.in_(ids[chunk:chunk + 500]))):
                    existing[(source, row[0])] = (row[1], row[2])
        touched: dict[int, str] = {}
        created: set[int] = set()
        for adv in advisories:
            payload = adv.to_payload()
            h = _hash(payload)
            ex = existing.get((adv.source, adv.id))
            if ex and ex[0] == h:
                stats["unchanged"] += 1
                continue
            payload["_retrieved_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            pk, is_new = self._resolve(session, adv)
            if is_new:
                created.add(pk)
            row = session.execute(select(VulnSource).where(VulnSource.source == adv.source,
                                                           VulnSource.source_id == adv.id)).scalar_one_or_none()
            if row is None:
                session.add(VulnSource(vuln_pk=pk, source=adv.source, source_id=adv.id, payload=payload,
                                       source_modified=to_datetime(adv.modified), retrieved_at=now, content_hash=h))
            else:
                if row.vuln_pk != pk:
                    touched.setdefault(row.vuln_pk, adv.source)
                row.vuln_pk, row.payload, row.content_hash = pk, payload, h
                row.source_modified, row.retrieved_at = to_datetime(adv.modified), now
            touched[pk] = adv.source
            session.flush()
        changed: list[Vuln] = []
        for pk, source in touched.items():
            v = session.get(Vuln, pk)
            if v is None:
                continue
            res = self._remerge(session, v, source, pk in created)
            if res == "created":
                stats["created"] += 1
            elif res == "updated":
                stats["updated"] += 1
            else:
                stats["unchanged"] += 1
            if res != "unchanged":
                changed.append(v)
        if reindex and changed:
            self.index(session, changed)
        return stats

    def _resolve(self, session: Session, adv: Advisory) -> tuple[int, bool]:
        canonical = adv.canonical_id
        keys = list(dict.fromkeys([canonical, adv.id, *adv.aliases]))
        rows = session.execute(select(VulnAlias.alias, VulnAlias.vuln_pk).where(VulnAlias.alias.in_(keys))).all()
        pks = list(dict.fromkeys(r[1] for r in rows))
        is_new = False
        if not pks:
            v = Vuln(vuln_id=canonical, record_version=0)
            session.add(v)
            session.flush()
            pk = v.id
            is_new = True
        else:
            by_alias = {r[0]: r[1] for r in rows}
            pk = by_alias.get(canonical, pks[0])
            for other in pks:
                if other != pk:
                    self._absorb(session, pk, other)
        for k in keys:
            if not k:
                continue
            al = session.get(VulnAlias, k)
            if al is None:
                session.add(VulnAlias(alias=k, vuln_pk=pk))
            elif al.vuln_pk != pk:
                al.vuln_pk = pk
        session.flush()
        return pk, is_new

    def _absorb(self, session: Session, keep: int, other: int) -> None:
        """Two records turned out to be the same vulnerability (alias link) – move sources over."""
        ov = session.get(Vuln, other)
        session.execute(update(VulnSource).where(VulnSource.vuln_pk == other).values(vuln_pk=keep))
        session.execute(update(VulnAlias).where(VulnAlias.vuln_pk == other).values(vuln_pk=keep))
        from .models import Match
        # matches on the absorbed record move too (unless they would duplicate)
        keep_pairs = {r[0] for r in session.execute(select(Match.component_id).where(Match.vuln_pk == keep))}
        for m in session.execute(select(Match).where(Match.vuln_pk == other)).scalars():
            if m.component_id in keep_pairs:
                session.delete(m)
            else:
                m.vuln_pk = keep
        if ov is not None:
            session.add(VulnHistory(vuln_id=ov.vuln_id, record_version=ov.record_version + 1, source="merge",
                                    change_type="merged", changes={"merged_into": keep}))
            self.platform.search.delete(SEARCH_NS, ov.vuln_id, session=session)
            session.flush()
            session.delete(ov)
        session.flush()

    def _remerge(self, session: Session, v: Vuln, source: str, is_new: bool) -> str:
        by_source: dict[str, list[dict]] = {}
        for s in session.execute(select(VulnSource).where(VulnSource.vuln_pk == v.id)
                                 .order_by(VulnSource.source, VulnSource.source_id)).scalars():
            by_source.setdefault(s.source, []).append(s.payload)
        if not by_source:
            return "unchanged"
        # canonical id may improve (e.g. a CVE alias arrived for an OSV-only record)
        cves = sorted({a for ps in by_source.values() for p in ps for a in [p.get("id"), *(p.get("aliases") or [])]
                       if a and str(a).startswith("CVE-")})
        if cves and not v.vuln_id.startswith("CVE-"):
            self.platform.search.delete(SEARCH_NS, v.vuln_id, session=session)
            v.vuln_id = cves[0]
        fields = merge(v.vuln_id, by_source)
        changes = {}
        for f in TRACKED:
            new = fields[f]
            old = _record_value(v, f)
            if old != new and not (old in (None, "", [], False) and new in (None, "", [], False)):
                changes[f] = {"old": _short(old), "new": _short(new)}
        h = _hash({f: fields[f] for f in TRACKED})
        for f, val in fields.items():
            if f in ("published", "modified"):
                val = to_datetime(val)
            setattr(v, f, val)
        e = session.get(Epss, v.vuln_id)
        if e is not None:
            v.epss, v.epss_percentile, v.epss_date = e.epss, e.percentile, e.score_date
        if is_new or v.record_version == 0:
            v.record_version = 1
            v.content_hash = h
            session.add(VulnHistory(vuln_id=v.vuln_id, record_version=1, source=source, change_type="created",
                                    changes={"sources": sorted(by_source)}))
            self._reindex_affected(session, v)
            return "created"
        if h == v.content_hash or not changes:
            v.content_hash = h
            return "unchanged"
        v.record_version += 1
        v.content_hash = h
        session.add(VulnHistory(vuln_id=v.vuln_id, record_version=v.record_version, source=source,
                                change_type="updated", changes=changes))
        self._reindex_affected(session, v)
        return "updated"

    def _reindex_affected(self, session: Session, v: Vuln) -> None:
        from .cpe import Cpe, CpeError
        session.execute(delete(AffectedIndex).where(AffectedIndex.vuln_pk == v.id))
        rows: list[AffectedIndex] = []
        for c in v.configurations or []:
            try:
                cp = Cpe.parse(c["criteria"])
            except (CpeError, KeyError):
                continue
            vendor, product = cp.key
            rows.append(AffectedIndex(vuln_pk=v.id, kind="cpe", key1=vendor[:200], key2=product[:500], data=c))
        for a in v.affected or []:
            eco = (a.get("ecosystem") or "").split(":", 1)[0].lower()
            rows.append(AffectedIndex(vuln_pk=v.id, kind="pkg", key1=eco[:200],
                                      key2=normalize_package_name(eco, a.get("name", ""))[:500], data=a))
        for a in v.cna_affected or []:
            vend, prod = norm_token(a.get("vendor") or ""), norm_token(a.get("product") or a.get("packageName") or "")
            if prod and prod not in ("n_a", "n/a"):
                rows.append(AffectedIndex(vuln_pk=v.id, kind="name", key1=vend[:200], key2=prod[:500], data=a))
        session.add_all(rows)

    # ------------------------------------------------------------ search --
    def document(self, v: Vuln) -> Document:
        vendors = sorted({c.get("criteria", "").split(":")[3] for c in v.configurations or []
                          if c.get("criteria", "").count(":") >= 4})
        products = sorted({c.get("criteria", "").split(":")[4] for c in v.configurations or []
                           if c.get("criteria", "").count(":") >= 5})
        packages = sorted({a.get("name", "") for a in v.affected or []})
        ecos = sorted({(a.get("ecosystem") or "").split(":")[0] for a in v.affected or []})
        names = sorted({str(a.get(k) or "") for a in v.cna_affected or [] for k in ("vendor", "product")} - {""})
        body = "\n".join([v.description or "", " ".join(v.aliases or []), " ".join(packages), " ".join(names),
                          v.kev_name or ""])
        fields = {"severity": v.severity, "kev": "true" if v.kev else "false", "cwe": list(v.cwe_ids or []),
                  "vendor": vendors, "product": products, "ecosystem": ecos, "package": packages[:200],
                  "source": sorted((v.sources or {}).keys()), "alias": list(v.aliases or [])[:50],
                  "year": v.published.strftime("%Y") if v.published else ""}
        return Document(SEARCH_NS, v.vuln_id, f"{v.vuln_id} {v.title or ''}".strip(), body, fields, "en")

    def index(self, session: Session, vulns: list[Vuln]) -> int:
        return self.platform.search.index_many([self.document(v) for v in vulns], session=session)

    # -------------------------------------------------------------- EPSS --
    def upsert_epss(self, session: Session, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        now = utcnow()
        params = [{"cve": r["cve"], "epss": r["epss"], "percentile": r["percentile"],
                   "score_date": (r.get("date") or "")[:10], "model_version": str(r.get("model_version") or "")[:32],
                   "updated_at": now if not self.platform.db.is_sqlite
                   else now.replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")} for r in rows]
        session.execute(text(
            "INSERT INTO vulnintel_epss (cve, epss, percentile, score_date, model_version, updated_at) "
            "VALUES (:cve, :epss, :percentile, :score_date, :model_version, :updated_at) "
            "ON CONFLICT (cve) DO UPDATE SET epss=excluded.epss, percentile=excluded.percentile, "
            "score_date=excluded.score_date, model_version=excluded.model_version, updated_at=excluded.updated_at"),
            params)
        return len(params)

    def apply_epss(self, session: Session) -> int:
        """Copy current EPSS values onto vulnerability records (one set-based UPDATE)."""
        return session.execute(text(
            "UPDATE vulnintel_vulns SET "
            "epss = (SELECT e.epss FROM vulnintel_epss e WHERE e.cve = vulnintel_vulns.vuln_id), "
            "epss_percentile = (SELECT e.percentile FROM vulnintel_epss e WHERE e.cve = vulnintel_vulns.vuln_id), "
            "epss_date = (SELECT e.score_date FROM vulnintel_epss e WHERE e.cve = vulnintel_vulns.vuln_id) "
            "WHERE vuln_id IN (SELECT cve FROM vulnintel_epss)")).rowcount

"""``VulnIntelService`` – the API used by GUI, REST API and CLI."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import String, cast, delete, func, or_, select
from sqlalchemy.orm import Session

from webcheck_pro.platform.db import utcnow

from . import engine as E
from .cpe import Cpe, CpeError
from .models import (AffectedIndex, Asset, Component, Cwe, Match, NotificationLog, NotificationRule, Snapshot,
                     SyncState, Vuln, VulnHistory)
from .normalize import lookup_alias
from .purl import PackageURL, PurlError, purl_for
from .sbom import export_cyclonedx, parse_sbom
from .sources import SOURCES, StateStore, Syncer
from .store import SEARCH_NS
from .vex import VexError, parse_vex
from .vex import product_matches as vex_product_matches

CRITICALITIES = ("low", "medium", "high", "critical")
ENVIRONMENTS = ("production", "staging", "development", "test", "other")
EXPOSURES = ("internet", "partner", "dmz", "internal", "isolated")
SEV_ORDER = ("critical", "high", "medium", "low", "none", "unknown")


class VulnIntelError(ValueError):
    pass


def _iso(d: _dt.datetime | None) -> str | None:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def _parse_date(s: Any) -> _dt.datetime | None:
    if s in (None, ""):
        return None
    if isinstance(s, _dt.datetime):
        return s if s.tzinfo else s.replace(tzinfo=_dt.timezone.utc)
    if isinstance(s, _dt.date):
        return _dt.datetime(s.year, s.month, s.day, tzinfo=_dt.timezone.utc)
    return _dt.datetime.fromisoformat(str(s)[:10]).replace(tzinfo=_dt.timezone.utc)


def vuln_summary(v: Vuln) -> dict[str, Any]:
    return {"vuln_id": v.vuln_id, "title": v.title, "severity": v.severity, "cvss_score": v.cvss_score,
            "cvss_version": v.cvss_version, "cvss_vector": v.cvss_vector, "epss": v.epss,
            "epss_percentile": v.epss_percentile, "kev": v.kev, "kev_date_added": v.kev_date_added,
            "published": _iso(v.published), "modified": _iso(v.modified), "aliases": list(v.aliases or []),
            "cwe_ids": list(v.cwe_ids or []), "sources": sorted((v.sources or {}).keys()),
            "withdrawn": v.withdrawn, "status": v.status}


def asset_dict(a: Asset) -> dict[str, Any]:
    return {"id": a.id, "name": a.name, "owner": a.owner, "criticality": a.criticality,
            "environment": a.environment, "exposure": a.exposure, "tags": list(a.tags or []),
            "authorization_note": a.authorization_note, "description": a.description,
            "created_by": a.created_by, "created_at": _iso(a.created_at), "updated_at": _iso(a.updated_at)}


def component_dict(c: Component) -> dict[str, Any]:
    return {"id": c.id, "asset_id": c.asset_id, "vendor": c.vendor, "product": c.product, "version": c.version,
            "cpe": c.cpe, "purl": c.purl, "ecosystem": c.ecosystem, "package_name": c.package_name,
            "detection": c.detection, "source_ref": c.source_ref, "bom_ref": c.bom_ref,
            "licenses": list(c.licenses or []), "hashes": dict(c.hashes or {}), "meta": dict(c.meta or {}),
            "last_seen": _iso(c.last_seen), "type": (c.meta or {}).get("type", "")}


def match_dict(m: Match, v: Vuln | None = None, c: Component | None = None, a: Asset | None = None) -> dict[str, Any]:
    d = {"id": m.id, "component_id": m.component_id, "asset_id": m.asset_id, "vuln_id": m.vuln_id,
         "status": m.status, "active": m.active, "method": m.method, "reason": m.reason, "confidence": m.confidence,
         "priority_score": m.priority_score, "priority_label": m.priority_label,
         "risk_explanation": list(m.risk_explanation or []), "fixed_versions": list(m.fixed_versions or []),
         "notes": m.notes, "assignee": m.assignee, "due_date": m.due_date, "first_detected": _iso(m.first_detected),
         "last_evaluated": _iso(m.last_evaluated), "resolved_at": _iso(m.resolved_at)}
    if v is not None:
        d.update(severity=v.severity, cvss_score=v.cvss_score, epss=v.epss, kev=v.kev, title=v.title)
    if c is not None:
        d.update(component=f"{c.product} {c.version}".strip(), purl=c.purl, cpe=c.cpe)
    if a is not None:
        d.update(asset=a.name, criticality=a.criticality)
    return d


class VulnIntelService:
    def __init__(self, platform: Any):
        self.platform = platform
        self.state = StateStore(platform)

    # ------------------------------------------------------------ helpers --
    def _require(self, principal: Any, perm: str) -> None:
        if principal is not None:
            principal.require(perm)

    def _actor(self, principal: Any, actor: str | None) -> str:
        return actor or (getattr(principal, "username", None) or "system")

    def _audit(self, actor: str, action: str, ttype: str, tid: Any, details: dict | None = None,
               session: Session | None = None) -> None:
        self.platform.audit.record(actor, action, ttype, str(tid), details or {}, session=session)

    # =============================================================== sync ===
    def sync(self, source: str = "all", payload: dict[str, Any] | None = None, *, background: bool = False,
             principal: Any = None, actor: str | None = None, match_after: bool = True,
             progress: Any = None) -> dict[str, Any]:
        """Synchronise one source (``kev, epss, nvd, cvelist, osv, ghsa, cwe``) or ``all`` enabled ones.
        ``background=True`` enqueues jobs and returns ``{"jobs": {source: job_id}}``. Foreground returns
        ``{source: stats | {"error": msg}}`` plus ``"matching"`` and ``"notifications"`` when assets exist."""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        sources = list(SOURCES) if source == "all" else [source]
        for s in sources:
            if s not in SOURCES:
                raise VulnIntelError(f"unknown source {s!r}; choose from {', '.join(SOURCES)} or 'all'")
        if source == "all":
            sources = [s for s in sources if self.platform.connectors.get(s).status().ready]
        if background:
            return {"jobs": {s: self.platform.jobs.enqueue(f"vulnintel.sync_{s}", payload or {}, created_by=act,
                                                           dedupe_key=f"vulnintel-sync-{s}") for s in sources}}
        out: dict[str, Any] = {}
        syncer = Syncer(self.platform, progress=progress)
        for s in sources:
            try:
                out[s] = syncer.run(s, payload)
            except Exception as e:  # noqa: BLE001 - one failing source must not stop the others
                if source != "all":
                    raise
                out[s] = {"error": f"{type(e).__name__}: {e}"}
        self._audit(act, "vuln.sync", "vuln_source", source, {"sources": sources})
        if match_after and self._has_components():
            out["matching"] = self.run_matching(actor=act)
        return out

    def sync_status(self) -> list[dict[str, Any]]:
        rows = {r["source"]: r for r in self.state.all()}
        out = []
        for s in SOURCES:
            c = self.platform.connectors.get(s)
            st = c.status()
            r = rows.get(s, {})
            out.append({"source": s, "label": c.label, "state": st.state.value, "message": st.message,
                        "docs_url": c.docs_url, "last_success": _iso(r.get("last_success")),
                        "last_attempt": _iso(r.get("last_attempt")), "last_error": r.get("last_error", ""),
                        "last_stats": r.get("last_stats", {}), "cursor": r.get("cursor", {})})
        for k, r in rows.items():
            if k.startswith("osv:"):
                out.append({"source": k, "label": f"OSV {k[4:]}", "state": "", "message": "", "docs_url": "",
                            "last_success": _iso(r.get("last_success")), "last_attempt": _iso(r.get("last_attempt")),
                            "last_error": r.get("last_error", ""), "last_stats": r.get("last_stats", {}),
                            "cursor": r.get("cursor", {})})
        return out

    def _has_components(self) -> bool:
        with self.platform.db.session_scope(readonly=True) as s:
            return s.execute(select(Component.id).limit(1)).first() is not None

    # ============================================================= search ===
    def search(self, query: str = "", *, severity: str | Iterable[str] | None = None, kev: bool | None = None,
               epss_min: float | None = None, cvss_min: float | None = None, cwe: str | None = None,
               published_from: Any = None, published_to: Any = None, vendor: str | None = None,
               product: str | None = None, ecosystem: str | None = None, sort: str = "",
               limit: int = 50, offset: int = 0, principal: Any = None) -> dict[str, Any]:
        """Offline vulnerability search -> ``{"total", "items": [vuln_summary + snippet_html], "query"}``.
        ``query`` uses the platform query language (boolean, phrases, prefix*, fuzzy~, field:value)."""
        self._require(principal, "vuln:read")
        limit = max(1, min(int(limit), 500))
        sevs = [severity] if isinstance(severity, str) else list(severity or [])
        conds = []
        if sevs:
            conds.append(Vuln.severity.in_([s.lower() for s in sevs]))
        if kev is not None:
            conds.append(Vuln.kev.is_(bool(kev)))
        if epss_min is not None:
            conds.append(Vuln.epss >= float(epss_min))
        if cvss_min is not None:
            conds.append(Vuln.cvss_score >= float(cvss_min))
        if cwe:
            cw = cwe.upper() if cwe.upper().startswith("CWE-") else f"CWE-{cwe}"
            conds.append(cast(Vuln.cwe_ids, String).like(f'%"{cw}"%'))
        if published_from:
            conds.append(Vuln.published >= _parse_date(published_from))
        if published_to:
            conds.append(Vuln.published < _parse_date(published_to) + _dt.timedelta(days=1))
        if vendor or product:
            sub = select(AffectedIndex.vuln_pk).where(AffectedIndex.kind.in_(["cpe", "name"]))
            if vendor:
                sub = sub.where(AffectedIndex.key1 == vendor.lower().replace(" ", "_"))
            if product:
                sub = sub.where(AffectedIndex.key2 == product.lower().replace(" ", "_"))
            conds.append(Vuln.id.in_(sub))
        if ecosystem:
            conds.append(Vuln.id.in_(select(AffectedIndex.vuln_pk).where(
                AffectedIndex.kind == "pkg", AffectedIndex.key1 == ecosystem.split(":")[0].lower())))
        snippets: dict[str, str] = {}
        with self.platform.db.session_scope(readonly=True) as s:
            if query.strip():
                ids: list[str] = []
                off = 0
                while len(ids) < 5000:
                    res = self.platform.search.search(query, namespaces=[SEARCH_NS], limit=1000, offset=off)
                    for h in res.items:
                        ids.append(h.doc_id)
                        snippets[h.doc_id] = h.snippet_html
                    off += len(res.items)
                    if not res.items or off >= res.total:
                        break
                rank = {d: i for i, d in enumerate(ids)}
                rows: list[Vuln] = []
                for i in range(0, len(ids), 500):
                    rows.extend(s.execute(select(Vuln).where(Vuln.vuln_id.in_(ids[i:i + 500]), *conds)).scalars())
                rows.sort(key=self._sort_key(sort) or (lambda v: rank.get(v.vuln_id, 1e9)))
                total = len(rows)
                page = rows[offset:offset + limit]
            else:
                total = s.execute(select(func.count()).select_from(Vuln).where(*conds)).scalar_one()
                order = {"cvss": [Vuln.cvss_score.desc().nulls_last()], "epss": [Vuln.epss.desc().nulls_last()],
                         "modified": [Vuln.modified.desc().nulls_last()]}.get(sort, [Vuln.published.desc().nulls_last()])
                page = list(s.execute(select(Vuln).where(*conds).order_by(*order, Vuln.vuln_id)
                                      .limit(limit).offset(offset)).scalars())
            items = []
            for v in page:
                d = vuln_summary(v)
                d["snippet_html"] = snippets.get(v.vuln_id, "")
                items.append(d)
        return {"total": total, "items": items, "query": query}

    @staticmethod
    def _sort_key(sort: str):
        if sort == "cvss":
            return lambda v: -(v.cvss_score or -1)
        if sort == "epss":
            return lambda v: -(v.epss or -1)
        if sort == "published":
            return lambda v: -(v.published.timestamp() if v.published else 0)
        return None

    def get_vuln(self, vuln_id: str, *, principal: Any = None) -> dict[str, Any] | None:
        """Full record: summary + description, references, cvss metrics, configurations, affected packages,
        fixed versions, KEV details, CWE names, remediation, history count, matches on own assets."""
        self._require(principal, "vuln:read")
        from .models import VulnAlias
        with self.platform.db.session_scope(readonly=True) as s:
            al = s.get(VulnAlias, vuln_id.strip())
            v = s.get(Vuln, al.vuln_pk) if al else s.execute(select(Vuln).where(Vuln.vuln_id == vuln_id)).scalar_one_or_none()
            if v is None:
                return None
            d = vuln_summary(v)
            cwes = {c.cwe_id: c.name for c in s.execute(select(Cwe).where(Cwe.cwe_id.in_(v.cwe_ids or []))).scalars()}
            d.update(description=v.description, references=v.references, cvss=v.cvss, configurations=v.configurations,
                     affected=v.affected, cna_affected=v.cna_affected, fixed=v.fixed, source_details=v.sources,
                     record_version=v.record_version, epss_date=v.epss_date,
                     kev_details={"date_added": v.kev_date_added, "due_date": v.kev_due_date,
                                  "known_ransomware_campaign_use": v.kev_ransomware,
                                  "required_action": v.kev_required_action, "name": v.kev_name} if v.kev else None,
                     cwes=[{"cwe_id": c, "name": cwes.get(c, "")} for c in v.cwe_ids or []],
                     remediation=E.remediation(v))
            d["history_count"] = s.execute(select(func.count()).select_from(VulnHistory)
                                           .where(VulnHistory.vuln_id == v.vuln_id)).scalar_one()
            d["matches"] = [match_dict(m, None, c, a) for m, c, a in s.execute(
                select(Match, Component, Asset).join(Component, Match.component_id == Component.id)
                .join(Asset, Match.asset_id == Asset.id).where(Match.vuln_pk == v.id))]
        return d

    def history(self, vuln_id: str, *, principal: Any = None) -> list[dict[str, Any]]:
        self._require(principal, "vuln:read")
        with self.platform.db.session_scope(readonly=True) as s:
            return [{"version": h.record_version, "changed_at": _iso(h.changed_at), "source": h.source,
                     "change_type": h.change_type, "changes": h.changes}
                    for h in s.execute(select(VulnHistory).where(VulnHistory.vuln_id == vuln_id)
                                       .order_by(VulnHistory.record_version, VulnHistory.id)).scalars()]

    def get_cwe(self, cwe_id: str) -> dict[str, Any] | None:
        with self.platform.db.session_scope(readonly=True) as s:
            c = s.get(Cwe, cwe_id.upper() if cwe_id.upper().startswith("CWE-") else f"CWE-{cwe_id}")
            if c is None:
                return None
            return {k: getattr(c, k) for k in ("cwe_id", "name", "kind", "abstraction", "status", "description",
                                               "extended_description", "likelihood", "mitigations", "consequences",
                                               "parents", "children")}

    # ========================================================= inventory ===
    def add_asset(self, name: str, *, authorization_note: str, owner: str = "", criticality: str = "medium",
                  environment: str = "production", exposure: str = "internal", tags: list[str] | None = None,
                  description: str = "", principal: Any = None, actor: str | None = None) -> dict[str, Any]:
        """Register an owned / authorised asset. ``authorization_note`` (why you may assess it) is required."""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        name = (name or "").strip()
        if not name:
            raise VulnIntelError("asset name is required")
        if not (authorization_note or "").strip():
            raise VulnIntelError("authorization_note is required: only owned or authorised assets may be inventoried")
        self._validate_asset(criticality, environment, exposure)
        with self.platform.db.session_scope() as s:
            if s.execute(select(Asset).where(Asset.name == name)).scalar_one_or_none():
                raise VulnIntelError(f"asset {name!r} already exists")
            a = Asset(name=name[:200], owner=owner[:200], criticality=criticality, environment=environment,
                      exposure=exposure, tags=[str(t)[:64] for t in tags or []][:50],
                      authorization_note=authorization_note.strip()[:5000], description=description[:5000],
                      created_by=act)
            s.add(a)
            s.flush()
            self._audit(act, "vuln.asset.create", "vuln_asset", a.id, {"name": name}, session=s)
            return asset_dict(a)

    @staticmethod
    def _validate_asset(criticality: str | None, environment: str | None, exposure: str | None) -> None:
        if criticality is not None and criticality not in CRITICALITIES:
            raise VulnIntelError(f"criticality must be one of {CRITICALITIES}")
        if environment is not None and environment not in ENVIRONMENTS:
            raise VulnIntelError(f"environment must be one of {ENVIRONMENTS}")
        if exposure is not None and exposure not in EXPOSURES:
            raise VulnIntelError(f"exposure must be one of {EXPOSURES}")

    def update_asset(self, asset_id: int, *, principal: Any = None, actor: str | None = None, **fields: Any) -> dict[str, Any]:
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        allowed = {"name", "owner", "criticality", "environment", "exposure", "tags", "authorization_note", "description"}
        bad = set(fields) - allowed
        if bad:
            raise VulnIntelError(f"unknown asset fields {sorted(bad)}")
        self._validate_asset(fields.get("criticality"), fields.get("environment"), fields.get("exposure"))
        if "authorization_note" in fields and not str(fields["authorization_note"]).strip():
            raise VulnIntelError("authorization_note cannot be empty")
        with self.platform.db.session_scope() as s:
            a = self._asset(s, asset_id)
            for k, v in fields.items():
                setattr(a, k, v)
            self._audit(act, "vuln.asset.update", "vuln_asset", a.id, {"fields": sorted(fields)}, session=s)
            out = asset_dict(a)
        if {"criticality", "exposure"} & set(fields):
            self.run_matching(asset_id, actor=act)
        return out

    def delete_asset(self, asset_id: int, *, principal: Any = None, actor: str | None = None) -> bool:
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        with self.platform.db.session_scope() as s:
            a = self._asset(s, asset_id)
            name = a.name
            s.delete(a)
            self._audit(act, "vuln.asset.delete", "vuln_asset", asset_id, {"name": name}, session=s)
        return True

    def list_assets(self, *, principal: Any = None) -> list[dict[str, Any]]:
        self._require(principal, "vuln:read")
        with self.platform.db.session_scope(readonly=True) as s:
            counts = dict(s.execute(select(Component.asset_id, func.count()).group_by(Component.asset_id)).all())
            opens = dict(s.execute(select(Match.asset_id, func.count()).where(Match.active.is_(True),
                                   Match.status == "open").group_by(Match.asset_id)).all())
            out = []
            for a in s.execute(select(Asset).order_by(Asset.name)).scalars():
                d = asset_dict(a)
                d.update(components=counts.get(a.id, 0), open_matches=opens.get(a.id, 0))
                out.append(d)
            return out

    def get_asset(self, asset_id: int, *, principal: Any = None) -> dict[str, Any]:
        self._require(principal, "vuln:read")
        with self.platform.db.session_scope(readonly=True) as s:
            return asset_dict(self._asset(s, asset_id))

    @staticmethod
    def _asset(s: Session, asset_id: int | str) -> Asset:
        a = s.get(Asset, int(asset_id)) if str(asset_id).isdigit() else \
            s.execute(select(Asset).where(Asset.name == str(asset_id))).scalar_one_or_none()
        if a is None:
            raise VulnIntelError(f"no such asset {asset_id!r}")
        return a

    def resolve_asset_id(self, ref: int | str) -> int:
        with self.platform.db.session_scope(readonly=True) as s:
            return self._asset(s, ref).id

    @staticmethod
    def _normalize_component(d: dict[str, Any]) -> dict[str, Any]:
        out = {k: (str(d.get(k) or "").strip()) for k in ("vendor", "product", "version", "cpe", "purl", "ecosystem",
                                                          "package_name", "bom_ref")}
        if out["purl"]:
            try:
                p = PackageURL.parse(out["purl"])
            except PurlError as e:
                raise VulnIntelError(f"invalid purl: {e}") from None
            out["purl"] = str(p)
            out["ecosystem"] = out["ecosystem"] or (p.ecosystem or "")
            out["package_name"] = out["package_name"] or p.package_name
            out["product"] = out["product"] or p.name
            out["version"] = out["version"] or (p.version or "")
        if out["cpe"]:
            try:
                c = Cpe.parse(out["cpe"])
            except CpeError as e:
                raise VulnIntelError(f"invalid CPE: {e}") from None
            out["cpe"] = c.to_fs()
            out["vendor"] = out["vendor"] or c.raw("vendor")
            out["product"] = out["product"] or c.raw("product")
            if not out["version"] and c.version not in ("*", "-"):
                out["version"] = c.raw("version")
        if not out["product"]:
            raise VulnIntelError("component needs a product name, purl or CPE")
        if out["purl"]:
            base = str(PackageURL.parse(out["purl"]).without_version())
        elif out["cpe"]:
            k = Cpe.parse(out["cpe"]).key
            base = f"cpe:{k[0]}:{k[1]}"
        else:
            base = f"{out['vendor'].lower()}|{out['product'].lower()}"
        out["base_identity"] = base[:600]
        out["identity"] = f"{base}@{out['version']}"[:600]
        return out

    def add_component(self, asset_id: int | str, *, vendor: str = "", product: str = "", version: str = "",
                      cpe: str = "", purl: str = "", ecosystem: str = "", package_name: str = "",
                      detection: str = "manual", source_ref: str = "", principal: Any = None,
                      actor: str | None = None, match: bool = True, **extra: Any) -> dict[str, Any]:
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        with self.platform.db.session_scope() as s:
            a = self._asset(s, asset_id)
            c = self._upsert_component(s, a.id, {"vendor": vendor, "product": product, "version": version, "cpe": cpe,
                                                 "purl": purl, "ecosystem": ecosystem, "package_name": package_name,
                                                 **extra}, detection, source_ref)
            self._audit(act, "vuln.component.add", "vuln_component", c.id, {"asset": a.name, "identity": c.identity},
                        session=s)
            out = component_dict(c)
            aid = a.id
        if match:
            self.run_matching(aid, actor=act)
        return out

    def _upsert_component(self, s: Session, asset_id: int, d: dict[str, Any], detection: str, source_ref: str,
                          versionless: bool = False) -> Component:
        """``versionless`` (SBOM / scan imports where the package occurs once): the component is identified
        without its version so an upgrade updates it in place – matches then auto-resolve while analyst
        decisions and notes are kept."""
        if detection not in ("manual", "sbom", "scan"):
            raise VulnIntelError("detection must be manual, sbom or scan")
        n = self._normalize_component(d)
        if versionless:
            n["identity"] = f"{detection}:{n['base_identity']}"[:600]
        c = s.execute(select(Component).where(Component.asset_id == asset_id,
                                              Component.identity == n["identity"])).scalar_one_or_none()
        if c is None:
            c = Component(asset_id=asset_id, identity=n["identity"])
            s.add(c)
        for k in ("vendor", "product", "version", "cpe", "purl", "ecosystem", "package_name", "bom_ref"):
            setattr(c, k, n[k][:{"cpe": 1000, "purl": 2048}.get(k, 500 if k in ("product", "package_name", "bom_ref") else 200)])
        c.detection, c.source_ref, c.last_seen = detection, source_ref[:500], utcnow()
        c.licenses = list(d.get("licenses") or [])[:20]
        c.hashes = dict(d.get("hashes") or {})
        keep_vex = {"vex": c.meta["vex"]} if isinstance(c.meta, dict) and c.meta.get("vex") else {}
        c.meta = {k: v for k, v in (d.get("meta") or {}).items()} | ({"type": d["type"]} if d.get("type") else {}) \
            | keep_vex     # VEX statements survive SBOM re-imports
        s.flush()
        return c

    def update_component(self, component_id: int, *, principal: Any = None, actor: str | None = None,
                         **fields: Any) -> dict[str, Any]:
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        with self.platform.db.session_scope() as s:
            c = s.get(Component, component_id)
            if c is None:
                raise VulnIntelError(f"no such component {component_id}")
            d = {**component_dict(c), **fields}
            n = self._normalize_component(d)
            for k in ("vendor", "product", "version", "cpe", "purl", "ecosystem", "package_name", "identity"):
                setattr(c, k, n[k])
            self._audit(act, "vuln.component.update", "vuln_component", c.id, {"fields": sorted(fields)}, session=s)
            out, aid = component_dict(c), c.asset_id
        self.run_matching(aid, actor=act)
        return out

    def delete_component(self, component_id: int, *, principal: Any = None, actor: str | None = None) -> bool:
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        with self.platform.db.session_scope() as s:
            c = s.get(Component, component_id)
            if c is None:
                return False
            s.delete(c)
            self._audit(act, "vuln.component.delete", "vuln_component", component_id, {}, session=s)
        return True

    def list_components(self, asset_id: int | str | None = None, *, principal: Any = None) -> list[dict[str, Any]]:
        self._require(principal, "vuln:read")
        with self.platform.db.session_scope(readonly=True) as s:
            q = select(Component).order_by(Component.asset_id, Component.product, Component.version)
            if asset_id is not None:
                q = q.where(Component.asset_id == self._asset(s, asset_id).id)
            return [component_dict(c) for c in s.execute(q).scalars()]

    # ============================================================== SBOM ===
    def import_sbom(self, asset_id: int | str, source: str | Path | bytes, *, replace: bool = True,
                    principal: Any = None, actor: str | None = None, match: bool = True) -> dict[str, Any]:
        """Import CycloneDX (JSON/XML) or SPDX (JSON/tag-value). ``replace`` removes components a previous
        import of the same SBOM name contributed that are no longer listed.
        -> ``{"format", "spec_version", "components", "added_or_updated", "removed", "matching"}``"""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        if isinstance(source, (bytes, bytearray)):
            data, ref = bytes(source), "sbom"
        else:
            p = Path(source)
            data, ref = p.read_bytes(), p.name
        parsed = parse_sbom(data)
        ref = f"{parsed['format']}:{parsed.get('name') or ref}"[:500]
        with self.platform.db.session_scope() as s:
            a = self._asset(s, asset_id)
            seen: set[int] = set()
            bases: dict[str, int] = {}
            for comp in parsed["components"]:
                try:
                    b = self._normalize_component(comp)["base_identity"]
                except VulnIntelError:
                    continue
                bases[b] = bases.get(b, 0) + 1
            for comp in parsed["components"]:
                try:
                    once = bases.get(self._normalize_component(comp)["base_identity"], 0) == 1
                    c = self._upsert_component(s, a.id, comp, "sbom", ref, versionless=once)
                except VulnIntelError:
                    continue
                seen.add(c.id)
            removed = 0
            if replace:
                for c in s.execute(select(Component).where(Component.asset_id == a.id, Component.detection == "sbom",
                                                           Component.source_ref == ref)).scalars():
                    if c.id not in seen:
                        s.delete(c)
                        removed += 1
            self._audit(act, "vuln.sbom.import", "vuln_asset", a.id,
                        {"format": parsed["format"], "components": len(seen), "removed": removed}, session=s)
            aid = a.id
        res = {"format": parsed["format"], "spec_version": parsed.get("spec_version", ""),
               "components": len(parsed["components"]), "added_or_updated": len(seen), "removed": removed}
        if match:
            res["matching"] = self.run_matching(aid, actor=act)
        return res

    def import_vex(self, asset_id: int | str, source: str | Path | bytes | dict, *, principal: Any = None,
                   actor: str | None = None, match: bool = True) -> dict[str, Any]:
        """Import an OpenVEX or CycloneDX VEX document for an asset's components. Statements are stored on the
        matching components (purl, CPE or bom-ref) and applied by matching: ``not_affected`` -> false positive,
        ``fixed`` -> remediated, ``affected`` / ``under_investigation`` re-open what VEX closed. Analyst decisions
        are never overridden. -> ``{"format", "statements", "applied", "unmatched", "components", "matching"}``"""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        if isinstance(source, dict):
            doc: Any = source
        elif isinstance(source, (bytes, bytearray)):
            doc = bytes(source)
        else:
            doc = Path(source).read_bytes()
        try:
            parsed = parse_vex(doc)
        except VexError as e:
            raise VulnIntelError(f"invalid VEX document: {e}") from None
        applied = unmatched = 0
        touched: set[int] = set()
        with self.platform.db.session_scope() as s:
            a = self._asset(s, asset_id)
            comps = list(s.execute(select(Component).where(Component.asset_id == a.id)).scalars())
            for st in parsed["statements"]:
                hit = False
                for c in comps:
                    if not any(vex_product_matches(pr, c.purl, c.cpe, c.bom_ref) for pr in st["products"]):
                        continue
                    hit = True
                    meta = dict(c.meta or {})
                    vx = dict(meta.get("vex") or {})
                    entry = {k: st.get(k, "") for k in ("status", "justification", "cdx_justification", "detail",
                                                         "action", "timestamp", "format")}
                    entry["vuln"] = st["vuln"]
                    for key in [st["vuln"], *st.get("aliases", [])]:
                        old = vx.get(key.upper())
                        if old and old.get("timestamp", "") > entry["timestamp"]:
                            continue            # keep the newer statement
                        vx[key.upper()] = entry
                    if len(vx) > 5000:
                        raise VulnIntelError("too many VEX statements for one component")
                    meta["vex"] = vx
                    c.meta = meta
                    touched.add(c.id)
                applied += hit
                unmatched += not hit
            self._audit(act, "vuln.vex.import", "vuln_asset", a.id,
                        {"format": parsed["format"], "statements": len(parsed["statements"]), "applied": applied,
                         "components": len(touched)}, session=s)
            aid = a.id
        res: dict[str, Any] = {"format": parsed["format"], "statements": len(parsed["statements"]),
                               "applied": applied, "unmatched": unmatched, "components": len(touched)}
        if match:
            res["matching"] = self.run_matching(aid, actor=act)
        return res

    def export_sbom(self, asset_id: int | str, *, principal: Any = None, include_inactive: bool = False) -> dict[str, Any]:
        """CycloneDX 1.5 JSON (dict) of the asset's components with matched vulnerabilities (VEX analysis)."""
        self._require(principal, "vuln:read")
        from webcheck_pro import __version__ as ver  # type: ignore[attr-defined]
        with self.platform.db.session_scope(readonly=True) as s:
            a = self._asset(s, asset_id)
            comps = [component_dict(c) for c in s.execute(select(Component).where(Component.asset_id == a.id)).scalars()]
            q = select(Match, Vuln).join(Vuln, Match.vuln_pk == Vuln.id).where(Match.asset_id == a.id)
            if not include_inactive:
                q = q.where(Match.active.is_(True))
            rows = list(s.execute(q))
            matches = [match_dict(m) for m, _ in rows]
            vulns = {v.vuln_id: {"cvss": v.cvss, "cwe_ids": v.cwe_ids, "description": v.description,
                                 "published": _iso(v.published)} for _, v in rows}
            return export_cyclonedx(asset_dict(a), comps, matches, vulns, tool_version=str(ver))

    # ======================================================= scan import ===
    def import_scan_report(self, report: dict[str, Any] | str | Path, asset_id: int | str, *, principal: Any = None,
                           actor: str | None = None, match: bool = True) -> dict[str, Any]:
        """Turn a WebCheck ScanReport (``ScanReport.to_dict()`` / saved JSON) into components of an asset:
        ``tech_stack`` technologies and ``js_libraries`` detections with versions."""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        if not isinstance(report, dict):
            report = json.loads(Path(report).read_text(encoding="utf-8"))
        target = str(report.get("target") or report.get("host") or "scan")[:300]
        found: list[dict[str, Any]] = []
        for r in report.get("results") or []:
            data = r.get("data") or {}
            if r.get("module") == "tech_stack":
                for t in data.get("technologies") or []:
                    found.append({"name": t.get("name", ""), "version": t.get("version") or "",
                                  "evidence": t.get("evidence") or [], "category": t.get("category", "")})
            elif r.get("module") == "js_libraries":
                for lib in data.get("libraries") or []:
                    found.append({"name": lib.get("key") or lib.get("library", ""), "label": lib.get("library", ""),
                                  "version": lib.get("version") or "", "evidence": lib.get("sources") or [],
                                  "category": "JavaScript library"})
        dedup: dict[tuple[str, str], dict[str, Any]] = {}
        for f in found:
            key = (f["name"].lower(), f["version"])
            if f["name"] and key not in dedup:
                dedup[key] = f
        added = 0
        unversioned = 0
        with self.platform.db.session_scope() as s:
            a = self._asset(s, asset_id)
            ref = f"scan:{target}"
            seen = set()
            for f in dedup.values():
                al = lookup_alias(f["name"]) or lookup_alias(f.get("label", ""))
                ver = f["version"]
                if not ver:
                    unversioned += 1
                comp: dict[str, Any] = {"product": f.get("label") or f["name"], "version": ver,
                                        "meta": {"evidence": f["evidence"][:5], "category": f["category"],
                                                 "detected_name": f["name"]}}
                if al and al.vendor and al.product:
                    comp["vendor"] = al.vendor
                    comp["cpe"] = Cpe.from_parts("a", al.vendor, al.product.replace("\\", ""), ver or "").to_fs() \
                        if "\\" not in al.product else f"cpe:2.3:a:{al.vendor}:{al.product}:{ver or '*'}:*:*:*:*:*:*:*"
                if al and al.ecosystem:
                    p = purl_for(al.ecosystem, al.package, ver or None)
                    if p:
                        comp["purl"] = str(p)
                c = self._upsert_component(s, a.id, comp, "scan", ref, versionless=True)
                seen.add(c.id)
                added += 1
            removed = 0
            for c in s.execute(select(Component).where(Component.asset_id == a.id, Component.detection == "scan",
                                                       Component.source_ref == ref)).scalars():
                if c.id not in seen:
                    s.delete(c)
                    removed += 1
            self._audit(act, "vuln.scan.import", "vuln_asset", a.id, {"target": target, "components": added}, session=s)
            aid = a.id
        res = {"components": added, "unversioned": unversioned, "removed": removed, "target": target}
        if match:
            res["matching"] = self.run_matching(aid, actor=act)
        return res

    # ========================================================== matching ===
    def run_matching(self, asset_id: int | str | None = None, *, principal: Any = None, actor: str | None = None,
                     notify: bool = True) -> dict[str, Any]:
        """-> ``{"components", "unversioned", "new", "updated", "resolved", "active", "notifications"}``"""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        with self.platform.db.session_scope() as s:
            ids = [self._asset(s, asset_id).id] if asset_id is not None else None
            stats = E.run(s, ids)
        stats.pop("new_match_ids", None)
        self._audit(act, "vuln.match.run", "vuln_asset", asset_id if asset_id is not None else "*",
                    {k: v for k, v in stats.items()})
        if notify:
            stats["notifications"] = self.evaluate_rules()
        return stats

    def list_matches(self, *, asset_id: int | str | None = None, status: str | Iterable[str] | None = None,
                     active: bool | None = True, kev: bool | None = None, min_priority: float | None = None,
                     vuln_id: str | None = None, limit: int = 200, offset: int = 0,
                     principal: Any = None) -> dict[str, Any]:
        """-> ``{"total", "items": [match_dict + severity/cvss/epss/kev/title + component + asset]}`` sorted by
        priority (highest first)."""
        self._require(principal, "vuln:read")
        with self.platform.db.session_scope(readonly=True) as s:
            q = (select(Match, Vuln, Component, Asset).join(Vuln, Match.vuln_pk == Vuln.id)
                 .join(Component, Match.component_id == Component.id).join(Asset, Match.asset_id == Asset.id))
            conds = []
            if asset_id is not None:
                conds.append(Match.asset_id == self._asset(s, asset_id).id)
            if status:
                conds.append(Match.status.in_([status] if isinstance(status, str) else list(status)))
            if active is not None:
                conds.append(Match.active.is_(active))
            if kev is not None:
                conds.append(Vuln.kev.is_(kev))
            if min_priority is not None:
                conds.append(Match.priority_score >= float(min_priority))
            if vuln_id:
                conds.append(Match.vuln_id == vuln_id)
            total = s.execute(select(func.count()).select_from(q.where(*conds).subquery())).scalar_one()
            rows = s.execute(q.where(*conds).order_by(Match.priority_score.desc(), Match.id)
                             .limit(max(1, min(limit, 5000))).offset(offset)).all()
            return {"total": total, "items": [match_dict(m, v, c, a) for m, v, c, a in rows]}

    def update_match(self, match_id: int, *, status: str | None = None, notes: str | None = None,
                     assignee: str | None = None, due_date: str | None = None, principal: Any = None,
                     actor: str | None = None) -> dict[str, Any]:
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        if status is not None and status not in E.MATCH_STATUSES:
            raise VulnIntelError(f"status must be one of {E.MATCH_STATUSES}")
        if due_date:
            _dt.date.fromisoformat(due_date)
        with self.platform.db.session_scope() as s:
            m = s.get(Match, match_id)
            if m is None:
                raise VulnIntelError(f"no such match {match_id}")
            changes: dict[str, Any] = {}
            if status is not None and status != m.status:
                changes["status"] = {"old": m.status, "new": status}
                m.status, m.status_changed_by = status, act
                m.resolved_at = utcnow() if status in ("remediated", "false_positive") else None
            if notes is not None:
                m.notes = notes[:10000]
                changes["notes"] = True
            if assignee is not None:
                m.assignee = assignee[:200]
                changes["assignee"] = assignee[:200]
            if due_date is not None:
                m.due_date = due_date
                changes["due_date"] = due_date
            self._audit(act, "vuln.match.update", "vuln_match", m.id, changes, session=s)
            return match_dict(m)

    def remediation(self, match_id: int, *, principal: Any = None) -> dict[str, Any]:
        self._require(principal, "vuln:read")
        with self.platform.db.session_scope(readonly=True) as s:
            m = s.get(Match, match_id)
            if m is None:
                raise VulnIntelError(f"no such match {match_id}")
            return E.remediation(s.get(Vuln, m.vuln_pk), s.get(Component, m.component_id), m.fixed_versions)

    # ============================================================ summary ===
    def risk_summary(self, asset_id: int | str | None = None, *, principal: Any = None) -> dict[str, Any]:
        """-> ``{"assets", "components", "open_matches", "by_severity", "by_priority", "kev_open",
        "overdue_kev", "top": [match dicts], "per_asset": [{asset, criticality, open, critical, high, kev, max_priority}],
        "database": {"vulnerabilities", "kev", "with_epss", "cwe"}}``"""
        self._require(principal, "vuln:read")
        today = E.today()
        with self.platform.db.session_scope(readonly=True) as s:
            aid = self._asset(s, asset_id).id if asset_id is not None else None
            q = (select(Match, Vuln, Component, Asset).join(Vuln, Match.vuln_pk == Vuln.id)
                 .join(Component, Match.component_id == Component.id).join(Asset, Match.asset_id == Asset.id)
                 .where(Match.active.is_(True), Match.status == "open"))
            if aid:
                q = q.where(Match.asset_id == aid)
            rows = list(s.execute(q))
            by_sev = {k: 0 for k in SEV_ORDER}
            by_pri = {k: 0 for k in ("P1", "P2", "P3", "P4")}
            per: dict[int, dict[str, Any]] = {}
            kev_open = overdue = 0
            for m, v, c, a in rows:
                by_sev[v.severity if v.severity in by_sev else "unknown"] += 1
                by_pri[m.priority_label or "P4"] = by_pri.get(m.priority_label or "P4", 0) + 1
                pa = per.setdefault(a.id, {"asset_id": a.id, "asset": a.name, "criticality": a.criticality, "open": 0,
                                           "critical": 0, "high": 0, "medium": 0, "low": 0, "kev": 0, "max_priority": 0.0})
                pa["open"] += 1
                if v.severity in pa:
                    pa[v.severity] += 1
                if v.kev:
                    pa["kev"] += 1
                    kev_open += 1
                    if (m.due_date or v.kev_due_date) and (m.due_date or v.kev_due_date) < today:
                        overdue += 1
                pa["max_priority"] = max(pa["max_priority"], m.priority_score)
            top = sorted(rows, key=lambda r: -r[0].priority_score)[:10]
            db = {"vulnerabilities": s.execute(select(func.count()).select_from(Vuln)).scalar_one(),
                  "kev": s.execute(select(func.count()).select_from(Vuln).where(Vuln.kev.is_(True))).scalar_one(),
                  "with_epss": s.execute(select(func.count()).select_from(Vuln).where(Vuln.epss.is_not(None))).scalar_one(),
                  "cwe": s.execute(select(func.count()).select_from(Cwe)).scalar_one()}
            ca = select(func.count()).select_from(Component)
            return {"assets": s.execute(select(func.count()).select_from(Asset)).scalar_one() if aid is None else 1,
                    "components": s.execute(ca.where(Component.asset_id == aid) if aid else ca).scalar_one(),
                    "open_matches": len(rows), "by_severity": by_sev, "by_priority": by_pri, "kev_open": kev_open,
                    "overdue_kev": overdue, "top": [match_dict(m, v, c, a) for m, v, c, a in top],
                    "per_asset": sorted(per.values(), key=lambda x: -x["max_priority"]), "database": db}

    # ========================================================== history ===
    def snapshot(self, day: str | None = None) -> int:
        """Record today's open-match counts per asset (idempotent per day) – feeds :meth:`trends`."""
        day = day or E.today()
        with self.platform.db.session_scope() as s:
            assets = list(s.execute(select(Asset)).scalars())
            rows = list(s.execute(select(Match, Vuln).join(Vuln, Match.vuln_pk == Vuln.id)
                                  .where(Match.active.is_(True), Match.status == "open")))
            for a in assets:
                mine = [(m, v) for m, v in rows if m.asset_id == a.id]
                counts = {k: 0 for k in SEV_ORDER}
                for _m, v in mine:
                    counts[v.severity if v.severity in counts else "unknown"] += 1
                snap = s.execute(select(Snapshot).where(Snapshot.day == day, Snapshot.asset_id == a.id)).scalar_one_or_none()
                if snap is None:
                    snap = Snapshot(day=day, asset_id=a.id)
                    s.add(snap)
                snap.counts, snap.open_total = counts, len(mine)
                snap.kev_count = sum(1 for _m, v in mine if v.kev)
                snap.max_priority = max([m.priority_score for m, _ in mine], default=0.0)
            return len(assets)

    def trends(self, days: int = 90, asset_id: int | str | None = None, *, principal: Any = None) -> dict[str, Any]:
        """Data shaped for ``webcheck_pro.viz``:
        ``series`` -> ``build_line_chart_html(x=series["dates"], series={k: v ...})``;
        ``heatmap`` records -> ``build_heatmap_html(records=..., x_field="severity", y_field="asset", value_field="count", agg="sum")``;
        ``timeline`` events -> ``build_timeline_html(events)``."""
        self._require(principal, "vuln:read")
        since = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)).strftime("%Y-%m-%d")
        with self.platform.db.session_scope(readonly=True) as s:
            aid = self._asset(s, asset_id).id if asset_id is not None else None
            q = select(Snapshot, Asset).join(Asset, Snapshot.asset_id == Asset.id).where(Snapshot.day >= since)
            if aid:
                q = q.where(Snapshot.asset_id == aid)
            snaps = list(s.execute(q.order_by(Snapshot.day)))
            dates = sorted({sn.day for sn, _ in snaps})
            series: dict[str, list[int]] = {k: [0] * len(dates) for k in ("open", "critical", "high", "medium", "low", "kev")}
            idx = {d: i for i, d in enumerate(dates)}
            for sn, _a in snaps:
                i = idx[sn.day]
                series["open"][i] += sn.open_total
                series["kev"][i] += sn.kev_count
                for k in ("critical", "high", "medium", "low"):
                    series[k][i] += int((sn.counts or {}).get(k, 0))
            summ = self.risk_summary(aid) if aid else self.risk_summary()
            heat = [{"asset": pa["asset"], "severity": sev, "count": pa[sev]}
                    for pa in summ["per_asset"] for sev in ("critical", "high", "medium", "low")]
            mq = (select(Match, Vuln, Asset, Component).join(Vuln, Match.vuln_pk == Vuln.id)
                  .join(Asset, Match.asset_id == Asset.id).join(Component, Match.component_id == Component.id))
            if aid:
                mq = mq.where(Match.asset_id == aid)
            events = []
            for m, v, a, c in s.execute(mq.order_by(Match.first_detected.desc()).limit(2000)):
                events.append({"time": _iso(m.first_detected), "title": f"{v.vuln_id} on {c.product} {c.version}",
                               "category": a.name, "severity": v.severity if v.severity in SEV_ORDER[:4] else "info",
                               "description": v.title or v.description[:300], "source": m.method,
                               "url": f"https://nvd.nist.gov/vuln/detail/{v.vuln_id}" if v.vuln_id.startswith("CVE-") else
                               f"https://osv.dev/vulnerability/{v.vuln_id}",
                               "details": {"status": m.status, "priority": m.priority_label}})
                if m.resolved_at:
                    events.append({"time": _iso(m.resolved_at), "title": f"{v.vuln_id} {m.status}", "category": a.name,
                                   "severity": "info"})
                if v.kev and v.kev_date_added:
                    events.append({"time": v.kev_date_added, "title": f"{v.vuln_id} added to CISA KEV",
                                   "category": "KEV", "severity": "critical"})
        return {"series": {"dates": dates, **series}, "heatmap": heat, "timeline": events}

    # ===================================================== notifications ===
    def add_rule(self, name: str, *, conditions: dict[str, Any], severity: str = "high", channels: list[str] | None = None,
                 enabled: bool = True, principal: Any = None, actor: str | None = None) -> dict[str, Any]:
        """Conditions (all must hold for an active open match): ``kev`` (bool), ``min_cvss``, ``min_epss``,
        ``min_priority``, ``min_criticality`` (low..critical), ``asset_tags`` (any of), ``severities``."""
        self._require(principal, "vuln:manage")
        act = self._actor(principal, actor)
        allowed = {"kev", "min_cvss", "min_epss", "min_priority", "min_criticality", "asset_tags", "severities"}
        if set(conditions) - allowed:
            raise VulnIntelError(f"unknown rule conditions {sorted(set(conditions) - allowed)}")
        if conditions.get("min_criticality") and conditions["min_criticality"] not in CRITICALITIES:
            raise VulnIntelError("min_criticality must be low, medium, high or critical")
        with self.platform.db.session_scope() as s:
            r = s.execute(select(NotificationRule).where(NotificationRule.name == name)).scalar_one_or_none()
            if r is None:
                r = NotificationRule(name=name[:200], created_by=act)
                s.add(r)
            r.conditions, r.severity, r.channels, r.enabled = dict(conditions), severity, channels, enabled
            s.flush()
            self._audit(act, "vuln.rule.update", "vuln_rule", r.id, {"name": name, "conditions": conditions}, session=s)
            return self._rule_dict(r)

    @staticmethod
    def _rule_dict(r: NotificationRule) -> dict[str, Any]:
        return {"id": r.id, "name": r.name, "enabled": r.enabled, "conditions": r.conditions, "severity": r.severity,
                "channels": r.channels}

    def list_rules(self) -> list[dict[str, Any]]:
        with self.platform.db.session_scope(readonly=True) as s:
            return [self._rule_dict(r) for r in s.execute(select(NotificationRule).order_by(NotificationRule.id)).scalars()]

    def delete_rule(self, rule_id: int, *, principal: Any = None, actor: str | None = None) -> bool:
        self._require(principal, "vuln:manage")
        with self.platform.db.session_scope() as s:
            r = s.get(NotificationRule, rule_id)
            if r is None:
                return False
            s.delete(r)
            self._audit(self._actor(principal, actor), "vuln.rule.delete", "vuln_rule", rule_id, {}, session=s)
        return True

    def ensure_default_rules(self) -> None:
        with self.platform.db.session_scope() as s:
            if s.get(SyncState, "rules_seeded") is not None:
                return
            s.add(SyncState(source="rules_seeded", cursor={}, etag="", last_modified_header="", last_error="",
                            last_stats={}))
            s.add(NotificationRule(name="Known exploited vulnerability (CISA KEV) on an asset",
                                   conditions={"kev": True}, severity="critical", created_by="system"))
            s.add(NotificationRule(name="Critical CVSS on a high/critical asset",
                                   conditions={"min_cvss": 9.0, "min_criticality": "high"}, severity="high",
                                   created_by="system"))

    def evaluate_rules(self) -> int:
        """Dispatch notifications for open active matches satisfying enabled rules; each (rule, match) once."""
        crit_rank = {c: i for i, c in enumerate(CRITICALITIES)}
        pending: list[tuple[int, int, str, dict]] = []
        with self.platform.db.session_scope() as s:
            rules = list(s.execute(select(NotificationRule).where(NotificationRule.enabled.is_(True))).scalars())
            if not rules:
                return 0
            rows = list(s.execute(select(Match, Vuln, Asset, Component).join(Vuln, Match.vuln_pk == Vuln.id)
                                  .join(Asset, Match.asset_id == Asset.id).join(Component, Match.component_id == Component.id)
                                  .where(Match.active.is_(True), Match.status == "open")))
            done = {(rid, k) for rid, k in s.execute(select(NotificationLog.rule_id, NotificationLog.dedupe_key))}
            for r in rules:
                cd = r.conditions or {}
                for m, v, a, c in rows:
                    key = f"match:{m.id}"
                    if (r.id, key) in done:
                        continue
                    if cd.get("kev") and not v.kev:
                        continue
                    if cd.get("min_cvss") is not None and (v.cvss_score or 0) < float(cd["min_cvss"]):
                        continue
                    if cd.get("min_epss") is not None and (v.epss or 0) < float(cd["min_epss"]):
                        continue
                    if cd.get("min_priority") is not None and m.priority_score < float(cd["min_priority"]):
                        continue
                    if cd.get("min_criticality") and crit_rank.get(a.criticality, 1) < crit_rank[cd["min_criticality"]]:
                        continue
                    if cd.get("asset_tags") and not set(cd["asset_tags"]) & set(a.tags or []):
                        continue
                    if cd.get("severities") and v.severity not in cd["severities"]:
                        continue
                    log = NotificationLog(rule_id=r.id, dedupe_key=key)
                    s.add(log)
                    s.flush()
                    msg = (f"{v.vuln_id} ({v.severity}, CVSS {v.cvss_score if v.cvss_score is not None else 'n/a'}"
                           f"{', EPSS %.3f' % v.epss if v.epss is not None else ''}{', KEV' if v.kev else ''}) affects "
                           f"{c.product} {c.version} on asset '{a.name}' ({a.criticality}). Priority "
                           f"{m.priority_label} {m.priority_score}. {(v.title or v.description)[:300]}")
                    pending.append((log.id, r.id, r.name, {"title": f"[{r.name}] {v.vuln_id} on {a.name}", "message": msg,
                                    "severity": r.severity, "channels": r.channels,
                                    "category": "vuln.kev" if v.kev else "vuln.match",
                                    "data": {"vuln_id": v.vuln_id, "asset": a.name, "match_id": m.id, "rule": r.name},
                                    "url": f"https://nvd.nist.gov/vuln/detail/{v.vuln_id}" if v.vuln_id.startswith("CVE-") else ""}))
        sent = 0
        for log_id, _rid, _name, n in pending:
            res = self.platform.notifications.notify(n["title"], n["message"], severity=n["severity"],
                                                     category=n["category"], data=n["data"], url=n["url"],
                                                     channels=n["channels"])
            with self.platform.db.session_scope() as s:
                lg = s.get(NotificationLog, log_id)
                if lg is not None:
                    lg.notification_id = res.id
            sent += 1
        return sent

    # =========================================================== privacy ===
    def purge_history(self, cutoff: _dt.datetime) -> int:
        with self.platform.db.session_scope() as s:
            n = s.execute(delete(VulnHistory).where(VulnHistory.changed_at < cutoff)).rowcount
            n += s.execute(delete(Snapshot).where(Snapshot.day < cutoff.strftime("%Y-%m-%d"))).rowcount
            return n

    @staticmethod
    def erase_person(session: Session, request: Any) -> int:
        """Data-subject erasure: clear the subject's name where it appears as asset owner / match assignee."""
        names = {str(request.subject)} | {str(v) for v in (getattr(request, "identifiers", None) or {}).values()}
        n = 0
        for a in session.execute(select(Asset).where(or_(Asset.owner.in_(names), Asset.created_by.in_(names)))).scalars():
            if a.owner in names:
                a.owner = ""
            if a.created_by in names:
                a.created_by = ""
            n += 1
        for m in session.execute(select(Match).where(Match.assignee.in_(names))).scalars():
            m.assignee = ""
            n += 1
        return n

"""Matching engine (component <-> vulnerability), risk prioritisation and remediation advice."""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from webcheck_pro.platform.db import utcnow

from . import versions as V
from .cpe import Cpe, CpeError, match_criteria
from .models import AffectedIndex, Asset, Component, Match, Vuln
from .normalize import fuzzy_best, lookup_alias, norm_token
from .purl import PackageURL, PurlError, normalize_package_name

_SRPM = re.compile(r"^(?P<name>.+)-(?P<ver>[^-]+-[^-]+)\.src\.rpm$")

CRITICALITY = {"low": 0.6, "medium": 0.8, "high": 1.0, "critical": 1.2}
EXPOSURE = {"internet": 1.0, "partner": 0.5, "dmz": 0.5, "internal": 0.0, "isolated": 0.0}
SEV_DEFAULT = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5}
MATCH_STATUSES = ("open", "accepted_risk", "false_positive", "remediated")
#: EPSS probability from which a vulnerability is treated as likely to be exploited (about the top 3 % of CVEs)
EPSS_FLOOR = 0.1
FLOOR_MIN_CONFIDENCE = 0.75


@dataclass
class Candidate:
    vuln_pk: int
    method: str
    confidence: float
    reason: str
    fixed: list[str] = field(default_factory=list)


class Matcher:
    def __init__(self, session: Session, *, fuzzy: bool = True, fuzzy_threshold: float = 90.0):
        self.s = session
        self.fuzzy = fuzzy
        self.fuzzy_threshold = fuzzy_threshold
        self._products: list[str] | None = None

    def _cpe_products(self) -> list[str]:
        if self._products is None:
            self._products = [p for (p,) in self.s.execute(
                select(AffectedIndex.key2).where(AffectedIndex.kind == "cpe").distinct())]
        return self._products

    def component_ids(self, c: Component) -> tuple[str, str, list[tuple[str, str, float, str]]]:
        """-> (ecosystem, package, [(vendor, product, confidence, how)])"""
        eco, pkg = c.ecosystem, c.package_name
        if c.purl:
            try:
                p = PackageURL.parse(c.purl)
                eco, pkg = eco or (p.ecosystem or ""), pkg or p.package_name
            except PurlError:
                pass
        cpes: list[tuple[str, str, float, str]] = []
        if c.cpe:
            try:
                vend, prod = Cpe.parse(c.cpe).key
                cpes.append((vend, prod, 0.95, "component CPE"))
            except CpeError:
                pass
        if not cpes:
            for name in filter(None, [f"{c.vendor} {c.product}".strip(), c.product, pkg.split(":")[-1] if pkg else ""]):
                al = lookup_alias(name)
                if al:
                    if al.vendor and al.product:      # package-only aliases carry no CPE
                        cpes.append((al.vendor, al.product, 0.85, f"name '{name}' -> {al.vendor}:{al.product}"))
                    if not eco and al.ecosystem:
                        eco, pkg = al.ecosystem, al.package
                    break
        if not cpes and c.product:
            vend, prod = norm_token(c.vendor), norm_token(c.product)
            if prod in self._cpe_products():
                cpes.append((vend or "*", prod, 0.75, f"product name '{c.product}'"))
            elif self.fuzzy:
                fb = fuzzy_best(c.product, self._cpe_products(), self.fuzzy_threshold)
                if fb:
                    cpes.append((vend or "*", fb[0], round(0.7 * fb[1], 3), f"fuzzy product '{c.product}' ~ {fb[0]}"))
        return eco, pkg, cpes

    def candidates(self, c: Component) -> list[Candidate]:
        ver = (c.version or "").strip()
        if not ver or ver in ("*", "-"):
            return []
        eco, pkg, cpes = self.component_ids(c)
        found: dict[int, Candidate] = {}

        def add(cand: Candidate) -> None:
            cur = found.get(cand.vuln_pk)
            if cur is None or cand.confidence > cur.confidence:
                found[cand.vuln_pk] = cand

        if eco and pkg:
            e = eco.split(":", 1)[0].lower()
            release, lookups = _package_lookups(c, eco, pkg, ver)
            seen_rows: set[int] = set()
            for name, pver, via in lookups:
                rows = self.s.execute(select(AffectedIndex).where(
                    AffectedIndex.kind == "pkg", AffectedIndex.key1 == e,
                    AffectedIndex.key2 == normalize_package_name(e, name))).scalars()
                for r in rows:
                    if r.id in seen_rows:
                        continue
                    seen_rows.add(r.id)
                    d = r.data
                    if not V.release_matches(release, d.get("ecosystem") or ""):
                        continue      # advisory for another distribution release (Debian:11 vs Debian:12)
                    ok, why = False, ""
                    try:
                        if d.get("vulnerable_range"):
                            ok = V.ghsa_range_affected(pver, d["vulnerable_range"], V.scheme_for_ecosystem(eco))
                            why = f"{pver} in {d['vulnerable_range']}"
                        else:
                            ok, why = V.osv_affected(pver, d, eco)
                    except V.VersionError:
                        ok = False
                    if ok:
                        fx = V.fixed_versions(d) + ([d["fixed"]] if d.get("fixed") else [])
                        add(Candidate(r.vuln_pk, "package", 1.0 if c.purl else 0.9,
                                      f"{eco} package {name}{via}: {why} ({d.get('source', '')})",
                                      list(dict.fromkeys(fx))))
        for vend, prod, conf, how in cpes:
            q = select(AffectedIndex).where(AffectedIndex.kind == "cpe", AffectedIndex.key2 == prod)
            if vend != "*":
                q = q.where(AffectedIndex.key1 == vend)
            for r in self.s.execute(q).scalars():
                try:
                    crit = Cpe.parse(r.data["criteria"])
                    if not target_sw_compatible(crit.raw("target_sw"), eco):
                        continue      # e.g. a WordPress-plugin or Node.js CPE for a PyPI package
                    tgt = Cpe(crit.part, crit.vendor, crit.product)
                    ok, why = match_criteria(r.data, tgt, ver)
                except (CpeError, KeyError):
                    continue
                if ok:
                    c_conf = conf * (0.9 if r.data.get("config_operator") == "AND" else 1.0)
                    plat = " (only in combination with: " + ", ".join(r.data["platforms"][:3]) + ")" \
                        if r.data.get("platforms") else ""
                    add(Candidate(r.vuln_pk, "cpe", round(c_conf, 3), f"{how}; {why}{plat}"))
        if not found and cpes:   # CNA free-text affected entries (CVE List V5) with version data
            vend, prod = cpes[0][0], cpes[0][1]
            for r in self.s.execute(select(AffectedIndex).where(AffectedIndex.kind == "name",
                                                                AffectedIndex.key2.in_([prod, norm_token(c.product)]))).scalars():
                if not r.data.get("versions"):
                    continue
                ok, why = V.cve5_version_affected(ver, r.data)
                if ok:
                    add(Candidate(r.vuln_pk, "cna", 0.6, f"CNA affected '{r.data.get('vendor')} {r.data.get('product')}': {why}"))
        return list(found.values())


#: CPE target_sw values that name a package ecosystem / platform (as Grype filters them), per OSV ecosystem
_TARGET_SW: dict[str, set[str]] = {
    "npm": {"node.js", "nodejs", "npm", "node"}, "pypi": {"python", "pypi", "pip"},
    "rubygems": {"ruby", "rails", "ruby_on_rails", "rubygems"}, "maven": {"java", "maven", "jenkins"},
    "packagist": {"php", "composer", "wordpress", "drupal", "joomla", "typo3", "magento", "laravel"},
    "nuget": {".net", "asp.net", "nuget", ".net_framework", ".net_core"}, "crates.io": {"rust", "cargo"},
    "go": {"go", "golang"}, "hex": {"elixir", "erlang"}, "pub": {"dart", "flutter"},
}
_ALL_TARGET_SW = set().union(*_TARGET_SW.values())


def target_sw_compatible(target_sw: str, ecosystem: str | None) -> bool:
    """False when a CPE's target_sw names another package ecosystem than the component's."""
    t = (target_sw or "").lower()
    if t in ("", "*", "-") or not ecosystem or t not in _ALL_TARGET_SW:
        return True
    allowed = _TARGET_SW.get(ecosystem.split(":", 1)[0].strip().lower())
    return allowed is None or t in allowed


def _package_lookups(c: Component, eco: str, pkg: str, ver: str) -> tuple[str, list[tuple[str, str, str]]]:
    """Names (and versions) to look a component up under: the package itself and, for Linux distribution
    packages, the *source* package from the purl ``upstream`` qualifier - Debian/Ubuntu/Alpine/RPM advisories
    are filed against source packages (``libssl3`` is built from ``openssl``), as Trivy and Grype do.
    Returns (distribution release from the ``distro`` qualifier, [(name, version, how)])."""
    lookups = [(pkg, ver, "")]
    release = ""
    if not c.purl:
        return release, lookups
    try:
        p = PackageURL.parse(c.purl)
    except PurlError:
        return release, lookups
    if p.type not in ("deb", "rpm", "apk"):
        return release, lookups
    release = V.distro_release(p.qualifiers.get("distro", ""))
    src = source_package(p)
    if src and src[0].lower() != pkg.lower():
        lookups.append((src[0], src[1] or ver, f" (source package {src[0]})"))
    elif src and src[1] and src[1] != ver:
        lookups.append((src[0], src[1], f" (source version {src[1]})"))
    return release, lookups


def source_package(p: PackageURL) -> tuple[str, str] | None:
    """(source name, source version or '') from the purl ``upstream`` qualifier (Syft/Trivy style:
    ``upstream=openssl``, ``upstream=openssl@3.0.11-1``, RPM ``upstream=openssl-3.0.7-24.el9.src.rpm``)."""
    up = (p.qualifiers.get("upstream") or "").strip()
    if not up or len(up) > 300:
        return None
    if p.type == "rpm" and up.endswith(".src.rpm"):
        m = _SRPM.match(up)
        if m:
            return m["name"], (f"{p.qualifiers['epoch']}:" if p.qualifiers.get("epoch") else "") + m["ver"]
        return None
    name, _, sver = up.partition("@")
    if not name:
        return None
    name, _, paren = name.partition(" ")     # dpkg "Source: name (version)"
    if not sver and paren.startswith("(") and paren.endswith(")"):
        sver = paren[1:-1]
    return name, sver


# =================================================================== risk ===
def risk_score(v: Vuln, asset: Asset, confidence: float = 1.0) -> tuple[float, str, list[dict[str, Any]]]:
    """Transparent 0..100 priority: (40·CVSS/10 + 25·EPSS + 20·KEV + 5·ransomware + 10·exposure) ×
    criticality multiplier × match confidence (floor 0.5); then "KEV first, then EPSS" floors: a KEV entry is
    at least P1 (70) on an internet/partner/DMZ or high/critical asset and at least P2 (50) elsewhere, an EPSS
    probability >= ``EPSS_FLOOR`` at least P2."""
    expl: list[dict[str, Any]] = []
    if v.cvss_score is not None:
        c = float(v.cvss_score)
        expl.append({"factor": "cvss", "value": c, "points": round(4 * c, 2),
                     "detail": f"CVSS {v.cvss_version} base score {c}"})
    elif v.severity in SEV_DEFAULT:
        c = SEV_DEFAULT[v.severity]
        expl.append({"factor": "cvss", "value": None, "points": round(4 * c, 2),
                     "detail": f"no CVSS score; source severity '{v.severity}' counted as {c}"})
    else:
        c = 5.0
        expl.append({"factor": "cvss", "value": None, "points": 20.0, "detail": "severity unknown; neutral 5.0 assumed"})
    pts = 4 * c
    if v.epss is not None:
        p = 25 * float(v.epss)
        expl.append({"factor": "epss", "value": v.epss, "points": round(p, 2),
                     "detail": f"EPSS {v.epss:.4f} (percentile {float(v.epss_percentile or 0):.3f}, {v.epss_date})"})
        pts += p
    else:
        expl.append({"factor": "epss", "value": None, "points": 0, "detail": "no EPSS score known"})
    if v.kev:
        pts += 20
        expl.append({"factor": "kev", "value": True, "points": 20,
                     "detail": f"in CISA KEV since {v.kev_date_added} (due {v.kev_due_date or 'n/a'})"})
        if (v.kev_ransomware or "").lower() == "known":
            pts += 5
            expl.append({"factor": "ransomware", "value": True, "points": 5, "detail": "known ransomware campaign use"})
    ex = EXPOSURE.get(asset.exposure or "internal", 0.0)
    if ex:
        pts += 10 * ex
        expl.append({"factor": "exposure", "value": asset.exposure, "points": 10 * ex,
                     "detail": f"asset exposure '{asset.exposure}'"})
    mult = CRITICALITY.get(asset.criticality or "medium", 0.8)
    expl.append({"factor": "criticality", "value": asset.criticality, "multiplier": mult,
                 "detail": f"asset criticality '{asset.criticality}' ×{mult}"})
    cm = max(0.5, min(1.0, confidence))
    if cm < 1.0:
        expl.append({"factor": "confidence", "value": confidence, "multiplier": cm,
                     "detail": f"match confidence {confidence:.2f}"})
    score = round(min(100.0, pts * mult * cm), 1)
    # "KEV first, then EPSS": known exploitation outranks a high CVSS score alone (CISA BOD 22-01, the
    # exploitation decision point of SSVC). Floors only apply to reasonably confident matches.
    floor, why = 0.0, ""
    if confidence >= FLOOR_MIN_CONFIDENCE:
        reachable = (asset.exposure or "internal") in ("internet", "partner", "dmz") or \
            (asset.criticality or "medium") in ("high", "critical")
        if v.kev:
            floor, why = (70.0, "known exploited (CISA KEV) on an exposed or high-criticality asset") if reachable \
                else (50.0, "known exploited (CISA KEV)")
        elif v.epss is not None and float(v.epss) >= EPSS_FLOOR:
            floor, why = 50.0, f"EPSS {float(v.epss):.2f} >= {EPSS_FLOOR} (likely exploitation within 30 days)"
    if score < floor:
        expl.append({"factor": "floor", "value": floor, "detail": f"priority raised to {floor:g}: {why}"})
        score = floor
    label = "P1" if score >= 70 else "P2" if score >= 50 else "P3" if score >= 30 else "P4"
    return score, label, expl


def remediation(v: Vuln, comp: Component | None = None, fixed: list[str] | None = None) -> dict[str, Any]:
    """Advice strictly from data: fixed versions (OSV/GHSA), NVD/CNA references tagged Patch / Vendor Advisory /
    Mitigation, KEV required action + due date. Never invented."""
    out: dict[str, Any] = {"fixed_versions": [], "patch_references": [], "advisories": [], "mitigations": [],
                           "kev_required_action": v.kev_required_action or "", "kev_due_date": v.kev_due_date or "",
                           "summary": ""}
    fx = list(fixed or [])
    if comp is not None and not fx:
        pkg = (comp.package_name or "").lower()
        fx = [f["version"] for f in v.fixed or [] if pkg and (f.get("package") or "").lower() == pkg]
    if not fx and comp is None:
        fx = [f"{f['package']} {f['version']}" for f in v.fixed or []]
    out["fixed_versions"] = list(dict.fromkeys(fx))
    for r in v.references or []:
        tags = {t.lower() for t in r.get("tags") or []}
        item = {"url": r["url"], "tags": r.get("tags") or []}
        if tags & {"patch", "fix"}:
            out["patch_references"].append(item)
        elif tags & {"vendor advisory", "vendor-advisory", "third party advisory"}:
            out["advisories"].append(item)
        elif tags & {"mitigation"}:
            out["mitigations"].append(item)
    parts = []
    if out["fixed_versions"]:
        scheme = V.scheme_for_ecosystem(comp.ecosystem if comp else "")
        try:
            ordered = sorted(out["fixed_versions"], key=V.sort_key(scheme)) if comp is not None else out["fixed_versions"]
        except Exception:  # noqa: BLE001
            ordered = out["fixed_versions"]
        cur = comp.version if comp is not None else ""
        nxt = next((f for f in ordered if cur and V.compare(f, cur, scheme) > 0), None) if comp is not None else None
        parts.append(f"Upgrade to a fixed version ({', '.join(ordered[:6])})"
                     + (f"; nearest fix above {cur}: {nxt}" if nxt else "") + ".")
    if out["patch_references"]:
        parts.append(f"{len(out['patch_references'])} patch reference(s) published.")
    if out["advisories"]:
        parts.append(f"{len(out['advisories'])} vendor/third-party advisory reference(s).")
    if v.kev and v.kev_required_action:
        parts.append(f"CISA KEV required action: {v.kev_required_action}"
                     + (f" (due {v.kev_due_date})" if v.kev_due_date else ""))
    out["summary"] = " ".join(parts) or "No fix or patch information is known in the local database for this vulnerability."
    out["known"] = bool(parts)
    return out


def run(session: Session, asset_ids: list[int] | None = None, *, fuzzy: bool = True) -> dict[str, Any]:
    """Re-evaluate matches for the given assets (all if None). Keeps analyst status/notes; matches that no
    longer apply become inactive and – if still open – auto-remediated with a note."""
    m = Matcher(session, fuzzy=fuzzy)
    q = select(Component)
    if asset_ids:
        q = q.where(Component.asset_id.in_(asset_ids))
    comps = list(session.execute(q).scalars())
    assets = {a.id: a for a in session.execute(select(Asset)).scalars()}
    stats = {"components": len(comps), "unversioned": 0, "new": 0, "updated": 0, "resolved": 0, "active": 0}
    now = utcnow()
    new_ids: list[int] = []
    for c in comps:
        if not (c.version or "").strip():
            stats["unversioned"] += 1
        cands = {cd.vuln_pk: cd for cd in m.candidates(c)}
        existing = {x.vuln_pk: x for x in session.execute(select(Match).where(Match.component_id == c.id)).scalars()}
        for pk, cd in cands.items():
            v = session.get(Vuln, pk)
            if v is None or v.withdrawn or v.status == "REJECTED":
                continue
            score, label, expl = risk_score(v, assets[c.asset_id], cd.confidence)
            fx = cd.fixed or [f["version"] for f in v.fixed or []
                              if (f.get("package") or "").lower() == (c.package_name or "").lower() and c.package_name]
            mt = existing.get(pk)
            if mt is None:
                mt = Match(component_id=c.id, asset_id=c.asset_id, vuln_pk=pk, vuln_id=v.vuln_id, status="open",
                           first_detected=now, notes="", assignee="", due_date=v.kev_due_date or "")
                session.add(mt)
                stats["new"] += 1
                session.flush()
                new_ids.append(mt.id)
            else:
                stats["updated"] += 1
                if not mt.active and mt.status == "remediated" and mt.status_changed_by == "system":
                    mt.status, mt.resolved_at = "open", None
            mt.vuln_id, mt.active, mt.method, mt.reason, mt.confidence = v.vuln_id, True, cd.method, cd.reason[:4000], cd.confidence
            mt.priority_score, mt.priority_label, mt.risk_explanation = score, label, expl
            mt.fixed_versions, mt.last_evaluated = list(dict.fromkeys(fx))[:50], now
            if apply_vex(mt, vex_statement(c, v), now):
                stats["vex"] = stats.get("vex", 0) + 1
            stats["active"] += 1
        for pk, mt in existing.items():
            if pk not in cands and mt.active:
                mt.active = False
                mt.last_evaluated = now
                if mt.status == "open":
                    mt.status, mt.resolved_at, mt.status_changed_by = "remediated", now, "system"
                    mt.notes = ((mt.notes + "\n") if mt.notes else "") + \
                        f"[{now:%Y-%m-%d}] auto-resolved: component no longer matches (version changed or advisory updated)"
                stats["resolved"] += 1
    stats["new_match_ids"] = new_ids
    return stats


# ==================================================================== VEX ===
def vex_statement(c: Component, v: Vuln) -> dict[str, Any] | None:
    """The VEX statement stored on the component (``meta["vex"]``, see ``VulnIntelService.import_vex``) for this
    vulnerability, looked up by its id and every alias (a GHSA statement applies to the merged CVE record)."""
    vx = (c.meta or {}).get("vex") or {}
    if not isinstance(vx, dict) or not vx:
        return None
    for key in [v.vuln_id, *(v.aliases or [])]:
        st = vx.get(str(key).upper())
        if isinstance(st, dict):
            return st
    return None


def apply_vex(mt: Match, st: dict[str, Any] | None, now: Any) -> bool:
    """Set the match status from a VEX statement. Analyst decisions win: only open matches, or matches whose
    status VEX set before, are changed. Returns True when the status changed."""
    if not st or not (mt.status == "open" or mt.status_changed_by == "vex"):
        return False
    status = {"not_affected": "false_positive", "fixed": "remediated"}.get(st.get("status", ""), "open")
    if status == mt.status:
        return False
    if status == "open" and mt.status_changed_by != "vex":
        return False
    mt.status, mt.status_changed_by = status, "vex"
    mt.resolved_at = now if status != "open" else None
    detail = " - ".join(x for x in (st.get("justification"), st.get("detail")) if x)
    mt.notes = ((mt.notes + "\n") if mt.notes else "") + \
        f"[{now:%Y-%m-%d}] VEX ({st.get('format', 'vex')}) {st.get('status')}" + (f": {detail}" if detail else "")
    mt.notes = mt.notes[-10000:]
    return True


def today() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")

"""ROR – Research Organization Registry (universities, research institutes, funders, labs, hospitals …).

API v2 (https://ror.readme.io/docs/rest-api, server source https://github.com/ror-community/ror-api):

* ``GET https://api.ror.org/v2/organizations?query=…&page=N&filter=locations.geonames_details.country_code:GB``
  → ``{"number_of_results", "time_taken", "items": [record…], "meta": {…}}`` (20 records per page)
* ``GET https://api.ror.org/v2/organizations?affiliation=<raw affiliation string>`` → affiliation matching:
  ``{"number_of_results", "items": [{"substring", "score", "matching_type", "chosen", "organization"}]}``
* ``GET https://api.ror.org/v2/organizations/<ror id>`` → one record (schema v2: ``names``, ``types``,
  ``status``, ``established``, ``links``, ``domains``, ``locations[].geonames_details``, ``external_ids``
  (ISNI, FundRef, Wikidata, GRID), ``relationships`` (parent/child/related/successor/predecessor))

Validation errors are returned as ``{"errors": [...]}`` (sometimes with HTTP 200). No key. A free, non-secret
**client ID** (``Client-Id`` header) raises the rate limit from 50 to 2000 requests per 5 minutes; the
connector paces itself to stay below whichever limit applies. Data CC0 1.0. Organisation data only.
"""

from __future__ import annotations

import re
from typing import Any

from ...platform.connectors import CredentialField
from ..records import Address, OrgBundle, OrgRecord, OrgRef, RelationshipRecord, dedupe, normalize_identifier
from .._util import clean, safe_http_url, to_float, valid_coords
from .base import ResearchConnector, ResearchError, ResearchInputError

API = "https://api.ror.org/v2/organizations"
_CROCKFORD = "0123456789abcdefghjkmnpqrstvwxyz"
_ROR_RE = re.compile(r"^0([0-9a-hjkmnp-tv-z]{6})([0-9]{2})$")
_PAGE_SIZE = 20                      # fixed by the ROR API
_MAX_PAGES = 5

#: ROR relationship types → our relationship kind and direction (parent → child)
_REL = {"parent": ("parent_organization", "other_is_parent"), "child": ("parent_organization", "self_is_parent"),
        "related": ("associated", "self_is_parent"), "successor": ("associated", "self_is_parent"),
        "predecessor": ("associated", "other_is_parent")}
_EXTERNAL = {"wikidata": "wikidata_qid", "grid": "grid", "isni": "isni", "fundref": "fundref"}


def ror_suffix(value: Any) -> str:
    """Validate a ROR id (bare ``0abcde12`` or ``https://ror.org/0abcde12``) incl. its checksum → suffix."""
    canon = normalize_identifier("ror", value)
    if not canon:
        raise ResearchInputError(f"invalid ROR id {value!r}")
    suffix = canon.rsplit("/", 1)[-1]
    m = _ROR_RE.match(suffix)
    if not m:
        raise ResearchInputError(f"invalid ROR id {value!r}")
    n = 0
    for ch in m.group(1):
        n = n * 32 + _CROCKFORD.index(ch)
    # checksum as in ror-community/ror-api generaterorid.py (ISO 7064 mod 97-10, from datacite/base32-url)
    if int(m.group(2)) != 98 - ((n * 100) % 97):
        raise ResearchInputError(f"ROR id {value!r} has an invalid checksum")
    return suffix


class RorConnector(ResearchConnector):
    name = "ror"
    label = "ROR (Research Organization Registry)"
    category = "research"
    description = ("Research organisations worldwide: names, types, locations, websites, parent/child "
                   "relationships and Wikidata/GRID/ISNI/FundRef identifiers.")
    homepage = "https://ror.org/"
    docs_url = "https://ror.readme.io/docs/rest-api"
    credential_fields = [CredentialField("client_id", "Client ID (optional, not secret)", secret=False, required=False,
                                         help="Free registration at ror.org; raises the limit to 2000 requests / 5 min")]
    terms_note = ("Free, no key. Without a client ID ROR allows 50 requests per 5 minutes, with a free client ID "
                  "2000 per 5 minutes. Data CC0 1.0.")
    cache_ttl = 7 * 24 * 3600
    data_types = ["institution", "ownership", "location"]
    reliability = 0.85
    capabilities = ("search_organisations", "fetch_organisation")
    attribution = "Research Organization Registry (ROR), https://ror.org"
    license = "CC0 1.0"

    @property
    def rate_limit(self) -> float:  # type: ignore[override]
        # 50 / 300 s without a client ID → 0.15/s keeps a margin; 2000 / 300 s with one → 5/s
        return 5.0 if self._client_id() else 0.15

    def _client_id(self) -> str:
        try:
            v = clean(self.credential("client_id") or self.options.get("client_id", ""), 64)
        except Exception:  # noqa: BLE001 - secret store unavailable
            v = ""
        return v if re.fullmatch(r"[A-Za-z0-9]{8,64}", v) else ""

    def _headers(self) -> dict[str, str]:
        cid = self._client_id()
        return {"Client-Id": cid} if cid else {}

    def _get(self, url: str, params: dict | None = None, *, what: str = "", allow_404: bool = False) -> dict:
        data = self.request_json(url, params=params, headers=self._headers(), what=what, allow_404=allow_404)
        if data is None:
            return {}
        errs = data.get("errors")
        if errs:
            msg = "; ".join(clean(e, 200) for e in (errs if isinstance(errs, list) else [errs]))[:400]
            raise ResearchInputError(f"{self.label}: request rejected – {msg}")
        return data

    # ------------------------------------------------------------------ parse --
    def parse_record(self, d: dict) -> OrgRecord:
        rid = normalize_identifier("ror", d.get("id"))
        if not rid:
            raise ResearchError("ROR: record without a valid id")
        suffix = rid.rsplit("/", 1)[-1]
        url = f"{API}/{suffix}"
        names = [n for n in d.get("names") or [] if isinstance(n, dict) and clean(n.get("value"))]
        display = next((clean(n["value"]) for n in names if "ror_display" in (n.get("types") or [])), "")
        display = display or next((clean(n["value"]) for n in names if "label" in (n.get("types") or [])), "") or suffix
        org = OrgRecord(self.name, suffix, display, self.provenance(url), identifiers={"ror": rid},
                        verification=self.verification)
        org.aliases = dedupe(clean(n["value"]) for n in names if clean(n["value"]) != display)
        org.extra["acronyms"] = [clean(n["value"]) for n in names if "acronym" in (n.get("types") or [])]
        for x in d.get("external_ids") or []:
            if not isinstance(x, dict):
                continue
            scheme = _EXTERNAL.get(clean(x.get("type")).lower())
            vals = [x.get("preferred")] + list(x.get("all") or [])
            for v in vals:
                nv = normalize_identifier(scheme, v) if scheme else ""
                if nv:
                    org.identifiers.setdefault(scheme, nv)
                    break
        for loc in d.get("locations") or []:
            g = (loc or {}).get("geonames_details") if isinstance(loc, dict) else None
            if not isinstance(g, dict):
                continue
            c = valid_coords(to_float(g.get("lat")), to_float(g.get("lng")))
            a = Address("headquarters" if not org.addresses else "branch", [], city=clean(g.get("name")),
                        region=clean(g.get("country_subdivision_name")), country=clean(g.get("country_code")).upper(),
                        lat=c[0] if c else None, lon=c[1] if c else None)
            if not a.is_empty():
                org.addresses.append(a)
        if org.addresses:
            org.country = org.addresses[0].country
        org.websites = dedupe(safe_http_url(link.get("value")) for link in d.get("links") or []
                              if isinstance(link, dict) and link.get("type") == "website" and safe_http_url(link.get("value")))
        domains = [clean(x, 253).lower() for x in d.get("domains") or [] if clean(x)]
        if domains:
            org.identifiers["domain"] = domains[0]
            org.extra["domains"] = domains
        est = d.get("established")
        if isinstance(est, int) and 1000 <= est <= 2100:
            org.founded = f"{est:04d}"
        org.status = clean(d.get("status")).lower()        # active | inactive | withdrawn
        types = [clean(t).lower() for t in d.get("types") or [] if clean(t)]
        org.org_type = types[0] if types else "organization"
        org.extra["types"] = types
        admin = d.get("admin") or {}
        if isinstance(admin, dict):
            org.extra["last_modified"] = clean((admin.get("last_modified") or {}).get("date"))
        if org.status == "withdrawn":
            org.extra["warning"] = "ROR record withdrawn – see successor relationships"
        org.source_record = self.source_record(suffix, url, d)
        return org

    # ----------------------------------------------------------------- search --
    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        try:
            suffix = ror_suffix(q)
        except ResearchInputError:
            suffix = ""
        if suffix:
            return [self.fetch_organisation(suffix).organisation], 1     # type: ignore[list-item]
        params: dict[str, Any] = {"query": q}
        cc = (country or jurisdiction or "")[:2].upper()
        if cc.isalpha() and len(cc) == 2:
            params["filter"] = f"locations.geonames_details.country_code:{cc}"
        recs: list[OrgRecord] = []
        total: int | None = None
        for page in range(1, _MAX_PAGES + 1):
            params["page"] = page
            data = self._get(API, params)
            items = data.get("items") or []
            total = data.get("number_of_results") if isinstance(data.get("number_of_results"), int) else total
            for it in items:
                if isinstance(it, dict):
                    try:
                        recs.append(self.parse_record(it))
                    except ResearchError:
                        continue
            if len(recs) >= limit or len(items) < _PAGE_SIZE or (total is not None and page * _PAGE_SIZE >= total):
                break
        if state:
            st = state.casefold()
            recs = [r for r in recs if any(st in a.region.casefold() for a in r.addresses)]
        if city:
            c = city.casefold()
            recs = [r for r in recs if any(a.city.casefold() == c for a in r.addresses)]
        return recs[:limit], total

    def match_affiliation(self, affiliation: str) -> list[dict[str, Any]]:
        """ROR affiliation matching for a raw affiliation string (e.g. from a paper or an e-mail footer of an
        organisation). Returns candidates with ROR's own ``score``/``chosen`` flags; ``chosen`` is ROR's
        high-confidence match."""
        self.ensure_ready()
        text = clean(affiliation, 500)
        if not text:
            raise ResearchInputError("affiliation text is required")
        data = self._get(API, {"affiliation": text})
        out = []
        for it in data.get("items") or []:
            if not isinstance(it, dict) or not isinstance(it.get("organization"), dict):
                continue
            try:
                org = self.parse_record(it["organization"])
            except ResearchError:
                continue
            out.append({"organisation": org, "score": to_float(it.get("score")), "chosen": bool(it.get("chosen")),
                        "matching_type": clean(it.get("matching_type")), "substring": clean(it.get("substring"))})
        return out

    # ------------------------------------------------------------------ fetch --
    def fetch_organisation(self, source_id: str, **_: Any) -> OrgBundle:
        self.ensure_ready()
        suffix = ror_suffix(source_id)
        d = self._get(f"{API}/{suffix}", what=f"ROR id {suffix}")
        org = self.parse_record(d)
        bundle = OrgBundle(org)
        for rel in d.get("relationships") or []:
            if not isinstance(rel, dict):
                continue
            other_id = normalize_identifier("ror", rel.get("id"))
            mapping = _REL.get(clean(rel.get("type")).lower())
            if not other_id or not mapping:
                continue
            kind, direction = mapping
            other_suffix = other_id.rsplit("/", 1)[-1]
            other = OrgRef(clean(rel.get("label")) or other_suffix, {"ror": other_id}, self.name, other_suffix)
            rtype = clean(rel.get("type")).lower()
            parent, child = (other, org.ref()) if direction == "other_is_parent" else (org.ref(), other)
            bundle.relationships.append(RelationshipRecord(
                parent, child, kind, org.provenance, description=f"ROR relationship: {rtype}",
                verification=self.verification,
                source_record=self.source_record(f"{suffix}:{rtype}:{other_suffix}", org.provenance.url,
                                                 rel, entity_type="relationship")))
        if org.extra.get("warning"):
            bundle.warnings.append(org.extra["warning"])
        return bundle


__all__ = ["RorConnector", "ror_suffix"]

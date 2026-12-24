"""Official vulnerability data sources as platform connectors + their sync procedures.

Every sync is idempotent (content-hash upserts), resumable (cursor in ``vulnintel_sync_state`` saved after
each committed batch) and reports progress through a callback (the job context in background jobs).
"""

from __future__ import annotations

import datetime as _dt
from contextlib import closing
import json
import logging
from pathlib import Path
from typing import Any, Callable, Iterable

from sqlalchemy import select

from webcheck_pro.platform.connectors import Connector, CredentialField
from webcheck_pro.platform.db import utcnow
from webcheck_pro.platform.http import HttpError, HttpStatusError

from . import archives
from .fetch import download, get_with_backoff
from .models import Component, Cwe, SyncState
from .parsers import Advisory, FeedFormatError, iso
from .parsers import feeds as P
from .store import VulnStore

log = logging.getLogger(__name__)
Progress = Callable[[float, str], None]
BATCH = 500


class SyncError(RuntimeError):
    pass


def _noop(_f: float, _m: str) -> None:
    pass


# ================================================================ connectors ===
class _VulnConnector(Connector):
    category = "vulnerability"
    personal_data = False

    def opt(self, key: str, default: Any) -> Any:
        return self.options.get(key, default)


class NvdConnector(_VulnConnector):
    name = "nvd"
    label = "NIST National Vulnerability Database (CVE API 2.0)"
    homepage = "https://nvd.nist.gov/"
    docs_url = "https://nvd.nist.gov/developers/vulnerabilities"
    credential_fields = [CredentialField("api_key", "NVD API key", secret=True, required=False,
                                         help="Free key: https://nvd.nist.gov/developers/request-an-api-key "
                                              "(raises the limit from 5 to 50 requests per rolling 30 s)")]
    terms_note = ("Public API, no key required (5 requests / 30 s); with a free API key 50 requests / 30 s. "
                  "This product uses the NVD API but is not endorsed or certified by the NVD.")
    rate_limit = 5 / 30
    data_types = ["cve", "cvss", "cpe"]
    API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    PAGE = 2000
    WINDOW_DAYS = 120

    def client(self):
        key = self.credential("api_key")
        rate = 50 / 30 if key else 5 / 30
        return self.platform.http.client("nvd", rate=float(self.opt("rate", rate)),
                                         headers={"Accept": "application/json"}), ({"apiKey": key} if key else {})

    def page(self, params: dict[str, Any]) -> dict[str, Any]:
        self.ensure_ready()
        client, hdrs = self.client()
        r = get_with_backoff(client, self.opt("url", self.API), params=params, headers=hdrs,
                             base_delay=float(self.opt("backoff", 6.0)), timeout=60, deadline=900,
                             max_bytes=200_000_000)
        if r.status == 404 and params.get("cveId"):
            return {"vulnerabilities": [], "totalResults": 0, "startIndex": 0, "resultsPerPage": 0}
        r.raise_for_status()
        try:
            return r.json()
        except ValueError as e:
            raise FeedFormatError(f"NVD returned invalid JSON: {e}") from None

    def search_cpe(self, keyword: str, limit: int = 50) -> list[dict[str, Any]]:
        """Optional NVD CPE dictionary keyword search (for picking a component's CPE)."""
        self.ensure_ready()
        client, hdrs = self.client()
        r = get_with_backoff(client, self.CPE_API, params={"keywordSearch": keyword[:200],
                                                           "resultsPerPage": min(limit, 100)}, headers=hdrs)
        r.raise_for_status()
        return [{"cpe": p["cpe"].get("cpeName"), "title": next((t.get("title") for t in p["cpe"].get("titles") or []
                                                                 if t.get("lang") == "en"), ""),
                 "deprecated": p["cpe"].get("deprecated", False)} for p in r.json().get("products") or []]


class CveListConnector(_VulnConnector):
    name = "cvelist"
    label = "CVE List V5 (CVEProject/cvelistV5)"
    homepage = "https://www.cve.org/"
    docs_url = "https://github.com/CVEProject/cvelistV5"
    credential_fields = [CredentialField("github_token", "GitHub token (optional)", secret=True, required=False,
                                         help="Only raises GitHub API rate limits for locating release archives")]
    terms_note = "CVE® records, public; CVE Terms of Use https://www.cve.org/Legal/TermsOfUse."
    rate_limit = 5.0
    data_types = ["cve"]
    RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
    RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"

    @staticmethod
    def path_for(cve_id: str) -> str:
        _, year, num = cve_id.split("-")
        return f"cves/{year}/{num[:-3]}xxx/{cve_id}.json"

    def fetch(self, cve_id: str) -> dict[str, Any] | None:
        self.ensure_ready()
        r = self.http().get(self.opt("raw_base", self.RAW) + self.path_for(cve_id), timeout=30)
        if r.status == 404:
            return None
        r.raise_for_status()
        return r.json()

    def delta_log(self) -> list[dict[str, Any]]:
        self.ensure_ready()
        return self.http().get_json(self.opt("raw_base", self.RAW) + "cves/deltaLog.json", max_bytes=100_000_000)

    def bulk_url(self) -> str:
        if self.opt("bulk_url", ""):
            return self.opt("bulk_url", "")
        tok = self.credential("github_token")
        hdrs = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {tok}"} if tok else {})}
        rel = self.http().get_json(self.RELEASES, headers=hdrs)
        for a in rel.get("assets") or []:
            if str(a.get("name", "")).endswith("_all_CVEs_at_midnight.zip.zip"):
                return a["browser_download_url"]
        raise SyncError("latest cvelistV5 release has no '*_all_CVEs_at_midnight.zip.zip' asset")


class CweConnector(_VulnConnector):
    name = "cwe"
    label = "MITRE CWE (Common Weakness Enumeration)"
    homepage = "https://cwe.mitre.org/"
    docs_url = "https://cwe.mitre.org/data/downloads.html"
    terms_note = "Free; CWE Terms of Use https://cwe.mitre.org/about/termsofuse.html."
    rate_limit = 1.0
    data_types = ["cwe"]
    URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"


class EpssConnector(_VulnConnector):
    name = "epss"
    label = "FIRST EPSS (Exploit Prediction Scoring System)"
    homepage = "https://www.first.org/epss/"
    docs_url = "https://www.first.org/epss/api"
    terms_note = "Free; EPSS data by FIRST.org (https://www.first.org/epss/user-guide)."
    rate_limit = 1.0
    data_types = ["epss"]
    CSV = "https://epss.cyentia.com/epss_scores-current.csv.gz"
    API = "https://api.first.org/data/v1/epss"

    def query(self, cves: list[str]) -> list[dict[str, Any]]:
        self.ensure_ready()
        out: list[dict[str, Any]] = []
        for i in range(0, len(cves), 100):
            data = self.http().get_json(self.opt("api_url", self.API), params={"cve": ",".join(cves[i:i + 100])})
            out.extend(P.parse_epss_api(data)[0])
        return out


class KevConnector(_VulnConnector):
    name = "kev"
    label = "CISA Known Exploited Vulnerabilities catalog"
    homepage = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    docs_url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    terms_note = "Public domain (US Government). Falls back to the official GitHub mirror cisagov/kev-data."
    rate_limit = 1.0
    data_types = ["kev"]
    URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    MIRROR = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


class OsvConnector(_VulnConnector):
    name = "osv"
    label = "OSV.dev open source vulnerabilities"
    homepage = "https://osv.dev/"
    docs_url = "https://google.github.io/osv.dev/data/"
    terms_note = "Free (CC-BY 4.0 aggregate; individual advisories under their source licences)."
    rate_limit = 5.0
    data_types = ["advisory"]
    BUCKET = "https://storage.googleapis.com/osv-vulnerabilities/"
    API = "https://api.osv.dev/v1/"

    def record(self, ecosystem: str, vid: str) -> dict[str, Any] | None:
        self.ensure_ready()
        r = self.http().get(self.opt("bucket", self.BUCKET) + f"{ecosystem}/{vid}.json", timeout=30)
        if r.status == 404:
            return None
        r.raise_for_status()
        return r.json()

    def query_batch(self, queries: list[dict[str, Any]]) -> list[list[str]]:
        """api.osv.dev ``/v1/querybatch`` – ``[{"package": {"purl": ...}}|{"package": {...}, "version": ...}]``
        -> list of vulnerability id lists (one per query)."""
        self.ensure_ready()
        out: list[list[str]] = []
        for i in range(0, len(queries), 1000):
            r = self.http().post(self.opt("api", self.API) + "querybatch", json={"queries": queries[i:i + 1000]})
            r.raise_for_status()
            out.extend([[v["id"] for v in (res or {}).get("vulns") or []] for res in r.json().get("results") or []])
        return out

    def vuln(self, vid: str) -> dict[str, Any]:
        self.ensure_ready()
        return self.http().get_json(self.opt("api", self.API) + f"vulns/{vid}")


class GhsaConnector(_VulnConnector):
    name = "ghsa"
    label = "GitHub Security Advisories"
    homepage = "https://github.com/advisories"
    docs_url = "https://docs.github.com/en/rest/security-advisories/global-advisories"
    credential_fields = [CredentialField("token", "GitHub token (optional)", secret=True, required=False,
                                         help="Fine-grained token without scopes; raises the REST limit from 60 to "
                                              "5,000 requests/hour")]
    terms_note = "GitHub Advisory Database is CC-BY 4.0 (github/advisory-database)."
    rate_limit = 1.0
    data_types = ["advisory"]
    API = "https://api.github.com/advisories"
    RAW = "https://raw.githubusercontent.com/github/advisory-database/main/"

    def _headers(self) -> dict[str, str]:
        tok = self.credential("token")
        return {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                **({"Authorization": f"Bearer {tok}"} if tok else {})}

    def pages(self, params: dict[str, Any]) -> Iterable[list[dict[str, Any]]]:
        self.ensure_ready()
        url: str | None = self.opt("api", self.API)
        first = True
        while url:
            r = self.http().get(url, params=params if first else None, headers=self._headers(), timeout=60)
            first = False
            if r.status in (403, 429) and r.headers.get("x-ratelimit-remaining") == "0":
                raise SyncError("GitHub API rate limit exhausted – configure a token for the ghsa connector")
            r.raise_for_status()
            yield r.json()
            url = _next_link(r.headers.get("link", ""))

    def repo_file(self, path: str) -> dict[str, Any]:
        """One OSV-format file from github/advisory-database (e.g. advisories/github-reviewed/...json)."""
        self.ensure_ready()
        if ".." in path or path.startswith("/"):
            raise ValueError("invalid advisory path")
        return self.http().get_json(self.RAW + path)


def _next_link(link: str) -> str | None:
    for part in link.split(","):
        seg = part.split(";")
        if len(seg) >= 2 and 'rel="next"' in seg[1]:
            return seg[0].strip().strip("<>")
    return None


CONNECTORS = (NvdConnector, CveListConnector, CweConnector, EpssConnector, KevConnector, OsvConnector, GhsaConnector)


# ================================================================= sync state ===
class StateStore:
    def __init__(self, platform: Any):
        self.platform = platform

    def get(self, source: str) -> SyncState:
        with self.platform.db.session_scope(readonly=True) as s:
            st = s.get(SyncState, source)
            return st if st is not None else SyncState(source=source, cursor={}, etag="", last_modified_header="",
                                                       last_error="", last_stats={})

    def save(self, source: str, **kw: Any) -> None:
        with self.platform.db.session_scope() as s:
            st = s.get(SyncState, source)
            if st is None:
                st = SyncState(source=source, cursor={}, etag="", last_modified_header="", last_error="",
                               last_stats={})
                s.add(st)
            for k, v in kw.items():
                setattr(st, k, v)

    def all(self) -> list[dict[str, Any]]:
        with self.platform.db.session_scope(readonly=True) as s:
            return [{"source": r.source, "cursor": r.cursor, "last_success": r.last_success,
                     "last_attempt": r.last_attempt, "last_error": r.last_error, "last_stats": r.last_stats}
                    for r in s.execute(select(SyncState).order_by(SyncState.source)).scalars()]


# ==================================================================== syncers ===
class Syncer:
    def __init__(self, platform: Any, progress: Progress | None = None, check_cancelled: Callable[[], None] | None = None):
        self.platform = platform
        self.store = VulnStore(platform)
        self.state = StateStore(platform)
        self.progress = progress or _noop
        self.check = check_cancelled or (lambda: None)
        self.tmp_dir = Path(platform.paths.cache_dir) / "vulnintel"

    def conn(self, name: str) -> Any:
        c = self.platform.connectors.get(name)
        c.ensure_ready()
        return c

    def _upsert(self, advs: list[Advisory], totals: dict[str, int]) -> None:
        if not advs:
            return
        with self.platform.db.session_scope() as s:
            st = self.store.upsert(s, advs)
        for k, v in st.items():
            totals[k] = totals.get(k, 0) + v

    def run(self, source: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        fn = getattr(self, f"sync_{source}", None)
        if fn is None:
            raise SyncError(f"unknown source {source!r}")
        payload = payload or {}
        key = source if source != "osv" else "osv"
        self.state.save(key, last_attempt=utcnow())
        try:
            stats = fn(payload)
        except Exception as e:
            self.state.save(key, last_error=f"{type(e).__name__}: {e}"[:4000])
            raise
        if isinstance(stats, dict) and stats.get("skipped"):
            log.warning("vulnintel sync %s: skipped %d malformed record(s)", source, stats["skipped"])
        self.state.save(key, last_success=utcnow(), last_error="", last_stats=stats)
        return stats

    # ------------------------------------------------------------- NVD --
    def sync_nvd(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("nvd")
        totals: dict[str, int] = {"pages": 0}
        if payload.get("cve_ids"):
            for cid in payload["cve_ids"]:
                advs, meta = P.parse_nvd_page(conn.page({"cveId": cid}))
                totals["skipped"] = totals.get("skipped", 0) + int(meta.get("skipped") or 0)
                self._upsert(advs, totals)
            return totals
        st = self.state.get("nvd")
        cursor = dict(st.cursor or {})
        started = cursor.get("run_started") or utcnow().strftime("%Y-%m-%dT%H:%M:%S")
        cursor["run_started"] = started
        per_page = int(payload.get("results_per_page") or conn.PAGE)
        windows: list[tuple[str | None, str | None]]
        if cursor.get("last_modified") and not payload.get("full"):
            start = _dt.datetime.fromisoformat(cursor["last_modified"])
            end = _dt.datetime.fromisoformat(started)
            windows = []
            while start < end:
                w_end = min(start + _dt.timedelta(days=conn.WINDOW_DAYS), end)
                windows.append((start.strftime("%Y-%m-%dT%H:%M:%S.000"), w_end.strftime("%Y-%m-%dT%H:%M:%S.000")))
                start = w_end
        else:
            windows = [(None, None)]
        w_idx = int(cursor.get("window", 0))
        for wi, (ws, we) in enumerate(windows):
            if wi < w_idx:
                continue
            idx = int(cursor.get("start_index", 0)) if wi == w_idx else 0
            while True:
                self.check()
                params: dict[str, Any] = {"resultsPerPage": per_page, "startIndex": idx}
                if ws:
                    params.update(lastModStartDate=ws, lastModEndDate=we)
                data = conn.page(params)
                advs, meta = P.parse_nvd_page(data)
                skipped = int(meta.get("skipped") or 0)
                totals["skipped"] = totals.get("skipped", 0) + skipped
                self._upsert(advs, totals)
                totals["pages"] += 1
                total = int(meta.get("totalResults") or 0)
                idx += int(meta.get("resultsPerPage") or (len(advs) + skipped) or per_page)
                cursor.update(window=wi, start_index=idx)
                self.state.save("nvd", cursor=dict(cursor))
                frac = (wi + min(1.0, idx / total if total else 1.0)) / len(windows)
                self.progress(frac, f"NVD window {wi + 1}/{len(windows)}: {min(idx, total)}/{total}")
                if idx >= total or not (advs or skipped):
                    break
        self.state.save("nvd", cursor={"last_modified": started})
        return totals

    # --------------------------------------------------------- CVE list --
    def sync_cvelist(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("cvelist")
        totals: dict[str, int] = {"fetched": 0}
        if payload.get("cve_ids"):
            advs = []
            for cid in payload["cve_ids"]:
                rec = conn.fetch(cid)
                if rec:
                    a = _parse_or_skip(P.parse_cve5, rec, totals)
                    if a:
                        advs.append(a)
                        totals["fetched"] += 1
            self._upsert(advs, totals)
            return totals
        st = self.state.get("cvelist")
        since = (st.cursor or {}).get("fetch_time")
        if not since or payload.get("full"):
            return self._cvelist_bulk(conn, totals)
        log_ = conn.delta_log()
        oldest = min((e.get("fetchTime", "") for e in log_), default="")
        if oldest and since < oldest:
            return self._cvelist_bulk(conn, totals)   # cursor older than the 30-day delta log
        ids: dict[str, None] = {}
        newest = since
        for e in log_:
            if e.get("fetchTime", "") <= since:
                continue
            newest = max(newest, e["fetchTime"])
            for item in (e.get("new") or []) + (e.get("updated") or []):
                if item.get("cveId"):
                    ids[item["cveId"]] = None
        batch: list[Advisory] = []
        for i, cid in enumerate(ids):
            self.check()
            rec = conn.fetch(cid)
            if rec:
                a = _parse_or_skip(P.parse_cve5, rec, totals)
                if a:
                    batch.append(a)
                    totals["fetched"] += 1
            if len(batch) >= BATCH:
                self._upsert(batch, totals)
                batch = []
            self.progress((i + 1) / max(1, len(ids)), f"CVE List delta {i + 1}/{len(ids)}")
        self._upsert(batch, totals)
        self.state.save("cvelist", cursor={"fetch_time": newest})
        return totals

    def _cvelist_bulk(self, conn: CveListConnector, totals: dict[str, int]) -> dict[str, Any]:
        started = utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
        url = conn.bulk_url()
        dl = download(conn.http(), url, dest_dir=self.tmp_dir, max_bytes=4 * 1024 ** 3)
        inner = None
        members = None
        try:
            assert dl.path is not None
            inner = archives.spool_member(dl.path, lambda n: n.endswith(".zip"), tmp_dir=self.tmp_dir)
            src = inner or dl.path
            batch: list[Advisory] = []
            members = archives.iter_zip(src, name_filter=lambda n: "/CVE-" in n and n.endswith(".json"))
            for name, data in members:
                self.check()
                a = _parse_or_skip(lambda d: P.parse_cve5(json.loads(d)), data, totals)
                if a:
                    batch.append(a)
                    totals["fetched"] += 1
                if len(batch) >= BATCH:
                    self._upsert(batch, totals)
                    batch = []
                    self.progress(0.5, f"CVE List bulk: {totals['fetched']} records")
            self._upsert(batch, totals)
        finally:
            if members is not None:
                members.close()     # release the zip file handle before deleting it (Windows)
            dl.cleanup()
            if inner:
                inner.unlink(missing_ok=True)
        self.state.save("cvelist", cursor={"fetch_time": started})
        return totals

    # -------------------------------------------------------------- CWE --
    def sync_cwe(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("cwe")
        st = self.state.get("cwe")
        dl = download(conn.http(), conn.opt("url", conn.URL), dest_dir=self.tmp_dir, max_bytes=200_000_000,
                      etag=None if payload.get("full") else (st.etag or None))
        if dl.not_modified:
            return {"not_modified": True}
        try:
            assert dl.path is not None
            raw = dl.path.read_bytes()
        finally:
            dl.cleanup()
        xml = None
        if raw[:2] == b"PK":
            with closing(archives.iter_zip(raw, name_filter=lambda n: n.lower().endswith(".xml"),
                                           limits=archives.ArchiveLimits(max_member_bytes=500_000_000))) as members:
                for _name, data in members:
                    xml = data
                    break
        else:
            xml = raw
        if not xml:
            raise FeedFormatError("CWE download contained no XML file")
        n = self.import_cwe_xml(xml)
        self.state.save("cwe", etag=dl.etag or "")
        return {"cwe": n}

    def import_cwe_xml(self, xml: bytes) -> int:
        recs = {r["cwe_id"]: r for r in P.iter_cwe_xml(xml)}
        children: dict[str, list[str]] = {}
        for r in recs.values():
            for p in r["parents"]:
                children.setdefault(p, []).append(r["cwe_id"])
        with self.platform.db.session_scope() as s:
            for cid, r in recs.items():
                row = s.get(Cwe, cid) or Cwe(cwe_id=cid)
                for k in ("name", "kind", "abstraction", "status", "description", "extended_description",
                          "likelihood", "mitigations", "consequences", "parents"):
                    setattr(row, k, r.get(k))
                row.children = sorted(children.get(cid, []))
                s.add(row)
        return len(recs)

    # ------------------------------------------------------------- EPSS --
    def sync_epss(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("epss")
        if payload.get("cves"):
            rows = conn.query(list(payload["cves"]))
            with self.platform.db.session_scope() as s:
                n = self.store.upsert_epss(s, rows)
                self.store.apply_epss(s)
            return {"epss": n, "mode": "api"}
        st = self.state.get("epss")
        try:
            dl = download(conn.http(), conn.opt("csv_url", conn.CSV), dest_dir=self.tmp_dir, max_bytes=300_000_000,
                          etag=None if payload.get("full") else (st.etag or None))
        except HttpError as e:
            log.warning("EPSS CSV download failed (%s); falling back to the API", e)
            return self._epss_api(conn)
        if dl.not_modified:
            return {"not_modified": True}
        try:
            assert dl.path is not None
            text = archives.maybe_gunzip(dl.path.read_bytes()).decode("utf-8", errors="replace")
        finally:
            dl.cleanup()
        n = self.import_epss_csv(text)
        self.state.save("epss", etag=dl.etag or "")
        return {"epss": n, "mode": "csv"}

    def import_epss_csv(self, text: str) -> int:
        meta, rows = P.iter_epss_csv(text)
        n = 0
        batch: list[dict[str, Any]] = []
        for r in rows:
            batch.append(r)
            if len(batch) >= 5000:
                with self.platform.db.session_scope() as s:
                    n += self.store.upsert_epss(s, batch)
                batch = []
                self.check()
        with self.platform.db.session_scope() as s:
            n += self.store.upsert_epss(s, batch)
            self.store.apply_epss(s)
        return n

    def _epss_api(self, conn: EpssConnector) -> dict[str, Any]:
        offset, n = 0, 0
        while True:
            self.check()
            data = conn.http().get_json(conn.opt("api_url", conn.API), params={"offset": offset, "limit": 10000})
            rows, meta = P.parse_epss_api(data)
            with self.platform.db.session_scope() as s:
                n += self.store.upsert_epss(s, rows)
            offset += len(rows)
            total = int(meta.get("total") or 0)
            self.progress(min(1.0, offset / total) if total else 1.0, f"EPSS {offset}/{total}")
            if not rows or offset >= total:
                break
        with self.platform.db.session_scope() as s:
            self.store.apply_epss(s)
        return {"epss": n, "mode": "api"}

    # -------------------------------------------------------------- KEV --
    def sync_kev(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("kev")
        st = self.state.get("kev")
        urls = [conn.opt("url", conn.URL), conn.opt("mirror_url", conn.MIRROR)]
        last_err: Exception | None = None
        for url in urls:
            hdrs = {"Accept": "application/json"}
            if st.etag and not payload.get("full") and (st.cursor or {}).get("url") == url:
                hdrs["If-None-Match"] = st.etag
            try:
                r = conn.http().get(url, headers=hdrs, timeout=60, max_bytes=100_000_000)
            except HttpError as e:
                last_err = e
                continue
            if r.status == 304:
                return {"not_modified": True, "url": url}
            if not r.ok:
                last_err = HttpStatusError(r)
                continue
            advs, meta = P.parse_kev(r.json())
            totals: dict[str, Any] = {"entries": len(advs), "url": url, "catalogVersion": meta.get("catalogVersion"),
                                      "skipped": int(meta.get("skipped") or 0)}
            for i in range(0, len(advs), BATCH):
                self.check()
                self._upsert(advs[i:i + BATCH], totals)
                self.progress((i + BATCH) / max(1, len(advs)), "KEV catalog")
            self.state.save("kev", etag=r.headers.get("etag") or "", cursor={"url": url,
                                                                          "catalogVersion": meta.get("catalogVersion")})
            return totals
        raise SyncError(f"KEV catalog unavailable from all URLs: {last_err}")

    # -------------------------------------------------------------- OSV --
    def inventory_ecosystems(self) -> list[str]:
        with self.platform.db.session_scope(readonly=True) as s:
            return sorted({e for (e,) in s.execute(select(Component.ecosystem).distinct()) if e})

    def sync_osv(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("osv")
        ecos = payload.get("ecosystems") or conn.opt("ecosystems", None) or self.inventory_ecosystems()
        if isinstance(ecos, str):
            ecos = [e.strip() for e in ecos.split(",") if e.strip()]
        totals: dict[str, Any] = {"ecosystems": list(ecos)}
        for i, eco in enumerate(ecos):
            self.check()
            self.progress(i / max(1, len(ecos)), f"OSV {eco}")
            if payload.get("ids"):
                advs = [a for a in (_parse_or_skip(P.parse_osv, r, totals)
                                    for r in (conn.record(eco, vid) for vid in payload["ids"]) if r) if a]
                self._upsert(advs, totals)
                continue
            self._osv_ecosystem(conn, eco, totals, bool(payload.get("full")))
        return totals

    def _osv_ecosystem(self, conn: OsvConnector, eco: str, totals: dict[str, Any], full: bool) -> None:
        key = f"osv:{eco}"
        st = self.state.get(key)
        cursor = (st.cursor or {}).get("modified")
        base = conn.opt("bucket", conn.BUCKET) + eco.replace(" ", "%20") + "/"
        if cursor and not full:
            r = conn.http().get(base + "modified_id.csv", max_bytes=200_000_000, timeout=60)
            if r.ok:
                ids = []
                for line in r.text.splitlines():
                    ts, _, vid = line.partition(",")
                    if not vid:
                        continue
                    if iso(ts) and iso(ts) <= cursor:
                        break          # file is sorted newest first
                    ids.append(vid.strip())
                if len(ids) <= int(conn.opt("incremental_max", 3000)):
                    batch = []
                    newest = cursor
                    for vid in ids:
                        self.check()
                        rec = conn.record(eco, vid.split("/")[-1])
                        a = _parse_or_skip(P.parse_osv, rec, totals) if rec else None
                        if a:
                            batch.append(a)
                            newest = max(newest, a.modified or newest)
                        if len(batch) >= BATCH:
                            self._upsert(batch, totals)
                            batch = []
                    self._upsert(batch, totals)
                    self.state.save(key, cursor={"modified": newest})
                    totals[f"{eco}:incremental"] = len(ids)
                    return
        dl = download(conn.http(), base + "all.zip", dest_dir=self.tmp_dir, max_bytes=4 * 1024 ** 3,
                      etag=None if full else (st.etag or None))
        if dl.not_modified:
            totals[f"{eco}:not_modified"] = True
            return
        newest = cursor or ""
        members = None
        try:
            assert dl.path is not None
            batch: list[Advisory] = []
            n = 0
            members = archives.iter_zip(dl.path, name_filter=lambda nm: nm.endswith(".json"))
            for _name, data in members:
                a = _parse_or_skip(lambda d: P.parse_osv(json.loads(d)), data, totals)
                if a is None:
                    continue
                batch.append(a)
                n += 1
                newest = max(newest, a.modified or "")
                if len(batch) >= BATCH:
                    self.check()
                    self._upsert(batch, totals)
                    batch = []
            self._upsert(batch, totals)
        finally:
            if members is not None:
                members.close()     # release the zip file handle before deleting it (Windows)
            dl.cleanup()
        totals[f"{eco}:records"] = n
        self.state.save(key, cursor={"modified": newest}, etag=dl.etag or "")

    # ------------------------------------------------------------- GHSA --
    def sync_ghsa(self, payload: dict[str, Any]) -> dict[str, Any]:
        conn = self.conn("ghsa")
        st = self.state.get("ghsa")
        started = utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        params: dict[str, Any] = {"per_page": 100, "type": payload.get("type", "reviewed"), "sort": "updated",
                                  "direction": "asc"}
        since = (st.cursor or {}).get("updated")
        if since and not payload.get("full"):
            params["updated"] = f">={since[:10]}"
        if payload.get("ecosystem"):
            params["ecosystem"] = payload["ecosystem"]
        totals: dict[str, Any] = {"pages": 0}
        for page in conn.pages(params):
            self.check()
            advs = [a for a in (_parse_or_skip(P.parse_ghsa_rest, item, totals) for item in page
                                if isinstance(item, dict) and item.get("ghsa_id")) if a]
            self._upsert(advs, totals)
            totals["pages"] += 1
            self.progress(0.5, f"GitHub advisories: page {totals['pages']}")
            if payload.get("max_pages") and totals["pages"] >= int(payload["max_pages"]):
                break
        self.state.save("ghsa", cursor={"updated": started})
        return totals


def _parse_or_skip(fn: Any, rec: Any, totals: dict[str, Any]) -> Any:
    """Parse one feed record; a malformed one (bad JSON, wrong field types, not a record of this feed) is
    counted in ``totals["skipped"]`` and ignored, so one bad file cannot abort a whole bulk import."""
    try:
        return fn(rec)
    except (ValueError, FeedFormatError, RecursionError):
        totals["skipped"] = totals.get("skipped", 0) + 1
        return None


SOURCES = ("kev", "epss", "nvd", "cvelist", "osv", "ghsa", "cwe")

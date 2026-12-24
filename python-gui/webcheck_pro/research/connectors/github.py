"""GitHub REST API – organisation profiles, public repositories, public members; user profiles by exact login.

Docs: https://docs.github.com/en/rest

* ``GET /search/users?q=<name>+type:org`` – organisations only
* ``GET /orgs/{org}``, ``GET /orgs/{org}/repos`` (public), ``GET /orgs/{org}/public_members``
* ``GET /users/{username}`` – **exact login only**, public profile fields (no e-mail, no location)

Optional personal access token (``api_token``) raises the rate limit from 60 to 5 000 requests/hour.
Members and user profiles are personal data → ``github_people`` approval required.
"""

from __future__ import annotations

import re
from typing import Any

from ...platform.connectors import CredentialField
from ..records import Address, OrgBundle, OrgRecord, OrgRef, RoleRecord
from .._util import clean, iso_date, safe_http_url
from .base import ResearchConnector, ResearchError, ResearchInputError

API = "https://api.github.com"
_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_LINK_NEXT_RE = re.compile(r'<([^<>\s]{1,2000})>;\s*rel="next"')


def valid_login(login: str) -> str:
    s = clean(login, 60)
    if not _LOGIN_RE.match(s):
        raise ResearchInputError(f"invalid GitHub login {login!r}")
    return s


class GitHubConnector(ResearchConnector):
    name = "github"
    label = "GitHub"
    category = "business"
    description = "Organisation profiles, public repositories (languages, stars) and public members."
    homepage = "https://github.com/"
    docs_url = "https://docs.github.com/en/rest"
    credential_fields = [CredentialField("api_token", "Personal access token (optional)", secret=True, required=False,
                                         help="Fine-grained token with public read access; raises rate limits")]
    terms_note = ("No key needed (60 requests/hour unauthenticated, 5 000 with a token). GitHub Terms of Service "
                  "and Acceptable Use Policies apply; do not use member data for spam or selling personal data.")
    rate_limit = 1.0
    cache_ttl = 6 * 3600
    data_types = ["organisation", "repository"]
    reliability = 0.6
    capabilities = ("search_organisations", "fetch_organisation")
    people_connector = "github_people"
    attribution = "GitHub (public data via the GitHub REST API)"
    license = "GitHub Terms of Service (public profile and repository metadata)"

    def _headers(self) -> dict[str, str]:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        tok = self.credential("api_token")
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        return h

    def _is_rate_limit(self, resp: Any) -> bool:
        return resp.headers.get("x-ratelimit-remaining") == "0"

    def _reset_hint(self, resp: Any) -> str:
        reset = resp.headers.get("x-ratelimit-reset")
        if reset and reset.isdigit():
            import datetime as _dt
            t = _dt.datetime.fromtimestamp(int(reset), _dt.timezone.utc).strftime("%H:%M UTC")
            return f"; resets at {t} (configure an api_token for higher limits)"
        return super()._reset_hint(resp)

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 100).replace(":", " ")
        if not q:
            raise ResearchInputError("query is required")
        terms = f"{q} type:org" + (f' location:"{city or country}"' if (city or country) else "")
        data = self.request_json(f"{API}/search/users", params={"q": terms, "per_page": max(1, min(limit, 100))},
                                 headers=self._headers()) or {}
        recs = []
        for it in data.get("items") or []:
            if not isinstance(it, dict) or it.get("type") != "Organization" or not it.get("login"):
                continue
            login = clean(it["login"])
            url = f"{API}/orgs/{login}"
            recs.append(OrgRecord(self.name, login, login, self.provenance(url), identifiers={"github_login": login},
                                  websites=[safe_http_url(it.get("html_url"))] if it.get("html_url") else [],
                                  verification=self.verification,
                                  source_record=self.source_record(login, url, it, entity_type="listing")))
        return recs[:limit], data.get("total_count")

    def _paged(self, url: str, params: dict, max_pages: int = 3) -> list[dict]:
        out: list[dict] = []
        next_url: str | None = url
        page = 0
        while next_url and page < max_pages:
            resp = self.http().get(next_url, params=params if page == 0 else None, headers=self._headers())
            if resp.status == 404:
                break
            self.check_response(resp)
            data = resp.json()
            if isinstance(data, list):
                out.extend(x for x in data if isinstance(x, dict))
            m = _LINK_NEXT_RE.search(resp.headers.get("link", ""))
            nxt = m.group(1) if m else None
            next_url = nxt if nxt and nxt.startswith(API + "/") else None
            page += 1
        return out

    def fetch_organisation(self, source_id: str, *, repos: bool = True, members: bool = True, **_: Any) -> OrgBundle:
        self.ensure_ready()
        login = valid_login(source_id)
        url = f"{API}/orgs/{login}"
        d = self.request_json(url, headers=self._headers(), what=f"organisation {login}") or {}
        if d.get("type") not in (None, "Organization"):
            raise ResearchError(f"GitHub: {login} is not an organisation")
        org = OrgRecord(self.name, login, clean(d.get("name")) or login, self.provenance(url),
                        identifiers={"github_login": login}, description=clean(d.get("description")),
                        verification=self.verification)
        if d.get("name") and clean(d["name"]) != login:
            org.aliases = [login]
        for w in (d.get("blog"), d.get("html_url")):
            u = safe_http_url(w) or (safe_http_url("https://" + w) if w and "://" not in w else "")
            if u and u not in org.websites:
                org.websites.append(u)
        if clean(d.get("email")):
            org.emails.append(clean(d["email"]))       # organisation's published contact address
        if clean(d.get("location")):
            org.addresses.append(Address("headquarters", [clean(d["location"])]))
        org.founded = ""
        org.org_type = "organization"
        org.extra = {"public_repos": d.get("public_repos"), "followers": d.get("followers"),
                     "is_verified": d.get("is_verified"), "github_created_at": iso_date(d.get("created_at"))}
        payload = {k: d.get(k) for k in ("login", "id", "name", "company", "blog", "location", "email", "description",
                                         "public_repos", "followers", "html_url", "created_at", "is_verified", "type")}
        org.source_record = self.source_record(login, url, payload)
        bundle = OrgBundle(org)
        if repos:
            rows = self._paged(f"{url}/repos", {"type": "public", "sort": "updated", "per_page": 100})
            langs: dict[str, int] = {}
            top = []
            for r in rows:
                if r.get("language"):
                    langs[r["language"]] = langs.get(r["language"], 0) + 1
                top.append({"name": clean(r.get("name")), "url": safe_http_url(r.get("html_url")),
                            "description": clean(r.get("description"), 300), "language": r.get("language"),
                            "stars": int(r.get("stargazers_count") or 0), "forks": int(r.get("forks_count") or 0),
                            "archived": bool(r.get("archived")), "fork": bool(r.get("fork")),
                            "pushed_at": iso_date(r.get("pushed_at")),
                            "license": ((r.get("license") or {}).get("spdx_id") if isinstance(r.get("license"), dict) else None)})
            top.sort(key=lambda x: -x["stars"])
            org.extra["languages"] = dict(sorted(langs.items(), key=lambda kv: -kv[1]))
            org.extra["repositories"] = top[:50]
            org.extra["stars_total"] = sum(x["stars"] for x in top)
        if members:
            if self.people_allowed():
                for m in self._paged(f"{url}/public_members", {"per_page": 100}):
                    ml = clean(m.get("login"))
                    if not ml:
                        continue
                    murl = f"{API}/users/{ml}"
                    bundle.roles.append(RoleRecord(ml, "Public member", "member", org.ref(), self.provenance(f"{url}/public_members"),
                                                   person_ref=ml, details={"profile": safe_http_url(m.get("html_url"))},
                                                   source_record=self.source_record(f"{login}:member:{ml}", murl,
                                                                                    {"login": ml, "org": login},
                                                                                    entity_type="role", personal=True)))
            else:
                bundle.warnings.append("public members skipped: connector 'github_people' is not approved")
        return bundle

    def fetch_user(self, username: str) -> RoleRecord:
        """Public profile of a GitHub user by **exact** login (no name search). Requires github_people approval."""
        self.ensure_ready()
        if not self.people_allowed():
            raise ResearchError("GitHub user profiles require approval of connector 'github_people'")
        login = valid_login(username)
        url = f"{API}/users/{login}"
        d = self.request_json(url, headers=self._headers(), what=f"user {login}") or {}
        if d.get("type") == "Organization":
            raise ResearchInputError(f"{login} is an organisation – use fetch_organisation")
        payload = {k: d.get(k) for k in ("login", "id", "name", "company", "blog", "bio", "public_repos", "html_url",
                                         "created_at", "type")}     # e-mail, location, twitter deliberately dropped
        company = clean(d.get("company"))
        org_ref = None
        if company.startswith("@") and _LOGIN_RE.match(company[1:]):
            org_ref = OrgRef(company[1:], {"github_login": company[1:]}, self.name, company[1:])
        elif company:
            org_ref = OrgRef(company, {}, self.name)
        return RoleRecord(clean(d.get("name")) or login, "GitHub user", "github_user", org_ref, self.provenance(url),
                          person_ref=login, details={k: payload[k] for k in ("login", "blog", "bio", "public_repos", "html_url")
                                                     if payload.get(k)},
                          source_record=self.source_record(f"user:{login}", url, payload, entity_type="role", personal=True))

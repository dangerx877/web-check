"""Base class for research connectors + "people in published roles" companion connectors.

Every organisation source is a :class:`ResearchConnector` (a platform
:class:`~webcheck_pro.platform.connectors.Connector`). Sources that *can* return individuals in a
published professional role (officers, reporting owners, authors, GitHub members, licensed providers)
additionally register a **companion** connector ``<name>_people`` with ``personal_data = True``.

The platform's approval gating applies to that companion: personal-data connectors are never
auto-approved, so until an administrator runs ``connectors approve <name>_people`` the source only
yields organisation data – role records and author names are dropped *before* anything is returned
or stored. Credentials and options always live on the parent connector.
"""

from __future__ import annotations

import datetime as _dt
import re
from typing import Any, ClassVar

from ...platform.connectors import Connector, ConnectorNotReady, ConnectorState
from ...platform.http import DeadlineExceeded, HttpError, HttpResponse, ResponseTooLarge, ScopeError, TransportError
from ...platform.privacy import Provenance, VerificationStatus
from ..records import OrgBundle, OrgRecord, SourceRecord


#: query parameters that carry credentials (OpenCorporates ``api_token``, OpenAlex ``api_key`` …)
_SECRET_QS_RE = re.compile(r"([?&](?:api_?token|api_?key|access_?token|apikey|key|token)=)[^&\s#'\"]{1,4096}",
                           re.IGNORECASE)


class ResearchError(Exception):
    """A source failed in a way the user should see (message is safe to display)."""


class ResearchAuthError(ResearchError):
    pass


class ResearchRateLimited(ResearchError):
    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class ResearchNotFound(ResearchError):
    pass


class ResearchInputError(ResearchError, ValueError):
    pass


class ResearchConnector(Connector):
    category: ClassVar[str] = "business"
    #: default reliability (0..1) of facts from this source – see docs/RESEARCH_SOURCES.md
    reliability: ClassVar[float] = 0.5
    #: official/authoritative registry → facts are stored as ``verified``
    authoritative: ClassVar[bool] = False
    #: capabilities used by ResearchService: "search_organisations", "fetch_organisation",
    #: "search_publications"
    capabilities: ClassVar[tuple[str, ...]] = ()
    #: name of the personal-data companion connector (``<name>_people``) or "" if none
    people_connector: ClassVar[str] = ""
    attribution: ClassVar[str] = ""
    license: ClassVar[str] = ""
    #: jurisdictions the source covers ("*" = global); used to skip irrelevant sources
    jurisdictions: ClassVar[tuple[str, ...]] = ("*",)

    # ------------------------------------------------------------ helpers --
    def provenance(self, url: str, *, method: str = "api", note: str = "",
                   retrieved_at: _dt.datetime | None = None, reliability: float | None = None) -> Provenance:
        """Provenance for a record from this source. ``note`` defaults to the source's attribution notice,
        so every record carries the attribution its licence requires (OGL, ODbL, CC BY-NC …)."""
        kw: dict[str, Any] = {}
        if retrieved_at is not None:
            kw["retrieved_at"] = retrieved_at
        return Provenance(self.name, url, method=method, reliability=self.reliability if reliability is None
                          else reliability, license=self.license, note=note or self.attribution, **kw)

    def redact(self, message: Any) -> str:
        """Remove configured credential values and credential query parameters from a message.

        Error strings from the HTTP layer can contain the full request URL; sources that take their key as
        a query parameter (OpenCorporates, OpenAlex premium) would otherwise leak it to the UI and logs."""
        msg = str(message)
        for f in self.credential_fields:
            try:
                val = self.credential(f.name)
            except Exception:  # noqa: BLE001 - secret store unavailable: masking below still applies
                val = None
            if val and len(val) >= 4:
                msg = msg.replace(val, "***")
        return _SECRET_QS_RE.sub(r"\1***", msg)

    @staticmethod
    def expect_dict(data: Any, what: str = "response") -> dict:
        """Schema-drift guard: ``data`` must be a JSON object (``None`` → ``{}``)."""
        if data is None:
            return {}
        if not isinstance(data, dict):
            raise ResearchError(f"unexpected {what} format (expected a JSON object, got {type(data).__name__})")
        return data

    @property
    def verification(self) -> str:
        return (VerificationStatus.VERIFIED if self.authoritative else VerificationStatus.UNCONFIRMED).value

    def source_record(self, source_id: str, url: str, payload: Any, *, entity_type: str = "organisation",
                      personal: bool = False) -> SourceRecord:
        return SourceRecord(self.name, str(source_id), url, payload, entity_type=entity_type,
                            reliability=self.reliability, personal_data=personal)

    def people_allowed(self) -> bool:
        """True if the ``*_people`` companion is approved/enabled (individuals may be returned)."""
        if self.personal_data:
            return self.status().ready
        if not self.people_connector:
            return False
        try:
            return self.platform.connectors.status(self.people_connector).ready
        except KeyError:
            return False

    def request_json(self, url: str, *, params: dict | None = None, headers: dict | None = None,
                     allow_404: bool = False, what: str = "", expect: type | tuple[type, ...] | None = dict) -> Any:
        """GET JSON with source-specific error messages (auth, rate limit, not found).

        ``expect`` is the JSON type the caller parses (object by default): a response of another shape
        (schema change, HTML error page served as JSON, …) raises a clear :class:`ResearchError` instead of
        an ``AttributeError`` deep inside a parser."""
        try:
            resp = self.http().get(url, params=params, headers={"Accept": "application/json", **(headers or {})})
        except ScopeError as e:
            raise ResearchError(self.redact(f"{self.label}: request blocked by the outbound scope guard ({e})")) from None
        except (DeadlineExceeded, TransportError) as e:
            raise ResearchError(self.redact(f"{self.label}: network error – {e}")) from None
        except ResponseTooLarge:
            raise ResearchError(f"{self.label}: response too large") from None
        except HttpError as e:
            raise ResearchError(self.redact(f"{self.label}: {e}")) from None
        if resp.status == 404 and allow_404:
            return None
        self.check_response(resp, what=what)
        try:
            data = resp.json()
        except ValueError:
            raise ResearchError(f"{self.label}: invalid JSON response") from None
        if expect is not None and data is not None and not isinstance(data, expect):
            raise ResearchError(f"{self.label}: unexpected response format ({type(data).__name__})")
        return data

    def get_raw(self, url: str, *, params: dict | None = None, headers: dict | None = None,
                allow_404: bool = False) -> HttpResponse | None:
        try:
            resp = self.http().get(url, params=params, headers=headers or {})
        except HttpError as e:
            raise ResearchError(self.redact(f"{self.label}: {e}")) from None
        if resp.status == 404 and allow_404:
            return None
        self.check_response(resp)
        return resp

    def check_response(self, resp: HttpResponse, *, what: str = "") -> None:
        if resp.ok:
            return
        label = self.label or self.name
        if resp.status in (401, 403) and self._is_rate_limit(resp):
            raise ResearchRateLimited(f"{label}: rate limit exceeded{self._reset_hint(resp)}",
                                      self._retry_after(resp))
        if resp.status == 401:
            raise ResearchAuthError(f"{label}: authentication failed (HTTP 401) – check the configured "
                                    f"credentials ({', '.join(f.name for f in self.credential_fields) or 'none'})")
        if resp.status == 403:
            raise ResearchAuthError(f"{label}: access denied (HTTP 403){self._error_detail(resp)}")
        if resp.status == 404:
            raise ResearchNotFound(f"{label}: {what or 'record'} not found")
        if resp.status == 429:
            raise ResearchRateLimited(f"{label}: rate limit exceeded (HTTP 429){self._reset_hint(resp)}",
                                      self._retry_after(resp))
        if resp.status in (400, 422):
            raise ResearchInputError(f"{label}: request rejected (HTTP {resp.status}){self._error_detail(resp)}")
        raise ResearchError(f"{label}: HTTP {resp.status}{self._error_detail(resp)}")

    # hooks for subclasses
    def _is_rate_limit(self, resp: HttpResponse) -> bool:
        return False

    @staticmethod
    def _retry_after(resp: HttpResponse) -> float | None:
        ra = resp.headers.get("retry-after")
        try:
            return float(ra) if ra else None
        except ValueError:
            return None

    def _reset_hint(self, resp: HttpResponse) -> str:
        ra = self._retry_after(resp)
        return f"; retry after {int(ra)} s" if ra else ""

    @staticmethod
    def _error_detail(resp: HttpResponse) -> str:
        try:
            body = resp.json()
        except ValueError:
            return ""
        msg = ""
        if isinstance(body, dict):
            for k in ("message", "error", "detail", "error_description", "errors", "Errors"):
                v = body.get(k)
                if isinstance(v, str):
                    msg = v
                    break
                if isinstance(v, list) and v:
                    x = v[0]
                    msg = x.get("description") or x.get("message") or x.get("error") or str(x) \
                        if isinstance(x, dict) else str(x)
                    break
                if isinstance(v, dict):
                    msg = str(v.get("message") or v.get("type") or "")
                    break
        msg = _SECRET_QS_RE.sub(r"\1***", " ".join(str(msg).split()))[:300]
        return f" – {msg}" if msg else ""

    # --------------------------------------------------------- interface --
    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        """Return (organisation records, total hits if the source reports it)."""
        raise NotImplementedError

    def fetch_organisation(self, source_id: str, **options: Any) -> OrgBundle:
        raise NotImplementedError

    def describe(self) -> dict[str, Any]:
        d = super().describe()
        d.update({"reliability": self.reliability, "authoritative": self.authoritative,
                  "capabilities": list(self.capabilities), "people_connector": self.people_connector,
                  "attribution": self.attribution, "license": self.license,
                  "jurisdictions": list(self.jurisdictions)})
        return d


class PeopleCompanion(Connector):
    """Personal-data companion for a research connector (approval gate only – no own credentials)."""
    category: ClassVar[str] = "business"
    personal_data: ClassVar[bool] = True
    parent: ClassVar[str] = ""

    def missing_configuration(self) -> list[str]:
        try:
            parent = self.platform.connectors.get(self.parent)
        except KeyError:
            return [f"connector {self.parent}"]
        return parent.missing_configuration()


def make_companion(parent_cls: type[ResearchConnector], what: str) -> type[PeopleCompanion]:
    """Create the ``<parent>_people`` companion class for *parent_cls*."""
    name = parent_cls.people_connector or f"{parent_cls.name}_people"
    attrs = {
        "name": name, "parent": parent_cls.name,
        "label": f"{parent_cls.label} – people in published roles",
        "description": (f"Allows {parent_cls.label} to return individuals in published professional roles "
                        f"({what}). Personal data: requires explicit approval; records are subject to "
                        f"retention, correction and erasure requests."),
        "homepage": parent_cls.homepage, "docs_url": parent_cls.docs_url,
        "terms_note": parent_cls.terms_note, "data_types": ["role"],
    }
    return type(f"{parent_cls.__name__}People", (PeopleCompanion,), attrs)


def status_state(conn: Connector) -> tuple[str, str]:
    st = conn.status()
    if st.state is ConnectorState.READY:
        return "ready", ""
    return st.state.value, st.message


__all__ = ["ResearchConnector", "PeopleCompanion", "make_companion", "ResearchError", "ResearchAuthError",
           "ResearchRateLimited", "ResearchNotFound", "ResearchInputError", "ConnectorNotReady", "status_state"]

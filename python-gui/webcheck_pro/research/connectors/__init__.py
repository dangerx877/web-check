"""Research connectors (all real official APIs; see docs/RESEARCH_SOURCES.md)."""

from .base import (PeopleCompanion, ResearchAuthError, ResearchConnector, ResearchError, ResearchInputError,
                   ResearchNotFound, ResearchRateLimited, make_companion)
from .companies_house import CompaniesHouseConnector
from .github import GitHubConnector
from .gleif import GleifConnector
from .nppes import NppesConnector
from .opencorporates import OpenCorporatesConnector
from .opensanctions import OpenSanctionsConnector
from .ror import RorConnector
from .scholarly import CrossrefConnector, OpenAlexConnector, OrcidConnector
from .sec_edgar import SecEdgarConnector
from .web import ApprovedDirectoryConnector, CompanyWebsiteConnector, DirectorySource, NominatimConnector
from .wikidata import WikidataConnector

ORG_CONNECTORS: list[type[ResearchConnector]] = [
    SecEdgarConnector, GleifConnector, CompaniesHouseConnector, OpenCorporatesConnector, WikidataConnector,
    GitHubConnector, OpenAlexConnector, RorConnector, NppesConnector, CompanyWebsiteConnector, OpenSanctionsConnector]
OTHER_CONNECTORS: list[type[ResearchConnector]] = [CrossrefConnector, OrcidConnector, ApprovedDirectoryConnector,
                                                   NominatimConnector]

_WHAT = {
    "sec_edgar": "Form 3/4/5 reporting owners: officers, directors, 10% owners",
    "companies_house": "company officers and individual persons with significant control",
    "opencorporates": "company officers published by registries",
    "github": "public organisation members and user profiles by exact login",
    "openalex": "authors of research works",
    "crossref": "authors of research works",
    "nppes": "individual providers (licence verification) and authorized officials",
    "approved_directory": "professionals listed in admin-approved directories",
}

COMPANIONS: list[type[PeopleCompanion]] = [
    make_companion(cls, _WHAT[cls.name]) for cls in (*ORG_CONNECTORS, *OTHER_CONNECTORS) if cls.people_connector]

ALL_CONNECTORS = [*ORG_CONNECTORS, *OTHER_CONNECTORS, *COMPANIONS]

__all__ = ["ResearchConnector", "PeopleCompanion", "ResearchError", "ResearchAuthError", "ResearchInputError",
           "ResearchNotFound", "ResearchRateLimited", "ORG_CONNECTORS", "OTHER_CONNECTORS", "COMPANIONS",
           "ALL_CONNECTORS", "DirectorySource", "SecEdgarConnector", "GleifConnector", "CompaniesHouseConnector",
           "OpenCorporatesConnector", "WikidataConnector", "GitHubConnector", "OpenAlexConnector", "NppesConnector",
           "CompanyWebsiteConnector", "CrossrefConnector", "OrcidConnector", "ApprovedDirectoryConnector",
           "NominatimConnector", "RorConnector", "OpenSanctionsConnector"]

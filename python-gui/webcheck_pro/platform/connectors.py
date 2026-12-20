"""External data-source connectors: base class, registry and approval gating (``platform.connectors``).

A connector describes an external source (API, registry, feed). The platform decides whether it may
run (privacy: *approved sources only*), supplies credentials from the encrypted secret store and a
rate-limited HTTP client::

    class NvdConnector(Connector):
        name = "nvd"
        label = "NIST National Vulnerability Database"
        category = "vulnerability"
        homepage = "https://nvd.nist.gov/"
        docs_url = "https://nvd.nist.gov/developers/vulnerabilities"
        credential_fields = [CredentialField("api_key", "API key", secret=True, required=False)]
        rate_limit = 0.16                     # requests/second without a key
        data_types = ["cve"]
        personal_data = False
        terms_note = "Free; an API key raises the rate limit (50 requests / 30 s)."

        def fetch(self, ...):
            self.ensure_ready()                         # raises if disabled/not approved/not configured
            key = self.credential("api_key")
            return self.http().get_json(url, headers={"apiKey": key} if key else {})

    platform.connectors.register(NvdConnector)
    platform.connectors.get("nvd").status()   # ConnectorStatus(state="ready", ...)

Approval rules: a connector is *approved* if its name is in ``privacy.approved_sources`` or – for
connectors with ``personal_data = False`` – when ``privacy.auto_approve_non_personal`` is on (default).
Connectors that collect personal data always need explicit approval. Connectors in
``privacy.disabled_connectors`` never run.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar

if TYPE_CHECKING:  # pragma: no cover
    from .http import HttpClient
    from .services import Platform


class ConnectorError(Exception):
    pass


class ConnectorNotReady(ConnectorError):
    def __init__(self, status: "ConnectorStatus"):
        self.status = status
        super().__init__(f"connector {status.name!r} is {status.state.value}: {status.message}")


class ConnectorState(str, enum.Enum):
    READY = "ready"
    NOT_CONFIGURED = "not_configured"   # required credentials/settings missing
    NOT_APPROVED = "not_approved"       # privacy approval missing
    DISABLED = "disabled"


@dataclass(frozen=True)
class CredentialField:
    name: str
    label: str
    secret: bool = True
    required: bool = True
    help: str = ""


@dataclass
class ConnectorStatus:
    name: str
    state: ConnectorState
    message: str = ""
    missing: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return self.state is ConnectorState.READY


class Connector:
    """Base class – subclass and set the class attributes. Instances are created per platform."""
    name: ClassVar[str] = ""
    label: ClassVar[str] = ""
    category: ClassVar[str] = "general"     # vulnerability | business | research | web | ai | notification ...
    description: ClassVar[str] = ""
    homepage: ClassVar[str] = ""
    docs_url: ClassVar[str] = ""
    requires_credentials: ClassVar[bool] = False
    credential_fields: ClassVar[list[CredentialField]] = []
    terms_note: ClassVar[str] = ""          # licensing / terms of use / subscription requirements
    rate_limit: ClassVar[float | None] = None   # requests per second (None = http.per_host_rate)
    data_types: ClassVar[list[str]] = []
    personal_data: ClassVar[bool] = False
    cache_ttl: ClassVar[float | None] = None
    allow_private: ClassVar[bool] = False   # e.g. local AI servers on 127.0.0.1

    def __init__(self, platform: "Platform"):
        if not self.name:
            raise ConnectorError(f"{type(self).__name__} must define 'name'")
        self.platform = platform
        self._http: "HttpClient | None" = None

    # ----------------------------------------------------- credentials --
    def secret_name(self, field_name: str) -> str:
        return f"connector.{self.name}.{field_name}"

    def credential(self, field_name: str) -> str | None:
        return self.platform.secrets.get(self.secret_name(field_name))

    def credentials(self) -> dict[str, str | None]:
        return {f.name: self.credential(f.name) for f in self.credential_fields}

    def set_credential(self, field_name: str, value: str, *, actor: str = "system") -> None:
        if field_name not in {f.name for f in self.credential_fields}:
            raise ConnectorError(f"{self.name} has no credential field {field_name!r}")
        self.platform.secrets.set(self.secret_name(field_name), value, actor=actor,
                                  description=f"{self.label or self.name}: {field_name}")

    @property
    def options(self) -> dict[str, Any]:
        """Non-secret per-connector settings from ``[connectors.<name>]`` in config.toml."""
        return dict(self.platform.config.connectors.get(self.name, {}))

    # ---------------------------------------------------------- status --
    def missing_configuration(self) -> list[str]:
        """Names of required credentials/options not configured. Override to add option checks."""
        missing = [f.name for f in self.credential_fields if f.required and not self.platform.secrets.has(
            self.secret_name(f.name))]
        if self.requires_credentials and not self.credential_fields:
            missing.append("credentials")
        return missing

    def status(self) -> ConnectorStatus:
        return self.platform.connectors.status(self.name)

    def ensure_ready(self) -> None:
        st = self.status()
        if not st.ready:
            raise ConnectorNotReady(st)

    def http(self) -> "HttpClient":
        if self._http is None:
            self._http = self.platform.http.client(self.name, rate=self.rate_limit, cache_ttl=self.cache_ttl,
                                                   allow_private=self.allow_private or None)
        return self._http

    def test_connection(self) -> tuple[bool, str]:
        """Optional: lightweight live check (override). Default only checks configuration."""
        st = self.status()
        return st.ready, st.message or st.state.value

    def describe(self) -> dict[str, Any]:
        st = self.status()
        return {"name": self.name, "label": self.label or self.name, "category": self.category,
                "description": self.description, "homepage": self.homepage, "docs_url": self.docs_url,
                "requires_credentials": self.requires_credentials or any(f.required for f in self.credential_fields),
                "credential_fields": [{"name": f.name, "label": f.label, "secret": f.secret, "required": f.required, "help": f.help}
                 for f in self.credential_fields],
                "terms_note": self.terms_note, "rate_limit": self.rate_limit, "data_types": list(self.data_types),
                "personal_data": self.personal_data, "state": st.state.value, "message": st.message,
                "missing": st.missing}


class ConnectorRegistry:
    def __init__(self, platform: "Platform"):
        self.platform = platform
        self._classes: dict[str, type[Connector]] = {}
        self._instances: dict[str, Connector] = {}

    def register(self, cls: type[Connector]) -> type[Connector]:
        """Register a connector class (usable as a decorator)."""
        if not cls.name:
            raise ConnectorError(f"{cls.__name__} must define 'name'")
        self._classes[cls.name] = cls
        self._instances.pop(cls.name, None)
        return cls

    def names(self) -> list[str]:
        return sorted(self._classes)

    def get(self, name: str) -> Connector:
        if name not in self._classes:
            raise KeyError(f"unknown connector {name!r}")
        inst = self._instances.get(name)
        if inst is None:
            inst = self._instances[name] = self._classes[name](self.platform)
        return inst

    def all(self) -> list[Connector]:
        return [self.get(n) for n in self.names()]

    # -------------------------------------------------------- approval --
    def is_approved(self, name: str) -> bool:
        priv = self.platform.config.privacy
        cls = self._classes[name]
        if name in priv.approved_sources:
            return True
        return (not cls.personal_data) and priv.auto_approve_non_personal

    def status(self, name: str) -> ConnectorStatus:
        conn = self.get(name)
        priv = self.platform.config.privacy
        if name in priv.disabled_connectors:
            return ConnectorStatus(name, ConnectorState.DISABLED, "disabled in settings")
        if not self.is_approved(name):
            why = ("collects personal data and must be explicitly approved"
                   if conn.personal_data else "not in the approved sources list")
            return ConnectorStatus(name, ConnectorState.NOT_APPROVED, why)
        missing = conn.missing_configuration()
        if missing:
            return ConnectorStatus(name, ConnectorState.NOT_CONFIGURED, "missing: " + ", ".join(missing), missing)
        return ConnectorStatus(name, ConnectorState.READY, "")

    def _save(self, actor: str, action: str, name: str) -> None:
        self.platform.config.save()
        self.platform.audit.record(actor, action, "connector", name, {})

    def approve(self, name: str, *, actor: str = "system") -> None:
        self.get(name)
        lst = self.platform.config.privacy.approved_sources
        if name not in lst:
            lst.append(name)
        self._save(actor, "connector.approve", name)

    def revoke(self, name: str, *, actor: str = "system") -> None:
        lst = self.platform.config.privacy.approved_sources
        if name in lst:
            lst.remove(name)
        self._save(actor, "connector.revoke", name)

    def set_enabled(self, name: str, enabled: bool, *, actor: str = "system") -> None:
        self.get(name)
        lst = self.platform.config.privacy.disabled_connectors
        if enabled and name in lst:
            lst.remove(name)
        elif not enabled and name not in lst:
            lst.append(name)
        self._save(actor, "connector.enable" if enabled else "connector.disable", name)

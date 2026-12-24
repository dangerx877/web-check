"""Target parsing and validation."""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
# Common multi-label public suffixes (no full PSL dependency).
_TWO_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "ltd", "plc", "sch", "nhs", "or", "ne", "go"}


@dataclass(frozen=True)
class Target:
    url: str          # normalised URL, e.g. https://example.com/
    scheme: str
    host: str         # lower-case hostname or IP literal
    port: int

    @classmethod
    def parse(cls, text: str) -> "Target":
        text = (text or "").strip()
        if not text:
            raise ValueError("Enter a domain, URL or IP address")
        if any(c.isspace() for c in text):
            raise ValueError("Target must not contain spaces")
        if "://" not in text:
            text = "https://" + text
        p = urllib.parse.urlsplit(text)
        if p.scheme not in ("http", "https"):
            raise ValueError("Only http:// and https:// targets are supported")
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            raise ValueError(f"Could not find a hostname in {text!r}")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as e:
            raise ValueError(f"Invalid internationalised domain: {e}") from None
        if not cls._is_ip(host) and not _HOST_RE.match(host):
            raise ValueError(f"{host!r} is not a valid hostname")
        try:
            if p.port == 0:
                raise ValueError("port 0")
            port = p.port or (443 if p.scheme == "https" else 80)
        except ValueError:
            raise ValueError("Invalid port") from None
        netloc = f"[{host}]" if ":" in host else host
        if p.port:
            netloc += f":{p.port}"
        url = urllib.parse.urlunsplit((p.scheme, netloc, p.path or "/", p.query, ""))
        return cls(url=url, scheme=p.scheme, host=host, port=port)

    @staticmethod
    def _is_ip(host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    @property
    def is_ip(self) -> bool:
        return self._is_ip(self.host)

    @property
    def is_private(self) -> bool:
        """True for an IP literal in a private/loopback range, or a local hostname."""
        if self.is_ip:
            ip = ipaddress.ip_address(self.host)
            return ip.is_private or ip.is_loopback or ip.is_link_local
        return self.host == "localhost" or self.host.endswith((".local", ".internal", ".lan"))

    @property
    def apex(self) -> str:
        """Best-effort registrable domain (example.co.uk, example.com)."""
        if self.is_ip:
            return self.host
        parts = self.host.split(".")
        if len(parts) >= 3 and parts[-2] in _TWO_LEVEL and len(parts[-1]) == 2:
            return ".".join(parts[-3:])
        return ".".join(parts[-2:])

    @property
    def origin(self) -> str:
        default = (self.scheme == "https" and self.port == 443) or (self.scheme == "http" and self.port == 80)
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{netloc}" + ("" if default else f":{self.port}")

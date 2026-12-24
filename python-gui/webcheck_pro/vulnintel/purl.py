"""Package URL (purl) parsing and building per the purl specification
(https://github.com/package-url/purl-spec, PURL-SPECIFICATION.rst "How to parse/build a purl string").

``pkg:type/namespace/name@version?qualifiers#subpath``; type-specific normalisation for the common
types (pypi, npm, maven, golang, github, bitbucket, composer, nuget, cargo, gem, deb, rpm, apk, hex, pub,
swift, cran, hackage, generic). Also maps purl types to OSV ecosystems and back.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

MAX_PURL_LEN = 2048


class PurlError(ValueError):
    pass


_TYPE_RE = re.compile(r"^[a-zA-Z.+\-][a-zA-Z0-9.+\-]*$")
_QKEY_RE = re.compile(r"^[a-zA-Z.\-_][a-zA-Z0-9.\-_]*$")


def _quote(s: str, safe: str = "") -> str:
    return urllib.parse.quote(s, safe=safe)


@dataclass(frozen=True)
class PackageURL:
    type: str
    name: str
    namespace: str | None = None
    version: str | None = None
    qualifiers: dict[str, str] = field(default_factory=dict)
    subpath: str | None = None

    def __post_init__(self) -> None:
        if not self.type or not _TYPE_RE.match(self.type):
            raise PurlError(f"invalid purl type {self.type!r}")
        if not self.name:
            raise PurlError("purl name is required")
        t = self.type.lower()
        ns, name = _normalize(t, self.namespace, self.name, self.qualifiers)
        object.__setattr__(self, "type", t)
        object.__setattr__(self, "namespace", ns or None)
        object.__setattr__(self, "name", name)
        if t == "huggingface" and self.version:
            object.__setattr__(self, "version", self.version.lower())
        object.__setattr__(self, "qualifiers", {k.lower(): v for k, v in sorted(self.qualifiers.items()) if v})
        if self.subpath is not None:
            segs = [s for s in self.subpath.strip("/").split("/") if s not in ("", ".", "..")]
            object.__setattr__(self, "subpath", "/".join(segs) or None)

    # ---------------------------------------------------------- parse --
    @classmethod
    def parse(cls, s: str) -> "PackageURL":
        if not isinstance(s, str) or not s.strip():
            raise PurlError("empty purl")
        s = s.strip()
        if len(s) > MAX_PURL_LEN:
            raise PurlError("purl too long")
        remainder, sep, sub = s.rpartition("#") if "#" in s else (s, "", "")
        subpath = None
        if sep:
            segs = [urllib.parse.unquote(p) for p in sub.strip("/").split("/") if p not in ("", ".", "..")]
            subpath = "/".join(segs) or None
        quals: dict[str, str] = {}
        if "?" in remainder:
            remainder, _, qs = remainder.rpartition("?")
            for pair in qs.split("&"):
                if not pair:
                    continue
                k, _, v = pair.partition("=")
                k = k.lower()
                if not _QKEY_RE.match(k):
                    raise PurlError(f"invalid qualifier key {k!r}")
                v = urllib.parse.unquote(v)
                if v:
                    quals[k] = v
        scheme, colon, remainder = remainder.partition(":")
        if not colon or scheme.lower() != "pkg":
            raise PurlError(f"purl must start with 'pkg:': {s!r}")
        remainder = remainder.strip("/")
        typ, slash, remainder = remainder.partition("/")
        if not slash or not remainder:
            raise PurlError(f"purl needs a type and a name: {s!r}")
        version = None
        if "@" in remainder:
            head, _, ver = remainder.rpartition("@")
            if "/" not in ver:
                if not head.strip("/"):
                    raise PurlError(f"purl name is required: {s!r}")
                remainder, version = head, urllib.parse.unquote(ver) or None
        segs = [p for p in remainder.strip("/").split("/") if p]
        if not segs:
            raise PurlError("purl name is required")
        name = urllib.parse.unquote(segs[-1])
        namespace = "/".join(urllib.parse.unquote(p) for p in segs[:-1]) or None
        return cls(typ, name, namespace, version, quals, subpath)

    # ---------------------------------------------------------- build --
    def to_string(self) -> str:
        out = "pkg:" + self.type + "/"
        if self.namespace:
            out += "/".join(_quote(p) for p in self.namespace.split("/")) + "/"
        out += _quote(self.name)
        if self.version:
            out += "@" + _quote(self.version, safe=":")
        if self.qualifiers:
            out += "?" + "&".join(f"{k}={_quote(v, safe='/:')}" for k, v in sorted(self.qualifiers.items()))
        if self.subpath:
            out += "#" + "/".join(_quote(p) for p in self.subpath.split("/"))
        return out

    def __str__(self) -> str:
        return self.to_string()

    def without_version(self) -> "PackageURL":
        return PackageURL(self.type, self.name, self.namespace, None, {}, None)

    @property
    def ecosystem(self) -> str | None:
        return purl_type_to_ecosystem(self.type, self.qualifiers, self.namespace)

    @property
    def package_name(self) -> str:
        """Package name as OSV/GHSA spell it in that ecosystem."""
        if self.type == "maven":
            return f"{self.namespace}:{self.name}" if self.namespace else self.name
        if self.type in ("npm",) and self.namespace:
            return f"{self.namespace}/{self.name}"
        if self.type in ("golang", "composer", "github", "swift", "bitbucket") and self.namespace:
            return f"{self.namespace}/{self.name}"
        if self.type in ("deb", "rpm", "apk"):
            return self.name
        return f"{self.namespace}/{self.name}" if self.namespace else self.name


def _normalize(t: str, ns: str | None, name: str, quals: dict[str, str]) -> tuple[str | None, str]:
    ns = ns.strip("/") if ns else ns
    if t == "pypi":
        name = name.replace("_", "-").lower()
    elif t in ("bitbucket", "github", "npm", "composer", "hex", "deb", "alpm", "apk", "bitnami"):
        ns = ns.lower() if ns else ns
        name = name.lower()
    return ns, name


# ------------------------------------------------------------ ecosystems --
PURL_TO_OSV = {
    "pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io", "gem": "RubyGems",
    "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub", "swift": "SwiftURL", "cran": "CRAN",
    "hackage": "Hackage", "github": "GitHub Actions", "conan": "ConanCenter", "bitnami": "Bitnami",
}
OSV_TO_PURL = {v.lower(): k for k, v in PURL_TO_OSV.items()}
_DISTRO_ECOSYSTEMS = {"debian": "Debian", "ubuntu": "Ubuntu", "alpine": "Alpine", "redhat": "Red Hat",
                      "rhel": "Red Hat", "almalinux": "AlmaLinux", "rocky": "Rocky Linux", "suse": "SUSE",
                      "opensuse": "openSUSE", "wolfi": "Wolfi", "chainguard": "Chainguard", "mageia": "Mageia",
                      "openeuler": "openEuler", "azurelinux": "Azure Linux"}


def purl_type_to_ecosystem(t: str, quals: dict[str, str] | None = None, namespace: str | None = None) -> str | None:
    t = t.lower()
    if t in PURL_TO_OSV:
        return PURL_TO_OSV[t]
    if t in ("deb", "rpm", "apk"):
        ns = (namespace or "").lower()
        eco = _DISTRO_ECOSYSTEMS.get(ns)
        if eco is None:
            return {"deb": "Debian", "rpm": "Red Hat", "apk": "Alpine"}[t]
        return eco
    return None


def ecosystem_to_purl_type(ecosystem: str) -> str | None:
    base = ecosystem.split(":", 1)[0].strip().lower()
    if base in OSV_TO_PURL:
        return OSV_TO_PURL[base]
    if base in ("debian", "ubuntu"):
        return "deb"
    if base in ("alpine", "wolfi", "chainguard"):
        return "apk"
    if base in ("red hat", "almalinux", "rocky linux", "suse", "opensuse", "mageia", "openeuler", "azure linux"):
        return "rpm"
    return None


def normalize_package_name(ecosystem: str | None, name: str) -> str:
    """Lookup key for a package name in an ecosystem (PyPI: PEP 503 normalisation; npm/Packagist/
    Hex/crates: case-insensitive; Maven ``group:artifact``; Go module paths verbatim lower-cased host)."""
    eco = (ecosystem or "").split(":", 1)[0].strip().lower()
    n = (name or "").strip()
    if eco == "pypi":
        return re.sub(r"[-_.]+", "-", n).lower()
    if eco == "maven":
        return n.replace("/", ":").lower()
    return n.lower()


def purl_for(ecosystem: str, name: str, version: str | None = None) -> PackageURL | None:
    t = ecosystem_to_purl_type(ecosystem)
    if t is None or not name:
        return None
    ns = None
    nm = name
    if t == "maven" and ":" in name:
        ns, nm = name.split(":", 1)
    elif "/" in name and t in ("npm", "golang", "composer", "github", "swift"):
        ns, nm = name.rsplit("/", 1)
    try:
        return PackageURL(t, nm, ns, version or None)
    except PurlError:
        return None

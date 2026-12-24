"""Target parsing and validation.

Besides parsing, this module holds the address helpers shared by the scope (SSRF) guard in
``core/context.py``:

* :func:`canonical_ipv4` - WHATWG URL Standard IPv4 parser: ``2130706433``, ``0x7f.1``, ``0177.0.0.1``
  and ``127.1`` all mean 127.0.0.1 to browsers, curl and ``getaddrinfo``; we canonicalise them so the
  scope policy sees the real address (https://url.spec.whatwg.org/#concept-ipv4-parser).
* :func:`ip_is_non_public` - loopback/private/link-local/reserved/CGNAT/multicast test, including
  IPv4-mapped (``::ffff:a.b.c.d``), 6to4 (``2002::/16``), NAT64 (``64:ff9b::/96``) and IPv4-compatible
  embeddings.
* :func:`homograph_risk` - UTS #39-style mixed-script / whole-script confusable check for IDN hosts.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
import urllib.parse
from dataclasses import dataclass

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")

# Non-global special-purpose blocks from the IANA IPv4/IPv6 Special-Purpose Address Registries (RFC 6890 and
# updates), listed explicitly so the guard does not depend on the Python version: ipaddress.is_global changed
# between 3.11 and 3.13 (e.g. 192.0.0.0/24). Partly-global blocks (192.0.0.0/24, 2001::/23) are refused whole.
_SPECIAL_NETS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16",
    "192.175.48.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48",
    "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


# ------------------------------------------------------------------------------ IPs --
def _ipv4_number(part: str) -> int | None:
    """One WHATWG IPv4 part: decimal, 0x-hex or 0-prefixed octal. None if not a number."""
    if not part:
        return None
    base = 10
    if len(part) >= 2 and part[:2] in ("0x", "0X"):
        part, base = part[2:], 16
        if not part:
            return 0
    elif len(part) >= 2 and part[0] == "0":
        part, base = part[1:], 8
    digits = {10: "0123456789", 16: "0123456789abcdefABCDEF", 8: "01234567"}[base]
    if len(part) > 64 or any(c not in digits for c in part):
        return None
    return int(part, base)


def _ends_in_number(host: str) -> bool:
    parts = host.split(".")
    if parts and parts[-1] == "" and len(parts) > 1:
        parts = parts[:-1]
    last = parts[-1] if parts else ""
    if last and all(c in "0123456789" for c in last):
        return True
    return _ipv4_number(last) is not None and last[:2].lower() == "0x"


def canonical_ipv4(host: str) -> str | None:
    """Canonical dotted-quad for a host the WHATWG URL Standard treats as IPv4, else None.

    Raises ValueError for hosts that *end in a number* but are not a valid IPv4 address (browsers
    reject those too, e.g. ``1.2.3.256`` or ``example.1``)."""
    host = (host or "").strip()
    if not host or not _ends_in_number(host):
        return None
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts = parts[:-1]
    if len(parts) > 4:
        raise ValueError(f"{host!r} is not a valid IPv4 address")
    nums = [_ipv4_number(p) for p in parts]
    if any(n is None for n in nums):
        raise ValueError(f"{host!r} is not a valid IPv4 address")
    *head, last = nums  # type: ignore[misc]
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(nums)):
        raise ValueError(f"{host!r} is not a valid IPv4 address")
    value = last
    for i, n in enumerate(head):
        value += n * 256 ** (3 - i)
    return str(ipaddress.IPv4Address(value))


def _embedded_ipv4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr in _NAT64 or addr in _NAT64_LOCAL:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if int(addr) >> 32 == 0xFFFF0000:                   # IPv4-translated ::ffff:0:a.b.c.d (SIIT, RFC 2765)
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if int(addr) >> 32 == 0 and int(addr) > 1:         # deprecated IPv4-compatible ::a.b.c.d
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def _in_special(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(addr.version == n.version and addr in n for n in _SPECIAL_NETS)


def ip_is_non_public(ip: str) -> bool:
    """True for loopback / private / link-local / reserved / CGNAT / multicast / unspecified addresses,
    incl. IPv4 embedded in IPv6 (``::ffff:169.254.169.254``, 6to4, NAT64) and legacy numeric forms
    (``2130706433``). Unparsable input counts as non-public (conservative)."""
    text = (ip or "").strip().strip("[]").split("%", 1)[0]
    try:
        addr: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(text)
    except ValueError:
        try:
            canon = canonical_ipv4(text)
        except ValueError:
            return True
        if canon is None:
            return True
        addr = ipaddress.IPv4Address(canon)
    if isinstance(addr, ipaddress.IPv6Address):
        embedded = _embedded_ipv4(addr)
        if embedded is not None and _in_special(embedded):
            return True
    if _in_special(addr):
        return True
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.is_multicast or not addr.is_global:
            return True
        embedded = _embedded_ipv4(addr)
        if embedded is not None:
            addr = embedded
    return not addr.is_global or addr.is_multicast


# ------------------------------------------------------------------------- IDN / homographs --
# Letters of other scripts that render (near-)identically to Latin letters in common fonts. Hand-picked
# from the well-known cases in Unicode UTS #39 "confusables" (not copied from confusables.txt).
_LATIN_LOOKALIKES = set(
    "аеорсухіјѕһԁԛԝӏԍґвкмнтьʏ"        # Cyrillic
    "АВЕКМНОРСТХІЈЅ"
    "αοορνιкκυτχεϲϳ"                   # Greek (incl. lunate sigma / yot)
    "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ")
_CJK_SETS = ({"LATIN", "HAN", "HIRAGANA", "KATAKANA"}, {"LATIN", "HAN", "BOPOMOFO"}, {"LATIN", "HAN", "HANGUL"})


def _script(ch: str) -> str | None:
    """Coarse Unicode script of a letter (None for digits, marks, punctuation = 'Common/Inherited')."""
    if not unicodedata.category(ch).startswith("L"):
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "UNKNOWN"
    if name.startswith("CJK ") or name.startswith("IDEOGRAPHIC"):
        return "HAN"
    if name.startswith("KATAKANA-HIRAGANA"):
        return None
    return name.split(" ", 1)[0]


def homograph_risk(host: str) -> str:
    """Explain why an internationalised host may be a homograph (look-alike) of another, or ''.

    Applied per label after decoding punycode: (1) letters from more than one script in one label, except
    the CJK combinations UTS #39 'Highly Restrictive' allows; (2) a label written entirely in a non-Latin
    script whose letters all look like Latin letters (e.g. Cyrillic 'аррӏе')."""
    for label in (host or "").split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                try:
                    import idna  # transitive dependency of httpx (BSD-3-Clause)
                    label = idna.decode(label)
                except Exception:  # noqa: BLE001
                    continue
        if label.isascii():
            continue
        scripts = {s for s in map(_script, label) if s}
        if len(scripts) > 1 and not any(scripts <= allowed for allowed in _CJK_SETS):
            return f"label {label!r} mixes scripts: {', '.join(sorted(scripts))}"
        letters = [c for c in label if unicodedata.category(c).startswith("L")]
        if scripts and scripts != {"LATIN"} and letters and all(c in _LATIN_LOOKALIKES for c in letters):
            return f"label {label!r} uses only {', '.join(sorted(scripts)).title()} letters that look Latin"
    return ""


def _to_ascii_host(host: str) -> str:
    """IDNA2008 + UTS #46 non-transitional processing (what current browsers use: 'faß.de' stays distinct
    from 'fass.de'), falling back to Python's IDNA2003 codec for labels IDNA2008 rejects."""
    if host.isascii():
        return host
    try:
        import idna  # transitive dependency of httpx (BSD-3-Clause)
        return idna.encode(host, uts46=True, transitional=False).decode("ascii")
    except ImportError:
        pass
    except Exception:  # noqa: BLE001 - idna.IDNAError and friends: try the lenient codec
        pass
    return host.encode("idna").decode("ascii")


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
            host = _to_ascii_host(host).lower()
        except UnicodeError as e:
            raise ValueError(f"Invalid internationalised domain: {e}") from None
        if not cls._is_ip(host):
            # 2130706433, 0x7f.1, 0177.0.0.1, 127.1 -> 127.0.0.1 (as browsers and getaddrinfo do)
            canon = canonical_ipv4(host)
            if canon is not None:
                host = canon
        if "%" in host:
            raise ValueError("IPv6 zone identifiers are not supported in targets")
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
            return ip_is_non_public(self.host)
        return self.host == "localhost" or self.host.endswith((".local", ".internal", ".lan"))

    @property
    def unicode_host(self) -> str:
        """Host for display: punycode labels decoded (xn--bcher-kva.de -> bücher.de)."""
        if self.is_ip or "xn--" not in self.host:
            return self.host
        out = []
        for label in self.host.split("."):
            if label.startswith("xn--"):
                try:
                    import idna
                    label = idna.decode(label)
                except Exception:  # noqa: BLE001
                    try:
                        label = label.encode("ascii").decode("idna")
                    except UnicodeError:
                        pass
            out.append(label)
        return ".".join(out)

    @property
    def homograph_warning(self) -> str:
        """Non-empty when the IDN host looks like a homograph of another (see homograph_risk)."""
        return "" if self.is_ip else homograph_risk(self.host)

    @property
    def apex(self) -> str:
        """Registrable domain (eTLD+1) from the bundled Public Suffix List, PRIVATE section included:
        www.example.co.uk -> example.co.uk, alice.github.io -> alice.github.io. A host that is itself a
        public suffix (github.io, co.uk) is returned unchanged; IPs and single-label hosts too."""
        if self.is_ip or "." not in self.host:
            return self.host
        try:
            from .psl import registrable_domain
            return registrable_domain(self.host) or self.host
        except OSError:   # data file missing (broken install): old two-label heuristic
            parts = self.host.split(".")
            if len(parts) >= 3 and parts[-2] in _TWO_LEVEL and len(parts[-1]) == 2:
                return ".".join(parts[-3:])
            return ".".join(parts[-2:])

    @property
    def icann_apex(self) -> str:
        """Registrable domain using only the ICANN section (what registries / WHOIS / RDAP know):
        alice.github.io -> github.io."""
        if self.is_ip or "." not in self.host:
            return self.host
        from .psl import registrable_domain
        return registrable_domain(self.host, include_private=False) or self.host

    @property
    def public_suffix(self) -> str:
        """Public suffix of the host ('co.uk', 'github.io'); '' for IP targets."""
        if self.is_ip:
            return ""
        from .psl import public_suffix
        return public_suffix(self.host)

    @property
    def origin(self) -> str:
        default = (self.scheme == "https" and self.port == 443) or (self.scheme == "http" and self.port == 80)
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{netloc}" + ("" if default else f":{self.port}")

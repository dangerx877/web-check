"""Pure parsers and validators for e-mail authentication records (no network access).

Covers SPF (RFC 7208), DMARC (RFC 7489 and its successor RFC 9989 tags ``np``/``t``/``psd``), DKIM key
records (RFC 6376, RFC 8301 key sizes, RFC 8463 Ed25519), MTA-STS (RFC 8461), TLS-RPT (RFC 8460),
BIMI (draft-brand-indicators-for-message-identification), TLSA for SMTP (RFC 6698 / RFC 7672) and MX /
null MX (RFC 5321, RFC 7505).

The validation rules follow the RFCs; where a choice had to be made (what counts as an error versus a
warning, how duplicate includes are counted), behaviour was cross-checked against checkdmarc
(https://github.com/domainaware/checkdmarc, Apache-2.0). No code was copied from it.

Everything here works on untrusted DNS / HTTP text: inputs are length-capped and all regular expressions
are linear (no nested quantifiers).
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import urllib.parse
from typing import Any

MAX_RECORD = 8192            # longest TXT record we will look at (characters)
MAX_TERMS = 128              # SPF terms / DMARC tags processed per record
MAX_POLICY = 65536           # MTA-STS policy bytes parsed
MAX_POLICY_LINES = 200

SPF_MECHANISMS = ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists")
SPF_LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")          # + the redirect modifier
DMARC_POLICIES = ("none", "quarantine", "reject")

_SPF_VERSION_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
_DMARC_VERSION_RE = re.compile(r"^\s*v\s*=\s*DMARC1\s*(?:;|$)", re.IGNORECASE)
_MODIFIER_RE = re.compile(r"^([a-z][a-z0-9_.\-]*)=(.*)$", re.IGNORECASE | re.DOTALL)
_MECH_RE = re.compile(r"^([+\-~?]?)([a-z][a-z0-9_.\-]*)(.*)$", re.IGNORECASE | re.DOTALL)
_CIDR_RE = re.compile(r"^(?:/(\d{1,2}))?(?://(\d{1,3}))?$")
_STS_ID_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")
_SIZE_SUFFIX_RE = re.compile(r"![0-9]+[kmgt]?$", re.IGNORECASE)
_HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9_\-]{1,63}(?<!-)$")


# --------------------------------------------------------------------------- DNS text helpers --
def _unescape_txt(s: str) -> str:
    """Undo RFC 1035 master-file escaping as produced by dnspython (\\" \\\\ and \\DDD)."""
    out = bytearray()
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            ddd = s[i + 1:i + 4]
            if len(ddd) == 3 and ddd.isdigit():
                out.append(min(int(ddd), 255))
                i += 4
                continue
            out += s[i + 1].encode("utf-8", "replace")
            i += 2
            continue
        out += c.encode("utf-8", "replace")
        i += 1
    return out.decode("utf-8", "replace")


def _quoted_strings(record: str) -> list[str]:
    """The raw contents (escapes kept) of the ``"..."`` strings in ``record``, in one linear pass.
    An unterminated final string is ignored. Replaces ``re.findall(r'"((?:[^"\\\\]|\\\\.)*)"')``, which
    restarts at every quote and is quadratic on ``'"\\\\' * n``."""
    out: list[str] = []
    i, n = 0, len(record)
    while True:
        start = record.find('"', i)
        if start < 0:
            return out
        j = start + 1
        while j < n:
            ch = record[j]
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                break
            j += 1
        if j >= n:
            return out                      # unterminated string
        out.append(record[start + 1:j])
        i = j + 1


def txt_join(record: str) -> str:
    """dnspython TXT ``to_text()`` -> plain string (``'"v=spf1 " "-all"'`` -> ``'v=spf1 -all'``).

    The character-strings of one TXT record are concatenated without separators (RFC 7208 §3.3)."""
    record = (record or "")[:MAX_RECORD * 2]
    parts = _quoted_strings(record)
    if not parts:
        return record.strip()[:MAX_RECORD]
    return "".join(_unescape_txt(p) for p in parts)[:MAX_RECORD]


def is_spf_record(text: str) -> bool:
    """True for a record whose version section is exactly ``v=spf1`` (so ``v=spf10`` does not count)."""
    return bool(_SPF_VERSION_RE.match(text or ""))


def is_dmarc_record(text: str) -> bool:
    return bool(_DMARC_VERSION_RE.match(text or ""))


def normalize_domain(name: str) -> str:
    return (name or "").strip().lower().rstrip(".")


def org_domain(name: str) -> str:
    """Organisational domain via the project's Target heuristic (no Public Suffix List dependency)."""
    name = normalize_domain(name)
    try:
        from webcheck_pro.core.target import Target
        return Target.parse(name).apex
    except Exception:  # noqa: BLE001 - malformed names just compare as themselves
        return name


def looks_like_hostname(name: str) -> bool:
    name = normalize_domain(name)
    if not name or len(name) > 253 or "." not in name:
        return False
    return all(_LABEL_RE.match(label) for label in name.split("."))


def parse_tags(record: str) -> dict[str, str]:
    """``k=v; k2=v2`` tag lists (DMARC, DKIM, MTA-STS, TLS-RPT, BIMI). Keys are lower-cased; the first
    occurrence of a duplicated key wins."""
    out: dict[str, str] = {}
    for part in (record or "")[:MAX_RECORD].split(";")[:MAX_TERMS]:
        k, eq, v = part.strip().partition("=")
        k = k.strip().lower()
        if eq and k and k not in out:
            out[k] = v.strip()
    return out


# --------------------------------------------------------------------------- SPF --
def _split_cidr(rest: str) -> tuple[str, str | None]:
    """':domain/24//64' -> ('domain', error-or-None). Returns the domain-spec (may be '')."""
    domain = ""
    if rest.startswith(":"):
        rest = rest[1:]
        slash = rest.find("/")
        domain, rest = (rest, "") if slash < 0 else (rest[:slash], rest[slash:])
        if not domain:
            return "", "empty domain after ':'"
    m = _CIDR_RE.match(rest)
    if not m:
        return domain, f"invalid CIDR length {rest!r}"
    if m.group(1) is not None and int(m.group(1)) > 32:
        return domain, f"IPv4 CIDR length {m.group(1)} > 32"
    if m.group(2) is not None and int(m.group(2)) > 128:
        return domain, f"IPv6 CIDR length {m.group(2)} > 128"
    return domain, None


def parse_spf(record: str) -> dict[str, Any]:
    """Parse one SPF record.

    Returns ``{mechanisms: [{q, mech, value}], modifiers: {}, all: qualifier-or-None,
    errors: [...permerror causes], warnings: [...]}``. ``value`` is the domain-spec (lower-case, no
    trailing dot) for domain mechanisms and the network for ip4/ip6."""
    record = (record or "")[:MAX_RECORD]
    terms = record.split()[1:MAX_TERMS + 1]
    mechs: list[dict[str, str]] = []
    mods: dict[str, str] = {}
    errors: list[str] = []
    warnings: list[str] = []
    all_q: str | None = None
    for t in terms:
        mod = _MODIFIER_RE.match(t)
        if mod:
            k, v = mod.group(1).lower(), mod.group(2)
            if k in ("redirect", "exp"):
                if k in mods:
                    errors.append(f"duplicate {k}= modifier")
                    continue
                if not v:
                    errors.append(f"{k}= modifier without a domain")
                    continue
                v = normalize_domain(v)
            elif k in SPF_MECHANISMS:
                warnings.append(f"'{t[:80]}' is a modifier, not the {k} mechanism ('{k}:' expected); "
                                "receivers ignore it")
            mods.setdefault(k, v)
            continue
        m = _MECH_RE.match(t)
        if not m:
            errors.append(f"invalid term {t[:80]!r}")
            continue
        q, name, rest = m.group(1) or "+", m.group(2).lower(), m.group(3)
        if name not in SPF_MECHANISMS:
            errors.append(f"unknown mechanism {t[:80]!r}")
            continue
        value = ""
        if name == "all":
            if rest:
                errors.append(f"'all' takes no argument: {t[:80]!r}")
                continue
        elif name in ("include", "exists"):
            if not rest.startswith(":") or len(rest) < 2:
                errors.append(f"{name} requires a domain: {t[:80]!r}")
                continue
            value = normalize_domain(rest[1:])
        elif name in ("a", "mx"):
            value, err = _split_cidr(rest)
            if err:
                errors.append(f"{name}: {err}")
                continue
            value = normalize_domain(value)
        elif name == "ptr":
            if rest and not rest.startswith(":"):
                errors.append(f"invalid ptr term {t[:80]!r}")
                continue
            value = normalize_domain(rest[1:]) if rest else ""
        else:  # ip4 / ip6
            if not rest.startswith(":") or len(rest) < 2:
                errors.append(f"{name} requires an address: {t[:80]!r}")
                continue
            value = rest[1:]
            try:
                net = ipaddress.ip_network(value, strict=False)
                if net.version != (4 if name == "ip4" else 6):
                    raise ValueError("wrong address family")
            except ValueError:
                errors.append(f"invalid {name} network {value[:60]!r}")
                continue
        if all_q is not None:
            warnings.append(f"'{t[:80]}' comes after 'all' and is never evaluated")
        mechs.append({"q": q, "mech": name, "value": value})
        if name == "all" and all_q is None:
            all_q = q
    if all_q is not None and "redirect" in mods:
        warnings.append("redirect= is ignored because the record contains an 'all' mechanism")
    return {"mechanisms": mechs, "modifiers": mods, "all": all_q, "errors": errors, "warnings": warnings}


# --------------------------------------------------------------------------- DMARC --
def _parse_report_uris(value: str) -> tuple[list[dict[str, str]], list[str]]:
    uris, errors = [], []
    for raw in value.split(",")[:20]:
        raw = raw.strip()
        if not raw:
            continue
        low = raw.lower()
        if low.startswith("mailto:"):
            addr = urllib.parse.unquote(_SIZE_SUFFIX_RE.sub("", raw[7:]))
            local, at, dom = addr.rpartition("@")
            dom = normalize_domain(dom)
            if not at or not local or not looks_like_hostname(dom):
                errors.append(f"invalid mailto: address {raw[:100]!r}")
                continue
            uris.append({"uri": raw[:200], "scheme": "mailto", "address": addr[:200], "domain": dom})
        elif low.startswith("https://"):
            host = normalize_domain(urllib.parse.urlsplit(raw).hostname or "")
            uris.append({"uri": raw[:200], "scheme": "https", "address": "", "domain": host})
        elif "@" in raw:
            errors.append(f"report address {raw[:100]!r} lacks the 'mailto:' scheme; receivers ignore it")
        else:
            errors.append(f"unsupported report URI {raw[:100]!r}")
    return uris, errors


def parse_dmarc(record: str) -> dict[str, Any]:
    """Validate a DMARC record. ``policy`` is the policy receivers apply (``None`` if the record must be
    ignored); RFC 7489 §6.6.3: an invalid/missing p= with a valid rua= is treated as p=none."""
    tags = parse_tags(record)
    errors: list[str] = []
    warnings: list[str] = []
    out: dict[str, Any] = {"tags": tags, "errors": errors, "warnings": warnings}
    p = tags.get("p", "").lower()
    rua, rua_err = _parse_report_uris(tags.get("rua", ""))
    ruf, ruf_err = _parse_report_uris(tags.get("ruf", ""))
    errors += [f"rua: {e}" for e in rua_err] + [f"ruf: {e}" for e in ruf_err]
    if p in DMARC_POLICIES:
        policy: str | None = p
    else:
        errors.append("missing p= tag" if "p" not in tags else f"invalid p={tags['p'][:30]!r}")
        policy = "none" if rua else None
    sp = tags.get("sp", "").lower()
    if "sp" in tags and sp not in DMARC_POLICIES:
        errors.append(f"invalid sp={tags['sp'][:30]!r} (ignored)")
        sp = ""
    np_ = tags.get("np", "").lower()
    if "np" in tags and np_ not in DMARC_POLICIES:
        errors.append(f"invalid np={tags['np'][:30]!r} (ignored)")
        np_ = ""
    pct = 100
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
            if not 0 <= pct <= 100:
                raise ValueError
        except ValueError:
            errors.append(f"invalid pct={tags['pct'][:30]!r} (treated as 100)")
            pct = 100
    test_mode = tags.get("t", "n").lower() == "y"
    if "t" in tags and tags["t"].lower() not in ("y", "n"):
        errors.append(f"invalid t={tags['t'][:10]!r}")
    for k in ("adkim", "aspf"):
        if k in tags and tags[k].lower() not in ("r", "s"):
            errors.append(f"invalid {k}={tags[k][:10]!r} (must be r or s)")
    known = {"v", "p", "sp", "np", "pct", "t", "adkim", "aspf", "rua", "ruf", "fo", "rf", "ri", "psd"}
    unknown = [k for k in tags if k not in known]
    if unknown:
        warnings.append("unknown tags ignored: " + ", ".join(sorted(unknown)[:10]))
    if "rua" not in tags:
        warnings.append("no rua= aggregate report address: the owner gets no visibility of spoofing")
    out.update(policy=policy, sp=sp or policy, np=np_ or sp or policy, pct=pct, test_mode=test_mode,
               rua=rua, ruf=ruf)
    return out


def dmarc_enforced(d: dict[str, Any] | None) -> bool:
    """Full enforcement: p=quarantine/reject applied to 100 % of mail and not in test mode."""
    return bool(d) and d.get("policy") in ("quarantine", "reject") and d.get("pct", 100) >= 100 \
        and not d.get("test_mode")


# --------------------------------------------------------------------------- DKIM --
def parse_dkim(record: str) -> dict[str, Any] | None:
    """Parse a DKIM key record; ``None`` if the TXT record is not a DKIM key (e.g. a wildcard TXT)."""
    tags = parse_tags(record)
    v = tags.get("v")
    if "p" not in tags or (v is not None and v.upper() != "DKIM1"):
        return None
    key_type = tags.get("k", "rsa").lower()
    res: dict[str, Any] = {"key_type": key_type, "bits": None, "revoked": False,
                           "testing": "y" in tags.get("t", "").lower().split(":"), "error": None}
    p = re.sub(r"\s+", "", tags["p"])[:MAX_RECORD]
    if not p:
        res["revoked"] = True
        return res
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4), validate=True)
    except (binascii.Error, ValueError):
        res["error"] = "public key is not valid base64"
        return res
    if key_type == "ed25519":
        res["bits"] = 256 if len(der) == 32 else None
        if len(der) != 32:
            res["error"] = f"Ed25519 key must be 32 bytes, got {len(der)}"
        return res
    if key_type != "rsa":
        res["error"] = f"unknown key type k={key_type[:20]}"
        return res
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = serialization.load_der_public_key(der)
        if isinstance(key, rsa.RSAPublicKey):
            res["bits"] = key.key_size
        else:
            res["error"] = "k=rsa but the key is not an RSA key"
    except Exception:  # noqa: BLE001 - malformed DER from DNS
        res["error"] = "public key could not be decoded"
    return res


# --------------------------------------------------------------------------- MX --
def parse_mx(records: list[str]) -> list[tuple[int, str]]:
    """['10 mx1.example.com.', '0 .'] -> [(0, ''), (10, 'mx1.example.com')] sorted by preference."""
    out = []
    for r in records[:64]:
        pref, _, host = (r or "").strip().partition(" ")
        try:
            out.append((int(pref), normalize_domain(host)))
        except ValueError:
            continue
    return sorted(out)


def is_null_mx(mx: list[tuple[int, str]]) -> bool:
    """RFC 7505: a single MX with preference 0 and exchange '.' says the domain accepts no mail."""
    return any(host == "" for _, host in mx)


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- MTA-STS --
def parse_sts_txt(record: str) -> dict[str, Any]:
    tags = parse_tags(record)
    errors = []
    if tags.get("v") != "STSv1":
        errors.append("v= must be exactly STSv1")
    if not _STS_ID_RE.match(tags.get("id", "")):
        errors.append("id= must be 1-32 letters/digits")
    return {"tags": tags, "id": tags.get("id", ""), "errors": errors}


def parse_sts_policy(text: str) -> dict[str, Any]:
    """Parse and validate an MTA-STS policy file (RFC 8461 §3.2)."""
    out: dict[str, Any] = {"mx": [], "errors": [], "warnings": []}
    for line in (text or "")[:MAX_POLICY].splitlines()[:MAX_POLICY_LINES]:
        k, sep, v = line.partition(":")
        if not sep:
            if line.strip():
                out["errors"].append(f"malformed line {line[:60]!r}")
            continue
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            if v:
                out["mx"].append(v.lower().rstrip("."))
        elif k in out:
            out["warnings"].append(f"duplicate key {k}")
        else:
            out[k] = v
    if out.get("version") != "STSv1":
        out["errors"].append("version must be STSv1")
    mode = out.get("mode")
    if mode not in ("enforce", "testing", "none"):
        out["errors"].append(f"invalid or missing mode ({str(mode)[:20]!r})")
    raw_age = out.get("max_age")
    if raw_age is None or not str(raw_age).isdigit() or len(str(raw_age)) > 10 or int(raw_age) > 31557600:
        out["errors"].append("max_age must be an integer between 0 and 31557600")
        out["max_age"] = None
    else:
        out["max_age"] = int(raw_age)
        if mode == "enforce" and out["max_age"] < 86400:
            out["warnings"].append(f"max_age={raw_age} is below one day; RFC 8461 suggests weeks")
    if mode in ("enforce", "testing") and not out["mx"]:
        out["errors"].append(f"mode {mode} requires at least one mx: line")
    return out


def sts_mx_matches(host: str, pattern: str) -> bool:
    """RFC 8461 §4.1: exact match, or '*.example.com' matching exactly one extra left-most label."""
    host, pattern = normalize_domain(host), normalize_domain(pattern)
    if pattern.startswith("*."):
        _, dot, rest = host.partition(".")
        return bool(dot) and rest == pattern[2:]
    return host == pattern


# --------------------------------------------------------------------------- TLS-RPT / BIMI --
def parse_tlsrpt(record: str) -> dict[str, Any]:
    tags = parse_tags(record)
    errors, uris = [], []
    if tags.get("v") != "TLSRPTv1":
        errors.append("v= must be exactly TLSRPTv1")
    for raw in tags.get("rua", "").split(",")[:10]:
        raw = raw.strip()
        if raw.lower().startswith(("mailto:", "https://")):
            uris.append(raw[:200])
        elif raw:
            errors.append(f"unsupported rua URI {raw[:100]!r} (mailto: or https: only)")
    if not uris:
        errors.append("no valid rua= destination")
    return {"tags": tags, "rua": uris, "errors": errors}


def parse_bimi(record: str) -> dict[str, Any]:
    tags = parse_tags(record)
    errors, warnings = [], []
    logo, authority = tags.get("l", ""), tags.get("a", "")
    if tags.get("v", "").upper() != "BIMI1":
        errors.append("v= must be BIMI1")
    if logo and not logo.lower().startswith("https://"):
        errors.append("l= logo must be an https:// URL")
    elif logo and not urllib.parse.urlsplit(logo).path.lower().endswith(".svg"):
        warnings.append("l= logo should be an SVG Tiny PS file (.svg)")
    if authority and not authority.lower().startswith("https://"):
        errors.append("a= evidence document must be an https:// URL")
    if logo and not authority:
        warnings.append("no a= mark certificate (VMC/CMC): Gmail and Apple Mail will not show the logo")
    return {"tags": tags, "logo": logo[:300], "authority": authority[:300], "declined": not logo,
            "errors": errors, "warnings": warnings}


# --------------------------------------------------------------------------- TLSA --
_TLSA_HEXLEN = {1: 64, 2: 128}


def parse_tlsa(record: str) -> dict[str, Any]:
    """'3 1 1 ABCD...' (dnspython may split the hex into blocks) -> fields + syntax errors."""
    parts = (record or "")[:4096].split()
    res: dict[str, Any] = {"usage": None, "selector": None, "mtype": None, "data": "", "errors": []}
    if len(parts) < 4 or not all(p.isdigit() for p in parts[:3]):
        res["errors"].append("malformed TLSA record")
        return res
    res["usage"], res["selector"], res["mtype"] = (int(x) for x in parts[:3])
    data = "".join(parts[3:]).lower()
    res["data"] = data
    if res["usage"] > 3 or res["selector"] > 1 or res["mtype"] > 2:
        res["errors"].append("usage/selector/matching-type out of range")
    if not _HEX_RE.match(data):
        res["errors"].append("association data is not hexadecimal")
    elif res["mtype"] in _TLSA_HEXLEN and len(data) != _TLSA_HEXLEN[res["mtype"]]:
        res["errors"].append(f"matching type {res['mtype']} needs {_TLSA_HEXLEN[res['mtype']]} hex digits, "
                             f"got {len(data)}")
    return res


def tlsa_matches(tlsa: dict[str, Any], cert_der: bytes) -> bool | None:
    """Does a DANE-EE (usage 3) record match the leaf certificate? None if not checkable here."""
    if tlsa.get("errors") or tlsa.get("usage") != 3 or not cert_der:
        return None
    import hashlib
    if tlsa["selector"] == 1:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives import serialization
            cert = x509.load_der_x509_certificate(cert_der)
            blob = cert.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)
        except Exception:  # noqa: BLE001
            return None
    else:
        blob = cert_der
    digest = {0: blob, 1: hashlib.sha256(blob).digest(), 2: hashlib.sha512(blob).digest()}[tlsa["mtype"]]
    return digest.hex() == tlsa["data"]

"""Shared DNS helpers for the ``dns_records`` and ``dns_security`` modules (not a module itself).

``ctx.dns()`` (core) answers "what records exist" and folds NXDOMAIN and NODATA into ``[]``. Several checks
need more than that: dangling CNAME / MX / NS detection must tell NXDOMAIN apart from "no record of this
type" and from a resolver failure, DNSSEC analysis needs the RRSIGs, and nameserver checks must talk to each
authoritative server directly (RD=0), as Zonemaster and dnsrecon do.

    lookup(ctx, name, rtype)      -> dict   status ok|nodata|nxdomain|servfail|timeout|error, records, ttl,
                                            canonical (end of the CNAME chain); retried once on timeouts
    query(server, name, rtype)    -> Message  one raw query to one server (UDP, TCP fallback on truncation)
    resolver_query(ctx, ...)      -> Message | None  raw query to the configured recursive resolver(s)
    find_zone(ctx, host, apex)    -> str    the DNS zone that contains host (SOA walk), apex as fallback
    to_unicode(host)              -> str    U-label form of a punycode (xn--) hostname, for display
    random_label()                -> str    a label that will not exist (wildcard / recursion probes)
"""

from __future__ import annotations

import ipaddress
import secrets

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver

RETRIES = 1                 # extra attempts after a timeout / SERVFAIL (dnsx default is 2, dnsrecon 0)
DIRECT_TIMEOUT = 2.5        # seconds for one direct query to an authoritative server
EDNS_PAYLOAD = 1232         # DNS flag day 2020 recommendation


def _err(e: Exception) -> str:
    return f"{type(e).__name__}: {e}"[:200]


def lookup(ctx, name: str, rtype: str, retries: int = RETRIES) -> dict:
    """Resolve through ctx.resolver and keep the outcome type (cached per scan)."""
    name = name.rstrip(".").lower()

    def q() -> dict:
        last: tuple[str, str] = ("error", "no attempt")
        for _ in range(max(0, retries) + 1):
            ctx.check_cancelled()
            try:
                ans = ctx.resolver.resolve(name, rtype, raise_on_no_answer=False)
            except dns.resolver.NXDOMAIN as e:
                try:
                    canon = str(e.canonical_name).rstrip(".").lower()
                except Exception:  # noqa: BLE001 - property raises when it has no responses
                    canon = name
                return {"status": "nxdomain", "records": [], "ttl": None, "canonical": canon}
            except dns.resolver.NoAnswer:
                return {"status": "nodata", "records": [], "ttl": None, "canonical": name}
            except dns.resolver.NoNameservers as e:     # every server answered SERVFAIL / REFUSED
                last = ("servfail", _err(e))
                continue
            except dns.exception.Timeout as e:          # includes LifetimeTimeout
                last = ("timeout", _err(e))
                continue
            except Exception as e:  # noqa: BLE001 - YXDOMAIN, bad names, ...
                return {"status": "error", "records": [], "ttl": None, "canonical": name, "error": _err(e)}
            canon = str(ans.canonical_name).rstrip(".").lower()
            if ans.rrset is None:
                return {"status": "nodata", "records": [], "ttl": None, "canonical": canon}
            return {"status": "ok", "records": [r.to_text() for r in ans.rrset][:200], "ttl": ans.rrset.ttl,
                    "canonical": canon}
        return {"status": last[0], "records": [], "ttl": None, "canonical": name, "error": last[1]}

    return ctx.memo(f"dnsx:{name}:{rtype.upper()}", q)


def query(server: str, name: str, rtype: str, *, port: int = 53, rd: bool = False, cd: bool = False,
          do: bool = False, timeout: float = DIRECT_TIMEOUT) -> dns.message.Message:
    """One query to one server. Raises dns.exception.Timeout / OSError / dns.exception.DNSException."""
    q = dns.message.make_query(name, rtype, want_dnssec=do, use_edns=0, payload=EDNS_PAYLOAD)
    if rd:
        q.flags |= dns.flags.RD
    else:
        q.flags &= ~dns.flags.RD
    if cd:
        q.flags |= dns.flags.CD
    resp, _tcp = dns.query.udp_with_fallback(q, server, timeout=timeout, port=port)
    return resp


def resolver_servers(ctx) -> list[str]:
    """IP-address nameservers of ctx.resolver (DoH/DoT URLs are skipped)."""
    out = []
    for ns in list(getattr(ctx.resolver, "nameservers", []) or [])[:4]:
        s = str(ns)
        try:
            ipaddress.ip_address(s)
        except ValueError:
            continue
        out.append(s)
    return out


def resolver_query(ctx, name: str, rtype: str, *, do: bool = True, cd: bool = True,
                   timeout: float = 3.0) -> dns.message.Message | None:
    """Raw recursive query (RD=1) with DO/CD bits to the configured resolvers; None if none answered.

    CD=1 asks a validating resolver to hand over the data even if it is bogus, so the zone's DNSSEC problems
    can be diagnosed instead of showing up as an opaque SERVFAIL."""
    port = int(getattr(ctx.resolver, "port", 53) or 53)
    for server in resolver_servers(ctx):
        ctx.check_cancelled()
        for _ in range(RETRIES + 1):
            try:
                return query(server, name, rtype, port=port, rd=True, cd=cd, do=do, timeout=timeout)
            except dns.exception.Timeout:
                continue
            except Exception:  # noqa: BLE001 - unreachable server: try the next one
                break
    return None


def rrset_of(msg: dns.message.Message | None, name: str, rtype: str, section: str = "answer"):
    """The RRset (rtype at name) from a message section, or None."""
    if msg is None:
        return None
    want = dns.name.from_text(name)
    rdtype = dns.rdatatype.from_text(rtype)
    for rrs in getattr(msg, section):
        if rrs.name == want and rrs.rdtype == rdtype:
            return rrs
    return None


def rrsigs_for(msg: dns.message.Message | None, name: str, covered: str, section: str = "answer"):
    """The RRSIG RRset covering ``covered`` at name, or None."""
    if msg is None:
        return None
    want = dns.name.from_text(name)
    cov = dns.rdatatype.from_text(covered)
    for rrs in getattr(msg, section):
        if rrs.name == want and rrs.rdtype == dns.rdatatype.RRSIG and rrs.covers == cov:
            return rrs
    return None


def rcode_text(msg: dns.message.Message) -> str:
    return dns.rcode.to_text(msg.rcode())


def find_zone(ctx, host: str, apex: str) -> str:
    """The zone that holds ``host`` (zone cut found by an SOA walk, like dig +trace / Zonemaster).

    ``Target.apex`` is a suffix-list heuristic: it is wrong for delegated sub-zones (dev.example.com served by
    other nameservers) and for suffixes it does not know (example.pvt.k12.ma.us). Falls back to apex when the
    walk fails or ends above it (a host that does not exist below a public suffix)."""
    host, apex = host.rstrip(".").lower(), apex.rstrip(".").lower()

    def f() -> str:
        try:
            z = dns.resolver.zone_for_name(host + ".", resolver=ctx.resolver, lifetime=8.0)
        except Exception:  # noqa: BLE001
            return apex
        zone = z.to_text().rstrip(".").lower()
        if not zone or zone.count(".") < apex.count(".") or not (host == zone or host.endswith("." + zone)):
            return apex
        return zone

    return ctx.memo(f"dns_zone:{host}", f)


def parent_zone(zone: str) -> str:
    return zone.split(".", 1)[1] if "." in zone else ""


def to_unicode(host: str) -> str:
    """Display form of an IDN: xn--bcher-kva.example -> bücher.example (unchanged if not decodable)."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")   # IDNA2008-safe (faß, not fass)
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def random_label() -> str:
    return "wcp-" + secrets.token_hex(8)

"""DNS security: DNSSEC validation, nameserver health (lame / inconsistent / open recursion) and AXFR exposure.

Modelled on the Zonemaster test cases (https://github.com/zonemaster/zonemaster, docs/public/specifications/
tests): DNSSEC01/02/03/04/05/07/08/09/11/14, DELEGATION01/02/04, CONSISTENCY01/04/05, NAMESERVER01/03.
Only thresholds and test ideas are reused, no code.

* DNSSEC data is fetched from the configured resolver with the CD bit (so a bogus zone can be diagnosed instead
  of showing up as SERVFAIL) and validated locally with dnspython: DS -> DNSKEY match, RRSIG(DNSKEY) by a
  DS-matched key, RRSIG(SOA), signature validity windows, algorithm and digest deprecation (RFC 8624),
  RSA key size, NSEC3 iterations (RFC 9276).
* Nameserver checks query every authoritative server directly (RD=0, a handful of UDP queries each).
  An address family where *no* server answers is treated as a scanner connectivity problem, not a finding.
* Zone transfer (AXFR) is attempted only with the 'active' profile AND confirmed authorisation.
"""

from __future__ import annotations

import time
import warnings
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.flags
import dns.name
import dns.query
import dns.rcode
import dns.rdataset
import dns.rdatatype
import dns.resolver
import dns.xfr

with warnings.catch_warnings():          # dnspython imports DSA support, deprecated in cryptography
    warnings.simplefilter("ignore")
    import dns.dnssec

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import require_domain
from webcheck_pro.modules.recon._dns_common import (
    find_zone,
    lookup,
    parent_zone,
    query,
    random_label,
    resolver_query,
    rrset_of,
    rrsigs_for,
)

MAX_NS = 6
AXFR_TIMEOUT = 5.0
AXFR_LIFETIME = 10.0
AXFR_MAX_RECORDS = 20_000
SIG_WARN_SECONDS = 3 * 86400                 # Zonemaster DNSSEC04 / common monitoring threshold
PROBE_TIMEOUT = 2.5                          # per direct query to an authoritative server
NSEC3_ITER_WARN = 100                        # RFC 9276 3.2: validators may treat higher counts as insecure

ALGORITHMS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
              8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
              15: "ED25519", 16: "ED448", 17: "SM2SM3", 23: "ECC-GOST12"}
DEPRECATED_ALGORITHMS = {1, 3, 5, 6, 7, 12}        # RFC 8624 3.1 MUST NOT / NOT RECOMMENDED for signing
DIGESTS = {1: "SHA-1", 2: "SHA-256", 3: "GOST R 34.11-94", 4: "SHA-384"}
RSA_ALGORITHMS = {1, 5, 7, 8, 10}


def dnssec_status(dnskey: list[str], ds: list[str]) -> str:
    """Coarse status from record presence only (used when the resolver returns no DNSSEC data)."""
    if dnskey and ds:
        return "signed"
    if dnskey and not ds:
        return "signed (no DS at parent: chain of trust broken)"
    if ds and not dnskey:
        return "DS present but no DNSKEY (broken)"
    return "unsigned"


def _alg_name(n: int) -> str:
    return ALGORITHMS.get(n, str(n))


def rsa_bits(key: bytes) -> int | None:
    """RFC 3110 public key: exponent length (1 or 3 bytes), exponent, modulus."""
    if not key:
        return None
    if key[0] == 0:
        if len(key) < 3:
            return None
        elen, off = int.from_bytes(key[1:3], "big"), 3
    else:
        elen, off = key[0], 1
    mod = key[off + elen:].lstrip(b"\x00")
    return mod and (len(mod) * 8 - (8 - mod[0].bit_length())) or None


def parse_dnskey(records: list[str]) -> list[dict]:
    out = []
    for r in records[:20]:
        p = r.split()
        if len(p) >= 3:
            flags = p[0]
            alg = int(p[2]) if p[2].isdigit() else p[2]
            out.append({"flags": flags, "role": "KSK" if flags == "257" else "ZSK" if flags == "256" else flags,
                        "algorithm": _alg_name(alg) if isinstance(alg, int) else alg})
    return out


def _issue(out: list, code: str, msg: str) -> None:
    if len(out) < 50:
        out.append({"code": code, "message": msg})


def analyze_dnssec(zone: str, ds, dnskey, dnskey_sigs, soa, soa_sigs, nsec3param=None,
                   now: float | None = None) -> dict:
    """Validate a zone's DNSSEC data (dnspython RRsets; any may be None).

    status: unsigned | insecure | secure | bogus | indeterminate
      insecure       DNSKEY published but no DS at the parent (an "island of security": not validated)
      indeterminate  signed, but the resolver returned no RRSIGs (it strips DNSSEC data), so not checkable
    errors make the zone bogus (validating resolvers answer SERVFAIL); warnings do not."""
    now = time.time() if now is None else now
    name = dns.name.from_text(zone)
    errors: list[dict] = []
    warns: list[dict] = []
    keys = list(dnskey) if dnskey is not None else []
    dss = list(ds) if ds is not None else []
    key_info = []
    for k in keys[:20]:
        info = {"flags": k.flags, "role": "KSK" if k.flags & 1 else "ZSK", "algorithm": _alg_name(k.algorithm),
                "algorithm_number": int(k.algorithm), "keytag": dns.dnssec.key_id(k), "revoked": bool(k.flags & 0x80)}
        if int(k.algorithm) in RSA_ALGORITHMS:
            info["bits"] = rsa_bits(k.key)
        key_info.append(info)
    result = {"status": "unsigned", "dnskey": key_info, "ds": [], "signatures": [], "nsec3": None,
              "errors": errors, "warnings": warns}

    if not keys and not dss:
        return result
    if dss and not keys:
        _issue(errors, "DS_NO_DNSKEY", "the parent publishes a DS record but the zone has no DNSKEY")
        result["status"] = "bogus"
        result["ds"] = [{"keytag": d.key_tag, "algorithm": _alg_name(d.algorithm),
                         "digest_type": DIGESTS.get(d.digest_type, str(d.digest_type)), "matches": False}
                        for d in dss[:10]]
        return result

    # --- DS -> DNSKEY (DNSSEC02) and digest algorithms (DNSSEC01)
    matched_keys = []
    verifiable_ds = False
    for d in dss[:10]:
        entry = {"keytag": d.key_tag, "algorithm": _alg_name(d.algorithm),
                 "digest_type": DIGESTS.get(d.digest_type, str(d.digest_type)), "matches": False}
        if d.digest_type in DIGESTS and d.digest_type != 3:
            verifiable_ds = True
            for k in keys:
                if dns.dnssec.key_id(k) != d.key_tag or k.algorithm != d.algorithm:
                    continue
                try:
                    cand = dns.dnssec.make_ds(name, k, d.digest_type, policy=dns.dnssec.allow_all_policy)
                except Exception:  # noqa: BLE001, S112 - unsupported digest
                    continue
                if cand.digest == d.digest:
                    entry["matches"] = True
                    if k not in matched_keys:
                        matched_keys.append(k)
        result["ds"].append(entry)
    if dss:
        digest_types = {d.digest_type for d in dss}
        if digest_types <= {1, 3}:
            _issue(warns, "DS_DIGEST_DEPRECATED", "DS records use only deprecated digest algorithms ("
                   + ", ".join(DIGESTS.get(t, str(t)) for t in sorted(digest_types)) + "); add a SHA-256 DS")
        if verifiable_ds and not matched_keys:
            _issue(errors, "DS_NO_MATCH", "no DS record at the parent matches a DNSKEY of the zone "
                   f"(DS key tags {sorted({d.key_tag for d in dss})}, DNSKEY tags "
                   f"{sorted({dns.dnssec.key_id(k) for k in keys})})")

    # --- algorithms (DNSSEC05) and key sizes (DNSSEC14)
    for alg in sorted({int(k.algorithm) for k in keys}):
        if alg in DEPRECATED_ALGORITHMS:
            _issue(warns, "ALGORITHM_DEPRECATED", f"DNSKEY algorithm {alg} ({_alg_name(alg)}) is deprecated "
                   "(RFC 8624); some validators treat it as insecure")
    for info in key_info:
        if info.get("bits") and info["bits"] < 1024:
            _issue(warns, "RSA_KEY_SHORT", f"RSA key {info['keytag']} is only {info['bits']} bits")

    # --- signatures (DNSSEC04/08/09)
    if dnskey_sigs is None and soa_sigs is None:
        result["status"] = "indeterminate" if not errors else "bogus"
        if not dss:
            result["status"] = "insecure"
        return _nsec3(result, nsec3param, warns)

    def check(rrset, sigs, keyset, label):
        if rrset is None:
            return
        if sigs is None:
            _issue(errors, "NO_RRSIG", f"{label} has no RRSIG")
            return
        for s in list(sigs)[:10]:
            result["signatures"].append({"covers": label, "keytag": s.key_tag, "algorithm": _alg_name(s.algorithm),
                                         "inception": int(s.inception), "expiration": int(s.expiration)})
            if s.expiration < now:
                _issue(errors, "RRSIG_EXPIRED", f"RRSIG over {label} (key {s.key_tag}) expired "
                       f"{int((now - s.expiration) // 3600)} h ago")
            elif s.inception > now + 300:
                _issue(errors, "RRSIG_NOT_YET_VALID", f"RRSIG over {label} (key {s.key_tag}) is not valid yet")
            elif s.expiration - now < SIG_WARN_SECONDS:
                _issue(warns, "RRSIG_EXPIRES_SOON", f"RRSIG over {label} (key {s.key_tag}) expires in "
                       f"{int((s.expiration - now) // 3600)} h")
        if not keyset:
            return
        try:
            dns.dnssec.validate(rrset, sigs, {name: keyset}, now=now, policy=dns.dnssec.allow_all_policy)
        except dns.dnssec.ValidationFailure as e:
            if not any(x["code"] in ("RRSIG_EXPIRED", "RRSIG_NOT_YET_VALID") for x in errors):
                _issue(errors, "RRSIG_INVALID", f"no valid RRSIG over {label}: {e}"[:300])

    trust = matched_keys if dss and matched_keys else keys
    trust_set = dns.rdataset.Rdataset(dnskey.rdclass, dnskey.rdtype)
    for k in trust:
        trust_set.add(k)
    check(dnskey, dnskey_sigs, trust_set, "DNSKEY")
    check(soa, soa_sigs, dnskey, "SOA")

    if errors and dss:
        result["status"] = "bogus"
    elif dss:
        result["status"] = "secure"
    else:
        result["status"] = "insecure"
    return _nsec3(result, nsec3param, warns)


def _nsec3(result: dict, nsec3param, warns: list) -> dict:
    """DNSSEC03 / RFC 9276: NSEC3 iterations must be 0 and the salt empty."""
    if nsec3param is None:
        return result
    p = list(nsec3param)[:1]
    if not p:
        return result
    it, salt = int(p[0].iterations), p[0].salt.hex()
    result["nsec3"] = {"iterations": it, "salt": salt or "-", "algorithm": int(p[0].algorithm)}
    if it > NSEC3_ITER_WARN:
        _issue(warns, "NSEC3_ITERATIONS_HIGH", f"NSEC3 uses {it} iterations; RFC 9276 requires 0 and "
               "validators may treat the zone as insecure above 100-150")
    return result


def analyze_nameservers(zone: str, ns_names: list[str], results: list[dict], parent_ns: list[str] | None) -> dict:
    """Zonemaster-style delegation checks from direct per-server answers.

    results: [{"nameserver", "address", "family" (4|6), "status" ok|timeout|unreachable|error,
               "rcode", "aa", "serial", "ns": [...], "recursive": bool|None}]"""
    issues: list[dict] = []

    def add(code, sev, msg):
        issues.append({"code": code, "severity": sev, "message": msg})

    unreachable_families = []
    for fam in (4, 6):
        fam_res = [r for r in results if r.get("family") == fam]
        if fam_res and all(r["status"] != "ok" for r in fam_res):
            unreachable_families.append(fam)
    usable = [r for r in results if r.get("family") not in unreachable_families]
    answered = [r for r in usable if r["status"] == "ok"]

    for r in usable:
        where = f"{r['nameserver']} ({r['address']})"
        if r["status"] != "ok":
            add("NS_NOT_RESPONDING", "low", f"{where} did not answer ({r.get('detail') or r['status']})")
        elif r["rcode"] != "NOERROR" or not r["aa"] or r.get("serial") is None:
            why = r["rcode"] if r["rcode"] != "NOERROR" else ("no AA flag" if not r["aa"] else "no SOA")
            add("LAME", "medium", f"{where} is not authoritative for {zone} ({why})")
    auth = [r for r in answered if r["rcode"] == "NOERROR" and r["aa"] and r.get("serial") is not None]

    serials = sorted({r["serial"] for r in auth})
    if len(serials) > 1:
        add("SOA_SERIAL_MISMATCH", "low", "SOA serial differs between nameservers: " + ", ".join(
            f"{r['nameserver']}={r['serial']}" for r in auth[:8]))
    expected = sorted({n.rstrip(".").lower() for n in ns_names})
    ns_sets = {tuple(r["ns"]) for r in auth if r.get("ns")}
    if len(ns_sets) > 1 or (len(ns_sets) == 1 and next(iter(ns_sets)) != tuple(expected)):
        add("NS_MISMATCH", "low", f"nameservers disagree on the NS set of {zone}: resolver sees {expected}; "
            + "; ".join(f"{r['nameserver']}: {r['ns']}" for r in auth if r.get("ns"))[:400])
    if parent_ns:
        child = set(expected)
        if set(parent_ns) != child:
            add("DELEGATION_MISMATCH", "low", f"parent delegation {sorted(parent_ns)} differs from the zone's NS "
                f"records {sorted(child)}")
    if len(expected) < 2:
        add("SINGLE_NS", "low", f"{zone} has only {len(expected)} nameserver (at least two are required)")
    addrs = {r["address"] for r in results if r.get("address")}
    if len(expected) >= 2 and len(addrs) == 1:
        add("SINGLE_NS", "low", f"all nameservers of {zone} share one IP address {next(iter(addrs))}")
    rec = [r for r in answered if r.get("recursive")]
    if rec:
        add("OPEN_RECURSION", "medium", "nameserver answers recursive queries for other domains: "
            + ", ".join(f"{r['nameserver']} ({r['address']})" for r in rec))
    return {
        "issues": issues,
        "ipv6_nameservers": any(r.get("family") == 6 for r in results),
        "unreachable_families": unreachable_families,
        "serials": serials,
    }


def _family(ip: str) -> int:
    return 6 if ":" in ip else 4


@register
class DnsSecurity(BaseModule):
    name = "dns_security"
    label = "DNSSEC & Nameservers"
    category = Category.RECON
    level = Intrusiveness.SAFE
    description = ("Validates DNSSEC (DS/DNSKEY/RRSIG), checks each authoritative nameserver for lame, inconsistent "
                   "or recursive answers, and (active profile + authorisation only) tests AXFR zone transfer.")
    order = 25

    def run(self):
        require_domain(self.ctx, "DNS security check")
        host, apex = self.ctx.target.host, self.ctx.target.apex
        zone = find_zone(self.ctx, host, apex)
        try:
            ns = sorted({r.rstrip(".").lower() for r in self.ctx.dns(zone, "NS")})
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(f"NS lookup for {zone} failed: {type(e).__name__}: {e}") from None
        if not ns:
            raise Skip(f"no NS records for {zone} (domain may not exist)")

        errors: dict[str, str] = {}
        dnssec = self._dnssec(zone, errors)
        self.ctx.check_cancelled()
        endpoints = self._endpoints(ns[:MAX_NS])
        ns_results = self._probe_all(zone, endpoints)
        parent_ns = self._parent_delegation(zone)
        health = analyze_nameservers(zone, ns, ns_results, parent_ns)
        self._ns_findings(zone, health)

        cfg = self.ctx.config
        if cfg.authorized and cfg.max_level >= Intrusiveness.ACTIVE:
            axfr = self._axfr_all(zone, endpoints)
            axfr_note = "tested"
        else:
            axfr = []
            axfr_note = "not tested: zone transfer probing needs the 'active' profile and confirmed authorisation"
        self._axfr_findings(axfr)

        return {
            "apex": apex,
            "zone": zone,
            "nameservers": ns,
            "dnssec": dnssec,
            "nameserver_checks": {"servers": ns_results, "parent_delegation": parent_ns, **health},
            "zone_transfer": axfr,
            "zone_transfer_status": axfr_note,
            "errors": errors,
        }

    # ------------------------------------------------------------------ DNSSEC --
    def _dnssec(self, zone: str, errors: dict) -> dict:
        msgs = {t: resolver_query(self.ctx, zone, t) for t in ("DS", "DNSKEY", "SOA", "NSEC3PARAM")}
        ad = self._ad_flag(zone)
        if all(m is None for m in msgs.values()):
            # raw queries impossible (e.g. DoH resolver): fall back to presence-only via ctx.dns
            def safe(rtype):
                try:
                    return self.ctx.dns(zone, rtype)
                except Exception as e:  # noqa: BLE001
                    errors[f"{zone} {rtype}"] = f"{type(e).__name__}: {e}"[:200]
                    return []
            dnskey, ds = safe("DNSKEY"), safe("DS")
            coarse = dnssec_status(dnskey, ds)
            status = {"signed": "indeterminate", "unsigned": "unsigned"}.get(
                coarse, "insecure" if dnskey else "bogus")
            res = {"status": status, "dnskey": parse_dnskey(dnskey), "ds": [], "signatures": [], "nsec3": None,
                   "errors": [], "warnings": [], "validation": "unavailable (resolver returned no raw answers)"}
            if status == "bogus":
                res["errors"].append({"code": "DS_NO_DNSKEY", "message": coarse})
        else:
            for t, m in msgs.items():
                if m is None:
                    errors[f"{zone} {t}"] = "no answer from the resolver"
                elif m.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    errors[f"{zone} {t}"] = dns.rcode.to_text(m.rcode())
            res = analyze_dnssec(
                zone, rrset_of(msgs["DS"], zone, "DS"), rrset_of(msgs["DNSKEY"], zone, "DNSKEY"),
                rrsigs_for(msgs["DNSKEY"], zone, "DNSKEY"), rrset_of(msgs["SOA"], zone, "SOA"),
                rrsigs_for(msgs["SOA"], zone, "SOA"), rrset_of(msgs["NSEC3PARAM"], zone, "NSEC3PARAM"))
            res["validation"] = "local (dnspython)"
        res["resolver_ad_flag"] = ad
        res["ds_count"] = len(res["ds"])
        self._dnssec_findings(zone, res, errors)
        return res

    def _dnssec_findings(self, zone: str, res: dict, errors: dict) -> None:
        status = res["status"]
        lookup_failed = any(k.endswith((" DNSKEY", " DS")) for k in errors)
        if status == "unsigned" and not lookup_failed:
            self.add("DNSSEC not enabled", Severity.LOW,
                     "The zone is not signed with DNSSEC, so resolvers cannot verify DNS answers; this makes "
                     "cache-poisoning and on-path spoofing attacks easier.",
                     evidence=f"No DNSKEY at {zone} and no DS record at the parent zone",
                     recommendation="Enable DNSSEC at your DNS provider and publish the DS record at your registrar.",
                     references=["https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en"])
        elif status == "insecure":
            self.add("DNSSEC signed but not delegated (no DS at parent)", Severity.LOW,
                     "The zone publishes DNSKEY records but the parent has no DS record, so no resolver validates "
                     "the signatures: the zone gets none of DNSSEC's protection.",
                     evidence=f"DNSKEY records: {len(res['dnskey'])}, DS records at parent: 0",
                     recommendation="Publish the DS record for the current KSK at your registrar (or enable "
                                    "CDS/CDNSKEY automation).",
                     references=["https://datatracker.ietf.org/doc/html/rfc4035#section-4.3"])
        elif status == "bogus":
            self.add("DNSSEC validation fails (bogus)", Severity.HIGH,
                     "The DNSSEC chain of trust is broken. Validating resolvers (Google 8.8.8.8, Cloudflare "
                     "1.1.1.1, Quad9 and most ISPs) answer SERVFAIL, so the domain is unreachable for a large "
                     "share of users.",
                     evidence="; ".join(e["message"] for e in res["errors"][:6]),
                     recommendation="Re-sign the zone and make sure the DS at the registrar matches the active "
                                    "KSK (or remove the DS to go unsigned during a rollover fix). Check with DNSViz.",
                     references=["https://dnsviz.net/", "https://datatracker.ietf.org/doc/html/rfc4035#section-5"])
        codes = {w["code"] for w in res["warnings"]}

        def msgs(*c):
            return "; ".join(w["message"] for w in res["warnings"] if w["code"] in c)
        if "RRSIG_EXPIRES_SOON" in codes and status != "bogus":
            self.add("DNSSEC signatures expire soon", Severity.MEDIUM,
                     "If the zone is not re-signed before the RRSIGs expire, it becomes bogus and unreachable for "
                     "validating resolvers.", evidence=msgs("RRSIG_EXPIRES_SOON"),
                     recommendation="Check the signer (automatic re-signing) and refresh the signatures.",
                     references=["https://datatracker.ietf.org/doc/html/rfc6781#section-4.4.2"])
        if codes & {"ALGORITHM_DEPRECATED", "DS_DIGEST_DEPRECATED", "RSA_KEY_SHORT"}:
            self.add("Weak or deprecated DNSSEC algorithm", Severity.LOW,
                     "SHA-1 based or short keys are being phased out; validators such as RHEL 9 treat SHA-1 "
                     "signatures as insecure.",
                     evidence=msgs("ALGORITHM_DEPRECATED", "DS_DIGEST_DEPRECATED", "RSA_KEY_SHORT"),
                     recommendation="Roll to algorithm 13 (ECDSAP256SHA256) or 8 with 2048-bit keys, DS digest SHA-256.",
                     references=["https://datatracker.ietf.org/doc/html/rfc8624"])
        if "NSEC3_ITERATIONS_HIGH" in codes:
            self.add("NSEC3 iteration count too high", Severity.LOW,
                     "Extra NSEC3 iterations add no security and validators may treat the zone as insecure.",
                     evidence=msgs("NSEC3_ITERATIONS_HIGH"),
                     recommendation="Set NSEC3 iterations to 0 and use an empty salt (RFC 9276).",
                     references=["https://datatracker.ietf.org/doc/html/rfc9276"])

    def _ad_flag(self, zone: str):
        """Ask the configured resolver with the DO bit: the AD flag means it validated the answer."""
        try:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = list(self.ctx.resolver.nameservers)
            r.port = self.ctx.resolver.port
            r.lifetime, r.timeout = 4.0, 2.0
            r.use_edns(0, dns.flags.DO, 1232)
            r.flags = dns.flags.RD | dns.flags.AD
            ans = r.resolve(zone, "SOA", raise_on_no_answer=False)
            return bool(ans.response.flags & dns.flags.AD)
        except Exception:  # noqa: BLE001
            return None

    # ------------------------------------------------------------- nameservers --
    def _ns_addresses(self, nsname: str) -> list[tuple[str, int]]:
        """First IPv4 and first IPv6 address of a nameserver, as (ip, port)."""
        out = []
        for rtype in ("A", "AAAA"):
            recs = lookup(self.ctx, nsname, rtype)["records"]
            if recs:
                out.append((recs[0], 53))
        return out

    def _endpoints(self, ns: list[str]) -> list[tuple[str, str, int]]:
        with ThreadPoolExecutor(max_workers=MAX_NS) as ex:
            addrs = list(ex.map(self._ns_addresses, ns))
        return [(n, ip, port) for n, lst in zip(ns, addrs) for ip, port in lst]

    def _probe_all(self, zone: str, endpoints) -> list[dict]:
        probe_name = f"{random_label()}.com"

        def one(ep):
            nsname, ip, port = ep
            self.ctx.check_cancelled()
            return {"nameserver": nsname, **probe_nameserver(ip, zone, port=port, recursion_probe=probe_name)}
        with ThreadPoolExecutor(max_workers=8) as ex:
            return list(ex.map(one, endpoints))

    def _parent_delegation(self, zone: str) -> list[str] | None:
        """NS set the parent zone delegates to (CONSISTENCY05), from one parent server; None if unknown."""
        parent = parent_zone(zone)
        if not parent:
            return None
        try:
            pns = sorted(r.rstrip(".").lower() for r in self.ctx.dns(parent, "NS"))[:3]
        except Exception:  # noqa: BLE001
            return None
        for p in pns:
            for ip, port in self._ns_addresses(p):
                try:
                    m = query(ip, zone, "NS", port=port, rd=False)
                except Exception:  # noqa: BLE001, S112 - try the next parent server
                    continue
                rrs = rrset_of(m, zone, "NS", "authority") or rrset_of(m, zone, "NS", "answer")
                if rrs is not None:
                    return sorted({r.target.to_text().rstrip(".").lower() for r in rrs})
        return None

    def _ns_findings(self, zone: str, health: dict) -> None:
        by = {}
        for i in health["issues"]:
            by.setdefault(i["code"], []).append(i["message"])
        spec = {
            "LAME": ("Lame delegation", Severity.MEDIUM,
                     ("A nameserver listed for the zone does not answer authoritatively. Resolvers waste time on "
                      "it and, if the server is later reassigned, its new operator could answer for the zone."),
                     "Remove the server from the NS set or configure it to serve the zone."),
            "NS_NOT_RESPONDING": ("Nameserver not responding", Severity.LOW,
                                  "Some listed nameservers did not answer while others did.",
                                  "Fix or remove the unresponsive nameserver."),
            "SOA_SERIAL_MISMATCH": ("SOA serial differs between nameservers", Severity.LOW,
                                    ("The nameservers serve different versions of the zone (failed or slow zone "
                                     "transfers), so answers depend on which server is asked."),
                                    "Check replication between primary and secondaries (NOTIFY / IXFR)."),
            "NS_MISMATCH": ("Inconsistent NS records", Severity.LOW,
                            "The nameservers do not agree on the zone's NS set.",
                            "Make the NS RRset identical on every authoritative server."),
            "DELEGATION_MISMATCH": ("Delegation does not match zone NS records", Severity.LOW,
                                    "The NS records at the parent (registrar) differ from those in the zone.",
                                    "Update the delegation at the registrar or the NS records in the zone."),
            "SINGLE_NS": ("Insufficient nameserver redundancy", Severity.LOW,
                          "RFC 2182 asks for at least two nameservers on separate networks.",
                          "Add a secondary nameserver on a different network."),
            "OPEN_RECURSION": ("Nameserver allows recursion (open resolver)", Severity.MEDIUM,
                               ("An authoritative nameserver also resolves arbitrary names for anyone. Open "
                                "resolvers are abused for DDoS amplification and are easier to cache-poison."),
                               "Disable recursion on authoritative servers (recursion no; / allow-recursion)."),
        }
        for code, (title, sev, desc, rec) in spec.items():
            if code in by:
                self.add(title, sev, desc, evidence="; ".join(by[code])[:1500], recommendation=rec,
                         references=["https://zonemaster.net/", "https://datatracker.ietf.org/doc/html/rfc2182",
                                     "https://datatracker.ietf.org/doc/html/rfc5358"])

    # -------------------------------------------------------------------- AXFR --
    def _axfr_all(self, zone: str, endpoints) -> list[dict]:
        def one(ep):
            nsname, ip, port = ep
            self.ctx.check_cancelled()
            return {"nameserver": nsname, "address": ip, **axfr_attempt(ip, zone, port=port)}
        with ThreadPoolExecutor(max_workers=MAX_NS) as ex:
            return list(ex.map(one, endpoints[:MAX_NS * 2]))

    def _axfr_findings(self, axfr: list[dict]) -> None:
        open_ns = [a for a in axfr if a["result"] == "allowed"]
        if not open_ns:
            return
        sample = open_ns[0].get("sample", [])
        self.add("DNS zone transfer (AXFR) allowed", Severity.HIGH,
                 "One or more authoritative nameservers allow anyone to download the entire zone, "
                 "disclosing every hostname (internal systems, staging, admin panels).",
                 evidence="; ".join(f"{a['nameserver']} ({a['address']}): {a.get('records', 0)} records"
                                    for a in open_ns) + (" — e.g. " + ", ".join(sample[:10]) if sample else ""),
                 recommendation="Restrict AXFR to your secondary nameservers' IPs (allow-transfer / TSIG).",
                 references=["https://owasp.org/www-project-web-security-testing-guide/",
                             "https://cwe.mitre.org/data/definitions/200.html"])


def probe_nameserver(ip: str, zone: str, *, port: int = 53, recursion_probe: str | None = None,
                     timeout: float | None = None) -> dict:
    """SOA + NS (RD=0) and an optional recursion probe against one authoritative server."""
    timeout = PROBE_TIMEOUT if timeout is None else timeout
    out: dict = {"address": ip, "family": _family(ip), "status": "ok", "rcode": None, "aa": False, "serial": None,
                 "ns": [], "recursive": None}
    try:
        m = query(ip, zone, "SOA", port=port, rd=False, timeout=timeout)
    except dns.exception.Timeout:
        out.update(status="timeout", detail="timeout")
        return out
    except OSError as e:
        out.update(status="unreachable", detail=f"{type(e).__name__}: {e}"[:120])
        return out
    except Exception as e:  # noqa: BLE001 - malformed answer
        out.update(status="error", detail=f"{type(e).__name__}: {e}"[:120])
        return out
    out["rcode"] = dns.rcode.to_text(m.rcode())
    out["aa"] = bool(m.flags & dns.flags.AA)
    soa = rrset_of(m, zone, "SOA")
    if soa is not None and len(soa):
        out["serial"] = int(next(iter(soa)).serial)
    try:
        n = query(ip, zone, "NS", port=port, rd=False, timeout=timeout)
        rrs = rrset_of(n, zone, "NS")
        if rrs is not None and n.flags & dns.flags.AA:
            out["ns"] = sorted({r.target.to_text().rstrip(".").lower() for r in rrs})
    except Exception:  # noqa: BLE001, S110 - NS set is optional extra data
        pass
    if recursion_probe:
        try:
            r = query(ip, recursion_probe, "A", port=port, rd=True, timeout=timeout)
            out["recursive"] = bool(r.flags & dns.flags.RA) and r.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) \
                and not (r.flags & dns.flags.AA) and (bool(r.answer) or r.rcode() == dns.rcode.NXDOMAIN)
        except Exception:  # noqa: BLE001
            out["recursive"] = None
    return out


def axfr_attempt(ip: str, zone: str, timeout: float = AXFR_TIMEOUT, lifetime: float = AXFR_LIFETIME,
                 port: int = 53) -> dict:
    """Try one AXFR. result: allowed | refused | timeout | error. The transfer is streamed and capped."""
    names: set[str] = set()
    count, first = 0, True
    try:
        gen = dns.query.xfr(ip, zone, timeout=timeout, lifetime=lifetime, port=port, relativize=False)
        try:
            for msg in gen:
                for rrset in msg.answer:
                    if first and rrset.rdtype != dns.rdatatype.SOA:
                        return {"result": "error", "detail": "transfer did not start with SOA"}
                    first = False
                    count += len(rrset)
                    if len(names) < 5000:
                        names.add(rrset.name.to_text().rstrip("."))
                if count >= AXFR_MAX_RECORDS:
                    break
        finally:
            gen.close()
    except dns.xfr.TransferError as e:
        return {"result": "refused", "detail": f"{type(e).__name__}: {e}"[:200]}
    except ConnectionRefusedError as e:
        return {"result": "refused", "detail": f"{type(e).__name__}: {e}"[:200]}
    except dns.exception.Timeout as e:
        return {"result": "timeout", "detail": f"{type(e).__name__}: {e}"[:200]}
    except Exception as e:  # noqa: BLE001 - reset / form errors / unreachable
        return {"result": "error", "detail": f"{type(e).__name__}: {e}".strip()[:200]}
    if count == 0:
        return {"result": "refused", "detail": "empty transfer"}
    return {"result": "allowed", "records": count, "truncated": count >= AXFR_MAX_RECORDS,
            "sample": sorted(names)[:50]}

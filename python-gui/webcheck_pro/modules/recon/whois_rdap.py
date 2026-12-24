"""Domain registration data via RDAP (RFC 9082/9083), falling back to port-43 WHOIS.

* The authoritative registry RDAP server is found with the IANA bootstrap registry (RFC 9224, bundled
  snapshot + refresh, see ``_rdap_bootstrap``); rdap.org is only a fallback.
* Thin-registry referrals (ICANN gTLD RDAP profile: ``links[rel=related]`` to the registrar's RDAP server)
  are followed once, through the scope guard, for the registrar's abuse contact and expiry date.
* Redactions (RFC 9537 ``redacted`` member) are reported by field name, never "un-redacted".
* People-data policy: only the registrar (an organisation), the registrar's *abuse role* contact and the
  registrant's *organisation* field are kept. Personal names, addresses, phone numbers and e-mails of
  registrant/admin/tech contacts are never extracted, and raw WHOIS text is filtered to non-contact lines.
* EPP status codes (RFC 5731, RFC 3915; RDAP names per RFC 8056) are normalised and explained.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import socket
import time
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import host_of, parse_iso_date, polite_sleep
from webcheck_pro.modules.recon import _rdap_bootstrap as bootstrap

WHOIS_TIMEOUT = 8.0
WHOIS_MAX = 200_000
RDAP_MAX = 2_000_000
RDAP_ACCEPT = "application/rdap+json, application/json;q=0.9"
EPP_REF = "https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en"

# ------------------------------------------------------------------ EPP status codes --
# canonical EPP code -> (who sets it, meaning). Sources: RFC 5731 s2.3, RFC 3915 (RGP), ICANN EPP status
# code guide (link above), RFC 8056 (EPP <-> RDAP status mapping), RFC 9083 s10.2.2 (RDAP-only values).
EPP_STATUS: dict[str, tuple[str, str]] = {
    "ok": ("registry", "No pending operations or prohibitions (RDAP 'active')."),
    "inactive": ("registry", "No nameservers delegated: the domain does not resolve."),
    "addPeriod": ("registry", "Grace period after initial registration."),
    "autoRenewPeriod": ("registry", "Grace period after the registry auto-renewed an expired registration."),
    "renewPeriod": ("registry", "Grace period after an explicit renewal."),
    "transferPeriod": ("registry", "Grace period after a registrar transfer."),
    "redemptionPeriod": ("registry", "Deleted by the registrar; restorable for a limited time before release."),
    "pendingCreate": ("registry", "Registration request is being processed."),
    "pendingDelete": ("registry", "Will be purged and released for re-registration within days."),
    "pendingRenew": ("registry", "Renewal request is being processed."),
    "pendingRestore": ("registry", "Restore from redemption is being processed."),
    "pendingTransfer": ("registry", "A transfer to another registrar has been requested and is pending."),
    "pendingUpdate": ("registry", "An update request is being processed."),
    "clientHold": ("registrar", "Registrar removed the domain from DNS (not published in the zone)."),
    "serverHold": ("registry", "Registry removed the domain from DNS (not published in the zone)."),
    "clientDeleteProhibited": ("registrar", "Registrar lock: deletion refused."),
    "clientRenewProhibited": ("registrar", "Registrar lock: renewal refused."),
    "clientTransferProhibited": ("registrar", "Registrar lock: transfer to another registrar refused."),
    "clientUpdateProhibited": ("registrar", "Registrar lock: changes (e.g. nameservers) refused."),
    "serverDeleteProhibited": ("registry", "Registry lock: deletion refused."),
    "serverRenewProhibited": ("registry", "Registry lock: renewal refused."),
    "serverTransferProhibited": ("registry", "Registry lock: transfer refused."),
    "serverUpdateProhibited": ("registry", "Registry lock: changes refused."),
    # RDAP-only values (RFC 9083 s10.2.2)
    "locked": ("registry", "Object locked by the registry (RDAP)."),
    "transferProhibited": ("registry", "Transfers refused (RDAP)."),
    "updateProhibited": ("registry", "Updates refused (RDAP)."),
    "deleteProhibited": ("registry", "Deletion refused (RDAP)."),
    "renewProhibited": ("registry", "Renewal refused (RDAP)."),
    "validated": ("registry", "Registrant data validated (RDAP)."),
    "proxy": ("registry", "Registrant is a proxy service (RDAP)."),
    "private": ("registry", "Registrant data withheld (RDAP)."),
    "removed": ("registry", "Data removed (RDAP)."),
    "obscured": ("registry", "Data obscured (RDAP)."),
    "associated": ("registry", "Object is associated with other objects (RDAP)."),
}
_STATUS_KEY = {k.lower(): k for k in EPP_STATUS}
_STATUS_KEY["active"] = "ok"          # RFC 8056: EPP ok <-> RDAP active
TRANSFER_LOCKS = {"clientTransferProhibited", "serverTransferProhibited", "transferProhibited", "locked"}
REGISTRY_LOCK = {"serverUpdateProhibited", "serverDeleteProhibited", "serverTransferProhibited"}
HOLDS = {"clientHold", "serverHold"}
DELETING = {"redemptionPeriod", "pendingDelete", "pendingRestore"}
GRACE_AFTER_EXPIRY = {"autoRenewPeriod", "renewPeriod"}


def normalise_status(raw: str) -> str:
    """'client transfer prohibited', 'clientTransferProhibited https://icann.org/epp#...',
    'CLIENT_TRANSFER_PROHIBITED' -> 'clientTransferProhibited'. Unknown values are returned trimmed."""
    s = str(raw).strip()
    s = re.split(r"\s+(?:https?://|\()", s, maxsplit=1)[0].strip()
    key = re.sub(r"[\s_\-]", "", s).lower()
    return _STATUS_KEY.get(key, s[:60])


def describe_statuses(statuses) -> list[dict]:
    out, seen = [], set()
    for raw in list(statuses)[:30]:
        code = normalise_status(raw)
        if code in seen:
            continue
        seen.add(code)
        who, meaning = EPP_STATUS.get(code, ("", "Registry-specific status."))
        out.append({"code": code, "set_by": who, "meaning": meaning})
    return out


# ------------------------------------------------------------------ RDAP parsing (pure) --
_PRIVACY_RE = re.compile(
    r"redacted|privacy|private|proxy|withheld|protected|not disclosed|data protection|whoisguard|"
    r"contact privacy|domains by proxy|perfect privacy|identity protect|gdpr|statutory masking", re.I)


def _vcard_field(vcard, field: str) -> str:
    try:
        for item in vcard[1][:60]:
            if item[0] == field:
                v = item[3]
                if isinstance(v, list):
                    v = " ".join(str(x) for x in v if x)
                return str(v)[:300].strip()
    except (IndexError, TypeError, KeyError):
        pass
    return ""


def _roles(ent) -> list[str]:
    r = ent.get("roles") if isinstance(ent, dict) else None
    return [str(x).lower() for x in r[:10]] if isinstance(r, list) else []


def _walk_entities(entities, depth: int = 0, budget: list | None = None):
    """Yield (entity, depth) for the entity tree, bounded in depth and total count."""
    budget = budget if budget is not None else [200]
    if depth > 3 or not isinstance(entities, list):
        return
    for ent in entities[:30]:
        if budget[0] <= 0:
            return
        budget[0] -= 1
        if isinstance(ent, dict):
            yield ent, depth
            yield from _walk_entities(ent.get("entities"), depth + 1, budget)


def parse_redactions(data: dict) -> list[dict]:
    """RFC 9537 'redacted' member -> [{'field', 'method', 'reason'}]."""
    out = []
    red = data.get("redacted")
    if not isinstance(red, list):
        return out
    for r in red[:50]:
        if not isinstance(r, dict):
            continue
        name = r.get("name") if isinstance(r.get("name"), dict) else {}
        reason = r.get("reason") if isinstance(r.get("reason"), dict) else {}
        out.append({"field": str(name.get("type") or name.get("description") or "")[:100],
                    "method": str(r.get("method") or "removal")[:30],
                    "reason": str(reason.get("type") or reason.get("description") or "")[:150]})
    return out


def registrar_link(data: dict) -> str | None:
    """Registrar RDAP URL from a registry response (ICANN gTLD RDAP profile, RFC 9083 'related' link)."""
    for lk in (data.get("links") or [])[:30]:
        if not isinstance(lk, dict):
            continue
        href = str(lk.get("href") or "")
        typ = str(lk.get("type") or "").lower()
        if str(lk.get("rel", "")).lower() == "related" and href.lower().startswith(("https://", "http://")) \
                and ("rdap" in typ or "/domain/" in href.lower()):
            return href[:500]
    return None


def _events(objs) -> dict:
    events: dict = {}
    for ev in (objs or [])[:50]:
        if isinstance(ev, dict) and ev.get("eventAction"):
            events.setdefault(str(ev["eventAction"]).lower(), ev.get("eventDate"))
    return events


def parse_rdap(data: dict) -> dict:
    """Normalise an RDAP domain (or ip network) object. Keeps role/organisation data only."""
    if not isinstance(data, dict):
        raise ValueError("RDAP response is not an object")
    events = _events(data.get("events"))
    registrar = registrar_iana = registrar_url = abuse = abuse_phone = reg_org = ""
    privacy = False
    for ent, depth in _walk_entities(data.get("entities")):
        roles = _roles(ent)
        vc = ent.get("vcardArray")
        if "registrar" in roles and depth == 0 and not registrar:
            registrar = _vcard_field(vc, "fn") or _vcard_field(vc, "org") or str(ent.get("handle") or "")[:100]
            registrar_url = _vcard_field(vc, "url")
            for pid in (ent.get("publicIds") or [])[:10]:
                if isinstance(pid, dict) and "iana" in str(pid.get("type", "")).lower():
                    registrar_iana = str(pid.get("identifier", ""))[:20]
        if "abuse" in roles and not abuse:
            # role contact (ICANN: registrar abuse contact; RIRs: network abuse mailbox)
            abuse = _vcard_field(vc, "email")
            abuse_phone = _vcard_field(vc, "tel").removeprefix("tel:")
        if "registrant" in roles and not reg_org:
            org = _vcard_field(vc, "org")          # organisation only – never 'fn' (a person's name)
            if org and _PRIVACY_RE.search(org):
                privacy = True
            elif org:
                reg_org = org
    redactions = parse_redactions(data)
    sd = data.get("secureDNS") if isinstance(data.get("secureDNS"), dict) else {}
    out = {
        "source": "rdap",
        "name": str(data.get("ldhName") or data.get("name") or "").lower()[:253],
        "handle": data.get("handle"),
        "registrar": registrar,
        "registrar_iana_id": registrar_iana,
        "registrar_url": registrar_url,
        "abuse_contact": abuse,
        "abuse_phone": abuse_phone,
        "registrant_organization": reg_org,
        "privacy_proxy": privacy,
        "registrant_redacted": any("registrant" in r["field"].lower() for r in redactions),
        "status": [str(s)[:80] for s in (data.get("status") or [])[:30]],
        "created": events.get("registration"),
        "expires": events.get("expiration"),
        "updated": events.get("last changed"),
        "transferred": events.get("transfer"),
        "rdap_db_updated": events.get("last update of rdap database"),
        "nameservers": sorted({str(n.get("ldhName") or "").lower().rstrip(".")
                               for n in (data.get("nameservers") or [])[:20] if isinstance(n, dict)} - {""}),
        "dnssec_delegation": sd.get("delegationSigned") if isinstance(sd.get("delegationSigned"), bool) else None,
        "ds_records": len(sd.get("dsData") or []) if isinstance(sd.get("dsData"), list) else 0,
        "redacted_fields": redactions,
        "rdap_conformance": [str(c)[:60] for c in (data.get("rdapConformance") or [])[:20]],
        "registrar_rdap_link": registrar_link(data),
    }
    if data.get("objectClassName") == "ip network":
        out.update({"start_address": data.get("startAddress"), "end_address": data.get("endAddress"),
                    "country": data.get("country"), "network_type": data.get("type"),
                    "network_name": data.get("name")})
    return out


def merge_registrar(reg: dict, rr: dict) -> dict:
    """Merge a registrar RDAP response into the registry data (registry stays authoritative)."""
    for k in ("abuse_contact", "abuse_phone", "registrar_url", "registrar_iana_id", "registrant_organization"):
        if not reg.get(k) and rr.get(k):
            reg[k] = rr[k]
    if not reg.get("registrar") and rr.get("registrar"):
        reg["registrar"] = rr["registrar"]
    for k in ("privacy_proxy", "registrant_redacted"):
        reg[k] = bool(reg.get(k) or rr.get(k))
    if rr.get("expires"):
        reg["registrar_expires"] = rr["expires"]
    seen = {(r["field"], r["method"]) for r in reg.get("redacted_fields", [])}
    for r in rr.get("redacted_fields", []):
        if (r["field"], r["method"]) not in seen and len(reg.setdefault("redacted_fields", [])) < 50:
            reg["redacted_fields"].append(r)
    return reg


# ------------------------------------------------------------------ WHOIS parsing (pure) --
_WHOIS_FIELDS = {
    "registrar": ("registrar", "sponsoring registrar", "registrar name"),
    "created": ("creation date", "created", "registered", "registration time", "domain registration date",
                "created on", "registered on"),
    "expires": ("registry expiry date", "registrar registration expiration date", "expiry date", "expiration date",
                "expires", "paid-till", "expiration time", "expires on", "renewal date"),
    "updated": ("updated date", "last updated", "changed", "last modified", "last-update"),
    "abuse_contact": ("registrar abuse contact email",),
    "abuse_phone": ("registrar abuse contact phone",),
}
# raw WHOIS lines kept for display: everything else (registrant/admin/tech names, addresses, phones,
# e-mails of individuals) is dropped. Registrar abuse contact lines are role data and are kept.
_WHOIS_KEEP = re.compile(
    r"^(?:domain(?: name)?|domain status|status|state|registry domain id|registrar(?:\s[\w /-]{0,40})?|"
    r"sponsoring registrar|reseller|creation date|created(?: on)?|registered(?: on)?|registration time|"
    r"updated date|last updated|last modified|changed|registry expiry date|expir\w*(?: date| time| on)?|"
    r"paid-till|renewal date|name ?servers?|nserver|dnssec|ds record|url of the icann [\w ]+|refer|whois|"
    r"whois server|source|tld|organisation|organization)$", re.I)


def parse_whois(text: str) -> dict:
    """Best-effort key/value WHOIS parser (formats vary wildly between registries)."""
    out: dict = {"source": "whois", "registrar": "", "created": None, "expires": None, "updated": None,
                 "abuse_contact": "", "abuse_phone": "", "status": [], "nameservers": [],
                 "dnssec_delegation": None}
    ns: set[str] = set()
    for line in text[:WHOIS_MAX].splitlines()[:3000]:
        if ":" not in line or line.lstrip().startswith(("%", "#", ">>>")):
            continue
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if not v or len(k) > 60:
            continue
        for field, keys in _WHOIS_FIELDS.items():
            if k in keys and not out[field]:
                out[field] = v[:200]
        if k in ("domain status", "status", "state"):
            code = normalise_status(v)
            if code and code not in out["status"]:
                out["status"].append(code)
        elif k in ("name server", "nserver", "nameserver", "name servers"):
            ns.add(v.split()[0].lower().rstrip(".")[:253])
        elif k == "dnssec":
            out["dnssec_delegation"] = v.lower().startswith(("signed", "yes"))
    out["nameservers"] = sorted(ns)[:20]
    out["status"] = out["status"][:30]
    return out


_WHOIS_PERSONAL = re.compile(r"registrant|admin|tech|billing|owner|holder|contact|e-?mail|phone|fax|street|"
                             r"address|city|postal|person", re.I)


def redact_whois(text: str, limit: int = 5000) -> str:
    """Keep only registration-level WHOIS lines (people-data policy); drop contact blocks.
    Registrar lines (an organisation, incl. its abuse contact) are kept."""
    kept: list[str] = []
    total = 0
    block_ok = False
    for line in text[:WHOIS_MAX].splitlines()[:3000]:
        stripped = line.strip()
        if not stripped:
            block_ok = False
            continue
        if stripped.startswith(("%", "#", ">>>")):
            continue
        key, sep, val = stripped.partition(":")
        k = key.strip().lower()
        if sep and len(k) <= 60 and not val.startswith("//"):
            ok = bool(_WHOIS_KEEP.match(k)) and (k.startswith("registrar") or not _WHOIS_PERSONAL.search(k))
            if not val.strip():              # "Registrar:" / "Registrant:" style block header
                block_ok = ok
            keep = ok
        else:
            keep = block_ok and line[:1].isspace()
        if keep:
            kept.append(line.rstrip()[:300])
            total += len(kept[-1]) + 1
            if total >= limit:
                break
    return "\n".join(kept)[:limit]


def whois_referral(text: str) -> str | None:
    m = re.search(r"^[ \t]*(?:refer|whois|registrar whois server|whois server)[ \t]*:[ \t]*([A-Za-z0-9.-]{3,253})[ \t\r]*$",
                  text[:WHOIS_MAX], re.I | re.M)
    return m.group(1).lower() if m else None


# ------------------------------------------------------------------ assessment (pure) --
def _is_cc(tld: str) -> bool:
    return len(tld) == 2 and tld.isalpha()


def assess(reg: dict, now: dt.datetime | None = None) -> list[tuple]:
    """Return (title, severity, description, evidence, recommendation) tuples; adds derived facts to reg."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    codes = {normalise_status(s) for s in reg.get("status", [])}
    status_ev = "Status: " + (", ".join(sorted(codes)) or "none")
    created = parse_iso_date(reg.get("created"))
    if created:
        reg["age_days"] = max(0, (now - created).days)
        if (now - created).days < 30:
            out.append((f"Recently registered domain ({(now - created).days} days old)", Severity.INFO,
                        "The domain was registered less than 30 days ago. New domains are often treated as "
                        "less trustworthy by mail and web reputation systems.", f"Registration: {reg['created']}",
                        "No action needed if expected; otherwise verify who registered it."))
    exp = parse_iso_date(reg.get("expires"))
    if codes & DELETING:
        out.append(("Domain is being deleted", Severity.HIGH,
                    "The registry shows a deletion state (" + ", ".join(sorted(codes & DELETING)) + "): the "
                    "domain will stop resolving and can then be registered by anyone.", status_ev,
                    "Restore the domain through the registrar immediately (redemption grace period)."))
    elif exp:
        days = (exp - now).days
        reg["days_until_expiry"] = days
        if exp < now and codes & GRACE_AFTER_EXPIRY:
            out.append(("Domain past its expiry date (renewal grace period)", Severity.MEDIUM,
                        "The registry auto-renewed the expired registration; the registrar can still delete "
                        "it if the renewal is not paid.", f"Expiration: {reg['expires']}; {status_ev}",
                        "Confirm the renewal with the registrar and enable auto-renewal."))
        elif exp < now:
            out.append(("Domain registration expired", Severity.HIGH,
                        "The domain's registration has expired; it may stop resolving or be re-registered by "
                        "someone else (domain takeover).", f"Expiration: {reg['expires']}",
                        "Renew the domain immediately and enable auto-renewal."))
        elif days < 30:
            out.append((f"Domain expires in {days} days", Severity.MEDIUM,
                        "The registration expires soon. An expired domain can be hijacked or cause outages.",
                        f"Expiration: {reg['expires']}", "Renew the domain and enable auto-renewal."))
    if codes & HOLDS:
        out.append(("Domain is on hold", Severity.HIGH,
                    "A hold status (" + ", ".join(sorted(codes & HOLDS)) + ") removes the domain from the DNS "
                    "zone: it will stop resolving once cached records expire.", status_ev,
                    "Contact the registrar to find out why the hold was set (unpaid, abuse report, "
                    "verification) and resolve it."))
    if "pendingTransfer" in codes:
        out.append(("Domain transfer pending", Severity.MEDIUM,
                    "A transfer to another registrar is in progress. If you did not request it, this may be a "
                    "domain hijacking attempt.", status_ev,
                    "Verify the transfer with your registrar; reject it if unexpected and enable the "
                    "transfer lock."))
    reg["registry_lock"] = REGISTRY_LOCK <= codes
    reg["status_details"] = describe_statuses(reg.get("status", []))
    tld = str(reg.get("domain") or reg.get("name") or "").rsplit(".", 1)[-1].lower()
    epp_locks_seen = any(c.startswith(("client", "server")) and c.endswith("Prohibited") for c in codes)
    if codes & TRANSFER_LOCKS:
        reg["transfer_lock"] = True
    elif reg.get("source") in ("rdap", "whois") and codes and not codes & DELETING:
        if not _is_cc(tld) or epp_locks_seen:
            reg["transfer_lock"] = False
            out.append(("Domain transfer lock not enabled", Severity.LOW,
                        "The domain lacks the clientTransferProhibited status, making unauthorised registrar "
                        "transfers (domain hijacking) easier.", status_ev,
                        "Enable the registrar (transfer) lock for the domain."))
        else:   # many ccTLD registries do not implement EPP transfer locks: absence proves nothing
            reg["transfer_lock"] = None
    return out


# ----------------------------------------------------------------------- module --
@register
class WhoisRdap(BaseModule):
    name = "whois_rdap"
    label = "WHOIS / RDAP"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Registrar, registration/expiry dates, EPP status, locks, DNSSEC and nameservers from the "
                   "authoritative RDAP server (IANA bootstrap, registrar referral, WHOIS fallback).")
    third_party = True
    order = 30

    def _rdap_get(self, url: str) -> tuple[int, dict | None]:
        """GET an RDAP URL -> (status, json object or None). Retries once on 429/5xx."""
        last_exc = None
        for attempt in range(2):
            self.ctx.check_cancelled()
            if attempt:
                polite_sleep(self.ctx, 1.5)
            try:
                r = self.ctx.get(url, headers={"Accept": RDAP_ACCEPT}, max_body=RDAP_MAX, verify=True)
            except Exception as e:  # noqa: BLE001
                last_exc = e
                continue
            if r.status in (429, 500, 502, 503, 504):
                last_exc = RuntimeError(f"HTTP {r.status}")
                continue
            if r.status != 200:
                return r.status, None
            try:
                data = json.loads(r.text)
            except (ValueError, RecursionError):
                raise RuntimeError(f"{host_of(url)} returned invalid JSON") from None
            if not isinstance(data, dict):
                raise RuntimeError(f"{host_of(url)} returned a non-object RDAP response")
            return 200, data
        raise RuntimeError(f"{host_of(url)}: {type(last_exc).__name__}: {last_exc}"[:200])

    def _rdap_domain(self, domain: str) -> tuple[dict, str]:
        status = bootstrap.maybe_refresh(self.ctx)
        data, src = bootstrap.load()
        bases = bootstrap.base_urls(domain, data)
        self.boot = {"source": src, "publication": data.get("publication"), "refresh": status,
                     "registry_servers": bases[:3]}
        try:
            q = domain.encode("idna").decode("ascii")
        except UnicodeError:
            q = domain
        errors = []
        for base in bases[:2] + ["https://rdap.org/"]:
            url = base + "domain/" + urllib.parse.quote(q, safe=".-")
            try:
                code, obj = self._rdap_get(url)
            except Exception as e:  # noqa: BLE001
                errors.append(str(e)[:150])
                continue
            if code == 200 and obj is not None:
                return obj, url
            if code == 404 and base in bases:
                errors.append(f"{host_of(url)}: domain not found in the registry (HTTP 404)")
                break       # the authoritative registry says no: rdap.org would only redirect back there
            errors.append(f"{host_of(url)}: HTTP {code}")
        raise RuntimeError("; ".join(errors)[:400] or "no RDAP server for this TLD")

    def run(self):
        t = self.ctx.target
        if t.is_ip:
            if t.is_private:
                raise Skip("private/loopback IP address has no public registration data")
            code, data = self._rdap_get(f"https://rdap.org/ip/{t.host}")
            if data is None:
                raise RuntimeError(f"rdap.org: HTTP {code}")
            return parse_rdap(data)
        if t.is_private or "." not in t.host:
            raise Skip("local hostname has no public registration data")
        apex = t.icann_apex      # registries know ICANN domains: alice.github.io -> github.io
        self.boot: dict = {}
        rdap_error = None
        try:
            data, server = self._rdap_domain(apex)
            reg = parse_rdap(data)
            reg["rdap_server"] = server
            self._follow_registrar(reg, server)
        except Exception as e:  # noqa: BLE001
            rdap_error = str(e)[:400]
            self.log(f"RDAP failed ({rdap_error}); trying WHOIS")
            try:
                raw, wserver = self._whois_chain(apex)
            except Exception as e2:  # noqa: BLE001
                raise RuntimeError(f"RDAP failed ({rdap_error}); WHOIS failed ({type(e2).__name__}: {e2})"[:500]) \
                    from None
            reg = parse_whois(raw)
            reg["whois_server"] = wserver
            reg["raw"] = redact_whois(raw)
        reg["domain"] = apex
        if self.boot:
            reg["bootstrap"] = self.boot
        if rdap_error:
            reg["rdap_error"] = rdap_error
        for title, sev, desc, ev, rec in assess(reg):
            self.add(title, sev, desc, evidence=ev, recommendation=rec,
                     references=[EPP_REF, "https://www.rfc-editor.org/rfc/rfc9083"])
        return reg

    def _follow_registrar(self, reg: dict, registry_url: str) -> None:
        link = reg.get("registrar_rdap_link")
        if not link or host_of(link) == host_of(registry_url):
            return
        info: dict = {"url": link}
        try:
            code, obj = self._rdap_get(link)     # ctx.get applies the scope (SSRF) guard to the referral
            if obj is None:
                info["error"] = f"HTTP {code}"
            else:
                merge_registrar(reg, parse_rdap(obj))
                info["ok"] = True
        except Exception as e:  # noqa: BLE001
            info["error"] = str(e)[:200]
        reg["registrar_rdap"] = info

    def _whois_chain(self, domain: str) -> tuple[str, str]:
        """IANA -> registry -> registrar referral chain; keeps the most specific non-empty answer."""
        server, best, best_server = "whois.iana.org", "", ""
        seen: set[str] = set()
        deadline = time.monotonic() + 25
        for _ in range(3):
            self.ctx.check_cancelled()
            if time.monotonic() > deadline:
                break
            seen.add(server)
            resp = whois_query(server, domain)
            if resp.strip() and (server != "whois.iana.org" or not best):
                best, best_server = resp, server
            nxt = whois_referral(resp)
            if not nxt or nxt in seen:
                break
            try:   # the referral comes from a WHOIS response: never follow it into private address space
                self.ctx.check_scope(f"whois://{nxt}/")
            except Exception:  # noqa: BLE001 - BlockedRequest
                break
            server = nxt
        if not best.strip():
            raise RuntimeError("empty WHOIS response")
        return best, best_server


def whois_query(server: str, query: str, timeout: float = WHOIS_TIMEOUT) -> str:
    buf = bytearray()
    deadline = time.monotonic() + max(timeout * 3, 15)   # total budget: defeats slow-trickle servers
    try:
        q = query.encode("idna")
    except UnicodeError:
        q = query.encode("utf-8")
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(q + b"\r\n")
        while len(buf) < WHOIS_MAX:
            if time.monotonic() > deadline:
                break
            chunk = s.recv(8192)
            if not chunk:
                break
            buf.extend(chunk)
    return buf.decode("utf-8", "replace")

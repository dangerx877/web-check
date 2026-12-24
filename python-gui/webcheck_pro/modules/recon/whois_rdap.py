"""Domain registration data via RDAP (rdap.org), falling back to port-43 WHOIS."""

from __future__ import annotations

import datetime as dt
import re
import socket
import time

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json, parse_iso_date

WHOIS_TIMEOUT = 8.0
WHOIS_MAX = 200_000


# ------------------------------------------------------------------ parsing (pure) --
def _vcard_field(vcard, field: str) -> str:
    try:
        for item in vcard[1]:
            if item[0] == field:
                v = item[3]
                return " ".join(map(str, v)) if isinstance(v, list) else str(v)
    except (IndexError, TypeError):
        pass
    return ""


def parse_rdap(data: dict) -> dict:
    """Normalise an RDAP domain (or ip network) object."""
    if not isinstance(data, dict):
        raise ValueError("RDAP response is not an object")
    events = {}
    for ev in data.get("events", [])[:50]:
        if isinstance(ev, dict) and ev.get("eventAction"):
            events.setdefault(ev["eventAction"], ev.get("eventDate"))
    registrar, registrar_iana, abuse, registrant = "", "", "", ""
    for ent in data.get("entities", [])[:30]:
        if not isinstance(ent, dict):
            continue
        roles = ent.get("roles", [])
        if "registrar" in roles:
            registrar = _vcard_field(ent.get("vcardArray"), "fn") or ent.get("handle", "")
            for pid in ent.get("publicIds", []) or []:
                if isinstance(pid, dict) and "IANA" in str(pid.get("type", "")):
                    registrar_iana = str(pid.get("identifier", ""))
            for sub in ent.get("entities", [])[:10]:
                if isinstance(sub, dict) and "abuse" in sub.get("roles", []):
                    abuse = _vcard_field(sub.get("vcardArray"), "email")
        elif "registrant" in roles and not registrant:
            registrant = _vcard_field(ent.get("vcardArray"), "org") or _vcard_field(ent.get("vcardArray"), "fn")
    sd = data.get("secureDNS") or {}
    out = {
        "source": "rdap",
        "name": (data.get("ldhName") or data.get("name") or "").lower(),
        "handle": data.get("handle"),
        "registrar": registrar,
        "registrar_iana_id": registrar_iana,
        "abuse_contact": abuse,
        "registrant": registrant,
        "status": [str(s) for s in data.get("status", [])][:30],
        "created": events.get("registration"),
        "expires": events.get("expiration"),
        "updated": events.get("last changed"),
        "nameservers": sorted({(n.get("ldhName") or "").lower().rstrip(".")
                               for n in data.get("nameservers", [])[:20] if isinstance(n, dict)} - {""}),
        "dnssec_delegation": sd.get("delegationSigned") if isinstance(sd, dict) else None,
    }
    if data.get("objectClassName") == "ip network":
        out.update({"start_address": data.get("startAddress"), "end_address": data.get("endAddress"),
                    "country": data.get("country"), "network_type": data.get("type")})
    return out


_WHOIS_FIELDS = {
    "registrar": ("registrar", "sponsoring registrar", "registrar name"),
    "created": ("creation date", "created", "registered", "registration time", "domain registration date", "created on"),
    "expires": ("registry expiry date", "registrar registration expiration date", "expiry date", "expiration date",
                "expires", "paid-till", "expiration time", "expires on", "renewal date"),
    "updated": ("updated date", "last updated", "changed", "last modified", "last-update"),
}


def parse_whois(text: str) -> dict:
    """Best-effort key/value WHOIS parser (formats vary wildly between registries)."""
    out: dict = {"source": "whois", "registrar": "", "created": None, "expires": None, "updated": None,
                 "status": [], "nameservers": [], "dnssec_delegation": None}
    ns: set[str] = set()
    for line in text[:WHOIS_MAX].splitlines()[:3000]:
        if ":" not in line or line.lstrip().startswith(("%", "#", ">>>")):
            continue
        k, _, v = line.partition(":")
        k, v = k.strip().lower(), v.strip()
        if not v:
            continue
        for field, keys in _WHOIS_FIELDS.items():
            if k in keys and not out[field]:
                out[field] = v
        if k in ("domain status", "status", "state"):
            out["status"].append(v.split()[0])
        elif k in ("name server", "nserver", "nameserver", "name servers"):
            ns.add(v.split()[0].lower().rstrip("."))
        elif k == "dnssec":
            out["dnssec_delegation"] = v.lower().startswith(("signed", "yes"))
    out["nameservers"] = sorted(ns)[:20]
    out["status"] = out["status"][:30]
    return out


def whois_referral(text: str) -> str | None:
    m = re.search(r"^[ \t]*(?:refer|whois|registrar whois server|whois server)[ \t]*:[ \t]*([A-Za-z0-9.-]{3,253})[ \t\r]*$",
                  text[:WHOIS_MAX], re.I | re.M)
    return m.group(1).lower() if m else None


def assess(reg: dict, now: dt.datetime | None = None) -> list[tuple]:
    """Return (title, severity, description, evidence, recommendation) tuples."""
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    exp = parse_iso_date(reg.get("expires"))
    if exp:
        days = (exp - now).days
        reg["days_until_expiry"] = days
        if exp < now:
            out.append(("Domain registration expired", Severity.HIGH,
                        "The domain's registration has expired; it may stop resolving or be re-registered by "
                        "someone else (domain takeover).", f"Expiration: {reg['expires']}",
                        "Renew the domain immediately and enable auto-renewal."))
        elif days < 30:
            out.append((f"Domain expires in {days} days", Severity.MEDIUM,
                        "The registration expires soon. An expired domain can be hijacked or cause outages.",
                        f"Expiration: {reg['expires']}", "Renew the domain and enable auto-renewal."))
    statuses = {re.sub(r"[\s_-]", "", s).lower() for s in reg.get("status", [])}
    if reg.get("source") in ("rdap", "whois") and statuses and "clienttransferprohibited" not in statuses \
            and "servertransferprohibited" not in statuses:
        out.append(("Domain transfer lock not enabled", Severity.LOW,
                    "The domain lacks the clientTransferProhibited status, making unauthorised registrar "
                    "transfers (domain hijacking) easier.", "Status: " + ", ".join(reg.get("status", [])),
                    "Enable the registrar (transfer) lock for the domain."))
    return out


# ----------------------------------------------------------------------- module --
@register
class WhoisRdap(BaseModule):
    name = "whois_rdap"
    label = "WHOIS / RDAP"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Registrar, registration/expiry dates, status and nameservers from RDAP (WHOIS fallback)."
    third_party = True
    order = 30

    def run(self):
        t = self.ctx.target
        if t.is_ip:
            if t.is_private:
                raise Skip("private/loopback IP address has no public registration data")
            data = fetch_json(self.ctx, f"https://rdap.org/ip/{t.host}", tries=2,
                              headers={"Accept": "application/rdap+json, application/json"})
            return parse_rdap(data)
        if t.is_private or "." not in t.host:
            raise Skip("local hostname has no public registration data")
        apex = t.apex
        rdap_error = None
        try:
            data = fetch_json(self.ctx, f"https://rdap.org/domain/{apex}", tries=2,
                              headers={"Accept": "application/rdap+json, application/json"})
            reg = parse_rdap(data)
        except Exception as e:  # noqa: BLE001
            rdap_error = str(e)[:200]
            self.log(f"RDAP failed ({rdap_error}); trying WHOIS")
            try:
                raw, server = self._whois_chain(apex)
            except Exception as e2:  # noqa: BLE001
                raise RuntimeError(f"RDAP failed ({rdap_error}); WHOIS failed ({type(e2).__name__}: {e2})"[:400]) \
                    from None
            reg = parse_whois(raw)
            reg["whois_server"] = server
            reg["raw"] = raw[:5000]
        reg["domain"] = apex
        if rdap_error:
            reg["rdap_error"] = rdap_error
        for title, sev, desc, ev, rec in assess(reg):
            self.add(title, sev, desc, evidence=ev, recommendation=rec,
                     references=["https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en"])
        return reg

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
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((query + "\r\n").encode("idna"))
        while len(buf) < WHOIS_MAX:
            if time.monotonic() > deadline:
                break
            chunk = s.recv(8192)
            if not chunk:
                break
            buf.extend(chunk)
    return buf.decode("utf-8", "replace")

"""TCP connect port scan with safe service probes (ACTIVE: authorisation required).

Design (compared with nmap -sT, masscan/naabu and Shodan-style banner collection; see
docs/improvements/08-ports.md):

* Port states follow nmap's connect-scan semantics: a completed handshake is ``open``, a RST
  (ECONNREFUSED) is ``closed``, and a timeout or an ICMP unreachable/prohibited error is ``filtered``.
  Timed-out ports are retried once (like nmap's retransmission) unless the host drops almost everything.
* The connect timeout is calibrated from the round-trip time to the target port, connection attempts are
  rate limited with a token bucket (naabu ``-rate``/masscan ``--rate`` idea) and run on a bounded pool.
* IPv4 and IPv6 are both scanned for dual-stack hosts (one address each); a port that is open only over IPv6
  is reported, because firewalls are often configured for IPv4 only.
* Each open port gets one safe, read-only probe (``_port_probes``) to identify the service, its version and,
  for Redis/memcached/Docker/Elasticsearch/Kubelet/VNC, whether it answers without authentication.
* Scope guard: only the target's own addresses are scanned. Non-public addresses (private, loopback,
  link-local, CGNAT, reserved...) are refused unless the user entered a private target explicitly
  (IP literal / localhost / .local / .internal / .lan) or ``ScanConfig.allow_private_redirects`` is True;
  ``allow_private_redirects=False`` refuses them even then. A public-looking name that resolves to a private
  address (DNS rebinding, split-horizon leaks) is therefore refused by default.
* Optional nmap XML import: ``ScanConfig.nmap_xml`` (path or bytes, set as an attribute) adds the open ports
  nmap reported for the target's in-scope addresses; they are re-verified live, other hosts are ignored.
"""

from __future__ import annotations

import errno
import ipaddress
import re
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from webcheck_pro.core.context import ip_is_non_public
from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register

from ._nmap_xml import NmapXmlError, in_scope_ports, load_nmap_xml, parse_nmap_xml
from ._port_data import (DEFAULT_PORTS, NMAP_TOP_100, NMAP_TOP_1000, PORT_FAMILY, RISK, SERVICES,
                         parse_port_spec)
from ._port_probes import choose_probe, printable, run_probe

# kept for backwards compatibility (other code/tests import these names)
RISKY: dict[int, str] = {p: RISK[f][1] for p, f in PORT_FAMILY.items() if f in RISK}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9100, 5601, 15672}
VERSION_BANNER_RE = re.compile(r"(?i)(OpenSSH[_-][\w.]+|ProFTPD [\d.]+\w*|vsFTPd [\d.]+|Pure-FTPd|Microsoft FTP|"
                               r"Exim [\d.]+|Postfix|Dovecot|[A-Za-z][\w.-]{1,30}/\d+\.\d+[\w.\-]*|"
                               r"\b\d+\.\d+\.\d+[\w.-]*\b)")
MAX_PORTS = 2048
REFS = ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "02-Configuration_and_Deployment_Management_Testing/01-Test_Network_Infrastructure_Configuration",
        "https://cwe.mitre.org/data/definitions/284.html"]
FILTERED_ERRNOS = {getattr(errno, n) for n in ("EHOSTUNREACH", "ENETUNREACH", "EACCES", "EPERM", "EHOSTDOWN",
                                               "ENETDOWN") if hasattr(errno, n)}
FILTERED_ERRNOS |= {10051, 10065}   # WSAENETUNREACH, WSAEHOSTUNREACH (Windows)
PROTOCOL_VERSION_ONLY = {"vnc", "mongodb", "rdp"}   # "version" there is a protocol level, not software


def clean_banner(raw: bytes) -> str:
    return printable(raw)


def _strip_http_status(banner: str) -> str:
    """Drop the 'HTTP/1.1 200 OK' status line so the protocol version is not mistaken for a product version."""
    return re.sub(r"^HTTP/\d(?:\.\d)?\s+\d{3}[^|]*\|?", "", banner).strip()


def summarize_banner(banner: str, http: bool) -> str:
    if http:
        m = re.search(r"(?im)^server:\s*(.+)$", banner)
        first = banner.splitlines()[0] if banner else ""
        return (first + (f" | Server: {m.group(1).strip()}" if m else ""))[:200]
    return banner.splitlines()[0][:200] if banner else ""


# ----------------------------------------------------------------------------------------- pure logic --
def scope_addresses(target_is_private: bool, resolved: list[str],
                    allow_private: bool | None) -> tuple[list[str], list[dict[str, str]]]:
    """Split resolved addresses into (allowed, refused) according to the scope policy described above."""
    allowed: list[str] = []
    refused: list[dict[str, str]] = []
    for ip in dict.fromkeys(resolved):
        try:
            addr = ipaddress.ip_address(ip.split("%", 1)[0])
        except ValueError:
            refused.append({"ip": ip[:64], "reason": "unparsable address"})
            continue
        if not ip_is_non_public(str(addr)):
            allowed.append(str(addr))
            continue
        if addr.is_multicast or addr.is_unspecified or str(addr) == "255.255.255.255":
            refused.append({"ip": str(addr), "reason": "multicast/broadcast/unspecified address"})
        elif allow_private is True or (allow_private is None and target_is_private):
            allowed.append(str(addr))
        else:
            why = ("non-public address refused (allow_private_redirects=False)" if allow_private is False else
                   "public-looking target resolves to a non-public address; set allow_private_redirects=True "
                   "to scan it")
            refused.append({"ip": str(addr), "reason": why})
    return allowed, refused


def classify_connect_error(exc: BaseException) -> tuple[str, str]:
    """Map a connect() failure to (state, reason) like nmap -sT."""
    if isinstance(exc, ConnectionRefusedError):
        return "closed", "conn-refused"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "filtered", "no-response"
    code = getattr(exc, "errno", None) or getattr(exc, "winerror", None)
    if code in FILTERED_ERRNOS:
        name = errno.errorcode.get(code, str(code)).lower() if isinstance(code, int) else str(code)
        if name.startswith("wsae"):        # Windows names the same errno WSAENETUNREACH etc.
            name = name[3:]
        return "filtered", name
    if code in (errno.ECONNRESET,):
        return "closed", "reset"
    return "filtered", f"error-{code}"


class RateLimiter:
    """Token bucket shared by worker threads: at most `rate` connection attempts per second."""

    def __init__(self, rate: float, cancel: threading.Event | None = None):
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._next = time.monotonic()
        self._lock = threading.Lock()
        self._cancel = cancel

    def wait(self) -> bool:
        if not self.interval:
            return True
        with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.interval
        delay = slot - time.monotonic()
        if delay > 0:
            if self._cancel is not None:
                return not self._cancel.wait(delay)
            time.sleep(delay)
        return True


def finding_severity(entry: dict[str, Any], accepts_all: bool) -> tuple[Severity, str, str] | None:
    """(severity, label, qualifier) for an open port, or None when it is not a risky exposure."""
    detected = entry.get("detected")
    confirmed = bool(entry.get("confirmed"))
    port_fam = PORT_FAMILY.get(entry["port"], "")
    fam = detected if (confirmed and detected) else port_fam
    if confirmed and detected and detected != port_fam and detected not in RISK:
        return None   # e.g. a web server on 3306: not the risky service the port number suggests
    if fam not in RISK:
        return None
    base, label = RISK[fam]
    auth = entry.get("auth", "unknown")
    if not confirmed and accepts_all:
        return None
    if auth == "none":
        return Severity.CRITICAL, label, "answers without authentication"
    if auth in ("host-restricted", "protected"):
        return Severity.LOW, label, "reachable but refuses this client"
    if auth == "required":
        return min(base, Severity.MEDIUM, key=int), label, "authentication required"
    return base, label, "" if confirmed else "service not confirmed by probe"


def port_list(spec: Any, default: list[int]) -> list[int]:
    if spec in (None, "", "default"):
        return list(default)
    if isinstance(spec, (list, tuple, set)):
        return [int(p) for p in spec if 0 < int(p) <= 65535][:MAX_PORTS]
    s = str(spec).strip().lower()
    if s in ("top100", "top-100"):
        return parse_port_spec(NMAP_TOP_100)
    if s in ("top1000", "top-1000"):
        return parse_port_spec(NMAP_TOP_1000)
    return parse_port_spec(s, limit=MAX_PORTS)


# ------------------------------------------------------------------------------------------------ module --
@register
class PortScan(BaseModule):
    name = "port_scan"
    label = "Port Scan"
    category = Category.SECURITY
    level = Intrusiveness.ACTIVE
    description = ("TCP connect scan (IPv4 + IPv6) of ~170 common ports with safe service probes: open/closed/"
                   "filtered states, versions, unauthenticated databases/APIs.")
    order = 140

    PORTS: list[int] = DEFAULT_PORTS     # tests may monkeypatch this
    TIMEOUT = 0.8          # minimum connect timeout (s); raised from the measured RTT up to MAX_TIMEOUT
    MAX_TIMEOUT = 3.0
    # Windows answers a SYN->RST (closed port) only after retransmitting the SYN for about 2 s, even on
    # loopback (https://daniel.haxx.se/blog/2024/08/14/slow-tcp-connect-on-windows/). A shorter timeout
    # would report every closed port as "filtered", so the minimum is raised there.
    WINDOWS_MIN_TIMEOUT = 2.5
    BANNER_TIMEOUT = 2.0   # per-port probe budget
    WORKERS = 32
    RATE = 100.0           # connection attempts per second (all addresses together)
    PROBE_OVERRIDES: dict[int, str] = {}   # port -> probe kind (tests, custom deployments)

    # -------------------------------------------------------------------------------------- helpers --
    def _resolve(self) -> list[str]:
        t = self.ctx.target
        if t.is_ip:
            return [t.host]
        try:
            infos = socket.getaddrinfo(t.host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as e:
            raise RuntimeError(f"cannot resolve {t.host}: {e}") from None
        return list(dict.fromkeys(str(i[4][0]) for i in infos))[:64]

    def _connect(self, ip: str, port: int, timeout: float) -> tuple[str, str, socket.socket | None, float]:
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        start = time.monotonic()
        try:
            sock = socket.socket(fam, socket.SOCK_STREAM)
        except OSError:   # e.g. EAFNOSUPPORT: this machine has no IPv6 stack
            return "filtered", "enetunreach", None, 0.0
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
        except OSError as e:
            sock.close()
            state, reason = classify_connect_error(e)
            return state, reason, None, time.monotonic() - start
        return "open", "syn-ack", sock, time.monotonic() - start

    def _calibrate(self, ip: str) -> float:
        """Connect timeout from the RTT to the target's own port (open or closed both give an RTT)."""
        state, _reason, sock, rtt = self._connect(ip, self.ctx.target.port, self.MAX_TIMEOUT)
        if sock is not None:
            sock.close()
        low = max(self.TIMEOUT, self.WINDOWS_MIN_TIMEOUT) if sys.platform == "win32" else self.TIMEOUT
        if state == "filtered":
            return low
        return round(min(self.MAX_TIMEOUT, max(low, rtt * 6)), 3)

    def _scan_address(self, ip: str, ports: list[int], limiter: RateLimiter, deadline: float,
                      pool: ThreadPoolExecutor) -> dict[str, Any]:
        t = self.ctx.target
        cancel = self.ctx.cancel_event
        timeout = self._calibrate(ip)
        results: dict[int, dict[str, Any]] = {}

        def probe(port: int, conn_timeout: float) -> dict[str, Any] | None:
            if cancel.is_set() or time.monotonic() > deadline or not limiter.wait():
                return None
            state, reason, sock, _rtt = self._connect(ip, port, conn_timeout)
            entry: dict[str, Any] = {"port": port, "state": state, "reason": reason}
            if sock is None:
                return entry
            try:
                kind = self.PROBE_OVERRIDES.get(port) or choose_probe(port, t.port, t.scheme)
                info = run_probe(sock, kind, t.host, port, self.BANNER_TIMEOUT)
            finally:
                sock.close()
            entry["probe"] = kind
            entry.update(info)
            return entry

        for r in pool.map(lambda p: probe(p, timeout), ports):
            if r:
                results[r["port"]] = r
        # one retry for ports that did not answer, unless the host silently drops (almost) everything
        timed_out = [p for p, r in results.items() if r["reason"] == "no-response"]
        if timed_out and len(timed_out) <= max(8, len(ports) // 4) and len(timed_out) <= 128:
            for r in pool.map(lambda p: probe(p, min(self.MAX_TIMEOUT, timeout * 2)), timed_out):
                if r and r["state"] != "filtered":
                    results[r["port"]] = r
        truncated = len(results) < len(ports)
        counts = {"open": 0, "closed": 0, "filtered": 0}
        for r in results.values():
            counts[r["state"]] = counts.get(r["state"], 0) + 1
        net_unreach = sum(1 for r in results.values() if r["reason"] in ("enetunreach", "error-10051",
                                                                         "enetdown"))
        return {"ip": ip, "family": 6 if ":" in ip else 4, "timeout": timeout, "results": results,
                "counts": counts, "truncated": truncated,
                "no_route": bool(results) and net_unreach == len(results)}

    # ------------------------------------------------------------------------------------------ run --
    def run(self):
        t = self.ctx.target
        cfg = self.ctx.config
        # defence in depth: the engine already refuses ACTIVE modules without authorisation, but the
        # module must not run if instantiated directly with an unauthorised / lower-level config.
        if not cfg.authorized or cfg.max_level < Intrusiveness.ACTIVE:
            raise Skip("active module: authorisation not confirmed")

        allowed, refused = scope_addresses(t.is_private, self._resolve(),
                                           getattr(cfg, "allow_private_redirects", None))
        if not allowed:
            raise Skip("scope policy refused every address of the target: " +
                       "; ".join(f"{r['ip']}: {r['reason']}" for r in refused[:3]))
        v4 = [a for a in allowed if ":" not in a][:1]
        v6 = [a for a in allowed if ":" in a][:1]
        addresses = v4 + v6

        ports = list(dict.fromkeys(int(p) for p in port_list(getattr(cfg, "port_spec", None), self.PORTS)))
        nmap_data = self._import_nmap(set(addresses))
        if nmap_data:
            ports = list(dict.fromkeys(ports + [p["port"] for p in nmap_data["ports"]]))
        ports = [p for p in ports if 0 < p <= 65535][:MAX_PORTS]

        rate = self.RATE
        if cfg.request_delay and cfg.request_delay > 0:
            rate = min(rate, 1.0 / cfg.request_delay)
        limiter = RateLimiter(rate, self.ctx.cancel_event)
        deadline = time.monotonic() + max(10.0, cfg.module_timeout * 0.85)
        scanned: list[dict[str, Any]] = []
        with ThreadPoolExecutor(self.WORKERS) as pool:
            for ip in addresses:
                self.log(f"port scan: {len(ports)} TCP ports on {ip} (rate {rate:g}/s)")
                scanned.append(self._scan_address(ip, ports, limiter, deadline, pool))
        self.ctx.check_cancelled()
        return self._report(scanned, ports, refused, nmap_data, rate)

    def _import_nmap(self, addresses: set[str]) -> dict[str, Any] | None:
        src = getattr(self.ctx.config, "nmap_xml", None)
        if not src:
            return None
        try:
            rep = parse_nmap_xml(src) if isinstance(src, (bytes, bytearray)) else load_nmap_xml(src)
        except (NmapXmlError, OSError) as e:
            raise RuntimeError(f"nmap XML import failed: {e}") from None
        ports, skipped = in_scope_ports(rep, addresses)
        return {"scanner_version": rep.get("version", ""), "hosts_in_file": len(rep["hosts"]),
                "out_of_scope_hosts": skipped, "ports": ports[:MAX_PORTS]}

    # ------------------------------------------------------------------------------------ reporting --
    def _entry(self, ip: str, r: dict[str, Any]) -> dict[str, Any]:
        port = r["port"]
        detected = r.get("service")
        e = {k: v for k, v in r.items() if k not in ("state", "reason", "service")}
        e.update({"ip": ip, "family": 6 if ":" in ip else 4, "detected": detected or None,
                  "service": SERVICES.get(port) or (detected or "unknown"),
                  "banner": r.get("banner", ""), "confirmed": bool(r.get("confirmed")),
                  "auth": r.get("auth", "unknown")})
        return e

    def _report(self, scanned, ports, refused, nmap_data, rate) -> dict[str, Any]:
        open_entries: list[dict[str, Any]] = []
        per_addr = []
        accepts_all = False
        for s in scanned:
            entries = [self._entry(s["ip"], r) for r in s["results"].values() if r["state"] == "open"]
            confirmed = sum(1 for e in entries if e["confirmed"])
            all_open = len(entries) >= 30 and len(entries) >= 0.8 * max(1, len(s["results"])) and \
                confirmed < len(entries) * 0.5
            accepts_all = accepts_all or all_open
            open_entries += entries
            per_addr.append({"ip": s["ip"], "family": s["family"], "connect_timeout": s["timeout"],
                             "state_counts": s["counts"], "truncated": s["truncated"],
                             "no_route": s["no_route"], "accepts_all_connections": all_open,
                             "open_ports": sorted(e["port"] for e in entries)})
        open_entries.sort(key=lambda e: (e["port"], e["family"]))

        # ---- exposed risky services (one finding per port, addresses aggregated) ----
        by_port: dict[int, list[dict[str, Any]]] = {}
        for e in open_entries:
            by_port.setdefault(e["port"], []).append(e)
        risky_ports: list[int] = []
        for port, entries in sorted(by_port.items()):
            best = None
            for e in entries:
                sev = finding_severity(e, accepts_all)
                if sev and (best is None or int(sev[0]) > int(best[0][0])):
                    best = (sev, e)
            if not best:
                continue
            (severity, label, qual), e = best
            risky_ports.append(port)
            unauth = e.get("auth") == "none"
            title = (f"Unauthenticated {label} exposed on port {port}" if unauth
                     else f"Exposed {label} port {port}")
            desc = (f"TCP port {port} ({e['service']}) is reachable from the scanning host"
                    + (f" and {qual}" if qual else "") + ". Databases, caches, remote-admin and orchestration "
                    "services should never be exposed to untrusted networks.")
            extras = []
            if e.get("nla_required") is False:
                extras.append("RDP does not enforce Network Level Authentication (pre-authentication attack "
                              "surface)")
            if e.get("tls") is False and e.get("detected") == "postgresql":
                extras.append("PostgreSQL does not offer TLS")
            if e.get("security_types"):
                extras.append("VNC security types: " + ", ".join(e["security_types"]))
            if extras:
                desc += " " + "; ".join(extras) + "."
            evidence = "\n".join(f"{x['ip']}:{port} open" + (f" - {x['banner']}" if x["banner"] else "")
                                 for x in entries[:4])
            self.add(title, severity, desc, evidence=evidence,
                     recommendation="Firewall the port (allow-list trusted IPs / VPN only), bind the service to "
                                    "localhost/private interfaces and require authentication.",
                     references=REFS)

        # ---- SSH protocol 1 ----
        ssh1 = [e for e in open_entries if e.get("ssh1")]
        if ssh1:
            self.add("SSH server supports protocol version 1", Severity.MEDIUM,
                     "SSH-1 has known cryptographic weaknesses (CRC-32 compensation attack, session hijacking) "
                     "and was removed from OpenSSH 7.6.",
                     evidence="\n".join(f"{e['ip']}:{e['port']} - {e['banner']}" for e in ssh1[:5]),
                     recommendation="Disable protocol 1 (Protocol 2 only).",
                     references=["https://cwe.mitre.org/data/definitions/327.html"])

        # ---- IPv6-only exposure (firewall configured for IPv4 only) ----
        if len(scanned) == 2 and not any(s["no_route"] for s in scanned):
            v4 = next(s for s in scanned if s["family"] == 4)
            v6 = next(s for s in scanned if s["family"] == 6)
            gap = sorted(p for p, r in v6["results"].items() if r["state"] == "open"
                         and v4["results"].get(p, {}).get("state") in ("closed", "filtered"))
            if gap:
                self.add("Ports open over IPv6 but not over IPv4", Severity.MEDIUM,
                         "These ports are blocked on the IPv4 address but reachable on the IPv6 address, which "
                         "usually means the firewall rules were only written for IPv4.",
                         evidence=f"{v6['ip']}: " + ", ".join(map(str, gap[:30])) + f" (closed/filtered on "
                                                                                     f"{v4['ip']})",
                         recommendation="Apply the same filtering policy to IPv6 (ip6tables/nftables inet family, "
                                        "cloud security groups for ::/0).",
                         references=["https://www.rfc-editor.org/rfc/rfc9099"])

        # ---- accept-all hosts (SYN proxy / tarpit / middlebox) ----
        if accepts_all:
            self.add("Host accepts TCP connections on almost every port", Severity.INFO,
                     "Most scanned ports completed the TCP handshake but did not answer like a real service. A "
                     "firewall SYN proxy, tarpit or load balancer is probably answering; unconfirmed ports are "
                     "not reported as exposures.",
                     evidence="; ".join(f"{a['ip']}: {a['state_counts']['open']}/{len(ports)} open"
                                        for a in per_addr if a["accepts_all_connections"]))

        # ---- version disclosure ----
        versioned = []
        for e in open_entries:
            if e.get("detected") in PROTOCOL_VERSION_ONLY:
                continue
            if e.get("version") and e.get("product"):
                versioned.append(e)
            elif not e["confirmed"] and e["banner"] and VERSION_BANNER_RE.search(_strip_http_status(e["banner"])):
                versioned.append(e)
            elif e.get("detected") in ("http", "https") and VERSION_BANNER_RE.search(
                    _strip_http_status(e["banner"])):
                versioned.append(e)
        if versioned and not accepts_all:
            self.add("Service banners disclose software versions", Severity.LOW,
                     "Network services announce product names/versions, which helps attackers find matching exploits.",
                     evidence="\n".join(f"{e['port']}/{e['service']}: {e['banner']}" for e in versioned[:15]),
                     recommendation="Suppress version information in service banners where possible.",
                     references=["https://cwe.mitre.org/data/definitions/200.html"])

        # ---- nmap import cross-check ----
        nmap_out = None
        if nmap_data:
            live = {(e["ip"], e["port"]) for e in open_entries}
            nmap_out = {k: v for k, v in nmap_data.items() if k != "ports"}
            nmap_out["reported_open"] = [{k: p[k] for k in ("ip", "port", "service", "product", "version", "cpe")}
                                         for p in nmap_data["ports"][:500]]
            nmap_out["not_open_now"] = sorted({p["port"] for p in nmap_data["ports"]
                                               if (p["ip"], p["port"]) not in live})[:500]

        primary = scanned[0]["ip"] if scanned else ""
        data: dict[str, Any] = {
            "ip": primary, "addresses": per_addr, "ports_scanned": len(ports), "rate_per_second": rate,
            "open": open_entries, "open_count": len(open_entries), "risky_open": risky_ports,
            "refused_addresses": refused, "accepts_all_connections": accepts_all,
            "cpes": sorted({e["cpe"] for e in open_entries if e.get("cpe")}),
        }
        if nmap_out is not None:
            data["nmap_import"] = nmap_out
        return data

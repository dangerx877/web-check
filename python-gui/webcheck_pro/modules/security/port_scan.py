"""TCP connect port scan of common ports with a light banner grab (ACTIVE: authorisation required)."""

from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register

SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP-alt", 110: "POP3",
    111: "RPCbind", 135: "MS-RPC", 137: "NetBIOS-NS", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 502: "Modbus", 512: "rexec", 513: "rlogin", 514: "rsh", 587: "SMTP-sub",
    623: "IPMI", 631: "IPP", 636: "LDAPS", 873: "rsync", 902: "VMware", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1099: "Java RMI", 1433: "MSSQL", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
    2082: "cPanel", 2083: "cPanel-SSL", 2086: "WHM", 2087: "WHM-SSL", 2181: "ZooKeeper", 2222: "SSH-alt",
    2375: "Docker API", 2376: "Docker API (TLS)", 2379: "etcd", 3000: "HTTP-dev", 3128: "Squid proxy",
    3306: "MySQL", 3389: "RDP", 4369: "Erlang EPMD", 4443: "HTTPS-alt", 4848: "GlassFish admin",
    5000: "HTTP-dev", 5432: "PostgreSQL", 5601: "Kibana", 5672: "AMQP", 5900: "VNC", 5901: "VNC-1",
    5984: "CouchDB", 5985: "WinRM", 5986: "WinRM-SSL", 6379: "Redis", 6443: "Kubernetes API", 6666: "IRC",
    7001: "WebLogic", 7474: "Neo4j", 8000: "HTTP-alt", 8008: "HTTP-alt", 8080: "HTTP-proxy",
    8081: "HTTP-alt", 8086: "InfluxDB", 8088: "HTTP-alt", 8443: "HTTPS-alt", 8500: "Consul", 8888: "HTTP-alt",
    9000: "HTTP-alt/PHP-FPM", 9042: "Cassandra", 9090: "Prometheus", 9092: "Kafka", 9100: "Node exporter",
    9200: "Elasticsearch", 9300: "Elasticsearch transport", 9418: "Git", 10000: "Webmin", 10250: "Kubelet API",
    11211: "Memcached", 15672: "RabbitMQ mgmt", 27017: "MongoDB", 27018: "MongoDB", 28017: "MongoDB HTTP",
    50000: "SAP/Jenkins agent", 50070: "Hadoop NameNode",
}
RISKY: dict[int, str] = {
    21: "FTP (clear-text credentials)", 23: "Telnet (clear-text remote shell)", 111: "RPCbind", 135: "MS-RPC",
    139: "NetBIOS/SMB", 445: "SMB", 512: "rexec", 513: "rlogin", 514: "rsh", 623: "IPMI", 873: "rsync",
    1099: "Java RMI", 1433: "MSSQL database", 1521: "Oracle database", 2049: "NFS", 2181: "ZooKeeper",
    2375: "unauthenticated Docker API (root on host)", 2376: "Docker API", 2379: "etcd", 3306: "MySQL database",
    3389: "RDP", 4369: "Erlang EPMD", 5432: "PostgreSQL database", 5601: "Kibana", 5900: "VNC", 5901: "VNC",
    5984: "CouchDB", 5985: "WinRM", 5986: "WinRM", 6379: "Redis", 6443: "Kubernetes API", 7474: "Neo4j",
    8086: "InfluxDB", 9042: "Cassandra", 9092: "Kafka", 9200: "Elasticsearch", 9300: "Elasticsearch",
    10250: "Kubelet API", 11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB", 28017: "MongoDB HTTP",
    50070: "Hadoop",
}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9100, 5601, 15672}
VERSION_BANNER_RE = re.compile(r"(?i)(OpenSSH[_-][\w.]+|ProFTPD [\d.]+\w*|vsFTPd [\d.]+|Pure-FTPd|Microsoft FTP|"
                               r"Exim [\d.]+|Postfix|Dovecot|[A-Za-z][\w.-]{1,30}/\d+\.\d+[\w.\-]*|"
                               r"\b\d+\.\d+\.\d+[\w.-]*\b)")


def clean_banner(raw: bytes) -> str:
    text = raw.decode("latin-1", errors="replace")
    text = "".join(ch if 32 <= ord(ch) < 127 or ch in "\r\n" else "." for ch in text)
    return text.strip()[:256]


def _strip_http_status(banner: str) -> str:
    """Drop the 'HTTP/1.1 200 OK' status line so the protocol version is not mistaken for a product version."""
    return re.sub(r"^HTTP/\d(?:\.\d)?\s+\d{3}[^|]*\|?", "", banner).strip()


def summarize_banner(banner: str, http: bool) -> str:
    if http:
        m = re.search(r"(?im)^server:\s*(.+)$", banner)
        first = banner.splitlines()[0] if banner else ""
        return (first + (f" | Server: {m.group(1).strip()}" if m else ""))[:200]
    return banner.splitlines()[0][:200] if banner else ""


@register
class PortScan(BaseModule):
    name = "port_scan"
    label = "Port Scan"
    category = Category.SECURITY
    level = Intrusiveness.ACTIVE
    description = "TCP connect scan of ~110 common ports on the target's IPv4 address, with banner grabbing."
    order = 140

    PORTS: list[int] = sorted(SERVICES)    # tests may monkeypatch this
    TIMEOUT = 0.8
    BANNER_TIMEOUT = 1.0
    WORKERS = 64

    def run(self):
        t = self.ctx.target
        cfg = self.ctx.config
        # defence in depth: the engine already refuses ACTIVE modules without authorisation, but the
        # module must not run if instantiated directly with an unauthorised / lower-level config.
        if not cfg.authorized or cfg.max_level < Intrusiveness.ACTIVE:
            raise Skip("active module: authorisation not confirmed")
        try:
            infos = socket.getaddrinfo(t.host, None, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise RuntimeError(f"cannot resolve IPv4 address for {t.host}: {e}") from None
        ip = infos[0][4][0]
        ports = list(dict.fromkeys(int(p) for p in self.PORTS))[:1000]

        def probe(port: int) -> dict[str, Any] | None:
            if self.ctx.cancel_event.is_set():
                return None
            try:
                sock = socket.create_connection((ip, port), timeout=self.TIMEOUT)
            except OSError:
                return None
            banner = ""
            http = port in HTTP_PORTS or port == t.port
            try:
                sock.settimeout(self.BANNER_TIMEOUT)
                if http:
                    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {t.host}\r\n\r\n".encode())
                banner = clean_banner(sock.recv(256))
            except OSError:
                pass
            finally:
                sock.close()
            return {"port": port, "service": SERVICES.get(port, "unknown"), "banner": summarize_banner(banner, http)}

        with ThreadPoolExecutor(self.WORKERS) as pool:
            open_ports = [r for r in pool.map(probe, ports) if r]
        self.ctx.check_cancelled()
        open_ports.sort(key=lambda r: r["port"])

        risky = [p for p in open_ports if p["port"] in RISKY]
        for p in risky:
            self.add(f"Exposed {RISKY[p['port']]} port {p['port']}", Severity.HIGH,
                     f"TCP port {p['port']} ({p['service']}) is reachable from the scanning host. Databases, caches, "
                     "remote-admin and orchestration services should never be exposed to untrusted networks.",
                     evidence=f"{ip}:{p['port']} open" + (f" - banner: {p['banner']}" if p["banner"] else ""),
                     recommendation="Firewall the port (allow-list trusted IPs / VPN only) and require authentication.",
                     references=["https://owasp.org/www-project-web-security-testing-guide/latest/"
                                 "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                                 "01-Test_Network_Infrastructure_Configuration",
                                 "https://cwe.mitre.org/data/definitions/284.html"])
        versioned = [p for p in open_ports if p["banner"] and VERSION_BANNER_RE.search(_strip_http_status(p["banner"]))]
        if versioned:
            self.add("Service banners disclose software versions", Severity.LOW,
                     "Network services announce product names/versions, which helps attackers find matching exploits.",
                     evidence="\n".join(f"{p['port']}/{p['service']}: {p['banner']}" for p in versioned[:15]),
                     recommendation="Suppress version information in service banners where possible.",
                     references=["https://cwe.mitre.org/data/definitions/200.html"])
        return {"ip": ip, "ports_scanned": len(ports), "open": open_ports,
                "open_count": len(open_ports), "risky_open": [p["port"] for p in risky]}

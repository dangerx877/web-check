"""Static data for the port scanner: port lists, service names, exposure risk and CPE hints.

Sources and licences
--------------------
* ``NMAP_TOP_100`` / ``NMAP_TOP_1000`` are the port-range strings published by ProjectDiscovery naabu
  (https://github.com/projectdiscovery/naabu/blob/main/pkg/runner/ports.go, MIT licence, (c) 2021
  ProjectDiscovery, Inc.). naabu derived them from the open-frequency data in nmap-services. The lists are
  plain port numbers; nothing from nmap-services or nmap-service-probes (Nmap Public Source Licence) is
  copied here, and the service probes in ``_port_probes`` are written from the public protocol specifications.
* Service names are IANA / common-usage names. CPE vendor:product pairs follow the NVD CPE dictionary
  (public domain, https://nvd.nist.gov/products/cpe).
"""

from __future__ import annotations

import re

from webcheck_pro.core.models import Severity

NMAP_TOP_100 = ("7,9,13,21-23,25-26,37,53,79-81,88,106,110-111,113,119,135,139,143-144,179,199,389,427,443-445,"
                "465,513-515,543-544,548,554,587,631,646,873,990,993,995,1025-1029,1110,1433,1720,1723,1755,1900,"
                "2000-2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,"
                "5631,5666,5800,5900,6000-6001,6646,7070,8000,8008-8009,8080-8081,8443,8888,9100,9999-10000,32768,"
                "49152-49157")

NMAP_TOP_1000 = (
    "1,3-4,6-7,9,13,17,19-26,30,32-33,37,42-43,49,53,70,79-85,88-90,99-100,106,109-111,113,119,125,135,139,"
    "143-144,146,161,163,179,199,211-212,222,254-256,259,264,280,301,306,311,340,366,389,406-407,416-417,425,"
    "427,443-445,458,464-465,481,497,500,512-515,524,541,543-545,548,554-555,563,587,593,616-617,625,631,636,"
    "646,648,666-668,683,687,691,700,705,711,714,720,722,726,749,765,777,783,787,800-801,808,843,873,880,888,"
    "898,900-903,911-912,981,987,990,992-993,995,999-1002,1007,1009-1011,1021-1100,1102,1104-1108,1110-1114,"
    "1117,1119,1121-1124,1126,1130-1132,1137-1138,1141,1145,1147-1149,1151-1152,1154,1163-1166,1169,1174-1175,"
    "1183,1185-1187,1192,1198-1199,1201,1213,1216-1218,1233-1234,1236,1244,1247-1248,1259,1271-1272,1277,1287,"
    "1296,1300-1301,1309-1311,1322,1328,1334,1352,1417,1433-1434,1443,1455,1461,1494,1500-1501,1503,1521,1524,"
    "1533,1556,1580,1583,1594,1600,1641,1658,1666,1687-1688,1700,1717-1721,1723,1755,1761,1782-1783,1801,1805,"
    "1812,1839-1840,1862-1864,1875,1900,1914,1935,1947,1971-1972,1974,1984,1998-2010,2013,2020-2022,2030,"
    "2033-2035,2038,2040-2043,2045-2049,2065,2068,2099-2100,2103,2105-2107,2111,2119,2121,2126,2135,2144,"
    "2160-2161,2170,2179,2190-2191,2196,2200,2222,2251,2260,2288,2301,2323,2366,2381-2383,2393-2394,2399,2401,"
    "2492,2500,2522,2525,2557,2601-2602,2604-2605,2607-2608,2638,2701-2702,2710,2717-2718,2725,2800,2809,2811,"
    "2869,2875,2909-2910,2920,2967-2968,2998,3000-3001,3003,3005-3006,3011,3017,3030-3031,3052,3071,3077,3128,"
    "3168,3211,3221,3260-3261,3268-3269,3283,3300-3301,3306,3322-3325,3333,3351,3367,3369-3372,3389-3390,3404,"
    "3476,3493,3517,3527,3546,3551,3580,3659,3689-3690,3703,3737,3766,3784,3800-3801,3809,3814,3826-3828,3851,"
    "3869,3871,3878,3880,3889,3905,3914,3918,3920,3945,3971,3986,3995,3998,4000-4006,4045,4111,4125-4126,4129,"
    "4224,4242,4279,4321,4343,4443-4446,4449,4550,4567,4662,4848,4899-4900,4998,5000-5004,5009,5030,5033,"
    "5050-5051,5054,5060-5061,5080,5087,5100-5102,5120,5190,5200,5214,5221-5222,5225-5226,5269,5280,5298,5357,"
    "5405,5414,5431-5432,5440,5500,5510,5544,5550,5555,5560,5566,5631,5633,5666,5678-5679,5718,5730,5800-5802,"
    "5810-5811,5815,5822,5825,5850,5859,5862,5877,5900-5904,5906-5907,5910-5911,5915,5922,5925,5950,5952,"
    "5959-5963,5985-5989,5998-6007,6009,6025,6059,6100-6101,6106,6112,6123,6129,6156,6346,6389,6502,6510,6543,"
    "6547,6565-6567,6580,6646,6666-6669,6689,6692,6699,6779,6788-6789,6792,6839,6881,6901,6969,7000-7002,7004,"
    "7007,7019,7025,7070,7100,7103,7106,7200-7201,7402,7435,7443,7496,7512,7625,7627,7676,7741,7777-7778,7800,"
    "7911,7920-7921,7937-7938,7999-8002,8007-8011,8021-8022,8031,8042,8045,8080-8090,8093,8099-8100,8180-8181,"
    "8192-8194,8200,8222,8254,8290-8292,8300,8333,8383,8400,8402,8443,8500,8600,8649,8651-8652,8654,8701,8800,"
    "8873,8888,8899,8994,9000-9003,9009-9011,9040,9050,9071,9080-9081,9090-9091,9099-9103,9110-9111,9200,9207,"
    "9220,9290,9415,9418,9485,9500,9502-9503,9535,9575,9593-9595,9618,9666,9876-9878,9898,9900,9917,9929,"
    "9943-9944,9968,9998-10004,10009-10010,10012,10024-10025,10082,10180,10215,10243,10566,10616-10617,10621,"
    "10626,10628-10629,10778,11110-11111,11967,12000,12174,12265,12345,13456,13722,13782-13783,14000,14238,"
    "14441-14442,15000,15002-15004,15660,15742,16000-16001,16012,16016,16018,16080,16113,16992-16993,17877,"
    "17988,18040,18101,18988,19101,19283,19315,19350,19780,19801,19842,20000,20005,20031,20221-20222,20828,"
    "21571,22939,23502,24444,24800,25734-25735,26214,27000,27352-27353,27355-27356,27715,28201,30000,30718,"
    "30951,31038,31337,32768-32785,33354,33899,34571-34573,35500,38292,40193,40911,41511,42510,44176,"
    "44442-44443,44501,45100,48080,49152-49161,49163,49165,49167,49175-49176,49400,49999-50003,50006,50300,"
    "50389,50500,50636,50800,51103,51493,52673,52822,52848,52869,54045,54328,55055-55056,55555,55600,"
    "56737-56738,57294,57797,58080,60020,60443,61532,61900,62078,63331,64623,64680,65000,65129,65389")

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
    9000: "HTTP-alt/PHP-FPM", 9042: "Cassandra", 9090: "Prometheus", 9092: "Kafka", 9100: "Node exporter/JetDirect",
    9200: "Elasticsearch", 9300: "Elasticsearch transport", 9418: "Git", 9443: "HTTPS-alt", 10000: "Webmin",
    10250: "Kubelet API", 11211: "Memcached", 15672: "RabbitMQ mgmt", 27017: "MongoDB", 27018: "MongoDB",
    28017: "MongoDB HTTP", 50000: "SAP/Jenkins agent", 50070: "Hadoop NameNode",
    # extra names for common entries of the top-100 list
    7: "Echo", 9: "Discard", 13: "Daytime", 26: "SMTP-alt", 37: "Time", 79: "Finger", 88: "Kerberos",
    106: "POP3PW", 113: "Ident", 119: "NNTP", 179: "BGP", 199: "SMUX", 427: "SLP", 444: "SNPP", 515: "LPD",
    548: "AFP", 554: "RTSP", 990: "FTPS", 1720: "H.323", 1900: "UPnP", 3986: "MAPPER-ws", 4899: "Radmin",
    5060: "SIP", 5357: "WSD", 5631: "pcAnywhere", 5666: "Nagios NRPE", 5800: "VNC-HTTP", 6000: "X11",
    8009: "AJP13", 32768: "RPC (high)",
}

# Service families that must not be exposed to untrusted networks. base = severity when the port is open and
# the service is confirmed (or plausibly present); see port_scan.finding_severity() for the full rules.
RISK: dict[str, tuple[Severity, str]] = {
    "ftp": (Severity.MEDIUM, "FTP (clear-text credentials)"),
    "telnet": (Severity.HIGH, "Telnet (clear-text remote shell)"),
    "rsh": (Severity.HIGH, "r-services (rexec/rlogin/rsh)"),
    "rpc": (Severity.MEDIUM, "RPC portmapper / MS-RPC"),
    "smb": (Severity.HIGH, "SMB / NetBIOS file sharing"),
    "ipmi": (Severity.HIGH, "IPMI / BMC"),
    "rsync": (Severity.MEDIUM, "rsync"),
    "rmi": (Severity.HIGH, "Java RMI registry"),
    "mssql": (Severity.HIGH, "MSSQL database"),
    "oracle": (Severity.HIGH, "Oracle database"),
    "nfs": (Severity.HIGH, "NFS"),
    "zookeeper": (Severity.HIGH, "ZooKeeper"),
    "docker": (Severity.HIGH, "Docker Engine API"),
    "etcd": (Severity.HIGH, "etcd key-value store"),
    "mysql": (Severity.HIGH, "MySQL / MariaDB database"),
    "rdp": (Severity.HIGH, "RDP (Remote Desktop)"),
    "epmd": (Severity.MEDIUM, "Erlang port mapper"),
    "postgresql": (Severity.HIGH, "PostgreSQL database"),
    "kibana": (Severity.MEDIUM, "Kibana"),
    "vnc": (Severity.HIGH, "VNC remote desktop"),
    "couchdb": (Severity.HIGH, "CouchDB database"),
    "winrm": (Severity.HIGH, "WinRM remote management"),
    "redis": (Severity.HIGH, "Redis"),
    "kubernetes": (Severity.HIGH, "Kubernetes API server"),
    "kubelet": (Severity.HIGH, "Kubelet API"),
    "neo4j": (Severity.MEDIUM, "Neo4j database"),
    "influxdb": (Severity.MEDIUM, "InfluxDB"),
    "cassandra": (Severity.HIGH, "Cassandra database"),
    "kafka": (Severity.MEDIUM, "Kafka broker"),
    "elasticsearch": (Severity.HIGH, "Elasticsearch"),
    "memcached": (Severity.HIGH, "Memcached"),
    "mongodb": (Severity.HIGH, "MongoDB database"),
    "hadoop": (Severity.HIGH, "Hadoop"),
    "consul": (Severity.MEDIUM, "Consul agent API"),
    "x11": (Severity.HIGH, "X11 display server"),
    "mqtt": (Severity.MEDIUM, "MQTT broker"),
    "amqp": (Severity.MEDIUM, "AMQP broker"),
    "modbus": (Severity.HIGH, "Modbus (industrial control)"),
}

# well-known port -> service family (used for the risk table and to choose the probe)
PORT_FAMILY: dict[int, str] = {
    21: "ftp", 22: "ssh", 2222: "ssh", 23: "telnet", 25: "smtp", 26: "smtp", 587: "smtp", 110: "pop3",
    143: "imap", 512: "rsh", 513: "rsh", 514: "rsh", 111: "rpc", 135: "rpc", 139: "smb", 445: "smb",
    623: "ipmi", 873: "rsync", 1099: "rmi", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2181: "zookeeper",
    2375: "docker", 2376: "docker", 2379: "etcd", 3306: "mysql", 3389: "rdp", 4369: "epmd", 5432: "postgresql",
    5601: "kibana", 5900: "vnc", 5901: "vnc", 5984: "couchdb", 5985: "winrm", 5986: "winrm", 6379: "redis",
    6443: "kubernetes", 10250: "kubelet", 7474: "neo4j", 8086: "influxdb", 9042: "cassandra", 9092: "kafka",
    9200: "elasticsearch", 9300: "elasticsearch", 11211: "memcached", 27017: "mongodb", 27018: "mongodb",
    28017: "mongodb", 50070: "hadoop", 8500: "consul", 6000: "x11", 6001: "x11", 1883: "mqtt", 5672: "amqp",
    502: "modbus", 80: "http", 81: "http", 443: "https", 8443: "https", 4443: "https", 9443: "https",
}

# Ports whose service speaks TLS first (an HTTP probe must be wrapped in TLS).
TLS_HTTP_PORTS = {443, 2376, 4443, 5986, 6443, 8443, 9443, 10250}
HTTP_PORTS = {80, 81, 3000, 5000, 5601, 7474, 8000, 8008, 8080, 8081, 8086, 8088, 8500, 8888, 9000, 9090, 9100,
              2375, 2379, 5984, 5985, 9200, 15672, 28017, 50070}
# Paths for HTTP-based service probes (GET, read-only, response status + first few KB only).
HTTP_PROBE_PATH: dict[int, str] = {
    2375: "/version", 2376: "/version", 2379: "/version", 6443: "/version", 9200: "/", 5984: "/",
    8086: "/ping", 10250: "/pods",
}

DEFAULT_PORTS: list[int] = []   # filled below


def parse_port_spec(spec: str, limit: int = 65535) -> list[int]:
    """Parse '22,80,8000-8100' into a de-duplicated, ordered list of valid TCP ports (bounded)."""
    out: dict[int, None] = {}
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m:
            raise ValueError(f"invalid port specification: {part[:30]!r}")
        lo = int(m.group(1))
        hi = int(m.group(2) or lo)
        if not (1 <= lo <= hi <= 65535):
            raise ValueError(f"invalid port range: {part[:30]!r}")
        for p in range(lo, hi + 1):
            out[p] = None
            if len(out) >= limit:
                return list(out)
    return list(out)


DEFAULT_PORTS[:] = sorted(set(SERVICES) | set(parse_port_spec(NMAP_TOP_100)))

# product name (as parsed from banners) -> NVD CPE vendor:product. Only pairs verified in the NVD dictionary.
CPE_PRODUCTS: dict[str, str] = {
    "openssh": "openbsd:openssh",
    "apache": "apache:http_server",
    "apache httpd": "apache:http_server",
    "microsoft-iis": "microsoft:internet_information_services",
    "redis": "redis:redis",
    "memcached": "memcached:memcached",
    "mysql": "oracle:mysql",
    "mariadb": "mariadb:mariadb",
    "elasticsearch": "elastic:elasticsearch",
    "proftpd": "proftpd:proftpd",
    "vsftpd": "beasts:vsftpd",
    "exim": "exim:exim",
}

_CPE_UNSAFE = re.compile(r"[^A-Za-z0-9._\-~]")


def cpe_for(product: str, version: str) -> str | None:
    """CPE 2.3 string for a parsed product/version, or None when the product is not in CPE_PRODUCTS."""
    vp = CPE_PRODUCTS.get((product or "").strip().lower())
    if not vp or not version:
        return None
    update = "*"
    if vp == "openbsd:openssh":   # NVD encodes OpenSSH 8.9p1 as version 8.9, update p1
        m = re.fullmatch(r"(\d+(?:\.\d+)*)(p\d+)?", version)
        if not m:
            return None
        version, update = m.group(1), (m.group(2) or "*")
    version = _CPE_UNSAFE.sub("", version)[:40]
    if not version:
        return None
    return f"cpe:2.3:a:{vp}:{version}:{update}:*:*:*:*:*:*"

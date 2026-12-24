"""Safe service probes and banner parsers for the port scanner.

Every probe is a single read-only exchange written from the public protocol specification (no nmap probe data
is used): wait for a greeting, or send one harmless request (HTTP GET/HEAD, Redis PING / INFO server, memcached
``version``, PostgreSQL SSLRequest, MongoDB ``isMaster``, RDP X.224 negotiation, VNC version exchange). No
credentials are sent, nothing is written, and the connection is closed before any authentication step.
All reads are capped (``MAX_READ``) and bounded by a per-probe deadline; parsers treat input as hostile.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import struct
import time
from typing import Any, Callable

from ._port_data import HTTP_PORTS, HTTP_PROBE_PATH, PORT_FAMILY, TLS_HTTP_PORTS, cpe_for

MAX_READ = 8192
USER_AGENT = "Mozilla/5.0 (compatible; WebCheckPro port probe)"

# ------------------------------------------------------------------------------------------------ helpers --


def printable(raw: bytes, limit: int = 256) -> str:
    text = raw.decode("latin-1", errors="replace")
    text = "".join(ch if 32 <= ord(ch) < 127 or ch in "\r\n" else "." for ch in text)
    return text.strip()[:limit]


def first_line(text: str, limit: int = 200) -> str:
    return (text.splitlines()[0] if text else "")[:limit]


def recv_until(sock: socket.socket, deadline: float, *, max_bytes: int = MAX_READ, min_bytes: int = 1,
               stop: bytes | None = None, done: Callable[[bytes], bool] | None = None) -> bytes:
    """Read until the peer closes, `deadline` passes or `max_bytes` are read, or earlier once the data is
    complete: `done(buf)` is true, else `stop` was seen, else at least `min_bytes` arrived."""
    if done is None:
        done = (lambda b: stop in b) if stop is not None else (lambda b: len(b) >= min_bytes)
    buf = bytearray()
    while len(buf) < max_bytes:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        sock.settimeout(left)
        try:
            chunk = sock.recv(min(4096, max_bytes - len(buf)))
        except (TimeoutError, socket.timeout):
            break
        except ssl.SSLError:
            raise          # TLS alerts (e.g. client certificate required) are meaningful to the caller
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        if done(bytes(buf)):
            break
    return bytes(buf)


def _result(service: str, *, product: str = "", version: str = "", banner: str = "", confirmed: bool = True,
            auth: str = "unknown", **extra: Any) -> dict[str, Any]:
    r: dict[str, Any] = {"service": service, "product": product[:60], "version": version[:60],
                         "banner": banner[:200], "confirmed": confirmed, "auth": auth}
    cpe = cpe_for(product, version)
    if cpe:
        r["cpe"] = cpe
    r.update({k: v for k, v in extra.items() if v is not None})
    return r


# --------------------------------------------------------------------------------------- greeting parsers --
_SSH_RE = re.compile(r"^SSH-(\d\.\d{1,2})-([!-~]{1,100})(?: ([ -~]{0,100}))?")
_SOFT_RE = re.compile(r"^([A-Za-z][A-Za-z.\-]{0,30}?)[_\-/ ]v?(\d[\w.\-]{0,30})")
_MAIL_FTP_PRODUCTS = [
    (re.compile(r"ProFTPD (\d[\w.]{0,20})"), "ProFTPD"),
    (re.compile(r"vsFTPd (\d[\w.]{0,20})"), "vsftpd"),
    (re.compile(r"(Pure-FTPd)"), "Pure-FTPd"),
    (re.compile(r"FileZilla Server(?: version)? (\d[\w.\-]{0,20})"), "FileZilla Server"),
    (re.compile(r"(Microsoft FTP Service)"), "Microsoft FTP"),
    (re.compile(r"Exim (\d[\w.]{0,20})"), "Exim"),
    (re.compile(r"(Postfix)"), "Postfix"),
    (re.compile(r"Sendmail (\d[\w./]{0,20})"), "Sendmail"),
    (re.compile(r"(Microsoft ESMTP MAIL Service)"), "Microsoft Exchange"),
    (re.compile(r"(Dovecot)"), "Dovecot"),
    (re.compile(r"(Courier)"), "Courier"),
]


def parse_ssh(text: str) -> dict[str, Any] | None:
    m = _SSH_RE.match(text)
    if not m:
        return None
    proto, software, comment = m.group(1), m.group(2), (m.group(3) or "")
    product, version = software, ""
    sm = _SOFT_RE.match(software)
    if sm:
        product, version = sm.group(1), sm.group(2)
    return _result("ssh", product=product, version=version, banner=first_line(text), protocol=proto,
                   ssh1=proto.startswith("1."), comment=comment[:100] or None)


def _product_from_text(text: str) -> tuple[str, str]:
    for rx, name in _MAIL_FTP_PRODUCTS:
        m = rx.search(text)
        if m:
            ver = m.group(1) if m.group(1) and m.group(1)[0].isdigit() else ""
            return name, ver
    return "", ""


def parse_mysql_greeting(raw: bytes) -> dict[str, Any] | None:
    """MySQL/MariaDB initial handshake (protocol v10) or an immediate ERR packet."""
    if len(raw) < 5:
        return None
    length = raw[0] | (raw[1] << 8) | (raw[2] << 16)
    payload = raw[4:4 + length]
    if length < 2 or length > 0xFFFF or raw[3] != 0:
        return None
    if payload[0] == 0x0A:
        end = payload.find(b"\x00", 1)
        if end <= 1 or end > 80:
            return None
        ver = payload[1:end].decode("ascii", errors="replace")
        if not re.match(r"^\d+\.\d+", ver):
            return None
        product = "MariaDB" if "mariadb" in ver.lower() else "MySQL"
        clean = re.sub(r"^5\.5\.5-", "", ver)          # MariaDB < 11 prefixes a fake 5.5.5-
        num = re.match(r"\d+\.\d+(?:\.\d+)?", clean)
        return _result("mysql", product=product, version=num.group(0) if num else "",
                       banner=f"{product} {clean}"[:200], server_version=clean[:60])
    if payload[0] == 0xFF and len(payload) >= 3:
        code = payload[1] | (payload[2] << 8)
        msg = printable(payload[3:], 160)
        auth = "host-restricted" if code == 1130 else "unknown"
        return _result("mysql", product="MySQL", banner=f"MySQL error {code}: {msg}", auth=auth, error_code=code)
    return None


def identify_greeting(raw: bytes, port: int) -> dict[str, Any] | None:
    """Identify a server-speaks-first protocol from its greeting (port-independent where possible)."""
    if not raw:
        return None
    text = printable(raw, 512)
    if raw.startswith(b"SSH-"):
        return parse_ssh(raw.decode("latin-1", errors="replace"))
    if raw.startswith(b"RFB "):
        return parse_vnc_version(raw)
    if raw.startswith(b"HTTP/"):
        return parse_http_response(raw)
    mysql = parse_mysql_greeting(raw)
    if mysql:
        return mysql
    if raw[0] == 0xFF and len(raw) >= 2 and raw[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        return _result("telnet", banner=printable(raw.replace(b"\xff", b"")[:200]) or "telnet negotiation")
    line = first_line(text)
    if raw.startswith(b"220"):
        product, ver = _product_from_text(text)
        upper = text.upper()
        fam = PORT_FAMILY.get(port, "")
        if "FTP" in upper and "SMTP" not in upper:
            fam = "ftp"
        elif "SMTP" in upper or "ESMTP" in upper or product in ("Exim", "Postfix", "Sendmail",
                                                                 "Microsoft Exchange"):
            fam = "smtp"
        elif fam not in ("ftp", "smtp"):
            fam = "ftp-or-smtp"
        return _result(fam, product=product, version=ver, banner=line)
    if raw.startswith(b"+OK"):
        product, ver = _product_from_text(text)
        return _result("pop3", product=product, version=ver, banner=line)
    if raw.startswith(b"* OK"):
        product, ver = _product_from_text(text)
        return _result("imap", product=product, version=ver, banner=line)
    if raw.startswith(b"AMQP"):
        return _result("amqp", banner=printable(raw[:8]))
    return None


# ------------------------------------------------------------------------------------------- HTTP probes --
_STATUS_RE = re.compile(rb"^HTTP/(\d(?:\.\d)?) (\d{3})")
_SERVER_RE = re.compile(r"^([A-Za-z][\w.\- ]{0,40}?)/(\d[\w.\-]{0,30})")


def _split_http(raw: bytes) -> tuple[int, dict[str, str], bytes, str] | None:
    m = _STATUS_RE.match(raw)
    if not m:
        return None
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", errors="replace").split("\r\n")
    headers: dict[str, str] = {}
    for ln in lines[1:60]:
        k, sep, v = ln.partition(":")
        if sep:
            headers[k.strip().lower()[:60]] = v.strip()[:300]
    if "chunked" in headers.get("transfer-encoding", "").lower():
        body = _dechunk(body)
    return int(m.group(2)), headers, body, lines[0][:120]


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    for _ in range(64):
        nl = body.find(b"\r\n", pos, pos + 20)
        if nl < 0:
            break
        try:
            size = int(body[pos:nl].split(b";", 1)[0].strip() or b"0", 16)
        except ValueError:
            break
        if size <= 0:
            break
        out += body[nl + 2:nl + 2 + size]
        pos = nl + 2 + size + 2
        if len(out) > MAX_READ:
            break
    return bytes(out)


def _json(body: bytes) -> Any:
    try:
        return json.loads(body[:MAX_READ].decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return None


def parse_http_response(raw: bytes, port: int = 0) -> dict[str, Any] | None:
    split = _split_http(raw)
    if not split:
        return None
    status, headers, body, status_line = split
    server = headers.get("server", "")
    banner = status_line + (f" | Server: {server}" if server else "")
    product = version = ""
    sm = _SERVER_RE.match(server)
    if sm:
        product, version = sm.group(1).strip(), sm.group(2)
    elif server:
        product = server[:40]
    doc = _json(body) if body[:1] in (b"{", b"[") else None
    base = {"http_status": status}

    # --- well-known HTTP APIs (status code + JSON shape) ---
    if isinstance(doc, dict):
        if "ApiVersion" in doc and "Version" in doc:
            return _result("docker", product="Docker", version=str(doc.get("Version", ""))[:30],
                           banner=f"Docker Engine API {str(doc.get('Version', ''))[:30]} "
                                  f"(API {str(doc.get('ApiVersion', ''))[:10]})",
                           auth="none" if status == 200 else "unknown", **base)
        ver = doc.get("version")
        if isinstance(ver, dict) and ("tagline" in doc or "cluster_name" in doc) and "number" in ver:
            dist = "OpenSearch" if str(ver.get("distribution", "")).lower() == "opensearch" else "Elasticsearch"
            return _result("elasticsearch", product=dist, version=str(ver.get("number", ""))[:30],
                           banner=f"{dist} {str(ver.get('number', ''))[:30]}",
                           auth="none" if status == 200 else "unknown", **base)
        if "etcdserver" in doc:
            return _result("etcd", product="etcd", version=str(doc.get("etcdserver", ""))[:30],
                           banner=f"etcd {str(doc.get('etcdserver', ''))[:30]}", **base)
        if doc.get("couchdb") == "Welcome":
            return _result("couchdb", product="CouchDB", version=str(doc.get("version", ""))[:30],
                           banner=f"CouchDB {str(doc.get('version', ''))[:30]}", **base)
        if "gitVersion" in doc and "major" in doc:
            return _result("kubernetes", product="Kubernetes", version=str(doc.get("gitVersion", ""))[:30],
                           banner=f"Kubernetes {str(doc.get('gitVersion', ''))[:30]}", **base)
        if doc.get("kind") == "PodList" and status == 200:
            return _result("kubelet", product="Kubelet", banner="Kubelet /pods readable without credentials",
                           auth="none", **base)
        if doc.get("kind") == "Status" and status in (401, 403) and port in (6443, 10250):
            fam = "kubelet" if port == 10250 else "kubernetes"
            return _result(fam, product="Kubernetes", banner=f"{status_line} (Kubernetes API status)",
                           auth="required", **base)
    if "x-influxdb-version" in headers:
        return _result("influxdb", product="InfluxDB", version=headers["x-influxdb-version"][:30],
                       banner=f"InfluxDB {headers['x-influxdb-version'][:30]}", **base)
    if status == 401 and port == 9200 and 'realm="security"' in headers.get("www-authenticate", ""):
        return _result("elasticsearch", product="Elasticsearch", banner=banner, auth="required", **base)
    if status == 401 and port == 10250 and body.strip().lower().startswith(b"unauthorized"):
        return _result("kubelet", product="Kubelet", banner=banner, auth="required", **base)
    fam = "https" if port in TLS_HTTP_PORTS else "http"
    return _result(fam, product=product, version=version, banner=banner, **base)


def http_request(sock: socket.socket, host: str, port: int, path: str, method: str, deadline: float) -> bytes:
    hdr_host = f"[{host}]" if ":" in host else host
    req = (f"{method} {path} HTTP/1.1\r\nHost: {hdr_host}:{port}\r\nUser-Agent: {USER_AGENT}\r\n"
           "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii", errors="ignore")
    sock.sendall(req)
    if method == "HEAD":
        return recv_until(sock, deadline, stop=b"\r\n\r\n")
    return recv_until(sock, deadline, done=http_complete)   # headers plus a capped amount of the body


_CL_RE = re.compile(rb"\r\ncontent-length:[ \t]*(\d{1,9})", re.I)


def http_complete(buf: bytes) -> bool:
    head, sep, body = buf.partition(b"\r\n\r\n")
    if not sep:
        return False
    m = _CL_RE.search(head)
    if m:
        return len(body) >= int(m.group(1))
    if re.search(rb"(?i)\r\ntransfer-encoding:[^\r]{0,40}chunked", head):
        return body.endswith(b"0\r\n\r\n")
    status = _STATUS_RE.match(head)
    return bool(status and status.group(2) in (b"204", b"304"))   # otherwise read until close/deadline


def tls_wrap(sock: socket.socket, host: str, deadline: float) -> ssl.SSLSocket:
    """Wrap for *service identification only*: the certificate is deliberately not verified (we never send
    credentials or trust the content; certificate validation is the tls_config module's job)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    # identification probe only: nothing is trusted or sent, so the certificate is not verified
    ctx.verify_mode = ssl.CERT_NONE  # nosec B501
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    sock.settimeout(max(0.1, deadline - time.monotonic()))
    sni = host if host and not re.fullmatch(r"[\d.:a-fA-F]+", host) else None
    return ctx.wrap_socket(sock, server_hostname=sni)


# ---------------------------------------------------------------------------------- binary/line probes --
def parse_redis(raw: bytes) -> dict[str, Any] | None:
    if raw.startswith(b"+PONG"):
        return _result("redis", product="Redis", banner="+PONG (no authentication required)", auth="none")
    up = raw[:200].upper()
    if up.startswith(b"-NOAUTH") or up.startswith(b"-ERR OPERATION NOT PERMITTED") or \
            (up.startswith(b"-ERR") and b"AUTH" in up):
        return _result("redis", product="Redis", banner=first_line(printable(raw)), auth="required")
    if raw.startswith(b"-DENIED"):
        return _result("redis", product="Redis", banner="protected mode (remote access denied)",
                       auth="protected")
    return None


def parse_redis_info(raw: bytes) -> str:
    m = re.search(rb"redis_version:([0-9][0-9A-Za-z.\-]{0,30})", raw[:MAX_READ])
    return m.group(1).decode("ascii") if m else ""


def parse_memcached(raw: bytes) -> dict[str, Any] | None:
    m = re.match(rb"VERSION ([0-9][0-9A-Za-z.\-]{0,30})\r?\n", raw)
    if m:
        v = m.group(1).decode("ascii")
        return _result("memcached", product="memcached", version=v, banner=f"memcached {v}", auth="none")
    return None


PG_SSLREQUEST = struct.pack("!II", 8, 80877103)


def parse_postgres_ssl(raw: bytes) -> dict[str, Any] | None:
    if raw[:1] == b"S" and len(raw) == 1:
        return _result("postgresql", product="PostgreSQL", banner="PostgreSQL (TLS supported)", tls=True)
    if raw[:1] == b"N" and len(raw) == 1:
        return _result("postgresql", product="PostgreSQL", banner="PostgreSQL (no TLS offered)", tls=False)
    if raw[:1] == b"E" and b"SFATAL" in raw[:300]:
        return _result("postgresql", product="PostgreSQL", banner="PostgreSQL (error reply)")
    return None


# RDP: TPKT + X.224 Connection Request + RDP_NEG_REQ asking for TLS only (PROTOCOL_SSL), [MS-RDPBCGR] 2.2.1.1
RDP_NEG_REQ_SSL = bytes.fromhex("03000013" "0ee00000000000" "0100080001000000")
RDP_FAILURES = {1: "SSL_REQUIRED_BY_SERVER", 2: "SSL_NOT_ALLOWED_BY_SERVER", 3: "SSL_CERT_NOT_ON_SERVER",
                4: "INCONSISTENT_FLAGS", 5: "HYBRID_REQUIRED_BY_SERVER",
                6: "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"}


def parse_rdp(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < 11 or raw[0] != 3 or raw[5] != 0xD0:
        return None
    if len(raw) < 19:
        return _result("rdp", product="RDP", banner="RDP (legacy: standard RDP security only)",
                       security="standard-rdp", nla_required=False)
    ntype = raw[11]
    value = struct.unpack("<I", raw[15:19])[0]
    if ntype == 0x02:
        proto = {0: "standard-rdp", 1: "tls", 2: "credssp", 8: "rdstls"}.get(value, f"0x{value:x}")
        return _result("rdp", product="RDP", banner=f"RDP (server accepted {proto} without NLA)",
                       security=proto, nla_required=False, auth="unknown")
    if ntype == 0x03:
        reason = RDP_FAILURES.get(value, f"0x{value:x}")
        nla = value in (5, 6)
        return _result("rdp", product="RDP", banner=f"RDP (negotiation failure: {reason})",
                       security="credssp" if nla else ("standard-rdp" if value == 2 else "unknown"),
                       nla_required=nla, auth="required" if nla else "unknown")
    return _result("rdp", product="RDP", banner="RDP")


_RFB_RE = re.compile(rb"^RFB (\d{3})\.(\d{3})\n")
VNC_SECURITY = {1: "None", 2: "VNC Authentication", 5: "RA2", 6: "RA2ne", 16: "Tight", 18: "TLS",
                19: "VeNCrypt", 22: "XVP", 30: "Apple Remote Desktop", 113: "MSLogon II"}


def parse_vnc_version(raw: bytes) -> dict[str, Any] | None:
    m = _RFB_RE.match(raw)
    if not m:
        return None
    ver = f"{int(m.group(1))}.{int(m.group(2))}"
    return _result("vnc", product="VNC (RFB)", version=ver, banner=f"RFB {ver}", rfb=ver)


def parse_vnc_security(rfb: str, raw: bytes) -> dict[str, Any]:
    """Interpret the server's security-type message (RFC 6143 section 7.1.2; RFB 3.3 sends one u32)."""
    try:
        minor = int(rfb.split(".")[1])
    except (IndexError, ValueError):
        minor = 8
    types: list[int] = []
    if minor < 7:
        if len(raw) >= 4:
            types = [struct.unpack("!I", raw[:4])[0]]
    elif raw:
        n = raw[0]
        types = list(raw[1:1 + n])
    types = [t for t in types if t][:20]
    names = [VNC_SECURITY.get(t, str(t)) for t in types]
    if 1 in types:
        auth = "none"
    elif types and all(t in VNC_SECURITY for t in types) and 16 not in types:
        auth = "required"
    else:
        auth = "unknown"
    return {"security_types": names, "auth": auth}


def mongo_ismaster_msg(request_id: int = 1) -> bytes:
    """OP_MSG {isMaster: 1, $db: "admin"} (MongoDB wire protocol, OP_MSG since 3.6)."""
    elems = b"\x10isMaster\x00" + struct.pack("<i", 1) + b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00"
    doc = struct.pack("<i", len(elems) + 5) + elems + b"\x00"
    body = struct.pack("<I", 0) + b"\x00" + doc
    return struct.pack("<iiii", 16 + len(body), request_id, 0, 2013) + body


MONGO_WIRE_RELEASE = {6: "3.6", 7: "4.0", 8: "4.2", 9: "4.4", 13: "5.0", 17: "6.0", 21: "7.0", 25: "8.0"}


def parse_bson_top(doc: bytes) -> dict[str, Any]:
    """Top-level scalar fields of a BSON document (nested documents/arrays are skipped). Bounded."""
    out: dict[str, Any] = {}
    if len(doc) < 5:
        return out
    total = struct.unpack("<i", doc[:4])[0]
    if total < 5 or total > len(doc):
        return out
    pos = 4
    for _ in range(200):
        if pos >= total - 1:
            break
        t = doc[pos]
        end = doc.find(b"\x00", pos + 1, total)
        if end < 0:
            break
        name = doc[pos + 1:end].decode("utf-8", errors="replace")[:60]
        pos = end + 1
        try:
            if t == 0x01:
                out[name] = struct.unpack("<d", doc[pos:pos + 8])[0]
                pos += 8
            elif t == 0x02:
                ln = struct.unpack("<i", doc[pos:pos + 4])[0]
                if ln < 1 or pos + 4 + ln > total:
                    break
                out[name] = doc[pos + 4:pos + 3 + ln].decode("utf-8", errors="replace")[:200]
                pos += 4 + ln
            elif t in (0x03, 0x04):
                ln = struct.unpack("<i", doc[pos:pos + 4])[0]
                if ln < 5:
                    break
                pos += ln
            elif t == 0x08:
                out[name] = doc[pos] != 0
                pos += 1
            elif t == 0x10:
                out[name] = struct.unpack("<i", doc[pos:pos + 4])[0]
                pos += 4
            elif t in (0x09, 0x11, 0x12):
                out[name] = struct.unpack("<q", doc[pos:pos + 8])[0]
                pos += 8
            elif t == 0x07:
                pos += 12
            elif t == 0x0A:
                out[name] = None
            else:
                break
        except (struct.error, IndexError):
            break
    return out


def parse_mongo_reply(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < 21:
        return None
    length, _rid, _resp, opcode = struct.unpack("<iiii", raw[:16])
    if opcode != 2013 or length < 21 or length > 48 * 1024 * 1024:
        return None
    if raw[20] != 0:
        return None
    fields = parse_bson_top(raw[21:length])
    if "maxWireVersion" not in fields and "ok" not in fields:
        return None
    wire = fields.get("maxWireVersion")
    release = MONGO_WIRE_RELEASE.get(wire) if isinstance(wire, int) else None
    role = "mongos" if fields.get("msg") == "isdbgrid" else (
        "primary" if fields.get("isWritablePrimary") or fields.get("ismaster") else "secondary/other")
    return _result("mongodb", product="MongoDB", version=release or "",
                   banner=f"MongoDB (wire version {wire}{', ' + release + '-series' if release else ''}, {role})",
                   wire_version=wire if isinstance(wire, int) else None, replica_set=fields.get("setName"))


# ------------------------------------------------------------------------------------------ dispatching --
SERVER_FIRST = {"ssh", "ftp", "smtp", "pop3", "imap", "telnet", "mysql", "vnc"}


def choose_probe(port: int, target_port: int | None = None, target_scheme: str = "") -> str:
    if target_port and port == target_port:
        return "https" if target_scheme == "https" else "http"
    fam = PORT_FAMILY.get(port, "")
    if port in TLS_HTTP_PORTS:
        return "https"
    if fam in ("redis", "memcached", "postgresql", "rdp", "mongodb"):
        return fam
    if port in HTTP_PORTS:
        return "http"
    return "greeting" if fam in SERVER_FIRST else "null"


def run_probe(sock: socket.socket, kind: str, host: str, port: int, timeout: float) -> dict[str, Any]:
    """Run one safe probe on an already-connected socket. Never raises for network/protocol errors."""
    deadline = time.monotonic() + timeout
    try:
        return _run_probe(sock, kind, host, port, deadline, timeout) or {}
    except (OSError, ValueError, struct.error, UnicodeError):   # ssl.SSLError is an OSError
        return {}


def _unconfirmed(raw: bytes, port: int) -> dict[str, Any]:
    return identify_greeting(raw, port) or _result(PORT_FAMILY.get(port, "unknown"),
                                                   banner=first_line(printable(raw)), confirmed=False)


def _http_probe(sock, host, port, deadline, tls: bool) -> dict[str, Any] | None:
    if tls:
        try:
            sock = tls_wrap(sock, host, deadline)
            path = HTTP_PROBE_PATH.get(port, "/")
            raw = http_request(sock, host, port, path, "GET" if port in HTTP_PROBE_PATH else "HEAD", deadline)
        except ssl.SSLError as e:
            if "CERTIFICATE_REQUIRED" in str(e).upper() or "CERTIFICATE REQUIRED" in str(e).upper():
                return _result(PORT_FAMILY.get(port, "https"), banner="TLS client certificate required",
                               confirmed=False, auth="required", tls=True, mtls=True)
            raise
    else:
        path = HTTP_PROBE_PATH.get(port, "/")
        raw = http_request(sock, host, port, path, "GET" if port in HTTP_PROBE_PATH else "HEAD", deadline)
    if not raw:
        return None
    res = parse_http_response(raw, port) or _unconfirmed(raw, port)
    if tls:
        res["tls"] = True
    return res


def _run_probe(sock, kind, host, port, deadline, timeout) -> dict[str, Any] | None:
    if kind in ("http", "https"):
        return _http_probe(sock, host, port, deadline, kind == "https")
    if kind == "redis":
        sock.sendall(b"PING\r\n")
        raw = recv_until(sock, deadline, stop=b"\r\n")
        res = parse_redis(raw)
        if res and res["auth"] == "none":
            sock.sendall(b"INFO server\r\n")   # read-only; gives the version for CVE matching
            v = parse_redis_info(recv_until(sock, deadline, done=lambda b: b"redis_version:" in b and
                                            b"\n" in b.split(b"redis_version:", 1)[1]))
            if v:
                res = _result("redis", product="Redis", version=v,
                              banner=f"Redis {v} (no authentication required)", auth="none")
        return res or (_unconfirmed(raw, port) if raw else None)
    if kind == "memcached":
        sock.sendall(b"version\r\n")
        raw = recv_until(sock, deadline, stop=b"\n")
        return parse_memcached(raw) or (_unconfirmed(raw, port) if raw else None)
    if kind == "postgresql":
        sock.sendall(PG_SSLREQUEST)
        raw = recv_until(sock, deadline, max_bytes=512)
        return parse_postgres_ssl(raw) or (_unconfirmed(raw, port) if raw else None)
    if kind == "rdp":
        sock.sendall(RDP_NEG_REQ_SSL)
        raw = recv_until(sock, deadline, max_bytes=64,
                         done=lambda b: len(b) >= 4 and len(b) >= ((b[2] << 8) | b[3]))
        return parse_rdp(raw) or (_unconfirmed(raw, port) if raw else None)
    if kind == "mongodb":
        sock.sendall(mongo_ismaster_msg())
        raw = recv_until(sock, deadline, max_bytes=MAX_READ,
                         done=lambda b: len(b) >= 4 and len(b) >= struct.unpack("<i", b[:4])[0])
        return parse_mongo_reply(raw) or (_unconfirmed(raw, port) if raw else None)
    # server-speaks-first protocols; on unknown ports wait only half the budget, then try one HTTP HEAD
    wait_until = deadline if kind == "greeting" else time.monotonic() + timeout / 2
    raw = recv_until(sock, wait_until, stop=b"\n")
    res = identify_greeting(raw, port)
    if res and res.get("service") == "vnc":
        rfb = res.get("rfb", "3.8")
        legacy = rfb.split(".")[-1].isdigit() and int(rfb.split(".")[-1]) < 7
        sock.sendall(b"RFB 003.003\n" if legacy else b"RFB 003.008\n")
        res.update(parse_vnc_security(rfb, recv_until(sock, deadline, max_bytes=256)))
        return res
    if res is None and raw:
        return _unconfirmed(raw, port)
    if res is None and kind == "null" and time.monotonic() < deadline:
        return _http_probe(sock, host, port, deadline, False)
    return res

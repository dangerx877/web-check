"""Service probe and banner parser tests (pure functions + local socket servers; no internet)."""

from __future__ import annotations

import datetime as dt
import json
import socket
import ssl
import struct
import threading
import time

import pytest

from webcheck_pro.modules.security import _port_data as pd
from webcheck_pro.modules.security import _port_probes as pp


# ------------------------------------------------------------------------------------ local servers --
class TinyServer:
    """One-connection-at-a-time TCP server driven by a handler(conn) function."""

    def __init__(self, handler, host="127.0.0.1", tls_ctx=None):
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.sock = socket.socket(fam, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.sock.bind((host, 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.handler, self.tls_ctx = handler, tls_ctx
        self.received: list[bytes] = []
        self._stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(3)
            if self.tls_ctx is not None:
                conn = self.tls_ctx.wrap_socket(conn, server_side=True)
            self.handler(conn, self)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        self.sock.close()


def recv_line(conn, srv=None) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        c = conn.recv(1)
        if not c:
            break
        buf += c
    if srv is not None:
        srv.received.append(buf)
    return buf


def probe(port, kind, host="127.0.0.1", timeout=2.0):
    s = socket.create_connection((host, port), timeout=2)
    try:
        return pp.run_probe(s, kind, host, port, timeout)
    finally:
        s.close()


@pytest.fixture
def server():
    made = []

    def make(handler, **kw):
        srv = TinyServer(handler, **kw)
        made.append(srv)
        return srv
    yield make
    for s in made:
        s.close()


# ---------------------------------------------------------------------------------- greeting parsers --
def test_ssh_banner_parsing_and_cpe():
    r = pp.identify_greeting(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", 22)
    assert r["service"] == "ssh" and r["product"] == "OpenSSH" and r["version"] == "8.9p1"
    assert r["protocol"] == "2.0" and r["ssh1"] is False and r["comment"] == "Ubuntu-3ubuntu0.6"
    assert r["cpe"] == "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"
    old = pp.identify_greeting(b"SSH-1.99-Cisco-1.25\r\n", 2222)
    assert old["ssh1"] is True and old["product"] == "Cisco" and old["version"] == "1.25"
    assert pp.identify_greeting(b"SSH-2.0-dropbear_2022.83\r\n", 22)["product"] == "dropbear"


def _mysql_packet(payload: bytes, seq=0) -> bytes:
    return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload


def test_mysql_and_mariadb_greetings():
    my = _mysql_packet(b"\x0a8.0.36-0ubuntu0.22.04.1\x00" + b"\x01\x00\x00\x00" + b"abcdefgh\x00" + b"\xff\xf7")
    r = pp.identify_greeting(my, 3306)
    assert (r["service"], r["product"], r["version"]) == ("mysql", "MySQL", "8.0.36")
    assert r["cpe"].startswith("cpe:2.3:a:oracle:mysql:8.0.36:")
    maria = _mysql_packet(b"\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\x00" + b"\x00" * 20)
    r = pp.identify_greeting(maria, 3306)
    assert (r["product"], r["version"]) == ("MariaDB", "10.11.6")
    err = _mysql_packet(b"\xff\x6a\x04Host '203.0.113.9' is not allowed to connect to this MySQL server")
    r = pp.identify_greeting(err, 3306)
    assert r["auth"] == "host-restricted" and r["error_code"] == 1130
    assert pp.parse_mysql_greeting(b"\x05\x00\x00\x00\x0aabc") is None   # no NUL, not a version


@pytest.mark.parametrize("raw,service,product,version", [
    (b"220 ProFTPD 1.3.5e Server (Debian) [::ffff:192.0.2.1]\r\n", "ftp", "ProFTPD", "1.3.5e"),
    (b"220 (vsFTPd 3.0.3)\r\n", "ftp", "vsftpd", "3.0.3"),
    (b"220 mail.example.test ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix", ""),
    (b"220 mx.example.test ESMTP Exim 4.96 Mon, 01 Jan 2026 00:00:00 +0000\r\n", "smtp", "Exim", "4.96"),
    (b"+OK Dovecot (Ubuntu) ready.\r\n", "pop3", "Dovecot", ""),
    (b"* OK [CAPABILITY IMAP4rev1 SASL-IR] Dovecot ready.\r\n", "imap", "Dovecot", ""),
])
def test_text_greetings(raw, service, product, version):
    r = pp.identify_greeting(raw, 0)
    assert (r["service"], r["product"], r["version"]) == (service, product, version)


def test_telnet_and_unknown():
    assert pp.identify_greeting(b"\xff\xfd\x18\xff\xfd\x20", 23)["service"] == "telnet"
    assert pp.identify_greeting(b"\x00\x01garbage", 4444) is None
    assert pp.identify_greeting(b"", 22) is None


# --------------------------------------------------------------------------------------- HTTP parsing --
def _http(status, body=b"", headers=()):
    h = "".join(f"{k}: {v}\r\n" for k, v in headers)
    return f"HTTP/1.1 {status} X\r\n{h}Content-Length: {len(body)}\r\n\r\n".encode() + body


def test_http_api_identification():
    docker = _http(200, json.dumps({"Version": "24.0.7", "ApiVersion": "1.43", "Os": "linux"}).encode())
    r = pp.parse_http_response(docker, 2375)
    assert (r["service"], r["version"], r["auth"]) == ("docker", "24.0.7", "none")
    es = _http(200, json.dumps({"name": "n", "cluster_name": "c", "version": {"number": "7.17.9"},
                                "tagline": "You Know, for Search"}).encode())
    r = pp.parse_http_response(es, 9200)
    assert (r["service"], r["product"], r["version"], r["auth"]) == ("elasticsearch", "Elasticsearch", "7.17.9",
                                                                     "none")
    assert r["cpe"] == "cpe:2.3:a:elastic:elasticsearch:7.17.9:*:*:*:*:*:*:*"
    os_ = _http(200, json.dumps({"cluster_name": "c", "version": {"number": "2.11.0",
                                                                  "distribution": "opensearch"}}).encode())
    assert pp.parse_http_response(os_, 9200)["product"] == "OpenSearch"
    es_auth = _http(401, b"{}", [("WWW-Authenticate", 'Basic realm="security" charset="UTF-8"')])
    assert pp.parse_http_response(es_auth, 9200)["auth"] == "required"
    etcd = _http(200, b'{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}')
    assert pp.parse_http_response(etcd, 2379)["version"] == "3.5.9"
    k8s = _http(200, b'{"major":"1","minor":"29","gitVersion":"v1.29.2","platform":"linux/amd64"}')
    assert pp.parse_http_response(k8s, 6443)["service"] == "kubernetes"
    pods = _http(200, b'{"kind":"PodList","apiVersion":"v1","items":[]}')
    assert pp.parse_http_response(pods, 10250)["auth"] == "none"
    denied = _http(401, b"Unauthorized")
    assert pp.parse_http_response(denied, 10250)["auth"] == "required"
    status = _http(403, b'{"kind":"Status","apiVersion":"v1","status":"Failure","code":403}')
    assert pp.parse_http_response(status, 6443)["auth"] == "required"
    influx = _http(204, headers=[("X-Influxdb-Version", "1.8.10")])
    assert pp.parse_http_response(influx, 8086)["product"] == "InfluxDB"
    couch = _http(200, b'{"couchdb":"Welcome","version":"3.3.3"}')
    assert pp.parse_http_response(couch, 5984)["service"] == "couchdb"


def test_http_server_header_and_chunked():
    r = pp.parse_http_response(_http(200, headers=[("Server", "Apache/2.4.58 (Ubuntu)")]), 80)
    assert (r["service"], r["product"], r["version"]) == ("http", "Apache", "2.4.58")
    assert r["cpe"].startswith("cpe:2.3:a:apache:http_server:2.4.58:")
    chunked = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"1b\r\n{\"Version\":\"1\",\"ApiVersion\"\r\n6\r\n:\"1\"}\n\r\n0\r\n\r\n")
    assert pp.parse_http_response(chunked, 2375)["service"] == "docker"
    assert pp.http_complete(chunked)
    assert not pp.http_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc")
    assert pp.parse_http_response(b"garbage", 80) is None
    # hostile JSON nesting does not crash
    deep = _http(200, b"[" * 50000)
    assert pp.parse_http_response(deep, 9200)["service"] == "http"


# ---------------------------------------------------------------------------------- binary protocols --
def test_redis_memcached_postgres_parsers():
    assert pp.parse_redis(b"+PONG\r\n")["auth"] == "none"
    assert pp.parse_redis(b"-NOAUTH Authentication required.\r\n")["auth"] == "required"
    assert pp.parse_redis(b"-ERR operation not permitted\r\n")["auth"] == "required"
    assert pp.parse_redis(b"-DENIED Redis is running in protected mode\r\n")["auth"] == "protected"
    assert pp.parse_redis(b"HTTP/1.1 400\r\n") is None
    assert pp.parse_redis_info(b"$100\r\n# Server\r\nredis_version:7.2.4\r\n") == "7.2.4"
    m = pp.parse_memcached(b"VERSION 1.6.21\r\n")
    assert (m["version"], m["auth"], m["cpe"]) == ("1.6.21", "none",
                                                   "cpe:2.3:a:memcached:memcached:1.6.21:*:*:*:*:*:*:*")
    assert pp.parse_memcached(b"ERROR\r\n") is None
    assert pp.parse_postgres_ssl(b"S")["tls"] is True
    assert pp.parse_postgres_ssl(b"N")["tls"] is False
    assert pp.parse_postgres_ssl(b"SSH-2.0-x") is None
    assert pp.PG_SSLREQUEST == bytes.fromhex("0000000804d2162f")


def _rdp_reply(ntype: int, value: int) -> bytes:
    return bytes.fromhex("030000130ed000001234" "00") + bytes([ntype, 0, 8, 0]) + struct.pack("<I", value)


def test_rdp_negotiation_parsing():
    assert len(pp.RDP_NEG_REQ_SSL) == 19 and pp.RDP_NEG_REQ_SSL[11] == 1 and pp.RDP_NEG_REQ_SSL[15] == 1
    tls = pp.parse_rdp(_rdp_reply(2, 1))
    assert tls["security"] == "tls" and tls["nla_required"] is False
    nla = pp.parse_rdp(_rdp_reply(3, 5))
    assert nla["nla_required"] is True and nla["auth"] == "required"
    weak = pp.parse_rdp(_rdp_reply(3, 2))
    assert weak["security"] == "standard-rdp"
    legacy = pp.parse_rdp(bytes.fromhex("0300000b06d00000123400"))
    assert legacy["security"] == "standard-rdp"
    assert pp.parse_rdp(b"HTTP/1.1 400 Bad\r\n") is None


def test_vnc_security_types():
    v = pp.identify_greeting(b"RFB 003.008\n", 5900)
    assert v["service"] == "vnc" and v["rfb"] == "3.8"
    assert pp.parse_vnc_security("3.8", b"\x02\x01\x02") == {"security_types": ["None", "VNC Authentication"],
                                                              "auth": "none"}
    assert pp.parse_vnc_security("3.8", b"\x01\x02")["auth"] == "required"
    assert pp.parse_vnc_security("3.3", struct.pack("!I", 1))["auth"] == "none"
    assert pp.parse_vnc_security("3.8", b"\x01\x10")["auth"] == "unknown"   # Tight: sub-auth unknown
    assert pp.parse_vnc_security("3.8", b"\x00")["auth"] == "unknown"


def _bson(fields: dict) -> bytes:
    body = b""
    for k, v in fields.items():
        name = k.encode() + b"\x00"
        if isinstance(v, bool):
            body += b"\x08" + name + (b"\x01" if v else b"\x00")
        elif isinstance(v, int):
            body += b"\x10" + name + struct.pack("<i", v)
        elif isinstance(v, float):
            body += b"\x01" + name + struct.pack("<d", v)
        elif isinstance(v, str):
            s = v.encode() + b"\x00"
            body += b"\x02" + name + struct.pack("<i", len(s)) + s
        elif isinstance(v, dict):
            body += b"\x03" + name + _bson(v)
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def _mongo_reply(fields: dict) -> bytes:
    body = struct.pack("<I", 0) + b"\x00" + _bson(fields)
    return struct.pack("<iiii", 16 + len(body), 7, 1, 2013) + body


def test_mongodb_ismaster_build_and_parse():
    msg = pp.mongo_ismaster_msg()
    assert struct.unpack("<i", msg[:4])[0] == len(msg) and struct.unpack("<i", msg[12:16])[0] == 2013
    fields = pp.parse_bson_top(msg[21:])
    assert fields == {"isMaster": 1, "$db": "admin"}
    r = pp.parse_mongo_reply(_mongo_reply({"ismaster": True, "topologyVersion": {"counter": 0},
                                           "maxWireVersion": 17, "setName": "rs0", "ok": 1.0}))
    assert r["service"] == "mongodb" and r["wire_version"] == 17 and r["version"] == "6.0"
    assert r["replica_set"] == "rs0" and "primary" in r["banner"]
    assert pp.parse_mongo_reply(b"\x00" * 30) is None
    # truncated / lying lengths do not crash
    assert pp.parse_bson_top(b"\xff\xff\xff\x7f\x10a\x00") == {}
    assert pp.parse_bson_top(_bson({"a": 1})[:-3] + b"\x00\x00\x00") in ({}, {"a": 1})


# ------------------------------------------------------------------------------------- data helpers --
def test_port_spec_and_lists():
    assert pd.parse_port_spec("22, 80,8000-8002,22") == [22, 80, 8000, 8001, 8002]
    for bad in ("0", "70000", "10-5", "a", "1-2-3"):
        with pytest.raises(ValueError):
            pd.parse_port_spec(bad)
    assert len(pd.parse_port_spec("1-65535", limit=100)) == 100
    assert len(pd.parse_port_spec(pd.NMAP_TOP_100)) == 100
    assert len(pd.parse_port_spec(pd.NMAP_TOP_1000)) == 1000
    assert {22, 80, 443, 3306, 6379, 9200, 27017} <= set(pd.DEFAULT_PORTS)
    assert pd.cpe_for("OpenSSH", "9.6") == "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*"
    assert pd.cpe_for("nginx", "1.25") is None and pd.cpe_for("Redis", "") is None


def test_choose_probe():
    assert pp.choose_probe(6379) == "redis" and pp.choose_probe(11211) == "memcached"
    assert pp.choose_probe(5432) == "postgresql" and pp.choose_probe(3389) == "rdp"
    assert pp.choose_probe(443) == "https" and pp.choose_probe(10250) == "https"
    assert pp.choose_probe(9200) == "http" and pp.choose_probe(22) == "greeting"
    assert pp.choose_probe(3306) == "greeting" and pp.choose_probe(5900) == "greeting"
    assert pp.choose_probe(4444) == "null"
    assert pp.choose_probe(8443, 8443, "http") == "http"   # the target's own port follows its scheme


def test_parsers_are_linear_on_hostile_input():
    n = 200_000
    for text in ("SSH-2.0-" + "a" * n, "SSH-2.0-" + "_" * n, "220 " + "ProFTPD " * (n // 8),
                 "HTTP/1.1 200 OK\r\nServer: " + "A" * n + "\r\n\r\n", "HTTP/1.1 200 OK\r\n" + "x:" * n,
                 "220 " + "1." * n, "RFB " + "0" * n):
        raw = text.encode()
        t = time.perf_counter()
        pp.identify_greeting(raw, 21)
        pp.parse_http_response(raw, 80)
        pp.parse_redis(raw)
        pp.parse_memcached(raw)
        pp.http_complete(raw)
        assert time.perf_counter() - t < 2.0, text[:20]


# ---------------------------------------------------------------------------- end-to-end over sockets --
def test_probe_redis_unauthenticated_reads_version(server):
    def redis(conn, srv):
        line = recv_line(conn, srv)
        if line == b"PING\r\n":
            conn.sendall(b"+PONG\r\n")
        if recv_line(conn, srv) == b"INFO server\r\n":
            body = b"# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n"
            conn.sendall(b"$%d\r\n%s\r\n" % (len(body), body))
    srv = server(redis)
    r = probe(srv.port, "redis")
    assert (r["service"], r["auth"], r["version"]) == ("redis", "none", "7.2.4")
    assert srv.received == [b"PING\r\n", b"INFO server\r\n"]   # nothing but read-only commands


def test_probe_redis_with_auth_sends_no_info(server):
    def redis(conn, srv):
        recv_line(conn, srv)
        conn.sendall(b"-NOAUTH Authentication required.\r\n")
        time.sleep(0.3)
    srv = server(redis)
    r = probe(srv.port, "redis")
    assert r["auth"] == "required" and srv.received == [b"PING\r\n"]


def test_probe_vnc_none_auth(server):
    def vnc(conn, srv):
        conn.sendall(b"RFB 003.008\n")
        srv.received.append(conn.recv(12))
        conn.sendall(b"\x02\x01\x02")
        time.sleep(0.3)
    srv = server(vnc)
    r = probe(srv.port, "greeting")
    assert r["service"] == "vnc" and r["auth"] == "none" and srv.received == [b"RFB 003.008\n"]


def test_probe_mysql_greeting_and_ssh(server):
    def mysql(conn, srv):
        conn.sendall(_mysql_packet(b"\x0a8.4.0\x00" + b"\x00" * 30))
        time.sleep(0.3)
    srv = server(mysql)
    assert probe(srv.port, "greeting")["version"] == "8.4.0"

    def ssh(conn, srv):
        conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        time.sleep(0.3)
    assert probe(server(ssh).port, "null")["product"] == "OpenSSH"


def test_probe_silent_unknown_port_falls_back_to_http_head(server):
    def web(conn, srv):
        req = conn.recv(4096)
        srv.received.append(req)
        conn.sendall(_http(200, headers=[("Server", "nginx/1.25.4")]))
    srv = server(web)
    r = probe(srv.port, "null", timeout=1.0)
    assert r["service"] == "http" and r["product"] == "nginx"
    assert srv.received[0].startswith(b"HEAD / HTTP/1.1\r\n")


def test_probe_mongodb(server):
    def mongo(conn, srv):
        hdr = conn.recv(16)
        ln = struct.unpack("<i", hdr[:4])[0]
        rest = b""
        while len(rest) < ln - 16:
            rest += conn.recv(4096)
        srv.received.append(hdr + rest)
        conn.sendall(_mongo_reply({"isWritablePrimary": True, "maxWireVersion": 21, "ok": 1.0}))
        time.sleep(0.3)
    srv = server(mongo)
    r = probe(srv.port, "mongodb")
    assert r["service"] == "mongodb" and r["version"] == "7.0"
    assert srv.received[0] == pp.mongo_ismaster_msg()


def test_probe_rdp_and_postgres(server):
    def rdp(conn, srv):
        srv.received.append(conn.recv(64))
        conn.sendall(_rdp_reply(3, 5))
    srv = server(rdp)
    r = probe(srv.port, "rdp")
    assert r["nla_required"] is True and srv.received[0] == pp.RDP_NEG_REQ_SSL

    def pg(conn, srv):
        srv.received.append(conn.recv(8))
        conn.sendall(b"N")
    srv = server(pg)
    r = probe(srv.port, "postgresql")
    assert r["service"] == "postgresql" and r["tls"] is False


def _self_signed_ctx(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    return ctx


def test_probe_https_kubelet_over_tls(server, tmp_path):
    def kubelet(conn, srv):
        srv.received.append(conn.recv(4096))
        conn.sendall(_http(401, b"Unauthorized"))
    srv = server(kubelet, tls_ctx=_self_signed_ctx(tmp_path))
    s = socket.create_connection(("127.0.0.1", srv.port), timeout=2)
    try:
        # pretend this is port 10250 for path selection and parsing
        r = pp._http_probe(s, "127.0.0.1", 10250, time.monotonic() + 3, True)
    finally:
        s.close()
    assert r["tls"] is True and r["service"] == "kubelet" and r["auth"] == "required"
    assert srv.received[0].startswith(b"GET /pods HTTP/1.1\r\n")


def test_probe_never_raises_on_reset(server):
    def rude(conn, srv):
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        conn.close()
    srv = server(rude)
    for kind in ("redis", "http", "https", "mongodb", "rdp", "null", "greeting", "postgresql", "memcached"):
        assert isinstance(probe(srv.port, kind, timeout=0.5), dict)

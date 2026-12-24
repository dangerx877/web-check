"""A tiny in-process DNS server for the dns_records / dns_security tests (UDP + TCP on 127.0.0.1).

Two modes:
  resolver  recursive view of every zone (RA set, CNAMEs chased, DS answered from the parent zone)
  auth      authoritative for its own zones only (AA set, referrals for delegations, REFUSED otherwise)
Options: open_recursion (auth server that also answers foreign names with RA), axfr (allow zone transfer),
serial_offset (serve a different SOA serial), no_aa (lame: answer without the AA flag).
"""

from __future__ import annotations

import socket
import socketserver
import struct
import threading
import warnings

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import dns.zone

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import dns.dnssec


class FakeDNS:
    def __init__(self, zones: list[dns.zone.Zone], mode: str = "auth", *, open_recursion=False, axfr=False,
                 serial_offset=0, no_aa=False):
        self.zones = {z.origin: z for z in zones}
        self.mode, self.open_recursion, self.axfr = mode, open_recursion, axfr
        self.serial_offset, self.no_aa = serial_offset, no_aa
        self.queries: list[tuple[str, str]] = []
        srv = self

        class U(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                out = srv.answer(data, tcp=False)
                for wire in out[:1]:
                    sock.sendto(wire, self.client_address)

        class T(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    hdr = self.request.recv(2)
                    if len(hdr) < 2:
                        return
                    ln = struct.unpack("!H", hdr)[0]
                    data = b""
                    while len(data) < ln:
                        chunk = self.request.recv(ln - len(data))
                        if not chunk:
                            return
                        data += chunk
                    for wire in srv.answer(data, tcp=True):
                        self.request.sendall(struct.pack("!H", len(wire)) + wire)
                except OSError:
                    pass

        for _ in range(20):
            self.udp = socketserver.ThreadingUDPServer(("127.0.0.1", 0), U)
            self.port = self.udp.server_address[1]
            try:
                socketserver.ThreadingTCPServer.allow_reuse_address = True
                self.tcp = socketserver.ThreadingTCPServer(("127.0.0.1", self.port), T)
                break
            except OSError:
                self.udp.server_close()
        else:
            raise RuntimeError("no free port pair")
        self.udp.daemon_threads = self.tcp.daemon_threads = True
        for s in (self.udp, self.tcp):
            threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()

    def close(self):
        for s in (self.udp, self.tcp):
            s.shutdown()
            s.server_close()

    # ------------------------------------------------------------------ logic --
    def _zone_for(self, name: dns.name.Name, parent_of_apex=False):
        best = None
        for origin in self.zones:
            if name.is_subdomain(origin):
                if parent_of_apex and name == origin:
                    continue
                if best is None or len(origin) > len(best):
                    best = origin
        return self.zones.get(best) if best is not None else None

    def _sigs(self, zone, name, rdtype):
        node = zone.get_node(name)
        if node is None:
            return None
        rds = node.get_rdataset(dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
        if rds is None:
            return None
        rrs = dns.rrset.RRset(name, dns.rdataclass.IN, dns.rdatatype.RRSIG, rdtype)
        rrs.update(rds)
        return rrs

    def _rrset(self, zone, name, rdtype):
        node = zone.get_node(name)
        if node is None:
            return None
        rds = node.get_rdataset(dns.rdataclass.IN, rdtype)
        if rds is None:
            return None
        rrs = dns.rrset.RRset(name, dns.rdataclass.IN, rdtype)
        rrs.update(rds)
        if rdtype == dns.rdatatype.SOA and self.serial_offset:
            soa = next(iter(rds))
            rrs = dns.rrset.RRset(name, dns.rdataclass.IN, rdtype)
            rrs.add(soa.replace(serial=soa.serial + self.serial_offset), rds.ttl)
        return rrs

    def _add(self, section, zone, rrs, do):
        if rrs is None:
            return
        section.append(rrs)
        if do:
            sig = self._sigs(zone, rrs.name, rrs.rdtype)
            if sig is not None:
                section.append(sig)

    def answer(self, wire: bytes, tcp: bool) -> list[bytes]:
        try:
            q = dns.message.from_wire(wire)
        except Exception:  # noqa: BLE001
            return []
        qname, qtype = q.question[0].name, q.question[0].rdtype
        self.queries.append((qname.to_text(), dns.rdatatype.to_text(qtype)))
        r = dns.message.make_response(q)
        do = bool(q.ednsflags & dns.flags.DO)
        resolver = self.mode == "resolver"
        if qtype == dns.rdatatype.AXFR:
            zone = self.zones.get(qname)
            if not (tcp and self.axfr and zone):
                r.set_rcode(dns.rcode.REFUSED)
                return [r.to_wire()]
            soa = self._rrset(zone, qname, dns.rdatatype.SOA)
            r.answer.append(soa)
            for name, node in zone.nodes.items():
                for rds in node.rdatasets:
                    if rds.rdtype == dns.rdatatype.SOA and name in (dns.name.empty, zone.origin):
                        continue
                    rrs = dns.rrset.RRset(name.derelativize(zone.origin), rds.rdclass, rds.rdtype, rds.covers)
                    rrs.update(rds)
                    r.answer.append(rrs)
            r.answer.append(soa)
            return [r.to_wire()]

        zone = self._zone_for(qname, parent_of_apex=resolver and qtype == dns.rdatatype.DS)
        if zone is None:
            if resolver or self.open_recursion:
                r.flags |= dns.flags.RA
                r.set_rcode(dns.rcode.NXDOMAIN)
            else:
                r.set_rcode(dns.rcode.REFUSED)
            return [self._wire(r, tcp)]
        if resolver:
            r.flags |= dns.flags.RA
        elif not self.no_aa:
            r.flags |= dns.flags.AA
        if self.open_recursion:
            r.flags |= dns.flags.RA

        # referral (auth mode): a delegation point between the origin and qname
        if not resolver:
            n = qname
            while n != zone.origin and n.is_subdomain(zone.origin):
                ns = self._rrset(zone, n, dns.rdatatype.NS)
                if ns is not None and qtype != dns.rdatatype.DS:
                    r.flags &= ~dns.flags.AA
                    r.authority.append(ns)
                    return [self._wire(r, tcp)]
                n = n.parent()

        for _ in range(8):                                    # CNAME chase
            rrs = self._rrset(zone, qname, qtype)
            if rrs is not None:
                self._add(r.answer, zone, rrs, do)
                return [self._wire(r, tcp)]
            cname = self._rrset(zone, qname, dns.rdatatype.CNAME)
            if cname is not None and qtype != dns.rdatatype.CNAME:
                self._add(r.answer, zone, cname, do)
                qname = next(iter(cname)).target
                nz = self._zone_for(qname) if resolver else (zone if qname.is_subdomain(zone.origin) else None)
                if nz is None:
                    if resolver:
                        r.set_rcode(dns.rcode.NXDOMAIN)
                    return [self._wire(r, tcp)]
                zone = nz
                continue
            break
        exists = zone.get_node(qname) is not None
        if not exists:
            wild = dns.name.from_text("*", qname.parent())
            wnode = zone.get_node(wild)
            if wnode is not None and qname.parent().is_subdomain(zone.origin):
                rds = wnode.get_rdataset(dns.rdataclass.IN, qtype)
                if rds is not None:
                    rrs = dns.rrset.RRset(qname, dns.rdataclass.IN, qtype)
                    rrs.update(rds)
                    r.answer.append(rrs)
                    return [self._wire(r, tcp)]
                exists = True
            # empty non-terminal?
            if not exists and any(n.derelativize(zone.origin).is_subdomain(qname) for n in zone.nodes):
                exists = True
        if not exists:
            r.set_rcode(dns.rcode.NXDOMAIN)
        self._add(r.authority, zone, self._rrset(zone, zone.origin, dns.rdatatype.SOA), do)
        return [self._wire(r, tcp)]

    @staticmethod
    def _wire(r, tcp):
        return r.to_wire(max_size=65535)


def make_zone(text: str, origin: str) -> dns.zone.Zone:
    return dns.zone.from_text(text, origin=origin, relativize=False, check_origin=True)


def gen_key(flags=257):
    from cryptography.hazmat.primitives.asymmetric import ed25519
    priv = ed25519.Ed25519PrivateKey.generate()
    dnskey = dns.dnssec.make_dnskey(priv.public_key(), dns.dnssec.Algorithm.ED25519, flags=flags)
    return priv, dnskey


def sign(zone: dns.zone.Zone, key, inception=None, expiration=None, nsec3=None):
    kw = {}
    if inception is not None:
        kw["inception"] = inception
    if expiration is not None:
        kw["expiration"] = expiration
    else:
        kw["lifetime"] = 30 * 86400
    with zone.writer() as txn:
        dns.dnssec.sign_zone(zone, txn=txn, keys=[key], nsec3=nsec3, **kw)
    return zone


def free_udp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

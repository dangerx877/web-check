"""Safe import of nmap XML output (``nmap -oX``).

The parser uses the stdlib expat binding directly, with every DTD feature that enables XXE or entity-expansion
attacks refused: entity declarations (internal or external, general or parameter), internal DTD subsets,
unparsed entities and external entity references raise ``NmapXmlError``. nmap's own output only carries
``<!DOCTYPE nmaprun>`` (no subset), which is accepted. Input size, host count, ports per host and attribute
lengths are capped, so hostile files cannot exhaust memory. No defusedxml dependency is required.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any
from xml.parsers import expat

MAX_BYTES = 64 * 1024 * 1024
MAX_HOSTS = 4096
MAX_PORTS_PER_HOST = 5000
MAX_ATTR = 200


class NmapXmlError(ValueError):
    pass


def _refuse(what: str):
    def handler(*_a):
        raise NmapXmlError(f"refusing nmap XML: {what} are not allowed")
    return handler


def parse_nmap_xml(data: bytes | str, *, max_bytes: int = MAX_BYTES) -> dict[str, Any]:
    """Parse nmap XML into ``{"scanner", "args", "version", "hosts": [{addresses, hostnames, status, ports}]}``.

    Each port: ``{"port", "protocol", "state", "reason", "service", "product", "version", "extrainfo",
    "tunnel", "cpe": [...]}``. Raises NmapXmlError on unsafe, oversized or malformed input."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > max_bytes:
        raise NmapXmlError(f"nmap XML larger than {max_bytes} bytes")
    p = expat.ParserCreate()
    p.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    p.EntityDeclHandler = _refuse("entity declarations")
    p.UnparsedEntityDeclHandler = _refuse("unparsed entities")
    p.ExternalEntityRefHandler = _refuse("external entities")

    def doctype(name, sysid, pubid, has_internal_subset):
        if has_internal_subset or sysid or pubid:
            raise NmapXmlError("refusing nmap XML: DOCTYPE with a subset or external identifier")
    p.StartDoctypeDeclHandler = doctype

    out: dict[str, Any] = {"scanner": "", "args": "", "version": "", "hosts": []}
    state: dict[str, Any] = {"host": None, "port": None, "in_cpe": False, "cpe": "", "root": False}

    def clip(v: Any) -> str:
        return str(v or "")[:MAX_ATTR]

    def start(tag, attrs):
        host, port = state["host"], state["port"]
        if tag == "nmaprun":
            state["root"] = True
            out.update(scanner=clip(attrs.get("scanner")), args=clip(attrs.get("args")),
                       version=clip(attrs.get("version")))
        elif tag == "host":
            if len(out["hosts"]) >= MAX_HOSTS:
                raise NmapXmlError(f"more than {MAX_HOSTS} hosts")
            state["host"] = {"addresses": [], "hostnames": [], "status": "", "ports": []}
        elif host is None:
            return
        elif tag == "status":
            host["status"] = clip(attrs.get("state"))
        elif tag == "address" and attrs.get("addrtype") in ("ipv4", "ipv6"):
            try:
                host["addresses"].append(str(ipaddress.ip_address(clip(attrs.get("addr")))))
            except ValueError:
                pass
        elif tag == "hostname" and len(host["hostnames"]) < 50:
            name = clip(attrs.get("name")).lower().rstrip(".")
            if name:
                host["hostnames"].append(name)
        elif tag == "port":
            if len(host["ports"]) >= MAX_PORTS_PER_HOST:
                return
            try:
                num = int(attrs.get("portid", ""))
            except ValueError:
                return
            if not 0 < num <= 65535:
                return
            state["port"] = {"port": num, "protocol": clip(attrs.get("protocol")) or "tcp", "state": "",
                             "reason": "", "service": "", "product": "", "version": "", "extrainfo": "",
                             "tunnel": "", "cpe": []}
        elif port is not None and tag == "state":
            port["state"] = clip(attrs.get("state"))
            port["reason"] = clip(attrs.get("reason"))
        elif port is not None and tag == "service":
            port.update(service=clip(attrs.get("name")), product=clip(attrs.get("product")),
                        version=clip(attrs.get("version")), extrainfo=clip(attrs.get("extrainfo")),
                        tunnel=clip(attrs.get("tunnel")))
        elif port is not None and tag == "cpe":
            state["in_cpe"], state["cpe"] = True, ""

    def end(tag):
        if tag == "cpe" and state["in_cpe"]:
            state["in_cpe"] = False
            if state["port"] is not None and len(state["port"]["cpe"]) < 10 and state["cpe"].strip():
                state["port"]["cpe"].append(state["cpe"].strip()[:MAX_ATTR])
        elif tag == "port" and state["port"] is not None:
            if state["host"] is not None:
                state["host"]["ports"].append(state["port"])
            state["port"] = None
        elif tag == "host" and state["host"] is not None:
            out["hosts"].append(state["host"])
            state["host"] = None

    def chars(text):
        if state["in_cpe"] and len(state["cpe"]) < MAX_ATTR:
            state["cpe"] += text

    p.StartElementHandler = start
    p.EndElementHandler = end
    p.CharacterDataHandler = chars
    try:
        p.Parse(data, True)
    except expat.ExpatError as e:
        raise NmapXmlError(f"malformed nmap XML: {e}") from None
    if not state["root"]:
        raise NmapXmlError("not an nmap XML report (no <nmaprun> element)")
    return out


def load_nmap_xml(path: str | Path, *, max_bytes: int = MAX_BYTES) -> dict[str, Any]:
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise NmapXmlError(f"nmap XML larger than {max_bytes} bytes")
    with p.open("rb") as fh:
        return parse_nmap_xml(fh.read(max_bytes + 1), max_bytes=max_bytes)


def in_scope_ports(report: dict[str, Any], addresses: set[str]) -> tuple[list[dict], int]:
    """Open TCP ports of the hosts in ``report`` whose address is one of ``addresses`` (the scan target's
    resolved, scope-checked addresses). Hosts are matched by address only, never by the hostname recorded in the
    file, so an imported report cannot pull other machines into scope. Returns ``(ports, out_of_scope_hosts)``;
    each port dict also carries ``ip``."""
    norm = set()
    for a in addresses:
        try:
            norm.add(str(ipaddress.ip_address(a)))
        except ValueError:
            continue
    ports: list[dict] = []
    skipped = 0
    for h in report.get("hosts", []):
        match = [a for a in h["addresses"] if a in norm]
        if not match:
            skipped += 1
            continue
        for pt in h["ports"]:
            if pt["protocol"] == "tcp" and pt["state"] == "open":
                ports.append({**pt, "ip": match[0]})
    return ports, skipped

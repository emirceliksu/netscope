from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from .model import Host, Port, Scan


def parse_file(path: str) -> Scan:
    return parse_xml(ET.parse(path).getroot())


def parse_string(text: str) -> Scan:
    return parse_xml(ET.fromstring(text))


def parse_xml(root: ET.Element) -> Scan:
    start = root.get("start")
    started, when = "", None
    if start and start.isdigit():
        when = datetime.fromtimestamp(int(start), timezone.utc).replace(tzinfo=None)
        started = when.strftime("%Y-%m-%d %H:%M UTC")
    scan = Scan(started=started, when=when, command=root.get("args", ""))

    for node in root.findall("host"):
        status = node.find("status")
        if status is not None and status.get("state") != "up":
            continue
        scan.hosts.append(_parse_host(node))

    scan.hosts.sort(key=lambda h: tuple(int(x) for x in h.ip.split(".")))
    return scan


def _parse_host(node: ET.Element) -> Host:
    host = Host(ip="")
    for addr in node.findall("address"):
        kind = addr.get("addrtype")
        if kind == "ipv4":
            host.ip = addr.get("addr", "")
        elif kind == "mac":
            host.mac = addr.get("addr", "")
            host.vendor = addr.get("vendor", "")

    name = node.find("hostnames/hostname")
    if name is not None:
        host.hostname = name.get("name", "")

    match = node.find("os/osmatch")
    if match is not None:
        host.os = match.get("name", "")

    for p in node.findall("ports/port"):
        state = p.find("state")
        svc = p.find("service")
        host.ports.append(
            Port(
                number=int(p.get("portid", "0")),
                proto=p.get("protocol", "tcp"),
                state=state.get("state", "") if state is not None else "",
                service=svc.get("name", "") if svc is not None else "",
                product=svc.get("product", "") if svc is not None else "",
                version=svc.get("version", "") if svc is not None else "",
                scripts={s.get("id", ""): s.get("output", "") for s in p.findall("script")},
            )
        )
    host.host_scripts = {s.get("id", ""): s.get("output", "") for s in node.findall("hostscript/script")}
    return host

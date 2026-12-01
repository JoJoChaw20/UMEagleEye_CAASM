"""What a scan asks the devices on a network this computer is attached to, besides their
ports (scan.py). Read-only, and nothing that logs in:

SSDP search (UDP 1900, multicast): UPnP devices (TVs, media boxes, printers, routers, NAS)
answer with their SERVER header and a LOCATION link to their description; one GET of that
file, on the device's own address only, names its maker and model.

WS-Discovery probe (UDP 3702, multicast): Windows computers, printers, scanners and ONVIF
cameras answer with their types (pub:Computer, print:PrintDeviceType,
dn:NetworkVideoTransmitter) and scopes (a camera's hardware and name).

SNMP v2c (UDP 161): only with a community the administrator set on the dashboard (it comes
with the scan job and is never saved here): sysDescr, sysObjectID and sysName, nothing else.

IPv6 neighbours: this computer's neighbour table (MAC -> IPv6 addresses); on Linux an
all-nodes ping fills it first.
"""

from __future__ import annotations

import html
import http.client
import ipaddress
import logging
import re
import socket
import subprocess
import sys
import time
import uuid
from typing import Any, Callable, Iterable, Iterator, Optional
from urllib.parse import unquote, urlsplit

from ..passive.sniffers import _ssdp_type, parse_ssdp
from .udp import ENTERPRISES

log = logging.getLogger("eagleeye.engine")

MULTICAST = "239.255.255.250"
SSDP_PORT, WSD_PORT = 1900, 3702
LISTEN_SECONDS = 3.0
DESCRIPTION_LIMIT = 65536
TEXT_MAX = 120
MAX_TYPES = 16
MAX_SCOPES = 12
MAX_IPV6 = 8


def _multicast_socket(src: str, timeout: float = 0.5) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(src))
    s.bind((src, 0))
    s.settimeout(timeout)
    return s


def _answers(s: socket.socket, seconds: float) -> Iterator[tuple[bytes, str]]:
    """(datagram, sender) until `seconds` have passed."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        try:
            data, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            return
        yield data, addr[0]


def _clip(value: str) -> str:
    return " ".join(html.unescape(value).split())[:TEXT_MAX]


# ── SSDP search and the UPnP description ──
def ssdp_search_request(mx: int = 2) -> bytes:
    return (f"M-SEARCH * HTTP/1.1\r\nHOST: {MULTICAST}:{SSDP_PORT}\r\nMAN: \"ssdp:discover\"\r\n"
            f"MX: {mx}\r\nST: ssdp:all\r\n\r\n").encode("ascii")


def add_ssdp_answer(found: dict[str, dict[str, Any]], ip: str, data: bytes) -> None:
    """One answer to the search into found[ip]: {ssdp_server, ssdp_types, location}."""
    parsed = parse_ssdp(data)
    if not parsed or parsed[0] != "response":
        return
    headers = parsed[1]
    entry = found.setdefault(ip, {"ssdp_types": set()})
    if headers.get("server") and "ssdp_server" not in entry:
        entry["ssdp_server"] = headers["server"][:200]
    stype = _ssdp_type(headers.get("st", ""))
    if stype and len(entry["ssdp_types"]) < MAX_TYPES:
        entry["ssdp_types"].add(stype)
    location = headers.get("location", "")
    if location and "location" not in entry and urlsplit(location).hostname == ip:
        entry["location"] = location[:300]


def ssdp_search(src: str, seconds: float = LISTEN_SECONDS) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    with _multicast_socket(src) as s:
        for _ in range(2):                                   # UDP: a second try for a lost one
            s.sendto(ssdp_search_request(), (MULTICAST, SSDP_PORT))
        for data, ip in _answers(s, seconds):
            add_ssdp_answer(found, ip, data)
    for entry in found.values():
        entry["ssdp_types"] = sorted(entry["ssdp_types"])
        if not entry["ssdp_types"]:
            del entry["ssdp_types"]
    return found


UPNP_FIELDS = (("deviceType", "device_type"), ("friendlyName", "friendly_name"), ("manufacturer", "manufacturer"),
               ("modelName", "model_name"), ("modelNumber", "model_number"), ("modelDescription", "model_description"))


def parse_upnp_description(data: bytes) -> Optional[dict[str, str]]:
    """The root device's maker and model from a UPnP description. Read with patterns, not an
    XML parser: what a device sends is not trusted."""
    text = data.decode("utf-8", "replace")
    start = re.search(r"<(?:\w+:)?device\b", text)
    if not start:
        return None
    text = text[start.start():]
    out = {}
    for tag, key in UPNP_FIELDS:
        m = re.search(rf"<(?:\w+:)?{tag}\s*>(.*?)</(?:\w+:)?{tag}\s*>", text, re.S)
        value = _clip(m.group(1)) if m else ""
        if value:
            out[key] = value
    return out or None


def upnp_description(ip: str, location: str, timeout: float = 2.0) -> Optional[dict[str, str]]:
    """GET the description the device named, only on its own address and only over plain HTTP."""
    u = urlsplit(location)
    if u.scheme != "http" or u.hostname != ip:
        return None
    conn = http.client.HTTPConnection(ip, u.port or 80, timeout=timeout)
    try:
        conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""),
                     headers={"User-Agent": "UMEagleEye", "Connection": "close"})
        resp = conn.getresponse()
        if resp.status != 200:
            return None
        return parse_upnp_description(resp.read(DESCRIPTION_LIMIT))
    finally:
        conn.close()


# ── WS-Discovery ──
def wsd_probe_request(message_id: Optional[str] = None) -> bytes:
    """A Probe with no types: every target service answers (WS-Discovery 2005/04, which Windows,
    printers and ONVIF cameras speak)."""
    mid = message_id or str(uuid.uuid4())
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        '<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>'
        '<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>'
        f'<wsa:MessageID>urn:uuid:{mid}</wsa:MessageID></soap:Header>'
        '<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>'
    ).encode("utf-8")


def _element(text: str, tag: str) -> str:
    m = re.search(rf"<(?:\w+:)?{tag}\b[^>]*>(.*?)</(?:\w+:)?{tag}\s*>", text, re.S)
    return m.group(1) if m else ""


def parse_wsd_match(data: bytes) -> Optional[dict[str, Any]]:
    """{wsd_types, wsd_scopes, and from an ONVIF camera's scopes onvif_name / onvif_hardware}."""
    text = data.decode("utf-8", "replace")
    if not re.search(r"ProbeMatch\b", text):
        return None
    types = sorted({t.rsplit(":", 1)[-1] for t in _element(text, "Types").split() if t})[:MAX_TYPES]
    scopes = [s[:TEXT_MAX] for s in _element(text, "Scopes").split()][:MAX_SCOPES]
    out: dict[str, Any] = {}
    if types:
        out["wsd_types"] = types
    if scopes:
        out["wsd_scopes"] = scopes
    for scope in scopes:
        m = re.match(r"onvif://www\.onvif\.org/(name|hardware)/(.+)$", scope, re.I)
        if m:
            out.setdefault(f"onvif_{m.group(1).lower()}", _clip(unquote(m.group(2))))
    return out or None


def wsd_probe(src: str, seconds: float = LISTEN_SECONDS) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    with _multicast_socket(src) as s:
        request = wsd_probe_request()
        for _ in range(2):
            s.sendto(request, (MULTICAST, WSD_PORT))
        for data, ip in _answers(s, seconds):
            match = parse_wsd_match(data)
            if match and ip not in found:
                found[ip] = match
    return found


# ── SNMP v2c, with the administrator's community ──
SYS_DESCR, SYS_OBJECT_ID, SYS_NAME = (1, 3, 6, 1, 2, 1, 1, 1, 0), (1, 3, 6, 1, 2, 1, 1, 2, 0), (1, 3, 6, 1, 2, 1, 1, 5, 0)


def _snmp_text(value: Any) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return " ".join(str(value or "").replace("\x00", "").split())


def snmp_system(ip: str, communities: Iterable[str], timeout: float = 1.5) -> Optional[dict[str, Any]]:
    """{snmp_sysdescr, snmp_sysobjectid, snmp_sysname, snmp_vendor} from the first community it
    answers. The community is never logged."""
    from ..netagent.snmp import Credentials, Session, SnmpError

    for community in communities:
        try:
            with Session(ip, Credentials(version="2c", community=community), timeout=timeout, retries=0) as s:
                got = s.get([SYS_DESCR, SYS_OBJECT_ID, SYS_NAME])
        except (SnmpError, OSError, ValueError):
            continue
        out: dict[str, Any] = {}
        descr, name, oid = _snmp_text(got.get(SYS_DESCR)), _snmp_text(got.get(SYS_NAME)), got.get(SYS_OBJECT_ID)
        if descr:
            out["snmp_sysdescr"] = descr[:2000]
        if name:
            out["snmp_sysname"] = name[:TEXT_MAX]
        if isinstance(oid, tuple):
            out["snmp_sysobjectid"] = ".".join(map(str, oid))
            if oid[:6] == (1, 3, 6, 1, 4, 1) and len(oid) > 6 and oid[6] in ENTERPRISES:
                out["snmp_vendor"] = ENTERPRISES[oid[6]]
        if out:
            return out
    return None


# ── IPv6 neighbours ──
_MAC_RE = re.compile(r"[0-9a-fA-F]{1,2}([:-])[0-9a-fA-F]{1,2}(?:\1[0-9a-fA-F]{1,2}){4}")


def _mac(word: str) -> Optional[str]:
    """A whole word that is a MAC ("00-11-..", "0:11:.." as macOS prints it), as AA:BB:..."""
    if not _MAC_RE.fullmatch(word):
        return None
    return ":".join(part.zfill(2) for part in re.split(r"[:-]", word)).upper()


def _ipv6(word: str) -> Optional[str]:
    try:
        addr = ipaddress.IPv6Address(word.split("%")[0])
    except ValueError:
        return None
    return None if addr.is_multicast or addr.is_unspecified or addr.is_loopback else str(addr)


def parse_neighbours(text: str) -> dict[str, list[str]]:
    """MAC (AA:BB:...) -> IPv6 addresses, from `ip -6 neigh`, `netsh interface ipv6 show
    neighbors` or `ndp -an`: each line with an IPv6 address and a unicast MAC."""
    out: dict[str, set[str]] = {}
    for line in text.splitlines():
        if re.search(r"\b(FAILED|INCOMPLETE|Unreachable)\b", line, re.I):
            continue
        words = line.split()
        mac = next((m for m in map(_mac, words) if m), None)
        addr = next((a for a in map(_ipv6, words) if a), None)
        if not mac or not addr or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            continue
        out.setdefault(mac, set()).add(addr)
    return {mac: sorted(addrs)[:MAX_IPV6] for mac, addrs in out.items()}


def linux_adapter(src: str, run: Callable[[list[str]], str]) -> Optional[str]:
    """The adapter that has `src`, from `ip -o -4 addr show` ("2: eth0    inet 10.0.0.5/24 ...")."""
    for line in run(["ip", "-o", "-4", "addr", "show"]).splitlines():
        words = line.split()
        if len(words) > 3 and words[2] == "inet" and words[3].split("/")[0] == src:
            return words[1]
    return None


def _run(cmd: list[str], timeout: float = 8.0) -> str:
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = 0x08000000        # CREATE_NO_WINDOW
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kwargs).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def ipv6_neighbours(sources: Iterable[str] = (), run: Callable[[list[str]], str] = _run,
                    platform: str = sys.platform) -> dict[str, list[str]]:
    """`sources`: this computer's addresses on the scanned networks (Linux pings all nodes there)."""
    if platform == "win32":
        return parse_neighbours(run(["netsh", "interface", "ipv6", "show", "neighbors"]))
    if platform == "darwin":
        return parse_neighbours(run(["ndp", "-an"]))
    for src in sources:
        adapter = linux_adapter(src, run)
        if adapter:                                          # every IPv6 host on the link answers
            run(["ping", "-6", "-c", "2", "-w", "3", "-I", adapter, "ff02::1"])
    return parse_neighbours(run(["ip", "-6", "neigh", "show"]))

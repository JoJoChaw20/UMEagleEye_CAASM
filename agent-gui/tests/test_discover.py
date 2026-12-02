"""The probes that identify devices with no agent (step 8b): LLDP/CDP heard on the cable, the
SSDP search and UPnP description, WS-Discovery, SNMP v2c with the dashboard's community, IPv6
neighbours, and how the engine puts them on its hosts. No network: everything is fed bytes or
fakes."""

from __future__ import annotations

import struct

from eagleeye.engine import discover
from eagleeye.engine.scan import run_own_scan
from eagleeye.passive import decode, frames
from eagleeye.passive.sniffers import LinkNeighbourSniffer
from eagleeye.pipeline.record import HostRecord
from eagleeye.stages.passive import enrich_passive_hosts

from test_engine import lab_probes

SWITCH_MAC = bytes.fromhex("0011223344aa")
PHONE_MAC = bytes.fromhex("00049f112233")
ME = bytes.fromhex("001a2b3c4d5e")


# ── LLDP / CDP ──
def tlv(kind: int, value: bytes) -> bytes:
    return struct.pack(">H", (kind << 9) | len(value)) + value


def lldp_frame(src: bytes = PHONE_MAC) -> bytes:
    tlvs = (tlv(1, b"\x04" + src) + tlv(2, b"\x05Gi1/0/7") + tlv(3, b"\x00\x78")
            + tlv(5, b"SEP00049F112233") + tlv(6, b"Cisco IP Phone 8841, V1, sip88xx.14-1-1")
            + tlv(7, struct.pack(">HH", 0x24, 0x24))                         # bridge + telephone enabled
            + tlv(8, b"\x05\x01" + bytes([192, 168, 36, 77]) + b"\x02\x00\x00\x00\x01\x00")
            + tlv(127, b"\x00\x12\xbb\x0a" + b"CP-8841") + tlv(127, b"\x00\x12\xbb\x09" + b"Cisco Systems, Inc.")
            + tlv(0, b""))
    return b"\x01\x80\xc2\x00\x00\x0e" + src + struct.pack(">H", frames.ETH_LLDP) + tlvs


def cdp_frame(src: bytes = SWITCH_MAC) -> bytes:
    def ctlv(kind: int, value: bytes) -> bytes:
        return struct.pack(">HH", kind, len(value) + 4) + value
    addresses = struct.pack(">I", 1) + b"\x01\x01\xcc" + struct.pack(">H", 4) + bytes([192, 168, 36, 2])
    body = (b"\x02\xb4\x00\x00" + ctlv(1, b"LAB-SW1.lab.local") + ctlv(2, addresses) + ctlv(3, b"GigabitEthernet0/1")
            + ctlv(4, struct.pack(">I", 0x28)) + ctlv(5, b"Cisco IOS Software, C2960 Software, Version 15.2(7)E2")
            + ctlv(6, b"cisco WS-C2960-24TT-L"))
    llc = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + body
    return frames.CDP_MAC + src + struct.pack(">H", len(llc)) + llc


def test_lldp_frame_gives_the_phone_its_name_model_and_management_address():
    f = decode.frame(lldp_frame())
    assert f is not None and f.link is not None and f.link[0] == "lldp"
    facts = decode.lldp(f.link[1])
    assert facts == {
        "protocol": "lldp", "chassis_id": "00:04:9f:11:22:33", "port": "Gi1/0/7", "system_name": "SEP00049F112233",
        "description": "Cisco IP Phone 8841, V1, sip88xx.14-1-1", "capabilities": ["bridge", "telephone"],
        "mgmt_ip": "192.168.36.77", "model": "CP-8841", "manufacturer": "Cisco Systems, Inc.",
    }


def test_cdp_frame_gives_the_switch_its_platform_and_address():
    f = decode.frame(cdp_frame())
    assert f is not None and f.link is not None and f.link[0] == "cdp"
    assert decode.cdp(f.link[1]) == {
        "protocol": "cdp", "system_name": "LAB-SW1.lab.local", "mgmt_ip": "192.168.36.2", "port": "GigabitEthernet0/1",
        "capabilities": ["bridge"], "description": "Cisco IOS Software, C2960 Software, Version 15.2(7)E2",
        "model": "cisco WS-C2960-24TT-L", "manufacturer": "Cisco",
    }


def test_link_parsers_never_raise_on_cut_off_frames():
    for whole in (lldp_frame(), cdp_frame()):
        for n in range(len(whole)):
            f = decode.frame(whole[:n])
            if f is not None and f.link is not None:
                (decode.lldp if f.link[0] == "lldp" else decode.cdp)(f.link[1])


def test_filters_take_lldp_and_cdp_and_still_drop_other_frames():
    program = frames.kernel_filter()
    other = b"\x01\x80\xc2\x00\x00\x00" + SWITCH_MAC + b"\x00\x26" + b"\x42\x42\x03" + b"\x00" * 40   # STP
    for frame, want in ((lldp_frame(), True), (cdp_frame(), True), (other, False)):
        assert frames.lldp_or_cdp(frame) is want and frames.wanted(frame) is want
        assert bool(frames.run_filter(program, frame)) is want


def test_the_listener_keeps_what_it_heard_by_mac_and_by_management_address():
    sniffer = LinkNeighbourSniffer()
    handle = sniffer._make_frame_handler()
    handle(decode.frame(cdp_frame()))
    handle(decode.frame(lldp_frame()))
    assert sniffer.get_mac_info("00:11:22:33:44:AA")["lldp"]["system_name"] == "LAB-SW1.lab.local"
    assert sniffer.get_info("192.168.36.77")["lldp"]["model"] == "CP-8841"
    assert sniffer.get_info("192.168.36.99") == {}

    class Suite:
        mdns = dhcp = ssdp = rdns = None
    suite = Suite()
    suite.neighbours = sniffer
    # the switch's frames come from a port MAC: it is found by the address it announced
    host = enrich_passive_hosts([HostRecord(ip="192.168.36.2", mac="00:11:22:33:44:01")], suite)[0]
    assert host.os["lldp"]["model"] == "cisco WS-C2960-24TT-L"


# ── SSDP search and UPnP description ──
def test_ssdp_answers_are_kept_per_device_with_a_location_on_its_own_address():
    found: dict = {}
    answer = (b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
              b"SERVER: Linux/4.4 UPnP/1.0 Samsung TV\r\nLOCATION: http://192.168.36.40:9197/dmr\r\n"
              b"USN: uuid:abc::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n")
    discover.add_ssdp_answer(found, "192.168.36.40", answer)
    discover.add_ssdp_answer(found, "192.168.36.41", answer)              # names another device's address
    assert found["192.168.36.40"]["location"] == "http://192.168.36.40:9197/dmr"
    assert found["192.168.36.40"]["ssdp_server"] == "Linux/4.4 UPnP/1.0 Samsung TV"
    assert "location" not in found["192.168.36.41"]
    discover.add_ssdp_answer(found, "192.168.36.42", b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n")
    assert "192.168.36.42" not in found                                    # a search is not an answer
    assert b"ST: ssdp:all" in discover.ssdp_search_request()


def test_upnp_description_names_the_root_device_maker_and_model():
    xml = (b'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major></specVersion>'
           b"<device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
           b"<friendlyName>[TV] Samsung 7 Series (55)</friendlyName><manufacturer>Samsung Electronics</manufacturer>"
           b"<modelName>UA55NU7400</modelName><modelNumber>AllShare1.0</modelNumber>"
           b"<deviceList><device><friendlyName>inner</friendlyName></device></deviceList></device></root>")
    assert discover.parse_upnp_description(xml) == {
        "device_type": "urn:schemas-upnp-org:device:MediaRenderer:1", "friendly_name": "[TV] Samsung 7 Series (55)",
        "manufacturer": "Samsung Electronics", "model_name": "UA55NU7400", "model_number": "AllShare1.0",
    }
    assert discover.parse_upnp_description(b"<html>not upnp</html>") is None


def test_upnp_description_is_only_fetched_from_the_device_itself_over_http():
    assert discover.upnp_description("192.168.36.40", "http://10.0.0.1/desc.xml") is None
    assert discover.upnp_description("192.168.36.40", "https://192.168.36.40/desc.xml") is None


# ── WS-Discovery ──
def test_wsd_probe_match_gives_types_and_an_onvif_cameras_name():
    match = (b'<?xml version="1.0"?><SOAP-ENV:Envelope><SOAP-ENV:Body><d:ProbeMatches><d:ProbeMatch>'
             b"<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>"
             b"<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/HIKVISION%20DS-2CD2143 "
             b"onvif://www.onvif.org/hardware/DS-2CD2143G0-I</d:Scopes>"
             b"<d:XAddrs>http://192.168.36.30/onvif/device_service</d:XAddrs></d:ProbeMatch></d:ProbeMatches>"
             b"</SOAP-ENV:Body></SOAP-ENV:Envelope>")
    out = discover.parse_wsd_match(match)
    assert out["wsd_types"] == ["Device", "NetworkVideoTransmitter"]
    assert out["onvif_name"] == "HIKVISION DS-2CD2143" and out["onvif_hardware"] == "DS-2CD2143G0-I"
    assert discover.parse_wsd_match(b"<Probe/>") is None
    assert b"<wsd:Probe/>" in discover.wsd_probe_request("1234")


# ── IPv6 neighbours ──
def test_neighbour_tables_of_every_system_give_ipv6_addresses_by_mac():
    linux = ("fe80::1 dev ens33 lladdr 00:50:56:c0:00:08 router REACHABLE\n"
             "2001:db8::25 dev ens33 lladdr 00:0c:29:04:6c:77 STALE\n"
             "fe80::99 dev ens33 FAILED\n"
             "ff02::1 dev ens33 lladdr 33:33:00:00:00:01 NOARP\n")
    windows = ("Interface 12: Ethernet0\n\nInternet Address                              Physical Address   Type\n"
               "--------------------------------------------  -----------------  -----------\n"
               "fe80::20c:29ff:fe04:6c77                      00-0c-29-04-6c-77  Stale\n"
               "fe80::abcd                                    00-0c-29-aa-aa-aa  Unreachable\n"
               "ff02::16                                      33-33-00-00-00-16  Permanent\n")
    macos = "fe80::1%en0                             0:50:56:c0:0:8   en0 23h59m58s S R\n"
    assert discover.parse_neighbours(linux) == {"00:50:56:C0:00:08": ["fe80::1"], "00:0C:29:04:6C:77": ["2001:db8::25"]}
    assert discover.parse_neighbours(windows) == {"00:0C:29:04:6C:77": ["fe80::20c:29ff:fe04:6c77"]}
    assert discover.parse_neighbours(macos) == {"00:50:56:C0:00:08": ["fe80::1"]}


def test_linux_pings_all_nodes_on_the_scanned_adapter_first():
    calls = []

    def run(cmd):
        calls.append(cmd)
        if cmd[:2] == ["ip", "-o"]:
            return "2: ens33    inet 192.168.36.10/24 brd 192.168.36.255 scope global ens33\n"
        if cmd[:3] == ["ip", "-6", "neigh"]:
            return "fe80::1 dev ens33 lladdr 00:50:56:c0:00:08 REACHABLE\n"
        return ""
    assert discover.ipv6_neighbours(["192.168.36.10"], run=run, platform="linux") == {"00:50:56:C0:00:08": ["fe80::1"]}
    assert ["ping", "-6", "-c", "2", "-w", "3", "-I", "ens33", "ff02::1"] in calls


# ── SNMP v2c ──
def test_snmp_v2c_tries_each_community_and_reads_only_the_system_values(monkeypatch):
    from eagleeye.netagent import snmp as snmp_mod
    tried = []

    class FakeSession:
        def __init__(self, host, creds, timeout, retries):
            tried.append((host, creds.version, creds.community, retries))
            self.creds = creds

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return None

        def get(self, oids):
            if self.creds.community != "lab-ro":
                raise snmp_mod.SnmpTimeout("no answer")
            assert set(oids) == {discover.SYS_DESCR, discover.SYS_OBJECT_ID, discover.SYS_NAME}
            return {discover.SYS_DESCR: b"HP ETHERNET MULTI-ENVIRONMENT", discover.SYS_NAME: b"NPI3B2C5D",
                    discover.SYS_OBJECT_ID: (1, 3, 6, 1, 4, 1, 11, 2, 3, 9, 1)}
    monkeypatch.setattr(snmp_mod, "Session", FakeSession)
    out = discover.snmp_system("192.168.36.20", ["public-wrong", "lab-ro"])
    assert out == {"snmp_sysdescr": "HP ETHERNET MULTI-ENVIRONMENT", "snmp_sysname": "NPI3B2C5D",
                   "snmp_sysobjectid": "1.3.6.1.4.1.11.2.3.9.1", "snmp_vendor": "HP"}
    assert [t[2] for t in tried] == ["public-wrong", "lab-ro"] and {t[1] for t in tried} == {"2c"}
    assert "lab-ro" not in repr(snmp_mod.Credentials(version="2c", community="lab-ro"))     # never printed


# ── in the engine ──
def test_engine_adds_what_the_devices_said_and_counts_a_multicast_only_answer_as_up():
    asked: list = []
    probes = lab_probes(
        ssdp={"192.168.36.40": {"ssdp_server": "Linux UPnP/1.0 Samsung TV", "ssdp_types": ["device:MediaRenderer:1"],
                                "location": "http://192.168.36.40:9197/dmr"},
              "10.9.9.9": {"ssdp_server": "elsewhere"}},                        # outside the target: ignored
        wsd={"192.168.36.50": {"wsd_types": ["Computer", "Device"]}},
        upnp={"192.168.36.40": {"manufacturer": "Samsung Electronics", "model_name": "UA55NU7400"}},
        snmp_v2c={"192.168.36.50": {"snmp_sysdescr": "Linux lab 6.8", "snmp_sysobjectid": "1.3.6.1.4.1.8072.3.2.10",
                                    "snmp_sysname": "lab-ubuntu"}},
        ipv6={"00:0C:29:04:6C:77": ["fe80::20c:29ff:fe04:6c77"]},
        v2c_asked=asked)
    hosts, stats = run_own_scan("192.168.36.0/24", "base", probes=probes, communities=["lab-ro"])
    by_ip = {h.ip: h for h in hosts}
    assert "192.168.36.40" in by_ip and stats.by_multicast == 1 and "10.9.9.9" not in by_ip
    tv = by_ip["192.168.36.40"]
    assert tv.os["upnp"]["model_name"] == "UA55NU7400" and tv.os["ssdp_server"] == "Linux UPnP/1.0 Samsung TV"
    pc = by_ip["192.168.36.50"]
    assert pc.os["wsd_types"] == ["Computer", "Device"] and pc.os["ipv6_addresses"] == ["fe80::20c:29ff:fe04:6c77"]
    assert pc.hostname == "lab-ubuntu" and pc.os["snmp_sysname"] == "lab-ubuntu"
    assert pc.snmp == {"snmp_sysdescr": "Linux lab 6.8", "snmp_sysobjectid": "1.3.6.1.4.1.8072.3.2.10"}
    assert pc.to_payload()["snmp_sysdescr"] == "Linux lab 6.8"
    assert {ip for ip, _ in asked} == set(by_ip) and {c for _, c in asked} == {("lab-ro",)}


def test_engine_takes_ipv6_from_the_mdns_answer_and_the_neighbour_table():
    probes = lab_probes(mdns={"192.168.36.50": {"name": "umeagleeye", "ipv6": ["fe80::20c:29ff:fe04:6c77"]}},
                        ipv6={"00:0C:29:04:6C:77": ["fe80::20c:29ff:fe04:6c77", "2001:db8::50"]})
    hosts, _ = run_own_scan("192.168.36.0/24", "base", probes=probes)
    ubuntu = {h.ip: h for h in hosts}["192.168.36.50"]
    assert ubuntu.os["ipv6_addresses"] == ["fe80::20c:29ff:fe04:6c77", "2001:db8::50"]


def test_engine_sends_no_snmp_v2c_without_a_community():
    asked: list = []
    run_own_scan("192.168.36.0/24", "base", probes=lab_probes(v2c_asked=asked))
    assert asked == []

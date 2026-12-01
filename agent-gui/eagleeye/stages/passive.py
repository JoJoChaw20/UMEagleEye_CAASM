"""Passive pipeline stages: collect what the sniffers heard, then enrich it."""

from __future__ import annotations

from collections import Counter
from typing import Any, Optional

from ..hostnames import is_generic_hostname
from ..passive import PassiveSuite
from ..pipeline.record import HostRecord
from ..pipeline.runner import PipelineContext, Stage, StageError

# How name sources are shown in the log, in the order they are tried.
NAME_SOURCES = (("mdns", "mDNS"), ("netbios", "NetBIOS"), ("dhcp", "DHCP"),
                ("rdns", "reverse DNS"), ("none", "none"))


def enrich_passive_hosts(hosts: list[HostRecord], suite: PassiveSuite,
                         sources: Optional[Counter[str]] = None, prefer_existing: bool = False) -> list[HostRecord]:
    """Enrich ARP-discovered hosts with mDNS/NetBIOS names and services, DHCP
    fingerprints and SSDP/UPnP details, matched by MAC first (what a device said about
    itself stays true when DHCP gives its address to another device) and then by IP
    (phones announce over IPv6, so only their MAC links them to the IPv4 ARP saw).

    Can only add or improve, never downgrade:
      hostname: mDNS/NetBIOS (by MAC, then by IP) > DHCP option 12 > reverse DNS, but a
                platform default ("Android", "android-<hex>", "iPhone") ranks below any
                specific name, so an Oppo phone that says "Android" over mDNS and
                "OPPO-A31" to DHCP is named OPPO-A31. Reverse DNS is asked only for the
                hosts still without a name, or with only a default one
      os:       DHCP fingerprint fields, mdns_services, mdns_offered, mdns_name,
                netbios_name, ipv6_addresses, ssdp_server, ssdp_types and lldp (LLDP/CDP,
                by MAC or management address) merged additively; existing keys win
    `sources` counts where each host's name came from (mdns, netbios, dhcp, rdns, none).
    `prefer_existing`: an active scan's hosts, whose own name (SMB, RDP, NetBIOS, mDNS: the
    device's answer to a question) ranks first; what listening heard fills the rest.
    """
    unnamed: list[HostRecord] = []                      # no name, or only a platform default
    fallback_source: dict[int, Optional[str]] = {}       # where an unnamed host's default came from
    for host in hosts:
        mac = (host.mac or "").lower() or None
        mdns = suite.mdns
        mac_info_of = getattr(mdns, "get_mac_info", None) if mdns else None
        mac_info = mac_info_of(mac) if mac_info_of and mac else {}
        dhcp_info: dict[str, Any] = {}
        if suite.dhcp:
            if mac and hasattr(suite.dhcp, "get_info_by_mac"):
                dhcp_info = suite.dhcp.get_info_by_mac(mac)
            dhcp_info = dhcp_info or suite.dhcp.get_info(host.ip)

        candidates: list[tuple[str, str]] = []                 # (name, source), best source first
        if prefer_existing and host.hostname:
            candidates.append((host.hostname, "existing"))
        if mac_info.get("hostname"):
            candidates.append((mac_info["hostname"], "mdns" if mac_info.get("mdns_name") else "netbios"))
        ip_name = mdns.get_hostname(host.ip) if mdns else None
        if ip_name:
            candidates.append((ip_name, mdns.name_source(host.ip) if hasattr(mdns, "name_source") else "mdns"))
        if dhcp_info.get("dhcp_hostname"):
            candidates.append((dhcp_info["dhcp_hostname"], "dhcp"))
        if host.hostname and not prefer_existing:
            candidates.append((host.hostname, "existing"))
        specific = next((c for c in candidates if not is_generic_hostname(c[0])), None)
        if specific is not None:
            host.hostname = specific[0]
            if sources is not None and specific[1] != "existing":
                sources[specific[1]] += 1
        else:
            # Nothing, or only a default: keep the default for now and ask reverse DNS.
            host.hostname = candidates[0][0] if candidates else None
            fallback_source[id(host)] = candidates[0][1] if candidates else "none"
            unnamed.append(host)

        ssdp = getattr(suite, "ssdp", None)
        ssdp_info: dict = {}
        if ssdp:
            ssdp_info = (ssdp.get_mac_info(mac) if mac else {}) or ssdp.get_info(host.ip)

        neighbours = getattr(suite, "neighbours", None)
        link_info: dict = {}
        if neighbours:
            link_info = (neighbours.get_mac_info(mac) if mac else {}) or neighbours.get_info(host.ip)

        extra = {k: v for k, v in dhcp_info.items() if k != "dhcp_hostname"}
        for key in ("mdns_services", "mdns_offered", "mdns_name", "netbios_name", "ipv6_addresses"):
            if mac_info.get(key):
                extra[key] = mac_info[key]
        for key in ("ssdp_server", "ssdp_types"):
            if ssdp_info.get(key):
                extra[key] = ssdp_info[key]
        if link_info.get("lldp"):
            extra["lldp"] = link_info["lldp"]
        if extra:
            merged = dict(host.os) if isinstance(host.os, dict) else {}
            for key, value in extra.items():
                if key not in merged:
                    merged[key] = value
            host.os = merged or None

    rdns = getattr(suite, "rdns", None)
    names = rdns.resolve([h.ip for h in unnamed]) if rdns is not None and unnamed else {}
    for host in unnamed:
        found = names.get(host.ip)
        source = fallback_source[id(host)]
        if found and (not host.hostname or not is_generic_hostname(found)):
            host.hostname, source = found, "rdns"
        if sources is not None and source != "existing":
            sources[source] += 1
    return hosts


def describe_sources(sources: Counter[str]) -> str:
    """'names: mDNS 12, NetBIOS 3, DHCP 4, reverse DNS 9, none 17' (empty sources left out)."""
    parts = [f"{label} {sources[key]}" for key, label in NAME_SOURCES if sources.get(key)]
    return "names: " + (", ".join(parts) if parts else "none")


class PassiveCollectStage(Stage):
    """Takes what the ARP sniffer heard. The service hands over one batch (the hosts
    heard on one network); without one, everything heard is drained."""

    name = "collect"
    label = "Collect passive observations"

    def __init__(self, suite: PassiveSuite, batch: Optional[tuple[Optional[dict[str, Any]], list[HostRecord]]] = None) -> None:
        self.suite = suite
        self.batch = batch

    def run(self, ctx: PipelineContext) -> None:
        if self.suite.arp is None:
            raise StageError(
                "passive sniffing is not running. Start the agent with passive mode enabled, "
                "as Administrator/root (with Npcap/libpcap and scapy unless the built-in capture is used)"
            )
        if self.batch is not None:
            # The network they were heard on goes with them (see UploadStage).
            ctx.network, ctx.hosts = self.batch[0], list(self.batch[1])
        else:
            ctx.hosts = self.suite.arp.drain()
        ctx.progress(f"{len(ctx.hosts)} host(s) seen since the last flush", len(ctx.hosts), None)


class PassiveEnrichStage(Stage):
    name = "enrich"
    label = "Add hostnames and device fingerprints"
    optional = True

    def __init__(self, suite: PassiveSuite, after_active: bool = False) -> None:
        self.suite = suite
        # After an active scan: add what listening heard on this computer, its own names first
        self.after_active = after_active
        if after_active:
            self.label = "Add what passive listening heard"

    def should_run(self, ctx: PipelineContext) -> bool:
        return bool(ctx.hosts)

    def run(self, ctx: PipelineContext) -> None:
        sources: Counter[str] = Counter()
        enrich_passive_hosts(ctx.hosts, self.suite, sources, prefer_existing=self.after_active)
        ctx.progress(describe_sources(sources))

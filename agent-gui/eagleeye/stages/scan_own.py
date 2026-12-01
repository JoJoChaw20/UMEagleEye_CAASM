"""The active scan stage: the agent's own engine (engine/), the only one since step 8b (the Nmap
stage and the side-by-side comparison with it were removed). `eagleeye scan --truth lab.csv`
also scores the scan against a ground-truth list and writes the report locally (the lab
evaluation)."""

from __future__ import annotations

import csv
import ipaddress
import json
import logging
import re
import socket
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from .. import netinfo
from ..engine import run_own_scan
from ..engine.ports import ports_for
from ..pipeline.record import HostRecord
from ..pipeline.runner import PipelineContext, Stage

log = logging.getLogger("eagleeye.scan")

# The engine ARPs or pings every address: a /20 at most (the dashboard's limit too,
# workers/src/lib/scanTarget.ts MIN_SCAN_PREFIX).
OWN_MAX_HOSTS = 4096


def validate_target(target: str, max_hosts: int = OWN_MAX_HOSTS) -> str:
    """An IPv4 address or CIDR range of at most `max_hosts` addresses; anything else is refused."""
    value = (target or "").strip()
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError(
            f"invalid scan target {target!r}: expected an IPv4 address or CIDR range such as 192.168.1.0/24"
        ) from None
    if net.version != 4:
        raise ValueError("only IPv4 targets are supported")
    if net.num_addresses > max_hosts:
        raise ValueError(f"target {value} has {net.num_addresses:,} addresses; a scan covers at most "
                         f"{max_hosts:,} (a /20): split it into smaller ranges")
    return value


def fill_own_host(hosts: list[HostRecord]) -> None:
    """Give this computer, if the scan found it, its own adapter's MAC and its computer name, so
    it matches the asset its inventory already made instead of becoming a MAC-less one."""
    mine = {netinfo.local_ip(), netinfo.lan_ip()}       # a lab VM: its lab address too, not only NAT's
    for host in hosts:
        if host.ip in mine:
            host.mac = host.mac or netinfo.own_mac(host.ip)
            host.hostname = host.hostname or socket.gethostname() or None
            return


class OwnScanStage(Stage):
    name = "scan"
    label = "Discover and fingerprint hosts"

    def __init__(self, subnet: str, tier: str = "base", communities: Optional[list[str]] = None,
                 truth: Optional[Path] = None, out_dir: Optional[Path] = None) -> None:
        self.subnet = subnet
        self.tier = tier
        # SNMP v2c communities the administrator set (from the scan job; kept only for this scan)
        self.communities = list(communities or [])
        self.truth = truth          # a ground-truth CSV to score the scan against (command line only)
        self.out_dir = out_dir

    def run(self, ctx: PipelineContext) -> None:
        target = validate_target(self.subnet)
        ctx.progress(f"Scanning {target} ({self.tier} ports"
                     f"{', SNMP v2c with the dashboard community' if self.communities else ''})")
        hosts, stats = run_own_scan(target, self.tier, ctx.progress, ctx.cancelled, communities=self.communities)
        fill_own_host(hosts)
        ctx.hosts = hosts
        ctx.summary["scanner"] = "own"
        ctx.summary["engine"] = stats.as_dict()
        # The ports this scan checked: the server closes an exposure alert only for a port it checked.
        ctx.summary["scanned_ports"] = list(ports_for(self.tier))
        if self.truth:
            ctx.summary["truth"] = write_truth_report(hosts, stats.as_dict(), target, self.truth, self.out_dir)
        ctx.progress(f"{len(hosts)} host(s) up", len(hosts), None)


def active_scan_stage(subnet: str, settings: Any, truth: Optional[Path] = None,
                      communities: Optional[list[str]] = None) -> Stage:
    """The scan stage, with this agent's port tier (Settings.scan_ports, "Scan depth" on the dashboard)."""
    tier = getattr(settings, "scan_ports", "base") or "base"
    return OwnScanStage(subnet, tier, communities, truth=truth)


# ── scoring against a ground-truth list (the lab's lab-devices.csv) ─────────

def parse_truth_services(text: str) -> list[dict[str, Any]]:
    """'22 OpenSSH 10.2p1; 139/445 Samba 4.23.6; udp161 net-snmp 5.9.4' -> one entry per port."""
    out = []
    for part in (text or "").split(";"):
        words = part.split()
        if not words or not re.match(r"^(udp)?\d+(/\d+)*$", words[0]):
            continue
        protocol = "udp" if words[0].startswith("udp") else "tcp"
        rest = words[1:]
        version = rest.pop() if rest and re.match(r"^\d+(\.\w+)+$", rest[-1]) else ""
        for port in words[0].removeprefix("udp").split("/"):
            out.append({"port": int(port), "protocol": protocol, "product": " ".join(rest), "version": version})
    return out


def load_truth(path: Path) -> dict[str, dict[str, Any]]:
    """ip -> {mac, name, os, services} from a CSV with columns ip, mac, name, device, os, services."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    truth = {}
    for row in rows:
        row = {(k or "").strip(): (v or "").strip() for k, v in row.items()}
        if row.get("ip"):
            truth[row["ip"]] = {"mac": row.get("mac", ""), "name": row.get("name", ""), "os": row.get("os", ""),
                                "services": parse_truth_services(row.get("services", ""))}
    return truth


# A ground-truth list names a service the way people do ("RDP"); the engine names the
# product ("Microsoft Terminal Services") or the service ("ms-wbt-server"). Equal for both.
PRODUCT_SYNONYMS = {"rdp": ("terminal services", "rdp", "ms-wbt-server"),
                    "smb": ("smb", "samba", "microsoft-ds", "netbios-ssn"),
                    "rpc": ("rpc", "msrpc", "epmap")}


def product_matches(truth_product: str, got: dict[str, Any]) -> bool:
    first = truth_product.split()[0].lower()
    text = f"{got.get('product') or ''} {got.get('service') or ''}".lower()
    return any(alias in text for alias in PRODUCT_SYNONYMS.get(first, (first,)))


def _known(value: str) -> bool:
    return bool(value) and value != "?"


def score_against_truth(hosts: list[HostRecord], truth: dict[str, dict[str, Any]], target: str) -> dict[str, Any]:
    """How much of the truth a scan got right, for the truth devices inside `target`."""
    net = ipaddress.ip_network(target, strict=False)
    found = {h.ip: h for h in hosts}
    c = {"devices": 0, "found": 0, "mac_checked": 0, "mac_right": 0, "name_checked": 0, "name_right": 0,
         "ports": 0, "ports_found": 0, "product_checked": 0, "product_right": 0, "version_checked": 0, "version_right": 0}
    missing, wrong = [], []
    for ip, t in truth.items():
        if ipaddress.ip_address(ip) not in net:
            continue
        c["devices"] += 1
        h = found.get(ip)
        if h is None:
            missing.append(ip)
            continue
        c["found"] += 1
        if _known(t["mac"]) and h.mac:
            c["mac_checked"] += 1
            c["mac_right"] += h.mac.replace("-", ":").upper() == t["mac"].replace("-", ":").upper()
        if _known(t["name"]):
            c["name_checked"] += 1
            if (h.hostname or "").lower().split(".")[0] == t["name"].lower().split(" ")[0].split(".")[0]:
                c["name_right"] += 1
            else:
                wrong.append({"ip": ip, "field": "name", "truth": t["name"], "got": h.hostname})
        ports = {(p["port"], p.get("protocol", "tcp")): p for p in h.ports}
        for svc in t["services"]:
            c["ports"] += 1
            got = ports.get((svc["port"], svc["protocol"]))
            if not got:
                continue
            c["ports_found"] += 1
            if svc["product"]:
                c["product_checked"] += 1
                if product_matches(svc["product"], got):
                    c["product_right"] += 1
                else:
                    wrong.append({"ip": ip, "port": svc["port"], "field": "product", "truth": svc["product"], "got": got.get("product")})
            if svc["version"]:
                c["version_checked"] += 1
                if (got.get("version") or "").split()[0:1] == [svc["version"]]:
                    c["version_right"] += 1
                else:
                    wrong.append({"ip": ip, "port": svc["port"], "field": "version", "truth": svc["version"], "got": got.get("version")})
    return {**c, "missing": missing, "wrong": wrong}


def report_dir() -> Path:
    """Next to this agent's settings: the user's config folder, or the service's machine
    folder (not the SYSTEM account's profile)."""
    from ..config import default_config_path
    return default_config_path().parent / "compare"


def write_truth_report(hosts: list[HostRecord], engine: dict[str, Any], target: str, truth_path: Path,
                       out_dir: Optional[Path] = None) -> dict[str, Any]:
    """Score the scan against the truth CSV, write the full report, return the counts and its path."""
    score = score_against_truth(hosts, load_truth(truth_path), target)
    folder = out_dir or report_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"truth-{datetime.now():%Y%m%d-%H%M%S}.json"
    report = {"when": datetime.now().isoformat(timespec="seconds"), "target": target, "truth": str(truth_path),
              "engine": engine, "score": score}
    path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    log.info("Truth report written to %s", path)
    return {**{k: v for k, v in score.items() if k not in ("missing", "wrong")}, "report": str(path)}

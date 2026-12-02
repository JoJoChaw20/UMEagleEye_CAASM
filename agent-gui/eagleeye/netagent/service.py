"""The network agent as a service (kind "network"): heartbeat, the administrator's settings,
and a crawl of the routers and switches every network_interval seconds and whenever the
dashboard asks ("Run now"), each uploaded in two parts (upload.py). The devices learned from
ARP tables get their names looked up (NetBIOS, reverse DNS), each at most every 6 hours.

Since 8b it can also be the discovery sensor of the segment it sits on (the server prefers a
network agent to any computer): it reports its networks, listens when `passive` is on (the
built-in capture: root or CAP_NET_RAW, and in Docker the host's network) and runs the network
scans the dashboard sends it, with the same engine and stages as a computer's agent.

It has the parts of AgentService that servicehost.py and `eagleeye run` use (run_forever,
stop, status attributes), so it runs the same way: a Windows service, a systemd unit, a
Docker container. Its SNMP credentials come from its own settings and never leave it.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from .. import netinfo, policy
from ..api import AgentClient
from ..config import Settings
from ..engine import names as names_mod, udp
from ..pipeline import Pipeline, PipelineContext, PipelineResult
from ..schedule import ScheduleState
from ..service import RunRecord, log_event
from ..stages import PassiveCollectStage, PassiveEnrichStage, UploadStage
from ..stages.scan_own import active_scan_stage
from .crawl import CrawlResult, crawl, parse_ranges
from .snmp import Credentials, Session, privacy_available
from .upload import endpoint_ips, endpoint_names, ingest_hosts, topology_payload

log = logging.getLogger("eagleeye.netagent")
KIND = "network"
JOB = "network"                                 # ScheduleState job name: when the last crawl started
NAME_REFRESH = 6 * 3600                         # an ARP-table address's name is looked up again after this


def own_address(seed: Optional[str]) -> Optional[dict[str, Any]]:
    """This machine as its first router sees it: the address it reaches the seed from, that
    adapter's MAC, and its name. The server links the agent to its asset with them (a network
    agent sends no inventory). In a container this is the container's address, which matches
    no device, so nothing is linked."""
    ip = netinfo.source_ip_for(seed)
    if not ip or ip.startswith("127."):
        return None
    return {"ip": ip, "mac": netinfo.own_mac(ip), "hostname": socket.gethostname() or None}


def credentials_of(settings: Settings) -> Credentials:
    priv = "" if settings.snmp_priv_protocol.lower() in ("", "none") else settings.snmp_priv_protocol
    return Credentials(version=settings.snmp_version, community=settings.snmp_community, user=settings.snmp_user,
                       auth_protocol=settings.snmp_auth_protocol, auth_key=settings.snmp_auth_key,
                       priv_protocol=priv, priv_key=settings.snmp_priv_key)


class NetworkAgentService:
    def __init__(self, settings: Settings, client: Optional[AgentClient] = None,
                 on_event: Optional[Callable[[Any], None]] = None, policy_path: Optional[Path] = None,
                 state_path: Optional[Path] = None, open_session: Optional[Callable[[str], Any]] = None,
                 vendor: Optional[Callable[[Optional[str]], Optional[str]]] = None,
                 clock: Callable[[], float] = time.time,
                 whoami: Callable[[Optional[str]], Optional[dict[str, Any]]] = own_address,
                 name_lookup: Optional[Callable[[list[str]], dict[str, dict[str, Any]]]] = None,
                 make_suite: Optional[Callable[[Settings], Any]] = None,
                 networks: Optional[Callable[[], list[str]]] = None) -> None:
        self.local_settings = settings
        self.policy_store = policy.PolicyStore(policy_path, kind=KIND, agent_id=settings.agent_id)
        self.applied_policy_version, self.managed = self.policy_store.load()
        self.settings = policy.apply(settings, self.managed, KIND)
        self.client = client or AgentClient(settings.api_url, settings.api_key, settings.agent_id)
        self.client.kind = KIND
        self.state = ScheduleState(state_path, settings.agent_id)
        self._open_session = open_session
        self._vendor = vendor
        self._clock = clock
        self._whoami = whoami
        self._stop, self._wake = threading.Event(), threading.Event()
        self.last_heartbeat_at: Optional[datetime] = None
        self.last_heartbeat_ok: Optional[bool] = None
        self.current: Optional[str] = None
        self.history: deque[RunRecord] = deque(maxlen=50)
        self.last_crawl: Optional[dict[str, Any]] = None
        # passive listening (passive.PassiveSuite) while `passive` is on; servicehost's status reads it
        self.suite: Any = None
        self._make_suite = make_suite or _passive_suite
        self._last_flush = 0.0
        self._name_lookup = name_lookup or (lambda ips: endpoint_names(ips, names_mod.reverse_dns, udp.netbios_status))
        self._names: dict[str, tuple[float, Optional[dict[str, Any]]]] = {}    # ip -> (looked up at, result)
        self._networks = networks or (lambda: segment(self.settings)[0])
        self._requested = False
        # For a container's health check (health.py): written after every heartbeat.
        self.status_path = state_path.with_name("netagent-status.json") if state_path else None

    # ── what the heartbeat says ──
    def _report(self) -> dict[str, Any]:
        caps: dict[str, Any] = {"os": sys.platform, "snmp_version": self.settings.snmp_version,
                                "snmp_privacy": privacy_available()}
        try:
            credentials_of(self.settings).check()
            caps["snmp_ready"] = True
        except ValueError:
            caps["snmp_ready"] = False
        try:
            from .. import deps
            caps["admin"] = bool(deps.is_admin())       # listening needs root (or CAP_NET_RAW)
        except Exception:  # noqa: BLE001 - optional information
            pass
        report: dict[str, Any] = {"kind": KIND, "settings": policy.local_report(self.local_settings, KIND),
                                  "capabilities": caps}
        if self.applied_policy_version:
            report["policy_version"] = self.applied_policy_version
        # The networks it is directly on: the server may make it their discovery sensor (8b)
        try:
            report["networks"] = self._networks()
        except Exception as exc:  # noqa: BLE001 - optional
            log.debug("Could not list this machine's networks: %s", exc)
        return report

    def _own_address(self, router: Optional[str]) -> Optional[dict[str, Any]]:
        """own_address toward a router that has just answered: the route the crawl used is up
        then (asked at another time, Windows may pick another adapter). A failure leaves it out."""
        try:
            return self._whoami(router) if router else None
        except Exception as exc:  # noqa: BLE001 - the upload must go on
            log.debug("Own address not found: %s", exc)
            return None

    def _heartbeat(self) -> None:
        try:
            self.last_heartbeat_ok = self.client.send_heartbeat(self._report())
        except Exception as exc:  # noqa: BLE001 - the loop must go on
            log.warning("Heartbeat failed: %s", exc)
            self.last_heartbeat_ok = False
        self.last_heartbeat_at = datetime.now()
        self._write_status()
        if getattr(self.client, "jobs_in_heartbeat", False) and self.client.has_jobs():
            self._wake.set()

    def _write_status(self) -> None:
        if self.status_path is None:
            return
        status = {"heartbeat_ok": self.last_heartbeat_ok, "heartbeat_at": self._clock(),
                  "heartbeat_interval": self.settings.heartbeat_interval, "last_crawl": self.last_crawl,
                  "last_crawl_at": self.state.job_time(JOB) or None}
        try:
            tmp = self.status_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(status), encoding="utf-8")
            tmp.replace(self.status_path)
        except OSError as exc:
            log.debug("Could not write %s: %s", self.status_path, exc)

    def _heartbeat_loop(self) -> None:
        while not self._stop.wait(self.settings.heartbeat_interval):
            self._heartbeat()

    def _maybe_apply_policy(self) -> None:
        """Settings from the dashboard; a crawl never runs while this changes (one thread)."""
        version = getattr(self.client, "policy_version", None)
        if not isinstance(version, str) or version == self.applied_policy_version:
            return
        managed = policy.clean(getattr(self.client, "policy_managed", {}), KIND)
        self.settings = policy.apply(self.local_settings, managed, KIND)
        self.managed, self.applied_policy_version = managed, version
        self.policy_store.save(version, managed)
        log.info("Applied the administrator's settings (managed: %s)", policy.describe(managed))
        self._sync_passive()

    # ── listening (the discovery sensor of its segment) ──
    def _sync_passive(self) -> None:
        """Start or stop listening as `passive` says; what was heard goes up before it stops."""
        if self.settings.passive and self.suite is None:
            suite = self._make_suite(self.settings)
            if suite.start():
                self.suite, self._last_flush = suite, self._clock()
                log.info("Passive listening started (%s)", getattr(suite, "listening_on", ""))
            else:
                suite.stop()
                log.warning("Passive listening could not start: %s", "; ".join(suite.problems()) or "unknown reason")
        elif not self.settings.passive and self.suite is not None:
            self.flush_passive(None)
            self.suite.stop()
            self.suite = None
            log.info("Passive listening stopped")

    def flush_passive(self, scan_id: Optional[str]) -> Optional[PipelineResult]:
        """Upload what was heard, one upload per network it was heard on (as AgentService.run_passive).
        A dashboard request (scan_id) is answered even with nothing heard."""
        suite = self.suite
        if suite is None or suite.arp is None:
            if scan_id:
                self.client.mark_scan_failed(scan_id, "This network agent is not listening (Passive listening is off, "
                                                      "or it lacks root / CAP_NET_RAW)")
            return None
        self._last_flush = self._clock()
        batches = suite.arp.drain_batches() or ([(None, [])] if scan_id else [])
        result: Optional[PipelineResult] = None
        for i, batch in enumerate(batches):
            batch_id = scan_id if i == len(batches) - 1 else None
            ctx = PipelineContext("passive", scan_id=batch_id, scan_type="passive")
            result = Pipeline("passive", [PassiveCollectStage(suite, batch), PassiveEnrichStage(suite),
                                          UploadStage(self.client, "passive")], log_event).run(ctx)
            if result.status == "failed" and batch[1]:
                suite.arp.restore(batch[0], batch[1])
            elif result.ok and hasattr(suite.arp, "mark_uploaded"):
                suite.arp.mark_uploaded(batch[1])
            if result.status == "failed" and batch_id:
                self.client.mark_scan_failed(batch_id, result.error or "Upload failed on the agent")
            self.history.append(RunRecord("passive", "dashboard" if batch_id else "auto", "local network", result.status,
                                          result.hosts, result.seconds, result.error, datetime.now()))
        return result

    def _maybe_flush_passive(self) -> None:
        suite = self.suite
        if suite is None or suite.arp is None or self._clock() - self._last_flush < self.settings.passive_interval:
            return
        news = getattr(suite.arp, "has_news", None)
        if news() if news is not None else suite.arp.pending():
            self.flush_passive(None)
        else:
            self._last_flush = self._clock()

    # ── network scans (sent by the dashboard to the discovery sensor) ──
    def run_active(self, scan_id: Optional[str], subnet: str, trigger: str = "dashboard",
                   communities: Optional[list[str]] = None) -> PipelineResult:
        stages: list[Any] = [active_scan_stage(subnet, self.settings, communities=communities)]
        if self.suite is not None:
            stages.append(PassiveEnrichStage(self.suite, after_active=True))
        stages.append(UploadStage(self.client, "active"))
        if scan_id:
            self.client.mark_scan_running(scan_id)
        self.current = f"Scanning {subnet}"
        try:
            result = Pipeline("active", stages, log_event).run(
                PipelineContext("active", scan_id=scan_id, subnet=subnet, scan_type="active"))
        finally:
            self.current = None
        if result.status == "failed" and scan_id:
            self.client.mark_scan_failed(scan_id, result.error or "Scan failed on the agent")
        self.history.append(RunRecord("active", trigger, subnet, result.status, result.hosts, result.seconds,
                                      result.error, datetime.now()))
        return result

    # ── crawling ──
    @property
    def active_running(self) -> bool:
        return self.current is not None

    def request_crawl(self) -> None:
        self._requested = True
        self._wake.set()

    def _due(self) -> bool:
        s = self.settings
        if not (s.network_poll and s.network_seeds):
            return False
        return self._clock() - self.state.job_time(JOB) >= s.network_interval

    def _session_factory(self) -> Callable[[str], Any]:
        if self._open_session is not None:
            return self._open_session
        creds = credentials_of(self.settings)
        creds.check()
        return lambda address: Session(address, creds)

    def crawl_once(self, scan_id: Optional[str] = None, trigger: str = "schedule") -> Optional[CrawlResult]:
        """Crawl, then upload. A dashboard job (scan_id) is marked failed with the reason."""
        s = self.settings
        started = self._clock()
        self.state.mark_job(JOB, started)
        target = ", ".join(s.network_seeds) or "-"

        def failed(reason: str) -> None:
            log.warning("Crawl not done: %s", reason)
            if scan_id:
                self.client.mark_scan_failed(scan_id, reason)
            self.history.append(RunRecord("network", trigger, target, "failed", 0, round(self._clock() - started, 1),
                                          reason, datetime.now()))

        if not s.network_seeds:
            failed("no seed devices are set (dashboard: Agents, this agent's settings)")
            return None
        try:
            open_session = self._session_factory()
        except ValueError as exc:
            failed(f"SNMP credentials on the agent: {exc}")
            return None
        if scan_id:
            self.client.mark_scan_running(scan_id)
        self.current = f"crawl from {target}"
        try:
            result = crawl(s.network_seeds, open_session, parse_ranges(s.network_ranges), depth=s.network_depth,
                           progress=lambda m: log.info("  %s", m))
        except ValueError as exc:                # a bad range in the local settings
            failed(str(exc))
            return None
        finally:
            self.current = None
        if not result.devices:
            failed("no seed device answered: " + "; ".join(u["error"] for u in result.unreachable[:5]))
            return result
        hosts = ingest_hosts(result, self._vendor, self._endpoint_names(endpoint_ips(result)))
        ingest = self.client.ingest("snmp", hosts, scan_id=scan_id)
        if not ingest.ok:
            failed(ingest.error or "the server did not take the addresses")
            return result
        topology = topology_payload(result, ingest.scan_id or scan_id)
        me = self._own_address(result.devices[0].address)
        if me:
            topology["self"] = me                # the server links this agent to its machine's asset
        ok, detail = self.client.send_topology(topology)
        if not ok:
            log.warning("Topology not stored: %s", detail)
        log.info("Crawl: %d device(s), %d link(s), %d address(es) in %.1fs (%d requests); %s",
                 len(result.devices), len(result.links), len(hosts), result.seconds, result.requests, detail)
        self.last_crawl = {"devices": len(result.devices), "links": len(result.links), "addresses": len(hosts),
                           "seconds": result.seconds, "requests": result.requests, "topology": detail}
        self.history.append(RunRecord("network", trigger, target, "completed" if ok else "partial", len(hosts),
                                      round(self._clock() - started, 1), None if ok else detail, datetime.now()))
        return result

    def _endpoint_names(self, ips: list[str]) -> dict[str, dict[str, Any]]:
        """Names of the ARP-table addresses: looked up again only after NAME_REFRESH."""
        now = self._clock()
        due = [ip for ip in ips if ip not in self._names or now - self._names[ip][0] >= NAME_REFRESH]
        if due:
            try:
                found = self._name_lookup(due)
            except Exception as exc:  # noqa: BLE001 - names are a bonus; the crawl goes on
                log.debug("Name lookups failed: %s", exc)
                found = {}
            for ip in due:
                self._names[ip] = (now, found.get(ip))
        if len(self._names) > 20_000:                        # bound the cache: drop what is no longer seen
            keep = set(ips)
            self._names = {ip: v for ip, v in self._names.items() if ip in keep}
        return {ip: entry for ip in ips if (entry := self._names.get(ip, (0, None))[1])}

    def poll_once(self) -> None:
        self._maybe_apply_policy()
        jobs = self.client.take_jobs() if getattr(self.client, "jobs_in_heartbeat", False) else []
        for job in jobs or []:
            scan_id = job.get("scanId") or job.get("scan_id")
            kind = job.get("scanType") or job.get("scan_type")
            if not scan_id or job.get("status", "pending") == "cancelled":
                continue
            if kind == "snmp":
                if not self.settings.network_poll:
                    self.client.mark_scan_failed(scan_id, "This network agent's Collector role is off")
                    continue
                self.crawl_once(scan_id, trigger="dashboard")
            elif kind == "active":
                info = job.get("network_info") or job.get("networkInfo") or {}
                raw = job.get("snmp_communities")
                communities = [c for c in raw if isinstance(c, str) and c][:4] if isinstance(raw, list) else []
                trigger = "new_device" if isinstance(info, dict) and info.get("trigger") == "new_device" else "dashboard"
                self.run_active(scan_id, job.get("subnet") or "", trigger, communities)
            elif kind == "passive":
                self.flush_passive(scan_id)
            else:
                self.client.mark_scan_failed(scan_id, f"A network agent does not run {kind} jobs")
        if self._requested:
            self._requested = False
            self.crawl_once(trigger="manual")
        elif self._due():
            self.crawl_once()
        self._maybe_flush_passive()

    # ── lifecycle ──
    def run_forever(self) -> None:
        self._stop.clear()
        self._sync_passive()                     # the settings it last applied (policy.json)
        self._heartbeat()
        threading.Thread(target=self._heartbeat_loop, daemon=True, name="heartbeat").start()
        log.info("Network agent started (seeds %s, ranges %s, depth %d, every %ds)", self.settings.network_seeds,
                 self.settings.network_ranges, self.settings.network_depth, self.settings.network_interval)
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001 - one bad cycle must not kill the agent
                log.error("Unexpected error: %s", exc, exc_info=True)
            self._wake.wait(self.settings.poll_interval)

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self.suite is not None:
            try:
                self.flush_passive(None)             # what was heard goes up first
            except Exception as exc:  # noqa: BLE001
                log.warning("Last upload of what was heard failed: %s", exc)
            self.suite.stop()
            self.suite = None


def segment(settings: Settings, adapters: Optional[list[dict[str, Any]]] = None) -> tuple[list[str], Optional[str]]:
    """The networks this network agent serves as a discovery sensor, and the adapter it listens on.
    With Allowed ranges set: the networks it is directly on inside them, virtual adapters included (a
    lab's VMware or GNS3 adapter, a container's interface), and the first adapter holding one; so a
    network agent run on a PC never becomes the sensor of that PC's office or home Wi-Fi. Without
    ranges: its real adapters' networks (passive/adapters.py connected_networks), the OS's adapter."""
    from ..passive.adapters import connected_networks, list_adapters
    try:
        ranges = [r for r in parse_ranges(settings.network_ranges) if r.version == 4]
    except ValueError:
        ranges = []
    if not ranges:
        return connected_networks(adapters), None
    nets: list[str] = []
    adapter: Optional[str] = None
    for a in adapters if adapters is not None else list_adapters():
        for ip in a.get("ips") or []:
            prefix = (a.get("prefixes") or {}).get(ip)
            if ip.startswith(("127.", "169.254.")) or prefix is None or not 8 <= prefix <= 30:
                continue
            net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
            if any(net.subnet_of(r) for r in ranges):          # type: ignore[arg-type]
                if str(net) not in nets:
                    nets.append(str(net))
                adapter = adapter or a.get("name")
    return nets[:16], adapter


def _passive_suite(settings: Settings) -> Any:
    from ..passive import PassiveSuite
    # it listens on its segment's adapter, not on the one the OS uses to reach the internet
    return PassiveSuite(settings.passive_interface or segment(settings)[1] or None, settings.fingerbank_key or None,
                        backend=settings.passive_backend)

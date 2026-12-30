"""The long-running agent: heartbeat, poll the dashboard for scans, run pipelines.

Same behaviour as the original agent's main loop:
  * a heartbeat thread keeps the dashboard status green;
  * every poll interval, pending scans are fetched and dispatched;
  * active scans run one at a time in a background worker;
  * the periodic passive flush and passive scans run one at a time in their own
    worker, so a slow upload never holds up polling; what a failed upload held goes
    back into the buffer for the next flush, and stopping tries one last flush.

Every run reports pipeline events. The SBOM of this computer (Syft + Grype) runs in its
own worker so it never holds up scans: daily (15 minutes after the agent starts, then
every 24 hours), as a full run once a week, and whenever someone asks (dashboard or
the agent's "Build SBOM now", always full). Asking never moves the daily or weekly
times. One SBOM runs at a time: a request made during a daily run starts a full one
right after it; one made during a full run is answered by that run when it succeeds.
A daily or weekly run that comes due during a full run is answered by it the same way,
and the next one stays on its own time.

Added for the GUI: "Collect inventory now" and "Build SBOM now" requests. Requests may
come from any thread; they are queued and handled on the polling thread, which they wake
up. Scans start only from the dashboard (local scans and schedules were removed in 8b).
"""

from __future__ import annotations

import ipaddress
import logging
import queue
import threading
import time
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from . import sbom as sbom_tools
from .api import TRY_AGAIN_LATER, AgentClient
from .config import Settings
from .outbox import Outbox, outbox_path_for
from . import netinfo, policy
from .passive import PassiveSuite
from .sightings import SightingsMonitor
from .sightings.monitor import make_dns_hub
from .update import install as update_install
from .pipeline import EventKind, Pipeline, PipelineContext, PipelineEvent, PipelineResult
from .schedule import ScheduleState
from .stages.scan_own import active_scan_stage
from .stages import (
    CveCheckStage, InventoryUploadStage, LocalInventoryStage, PassiveCollectStage,
    PassiveEnrichStage, SbomBuildStage, SbomUploadStage, UploadStage,
)

log = logging.getLogger("eagleeye.service")
event_log = logging.getLogger("eagleeye.pipeline")


def log_event(event: PipelineEvent) -> None:
    """Default event handler: write pipeline progress to the log."""
    where = f"[{event.pipeline}]"
    if event.kind is EventKind.STAGE_STARTED:
        event_log.info("%s %s", where, event.message)
    elif event.kind is EventKind.STAGE_PROGRESS:
        event_log.info("%s   %s", where, event.message)
    elif event.kind is EventKind.STAGE_FAILED:
        event_log.warning("%s %s failed: %s", where, event.stage, event.message)
    elif event.kind is EventKind.PIPELINE_FINISHED:
        event_log.info("%s finished: %s", where, event.message)


def throttled(fn: Callable[[], bool], interval: float) -> Callable[[], bool]:
    """Call fn at most once per `interval` seconds, returning the last answer between
    calls. Keeps the cancellation check from hammering the API inside tight loops."""
    state = {"at": 0.0, "value": False}

    def wrapper() -> bool:
        now = time.monotonic()
        if now - state["at"] >= interval:
            state["at"] = now
            state["value"] = fn()
        return state["value"]

    return wrapper


# The first daily SBOM waits this long after the agent starts (the inventory, which links
# this computer to its asset, goes first; and start-up stays light).
SBOM_FIRST_DELAY = 15 * 60
# A scheduled SBOM that comes due this soon after a full SBOM succeeded is answered by it, like one
# that comes due during it (Ubuntu VM, 9 Nov: a dashboard SBOM ended at 06:52 and the first daily run,
# 15 min after the restart, listed the same 900 packages again at 06:53).
SBOM_ANSWERED_WITHIN = 60 * 60
# An SBOM the agent's own stop cut short (a settings reload, the service stopping, a shutdown) runs again
# this soon after the agent starts, instead of a day later (29 Dec: a reload stopped one 17 min in).
SBOM_RESUME_DELAY = 120
SBOM_RETRY_SECONDS = 3600
# What the outbox holds is offered to the server at most this often while the server keeps refusing
# or cannot be reached; the first good heartbeat after an outage offers it at once.
OUTBOX_RETRY_SECONDS = 60
# A failed automatic inventory (typically at start-up, before Wi-Fi is up) is retried after
# 5 min, doubling while it keeps failing, never later than the normal interval.
INVENTORY_RETRY_SECONDS = 300
INVENTORY_RETRY_MAX = 3600


@dataclass(frozen=True)
class RunRecord:
    """One finished pipeline run, for the GUI's recent-activity list."""
    pipeline: str
    trigger: str            # dashboard | schedule (the SBOM's own times) | manual | auto | new_device
    target: str
    status: str
    hosts: int
    seconds: float
    error: Optional[str]
    finished_at: datetime


class AgentService:
    def __init__(
        self,
        settings: Settings,
        client: Optional[AgentClient] = None,
        on_event: Callable[[PipelineEvent], None] = log_event,
        state_path: Optional[Path] = None,
        sbom_cache_path: Optional[Path] = None,
        policy_path: Optional[Path] = None,
        sightings_path: Optional[Path] = None,
    ) -> None:
        # This computer's own settings (config file, GUI) and, in self.settings, the same
        # with the administrator's settings applied (policy.py). The last applied policy
        # is kept on disk, so it holds from the start, before the first heartbeat.
        self.local_settings = settings
        # The adapter passive listening is set to is also the network the agent reports
        # itself on (its LAN address and gateway), not the NAT adapter next to it
        netinfo.set_lan_interface(settings.passive_interface)
        self.policy_store = policy.PolicyStore(policy_path, agent_id=settings.agent_id)
        self.applied_policy_version, self.managed = self.policy_store.load()
        self.settings = policy.apply(settings, self.managed)
        self._policy_deferred = False
        self._capabilities: Optional[dict[str, Any]] = None
        self.client = client or AgentClient(settings.api_url, settings.api_key, settings.agent_id)
        self.on_event = on_event
        self.suite: Optional[PassiveSuite] = None
        # Threat sightings (sightings/): its own capture and threads, on while the setting is.
        self.sightings: Optional[SightingsMonitor] = None
        self._sightings_path = sightings_path
        self.schedule_state = ScheduleState(state_path, settings.agent_id)
        # What could not reach the server (a finished SBOM, failure reports), sent once it can (outbox.py)
        self.outbox = Outbox(outbox_path_for(state_path), settings.agent_id)
        self._outbox_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="outbox")
        self._outbox_future: Optional[Future[None]] = None
        self._outbox_next = 0.0
        self.history: deque[RunRecord] = deque(maxlen=50)
        self.last_heartbeat_at: Optional[datetime] = None
        self.last_heartbeat_ok: Optional[bool] = None
        self.rejected: Optional[str] = None            # the server refuses this agent (api.REJECTED)
        self.current: Optional[str] = None             # what the active worker is doing, for display
        self._requests: "queue.Queue[tuple[str, str]]" = queue.Queue()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._active_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="active")
        self._active_future: Optional[Future[None]] = None
        self._inventory_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="inventory")
        self._inventory_future: Optional[Future[PipelineResult]] = None
        # When an inventory last reached the server, kept across restarts (0 = never: collect on
        # the first poll). Only an upload that worked counts, so a failed one is tried again after
        # a restart (a new connection code) instead of waiting a whole interval.
        self._last_inventory = self.schedule_state.job_time("inventory")
        self._inventory_retry_at = 0.0       # set after a failed run: retry then
        self._inventory_retry_delay = INVENTORY_RETRY_SECONDS
        self._inventory_supported = True
        self._last_flush = time.time()
        self._passive_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="passive")
        self._passive_future: Optional[Future[Optional[PipelineResult]]] = None
        self._final_flush_started = False
        self._sbom_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sbom")
        # update jobs (update/install.py): one at a time; the first good heartbeat settles the last one
        self._update_thread: Optional[threading.Thread] = None
        self._update_settled = False
        self._sbom_future: Optional[Future[Optional[PipelineResult]]] = None
        # The daily run: 15 min after start, but never sooner than a day after the last SBOM that worked.
        # Kept across restarts (schedule_state): an update restarted both agents of a laptop and each
        # listed all its folders again 70 min after a full SBOM had finished (29 Dec).
        last_sbom_ok = self.schedule_state.job_time("sbom")
        self._next_sbom = max(time.time() + SBOM_FIRST_DELAY,
                              last_sbom_ok + self.settings.sbom_interval if last_sbom_ok else 0.0)
        interrupted = self.schedule_state.job_time("sbom_interrupted")
        if interrupted > last_sbom_ok and time.time() - interrupted < 86400:
            self._next_sbom = time.time() + SBOM_RESUME_DELAY
            log.info("The last SBOM was stopped before it finished: it runs again in %d min", SBOM_RESUME_DELAY // 60)
        self.sbom_cache = sbom_tools.FolderCache(sbom_cache_path)   # also holds the weekly run's time
        self.sbom_mode: Optional[str] = None                 # full | quick while an SBOM runs
        self._sbom_last: Optional[tuple[str, bool]] = None   # (mode, succeeded) of the run that just ended
        self._sbom_wanted: Optional[str] = None              # "queued" | "covered": a Build SBOM now waiting
        self._sbom_due_waiting: Optional[float] = None       # a daily/weekly run that came due during a run
        # when a full SBOM last succeeded (kept across restarts, for SBOM_ANSWERED_WITHIN)
        self._sbom_full_ok_at: Optional[float] = self.schedule_state.job_time("sbom_full") or None

    # ── pipelines ──
    def _active_pipeline(self, subnet: str, communities: Optional[list[str]] = None) -> Pipeline:
        # Routers and switches are read by the network agent (netagent/), not here. When this
        # computer also listens, what it heard (names, services, DHCP and UPnP details) is added
        # to the scan's hosts: a phone with no open port is otherwise only an address and a MAC.
        stages: list[Any] = [active_scan_stage(subnet, self.settings, communities=communities)]
        if self.suite is not None:
            stages.append(PassiveEnrichStage(self.suite, after_active=True))
        stages.append(UploadStage(self.client, "active"))
        return Pipeline("active", stages, self.on_event)

    def _passive_pipeline(self, batch: Optional[tuple[Any, list[Any]]] = None) -> Pipeline:
        assert self.suite is not None
        return Pipeline("passive", [
            PassiveCollectStage(self.suite, batch),
            PassiveEnrichStage(self.suite),
            UploadStage(self.client, "passive"),
        ], self.on_event)

    def _record(self, pipeline: str, trigger: str, target: str, result: PipelineResult) -> None:
        self.history.appendleft(RunRecord(
            pipeline, trigger, target, result.status, result.hosts, result.seconds, result.error, datetime.now(),
        ))

    def run_active(self, scan_id: Optional[str], subnet: str, trigger: str = "dashboard",
                   communities: Optional[list[str]] = None) -> PipelineResult:
        # Active scans cannot be cancelled from the dashboard, so there is nothing to poll.
        # `communities`: SNMP v2c communities the job brought (the dashboard's; never saved here).
        ctx = PipelineContext("active", scan_id=scan_id, subnet=subnet, scan_type="active")
        self.current = f"Scanning {subnet}"
        try:
            result = self._active_pipeline(subnet, communities).run(ctx)
        finally:
            self.current = None
        self._finish(scan_id, result)
        self._record("active", trigger, subnet, result)
        return result

    def run_passive(self, scan_id: Optional[str]) -> Optional[PipelineResult]:
        """Upload what was heard since the last flush, one upload per network it was
        heard on (several only after moving to another network). A batch whose upload
        failed goes back into the buffer. A scan the dashboard asked for is answered
        with the current network's batch, or with an empty upload that closes it."""
        assert self.suite is not None and self.suite.arp is not None
        arp = self.suite.arp
        batches = arp.drain_batches()
        if scan_id and not batches:
            batches = [(None, [])]
        result: Optional[PipelineResult] = None
        for i, batch in enumerate(batches):
            batch_scan_id = scan_id if i == len(batches) - 1 else None
            ctx = PipelineContext("passive", scan_id=batch_scan_id, scan_type="passive")
            result = self._passive_pipeline(batch).run(ctx)
            if result.status == "failed" and batch[1]:
                arp.restore(batch[0], batch[1])
                log.info("Passive upload failed; %d host(s) kept for the next flush", len(batch[1]))
            elif result.ok and hasattr(arp, "mark_uploaded"):
                arp.mark_uploaded(batch[1])
            self._finish(batch_scan_id, result)
            self._record("passive", "dashboard" if batch_scan_id else "auto", "local network", result)
        return result

    @property
    def passive_running(self) -> bool:
        return self._passive_future is not None and not self._passive_future.done()

    def _reap_passive(self) -> None:
        if self._passive_future is not None and self._passive_future.done():
            try:
                self._passive_future.result()
            except Exception as exc:  # noqa: BLE001
                log.error("Passive flush failed: %s", exc, exc_info=True)
            self._passive_future = None

    def _submit_passive(self, scan_id: Optional[str]) -> bool:
        if self._stop.is_set():
            return False
        try:
            self._passive_future = self._passive_pool.submit(self.run_passive, scan_id)
        except RuntimeError:            # stopped (settings saved) while this poll was running
            return False
        return True

    def _maybe_flush_passive(self) -> None:
        """Every passive interval, counted from the start of the last flush so rounds
        stay on time: upload what was heard. A flush still uploading is never doubled;
        what was heard meanwhile waits in the buffer for the next round."""
        if not (self.settings.passive and self.suite is not None and self.suite.arp is not None):
            return
        self._reap_passive()
        if time.time() - self._last_flush < self.settings.passive_interval:
            return
        if self.passive_running:
            log.debug("Passive flush skipped: the previous one is still uploading")
            return
        self._last_flush = time.time()
        # Only when something is new (a host, a changed MAC) or a host is due a refresh: on a busy
        # network something is always heard, and each upload wakes the server's database.
        news = getattr(self.suite.arp, "has_news", None)
        if news() if news is not None else self.suite.arp.pending():
            self._submit_passive(None)
        else:
            log.debug("Passive flush: nothing new heard")

    def run_inventory(self, trigger: str = "auto", scan_id: Optional[str] = None) -> PipelineResult:
        """Collect and upload this computer's inventory. scan_id is the dashboard's
        "Collect inventory" job; the server completes it when the inventory arrives."""
        ctx = PipelineContext("inventory", scan_id=scan_id, scan_type="inventory")
        result = Pipeline("inventory", [
            LocalInventoryStage(options=self.settings.inventory_options),
            InventoryUploadStage(self.client),
        ], self.on_event).run(ctx)
        if result.status == "failed" and "not available on" in (result.error or ""):
            # Linux/macOS until their collectors exist: report it once, then stop trying.
            self._inventory_supported = False
        elif result.status == "failed" and not self._stop.is_set():
            self._inventory_retry_at = time.time() + self._inventory_retry_delay
            log.info("Inventory will be tried again in %d min", self._inventory_retry_delay // 60)
            self._inventory_retry_delay = min(self._inventory_retry_delay * 2, INVENTORY_RETRY_MAX)
        elif result.ok:
            self._inventory_retry_at = 0.0
            self._inventory_retry_delay = INVENTORY_RETRY_SECONDS
            self.schedule_state.mark_job("inventory", self._last_inventory)
        self._finish(scan_id, result)
        self._record("inventory", trigger, "this computer", result)
        return result

    def run_sbom(self, scan_id: Optional[str] = None, trigger: str = "schedule",
                 full: bool = True) -> Optional[PipelineResult]:
        """Build this computer's SBOM and upload it with its CVE findings. scan_id is the
        dashboard's job; without one the server creates a record for this run. A daily
        run (full=False) lists only the folders that changed; a scheduled full run that
        succeeds is this week's full run."""
        started_at = time.time()
        started_id, reason = self.client.start_sbom(trigger, scan_id, "full" if full else "quick")
        if not started_id:
            log.warning("SBOM not started: %s", reason)
            if scan_id:      # leave a reason on the dashboard's job instead of letting it expire
                self._report_failed(scan_id, reason or "The agent could not start the SBOM scan")
            return None
        # Stops Syft/Grype within seconds when the agent stops, and within ~15 s of a
        # Cancel on the dashboard's SBOM page.
        dashboard_cancelled = throttled(lambda: self.client.sbom_status(started_id) == "cancelled", 15.0)
        ctx = PipelineContext("sbom", scan_id=started_id, scan_type="sbom",
                              cancelled=lambda: self._stop.is_set() or dashboard_cancelled())
        result = Pipeline("sbom", [
            SbomBuildStage(self.settings.sbom_extra_paths, include_binaries=self.settings.sbom_include_binaries,
                           cache=self.sbom_cache, full=full),
            CveCheckStage(),
            SbomUploadStage(self.client, keep=lambda sid, document, scope, run, findings: self._keep_sbom(
                sid, document, scope, run, findings, started_at, bool(ctx.summary.get("sbom_full", full)))),
        ], self.on_event).run(ctx)
        ran_full = bool(ctx.summary.get("sbom_full", full))
        if result.ok:
            # A newer SBOM arrived: an older one still waiting in the outbox is out of date
            kept = self.outbox.kept_sbom()
            if kept is not None and kept["scan_id"] != started_id:
                self.outbox.sbom_done(kept["scan_id"])
                self._report_failed(kept["scan_id"], "Replaced by a newer SBOM of this computer before it could be sent")
            # Remembered across restarts: the next daily run counts from here (__init__)
            self.schedule_state.mark_job("sbom", started_at)
            if ran_full:
                self.schedule_state.mark_job("sbom_full", time.time())
            if self.schedule_state.job_time("sbom_interrupted"):
                self.schedule_state.mark_job("sbom_interrupted", 0.0)
        elif result.status == "cancelled" and self._stop.is_set():
            # Stopped by the agent's own stop, not a Cancel on the dashboard: run it again after the restart
            self.schedule_state.mark_job("sbom_interrupted", time.time())
        # The weekly full run: a scheduled one moves the week. Run now does not, except when there has
        # never been one (production's first full SBOM came from the dashboard, and the next scheduled
        # run listed every folder again as "the weekly one", 29 Dec).
        if result.ok and ran_full and (trigger == "schedule" or self.sbom_cache.last_full is None):
            self.sbom_cache.last_full = started_at
            self.sbom_cache.save()
        if ctx.summary.get("sbom_kept"):
            # Not failed: the job stays open on the server and the outbox completes it (_deliver_outbox)
            log.info("SBOM %s finished but the server could not be reached: kept on this computer, sent when it can "
                     "be reached again", started_id[:8])
        else:
            self._finish(started_id, result)
        if result.status == "cancelled":    # no-op when the dashboard already cancelled it
            self._report_failed(started_id, "The agent was stopped before the SBOM scan finished")
        self._record("sbom", trigger, "this computer", result)
        return result

    def _keep_sbom(self, scan_id: str, document: Optional[dict[str, Any]], scope: list[str],
                   run: Optional[dict[str, Any]], findings: list[dict[str, Any]], started_at: float,
                   full: bool) -> None:
        replaced = self.outbox.keep_sbom(scan_id, document, scope, run, findings, started_at, full)
        if replaced:
            self._report_failed(replaced, "Replaced by a newer SBOM of this computer before it could be sent")

    def _report_failed(self, scan_id: str, reason: str) -> None:
        """Mark a job failed on the server; when the server cannot be reached, keep the report and send it
        after reconnecting, so the dashboard does not show a job as running that has ended (M7, 30 Dec)."""
        if self.client.mark_scan_failed(scan_id, reason) is False:
            self.outbox.add_failure(scan_id, reason)
            log.info("Failure of job %s kept: sent when the server can be reached again", scan_id[:8])

    def _maybe_deliver_outbox(self) -> None:
        """Offer the outbox to the server once a heartbeat has got through (never while an SBOM runs, so the
        kept one never lands after a newer one)."""
        if self._outbox_future is not None:
            if not self._outbox_future.done():
                return
            try:
                self._outbox_future.result()
            except Exception as exc:  # noqa: BLE001 - kept; offered again later
                log.error("Sending the outbox failed: %s", exc, exc_info=True)
            self._outbox_future = None
        if self.outbox.empty() or not self.last_heartbeat_ok or time.time() < self._outbox_next or self._stop.is_set():
            return
        if self.outbox.kept_sbom() is not None and self.sbom_running:
            return
        self._outbox_next = time.time() + OUTBOX_RETRY_SECONDS
        try:
            self._outbox_future = self._outbox_pool.submit(self._deliver_outbox)
        except RuntimeError:            # stopping
            pass

    def _deliver_outbox(self) -> None:
        for f in self.outbox.pending_failures():
            if self.client.mark_scan_failed(f["scan_id"], f["reason"]) is False:
                return                  # still unreachable: the rest waits too
            self.outbox.failure_done(f["scan_id"])
            log.info("Sent the failure of job %s kept while the server could not be reached", f["scan_id"][:8])
        kept = self.outbox.kept_sbom()
        if kept is None:
            return
        scan_id = kept["scan_id"]
        if self.outbox.sbom_expired():
            self.outbox.sbom_done(scan_id)
            self._report_failed(scan_id, "The finished SBOM could not be sent within 24 hours and was given up")
            log.warning("Kept SBOM %s was older than a day: given up", scan_id[:8])
            return
        if kept.get("document") is not None:
            ok, detail = self.client.send_sbom(scan_id, kept["document"], kept.get("scope") or [], kept.get("run"))
            if not ok:
                if not detail.startswith(TRY_AGAIN_LATER):
                    self.outbox.sbom_done(scan_id)          # refused (e.g. cancelled): sending again changes nothing
                    log.warning("Kept SBOM %s refused by the server: %s", scan_id[:8], detail)
                return
            self.outbox.sbom_done(scan_id, document_sent=True)
        ok, detail = self.client.send_cve_findings(scan_id, kept.get("findings") or [])
        if not ok:
            if not detail.startswith(TRY_AGAIN_LATER):
                self.outbox.sbom_done(scan_id)
                log.warning("Findings of kept SBOM %s refused by the server: %s", scan_id[:8], detail)
            return
        self.outbox.sbom_done(scan_id)
        # It counts as the run that worked: the next daily run counts from when it was built
        started_at = float(kept.get("started_at") or time.time())
        if started_at >= self.schedule_state.job_time("sbom"):
            self.schedule_state.mark_job("sbom", started_at)
        if kept.get("full"):
            self.schedule_state.mark_job("sbom_full", time.time())
            self._sbom_full_ok_at = time.time()
        minutes = max(1, round((time.time() - float(kept.get("kept_at") or time.time())) / 60))
        log.info("Sent the SBOM %s kept while the server could not be reached (%d min later): %s",
                 scan_id[:8], minutes, detail)

    @property
    def sbom_running(self) -> bool:
        return self._sbom_future is not None and not self._sbom_future.done()

    def _reap_sbom(self) -> None:
        if self._sbom_future is not None and self._sbom_future.done():
            ok = False
            try:
                result = self._sbom_future.result()
                ok = result is not None and result.ok
            except Exception as exc:  # noqa: BLE001
                log.error("SBOM worker failed: %s", exc, exc_info=True)
            self._sbom_last = (self.sbom_mode or "full", ok)
            if self._sbom_last == ("full", True):
                self._sbom_full_ok_at = time.time()
            self._sbom_future = None
            self.sbom_mode = None

    def _submit_sbom(self, scan_id: Optional[str], trigger: str, full: bool = True) -> bool:
        if self._stop.is_set():
            return False
        try:
            self._sbom_future = self._sbom_pool.submit(self.run_sbom, scan_id, trigger, full)
        except RuntimeError:            # stopped (settings saved) while this poll was running
            return False
        self.sbom_mode, self._sbom_last = ("full" if full else "quick"), None
        return True

    def _maybe_sbom(self, force: bool = False) -> None:
        """The daily and weekly SBOM, and "Build SBOM now" on this computer (force)."""
        self._reap_sbom()
        if not self.settings.sbom:
            if force:
                log.warning("SBOM is switched off on this computer (Privacy page); nothing built")
            return
        if force:
            if not self.sbom_running:
                self._submit_sbom(None, "manual", True)
            elif self.sbom_mode == "full":
                self._sbom_wanted = "covered"
                log.info("Build SBOM now: a full SBOM is already running; its result will appear when it finishes")
            else:
                self._sbom_wanted = "queued"
                log.info("Build SBOM now: queued, a full SBOM starts when the current daily SBOM finishes")
            return
        if self.sbom_running:
            if self._sbom_due_waiting is None and time.time() >= self._next_sbom:
                self._sbom_due_waiting = self._next_sbom
                log.info("The scheduled SBOM came due while another SBOM runs; it waits for that one")
            return
        finished_full = self._sbom_last == ("full", True)
        if self._sbom_wanted is not None:
            wanted, self._sbom_wanted = self._sbom_wanted, None
            if wanted == "covered" and finished_full:
                log.info("Build SBOM now: answered by the full SBOM that just finished")
            else:                       # queued behind a daily run, or the full run failed
                self._submit_sbom(None, "manual", True)
                return
        if self._sbom_due_waiting is not None:
            due, self._sbom_due_waiting = self._sbom_due_waiting, None
            if finished_full:
                self._answered(due, "The scheduled SBOM was answered by the full SBOM that just finished")
                return
        now = time.time()
        if now < self._next_sbom:
            return
        if self._sbom_full_ok_at is not None and now - self._sbom_full_ok_at < SBOM_ANSWERED_WITHIN:
            minutes = max(1, round((now - self._sbom_full_ok_at) / 60))
            self._answered(self._next_sbom, f"The scheduled SBOM was answered by the full SBOM that finished "
                                            f"{minutes} min ago")
            return
        missing = sbom_tools.missing_tools()
        if missing:
            log.info("Daily SBOM skipped: the agent cannot find %s. To fix it, %s. The agent window's Setup page "
                     "shows what it finds.", " and ".join(missing), sbom_tools.where_to_put())
            self._next_sbom = now + self.settings.sbom_interval
            return
        if self._submit_sbom(None, "schedule", full=self.sbom_cache.weekly_due(now)):
            self._next_sbom = now + self.settings.sbom_interval

    def _answered(self, due: float, message: str) -> None:
        """A scheduled run answered by a full run. The schedule keeps its own times: the next daily run
        24 h after this one was due, and a weekly run that was due counts as done then."""
        if self.sbom_cache.weekly_due(due):
            self.sbom_cache.last_full = due
            self.sbom_cache.save()
        self._next_sbom = due + self.settings.sbom_interval
        log.info(message)

    def _maybe_inventory(self, force: bool = False, trigger: Optional[str] = None,
                         scan_id: Optional[str] = None) -> None:
        if not self.settings.inventory or not self._inventory_supported:
            if force:
                log.warning("Inventory is switched off (or not supported on this system); nothing collected")
            return
        if self._inventory_future is not None:
            if not self._inventory_future.done():
                if force:
                    log.info("An inventory is already being collected")
                return
            try:
                self._inventory_future.result()
            except Exception as exc:  # noqa: BLE001
                log.error("Inventory worker failed: %s", exc, exc_info=True)
            self._inventory_future = None
        if self._stop.is_set():
            return
        now = time.time()
        retry_due = 0 < self._inventory_retry_at <= now
        if force or retry_due or now - self._last_inventory >= self.settings.inventory_interval:
            self._last_inventory = now
            self._inventory_retry_at = 0.0
            try:
                self._inventory_future = self._inventory_pool.submit(
                    self.run_inventory, trigger or ("manual" if force else "auto"), scan_id)
            except RuntimeError:        # stopped (settings saved) while this poll was running
                pass

    @property
    def inventory_running(self) -> bool:
        return self._inventory_future is not None and not self._inventory_future.done()

    @property
    def active_running(self) -> bool:
        return self._active_future is not None and not self._active_future.done()

    # ── requests from the GUI (any thread) ──
    def request_inventory(self) -> None:
        self._requests.put(("inventory", ""))
        self._wake.set()

    def request_sbom(self) -> None:
        self._requests.put(("sbom", ""))
        self._wake.set()

    def _handle_requests(self) -> None:
        while True:
            try:
                kind, arg = self._requests.get_nowait()
            except queue.Empty:
                return
            if kind == "inventory":
                self._maybe_inventory(force=True)
            elif kind == "sbom":
                self._maybe_sbom(force=True)

    def _finish(self, scan_id: Optional[str], result: PipelineResult) -> None:
        if result.status == "failed" and scan_id:
            self._report_failed(scan_id, result.error or "Scan failed on the agent")
        elif result.status == "cancelled" and scan_id:
            log.info("Scan %s cancelled by the user", scan_id[:8])

    # ── dispatch ──
    def _reap_active(self) -> None:
        if self._active_future is not None and self._active_future.done():
            try:
                self._active_future.result()
            except Exception as exc:  # noqa: BLE001
                log.error("Background active-scan worker failed: %s", exc, exc_info=True)
            self._active_future = None

    def _decline(self, scan_id: Optional[str], reason: str) -> None:
        log.warning("Declining scan %s: %s", (scan_id or "?")[:8], reason)
        if scan_id:
            self._report_failed(scan_id, reason)

    def _dispatch(self, scan: dict[str, Any]) -> None:
        scan_id = scan.get("scan_id") or scan.get("scanId")
        scan_type = scan.get("scan_type") or scan.get("scanType") or "active"
        subnet = scan.get("subnet") or "192.168.1.0/24"
        if scan.get("status", "pending") == "cancelled":
            return
        if self._stop.is_set():          # leave it pending for the restarted agent
            return

        if scan_type == "passive":
            if self.suite is None or self.suite.arp is None:
                self._decline(scan_id, "This agent is not running in passive mode. "
                                       "Restart it with passive mode enabled (as Administrator/root) to sniff.")
                return
            self._reap_passive()
            if self.passive_running:     # leave it pending; the next poll takes it
                log.info("Leaving PASSIVE scan %s queued while a flush uploads", (scan_id or "?")[:8])
                return
            log.info("Processing PASSIVE scan %s", (scan_id or "?")[:8])
            self._last_flush = time.time()
            self._submit_passive(scan_id)
        elif scan_type == "active":
            if self._active_future is not None:
                log.info("Leaving ACTIVE scan %s queued while another active scan runs", (scan_id or "?")[:8])
                return
            info = scan.get("network_info") or scan.get("networkInfo") or {}
            new_device = isinstance(info, dict) and info.get("trigger") == "new_device"
            log.info("Processing ACTIVE scan %s subnet=%s%s", (scan_id or "?")[:8], subnet,
                     " (investigating a new device)" if new_device else "")
            if scan_id:
                self.client.mark_scan_running(scan_id)
            raw = scan.get("snmp_communities")
            communities = [str(c) for c in raw if isinstance(c, str) and c][:4] if isinstance(raw, list) else []
            self._active_future = self._active_pool.submit(
                self.run_active, scan_id, subnet, "new_device" if new_device else "dashboard", communities)
        elif scan_type == "sbom":
            if not self.settings.sbom:
                self._decline(scan_id, "SBOM is switched off on this computer (agent Privacy page).")
                return
            self._reap_sbom()
            if self.sbom_running:
                log.info("Leaving SBOM job %s queued while an SBOM is being built", (scan_id or "?")[:8])
                return
            log.info("Processing SBOM job %s", (scan_id or "?")[:8])
            self._submit_sbom(scan_id, "dashboard", True)      # always full; the schedule stays as it is
        elif scan_type == "inventory":
            if not self.settings.inventory or not self._inventory_supported:
                self._decline(scan_id, "Inventory collection is switched off on this computer "
                                       "(agent Privacy page) or not supported on this system.")
                return
            if self.inventory_running:   # its upload completes this job too
                log.info("Inventory job %s: an inventory is already being collected", (scan_id or "?")[:8])
                return
            log.info("Processing INVENTORY job %s", (scan_id or "?")[:8])
            if scan_id:
                self.client.mark_scan_running(scan_id)
            self._maybe_inventory(force=True, trigger="dashboard", scan_id=scan_id)
        elif scan_type == "update":
            if self._update_thread is not None and self._update_thread.is_alive():
                return                   # one at a time; this one is already being installed
            if self._busy():             # the installer restarts the agent: let the running job finish
                log.info("Leaving UPDATE job %s queued while another job runs", (scan_id or "?")[:8])
                return
            if not scan_id:
                return
            info = scan.get("network_info") or scan.get("networkInfo") or {}
            log.info("Processing UPDATE job %s", scan_id[:8])
            self.client.mark_scan_running(scan_id)
            self._update_thread = threading.Thread(
                target=update_install.run_update, args=(self.client, scan_id, info.get("manifest")),
                daemon=True, name="update")
            self._update_thread.start()
        else:
            self._decline(scan_id, f"Unsupported scan type '{scan_type}'.")

    def poll_once(self) -> None:
        """One polling cycle: requests from the GUI, pending dashboard scans, the periodic
        passive flush, the periodic endpoint inventory and the daily SBOM."""
        self._reap_active()
        self._maybe_apply_policy()
        self._handle_requests()
        self._maybe_inventory()
        if getattr(self.client, "jobs_in_heartbeat", False):
            pending = self.client.take_jobs()          # brought by the heartbeat (server 2.5.0+)
        else:
            pending = self.client.get_pending_scans()
        if pending:
            log.info("Found %d pending scan(s)", len(pending))
            for scan in pending:
                self._dispatch(scan)
        elif pending is not None:      # None: the server could not be reached (already logged)
            log.info("No pending scans")
        self._maybe_sbom()              # after the dashboard's jobs: a full run they asked for goes first
        self._maybe_flush_passive()
        self._maybe_deliver_outbox()

    # ── the administrator's settings ──
    def _report(self) -> dict[str, Any]:
        """What the heartbeat says about this agent: its kind, this computer's own
        settings (what applies where the admin set none), what it can do, and the policy
        version it runs."""
        if self._capabilities is None:
            self._capabilities = policy.capabilities()
        # Checked every time (a few file lookups): installing the tools shows on the dashboard at once.
        self._capabilities["sbom_tools"] = not sbom_tools.missing_tools()
        # The adapter pinned on this computer (EAGLEEYE_PASSIVE_INTERFACE): the dashboard shows it
        if self.local_settings.passive_interface:
            self._capabilities["lan_adapter"] = self.local_settings.passive_interface[:80]
        else:
            self._capabilities.pop("lan_adapter", None)
        report: dict[str, Any] = {
            "kind": policy.KIND, "settings": policy.local_report(self.local_settings),
            "capabilities": self._capabilities,
        }
        if self.applied_policy_version:
            report["policy_version"] = self.applied_policy_version
        try:
            from .passive.adapters import connected_networks
            # For routing scans to this agent (2.5.1); its own network first (the dashboard
            # labels the agent with it), not the NAT adapter's that happens to come first.
            networks = connected_networks()
            mine = ipaddress.ip_address(netinfo.lan_ip())
            report["networks"] = sorted(networks, key=lambda n: mine not in ipaddress.ip_network(n))
        except Exception as exc:  # noqa: BLE001 - optional
            log.debug("Could not list this computer's networks: %s", exc)
        return report

    def _busy(self) -> bool:
        """A job is running: settings change only between jobs."""
        futures = (self._active_future, self._inventory_future, self._sbom_future, self._passive_future)
        return any(f is not None and not f.done() for f in futures)

    def _maybe_apply_policy(self) -> None:
        """Apply settings the administrator changed (from the last heartbeat answer),
        between jobs. Passive listening restarts only when it is switched on or off or
        changes its capture, after uploading what it heard."""
        version = getattr(self.client, "policy_version", None)
        if not isinstance(version, str) or version == self.applied_policy_version:
            return
        if self._busy():
            if not self._policy_deferred:
                log.info("New settings from the administrator: applied when the running job ends")
                self._policy_deferred = True
            return
        self._policy_deferred = False
        managed = policy.clean(getattr(self.client, "policy_managed", {}))
        new = policy.apply(self.local_settings, managed)
        changed = [k for k in policy.FIELDS if getattr(new, k) != getattr(self.settings, k)]
        restart_passive = any(k in changed for k in ("passive", "passive_backend"))
        if restart_passive and self.suite is not None:
            try:
                if self.suite.arp is not None and self.suite.arp.pending():
                    self.run_passive(None)                 # what was heard goes up first
            except Exception as exc:  # noqa: BLE001
                log.warning("Upload before restarting passive listening failed: %s", exc)
            self.suite.stop()
            self.suite = None
        self.settings, self.managed, self.applied_policy_version = new, managed, version
        self.policy_store.save(version, managed)
        if restart_passive and new.passive:
            self._start_passive()
        if "sightings" in changed:
            self._stop_sightings()
            if new.sightings:
                self._start_sightings()
        log.info("Applied the administrator's settings (managed: %s; changed: %s)",
                 policy.describe(managed), ", ".join(changed) or "nothing")

    def _start_passive(self) -> None:
        self.suite = PassiveSuite(self.settings.passive_interface or None, self.settings.fingerbank_key or None,
                                  backend=self.settings.passive_backend)
        self.suite.start()
        self._last_flush = time.time()

    def _start_sightings(self) -> None:
        try:
            self.sightings = SightingsMonitor(
                self.client, self.settings.agent_id, self._sightings_path,
                make_hub=make_dns_hub(self.settings.passive_interface or None, self.settings.passive_backend))
            self.sightings.start()
            log.info("Threat sightings on: this computer's DNS answers and connections are checked here "
                     "against the threat list; only matches are sent")
        except Exception as exc:  # noqa: BLE001 - the rest of the agent keeps working
            log.error("Threat sightings could not start: %s", exc, exc_info=True)
            self.sightings = None

    def _stop_sightings(self, flush: bool = True) -> None:
        if self.sightings is not None:
            self.sightings.stop(flush)
            self.sightings = None
            log.info("Threat sightings off")

    # ── lifecycle ──
    def _heartbeat(self) -> None:
        try:
            report = self._report()
        except Exception as exc:  # noqa: BLE001 - the heartbeat must go out anyway
            log.debug("Agent report skipped: %s", exc)
            report = None
        was_ok = self.last_heartbeat_ok
        self.last_heartbeat_ok = self.client.send_heartbeat(report) if report is not None else self.client.send_heartbeat()
        self.last_heartbeat_at = datetime.now()
        if self.last_heartbeat_ok and not was_ok and not self.outbox.empty():
            self._outbox_next = 0.0                     # back online: offer the outbox now
            self._wake.set()
        self.rejected = getattr(self.client, "rejected", None)
        if self.last_heartbeat_ok and not self._update_settled:
            # After an update: mark it healthy (stops a Linux rollback), or fail its job when the
            # install did not work. Checked at every heartbeat until settled, not only the first:
            # an installer that never finished is given up on only after WINDOWS_GIVE_UP.
            try:
                outcome = update_install.report_outcome(self.client)
                if outcome:
                    log.info("Update outcome: %s", outcome)
                self._update_settled = not update_install.update_pending()
            except Exception as exc:  # noqa: BLE001 - never stops the agent
                self._update_settled = True
                log.warning("Could not settle the last update: %s", exc)
        if getattr(self.client, "jobs_in_heartbeat", False) and self.client.has_jobs():
            self._wake.set()                            # run what it brought now, not at the next poll

    def _heartbeat_loop(self) -> None:
        log.info("Heartbeat thread started (interval=%ss)", self.settings.heartbeat_interval)
        while not self._stop.wait(self.settings.heartbeat_interval):
            self._heartbeat()

    def start(self) -> None:
        """Send the first heartbeat, start the heartbeat thread and (if enabled) the sniffers."""
        self._stop.clear()
        self._heartbeat()
        interrupted = self.client.reset_interrupted_scans()
        if interrupted:
            log.warning("%d active scan(s) from an earlier run never finished; marked as interrupted", interrupted)
        threading.Thread(target=self._heartbeat_loop, daemon=True, name="heartbeat").start()
        self._maybe_apply_policy()          # what the first heartbeat brought, before listening starts
        if self.settings.passive and self.suite is None:
            self._start_passive()
        if self.settings.sightings and self.sightings is None:
            self._start_sightings()

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                self._wake.clear()          # before polling, so a request made meanwhile wakes the next wait
                try:
                    self.poll_once()
                except Exception as exc:  # noqa: BLE001 - one bad cycle must not kill the agent
                    log.error("Unexpected error: %s", exc, exc_info=True)
                self._wake.wait(self.settings.poll_interval)
        finally:
            self.stop()

    def _final_flush(self) -> None:
        """Stopping: upload what was heard since the last flush, on a daemon thread so
        neither the window nor quitting waits for it (lost if the app quits first)."""
        if self._final_flush_started or not (self.settings.passive and self.suite is not None
                                             and self.suite.arp is not None and self.suite.arp.pending()):
            return
        self._final_flush_started = True
        log.info("Uploading what passive listening heard before stopping")
        self._final_thread = threading.Thread(target=self.run_passive, args=(None,), daemon=True, name="passive-final")
        self._final_thread.start()

    def wait_final_flush(self, timeout: float) -> None:
        """Wait for the last passive upload (the service has time to stop; the app does not wait)."""
        thread = getattr(self, "_final_thread", None)
        if thread is not None:
            thread.join(timeout)

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        try:
            self._final_flush()
        except Exception as exc:  # noqa: BLE001 - stopping must not fail
            log.warning("Final passive flush not started: %s", exc)
        if self.suite:
            self.suite.stop()
        try:
            self._stop_sightings()
        except Exception as exc:  # noqa: BLE001 - stopping must not fail
            log.warning("Stopping threat sightings failed: %s", exc)
        self._passive_pool.shutdown(wait=False, cancel_futures=True)
        self._active_pool.shutdown(wait=False, cancel_futures=True)
        self._inventory_pool.shutdown(wait=False, cancel_futures=True)
        self._sbom_pool.shutdown(wait=False, cancel_futures=True)
        self._outbox_pool.shutdown(wait=False, cancel_futures=True)

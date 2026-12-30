"""What this agent could not hand to the server because the server could not be reached, kept on disk
until it can (30 Dec 2026, evaluation M7: a 10-minute network cut lost a finished SBOM with 17,290
findings, and the server kept its job "running" for 3 hours because the agent could not report it
failed either).

Two kinds of entry, in one small gzipped JSON file next to the instance's state file:

* the last finished SBOM whose upload gave up (its document and CVE findings, and whether the
  document part already arrived). One at a time: a newer one replaces it, and the replaced job is
  reported failed instead.
* failure reports for scan jobs ("mark failed") that could not be sent.

The service sends them after a heartbeat succeeds again (service.AgentService._deliver_outbox).
An SBOM older than MAX_SBOM_AGE is not sent any more: it is reported failed instead.
"""

from __future__ import annotations

import gzip
import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("eagleeye.outbox")

# A finished SBOM is still worth sending this long after it was built; later, the next daily run is.
MAX_SBOM_AGE = 24 * 3600
MAX_FAILURES = 50


def outbox_path_for(state_path: Optional[Path]) -> Optional[Path]:
    """state.json -> outbox.json.gz, state-production.json -> outbox-production.json.gz."""
    if state_path is None:
        return None
    name = state_path.name
    suffix = name[len("state"):-len(".json")] if name.startswith("state") and name.endswith(".json") else ""
    return state_path.with_name(f"outbox{suffix}.json.gz")


class Outbox:
    def __init__(self, path: Optional[Path], agent_id: Optional[str] = None) -> None:
        self.path = path
        self.agent_id = agent_id
        self.sbom: Optional[dict[str, Any]] = None
        self.failures: list[dict[str, Any]] = []
        # The SBOM worker keeps, the delivery worker sends, the poll loop looks: one lock for all
        self._lock = threading.RLock()
        self._load()

    # ── storage ──
    def _load(self) -> None:
        if not self.path or not self.path.is_file():
            return
        try:
            with gzip.open(self.path, "rt", encoding="utf-8") as fh:
                data = json.load(fh)
            if self.agent_id is not None and data.get("agent_id") != self.agent_id:
                return                       # another agent's (a new connection code): not ours to send
            sbom = data.get("sbom")
            self.sbom = sbom if isinstance(sbom, dict) and sbom.get("scan_id") else None
            self.failures = [f for f in data.get("failures") or [] if isinstance(f, dict) and f.get("scan_id")]
        except (OSError, ValueError, EOFError) as exc:
            log.warning("Outbox %s could not be read (%s); starting empty", self.path, exc)
            self.sbom, self.failures = None, []

    def _save(self) -> None:
        if not self.path:
            return
        try:
            if self.sbom is None and not self.failures:
                self.path.unlink(missing_ok=True)
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            with gzip.open(tmp, "wt", encoding="utf-8") as fh:
                json.dump({"agent_id": self.agent_id, "sbom": self.sbom, "failures": self.failures}, fh)
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("Outbox %s could not be written: %s", self.path, exc)

    def empty(self) -> bool:
        with self._lock:
            return self.sbom is None and not self.failures

    # ── SBOM ──
    def keep_sbom(self, scan_id: str, document: Optional[dict[str, Any]], scope: list[str],
                  run: Optional[dict[str, Any]], findings: list[dict[str, Any]], started_at: float,
                  full: bool) -> Optional[str]:
        """Keep this finished SBOM; returns the scan id of an older kept SBOM it replaces (to report failed).
        `document` None: the document part already arrived, only the findings are left."""
        with self._lock:
            replaced = self.sbom["scan_id"] if self.sbom and self.sbom["scan_id"] != scan_id else None
            self.sbom = {"scan_id": scan_id, "document": document, "scope": scope, "run": run, "findings": findings,
                         "started_at": started_at, "full": full, "kept_at": time.time()}
            self._save()
            return replaced

    def kept_sbom(self) -> Optional[dict[str, Any]]:
        """A copy of the kept SBOM's fields (the lists themselves are not copied: they are never changed)."""
        with self._lock:
            return dict(self.sbom) if self.sbom is not None else None

    def sbom_done(self, scan_id: str, document_sent: bool = False) -> None:
        """All of `scan_id`'s SBOM arrived (or it is given up): drop it. With document_sent, only its document
        part arrived. Nothing happens if a newer SBOM has replaced it meanwhile."""
        with self._lock:
            if self.sbom is None or self.sbom["scan_id"] != scan_id:
                return
            if document_sent:
                self.sbom["document"] = None
            else:
                self.sbom = None
            self._save()

    def sbom_expired(self, now: Optional[float] = None) -> bool:
        with self._lock:
            return self.sbom is not None and (now or time.time()) - float(self.sbom.get("kept_at") or 0) > MAX_SBOM_AGE

    # ── failure reports ──
    def add_failure(self, scan_id: str, reason: str) -> None:
        with self._lock:
            self.failures = [f for f in self.failures if f["scan_id"] != scan_id]
            self.failures.append({"scan_id": scan_id, "reason": reason[:1000], "at": time.time()})
            self.failures = self.failures[-MAX_FAILURES:]
            self._save()

    def pending_failures(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.failures)

    def failure_done(self, scan_id: str) -> None:
        with self._lock:
            self.failures = [f for f in self.failures if f["scan_id"] != scan_id]
            self._save()

"""The outbox (outbox.py): what the agent could not hand to the server is kept and sent after reconnecting.
Evaluation M7 (30 Dec 2026): a 10-minute network cut lost a finished SBOM and left its job "running" for 3 h."""

from __future__ import annotations

import time

import pytest

from eagleeye.config import Settings
from eagleeye.outbox import MAX_SBOM_AGE, Outbox, outbox_path_for
from eagleeye.pipeline import PipelineContext
from eagleeye.pipeline.runner import StageError
from eagleeye.service import AgentService
from eagleeye.stages import SbomUploadStage

OFFLINE = (False, "could not reach the server: [Errno -3] Temporary failure in name resolution")


# ── the store ──
def test_outbox_file_sits_next_to_the_instance_state(tmp_path):
    assert outbox_path_for(tmp_path / "state.json") == tmp_path / "outbox.json.gz"
    assert outbox_path_for(tmp_path / "state-production.json") == tmp_path / "outbox-production.json.gz"
    assert outbox_path_for(None) is None


def test_outbox_survives_a_restart_and_is_ignored_by_another_agent(tmp_path):
    path = tmp_path / "outbox.json.gz"
    box = Outbox(path, "a1")
    box.keep_sbom("s1", {"components": []}, ["/"], {"mode": "quick"}, [{"cve_id": "CVE-1"}], 100.0, False)
    box.add_failure("j1", "Scan failed on the agent")
    again = Outbox(path, "a1")
    assert again.kept_sbom()["scan_id"] == "s1" and again.kept_sbom()["findings"] == [{"cve_id": "CVE-1"}]
    assert [f["scan_id"] for f in again.pending_failures()] == ["j1"]
    assert Outbox(path, "a2").empty()                     # a new connection code: not this agent's to send
    again.sbom_done("s1")
    again.failure_done("j1")
    assert not path.exists()                              # nothing left: no file


def test_a_newer_sbom_replaces_the_kept_one_and_names_it(tmp_path):
    box = Outbox(tmp_path / "o.json.gz")
    assert box.keep_sbom("s1", {}, [], None, [], 1.0, False) is None
    assert box.keep_sbom("s2", {}, [], None, [], 2.0, True) == "s1"
    box.sbom_done("s1")                                   # a late "done" for the old one drops nothing
    assert box.kept_sbom()["scan_id"] == "s2"
    box.sbom_done("s2", document_sent=True)
    assert box.kept_sbom()["document"] is None            # only the findings are left to send


def test_a_kept_sbom_expires_after_a_day(tmp_path):
    box = Outbox(tmp_path / "o.json.gz")
    box.keep_sbom("s1", {}, [], None, [], 1.0, False)
    assert not box.sbom_expired()
    assert box.sbom_expired(now=time.time() + MAX_SBOM_AGE + 1)


# ── the upload stage ──
class Uploads:
    def __init__(self, sbom_answers, cve_answers=None):
        self.sbom_answers, self.cve_answers = list(sbom_answers), list(cve_answers or [(True, "alerts: 0 new")])

    def send_sbom(self, scan_id, document, scope, run=None):
        return self.sbom_answers.pop(0) if len(self.sbom_answers) > 1 else self.sbom_answers[0]

    def send_cve_findings(self, scan_id, findings):
        return self.cve_answers.pop(0) if len(self.cve_answers) > 1 else self.cve_answers[0]


def upload_ctx():
    ctx = PipelineContext("sbom", scan_id="s1")
    ctx.summary.update(sbom={"specVersion": "1.6", "components": []}, sbom_scope=["/"], sbom_run={"mode": "quick"},
                       findings=[{"cve_id": "CVE-1", "package_name": "a"}])
    return ctx


def test_an_upload_that_never_reaches_the_server_is_kept_not_lost():
    kept = []
    ctx = upload_ctx()
    with pytest.raises(StageError, match="kept on this computer"):
        SbomUploadStage(Uploads([OFFLINE]), sleep=lambda s: None, keep=lambda *a: kept.append(a)).run(ctx)
    (scan_id, document, scope, run, findings), = kept
    assert scan_id == "s1" and document is not None and scope == ["/"] and run == {"mode": "quick"}
    assert findings == [{"cve_id": "CVE-1", "package_name": "a"}] and ctx.summary["sbom_kept"]


def test_when_only_the_findings_did_not_arrive_only_they_are_kept():
    kept = []
    with pytest.raises(StageError):
        SbomUploadStage(Uploads([(True, "5 package(s) stored")], [OFFLINE]), sleep=lambda s: None,
                        keep=lambda *a: kept.append(a)).run(upload_ctx())
    assert kept[0][1] is None and kept[0][4] == [{"cve_id": "CVE-1", "package_name": "a"}]


def test_a_refused_upload_is_not_kept():
    kept = []
    with pytest.raises(StageError, match="413"):
        SbomUploadStage(Uploads([(False, "server rejected the SBOM (HTTP 413)")]), sleep=lambda s: None,
                        keep=lambda *a: kept.append(a)).run(upload_ctx())
    assert kept == []


# ── the service ──
class Server:
    """The API as the service sees it; `online` switches the network."""

    def __init__(self):
        self.online = True
        self.failed, self.sboms, self.cves, self.starts = [], [], [], []

    def send_heartbeat(self, report=None):
        return self.online

    def get_pending_scans(self):
        return [] if self.online else None

    def reset_interrupted_scans(self):
        return 0

    def mark_scan_failed(self, scan_id, reason):
        if not self.online:
            return False
        self.failed.append((scan_id, reason))
        return True

    def start_sbom(self, trigger, scan_id=None, mode="full"):
        self.starts.append(trigger)
        return scan_id or f"own-{len(self.starts)}", None

    def sbom_status(self, scan_id):
        return "running"

    def send_sbom(self, scan_id, document, scope, run=None):
        if not self.online:
            return OFFLINE
        self.sboms.append(scan_id)
        return True, "1 package(s) stored"

    def send_cve_findings(self, scan_id, findings):
        if not self.online:
            return OFFLINE
        self.cves.append((scan_id, findings))
        return True, "alerts: 1 new"


@pytest.fixture
def fake_sbom(monkeypatch):
    from eagleeye.stages import sbom as sbom_stages

    def build(self, ctx):
        ctx.summary["sbom_full"] = self.full
        ctx.summary.update(sbom={"specVersion": "1.6", "components": [{"type": "library", "name": "a", "version": "1"}]},
                           sbom_scope=["/"])

    def check(self, ctx):
        ctx.summary["findings"] = [{"cve_id": "CVE-1", "package_name": "a"}]
    monkeypatch.setattr(sbom_stages.SbomBuildStage, "run", build)
    monkeypatch.setattr(sbom_stages.CveCheckStage, "run", check)
    monkeypatch.setattr(sbom_stages.SbomUploadStage, "RETRY_DELAYS", ())


def service(server, tmp_path):
    return AgentService(Settings(api_url="http://x", api_key="k", agent_id="a", inventory=False), client=server,
                        on_event=lambda e: None, state_path=tmp_path / "state.json")


def deliver(svc):
    svc._outbox_next = 0.0
    svc._maybe_deliver_outbox()
    svc._outbox_future.result(timeout=5)
    svc._maybe_deliver_outbox()          # reaps it


def test_an_sbom_finished_offline_is_sent_after_reconnecting_and_its_job_is_not_failed(fake_sbom, tmp_path):
    server = Server()
    svc = service(server, tmp_path)
    server.online = False
    result = svc.run_sbom("sb1", "dashboard", full=False)
    assert not result.ok and server.failed == [] and server.sboms == []
    assert (tmp_path / "outbox.json.gz").exists()
    svc._heartbeat()                    # still offline: nothing to do
    svc.last_heartbeat_ok = False
    server.online = True
    svc._heartbeat()                    # back: the outbox is offered at once
    assert svc._outbox_next == 0.0
    deliver(svc)
    assert server.sboms == ["sb1"] and server.cves == [("sb1", [{"cve_id": "CVE-1", "package_name": "a"}])]
    assert server.failed == []          # never marked failed: it completed late
    assert svc.outbox.empty() and not (tmp_path / "outbox.json.gz").exists()
    assert svc.schedule_state.job_time("sbom") > 0          # counts as the daily run that worked


def test_a_failure_report_that_could_not_be_sent_is_sent_after_reconnecting(tmp_path):
    server = Server()
    svc = service(server, tmp_path)
    server.online = False
    svc._report_failed("j1", "Scan failed on the agent")
    assert server.failed == [] and [f["scan_id"] for f in svc.outbox.pending_failures()] == ["j1"]
    svc.last_heartbeat_ok = True
    deliver(svc)                        # still offline: kept
    assert server.failed == [] and not svc.outbox.empty()
    server.online = True
    deliver(svc)
    assert server.failed == [("j1", "Scan failed on the agent")] and svc.outbox.empty()


def test_a_newer_sbom_that_arrives_retires_the_kept_one(fake_sbom, tmp_path):
    server = Server()
    svc = service(server, tmp_path)
    server.online = False
    svc.run_sbom("old", "dashboard", full=False)
    server.online = True
    assert svc.run_sbom("new", "dashboard", full=False).ok
    assert server.sboms == ["new"] and svc.outbox.kept_sbom() is None
    assert server.failed == [("old", "Replaced by a newer SBOM of this computer before it could be sent")]


def test_nothing_is_offered_while_an_sbom_runs_or_before_a_heartbeat_got_through(tmp_path):
    server = Server()
    svc = service(server, tmp_path)
    svc.outbox.keep_sbom("s1", {}, [], None, [], 1.0, False)
    svc.last_heartbeat_ok = False
    svc._maybe_deliver_outbox()
    assert svc._outbox_future is None
    svc.last_heartbeat_ok = True
    svc._sbom_future = type("Running", (), {"done": lambda self: False})()
    svc._maybe_deliver_outbox()
    assert svc._outbox_future is None


def test_a_kept_sbom_older_than_a_day_is_given_up_and_reported(tmp_path):
    server = Server()
    svc = service(server, tmp_path)
    svc.outbox.keep_sbom("s1", {}, [], None, [], 1.0, False)
    svc.outbox.sbom["kept_at"] = time.time() - MAX_SBOM_AGE - 10
    svc.last_heartbeat_ok = True
    deliver(svc)
    assert server.sboms == [] and server.failed[0][0] == "s1" and svc.outbox.empty()

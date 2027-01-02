from __future__ import annotations

import json
from pathlib import Path

import pytest

from eagleeye import sbom
from eagleeye.pipeline import Pipeline, PipelineContext
from eagleeye.pipeline.runner import StageError
from eagleeye.stages import CveCheckStage, SbomBuildStage, SbomDryRunStage

FIXTURES = Path(__file__).parent / "fixtures"
GRYPE = json.loads((FIXTURES / "grype_sample.json").read_text(encoding="utf-8"))


def doc(*components, os_component=None):
    comps = list(components) + ([os_component] if os_component else [])
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"tools": {"components": [{"name": "syft", "version": "1.44.0"}]},
            "component": {"type": "file", "name": "C:/x"}}, "components": comps}


def pkg(name, version, purl=None, **extra):
    c = {"type": "library", "name": name, "version": version,
         "properties": [{"name": "syft:location:0:path", "value": f"/secret/{name}"}], **extra}
    if purl:
        c["purl"] = purl
    return c


# ── Grype report → findings ──
def test_ghsa_matches_report_their_cve_so_epss_and_kev_can_match():
    findings = sbom.findings_from_grype(GRYPE)
    first = next(f for f in findings if f["advisory_id"] == "GHSA-x84v-xcm2-53pg")
    assert first["cve_id"] == "CVE-2018-18074"
    assert first["epss"] == pytest.approx(0.07443)
    assert first["cvss_base_score"] == 7.5
    assert first["package_name"] == "requests" and first["package_version"] == "2.19.0"
    assert first["fix_versions"] == ["2.20.0"]
    assert "CWE-522" in first["cwe_ids"]
    assert all(f["cve_id"].startswith("CVE-") for f in findings)


def test_a_cve_match_keeps_its_id_and_has_no_separate_advisory():
    report = {"matches": [{"vulnerability": {"id": "CVE-2024-0001", "severity": "Critical",
                                             "cvss": [{"metrics": {"baseScore": 9.8}}]},
                           "artifact": {"name": "openssl", "version": "3.0.1", "type": "deb"}}]}
    [f] = sbom.findings_from_grype(report)
    assert (f["cve_id"], f["advisory_id"], f["cvss_base_score"], f["epss"]) == ("CVE-2024-0001", None, 9.8, None)


def test_duplicate_matches_collapse_to_the_highest_score():
    m = {"vulnerability": {"id": "CVE-1", "cvss": [{"metrics": {"baseScore": 5.0}}]}, "artifact": {"name": "a", "version": "1"}}
    m2 = {"vulnerability": {"id": "CVE-1", "cvss": [{"metrics": {"baseScore": 8.0}}]}, "artifact": {"name": "a", "version": "1"}}
    [f] = sbom.findings_from_grype({"matches": [m, m2]})
    assert f["cvss_base_score"] == 8.0


def test_a_distribution_package_reports_its_source_package():
    upstreams = {"vulnerability": {"id": "CVE-1"}, "artifact": {"name": "bpftool", "version": "7.7.0", "type": "deb",
                                                                "upstreams": [{"name": "linux", "version": "7.0.0-48.48"}]}}
    in_purl = {"vulnerability": {"id": "CVE-2"}, "artifact": {
        "name": "linux-perf", "version": "7.0.0-48.48", "type": "deb",
        "purl": "pkg:deb/ubuntu/linux-perf@7.0.0-48.48?arch=amd64&upstream=linux%407.0.0-48.48&distro=ubuntu-26.04"}}
    own = {"vulnerability": {"id": "CVE-3"}, "artifact": {"name": "lodash", "version": "4.17.15", "type": "npm",
                                                          "purl": "pkg:npm/lodash@4.17.15"}}
    found = {f["package_name"]: f["source_name"] for f in sbom.findings_from_grype({"matches": [upstreams, in_purl, own]})}
    assert found == {"bpftool": "linux", "linux-perf": "linux", "lodash": None}


def dpkg_info(tmp_path, lists):
    for name, files in lists.items():
        (tmp_path / f"{name}.list").write_text("\n".join(files) + "\n", encoding="utf-8")
    return sbom.DpkgFiles(tmp_path)


def finding(name, version, ptype="deb", cve="CVE-1", fix=("9.9",), source=None, cvss=5.0):
    return {"cve_id": cve, "package_name": name, "package_version": version, "package_type": ptype,
            "source_name": source, "fix_versions": list(fix), "cvss_base_score": cvss}


def test_a_meta_package_with_only_documentation_raises_nothing(tmp_path):
    dpkg = dpkg_info(tmp_path, {
        "coreutils": ["/.", "/usr", "/usr/share", "/usr/share/doc", "/usr/share/doc/coreutils",
                      "/usr/share/doc/coreutils/changelog.gz", "/usr/share/doc/coreutils/copyright"],
        "rust-coreutils:amd64": ["/.", "/usr", "/usr/bin", "/usr/bin/ls", "/usr/share/doc/rust-coreutils/copyright"],
    })
    out = sbom.attribute_findings([finding("coreutils", "9.5"), finding("rust-coreutils", "0.10.0")], doc(), dpkg)
    assert [f["package_name"] for f in out] == ["rust-coreutils"]


def test_a_distribution_python_module_is_reported_as_its_debian_package(tmp_path):
    dpkg = dpkg_info(tmp_path, {"python3-jwt": [
        "/.", "/usr/lib/python3/dist-packages/jwt", "/usr/lib/python3/dist-packages/jwt/api_jwt.py",
        "/usr/lib/python3/dist-packages/pyjwt-2.10.1.dist-info", "/usr/lib/python3/dist-packages/pyjwt-2.10.1.dist-info/METADATA"]})
    sbom_doc = doc(
        {"name": "PyJWT", "version": "2.10.1", "purl": "pkg:pypi/pyjwt@2.10.1", "properties": [
            {"name": "syft:location:0:path", "value": "/usr/lib/python3/dist-packages/pyjwt-2.10.1.dist-info/METADATA"}]},
        {"name": "requests", "version": "2.25.0", "purl": "pkg:pypi/requests@2.25.0", "properties": [
            {"name": "syft:location:0:path", "value": "/home/user/app/.venv/lib/python3.14/site-packages/requests-2.25.0.dist-info/METADATA"}]},
        {"name": "python3-jwt", "version": "2.10.1-4ubuntu1.5",
         "purl": "pkg:deb/ubuntu/python3-jwt@2.10.1-4ubuntu1.5?arch=all&upstream=pyjwt&distro=ubuntu-26.04"})
    out = sbom.attribute_findings([
        finding("pyjwt", "2.10.1", "python", cve="CVE-7", fix=("2.15.0",)),
        finding("python3-jwt", "2.10.1-4ubuntu1.5", cve="CVE-7", fix=(), source="pyjwt", cvss=7.5),
        finding("requests", "2.25.0", "python", cve="CVE-8", fix=("2.33.0",)),
    ], sbom_doc, dpkg)
    jwt = [f for f in out if f["cve_id"] == "CVE-7"]
    assert len(jwt) == 1, "the PyPI copy and the deb are one finding"
    assert (jwt[0]["package_type"], jwt[0]["package_name"], jwt[0]["source_name"], jwt[0]["fix_versions"]) == \
        ("deb", "python3-jwt", "pyjwt", [])
    [venv] = [f for f in out if f["cve_id"] == "CVE-8"]
    assert (venv["package_type"], venv["fix_versions"]) == ("python", ["2.33.0"]), "a pip install in a venv stays a PyPI package"


def test_without_dpkg_the_findings_are_unchanged(tmp_path):
    findings = [finding("coreutils", "9.5"), finding("pyjwt", "2.10.1", "python")]
    assert sbom.attribute_findings(findings, doc(), sbom.DpkgFiles(tmp_path / "none")) == findings


# ── merging and slimming ──
def test_merge_drops_duplicates_and_folder_roots_but_keeps_the_os():
    osc = {"type": "operating-system", "name": "ubuntu", "version": "22.04"}
    a = doc(pkg("lodash", "4.17.15", "pkg:npm/lodash@4.17.15?package-id=1"), os_component=osc)
    b = doc(pkg("lodash", "4.17.15", "pkg:npm/lodash@4.17.15?package-id=2"), pkg("requests", "2.19.0", "pkg:pypi/requests@2.19.0"),
            {"type": "file", "name": "C:/y"})
    merged = sbom.merge_documents([a, b])
    names = [c["name"] for c in merged["components"]]
    assert names == ["lodash", "ubuntu", "requests"]
    assert "component" not in merged["metadata"]


def test_the_uploaded_document_has_no_file_paths():
    slim = sbom.slim_document(doc(pkg("requests", "2.19.0", "pkg:pypi/requests@2.19.0", cpe="cpe:2.3:a:python:requests:2.19.0")))
    [c] = slim["components"]
    assert c == {"type": "library", "name": "requests", "version": "2.19.0", "purl": "pkg:pypi/requests@2.19.0",
                 "cpe": "cpe:2.3:a:python:requests:2.19.0"}
    assert "/secret/" not in json.dumps(slim)


# ── folders ──
def test_scan_roots_skip_missing_duplicate_and_nested_folders(tmp_path, monkeypatch):
    apps = tmp_path / "Apps"
    (apps / "Tool").mkdir(parents=True)
    other = tmp_path / "Other"
    other.mkdir()
    monkeypatch.setattr(sbom, "default_roots", lambda: [str(apps)])
    extra = f"{apps / 'Tool'}\n{tmp_path / 'missing'}\n\"{other}\";{other}"
    assert sbom.scan_roots(extra) == [str(apps.resolve()), str(other.resolve())]


def test_an_extra_folder_containing_a_default_replaces_it(tmp_path, monkeypatch):
    inner = tmp_path / "a" / "b"
    inner.mkdir(parents=True)
    monkeypatch.setattr(sbom, "default_roots", lambda: [str(inner)])
    assert sbom.scan_roots(str(tmp_path / "a")) == [str((tmp_path / "a").resolve())]


def test_linux_root_scan_excludes_volatile_and_personal_folders(monkeypatch):
    monkeypatch.setattr(sbom.sys, "platform", "linux")
    patterns = sbom.excludes_for("/")
    assert "./proc/**" in patterns and "./home/**" in patterns
    assert "./home/**" not in sbom.excludes_for("/opt")


# ── running Syft ──
def fake_syft(results):
    """A runner that writes the document given for each folder (or raises its error).
    `results` maps folder -> document | Exception; a list is used in order."""
    calls = []
    queue = list(results) if isinstance(results, list) else None

    def run(cmd, timeout):
        calls.append(cmd)
        out = next(a for a in cmd if a.startswith("cyclonedx-json=")).split("=", 1)[1]
        folder = cmd[2][len("dir:"):]
        item = queue.pop(0) if queue is not None else results[folder]
        if isinstance(item, Exception):
            raise item
        Path(out).write_text(json.dumps(item), encoding="utf-8")
        return 0
    return run, calls


def test_build_merges_folders_and_reports_ones_that_failed():
    run, calls = fake_syft({"/one": doc(pkg("a", "1", "pkg:npm/a@1")), "/two": sbom.SbomError("syft exited with code 1: boom")})
    built = sbom.build_sbom("syft", ["/one", "/two"], run, containers=set())
    assert [c["name"] for c in built.document["components"]] == ["a"]
    assert built.scope == ["/one"] and "boom" in built.skipped[0]
    first = next(c for c in calls if c[2] == "dir:/one")
    assert first[:3] == ["syft", "scan", "dir:/one"] and "--exclude" in first
    assert first[first.index("--select-catalogers") + 1] == (
        "+javascript-package-cataloger,-go-module-binary-cataloger,-linux-kernel-cataloger,-pe-binary-package-cataloger")


def test_compiled_program_readers_can_be_switched_back_on():
    run, calls = fake_syft([doc(pkg("a", "1", "pkg:npm/a@1"))])
    sbom.build_sbom("syft", ["/one"], run, include_binaries=True, containers=set())
    # installed npm packages are always read; nothing is switched off
    assert calls[0][calls[0].index("--select-catalogers") + 1] == "+javascript-package-cataloger"


def test_build_fails_when_no_folder_could_be_scanned():
    run, _ = fake_syft([sbom.SbomError("nope")])
    with pytest.raises(sbom.SbomError, match="could not scan any folder"):
        sbom.build_sbom("syft", ["/one"], run, containers=set())


# ── the stages ──
def test_missing_tools_fail_before_scanning_with_install_hints():
    ctx = PipelineContext("sbom", scan_type="sbom")
    stage = SbomBuildStage(find_tool=lambda name: "syft" if name == "syft" else None)
    with pytest.raises(StageError, match="Grype not installed"):
        stage.run(ctx)


def test_dry_run_pipeline_builds_checks_and_hands_over_slim_documents(monkeypatch, tmp_path):
    monkeypatch.setattr(sbom, "default_roots", lambda: [str(tmp_path)])
    run, _ = fake_syft([doc(pkg("requests", "2.19.0", "pkg:pypi/requests@2.19.0"))])
    holder = {}
    stages = [SbomBuildStage(find_tool=lambda n: n, runner=run),
              CveCheckStage(runner=lambda cmd, timeout: json.dumps(GRYPE)), SbomDryRunStage(holder.update)]
    result = Pipeline("sbom", stages).run(PipelineContext("sbom", scan_type="sbom"))
    assert result.ok, result.error
    assert holder["scope"] == [str(tmp_path.resolve())]
    assert holder["sbom"]["components"][0]["name"] == "requests"
    assert {f["cve_id"] for f in holder["findings"]} >= {"CVE-2018-18074"}


STALE = "grype exited with code 1: [0070] ERROR failed to load vulnerability db: the vulnerability database was built 1 week ago (max allowed age is 5 days)"


def _grype_ctx():
    ctx = PipelineContext("sbom", scan_type="sbom")
    ctx.summary.update(grype="grype", sbom=doc(pkg("requests", "2.19.0", "pkg:pypi/requests@2.19.0")))
    return ctx


def test_a_stale_grype_database_is_updated_once_and_the_check_runs_again():
    calls, updates = [], []

    def runner(cmd, timeout):
        calls.append(cmd)
        if len(calls) == 1:
            raise sbom.SbomError(STALE)
        return json.dumps(GRYPE)
    stage = CveCheckStage(runner=runner, updater=lambda grype, cancelled: updates.append(grype))
    ctx = _grype_ctx()
    stage.run(ctx)
    assert updates == ["grype"] and len(calls) == 2 and ctx.summary["findings"]


def test_a_grype_database_that_cannot_be_updated_says_why():
    stage = CveCheckStage(runner=lambda cmd, timeout: (_ for _ in ()).throw(sbom.SbomError(STALE)),
                          updater=lambda grype, cancelled: "grype exited with code 1: no space left on device (only 1.2 GB free)")
    with pytest.raises(StageError, match="out of date and could not be updated: .*no space left"):
        stage.run(_grype_ctx())
    # any other failure is not retried
    other = CveCheckStage(runner=lambda cmd, timeout: (_ for _ in ()).throw(sbom.SbomError("grype exited with code 2: bad sbom")),
                          updater=lambda grype, cancelled: pytest.fail("not a database problem"))
    with pytest.raises(StageError, match="bad sbom"):
        other.run(_grype_ctx())


def test_the_free_space_note_appears_only_when_space_is_short(monkeypatch, tmp_path):
    monkeypatch.setattr(sbom, "grype_db_dir", lambda: tmp_path)
    monkeypatch.setattr(sbom.shutil, "disk_usage", lambda p: type("U", (), {"free": int(1.2 * 2 ** 30)})())
    assert "only 1.2 GB free" in sbom.grype_free_space_note()
    monkeypatch.setattr(sbom.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 * 2 ** 30})())
    assert sbom.grype_free_space_note() == ""


def test_run_stops_the_tool_when_cancelled():
    import sys as _sys, time as _time
    started = _time.monotonic()
    with pytest.raises(sbom.SbomCancelled):
        sbom._run([_sys.executable, "-c", "import time; time.sleep(30)"], 60, cancelled=lambda: _time.monotonic() - started > 1)
    assert _time.monotonic() - started < 10


def test_run_reports_a_tools_error_line():
    import sys as _sys
    with pytest.raises(sbom.SbomError, match="boom"):
        sbom._run([_sys.executable, "-c", r"import sys; sys.stderr.write('first\nboom\n'); sys.exit(3)"], 60)



def test_program_folders_are_scanned_one_per_program_without_windows_own(tmp_path):
    pf = tmp_path / "Program Files"
    for name in ("Git", "JetBrains", "WindowsApps", "Windows Defender", "Microsoft Update Health Tools"):
        (pf / name).mkdir(parents=True)
    (pf / "readme.txt").write_text("x")
    extra = tmp_path / "Apps"
    extra.mkdir()
    units, left_out = sbom.scan_units([str(pf), str(extra)], containers={pf.resolve()})
    assert [Path(u.path).name for u in units] == ["Git", "JetBrains", "Apps"]
    assert {u.timeout for u in units[:2]} == {sbom.FOLDER_TIMEOUT} and units[2].timeout == sbom.SYFT_TIMEOUT
    assert all(u.root == str(pf) for u in units[:2]) and left_out == []


def test_one_slow_program_folder_costs_only_itself(tmp_path):
    pf = tmp_path / "Program Files"
    for name in ("A", "Slow", "Z"):
        (pf / name).mkdir(parents=True)
    run, calls = fake_syft({str(pf / "A"): doc(pkg("a", "1", "pkg:npm/a@1")),
                            str(pf / "Slow"): sbom.SbomError("syft did not finish within 5 minutes"),
                            str(pf / "Z"): doc(pkg("z", "1", "pkg:npm/z@1"))})
    built = sbom.build_sbom("syft", [str(pf)], run, containers={pf.resolve()})
    assert [c["name"] for c in built.document["components"]] == ["a", "z"]
    assert built.scope == [str(pf)]
    assert built.skipped == [f"{pf / 'Slow'}: syft did not finish within 5 minutes"]
    assert {c[2] for c in calls} == {f"dir:{pf / n}" for n in ("A", "Slow", "Z")}


def test_cancelling_stops_the_remaining_folders(tmp_path):
    pf = tmp_path / "Program Files"
    for name in ("A", "B", "C", "D"):
        (pf / name).mkdir(parents=True)
    run, calls = fake_syft({str(pf / n): doc() for n in "ABCD"})
    with pytest.raises(sbom.SbomCancelled):
        sbom.build_sbom("syft", [str(pf)], run, containers={pf.resolve()}, cancelled=lambda: len(calls) >= 1)
    assert len(calls) < 4


# ── yarn.lock: every version (Syft keeps one per name; pgAdmin 4, 28 Oct) ──
BERRY_LOCK = '''# This file is generated by running "yarn install"
__metadata:
  version: 8
  cacheKey: 10c0

"@babel/core@npm:^7.0.0, @babel/core@npm:^7.1.2":
  version: 7.28.6
  resolution: "@babel/core@npm:7.28.6"
  dependencies:
    "@babel/types": "npm:^7.28.6"

"react@npm:^18.2.0":
  version: 18.3.1
  resolution: "react@npm:18.3.1"

"react@npm:^19.2.3":
  version: 19.2.4
  resolution: "react@npm:19.2.4"

"pgadmin4@workspace:.":
  version: 0.0.0-use.local
'''

CLASSIC_LOCK = '''# yarn lockfile v1


"@types/node@*", "@types/node@^20.1.0":
  version "20.11.5"
  resolved "https://registry.yarnpkg.com/@types/node/-/node-20.11.5.tgz"

glob@^7.1.3:
  version "7.2.3"
  dependencies:
    minimatch "^3.1.1"
'''


def test_parse_yarn_lock_reads_both_formats_and_keeps_every_version():
    from eagleeye.sbom import parse_yarn_lock
    assert parse_yarn_lock(BERRY_LOCK) == {("@babel/core", "7.28.6"), ("react", "18.3.1"), ("react", "19.2.4")}
    assert parse_yarn_lock(CLASSIC_LOCK) == {("@types/node", "20.11.5"), ("glob", "7.2.3")}


def test_yarn_lock_extras_add_the_versions_syft_left_out(tmp_path):
    from eagleeye.sbom import merge_documents, yarn_lock_extras
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "yarn.lock").write_text(BERRY_LOCK, encoding="utf-8")
    props = [{"name": "syft:package:metadataType", "value": "javascript-yarn-lock-entry"},
             {"name": "syft:location:0:path", "value": "\web\yarn.lock"}]
    syft = [{"type": "library", "name": "react", "version": "19.2.4", "purl": "pkg:npm/react@19.2.4", "properties": props},
            {"type": "library", "name": "@babel/core", "version": "7.28.6", "purl": "pkg:npm/%40babel/core@7.28.6", "properties": props}]
    extra = yarn_lock_extras(syft, str(tmp_path))
    assert [(c["name"], c["version"], c["purl"]) for c in extra] == [("react", "18.3.1", "pkg:npm/react@18.3.1")]
    merged = merge_documents([{"components": syft + extra}])
    assert sorted(c["version"] for c in merged["components"] if c["name"] == "react") == ["18.3.1", "19.2.4"]
    assert yarn_lock_extras(syft + extra, str(tmp_path)) == []          # nothing twice
    assert yarn_lock_extras(syft, str(tmp_path / "gone")) == []         # unreadable lockfile adds nothing


def test_the_service_keeps_grypes_database_in_its_own_folder_and_adopts_an_old_one(monkeypatch, tmp_path):
    from eagleeye import deps, machine
    monkeypatch.setattr(machine, "machine_dir", lambda: tmp_path / "machine")
    monkeypatch.setattr(deps, "is_admin", lambda: True)
    old = tmp_path / "root-cache" / "grype" / "db"                  # where Grype put it on its own (/.cache on Linux)
    (old / "6").mkdir(parents=True)
    (old / "6" / "vulnerability.db").write_bytes(b"x" * 2048)
    monkeypatch.setattr(sbom, "_default_grype_dbs", lambda: [tmp_path / "nothing-here", old])
    env = sbom.grype_env()
    target = tmp_path / "machine" / "grype-db"
    assert env["GRYPE_DB_CACHE_DIR"] == str(target)
    assert (target / "6" / "vulnerability.db").is_file() and not old.exists()     # moved, not downloaded again
    downloaded, sentence = sbom.grype_db_summary()
    assert downloaded and str(target) in sentence and "GB" in sentence
    (old / "6").mkdir(parents=True)                                  # a later copy elsewhere is left alone
    assert sbom.grype_env()["GRYPE_DB_CACHE_DIR"] == str(target) and old.exists()


def test_without_administrator_rights_grype_keeps_its_own_default(monkeypatch, tmp_path):
    from eagleeye import deps
    monkeypatch.setattr(deps, "is_admin", lambda: False)
    assert sbom.grype_env() is None and sbom.grype_db_dir() is None
    assert sbom.grype_db_summary()[0] is False


def test_grype_runs_with_the_database_folder(monkeypatch, tmp_path):
    seen = {}

    def fake_run(cmd, timeout, cancelled=lambda: False, env=None):
        seen["env"] = env
        out = [a for a in cmd if a.startswith("json=")][0][len("json="):]
        Path(out).write_text('{"matches": []}', encoding="utf-8")
        return 0
    monkeypatch.setattr(sbom, "_run", fake_run)
    monkeypatch.setattr(sbom, "grype_env", lambda: {"GRYPE_DB_CACHE_DIR": str(tmp_path)})
    assert sbom.run_grype("grype", {"components": []}) == {"matches": []}
    assert seen["env"] == {"GRYPE_DB_CACHE_DIR": str(tmp_path)}


# ── GrypeDbLock: one Grype at a time per computer (two agents share the database folder) ──
def _fast_lock(monkeypatch):
    from eagleeye import sbom as _s
    monkeypatch.setattr(_s.GrypeDbLock, "POLL", 0.02)
    return _s


def test_a_second_agent_waits_for_the_first_then_runs(tmp_path, monkeypatch):
    import threading
    s = _fast_lock(monkeypatch)
    order, said = [], []
    first = s.GrypeDbLock(tmp_path)
    first.__enter__()

    def second():
        with s.GrypeDbLock(tmp_path, waiting=said.append):
            order.append("second")
    t = threading.Thread(target=second)
    t.start()
    import time as _t
    _t.sleep(0.2)
    assert order == [] and said and "waiting" in said[0]           # still waiting while the first holds it
    order.append("first done")
    first.__exit__(None, None, None)
    t.join(5)
    assert order == ["first done", "second"]


def test_cancelling_while_waiting_stops_the_wait(tmp_path, monkeypatch):
    s = _fast_lock(monkeypatch)
    with s.GrypeDbLock(tmp_path):
        with pytest.raises(s.SbomCancelled):
            with s.GrypeDbLock(tmp_path, cancelled=lambda: True):
                pass


def test_half_downloads_are_removed_only_once_the_lock_is_held(tmp_path, monkeypatch):
    s = _fast_lock(monkeypatch)
    (tmp_path / "6").mkdir()
    (tmp_path / "6" / "vulnerability.db").write_text("db")
    left = tmp_path / "grype-db-download3001064916"
    left.mkdir()
    (left / "vulnerability.db").write_text("partial")
    with s.GrypeDbLock(tmp_path):
        assert not left.exists()                                    # the leftover is gone
        assert (tmp_path / "6" / "vulnerability.db").exists()       # the database itself is kept


def test_no_shared_folder_means_no_lock(tmp_path):
    from eagleeye import sbom as s
    with s.GrypeDbLock(None):
        with s.GrypeDbLock(None):                                   # nothing to wait for
            pass


def _fake_stat(user_owned: str):
    """stat() where everything is root's and not writable by others, except paths containing `user_owned`."""
    from types import SimpleNamespace
    def stat(p):
        mine = user_owned in str(p).lower()
        return SimpleNamespace(st_uid=501 if mine else 0, st_mode=0o100755)
    return stat


def test_root_runs_only_tools_root_owns_in_folders_only_root_can_change(monkeypatch):
    monkeypatch.setattr(sbom.sys, "platform", "linux")
    # Homebrew's folder belongs to a normal user: as root it would hand that user root
    assert sbom.tool_trusted("/opt/homebrew/bin/syft", euid=0, stat=_fake_stat("homebrew")) is False
    assert sbom.tool_trusted("/usr/local/bin/syft", euid=0, stat=_fake_stat("homebrew")) is True
    # a folder (or file) anyone in the group or everyone can write is refused too
    from types import SimpleNamespace
    assert sbom.tool_trusted("/usr/local/bin/syft", euid=0, stat=lambda p: SimpleNamespace(st_uid=0, st_mode=0o100775)) is False
    assert sbom.tool_trusted("/usr/local/bin/syft", euid=0, stat=lambda p: SimpleNamespace(st_uid=0, st_mode=0o100757)) is False
    # an unreadable path is not trusted
    def broken(p):
        raise OSError("gone")
    assert sbom.tool_trusted("/usr/local/bin/syft", euid=0, stat=broken) is False


def test_a_normal_user_process_may_run_its_own_tools(monkeypatch):
    monkeypatch.setattr(sbom.sys, "platform", "linux")
    assert sbom.tool_trusted("/opt/homebrew/bin/syft", euid=501, stat=_fake_stat("homebrew")) is True


def test_windows_keeps_its_own_rule(monkeypatch):
    monkeypatch.setattr(sbom.sys, "platform", "win32")
    assert sbom.tool_trusted(r"C:\Program Files\syft\syft.exe", euid=0, stat=_fake_stat("syft")) is True


def test_find_tool_skips_a_tool_root_must_not_run(monkeypatch, tmp_path):
    tool = tmp_path / "syft"
    tool.write_text("x")
    monkeypatch.setattr(sbom, "_tool_candidates", lambda name: [str(tool)])
    monkeypatch.setattr(sbom, "tool_trusted", lambda path, **kw: False)
    assert sbom.find_tool("syft") is None
    monkeypatch.setattr(sbom, "tool_trusted", lambda path, **kw: True)
    assert sbom.find_tool("syft") == str(tool)

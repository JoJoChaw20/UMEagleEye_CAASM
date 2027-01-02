"""Software bill of materials (SBOM) of this computer, checked for known CVEs.

Syft lists the packages in a few folders (one run per folder), the results are merged
into one CycloneDX document, and Grype checks that document against its vulnerability
database. Neither tool ships with the agent; both are free downloads from Anchore
(see deps.py for where the agent looks for them).

Which folders: on Linux the whole system except volatile and personal areas (so the
OS packages are found); on Windows and macOS the places programs install to. An
administrator can add folders in the agent's settings. The dashboard cannot choose
a folder: the agent only ever scans what is configured on this computer.

Only package facts leave the computer (name, version, package URL, CPE, licences):
the uploaded SBOM drops Syft's per-file details such as the paths where each package
was found.

Learning and adapting (2.2.6). A full run (the first one, the weekly one, and every
Run now) lists every folder and remembers, per folder, its packages, a fingerprint
(files, size, newest change), how long Syft took and the time limit it needs. A daily
run fingerprints every folder (seconds) and lists only those that changed; the others
reuse their remembered packages. Grype always checks the whole list, so a new CVE in an
unchanged folder is still found. A folder that could not be listed (timed out, failed,
or the run's time ran out) keeps its last known packages instead of dropping them,
which closed 436 alerts by mistake on 26 Oct. Measured on a test PC: 30 of 94 folders
held packages and took 80% of Syft's time; fingerprinting all 107,044 files took 12 s.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from urllib.parse import quote, unquote

log = logging.getLogger("eagleeye.sbom")

# Every limit counts only the time this computer is awake (AwakeClock).
SYFT_TIMEOUT = 45 * 60          # seconds, all folders together in a daily run
SYFT_FULL_TIMEOUT = 90 * 60     # ... in a full run, which lists every folder
FOLDER_TIMEOUT = 10 * 60        # seconds for one program's folder until its own time is learned
FOLDER_MAX_TIMEOUT = 60 * 60    # the most a learned (or doubled after a timeout) limit grows to
SYFT_PARALLEL = 2               # Syft runs at once (each already uses every CPU core)
GRYPE_TIMEOUT = 20 * 60         # includes its first vulnerability-database download
SLEEP_GAP = 60                  # seconds between two clock readings that mean the computer slept
CREATE_NO_WINDOW = 0x08000000

# Syft readers left out unless "include compiled programs" is on. On a test PC they made
# 90% of the findings and none a person could act on: Go standard-library CVEs flagged by
# the Go version a program was built with (Docker Desktop: only a Docker update fixes them),
# WSL's Linux kernel image (Microsoft's backported fixes are invisible to version matching),
# and Windows .exe/.dll version info (rarely matches a CVE). Turning them off does not make
# Syft faster: the time goes on walking the folders.
COMPILED_PROGRAM_CATALOGERS = ("go-module-binary-cataloger", "linux-kernel-cataloger", "pe-binary-package-cataloger")

# Syft readers added to its folder defaults. Syft reads installed node_modules only in
# container images; in a folder it reads lock files alone, so globally installed npm
# packages (no lock file, e.g. %APPDATA%\npm\node_modules) were never listed. Found by the
# SBOM accuracy test (workers/scripts/sbom-accuracy): 0 of 7 npm packages before, 7 after.
INSTALLED_PACKAGE_CATALOGERS = ("javascript-package-cataloger",)


def select_catalogers(include_binaries: bool) -> str:
    """Syft's --select-catalogers value: the installed-package readers on, and the
    compiled-program readers off unless they are switched back on."""
    on = [f"+{name}" for name in INSTALLED_PACKAGE_CATALOGERS]
    off = [] if include_binaries else [f"-{name}" for name in COMPILED_PROGRAM_CATALOGERS]
    return ",".join(on + off)

# Windows' own folders, the same on every Windows 10/11 PC: Windows components and caches
# (Defender, the Store's app packages, the search index, installer caches), not third-party
# packages Syft could match to a CVE, and partly unreadable even for administrators.
# Compared case-insensitively against the folders directly inside Program Files,
# Program Files (x86) and ProgramData.
WINDOWS_OWNED = frozenset(name.lower() for name in (
    "WindowsApps", "ModifiableWindowsApps", "Windows Defender", "Windows Defender Advanced Threat Protection",
    "Windows Security", "Windows Mail", "Windows Media Player", "Windows NT", "Windows Photo Viewer",
    "Windows Sidebar", "Windows Portable Devices", "Microsoft Update Health Tools", "Uninstall Information",
    "Internet Explorer", "WindowsPowerShell",
    # ProgramData
    "Microsoft", "Package Cache", "Packages", "regid.1991-06.com.microsoft", "ssh", "USOPrivate", "USOShared",
))

# Syft exclude patterns are relative to the scanned folder.
COMMON_EXCLUDES = ("**/.git/**", "**/__pycache__/**", "**/.cache/**")

# Folders inside a program's folder that only its updater writes to (update checks and
# downloads), holding no installed packages. Left out of the listing and the fingerprint,
# so an update check alone does not count as a change. Measured on a test PC: Office's
# Updates folder held 0 of its 392 packages, and its updater rewrote it on a day Office
# was already up to date, which would re-list Office (9 min) in every daily run.
UPDATER_FOLDERS = {"microsoft office": ("Updates",)}


def updater_folders(path: str) -> tuple[str, ...]:
    """The updater-only subfolders of a program folder (keyed by the folder's name)."""
    return UPDATER_FOLDERS.get(Path(path).name.lower(), ())
LINUX_EXCLUDES = (
    "./proc/**", "./sys/**", "./dev/**", "./run/**", "./tmp/**", "./var/tmp/**", "./var/cache/**",
    "./var/log/**", "./var/lib/docker/**", "./var/lib/containerd/**", "./snap/**", "./mnt/**",
    "./media/**", "./lost+found/**",
    # Personal folders: not scanned by default (an administrator can add one).
    "./home/**", "./root/**",
)


class SbomError(RuntimeError):
    """A failure with a message that is safe to show in the dashboard."""


class SbomTimeout(SbomError):
    """A tool ran past its own time limit (the folder may need a longer one)."""


class SbomCancelled(Exception):
    """The run was cancelled (dashboard Cancel, or the agent is stopping); the tool was stopped."""


# ── tools ──
def _tool_candidates(name: str) -> list[str]:
    exe = f"{name}.exe" if sys.platform == "win32" else name
    found = shutil.which(name)
    paths = [found] if found else []
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        if local:   # winget's command aliases (not on PATH for every process)
            paths.append(str(Path(local) / "Microsoft" / "WinGet" / "Links" / exe))
        for var in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(var)
            if base:
                paths.append(str(Path(base) / name / exe))
        base = os.environ.get("ProgramFiles")
        if base:    # `winget install --scope machine`: its links, which a running service's PATH lacks until a restart
            paths.append(str(Path(base) / "WinGet" / "Links" / exe))
    else:
        paths += [f"/usr/local/bin/{name}", f"/opt/homebrew/bin/{name}", f"/usr/bin/{name}"]
    from .config import config_dir
    paths.append(str(config_dir() / "tools" / exe))    # placed there by hand
    return paths


def tool_trusted(path: str, euid: Optional[int] = None, stat: Callable[[Path], os.stat_result] = lambda p: p.stat()) -> bool:
    """Whether a root process may run `path`. As root (the Linux and macOS services) only a tool that root owns,
    in folders only root can change, is run: a tool in a folder a normal user writes (Homebrew's /opt/homebrew/bin,
    a user's ~/bin) would hand that user root. Symbolic links are followed, so a link into Homebrew's Cellar is
    judged by where it leads. Windows relies on Program Files being administrator-only; a normal user's process
    has no such limit to keep."""
    if sys.platform == "win32":
        return True
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    if euid != 0:
        return True
    try:
        real = Path(path).resolve()
        for p in (real, *real.parents):
            st = stat(p)
            if st.st_uid != 0 or st.st_mode & 0o022:      # not root's, or writable by its group or anyone
                return False
    except OSError:
        return False
    return True


def find_tool(name: str) -> Optional[str]:
    """Path to the syft or grype executable, or None."""
    for path in _tool_candidates(name):
        if path and Path(path).is_file() and tool_trusted(path):
            return path
    return None


def tool_version(path: str) -> Optional[str]:
    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=20,
                             creationflags=CREATE_NO_WINDOW if sys.platform == "win32" else 0).stdout
    except Exception:  # noqa: BLE001
        return None
    for line in out.splitlines():
        if line.lower().startswith("version:"):
            return line.split(":", 1)[1].strip()
    return None


def where_to_put() -> str:
    """Where to install Syft and Grype so the agent SERVICE finds them. It runs as SYSTEM (Windows)
    or root: a copy installed for one user (winget without --scope machine, a download in the user's
    folders) is not visible to it, and it deliberately runs nothing from folders users can write."""
    if sys.platform == "win32":
        return (r"put syft.exe in C:\Program Files\syft\ and grype.exe in C:\Program Files\grype\, or run "
                "`winget install --scope machine Anchore.Syft` and `winget install --scope machine Anchore.Grype` "
                "as an administrator")
    if sys.platform == "darwin":
        return ("install them with brew, then copy them as root into /usr/local/bin (sudo cp $(which syft) $(which grype) "
                "/usr/local/bin/ and sudo chown root:wheel on both): the service, which runs as root, refuses tools in "
                "a folder a normal user can change, such as Homebrew's")
    return "install them in /usr/local/bin (the commands on the dashboard's Install tab)"


def missing_tools() -> list[str]:
    """Which of Syft and Grype this process cannot find."""
    return [name.capitalize() for name in ("syft", "grype") if not find_tool(name)]


INSTALL_HINTS = {
    "syft": {
        "win32": r"Put syft.exe in C:\Program Files\syft\, or as an administrator: winget install --scope machine Anchore.Syft",
        "linux": "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sudo sh -s -- -b /usr/local/bin",
        "darwin": "brew install syft",
    },
    "grype": {
        "win32": r"Put grype.exe in C:\Program Files\grype\, or as an administrator: winget install --scope machine Anchore.Grype",
        "linux": "curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sudo sh -s -- -b /usr/local/bin",
        "darwin": "brew install grype",
    },
}


def install_hint(name: str) -> str:
    table = INSTALL_HINTS[name]
    return table.get(sys.platform if sys.platform in table else "linux", "")


# ── folders ──
def default_roots() -> list[str]:
    if sys.platform == "win32":
        roots = [os.environ.get(v) for v in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData")]
        appdata, local = os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")
        if appdata:     # npm's global packages of the account the agent runs as
            roots.append(str(Path(appdata) / "npm" / "node_modules"))
        if local:       # Python installed "for me only"
            roots.append(str(Path(local) / "Programs" / "Python"))
        return [r for r in roots if r]
    if sys.platform == "darwin":
        return ["/Applications", "/usr/local", "/opt/homebrew"]
    return ["/"]


def parse_extra_paths(text: str) -> list[str]:
    """Extra folders from the settings: one per line (or separated by ';')."""
    out: list[str] = []
    for line in (text or "").replace(";", "\n").splitlines():
        line = line.strip().strip('"')
        if line:
            out.append(line)
    return out


def scan_roots(extra: str = "") -> list[str]:
    """Existing folders to scan, defaults first, without duplicates or folders inside
    another one already listed."""
    seen: list[Path] = []
    for raw in default_roots() + parse_extra_paths(extra):
        try:
            p = Path(os.path.expandvars(raw)).resolve()
        except OSError:
            continue
        if not p.is_dir():
            continue
        if any(p == s or s in p.parents for s in seen):
            continue
        seen = [s for s in seen if p not in s.parents] + [p]
    return [str(p) for p in seen]


def _is_link(path: Path) -> bool:
    """Symbolic links and Windows junctions (e.g. ProgramData's "Application Data", which
    points back at ProgramData itself): never followed."""
    try:
        return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())
    except OSError:
        return True


def _program_containers() -> set[Path]:
    """Folders whose subfolders are each one program: Program Files, (x86), ProgramData."""
    if sys.platform != "win32":
        return set()
    out = set()
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        value = os.environ.get(var)
        if value:
            try:
                out.add(Path(value).resolve())
            except OSError:
                pass
    return out


@dataclass(frozen=True)
class ScanUnit:
    path: str           # what Syft scans
    root: str           # the configured folder it belongs to (reported as scope)
    timeout: int        # its own time limit, in seconds, until a better one is learned
    # False for Linux '/': too big and too volatile (/proc) to fingerprint, so always listed.
    reusable: bool = True


def scan_units(roots: list[str], containers: Optional[set[Path]] = None) -> tuple[list[ScanUnit], list[str]]:
    """What Syft runs on. Program Files, Program Files (x86) and ProgramData are split into
    their subfolders (one per program), each with its own time limit, so one huge or
    unreadable folder costs only itself instead of the whole SBOM; Windows' own folders and
    links are left out. Other folders (Linux '/', which must stay whole so Syft finds the
    distro, macOS, and the extra folders an administrator adds) are scanned whole.
    Returns the units and what was left out."""
    containers = _program_containers() if containers is None else containers
    units: list[ScanUnit] = []
    left_out: list[str] = []
    for root in roots:
        rp = Path(root)
        if rp.resolve() not in containers:
            units.append(ScanUnit(root, root, SYFT_TIMEOUT, reusable=not (sys.platform != "win32" and rp == Path("/"))))
            continue
        try:
            children = sorted((c for c in rp.iterdir() if c.is_dir()), key=lambda c: c.name.lower())
        except OSError as exc:
            left_out.append(f"{root}: cannot be listed ({exc.strerror or exc})")
            continue
        for child in children:
            if child.name.lower() in WINDOWS_OWNED or _is_link(child):
                continue
            units.append(ScanUnit(str(child), root, FOLDER_TIMEOUT))
    return units, left_out


def excludes_for(root: str) -> list[str]:
    patterns = list(COMMON_EXCLUDES) + [f"./{name}/**" for name in updater_folders(root)]
    if sys.platform not in ("win32", "darwin") and Path(root) == Path("/"):
        patterns += LINUX_EXCLUDES
    return patterns


# ── time ──
class AwakeClock:
    """Seconds this computer has been awake since the clock was made.

    time.monotonic() keeps counting through sleep and Modern Standby, so a limit measured
    with it ran out while the laptop slept (26 Oct: 27 of the SBOM's 45 minutes went by
    in standby, and 66 folders were never listed). The clock is read at least every
    second while a tool runs (_run polls, build_sbom keeps a ticker), so a longer gap
    between two readings is sleep and is not counted. Safe to read from several threads."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, gap: float = SLEEP_GAP) -> None:
        self._clock, self._gap = clock, gap
        self._lock = threading.Lock()
        self._last = clock()
        self._awake = 0.0

    def __call__(self) -> float:
        with self._lock:
            now = self._clock()
            step, self._last = now - self._last, now
            if 0 < step < self._gap:
                self._awake += step
            return self._awake


# ── running the tools ──
Runner = Callable[[list[str], int], int]     # (command, timeout) -> exit code


def _run(command: list[str], timeout: int, cancelled: Callable[[], bool] = lambda: False,
         env: Optional[dict[str, str]] = None) -> int:
    """Run a tool, stopping it when `cancelled()` turns true (checked every second) or
    when it has run for `timeout` seconds of awake time. `env`: its environment (None: ours)."""
    flags = CREATE_NO_WINDOW if sys.platform == "win32" else 0
    name = Path(command[0]).stem
    with tempfile.TemporaryFile() as err:     # a file, not a pipe: a chatty tool can never block on it
        proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=err, creationflags=flags, env=env)
        awake = AwakeClock()
        try:
            while True:
                try:
                    proc.wait(timeout=1)
                    break
                except subprocess.TimeoutExpired:
                    if cancelled():
                        raise SbomCancelled(f"{name} stopped: the scan was cancelled") from None
                    if awake() >= timeout:
                        raise SbomTimeout(f"{name} did not finish within {timeout // 60} minutes") from None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        if proc.returncode != 0:
            err.seek(0)
            detail = err.read().decode("utf-8", errors="replace").strip().splitlines()
            raise SbomError(f"{name} exited with code {proc.returncode}: {(detail[-1] if detail else '')[:300]}")
    return proc.returncode


@contextmanager
def _ticking(clock: Callable[[], float], every: float = 1.0) -> Iterator[None]:
    """Read `clock` every second while the block runs, so a stretch of sleep shows up as
    one long gap even between two tools."""
    stop = threading.Event()

    def tick() -> None:
        while not stop.wait(every):
            clock()
    threading.Thread(target=tick, daemon=True, name="sbom-clock").start()
    try:
        yield
    finally:
        stop.set()


def _duration(seconds: float) -> str:
    minutes, secs = divmod(int(round(seconds)), 60)
    return f"{minutes} min {secs} s" if minutes else f"{secs} s"


def _date(ts: Optional[float]) -> str:
    return datetime.fromtimestamp(ts).strftime("%d %b %Y %H:%M") if ts else "an unknown date"


# ── what earlier runs learned ──
CACHE_FORMAT = 1
WEEK_SECONDS = 7 * 86400
_FINGERPRINT_SKIP = frozenset((".git", "__pycache__", ".cache"))     # what COMMON_EXCLUDES leaves out


def fingerprint(path: str) -> dict[str, int]:
    """A cheap answer to "did anything in this folder change": its files, their total size,
    the newest change to a file or folder (adding or removing a file changes its folder),
    and how many entries could not be read. Links, junctions, what Syft leaves out
    (.git, caches) and the program's updater-only folders are not counted."""
    skip = {os.path.normcase(os.path.join(path, name)) for name in updater_folders(path)}
    files = size = newest = errors = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            newest = max(newest, int(os.stat(current).st_mtime))
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            errors += 1
            continue
        for entry in entries:
            try:
                if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in _FINGERPRINT_SKIP and os.path.normcase(entry.path) not in skip:
                        stack.append(entry.path)
                    continue
                st = entry.stat(follow_symlinks=False)
            except OSError:
                errors += 1
                continue
            files += 1
            size += st.st_size
            newest = max(newest, int(st.st_mtime))
    return {"files": files, "bytes": size, "newest": newest, "errors": errors}


class FolderCache:
    """What the SBOM runs learned per folder, kept on disk between runs (one file per
    agent instance, next to its settings): the packages Syft listed (its components, file
    paths included; they never leave the computer), the folder's fingerprint when they
    were listed, how long Syft took and the time limit the folder needs; plus when the
    last weekly full run finished.

    Learned under one setup only. Another Syft version (it may find other packages), the
    compiled-programs switch or other excludes make it start over, and so does a file it
    cannot read; the next run then lists everything. Saved to a temporary file that
    replaces the old one, so a crash never leaves half a cache."""

    def __init__(self, path: Optional[Path]) -> None:
        self.path = path
        self.setup: dict[str, Any] = {}
        self.folders: dict[str, dict[str, Any]] = {}
        self.last_full: Optional[float] = None
        if path is None or not path.is_file():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("format") == CACHE_FORMAT:
                self.setup = dict(data.get("setup") or {})
                self.folders = dict(data.get("folders") or {})
                self.last_full = data.get("last_full")
        except (OSError, ValueError, AttributeError, TypeError) as exc:
            log.warning("SBOM folder cache %s could not be read (%s); every folder is listed again", path, exc)
            self.setup, self.folders, self.last_full = {}, {}, None

    def use_setup(self, setup: dict[str, Any]) -> bool:
        """Forget what was learned under another setup. True when something was forgotten."""
        if self.setup == setup:
            return False
        forgot = bool(self.folders or self.last_full)
        self.setup, self.folders, self.last_full = dict(setup), {}, None
        return forgot

    def weekly_due(self, now: float) -> bool:
        """A weekly full run is due: there never was one, a week has passed, or the clock
        was set back to before the last one (which would otherwise never come due)."""
        last = self.last_full
        return last is None or now < last or now - last >= WEEK_SECONDS

    def limit(self, unit: ScanUnit) -> int:
        return int((self.folders.get(unit.path) or {}).get("limit") or unit.timeout)

    def save(self) -> None:
        if self.path is None:
            return
        data = {"format": CACHE_FORMAT, "setup": self.setup, "last_full": self.last_full, "folders": self.folders}
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning("SBOM folder cache %s could not be saved: %s", self.path, exc)


def _ceiling(unit: ScanUnit) -> int:
    return max(FOLDER_MAX_TIMEOUT, unit.timeout)


def learned_limit(unit: ScanUnit, seconds: float) -> int:
    """A folder's limit after Syft listed it in `seconds`: twice that, never below the
    default, so a busier day still fits (Office took 589 s of a 600 s limit)."""
    return int(min(max(unit.timeout, 2 * seconds), _ceiling(unit)))


def raised_limit(unit: ScanUnit, limit: int) -> int:
    """A folder's limit after it timed out at `limit`: twice as long next time."""
    return int(min(2 * limit, _ceiling(unit)))


# ── building the SBOM ──
@dataclass
class FolderOutcome:
    path: str
    status: str                         # listed | unchanged | kept | missing
    packages: int = 0
    seconds: float = 0.0                # Syft's awake time (listed only)
    reason: str = ""                    # why it was not listed this run (kept, missing)
    listed_at: Optional[float] = None   # when its packages were listed


@dataclass
class SbomRun:
    document: dict[str, Any]        # merged CycloneDX, as Syft wrote it (for Grype)
    scope: list[str]                # configured folders that have packages in this SBOM
    skipped: list[str]              # folders not listed this run, with the reason
    folders: list[FolderOutcome] = field(default_factory=list)
    full: bool = True
    seconds: float = 0.0            # awake time spent listing


def build_sbom(syft: str, roots: list[str], runner: Runner = _run,
               progress: Callable[[str], None] = lambda m: None, include_binaries: bool = False,
               cancelled: Callable[[], bool] = lambda: False,
               containers: Optional[set[Path]] = None,
               cache: Optional[FolderCache] = None, full: bool = True,
               clock: Optional[Callable[[], float]] = None,
               now: Callable[[], float] = time.time) -> SbomRun:
    """List the packages of every scan unit and merge them into one document.

    A full run lists every folder. A daily run (full=False) lists only the folders whose
    fingerprint changed since they were last listed and reuses the packages of the rest.
    Each folder gets the limit it learned, all of them together SYFT_TIMEOUT (daily) or
    SYFT_FULL_TIMEOUT (full) of awake time. The longest-known folders start first,
    SYFT_PARALLEL at a time; folders that timed out last time run after the others, alone,
    with every CPU core. A folder that is not listed keeps the packages of its last listing,
    so its CVE alerts stay open; one never listed has none. `cache` learns and is saved."""
    if not roots:
        raise SbomError("None of the folders to scan exist on this computer")
    units, left_out = scan_units(roots, containers)
    if not units:
        raise SbomError("No folder to scan. " + "; ".join(left_out)[:500])
    cache = cache if cache is not None else FolderCache(None)
    budget = SYFT_FULL_TIMEOUT if full else SYFT_TIMEOUT
    awake = clock or AwakeClock()
    outcomes: dict[int, FolderOutcome] = {}
    docs: dict[int, dict[str, Any]] = {}
    failures: dict[int, str] = {}

    todo: list[tuple[int, ScanUnit, Optional[dict[str, int]]]] = []
    for i, unit in enumerate(units):
        if cancelled():
            raise SbomCancelled("the scan was cancelled")
        entry = cache.folders.get(unit.path) or {}
        fp = fingerprint(unit.path) if unit.reusable else None
        if not full and fp is not None and entry.get("components") is not None and entry.get("fingerprint") == fp:
            outcomes[i] = FolderOutcome(unit.path, "unchanged", len(entry["components"]), listed_at=entry.get("listed_at"))
        else:
            todo.append((i, unit, fp))
    timed_out = [t for t in todo if (cache.folders.get(t[1].path) or {}).get("timed_out")]
    first = sorted((t for t in todo if t not in timed_out),
                   key=lambda t: -float((cache.folders.get(t[1].path) or {}).get("seconds") or 0))
    done = [0]
    lock = threading.Lock()

    def finish_one(message: str) -> None:
        with lock:
            done[0] += 1
            progress(f"{message} ({done[0]}/{len(todo)})")

    try:
        with tempfile.TemporaryDirectory(prefix="eagleeye-sbom-") as tmp, _ticking(awake):
            def scan(i: int, unit: ScanUnit, fp: Optional[dict[str, int]]) -> None:
                if cancelled():
                    raise SbomCancelled("the scan was cancelled")
                folder_limit = cache.limit(unit)
                limit = int(min(folder_limit, budget - awake()))
                if limit <= 0:
                    failures[i] = "not listed: the time limit for the whole SBOM was reached"
                    finish_one(f"Not listed {unit.path}")
                    return
                out = Path(tmp) / f"part{i}.json"
                cmd = [syft, "scan", f"dir:{unit.path}", "-o", f"cyclonedx-json={out}", "-q"]
                for pattern in excludes_for(unit.path):
                    cmd += ["--exclude", pattern]
                cmd += ["--select-catalogers", select_catalogers(include_binaries)]
                started = awake()
                try:
                    runner(cmd, limit)
                    doc = json.loads(out.read_text(encoding="utf-8", errors="replace"))
                except SbomTimeout as exc:
                    failures[i] = str(exc)
                    entry = cache.folders.setdefault(unit.path, {})
                    if limit >= folder_limit:      # its own limit, not the run's time running out
                        entry.update(limit=raised_limit(unit, folder_limit), timed_out=True)
                    entry.update(failed_at=now(), failure=str(exc)[:300])
                    finish_one(f"Not listed {unit.path}: {exc}")
                    return
                except (SbomError, OSError, ValueError) as exc:
                    failures[i] = str(exc)
                    cache.folders.setdefault(unit.path, {}).update(failed_at=now(), failure=str(exc)[:300])
                    finish_one(f"Not listed {unit.path}: {exc}")
                    return
                seconds = awake() - started
                comps = [c for c in doc.get("components") or [] if isinstance(c, dict) and c.get("type") != "file"]
                extra = yarn_lock_extras(comps, unit.path)
                comps += extra
                doc["components"] = list(doc.get("components") or []) + extra
                docs[i] = doc
                cache.folders[unit.path] = {"components": comps, "fingerprint": fp, "listed_at": now(),
                                            "seconds": round(seconds, 1), "limit": learned_limit(unit, seconds)}
                outcomes[i] = FolderOutcome(unit.path, "listed", len(comps), round(seconds, 1), listed_at=now())
                finish_one(f"Listed {unit.path}: {len(comps)} package(s) in {_duration(seconds)}")

            reused = len(units) - len(todo)
            progress(f"Listing packages in {len(todo)} of {len(units)} folder(s), {SYFT_PARALLEL} at a time"
                     + ("" if full else f"; {reused} unchanged since their last listing"))
            with ThreadPoolExecutor(max_workers=SYFT_PARALLEL, thread_name_prefix="syft") as pool:
                futures = [pool.submit(scan, *t) for t in first]
                try:
                    for f in futures:
                        f.result()
                except SbomCancelled:
                    for f in futures:
                        f.cancel()
                    raise
            for t in timed_out:        # timed out last time: alone, with what time is left
                scan(*t)
    finally:
        # Folders that are gone (uninstalled, or an extra folder taken out of the settings)
        # are forgotten; what was learned about the rest stays, even when cancelled.
        current = {u.path for u in units}
        for path in [p for p in cache.folders if p not in current]:
            del cache.folders[path]
        cache.save()

    for i, reason in failures.items():
        entry = cache.folders.get(units[i].path) or {}
        if entry.get("components") is not None:
            outcomes[i] = FolderOutcome(units[i].path, "kept", len(entry["components"]), reason=reason,
                                        listed_at=entry.get("listed_at"))
            progress(f"Kept {units[i].path} as listed on {_date(entry.get('listed_at'))} ({reason})")
        else:
            outcomes[i] = FolderOutcome(units[i].path, "missing", reason=reason)
            progress(f"Skipped {units[i].path}: {reason} (never listed, so no packages from it)")

    parts: list[dict[str, Any]] = []
    for i in range(len(units)):
        o = outcomes[i]
        if o.status == "listed":
            parts.append(docs[i])
        elif o.status in ("unchanged", "kept"):
            cached = cache.folders[o.path]["components"]
            parts.append({"components": cached + yarn_lock_extras(cached, o.path)})
    skipped = left_out + [f"{o.path}: {o.reason}" for i, o in sorted(outcomes.items()) if o.status in ("kept", "missing")]
    if not parts:
        raise SbomError("Syft could not scan any folder. " + "; ".join(skipped)[:500])
    roots_with_packages = {units[i].root for i, o in outcomes.items() if o.status != "missing"}
    return SbomRun(merge_documents(parts), [r for r in roots if r in roots_with_packages], skipped,
                   [outcomes[i] for i in range(len(units))], full, round(awake(), 1))


def run_report(run: SbomRun) -> dict[str, Any]:
    """What the dashboard is told about how the SBOM was built (no package paths): the
    kind of run, its awake time, and the folders whose packages are older than this run
    (kept from their last listing) or absent (never listed)."""
    count = lambda status: sum(1 for o in run.folders if o.status == status)  # noqa: E731
    return {
        "mode": "full" if run.full else "quick",
        "seconds": int(run.seconds),
        "folders": len(run.folders),
        "listed": count("listed"),
        "unchanged": count("unchanged"),
        "kept": [{"folder": o.path, "listed_at": datetime.fromtimestamp(o.listed_at).isoformat(timespec="seconds")
                  if o.listed_at else None, "reason": o.reason[:200]}
                 for o in run.folders if o.status == "kept"][:50],
        "missing": [{"folder": o.path, "reason": o.reason[:200]} for o in run.folders if o.status == "missing"][:50],
    }


# ── yarn.lock: every version, not one per name ──
# Syft keeps one version per package name from a Yarn lockfile and picks a different one
# on each listing. pgAdmin 4's web/yarn.lock lists react 18.3.1 AND 19.2.4: two listings
# of the unchanged folder gave 18.3.1 once and 19.2.4 the other time (28 Oct), so a CVE
# of the version left out was missed. The lockfiles Syft read are re-read here and the
# versions it dropped are added, in the same shape Syft writes.
YARN_LOCK_MAX_BYTES = 20 * 1024 * 1024
_YARN_LOCK_TYPE = "javascript-yarn-lock-entry"
_YARN_NAME = re.compile(r'^((?:@[^@/\s"]+/)?[^@\s"]+)@')
_YARN_VERSION = re.compile(r'^version:?\s+"?([^"\s]+)"?\s*$')


def parse_yarn_lock(text: str) -> set[tuple[str, str]]:
    """(name, version) of every entry of a yarn.lock, classic (v1) or Berry format.
    Workspace entries (version 0.0.0-use.local) are left out."""
    found: set[tuple[str, str]] = set()
    names: Optional[set[str]] = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            names = None
            head = line.rstrip()
            if head.endswith(":") and not head.startswith("__metadata"):
                names = {m.group(1) for d in head[:-1].split(",")
                         if (m := _YARN_NAME.match(d.strip().strip('"')))}
            continue
        if names and not line.startswith("    "):          # a top-level field of the entry
            m = _YARN_VERSION.match(line.strip())
            if m:
                if "use.local" not in m.group(1):
                    found.update((n, m.group(1)) for n in names)
                names = None
    return found


def _location(comp: dict[str, Any]) -> Optional[str]:
    props = {p.get("name"): p.get("value") for p in comp.get("properties") or [] if isinstance(p, dict)}
    if props.get("syft:package:metadataType") != _YARN_LOCK_TYPE:
        return None
    return props.get("syft:location:0:path")


def npm_purl(name: str, version: str) -> str:
    return f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='')}"


def yarn_lock_extras(components: list[dict[str, Any]], root: str) -> list[dict[str, Any]]:
    """The versions in the yarn.lock files Syft read under `root` that it left out of
    `components`, as CycloneDX components. A lockfile that cannot be read adds nothing."""
    have = {(str(c.get("name")), str(c.get("version"))) for c in components}
    added: list[dict[str, Any]] = []
    for rel in sorted({loc for c in components if (loc := _location(c))}):
        path = Path(root) / rel.lstrip("\\/")
        try:
            if path.stat().st_size > YARN_LOCK_MAX_BYTES:
                continue
            entries = parse_yarn_lock(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        for name, version in sorted(entries - have):
            have.add((name, version))
            purl = npm_purl(name, version)
            added.append({
                "bom-ref": f"{purl}?package-id=eagleeye-yarn", "type": "library",
                "name": name, "version": version, "purl": purl,
                "properties": [
                    {"name": "syft:package:foundBy", "value": "eagleeye-yarn-lock"},
                    {"name": "syft:package:language", "value": "javascript"},
                    {"name": "syft:package:type", "value": "npm"},
                    {"name": "syft:package:metadataType", "value": _YARN_LOCK_TYPE},
                    {"name": "syft:location:0:path", "value": rel},
                ],
            })
    return added


def _component_key(comp: dict[str, Any]) -> tuple[str, ...]:
    if comp.get("purl"):
        return ("purl", str(comp["purl"]).split("?")[0])
    return ("nv", str(comp.get("type")), str(comp.get("name")), str(comp.get("version")))


def merge_documents(docs: list[dict[str, Any]]) -> dict[str, Any]:
    """One CycloneDX document holding every distinct package of the parts. The
    operating-system component (which Grype uses to pick the distro's data) is kept;
    the per-folder 'file' root components and dependency graphs are dropped. Packages
    reused from the folder cache come without Syft's metadata, so it is taken from the
    first part that has it."""
    first = next((d for d in docs if d.get("metadata")), docs[0])
    components: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for doc in docs:
        for comp in doc.get("components") or []:
            if not isinstance(comp, dict) or comp.get("type") == "file":
                continue
            key = _component_key(comp)
            if key in seen:
                continue
            seen.add(key)
            components.append(comp)
    meta = dict(first.get("metadata") or {})
    meta.pop("component", None)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": first.get("specVersion", "1.6"),
        "version": 1,
        "metadata": meta,
        "components": components,
    }


def slim_document(doc: dict[str, Any]) -> dict[str, Any]:
    """What is uploaded: package facts only, no file paths or other Syft properties."""
    keep = ("type", "name", "version", "purl", "cpe", "licenses", "publisher", "group")
    meta = doc.get("metadata") or {}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": doc.get("specVersion", "1.6"),
        "version": 1,
        "metadata": {k: meta[k] for k in ("timestamp", "tools") if k in meta},
        "components": [{k: c[k] for k in keep if c.get(k)} for c in doc.get("components") or []],
    }


def run_grype(grype: str, doc: dict[str, Any], runner: Optional[Callable[[list[str], int], str]] = None,
              cancelled: Callable[[], bool] = lambda: False,
              waiting: Callable[[str], None] = log.info) -> dict[str, Any]:
    """Grype's JSON report for the SBOM document."""
    with tempfile.TemporaryDirectory(prefix="eagleeye-grype-") as tmp:
        sbom_path = Path(tmp) / "sbom.json"
        out_path = Path(tmp) / "grype.json"
        sbom_path.write_text(json.dumps(doc), encoding="utf-8")
        # Not -q: it hides Grype's own error lines too, and a failure then said only "exited
        # with code 1" (Ubuntu VM, 1 Nov: "database or disk is full" while unpacking its
        # first database). Without a terminal Grype writes just its log lines to stderr.
        cmd = [grype, f"sbom:{sbom_path}", "-o", f"json={out_path}"]
        if runner:
            return json.loads(runner(cmd, GRYPE_TIMEOUT))
        # Grype may download its database on this run too: one at a time per computer (GrypeDbLock)
        with GrypeDbLock(grype_db_dir(), cancelled, waiting):
            _run(cmd, GRYPE_TIMEOUT, cancelled, env=grype_env())
        return json.loads(out_path.read_text(encoding="utf-8", errors="replace"))


# ── Grype's vulnerability database (about 3 GB) ──
def grype_db_dir() -> Optional[Path]:
    """Where Grype keeps its vulnerability database: in the agent's machine folder when the agent runs
    with administrator rights (the service), else Grype's own default (the user's cache). Left to Grype,
    the service's copy went to its default for SYSTEM / root, which on Linux is /.cache (systemd starts
    root services without HOME), and each `sudo grype` by hand made another 3 GB copy in /root/.cache."""
    from .deps import is_admin
    from .machine import machine_dir
    return machine_dir() / "grype-db" if is_admin() else None


def _default_grype_dbs() -> list[Path]:
    """Where Grype put its database before the agent chose (to move it instead of downloading again)."""
    if sys.platform == "win32":
        # %LOCALAPPDATA%\cache\grype\db (`grype db status` on a Windows VM, 9 Nov); \grype\db kept for older Grype
        local = os.environ.get("LOCALAPPDATA")
        return [Path(local) / "cache" / "grype" / "db", Path(local) / "grype" / "db"] if local else []
    xdg = os.environ.get("XDG_CACHE_HOME")
    home = os.environ.get("HOME")
    paths = [Path(xdg) / "grype" / "db"] if xdg else []
    paths += [Path(home) / ".cache" / "grype" / "db"] if home else []
    return paths + [Path("/.cache/grype/db"), Path("/root/.cache/grype/db")]


def prepare_grype_db() -> Optional[Path]:
    """The database folder for Grype (made if missing), adopting a database already in Grype's default
    place once; None when Grype should use its default."""
    target = grype_db_dir()
    if target is None:
        return None
    if not target.exists():
        for old in _default_grype_dbs():
            try:
                if old.is_dir() and any(old.iterdir()):
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.move(str(old), str(target))
                    log.info("Moved Grype's vulnerability database from %s to %s", old, target)
                    break
            except OSError as exc:
                log.warning("Could not move Grype's database from %s (%s): it downloads a new one", old, exc)
    target.mkdir(parents=True, exist_ok=True)
    return target


class GrypeDbLock:
    """One Grype at a time on this computer: every agent on it (a staging and a production agent,
    28 Dec) shares the service's database folder, and Grype may download its 3 GB database on any
    run. Two downloading at once filled the Ubuntu VM's disk and left a 2.3 GB half-download behind.
    A lock file in the folder, held while Grype runs; once held, half-downloads left by an
    interrupted run (grype-db-download*) are removed, since no other Grype is writing then."""

    POLL = 2.0

    def __init__(self, folder: Optional[Path], cancelled: Callable[[], bool] = lambda: False,
                 waiting: Callable[[str], None] = log.info, timeout: float = 4 * 3600) -> None:
        self.folder, self.cancelled, self.waiting, self.timeout = folder, cancelled, waiting, timeout
        self._fh: Any = None

    def _try(self) -> bool:
        try:
            if sys.platform == "win32":
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def __enter__(self) -> "GrypeDbLock":
        if self.folder is None:                    # Grype's own folder of this user: nothing shared
            return self
        self.folder.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.folder / ".eagleeye-grype.lock", "a+")
        started, told = time.monotonic(), False
        while not self._try():
            if self.cancelled():
                self._close()
                raise SbomCancelled("cancelled while waiting for another agent's Grype")
            if time.monotonic() - started > self.timeout:
                self._close()
                raise SbomError("another EagleEye agent on this computer has been using Grype's database for hours")
            if not told:
                self.waiting("Another EagleEye agent on this computer is using Grype's database: waiting for it")
                told = True
            time.sleep(self.POLL)
        remove_partial_downloads(self.folder)
        return self

    def _close(self) -> None:
        if self._fh is not None:
            try:
                if sys.platform == "win32":
                    import msvcrt
                    self._fh.seek(0)
                    try:
                        msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
                self._fh.close()                     # closing also releases flock
            finally:
                self._fh = None

    def __exit__(self, *exc: Any) -> None:
        self._close()


def remove_partial_downloads(folder: Path) -> list[str]:
    """Grype's temporary download folders (grype-db-download<digits>) left by an interrupted update:
    up to 2-3 GB each, never reused. Only called while holding GrypeDbLock."""
    removed = []
    for p in folder.glob("grype-db-download*"):
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
            removed.append(p.name)
    if removed:
        log.info("Removed %d half-finished Grype database download(s) from %s", len(removed), folder)
    return removed


def grype_env() -> Optional[dict[str, str]]:
    """Grype's environment: ours, with its database folder (None: ours as it is)."""
    folder = prepare_grype_db()
    return None if folder is None else {**os.environ, "GRYPE_DB_CACHE_DIR": str(folder)}


# Grype refuses a database older than 5 days. Its own update before each check fails quietly (Ubuntu VM,
# 2 Dec: 1.2 GB free, and a new database is unpacked next to the old one), so a run showed only "the
# vulnerability database was built 1 week ago (max allowed age is 5 days)", every day.
GRYPE_DB_NEEDS_BYTES = 3 * 2 ** 30


def stale_grype_db(message: str) -> bool:
    """Grype could not use its database (too old, or missing after a failed update)."""
    return "max allowed age" in message or "failed to load vulnerability db" in message


def grype_free_space_note() -> str:
    """' (only 1.2 GB free in /var/lib/eagleeye/grype-db: ...)' when too little space to update; else ''."""
    folder = grype_db_dir()
    where = folder if folder is not None and folder.exists() else Path(tempfile.gettempdir())
    try:
        free = shutil.disk_usage(where).free
    except OSError:
        return ""
    if free >= GRYPE_DB_NEEDS_BYTES:
        return ""
    return (f" (only {free / 2 ** 30:.1f} GB free in {where}; updating Grype's database needs about 3 GB: "
            "free some disk space on this computer)")


def update_grype_db(grype: str, cancelled: Callable[[], bool] = lambda: False) -> Optional[str]:
    """`grype db update` once, to see why its own update failed: None when it worked, else the reason.
    Under GrypeDbLock: another agent on this computer may be updating it already (then this one
    waits, and its own update finds the database current)."""
    try:
        with GrypeDbLock(grype_db_dir(), cancelled):
            _run([grype, "db", "update"], GRYPE_TIMEOUT, cancelled, env=grype_env())
        return None
    except SbomCancelled:
        raise
    except (SbomError, OSError) as exc:
        return f"{exc}{grype_free_space_note()}"


def grype_db_summary() -> tuple[bool, str]:
    """(downloaded, a sentence) for the window's Setup page."""
    folder = grype_db_dir()
    if folder is None:
        return False, "in Grype's own folder of this user"
    files = [f for f in folder.rglob("*") if f.is_file()] if folder.is_dir() else []
    if not files:
        return False, f"not downloaded yet: Grype fetches it (about 3 GB) at the first SBOM, into {folder}"
    size = sum(f.stat().st_size for f in files) / 2 ** 30
    newest = datetime.fromtimestamp(max(f.stat().st_mtime for f in files))
    return True, f"{size:.1f} GB, updated {newest:%d %b %Y}, in {folder}"


# ── Grype report → findings for /sboms/ingest-cve ──
def _best_cvss(*vulns: dict[str, Any]) -> float:
    best = 0.0
    for v in vulns:
        for entry in v.get("cvss") or []:
            try:
                best = max(best, float((entry.get("metrics") or {}).get("baseScore") or 0))
            except (TypeError, ValueError):
                pass
    return best


def findings_from_grype(report: dict[str, Any]) -> list[dict[str, Any]]:
    """One finding per (CVE, package). Grype often matches a GitHub advisory (GHSA-...)
    whose CVE is in relatedVulnerabilities; the CVE is used so EPSS and CISA KEV can
    match it, and the advisory ID is kept alongside."""
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for match in report.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        related = match.get("relatedVulnerabilities") or []
        art = match.get("artifact") or {}
        vid = str(vuln.get("id") or "")
        if not vid or not art.get("name"):
            continue
        cve = vid if vid.startswith("CVE-") else next(
            (str(r.get("id")) for r in related if str(r.get("id") or "").startswith("CVE-")), vid)
        epss = next((e.get("epss") for e in vuln.get("epss") or [] if e.get("cve") == cve), None)
        cwes = sorted({str(c.get("cwe")) for c in vuln.get("cwes") or [] if c.get("cwe")})
        description = vuln.get("description") or next((r.get("description") for r in related if r.get("description")), "")
        finding = {
            "cve_id": cve,
            "advisory_id": vid if vid != cve else None,
            "severity": vuln.get("severity") or "Unknown",
            "description": (description or "")[:500],
            "cvss_base_score": _best_cvss(vuln, *related),
            "epss": float(epss) if isinstance(epss, (int, float)) else None,
            "package_name": str(art.get("name"))[:255],
            "package_version": str(art.get("version") or "")[:100],
            "package_type": str(art.get("type") or "")[:40] or None,
            "source_name": source_name(art),
            "fix_versions": [str(v) for v in (vuln.get("fix") or {}).get("versions") or []][:10],
            "cwe_ids": cwes[:10],
        }
        key = (finding["cve_id"], finding["package_name"], finding["package_version"])
        if key not in by_key or finding["cvss_base_score"] > by_key[key]["cvss_base_score"]:
            by_key[key] = finding
    return list(by_key.values())


def _purl_qualifier(purl: str, name: str) -> Optional[str]:
    if "?" not in purl:
        return None
    for part in purl.split("?", 1)[1].split("#", 1)[0].split("&"):
        key, _, value = part.partition("=")
        if key == name and value:
            return unquote(value)
    return None


def source_name(art: dict[str, Any]) -> Optional[str]:
    """The source package a distribution package was built from (Debian/Ubuntu `upstream`):
    bpftool, linux-perf and linux-modules-7.0.0-48-generic all come from `linux`, and one
    upgrade of the source fixes them together. None for packages that are their own source."""
    for up in art.get("upstreams") or []:
        if isinstance(up, dict) and up.get("name"):
            return str(up["name"])[:255]
    upstream = _purl_qualifier(str(art.get("purl") or ""), "upstream")
    return upstream.split("@", 1)[0][:255] if upstream else None


# ── what dpkg says a package installed (Debian/Ubuntu only) ──
DPKG_INFO = Path("/var/lib/dpkg/info")
# What a package that installs nothing but its documentation lists (dpkg -L)
_DOC_ONLY = ("/.", "/usr", "/usr/share", "/usr/share/doc", "/usr/share/lintian", "/usr/share/lintian/overrides")
_DIST_PACKAGES = "/python3/dist-packages/"


class DpkgFiles:
    """The file lists of the installed Debian packages (/var/lib/dpkg/info/<package>[:arch].list),
    read once. Empty on a computer without dpkg, so everything it answers is "unknown"."""

    def __init__(self, info_dir: Path = DPKG_INFO) -> None:
        self.info_dir = info_dir
        self._lists: Optional[dict[str, list[str]]] = None
        self._dist_owner: Optional[dict[str, str]] = None

    def lists(self) -> dict[str, list[str]]:
        if self._lists is None:
            self._lists = {}
            try:
                paths = sorted(self.info_dir.glob("*.list"))
            except OSError:
                paths = []
            for path in paths:
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                self._lists[path.stem.split(":", 1)[0]] = [ln.strip() for ln in lines if ln.strip()]
        return self._lists

    def doc_only(self, package: str) -> bool:
        """The package installs only documentation: a meta or transitional package such as
        Ubuntu 26.04's `coreutils`, whose tools come from rust-coreutils. Its CVEs cannot apply."""
        files = self.lists().get(package)
        return files is not None and all(p in _DOC_ONLY or p.startswith("/usr/share/doc/") for p in files)

    def owner(self, path: str) -> Optional[str]:
        """The package that installed a file under a python3/dist-packages folder (the distribution's own Python modules)."""
        if self._dist_owner is None:
            self._dist_owner = {p: pkg for pkg, files in self.lists().items() for p in files if _DIST_PACKAGES in p}
        i = path.find(_DIST_PACKAGES)
        if i < 0:
            return None
        rel = "/usr/lib" + path[i:]
        while rel and _DIST_PACKAGES in rel:
            if rel in self._dist_owner:
                return self._dist_owner[rel]
            rel = rel.rsplit("/", 1)[0]
        return None


def _prop(comp: dict[str, Any], name: str) -> Optional[str]:
    for p in comp.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == name:
            return str(p.get("value") or "") or None
    return None


def attribute_findings(findings: list[dict[str, Any]], doc: dict[str, Any],
                       dpkg: Optional[DpkgFiles] = None) -> list[dict[str, Any]]:
    """Findings as they belong to this computer's packages, with what dpkg knows:

    - a meta package that installs only documentation has no code a CVE could be in: its
      findings are left out (Ubuntu 26.04 `coreutils`, two CVEs, fixed in a GNU coreutils
      that is not installed);
    - a Python package in the distribution's dist-packages folder is the Debian package that
      installed it (pyjwt 2.10.1 is python3-jwt): its findings are reported under that package
      and its source, without the PyPI fix version, which pip cannot apply to a module dpkg
      manages. Before this the same files raised two alerts, one with a fix nobody could install.

    Everything else is returned as it is. A computer without dpkg changes nothing."""
    dpkg = dpkg or DpkgFiles()
    if not dpkg.lists():
        return findings
    debs = {str(c.get("name")): c for c in doc.get("components") or []
            if isinstance(c, dict) and str(c.get("purl") or "").startswith("pkg:deb/")}
    python_at: dict[tuple[str, str], str] = {}
    for c in doc.get("components") or []:
        if isinstance(c, dict) and str(c.get("purl") or "").startswith("pkg:pypi/"):
            where = _prop(c, "syft:location:0:path")
            if where:
                python_at[(str(c.get("name")).lower(), str(c.get("version")))] = where
    by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    for f in findings:
        if f.get("package_type") == "deb" and dpkg.doc_only(str(f.get("package_name"))):
            continue
        if f.get("package_type") == "python":
            where = python_at.get((str(f.get("package_name")).lower(), str(f.get("package_version"))))
            owner = dpkg.owner(where) if where else None
            deb = debs.get(owner) if owner else None
            if deb is not None:
                f = {**f, "package_type": "deb", "package_name": owner, "package_version": str(deb.get("version") or ""),
                     "source_name": source_name({"purl": deb.get("purl")}) or owner, "fix_versions": []}
        key = (f["cve_id"], f["package_name"], f["package_version"])
        if key not in by_key or (f.get("cvss_base_score") or 0) > (by_key[key].get("cvss_base_score") or 0):
            by_key[key] = f
    return list(by_key.values())

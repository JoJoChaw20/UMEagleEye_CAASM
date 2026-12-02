"""One ranking for a host's name, whatever produced the candidates.

Candidates come best source first (later: SMB/NTLM computer name, NetBIOS, then what passive
listening heard; now: reverse DNS). A platform default such as "Android" or "iPhone"
(hostnames.is_generic_hostname) ranks below any specific name, and Docker-internal names
are dropped, the same rules the Nmap stage and the passive enrichment apply.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any, Callable, Iterable, Optional

from ..hostnames import is_generic_hostname


def usable(name: Optional[str]) -> Optional[str]:
    name = (name or "").strip().rstrip(".")
    if not name or "docker.internal" in name or name.startswith("docker"):
        return None
    return name


def pick_name(candidates: Iterable[tuple[Optional[str], str]]) -> tuple[Optional[str], Optional[str]]:
    """(name, source): the first specific name, else the first default one, else (None, None)."""
    usable_ones = [(n, src) for raw, src in candidates if (n := usable(raw))]
    for name, src in usable_ones:
        if not is_generic_hostname(name):
            return name, src
    return usable_ones[0] if usable_ones else (None, None)


_OWN: dict[str, Any] = {}


def _own_identity() -> tuple[str, set[str]]:
    """This computer's name and addresses (asked once)."""
    if not _OWN:
        name = socket.gethostname().lower()
        try:
            addrs = {str(i[4][0]) for i in socket.getaddrinfo(socket.gethostname(), None)}
        except OSError:
            addrs = set()
        _OWN.update(name=name, addrs=addrs)
    return _OWN["name"], _OWN["addrs"]


def reverse_name(ip: str, lookup: Callable[[str], str] = lambda ip: socket.gethostbyaddr(ip)[0],
                 own: Optional[tuple[str, set[str]]] = None) -> Optional[str]:
    """The reverse-DNS name of `ip`, or None. Windows answers an address with no DNS record with THIS
    computer's own name (lab PC, 2 Dec: five GNS3 PCs behind a router all named JOJOCHAW), so this
    computer's name for an address that is not its own is no answer."""
    try:
        name = lookup(ip)
    except (OSError, UnicodeError):
        return None
    if not name or name == ip:
        return None
    me, mine = own or _own_identity()
    if name.split(".")[0].lower() == me.split(".")[0] and ip not in mine:
        return None
    return name


def _reverse(ip: str) -> Optional[str]:
    return reverse_name(ip)


def reverse_dns(ips: Iterable[str], workers: int = 32, budget: float = 8.0) -> dict[str, str]:
    """ip -> name from reverse DNS, asked once per address. The whole batch gets `budget`
    seconds: a resolver that hangs on one address must not stall the scan."""
    ips = list(ips)
    if not ips:
        return {}
    pool = ThreadPoolExecutor(max_workers=min(workers, len(ips)), thread_name_prefix="rdns")
    futures = {pool.submit(_reverse, ip): ip for ip in ips}
    done, _pending = wait(futures, timeout=budget)
    pool.shutdown(wait=False, cancel_futures=True)
    return {futures[f]: n for f in done if (n := usable(f.result()))}

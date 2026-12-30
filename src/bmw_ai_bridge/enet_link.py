"""Detects that nobody answers at an ENET address, so that read tools stop at the first probe."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any

_ENET_INTERFACES = frozenset({"", "ENET", "ETHERNET", "DOIP"})
_GATEWAY_PORTS = (6801, 13400)  # HSFZ diagnostics and DoIP: the ports the worker names to EDIABAS
_CONNECT_TIMEOUT_S = 2.0


class VehicleUnreachableError(RuntimeError):
    """No vehicle gateway accepts a connection at the given address; nothing was sent to a vehicle."""


def _accepts_tcp(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=_CONNECT_TIMEOUT_S):
            return True
    except OSError:
        return False


class EnetLinkWatch:
    """Looks at the replies of one read-only session until it is known whether a gateway is there.

    Without a gateway EDIABAS waits 4 to 12 s and answers IFH-0063 to every job, which adds up to minutes over the usual
    40 probes. The port check runs only after such a reply, so a car that answers never sees an additional connection,
    and an IFH-0063 from a reachable gateway (an SGBD that does not fit the bus) changes nothing.
    """

    def __init__(self, interface: str, target: str) -> None:
        host, _, port = (target or "").strip().partition(":")
        self._host = host
        self._ports = (int(port),) if port.isascii() and port.isdigit() and 0 < int(port) < 65536 else _GATEWAY_PORTS
        self._decided = not host or (interface or "").strip().upper() not in _ENET_INTERFACES

    def check(self, res: Any) -> None:
        """Raises `VehicleUnreachableError` when `res` failed on the link and no gateway port accepts a connection."""
        if self._decided or not isinstance(res, dict):
            return
        if res.get("ok"):
            self._decided = True
            return
        error = str(res.get("error_text") or res.get("error") or "")
        if "IFH-0063" not in error.upper():
            return
        self._decided = True
        with ThreadPoolExecutor(max_workers=len(self._ports)) as pool:
            reachable = any(pool.map(lambda port: _accepts_tcp(self._host, port), self._ports))
        if not reachable:
            raise VehicleUnreachableError(
                f"No vehicle gateway answers at {self._host} (TCP {'/'.join(map(str, self._ports))} closed; EDIABAS: {error}). "
                "Nothing was sent to a vehicle."
            )

"""A read tool stops at the first probe when nobody answers at the ENET address."""

from __future__ import annotations

import json
import socket
from collections.abc import Iterator
from typing import Any

import pytest

from bmw_ai_bridge import enet_link
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.enet_link import EnetLinkWatch, VehicleUnreachableError
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server

NO_LINK = {"ok": False, "error_code": 213, "error_text": "IFH-0063: INVALID BUS CONFIGURATION"}
NOT_FITTED = {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
IP = "169.254.99.99"


@pytest.fixture
def asked(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    ports: list[int] = []
    monkeypatch.setattr(enet_link, "_accepts_tcp", lambda _host, port: bool(ports.append(port)))
    return ports


def test_an_unreachable_gateway_is_named(asked: list[int]) -> None:
    with pytest.raises(VehicleUnreachableError, match=IP):
        EnetLinkWatch("ENET", IP).check(NO_LINK)
    assert sorted(asked) == [6801, 13400]


@pytest.mark.parametrize(
    ("interface", "target", "replies"),
    [
        ("ENET", IP, [{"ok": True}, NO_LINK]),  # a car that answered once is there
        ("ENET", IP, [NOT_FITTED]),  # a gateway spoke, only this ECU is missing
        ("ENET", "", [NO_LINK]),  # EDIABAS uses its own configured address
        ("STD:OBD", "COM3", [NO_LINK]),
        ("ICOM", IP, [NO_LINK]),
    ],
)
def test_no_extra_connection_in_any_other_case(asked: list[int], interface: str, target: str, replies: list[dict[str, Any]]) -> None:
    watch = EnetLinkWatch(interface, target)
    for reply in replies:
        watch.check(reply)
    assert asked == []


def test_a_reachable_gateway_keeps_the_probes_running() -> None:
    with socket.create_server(("127.0.0.1", 0)) as gateway:
        watch = EnetLinkWatch("ENET", f"127.0.0.1:{gateway.getsockname()[1]}")
        watch.check(NO_LINK)
    watch.check(NO_LINK)  # decided: not asked again, although the port is closed by now


@pytest.fixture
def orch(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> Iterator[ExecutionOrchestrator]:
    o = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(o.arbiter, "external_bus_state", lambda *_a, **_kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(o.ista_net, "ediabas_end", lambda: {"ok": True, "released": True})
    yield o
    o.close()


@pytest.mark.parametrize(
    ("tool", "hint"),
    [
        ("vehicle_connect", {}),
        ("vehicle_connect", {"series_hint": "F48"}),
        ("vehicle_health_report", {}),
        ("vehicle_health_report", {"model_filter": "F48"}),
        ("vehicle_pre_purchase_audit", {}),
        ("ista_vehicle_test", {}),
    ],
)
def test_read_tools_give_up_after_one_job(
    cfg: BridgeConfig, orch: ExecutionOrchestrator, monkeypatch: pytest.MonkeyPatch, asked: list[int], tool: str, hint: dict[str, str]
) -> None:
    jobs: list[Any] = []

    def call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        if cmd != "ediabas_job":
            return {"ok": True}
        jobs.append(params)
        return dict(NO_LINK)

    monkeypatch.setattr(orch.ista_net, "call", call)
    fn = create_server(cfg, orchestrator=orch)._tool_manager._tools[tool].fn
    out = json.loads(fn(interface="ENET", enet_ip=IP, **hint))
    assert (out["ok"], out["error_code"], len(jobs)) == (False, "ERR_VEHICLE_UNREACHABLE", 1), out
    status = orch.arbiter.status()
    assert status["locked"] is False and status["unresolved_operation"] is None

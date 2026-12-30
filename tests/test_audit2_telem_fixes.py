"""Second audit, telemetry and diagnosis zone: findings A01-A07, E01, E02, E04, E05."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterator

import pytest

import bmw_ai_bridge.diagnostics.enrichment as enrichment_mod
from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.diagnostics import (
    AuditVerdictBuilder,
    EdiabasScanner,
    VehicleFacts,
    assess_powertrain_coverage,
    classify_powertrain_topology,
)
from bmw_ai_bridge.diagnostics.scanner import extract_ecu_physical_identity, project_decoded_dtc
from bmw_ai_bridge.mcp_helpers.responses import collect_ediabas_vin_candidates
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.health_audit_helpers import (
    evaluate_health_report_vin_consistency,
    evaluate_psdz_forensics_result,
    finalize_prepurchase_verdict,
)
from bmw_ai_bridge.server_helpers.prepurchase_helpers import count_independent_vin17_sources
from bmw_ai_bridge.server_helpers.vin_telemetry import classify_gear_evidence

VIN_ICE = "WBXHT3301PCH12345"  # F48 X1 xDrive28i, B48
VIN_PHEV = "WBA71FJ01PCH12345"  # G60 530e, B48
VIN_BEV = "WBY11CF03PCH12345"  # I20 iX xDrive40, no combustion engine
VIN_UNKNOWN = "WBAZZZZ02PCH12345"  # typekey not in any table
FOREIGN_VIN = "WBXHT3304PCH54321"
IP = "169.254.10.20"
NOT_FITTED = {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
OKAY = {"JOB_STATUS": "OKAY"}
TYPEKEYS = {
    "HT33": {"chassis": "F48", "model": "X1 xDrive28i", "engine": "B48A20O0"},
    "71FJ": {"chassis": "G60", "model": "530e", "engine": "B48"},
    "11CF": {"chassis": "I20", "model": "iX xDrive40", "engine": "-"},
}


def _ok(*rows: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"ok": True, "is_broadcast": False, "sets": [dict(OKAY), *rows], **extra}


class _Car:
    """Synthetic EDIABAS vehicle: `ecus` maps group -> (PRG, address); `jobs` overrides single (group, job[, arg]) replies."""

    def __init__(self, ecus: dict[str, tuple[str, Any]], jobs: dict[tuple[str, ...], Any] | None = None) -> None:
        self.ecus = ecus
        self.jobs = dict(jobs or {})
        self.calls: list[tuple[str, str, str]] = []

    def call(self, cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True, "interface": "ENET"}
        sgbd, job, arg = str(p.get("sgbd") or "").lower(), str(p.get("job") or ""), str(p.get("args") or "")
        self.calls.append((sgbd, job, arg))
        for key in ((sgbd, job, arg), (sgbd, job), ("*", job)):
            if key in self.jobs:
                reply = self.jobs[key]
                return reply() if callable(reply) else reply
        if job == "IDENT_FUNKTIONAL":
            return _ok({"VARIANTE": "F01"}) if sgbd == "f01" else dict(NOT_FITTED)
        if sgbd not in self.ecus and sgbd not in {prg.lower() for prg, _ in self.ecus.values()}:
            return dict(NOT_FITTED)
        if job == "IDENT":
            prg, addr = self.ecus[sgbd]
            return _ok({"VARIANTE": prg, "ID_SG_ADR": addr})
        if job == "FS_LESEN":
            return _ok()
        return {"ok": False, "error_text": "SYS-0010: JOB NOT FOUND"}


F48 = {
    "g_cas": ("BDC_BODY1", 0x40),
    "g_kombi": ("KOMBI_F48", 0x60),
    "g_dsc": ("DSC_F48", 0x29),
    "g_airbag": ("ACSM4I", 0x01),
    "g_motor": ("MEVD17_2", 0x12),
}
VOLT = ("g_cas", "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30L1")
RPM1 = ("g_motor", "STATUS_LESEN", "ARG;INMOT")
RPM2 = ("g_motor2", "STATUS_LESEN", "ARG;INMOT")
VIN_JOB = ("g_cas", "STATUS_FAHRGESTELLNUMMER")


def _volts(v: float) -> dict[str, Any]:
    return _ok({"STAT_SPANNUNG_KLEMME_30L1_WERT": v, "STAT_SPANNUNG_KLEMME_30L1_EINH": "V"})


def _rpm(v: float) -> dict[str, Any]:
    return _ok({"STAT_MOTORDREHZAHL_WERT": v, "STAT_MOTORDREHZAHL_EINH": "1/min"})


def _vin(v: str, **extra: Any) -> dict[str, Any]:
    return _ok({"STAT_FGNR17_WERT": v}, **extra)


@pytest.fixture
def bridge(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[_Car], tuple[ExecutionOrchestrator, dict[str, Any]]]]:
    cfg.safety.require_golden_backup = False
    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda *_a, **_kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.ista_kb, "_ocm_store", SimpleNamespace(lookup_typekey=TYPEKEYS.get), raising=False)
    tools = {name: t.fn for name, t in create_server(cfg, orchestrator=orch)._tool_manager._tools.items()}

    def _start(car: _Car) -> tuple[ExecutionOrchestrator, dict[str, Any]]:
        monkeypatch.setattr(orch.ista_net, "call", car.call)
        return orch, tools

    yield _start
    orch.close()


@pytest.fixture
def arb(tmp_path: Path) -> VehicleBusArbiter:
    return VehicleBusArbiter(mutex_name=f"Local\\BmwAiBridge_{tmp_path.name}", state_file=tmp_path / "bus.json")


def _report(tools: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return json.loads(tools["vehicle_health_report"](interface="ENET", enet_ip=IP, scan_mode="f48_groups", **kw))


def _connect(tools: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return json.loads(tools["vehicle_connect"](interface="ENET", enet_ip=IP, **kw))


def _seed(arb: VehicleBusArbiter, vin: str = VIN_ICE, **kw: Any) -> None:
    arb.record_vehicle_context(
        **{
            "vin": vin, "interface": "ENET", "target_ip": IP, "voltage_v": 13.8, "rpm": 0.0,
            "vehicle_speed_kmh": 0.0, "gear_position": "P", "telemetry_source": "live_ediabas", **kw,
        }
    )


# --- A01 -------------------------------------------------------------------------------------------------------------


def test_a01_failed_dtc_scan_does_not_leave_older_favourable_samples(bridge: Any) -> None:
    car = _Car(F48, {VIN_JOB: _vin(VIN_ICE), VOLT: _volts(11.4), RPM1: _rpm(820.0), ("*", "FS_LESEN"): {"ok": False, "error_text": "ERROR_ECU_BUSY"}})
    orch, tools = bridge(car)
    speed_mono = time.monotonic() - 4.0
    _seed(orch.arbiter, speed_measured_mono=speed_mono, gear_measured_mono=speed_mono, discovered_ecus={"g_egs": "GSB231"}, has_egs=True)

    rep = _report(tools)
    assert rep["ok"] is False and rep["scan_status"] == "dtc_read_failed"
    ctx = orch.arbiter.get_fresh_context(vin=VIN_ICE)
    assert ctx["voltage_v"] == 11.4 and ctx["rpm"] == 820.0
    # Speed and gear were not measured again: they stay, with their own age. Known equipment stays too.
    assert orch.arbiter.last_vehicle()["speed_updated_mono"] == speed_mono
    assert orch.arbiter.last_vehicle()["gear_updated_mono"] == speed_mono
    assert ctx["gear_position"] == "P" and ctx["has_egs"] is True and "g_egs" in ctx["discovered_ecus"]


@pytest.mark.parametrize("failure", ["exception", "no_reading", "init"])
def test_a01_interrupted_refresh_leaves_no_evidence(bridge: Any, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    def _boom() -> dict[str, Any]:
        raise RuntimeError("worker pipe closed")

    car = _Car(F48, {VIN_JOB: _vin(VIN_ICE)})
    if failure == "exception":
        car.jobs.update({VOLT: _volts(11.4), ("*", "FS_LESEN"): _boom})
    orch, tools = bridge(car)
    if failure == "init":
        monkeypatch.setattr(orch.ista_net, "call", lambda *_a, **_kw: {"ok": False, "error_text": "NET-0012"})
    _seed(orch.arbiter)
    _report(tools)
    ctx = orch.arbiter.get_fresh_context(vin=VIN_ICE)
    assert "voltage_v" not in ctx and "rpm" not in ctx


def test_a01_complete_report_publishes_its_samples(bridge: Any) -> None:
    orch, tools = bridge(_Car(F48, {VIN_JOB: _vin(VIN_ICE), VOLT: _volts(13.6), RPM1: _rpm(0.0)}))
    assert _report(tools)["ok"] is True
    ctx = orch.arbiter.get_fresh_context(vin=VIN_ICE)
    assert ctx["voltage_v"] == 13.6 and ctx["rpm"] == 0.0


# --- A02 -------------------------------------------------------------------------------------------------------------


def test_a02_second_dme_found_during_scan_voids_single_bank_zero(bridge: Any) -> None:
    answers = iter([dict(NOT_FITTED)])
    late_ident = lambda: next(answers, _ok({"VARIANTE": "MEVD17_2B", "ID_SG_ADR": 0x13}))  # noqa: E731
    car = _Car(
        {**F48, "g_motor2": ("MEVD17_2B", 0x13)},
        {VIN_JOB: _vin(VIN_UNKNOWN), VOLT: _volts(13.6), RPM1: _rpm(0.0), ("g_motor2", "IDENT"): late_ident},
    )
    orch, tools = bridge(car)
    rep = json.loads(tools["vehicle_health_report"](interface="ENET", enet_ip=IP, scan_mode="groups"))
    assert rep["dual_dme"] is True and rep["rpm"] is None
    ctx = orch.arbiter.get_fresh_context(vin=VIN_UNKNOWN)
    assert ctx["dual_dme"] is True and "rpm" not in ctx and ctx["voltage_v"] == 13.6


def test_a02_arbiter_rules_for_dual_dme_zero(arb: VehicleBusArbiter) -> None:
    now = time.monotonic()
    # Topology learned by a metadata-only update after a one-bank zero.
    _seed(arb, rpm_bank1_measured_mono=now)
    assert arb.get_fresh_context(vin=VIN_ICE)["rpm"] == 0.0
    arb.record_vehicle_context(vin=VIN_ICE, interface="ENET", target_ip=IP, discovered_ecus={"g_motor": "a", "g_motor2": "b"})
    assert "rpm" not in arb.get_fresh_context(vin=VIN_ICE)
    # Positive RPM from one bank still blocks.
    _seed(arb, rpm=750.0, rpm_bank1_measured_mono=now)
    assert arb.get_fresh_context(vin=VIN_ICE)["rpm"] == 750.0
    # A later one-bank zero must not turn "running" into "off".
    _seed(arb, rpm=0.0)
    assert "rpm" not in arb.get_fresh_context(vin=VIN_ICE)
    # Two confirmed zeros count from the older one, and a one-bank gauge sample neither replaces nor refreshes them.
    _seed(arb, rpm_bank1_measured_mono=now - 6.0, rpm_bank2_measured_mono=now - 1.0)
    _seed(arb, rpm=0.0)
    ctx = arb.get_fresh_context(vin=VIN_ICE)
    assert ctx["rpm"] == 0.0 and ctx["rpm_age_s"] >= 6.0
    # A conflict is lifted only by a zero from both banks.
    _seed(arb, rpm=None, rpm_conflict="dual_dme_mismatch(bank1=0.0,bank2=700.0)")
    _seed(arb, rpm=0.0)
    assert arb.get_fresh_context(vin=VIN_ICE)["rpm_conflict"]
    _seed(arb, rpm_bank1_measured_mono=now, rpm_bank2_measured_mono=now)
    ctx = arb.get_fresh_context(vin=VIN_ICE)
    assert ctx["rpm"] == 0.0 and "rpm_conflict" not in ctx


def test_a02_single_dme_zero_is_unaffected(arb: VehicleBusArbiter) -> None:
    _seed(arb, dual_dme=False)
    assert arb.get_fresh_context(vin=VIN_ICE)["rpm"] == 0.0


# --- A03 -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("interface", "target"), [("ENET", "169.254.99.1"), ("DCAN", "COM5"), ("DCAN", "")])
def test_a03_channel_change_drops_samples_but_keeps_equipment(arb: VehicleBusArbiter, interface: str, target: str) -> None:
    _seed(arb, has_egs=True, discovered_ecus={"g_egs": "GSB231"})
    arb.record_vehicle_context(vin=VIN_ICE, interface=interface, target_ip=target)
    ctx = arb.get_fresh_context(vin=VIN_ICE)
    assert not {"voltage_v", "rpm", "vehicle_speed_kmh", "gear_position"} & set(ctx)
    assert ctx["has_egs"] is True and ctx["discovered_ecus"] == {"g_egs": "GSB231"}


def test_a03_same_channel_keeps_samples_and_their_time(arb: VehicleBusArbiter) -> None:
    stamp = time.monotonic() - 5.0
    _seed(arb, voltage_measured_mono=stamp, rpm_measured_mono=stamp, speed_measured_mono=stamp, gear_measured_mono=stamp)
    arb.record_vehicle_context(vin=VIN_ICE, interface="ethernet", target_ip=IP, architecture="BN2020_F_G_I")
    kept = arb.last_vehicle()
    assert {kept[f"{k}_updated_mono"] for k in ("voltage", "rpm", "speed", "gear")} == {stamp}


def test_a03_channel_change_does_not_lift_a_blocking_conflict(arb: VehicleBusArbiter) -> None:
    _seed(arb, gear_position="", gear_conflict=["P", "D"])
    arb.record_vehicle_context(vin=VIN_ICE, interface="ENET", target_ip="169.254.99.1")
    assert arb.get_fresh_context(vin=VIN_ICE)["gear_conflict"] == "D,P"


# --- A04 -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("tool", ["vehicle_connect", "vehicle_health_report"])
def test_a04_slow_reply_counts_towards_sample_age(bridge: Any, monkeypatch: pytest.MonkeyPatch, tool: str) -> None:
    clock = {"skew": 0.0}
    real = time.monotonic
    requested: dict[str, float] = {}

    def _slow(name: str, reply: dict[str, Any]) -> Callable[[], dict[str, Any]]:
        def _run() -> dict[str, Any]:
            requested[name] = time.monotonic()
            clock["skew"] += 7.0  # the reply arrives seven seconds after the request
            return reply

        return _run

    car = _Car(
        {**F48, "g_egs": ("GSB231", 0x18)},
        {
            VIN_JOB: _vin(VIN_ICE),
            VOLT: _slow("voltage", _volts(13.6)),
            RPM1: _slow("rpm", _rpm(0.0)),
            ("g_dsc", "STATUS_LESEN", "ARG;GESCHWINDIGKEIT_RAD"): _slow("speed", _ok({"STAT_GESCHWINDIGKEIT_RAD_WERT": 0.0, "STAT_GESCHWINDIGKEIT_RAD_EINH": "km/h"})),
            ("g_egs", "STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"): _slow("gear", _ok({"STAT_WAEHLHEBEL_STELLUNG_TEXT": "P"})),
        },
    )
    orch, tools = bridge(car)
    monkeypatch.setattr(time, "monotonic", lambda: real() + clock["skew"])
    names = ("voltage", "rpm", "speed", "gear") if tool == "vehicle_connect" else ("voltage", "rpm")
    _connect(tools) if tool == "vehicle_connect" else _report(tools)
    for name in names:
        assert orch.arbiter.last_vehicle()[f"{name}_updated_mono"] <= requested[name], name


# --- A05 / A06 -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rows", "best", "full_conflict", "suffix_conflict"),
    [
        ([{"FGNR17": VIN_ICE, "CPS_VIN7": VIN_ICE[-7:]}], VIN_ICE, False, False),
        ([{"FGNR17": VIN_ICE}, {"FGNR17": VIN_ICE}], VIN_ICE, False, False),
        ([{"FGNR17": VIN_ICE, "CPS_VIN7": FOREIGN_VIN[-7:]}], "", False, True),
        ([{"CPS_VIN7": VIN_ICE[-7:]}, {"CPS_VIN7": FOREIGN_VIN[-7:]}], "", False, True),
        ([{"FGNR17": VIN_ICE}, {"FGNR17": FOREIGN_VIN}], "", True, False),
        ([{"CPS_VIN7": VIN_ICE[-7:]}], VIN_ICE[-7:], False, False),
    ],
)
def test_a05_vin_candidate_agreement(rows: list[dict[str, Any]], best: str, full_conflict: bool, suffix_conflict: bool) -> None:
    info = collect_ediabas_vin_candidates(_ok(*rows))
    assert (info["best_vin"], info["vin_conflict"], info["vin_suffix_conflict"]) == (best, full_conflict, suffix_conflict)
    # A short VIN never becomes a verified one.
    assert info["verified_vin"] == (best if len(best) == 17 else "")


@pytest.mark.parametrize("loss", [{"unread_sets_count": 1}, {"read_incomplete": True}, {"data_loss": True}, {"job_status": "MISSING_JOB_STATUS"}])
def test_a06_incomplete_read_is_an_observation_not_a_verification(loss: dict[str, Any]) -> None:
    info = collect_ediabas_vin_candidates(_vin(VIN_ICE, **loss))
    assert info["best_vin"] == VIN_ICE and info["verified_vin"] == "" and info["read_complete"] is False
    assert collect_ediabas_vin_candidates(_vin(VIN_ICE))["verified_vin"] == VIN_ICE


def test_a05_connect_and_report_refuse_foreign_suffix(bridge: Any) -> None:
    mixed = _ok({"STAT_FGNR17_WERT": VIN_ICE, "CPS_VIN7": FOREIGN_VIN[-7:]})
    orch, tools = bridge(_Car(F48, {VIN_JOB: mixed, VOLT: _volts(13.6), RPM1: _rpm(0.0)}))
    for res in (_connect(tools), _report(tools)):
        assert res["ok"] is False and res["error_code"] == "ERR_VIN_MISMATCH" and res["vin_suffix_conflict"] is True
        assert orch.arbiter.get_fresh_context() == {}


def test_a06_connect_verifies_only_from_a_complete_read(bridge: Any) -> None:
    partial = _vin(VIN_ICE, unread_sets_count=1)
    car = _Car(F48, {VIN_JOB: partial, VOLT: _volts(13.6), RPM1: _rpm(0.0)})
    orch, tools = bridge(car)
    res = _connect(tools)
    assert res["vin_verified_from_vehicle"] is False and res["vin_source"] == "none" and res["vin_incomplete_reads"]
    assert orch.arbiter.get_fresh_context(vin=VIN_ICE) == {}

    car.jobs[("g_cas", "CPS_LESEN")] = _ok({"CPS_VIN17": VIN_ICE})
    res = _connect(tools)
    assert res["vin"] == VIN_ICE and res["vin_verified_from_vehicle"] is True and "vin_incomplete_reads" not in res

    # The incomplete read still counts against a different VIN read later, or given as a hint.
    car.jobs[("g_cas", "CPS_LESEN")] = _ok({"CPS_VIN17": FOREIGN_VIN})
    assert _connect(tools)["error_code"] == "ERR_VIN_MISMATCH"
    del car.jobs[("g_cas", "CPS_LESEN")]
    assert _connect(tools, vin_hint=FOREIGN_VIN)["error_code"] == "ERR_VIN_MISMATCH"


def test_a06_health_report_verifies_only_from_a_complete_read(bridge: Any) -> None:
    car = _Car(F48, {VIN_JOB: _vin(VIN_ICE, read_incomplete=True), VOLT: _volts(13.6), RPM1: _rpm(0.0)})
    _orch, tools = bridge(car)
    rep = _report(tools)
    assert rep["vin_verified"] is False and rep["vin"] == "" and rep["vin_incomplete_reads"]
    assert VIN_ICE in rep["ecu_vins"].values()
    car.jobs[VIN_JOB] = _vin(VIN_ICE)
    rep = _report(tools)
    assert rep["vin_verified"] is True and rep["vin"] == VIN_ICE


def test_a05_health_report_compares_short_vins_across_ecus() -> None:
    def _eval(vins: dict[str, str]) -> bool:
        rep: dict[str, Any] = {"warnings": [], "ok": True, "vin": VIN_ICE}
        return evaluate_health_report_vin_consistency(
            hr_ecu_vins=vins, req_hr_vin_hint="", disc_hr_vin="", verified_hr_vin=VIN_ICE, eff_ip=IP, report=rep
        )[0]

    assert _eval({"a": VIN_ICE, "b": VIN_ICE[-7:]}) is False
    assert _eval({"a": VIN_ICE, "b": FOREIGN_VIN[-7:]}) is True


# --- A05 / A06 in the pre-purchase audit, E02 ------------------------------------------------------------------------


def _audit(tools: dict[str, Any]) -> dict[str, Any]:
    return json.loads(tools["vehicle_pre_purchase_audit"](interface="ENET", enet_ip=IP, include_psdz_forensics=False))


def test_a06_e02_audit_counts_only_complete_independent_vin_sources(bridge: Any) -> None:
    car = _Car(F48, {("g_cas", "CPS_LESEN"): _ok({"CPS_VIN17": VIN_ICE}), ("g_dsc", "CPS_LESEN"): _ok({"CPS_VIN17": VIN_ICE}, unread_sets_count=1)})
    _orch, tools = bridge(car)
    res = _audit(tools)
    assert res["independent_vin17_sources"] == 1 and res["vin_incomplete_reads"]
    car.jobs[("g_dsc", "CPS_LESEN")] = _ok({"CPS_VIN17": VIN_ICE})
    assert _audit(tools)["independent_vin17_sources"] == 2
    # A foreign short VIN on another ECU is a cross-ECU mismatch.
    car.jobs[("g_dsc", "CPS_LESEN")] = _ok({"CPS_VIN17": VIN_ICE, "CPS_VIN7": FOREIGN_VIN[-7:]})
    res = _audit(tools)
    assert res["verdict"] == "HIGH_RISK" and res["vin_mismatch"] is True


@pytest.mark.parametrize("bad", ["n/a", "true", True, "0xFFFF", 0xFFFF, -1, "", None])
def test_e02_invalid_address_gives_no_physical_identity(bad: Any) -> None:
    assert extract_ecu_physical_identity(_ok({"VARIANTE": "DSC_F48", "ID_SG_ADR": bad})) is None


def test_e02_valid_address_forms_share_one_identity() -> None:
    forms = [0x12, "12", "0x12", "0012", "0x0012"]
    assert {extract_ecu_physical_identity(_ok({"VARIANTE": "MEVD17_2", "ID_SG_ADR": a})) for a in forms} == {("mevd17_2", "0x12")}


def test_e02_vin_source_count() -> None:
    vins = {"a": VIN_ICE, "b": VIN_ICE}
    assert count_independent_vin17_sources(vins, {"a": ("p1", "n/a"), "b": ("p2", "0xffff")})[0] == 1
    assert count_independent_vin17_sources(vins, {"a": ("g_cas_prg", "0x40"), "b": ("bdc_body1", "0x40")})[0] == 1
    assert count_independent_vin17_sources(vins, {"a": ("bdc_body1", "0x40"), "b": ("dsc_f48", "0x29")})[0] == 2


# --- A06 in the backup's DTC snapshot --------------------------------------------------------------------------------


def test_a06_backup_dtc_snapshot_needs_a_complete_matching_vin(bridge: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    fa_xml = f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_ICE}"/><standardFA series="F048" typeKey="HT33"/></fa></faList>'
    svt_xml = f'<?xml version="1.0"?><svt><vin>{VIN_ICE}</vin><ecu diagAddress="40"/></svt>'
    car = _Car(F48, {VIN_JOB: _vin(VIN_ICE, unread_sets_count=1)})
    orch, tools = bridge(car)
    monkeypatch.setattr(orch.esys_java, "call", lambda cmd, *_a, **_kw: {"ok": True, "vin": VIN_ICE, "fa_xml": fa_xml, "ecu_svt_xml": svt_xml})

    def _backup() -> dict[str, Any]:
        return json.loads(tools["vehicle_snapshot_backup"](vin=VIN_ICE, include_ncds=False, include_dtc=True, enet_ip=IP))

    res = _backup()
    assert res["error_code"] == "ERR_VIN_UNVERIFIED" and res["dtc_snapshot_status"] == "skipped_vin_unverified"
    assert res["verification"]["ok"] is True  # the base backup itself is kept
    car.jobs[VIN_JOB] = _ok({"STAT_FGNR17_WERT": VIN_ICE, "CPS_VIN7": FOREIGN_VIN[-7:]})
    assert _backup()["error_code"] == "ERR_VIN_MISMATCH"
    assert not any(job == "FS_LESEN" for _s, job, _a in car.calls)
    car.jobs[VIN_JOB] = _vin(VIN_ICE)
    res = _backup()
    assert res["dtc_backup"]["vin_verified"] is True and "dtc_snapshot_json" in res["files"]


# --- A07 -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("has_egs", "gear", "expected"),
    [
        (True, "P", "measured"), (True, "", "not_measured"),
        (False, "", "not_applicable"), (False, "N", "measured"),
        (None, "", "egs_unknown"), (None, "P", "measured"),
    ],
)
def test_a07_gear_evidence_table(has_egs: bool | None, gear: str, expected: str) -> None:
    assert classify_gear_evidence(has_egs, gear) == expected
    assert classify_gear_evidence(has_egs, gear, ["P", "D"]) == "conflict"


def test_a07_connect_reports_unknown_egs_as_incomplete(bridge: Any) -> None:
    speed = _ok({"STAT_GESCHWINDIGKEIT_RAD_WERT": 0.0, "STAT_GESCHWINDIGKEIT_RAD_EINH": "km/h"})
    jobs = {VIN_JOB: _vin(VIN_ICE), VOLT: _volts(13.6), RPM1: _rpm(0.0), ("g_dsc", "STATUS_LESEN", "ARG;GESCHWINDIGKEIT_RAD"): speed}
    car = _Car(F48, jobs)
    _orch, tools = bridge(car)
    res = _connect(tools)
    assert res["has_egs"] is None and res["gear_evidence"] == "egs_unknown"
    assert res["telemetry_missing"] == ["gear"] and res["telemetry_complete"] is False

    car.ecus = {**F48, "g_egs": ("GSB231", 0x18)}
    car.jobs[("g_egs", "STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG")] = _ok({"STAT_WAEHLHEBEL_STELLUNG_TEXT": "P"})
    res = _connect(tools)
    assert res["gear_evidence"] == "measured" and res["telemetry_missing"] == [] and res["telemetry_complete"] is True


# --- E01 -------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("info", "topology"),
    [
        ({"engine": "-", "model": "iX xDrive40"}, "bev"),
        ({"engine": "-", "model": "i3 94 (+ REX)"}, "unknown"),
        ({"engine": "W20", "model": "i3 120 REX"}, "phev"),
        ({"engine": "B48", "model": "530e"}, "phev"),
        ({"engine": "B38", "model": "Cooper SE ALL4"}, "phev"),
        ({"engine": "B48A20O0", "model": "X1 xDrive28i"}, "ice"),
        ({"engine": "", "model": ""}, "unknown"),
        (None, "unknown"),
    ],
)
def test_e01_topology_from_typekey(info: dict[str, Any] | None, topology: str) -> None:
    assert classify_powertrain_topology(info) == topology


HV = {"g_eme": ("EME_05", 0x1A), "g_sme": ("SME_10", 0x07)}
CHASSIS = {k: v for k, v in F48.items() if k != "g_motor"}
SCAN_GROUPS = ["g_cas", "g_kombi", "g_dsc", "g_airbag", "g_motor", "g_motor2", "g_eme", "g_sme"]


class _Kb:
    def decode_vin_offline(self, vin: str) -> dict[str, Any]:
        return {"ok": True, "type_code_info": TYPEKEYS.get(vin[3:7])}


def _scan(ecus: dict[str, Any], vin: str = "", dual: bool = False) -> Any:
    return EdiabasScanner(_Car(ecus), ista_kb=_Kb()).scan_ecus(
        SCAN_GROUPS, interface="ENET", remote_host=IP, vehicle_facts=lambda: VehicleFacts(vin, dual)
    )


def test_e01_scan_excuses_silent_dme_only_on_confirmed_bev() -> None:
    bev = _scan({**CHASSIS, **HV}, VIN_BEV)
    assert bev.scan_status == "complete" and bev.dtc_scan_complete is True and bev.coverage_ratio == 1.0
    assert bev.powertrain["topology"] == "bev" and bev.powertrain["complete"] is True
    for vin, topology in ((VIN_PHEV, "phev"), (VIN_UNKNOWN, "unknown"), ("", "unknown")):
        s = _scan({**CHASSIS, **HV}, vin)
        assert s.powertrain["topology"] == topology and s.powertrain["missing_engine_ecus"] == ["g_motor"]
        assert s.scan_status == "partial" and s.dtc_scan_complete is False and s.coverage_ratio < 1.0
        assert any("g_motor" in w for w in s.warnings)


def test_e01_answering_dme_is_complete_for_every_topology() -> None:
    for vin, ecus in ((VIN_ICE, F48), (VIN_PHEV, {**F48, **HV}), (VIN_UNKNOWN, {**F48, **HV})):
        s = _scan(ecus, vin)
        assert s.scan_status == "complete" and s.powertrain["complete"] is True, (vin, s.warnings)


def test_e01_known_second_dme_is_not_optional() -> None:
    s = _scan(F48, VIN_UNKNOWN, dual=True)
    assert s.powertrain["missing_engine_ecus"] == ["g_motor2"] and s.scan_status == "partial"
    assert _scan({**F48, "g_motor2": ("MEVD17_2B", 0x13)}, VIN_UNKNOWN, dual=True).scan_status == "complete"


@pytest.mark.parametrize(
    ("topology", "groups", "dual", "ok"),
    [
        ("ice", ["g_motor"], False, True),
        ("ice", ["g_motor"], True, False),
        ("phev", ["g_eme", "g_sme"], False, False),
        ("phev", ["g_motor", "g_eme"], False, True),
        ("bev", ["g_eme", "g_sme"], False, True),
        ("unknown", ["g_eme", "g_sme"], False, False),
    ],
)
def test_e01_verdict_and_flash_counters_use_required_dmes(topology: Any, groups: list[str], dual: bool, ok: bool) -> None:
    prgs = {g: f"{g}_prg" for g in groups}
    audit: dict[str, Any] = {
        "ok": True, "vin": VIN_ICE, "ecu_vins": {}, "responding_ecus": 5, "probed_ecus": 5, "odometer_sources": {},
        "powertrain": assess_powertrain_coverage(prgs, topology=topology, known_dual_dme=dual).to_dict(),
    }
    vb = AuditVerdictBuilder()
    scan = SimpleNamespace(budget_exceeded=False, partial_scan=False, scan_status="complete")
    seen = [{"diag_addr": "40"}] + ([{"diag_addr": "12", "performed_flash_cycles": 1}] if "g_motor" in groups else [])
    evaluate_psdz_forensics_result({"ok": True, "ecu_context": seen}, audit=audit, vb=vb, motor_grp="g_motor", discovered_prgs=prgs)
    finalize_prepurchase_verdict(audit=audit, vb=vb, aud_scan=scan, motor_grp="g_motor", discovered_prgs=prgs, odo_vals=[], ecu_vin_identities={})
    status = {c["name"]: c["status"] for c in audit["audit_checks"]}
    assert audit["engine_ecu_responded"] is ok
    assert status["engine_ecu_responded"] == ("OK" if ok else "UNAVAILABLE")
    assert status["psdz_ecu_flash_counters"] == ("OK" if ok else "UNAVAILABLE")


# --- E04 -------------------------------------------------------------------------------------------------------------

DTC_ROW = _ok({"F_ORT_NR": 0x8041B6, "F_ORT_TEXT": "", "F_VORHANDEN_TEXT": "present"})


def test_e04_health_report_looks_up_descriptions_after_the_lease(bridge: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    orch, tools = bridge(_Car(F48, {VIN_JOB: _vin(VIN_ICE), ("*", "FS_LESEN"): DTC_ROW}))
    leases: list[Any] = []

    def _kb(code: str, model_filter: str = "", limit: int = 15, *, deadline_mono: float | None = None) -> dict[str, Any]:
        leases.append(orch.arbiter.current_lease)
        assert deadline_mono is not None and deadline_mono - time.monotonic() <= enrichment_mod.ENRICHMENT_BUDGET_S
        return {"ok": True, "count": 1, "results": [{"doc_id": "D1", "doc_type": "FEB", "title": "Fuel pump"}]}

    monkeypatch.setattr(orch.ista_kb, "lookup_fault_in_kb", _kb)
    rep = _report(tools)
    assert leases == [None]  # one query for a code reported by several ECUs, with the bus already free
    assert rep["faults_summary"] and all(f["ista_kb_top"][0]["title"] == "Fuel pump" for f in rep["faults_summary"])
    assert rep["fault_description_status"]["complete"] is True


def test_e04_slow_kb_costs_descriptions_not_ecu_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"skew": 0.0}
    real = time.monotonic
    monkeypatch.setattr(time, "monotonic", lambda: real() + clock["skew"])
    codes = iter(range(0x8041B0, 0x8041BF))

    class _SlowKb(_Kb):
        def lookup_fault_in_kb(self, code: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
            clock["skew"] += 90.0
            return {"ok": True, "count": 0, "results": []}

    car = _Car(F48, {("*", "FS_LESEN"): lambda: _ok({"F_ORT_NR": next(codes), "F_ORT_TEXT": "x", "F_VORHANDEN_TEXT": "present"})})
    s = EdiabasScanner(car, ista_kb=_SlowKb()).scan_ecus(list(F48), interface="ENET", remote_host=IP, decode_kb_dtcs=True)
    assert s.dtc_reads_ok == len(F48) and len(s.faults_summary) == len(F48)
    assert s.budget_exceeded is False and s.scan_status == "complete"
    assert s.description_status["skipped_time_budget"] == len(F48) and s.description_status["complete"] is False
    assert s.faults_summary[-1]["ista_kb_status"] == {"partial": True, "skipped": "time_budget"}


def test_e04_kb_deadline_reaches_every_sqlite_search(cfg: BridgeConfig, tmp_path: Path) -> None:
    cfg.paths.ista_sqlitedbs = tmp_path / "db"
    cfg.paths.ista_sqlitedbs.mkdir()
    for name in ("ENGB", "OTHER"):
        con = sqlite3.connect(cfg.paths.ista_sqlitedbs / f"xmlvalueprimitive_{name}.sqlite")
        con.execute("CREATE VIRTUAL TABLE xmlvalueprimitive USING fts5(id, deleted, data, compressed_data, modified)")
        con.execute("INSERT INTO xmlvalueprimitive VALUES ('FEB1','0','<FEB><TITLE>8041B6 fault</TITLE></FEB>',NULL,'5')")
        con.commit()
        con.close()
    kb = IstaKnowledgeBase(cfg)
    try:
        late = kb.lookup_fault_in_kb("8041B6", deadline_mono=time.monotonic() - 1.0)
        assert late["ok"] is False and "time budget" in late["error"]
        # The limit belongs to that one call.
        assert kb.lookup_fault_in_kb("8041B6", deadline_mono=time.monotonic() + 30.0)["ok"] is True
        assert kb.lookup_fault_in_kb("8041B6")["ok"] is True
    finally:
        kb.close()


# --- E05 -------------------------------------------------------------------------------------------------------------


def _decode_one(kb_reply: dict[str, Any], prg_reply: dict[str, Any]) -> dict[str, Any]:
    class _ReplyKb(_Kb):
        def lookup_fault_in_kb(self, code: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
            return kb_reply

    class _Net(_Car):
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            return prg_reply if cmd == "ediabas_lookup_dtc" else super().call(cmd, params, **kw)

    s = EdiabasScanner(_Net({"g_cas": F48["g_cas"]}, {("*", "FS_LESEN"): DTC_ROW}), ista_kb=_ReplyKb()).scan_ecus(
        ["g_cas"], interface="ENET", remote_host=IP, decode_prg_dtcs=True, decode_kb_dtcs=True, model_filter="F48"
    )
    assert s.dtc_scan_complete is True  # description quality is separate from the DTC read
    return project_decoded_dtc(s.faults_summary[0], decode_faults=True)


def test_e05_match_quality_survives_shortening() -> None:
    hit = {"doc_id": "D1", "doc_type": "FEB", "title": "Fuel pump", "snippet": "long"}
    prg = {"sgbd": "bdc_body1", "exact_match": True, "fields": ["0x8041B6", "x"]}

    exact = _decode_one(
        {"ok": True, "partial": False, "count": 1, "results": [{**hit, "model_match": "match"}]},
        {"ok": True, "partial": False, "truncated": False, "failed_files": 0, "read_errors": [], "count": 1, "hits": [prg]},
    )
    assert exact["ista_kb_top"] == [{"doc_id": "D1", "doc_type": "FEB", "title": "Fuel pump", "model_match": "match"}]
    assert exact["ista_kb_status"] == {"partial": False, "model_filter_relaxed": False, "count": 1}
    assert exact["prg_lookup_status"]["partial"] is False

    relaxed = _decode_one(
        {
            "ok": True, "partial": True, "model_filter_relaxed": True, "count": 1,
            "warnings": [f"warning {i}" for i in range(9)], "partial_errors": ["OTHER: disk I/O error"],
            "results": [{**hit, "model_match": "unverified", "model_filter_relaxed": True, "partial": True}],
        },
        {"ok": True, "partial": True, "truncated": False, "failed_files": 5, "read_errors": [f"f{i}.prg" for i in range(5)], "count": 1, "hits": [prg]},
    )
    assert relaxed["ista_kb_top"][0]["model_filter_relaxed"] is True and relaxed["ista_kb_top"][0]["model_match"] == "unverified"
    st = relaxed["ista_kb_status"]
    assert st["partial"] and st["model_filter_relaxed"] and len(st["warnings"]) == 3 and st["warnings_count"] == 9
    assert st["partial_errors_count"] == 1
    prg_st = relaxed["prg_lookup_status"]
    assert prg_st["partial"] and prg_st["failed_files"] == 5 and len(prg_st["read_errors"]) == 3 and prg_st["read_errors_count"] == 5

    none = _decode_one({"ok": True, "count": 0, "results": []}, {"ok": True, "count": 0, "hits": []})
    assert none["ista_kb_top"] == [] and none["ista_kb_status"]["count"] == 0 and none["ista_kb_status"]["partial"] is False


@pytest.mark.parametrize(("vin", "ip", "status"), [(VIN_BEV, IP, "complete"), (VIN_BEV, "169.254.7.7", "partial"), (VIN_ICE, IP, "partial")])
def test_e01_vehicle_test_uses_the_vin_of_the_same_connection_only(bridge: Any, vin: str, ip: str, status: str) -> None:
    orch, tools = bridge(_Car({**CHASSIS, **HV}))
    orch.ista_kb.decode_vin_offline = _Kb().decode_vin_offline
    orch.arbiter.record_vehicle_context(vin=vin, interface="ENET", target_ip=ip)
    res = json.loads(tools["ista_vehicle_test"](enet_ip=IP, sgbd_list=SCAN_GROUPS, decode_faults=False))
    assert res["scan_status"] == status, res


def test_e01_vin_from_the_car_overrules_the_remembered_one() -> None:
    other = {**CHASSIS, **HV}
    car = _Car(other, {("*", "IDENT"): _ok({"VARIANTE": "KOMBI", "AIF_FG_NR": VIN_PHEV})})
    s = EdiabasScanner(car, ista_kb=_Kb()).scan_ecus(
        SCAN_GROUPS, interface="ENET", remote_host=IP, vehicle_facts=lambda: VehicleFacts(VIN_BEV, False)
    )
    assert s.powertrain["topology"] != "bev"

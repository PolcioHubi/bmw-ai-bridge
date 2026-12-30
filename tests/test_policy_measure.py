"""Stage 4: one judgement of live measurements, shared by the gate, the final check before dispatch and the tools."""

from __future__ import annotations

import ast
import json
import re
import time
from collections.abc import Iterator
from itertools import permutations, product
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge import config, measurement_policy as mp
from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients._worker_ipc import GuardedStdinWrite
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.mcp_helpers import extract_max_numeric_value
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.vin_telemetry import _extract_engine_rpm_detail, _extract_voltage_bounds

VIN = "WBA00000XAA000001"
IP = "169.254.2.3"
SRC = Path(mp.__file__).resolve().parent
REPLIES: dict[str, list[dict[str, Any]]] = json.loads(
    (Path(__file__).parent / "fixtures" / "ediabas_measurements.json").read_text(encoding="utf-8")
)

WRITES = {
    "clear_faults": 10.5,
    "coding": 12.2,
    "service_actuation": 12.2,
    "fsc": 12.2,
    "flash": 13.2,
    "security_lifecycle": 13.2,
}
GOOD: dict[str, Any] = {"voltage_v": 13.8, "rpm": 0.0, "vehicle_speed_kmh": 0.0, "gear_position": "P"}


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clk = Clock()
    monkeypatch.setattr(time, "monotonic", clk)
    return clk


@pytest.fixture
def bench(cfg: BridgeConfig, clock: Clock, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    cfg.safety.require_golden_backup = False
    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda *_a, **_kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.ista_net, "ediabas_end", lambda: {"ok": True, "released": True})
    monkeypatch.setattr(orch.ista_net, "call", lambda *_a, **_k: pytest.fail("unexpected worker call"))
    tools = {name: t.fn for name, t in create_server(cfg, orchestrator=orch)._tool_manager._tools.items()}
    yield SimpleNamespace(cfg=cfg, orch=orch, arb=orch.arbiter, tools=tools, clock=clock)
    orch.close()


def _record(arb: VehicleBusArbiter, **over: Any) -> None:
    """Records one complete refresh, as vehicle_connect does: a signal it could not read loses its older sample too."""
    arb.record_vehicle_context(**{
        "vin": VIN, "interface": "ENET", "target_ip": IP, "has_egs": True, "telemetry_source": "live_ediabas",
        "clear_missing_telemetry": True, **GOOD, **over,
    })


def _spec(risk: str, **over: Any) -> GuardedPlanSpec:
    return GuardedPlanSpec(**{
        "audit_event": "test_measure", "op": "test_measure", "risk": risk, "bus_owner": "esys", "bus_operation": "test_measure",
        "vin": VIN, "interface": "ENET", "enet_ip": IP, "target_ecus_hex": ["40"], "confirm_vehicle_stationary_pn_brake": False, **over,
    })


def _verdicts(bench: SimpleNamespace, risk: str) -> dict[str, bool]:
    """The same recorded sample judged by the gate (as the engine calls it), the final check, and the preflight tool."""
    spec = _spec(risk)
    ctx, _payload, pf = bench.orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
    tool = json.loads(bench.tools["vehicle_safety_preflight"](risk=risk, vin=VIN, target_ecus_hex=["40"]))
    return {
        "gate": pf.passed,
        "final": bench.orch.assert_telemetry_fresh_before_mutation(spec, ctx) is None,
        "tool": tool["passed"],
    }


# --- one reading -----------------------------------------------------------------------------------------------------


def _reply(row: dict[str, Any], **flags: Any) -> dict[str, Any]:
    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, row], **flags}


def _case_id(case: dict[str, Any]) -> str:
    return str(case.get("id") or next(iter(case)))


@pytest.mark.parametrize("case", REPLIES["voltage"], ids=_case_id)
def test_voltage_reading(case: dict[str, Any]) -> None:
    _volts, low, high, _all = _extract_voltage_bounds(_reply(case["row"]))
    assert (None if low is None else [low, high]) == case["expect"]


@pytest.mark.parametrize("case", REPLIES["rpm"], ids=_case_id)
def test_rpm_reading(case: dict[str, Any]) -> None:
    items = list(case["row"].items())
    for order in permutations(items) if len(items) < 4 else (items, items[::-1]):
        rpm, conflict, _all = _extract_engine_rpm_detail(_reply(dict(order)))
        assert (rpm, conflict is not None) == (case["expect"], case.get("conflict", False))


@pytest.mark.parametrize("case", REPLIES["speed"], ids=_case_id)
def test_speed_reading(case: dict[str, Any]) -> None:
    assert extract_max_numeric_value(_reply(case["row"]), ("GESCHWINDIGKEIT",)) == case["expect"]


@pytest.mark.parametrize("flags", REPLIES["partly_lost_reply"], ids=_case_id)
def test_partly_lost_reply_proves_no_favourable_value(flags: dict[str, Any]) -> None:
    assert _extract_voltage_bounds(_reply({"STAT_KLEMME_30_WERT": 13.8}, **flags))[0] is None
    assert _extract_engine_rpm_detail(_reply({"STAT_MOTORDREHZAHL_WERT": 0}, **flags))[0] is None
    assert extract_max_numeric_value(_reply({"STAT_GESCHWINDIGKEIT_WERT": 0}, **flags), ("GESCHWINDIGKEIT",)) is None


@pytest.mark.parametrize("bad", [None, True, False, "0", "12.6", float("nan"), float("inf"), -float("inf"), 10**400, [0]])
def test_only_finite_numbers_are_numbers(bad: Any) -> None:
    assert mp.finite_number(bad) is None
    assert mp.judge_engine_speed(bad) in ("missing", "invalid")
    assert not mp.judge_voltage("coding", None, bad).ok
    assert not mp.judge_voltage("coding", None, 13.8, bad if bad is not None else "x", 13.8).ok


def test_age_limit_is_inclusive_and_time_must_be_known() -> None:
    assert mp.fresh_age_s(85.0, 100.0, 15.0) == 15.0
    for stamp in (84.999, 100.001, None, True, "99", float("nan")):
        assert mp.fresh_age_s(stamp, 100.0, 15.0) is None


# --- two engine ECUs -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("bank1", "bank2"), list(product((None, 0.0, 0.3, 800.0), repeat=2)))
def test_zero_rpm_needs_both_banks(bank1: float | None, bank2: float | None) -> None:
    rpm, mono, conflict = mp.merge_engine_banks(bank1, 10.0, bank2, 12.0)
    assert (rpm == 0.0) == (bank1 == 0.0 and bank2 == 0.0)
    assert (conflict is not None) == (None not in (bank1, bank2) and (bank1 == 0.0) != (bank2 == 0.0))
    if rpm is not None:
        assert rpm == max(b for b in (bank1, bank2) if b is not None)
        assert mono == (12.0 if bank1 is None else 10.0)
    for kw in ({"conflict1": "x"}, {"conflict2": "x"}):
        assert mp.merge_engine_banks(bank1, 10.0, bank2, 12.0, **kw) == (None, None, "x")


def test_single_bank_zero_blocks_a_dual_dme_car(bench: SimpleNamespace) -> None:
    _record(bench.arb, dual_dme=True, rpm_bank1_measured_mono=999.0)
    assert set(_verdicts(bench, "coding").values()) == {False}
    _record(bench.arb, dual_dme=True, rpm_bank1_measured_mono=999.0, rpm_bank2_measured_mono=999.0)
    assert set(_verdicts(bench, "coding").values()) == {True}


# --- gate, final check and tool agree --------------------------------------------------------------------------------


@pytest.mark.parametrize("risk", list(WRITES))
def test_voltage_window_boundaries(bench: SimpleNamespace, risk: str) -> None:
    low, high = WRITES[risk], 15.8
    for volts, allowed in (
        (low - 0.001, False), (low, True), (low + 0.001, True), (high - 0.001, True), (high, True), (high + 0.001, False), (0.0, False),
    ):
        _record(bench.arb, voltage_v=volts)
        assert _verdicts(bench, risk) == dict.fromkeys(("gate", "final", "tool"), allowed), (risk, volts)


def test_configured_voltage_may_only_raise_the_floor(bench: SimpleNamespace) -> None:
    for configured, required in ((11.0, 12.2), (13.5, 13.5)):
        bench.cfg.safety.min_voltage_coding_v = configured
        for volts, allowed in ((required - 0.001, False), (required, True)):
            _record(bench.arb, voltage_v=volts)
            assert set(_verdicts(bench, "coding").values()) == {allowed}, (configured, volts)


def test_every_supply_line_counts(bench: SimpleNamespace) -> None:
    """The scalar is the overvoltage end here; before, the preflight tool looked at the scalar only and passed."""
    bench.cfg.safety.min_voltage_coding_v = 13.5
    _record(bench.arb, voltage_v=15.5, voltage_min_v=13.3, voltage_max_v=15.5)
    assert set(_verdicts(bench, "coding").values()) == {False}


SAMPLES: dict[str, tuple[dict[str, Any], bool]] = {
    "all_good": ({}, True),
    "neutral": ({"gear_position": "N"}, True),
    "no_voltage": ({"voltage_v": None}, False),
    "no_rpm": ({"rpm": None}, False),
    "no_speed": ({"vehicle_speed_kmh": None}, False),
    "no_gear": ({"gear_position": ""}, False),
    "zero_voltage": ({"voltage_v": 0.0}, False),
    "engine_barely_turning": ({"rpm": 0.3}, False),
    "negative_rpm": ({"rpm": -1.0}, False),
    "crawling": ({"vehicle_speed_kmh": 0.01}, False),
    "rolling_back": ({"vehicle_speed_kmh": -0.01}, False),
    "in_gear": ({"gear_position": "D"}, False),
    "gear_conflict": ({"gear_conflict": "P,D"}, False),
    "rpm_conflict": ({"rpm_conflict": "bank1=0,bank2=800"}, False),
    "not_from_this_bridge": ({"telemetry_source": "caller_supplied"}, False),
    **{
        f"{key}={bad!r}": ({key: bad}, False)
        for key in ("voltage_v", "rpm", "vehicle_speed_kmh")
        for bad in (True, "0", "13.8", float("nan"), float("inf"))
    },
}


@pytest.mark.parametrize("name", list(SAMPLES))
def test_same_sample_same_verdict(bench: SimpleNamespace, name: str) -> None:
    over, allowed = SAMPLES[name]
    _record(bench.arb, **over)
    for risk in WRITES:
        assert _verdicts(bench, risk) == dict.fromkeys(("gate", "final", "tool"), allowed), (name, risk)


@pytest.mark.parametrize("risk", list(WRITES))
@pytest.mark.parametrize("signal", ["voltage", "rpm", "speed", "gear"])
def test_each_signal_expires_on_its_own(bench: SimpleNamespace, risk: str, signal: str) -> None:
    limit = 10.0 if risk in ("flash", "security_lifecycle") else 15.0
    for age, allowed in ((limit, True), (limit + 0.001, False)):
        _record(bench.arb, **{f"{signal}_measured_mono": bench.clock.now - age})
        assert _verdicts(bench, risk) == dict.fromkeys(("gate", "final", "tool"), allowed), age


@pytest.mark.parametrize("over", [{"enet_ip": "169.254.9.9"}, {"enet_ip": "COM3", "interface": "DCAN"}])
def test_sample_from_another_channel_is_foreign(bench: SimpleNamespace, over: dict[str, str]) -> None:
    _record(bench.arb)
    spec = _spec("coding", **over)
    ctx, _payload, pf = bench.orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
    stale = bench.orch.assert_telemetry_fresh_before_mutation(spec, ctx)
    assert pf.passed is False
    assert stale is not None and "_mismatch(" in stale["telemetry_failure_reason"]


def test_context_without_a_recorded_source_or_time_is_not_live(bench: SimpleNamespace) -> None:
    for key in ("voltage_source", "rpm_source", "voltage_updated_mono", "rpm_updated_mono"):
        _record(bench.arb)
        bench.arb._last_vehicle.pop(key)
        assert set(_verdicts(bench, "coding").values()) == {False}, key


# --- exceptions ------------------------------------------------------------------------------------------------------


def test_missing_speed_is_never_standstill(bench: SimpleNamespace) -> None:
    _record(bench.arb, vehicle_speed_kmh=None)
    plain = _spec("coding", confirm_vehicle_stationary_pn_brake=True)
    critical = _spec("service_actuation", confirm_vehicle_stationary_pn_brake=True, target_sgbd="dsc_g20", target_job="STEUERN_ENTLUEFTUNG")
    _ctx, _p, pf = bench.orch._resolve_and_preflight_spec(plain, dry_run=False, voltage_v=None, rpm=None)
    # Only an explicit operator confirmation replaces the reading, and the reply says so instead of reporting 0 km/h.
    speed = next(c for c in pf.checks if c["name"] == "vehicle_speed_zero")
    assert pf.passed and speed["actual_speed_kmh"] is None and speed["operator_confirmed_standstill"] is True
    ctx, _p, pf = bench.orch._resolve_and_preflight_spec(critical, dry_run=False, voltage_v=None, rpm=None)
    stale = bench.orch.assert_telemetry_fresh_before_mutation(critical, ctx)
    assert not pf.passed
    assert stale is not None and stale["telemetry_failure_reason"] == "vehicle_speed_expired_or_missing"


@pytest.mark.parametrize("window", [(600.0, 1200.0), None, (600.0,), (0.0, 1200.0), (1200.0, 600.0), (600.0, 8001.0), (True, 1200.0)])
def test_engine_running_window(bench: SimpleNamespace, window: Any) -> None:
    usable = window == (600.0, 1200.0)
    for rpm, inside in ((599.9, False), (600.0, True), (1200.0, True), (1200.1, False), (0.0, False), (None, False)):
        _record(bench.arb, rpm=rpm)
        for risk in ("service_actuation", "coding"):
            spec = _spec(risk, allow_engine_running=True, engine_running_rpm_window=window, confirm_vehicle_stationary_pn_brake=True)
            ctx, _p, pf = bench.orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
            # The exception belongs to service procedures; any other risk still wants 0 RPM.
            allowed = (usable and inside) if risk == "service_actuation" else rpm == 0.0
            final = bench.orch.assert_telemetry_fresh_before_mutation(spec, ctx) is None
            assert (pf.passed, final) == (allowed, allowed), (risk, window, rpm)


def test_emergency_abort_needs_no_measurement(bench: SimpleNamespace) -> None:
    spec = _spec("flash", emergency_abort=True, require_rpm=False, require_measured_telemetry=False)
    ctx, _p, pf = bench.orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
    assert pf.passed and bench.orch.assert_telemetry_fresh_before_mutation(spec, ctx) is None
    assert mp.required_signals("flash", emergency_abort=True) == ()


def test_required_signals_table() -> None:
    assert all(mp.required_signals(risk) == ("voltage", "rpm", "speed", "gear") for risk in (*WRITES, "", "something_new"))
    assert mp.required_signals("read") == ()


# --- the last check before dispatch ----------------------------------------------------------------------------------


@pytest.mark.parametrize(("wait_s", "sent"), [(5.0, True), (15.0, True), (15.001, False)])
def test_time_spent_waiting_for_the_bus_counts(bench: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, wait_s: float, sent: bool) -> None:
    _record(bench.arb)
    calls: list[str] = []
    dry = {"dry_run_fn": lambda _c, _p: {"ok": True}, "live_fn": lambda _c, _p, _g: calls.append("sent") or {"ok": True}}
    plan = bench.orch.execute_guarded(_spec("coding"), dry_run=True, **dry)["plan_hash"]
    real = bench.arb.acquire

    def slow_acquire(*args: Any, **kw: Any) -> Any:
        bench.clock.now += wait_s
        return real(*args, **kw)

    monkeypatch.setattr(bench.arb, "acquire", slow_acquire)
    bench.orch.execute_guarded(_spec("coding"), dry_run=False, confirm_plan_hash=plan, **dry)
    assert calls == (["sent"] if sent else [])


def test_time_spent_starting_the_worker_counts(bench: SimpleNamespace) -> None:
    _record(bench.arb)
    spec = _spec("coding")
    ctx, _p, pf = bench.orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
    assert pf.passed
    written: list[int] = []
    write = GuardedStdinWrite(lambda: written.append(1), name="t", assert_fresh=bench.orch.make_freshness_checker(spec, ctx))
    bench.clock.now += 15.001
    refusal = write.send(lambda: 5.0)
    assert refusal is not None and refusal["execution_outcome"] == "NOT_SENT" and written == []


# --- what the tools record and show ----------------------------------------------------------------------------------


def _car(jobs: dict[tuple[str, str], dict[str, Any]]) -> Any:
    def call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        p = params or {}
        sgbd, job, arg = str(p.get("sgbd") or "").lower(), str(p.get("job") or ""), str(p.get("args") or "")
        if cmd == "ediabas_init" or job == "IDENT_FUNKTIONAL":
            return _reply({"VARIANTE": "F01"})
        if job == "STATUS_FAHRGESTELLNUMMER":
            return _reply({"STAT_FGNR17_WERT": VIN})
        if (sgbd, arg) in jobs:
            return jobs[sgbd, arg]
        if job == "IDENT" and sgbd in ("g_zgw", "g_cas", "g_motor", "g_dsc", "g_egs"):
            return _reply({"VARIANTE": f"{sgbd[2:]}_x"})
        if job == "FS_LESEN" and sgbd.startswith("g_"):
            return _reply({"JOB_STATUS": "OKAY"})
        return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

    return call


FULL_CAR = {
    ("g_motor", ""): _reply({"VARIANTE": "mevd17", "STAT_UBATT_WERT": 13.8, "STAT_UBATT_EINH": "V"}),
    ("g_motor", "ARG;INMOT"): _reply({"STAT_MOTORDREHZAHL_WERT": 0, "STAT_MOTORDREHZAHL_EINH": "1/min"}),
    ("g_dsc", "ARG;GESCHWINDIGKEIT_RAD"): _reply({"STAT_GESCHWINDIGKEIT_WERT": 0, "STAT_GESCHWINDIGKEIT_EINH": "km/h"}),
    ("g_egs", "ARG;WAEHLHEBEL_STELLUNG"): _reply({"STAT_WAEHLHEBEL_STELLUNG_TEXT": "P"}),
}


@pytest.mark.parametrize(
    ("change", "missing"),
    [
        ({}, []),
        ({("g_motor", "ARG;INMOT"): _reply({"STAT_MOTORDREHZAHL_WERT": 0, "STAT_MOTORDREHZAHL_EINH": "%"})}, ["rpm"]),
        ({("g_motor", ""): _reply({"VARIANTE": "mevd17", "STAT_UBATT_WERT": 13.8, "STAT_UBATT_EINH": "A"})}, ["voltage"]),
        ({("g_dsc", "ARG;GESCHWINDIGKEIT_RAD"): _reply({"STAT_GESCHWINDIGKEIT_STATUS": 0})}, ["speed"]),
        ({("g_egs", "ARG;WAEHLHEBEL_STELLUNG"): _reply({"STAT_WAEHLHEBEL_STELLUNG_TEXT": "P"}, unread_fields_count=1)}, ["gear"]),
    ],
    ids=["complete", "rpm_in_percent", "voltage_in_ampere", "speed_metadata", "gear_partly_lost"],
)
def test_vehicle_connect_records_only_proven_signals(
    bench: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, change: dict[Any, Any], missing: list[str]
) -> None:
    monkeypatch.setattr(bench.orch.ista_net, "call", _car({**FULL_CAR, **change}))
    out = json.loads(bench.tools["vehicle_connect"](interface="ENET", enet_ip=IP, auto_discover_enet=False))
    assert out["ok"] is True, out
    assert out["telemetry_missing"] == missing
    assert out["telemetry_complete"] is (not missing)
    assert _verdicts(bench, "coding") == dict.fromkeys(("gate", "final", "tool"), not missing)


def test_health_report_shows_partial_data_with_a_warning(bench: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    lost = _reply({"STAT_MOTORDREHZAHL_WERT": 0}, unread_fields_count=1)
    monkeypatch.setattr(bench.orch.ista_net, "call", _car({**FULL_CAR, ("g_motor", "ARG;INMOT"): lost}))
    out = json.loads(bench.tools["vehicle_health_report"](interface="ENET", enet_ip=IP, scan_mode="f48_groups", include_psdz_ecu_health=False))
    assert (out["voltage_v"], out["rpm"], out["telemetry_missing"]) == (13.8, None, ["rpm"]), out
    assert any("Not measured: rpm" in w for w in out["warnings"])
    # Speed and gear from elsewhere do not make up for the engine speed that the report could not read.
    bench.arb.record_vehicle_context(vin=VIN, interface="ENET", target_ip=IP, vehicle_speed_kmh=0.0, gear_position="P")
    assert set(_verdicts(bench, "coding").values()) == {False}


# --- architecture ----------------------------------------------------------------------------------------------------

_SIGNAL_WORDS = {"volt", "volts", "voltage", "ubatt", "kl30", "rpm", "speed", "spd", "kmh"}
_THRESHOLDS = {n for n in vars(config) if re.fullmatch(r"(MIN|MAX|ELEVATED)_\w*(VOLTAGE|SPEED|TELEMETRY)\w*", n)} | {"effective_min_voltage_v"}
_AGE_NAME_RE = re.compile(r"(?:telemetry|voltage|rpm|speed|gear|sample)\w*(?:max_age|_mono|_age)|^max_age(?:_s)?$|^probe_mono$")

# function -> why it may compare a measurement itself
ALLOWED: dict[tuple[str, str], str] = {
    ("server_helpers/health_audit_helpers.py", "evaluate_odometer_and_hours_plausibility"):
        "average speed over the life of the car, a used-car plausibility hint that no write depends on",
}
# (file, imported threshold) -> reason
ALLOWED_IMPORTS: dict[tuple[str, str], str] = {
    ("tools/param_types.py", "MAX_STATIONARY_SPEED_KMH"): "quotes the limit in a parameter description",
}


def _guarded_files() -> list[Path]:
    dirs = ("tools", "server_helpers", "orchestrator")
    return [*(p for d in dirs for p in sorted((SRC / d).rglob("*.py"))), SRC / "safety" / "gate.py"]


def _names(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            found.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            found.add(sub.attr)
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            found.add(sub.value)
    return {n.lower() for n in found}


def _own_judgements(tree: ast.AST) -> list[tuple[str, int, str]]:
    """Ordering or numeric comparisons whose operands name a vehicle signal or the age of a sample."""
    hits: list[tuple[str, int, str]] = []

    def visit(node: ast.AST, func: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func = node.name
        if isinstance(node, ast.Compare):
            numeric = any(isinstance(c, ast.Constant) and type(c.value) in (int, float) for c in (node.left, *node.comparators))
            ordering = any(isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) for op in node.ops)
            equality = numeric and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops)
            names = _names(node)
            signal = any(_SIGNAL_WORDS & set(re.split(r"[^a-z]+", n)) for n in names)
            if (ordering or equality) and (signal or any(_AGE_NAME_RE.search(n) for n in names)):
                hits.append((func, node.lineno, ast.unparse(node)))
        for child in ast.iter_child_nodes(node):
            visit(child, func)

    visit(tree, "<module>")
    return hits


def test_scanner_finds_the_comparisons_that_used_to_be_there() -> None:
    old = (
        "if live_v_volts < 12.2: pass\nif rpm2 > 0.0: pass\nif float(rpm) == 0.0: pass\nif sample['voltage_v'] > lim: pass\n"
        "if now - voltage_updated_mono > max_age_s: pass\nif lo <= live_rpm <= hi: pass\nif vehicle_speed_kmh != 0: pass\n"
    )
    assert len(_own_judgements(ast.parse(old))) == 7
    assert _own_judgements(ast.parse("if rpm is None or age_h <= backup_max_age_hours or risk == 'voltage': pass")) == []


def test_no_second_measurement_judgement() -> None:
    violations: list[str] = []
    used: set[tuple[str, str]] = set()
    for path in _guarded_files():
        rel = path.relative_to(SRC).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for func, line, text in _own_judgements(tree):
            if (rel, func) in ALLOWED:
                used.add((rel, func))
            else:
                violations.append(f"{rel}:{line} {func}: {text}")
        violations += [
            f"{rel}:{n.lineno} imports {a.name}"
            for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
            for a in n.names if a.name in _THRESHOLDS and (rel, a.name) not in ALLOWED_IMPORTS
        ]
    assert violations == [], "Move the judgement to measurement_policy.py:\n" + "\n".join(violations)
    assert used == set(ALLOWED), "stale allow-list entry"


def test_policy_stays_in_layer_zero() -> None:
    tree = ast.parse(Path(mp.__file__).read_text(encoding="utf-8"))
    assert {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level} == {"config"}


@pytest.mark.parametrize(
    ("risk", "limit"),
    [("coding", 12.2), ("fsc", 12.2), ("service_actuation", 12.2), ("flash", 13.2), ("security_lifecycle", 13.2)],
)
def test_voltage_limits_are_written_out_here(risk: str, limit: float) -> None:
    """Literal numbers on purpose: a test that reads the limit from config would accept a lowered one."""
    lax = SimpleNamespace(min_voltage_coding_v=1.0, min_voltage_flash_v=1.0)  # a config file must not get below the floor
    assert mp.judge_voltage(risk, lax, limit - 0.01).ok is False
    assert mp.judge_voltage(risk, lax, limit).ok is True

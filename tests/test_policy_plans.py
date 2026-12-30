"""One judgement on Golden Backups for the restore plan and the SafetyGate, and one owner of plan validity."""

from __future__ import annotations

import ast
import itertools
import json
import os
import shutil
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.safety.backup_assessment import (
    assess_backup,
    find_confirmed_topology,
    operation_requirement,
    select_protecting_backup,
)
from bmw_ai_bridge.safety.plans import PlanLedger
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers import _resolve_esys_target
from tests.test_audit2_f1_p0_bus import _make_stack, _seed_fresh_ctx
from tests.test_audit_outcome_reporting import _run as _guarded
from tests.test_audit_outcome_reporting import _spec

SRC = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge"
VIN = "WBA00000XAA000001"
OTHER_VIN = "WBA000001AA000002"
CAFD = ("000017be", 85, 10, 115)
OTHER = ("000017bc", 62, 10, 112)
MAX_AGE_H = 24


def _token(cafd: tuple[str, int, int, int]) -> str:
    return f"{cafd[0]}.caf.{cafd[1]:03d}_{cafd[2]:03d}_{cafd[3]:03d}"


def _s0(cafd: tuple[str, int, int, int]) -> str:
    return f"S00A0000{cafd[0].upper()}{cafd[1]:02X}{cafd[2]:02X}{cafd[3]:02X}00\nS804000000FB\n"


def _svt(vin: str, ecus: dict[str, Any]) -> str:
    rows = "".join(
        f'<ecu><diagnosticAddress physicalOffsetAsHex="{e}"/><standardSVK><partIdentification><processClass>CAFD</processClass>'
        f"<id>{c[0]}</id><mainVersion>{c[1]}</mainVersion><subVersion>{c[2]}</subVersion><patchVersion>{c[3]}</patchVersion>"
        "</partIdentification></standardSVK></ecu>"
        for e, c in ecus.items()
    )
    return f'<svt vin="{vin}"><ecuList>{rows}</ecuList></svt>'


def _backup(
    cfg: BridgeConfig,
    name: str = "b1",
    *,
    root: Path | None = None,
    vin: str = VIN,
    ecus: dict[str, Any] | None = None,
    ncds: dict[str, tuple[Any, str]] | None = None,
    age_h: float = 1.0,
    svt_key: str = "svt_ist_xml",
    published: bool = True,
    **manifest_fields: Any,
) -> Path:
    """Signed backup. `ncds` maps an ECU to the CAFD it is filed under and to the text of the file."""
    ecus = {"40": CAFD} if ecus is None else ecus
    ncds = {e: (c, _s0(c)) for e, c in ecus.items()} if ncds is None else ncds
    folder = (root or cfg.paths.backups_dir / vin) / name
    (folder / "ncds").mkdir(parents=True)
    created = time.time() - age_h * 3600.0
    contents = {
        "fa_xml": ("FA.xml", f'<faList><fa><header vinLong="{vin}"/><standardFA series="F048"/></fa></faList>'),
        svt_key: ("SVT.xml", _svt(vin, ecus)),
        **{f"ncd_{e}_{_token(c)}": (f"ncds/ECU_{e}_cafd_{_token(c)}.ncd", text) for e, (c, text) in ncds.items()},
    }
    files: dict[str, str] = {}
    for key, (rel, text) in contents.items():
        (folder / rel).write_text(text, encoding="utf-8")
        files[key] = str(folder / rel)
    manifest = {
        "ok": True, "vin": vin, "created_utc": datetime.fromtimestamp(created, tz=timezone.utc).isoformat(),
        "svt_ist_source": "ecu_direct", "ncd_count": len(ncds), "files": files,
        "sha256": {k: sha256_file(Path(p)) for k, p in files.items()}, **manifest_fields,
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (folder / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    if not published:
        (folder / ".unpublished").write_text("{}", encoding="utf-8")
    os.utime(folder, (created, created))
    return folder


@pytest.fixture
def server(cfg: BridgeConfig) -> Any:
    cfg.safety.backup_max_age_hours = MAX_AGE_H
    cfg.safety.require_golden_backup = True
    orch = ExecutionOrchestrator(cfg)
    try:
        yield orch, create_server(cfg, orchestrator=orch)._tool_manager._tools
    finally:
        orch.close()


def _gate_check(gate: SafetyGate, *, risk: str = "coding", ecus: tuple[str, ...] = ("0x40",), cafds: tuple[Any, ...] = (CAFD,)) -> dict[str, Any]:
    result = gate.evaluate_preflight(
        risk=risk, vin=VIN, voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, telemetry_verified=True, register_plan=False,  # type: ignore[arg-type]
        target_ecus_hex=list(ecus), target_cafd_ids=[_token(c) for c in cafds] if risk == "coding" else None,
    )
    check = next(c for c in result.checks if c["name"] == "golden_backup")
    check["blockers"] = [b for b in result.blockers if "Golden Backup" in b]
    return check


def _plan(tools: dict[str, Any], folder: Path | None = None, ecus: tuple[str, ...] = ("0x40",)) -> dict[str, Any]:
    return json.loads(tools["vehicle_backups_manage"].fn(
        action="rollback_plan", vin=VIN, backup_dir=str(folder) if folder else "", target_ecus_hex=list(ecus),
    ))


def _ready(plan: dict[str, Any], tool: str) -> bool:
    steps = [s for s in plan.get("rollback_steps", []) if s["tool"] == tool]
    return bool(steps) and all(s["ready"] for s in steps)


# --- Stage 5: the plan and the gate give one answer ---------------------------------------------------------------------


def _external(cfg: BridgeConfig) -> Path:
    return _backup(cfg, root=cfg.paths.data_dir.parent / "archive" / VIN)


def _tampered(cfg: BridgeConfig) -> Path:
    folder = _backup(cfg)
    next((folder / "ncds").iterdir()).write_text(_s0(CAFD) + "S9\n", encoding="utf-8")
    return folder


def _other_ecu_has_the_cafd(cfg: BridgeConfig) -> Path:
    return _backup(cfg, ecus={"40": CAFD, "60": CAFD}, ncds={"60": (CAFD, _s0(CAFD))})


CASES: list[tuple[str, Callable[[BridgeConfig], Any], bool, bool, str]] = [
    # name, backup, coding allowed, FA write allowed, code of the refusal for coding
    ("complete", lambda c: _backup(c), True, True, ""),
    ("header without identity", lambda c: _backup(c, ncds={"40": (CAFD, "raw data")}), True, True, ""),
    ("no backup", lambda c: None, False, False, ""),
    ("external archive", _external, False, False, ""),
    ("unpublished", lambda c: _backup(c, published=False), False, False, ""),
    ("no NCD at all", lambda c: _backup(c, ncds={}), False, True, "no_ncd"),
    ("other CAFD only", lambda c: _backup(c, ncds={"40": (OTHER, _s0(OTHER))}), False, True, "cafd_not_covered"),
    ("older CAFD version", lambda c: _backup(c, ncds={"40": (("000017be", 85, 10, 114), _s0(("000017be", 85, 10, 114)))}),
     False, True, "cafd_not_covered"),
    ("header of another CAFD", lambda c: _backup(c, ncds={"40": (CAFD, _s0(OTHER))}), False, True, "no_ncd"),
    ("header of another version", lambda c: _backup(c, ncds={"40": (CAFD, _s0(("000017be", 85, 10, 114)))}), False, True, "no_ncd"),
    ("NCD of another ECU", _other_ecu_has_the_cafd, False, True, "ecu_not_covered"),
    ("at the age limit", lambda c: _backup(c, age_h=MAX_AGE_H - 0.01), True, True, ""),
    ("over the age limit", lambda c: _backup(c, age_h=MAX_AGE_H + 0.01), False, False, "too_old"),
    ("no creation time", lambda c: _backup(c, created_utc=""), False, False, "created_utc_invalid"),
    ("SVT_soll instead of SVT_ist", lambda c: _backup(c, svt_key="svt_soll_xml"), False, False, ""),
    ("file changed", _tampered, False, False, ""),
    ("other vehicle", lambda c: _backup(c, root=c.paths.backups_dir / VIN, vin=OTHER_VIN), False, False, ""),
]


@pytest.mark.parametrize(("make", "coding", "fa", "code"), [pytest.param(m, c, f, code, id=n) for n, m, c, f, code in CASES])
def test_plan_and_gate_agree(server: Any, cfg: BridgeConfig, make: Any, coding: bool, fa: bool, code: str) -> None:
    orch, tools = server
    folder = make(cfg)
    gate_coding, gate_fa = _gate_check(orch.safety), _gate_check(orch.safety, risk="security_lifecycle")
    plan = _plan(tools, folder)
    assert (gate_coding["ok"], gate_fa["ok"]) == (coding, fa), gate_coding
    assert (_ready(plan, "esys_coding_execute"), _ready(plan, "esys_read_vcm")) == (coding, fa), plan
    if code:
        assert gate_coding["refusal_codes"] == [code]
        shown = [s["blocker_reason"] for s in plan["rollback_steps"] if s.get("tool") == "esys_coding_execute"]
        assert shown and all(blocker in shown[0] for blocker in gate_coding["blockers"]), "both must give the same reasons"


def test_an_external_archive_supplies_files_while_another_backup_protects(server: Any, cfg: BridgeConfig) -> None:
    orch, tools = server
    archive = _external(cfg)
    current = _backup(cfg, "current")
    plan = _plan(tools, archive)
    assert plan["archival_valid"] and _ready(plan, "esys_coding_execute")
    judged = plan["backup_assessment"]
    assert [r["code"] for r in judged["files_to_restore"]["refusals"]] == ["outside_backup_store"]
    protection = judged["protection_of_current_state"]
    assert {p["backup_dir"] for p in protection.values()} == {str(current)} == {_gate_check(orch.safety)["path"]}
    fa_step, ncd_step = plan["rollback_steps"][:2]
    assert str(archive) in fa_step["params_preview"]["write_file_path"] and fa_step["safety_backup_dir"] == str(current)
    assert all(str(archive) in p for p in ncd_step["available_ncds"]) and ncd_step["safety_ncd_backup_dir"] == str(current)


def test_incomplete_ecu_set_names_only_the_missing_target(server: Any, cfg: BridgeConfig) -> None:
    orch, tools = server
    _backup(cfg, ecus={"40": CAFD, "60": OTHER}, ncds={"40": (CAFD, _s0(CAFD))})
    check = _gate_check(orch.safety, ecus=("0x40", "0x60"), cafds=(CAFD, OTHER))
    assert not check["ok"] and check["missing_ncd_ecus"] == ["0x60"]
    plan = _plan(tools, ecus=("0x40", "0x60"))
    assert plan["blocked_steps"] == ["restore_vo_coding_0x60"] and plan["ncd_covered_ecus"] == ["0x40"]
    targets = plan["backup_assessment"]["protection_of_current_state"]
    assert targets["coding_40"]["targets"]["0x40"]["covered"] and not targets["coding_60"]["targets"]["0x60"]["covered"]


def test_wrong_header_is_reported_per_target_and_leaves_the_rest_usable(cfg: BridgeConfig) -> None:
    folder = _backup(cfg, ecus={"40": CAFD, "60": OTHER}, ncds={"40": (CAFD, _s0(OTHER)), "60": (OTHER, _s0(OTHER))})
    info = SafetyGate(cfg).verify_backup_dir(folder, expected_vin=VIN)
    assert info["ok"] and info["ncd_count"] == 2 and info["verified_ncd_ecus"] == ["0x60"]
    assert any("000017BC" in w for w in info["backup_warnings"])
    specs = {"40": [("000017be", "085_010_115")], "60": [("000017bc", "062_010_112")]}
    judged = assess_backup(info, operation_requirement("coding", MAX_AGE_H, ecus=specs, cafds_by_ecu=specs))
    assert not judged.usable and judged.targets["60"].covered
    assert "000017BC" in judged.targets["40"].reason and "000017BE" in judged.targets["40"].reason


def test_a_cafd_of_another_ecu_does_not_count(cfg: BridgeConfig) -> None:
    folder = _backup(cfg, ecus={"40": CAFD, "60": OTHER})
    info = SafetyGate(cfg).verify_backup_dir(folder, expected_vin=VIN)
    swapped = {"40": [("000017bc", "062_010_112")], "60": [("000017be", "085_010_115")]}
    assert not assess_backup(info, operation_requirement("coding", MAX_AGE_H, ecus=swapped, cafds_by_ecu=swapped)).usable


@pytest.mark.parametrize(("fields", "key", "source", "confirmed"), [
    ({}, "svt_ist_xml", "ecu_direct", True),
    ({"svt_ist_source": "vcm_fallback"}, "svt_ist_xml", "vcm_fallback", False),
    ({"svt_direct_read_failed": True}, "svt_ist_xml", "vcm_fallback", False),
    ({"svt_ist_source": "offline_import"}, "svt_ist_xml", "offline_import", False),
    ({"svt_ist_source": "psdz"}, "svt_ist_xml", "unknown_legacy", False),
    ({"svt_acquired_utc": "2020-01-01T00:00:00+00:00"}, "svt_ist_xml", "ecu_direct", False),
    ({}, "svt_vcm_xml", "vcm_fallback", False),
    ({}, "svt_soll_xml", "none", False),
])
def test_topology_is_judged_apart_from_the_archive(cfg: BridgeConfig, fields: dict[str, Any], key: str, source: str, confirmed: bool) -> None:
    gate = SafetyGate(cfg)
    folder = _backup(cfg, svt_key=key, **fields)
    judged = assess_backup(gate.verify_backup_dir(folder, expected_vin=VIN), operation_requirement("flash", MAX_AGE_H))
    assert (judged.topology.source, judged.topology.confirmed) == (source, confirmed)
    assert judged.archive_ok is judged.usable is (key != "svt_soll_xml")
    assert (find_confirmed_topology(gate, VIN, MAX_AGE_H) is not None) is confirmed


def test_a_record_without_location_or_age_is_refused() -> None:
    info = {"ok": True, "path": "x", "has_both_fa_and_svt": True, "created_utc_valid": True}
    codes = [r.code for r in assess_backup(info, operation_requirement("flash", MAX_AGE_H)).refusals]
    assert codes == ["outside_backup_store", "unpublished", "created_utc_invalid"]


def test_backup_that_changes_between_search_and_check_is_refused(cfg: BridgeConfig) -> None:
    gate = SafetyGate(cfg)
    folder = _backup(cfg)
    real = gate.find_latest_backup

    def find_then_change(*args: Any, **kwargs: Any) -> Path | None:
        found = real(*args, **kwargs)
        (folder / "FA.xml").write_text("<faList/>", encoding="utf-8")
        return found

    gate.find_latest_backup = find_then_change  # type: ignore[method-assign]
    judged = select_protecting_backup(gate, VIN, operation_requirement("flash", MAX_AGE_H))
    assert judged is not None and [r.code for r in judged.refusals][0] == "archive_invalid"


def test_project_is_only_taken_from_a_verified_backup(cfg: BridgeConfig) -> None:
    """The copy of the trust rules in svt_fa accepted any seal that was not empty, and backups that were never published."""
    psdz = cfg.paths.data_dir / "psdz"
    (psdz / "mainseries" / "S15A").mkdir(parents=True)
    ask = lambda **kw: _resolve_esys_target(  # noqa: E731
        SimpleNamespace(get_fresh_context=lambda **_k: {}), vin=VIN, psdzdata_dir=psdz, backups_dir=cfg.paths.backups_dir, **kw)  # type: ignore[arg-type]
    folder = _backup(cfg)
    gate = SafetyGate(cfg)
    assert ask(safety=gate)[0] and ask() == ("", "")
    (folder / ".unpublished").write_text("{}", encoding="utf-8")
    assert ask(safety=gate) == ("", "")


# --- Stage 5 + 6: judged again right before execution -------------------------------------------------------------------


def _coding_stack(tmp_path: Path) -> tuple[Any, Any, Any, Any, Path]:
    from tests.test_audit2_f1_p0_bus import TEST_VIN

    cfg, arbiter, safety, orch, _ctx, _mcp = _make_stack(tmp_path)
    cfg.safety.require_golden_backup = True
    _seed_fresh_ctx(arbiter)
    folder = _backup(cfg, vin=TEST_VIN)
    spec = replace(
        _spec(bus_owner="esys"), op="coding", risk="coding", audit_event="esys_coding_execute", bus_operation="esys_coding_0x40",
        target_sgbd="", target_job="", target_ecus_hex=["0x40"], target_cafd_ids=[_token(CAFD)],
    )
    return arbiter, safety, orch, spec, folder


@pytest.mark.parametrize("change", ["ncd", "unpublished", "removed", None])
def test_backup_is_judged_again_after_the_bus_was_taken(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str | None) -> None:
    arbiter, safety, orch, spec, folder = _coding_stack(tmp_path)
    sent: list[int] = []

    def live(*_a: Any) -> dict[str, Any]:
        sent.append(1)
        return {"ok": True}

    dry = orch.execute_guarded(spec, dry_run=True, dry_run_fn=lambda *_a: {"ok": True}, live_fn=live)
    assert dry["ok"], dry
    real = arbiter.verify_state_writable

    def change_while_we_hold_the_bus() -> Any:
        if change == "ncd":
            next((folder / "ncds").iterdir()).write_text("changed", encoding="utf-8")
        elif change == "unpublished":
            (folder / ".unpublished").write_text("{}", encoding="utf-8")
        elif change == "removed":
            shutil.rmtree(folder)
        return real()

    monkeypatch.setattr(arbiter, "verify_state_writable", change_while_we_hold_the_bus)
    res = orch.execute_guarded(
        spec, dry_run=False, confirm_plan_hash=dry["plan_hash"], dry_run_fn=lambda *_a: {"ok": True}, live_fn=live)
    assert sent == ([] if change else [1]), res
    if change:
        assert res["error_code"] == "ERR_SAFETY_BLOCKED" and any("Golden Backup" in b for b in res["preflight"]["blockers"])
        assert [p["status"] for p in safety.list_plans()] == ["pending"], "a refusal before the consumption keeps the plan"


# --- Stage 6: plan states ------------------------------------------------------------------------------------------------


PAYLOAD = {"op": "coding", "risk": "coding", "vin": VIN, "target_ecus_hex": ["40"], "artifacts": {"fa_xml": {"path": "a", "sha256": "1"}}}


def _ledger() -> tuple[PlanLedger, list[float]]:
    now = [100.0]
    return PlanLedger(clock=lambda: now[0]), now


@pytest.mark.parametrize(("wait", "ok"), [(0.0, True), (59.999, True), (60.0, False), (61.0, False)])
def test_a_plan_ends_exactly_at_its_ttl(wait: float, ok: bool) -> None:
    ledger, now = _ledger()
    token = ledger.register_plan(PAYLOAD, ttl_s=60.0)
    now[0] += wait
    assert [p["status"] for p in ledger.list_plans(include_finished=True)] == ["pending" if ok else "expired"]
    assert ledger.verify_plan_hash(PAYLOAD, token, consume=True)[0] is ok


@pytest.mark.parametrize("changed", [
    {"vin": OTHER_VIN}, {"risk": "flash"}, {"target_ecus_hex": ["40", "60"]}, {"target_ecus_hex": []},
    {"artifacts": {"fa_xml": {"path": "a", "sha256": "2"}}}, {"artifacts": {"fa_xml": {"path": "b", "sha256": "1"}}}, {"op": "tal_execute"},
])
def test_a_plan_is_bound_to_everything_that_was_previewed(changed: dict[str, Any]) -> None:
    ledger, _now = _ledger()
    token = ledger.register_plan(PAYLOAD)
    assert not ledger.verify_plan_hash({**PAYLOAD, **changed}, token, consume=True)[0]
    assert ledger.verify_plan_hash(PAYLOAD, token, consume=True)[0], "a wrong attempt must not burn the plan"


def test_risk_and_vin_are_compared_even_when_the_caller_has_none() -> None:
    ledger, _now = _ledger()
    token = ledger.register_plan(PAYLOAD)
    assert not ledger.verify_plan_hash(PAYLOAD, token, expected_vin="")[0]
    assert not ledger.verify_plan_hash(PAYLOAD, token, expected_risk="")[0]


def test_identical_previews_have_separate_tokens_and_lives() -> None:
    ledger, _now = _ledger()
    first, second = ledger.register_plan(PAYLOAD), ledger.register_plan(PAYLOAD)
    assert first != second and ledger.revoke_plan(first)
    assert not ledger.verify_plan_hash(PAYLOAD, first, consume=True)[0]
    assert ledger.verify_plan_hash(PAYLOAD, second, consume=True)[0]


def test_editing_the_payload_afterwards_changes_nothing() -> None:
    ledger, _now = _ledger()
    payload: dict[str, Any] = {"op": "execute_abl", "params": {"attempt_tag": "a"}}
    token = ledger.register_plan(payload)
    payload["params"]["attempt_tag"] = "b"
    ledger.plan_params(token, op="execute_abl")["attempt_tag"] = "c"
    assert ledger.plan_params(token, op="execute_abl") == {"attempt_tag": "a"}
    assert ledger.plan_params(token, op="coding") == ledger.plan_params("feedfeedfeedfeed", op="execute_abl") == {}


def test_no_sequence_of_events_brings_a_plan_back() -> None:
    steps: dict[str, Callable[[PlanLedger, list[float], str], Any]] = {
        "consume": lambda ld, _n, t: ld.verify_plan_hash(PAYLOAD, t, consume=True)[0],
        "revoke": lambda ld, _n, t: ld.revoke_plan(t),
        "wait": lambda _ld, n, _t: n.__setitem__(0, n[0] + 31.0),
        "clock back": lambda _ld, n, _t: n.__setitem__(0, n[0] - 1000.0),
        "unknown outcome": lambda ld, _n, t: ld.mark_plan_outcome(t, ok=False, outcome="UNKNOWN"),
        "same preview": lambda ld, _n, _t: ld.register_plan(PAYLOAD, ttl_s=30.0),
    }
    for order in itertools.product(steps, repeat=4):
        ledger, now = _ledger()
        token = ledger.register_plan(PAYLOAD, ttl_s=30.0)
        final, consumed = "", 0
        for name in order:
            result = steps[name](ledger, now, token)
            consumed += name == "consume" and bool(result)
            state = next(p["status"] for p in ledger.list_plans(include_finished=True) if p["plan_hash"] == token)
            assert not final or state == final, (order, final, state)
            final = "" if state == "pending" else state
        assert consumed <= 1, order


def test_outcome_is_only_recorded_for_an_executed_plan() -> None:
    ledger, _now = _ledger()
    token = ledger.register_plan(PAYLOAD)
    ledger.mark_plan_outcome(token, ok=True, outcome="CONFIRMED_OK")
    assert ledger.list_plans()[0]["execution_ok"] is None


@pytest.mark.parametrize("ttl", [float("inf")])
def test_a_plan_without_end_is_refused(ttl: float) -> None:
    with pytest.raises(ValueError):
        PlanLedger().register_plan(PAYLOAD, ttl_s=ttl)


def test_reply_shows_the_validity_that_the_ledger_granted(tmp_path: Path) -> None:
    _cfg, arbiter, safety, orch, _ctx, _mcp = _make_stack(tmp_path)
    _seed_fresh_ctx(arbiter)
    res = orch.execute_guarded(_spec(ttl_s=5.0), dry_run=True, dry_run_fn=lambda *_a: {"ok": True}, live_fn=lambda *_a: {"ok": True})
    # The ledger never grants less than 30 s; the reply used to announce the 5 s that were asked for.
    assert res["plan_ttl_seconds"] == 30 == round(safety.list_plans()[0]["ttl_remaining_s"])


# --- Stage 6: execution ---------------------------------------------------------------------------------------------------


def _counting() -> tuple[list[int], Callable[..., dict[str, Any]]]:
    sent: list[int] = []

    def live(*_a: Any) -> dict[str, Any]:
        sent.append(1)
        time.sleep(0.05)  # keeps the bus long enough for the second attempt to wait for it
        return {"ok": True, "job_status": "OKAY"}

    return sent, live


def _in_lease(monkeypatch: pytest.MonkeyPatch, arbiter: Any, event: Callable[[], Any]) -> None:
    real = arbiter.verify_state_writable

    def hook() -> Any:
        event()
        return real()

    monkeypatch.setattr(arbiter, "verify_state_writable", hook)


def test_two_simultaneous_attempts_reach_one_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent, live = _counting()
    _cfg, arbiter, safety, go = _guarded(tmp_path, live)
    both_prechecked = threading.Barrier(2, timeout=20)
    real = arbiter.acquire

    def acquire(*args: Any, **kwargs: Any) -> Any:
        both_prechecked.wait()  # both attempts have already passed the check that does not consume
        return real(*args, **kwargs)

    monkeypatch.setattr(arbiter, "acquire", acquire)

    def attempt(_i: int) -> dict[str, Any]:
        try:
            return go()
        except Exception as exc:
            return {"ok": False, "error": repr(exc)}

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sent == [1] and sorted(r["ok"] for r in results) == [False, True], results
    assert [p["status"] for p in safety.list_plans(include_finished=True)] == ["consumed"]


@pytest.mark.parametrize("event", ["expired", "revoked", "consumed"])
def test_plan_that_ends_while_waiting_for_the_bus_is_not_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str) -> None:
    sent, live = _counting()
    _cfg, arbiter, safety, go = _guarded(tmp_path, live)
    offset = [0.0]
    monkeypatch.setattr(safety._plan_ledger, "_clock", lambda: time.monotonic() + offset[0])
    token = safety.list_plans()[0]["plan_hash"]

    def end_it() -> None:
        if event == "expired":
            offset[0] = 901.0
        elif event == "revoked":
            assert safety.revoke_plan(token)
        else:
            safety._plan_ledger._plans[token].status = "consumed"

    _in_lease(monkeypatch, arbiter, end_it)
    res = go()
    assert res["error_code"] == "ERR_PLAN_HASH_MISMATCH" and sent == [], res
    offset[0] = 0.0
    assert go()["error_code"] == "ERR_PLAN_HASH_MISMATCH" and sent == []


def test_a_file_changed_while_waiting_for_the_bus_is_not_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent, live = _counting()
    artifact = tmp_path / "input.xml"
    artifact.write_text("approved", encoding="utf-8")
    _cfg, arbiter, safety, go = _guarded(tmp_path, live, spec=_spec(artifact_paths={"fa_xml": str(artifact)}))
    _in_lease(monkeypatch, arbiter, lambda: artifact.write_text("other", encoding="utf-8"))
    assert go()["error_code"] == "ERR_PLAN_HASH_MISMATCH" and sent == []


@pytest.mark.parametrize("changed", [{"target_job": "FLASH_LOESCHEN"}, {"target_sgbd": "zgw"}, {"target_ecus_hex": ["0x40"]}, {"enet_ip": "169.254.9.9"}])
def test_a_plan_does_not_cover_another_target(tmp_path: Path, changed: dict[str, Any]) -> None:
    sent, live = _counting()
    _cfg, arbiter, safety, orch, _ctx, _mcp = _make_stack(tmp_path)
    _seed_fresh_ctx(arbiter)
    dry = lambda *_a: {"ok": True}  # noqa: E731
    token = orch.execute_guarded(_spec(), dry_run=True, dry_run_fn=dry, live_fn=live)["plan_hash"]
    res = orch.execute_guarded(replace(_spec(), **changed), dry_run=False, confirm_plan_hash=token, dry_run_fn=dry, live_fn=live)
    assert res["ok"] is False and sent == []
    assert [p["status"] for p in safety.list_plans()] == ["pending"]


def test_a_token_stays_used_after_an_uncertain_execution(tmp_path: Path) -> None:
    sent: list[int] = []

    def live(*_a: Any) -> dict[str, Any]:
        sent.append(1)
        return {"ok": False, "execution_state": "UNKNOWN"}

    _cfg, arbiter, safety, go = _guarded(tmp_path, live)
    go()
    assert arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
    _seed_fresh_ctx(arbiter)
    res = go()
    assert res["error_code"] == "ERR_PLAN_HASH_MISMATCH" and "already consumed" in res["error"] and sent == [1], res
    assert safety.list_plans() == []


def test_a_valid_plan_alone_is_not_enough(tmp_path: Path) -> None:
    sent, live = _counting()
    _cfg, arbiter, safety, go = _guarded(tmp_path, live)
    with arbiter._lock:
        arbiter._last_vehicle["rpm"] = 850.0
    res = go()
    assert res["blocked_by_safety"] and res["error_code"] != "ERR_PLAN_HASH_MISMATCH" and sent == [], res
    assert [p["status"] for p in safety.list_plans()] == ["pending"]


# --- Architecture: the decisions stay with their owners -------------------------------------------------------------------

# Fields of a backup manifest or of its verification record that decide whether a backup may be trusted.
TRUST_FIELDS = {
    "provenance_ok", "created_utc_valid", "age_hours", "age_hours_exact", "manifest_hmac", "provenance_source", "live_topology_confirmed",
    "svt_topology_confirmed", "svt_direct_read_failed", "has_both_fa_and_svt", "svt_acquired_utc_valid", "svt_age_hours", "published",
    "in_backup_store", "svt_ist_source", "verified_ncd_cafds_by_ecu", "verified_ncd_cafd_versions_by_ecu", "rejected_ncds",
    "imported_offline",
}
BACKUP_OWNERS = {"safety/backups.py", "safety/backup_assessment.py"}
BACKUP_READERS = {
    "safety/gate.py": ({"age_hours", "created_utc_valid"}, "shows the values in the check; the assessment decides"),
    "server_helpers/backup_tool_helpers.py": (
        {"svt_ist_source", "svt_direct_read_failed", "manifest_hmac"}, "writes a new manifest and checks it before it replaces the old one"),
    "tools/backup_safety_tools.py": ({"published"}, "reports that the marker of a new backup could not be removed"),
    "tools/setup_tools.py": ({"imported_offline"}, "stricter than the assessment: an imported FA cannot prove a manual gearbox"),
}
MANIFEST_FILE_USERS = {
    "arbiter/state_store.py": "refuses to delete a published backup during cleanup; layer 1 sibling, trusts nothing",
    "server_helpers/backup_tool_helpers.py": "writes the manifest",
    "server_helpers/svt_fa.py": "individual-data (IDR) archives, another format with its own integrity check",
}
PLAN_STATE = {"_plans", "_plan_lock", "_plan_ledger", "expires_at_mono", "consumed_utc", "content_hash"}
PLAN_STATE_USERS = {"safety/plans.py": "owner", "safety/gate.py": "facade that only delegates"}
PLAN_HASH_CALLERS = {
    "safety/plans.py": "owner",
    "safety/gate.py": "facade, and a digest for a preflight that registers nothing",
    "orchestrator/engine.py": "compares the previewed content before and after the preview; the ledger issues the token",
}
CONTENT_HASHES = {
    ("safety/plans.py", "compute_plan_hash"): "owner",
    ("safety/backups.py", "_compute_manifest_hmac"): "seal of a backup manifest",
    ("server_helpers/prepared_tal.py", "prepared_coding_tal_path"): "names the TAL of a preview; its SHA-256 is bound into the plan",
    ("tools/ista_live_tools.py", "ista_abl_session"): "names the config of a preview; its SHA-256 is bound into the plan",
    ("tools/ista_live_tools.py", "register_ista_live_tools"): "encloses the function above",
    ("clients/ista/client.py", "_call_unlocked"): "signature that the worker checks on its own",
}


def _modules() -> list[tuple[str, ast.Module]]:
    out = []
    for path in sorted(SRC.rglob("*.py")):
        rel = path.relative_to(SRC).as_posix()
        if not rel.startswith("ui"):  # the read-only cockpit shows backups and decides nothing
            out.append((rel, ast.parse(path.read_text(encoding="utf-8"))))
    return out


def _read_keys(tree: ast.Module) -> set[Any]:
    keys = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args and isinstance(n.args[0], ast.Constant):
            keys.add(n.args[0].value)
        elif isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load) and isinstance(n.slice, ast.Constant):
            keys.add(n.slice.value)
    return keys


def test_only_the_owners_judge_a_backup() -> None:
    fields: dict[str, set[Any]] = {}
    manifests = set()
    for rel, tree in _modules():
        if rel in BACKUP_OWNERS:
            continue
        if found := _read_keys(tree) & TRUST_FIELDS:
            fields[rel] = found
        if any(isinstance(n, ast.Constant) and n.value == "golden_manifest.json" for n in ast.walk(tree)):
            manifests.add(rel)
    assert fields == {rel: names for rel, (names, _why) in BACKUP_READERS.items()}
    assert manifests == set(MANIFEST_FILE_USERS)


def test_only_the_ledger_decides_about_plans() -> None:
    state, hashes, content = set(), set(), set()
    for rel, tree in _modules():
        for n in ast.walk(tree):
            if isinstance(n, ast.Attribute) and n.attr in PLAN_STATE:
                state.add(rel)
            if isinstance(n, ast.Attribute) and n.attr == "compute_plan_hash":
                hashes.add(rel)
            if isinstance(n, ast.FunctionDef):
                used = {f"{a.value.id}.{a.attr}" for a in ast.walk(n) if isinstance(a, ast.Attribute) and isinstance(a.value, ast.Name)}
                if {"hashlib.sha256", "json.dumps"} <= used:
                    content.add((rel, n.name))
    assert state == set(PLAN_STATE_USERS)
    assert hashes == set(PLAN_HASH_CALLERS)
    assert content == set(CONTENT_HASHES)

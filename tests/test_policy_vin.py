"""One VIN policy: format, padding, agreement of readings, and the actions that a contradicting VIN must stop."""

from __future__ import annotations

import ast
import json
from itertools import permutations, product
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

import bmw_ai_bridge
from bmw_ai_bridge import vin_policy as vp
from bmw_ai_bridge.clients.esys_client import is_nhtsa_valid_vin
from bmw_ai_bridge.clients.ista_kb import compute_vin_check_digit
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.diagnostics import EdiabasScanner, VehicleFacts
from bmw_ai_bridge.mcp_helpers import validate_test_automation_target_binding
from bmw_ai_bridge.mcp_helpers.responses import classify_vin_candidates, collect_ediabas_vin_candidates
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import is_valid_vin, validate_fa_svt_vin_binding
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.backup_tool_helpers import validate_offline_fa_xml, validate_offline_svt_xml
from bmw_ai_bridge.server_helpers.coding_validation import validate_tal_xml_content
from bmw_ai_bridge.server_helpers.esys_properties import _validate_properties_target_binding
from bmw_ai_bridge.server_helpers.health_audit_helpers import evaluate_health_report_vin_consistency
from bmw_ai_bridge.server_helpers.svt_fa import _collect_idr_backup_files
from bmw_ai_bridge.server_helpers.transport import _select_discovered_enet_vehicle
from bmw_ai_bridge.server_helpers.vin_telemetry import VinObservations, extract_ecu_vin_info

A = "WBXHT3301PCH12345"
B = "WBXHT3304PCH54321"
# Same last seven characters as A, another car.
A_TWIN = "WBA5R1C07PCH12345"
A7, B7 = A[-7:], B[-7:]
IP = "169.254.10.20"


# --- one value -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "kind", "normalized"),
    [
        (A, "full", A),
        (f"  {A.lower()} ", "full", A),
        (A + "7", "malformed", A),  # CAS FGNR with an 18th character
        (A7, "short", A7),
        ("0" * 10 + A7, "malformed", A7),
        ("Y" * 10 + A7, "malformed", A7),
        ("*" * 10 + A7, "malformed", A7),
        ("0" * 17, "placeholder", "0" * 17),
        ("F" * 7, "placeholder", "F" * 7),
        ("X" * 10 + "0" * 7, "placeholder", "X" * 10 + "0" * 7),
        (A.replace("H", "O"), "malformed", A.replace("H", "O")),
        (A[:16], "malformed", A[:16]),
        (A[:6], "malformed", A[:6]),
        ("", "missing", ""),
        ("   ", "missing", ""),
        (None, "missing", ""),
        (True, "missing", ""),
    ],
)
def test_kind_and_normalization(raw: Any, kind: str, normalized: str) -> None:
    assert vp.classify_vin(raw) == kind
    assert vp.normalize_ecu_vin(raw) == normalized
    assert is_valid_vin(raw) is vp.is_valid_full_vin(raw) is (kind == "full")


def test_padding_and_source_stay_on_record() -> None:
    reading = vp.read_vin("0" * 10 + A7, source="g_cas.IDENT", complete=False)
    assert (reading.value, reading.kind, reading.padded, reading.source, reading.complete) == (A7, "short", True, "g_cas.IDENT", False)
    assert vp.read_vin(A).padded is False


def test_check_digit_is_not_part_of_the_format() -> None:
    expected = vp.expected_nhtsa_check_digit(A)
    assert expected is not None
    good = A[:8] + expected + A[9:]
    bad = A[:8] + ("1" if expected != "1" else "2") + A[9:]
    assert is_nhtsa_valid_vin(good) and compute_vin_check_digit(good) == (True, expected)
    assert not is_nhtsa_valid_vin(bad) and compute_vin_check_digit(bad) == (False, expected)
    # A European VIN with a "wrong" check digit is a valid VIN and matches itself.
    assert is_valid_vin(bad) and vp.compare_vins(bad, bad) == "same_vehicle"
    assert compute_vin_check_digit(A7) == (False, None) and not is_nhtsa_valid_vin("")


@pytest.mark.parametrize(
    ("a", "b", "decision"),
    [
        (A, A.lower(), "same_vehicle"),
        (A, B, "conflict"),
        (A, A_TWIN, "conflict"),
        (A, B7, "conflict"),
        (A7, B7, "conflict"),
        (A, A7, "not_comparable"),
        (A7, A7, "not_comparable"),
        (A, A[:16], "not_comparable"),
        (A, "0" * 17, "unknown"),
        (A, "", "unknown"),
        (None, None, "unknown"),
    ],
)
def test_pairwise_decision(a: Any, b: Any, decision: str) -> None:
    assert vp.compare_vins(a, b) == vp.compare_vins(b, a) == decision


# --- several readings: order, repetition and missing fields ----------------------------------------------------------

NOISE = ("", None, "0" * 17, "F" * 7)


@pytest.mark.parametrize(
    ("values", "decision", "best"),
    [
        ((A,), "same_vehicle", A),
        ((A, A7), "same_vehicle", A),
        ((A, "0" * 10 + A7), "same_vehicle", A),
        ((A7,), "not_comparable", A7),
        ((A, B), "conflict", ""),
        ((A, A_TWIN), "conflict", ""),
        ((A, A_TWIN, A7), "conflict", ""),
        ((A, B7), "conflict", ""),
        ((A7, B7), "conflict", ""),
        ((), "unknown", ""),
    ],
)
def test_agreement_ignores_order_repetition_and_missing_fields(values: tuple[str, ...], decision: str, best: str) -> None:
    for extra in ((), values[:1], (NOISE[0], NOISE[2]), (NOISE[1], NOISE[3])):
        for order in permutations((*values, *extra)):
            readings = vp.VinReadings.of(order)
            assert (readings.decision, readings.best_vin) == (decision, best), order
            assert vp.vins_conflict(order) is (decision == "conflict")


def _ok(*rows: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"ok": True, "is_broadcast": False, "sets": [{"JOB_STATUS": "OKAY"}, *rows], **extra}


def test_one_response_gives_the_same_verdict_for_every_row_order() -> None:
    rows = ({"FGNR17": A}, {"FGNR17": B}, {"CPS_VIN7": A7}, {"FGNR17": "0" * 17}, {"FGNR17": ""})
    for order in permutations(rows):
        info = collect_ediabas_vin_candidates(_ok(*order))
        assert info["vin_conflict"] and info["verified_vin"] == info["best_vin"] == ""


def test_a_later_single_reply_does_not_lift_a_conflict() -> None:
    replies = {"IDENT": _ok({"FGNR17": A}, {"FGNR17": B}), "CPS_LESEN": _ok({"CPS_VIN17": A}), "AIF_LESEN": _ok({"FGNR17": A})}
    for order in permutations(replies):
        obs = VinObservations()
        for job in order:
            obs.add(extract_ecu_vin_info(replies[job]), source=job)
        verdict = obs.classify()
        assert verdict["vin_conflict"] is True and verdict["best_vin"] == ""
        assert sorted(verdict["vin_sources"][A]) == sorted(replies) and verdict["vin_sources"][B] == ["IDENT"]
        assert obs.readings.verified_vin == ""


def test_only_a_complete_full_vin_verifies() -> None:
    for vin, loss, verified in ((A, {}, A), (A, {"unread_sets_count": 1}, ""), (A7, {}, "")):
        assert collect_ediabas_vin_candidates(_ok({"FGNR17": vin}, **loss))["verified_vin"] == verified


def test_old_entry_points_keep_their_shape() -> None:
    assert classify_vin_candidates([A], [B7]) == {
        "best_vin": "", "full_vins": [A], "short_vins": [B7], "vin_conflict": False, "vin_suffix_conflict": True,
    }


# --- hints and discovery ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("hint", "discovered", "code"),
    [
        (A, A, None), (A7, A, None), (A7, A7, None),
        (A, A7, "ERR_VIN_MISMATCH"),  # a car that only states a suffix is not the car of a full hint
        (A, A_TWIN, "ERR_VIN_MISMATCH"), (B7, A, "ERR_VIN_MISMATCH"), (A[:16], A, "ERR_VIN_MISMATCH"), ("0" * 17, A, "ERR_VIN_MISMATCH"),
    ],
)
def test_discovery_selection_by_hint(hint: str, discovered: str, code: str | None) -> None:
    for vehicles in permutations(({"ip": IP, "vin": discovered}, {"ip": "169.254.9.9", "vin": B if B7 not in hint else A})):
        ip, _vin, err = _select_discovered_enet_vehicle(list(vehicles), vin_hint=hint)
        assert (json.loads(err)["error_code"] if err else None) == code
        assert ip == ("" if code else IP)


@pytest.mark.parametrize(
    ("ecu_vins", "verified", "hint", "discovery", "refused"),
    [
        ((A, A7), A, A, A, False),
        ((A7,), "", A, A, False),
        ((B7,), "", A, "", True),  # missing full VIN, still another car
        ((B7,), "", "", A, True),
        ((A,), "", B, "", True),
        ((A,), A, B7, "", True),
    ],
)
def test_health_report_identity(ecu_vins: tuple[str, ...], verified: str, hint: str, discovery: str, refused: bool) -> None:
    for order in permutations(ecu_vins):
        report: dict[str, Any] = {"warnings": [], "ok": True, "vin": verified}
        mismatch, clear, err = evaluate_health_report_vin_consistency(
            hr_ecu_vins={f"ecu{i}": v for i, v in enumerate(order)}, req_hr_vin_hint=hint, disc_hr_vin=discovery,
            verified_hr_vin=verified, eff_ip=IP, report=report,
        )
        assert mismatch is False and clear is refused and (err is not None) is refused


# --- tools on a synthetic car ----------------------------------------------------------------------------------------

F48 = {
    "g_cas": ("BDC_BODY1", 0x40), "g_kombi": ("KOMBI_F48", 0x60), "g_dsc": ("DSC_F48", 0x29),
    "g_airbag": ("ACSM4I", 0x01), "g_motor": ("MEVD17_2", 0x12),
}
NOT_FITTED = {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}


class _Car:
    """`vins` overrides single (group, job) replies; everything else answers without a VIN."""

    def __init__(self, vins: dict[tuple[str, str], dict[str, Any]]) -> None:
        self.vins = vins

    def call(self, cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True, "interface": "ENET"}
        sgbd, job = str(p.get("sgbd") or "").lower(), str(p.get("job") or "")
        if job == "IDENT_FUNKTIONAL":
            return _ok({"VARIANTE": "F01"}) if sgbd == "f01" else dict(NOT_FITTED)
        if sgbd not in F48:
            return dict(NOT_FITTED)
        if job == "IDENT":
            prg, addr = F48[sgbd]
            reply = self.vins.get((sgbd, job), {})
            return _ok({"VARIANTE": prg, "ID_SG_ADR": addr}, *reply.get("sets", []))
        if (sgbd, job) in self.vins:
            return self.vins[(sgbd, job)]
        return _ok() if job == "FS_LESEN" else {"ok": False, "error_text": "SYS-0010: JOB NOT FOUND"}


@pytest.fixture
def bridge(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[ExecutionOrchestrator, Callable[..., dict[str, Any]]]]:
    cfg.safety.require_golden_backup = False
    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda *_a, **_kw: {"state": "clear", "processes": [], "error": ""})
    tools = create_server(cfg, orchestrator=orch)._tool_manager._tools

    def _run(tool: str, vins: dict[tuple[str, str], dict[str, Any]], **kw: Any) -> dict[str, Any]:
        monkeypatch.setattr(orch.ista_net, "call", _Car(vins).call)
        orch.arbiter.clear_vehicle_context()
        orch.arbiter.record_vehicle_context(vin=A, interface="ENET", target_ip=IP, voltage_v=13.7, rpm=0.0)
        return json.loads(tools[tool].fn(interface="ENET", enet_ip=IP, **kw))

    yield orch, _run
    orch.close()


STATUS_JOB, CPS_JOB = ("g_cas", "STATUS_FAHRGESTELLNUMMER"), ("g_cas", "CPS_LESEN")


@pytest.mark.parametrize("tool", ["vehicle_connect", "vehicle_health_report", "vehicle_pre_purchase_audit", "ista_vehicle_test"])
def test_a_conflict_on_the_car_voids_the_context_in_every_order(bridge: Any, tool: str) -> None:
    orch, run = bridge
    kw: dict[str, Any] = {"vehicle_connect": {"auto_discover_enet": False}, "vehicle_pre_purchase_audit": {"include_psdz_forensics": False}}.get(tool, {})
    for first, second, extra in product((A, B), (A, B), ("", A7)):
        if first == second:
            continue
        rows = [{"FGNR17": first}, {"FGNR17": second}, {"CPS_VIN7": extra}]
        # The conflict is in the first reply; the replies after it name one car only.
        res = run(tool, {("g_cas", "IDENT"): {"sets": rows}, STATUS_JOB: _ok({"FGNR17": A}), CPS_JOB: _ok({"CPS_VIN17": A})}, **kw)
        assert res.get("error_code") == "ERR_VIN_MISMATCH" or res.get("vin_mismatch") is True, res
        assert not res.get("vin_verified") and orch.arbiter.get_fresh_context() == {}


def test_connect_and_hint_disagree_even_when_the_full_vin_is_missing(bridge: Any) -> None:
    orch, run = bridge
    for reads in ({STATUS_JOB: _ok({"FGNR17": A})}, {CPS_JOB: _ok({"CPS_VIN7": A7})}, {STATUS_JOB: _ok({"FGNR17": A}, unread_sets_count=1)}):
        for tool, kw in (("vehicle_connect", {"auto_discover_enet": False}), ("vehicle_pre_purchase_audit", {"include_psdz_forensics": False})):
            assert run(tool, reads, vin_hint=B, **kw)["error_code"] == "ERR_VIN_MISMATCH"


def test_vehicle_test_keeps_the_context_of_the_car_that_answers(bridge: Any) -> None:
    orch, run = bridge
    same = run("ista_vehicle_test", {("g_cas", "IDENT"): {"sets": [{"FGNR17": A}]}})
    assert "vin_mismatch" not in same and orch.arbiter.get_fresh_context()["vin"] == A
    other = run("ista_vehicle_test", {("g_cas", "IDENT"): {"sets": [{"CPS_VIN7": B7}]}})
    assert other["vin_mismatch"] is True and orch.arbiter.get_fresh_context() == {}


def test_scan_topology_needs_an_undisputed_vin() -> None:
    class _Kb:
        def decode_vin_offline(self, vin: str) -> dict[str, Any]:
            return {"type_code_info": {"chassis": "I20", "model": "iX xDrive40", "engine": "-"}}

    def _topology(known: str, *idents: tuple[str, str]) -> str:
        car = _Car({(grp, "IDENT"): {"sets": [{"FGNR17": v}]} for grp, v in idents})
        scan = EdiabasScanner(car, ista_kb=_Kb()).scan_ecus(
            ["g_cas", "g_kombi"], interface="ENET", remote_host=IP, vehicle_facts=lambda: VehicleFacts(known, False)
        )
        return str(scan.powertrain["topology"])

    assert _topology(A) == _topology("", ("g_cas", A)) == _topology(A, ("g_cas", A7)) == "bev"
    for x, y in ((A, B), (B, A), (A, B7), (B7, A)):
        assert _topology("", ("g_cas", x), ("g_kombi", y)) == _topology(A, ("g_cas", x), ("g_kombi", y)) == "unknown"


# --- FA, SVT, TAL and backup against the car -------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _fa(path: Path, vin: str) -> Path:
    return _write(path, f'<faList><fa><header vinLong="{vin}"/><standardFA series="F048" typeKey="HT33"/></fa></faList>')


def _svt(path: Path, *vins: str) -> Path:
    return _write(path, "<svt>" + "".join(f"<ecu><vin>{v}</vin></ecu>" for v in vins) + "</svt>")


@pytest.mark.parametrize(
    ("fa", "svts", "target", "ok"),
    [
        (A, [(A,), (A7, "0" * 17)], A, True),
        (A, [()], A, True),
        (B, [(B,)], A, False),
        (A, [(B,)], A, False),
        (A, [(B7,)], A, False),
        (A, [(A_TWIN, A7)], A, False),
        (A, [(A[:16],)], A, False),
        (A, [(A,), (B7,)], "", False),
        ("", [(A,), (B,)], "", False),  # nothing else to compare the two SVT files with
        ("", [(A7,), (B7,)], "", False),
        ("", [(A,), (A7,)], "", True),
    ],
)
def test_fa_and_svt_must_belong_to_the_target(tmp_path: Path, fa: str, svts: list[tuple[str, ...]], target: str, ok: bool) -> None:
    fa_path = str(_fa(tmp_path / "fa.xml", fa)) if fa else None
    paths = [_svt(tmp_path / f"svt{i}.xml", *vins) for i, vins in enumerate(svts)]
    for order in permutations(paths):
        _vin, err = validate_fa_svt_vin_binding(fa_path, list(order), target)
        assert (err is None) is ok, err
        assert ok or (err is not None and err["error_code"] == "ERR_VIN_MISMATCH" and err["blocked_by_safety"])


@pytest.mark.parametrize(
    ("vins", "target", "ok"),
    [
        ((A,), A, True), ((A, A7), A, True), ((), A, True), ((B,), A, False), ((A, B7), A, False),
        ((A, B), "", False), ((A7, B7), "", False), ((A, A7), "", True),
    ],
)
def test_tal_must_belong_to_the_target(tmp_path: Path, vins: tuple[str, ...], target: str, ok: bool) -> None:
    for order in permutations(vins):
        tal = _write(tmp_path / "tal.xml", "<tal>" + "".join(f"<vin>{v}</vin>" for v in order) + "</tal>")
        _summary, err = validate_tal_xml_content(tal, expected_vin=target)
        assert ((err or {}).get("error_code") != "ERR_VIN_MISMATCH") is ok


@pytest.mark.parametrize(("stored", "ok"), [((A, A7), True), ((A,), True), ((A, B7), False), ((B,), False), ((A7, B7), False)])
def test_idr_backup_must_belong_to_the_target(tmp_path: Path, stored: tuple[str, ...], ok: bool) -> None:
    for i, order in enumerate(permutations(stored)):
        root = tmp_path / f"idr{i}"
        root.mkdir()
        for n, vin in enumerate(order):
            _svt(root / f"svt{n}.xml", vin)
        files, _sizes, err = _collect_idr_backup_files(root, target_vin=A)
        assert (err is None) is ok and bool(files) is ok


def test_offline_golden_backup_input_must_belong_to_the_target(tmp_path: Path) -> None:
    body = '<ecu><diagnosticAddress physicalOffset="64"/><standardSVK><partIdentification><processClass>CAFD</processClass><id>000017BE</id><mainVersion>1</mainVersion><subVersion>2</subVersion><patchVersion>3</patchVersion></partIdentification></standardSVK></ecu>'
    for vin, ok in ((A, True), (A7, True), (B, False), (B7, False)):
        svt = _write(tmp_path / "svt.xml", f"<svt><vin>{vin}</vin>{body}</svt>")
        err = validate_offline_svt_xml(str(svt), A, require_embedded_vin=True)
        assert (err is None or "ERR_VIN" not in err) is ok, err
    for vin in (B, A7, "0" * 17, A.replace("H", "O")):
        assert "ERR_VIN" in str(validate_offline_fa_xml(str(_fa(tmp_path / "fa.xml", vin)), A))


@pytest.mark.parametrize(("vin", "bound", "ok"), [(A, A, True), (A7, A, False), (B, A, False), (A7, A7, False), ("0" * 17, "0" * 17, False)])
def test_a_short_or_placeholder_vin_never_authorises_a_write(tmp_path: Path, vin: str, bound: str, ok: bool) -> None:
    props = _write(tmp_path / "c.properties", f"CONNECTION = vin\nGATEWAY_VIN = {vin}\n")
    assert (_validate_properties_target_binding(["-connection", str(props)], expected_vin=bound, expected_ip="", require_bound_target=True) is None) is ok
    cfg_json = _write(tmp_path / "ta.json", json.dumps({"Parameters": {"Vin": vin}}))
    err = validate_test_automation_target_binding(cfg_json, expected_vin=bound, is_mutating=True)
    assert (err is None) is ok, err


# --- architecture ----------------------------------------------------------------------------------------------------

GUARDED = ("tools", "server_helpers", "diagnostics", "arbiter", "mcp_helpers", "safety", "clients", "orchestrator")
# (file, function): why a seven or seventeen there is no VIN rule.
ALLOWED = {
    ("server_helpers/coding_readback.py", "_extract_header_cafd_info"): "7 bytes of a CAFD SGBMID in an NCD S0 line",
    ("server_helpers/ncd_staging.py", "_extract_ncd_cafd_sgbmid_from_bytes"): "7 bytes of a CAFD SGBMID",
    ("server_helpers/ncd_staging.py", "_validate_ncd_files_for_ecu"): "7 bytes of a CAFD SGBMID in an NCD S0 line",
}


def _const(node: ast.AST | None) -> Any:
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        return -node.operand.value if isinstance(node.operand.value, int) else None
    return node.value if isinstance(node, ast.Constant) else None


def _own_vin_rules(source: str) -> list[tuple[str, int, str]]:
    """(function, line, what) for every VIN length, suffix, regex or placeholder rule written out in `source`."""
    found: list[tuple[str, int, str]] = []

    def visit(node: ast.AST, func: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func = node.name
        what = ""
        if isinstance(node, ast.Compare):
            sides = [node.left, *node.comparators]
            is_len = any(isinstance(s, ast.Call) and isinstance(s.func, ast.Name) and s.func.id == "len" for s in sides)
            numbers = {_const(e) for s in sides for e in (s.elts if isinstance(s, (ast.Tuple, ast.List, ast.Set)) else [s])}
            what = "length" if is_len and numbers & {7, 17} else ""
        elif isinstance(node, ast.Slice):
            bounds = (_const(node.lower), _const(node.upper))
            what = "slice" if bounds in {(-7, None), (10, 17), (None, 17), (-17, None)} else ""
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "endswith":
            names = [ast.unparse(node.func.value), *(ast.unparse(a) for a in node.args if not isinstance(a, (ast.Constant, ast.Tuple)))]
            what = "endswith" if any("vin" in n.lower() for n in names) else ""
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            what = "pattern" if any(p in node.value for p in ("9]{17}", "9]{7}", "0FXY")) else ""
        if what:
            found.append((func, getattr(node, "lineno", 0) or 0, what))
        for child in ast.iter_child_nodes(node):
            visit(child, func)

    visit(ast.parse(source), "<module>")
    return found


def test_no_module_writes_its_own_vin_rule() -> None:
    root = Path(bmw_ai_bridge.__file__).parent
    offenders, used = [], set()
    for folder in GUARDED:
        for path in sorted((root / folder).rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            for func, line, what in _own_vin_rules(path.read_text(encoding="utf-8")):
                if (rel, func) in ALLOWED:
                    used.add((rel, func))
                else:
                    offenders.append(f"{rel}:{line} {func}: {what}")
    assert not offenders, "use bmw_ai_bridge.vin_policy instead:\n" + "\n".join(offenders)
    assert used == set(ALLOWED), "allow-list entries that no longer match anything"


@pytest.mark.parametrize(
    "snippet",
    ["len(v) == 17", "len(v) not in (7, 17)", "v[-7:] == w", "s[:17]", "target_vin.endswith(x)", "x.endswith(req_vin)", 're.compile(r"[A-Z0-9]{17}")', 'set(v) <= set("0FXY")'],
)
def test_the_architecture_check_recognises_a_copied_rule(snippet: str) -> None:
    assert _own_vin_rules(snippet)


def test_vin_policy_is_layer_zero() -> None:
    tree = ast.parse(Path(vp.__file__).read_text(encoding="utf-8"))
    imports = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert imports <= {"__future__", "re", "collections.abc", "dataclasses", "typing"}

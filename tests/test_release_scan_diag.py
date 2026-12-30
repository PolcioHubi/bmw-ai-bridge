"""Regressions for the diagnosis and setup defects of the release scan.

The result rows are what BMW's own SGBDs returned in an EDIABAS simulation (no vehicle): same field names, texts and units.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.mcp_helpers import _READ_ONLY_EXACT_JOBS, _READ_ONLY_JOBS_BY_SGBD, is_ediabas_job_mutating
from bmw_ai_bridge.measurement_policy import GearReading, read_gear
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.health_audit_helpers import read_gearbox_odometer
from bmw_ai_bridge.server_helpers.vin_telemetry import _extract_voltage_bounds, engine_rpm_probes

REPO = Path(__file__).resolve().parents[1]
VIN = "WBA00000XAA000001"
IP = "169.254.2.3"
Row = dict[str, Any]

NOT_FITTED = {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
NO_ARGUMENT = {"ok": False, "api_ok": True, "is_broadcast": False, "job_status": "ERROR_ARGUMENT", "error": "ERROR_ARGUMENT"}


def _reply(*rows: Row) -> dict[str, Any]:
    return {"ok": True, "api_ok": True, "is_broadcast": False, "job_status": "OKAY", "sets": [{}, *({**r, "JOB_STATUS": "OKAY"} for r in rows)]}


# GSZFB1, GSZFBCE, GSZF04GA: 22 DA 27 is the lever, 22 DA 2E the gearbox
def _zf_lever(num: int, text: str) -> Row:
    return {"STAT_WAEHLHEBELPOSITION": num, "STAT_WAEHLHEBELPOSITION_EINH": "0-n", "STAT_WAEHLHEBELPOSITION_TEXT": text}


def _zf_gearbox(gear: str, drive_range: str) -> Row:
    return {
        "STAT_ISTGANG": 1, "STAT_ISTGANG_INFO": "Eingelegter Gang im Getriebe: P, R, N, 0-8", "STAT_ISTGANG_TEXT": gear,
        "STAT_FAHRSTUFE": 1, "STAT_FAHRSTUFE_INFO": "Eingelegte Fahrstufe: P, R, N, D, M", "STAT_FAHRSTUFE_TEXT": drive_range,
    }


LEVER_AT_REST = _zf_lever(0, "Grundstellung")
NOTHING = GearReading()


# --- 1. gearbox position ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("row", "expect"),
    [
        (LEVER_AT_REST, NOTHING),
        (_zf_lever(1, "P-Taster"), NOTHING),
        (_zf_lever(3, "N - neutral"), NOTHING),
        ({"STAT_TEXT_WAEHLHEBEL_STELLUNG_TEXT": "N"}, NOTHING),
        ({"STAT_WH_POSITION_WERT": 0, "STAT_WH_POSITION_TEXT": "CENTER"}, NOTHING),
        ({"STAT_WH_POSITION_WERT": 9, "STAT_WH_POSITION_TEXT": "P"}, NOTHING),
        (_zf_lever(4, "D - dauer"), GearReading(driving_hint="D")),
        (_zf_lever(2, "R - rückwärts"), GearReading(driving_hint="R")),
        (_zf_lever(7, "M/S"), GearReading(driving_hint="M/S")),
        (_zf_gearbox("P - parken", "P - parken"), GearReading("P")),
        (_zf_gearbox("N - neutral", "N - neutral"), GearReading("N")),
        (_zf_gearbox("Gang 1", "D - dauer"), GearReading("D")),
        (_zf_gearbox("Gang 2", "M - manuelle Schaltgasse"), GearReading("M")),
        (_zf_gearbox("Gang 3", "P - parken"), GearReading(conflict=("GANG 3", "P"))),
        (_zf_gearbox("ungültiger Wert", "ungültiger Wert"), NOTHING),
        (_zf_gearbox("P - parken", "ung\ufffdltiger Wert"), NOTHING),
        (_zf_gearbox("Gang 3", "ungültiger Wert"), GearReading(driving_hint="GANG 3")),
        ({"STAT_ISTGANG": 0, "STAT_ISTGANG_TEXT": "Neutral"}, NOTHING),
        ({"STAT_POS_PRND": 8, "STAT_POS_PRND_INFO": "Wählhebelstellung 5=D 6=N 7=R 8=P", "STAT_POS_PRND_TEXT": "P"}, GearReading("P")),
        ({"STAT_POS_PRND": 5, "STAT_POS_PRND_TEXT": "D"}, GearReading("D")),
        ({"STAT_POS_PRND": -1, "STAT_POS_PRND_TEXT": "ungültig"}, NOTHING),
        ({"STAT_GANGANZEIGE_TEXT": "Dunkelschaltung, P, R, N, D", "STAT_FAHRSTUFE": 1, "STAT_FAHRSTUFE_TEXT": "P"}, GearReading("P")),
        ({"STAT_GANGANZEIGE_TEXT": "3", "STAT_FAHRSTUFE": 0, "STAT_FAHRSTUFE_TEXT": "Dunkelschaltung"}, GearReading(driving_hint="3")),
        ({"STAT_GETRIEBEPOSITION_WERT": 9, "STAT_GETRIEBEPOSITION_TEXT": "P"}, GearReading("P")),
        ({"STAT_GETRIEBEPOSITION_WERT": 0, "STAT_GETRIEBEPOSITION_TEXT": "FEHLER"}, NOTHING),
        ({"STAT_FAHRSTUFE_TEXT": "something new"}, GearReading("SOMETHING NEW")),
        ({"STAT_FAHRSTUFE": 1}, GearReading("RAW:1")),
    ],
    ids=lambda v: str(next((x for k, x in v.items() if k.endswith("_TEXT")), "number")) if isinstance(v, dict) else "",
)
def test_gear_reading(row: Row, expect: GearReading) -> None:
    assert read_gear([{}, row]) == expect


def test_an_incomplete_reply_proves_driving_but_never_park() -> None:
    assert read_gear([_zf_gearbox("P - parken", "P - parken")], complete=False) == NOTHING
    assert read_gear([_zf_gearbox("Gang 1", "D - dauer")], complete=False).position == "D"


@pytest.fixture
def bench(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    cfg.safety.require_golden_backup = False
    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda *_a, **_kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.ista_net, "ediabas_end", lambda: {"ok": True, "released": True})
    tools = {name: t.fn for name, t in create_server(cfg, orchestrator=orch)._tool_manager._tools.items()}
    sent: list[tuple[str, str, str]] = []

    def drive(jobs: dict[tuple[str, str], dict[str, Any]], *, functional: str = "f01") -> None:
        """Lets the car answer `jobs[(sgbd, args or job)]`; every other fitted ECU refuses the argument, as an SGBD does."""
        fitted = {sgbd for sgbd, _ in jobs}

        def call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            sgbd, job, arg = str(p.get("sgbd") or "").lower(), str(p.get("job") or ""), str(p.get("args") or "")
            if cmd == "ediabas_init":
                return {"ok": True}
            sent.append((sgbd, job, arg))
            if job == "IDENT_FUNKTIONAL":
                return _reply({"VARIANTE": functional}) if sgbd == functional else NOT_FITTED
            if job == "STATUS_FAHRGESTELLNUMMER" and sgbd in ("g_cas", "d_cas"):
                return _reply({"STAT_FGNR17_WERT": VIN})
            return jobs.get((sgbd, arg or job), NO_ARGUMENT if sgbd in fitted else NOT_FITTED)

        monkeypatch.setattr(orch.ista_net, "call", call)

    yield SimpleNamespace(orch=orch, tools=tools, drive=drive, sent=sent)
    orch.close()


# BDC_G05 answers SPANNUNG_KLEMMEN only; three outputs, of which the last is not fitted.
G05_TERMINALS = {
    "STAT_KLEMMEN_SPANNUNG_30B_1_WERT": 12.65, "STAT_KLEMMEN_SPANNUNG_30B_1_EINH": "V",
    "STAT_KLEMMEN_SPANNUNG_30B_2_WERT": 12.61, "STAT_KLEMMEN_SPANNUNG_30B_2_EINH": "V",
    "STAT_KLEMMEN_SPANNUNG_30B_3_WERT": 65.535, "STAT_KLEMMEN_SPANNUNG_30B_3_EINH": "V",
    "STAT_KLEMMEN_SPANNUNG_15_WERT": 0.0, "STAT_KLEMMEN_SPANNUNG_15_EINH": "V",
    "STAT_KLEMMEN_SPANNUNG_50_WERT": 0.0, "STAT_KLEMMEN_SPANNUNG_50_EINH": "V",
}
WHEELS = {f"STAT_GESCHWINDIGKEIT_RAD_{w}_WERT": 0.0 for w in ("VL", "VR", "HL", "HR")}
G05: dict[tuple[str, str], dict[str, Any]] = {
    ("g_cas", "IDENT"): _reply({"VARIANTE": "BDC_G05"}),
    ("g_cas", "ARG;SPANNUNG_KLEMMEN"): _reply(G05_TERMINALS),
    ("g_motor", "IDENT"): _reply({"VARIANTE": "DME9FF_R"}),
    ("g_motor", "ARG;MOTORDREHZAHL"): _reply({"STAT_MOTORDREHZAHL_WERT": 0.0, "STAT_MOTORDREHZAHL_EINH": "1/min"}),
    ("g_dsc", "ARG;GESCHWINDIGKEIT_RAD"): _reply(WHEELS),
    ("g_egs", "IDENT"): _reply({"VARIANTE": "GSZFBCE"}),
    ("g_egs", "ARG;WAEHLHEBEL_STELLUNG"): _reply(LEVER_AT_REST),
}
GEARBOX = ("g_egs", "ARG;ISTGANG")


def _connect(bench: SimpleNamespace, **kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(bench.tools["vehicle_connect"](interface="ENET", enet_ip=IP, auto_discover_enet=False, **kw))
    assert out["ok"] is True, out
    return out


def _may_code(bench: SimpleNamespace, *, confirmed: bool) -> bool:
    out = bench.tools["vehicle_safety_preflight"](risk="coding", vin=VIN, target_ecus_hex=["40"], confirm_vehicle_stationary_pn_brake=confirmed)
    return bool(json.loads(out)["passed"])


@pytest.mark.parametrize(
    ("change", "gear", "missing", "alone", "confirmed"),
    [
        # The position is measured: no confirmation needed.
        ({GEARBOX: _reply(_zf_gearbox("P - parken", "P - parken"))}, "P", [], True, True),
        # Only the resting lever: not measured, and the confirmation of the operator counts as for any missing gear.
        ({}, "", ["gear"], False, True),
        # Evidence of a driving position blocks, whatever the operator confirms.
        ({("g_egs", "ARG;WAEHLHEBEL_STELLUNG"): _reply(_zf_lever(4, "D - dauer"))}, "D", [], False, False),
        ({GEARBOX: _reply(_zf_gearbox("Gang 1", "D - dauer"))}, "D", [], False, False),
        # The gearbox knows better than a lever that is just being moved.
        ({GEARBOX: _reply(_zf_gearbox("P - parken", "P - parken")), ("g_egs", "ARG;WAEHLHEBEL_STELLUNG"): _reply(_zf_lever(4, "D - dauer"))}, "P", [], True, True),
    ],
    ids=["gearbox_in_park", "lever_at_rest", "lever_to_d", "gearbox_in_d", "gearbox_beats_lever"],
)
def test_vehicle_connect_reads_the_gearbox_instead_of_the_lever(
    bench: SimpleNamespace, change: dict[Any, Any], gear: str, missing: list[str], alone: bool, confirmed: bool
) -> None:
    bench.drive({**G05, **change})
    out = _connect(bench)
    assert (out["gear_position"], out["telemetry_missing"], out["has_egs"]) == (gear, missing, True), out
    assert (_may_code(bench, confirmed=False), _may_code(bench, confirmed=True)) == (alone, confirmed)


def test_a_car_without_gearbox_ecu_is_asked_only_once(bench: SimpleNamespace) -> None:
    bench.drive({k: v for k, v in G05.items() if k[0] != "g_egs"})
    assert _connect(bench)["telemetry_missing"] == ["gear"]
    assert [job for sgbd, job, _ in bench.sent if sgbd == "g_egs"] == ["STATUS_LESEN", "IDENT"]


# --- 2 and 8. supply voltage of the later body controllers -----------------------------------------------------------


@pytest.mark.parametrize(
    ("row", "expect"),
    [
        (G05_TERMINALS, [12.61, 12.65]),
        # Every output reports "invalid": nothing was measured, so this is neither 65 V nor a reason to report an overvoltage.
        ({**G05_TERMINALS, "STAT_KLEMMEN_SPANNUNG_30B_1_WERT": 65.535, "STAT_KLEMMEN_SPANNUNG_30B_2_WERT": 65.535}, None),
        ({"STAT_SPANNUNG_KLEMME_30L1_WERT": 65535.0, "STAT_SPANNUNG_KLEMME_30L1_EINH": "mV"}, None),
        # A real overvoltage and a flat battery are still seen.
        ({**G05_TERMINALS, "STAT_KLEMMEN_SPANNUNG_30B_2_WERT": 16.4}, [12.65, 16.4]),
        ({**G05_TERMINALS, "STAT_KLEMMEN_SPANNUNG_30B_2_WERT": 9.1}, [9.1, 12.65]),
        # 30B is switched, so a direct battery line in the same reply wins.
        ({**G05_TERMINALS, "STAT_SPANNUNG_KLEMME_30_WERT": 12.4, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}, [12.4, 12.4]),
        # CAS4, FEM: the supply of the steering lock is off while the car is parked.
        (
            {"STAT_SPANNUNG_KLEMME_30ELV_WERT": 0.0, "STAT_SPANNUNG_KLEMME_30ELV_EINH": "V",
             "STAT_SPANNUNG_KLEMME_30B_WERT": 12.65, "STAT_SPANNUNG_KLEMME_30B_EINH": "V"},
            [12.65, 12.65],
        ),
        ({"STAT_SPANNUNG_KLEMME_30ELV_WERT": 12.6, "STAT_SPANNUNG_KLEMME_30ELV_EINH": "V"}, None),
        ({"STAT_KLEMMEN_SPANNUNG_15_WERT": 12.6, "STAT_KLEMMEN_SPANNUNG_15_EINH": "V"}, None),
    ],
    ids=["g05", "all_invalid", "invalid_mv", "too_high", "flat", "direct_line_wins", "elv_off", "elv_only", "terminal_15"],
)
def test_supply_voltage(row: Row, expect: list[float] | None) -> None:
    _volts, low, high, _all = _extract_voltage_bounds(_reply(row))
    assert (None if low is None else [low, high]) == expect


def test_g05_without_a_valid_supply_reading_stays_blocked(bench: SimpleNamespace) -> None:
    park = {GEARBOX: _reply(_zf_gearbox("P - parken", "P - parken"))}
    invalid = {k: 65.535 if k.endswith("_WERT") else v for k, v in G05_TERMINALS.items()}
    for terminals, voltage, allowed in ((G05_TERMINALS, 12.61, True), (invalid, None, False)):
        bench.drive({**G05, **park, ("g_cas", "ARG;SPANNUNG_KLEMMEN"): _reply(terminals)})
        assert _connect(bench)["voltage_v"] == voltage
        assert _may_code(bench, confirmed=True) is allowed


# --- 4. engine speed that only STATUS_MESSWERTE reports ----------------------------------------------------------------


def test_status_messwerte_is_a_read_only_where_it_was_verified() -> None:
    job = "STATUS_MESSWERTE"
    assert job not in _READ_ONLY_EXACT_JOBS
    assert is_ediabas_job_mutating(job, "MEVD17KW", "") is False
    # not verified, or known to redefine a measuring block first; a group name hides which SGBD will run
    for sgbd in ("me17n45", "mev17n46", "zuheiz_b", "ekp_ds2", "d_motor", "g_motor", "mevd17kw.prg", ""):
        assert is_ediabas_job_mutating(job, sgbd, "") is True, sgbd
    assert is_ediabas_job_mutating(job, "mevd17kw", "ARG;X") is True
    assert is_ediabas_job_mutating(job, "mevd17kw") is True, "unknown arguments"
    assert is_ediabas_job_mutating(job) is True
    assert is_ediabas_job_mutating("STATUS_MESSWERTE_BLOCK", "mevd17kw", "") is True


def test_the_worker_uses_the_same_sgbd_list() -> None:
    text = (REPO / "workers" / "ista-dotnet" / "Safety" / "WorkerSafetyGuard.cs").read_text(encoding="utf-8-sig")
    block = text.split("ReadOnlyJobsBySgbd =", 1)[1].split("};", 1)[0]
    listed = {job: set(re.findall(r'"([^"]+)"', names)) for job, names in re.findall(r'\["(\w+)"\] = [^{]*\{([^}]*)\}', block)}
    assert listed == {job: set(names) for job, names in _READ_ONLY_JOBS_BY_SGBD.items()}


@pytest.mark.parametrize(
    ("sgbd", "args", "guarded"),
    [("mevd17kw", "", False), ("MEVD17KW", "", False), ("mevd17kw", "ARG;X", True), ("me17n45", "", True), ("d_motor", "", True)],
)
def test_the_built_worker_decides_alike(cfg: BridgeConfig, sgbd: str, args: str, guarded: bool) -> None:
    if not cfg.workers.ista_dotnet_exe.is_file():
        pytest.skip("C# worker not built")
    client = IstaDotNetClient(cfg)
    try:
        # An interface that does not exist stops an admitted job before EDIABAS is even started.
        params = {"sgbd": sgbd, "job": "STATUS_MESSWERTE", "args": args, "interface": "NONE", "remote_host": ""}
        res = client.call("ediabas_job", params, timeout_s=15.0)
    finally:
        client.close()
    assert res["ok"] is False and (res.get("blocked_by_worker_guard") is True) is guarded, res
    assert ("Unsupported EDIABAS interface" in str(res.get("error"))) is not guarded, res


E70: dict[tuple[str, str], dict[str, Any]] = {
    ("d_cas", "IDENT"): _reply({"VARIANTE": "CAS3"}),
    ("d_motor", "IDENT"): _reply({"VARIANTE": "MEVD17KW"}),
    ("d_motor", "STATUS_UBATT"): _reply({"STAT_UBATT_WERT": 12.7, "STAT_UBATT_EINH": "V"}),
    ("mevd17kw", "STATUS_MESSWERTE"): _reply({"STAT_NMOT_W_MW_WERT": 0.0, "STAT_NMOT_W_MW_EINH": "1/min"}),
    ("d_dsc", "STATUS_RADGESCHWINDIGKEIT"): _reply(WHEELS),
    ("d_egs", "IDENT"): _reply({"VARIANTE": "GSB233"}),
}


@pytest.mark.parametrize("prg, rpm", [("MEVD17KW", 0.0), ("ME17N45", None)])
def test_e70_engine_speed(bench: SimpleNamespace, prg: str, rpm: float | None) -> None:
    bench.drive({**E70, ("d_motor", "IDENT"): _reply({"VARIANTE": prg}), ("me17n45", "STATUS_MESSWERTE"): E70["mevd17kw", "STATUS_MESSWERTE"]}, functional="e70")
    out = _connect(bench, series_hint="E70")
    assert (out["architecture"], out["rpm"], "rpm" in out["telemetry_missing"]) == ("BN2000_E_SERIES", rpm, rpm is None), out
    assert _may_code(bench, confirmed=True) is (rpm is not None)
    report = json.loads(bench.tools["vehicle_health_report"](interface="ENET", enet_ip=IP, scan_mode="eseries", include_psdz_ecu_health=False))
    assert report["rpm"] == rpm, report
    asked = {sgbd for sgbd, job, _ in bench.sent if job == "STATUS_MESSWERTE"}
    assert asked == ({"mevd17kw"} if rpm is not None else set())


def test_a_running_e70_engine_is_seen(bench: SimpleNamespace) -> None:
    running = _reply({"STAT_NMOT_W_MW_WERT": 680.0, "STAT_NMOT_W_MW_EINH": "1/min"})
    bench.drive({**E70, ("mevd17kw", "STATUS_MESSWERTE"): running}, functional="e70")
    assert _connect(bench, series_hint="E70")["rpm"] == 680.0
    assert _may_code(bench, confirmed=True) is False


def test_the_probe_goes_to_the_resolved_sgbd_only() -> None:
    assert engine_rpm_probes("d_motor", "msd85")[-1] == ("msd85", "STATUS_MESSWERTE", "")
    assert all(job != "STATUS_MESSWERTE" for _, job, _ in engine_rpm_probes("d_motor", ""))


# --- 7. odometer copy of the gearbox -----------------------------------------------------------------------------------


@pytest.mark.parametrize("arg", ["KILOMETERSTAND_WERT", "KILOMETERSTAND", None])
def test_gearbox_odometer(arg: str | None) -> None:
    asked: list[str] = []
    notes: list[tuple[str, str, bool]] = []

    def run_job(_tag: str, params: dict[str, Any]) -> dict[str, Any]:
        asked.append(params["args"])
        row = {"STAT_KILOMETERSTAND_WERT": 62000.0, "STAT_KILOMETERSTAND_EINH": "km"}
        return _reply(row) if params["args"] == f"ARG;{arg}" else NO_ARGUMENT

    audit: dict[str, Any] = {"odometer_sources": {}}
    vb = SimpleNamespace(unavailable=lambda name, msg, *, required_for_pass=True: notes.append((name, msg, required_for_pass)))
    read_gearbox_odometer(run_job, "gszfb1", {"interface": "ENET", "remote_host": IP}, audit, vb)
    assert audit["odometer_sources"] == ({"egs_zf8hp_km": 62000.0} if arg else {})
    if arg:
        assert not notes and asked[-1] == f"ARG;{arg}"
    else:
        ((name, msg, required),) = notes
        assert name == "gearbox_odometer" and "gszfb1" in msg and "NOT compared" in msg and required is False


# --- 5 and 6. setup.ps1 ------------------------------------------------------------------------------------------------

_PS = shutil.which("powershell")
needs_powershell = pytest.mark.skipif(_PS is None, reason="Windows PowerShell 5.1 required")


def _run_setup_function(tmp_path: Path, body: str) -> str:
    """Loads only the function definitions of setup.ps1, never the script itself."""
    script = tmp_path / "probe.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n$t = $null; $e = $null\n"
        f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{REPO / 'setup.ps1'}', [ref]$t, [ref]$e)\n"
        "if ($e.Count) { throw \"setup.ps1 has $($e.Count) parse errors\" }\n"
        "$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false) |"
        " ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }\n" + body,
        encoding="utf-8-sig",
    )
    out = subprocess.run(
        [str(_PS), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout


@needs_powershell
@pytest.mark.parametrize(
    ("kept_exe", "kept_java", "changed"),
    [
        ('"../workers/ista-dotnet/bin/Release/net48/BmwIstaBridge.exe"', "'../workers/esys-java/build'", []),
        ('"../workers/ista-dotnet/bin/Release/net48/BmwIstaBridge.exe"', '"../workers/esys-java"', []),
        ('"../workers/ista-dotnet/bin/x64/Release/net48/BmwIstaBridge.exe"', '"../workers/esys-java/build"', ["ista_dotnet_exe"]),
        (r'"C:\\old\\BmwIstaBridge.exe"', r"'C:\old\classes'", ["ista_dotnet_exe", "esys_java_classes"]),
    ],
    ids=["same", "same_source_folder", "old_exe", "both_elsewhere"],
)
def test_setup_names_the_lines_a_kept_config_needs(tmp_path: Path, kept_exe: str, kept_java: str, changed: list[str]) -> None:
    exe = tmp_path / "workers" / "ista-dotnet" / "bin" / "Release" / "net48" / "BmwIstaBridge.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"")
    java = tmp_path / "workers" / "esys-java"
    config = tmp_path / "config" / "bridge.toml"
    config.parent.mkdir()
    config.write_text(f"[workers]\nista_dotnet_exe = {kept_exe}\nesys_java_classes = {kept_java}\n", encoding="utf-8")
    before = config.read_bytes()
    out = _run_setup_function(
        tmp_path,
        f"$built = [ordered]@{{ ista_dotnet_exe = @(Get-WorkerExePath '{tmp_path}' 'x64'); esys_java_classes = @('{java / 'build'}', '{java}') }}\n"
        f"Get-WorkerConfigChange (Get-Content -LiteralPath '{config}' -Raw -Encoding UTF8) '{config.parent}' $built\n"
        f"Get-WorkerConfigChange (Get-Content -LiteralPath '{config}' -Raw -Encoding UTF8) '{config.parent}' ([ordered]@{{}})",
    )
    wanted = {"ista_dotnet_exe": exe, "esys_java_classes": java / "build"}
    assert out.splitlines() == [f"{key} = {json.dumps(str(wanted[key]))}" for key in changed]
    assert config.read_bytes() == before


@needs_powershell
def test_setup_finds_a_running_worker_of_this_folder(tmp_path: Path) -> None:
    exe = tmp_path / "workers" / "ista-dotnet" / "bin" / "Release" / "net48" / "BmwIstaBridge.exe"
    exe.parent.mkdir(parents=True)
    shutil.copy2(Path(r"C:\Windows\System32\PING.EXE"), exe)  # stands in for the worker: any program that keeps running
    # Asked by PID: workers of other test runs exist on this PC too, and one that is just ending counts for every folder.
    ask = (
        f"'{tmp_path}', '{tmp_path / 'other'}' | ForEach-Object "
        "{ [int](@(Get-RunningBridgeWorker $_ | ForEach-Object { $_.ProcessId }) -contains PID) }"
    )
    worker = subprocess.Popen([str(exe), "-n", "60", "127.0.0.1"], stdout=subprocess.DEVNULL)
    try:
        ask = ask.replace("PID", str(worker.pid))
        assert _run_setup_function(tmp_path, ask).split() == ["1", "0"]
    finally:
        worker.kill()
        worker.wait(10)
    assert _run_setup_function(tmp_path, ask).split() == ["0", "0"]


@needs_powershell
def test_setup_tells_its_own_java_worker_from_other_java_programs(tmp_path: Path) -> None:
    def proc(pid: int, name: str, path: str, line: str) -> str:
        return f"[pscustomobject]@{{ ProcessId = {pid}; Name = '{name}'; ExecutablePath = {path}; CommandLine = {line} }}"

    procs = [
        proc(1, "java.exe", "'C:\\jdk\\bin\\java.exe'", "'java -cp C:/repo/workers/esys-java/build;x.jar EsysPsdzWorker'"),
        proc(2, "java.exe", "'C:\\jdk\\bin\\java.exe'", "'java -cp C:\\repo\\workers\\esys-java\\build;x.jar org.gradle.Daemon'"),
        proc(3, "java.exe", "'C:\\jdk\\bin\\java.exe'", "'java -cp D:\\copy\\workers\\esys-java\\build EsysPsdzWorker'"),
        proc(4, "javaw.exe", "$null", "$null"),
        proc(5, "BmwIstaBridge.exe", "'D:\\copy\\workers\\ista-dotnet\\bin\\BmwIstaBridge.exe'", "''"),
        proc(6, "BmwIstaBridge.exe", "$null", "$null"),  # started as administrator: its folder is hidden, so assume the worst
    ]
    out = _run_setup_function(tmp_path, f"Select-BridgeWorkerProcess -Processes @({', '.join(procs)}) -RepoDir 'C:\\repo' | ForEach-Object {{ $_.ProcessId }}")
    assert out.split() == ["1", "6"]


def test_setup_refuses_before_it_changes_anything() -> None:
    main: Callable[[str], int] = (REPO / "setup.ps1").read_text(encoding="utf-8-sig").index
    check = main("Get-RunningBridgeWorker $RepoRoot")
    assert check < main("-m venv") and check < main("pip install") and check < main("& $dotnet @dotnetArgs")

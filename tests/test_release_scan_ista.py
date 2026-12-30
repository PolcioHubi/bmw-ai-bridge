"""Release scan, ISTA zone: D-CAN port read-back, ISTA vehicle reports as run proof, long paths, fault codes, dialog texts."""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Iterator

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.mcp_helpers.ta_classifier import validate_test_automation_target_binding
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.ista_live_helpers import _enforce_new_ta_report_artifact, _snapshot_result_dir_detailed
from bmw_ai_bridge.server_helpers.transport import _resolve_live_ctx
from tests.test_wave3_dotnet_worker import (
    _TA_STUB_CS,
    SYNTH_VIN_A,
    SYNTH_VIN_B,
    _compile_cs,
    _find_csc,
    _require_worker_exe,
    _setup_fake_ista,
    _WorkerSession,
)

LONG = "\\\\?\\"

# --- D-CAN opened without a port --------------------------------------------------------------------------------------


@pytest.fixture
def connect_dcan(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda *_a, **_kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.ista_net, "dcan_info", lambda *_a, **_kw: {})
    monkeypatch.setattr("bmw_ai_bridge.server_helpers.transport.select_dcan_com_port", lambda com_port="", enet_ip="": (com_port, []))
    tool = create_server(cfg, orchestrator=orch)._tool_manager._tools["vehicle_connect"].fn

    def run(read_back: str, **kw: Any) -> tuple[dict[str, Any], set[str], Any]:
        hosts: set[str] = set()

        def call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": "STD:OBD", "remote_host": p.get("remote_host") or read_back}
            hosts.add(str(p.get("remote_host")))
            if (p.get("sgbd"), p.get("job")) == ("g_cas", "IDENT"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "FEM_20", "FGNUMMER": SYNTH_VIN_A}]}
            if p.get("job") == "IDENT_FUNKTIONAL":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", call)
        return json.loads(tool(interface="DCAN", **kw)), hosts, orch.arbiter

    yield run
    orch.close()


def test_dcan_without_a_port_binds_the_session_to_the_port_that_was_opened(connect_dcan: Any) -> None:
    reply, hosts, arbiter = connect_dcan("COM3")
    assert reply["com_port"] == "COM3" and any("COM3" in n for n in reply["transport_notes"]), reply
    assert hosts == {"COM3"}  # the worker refuses a write whose host does not name the open session
    assert arbiter.get_fresh_context()["target_ip"] == "COM3"
    assert _resolve_live_ctx(arbiter, interface="DCAN")[3] == "COM3"


def test_dcan_keeps_a_named_port_and_never_invents_one(connect_dcan: Any) -> None:
    named, hosts, _ = connect_dcan("COM3", com_port="COM7")
    assert (named["com_port"], hosts) == ("COM7", {"COM7"})
    unknown, hosts, _ = connect_dcan("FTDI0")
    assert (unknown["com_port"], hosts) == ("", {""}) and any("Pass com_port" in n for n in unknown["transport_notes"]), unknown


# --- Vehicle report of ISTA -------------------------------------------------------------------------------------------


def _dtc(location: int, text: str) -> str:
    return (f"<DTC><dtcId>9014600123456789</dtcId><F_ORT>{location}</F_ORT><F_ORT_TEXT>{text}</F_ORT_TEXT>"
            "<DTCContext /><Id>9014600123456789</Id></DTC>")


def _ecu(name: str, address: int, answered: bool, faults: str = "", infos: str = "") -> str:
    return (f"<VARIANTE>{name}</VARIANTE><TITLE_ECUTREE>{name[:3]}</TITLE_ECUTREE><ID_SG_ADR>{address}</ID_SG_ADR>"
            f"<FEHLER>{faults}</FEHLER><INFO>{infos}</INFO><ECU_SGBD>{name}</ECU_SGBD>"
            f"<COMMUNICATION_SUCCESSFULLY>{str(answered).lower()}</COMMUNICATION_SUCCESSFULLY>")


def _vehicle(vin: str = SYNTH_VIN_A, answered: bool = True, faults: str = "", infos: str = "") -> str:
    """The shape that the XmlSerializer of ISTA gives BMW.Rheingold.CoreFramework.DatabaseProvider.Vehicle."""
    dme = _ecu("DME_BX8", 18, answered, faults, infos)
    return ('<?xml version="1.0" encoding="utf-8"?><Vehicle xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><VCI><VCIType>UNKNOWN</VCIType></VCI>'
            f"<VIN17>{vin}</VIN17><ECU><ECU>{dme}</ECU><ECU>{_ecu('EGS_XX', 24, False)}</ECU></ECU>"
            f"<SelectedECU>{dme}</SelectedECU></Vehicle>")


REPORT = f"RG_TRANS_{SYNTH_VIN_A}20261230120000.xml"
# Extra abilities of the stand-in for TestAutomation.exe: console text, a report beyond 260 characters, and action types to discover.
_STUB = _TA_STUB_CS.replace(
    "        int exitCode = 0;\n",
    r"""        if (cfg.ContainsKey("console")) Console.WriteLine(cfg["console"]);
        if (cfg.ContainsKey("move_to"))
        {
            string to = @"\\?\" + cfg["move_to"];
            for (int i = to.IndexOf('\\', 7); i > 0; i = to.IndexOf('\\', i + 1)) CreateDirectoryW(to.Substring(0, i), IntPtr.Zero);
            if (!MoveFileW(targetFile, to)) return 9;
        }
        int exitCode = 0;
""",
).replace(
    "    private static int Main(",
    r"""    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern bool CreateDirectoryW(string path, IntPtr attributes);
    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern bool MoveFileW(string from, string to);
    private static int Main(""",
) + "".join(f"public class {n}Action {{ }}\n" for n in (
    "ServiceHostGlobal", "ConfigurationChange", "VehicleIdentificationAndTest", "VehicleIdentificationByVin",
    "InteractionData", "FinalizeTest", "Search", "GenerateReport", "ZipResult",
))


@pytest.fixture(scope="module")
def ta(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[_WorkerSession, Path, Path]]:
    root = tmp_path_factory.mktemp("ista")
    home, release, exports = _setup_fake_ista(root, _find_csc())
    (root / "Stub2.cs").write_text(_STUB, encoding="utf-8")
    _compile_cs(_find_csc(), root / "Stub2.cs", release / "TestAutomation.exe")
    session = _WorkerSession(_require_worker_exe(), home, exports)
    yield session, release, exports
    session.close()
    shutil.rmtree(LONG + str(exports), ignore_errors=True)  # pytest cannot remove the long paths itself


def _folder(ta: Any) -> Path:
    folder = ta[2] / f"r{time.time_ns()}"
    folder.mkdir()
    return folder


def _run(
    ta: Any, text: str, *, name: str = REPORT, mutating: bool = False, expected_vin: str = SYNTH_VIN_A, move_to: str = "", **stub: Any
) -> dict[str, Any]:
    """One run of the stand-in through the worker and then through the Python check, as the tools do it."""
    session, release, _exports = ta
    folder = _folder(ta)
    actions = [{"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}}] + ([{"Name": "SearchAction"}] if mutating else [])
    cfg = folder.with_suffix(".json")
    cfg.write_text(json.dumps({"TestAutomationResult": str(folder), "VehiclesActions": [{"Actions": actions}]}), encoding="utf-8")
    if move_to:
        stub["move_to"] = str(folder / move_to / name)
        assert len(stub["move_to"]) > 260
    target = (release if move_to else folder / "20261230_120000_guid") / name
    (release / "ta_stub_behavior.json").write_text(json.dumps({"write_file": str(target), "content": text, "exit_code": 0, **stub}), encoding="utf-8")
    snap = _snapshot_result_dir_detailed(folder)
    if mutating:
        r = session.call_mutating_ta(cfg, expected_vin=expected_vin)
    else:
        r = session.call("ista_test_automation", {"config_json_path": str(cfg), "dry_run": False, "timeout_sec": 30, "expected_vin": expected_vin})
    return _enforce_new_ta_report_artifact(r, folder, snap, is_mutating=mutating)


@pytest.mark.parametrize("faults", ["", _dtc(1146882, "Gemisch zu mager")])
def test_a_read_only_run_is_confirmed_by_the_vehicle_report(ta: Any, faults: str) -> None:
    r = _run(ta, _vehicle(faults=faults))
    assert (r["ok"], r["execution_confirmed"], r["execution_outcome"]) == (True, True, "CONFIRMED_OK"), r


@pytest.mark.parametrize(
    ("text", "extra", "why"),
    [
        (_vehicle(vin=SYNTH_VIN_B), {}, SYNTH_VIN_B),
        (_vehicle(), {"expected_vin": SYNTH_VIN_B}, "more than one VIN"),
        (_vehicle(answered=False), {}, "no ECU answered"),
        (_vehicle(), {"console": "[2026-12-30 12:00:00] INFO: Action 'FinalizeTestAction' cannot be executed"}, "cannot be executed"),
        (_vehicle(), {"console": "[2026-12-30 12:00:00] ERROR: Timeout"}, ""),
        (_vehicle(), {"exit_code": 1}, ""),
        (_vehicle(), {"name": "vehicle.xml"}, ""),
        (_vehicle()[:-20], {}, ""),
        (_vehicle().replace("Vehicle", "Car"), {}, ""),
    ],
)
def test_a_vehicle_report_that_does_not_fit_confirms_nothing(ta: Any, text: str, extra: dict[str, Any], why: str) -> None:
    r = _run(ta, text, **extra)
    assert (r["ok"], r["execution_confirmed"]) == (False, False), r
    assert r.get("execution_outcome") != "CONFIRMED_OK" and why in str(r.get("error")), r


def test_a_mutating_run_stays_unknown_and_says_what_to_check(ta: Any) -> None:
    r = _run(ta, _vehicle(), mutating=True)
    assert (r["ok"], r["execution_confirmed"], r["execution_outcome"], r["unresolved"]) == (False, False, "UNKNOWN", True), r
    assert r["no_step_proof_in_report"] is True
    for part in ("does not record there which ABL", "bus stays locked", "clear_unresolved_bus_state"):
        assert part in r["error"]
    proven = _run(ta, "<TestReport status='completed'/>", name="r.xml", mutating=True)
    assert (proven["execution_outcome"], "no_step_proof_in_report" in proven) == ("CONFIRMED_OK", False), proven


def test_a_report_on_disk_alone_confirms_no_run(ta: Any) -> None:
    folder = _folder(ta)
    (folder / REPORT).write_text(_vehicle(), encoding="utf-8")
    r = ta[0].call("ista_parse_ta_result", {"result_dir": str(folder)})
    assert (r["vehicle_report_found"], r["execution_confirmed"]) == (True, False), r


def test_a_report_beyond_260_characters_is_found(ta: Any) -> None:
    deep = f"20261230_120000_{'a' * 36}\\20261230_120000_{SYNTH_VIN_A}_{'b' * 36}{'c' * 60}"
    r = _run(ta, _vehicle(), move_to=deep)
    assert (r["ok"], r["execution_outcome"], r["post_snapshot_complete"]) == (True, "CONFIRMED_OK", True), r
    path = r["parsed_results"]["final_report_file"]
    assert len(path) > 260 and not path.startswith(LONG) and os.path.exists(LONG + path)


def test_fault_code_ecu_and_info_memory_come_from_the_right_fields(ta: Any) -> None:
    folder = _folder(ta)
    faults = _dtc(1146882, "Gemisch zu mager") + _dtc(18770, "Unterspannung")
    (folder / REPORT).write_text(_vehicle(faults=faults, infos=_dtc(2228225, "Hinweis")), encoding="utf-8")
    r = ta[0].call("ista_parse_ta_result", {"result_dir": str(folder)})
    assert "9014600123456789" not in json.dumps(r)
    assert [d["code"] for d in r["dtcs"]] == ["118002", "4952"], r["dtcs"]  # each once, although SelectedECU repeats the ECU
    assert [d["code"] for d in r["info_memory"]] == ["220001"], r["info_memory"]
    ecus = {e["name"]: e for e in r["ecus"]}
    assert ecus["DME_BX8"]["address"] == "0x12", ecus
    assert ecus["DME_BX8"]["status"] != ecus["EGS_XX"]["status"], ecus


def test_a_ready_made_code_of_another_report_is_left_alone(ta: Any) -> None:
    folder = _folder(ta)
    (folder / "r.xml").write_text("<TestReport status='completed'><DTC><ID>8041B6</ID></DTC></TestReport>", encoding="utf-8")
    r = ta[0].call("ista_parse_ta_result", {"result_dir": str(folder)})
    assert [d["code"] for d in r["dtcs"]] == ["8041B6"]


# --- Building the configuration ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("workflow", ["zip_results", "execute_abl"])
def test_generate_report_is_left_out_when_its_page_is_missing(ta: Any, workflow: str) -> None:
    session, release, exports = ta
    page = release / "XmlComparers" / "TemplatePage.html"

    def build() -> tuple[list[str], str]:
        out = exports / f"b{time.time_ns()}.json"
        r = session.call("ista_build_ta_config", {"workflow": workflow, "vin": SYNTH_VIN_A, "interface": "ENET", "enet_ip": "169.254.1.2",
                                                  "abl_name": "ABL-X", "out_config_path": str(out), "result_dir": str(exports / "res")})
        assert r["ok"] is True, r
        doc = json.loads(out.read_text(encoding="utf-8"))
        return [a["Name"] for a in doc["VehiclesActions"][0]["Actions"]], json.dumps(r)

    names, reply = build()
    assert "GenerateReportAction" not in names and "TemplatePage.html" in reply, names
    page.parent.mkdir()
    page.write_text("<html/>", encoding="utf-8")
    try:
        names, reply = build()
        assert "GenerateReportAction" in names and "TemplatePage.html" not in reply, names
    finally:
        shutil.rmtree(page.parent)


def _dialog_config(folder: Path, text: str, key: str = "ContainsText") -> bytes:
    rule = {"Id": "1", "ContainsText": "x", "Question": "", "Answer": "OK", key: text}
    actions = [{"Name": "InteractionDataAction", "Parameters": {"DefaultResponse": False, "InteractionData": [rule]}},
               {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}}]
    return json.dumps({"TestAutomationResult": str(folder), "VehiclesActions": [{"Actions": actions}]}).encode()


def _binding_error(raw: bytes) -> str | None:
    return validate_test_automation_target_binding(
        Path("x.json"), expected_vin=SYNTH_VIN_A, config_bytes=raw, is_mutating=True, require_full_vin=True, require_result_dir=True)


@pytest.mark.parametrize("text", ["Achtung: Zuendung einschalten", "Motor starten? Ja/..\\Nein", "12:30"])
@pytest.mark.parametrize("key", ["ContainsText", "Question", "Answer"])
def test_normal_dialog_text_is_accepted_on_both_sides(ta: Any, tmp_path: Path, key: str, text: str) -> None:
    folder = _folder(ta)
    raw = _dialog_config(folder, text, key)
    assert _binding_error(raw) is None
    cfg = folder.with_suffix(".json")
    cfg.write_bytes(raw)
    (ta[1] / "ta_stub_behavior.json").write_text(
        json.dumps({"write_file": str(folder / "r.xml"), "content": "<TestReport status='completed'/>"}), encoding="utf-8")
    assert ta[0].call_mutating_ta(cfg, expected_vin=SYNTH_VIN_A)["execution_outcome"] == "CONFIRMED_OK"


def test_network_paths_and_nul_stay_refused_in_dialog_text(tmp_path: Path) -> None:
    for text in ("\\\\server\\share", "//server/share", " \\\\server\\share", "a\x00b"):
        assert "dialog text" in str(_binding_error(_dialog_config(tmp_path, text))), text
    assert _binding_error(_dialog_config(tmp_path, "C:evil", "Other")) is not None  # any other key keeps the strict rule
    outside = json.loads(_dialog_config(tmp_path, "ok"))
    outside["Question"] = "C:evil"
    assert _binding_error(json.dumps(outside).encode()) is not None

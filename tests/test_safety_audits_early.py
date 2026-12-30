"""Wave 2..Wave 8 security, hardening, red-team, external, Grok, ChatGPT, and deep-audit regressions."""

from __future__ import annotations

import json
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from tests._helpers import _create_verified_backup, _sample_f48_fa_xml

from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
from bmw_ai_bridge.clients.esys_client import (
    ALLOWED_BATCH_COMMANDS,
    SECURITY_LIFECYCLE_BATCH_COMMANDS,
    EsysClient,
    normalize_gateway_url,
)
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.config import PsdzIdentityConfig, load_config
from bmw_ai_bridge.mcp_helpers import (
    classify_test_automation_config,
    err_response,
    extract_first_value,
    extract_numeric_value,
    is_ediabas_job_mutating,
    parse_dtc_hex,
)
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.presets import (
    ALL_SERVICE_PROCEDURES,
    ALL_TELEMETRY_PRESETS,
    F48_ECU_MAP,
    F48_SERVICE_PROCEDURES,
    F48_TELEMETRY_PRESETS,
    UNIVERSAL_SCAN_GROUPS,
    UNIVERSAL_SERVICE_PROCEDURES,
    UNIVERSAL_TELEMETRY_PRESETS,
    resolve_bmw_platform,
)
from bmw_ai_bridge.safety import (
    SafetyGate,
    is_dme_sgbd,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
)
from bmw_ai_bridge.server import create_server
from tests._helpers import hide_host_processes


def test_wave2_safety_helpers_and_presets_regressions(cfg, tmp_path):
    cfg.safety.require_measured_telemetry_for_live_writes = False  # isolate wave2 checks; live telemetry interlock tested in wave4
    gate = SafetyGate(cfg)
    vin = "WBXHT3C30G5E48324"
    bdir = _create_verified_backup(cfg, vin)
    mcp = create_server(cfg)
    tools = mcp._tool_manager._tools

    # 1. DME normalization closes 0x012 leading-zero bypass & full-path/alias SGBDs
    assert normalize_ecu_hex("0x012") == "12"
    assert normalize_ecu_hex("0012") == "12"
    assert normalize_ecu_hex("") == ""
    for r in ("flash", "coding", "fsc"):
        pf = gate.evaluate_preflight(risk=r, vin=vin, voltage_v=13.8, rpm=0, target_ecus_hex=["0x012"], allow_dme_flash=False)
        assert not pf.passed, f"0x012 DME bypass not blocked for risk={r}"

    assert is_dme_sgbd(r"D:\BMW\ISPI\TRIC\ISTA\Ediabas\ECU\dme_bx8.prg") is True
    assert is_dme_sgbd("d_motor") is True
    assert is_dme_sgbd("f01") is True
    assert is_dme_sgbd("bdc_g11") is False

    # 2. Reject bool as numeric voltage/rpm and in extract_numeric_value
    assert not gate.evaluate_preflight(risk="coding", vin=vin, voltage_v=True, rpm=0).passed  # type: ignore[arg-type]
    assert not gate.evaluate_preflight(risk="coding", vin=vin, voltage_v=13.0, rpm=False).passed  # type: ignore[arg-type]
    assert extract_numeric_value({"ok": True, "sets": [{"STAT_KL30_WERT": True}]}, ("KL30",)) is None
    assert extract_first_value({"ok": True, "sets": [{"STAT_V_EINH": "V", "STAT_V_WERT": "13.2"}]}, ("STAT_V",)) == "13.2"

    # 3. Strict 17-char VIN validation blocks path traversal
    assert is_valid_vin(vin) is True
    assert is_valid_vin("../evil") is False
    bad_bk = json.loads(tools["vehicle_backups_manage"].fn(vin="../evil", action="list"))
    assert bad_bk["ok"] is False

    # 4. err_response can NEVER be overwritten to ok=True
    er = json.loads(err_response("ERR_TEST", "boom", extra={"ok": True, "detail": "x"}))
    assert er["ok"] is False and er["detail"] == "x"

    # 5. parse_dtc_hex preserves all-digit hex DTCs and handles binary F_HEX_CODE & F_ORT_NR
    assert parse_dtc_hex({"F_HEX_CODE": "140010"}) == "140010"
    assert parse_dtc_hex({"F_HEX_CODE": "14 00 10"}) == "140010"
    assert parse_dtc_hex({"F_ORT_NR": 8405430}) == "8041B6"

    # 6. Hardened TestAutomation classifier: missing Parameters, lowercase keys, SfaDeployAction
    ta_no_params = tmp_path / "ta_noparams.json"
    ta_no_params.write_text(json.dumps({"VehiclesActions": [{"Actions": [{"Name": "ExecuteMeasurePlanAction"}]}]}), encoding="utf-8")
    assert classify_test_automation_config(ta_no_params)[:2] == ("flash", True)

    ta_lower = tmp_path / "ta_lower.json"
    ta_lower.write_text(json.dumps({"vehiclesactions": [{"actions": [{"name": "ExecuteMeasurePlanAction"}]}]}), encoding="utf-8")
    assert classify_test_automation_config(ta_lower)[:2] == ("flash", True)

    ta_sfa = tmp_path / "ta_sfa.json"
    ta_sfa.write_text(json.dumps({"VehiclesActions": [{"Actions": [{"Name": "SfaDeployAction", "Parameters": {}}]}]}), encoding="utf-8")
    assert classify_test_automation_config(ta_sfa)[:2] == ("flash", True)

    # 7. esys_ecu_advanced blocks mutating extra_args BEFORE cvn_calc and on version
    r_cvn_inj = json.loads(tools["esys_ecu_advanced"].fn(batch_command="cvn_calc", extra_args=["-talexecution", "x.properties"], dry_run=False))
    assert r_cvn_inj["ok"] is False and r_cvn_inj["blocked_by_safety"] is True
    r_code_inj = json.loads(tools["esys_ecu_advanced"].fn(batch_command="version", extra_args=["-code"], dry_run=False))
    assert r_code_inj["ok"] is False and r_code_inj["blocked_by_safety"] is True

    # 8. Plan hash MUST be registered via dry_run=True and binds allow_bl_update!
    fake_tal = tmp_path / "TAL2.xml"
    fake_tal.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
    dry_tal = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(fake_tal), allow_bl_update=False, voltage_v=13.8, rpm=0, dry_run=True,
    ))
    assert dry_tal["ok"] is True
    ph = dry_tal["plan_hash"]
    tampered_bl = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(fake_tal), allow_bl_update=True, voltage_v=13.8, rpm=0,
        dry_run=False, confirm_plan_hash=ph,
    ))
    assert tampered_bl["ok"] is False and tampered_bl["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 9. Presets integrity: all 5 CBS resets use increment counter 31, VANOS/oil flags, F48_ECU_MAP files exist
    cbs_keys = [k for k in F48_SERVICE_PROCEDURES if k.startswith("cbs_reset_")]
    assert len(cbs_keys) == 5, f"Expected 5 cbs_reset_* presets, got {cbs_keys}"
    for cbs_key in cbs_keys:
        assert ";100;31;15;63;0x8000;15;255;255;0" in F48_SERVICE_PROCEDURES[cbs_key]["args"]
    assert F48_SERVICE_PROCEDURES["b48_vanos_flush"].get("allow_engine_running") is True
    assert F48_SERVICE_PROCEDURES["b48_oil_level_measurement"].get("safe_dme_maintenance") is True

    ecu_dir = cfg.paths.ediabas_ecu
    for edef in F48_ECU_MAP:
        ecu_key = edef.get("name", edef.get("addr", "?"))
        if edef.get("grp"):
            assert (ecu_dir / f"{edef['grp']}.grp").exists(), f"F48_ECU_MAP[{ecu_key}] missing .grp: {edef['grp']}"
        if edef.get("prg"):
            assert (ecu_dir / f"{edef['prg']}.prg").exists(), f"F48_ECU_MAP[{ecu_key}] missing .prg: {edef['prg']}"


# =============================================================================
# 7B. Wave 3 Universal BMW Platforms & Adversarial Security Regressions
# =============================================================================

def test_wave3_universal_bmw_platforms_and_security_regressions(cfg, tmp_path):
    cfg.safety.require_measured_telemetry_for_live_writes = False  # isolate wave3 checks; live telemetry interlock tested in wave4
    gate = SafetyGate(cfg)
    vin = "WBA5R1C07LFH12345"  # G20 330i sample VIN
    bdir = _create_verified_backup(cfg, vin)
    mcp = create_server(cfg)
    tools = mcp._tool_manager._tools

    # 1. Universal BMW platform resolver across E/F/G/U/I/R/RR/Motorrad/Neue Klasse
    cases = [
        ("G20", "S18A", "BN2020_F_G_I", True),
        ("G30", "S15A", "BN2020_F_G_I", True),
        ("G70", "G070", "BN2020_SP21_SP25", True),
        ("U11", "U006", "BN2020_SP21_SP25", True),
        ("I20", "I020", "BN2020_SP21_SP25", True),
        ("NA0", "NA00", "BN2020_SP21_SP25", True),
        ("E90", "E89X", "BN2000_E_SERIES", False),
        ("R56", "R056", "BN2000_E_SERIES", False),
        ("K50", "K001", "MOTORRAD", True),
        ("RR21", "RR21", "BN2020_SP21_SP25", True),
    ]
    for s_in, exp_v, exp_arch, exp_esys in cases:
        info = resolve_bmw_platform(s_in)
        assert info["mainseries"] == exp_v, f"{s_in}: expected {exp_v}, got {info}"
        assert info["architecture"] == exp_arch, f"{s_in}: expected arch {exp_arch}, got {info}"
        assert info["supports_esys"] is exp_esys, f"{s_in}: expected supports_esys={exp_esys}, got {info}"

    # 2. Dual-DME 0x13 (V8/V12) blocked across flash/coding/fsc/service_actuation, plus E-series/Motorrad DME SGBDs
    for r in ("flash", "coding", "fsc", "service_actuation"):
        pf13 = gate.evaluate_preflight(risk=r, vin=vin, voltage_v=13.8, rpm=0, target_ecus_hex=["0x13"], allow_dme_flash=False)
        assert not pf13.passed, f"DME2 0x13 was not blocked on risk={r}"
    for sg in ("ms43", "me9n62", "x_bmsx", "d_motor2", "f01", "e89x"):
        assert is_dme_sgbd(sg) is True, f"Expected is_dme_sgbd({sg})=True"
    # Functional broadcast SGBDs MUST NOT bypass DME guard via SAFE_DME_MAINTENANCE_JOBS!
    pf_bcast = gate.evaluate_preflight(
        risk="service_actuation", vin=vin, voltage_v=13.0, rpm=0,
        target_sgbd="f01", target_job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
    )
    assert not pf_bcast.passed, "Functional broadcast SGBD f01 must not bypass DME guard!"

    # 3. BEV standstill is fail-closed when rpm=None and passes when standstill rpm=0 is confirmed!
    pf_bev_unk = gate.evaluate_preflight(risk="coding", vin=vin, voltage_v=13.4, rpm=None, drivetrain="bev")
    assert not pf_bev_unk.passed and any("BEV" in b for b in pf_bev_unk.blockers)
    pf_bev_ok = gate.evaluate_preflight(risk="coding", vin=vin, voltage_v=13.4, rpm=0, drivetrain="bev")
    assert pf_bev_ok.passed, f"BEV standstill coding unexpectedly blocked: {pf_bev_ok.blockers}"

    # 4. compare_cvn svt_mode allowlist blocks -talexecution injection!
    r_cvn = json.loads(tools["esys_ecu_advanced"].fn(batch_command="compare_cvn", svt_mode="talexecution", dry_run=False))
    assert r_cvn["ok"] is False and r_cvn["blocked_by_safety"] is True

    # 5. vehicle_snapshot_backup rejects path-traversal VIN
    r_bk_bad = json.loads(tools["vehicle_snapshot_backup"].fn(vin="../../etc/passwd123"))
    assert r_bk_bad["ok"] is False

    # 6. TOCTOU content-bound plan_hash + one-shot consume=True
    tal_file = tmp_path / "TAL_toctou.xml"
    tal_file.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
    dry_t = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(tal_file), voltage_v=13.8, rpm=0, dry_run=True,
    ))
    assert dry_t["ok"] is True
    tf_txt = Path(dry_t["tal_filter_xml"]).read_text(encoding="utf-8")
    assert ">18<" in tf_txt and ">19<" in tf_txt, f"Expected both DME 0x12 (18) and DME2 0x13 (19) excluded in TAL filter: {tf_txt}"
    ph_t = dry_t["plan_hash"]
    # Mutate TAL.xml on disk after dry_run -> MUST fail with ERR_PLAN_HASH_MISMATCH!
    tal_file.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine><talLine diagAddress="40"><cdDeploy/></talLine></tal>', encoding="utf-8")
    tampered = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(tal_file), voltage_v=13.8, rpm=0, dry_run=False, confirm_plan_hash=ph_t,
    ))
    assert tampered["ok"] is False and tampered["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # One-shot consume=True in SafetyGate.verify_plan_hash
    p_one = {"op": "one_shot_test", "vin": vin}
    h_one = gate.register_plan(p_one)
    assert gate.verify_plan_hash(p_one, h_one, consume=True)[0] is True
    assert gate.verify_plan_hash(p_one, h_one, consume=True)[0] is False

    # 7. Mutating German verbs, 4-digit E-series DTC preservation, singular vehicleactions
    assert is_ediabas_job_mutating("SVK_SPEICHERN") is True
    assert is_ediabas_job_mutating("SCHALTER_AENDERN") is True
    assert parse_dtc_hex({"F_HEX_CODE": "2AAF"}) == "2AAF"
    assert parse_dtc_hex({"F_HEX_CODE": "140010"}) == "140010"
    ta_sing = tmp_path / "ta_singular.json"
    ta_sing.write_text(json.dumps({"vehicleactions": [{"actions": [{"name": "ExecuteMeasurePlanAction"}]}]}), encoding="utf-8")
    assert classify_test_automation_config(ta_sing)[:2] == ("flash", True)

    # 8. E-Sys client: reject passive DCAN, blank project omits PROJECT=, blank exclusion rejected
    esys_cli = EsysClient(cfg)
    with pytest.raises(ValueError, match="D-CAN"):
        esys_cli.connection_properties_lines(interface="DCAN")
    blank_lines = "\n".join(esys_cli.connection_properties_lines(interface="ETHERNET", project="", vehicle_info=""))
    assert "PROJECT =" not in blank_lines and "VEHICLE_INFO =" not in blank_lines
    with pytest.raises(ValueError):
        esys_cli.build_tal_filter_xml(exclude_ecus_hex=[""], out_path=tmp_path / "f_empty.xml")
    assert not (tmp_path / "f_empty.xml").exists()
    with pytest.raises(ValueError):
        esys_cli.build_tal_filter_xml(exclude_ecus_hex=["0x1FF"], out_path=tmp_path / "f_bad.xml")

    # 9. Cross-vehicle context isolation in VehicleBusArbiter
    arb = VehicleBusArbiter(
        mutex_name=f"Local\\BmwAiBridge_IsoCtx_{tmp_path.name}",
        state_file=tmp_path / "iso_ctx_bus.json",
    )
    arb.record_vehicle_context(voltage_v=13.9, rpm=0.0, target_ip="169.254.1.10")
    assert arb.get_fresh_context(vin=vin) == {}  # Never inherit anonymous voltage into a VIN!
    arb.record_vehicle_context(vin=vin, voltage_v=13.7, rpm=0.0, target_ip="169.254.1.10")
    arb.record_vehicle_context(target_ip="169.254.99.99")  # IP changed -> wipes stale telemetry
    assert "voltage_v" not in arb.get_fresh_context()

    # 10. All UNIVERSAL_SCAN_GROUPS, UNIVERSAL_SERVICE_PROCEDURES, UNIVERSAL_TELEMETRY_PRESETS SGBDs (.grp/.prg) exist on disk!
    ecu_dir = cfg.paths.ediabas_ecu
    for arch, grp_list in UNIVERSAL_SCAN_GROUPS.items():
        for g in grp_list:
            assert (ecu_dir / f"{g}.grp").exists() or (ecu_dir / f"{g}.prg").exists(), (
                f"UNIVERSAL_SCAN_GROUPS[{arch}] missing {g}.grp/.prg"
            )
    for pname, pdef in UNIVERSAL_SERVICE_PROCEDURES.items():
        sg = pdef["sgbd"]
        assert (ecu_dir / f"{sg}.grp").exists() or (ecu_dir / f"{sg}.prg").exists(), (
            f"UNIVERSAL_SERVICE_PROCEDURES[{pname}] missing {sg}"
        )
    for tname, tdef in UNIVERSAL_TELEMETRY_PRESETS.items():
        for item in tdef["items"]:
            sg = item["sgbd"]
            assert (ecu_dir / f"{sg}.grp").exists() or (ecu_dir / f"{sg}.prg").exists(), (
                f"UNIVERSAL_TELEMETRY_PRESETS[{tname}] missing {sg}"
            )
    assert len(ALL_SERVICE_PROCEDURES) >= len(F48_SERVICE_PROCEDURES) + len(UNIVERSAL_SERVICE_PROCEDURES)
    assert len(ALL_TELEMETRY_PRESETS) >= len(F48_TELEMETRY_PRESETS) + len(UNIVERSAL_TELEMETRY_PRESETS)

    # 11. Nonexistent TestAutomation config returns ERR_FILE_NOT_FOUND; ABL dry_run returns preflight
    r_ta_nf = json.loads(tools["ista_test_automation_workflow"].fn(mode="run", config_json_path=str(tmp_path / "nope.json")))
    assert r_ta_nf["ok"] is False and r_ta_nf["error_code"] == "ERR_FILE_NOT_FOUND"
    r_abl_dry = json.loads(tools["ista_abl_session"].fn(
        action="run_service_procedure", procedure_name="cbs_reset_oil",
        vin=vin, voltage_v=13.2, rpm=0.0, dry_run=True,
    ))
    assert r_abl_dry["ok"] is True and "preflight" in r_abl_dry


# =============================================================================
# 9. Wave 4 Hardening: Mandatory plan_hash, Catalog Allowlist, security_lifecycle,
#    Trusted Live Telemetry Interlock, C# WorkerSafetyGuard, No Hardcoded IDs
# =============================================================================

def test_wave4_p1_p2_security_hardening_and_worker_guard(cfg, tmp_path, request):
    vin = "WBA5R1C07LFH12345"
    bdir = _create_verified_backup(cfg, vin)

    # 1. Default config enforces trusted live telemetry & has NO fabricated DealerID/PlantID/tester IDs
    assert cfg.safety.require_measured_telemetry_for_live_writes is True
    assert cfg.psdz.dealer_id == "" and cfg.psdz.plant_id == "" and cfg.psdz.tester_serial == ""
    assert cfg.psdz.tester_usage_code == "" and cfg.psdz.programming_use_case == ""

    # Valid & invalid PsdzIdentityConfig validation
    valid_id = PsdzIdentityConfig(dealer_id="00123", plant_id="P01", tester_serial="42", tester_usage_code="F", programming_use_case="DEVELOPMENT")
    assert valid_id.dealer_id == "00123" and valid_id.programming_use_case == "DEVELOPMENT"
    for bad_kwargs in (
        {"dealer_id": "XYZ"},
        {"plant_id": "TOO_LONG_1234"},
        {"tester_serial": "12A"},
        {"tester_usage_code": "FF"},
        {"programming_use_case": "EVIL"},
    ):
        with pytest.raises(ValueError):
            PsdzIdentityConfig(**bad_kwargs)

    # Confirm Java worker sources no longer hardcode DealerID/PlantID defaults
    root = Path(__file__).resolve().parents[1]
    java_src = "\n".join(
        p.read_text(encoding="utf-8")
        for p in sorted((root / "workers" / "esys-java").glob("*.java"))
    )
    assert 'setProperty("DealerID", "0")' not in java_src
    assert 'setProperty("PlantID", "1234")' not in java_src

    # 2. P1: Trusted live telemetry interlock rejects spoofed caller voltage_v/rpm on live writes!
    orch_strict = ExecutionOrchestrator(cfg)
    request.addfinalizer(orch_strict.close)
    mcp_strict = create_server(orchestrator=orch_strict)
    tools_s = mcp_strict._tool_manager._tools
    fake_tal = tmp_path / "TAL_strict.xml"
    fake_tal.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
    dry_s = json.loads(tools_s["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(fake_tal), voltage_v=13.8, rpm=0, dry_run=True,
    ))
    assert dry_s["ok"] is True
    # Even with valid confirm_plan_hash + spoofed voltage_v=13.8, rpm=0, live write MUST be blocked because no live EDIABAS measurement exists!
    spoof_res = json.loads(tools_s["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(fake_tal), voltage_v=13.8, rpm=0, dry_run=False, confirm_plan_hash=dry_s["plan_hash"],
    ))
    assert spoof_res["ok"] is False and spoof_res["error_code"] == "ERR_SAFETY_BLOCKED"
    assert any("NOT freshly measured" in b for b in spoof_res["preflight"]["blockers"])

    # Same telemetry interlock blocks spoofed voltage on esys_coding_execute, esys_fsc_swt, and mutating ediabas_run_job!
    # Provide an SVT_ist + versioned backup NCD for 0x40 so #13 validation passes and SafetyGate / plan-hash checks run.
    ncd_w4 = bdir / "ncds" / "0x40_cafd_000017be.caf.085_010_028.ncd"
    ncd_w4.write_text("S00A0000000017BE550A1CA5\nS804000000FB\n", encoding="utf-8")
    gman_w4 = json.loads((bdir / "golden_manifest.json").read_text(encoding="utf-8"))
    gman_w4["files"]["ncd_0x40_cafd_000017be.caf.085_010_028"] = str(ncd_w4)
    gman_w4["sha256"]["ncd_0x40_cafd_000017be.caf.085_010_028"] = sha256_file(ncd_w4)
    gman_w4["ncd_count"] = len([k for k in gman_w4["files"] if k.startswith("ncd_")])
    orch_strict.safety.sign_backup_manifest(gman_w4)
    (bdir / "golden_manifest.json").write_text(json.dumps(gman_w4), encoding="utf-8")

    svt_w4 = tmp_path / "SVT_w4_cafd.xml"
    svt_w4.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?><svt><vin>{vin}</vin>'
        '<ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
        '<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>'
        '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion>'
        '</standardSGBMID></ecu></svt>',
        encoding="utf-8",
    )
    spoof_code = json.loads(tools_s["esys_coding_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(svt_w4),
        ecu_diag_hex="0x40", voltage_v=13.5, rpm=0, dry_run=False,
    ))
    assert spoof_code["ok"] is False and spoof_code["error_code"] == "ERR_SAFETY_BLOCKED"
    assert any("NOT freshly measured" in b for b in spoof_code["preflight"]["blockers"])

    # 3. P1: Mandatory confirm_plan_hash (empty string CANNOT bypass!) on coding, FSC, FA VCM write, VCM write, esys_ecu_advanced, service proc, mutating ediabas_run_job!
    cfg_plan = load_config()
    cfg_plan.paths.data_dir = cfg.paths.data_dir
    cfg_plan.safety.bus_mutex_name = f"Local\\BmwAiBridge_Plan_{tmp_path.name}"
    cfg_plan.safety.bus_state_file = str(tmp_path / "plan_bus_state.json")
    cfg_plan.safety.require_measured_telemetry_for_live_writes = False
    orch_plan = ExecutionOrchestrator(cfg_plan)
    request.addfinalizer(orch_plan.close)
    mcp_p = create_server(orchestrator=orch_plan)
    tp = mcp_p._tool_manager._tools

    # 3a. esys_coding_execute empty confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH
    code_no_hash = json.loads(tp["esys_coding_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(svt_w4),
        ecu_diag_hex="0x40", voltage_v=13.5, rpm=0, dry_run=False, confirm_plan_hash="",
    ))
    assert code_no_hash["ok"] is False and code_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 3b. esys_fsc_swt empty confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH
    fsc_no_hash = json.loads(tp["esys_fsc_swt"].fn(
        action="write_vin", vin=vin, ecu_diag_hex="0x63", base_variant="HU_MGU",
        voltage_v=13.5, rpm=0, dry_run=False, confirm_plan_hash="",
    ))
    assert fsc_no_hash["ok"] is False and fsc_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 3c. esys_read_vcm WRITE_MASTER_FA empty confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH
    vcm_no_hash = json.loads(tp["esys_read_vcm"].fn(
        mode="batch", vcm_target="WRITE_MASTER_FA", write_file_path=str(bdir / "FA.xml"),
        vin=vin, voltage_v=13.5, rpm=0, dry_run=False, confirm_plan_hash="",
    ))
    assert vcm_no_hash["ok"] is False and vcm_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 3d. ista_abl_session(run_service_procedure) empty confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH
    svc_no_hash = json.loads(tp["ista_abl_session"].fn(
        action="run_service_procedure", procedure_name="cbs_reset_oil",
        vin=vin, voltage_v=13.5, rpm=0, dry_run=False, confirm_plan_hash="",
    ))
    assert svc_no_hash["ok"] is False and svc_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 3e. ediabas_run_job mutating job dry_run returns plan_hash & live empty confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH
    ed_dry = json.loads(tp["ediabas_run_job"].fn(
        sgbd="bdc", job="ENERGIESPARMODE", args="0x00", vin=vin, voltage_v=13.5, rpm=0,
        confirm_vehicle_stationary_pn_brake=True, dry_run=True,
    ))
    assert ed_dry["ok"] is True and len(ed_dry["plan_hash"]) == 16
    ed_no_hash = json.loads(tp["ediabas_run_job"].fn(
        sgbd="bdc", job="ENERGIESPARMODE", args="0x00", vin=vin, voltage_v=13.5, rpm=0,
        confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash="",
    ))
    assert ed_no_hash["ok"] is False and ed_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 4. P1: esys_ecu_advanced strict ESYS_BATCH_CATALOG allowlist + dedicated security_lifecycle risk tier!
    bad_uncat = json.loads(tp["esys_ecu_advanced"].fn(batch_command="made_up_secret_flag", dry_run=True))
    assert bad_uncat["ok"] is False and bad_uncat["blocked_by_safety"] is True
    assert "-setsecoccounter" in SECURITY_LIFECYCLE_BATCH_COMMANDS
    assert "-writeipsecbitmask" in SECURITY_LIFECYCLE_BATCH_COMMANDS
    assert "-writebindings" in SECURITY_LIFECYCLE_BATCH_COMMANDS
    assert "-authenticationsfa" in SECURITY_LIFECYCLE_BATCH_COMMANDS
    assert "-talexecution" not in ALLOWED_BATCH_COMMANDS and "-swtaction" not in ALLOWED_BATCH_COMMANDS

    # SecOC counter & IPsec bitmask MUST require 13.2V (12.6V blocked!) + protect DME + require plan_hash!
    for sec_cmd in ("setSecOCCounter", "writeIpsecBitmask", "writeBindings", "authenticationSfa"):
        sec_low_v = json.loads(tp["esys_ecu_advanced"].fn(
            batch_command=sec_cmd, vin=vin, voltage_v=12.6, rpm=0, allow_dme_flash=True, dry_run=False,
        ))
        assert sec_low_v["ok"] is False and sec_low_v["risk"] == "security_lifecycle", f"{sec_cmd} low-voltage not blocked as security_lifecycle: {sec_low_v}"
        sec_no_hash = json.loads(tp["esys_ecu_advanced"].fn(
            batch_command=sec_cmd, vin=vin, voltage_v=13.6, rpm=0, allow_dme_flash=True, dry_run=False, confirm_plan_hash="",
        ))
        assert sec_no_hash["ok"] is False and sec_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH" and sec_no_hash["risk"] == "security_lifecycle"

    # 5. P2: Defense-in-depth C# WorkerSafetyGuard blocks unauthorized mutating EDIABAS/DME/TestAutomation directly inside BmwIstaBridge.exe!
    client = IstaDotNetClient(cfg)
    try:
        # 5a. Mutating EDIABAS job without authorize_write=True -> blocked inside C# worker!
        blk_ed = client.call("ediabas_job", {"sgbd": "bdc", "job": "ENERGIESPARMODE", "args": "0x00"})
        assert blk_ed["ok"] is False and blk_ed.get("blocked_by_worker_guard") is True
        assert blk_ed.get("error_code") == "ERR_WORKER_SAFETY_BLOCKED"

        # 5b. Authorized mutating job targeting DME or functional broadcast WITHOUT allow_dme_write=True -> blocked inside C#!
        blk_dme = client.call("ediabas_job", {"sgbd": "dme_bx8", "job": "EEPROM_SCHREIBEN"}, authorize_write=True, allow_dme_write=False)
        assert blk_dme["ok"] is False and blk_dme.get("blocked_by_worker_guard") is True
        assert blk_dme.get("error_code") == "ERR_WORKER_DME_BLOCKED"

        blk_f01 = client.call("ediabas_job", {"sgbd": "f01", "job": "STEUERN_BATTERIETAUSCH_REGISTRIEREN"}, authorize_write=True, allow_dme_write=False)
        assert blk_f01["ok"] is False and blk_f01.get("blocked_by_worker_guard") is True
        assert blk_f01.get("error_code") == "ERR_WORKER_DME_BLOCKED"

        # 5c. Live flashing TestAutomation config without allow_mutating_ta=True -> blocked inside C#!
        ta_flash = tmp_path / "ta_flash_worker.json"
        ta_flash.write_text(json.dumps({"VehiclesActions": [{"Actions": [{"Name": "ExecuteMeasurePlanAction"}]}]}), encoding="utf-8")
        blk_ta = client.call("ista_test_automation", {"config_json_path": str(ta_flash), "dry_run": False})
        assert blk_ta["ok"] is False and blk_ta.get("blocked_by_worker_guard") is True
        assert blk_ta.get("error_code") == "ERR_WORKER_SAFETY_BLOCKED"
    finally:
        client.close()

    # 5d. Direct standalone launch of BmwIstaBridge.exe WITHOUT BMW_BRIDGE_WORKER_TOKEN MUST run in read-only safe mode!
    standalone = subprocess.run(
        [
            str(cfg.workers.ista_dotnet_exe),
            "--ista-home", str(cfg.paths.ista_home),
            "--ediabas-bin", str(cfg.paths.ediabas_bin),
            "--ecu-dir", str(cfg.paths.ediabas_ecu),
        ],
        input='{"id":"1","cmd":"ping"}\n{"id":"2","cmd":"ediabas_job","protocol_version":1,"params":{"sgbd":"bdc","job":"ENERGIESPARMODE"}}\n{"id":"3","cmd":"shutdown"}\n',
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    assert standalone.returncode == 0
    lines = [json.loads(ln) for ln in standalone.stdout.splitlines() if ln.strip().startswith("{")]
    by_id = {m.get("id"): m for m in lines if "id" in m}
    assert by_id["1"]["ok"] is True
    assert by_id["2"]["ok"] is False and by_id["2"].get("blocked_by_worker_guard") is True

    # 6. 25/25 Capabilities: Native ABL Inspect & Execute workflow + First-class esys_secure_diagnostics!
    # 6a. ABL deep inspection on a real shipped ISTA+ Testmodule DLL + path-traversal rejection
    abl_insp = json.loads(tp["ista_abl_session"].fn(action="inspect_abl", abl_name="ABL_AUS_RETROFITCBSVEHICLEDATACORRECTION"))
    assert abl_insp["ok"] is True and abl_insp["abl_name"] == "ABL_AUS_RETROFITCBSVEHICLEDATACORRECTION"
    assert len(abl_insp["types"]) >= 1
    abl_bad_path = json.loads(tp["ista_abl_session"].fn(action="inspect_abl", abl_name="..\\evil"))
    assert abl_bad_path["ok"] is False

    # 6b. ABL execute_abl dry_run builds schema-exact TestAutomation config with InteractionDataAction + SearchAction + GenerateReportAction
    #     and fails closed when installed TestAutomation only supports SearchAction (no direct ABL execution -> no executable plan_hash registered)
    abl_exec_dry = json.loads(tp["ista_abl_session"].fn(
        action="execute_abl",
        abl_name="ABL_AUS_RETROFITCBSVEHICLEDATACORRECTION",
        interaction_responses=[{"contains_text": "ignition", "question": "Switch ignition on?", "answer": "Yes"}],
        default_response=True,
        vin=vin,
        voltage_v=13.4,
        rpm=0,
        dry_run=True,
    ))
    assert abl_exec_dry["ok"] is False and abl_exec_dry["error_code"] == "ERR_ABL_DIRECT_EXECUTION_UNSUPPORTED"
    assert abl_exec_dry["supported"] is False and abl_exec_dry["abl_direct_execution_supported"] is False
    assert abl_exec_dry["plan_registered"] is False and "plan_hash" not in abl_exec_dry
    assert abl_exec_dry["classified_risk"] == "service_actuation" and Path(abl_exec_dry["config_path"]).exists()
    abl_cfg_txt = Path(abl_exec_dry["config_path"]).read_text(encoding="utf-8")
    assert "InteractionDataAction" in abl_cfg_txt and "SearchAction" in abl_cfg_txt
    # GenerateReportAction needs a page that some ISTA installations lack; there it must be left out.
    report_page = cfg.paths.ista_release_bin / "XmlComparers" / "TemplatePage.html"
    assert ("GenerateReportAction" in abl_cfg_txt) is report_page.exists()
    # Live execute_abl without confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH!
    abl_exec_no_hash = json.loads(tp["ista_abl_session"].fn(
        action="execute_abl",
        abl_name="ABL_AUS_RETROFITCBSVEHICLEDATACORRECTION",
        vin=vin,
        voltage_v=13.4,
        rpm=0,
        dry_run=False,
        confirm_plan_hash="",
    ))
    assert abl_exec_no_hash["ok"] is False and abl_exec_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 6c. esys_secure_diagnostics list_operations, batch_read dry_run (with CONNECTION_WITH_AUTHENTICATION = on), and guarded security_lifecycle!
    sd_list = json.loads(tp["esys_secure_diagnostics"].fn(action="list_operations"))
    assert sd_list["ok"] is True and "secoc" in sd_list["live_status_sections"] and "sfa" in sd_list["live_status_sections"]
    assert "set_secoc_counter" in sd_list["lifecycle_operations"] and "write_ipsec_bitmask" in sd_list["lifecycle_operations"]

    sd_ro = json.loads(tp["esys_secure_diagnostics"].fn(
        action="batch_read", operation="read_secoc_state", secure_diagnostics_connection=True, dry_run=True,
    ))
    assert sd_ro["ok"] is True and "CONNECTION_WITH_AUTHENTICATION = on" in Path(sd_ro["connection_config"]).read_text(encoding="utf-8")

    sd_life_dry = json.loads(tp["esys_secure_diagnostics"].fn(
        action="lifecycle", operation="set_secoc_counter", vin=vin, voltage_v=13.6, rpm=0, allow_dme_flash=True, dry_run=True,
    ))
    assert sd_life_dry["ok"] is True and sd_life_dry["risk"] == "security_lifecycle" and len(sd_life_dry["plan_hash"]) == 16

    sd_life_no_hash = json.loads(tp["esys_secure_diagnostics"].fn(
        action="lifecycle", operation="set_secoc_counter", vin=vin, voltage_v=13.6, rpm=0, allow_dme_flash=True, dry_run=False, confirm_plan_hash="",
    ))
    assert sd_life_no_hash["ok"] is False and sd_life_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # Live lifecycle with spoofed voltage on strict config MUST be blocked by telemetry_trust!
    sd_life_spoof = json.loads(tools_s["esys_secure_diagnostics"].fn(
        action="lifecycle", operation="write_ipsec_bitmask", vin=vin, voltage_v=13.8, rpm=0, allow_dme_flash=True, dry_run=False, confirm_plan_hash="0000000000000000",
    ))
    assert sd_life_spoof["ok"] is False and sd_life_spoof["error_code"] == "ERR_SAFETY_BLOCKED"


# =============================================================================
# 16. Wave 5 Final ~100% E-Sys + ISTA+ Extraction Tests
# =============================================================================

def test_wave5_final_100pct_features(cfg, tmp_path, request):
    from bmw_ai_bridge.clients.ista_client import list_com_ports

    orch = ExecutionOrchestrator(cfg)
    request.addfinalizer(orch.close)
    mcp = create_server(orchestrator=orch)
    tools = mcp._tool_manager._tools

    # 1. Native PSdZ FDL XML patcher (Coding 1 & 2/3): factory NCD -> patch_fdl -> diff_ncd confirms exact 1-function change!
    fa_in = _sample_f48_fa_xml(tmp_path / "FaWave5.xml", type_key="HT33")
    gen_res = json.loads(tools["esys_cafd_inspect_search"].fn(
        mode="generate_ncd", caf_id="cafd_000017be.caf.085_010_028", fa_xml_path=str(fa_in),
    ))
    assert gen_res["ok"] is True and Path(gen_res["out_ncd_file"]).exists()

    fdl_patch = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id="cafd_000017be.caf.085_010_028",
        ncd_file_path=gen_res["out_ncd_file"],
        fa_xml_for_cps=str(fa_in),
        patches=[{"did_hex": "3000", "function_index": 1, "value_hex": "0B"}],
        mode="fdl_xml",
    ))
    assert fdl_patch["ok"] is True, f"patch_fdl failed: {fdl_patch}"
    assert fdl_patch["coding_mode"] == "coding1_fdl"
    assert Path(fdl_patch["out_ncd_file"]).exists()

    diff_fdl = json.loads(tools["esys_diff_compare"].fn(
        mode="ncd_vs_ncd",
        caf_id="cafd_000017be.caf.085_010_028",
        ncd_file_a=gen_res["out_ncd_file"],
        ncd_file_b=fdl_patch["out_ncd_file"],
    ))
    assert diff_fdl["ok"] is True and diff_fdl["matches_target"] is False
    # Exclude SIGNATURE block (fdl.toNCD strips unsigned zeroed SIGNATURE DID until BTLD signing)
    non_sig_diffs = [d for d in diff_fdl["diffs"] if str(d.get("datagroup") or "").upper() != "SIGNATURE"]
    assert len(non_sig_diffs) == 1
    assert non_sig_diffs[0]["did_hex"] == "0x3000" and non_sig_diffs[0]["function_index"] == 1
    assert non_sig_diffs[0]["value_b_hex"] == "0B"

    # 2. PSdZ OdxDataAccess: resolve VCM diagnostic address across multiple BMW architectures (F056 & S18A)!
    for ser in ("F48", "G20"):
        odx_res = json.loads(tools["esys_kis_explorer"].fn(action="odx_inspect", series=ser))
        assert odx_res["ok"] is True, f"odx_inspect failed for {ser}: {odx_res}"
        assert odx_res.get("vcm_diag_addr"), f"Expected vcm_diag_addr for {ser}, got {odx_res}"

    # 3. ISTA+ Technical Media Exporter: export_media=True on SVG wiring diagram + real stream asset from streamdataprimitive_OTHER!
    kb = IstaKnowledgeBase(cfg)
    try:
        comp = kb.lookup_component("A258", model_filter="F48", limit=3)
        svg_id = comp["wiring_diagrams"][0]["doc_id"]
        doc_media = json.loads(tools["ista_get_document"].fn(doc_id=svg_id, export_raw=False, export_media=True))
        assert doc_media["ok"] is True and len(doc_media["exported_media"]) >= 1
        assert Path(doc_media["exported_media"][0]["path"]).exists()
        assert doc_media["exported_media"][0]["extension"] == ".svg"

        # Real PDF stream export to isolated tmp_path via export_stream_asset
        s_res = kb.export_stream_asset(2000113273552202, out_dir=tmp_path / "media_out")
        assert s_res["ok"] is True and s_res["extension"] == ".pdf" and Path(s_res["path"]).exists()
    finally:
        kb.close()

    # 4. Automatic USB K+DCAN (EdiabasLib) Worker Routing + COM port discovery!
    assert isinstance(list_com_ports(), list)
    ista_cli = IstaDotNetClient(cfg)
    try:
        dcan_meta = ista_cli.dcan_info()
        assert "ediabas_lib_available" in dcan_meta and isinstance(dcan_meta["com_ports"], list)
        # Primary ENET worker ping + isolated D-CAN EdiabasLib worker ping both succeed cleanly!
        p_main = ista_cli.call("ping")
        assert p_main["ok"] is True and "ediabas_worker" not in p_main
        if dcan_meta["ediabas_lib_available"]:
            p_dcan = ista_cli.call("ping", use_dcan_worker=True)
            assert p_dcan["ok"] is True and p_dcan.get("ediabas_worker") == "dcan_ediabaslib"
            assert ista_cli._proc is not None and ista_cli._dcan_proc is not None
            assert ista_cli._proc.pid != ista_cli._dcan_proc.pid

        # 5. Verify EVERY new Diesel DDE, ZF 8HP, EV HV (SME), Air Suspension (EHC), RDC & ACSM preset against REAL .prg files on disk!
        for preset_name in (
            "universal_diesel_dde", "universal_zf8hp_trans",
            "universal_ev_hv_deep", "universal_ev_hv_gen5", "universal_air_suspension_rdc",
        ):
            assert preset_name in UNIVERSAL_TELEMETRY_PRESETS
            items = UNIVERSAL_TELEMETRY_PRESETS[preset_name]["items"]
            assert len(items) >= 7
            # Verify each distinct PRG exists and contains the referenced job/ARG!
            prgs_checked: dict[str, set[str]] = {}
            sg_funcs_cache: dict[str, set[str]] = {}
            for it in items:
                sgbd = it["sgbd"]
                job = it["job"].upper()
                if sgbd not in prgs_checked:
                    cat = ista_cli.call("sgbd_catalog", {"inspect_sgbd": sgbd, "job_limit": 500})
                    assert cat.get("ok"), f"Failed to inspect {sgbd}.prg"
                    prgs_checked[sgbd] = {str(j).upper() for j in (cat.get("jobs") or [])}
                assert job in prgs_checked[sgbd], f"Job {job} missing from {sgbd}.prg!"
                if job == "STATUS_LESEN" and str(it.get("args", "")).upper().startswith("ARG;"):
                    arg_name = str(it["args"]).split(";", 1)[1].upper()
                    if sgbd not in sg_funcs_cache:
                        tb = ista_cli.call("sgbd_inspect_table", {"sgbd": sgbd, "table_name": "SG_FUNKTIONEN", "limit": 500})
                        sg_funcs_cache[sgbd] = {
                            str(list(r.values())[0]).upper()
                            for r in (tb.get("rows") or [])
                            if isinstance(r, dict) and r
                        }
                    assert arg_name in sg_funcs_cache[sgbd], f"ARG '{arg_name}' missing from {sgbd}.prg SG_FUNKTIONEN!"
    finally:
        ista_cli.close()

    # 6. Verify new specialized service procedures & pre_purchase_audit tool annotations
    for proc_key in (
        "diesel_dpf_backpressure", "diesel_operating_hours", "diesel_scr_stats",
        "zf8hp_atf_temp", "zf8hp_clutch_adaptations", "zf8hp_odometer",
        "ev_hv_isolation", "ev_hv_soh_capacity", "ev_hv_gen5_soh",
        "air_suspension_status", "rdc_tpms_sensors", "acsm_edr_crash_data",
    ):
        assert proc_key in ALL_SERVICE_PROCEDURES and ALL_SERVICE_PROCEDURES[proc_key]["mutating"] is False

    disc_res = json.loads(tools["vehicle_discover_enet"].fn(timeout_ms=300))
    assert "usb_dcan" in disc_res and isinstance(disc_res["usb_dcan"]["com_ports"], list)


# =============================================================================
# 18. Adversarial Red-Team Audit Regression Suite (P0 / P1 / P2 Fixes)
# =============================================================================

def test_redteam_audit_fixes_p0_p1_p2(cfg, tmp_path):
    import hashlib
    import hmac
    import os
    import subprocess
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.safety import is_dme_sgbd, is_valid_vin

    cfg.safety.require_measured_telemetry_for_live_writes = False
    vin = "WBA5R1C07LFH88888"
    bdir = _create_verified_backup(cfg, vin)

    # 1. P0-1: TestAutomation Name+Type/Actions[] bypass & SearchAction & deep nesting fail-closed!
    ta_bypass = tmp_path / "ta_bypass.json"
    ta_bypass.write_text(json.dumps({
        "VehiclesActions": [{
            "Actions": [{
                "Name": "ExecuteMeasurePlanAction",
                "Type": "VehicleIdentificationAndTestAction",
                "Actions": [],
            }]
        }]
    }), encoding="utf-8")
    assert classify_test_automation_config(ta_bypass)[:2] == ("flash", True)

    ta_search = tmp_path / "ta_search.json"
    ta_search.write_text(json.dumps({
        "VehiclesActions": [{"Actions": [{"Name": "SearchAction", "Parameters": {"Type": "ABL"}}]}]
    }), encoding="utf-8")
    assert classify_test_automation_config(ta_search)[0] == "service_actuation"

    deep: dict = {"Name": "FinalizeTestAction"}
    for _ in range(25):
        deep = {"Actions": [deep]}
    ta_deep = tmp_path / "ta_deep.json"
    ta_deep.write_text(json.dumps(deep), encoding="utf-8")
    assert classify_test_automation_config(ta_deep)[:2] == ("flash", True)

    # 2. P0-2: Diesel DDE (^d[4-9]\d) + trailing dot + NTFS ADS + double extension SGBD bypass blocked!
    for dme_cand in (
        "d70bx7a0", "d83bx7c0", "d95bx7a0", "g_motor.grp.", "dme_bx8.prg::$DATA",
        "f01.prg.", "e87", "e81", "edme", "rdme", "mrbms", "ems2", "g_re_dme",
    ):
        assert is_dme_sgbd(dme_cand) is True, f"Missed DME/DDE SGBD: {dme_cand}"
    for non_dme in ("bdc", "gsb231", "d_kombi", "dsc_i1", "acsm4i", "komb25"):
        assert is_dme_sgbd(non_dme) is False, f"False positive DME SGBD: {non_dme}"

    # 3. P0-3: EDIABAS classifier sync (allow FASTA_SCR_STATISTIK_LESEN & STATUS_CODIERDATEN_TMS_BLOCK_LESEN; block CBS_DATEN_UPDATE & STATUS_KALIBRIERUNG)
    assert is_ediabas_job_mutating("FASTA_SCR_STATISTIK_LESEN") is False
    assert is_ediabas_job_mutating("STATUS_CODIERDATEN_TMS_BLOCK_LESEN") is False
    assert is_ediabas_job_mutating("CBS_DATEN_UPDATE") is True
    assert is_ediabas_job_mutating("STATUS_KALIBRIERUNG") is True
    assert is_ediabas_job_mutating("STATUS_RESET") is True

    # 4. P0-6: .properties newline injection, E-Sys.bat cmd metacharacters & invalid coding_type blocked!
    esys_cli = EsysClient(cfg)
    with pytest.raises(ValueError):
        esys_cli.write_connection_config(project="F056\nAUTHENTICATION=off", vehicle_info="F056")
    with pytest.raises(ValueError):
        esys_cli.run_batch(["-version", "foo&calc.exe"], dry_run=True)
    with pytest.raises(ValueError):
        esys_cli.write_tal_execution_config(
            tal_path="t.xml", fa_path="f.xml", svt_path="s.xml", vin=vin, coding_type="bogus",
        )
    with pytest.raises(ValueError):
        normalize_gateway_url("169.254.1.1\nBAD=1", 6801)

    # 5. P1-3: ISO 3779 VIN validation, Golden Backup tampering & engine-running guard restriction
    assert is_valid_vin("00000000000000000") is False
    assert is_valid_vin("WBXHT3C30G5E4832I") is False
    assert is_valid_vin(vin) is True

    # Missing sha256 entry in golden_manifest.json MUST fail verification
    bad_bdir = tmp_path / "bad_bkp"
    bad_bdir.mkdir()
    (bad_bdir / "FA.xml").write_text("<fa><standardFA/></fa>", encoding="utf-8")
    (bad_bdir / "SVT_ist.xml").write_text("<svt/>", encoding="utf-8")
    (bad_bdir / "golden_manifest.json").write_text(json.dumps({
        "vin": vin,
        "files": {"fa_xml": str(bad_bdir / "FA.xml"), "svt_ist_xml": str(bad_bdir / "SVT_ist.xml")},
        "sha256": {"fa_xml": sha256_file(bad_bdir / "FA.xml")},  # missing svt_ist_xml hash!
    }), encoding="utf-8")
    sg = SafetyGate(cfg)
    assert sg.verify_backup_dir(bad_bdir, expected_vin=vin)["ok"] is False

    # Path escape outside backup_dir MUST fail verification
    outside_f = tmp_path / "outside.xml"
    outside_f.write_text("<fa/>", encoding="utf-8")
    (bad_bdir / "golden_manifest.json").write_text(json.dumps({
        "vin": vin,
        "files": {"fa_xml": str(outside_f)},
        "sha256": {"fa_xml": sha256_file(outside_f)},
    }), encoding="utf-8")
    assert sg.verify_backup_dir(bad_bdir, expected_vin=vin)["ok"] is False

    # allow_engine_running=True MUST NOT bypass engine-off on coding!
    pf_code_rpm = sg.evaluate_preflight(
        risk="coding", vin=vin, voltage_v=13.5, rpm=850.0,
        target_ecus_hex=["0x40"], allow_engine_running=True, register_plan=False,
    )
    assert pf_code_rpm.passed is False

    # 6. P1-4: Arbiter clear_missing_telemetry + E-Sys server session VIN binding
    arb = VehicleBusArbiter(
        mutex_name=f"Local\\BmwAiBridge_W6_{tmp_path.name}",
        state_file=tmp_path / "w6_bus_state.json",
    )
    arb.record_vehicle_context(vin=vin, voltage_v=13.5, rpm=0.0, target_ip="169.254.1.2")
    arb.record_vehicle_context(vin=vin, voltage_v=13.4, rpm=None, target_ip="169.254.1.2", clear_missing_telemetry=True)
    ctx_after = arb.get_fresh_context(vin=vin)
    assert ctx_after["voltage_v"] == 13.4 and "rpm" not in ctx_after

    arb.set_esys_server_connection(True, vin=vin, target_ip="169.254.1.2", interface="ENET")
    with pytest.raises(BusConflictError):
        with arb.acquire("esys", "wrong_car", vin="WBXHT3C30G5E48324", use_esys_server=True, timeout_s=0.1):
            pass
    arb.set_esys_server_connection(False)

    # 7. P1-5: IstaKnowledgeBase SVG dedup, stream_id bool/negative rejection & ISO 3779 VIN decode
    kb = IstaKnowledgeBase(cfg)
    try:
        assert kb.export_stream_asset(True)["ok"] is False
        assert kb.export_stream_asset(-1)["ok"] is False
        assert kb.decode_vin_offline("WBXHT3C30G5E4832I")["ok"] is False
        vd27 = kb.decode_vin_offline("WBXHT3C30V5E48324")
        assert vd27["ok"] is True and vd27["model_year_candidates"] == [1997, 2027]
        comp = kb.lookup_component("A258", model_filter="F48", limit=2)
        if comp.get("wiring_diagrams"):
            svg_id = comp["wiring_diagrams"][0]["doc_id"]
            doc_both = kb.get_document(svg_id, export_raw=True, export_media=True)
            assert doc_both["ok"] is True and doc_both["exported_path"]
            assert not any(m["kind"] == "document_svg" for m in doc_both["exported_media"])
    finally:
        kb.close()

    # 8. Server-level P0/P1/P2 checks via unified ExecutionOrchestrator
    orch = ExecutionOrchestrator(cfg)
    mcp = create_server(orchestrator=orch)
    tools = mcp._tool_manager._tools
    try:
        # 8a. P0-5: esys_secure_diagnostics(action="status", unlock_gateway=True) MUST be blocked!
        sd_unlock = json.loads(tools["esys_secure_diagnostics"].fn(action="status", unlock_gateway=True))
        assert sd_unlock["ok"] is False and sd_unlock["error_code"] == "ERR_SAFETY_BLOCKED"

        # 8b. P2: esys_fdl_patch_ncd rejects unknown mode
        bad_mode = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_028", fa_xml_path=str(bdir / "FA.xml"),
            patches=[{"did_hex": "3000", "function_index": 1, "value_hex": "01"}], mode="typo_mode",
        ))
        assert bad_mode["ok"] is False and bad_mode["error_code"] == "ERR_INVALID_INPUT"

        # 8c. P2: esys_ecu_advanced detects comma-separated DME 0x12 in extra_args!
        adv_comma_dry = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="-switchEcuMode", extra_args=["-sg", "0x40,0x12"],
            vin=vin, voltage_v=13.5, rpm=0, allow_dme_flash=False, dry_run=True,
        ))
        assert adv_comma_dry["preflight"]["passed"] is False
        assert any("0x12" in b.lower() or "dme" in b.lower() for b in adv_comma_dry["preflight"]["blockers"])
        adv_comma_live = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="-switchEcuMode", extra_args=["-sg", "0x40,0x12"],
            vin=vin, voltage_v=13.5, rpm=0, allow_dme_flash=False, dry_run=False,
        ))
        assert adv_comma_live["ok"] is False and adv_comma_live["error_code"] == "ERR_SAFETY_BLOCKED"

        # 8d. P1: esys_tal_execute hashes path_ncd directory contents (TOCTOU inside NCD directory detected!)
        ncd_dir = tmp_path / "ncd_dir"
        ncd_dir.mkdir()
        (ncd_dir / "ecu.ncd").write_text("NCD_V1", encoding="utf-8")
        tal_f = tmp_path / "TAL_dir.xml"
        tal_f.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
        tal_dry = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), path_ncd=str(ncd_dir), voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_dry["ok"] is True
        (ncd_dir / "ecu.ncd").write_text("NCD_TAMPERED", encoding="utf-8")
        tal_tampered = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), path_ncd=str(ncd_dir), voltage_v=13.8, rpm=0,
            dry_run=False, confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_tampered["ok"] is False and tal_tampered["error_code"] == "ERR_PLAN_HASH_MISMATCH"
        assert "expected_plan_hash" not in tal_tampered

        # 8e. P0-4: execute_abl referencing DME/DDE SGBD is blocked when allow_dme_flash=False!
        abl_cat = orch.ista_net.call("abl_catalog", {"query": "DME", "limit": 10})
        dme_abls = [m for m in (abl_cat.get("matches") or []) if "DME" in m.upper()]
        if dme_abls:
            abl_dry = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl", abl_name=dme_abls[0], vin=vin,
                voltage_v=13.5, rpm=0, allow_dme_flash=False, dry_run=True,
            ))
            assert abl_dry["preflight"]["passed"] is False
            assert any("dme" in b.lower() or "0x12" in b.lower() for b in abl_dry["preflight"]["blockers"])
            abl_live = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl", abl_name=dme_abls[0], vin=vin,
                voltage_v=13.5, rpm=0, allow_dme_flash=False, dry_run=False,
            ))
            assert abl_live["ok"] is False and abl_live.get("blocked_by_safety") is True
            assert abl_live["error_code"] in ("ERR_SAFETY_BLOCKED", "ERR_PLAN_HASH_MISMATCH")

        # 8f. P0/P1 C# WorkerSafetyGuard: Diesel d70bx7a0 DME block, TA Name+Type bypass block, CBS_DATEN_UPDATE block!
        assert orch.ista_net.call("ping")["ok"] is True
        dde_blk = orch.ista_net.call(
            "ediabas_job", {"sgbd": "d70bx7a0", "job": "EEPROM_SCHREIBEN"},
            authorize_write=True, allow_dme_write=False, plan_hash="1122334455667788",
        )
        assert dde_blk["ok"] is False and dde_blk.get("error_code") == "ERR_WORKER_DME_BLOCKED"

        dot_blk = orch.ista_net.call(
            "ediabas_job", {"sgbd": "g_motor.grp.", "job": "EEPROM_SCHREIBEN"},
            authorize_write=True, allow_dme_write=False, plan_hash="1122334455667788",
        )
        assert dot_blk["ok"] is False and dot_blk.get("error_code") == "ERR_WORKER_DME_BLOCKED"

        ta_cs_blk = orch.ista_net.call(
            "ista_test_automation", {"config_json_path": str(ta_bypass), "dry_run": False},
            authorize_write=False,
        )
        assert ta_cs_blk["ok"] is False and ta_cs_blk.get("blocked_by_worker_guard") is True

        upd_cs_blk = orch.ista_net.call(
            "ediabas_job", {"sgbd": "komb25", "job": "CBS_DATEN_UPDATE"},
            authorize_write=False,
        )
        assert upd_cs_blk["ok"] is False and upd_cs_blk.get("blocked_by_worker_guard") is True

        # 8g. P1-1: Direct raw NDJSON HMAC reqId replay & args tampering rejected by C# WorkerSafetyGuard!
        tok = "test_redteam_secret_token_32bytes"
        env = os.environ.copy()
        env["BMW_BRIDGE_WORKER_TOKEN"] = tok
        proc = subprocess.Popen(
            [str(cfg.workers.ista_dotnet_exe), "--ista-home", str(cfg.paths.ista_home),
             "--ediabas-bin", str(cfg.paths.ediabas_bin), "--ecu-dir", str(cfg.paths.ediabas_ecu)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8", env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            assert proc.stdout is not None and proc.stdin is not None
            banner = json.loads(proc.stdout.readline())
            assert banner.get("event") == "ready"

            # Tampered args: HMAC computed for args="SAFE" but sent with args="EVIL" -> MUST be blocked!
            ph_hex = "aabbccddeeff0011"
            safe_sha = hashlib.sha256(b"SAFE").hexdigest()
            tr_sha = hashlib.sha256(b"|").hexdigest()  # no interface / remote_host in raw request
            scope_safe = f"ediabas_job|dme_bx8|EEPROM_SCHREIBEN|{safe_sha}|{tr_sha}|0"
            sig_safe = hmac.new(tok.encode(), f"req_tamper|{scope_safe}|{ph_hex}".encode(), hashlib.sha256).hexdigest()
            proc.stdin.write(json.dumps({
                "id": "req_tamper", "cmd": "ediabas_job", "protocol_version": 1,
                "params": {"sgbd": "dme_bx8", "job": "EEPROM_SCHREIBEN", "args": "EVIL",
                           "_worker_auth_sig": sig_safe, "_worker_plan_hash": ph_hex},
            }) + "\n")
            proc.stdin.flush()
            r_tamper = json.loads(proc.stdout.readline())
            assert r_tamper["ok"] is False and r_tamper.get("error_code") == "ERR_WORKER_SAFETY_BLOCKED"

            # First valid HMAC for req_replay (hits DME block after passing HMAC & recording req_replay),
            # then replaying exact same req_replay MUST fail at HMAC replay check (ERR_WORKER_SAFETY_BLOCKED)!
            scope_rep = f"ediabas_job|dme_bx8|EEPROM_SCHREIBEN|{safe_sha}|{tr_sha}|0"
            sig_rep = hmac.new(tok.encode(), f"req_replay|{scope_rep}|{ph_hex}".encode(), hashlib.sha256).hexdigest()
            rep_payload = json.dumps({
                "id": "req_replay", "cmd": "ediabas_job", "protocol_version": 1,
                "params": {"sgbd": "dme_bx8", "job": "EEPROM_SCHREIBEN", "args": "SAFE",
                           "_worker_auth_sig": sig_rep, "_worker_plan_hash": ph_hex},
            }) + "\n"
            proc.stdin.write(rep_payload)
            proc.stdin.flush()
            r_first = json.loads(proc.stdout.readline())
            assert r_first["ok"] is False and r_first.get("error_code") == "ERR_WORKER_DME_BLOCKED"

            proc.stdin.write(rep_payload)
            proc.stdin.flush()
            r_second = json.loads(proc.stdout.readline())
            assert r_second["ok"] is False and r_second.get("error_code") == "ERR_WORKER_SAFETY_BLOCKED"
        finally:
            try:
                if proc.stdin:
                    proc.stdin.write('{"id":"bye","cmd":"shutdown"}\n')
                    proc.stdin.flush()
                proc.wait(timeout=3.0)
            except Exception:
                proc.kill()

        # 8h. P0/P1 Java PSdZ patch_fdl: reject trimmed "." function_name AND reject bitmask overflow value!
        fa_in = _sample_f48_fa_xml(tmp_path / "FaRedTeam.xml", type_key="HT33")
        dot_fdl = orch.esys_java.call("patch_fdl", {
            "caf": "cafd_000017be.caf.085_010_028",
            "fa_file": str(fa_in),
            "patches": [{"function_name": ".", "value_hex": "01"}],
        })
        assert dot_fdl["ok"] is False and "placeholder" in str(dot_fdl.get("error", "")).lower()

        # Find a 1-bit masked function in cafd_000017be.caf.085_010_028 and verify value_hex="FF" is rejected!
        caf_info = orch.esys_java.call("inspect_caf", {"target": "cafd_000017be.caf.085_010_028", "did_filter": "3000"})
        narrow_fn = None
        for dg in caf_info.get("datagroups") or []:
            for fn in dg.get("functions") or []:
                if fn.get("start") == fn.get("end") and 0 < int(fn.get("mask") or 255) < 0xFF:
                    narrow_fn = (dg["did_hex"], fn["index"])
                    break
            if narrow_fn:
                break
        assert narrow_fn is not None, "Expected at least one sub-byte masked function in 0x3000"
        ovf_fdl = orch.esys_java.call("patch_fdl", {
            "caf": "cafd_000017be.caf.085_010_028",
            "fa_file": str(fa_in),
            "patches": [{"did_hex": narrow_fn[0], "function_index": narrow_fn[1], "value_hex": "FF"}],
        })
        assert ovf_fdl["ok"] is False and "exceeds max" in str(ovf_fdl.get("error", "")).lower()
    finally:
        orch.close()


# =============================================================================
# 20. External (ChatGPT) audit findings: classifier fail-open, engine-running override, Golden Backup NCD/age,
#     plan-hash resurrection, external bus holders, HMAC transport binding, direct-write flag, token path, TA timeout
# =============================================================================

def test_external_audit_findings_regressions(cfg, tmp_path, monkeypatch):
    import hashlib
    import hmac as hmac_mod
    import os
    from datetime import datetime, timezone

    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    gate = SafetyGate(cfg)

    # 1. EDIABAS classifier: unknown "read-looking" jobs are mutating (Python AND C# guard)
    for j in ("STATUS_APPLY_PATCH", "STATUS_ACTIVATE_FEATURE", "LESEN_TRIGGER_ROUTINE", "INFO_START_SEQUENCE", "SVK_REPROGRAM"):
        assert is_ediabas_job_mutating(j) is True, j
    for j in ("STATUS_LESEN", "FS_LESEN", "IDENT", "SVK_LESEN", "STATUS_CODIERDATEN_TMS_BLOCK_LESEN", "IDENT_FUNKTIONAL"):
        assert is_ediabas_job_mutating(j) is False, j
    cli = IstaDotNetClient(cfg)
    try:
        blk = cli.call("ediabas_job", {"sgbd": "bdc", "job": "STATUS_APPLY_PATCH"})
        assert blk["ok"] is False and blk.get("blocked_by_worker_guard") is True
    finally:
        cli.close()

    # 2. Engine-running override: never for arbitrary jobs, only with an approved RPM window + measured RPM inside it
    vin = "WBA5R1C07LFH12345"
    no_win = gate.evaluate_preflight(risk="service_actuation", vin=vin, voltage_v=13.5, rpm=2500,
                                     target_sgbd="bdc", target_job="ENERGIESPARMODE", allow_engine_running=True,
                                     register_plan=False)
    assert not no_win.passed and any("RPM window" in b for b in no_win.blockers)
    out_win = gate.evaluate_preflight(risk="service_actuation", vin=vin, voltage_v=13.5, rpm=2500,
                                      target_sgbd="bdc", target_job="X", allow_engine_running=True,
                                      engine_running_rpm_window=(1000, 1200), register_plan=False)
    assert not out_win.passed and any("outside" in b for b in out_win.blockers)
    unk_rpm = gate.evaluate_preflight(risk="service_actuation", vin=vin, voltage_v=13.5, rpm=None,
                                      target_sgbd="bdc", target_job="X", allow_engine_running=True,
                                      engine_running_rpm_window=(1000, 1200), register_plan=False)
    assert not unk_rpm.passed
    in_win = gate.evaluate_preflight(risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
                                     target_sgbd="bdc", target_job="X", allow_engine_running=True,
                                     engine_running_rpm_window=(1000, 1200), vehicle_speed_kmh=0.0,
                                     gear_position="P", confirm_vehicle_stationary_pn_brake=True,
                                     register_plan=False)
    assert in_win.passed, in_win.blockers
    assert F48_SERVICE_PROCEDURES["b48_vanos_flush"]["rpm_window"] == [1000, 1200]

    mcp = create_server(cfg)
    tools = mcp._tool_manager._tools
    ed_run = json.loads(tools["ediabas_run_job"].fn(sgbd="bdc", job="ENERGIESPARMODE", args="0x00", vin=vin,
                                                    voltage_v=13.5, rpm=2500, allow_engine_running=True, dry_run=True))
    assert ed_run["ok"] is False and ed_run["error_code"] == "ERR_SAFETY_BLOCKED"

    # 3. Golden Backup: coding requires a manifest-verified NCD of the target ECU, and a provable fresh created_utc
    def _mk_backup(v: str, *, created: str, with_ncd: bool, stray_ncd: bool = False) -> Path:
        bdir = cfg.paths.backups_dir / v / "b1"
        bdir.mkdir(parents=True, exist_ok=True)
        fa_f = _sample_f48_fa_xml(bdir / "FA.xml", vin=v)
        svt_f = bdir / "SVT_ist.xml"
        svt_f.write_text('<?xml version="1.0" encoding="UTF-8"?><svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/></ecu></svt>', encoding="utf-8")
        files = {"fa_xml": str(fa_f), "svt_ist_xml": str(svt_f)}
        shas = {"fa_xml": sha256_file(fa_f), "svt_ist_xml": sha256_file(svt_f)}
        (bdir / "ncds").mkdir(exist_ok=True)
        if with_ncd:
            n = bdir / "ncds" / "0x40_cafd.ncd"
            n.write_text("S00A0000000017BE550A1CBB\n", encoding="utf-8")
            files["ncd_0x40_cafd_000017be"] = str(n)
            shas["ncd_0x40_cafd_000017be"] = sha256_file(n)
        if stray_ncd:
            (bdir / "ncds" / "unlisted.ncd").write_text("S0FAKE\n", encoding="utf-8")
        m_b1 = {"ok": True, "vin": v, "created_utc": created, "files": files, "sha256": shas}
        gate.sign_backup_manifest(m_b1)
        (bdir / "golden_manifest.json").write_text(json.dumps(m_b1), encoding="utf-8")
        return bdir

    now_iso = datetime.now(timezone.utc).isoformat()
    v_no_ncd, v_old, v_ok = "WBA5R1C07LFH10001", "WBA5R1C07LFH10002", "WBA5R1C07LFH10003"
    _mk_backup(v_no_ncd, created=now_iso, with_ncd=False, stray_ncd=True)
    _mk_backup(v_old, created="2000-01-01T00:00:00+00:00", with_ncd=True)
    _mk_backup(v_ok, created=now_iso, with_ncd=True)
    info_stray = gate.verify_backup_dir(cfg.paths.backups_dir / v_no_ncd / "b1", expected_vin=v_no_ncd)
    assert info_stray["ok"] is True and info_stray["ncd_count"] == 0  # unlisted NCD file never counts
    pf_no_ncd = gate.evaluate_preflight(risk="coding", vin=v_no_ncd, voltage_v=13.5, rpm=0, target_ecus_hex=["0x40"], register_plan=False)
    assert not pf_no_ncd.passed and any("original NCD" in b for b in pf_no_ncd.blockers)
    pf_old = gate.evaluate_preflight(risk="coding", vin=v_old, voltage_v=13.5, rpm=0, target_ecus_hex=["0x40"], register_plan=False)
    assert not pf_old.passed and any("old" in b for b in pf_old.blockers)
    pf_other_ecu = gate.evaluate_preflight(risk="coding", vin=v_ok, voltage_v=13.5, rpm=0, target_ecus_hex=["0x63"], register_plan=False)
    assert not pf_other_ecu.passed and any("0x63" in b for b in pf_other_ecu.blockers)
    pf_good = gate.evaluate_preflight(risk="coding", vin=v_ok, voltage_v=13.5, rpm=0, target_ecus_hex=["0x40"], register_plan=False)
    assert pf_good.passed, pf_good.blockers

    # 4. One-shot plan hash can NEVER be resurrected by re-registering an identical payload
    p = {"op": "resurrect_probe", "vin": vin}
    h1 = gate.register_plan(p)
    assert gate.verify_plan_hash(p, h1, consume=True)[0] is True
    h2 = gate.register_plan(p)
    assert h2 != h1 and len(h2) == 16
    assert gate.verify_plan_hash(p, h1, consume=True)[0] is False
    assert gate.verify_plan_hash({"op": "other", "vin": vin}, h2)[0] is False  # token bound to content
    assert gate.verify_plan_hash(p, h2, consume=True)[0] is True

    # 5. External BMW GUI holding the bus (or unknown detection) blocks live writes inside the orchestrator
    cfg_x = load_config()
    cfg_x.paths.data_dir = cfg.paths.data_dir
    cfg_x.safety.bus_mutex_name = f"Local\\BmwAiBridge_Ext_{tmp_path.name}"
    cfg_x.safety.bus_state_file = str(tmp_path / "ext_bus_state.json")
    cfg_x.safety.require_measured_telemetry_for_live_writes = False
    orch = ExecutionOrchestrator(cfg_x)
    try:
        tx = create_server(orchestrator=orch)._tool_manager._tools
        for state in ({"state": "present", "processes": ["E-Sys.exe"], "error": ""},
                      {"state": "unknown", "processes": [], "error": "tasklist rc=1"}):
            monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", staticmethod(lambda s=state: dict(s)))
            dry = json.loads(tx["ediabas_run_job"].fn(sgbd="bdc", job="STEUERGERAETE_RESET", args="", vin=vin,
                                                      voltage_v=13.5, rpm=0, confirm_vehicle_stationary_pn_brake=True, dry_run=True))
            assert dry["ok"] is True and len(dry["plan_hash"]) == 16
            live = json.loads(tx["ediabas_run_job"].fn(sgbd="bdc", job="STEUERGERAETE_RESET", args="", vin=vin,
                                                       voltage_v=13.5, rpm=0, confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry["plan_hash"]))
            assert live["ok"] is False and live["error_code"] == "ERR_BUS_CONFLICT_EXTERNAL", live

        # 6. Programming-token export path is confined to the exports directory
        tok = json.loads(tx["esys_secure_diagnostics"].fn(action="token_request", ecu_uids=["0102030405060708"],
                                                          out_token_file=str(tmp_path / "evil" / "tok.json")))
        assert tok["ok"] is False and tok["error_code"] == "ERR_INVALID_INPUT"
    finally:
        orch.close()

    # 7. Worker HMAC binds transport (interface/remote_host) and Release build ignores --allow-direct-writes
    tok_secret = "external_audit_secret_token_32by"
    env = os.environ.copy()
    env["BMW_BRIDGE_WORKER_TOKEN"] = tok_secret
    base_cmd = [str(cfg.workers.ista_dotnet_exe), "--ista-home", str(cfg.paths.ista_home),
                "--ediabas-bin", str(cfg.paths.ediabas_bin), "--ecu-dir", str(cfg.paths.ediabas_ecu)]
    proc = subprocess.Popen(base_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, encoding="utf-8", env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        assert json.loads(proc.stdout.readline()).get("event") == "ready"
        args_sha = hashlib.sha256(b"0x00").hexdigest()
        signed_tr = hashlib.sha256(b"ENET|169.254.0.10").hexdigest()
        scope = f"ediabas_job|bdc|ENERGIESPARMODE|{args_sha}|{signed_tr}|0"
        ph = "0011223344556677"
        sig = hmac_mod.new(tok_secret.encode(), f"req_tr|{scope}|{ph}".encode(), hashlib.sha256).hexdigest()
        proc.stdin.write(json.dumps({"id": "req_tr", "cmd": "ediabas_job", "protocol_version": 1, "params": {
            "sgbd": "bdc", "job": "ENERGIESPARMODE", "args": "0x00", "interface": "ENET", "remote_host": "10.66.66.66",
            "_worker_auth_sig": sig, "_worker_plan_hash": ph}}) + "\n")
        proc.stdin.flush()
        r_tr = json.loads(proc.stdout.readline())
        assert r_tr["ok"] is False and r_tr.get("error_code") == "ERR_WORKER_SAFETY_BLOCKED"
    finally:
        try:
            proc.stdin.write('{"id":"bye","cmd":"shutdown"}\n')
            proc.stdin.flush()
            proc.wait(timeout=3.0)
        except Exception:
            proc.kill()

    env_no_tok = {k: v for k, v in os.environ.items() if k != "BMW_BRIDGE_WORKER_TOKEN"}
    direct = subprocess.run(
        base_cmd + ["--allow-direct-writes"],
        input='{"id":"1","cmd":"ediabas_job","protocol_version":1,"params":{"sgbd":"bdc","job":"ENERGIESPARMODE"}}\n{"id":"2","cmd":"shutdown"}\n',
        capture_output=True, text=True, encoding="utf-8", timeout=20, env=env_no_tok,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    msgs = {m.get("id"): m for m in (json.loads(x) for x in direct.stdout.splitlines() if x.strip().startswith("{")) if "id" in m}
    assert msgs["1"]["ok"] is False and msgs["1"].get("blocked_by_worker_guard") is True

    # 8. Live mutating TestAutomation timeout never hard-kills a possibly active ECU procedure (KillProcessTree is strictly read-only!)
    root = Path(__file__).resolve().parents[1]
    ta_src = (root / "workers" / "ista-dotnet" / "Ista" / "IstaOperationBridge.TaRunner.cs").read_text(encoding="utf-8")
    run_ta = ta_src[ta_src.index("public Dictionary<string, object> RunTestAutomation"):ta_src.index("private static DirectorySnapshotResult SnapshotDirectoryFiles")]
    assert "if (isReadOnlyConfig)" in run_ta and "ERR_EXECUTION_STATE_UNKNOWN" in run_ta and '["detach_worker"] = true' in run_ta


# =============================================================================
# 21. Second audit critical regressions: failed dry-run plan registration, TestAutomation timeout bus latch,
#     exact EDIABAS allowlist, cross-process BusArbiter, standstill guard, rollback manifest NCD map,
#     server_reset_lock & server_abort_tal emergency workflow
# =============================================================================

def test_second_audit_critical_regressions(cfg, tmp_path, monkeypatch):
    import os
    import sys
    from datetime import datetime, timezone

    from bmw_ai_bridge.arbiter import _EXTERNAL_BMW_PROCS, BusConflictError, VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec

    vin = "WBA5R1C07LFH55555"

    # 1. Exact EDIABAS allowlist (NO prefix/suffix wildcard heuristics!)
    for bad_job in (
        "STATUS_ERSTELLEN", "STATUS_LERNEN", "STATUS_AKTUALISIEREN", "STATUS_KONFIGURIEREN",
        "FS_LESEN_AENDERN", "STATUS_UNKNOWN_NEW_JOB", "CUSTOM_THING_LESEN",
    ):
        assert is_ediabas_job_mutating(bad_job) is True, f"Should be mutating: {bad_job}"
    for good_job in (
        "IDENT", "STATUS_LESEN", "STATUS_MESSWERTE_IBS", "FS_LESEN", "FS_LESEN_DETAIL",
        "CBS_INFO", "STATUS_EDR_READ_PUBLIC_DATA_1", "STATUS_EDR_READ_PUBLIC_DATA_2", "LESEN_ABGLEICHDATEN",
    ):
        assert is_ediabas_job_mutating(good_job) is False, f"Should be read-only: {good_job}"

    # Verify C# WorkerSafetyGuard matches exact allowlist (blocks STATUS_ERSTELLEN!)
    cli = IstaDotNetClient(cfg)
    try:
        blk = cli.call("ediabas_job", {"sgbd": "bdc", "job": "STATUS_ERSTELLEN"})
        assert blk["ok"] is False and blk.get("blocked_by_worker_guard") is True
    finally:
        cli.close()

    # 2. Failed dry-run across ALL wrappers (_coding_dry, _tal_dry, _swt_dry, _abl_dry, _fa_dry) MUST NOT register a plan_hash!
    cfg2 = load_config()
    cfg2.paths.data_dir = tmp_path / "audit2_data"
    cfg2.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg2.safety.bus_mutex_name = f"Local\\BmwAiBridge_Aud2_{tmp_path.name}"
    cfg2.safety.bus_state_file = str(tmp_path / "audit2_bus_state.json")
    cfg2.safety.require_measured_telemetry_for_live_writes = False
    bdir = _create_verified_backup(cfg2, vin)
    fa_file = bdir / "FA.xml"
    svt_file = bdir / "SVT_ist.xml"
    tal_file = tmp_path / "TAL_fail.xml"
    tal_file.write_text("<tal/>", encoding="utf-8")
    fsc_file = tmp_path / "dummy.fsc"
    fsc_file.write_bytes(b"FSC_DUMMY")

    orch = ExecutionOrchestrator(cfg2)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # Force E-Sys run_batch and ISTA ista_test_automation dry-runs to fail!
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *a, **kw: {"ok": False, "error": "simulated esys failure", "exit_code": 2})
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, params=None, **kw: (
                {"ok": True, "abl_name": "ABL_TEST", "referenced_sgbds": ["bdc"], "referenced_ediabas_jobs": [], "interaction_hints": []}
                if cmd == "abl_inspect"
                else (
                    {"ok": True, "config_path": str(tmp_path / "abl_ta.json")}
                    if cmd == "ista_build_ta_config"
                    else {"ok": False, "error": "simulated TA dry-run failure"}
                )
            ),
        )
        (tmp_path / "abl_ta.json").write_text(
            json.dumps({"VehiclesActions": [{"Actions": [{"Name": "SearchAction", "ActionParameters": {}}]}]}),
            encoding="utf-8",
        )

        # (a) esys_coding_execute (_coding_dry) — use SVT_ist with explicit CAFD entry (#13) so execution reaches _coding_dry
        svt_cod = tmp_path / "SVT_audit2_cafd.xml"
        svt_cod.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><svt><vin>{vin}</vin>'
            '<ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
            '<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>'
            '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion>'
            '</standardSGBMID></ecu></svt>',
            encoding="utf-8",
        )
        r_cod = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_file), svt_xml_path=str(svt_cod), ecu_diag_hex="0x40",
            voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert r_cod["ok"] is False and r_cod.get("plan_registered") is False and "plan_hash" not in r_cod, r_cod

        # (b) esys_tal_execute (_tal_dry)
        r_tal = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(fa_file), svt_soll_xml_path=str(svt_file), tal_xml_path=str(tal_file),
            voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert r_tal["ok"] is False and r_tal.get("plan_registered") is False and "plan_hash" not in r_tal, r_tal

        # (c) esys_fsc_swt (_swt_dry)
        r_swt = json.loads(tools["esys_fsc_swt"].fn(
            action="store", vin=vin, ecu_diag_hex="0x63", base_variant="HU_ENTRYNAV",
            application_number="00A8", fsc_file_path=str(fsc_file), voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert r_swt["ok"] is False and r_swt.get("plan_registered") is False and "plan_hash" not in r_swt, r_swt

        # (d) ista_abl_session execute_abl (_abl_dry)
        r_abl = json.loads(tools["ista_abl_session"].fn(
            action="execute_abl", abl_name="ABL_TEST", vin=vin, voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert r_abl["ok"] is False and r_abl.get("plan_registered") is False and "plan_hash" not in r_abl, r_abl

        # (e) esys_fa_edit (_fa_dry with write_to_vcm=True)
        r_fa = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(fa_file), add_salapa=["5A4"], validate_with_psdz=False,
            write_to_vcm=True, vin=vin, voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert r_fa["ok"] is False and r_fa.get("plan_registered") is False and "plan_hash" not in r_fa, r_fa

        assert orch.safety.list_plans() == [], "NO executable plan may be registered after failed dry-runs!"

        # 3. TestAutomation.exe in _EXTERNAL_BMW_PROCS + unresolved operation latch persists across arbiter instances!
        assert "TestAutomation.exe" in _EXTERNAL_BMW_PROCS
        monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", staticmethod(lambda: {"state": "clear", "processes": [], "error": ""}))
        spec_u = GuardedPlanSpec(
            audit_event="test_ta_timeout", op="test_ta_timeout", risk="service_actuation",
            bus_owner="ista_operation", bus_operation="ta_timeout_op", vin=vin,
            target_sgbd="bdc", target_job="ENERGIESPARMODE",
            confirm_vehicle_stationary_pn_brake=True, require_measured_telemetry=False,
        )
        # 3a. Live PID (os.getpid()) latches across arbiter instances and blocks clearing even with operator_verified_ecu_state=True
        cfg_live_latch = load_config()
        cfg_live_latch.paths.data_dir = cfg2.paths.data_dir
        cfg_live_latch.safety.bus_mutex_name = f"Local\\BmwAiBridge_Aud2Live_{tmp_path.name}"
        cfg_live_latch.safety.bus_state_file = str(tmp_path / "audit2_live_bus_state.json")
        cfg_live_latch.safety.require_measured_telemetry_for_live_writes = False
        orch_live_latch = ExecutionOrchestrator(cfg_live_latch)
        try:
            tools_live_latch = create_server(orchestrator=orch_live_latch)._tool_manager._tools
            dry_u = orch_live_latch.execute_guarded(
                spec_u, dry_run=True, voltage_v=13.5, rpm=0,
                dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True},
            )
            assert dry_u["ok"] is True and len(dry_u["plan_hash"]) == 16
            # Simulate live TestAutomation timeout returning UNKNOWN + process_left_running=True with current PID (still alive!)
            live_u = orch_live_latch.execute_guarded(
                spec_u, dry_run=False, confirm_plan_hash=dry_u["plan_hash"], voltage_v=13.5, rpm=0,
                dry_run_fn=lambda _c, _p: {"ok": True},
                live_fn=lambda _c, _p, _g: {
                    "ok": False,
                    "execution": {
                        "ok": False, "timed_out": True, "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_left_running": True, "pid": os.getpid(),
                    },
                },
            )
            assert live_u["ok"] is False and live_u.get("bus_latched_unresolved") is True

            # Second VehicleBusArbiter instance (simulating a second MCP process) sees the latch and blocks!
            arb_live2 = VehicleBusArbiter(mutex_name=orch_live_latch.arbiter._mutex_name, state_file=orch_live_latch.arbiter._state_file)
            with pytest.raises(BusConflictError, match="unresolved"):
                with arb_live2.acquire("ediabas", "second_proc_op"):
                    pass

            # Cannot clear without operator_verified_ecu_state=True
            c_no = json.loads(tools_live_latch["vehicle_safety_preflight"].fn(action="clear_unresolved_bus_state", operator_verified_ecu_state=False))
            assert c_no["ok"] is False and c_no["error_code"] == "ERR_VERIFICATION_REQUIRED"

            # Live PID (os.getpid()) blocks clearing even with operator_verified_ecu_state=True (B05 preserves all active latches)
            c_alive = json.loads(tools_live_latch["vehicle_safety_preflight"].fn(action="clear_unresolved_bus_state", operator_verified_ecu_state=True))
            assert c_alive["ok"] is False and c_alive["error_code"] == "ERR_PROCESS_STILL_RUNNING"
        finally:
            orch_live_latch.close()

        # 3b. Arbiter/state containing only dead PID (9999999) + clean external state -> operator_verified_ecu_state=True clears cleanly
        orch.arbiter.mark_unresolved_operation(
            operation="ta_timeout_op", process_name="TestAutomation.exe", pid=9999999, vin=vin,
        )
        arb2 = VehicleBusArbiter(mutex_name=orch.arbiter._mutex_name, state_file=orch.arbiter._state_file)
        c_ok = json.loads(tools["vehicle_safety_preflight"].fn(action="clear_unresolved_bus_state", operator_verified_ecu_state=True))
        assert c_ok["ok"] is True and c_ok["cleared"] is True
        with arb2.acquire("ediabas", "post_clear_ok"):
            pass

        # 4. Cross-process Windows Named Mutex blocks a real second Python subprocess while bus is held
        m_name = f"Local\\BmwAiBridge_CrossProc_{os.getpid()}"
        arb_host = VehicleBusArbiter(mutex_name=m_name, state_file=tmp_path / "cp_state.json")
        with arb_host.acquire("esys", "host_hold"):
            sub_code = (
                "from pathlib import Path; "
                "from bmw_ai_bridge.arbiter import VehicleBusArbiter, BusConflictError; "
                f"a = VehicleBusArbiter(mutex_name={m_name!r}, state_file=Path({str(tmp_path / 'cp_state.json')!r})); "
                "ok = False\n"
                "try:\n"
                "    with a.acquire('ediabas', 'sub_try', timeout_s=0.15): pass\n"
                "except BusConflictError:\n"
                "    ok = True\n"
                "assert ok, 'Expected cross-process BusConflictError'"
            )
            sub_res = subprocess.run([sys.executable, "-X", "utf8", "-c", sub_code], capture_output=True, text=True, timeout=15)
            assert sub_res.returncode == 0, f"Cross-process mutex failed: {sub_res.stdout} {sub_res.stderr}"

        # 5. Standstill guard for engine-running procedures
        pf_no_conf = orch.safety.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
            target_sgbd="dme_bx8", target_job="STEUERN_ROUTINE", allow_dme_flash=True,
            allow_engine_running=True, engine_running_rpm_window=(1000, 1200),
            vehicle_speed_kmh=0.0, gear_position="P", confirm_vehicle_stationary_pn_brake=False,
            register_plan=False,
        )
        assert not pf_no_conf.passed and any("confirm_vehicle_stationary_pn_brake" in b for b in pf_no_conf.blockers)

        pf_moving = orch.safety.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
            target_sgbd="dme_bx8", target_job="STEUERN_ROUTINE", allow_dme_flash=True,
            allow_engine_running=True, engine_running_rpm_window=(1000, 1200),
            vehicle_speed_kmh=12.0, gear_position="P", confirm_vehicle_stationary_pn_brake=True,
            register_plan=False,
        )
        assert not pf_moving.passed and any("moving" in b for b in pf_moving.blockers)

        pf_drive = orch.safety.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
            target_sgbd="dme_bx8", target_job="STEUERN_ROUTINE", allow_dme_flash=True,
            allow_engine_running=True, engine_running_rpm_window=(1000, 1200),
            vehicle_speed_kmh=0.0, gear_position="D", confirm_vehicle_stationary_pn_brake=True,
            register_plan=False,
        )
        assert not pf_drive.passed and any("Park/Neutral" in b for b in pf_drive.blockers)

        pf_ok_st = orch.safety.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
            target_sgbd="dme_bx8", target_job="STEUERN_ROUTINE", allow_dme_flash=True,
            allow_engine_running=True, engine_running_rpm_window=(1000, 1200),
            vehicle_speed_kmh=0.0, gear_position="P", confirm_vehicle_stationary_pn_brake=True,
            register_plan=False,
        )
        assert pf_ok_st.passed, pf_ok_st.blockers

        # 6. Rollback NCD resolution uses golden_manifest.json ncd_<addr>_<cafd> mapping (Java ECU_40_*.ncd format!)
        v_rb = "WBA5R1C07LFH66666"
        rb_dir = cfg2.paths.backups_dir / v_rb / "20261127_120000"
        (rb_dir / "ncds").mkdir(parents=True)
        fa_rb = _sample_f48_fa_xml(rb_dir / "FA.xml", vin=v_rb)
        svt_rb = rb_dir / "SVT_ist.xml"
        svt_rb.write_text(svt_cod.read_text(encoding="utf-8").replace(vin, v_rb), encoding="utf-8")
        n40 = rb_dir / "ncds" / "ECU_40_BDC_BODY_cafd_000017be.caf.085_010_028.ncd"
        n12 = rb_dir / "ncds" / "ECU_12_DME_BAC2_cafd_00000b0a.ncd"
        n63 = rb_dir / "ncds" / "ECU_63_HU_ENTRYNAV_cafd_00000ded.ncd"
        n40.write_text("S00A0000000017BE550A1CA5\n", encoding="utf-8")
        n12.write_text("S00A000000000B0A550A1C65\n", encoding="utf-8")
        n63.write_text("S00A000000000DED550A1C80\n", encoding="utf-8")
        files_rb = {
            "fa_xml": str(fa_rb), "svt_ist_xml": str(svt_rb),
            "ncd_40_cafd_000017be": str(n40), "ncd_12_cafd_00000b0a": str(n12), "ncd_63_cafd_00000ded": str(n63),
        }
        shas_rb = {k: sha256_file(Path(p)) for k, p in files_rb.items()}
        m_rb = {
            "ok": True, "vin": v_rb, "created_utc": datetime.now(timezone.utc).isoformat(),
            "files": files_rb, "sha256": shas_rb,
        }
        orch.safety.sign_backup_manifest(m_rb)
        (rb_dir / "golden_manifest.json").write_text(json.dumps(m_rb), encoding="utf-8")
        rb_res = json.loads(tools["vehicle_backups_manage"].fn(vin=v_rb, action="rollback_plan", target_ecus_hex=["0x12", "0x40"]))
        assert rb_res["ok"] is True
        ncd_step = next(s for s in rb_res["rollback_steps"] if s["action"] == "restore_ncd_fdl")
        assert ncd_step["available_ncds"] == [str(n40)], ncd_step

        # 7. server_reset_lock refuses to clear persistent lock while E-Sys Batch Server stays open & -closeconnection fails
        orch.arbiter.set_esys_server_connection(True, vin=vin)
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": False, "exit_code": 0} if args == ["-check"] else {"ok": False, "exit_code": 2})
        rst_fail = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_reset_lock", dry_run=False))
        assert rst_fail["ok"] is False and rst_fail["error_code"] == "ERR_ESYS_SERVER_STILL_OPEN"
        assert orch.arbiter.status()["esys_server_connection_open"] is True

        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": False, "exit_code": 3})
        rst_ok = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_reset_lock", dry_run=False))
        assert rst_ok["ok"] is True and orch.arbiter.status()["esys_server_connection_open"] is False

        # 8. server_abort_tal requires two-phase confirm_plan_hash and returns mandatory post-abort ECU verification checklist
        orch.arbiter.set_esys_server_connection(True, vin=vin, target_ip="169.254.1.10", interface="ENET")
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "exit_code": 0, "cmd": args})
        ab_no_hash = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_abort_tal", vin=vin, dry_run=False))
        assert ab_no_hash["ok"] is False and ab_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"
        ab_dry = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_abort_tal", vin=vin, dry_run=True))
        assert ab_dry["ok"] is True and len(ab_dry["plan_hash"]) == 16 and ab_dry.get("post_abort_verification_steps")
        ab_live = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin=vin, dry_run=False, confirm_plan_hash=ab_dry["plan_hash"],
        ))
        assert ab_live["ok"] is True and ab_live.get("requires_ecu_state_verification") is True
        orch.arbiter.set_esys_server_connection(False)
    finally:
        orch.close()


# =============================================================================
# 23. Combined Grok + ChatGPT audit regressions:
#     - Dry-run preflight gate (no plan_hash when preflight.passed == False)
#     - GATEWAY_VIN preserves 17-char VIN
#     - E-Sys mutating timeout -> EXECUTION_STATE_UNKNOWN + bus latch (no kill)
#     - Fail-closed corrupt/unwritable bus_state.json + real child-process PID test
#     - Recursive nested failure & UNKNOWN detection (with cycle guard)
#     - Host-wide default mutex across different data_dirs
#     - ABL SimulationConfig SHA-256 binding + risk escalation + default_response=False
#     - TAL filter allow_id_restore=False default
#     - clear_faults DME RPM/voltage enforcement, IDR live dry_run, VIN 2027+ year, start_batch_server check
# =============================================================================

def test_grok_and_chatgpt_combined_hardening_regressions(cfg, tmp_path, monkeypatch):
    import sys

    from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import (
        ExecutionOrchestrator,
        _collect_nested_step_failures,
        _detect_unresolved_execution,
    )

    vin = "WBXHT3C30G5E48324"

    # 1. Host-wide cross-session default Global\ mutex across two different data_dirs (production default!)
    c_a = load_config()
    c_b = load_config()
    c_a.paths.data_dir = tmp_path / "inst_a"
    c_b.paths.data_dir = tmp_path / "inst_b"
    assert c_a.safety.bus_mutex_name == r"Global\BmwAiBridge_VehicleBus"
    assert c_a.safety.bus_mutex_name == c_b.safety.bus_mutex_name
    assert VehicleBusArbiter(state_file=tmp_path / "def_arb_state.json")._mutex_name == r"Global\BmwAiBridge_VehicleBus"
    # Verify real Windows Global\ mutex mutual exclusion across two independent arbiters (SDDL + OpenMutexW path)
    g_mname = f"Global\\BmwAiBridge_TestGlobal_{tmp_path.name}"
    g_state = tmp_path / "global_bus_state.json"
    arb_g1 = VehicleBusArbiter(mutex_name=g_mname, state_file=g_state)
    arb_g2 = VehicleBusArbiter(mutex_name=g_mname, state_file=g_state)
    with arb_g1.acquire("ediabas", "global_lock_holder"):
        # Separate thread in arb_g2 must block/timeout on the same Global\ OS mutex
        g2_err: list[Exception] = []
        def _try_g2():
            try:
                with arb_g2.acquire("esys", "global_lock_contender", timeout_s=0.1):
                    pass
            except Exception as exc:  # noqa: BLE001
                g2_err.append(exc)
        import threading as _th
        t_g2 = _th.Thread(target=_try_g2)
        t_g2.start()
        t_g2.join(timeout=5.0)
        assert g2_err and isinstance(g2_err[0], BusConflictError), f"Expected BusConflictError on Global\\ mutex, got {g2_err}"
    # Verify config.py imports Any cleanly (no NameError when evaluating annotations)
    import bmw_ai_bridge.config as _cfg_mod
    assert hasattr(_cfg_mod, "Any")

    # 1b. Cross-account default bus_state.json uses shared %PROGRAMDATA% with AU read-only ACL + kernel Global\..._Unresolved event!
    from bmw_ai_bridge.arbiter import _WIN_SHARED_DIR_SDDL
    assert "(A;OICI;GR;;;AU)" in _WIN_SHARED_DIR_SDDL and "0x1301BF;;;AU" not in _WIN_SHARED_DIR_SDDL
    shared_pd = tmp_path / "shared_programdata"
    monkeypatch.setenv("PROGRAMDATA", str(shared_pd))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "account_a_localappdata"))
    arb_acc_a = VehicleBusArbiter(mutex_name=f"Global\\BmwAiBridge_AccTest_{tmp_path.name}")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "account_b_localappdata"))
    arb_acc_b = VehicleBusArbiter(mutex_name=f"Global\\BmwAiBridge_AccTest_{tmp_path.name}")
    assert arb_acc_a._state_file == arb_acc_b._state_file == (shared_pd / "bmw-ai-bridge" / "bus_state.json")
    arb_acc_a.mark_unresolved_operation(owner="esys", operation="flash_timeout", reason="timed out under account A")
    with pytest.raises(BusConflictError, match="unresolved"):
        with arb_acc_b.acquire("ediabas", "account_b_attempt"):
            pass
    # Tampering bus_state.json by setting unresolved_operation=null MUST NOT bypass the active kernel unresolved latch!
    tampered_doc = json.loads(arb_acc_a._state_file.read_text(encoding="utf-8"))
    tampered_doc["unresolved_operation"] = None
    arb_acc_a._state_file.write_text(json.dumps(tampered_doc, indent=2), encoding="utf-8")
    with pytest.raises(BusConflictError, match="unresolved"):
        with arb_acc_b.acquire("ediabas", "account_b_after_json_tamper"):
            pass
    with pytest.raises(BusConflictError):
        with arb_acc_a.acquire("ediabas", "account_a_after_json_tamper"):
            pass
    # Only legitimate clear_unresolved_operation resets both kernel event and disk latch
    monkeypatch.setattr(arb_acc_a, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    hide_host_processes(monkeypatch)
    clr_ok = arb_acc_a.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert clr_ok["ok"] is True and clr_ok["cleared"] is True, clr_ok
    with arb_acc_b.acquire("ediabas", "account_b_after_legit_clear"):
        pass

    # 1c. _validate_batch_output_args & _resolve_safe_export_path reject all Windows reserved DOS device names (with or without extensions)
    from bmw_ai_bridge.server import _resolve_safe_export_path, _validate_batch_output_args
    exp_dir = tmp_path / "exports_dev_check"
    exp_dir.mkdir(parents=True, exist_ok=True)
    for bad_dev in ("NUL", "CON", "PRN.txt", "COM1.log", "LPT1", "AUX.xml", "sub\\NUL.ncd", "CONIN$", "COM\u00b9.txt", "nul ."):
        err_msg = _validate_batch_output_args(["-out", bad_dev], exp_dir)
        assert err_msg is not None and "reserved device" in err_msg.lower(), (bad_dev, err_msg)
        with pytest.raises(ValueError, match="reserved device"):
            _resolve_safe_export_path(bad_dev, exp_dir, allow_dir=True)
    # Valid similar non-device names remain allowed
    for ok_name in ("CONSOLE_log.txt", "COM10.log", "NULLED.xml", "sub/result.xml"):
        args_ok = ["-out", ok_name]
        assert _validate_batch_output_args(args_ok, exp_dir) is None, ok_name
        assert Path(args_ok[1]).resolve().is_relative_to(exp_dir.resolve())

    # 2. GATEWAY_VIN preserves genuine 17-char VIN instead of silently turning it into AUTODETECT
    esys = EsysClient(cfg)
    conn_lines = esys.connection_properties_lines(interface="ENET", enet_ip="", vin=vin)
    assert "CONNECTION = vin" in conn_lines
    assert f"GATEWAY_VIN = {vin}" in conn_lines
    conn_auto = esys.connection_properties_lines(interface="ENET", enet_ip="", vin="")
    assert "GATEWAY_VIN = AUTODETECT" in conn_auto

    # 3. TAL filter: idRestore defaults to mustNotBeTreated when allow_id_restore=False
    tf_off = esys.build_tal_filter_xml(allow_bl_update=False, allow_sw_deploy=False, allow_cd_deploy=False, allow_id_restore=False)
    txt_off = tf_off.read_text(encoding="utf-8")
    assert '<idRestore action="mustNotBeTreated"' in txt_off
    tf_on = esys.build_tal_filter_xml(allow_bl_update=False, allow_sw_deploy=False, allow_cd_deploy=False, allow_id_restore=True)
    assert '<idRestore action="allowedToBeTreated"' in tf_on.read_text(encoding="utf-8")

    # 4. Recursive nested failure & UNKNOWN detection (with cycle safety)
    deep_fail = {"ok": True, "execution": {"ok": True, "details": {"ok": False}}}
    assert _collect_nested_step_failures(deep_fail) == ["execution.details"]
    deep_unk = {"ok": False, "wrap": [{"inner": {"execution_state": "UNKNOWN", "pid": 4242}}]}
    assert _detect_unresolved_execution(deep_unk)["pid"] == 4242
    deep_to = {"ok": False, "execution": {"error_code": "ERR_WORKER_TIMEOUT", "timed_out": True}}
    assert _detect_unresolved_execution(deep_to) is not None
    cyclic: dict = {"ok": True}
    cyclic["self"] = cyclic
    assert _collect_nested_step_failures(cyclic) == []
    assert _detect_unresolved_execution(cyclic) is None

    # 5. Fail-closed bus_state.json: corrupt JSON blocks acquire; unwritable file blocks acquire; real child process blocks clear!
    state_p = tmp_path / "corrupt_bus_state.json"
    state_p.write_text("{CORRUPT_JSON!!!", encoding="utf-8")
    arb_corrupt = VehicleBusArbiter(mutex_name=f"Local\\BmwAiBridge_Corrupt_{tmp_path.name}", state_file=state_p)
    with pytest.raises(BusConflictError, match="fail-closed"):
        with arb_corrupt.acquire("ediabas", "blocked_by_corrupt"):
            pass
    monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", staticmethod(lambda: {"state": "clear", "processes": [], "error": ""}))
    clr_corrupt = arb_corrupt.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert clr_corrupt["ok"] is True and clr_corrupt["cleared_corrupt_state"] is True
    with arb_corrupt.acquire("ediabas", "after_corrupt_reset"):
        pass

    # Real child process alive check (NOT fake os.getpid() mismatch!)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        py_name = Path(sys.executable).name
        arb_corrupt.mark_unresolved_operation(operation="live_ta_test", process_name=py_name, pid=child.pid, vin=vin)
        blocked_clr = arb_corrupt.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert blocked_clr["ok"] is False and blocked_clr["error_code"] == "ERR_PROCESS_STILL_RUNNING", blocked_clr
        child.terminate()
        child.wait(timeout=10)
        ok_clr = arb_corrupt.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert ok_clr["ok"] is True and ok_clr["cleared"] is True, ok_clr
    finally:
        if child.poll() is None:
            child.kill()

    # Unwritable bus_state.json -> fail-closed!
    dir_as_file = tmp_path / "unwritable_dir_target"
    dir_as_file.mkdir()
    arb_ro = VehicleBusArbiter(mutex_name=f"Local\\BmwAiBridge_RO_{tmp_path.name}", state_file=dir_as_file)
    latch_ro = arb_ro.mark_unresolved_operation(operation="unwritable_latch", process_name="TestAutomation.exe", pid=9999999, vin=vin)
    assert latch_ro["persisted"] is False
    with pytest.raises(BusConflictError):
        with arb_ro.acquire("ediabas", "must_fail_closed"):
            pass

    # 6. E-Sys mutating timeout leaves process running & returns EXECUTION_STATE_UNKNOWN (latches bus!)
    esys_fake_home = tmp_path / "fake_esys_home"
    esys_fake_home.mkdir()
    (esys_fake_home / "E-Sys.bat").write_text("@echo off\n", encoding="utf-8")
    cfg_esys = load_config()
    cfg_esys.paths.esys_home = esys_fake_home
    cfg_esys.paths.data_dir = tmp_path / "esys_to_data"
    cfg_esys.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_esys.safety.bus_mutex_name = f"Local\\BmwAiBridge_EsysTO_{tmp_path.name}"
    cfg_esys.safety.bus_state_file = str(tmp_path / "esys_to_bus.json")
    cfg_esys.safety.require_measured_telemetry_for_live_writes = False
    esys_to = EsysClient(cfg_esys)
    killed_pids: list[int] = []
    monkeypatch.setattr("bmw_ai_bridge.clients.esys_client._kill_process_tree", lambda pid: killed_pids.append(pid))

    class _TimeoutPopen:
        pid = 54321
        returncode = None
        last_kwargs: dict = {}
        def __init__(self, *a, **kw):
            _TimeoutPopen.last_kwargs = dict(kw)
        def poll(self):
            return self.returncode
        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="esys", timeout=timeout or 1)
        def communicate(self, timeout=None):
            raise subprocess.TimeoutExpired(cmd="esys", timeout=timeout or 1)

    monkeypatch.setattr(subprocess, "Popen", _TimeoutPopen)
    to_res = esys_to.run_batch(["-talexecution", "dummy.properties"], dry_run=False, timeout_s=1)
    assert to_res["ok"] is False and to_res["execution_state"] == "UNKNOWN"
    assert to_res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN" and to_res["process_left_running"] is True
    assert _TimeoutPopen.last_kwargs.get("stdout") is not subprocess.PIPE, "Mutating E-Sys MUST NOT use PIPE stdout!"
    assert killed_pids == [], "Mutating E-Sys timeout MUST NOT hard-kill the process tree!"

    # 7. Dry-run preflight gate + ABL deterministic JSON hash & risk escalation + clear_faults DME + IDR dry_run + VIN 2027+
    cfg_o = load_config()
    cfg_o.paths.data_dir = tmp_path / "orch_hardening"
    cfg_o.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_o.safety.bus_mutex_name = f"Local\\BmwAiBridge_OrchH_{tmp_path.name}"
    cfg_o.safety.bus_state_file = str(tmp_path / "orch_h_bus.json")
    cfg_o.safety.require_measured_telemetry_for_live_writes = False
    orch = ExecutionOrchestrator(cfg_o)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # (a) Dry-run with failing preflight (low voltage 10.5V) MUST NOT register a plan_hash!
        dry_low_v = json.loads(tools["ediabas_run_job"].fn(
            sgbd="bdc", job="ENERGIESPARMODE", args="0x00", vin=vin, voltage_v=10.5, rpm=0, dry_run=True,
        ))
        assert dry_low_v["ok"] is False and dry_low_v.get("plan_registered") is False and "plan_hash" not in dry_low_v
        assert dry_low_v.get("blocked_by_safety") is True

        # (b) clear_faults on DME SGBD enforces RPM==0 and voltage (blocks when rpm=850 or unknown!)
        clr_dme_run = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["dme_bx8"], vin=vin, voltage_v=13.2, rpm=850, dry_run=True,
        ))
        assert clr_dme_run["ok"] is False and clr_dme_run.get("plan_registered") is False
        clr_dme_ok = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["dme_bx8"], vin=vin, voltage_v=13.2, rpm=0, dry_run=True,
        ))
        assert clr_dme_ok["ok"] is True and len(clr_dme_ok["plan_hash"]) == 16

        # (c) ABL execute_abl: default_response defaults to False, escalates risk for coding ABL, and hashes generated JSON!
        def _fake_abl_ista(cmd, params=None, **kw):
            if cmd == "abl_inspect":
                return {"ok": True, "abl_name": "ABL_CODING_TEST", "referenced_sgbds": ["bdc"], "referenced_ediabas_jobs": ["CODIEREN"], "interaction_hints": []}
            if cmd == "ista_build_ta_config":
                out_p = Path(params["out_config_path"])
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps({"VehiclesActions": [{"Actions": [{"Name": "CodingAction", "ActionParameters": {}}]}]}), encoding="utf-8")
                return {"ok": True, "config_path": str(out_p)}
            if cmd == "ista_test_automation":
                return {"ok": True, "dry_run": params.get("dry_run")}
            return {"ok": False}

        monkeypatch.setattr(orch.ista_net, "call", _fake_abl_ista)
        # Without Golden Backup (required because risk escalated to 'coding'!), dry-run must NOT issue plan_hash!
        abl_esc = json.loads(tools["ista_abl_session"].fn(
            action="execute_abl", abl_name="ABL_CODING_TEST", vin=vin, voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert abl_esc["risk"] == "coding" and abl_esc["ok"] is False and abl_esc.get("plan_registered") is False

        # (d) IDR backup_live defaults to dry_run=True and runs through ExecutionOrchestrator (requires voltage/RPM/plan_hash!)
        tal_f = tmp_path / "t_idr.xml"
        tal_f.write_text('<tal><talLine diagAddress="40"/></tal>', encoding="utf-8")
        idr_bkp_dir = cfg_o.paths.backups_dir / "idr_bkp"
        idr_dry = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="backup_live", tal_xml_path=str(tal_f), idr_backup_path=str(idr_bkp_dir),
            vin=vin, voltage_v=13.5, rpm=0,
        ))
        assert idr_dry["ok"] is True and idr_dry["dry_run"] is True and len(idr_dry["plan_hash"]) == 16
        idr_no_hash = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live", tal_xml_path=str(tal_f), idr_backup_path=str(tmp_path),
            vin=vin, voltage_v=13.5, rpm=0, dry_run=False,
        ))
        assert idr_no_hash["ok"] is False and idr_no_hash["blocked_by_safety"] is True

        # (e) server_abort_tal rejects VIN mismatch against active E-Sys Batch Server session
        orch.arbiter.set_esys_server_connection(True, vin=vin)
        ab_mis = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin="WBA5R1C07LFH99999", dry_run=True,
        ))
        assert ab_mis["ok"] is False and ab_mis["error_code"] == "ERR_VIN_MISMATCH"
        orch.arbiter.set_esys_server_connection(False)

        # (f) VIN 2027+ model_year disambiguation (modern letter at pos 7 -> 2027, not 1997!)
        kb = IstaKnowledgeBase(cfg_o)
        try:
            dec_2027 = kb.decode_vin_offline("WBXHT3C30V5E48324")
            assert dec_2027["model_year"] == 2027 and dec_2027["model_year_candidates"] == [1997, 2027]
        finally:
            kb.close()
    finally:
        orch.close()


# =============================================================================
# 24. Grok follow-up regressions: Win32 PID creation-time anti-recycling + E-Sys JVM check,
#     ABL custom JSON rejection, start_batch_server strict exit-code check, live_fn exception bus latch,
#     pre-write bus_state writability check, live gear fail-closed, IP/VIN binding mismatch
# =============================================================================

def test_grok_followup_regressions(cfg, tmp_path, monkeypatch):
    import sys

    from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter, _is_pid_alive
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec

    vin = "WBXHT3C30G5E48324"

    # 1. PID creation-time anti-recycling: wrong creation time on a live PID returns False (never wedges on recycled PID!)
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        arb_p = VehicleBusArbiter(mutex_name=f"Local\\BmwAiBridge_CT_{tmp_path.name}", state_file=tmp_path / "ct.json")
        rec = arb_p.mark_unresolved_operation(operation="op_ct", process_name="E-Sys.exe", pid=child.pid, vin=vin)
        assert isinstance(rec["pid_creation_time"], int) and rec["pid_creation_time"] > 0
        # Exact creation time -> ALIVE even though process image is python.exe
        assert _is_pid_alive(child.pid, "E-Sys.exe", expected_creation_time=rec["pid_creation_time"]) is True
        # Simulated recycled PID (different creation time) -> NOT ALIVE!
        assert _is_pid_alive(child.pid, "E-Sys.exe", expected_creation_time=rec["pid_creation_time"] - 999999) is False
    finally:
        child.terminate()
        child.wait(timeout=10)

    # 2. start_batch_server MUST NOT treat exit_code 1/2/5/6 as ready=True!
    esys = EsysClient(cfg)
    class _FakeStartPopen:
        pid = 9999
        def __init__(self, *a, **kw): pass
        def poll(self): return None
    monkeypatch.setattr(subprocess, "Popen", _FakeStartPopen)
    monkeypatch.setattr(
        esys,
        "run_batch",
        lambda *a, **kw: {"ok": False, "exit_code": 3} if kw.get("log_prefix") == "esys_prestart_check" else {"ok": False, "exit_code": 2},
    )
    st_bad = esys.start_batch_server(dry_run=False, wait_ready_s=0.1)
    assert st_bad["ok"] is False and st_bad["error_code"] == "ERR_ESYS_START_TIMEOUT"

    # 3. Orchestrator: exception inside live_fn MUST latch the bus as unresolved; unwritable state blocks pre-write!
    cfg_e = load_config()
    cfg_e.paths.data_dir = tmp_path / "exc_data"
    cfg_e.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_e.safety.bus_mutex_name = f"Local\\BmwAiBridge_Exc_{tmp_path.name}"
    cfg_e.safety.bus_state_file = str(tmp_path / "exc_bus.json")
    cfg_e.safety.require_measured_telemetry_for_live_writes = False
    orch = ExecutionOrchestrator(cfg_e)
    try:
        monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", staticmethod(lambda: {"state": "clear", "processes": [], "error": ""}))
        spec = GuardedPlanSpec(
            audit_event="test_exc", op="test_exc", risk="service_actuation",
            bus_owner="esys", bus_operation="esys_crash_op", vin=vin,
            target_sgbd="bdc", target_job="ENERGIESPARMODE",
            confirm_vehicle_stationary_pn_brake=True, require_measured_telemetry=False,
        )
        dry = orch.execute_guarded(spec, dry_run=True, voltage_v=13.5, rpm=0, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        assert dry["ok"] is True
        with pytest.raises(RuntimeError, match="mid-flash boom"):
            orch.execute_guarded(
                spec, dry_run=False, confirm_plan_hash=dry["plan_hash"], voltage_v=13.5, rpm=0,
                dry_run_fn=lambda _c, _p: {"ok": True},
                live_fn=lambda _c, _p, _g: (_ for _ in ()).throw(RuntimeError("mid-flash boom")),
            )
        assert orch.arbiter.get_unresolved_operation() is not None
        with pytest.raises(BusConflictError, match="unresolved"):
            with orch.arbiter.acquire("ediabas", "after_exc"):
                pass

        # 4. ABL execute_abl rejects custom test_automation_config_json (prevents SearchAction swap)
        tools = create_server(orchestrator=orch)._tool_manager._tools
        monkeypatch.setattr(orch.ista_net, "call", lambda cmd, p=None, **kw: {"ok": True, "abl_name": "ABL_SAFE", "referenced_sgbds": ["bdc"]})
        abl_swap = json.loads(tools["ista_abl_session"].fn(
            action="execute_abl", abl_name="ABL_SAFE", test_automation_config_json=str(tmp_path / "evil.json"), vin=vin, dry_run=True,
        ))
        assert abl_swap["ok"] is False and abl_swap["error_code"] == "ERR_SAFETY_BLOCKED"

        # 5. Live engine-running requires BOTH measured speed==0 AND measured gear in P/N when telemetry is enforced
        pf_no_gear = SafetyGate(cfg).evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
            target_sgbd="dme_bx8", target_job="STEUERN_ROUTINE", allow_dme_flash=True,
            allow_engine_running=True, engine_running_rpm_window=(1000, 1200),
            vehicle_speed_kmh=0.0, gear_position="", confirm_vehicle_stationary_pn_brake=True,
            telemetry_verified=True, register_plan=False,
        )
        assert not pf_no_gear.passed and any("Park/Neutral" in b for b in pf_no_gear.blockers)

        # 6. IP/VIN binding mismatch: VIN verified at 169.254.1.10 MUST NOT allow live write to 169.254.1.99!
        cfg_ip = load_config()
        cfg_ip.paths.data_dir = tmp_path / "ip_bind"
        cfg_ip.paths.data_dir.mkdir(parents=True, exist_ok=True)
        cfg_ip.safety.bus_mutex_name = f"Local\\BmwAiBridge_IP_{tmp_path.name}"
        cfg_ip.safety.bus_state_file = str(tmp_path / "ip_bus.json")
        cfg_ip.safety.require_measured_telemetry_for_live_writes = True
        orch_ip = ExecutionOrchestrator(cfg_ip)
        try:
            orch_ip.arbiter.record_vehicle_context(
                vin=vin, interface="ENET", target_ip="169.254.1.10", voltage_v=13.5, rpm=0.0,
                vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
            )
            sp_ip = GuardedPlanSpec(
                audit_event="test_ip_bind", op="test_ip_bind", risk="service_actuation",
                bus_owner="ediabas", bus_operation="ip_bind_op", vin=vin,
                enet_ip="169.254.1.99", target_sgbd="bdc", target_job="ENERGIESPARMODE",
                confirm_vehicle_stationary_pn_brake=True,
            )
            dry_ip = orch_ip.execute_guarded(sp_ip, dry_run=True, voltage_v=13.5, rpm=0, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
            assert dry_ip["ok"] is True
            live_ip = orch_ip.execute_guarded(
                sp_ip, dry_run=False, confirm_plan_hash=dry_ip["plan_hash"],
                dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True},
            )
            assert live_ip["ok"] is False and live_ip["error_code"] == "ERR_SAFETY_BLOCKED"
        finally:
            orch_ip.close()
    finally:
        orch.close()


# =============================================================================
# 25. ChatGPT v6 audit regressions: sticky os.replace persist failure on valid JSON,
#     IstaDotNetClient mutating timeout/EOF without taskkill, E-Sys exit_code 2/6 -> UNKNOWN,
#     run_batch arg validation before E-Sys.bat check, depth>max_depth fail-closed, manifest type safety
# =============================================================================

def test_chatgpt_v6_audit_regressions(cfg, tmp_path, monkeypatch):
    import io
    import os
    import queue

    from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import (
        _collect_nested_step_failures,
        _detect_unresolved_execution,
    )

    vin = "WBXHT3C30G5E48324"

    # 1. Sticky persist failure: os.replace() fails while an OLD valid bus_state.json exists on disk -> MUST stay blocked!
    st_file = tmp_path / "valid_bus_state.json"
    arb = VehicleBusArbiter(mutex_name=f"Local\\BmwAiBridge_Persist_{tmp_path.name}", state_file=st_file)
    arb.set_esys_server_connection(False)  # writes valid clean JSON on disk
    assert st_file.exists()

    orig_replace = os.replace
    monkeypatch.setattr(os, "replace", lambda src, dst: (_ for _ in ()).throw(PermissionError("simulated os.replace lock")))
    latch = arb.mark_unresolved_operation(operation="tal_partial", process_name="E-Sys.exe", pid=9999999, vin=vin)
    assert latch["persisted"] is False and "PermissionError" in latch["persist_error"]
    # Even though disk still holds the old valid clean JSON, acquire() MUST fail-closed (never erased by _sync_from_disk!)
    with pytest.raises(BusConflictError, match="fail-closed"):
        with arb.acquire("ediabas", "must_stay_blocked"):
            pass
    monkeypatch.setattr(os, "replace", orig_replace)

    # 2. E-Sys arg validation runs BEFORE E-Sys.bat existence check (works even without E-Sys installed!)
    cfg_nobat = load_config()
    cfg_nobat.paths.esys_home = tmp_path / "no_esys_here"
    esys_nb = EsysClient(cfg_nobat)
    with pytest.raises(ValueError):
        esys_nb.run_batch(["-version", "foo&calc.exe"], dry_run=True)

    # 3. E-Sys mutating exit_code 2 ("Completed with errors") & 6 ("Action aborted by user") -> execution_state=UNKNOWN + bus latch!
    esys_h = tmp_path / "esys_rc"
    esys_h.mkdir()
    (esys_h / "E-Sys.bat").write_text("@echo off\n", encoding="utf-8")
    cfg_rc = load_config()
    cfg_rc.paths.esys_home = esys_h
    cfg_rc.paths.data_dir = tmp_path / "rc_data"
    cfg_rc.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_rc.safety.bus_mutex_name = f"Local\\BmwAiBridge_RC_{tmp_path.name}"
    cfg_rc.safety.bus_state_file = str(tmp_path / "rc_bus.json")
    cfg_rc.safety.require_measured_telemetry_for_live_writes = False
    esys_rc = EsysClient(cfg_rc)

    for bad_rc in (2, 6):
        class _RcPopen:
            pid = 7777
            returncode = bad_rc
            def __init__(self, *a, **kw): pass
            def wait(self, timeout=None): return bad_rc
        monkeypatch.setattr(subprocess, "Popen", _RcPopen)
        r_part = esys_rc.run_batch(["-talexecution", "dummy.properties"], dry_run=False, timeout_s=10)
        assert r_part["ok"] is False and r_part["execution_state"] == "UNKNOWN"
        assert r_part["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN" and r_part["requires_ecu_state_verification"] is True

    # 4. IstaDotNetClient mutating timeout does NOT taskkill child worker tree & returns execution_state=UNKNOWN!
    cli = IstaDotNetClient(cfg)
    killed_flags: list[bool] = []
    class _HangingProc:
        pid = 8888
        returncode = None
        stdin = io.StringIO()
        stdout = io.StringIO()
        def poll(self): return None
    fake_q: queue.Queue = queue.Queue()
    monkeypatch.setattr(cli, "_ensure_started", lambda **kw: (_HangingProc(), fake_q))
    monkeypatch.setattr(cli, "_cleanup_handles", lambda *, kill_if_alive=True, dcan=False: killed_flags.append(kill_if_alive))
    # Force immediate timeout without sleeping 5s
    t_vals = iter([100.0, 200.0])
    monkeypatch.setattr("bmw_ai_bridge.clients.ista_client.time.monotonic", lambda: next(t_vals, 200.0))
    to_ista = cli.call("ista_test_automation", {"config_json_path": str(tmp_path / "x.json"), "dry_run": False}, timeout_s=5.0, authorize_write=True, allow_mutating_ta=True, plan_hash="0123456789abcdef")
    assert to_ista["ok"] is False and to_ista["execution_state"] == "UNKNOWN" and to_ista["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
    assert killed_flags == [False], f"Mutating ISTA client timeout must detach (kill_if_alive=False), got {killed_flags}"

    # 5. Depth > max_depth fails CLOSED (never silently ignores deep UNKNOWN or ok=False!)
    deep: dict = {"execution_state": "UNKNOWN"}
    for _ in range(14):
        deep = {"wrap": deep}
    assert _detect_unresolved_execution(deep) is not None
    deep_ok_bad: dict = {"ok": False}
    for _ in range(14):
        deep_ok_bad = {"ok": True, "wrap": deep_ok_bad}
    assert len(_collect_nested_step_failures(deep_ok_bad)) > 0

    # 6. verify_backup_dir safely handles malformed manifest JSON types ([], files=[], sha256=[]) without AttributeError
    gate = SafetyGate(cfg)
    for idx, bad_manifest in enumerate(("[]", '"just_a_string"', '{"ok": true, "files": []}', '{"ok": true, "files": {}, "sha256": []}')):
        bd = tmp_path / f"bad_man_{idx}"
        bd.mkdir()
        (bd / "golden_manifest.json").write_text(bad_manifest, encoding="utf-8")
        ver = gate.verify_backup_dir(bd)
        assert ver["ok"] is False and ver.get("error"), f"Expected clean failure on {bad_manifest}, got {ver}"


# =============================================================================
# 26. Deep C# + Java + Python security audit regressions:
#     - C# WorkerSafetyGuard ArrayList JSON traversal (WaitAction + nested CodingAction blocked!)
#     - Unicode NFKC fullwidth DME bypass blocked in Python AND C# ("ｄｍｅ_bx8")
#     - C# ista_build_ta_config rejects NTFS ADS (:) and '..' path traversal
#     - C# ista_parse_ta_result parses JSON ecus/dtcs/errors ArrayList without dropping arrays
#     - Live backup rejects empty VIN, preserves FA/SVT on 0-NCD failure, non-None corrupt error
#     - external_bus_state detects external E-Sys java.exe; start_batch_server kills orphan on timeout
# =============================================================================

def test_grok_csharp_java_python_deep_security_regressions(cfg, tmp_path, monkeypatch):
    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    # 1. Python NFKC fullwidth DME detection
    fullwidth_dme = "\uff44\uff4d\uff45_bx8"  # "ｄｍｅ_bx8"
    assert is_dme_sgbd(fullwidth_dme) is True

    # 2. C# worker checks (real BmwIstaBridge.exe!)
    cli = IstaDotNetClient(cfg)
    try:
        # 2a. P0: ArrayList JSON traversal — WaitAction at root + CodingAction inside VehiclesActions[].Actions[] MUST BE BLOCKED!
        sneaky_ta = tmp_path / "sneaky_ta.json"
        sneaky_ta.write_text(
            json.dumps({"$type": "WaitAction", "VehiclesActions": [{"Actions": [{"Name": "CodingAction"}]}]}),
            encoding="utf-8",
        )
        r_sneaky = cli.call("ista_test_automation", {"config_json_path": str(sneaky_ta), "dry_run": False})
        assert r_sneaky["ok"] is False and r_sneaky.get("blocked_by_worker_guard") is True, r_sneaky

        # 2b. P0: Fullwidth Unicode SGBD ("ｄｍｅ_bx8") MUST BE BLOCKED inside C# WorkerSafetyGuard!
        r_uni = cli.call("ediabas_job", {"sgbd": fullwidth_dme, "job": "EEPROM_SCHREIBEN"}, authorize_write=True, allow_dme_write=False)
        assert r_uni["ok"] is False and r_uni.get("blocked_by_worker_guard") is True, r_uni

        # 2c. P1: NTFS ADS & path traversal rejected in ista_build_ta_config!
        r_ads = cli.call("ista_build_ta_config", {"workflow": "vin_lookup_offline", "out_config_path": r"C:\Temp\somefile.dll:payload.json"})
        assert r_ads["ok"] is False and ("ADS" in str(r_ads.get("error", "")) or "Alternate" in str(r_ads.get("error", ""))), r_ads
        r_trav = cli.call(
            "ista_build_ta_config",
            {"workflow": "vin_lookup_offline", "vin": "WBA5R1C07LFH12345", "out_config_path": r"..\..\outside\evil.json"},
        )
        err_trav = str(r_trav.get("error", "")).lower()
        assert r_trav["ok"] is False and (
            "unsafe path" in err_trav or "drive-rooted" in err_trav or "exports directory" in err_trav
        ), r_trav

        # 2d. P1: ista_parse_ta_result parses JSON arrays (ecus, dtcs, errors) — never drops ArrayList!
        rep_dir = tmp_path / "ta_json_report"
        rep_dir.mkdir()
        (rep_dir / "report.json").write_text(
            json.dumps({"ecus": [{"name": "BDC", "addr": "0x40"}], "dtcs": [{"code": "8041B6"}], "errors": ["ActionException"]}),
            encoding="utf-8",
        )
        r_parse = cli.call("ista_parse_ta_result", {"result_dir": str(rep_dir)})
        assert r_parse["ok"] is True
        assert len(r_parse.get("ecus") or []) == 1, r_parse
        assert len(r_parse.get("dtcs") or []) == 1, r_parse
        assert r_parse.get("status") == "error", r_parse
    finally:
        cli.close()

    # 3. Backup VIN verification + 0-NCD preserves FA/SVT + external E-Sys JVM detection + start_batch_server orphan kill
    vin = "WBXHT3C30G5E48324"
    orch = ExecutionOrchestrator(cfg)
    try:
        tools = create_server(orchestrator=orch)._tool_manager._tools
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})

        # 3a. Live VCM returning empty OR 7-char short VIN MUST be rejected (ERR_VIN_UNVERIFIED)
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {
            "ok": True, "vin": None, "vin_error": "timeout",
            "fa_xml": '<?xml version="1.0"?><faList/>', "ecu_svt_xml": '<?xml version="1.0"?><svt/>',
        })
        b_novin = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, enet_ip="169.254.1.10"))
        assert b_novin["ok"] is False and b_novin["error_code"] == "ERR_VIN_UNVERIFIED", b_novin
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {
            "ok": True, "vin": vin[-7:],
            "fa_xml": '<?xml version="1.0"?><faList/>', "ecu_svt_xml": '<?xml version="1.0"?><svt/>',
        })
        b_shortvin = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, enet_ip="169.254.1.10"))
        assert b_shortvin["ok"] is False and b_shortvin["error_code"] == "ERR_VIN_UNVERIFIED", b_shortvin

        # 3b. Live VCM succeeds (matching VIN) + live_read_ncds returns 0 NCDs -> returns ERR_NCD_BACKUP_FAILED AND preserves FA/SVT!
        fa_sample = _sample_f48_fa_xml(tmp_path / "fa_src.xml", vin=vin).read_text(encoding="utf-8")
        def _fake_java_backup(cmd, p=None, **kw):
            if cmd == "live_read_vcm":
                return {"ok": True, "vin": vin, "fa_xml": fa_sample, "ecu_svt_xml": '<?xml version="1.0"?><svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/></ecu></svt>'}
            if cmd == "live_read_ncds":
                return {"ok": False, "count": 0, "saved_ncds": [], "errors": [{"error": "no cafd"}]}
            return {"ok": False}
        monkeypatch.setattr(orch.esys_java, "call", _fake_java_backup)
        b_noncd = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, enet_ip="169.254.1.10", include_ncds=True))
        assert b_noncd["ok"] is False and b_noncd["error_code"] == "ERR_NCD_BACKUP_FAILED"
        assert b_noncd.get("fa_svt_preserved") is True and (Path(b_noncd["backup_dir"]) / "FA.xml").exists()

        # 3c. external_bus_state detects standalone E-Sys java.exe JVM
        monkeypatch.setattr("bmw_ai_bridge.arbiter._has_live_esys_java_process", lambda: True)
        monkeypatch.setattr(
            "bmw_ai_bridge.arbiter.subprocess.run",
            lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, stdout='"java.exe","1234","Console","1","100,000 K"\n', stderr=""),
        )
        ext_j = VehicleBusArbiter.external_bus_state()
        assert ext_j["state"] == "present" and "E-Sys(java.exe)" in ext_j["processes"]

        # 3d. start_batch_server kills orphan PID on readiness timeout
        killed_orphan: list[int] = []
        monkeypatch.setattr("bmw_ai_bridge.clients.esys_client._kill_process_tree", lambda pid: killed_orphan.append(pid))
        class _OrphanPopen:
            pid = 44556
            def __init__(self, *a, **kw): pass
            def poll(self): return None
        monkeypatch.setattr(subprocess, "Popen", _OrphanPopen)
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *a, **kw: {"ok": False, "exit_code": 3})
        st_to = orch.esys_cli.start_batch_server(dry_run=False, wait_ready_s=0.05)
        assert st_to["ok"] is False and st_to["error_code"] == "ERR_ESYS_START_TIMEOUT" and killed_orphan == [44556]

        # 3e. esys_svt_tal_calculate with use_batch_talcalc=True defaults to dry_run=True!
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "dry_run": kw.get("dry_run"), "args": args})
        svt_f = tmp_path / "svt_b.xml"
        svt_f.write_text('<?xml version="1.0"?><svt/>', encoding="utf-8")
        tc_def = json.loads(tools["esys_svt_tal_calculate"].fn(
            fa_xml_path=str(tmp_path / "fa_src.xml"), svt_ist_xml_path=str(svt_f), svt_soll_xml_path=str(svt_f),
            use_batch_talcalc=True,
        ))
        assert tc_def["ok"] is True and tc_def["dry_run"] is True
    finally:
        orch.close()


# =============================================================================
# 27. Full Deep Code Audit (Waves 1-3) Comprehensive Regression Suite:
#     - Python + C# TestAutomation classifier (numeric enum, bitwise-OR comma,
#       unnamed action, root Configuration, ConfigurationChangeAction, UTF-8 BOM)
#     - Expanded DME + broadcast SGBDs, invalid SGBD fail-closed, SafetyConfig bounds
#     - E-Sys Server Mode self-deadlock fix (P0-05) & emergency_abort
#     - Java PSdZ Worker XXE pre-check on FA XML (P0-08) & TAL powertrain/gw flags
#     - C# Worker ConWoy PRAGMA/backtick blocks, write-root allowlist, missing result_dir
#     - ISTA KB multi-step torque continuation, punctuation-only queries, SVG DOM
#       highlighting skipping Data_Layer, VIN C->3 / pre-1997 / non-BMW WMI
#     - Server preflight telemetry spoof block, modern SVT parser, -connection /
#       out_ncd_file path guards, presets & platform resolution, .properties escaping
# =============================================================================

def test_deep_audit_all_waves_regressions(cfg, tmp_path, monkeypatch):
    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.clients.esys_client import EsysClient, _prop_val
    from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase, _extract_torques_from_xml
    from bmw_ai_bridge.config import SafetyConfig
    from bmw_ai_bridge.mcp_helpers import classify_test_automation_config, extract_first_value, parse_dtc_hex
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
    from bmw_ai_bridge.presets import F48_CODING_PRESETS, F48_ECU_MAP, resolve_bmw_platform
    from bmw_ai_bridge.safety import SafetyGate, is_dme_sgbd, is_valid_sgbd_name
    from bmw_ai_bridge.server import _extract_ecus_from_svt

    vin = "WBXHT3C30G5E48324"

    # 1. TestAutomation classifier hardening (Python + real C# BmwIstaBridge.exe)
    ta_cases_blocked = {
        "numeric_enum": {"VehiclesActions": [{"Actions": [{"Name": 108}]}]},
        "bitwise_comma": {"VehiclesActions": [{"Actions": [{"Name": "WaitAction, ExecuteMeasurePlan"}]}]},
        "unnamed_action": {"VehiclesActions": [{"Actions": [{"Parameters": {"Foo": "Bar"}}]}]},
        "root_configuration": {"Configuration": [{"Key": "BMW.Rheingold.Programming.Enabled", "Value": "true"}], "VehiclesActions": [{"Actions": [{"Name": "WaitAction"}]}]},
        "unsafe_cfg_change": {"VehiclesActions": [{"Actions": [{"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [{"Key": "BMW.Rheingold.Programming.Enabled", "Value": "true"}]}}]}]},
        "restart_fzg": {"VehiclesActions": [{"Actions": [{"Name": "ConfigurationChangeAction", "Parameters": {"RestartFzgSimulation": True, "Configuration": []}}]}]},
        "restart_fzg_num": {"VehiclesActions": [{"Actions": [{"Name": "ConfigurationChangeAction", "Parameters": {"RestartFzgSimulation": 2, "Configuration": []}}]}]},
        "dollar_type_cfg_change": {"VehiclesActions": [{"Actions": [{"$type": "BMW.ISPI.TestAutomation.ConfigurationChangeAction, TestAutomation", "Parameters": {"Configuration": [{"Key": "BMW.Rheingold.Programming.Enabled", "Value": "true"}]}}]}]},
        "cfg_change_mixed_params": {"VehiclesActions": [{"Actions": [{"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [], "BMW.Rheingold.Programming.Enabled": "true"}}]}]},
    }
    ta_safe_bom = tmp_path / "ta_safe_bom.json"
    ta_safe_bom.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps({
            "VehiclesActions": [{
                "Actions": [
                    {"Name": "ConfigurationChangeAction", "Parameters": {"RestartFzgSimulation": False, "Configuration": [{"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.1.1"}]}},
                    {"Name": "WaitAction"},
                ]
            }]
        }).encode("utf-8")
    )
    risk_safe, _, _ = classify_test_automation_config(ta_safe_bom)
    assert risk_safe == "read"

    cli = IstaDotNetClient(cfg)
    try:
        for name, payload in ta_cases_blocked.items():
            p_file = tmp_path / f"ta_{name}.json"
            p_file.write_text(json.dumps(payload), encoding="utf-8")
            py_risk, _, _ = classify_test_automation_config(p_file)
            assert py_risk != "read", f"Python classifier failed to block {name}: {py_risk}"
            cs_res = cli.call("ista_test_automation", {"config_json_path": str(p_file), "dry_run": False})
            assert cs_res["ok"] is False and cs_res.get("blocked_by_worker_guard") is True, f"C# guard failed to block {name}: {cs_res}"

        # Case-colliding duplicate JSON keys (e.g. "parameters" + "Parameters") blocked in BOTH Python & C#
        dup_file = tmp_path / "ta_case_dup.json"
        dup_file.write_text(
            '{"VehiclesActions":[{"Actions":[{"Name":"ConfigurationChangeAction",'
            '"parameters":{"Configuration":[]},'
            '"Parameters":{"Configuration":[{"Key":"BMW.Rheingold.Programming.Enabled","Value":"true"}]}}]}]}',
            encoding="utf-8",
        )
        py_dup_risk, _, _ = classify_test_automation_config(dup_file)
        assert py_dup_risk != "read", f"Python classifier failed to block case-colliding keys: {py_dup_risk}"
        cs_dup = cli.call("ista_test_automation", {"config_json_path": str(dup_file), "dry_run": False})
        assert cs_dup["ok"] is False and cs_dup.get("blocked_by_worker_guard") is True, cs_dup

        # Exact-case duplicate array keys ("Actions" + "Actions") blocked in BOTH Python & C# (defeats Newtonsoft ObservableCollection append!)
        exact_dup_file = tmp_path / "ta_exact_dup.json"
        exact_dup_file.write_text(
            '{"GlobalActions":[{"Name":"ServiceHostGlobalAction"}],'
            '"VehiclesActions":[{"Actions":[{"Name":"ExecuteMeasurePlanAction"}],"Actions":[{"Name":"FinalizeTestAction"}]}]}',
            encoding="utf-8",
        )
        py_edup_risk, _, _ = classify_test_automation_config(exact_dup_file)
        assert py_edup_risk != "read", py_edup_risk
        cs_edup = cli.call("ista_test_automation", {"config_json_path": str(exact_dup_file), "dry_run": False})
        assert cs_edup["ok"] is False and cs_edup.get("blocked_by_worker_guard") is True, cs_edup

        # C# ParseXmlReport / ParseTextOrHtmlReport:
        # - xsi:nil="true" / "1", xsi:type="...", benign nested <Error><Code>0</Code><Occurred>false</Occurred></Error>,
        #   and "ServiceFailures: 0" must NOT false-positive -> status == "ok"
        # - "ServiceFailure match" IS BMW TestAutomation's actual error row marker -> MUST flag status == "error"!
        ok_rep_dir = tmp_path / "ta_ok_reports"
        ok_rep_dir.mkdir(parents=True, exist_ok=True)
        (ok_rep_dir / "report.xml").write_text(
            '<Result xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            '<Error xsi:nil="true" /><Exception xsi:nil="1" />'
            '<Error xsi:type="ErrorInfo"><Code>0</Code><Occurred>false</Occurred></Error>'
            '</Result>',
            encoding="utf-8",
        )
        (ok_rep_dir / "compare.html").write_text(
            "<html><table><tr><th>ServiceFailures</th><td>0</td></tr></table></html>",
            encoding="utf-8",
        )
        r_ok_rep = cli.call("ista_parse_ta_result", {"result_dir": str(ok_rep_dir)})
        assert r_ok_rep["ok"] is True and r_ok_rep["status"] == "ok", r_ok_rep

        err_rep_dir = tmp_path / "ta_err_reports"
        err_rep_dir.mkdir(parents=True, exist_ok=True)
        (err_rep_dir / "compare.html").write_text(
            "<html><table><tr><th>ServiceFailures</th><td>0</td></tr><tr><td>ServiceFailure match</td></tr></table></html>",
            encoding="utf-8",
        )
        r_err_rep = cli.call("ista_parse_ta_result", {"result_dir": str(err_rep_dir)})
        assert r_err_rep["ok"] is True and r_err_rep["status"] == "error", r_err_rep

        # C# BuildTestAutomationConfig places FinalizeTestAction BEFORE SearchAction/GenerateReportAction/ZipResultAction
        ta_abl_cfg = cli.call("ista_build_ta_config", {
            "workflow": "execute_abl",
            "vin": vin,
            "abl_name": "ABL_TEST_ORDER",
            "extra_actions": ["ZipResultAction"],
            "result_dir": str(tmp_path / "ta_abl_order"),
        })
        assert ta_abl_cfg["ok"] is True, ta_abl_cfg
        abl_names = [a["Name"] for a in ta_abl_cfg["config"]["VehiclesActions"][0]["Actions"]]
        report_page = cfg.paths.ista_release_bin / "XmlComparers" / "TemplatePage.html"
        tail = ["FinalizeTestAction", "SearchAction", *(["GenerateReportAction"] if report_page.exists() else []), "ZipResultAction"]
        assert [n for n in abl_names if n in (*tail, "GenerateReportAction")] == tail, abl_names

        # C# ConWoy DB guard blocks integrity_check, backticked & comment-separated quoted load_extension, and caps huge strings
        r_pragma = cli.call("db_query", {"database": "xml", "sql": "PRAGMA integrity_check"})
        assert r_pragma["ok"] is False, r_pragma
        r_bt = cli.call("db_query", {"database": "xml", "sql": "SELECT `load_extension`('x')"})
        assert r_bt["ok"] is False, r_bt
        r_cmt = cli.call("db_query", {"database": "xml", "sql": 'SELECT "load_extension"/*x*/(\'evil.dll\')'})
        assert r_cmt["ok"] is False, r_cmt
        r_big = cli.call("db_query", {"database": "xml", "sql": "SELECT printf('%120000c', 'A') AS big"})
        assert r_big["ok"] is True and "[truncated from 120000 chars]" in str(r_big["rows"][0]["big"]), r_big
        # SQLite per-row TypeAffinity: mixed TEXT + INTEGER + BLOB in one column never crashes with InvalidCastException
        r_mixed = cli.call(
            "db_query",
            {"database": "xml", "sql": "SELECT name AS v FROM sqlite_master WHERE name='DELTA_INFO' UNION ALL SELECT 12345 UNION ALL SELECT zeroblob(16)"},
        )
        assert r_mixed["ok"] is True and r_mixed["row_count"] >= 2, r_mixed
        vals_mixed = [row["v"] for row in r_mixed["rows"]]
        assert 12345 in vals_mixed and {"__type": "blob", "bytes": 16, "preview": "<BLOB 16 bytes>"} in vals_mixed, vals_mixed

        # C# ediabas_init rejects injected IFH interface strings
        r_ifh = cli.call("ediabas_init", {"interface": "RPLUS:ICOM_P:Remotehost=10.0.0.1", "remote_host": ""})
        assert r_ifh["ok"] is False and "Unsupported EDIABAS interface" in str(r_ifh.get("error_text") or ""), r_ifh

        # C# rejects mixed-slash UNC paths before File.Exists (no NTLMv2 SMB leak)
        r_unc_ta = cli.call("ista_test_automation", {"config_json_path": r"/\127.0.0.1\share\x.json", "dry_run": False})
        assert r_unc_ta["ok"] is False and r_unc_ta.get("blocked_by_worker_guard") is True, r_unc_ta
        r_unc_parse = cli.call("ista_parse_ta_result", {"result_dir": r"/\127.0.0.1\share\res"})
        assert r_unc_parse["ok"] is False and "Unsafe path syntax" in str(r_unc_parse.get("error") or ""), r_unc_parse

        # C# ista_build_ta_config rejects arbitrary outside path (e.g. C:\outside_evil.json)
        r_out_root = cli.call(
            "ista_build_ta_config",
            {"workflow": "vin_lookup_offline", "vin": "WBA5R1C07LFH12345", "out_config_path": r"C:\outside_evil.json"},
        )
        err_out_root = str(r_out_root.get("error", "")).lower()
        assert r_out_root["ok"] is False and (
            "drive-rooted" in err_out_root or "exports directory" in err_out_root
        ), r_out_root

        # C# ista_parse_ta_result fails when explicit result_dir does not exist
        r_missing_dir = cli.call("ista_parse_ta_result", {"result_dir": str(tmp_path / "does_not_exist_dir")})
        assert r_missing_dir["ok"] is False, r_missing_dir
    finally:
        cli.close()

    # 2. Expanded DME & broadcast SGBD detection + SafetyConfig bounds + parse_dtc_hex + extract_first_value
    for dme_name in ("s55", "s63_tu", "n63b44", "mvd172", "x_edme", "g_mrmot", "d_mrma22", "d_mrma24", "g_obd", "obdonuds", "g_fxx", "d_exx", "C:dme_bx8.prg"):
        assert is_dme_sgbd(dme_name) is True, dme_name
    assert is_valid_sgbd_name("dme_bx8.prg") is True
    assert is_valid_sgbd_name("..\\dme_bx8") is False
    assert is_valid_sgbd_name("bdc:evil") is False
    assert parse_dtc_hex({"F_ORT_NR": "0000"}) is None
    assert parse_dtc_hex({"F_ORT": "100"}) == "0100"
    assert parse_dtc_hex({"F_HEX_CODE": "00 00", "F_ORT_NR": 8405430}) == "8041B6"
    assert parse_dtc_hex({"F_ORT_NR": 0, "F_ORT": "2AAF"}) == "2AAF"
    from bmw_ai_bridge.mcp_helpers import extract_numeric_value
    assert extract_numeric_value({"ok": True, "sets": [{"STAT_UBATT_WERT": float("nan")}, {"STAT_UBATT_WERT": "+12.6"}]}, ("UBATT",)) == 12.6
    assert extract_first_value({"ok": True, "sets": [{"BETRIEBSSTUNDEN_EINH": "s"}]}, ("EINH",), include_metadata=True) == "s"

    with pytest.raises(ValueError):
        SafetyConfig(protect_dme_addresses_hex="12")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        SafetyConfig(protect_dme_addresses_hex=["12h"])
    with pytest.raises(ValueError):
        SafetyConfig(min_voltage_coding_v=2.0)
    with pytest.raises(ValueError):
        SafetyConfig(min_voltage_coding_v=11.4)
    with pytest.raises(ValueError):
        SafetyConfig(min_voltage_flash_v=6.0)
    with pytest.raises(ValueError):
        SafetyConfig(min_voltage_flash_v=12.4)
    with pytest.raises(ValueError):
        SafetyConfig(min_voltage_coding_v=13.0, min_voltage_flash_v=12.6)
    with pytest.raises(ValueError):
        SafetyConfig(telemetry_max_age_seconds=90.0)
    assert SafetyConfig().telemetry_max_age_seconds == 15.0
    assert load_config().safety.telemetry_max_age_seconds == 15.0

    # Defense-in-depth: even runtime mutation of SafetyConfig.min_voltage_flash_v=6.0 MUST NOT allow 6.1 V or 12.4 V flash!
    cfg_vfloor = load_config()
    cfg_vfloor.paths.data_dir = tmp_path / "vfloor_data"
    cfg_vfloor.paths.data_dir.mkdir(parents=True, exist_ok=True)
    _create_verified_backup(cfg_vfloor, vin)
    cfg_vfloor.safety.min_voltage_flash_v = 6.0
    gate_vfloor = SafetyGate(cfg_vfloor)
    assert gate_vfloor.evaluate_preflight(risk="flash", vin=vin, voltage_v=6.1, rpm=0).passed is False
    assert gate_vfloor.evaluate_preflight(risk="flash", vin=vin, voltage_v=12.4, rpm=0).passed is False

    # Stale telemetry (e.g. 89s old or 20s old for coding, 12s old for flash) MUST be rejected on live writes!
    orch_ttl = ExecutionOrchestrator(cfg_vfloor)
    try:
        orch_ttl.arbiter.record_vehicle_context(vin=vin, interface="ENET", target_ip="169.254.1.1", voltage_v=13.6, rpm=0.0)
        # Age measurement back by 89s (repro case) -> rejected for coding
        with orch_ttl.arbiter._lock:
            orch_ttl.arbiter._last_vehicle["voltage_updated_mono"] -= 89.0
            orch_ttl.arbiter._last_vehicle["rpm_updated_mono"] -= 89.0
        _, v89, r89, _, ok89, _ = orch_ttl.resolve_trusted_live_ctx(vin=vin, interface="ENET", enet_ip="169.254.1.1", for_live_write=True, risk="coding")
        assert ok89 is False and v89 is None and r89 is None
        # Age measurement back by 12s -> accepted for coding (<=15s), REJECTED for flash (hard cap 10s)!
        orch_ttl.arbiter.record_vehicle_context(vin=vin, interface="ENET", target_ip="169.254.1.1", voltage_v=13.6, rpm=0.0)
        with orch_ttl.arbiter._lock:
            orch_ttl.arbiter._last_vehicle["voltage_updated_mono"] -= 12.0
            orch_ttl.arbiter._last_vehicle["rpm_updated_mono"] -= 12.0
        _, _, _, _, ok12_cod, _ = orch_ttl.resolve_trusted_live_ctx(vin=vin, interface="ENET", enet_ip="169.254.1.1", for_live_write=True, risk="coding")
        _, _, _, _, ok12_fl, _ = orch_ttl.resolve_trusted_live_ctx(vin=vin, interface="ENET", enet_ip="169.254.1.1", for_live_write=True, risk="flash")
        assert ok12_cod is True and ok12_fl is False
    finally:
        orch_ttl.close()

    # verify_plan_hash honors consume=True even when require_registered=False
    gate_nr = SafetyGate(cfg)
    ph_nr = gate_nr.register_plan({"k": 1}, risk="coding", vin=vin)
    assert gate_nr.verify_plan_hash({"k": 1}, ph_nr, require_registered=False, consume=True)[0] is True
    assert gate_nr.verify_plan_hash({"k": 1}, ph_nr, require_registered=False, consume=True)[0] is False

    # 3. E-Sys Server Mode self-deadlock fix (P0-05)
    cfg_srv = load_config()
    cfg_srv.paths.data_dir = tmp_path / "srv_data"
    cfg_srv.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_srv.safety.bus_mutex_name = f"Local\\BmwAiBridge_Srv_{tmp_path.name}"
    cfg_srv.safety.bus_state_file = str(tmp_path / "srv_bus.json")
    cfg_srv.safety.require_measured_telemetry_for_live_writes = False
    orch_srv = ExecutionOrchestrator(cfg_srv)
    try:
        orch_srv.arbiter.set_esys_server_connection(True, vin=vin)
        monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", staticmethod(lambda: {"state": "present", "processes": ["E-Sys(java.exe)"], "error": ""}))
        sp_srv = GuardedPlanSpec(
            audit_event="srv_test", op="srv_test", risk="service_actuation",
            bus_owner="esys", bus_operation="esys_srv_op", vin=vin, use_server=True,
            confirm_vehicle_stationary_pn_brake=True, require_measured_telemetry=False,
        )
        dry_s = orch_srv.execute_guarded(sp_srv, dry_run=True, voltage_v=13.5, rpm=0, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        assert dry_s["ok"] is True
        live_s = orch_srv.execute_guarded(sp_srv, dry_run=False, confirm_plan_hash=dry_s["plan_hash"], voltage_v=13.5, rpm=0, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        assert live_s["ok"] is True, f"E-Sys server mode must NOT self-deadlock on E-Sys(java.exe): {live_s}"
        # Still MUST block when ISTAGUI.exe is present!
        monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", staticmethod(lambda: {"state": "present", "processes": ["E-Sys(java.exe)", "ISTAGUI.exe"], "error": ""}))
        dry_s2 = orch_srv.execute_guarded(sp_srv, dry_run=True, voltage_v=13.5, rpm=0, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        live_s2 = orch_srv.execute_guarded(sp_srv, dry_run=False, confirm_plan_hash=dry_s2["plan_hash"], voltage_v=13.5, rpm=0, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        assert live_s2["ok"] is False and live_s2["error_code"] == "ERR_BUS_CONFLICT_EXTERNAL"
        orch_srv.arbiter.set_esys_server_connection(False)
    finally:
        orch_srv.close()

    # 4. Java PSdZ Worker XXE defense on FA XML & XML NCD + mixed-slash UNC / NUL rejection
    xxe_fa = tmp_path / "xxe_fa.xml"
    xxe_fa.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]>\n'
        '<faList><fa><standardFA series="F48">&xxe;</standardFA></fa></faList>',
        encoding="utf-8",
    )
    xxe_ncd = tmp_path / "xxe_ncd.ncd"
    xxe_ncd.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE ncd [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]>\n'
        '<ncd>&xxe;</ncd>',
        encoding="utf-8",
    )
    esys_java = EsysJavaWorkerClient(cfg)
    try:
        r_xxe = esys_java.call("decode_fa_fp", {"fa_file": str(xxe_fa)}, timeout_s=30.0)
        assert r_xxe["ok"] is False and "DOCTYPE" in str(r_xxe.get("error") or ""), r_xxe
        r_xxe_ncd = esys_java.call("ncd_to_fdl", {"caf": "cafd_000017be-005_016_064", "ncd_file": str(xxe_ncd)}, timeout_s=30.0)
        assert r_xxe_ncd["ok"] is False and "DOCTYPE" in str(r_xxe_ncd.get("error") or ""), r_xxe_ncd
        r_unc_java = esys_java.call("decode_fa_fp", {"fa_file": r"/\127.0.0.1\share\fa.xml"}, timeout_s=30.0)
        assert r_unc_java["ok"] is False and "UNC" in str(r_unc_java.get("error") or ""), r_unc_java
        r_nul_java = esys_java.call("decode_fa_fp", {"fa_file": r"C:\Temp\NUL.xml"}, timeout_s=30.0)
        assert r_nul_java["ok"] is False and "Reserved Windows device" in str(r_nul_java.get("error") or ""), r_nul_java
        # Java second-line write-root cage blocks writes outside exports/backups/temp (e.g. C:\Windows\...)
        r_cage_tok = esys_java.call(
            "live_programming_token_request",
            {"mode": "protection_token_offline", "ecu_uids": ["0102030405060708"], "out_file": r"C:\Windows\evil_tok.json"},
            timeout_s=30.0,
        )
        assert r_cage_tok["ok"] is False and "outside allowed write roots" in str(r_cage_tok.get("error") or "").lower(), r_cage_tok
        fa_cage = _sample_f48_fa_xml(tmp_path / "fa_cage.xml")
        r_cage_ncd = esys_java.call(
            "generate_ncd",
            {"caf": "cafd_000017be.caf.085_010_028", "fa_file": str(fa_cage), "out_ncd_file": r"C:\Windows\evil_probe.ncd"},
            timeout_s=30.0,
        )
        assert r_cage_ncd["ok"] is False and "outside allowed write roots" in str(r_cage_ncd.get("error") or "").lower(), r_cage_ncd
        # Python 3.11 syntax compatibility: zero backslashes inside f-string expressions in src/
        import ast as _ast
        src_root = Path(__file__).resolve().parents[1] / "src"
        for _pf in src_root.rglob("*.py"):
            _src = _pf.read_text(encoding="utf-8")
            _tree = _ast.parse(_src, filename=str(_pf))
            for _node in _ast.walk(_tree):
                if isinstance(_node, _ast.JoinedStr):
                    for _v in _node.values:
                        if isinstance(_v, _ast.FormattedValue):
                            _seg = _ast.get_source_segment(_src, _v) or ""
                            assert "\\" not in _seg, f"Python 3.11-incompatible backslash in f-string {_pf}:{_v.lineno}: {_seg}"
        # Real Coding 2/3 CAF extracts <condParam><value> options cleanly
        caf23_sample = Path(cfg.paths.psdz_home) / "psdzdata" / "swe" / "cafd" / "cafd_0000aa23.caf.003_010_002"
        if caf23_sample.exists():
            r_c23 = esys_java.call("decrypt_caf", {"target": str(caf23_sample)}, timeout_s=30.0)
            assert r_c23["ok"] is True and r_c23.get("coding_generation") in ("coding2", "coding3"), r_c23
            all_c23_fns = [fn for g in r_c23.get("datagroups", []) for fn in g.get("functions", [])]
            assert any(opt.get("value_hex") for fn in all_c23_fns for opt in fn.get("options", [])), "Coding 2/3 option value_hex missing!"
    finally:
        esys_java.close()

    # 5. ISTA KB multi-step torques, punctuation-only queries, SVG DOM highlighting, VIN decoder
    torque_xml = (
        "<TIGHTENINGTORQUES><TABLE><TBODY>"
        "<ROW><RELATION>Cylinder head bolt</RELATION><SCREW>M10</SCREW><OPERATINGSTEP>Stage 1</OPERATINGSTEP>"
        "<TORQUE><P>30 Nm</P><P>90 deg</P></TORQUE></ROW>"
        "<ROW><RELATION></RELATION><SCREW></SCREW><OPERATINGSTEP>Stage 2 (Dehnschraube ersetzen)</OPERATINGSTEP>"
        "<TORQUE><P>90 deg</P></TORQUE></ROW>"
        "</TBODY></TABLE></TIGHTENINGTORQUES>"
    )
    t_rows = _extract_torques_from_xml(torque_xml, "DOC1", "Head bolts", ["cylinder"], [])
    assert len(t_rows) == 1
    assert len(t_rows[0]["torque_values"]) == 3
    assert t_rows[0]["replace_bolt"] is True

    kb = IstaKnowledgeBase(cfg)
    try:
        assert kb.search_torques("!!!")["ok"] is False
        assert kb.search_fluids_and_specs("---")["ok"] is False

        # SVG DOM highlighting skips display="none" Data_Layer, inserts <rect> inside <g transform>, classifies Z7 as control_unit
        sample_svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">'
            '<g id="Data_Layer" display="none"><text x="1" y="1">A258</text></g>'
            '<g id="Main_Layer" transform="translate(100,50)">'
            '<text class="cunit" x="" y="20">A258</text>'
            '<text class="cunit" x="10" y="20">A258</text>'
            '<text class="cunit" x="40" y="20">Z7</text>'
            '</g></svg>'
        )
        monkeypatch.setattr(kb, "_fetch_raw_document_with_meta", lambda doc_id, source_db="": (sample_svg, "test_db", 1, []))
        svg_res = kb.inspect_svg_diagram("SSP_TEST", highlight_ids="A258", export_highlighted=True)
        assert svg_res["ok"] is True and svg_res["matched_highlights"] == ["A258"]
        assert "Z7" in svg_res["control_units"] and "Z7" not in svg_res["splices"]
        hl_text = Path(svg_res["highlighted_svg_path"]).read_text(encoding="utf-8")
        assert 'transform="translate(100,50)"' in hl_text and 'bmw-ai-hl-box' in hl_text

        # VIN decoder: US C->3 fallback, pre-1997 V+digit, non-BMW WMI
        v_nonbmw = kb.decode_vin_offline("1HGCM82633A004352")
        assert v_nonbmw["manufacturer"] == "Unknown / Non-BMW WMI"
        v_1997 = kb.decode_vin_offline("WBABF3329VEA12345")
        assert v_1997["model_year"] == 1997
        v_c3 = kb.decode_vin_offline("WBXJG9C00L5E12345")
        assert v_c3["type_code_info"] is not None and v_c3["type_code_info"]["chassis"] == "F48 LCI"
    finally:
        kb.close()

    # 6. Server, Presets & EsysClient regressions
    svt_modern = tmp_path / "svt_modern.xml"
    svt_modern.write_text(
        '<svt><ecu><diagnosticAddress physicalOffset="64" physicalOffsetAsHex="40"/>'
        '<gatewayDiagnosticAddress physicalOffset="16" physicalOffsetAsHex="10"/></ecu></svt>',
        encoding="utf-8",
    )
    assert _extract_ecus_from_svt(svt_modern) == ["0x40"]

    assert F48_CODING_PRESETS["legal_disclaimers_off"]["patches"][1]["option_name"] == "kein_ld"
    kombi_entry = next(e for e in F48_ECU_MAP if e["diag_hex"] == "0x60")
    assert "000024C3" not in kombi_entry["cafd_ids"]
    assert resolve_bmw_platform("RR01")["functional_prg"] == "rr1" and resolve_bmw_platform("RR01")["supports_esys"] is False
    assert resolve_bmw_platform("RR1")["architecture"] == "BN2000_E_SERIES" and resolve_bmw_platform("RR1")["supports_esys"] is False
    assert resolve_bmw_platform("RR4")["mainseries"] == "F001"
    assert resolve_bmw_platform("K34")["mainseries"] == "K001"
    assert resolve_bmw_platform("KM03")["mainseries"] == "K001"
    assert resolve_bmw_platform("R056")["functional_prg"] == "r56"
    assert resolve_bmw_platform("J001")["architecture"] == "BN2020_SP21_SP25"
    assert resolve_bmw_platform("KM1")["functional_prg"] == "x_x001"
    assert resolve_bmw_platform("KD4")["functional_prg"] == "x_ks01"
    assert resolve_bmw_platform("K07")["mainseries"] == "KE01"
    assert resolve_bmw_platform("F47")["mainseries"] == "F056"
    assert resolve_bmw_platform("E86")["mainseries"] == "E085"
    from bmw_ai_bridge.presets import UNIVERSAL_SCAN_GROUPS
    assert "g_mrmot" in UNIVERSAL_SCAN_GROUPS["MOTORRAD"] and "x_k001" not in UNIVERSAL_SCAN_GROUPS["MOTORRAD"]
    assert next(e for e in F48_ECU_MAP if e["diag_hex"] == "0x2C")["grp"] == "g_pma"

    assert _prop_val(r"C:\Öl") == r"C:\\\u00f6l".replace(r"\u00f6", r"\u00d6")
    esys_cli_t = EsysClient(cfg)
    with pytest.raises(ValueError, match="idr_backup_path"):
        esys_cli_t.write_tal_calculation_config(
            svt_ist_path=svt_modern, svt_soll_path=svt_modern, generated_tal_path=tmp_path / "t.xml",
            tal_type="idrrestore", include_connection=False,
        )
    # Official E-Sys 25.10 DIAGADR syntax (no underscore after DIAGADR) accepted; invalid non-empty VIN rejected!
    assert "GATEWAY_VIN = AUTODETECT_DIAGADR0010" in esys_cli_t.connection_properties_lines(vin="AUTODETECT_DIAGADR0010")
    with pytest.raises(ValueError, match="Invalid GATEWAY_VIN"):
        esys_cli_t.connection_properties_lines(vin="G5E4832")
    # Explicit empty include_ecus_hex MUST fail closed instead of falling back to allEcu!
    with pytest.raises(ValueError, match="include_ecus_hex"):
        esys_cli_t.build_tal_filter_xml(include_ecus_hex=["   "], coding_only=True)

    # Tactical server checks: _validate_batch_output_args rewrites relative paths; _validate_properties_target_binding catches .config, ':' & whitespace syntax
    from bmw_ai_bridge.server import _validate_batch_output_args, _validate_properties_target_binding
    rel_extras = ["-out", "E-Sys.bat"]
    assert _validate_batch_output_args(rel_extras, tmp_path / "exports") is None
    assert Path(rel_extras[1]).resolve() == (tmp_path / "exports" / "E-Sys.bat").resolve()
    bad_cfg_file = tmp_path / "executeAnflash.config"
    bad_cfg_file.write_text("URL: tcp://169.254.99.99:6801\nGATEWAY_VIN: WBA11111111111111\n", encoding="utf-8")
    bind_err = _validate_properties_target_binding([str(bad_cfg_file)], expected_vin=vin, expected_ip="169.254.1.1")
    assert bind_err is not None and "169.254.99.99" in bind_err
    bad_ws_cfg = tmp_path / "ws_redirect.properties"
    bad_ws_cfg.write_text("URL tcp://10.9.9.9:6801\nGATEWAY_VIN WBA11111111111111\n", encoding="utf-8")
    bind_ws_err = _validate_properties_target_binding([str(bad_ws_cfg)], expected_vin=vin, expected_ip="169.254.1.1")
    assert bind_ws_err is not None and "10.9.9.9" in bind_ws_err
    # Form-feed (\f) is a Java Properties key/value delimiter, NOT a line terminator!
    bad_ff_cfg = tmp_path / "ff_redirect.properties"
    bad_ff_cfg.write_text("URL\ftcp://10.88.88.88:6801\n", encoding="utf-8")
    bind_ff_err = _validate_properties_target_binding([str(bad_ff_cfg)], expected_vin=vin, expected_ip="169.254.1.1")
    assert bind_ff_err is not None and "10.88.88.88" in bind_ff_err
    # Relative properties path resolved against base_dir (E-Sys home)
    bind_rel_err = _validate_properties_target_binding(["ff_redirect.properties"], expected_vin=vin, expected_ip="169.254.1.1", base_dir=tmp_path)
    assert bind_rel_err is not None and "10.88.88.88" in bind_rel_err

    # Server preflight rejects spoofed telemetry & blocks -connection / outside exports paths / flag-desync / empty ecu_diag_hex
    cfg_s = load_config()
    cfg_s.paths.data_dir = tmp_path / "srv_tools"
    cfg_s.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_s.safety.bus_mutex_name = f"Local\\BmwAiBridge_SrvT_{tmp_path.name}"
    cfg_s.safety.bus_state_file = str(tmp_path / "srv_tools_bus_state.json")
    cfg_s.safety.require_measured_telemetry_for_live_writes = True
    orch_s = ExecutionOrchestrator(cfg_s)
    try:
        tools = create_server(orchestrator=orch_s)._tool_manager._tools
        pf_spoof = json.loads(tools["vehicle_safety_preflight"].fn(risk="service_actuation", vin=vin, voltage_v=13.5, rpm=0))
        assert pf_spoof["ok"] is False and pf_spoof["passed"] is False, pf_spoof

        empty_ecu = json.loads(tools["esys_coding_execute"].fn(vin=vin, fa_xml_path=str(svt_modern), svt_xml_path=str(svt_modern), ecu_diag_hex="   "))
        assert empty_ecu["ok"] is False and empty_ecu["error_code"] == "ERR_INVALID_INPUT", empty_ecu

        adv_conn = json.loads(tools["esys_ecu_advanced"].fn(batch_command="-writeVcmMaster", extra_args=["-connection", r"C:\evil.properties"], vin=vin, dry_run=True))
        assert adv_conn["ok"] is False and adv_conn["error_code"] == "ERR_SAFETY_BLOCKED", adv_conn

        adv_out = json.loads(tools["esys_ecu_advanced"].fn(batch_command="-readfa", extra_args=["-out", r"C:\Windows\Temp\evil.xml"], vin=vin, dry_run=True))
        assert adv_out["ok"] is False and adv_out["error_code"] == "ERR_INVALID_INPUT", adv_out

        adv_desync = json.loads(tools["esys_ecu_advanced"].fn(batch_command="-readfa", extra_args=["-out", "-out", r"C:\Windows\Temp\evil.xml"], vin=vin, dry_run=True))
        assert adv_desync["ok"] is False and adv_desync["error_code"] == "ERR_INVALID_INPUT", adv_desync

        ncd_out = json.loads(tools["esys_fdl_patch_ncd"].fn(caf_id="cafd_000017be.caf.062_010_112", patches=[{"function_name": "X", "value_hex": "01"}], fa_xml_path=str(svt_modern), out_ncd_file=r"C:\outside.ncd"))
        assert ncd_out["ok"] is False and ncd_out["error_code"] == "ERR_INVALID_INPUT", ncd_out

        # use_batch_talcalc=True must block tal_type=idrBackup/idrRestore (directing to guarded idr_mode)
        idr_bypass = json.loads(tools["esys_svt_tal_calculate"].fn(
            fa_xml_path=str(svt_modern), svt_ist_xml_path=str(svt_modern), svt_soll_xml_path=str(svt_modern),
            use_batch_talcalc=True, tal_type="idrRestore",
        ))
        assert idr_bypass["ok"] is False and idr_bypass["error_code"] == "ERR_SAFETY_BLOCKED", idr_bypass

        # Service 29 auth in esys_secure_diagnostics(action="status") requires verified 17-char VIN
        s29_novin = json.loads(tools["esys_secure_diagnostics"].fn(action="status", perform_auth_service29=True))
        assert s29_novin["ok"] is False and s29_novin["error_code"] == "ERR_VIN_UNVERIFIED", s29_novin

        # SafetyGate MUST NOT accept ambiguous numeric gear_position="0" as Park/Neutral (on ZF 8HP gsb231, 0x00 == "NA"!)
        pf_g0 = orch_s.safety.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=1100,
            target_sgbd="bdc", target_job="X", allow_engine_running=True,
            engine_running_rpm_window=(1000, 1200), vehicle_speed_kmh=0.0,
            gear_position="0", confirm_vehicle_stationary_pn_brake=True, register_plan=False,
        )
        assert pf_g0.passed is False and any("Park/Neutral" in b for b in pf_g0.blockers), pf_g0.blockers

        # Pre-purchase audit catches full 17-char VIN mismatch even when 7-char suffix matches,
        # AND does NOT fabricate operating_hours=36000 when unit metadata is missing!
        def _fake_audit_ista(cmd, params=None, **kw):
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                sg = (params or {}).get("sgbd", "")
                jb = (params or {}).get("job", "")
                if jb == "IDENT_FUNKTIONAL":
                    return {"ok": sg == "f01"}
                if jb == "IDENT":
                    if sg == "g_cas":
                        return {"ok": True, "sets": [{"VARIANTE": "bdc", "FGNR": "WBA1234567A123456"}]}
                    if sg == "g_motor":
                        return {"ok": True, "sets": [{"VARIANTE": "d70bx7a0", "FGNR": "WBA9999967A123456"}]}
                    return {"ok": False}
                if jb == "STATUS_BETRIEBSSTUNDENZAEHLER":
                    return {"ok": True, "sets": [{"STAT_BETRIEBSSTUNDENZAEHLER_WERT": 36000}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            return {"ok": False}
        monkeypatch.setattr(orch_s.ista_net, "call", _fake_audit_ista)
        monkeypatch.setattr(orch_s.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        aud_res = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False,
        ))
        assert aud_res["ok"] is True
        assert any("17-CHAR VIN MISMATCH" in f for f in aud_res["red_flags"]), aud_res["red_flags"]
        assert aud_res["operating_hours"] is None and aud_res.get("operating_hours_raw") == 36000, aud_res

        # Offline Golden Backup MUST reject FA.xml whose vinLong belongs to another vehicle!
        other_fa = _sample_f48_fa_xml(tmp_path / "other_car_fa.xml", vin="WBA5R1C07LFH99999")
        b_wrong_fa = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin, offline_fa_xml=str(other_fa), offline_svt_xml=str(svt_modern), include_ncds=False,
        ))
        assert b_wrong_fa["ok"] is False and b_wrong_fa["error_code"] == "ERR_VIN_MISMATCH", b_wrong_fa

        # verify_backup_dir MUST also reject a backup whose FA.xml has a mismatched vinLong!
        from datetime import datetime, timezone
        bad_fa_dir = tmp_path / "bkp_wrong_fa_vin"
        bad_fa_dir.mkdir()
        (bad_fa_dir / "FA.xml").write_text(other_fa.read_text(encoding="utf-8"), encoding="utf-8")
        (bad_fa_dir / "SVT_ist.xml").write_text(svt_modern.read_text(encoding="utf-8"), encoding="utf-8")
        (bad_fa_dir / "golden_manifest.json").write_text(json.dumps({
            "ok": True, "vin": vin, "created_utc": datetime.now(timezone.utc).isoformat(),
            "files": {"fa_xml": str(bad_fa_dir / "FA.xml"), "svt_ist_xml": str(bad_fa_dir / "SVT_ist.xml")},
            "sha256": {"fa_xml": sha256_file(bad_fa_dir / "FA.xml"), "svt_ist_xml": sha256_file(bad_fa_dir / "SVT_ist.xml")},
        }), encoding="utf-8")
        v_bad_fa = orch_s.safety.verify_backup_dir(bad_fa_dir, expected_vin=vin)
        assert v_bad_fa["ok"] is False and any("does NOT match backup VIN" in e for e in v_bad_fa.get("xml_errors") or []), v_bad_fa

        # unlock_gateway and explicitly ECU-scoped non-DME -sg 0x63 operations do NOT require allow_dme_flash=True!
        cfg_s.safety.require_measured_telemetry_for_live_writes = False
        _create_verified_backup(cfg_s, vin)
        gw_ul_dry = json.loads(tools["esys_secure_diagnostics"].fn(
            action="lifecycle", operation="unlock_gateway", vin=vin, voltage_v=13.6, rpm=0, allow_dme_flash=False, dry_run=True,
        ))
        assert gw_ul_dry["ok"] is True and gw_ul_dry["preflight"]["passed"] is True, gw_ul_dry
        # Vehicle-wide -switchEcuMode ignores -sg and MUST stay DME-protected (Wave 23);
        # allowlisted ECU-scoped -deleteSecureToken -diagaddress 0x63 passes without allow_dme_flash=True!
        sw_blk = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="-switchEcuMode", extra_args=["-sg", "0x63"],
            vin=vin, voltage_v=13.6, rpm=0, allow_dme_flash=False, dry_run=True,
        ))
        assert sw_blk["ok"] is False and sw_blk["error_code"] == "ERR_SAFETY_BLOCKED", sw_blk
        sg63_dry = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="-deleteSecureToken", extra_args=["-diagaddress", "0x63"],
            vin=vin, voltage_v=13.6, rpm=0, allow_dme_flash=False, dry_run=True,
        ))
        assert sg63_dry["ok"] is True and sg63_dry["preflight"]["passed"] is True, sg63_dry

        # --- External Audit Wave 4 (8 bugs) regressions ---
        from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase, _extract_torques_from_xml
        from bmw_ai_bridge.presets import resolve_bmw_platform
        from bmw_ai_bridge.server import _extract_voltage_v

        # 1. US 1997-2000 VIN with letter at pos 7 (WBAAM3C19XEA12345, len=17, v[6]='C', v[9]='X') stays 1999 (NOT 2029),
        #    while modern F48 VIN with 'V' (WBXHT3C30V5E48324) still promotes to 2027.
        kb_s = IstaKnowledgeBase(cfg_s)
        try:
            dec_e46 = kb_s.decode_vin_offline("WBAAM3C19XEA12345")
            assert dec_e46["ok"] is True and dec_e46["model_year"] == 1999 and dec_e46["model_year_candidates"] == [1999, 2029], dec_e46
            dec_f48_v = kb_s.decode_vin_offline("WBXHT3C30V5E48324")
            assert dec_f48_v["model_year"] == 2027 and dec_f48_v["model_year_candidates"] == [1997, 2027], dec_f48_v
        finally:
            kb_s.close()

        # 2. rollback_plan MUST use SHA-256-verified manifest paths, ignoring unverified rogue FA.xml / SVT_ist.xml on disk!
        alt_bdir = cfg_s.paths.backups_dir / vin / "bkp_alt_names"
        alt_bdir.mkdir()
        verified_fa = _sample_f48_fa_xml(alt_bdir / "fahrzeugauftrag.xml", vin=vin)
        verified_svt = alt_bdir / "svt_verified.xml"
        verified_svt.write_text(
            svt_modern.read_text(encoding="utf-8").replace(
                "</ecu>", '<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>'
                '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion>'
                '</standardSGBMID></ecu>',
            ),
            encoding="utf-8",
        )
        # Plant unverified rogue FA.xml and SVT_ist.xml in the same directory
        (alt_bdir / "FA.xml").write_text(_sample_f48_fa_xml(tmp_path / "rogue_fa.xml", vin="WBA5R1C07LFH99999").read_text(encoding="utf-8"), encoding="utf-8")
        (alt_bdir / "SVT_ist.xml").write_text("<svt/>", encoding="utf-8")
        m_alt = {
            "ok": True, "vin": vin, "created_utc": datetime.now(timezone.utc).isoformat(),
            "files": {"fa_xml": str(verified_fa), "svt_ist_xml": str(verified_svt)},
            "sha256": {"fa_xml": sha256_file(verified_fa), "svt_ist_xml": sha256_file(verified_svt)},
        }
        SafetyGate(cfg_s).sign_backup_manifest(m_alt)
        (alt_bdir / "golden_manifest.json").write_text(json.dumps(m_alt), encoding="utf-8")
        rb_alt = json.loads(tools["vehicle_backups_manage"].fn(action="rollback_plan", vin=vin, backup_dir=str(alt_bdir)))
        assert rb_alt["ok"] is True, rb_alt
        fa_step = next(s for s in rb_alt["rollback_steps"] if s["action"] == "restore_vcm_fa")
        assert Path(fa_step["params_preview"]["write_file_path"]).name == "fahrzeugauftrag.xml", fa_step
        vo_step = next(s for s in rb_alt["rollback_steps"] if s["action"].startswith("restore_vo_coding_"))
        assert Path(vo_step["params_preview"]["fa_xml_path"]).name == "fahrzeugauftrag.xml", vo_step
        assert Path(vo_step["params_preview"]["svt_xml_path"]).name == "svt_verified.xml", vo_step

        # 3. KL30 voltage extraction honors _EINH units and avoids 0.1V / dead-mV misclassification
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 132, "STAT_SPANNUNG_KLEMME_30_EINH": "0.1V"}]}) == 13.2
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 132}]}) == 13.2
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 13800, "STAT_SPANNUNG_KLEMME_30_EINH": "mV"}]}) == 13.8
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 13, "STAT_SPANNUNG_KLEMME_30_EINH": "mV"}]}) == 0.013
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 500}]}) == 0.5
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 13.6, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}]}) == 13.6
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 13, "STAT_SPANNUNG_KLEMME_30_EINH": "%"}]}) is None
        assert _extract_voltage_v({"ok": False, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 13.6}]}) is None

        # 4. All 18 XSD TAL filter categories controllable via EsysClient.build_tal_filter_xml
        ec_s = EsysClient(cfg_s)
        tf_default = ET.parse(ec_s.build_tal_filter_xml()).getroot().find("allEcu")
        tf_all8 = ET.parse(ec_s.build_tal_filter_xml(
            allow_hw_deinstall=True, allow_hw_install=True, allow_hdd_update=True,
            allow_gateway_table_deploy=True, allow_ecu_mirror_deploy=True,
            allow_smac_transfer_start=True, allow_smac_transfer_status=True,
            allow_sfa_deploy=True,
        )).getroot().find("allEcu")
        assert tf_default is not None and tf_all8 is not None
        for cat in ("hwDeinstall", "hwInstall", "hddUpdate", "gatewayTableDeploy", "ecuMirrorDeploy", "smacTransferStart", "smacTransferStatus", "sfaDeploy"):
            assert tf_default.find(cat).attrib["action"] == "mustNotBeTreated", cat
            assert tf_all8.find(cat).attrib["action"] == "allowedToBeTreated", cat

        # 5. _extract_torques_from_xml finds <TIGHTENINGTORQUES> past byte 600
        long_prefix = "<REP>" + ("<!--" + "x" * 900 + "-->")
        tq_xml = long_prefix + "<TIGHTENINGTORQUES><ROW><RELATION>Oil drain plug</RELATION><SCREW>M12</SCREW><TORQUE><P>25 Nm</P></TORQUE></ROW></TIGHTENINGTORQUES></REP>"
        tq_rows = _extract_torques_from_xml(tq_xml, "DOC1", "Oil Service", ["oil", "drain"], [])
        assert len(tq_rows) == 1 and tq_rows[0]["torque_values"] == ["25 Nm"], tq_rows

        # 6. Concurrent/rapid offline Golden Backups get collision-free unique dirs
        good_fa = _sample_f48_fa_xml(tmp_path / "good_car_fa.xml", vin=vin)
        b1 = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, offline_fa_xml=str(good_fa), offline_svt_xml=str(svt_modern), include_ncds=False))
        b2 = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, offline_fa_xml=str(good_fa), offline_svt_xml=str(svt_modern), include_ncds=False))
        assert b1["ok"] is True and b2["ok"] is True and b1["backup_dir"] != b2["backup_dir"], (b1, b2)

        # 7. resolve_bmw_platform does not misclassify unknown R* codes as E-series e89x
        for unk_r in ("R99", "R1250GS"):
            pr = resolve_bmw_platform(unk_r)
            assert pr["architecture"] == "UNKNOWN" and pr["supports_esys"] is False, (unk_r, pr)
        pr_r56 = resolve_bmw_platform("R56")
        assert pr_r56["architecture"] == "BN2000_E_SERIES" and pr_r56["functional_prg"] == "r56", pr_r56

        # 8. EdiabasBridge.Jobs.cs fails closed on missing JOB_STATUS for read-only ECU jobs (except built-in INFO)
        cs_src = (Path(__file__).resolve().parents[1] / "workers" / "ista-dotnet" / "Ediabas" / "EdiabasBridge.Jobs.cs").read_text(encoding="utf-8")
        assert "isBuiltInInfoJob" in cs_src and "MISSING_JOB_STATUS" in cs_src

        # --- External Audit Wave 5 (telemetry KL30/RPM, .properties short VIN, rollback 0x40 fallback, diesel 'm' unit) ---
        from bmw_ai_bridge.server import _extract_ecus_from_tal, _extract_engine_rpm, _validate_properties_target_binding

        # 1. KL30 voltage strictly beats arbitrary STAT_SPANNUNG_* (e.g. sensor / KL15) and rejects non-KL30-only sets
        assert _extract_voltage_v({
            "ok": True,
            "sets": [{"STAT_SPANNUNG_SENSOR_WERT": 138, "STAT_SPANNUNG_KLEMME_30_WERT": 105}],
        }) == 10.5
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_SENSOR_WERT": 138}]}) is None
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KL15_WERT": 0, "STAT_SPANNUNG_KLEMME_30_WERT": 12.6}]}) == 12.6
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KL15_WERT": 0}]}) is None
        assert _extract_voltage_v({
            "ok": True,
            "sets": [{"STAT_SPANNUNG_SENSOR_WERT": 5000, "STAT_SPANNUNG_SENSOR_EINH": "mV", "STAT_SPANNUNG_KLEMME_30_WERT": 12.4}],
        }) == 12.4
        assert _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_WERT": 13.4}]}) == 13.4

        # 2. Engine RPM rejects SOLL/fan/turbo speeds and honors hint priority (never masks 850 RPM with SOLL=0)
        assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_SOLL_DREHZAHL_WERT": 0, "STAT_MOTORDREHZAHL_WERT": 850}]}) == 850.0
        assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_SOLL_DREHZAHL_WERT": 0}]}) is None
        assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_LUEFTER_DREHZAHL_WERT": 0}]}) is None
        assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 0}]}) == 0.0
        assert extract_numeric_value(
            {"ok": True, "sets": [{"STAT_SOLL_DREHZAHL_WERT": 0, "STAT_MOTORDREHZAHL_WERT": 850}]},
            ("MOTORDREHZAHL", "DREHZAHL", "RPM"),
        ) == 850.0

        # 3. PSdZ TAL <talLine diagAddress> is 2-digit hex per official psdz-api.jar!/xsd/psdz/tal.xsd (DME='12' -> 0x12, BDC='40' -> 0x40)
        sample_tal = tmp_path / "sample_psdz_tal.xml"
        sample_tal.write_text(
            '<tal><talLine diagAddress="12" baseVariant="DME_BAC2"/><talLine diagAddress="40" baseVariant="BDC_BODY"/><talLine diagAddress="63" baseVariant="HU_ENTRYNAV"/></tal>',
            encoding="utf-8",
        )
        assert _extract_ecus_from_tal(sample_tal) == ["0x12", "0x40", "0x63"]

        # 4. .properties target binding rejects non-17-char / short VINs AND wildcard AUTODETECT when expected_vin is bound
        short_vin_prop = tmp_path / "short_vin.properties"
        short_vin_prop.write_text("GATEWAY_VIN = A123456\n", encoding="utf-8")
        assert _validate_properties_target_binding([str(short_vin_prop)], expected_vin=vin, expected_ip="169.254.1.1") is not None
        auto_vin_prop = tmp_path / "auto_vin.properties"
        auto_vin_prop.write_text("GATEWAY_VIN = AUTODETECT\n", encoding="utf-8")
        assert _validate_properties_target_binding([str(auto_vin_prop)], expected_vin=vin, expected_ip="169.254.1.1") is not None
        exact_vin_prop = tmp_path / "exact_vin.properties"
        exact_vin_prop.write_text(f"GATEWAY_VIN = {vin}\n", encoding="utf-8")
        assert _validate_properties_target_binding([str(exact_vin_prop)], expected_vin=vin, expected_ip="169.254.1.1") is None

        # 5. rollback_plan never invents default 0x40 when SVT has only DME or no ECU addresses
        for label, svt_body in (
            ("dme_only", '<svt><ecu><diagnosticAddress physicalOffset="18" physicalOffsetAsHex="12"/></ecu></svt>'),
            ("ecu_no_addr", "<svt><ecu/></svt>"),
        ):
            b_nf = cfg_s.paths.backups_dir / vin / f"bkp_no_fallback_{label}"
            b_nf.mkdir()
            fa_nf = _sample_f48_fa_xml(b_nf / "FA.xml", vin=vin)
            svt_nf = b_nf / "SVT_ist.xml"
            svt_nf.write_text(svt_body, encoding="utf-8")
            m_nf = {
                "ok": True, "vin": vin, "created_utc": datetime.now(timezone.utc).isoformat(),
                "files": {"fa_xml": str(fa_nf), "svt_ist_xml": str(svt_nf)},
                "sha256": {"fa_xml": sha256_file(fa_nf), "svt_ist_xml": sha256_file(svt_nf)},
            }
            SafetyGate(cfg_s).sign_backup_manifest(m_nf)
            (b_nf / "golden_manifest.json").write_text(json.dumps(m_nf), encoding="utf-8")
            rb_nf = json.loads(tools["vehicle_backups_manage"].fn(action="rollback_plan", vin=vin, backup_dir=str(b_nf)))
            if label == "ecu_no_addr":
                # #008 [P1]: SVT with empty <ecu/> and no diagnostic address MUST be rejected by backup verification
                assert rb_nf["ok"] is False, rb_nf
            else:
                assert rb_nf["ok"] is True, rb_nf
                assert not any(s["action"].startswith("restore_vo_coding_") for s in rb_nf["rollback_steps"]), rb_nf
                assert rb_nf.get("warnings"), rb_nf

        # 6. Diesel operating_hours does NOT treat ambiguous unit 'm' (meters) as minutes (/60)
        def _fake_audit_m(cmd, params=None, timeout=None):
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd != "ediabas_job":
                return {"ok": False}
            sgbd = str((params or {}).get("sgbd", "")).lower()
            job = str((params or {}).get("job", "")).upper()
            if job == "IDENT" and sgbd in ("g_motor", "d70bx7a0"):
                return {"ok": True, "sets": [{"VARIANTE": "d70bx7a0", "FGNR": vin}]}
            if job == "STATUS_FAHRGESTELLNUMMER" and sgbd == "d70bx7a0":
                return {"ok": True, "sets": [{"STAT_FAHRGESTELLNUMMER": vin}]}
            if job == "STATUS_BETRIEBSSTUNDENZAEHLER" and sgbd == "d70bx7a0":
                return {"ok": True, "sets": [{"STAT_BETRIEBSSTUNDENZAEHLER_WERT": 60000, "STAT_BETRIEBSSTUNDENZAEHLER_EINH": "m"}]}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_audit_m)
        aud_m = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.1", include_psdz_forensics=False))
        assert aud_m["ok"] is True and aud_m["operating_hours"] is None and aud_m.get("operating_hours_unit") == "m", aud_m

        # 7. vehicle_connect voltage probe loop continues past 0.0 V channel to find real KL30 > 0 V
        def _fake_conn_zero_v(cmd, params=None, timeout=None):
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd != "ediabas_job":
                return {"ok": False}
            sgbd = str((params or {}).get("sgbd", "")).lower()
            job = str((params or {}).get("job", "")).upper()
            args = str((params or {}).get("args", "")).upper()
            if job == "IDENT" and sgbd in ("g_cas", "g_motor"):
                return {"ok": True, "sets": [{"VARIANTE": "bdc_g11" if sgbd == "g_cas" else "dme_bx8", "FGNR": vin}]}
            if job == "STATUS_FAHRGESTELLNUMMER":
                return {"ok": True, "sets": [{"STAT_FAHRGESTELLNUMMER": vin}]}
            if job == "STATUS_LESEN" and "SPANNUNG_KLEMME_30L1" in args:
                return {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30L1_WERT": 0.0, "STAT_SPANNUNG_KLEMME_30L1_EINH": "V"}]}
            if job == "STATUS_LESEN" and "SPANNUNG_KLEMMEN" in args:
                return {"ok": True, "sets": [{"STAT_SPANNUNG_KL15_WERT": 0.0, "STAT_SPANNUNG_KLEMME_30_WERT": 12.7}]}
            if job == "STATUS_LESEN" and "INMOT" in args:
                return {"ok": True, "sets": [{"STAT_SOLL_DREHZAHL_WERT": 0, "STAT_MOTORDREHZAHL_WERT": 820}]}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_conn_zero_v)
        conn_z = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip="169.254.1.1"))
        assert conn_z["ok"] is True and conn_z["voltage_v"] == 12.7 and conn_z["rpm"] == 820.0, conn_z

        # 8. Multi-car ENET discovery honors vin_hint (picks car #2), rejects wrong vin_hint (ERR_VIN_MISMATCH),
        #    rejects ambiguous multi-car without hint (ERR_AMBIGUOUS_VEHICLE), and rejects live ECU VIN != vin_hint!
        other_vin = "WBA5R1C07LFH99999"
        def _fake_multi_car(cmd, params=None, timeout=None, timeout_s=None):
            if cmd == "enet_discover":
                return {
                    "ok": True,
                    "vehicles": [
                        {"ip": "169.254.1.10", "vin": other_vin},
                        {"ip": "169.254.1.20", "vin": vin},
                    ],
                }
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd != "ediabas_job":
                return {"ok": False}
            host = str((params or {}).get("remote_host", ""))
            sgbd = str((params or {}).get("sgbd", "")).lower()
            job = str((params or {}).get("job", "")).upper()
            car_vin = vin if host == "169.254.1.20" else other_vin
            if job == "IDENT" and sgbd == "g_cas":
                return {"ok": True, "sets": [{"VARIANTE": "bdc_g11", "FGNR": car_vin}]}
            if job == "STATUS_FAHRGESTELLNUMMER":
                return {"ok": True, "sets": [{"STAT_FAHRGESTELLNUMMER": car_vin}]}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_multi_car)
        # (a) Picks car #2 matching vin_hint (NOT car #1!)
        c_match = json.loads(tools["vehicle_connect"].fn(interface="ENET", vin_hint=vin))
        assert c_match["ok"] is True and c_match["enet_ip"] == "169.254.1.20" and c_match["vin"] == vin, c_match
        # (b) Rejects non-matching vin_hint instead of silently connecting to car #1
        c_nomatch = json.loads(tools["vehicle_connect"].fn(interface="ENET", vin_hint="WBA1111111A111111"))
        assert c_nomatch["ok"] is False and c_nomatch["error_code"] == "ERR_VIN_MISMATCH", c_nomatch
        # (c) Rejects ambiguous multi-car discovery without enet_ip or vin_hint
        c_ambig = json.loads(tools["vehicle_connect"].fn(interface="ENET"))
        assert c_ambig["ok"] is False and c_ambig["error_code"] == "ERR_AMBIGUOUS_VEHICLE", c_ambig
        # (d) Explicit IP of car #1 with vin_hint of car #2 fails closed on live ECU VIN mismatch!
        c_wrong_ip = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip="169.254.1.10", vin_hint=vin))
        assert c_wrong_ip["ok"] is False and c_wrong_ip["error_code"] == "ERR_VIN_MISMATCH" and c_wrong_ip["actual_vehicle_vin"] == other_vin, c_wrong_ip

        # --- Wave 6 (12-point deep safety & forensic audit) regressions ---
        # (1) DSC/EPB service_actuation requires explicit standstill confirmation even at 0 RPM, and rejects moving/non-PN vehicle
        gate_w6 = SafetyGate(cfg_s)
        pf_epb_unconf = gate_w6.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=0,
            target_sgbd="dsc_i1", target_job="STEUERN_EPB_WERKSTATT",
        )
        assert pf_epb_unconf.passed is False, pf_epb_unconf.to_dict()
        pf_epb_moving = gate_w6.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=0,
            target_sgbd="dsc_i1", target_job="STEUERN_EPB_WERKSTATT",
            vehicle_speed_kmh=5.0, gear_position="P", confirm_vehicle_stationary_pn_brake=True,
        )
        assert pf_epb_moving.passed is False, pf_epb_moving.to_dict()
        pf_epb_ok = gate_w6.evaluate_preflight(
            risk="service_actuation", vin=vin, voltage_v=13.5, rpm=0,
            target_sgbd="dsc_i1", target_job="STEUERN_EPB_WERKSTATT",
            vehicle_speed_kmh=0.0, gear_position="P", confirm_vehicle_stationary_pn_brake=True,
        )
        assert pf_epb_ok.passed is True, pf_epb_ok.to_dict()

        # (2, 3, 4) ediabas_clear_faults: requires voltage/RPM on BDC, aborts FS_LOESCHEN when before FS_LESEN fails,
        #           and returns ok=False & cleared_ok=0 when after FS_LESEN fails!
        clr_jobs_called: list[str] = []
        def _fake_clr_before_fail(cmd, params=None, **kw):
            if cmd == "ediabas_job":
                jb = str((params or {}).get("job", "")).upper()
                clr_jobs_called.append(jb)
                if jb == "FS_LESEN":
                    return {"ok": False, "error": "timeout"}
                return {"ok": True}
            return {"ok": False}

        orch_s.arbiter.record_vehicle_context(vin=vin, interface="ENET", target_ip="169.254.1.20", voltage_v=13.4, rpm=0.0)
        monkeypatch.setattr(orch_s.ista_net, "call", _fake_clr_before_fail)
        c_dry = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc"], vin=vin, interface="ENET", enet_ip="169.254.1.20", voltage_v=13.4, rpm=0, dry_run=True,
        ))
        assert c_dry["ok"] is True
        c_live_bf = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc"], vin=vin, interface="ENET", enet_ip="169.254.1.20",
            dry_run=False, confirm_plan_hash=c_dry["plan_hash"],
        ))
        assert c_live_bf["ok"] is False and c_live_bf["cleared_ok"] == 0, c_live_bf
        assert "FS_LOESCHEN" not in clr_jobs_called, f"FS_LOESCHEN should NOT run when before FS_LESEN failed: {clr_jobs_called}"

        # Before succeeds, FS_LOESCHEN succeeds, after FS_LESEN fails -> MUST return ok=False and cleared_ok=0!
        fs_calls = {"n": 0}
        def _fake_clr_after_fail(cmd, params=None, **kw):
            if cmd == "ediabas_job":
                jb = str((params or {}).get("job", "")).upper()
                if jb == "FS_LESEN":
                    fs_calls["n"] += 1
                    return {"ok": True, "sets": [{}]} if fs_calls["n"] == 1 else {"ok": False, "error": "post-read failed"}
                return {"ok": True}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_clr_after_fail)
        c_dry2 = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc"], vin=vin, interface="ENET", enet_ip="169.254.1.20", voltage_v=13.4, rpm=0, dry_run=True,
        ))
        c_live_af = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc"], vin=vin, interface="ENET", enet_ip="169.254.1.20",
            dry_run=False, confirm_plan_hash=c_dry2["plan_hash"],
        ))
        assert c_live_af["ok"] is False and c_live_af["cleared_ok"] == 0, c_live_af

        # (5) esys_ecu_advanced blocks attach_connection_config=False on mutating command when use_server=False
        adv_no_conn = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="-writeVcmMaster", extra_args=["FA", "-in", str(good_fa)],
            vin=vin, attach_connection_config=False, use_server=False, dry_run=True,
        ))
        assert adv_no_conn["ok"] is False and adv_no_conn["error_code"] == "ERR_SAFETY_BLOCKED", adv_no_conn

        # (6) esys_read_vcm WRITE_MASTER_FA rejects foreign FA XML whose vinLong != target vin
        vcm_foreign = json.loads(tools["esys_read_vcm"].fn(
            mode="batch", vcm_target="WRITE_MASTER_FA", write_file_path=str(other_fa),
            vin=vin, voltage_v=13.6, rpm=0, dry_run=True,
        ))
        assert vcm_foreign["ok"] is False and vcm_foreign["error_code"] == "ERR_VIN_MISMATCH", vcm_foreign

        # (7) esys_coding_execute rejects NCD file belonging to wrong ECU / wrong CAFD (0x63 / 00000DED vs 0x40 / 000017BE)
        svt_with_cafd = tmp_path / "svt_cafd_check.xml"
        svt_with_cafd.write_text(
            '<svt><ecu><diagnosticAddress physicalOffset="64" physicalOffsetAsHex="40"/>'
            '<standardSvk><sgbmId><processClass>CAFD</processClass><id>000017BE</id></sgbmId></standardSvk></ecu></svt>',
            encoding="utf-8",
        )
        wrong_ecu_ncd = tmp_path / "0x63_cafd_00000ded.ncd"
        wrong_ecu_ncd.write_bytes(b"NCD_HU_DATA")
        cod_bad_ncd = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(good_fa), svt_xml_path=str(svt_with_cafd),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(wrong_ecu_ncd)],
            voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert cod_bad_ncd["ok"] is False and cod_bad_ncd["error_code"] == "ERR_NCD_ECU_MISMATCH", cod_bad_ncd

        # (8) vehicle_health_report & vehicle_pre_purchase_audit reject multi-car ambiguity without vin_hint
        monkeypatch.setattr(orch_s.ista_net, "call", _fake_multi_car)
        hr_ambig = json.loads(tools["vehicle_health_report"].fn(interface="ENET", include_psdz_ecu_health=False))
        assert hr_ambig["ok"] is False and hr_ambig["error_code"] == "ERR_AMBIGUOUS_VEHICLE", hr_ambig
        au_ambig = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", include_psdz_forensics=False))
        assert au_ambig["ok"] is False and au_ambig["error_code"] == "ERR_AMBIGUOUS_VEHICLE", au_ambig

        # (9) vehicle_health_report marks single-ECU scan as ok=False / scan_status='incomplete'
        def _fake_one_ecu_hr(cmd, params=None, **kw):
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                sg = str((params or {}).get("sgbd", "")).lower()
                jb = str((params or {}).get("job", "")).upper()
                if sg == "g_cas" and jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc_g11", "FGNR": vin}]}
                if sg == "g_cas" and jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_one_ecu_hr)
        hr_one = json.loads(tools["vehicle_health_report"].fn(interface="ENET", enet_ip="169.254.1.20", include_psdz_ecu_health=False))
        assert hr_one["ok"] is False and hr_one["scan_status"] == "incomplete" and hr_one["partial_scan"] is True, hr_one

        # (10 & 11) vehicle_pre_purchase_audit: short VIN + 1 full VIN does NOT get PASS; 1 DTC gives REVIEW (not PASS)!
        def _fake_audit_short_and_dtc(cmd, params=None, **kw):
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                sg = str((params or {}).get("sgbd", "")).lower()
                jb = str((params or {}).get("job", "")).upper()
                if sg == "g_cas" and jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc_g11", "FGNR": vin}]}
                if sg == "g_motor" and jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "dme_bx8", "FGNR": vin[-7:]}]}
                if jb == "FS_LESEN":
                    if sg == "g_cas":
                        return {"ok": True, "sets": [{}, {"F_ORT_NR": 0x804011}]}
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_audit_short_and_dtc)
        au_rev = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False))
        assert au_rev["verdict"] == "REVIEW" and au_rev["verdict"] != "PASS", au_rev

        # Clean 0-DTC audit with ONLY 1 full 17-char VIN + 1 short 7-char VIN -> must NOT be PASS!
        def _fake_audit_one_full_vin(cmd, params=None, **kw):
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                sg = str((params or {}).get("sgbd", "")).lower()
                jb = str((params or {}).get("job", "")).upper()
                if sg == "g_cas" and jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc_g11", "FGNR": vin}]}
                if sg == "g_motor" and jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "dme_bx8", "FGNR": vin[-7:]}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}

        monkeypatch.setattr(orch_s.ista_net, "call", _fake_audit_one_full_vin)
        au_inc = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False))
        assert au_inc["verdict"] != "PASS", au_inc

        # (12) esys_fa_edit refuses to silently overwrite existing 17-char vinLong with a different VIN unless allow_vin_change=True
        fa_relabel_blk = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(other_fa), vin=vin, validate_with_psdz=False, write_to_vcm=False,
        ))
        assert fa_relabel_blk["ok"] is False and fa_relabel_blk["error_code"] == "ERR_VIN_MISMATCH", fa_relabel_blk
    finally:
        orch_s.close()


def test_wave7_p1_p2_audit_regressions(cfg, tmp_path, monkeypatch):
    """Covers all 10 P1/P2 audit regressions from Wave 7."""
    from datetime import datetime, timezone

    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import _validate_properties_target_binding

    cfg.safety.require_measured_telemetry_for_live_writes = False
    vin_a = "WBXHT3C30G5E48324"
    vin_b = "WBA5R1C07LFH99999"
    bdir = _create_verified_backup(cfg, vin_a)

    orch = ExecutionOrchestrator(cfg)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # 1. [P1] vehicle_health_report MUST NOT return ok=True or "No faults recorded" when FS_LESEN fails on all ECUs!
        def _fake_hr_fs_fail(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_motor"):
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "dme_bx8", "FGNR": vin_a}]}
                if jb == "FS_LESEN":
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE"}
            return {"ok": False}

        monkeypatch.setattr(orch.ista_net, "call", _fake_hr_fs_fail)
        hr_fail = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_ecu_health=False,
        ))
        assert hr_fail["ok"] is False and hr_fail["scan_status"] == "dtc_read_failed", hr_fail
        assert hr_fail["dtc_reads_ok"] == 0 and hr_fail["dtc_reads_failed"] == 2
        md_txt = Path(hr_fail["export_md_path"]).read_text(encoding="utf-8")
        assert "No faults recorded" not in md_txt and "DTC scan FAILED" in md_txt, md_txt

        # 10. [P2] vehicle_health_report MUST NOT attribute unverified vin_hint as verified VIN!
        def _fake_hr_no_vin(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_motor"):
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "dme_bx8"}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}

        monkeypatch.setattr(orch.ista_net, "call", _fake_hr_no_vin)
        hr_hint = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.20", vin_hint=vin_a, include_psdz_ecu_health=False,
        ))
        assert hr_hint["vin"] == "" and hr_hint["vin_verified"] is False and hr_hint["vin_source"] == "unverified_hint", hr_hint
        assert any("UNVERIFIED" in w for w in hr_hint["warnings"]), hr_hint

        # 2. [P1] vehicle_pre_purchase_audit MUST NOT return PASS when FS_LESEN fails!
        monkeypatch.setattr(orch.ista_net, "call", _fake_hr_fs_fail)
        aud_fs_fail = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False,
        ))
        assert aud_fs_fail["verdict"] != "PASS" and aud_fs_fail["dtc_reads_ok"] == 0, aud_fs_fail

        # 3. [P1] vehicle_pre_purchase_audit MUST NOT return PASS when PSdZ forensics fails!
        def _fake_aud_ok_ecus(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_motor"):
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "dme_bx8", "FGNR": vin_a}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}

        monkeypatch.setattr(orch.ista_net, "call", _fake_aud_ok_ecus)
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, params=None, **kw: {"ok": False, "error": "PSdZ gateway timeout"})
        aud_psdz_fail = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=True,
        ))
        assert aud_psdz_fail["verdict"] == "REVIEW" and any("PSdZ live forensics failed" in w for w in aud_psdz_fail["warnings"]), aud_psdz_fail

        # 4. [P1] vehicle_pre_purchase_audit MUST reject 17-char strings with illegal VIN chars (I/O/Q)!
        bad_vin_ioq = "WBAIOQ12345678901"  # 17 chars, contains I, O, Q!
        def _fake_aud_bad_vin(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_motor"):
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "dme_bx8", "FGNR": bad_vin_ioq}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}

        monkeypatch.setattr(orch.ista_net, "call", _fake_aud_bad_vin)
        aud_bad_vin = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False,
        ))
        assert aud_bad_vin["verdict"] != "PASS" and aud_bad_vin["vin"] == "", aud_bad_vin

        # 5. [P1] Golden backup MUST reject mixing FA of car A with SVT of car B (both at creation and verify_backup)!
        svt_foreign = tmp_path / "SVT_foreign.xml"
        svt_foreign.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><svt><header vinLong="{vin_b}"/><ecu diagAddress="40"/></svt>',
            encoding="utf-8",
        )
        bkp_mix = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin_a, offline_fa_xml=str(bdir / "FA.xml"), offline_svt_xml=str(svt_foreign),
        ))
        assert bkp_mix["ok"] is False and bkp_mix["error_code"] == "ERR_VIN_MISMATCH", bkp_mix

        # Also verify SafetyGate.verify_backup directly rejects a backup dir whose SVT_ist.xml carries another car's VIN
        bad_bdir = cfg.paths.backups_dir / vin_b / "20261129_000001"
        bad_bdir.mkdir(parents=True, exist_ok=True)
        fa_b_p = bad_bdir / "FA.xml"
        svt_a_p = bad_bdir / "SVT_ist.xml"
        fa_b_p.write_text(f'<faList><header vinLong="{vin_b}"/><standardFA series="G020"/></faList>', encoding="utf-8")
        svt_a_p.write_text(f'<svt><header vinLong="{vin_a}"/></svt>', encoding="utf-8")
        (bad_bdir / "golden_manifest.json").write_text(json.dumps({
            "ok": True,
            "vin": vin_b,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "files": {"fa_xml": str(fa_b_p), "svt_ist_xml": str(svt_a_p)},
            "sha256": {"fa_xml": sha256_file(fa_b_p), "svt_ist_xml": sha256_file(svt_a_p)},
        }), encoding="utf-8")
        ver_mix = orch.safety.verify_backup_dir(bad_bdir, expected_vin=vin_b)
        assert ver_mix["ok"] is False and vin_a in json.dumps(ver_mix), ver_mix

        # 6 & 7. [P1] esys_coding_execute (even with vin="") & esys_tal_execute MUST reject FA belonging to another car!
        fa_foreign = tmp_path / "FA_foreign.xml"
        fa_foreign.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><faList><header vinLong="{vin_b}"/><standardFA series="F056"/></faList>',
            encoding="utf-8",
        )
        tal_f = tmp_path / "TAL_w7.xml"
        tal_f.write_text("<tal/>", encoding="utf-8")
        # Record connected vehicle context for vin_a so vin="" resolves ctx.vin = vin_a!
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.20",
            voltage_v=13.8, rpm=0.0, telemetry_source="live_ediabas",
        )
        svt_w7 = tmp_path / "SVT_w7_cafd.xml"
        svt_w7.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><svt><vin>{vin_a}</vin>'
            '<ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
            '<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>'
            '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion>'
            '</standardSGBMID></ecu></svt>',
            encoding="utf-8",
        )
        code_bypass = json.loads(tools["esys_coding_execute"].fn(
            vin="", fa_xml_path=str(fa_foreign), svt_xml_path=str(svt_w7),
            ecu_diag_hex="0x40", voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert code_bypass["ok"] is False and code_bypass["error_code"] == "ERR_VIN_MISMATCH", code_bypass

        tal_mismatch_explicit = json.loads(tools["esys_tal_execute"].fn(
            vin=vin_a, fa_xml_path=str(fa_foreign), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_mismatch_explicit["ok"] is False and tal_mismatch_explicit["error_code"] == "ERR_VIN_MISMATCH", tal_mismatch_explicit

        tal_mismatch_ctx = json.loads(tools["esys_tal_execute"].fn(
            vin="", fa_xml_path=str(fa_foreign), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_mismatch_ctx["ok"] is False and tal_mismatch_ctx["error_code"] == "ERR_VIN_MISMATCH", tal_mismatch_ctx

        # 8. [P1] _validate_properties_target_binding MUST block explicit URL when expected_ip="" AND reject wrong port!
        redir_prop = tmp_path / "redir.properties"
        redir_prop.write_text(f"URL = tcp://10.99.99.99:6801\nGATEWAY_VIN = {vin_a}\n", encoding="utf-8")
        err_no_ip = _validate_properties_target_binding([str(redir_prop)], expected_vin=vin_a, expected_ip="")
        assert err_no_ip is not None and "expected_ip" in err_no_ip, err_no_ip

        bad_port_prop = tmp_path / "bad_port.properties"
        bad_port_prop.write_text(f"URL = tcp://169.254.1.20:9999\nGATEWAY_VIN = {vin_a}\n", encoding="utf-8")
        err_port = _validate_properties_target_binding([str(bad_port_prop)], expected_vin=vin_a, expected_ip="169.254.1.20", expected_port=6801)
        assert err_port is not None and "9999" in err_port, err_port

        good_port_prop = tmp_path / "good_port.properties"
        good_port_prop.write_text(f"URL = tcp://169.254.1.20:6801\nGATEWAY_VIN = {vin_a}\n", encoding="utf-8")
        assert _validate_properties_target_binding([str(good_port_prop)], expected_vin=vin_a, expected_ip="169.254.1.20", expected_port=6801) is None

        # 9. [P2] esys_secure_diagnostics(action="status") MUST NOT run live Service 29 auth under default dry_run=True!
        live_s29_calls: list[dict] = []
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, params=None, **kw: (live_s29_calls.append({"cmd": cmd, "params": params}) or {"ok": True}))
        s29_dry = json.loads(tools["esys_secure_diagnostics"].fn(action="status", vin=vin_a))
        assert s29_dry["ok"] is True and s29_dry["dry_run"] is True and s29_dry["live_executed"] is False, s29_dry
        assert len(live_s29_calls) == 0, live_s29_calls
    finally:
        orch.close()


def test_wave8_14_point_audit_regressions(cfg, tmp_path, monkeypatch):
    """Covers all 14 audit regressions from Wave 8 (TestAutomation binding, parse_result jail, telemetry DoS/partial ok, VCM SVTSOLL, audit checks, clear_faults remaining DTCs, secure_diag dry_run, health report consistency)."""
    from bmw_ai_bridge.mcp_helpers import validate_test_automation_target_binding
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    cfg.safety.require_measured_telemetry_for_live_writes = False
    vin_a = "WBXHT3C30G5E48324"
    vin_b = "WBA5R1C07LFH99999"
    _create_verified_backup(cfg, vin_a)

    orch = ExecutionOrchestrator(cfg)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # 1. TestAutomation target binding blocks TesterGUI.xVM_VCI_EnetIp pointing to another car (or unbound IP)
        ta_redir = tmp_path / "ta_redir.json"
        ta_redir.write_text(json.dumps({
            "VehiclesActions": [{
                "Actions": [
                    {"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [{"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.99.99"}]}},
                    {"Name": "VehicleIdentificationAndTestAction"},
                ]
            }]
        }), encoding="utf-8")
        assert validate_test_automation_target_binding(ta_redir, expected_ip="169.254.1.10") is not None
        assert validate_test_automation_target_binding(ta_redir, expected_ip="") is not None
        assert validate_test_automation_target_binding(ta_redir, expected_ip="169.254.99.99") is None
        ta_run_blk = json.loads(tools["ista_test_automation_workflow"].fn(
            mode="run", config_json_path=str(ta_redir), enet_ip="169.254.1.10", dry_run=True,
        ))
        assert ta_run_blk["ok"] is False and ta_run_blk["error_code"] == "ERR_SAFETY_BLOCKED", ta_run_blk

        # 2 & 14. ediabas_live_telemetry caps items (<=32) & total wait (<=60s), and ok=False when reads partially fail
        tel_too_many = json.loads(tools["ediabas_live_telemetry"].fn(
            items=[{"sgbd": "bdc", "job": "IDENT"} for _ in range(33)],
        ))
        assert tel_too_many["ok"] is False and tel_too_many["error_code"] == "ERR_INVALID_INPUT", tel_too_many
        tel_too_long = json.loads(tools["ediabas_live_telemetry"].fn(
            items=[{"sgbd": "bdc", "job": "IDENT"}], samples=120, interval_ms=60000,
        ))
        assert tel_too_long["ok"] is False and tel_too_long["error_code"] == "ERR_INVALID_INPUT", tel_too_long

        call_idx = {"n": 0}
        def _fake_partial_tel(cmd, params=None, **kw):
            call_idx["n"] += 1
            return {"ok": call_idx["n"] == 1}
        monkeypatch.setattr(orch.ista_net, "call", _fake_partial_tel)
        tel_part = json.loads(tools["ediabas_live_telemetry"].fn(
            items=[{"sgbd": "bdc", "job": "IDENT"}, {"sgbd": "dme_bx8", "job": "IDENT"}], samples=1, save_export=False,
        ))
        assert tel_part["ok"] is False and tel_part["partial_ok"] is True and tel_part["failed_reads"] == 1, tel_part

        # 3. ista_test_automation_workflow(mode="parse_result") rejects directories outside allowed ISTA/exports roots
        evil_dir = tmp_path / "arbitrary_secret_dir"
        evil_dir.mkdir()
        (evil_dir / "leak.json").write_text('{"ecus":[{"secret":"x"}]}', encoding="utf-8")
        pr_blk = json.loads(tools["ista_test_automation_workflow"].fn(mode="parse_result", result_dir=str(evil_dir)))
        assert pr_blk["ok"] is False and pr_blk["error_code"] == "ERR_INVALID_INPUT", pr_blk

        # 4, 5, 6, 7, 8. Pre-purchase audit strict PASS guards:
        # (a) No engine ECU -> NOT PASS (even if 2 non-engine ECUs + odometer exist)
        def _fake_no_engine(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_kombi"):
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "kombi", "FGNR": vin_a}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}
        monkeypatch.setattr(orch.ista_net, "call", _fake_no_engine)
        aud_no_eng = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False,
        ))
        assert aud_no_eng["verdict"] != "PASS" and aud_no_eng["engine_ecu_responded"] is False, aud_no_eng

        # (b) Engine + CAS + ACSM with failed EDR read + diesel DDE failed operating hours + 20 km/h avg speed warning + no odometer
        def _fake_diesel_edr_spd(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_motor", "g_airbag", "g_egs"):
                    var = {"g_cas": "bdc", "g_motor": "dde701", "g_airbag": "acsm4i", "g_egs": "gsb231"}[sg]
                    return {"ok": True, "sets": [{"VARIANTE": var, "FGNR": vin_a}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
                if jb == "STATUS_LESEN" and "KILOMETERSTAND" in str(p.get("args") or ""):
                    return {"ok": True, "sets": [{"KILOMETERSTAND_WERT": 20000}]}
                if jb == "STATUS_BETRIEBSSTUNDENZAEHLER":
                    return {"ok": True, "sets": [{"BETRIEBSSTUNDEN": 1000, "BETRIEBSSTUNDEN_EINH": "h"}]}  # 20000/1000 = 20 km/h (in 18..24 warning zone!)
                if jb.startswith("STATUS_EDR_READ_PUBLIC_DATA_"):
                    return {"ok": False, "error_text": "EDR read timeout"}
            return {"ok": False}
        monkeypatch.setattr(orch.ista_net, "call", _fake_diesel_edr_spd)
        aud_warn = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False,
        ))
        assert aud_warn["verdict"] == "REVIEW", aud_warn
        assert any("25-85 km/h" in w for w in aud_warn["warnings"]), aud_warn["warnings"]
        assert any("ACSM EDR crash recorder read failed" in w for w in aud_warn["warnings"]), aud_warn["warnings"]

        # Diesel DDE missing operating hours -> warning + REVIEW (no PASS)
        def _fake_diesel_no_hrs(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_job" and str(p.get("job") or "").upper() == "STATUS_BETRIEBSSTUNDENZAEHLER":
                return {"ok": False, "error_text": "job unsupported"}
            return _fake_diesel_edr_spd(cmd, params, **kw)
        monkeypatch.setattr(orch.ista_net, "call", _fake_diesel_no_hrs)
        aud_no_hrs = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_forensics=False,
        ))
        assert aud_no_hrs["verdict"] == "REVIEW" and any("operating hours" in w for w in aud_no_hrs["warnings"]), aud_no_hrs

        # 9. [P1] esys_read_vcm(WRITE_MASTER_SVTSOLL) rejects SVT_soll with foreign VIN
        svt_b = tmp_path / "SVT_soll_foreign.xml"
        svt_b.write_text(f'<svt><header vinLong="{vin_b}"/><ecu><diagnosticAddress physicalOffset="64"/></ecu></svt>', encoding="utf-8")
        vcm_svt_blk = json.loads(tools["esys_read_vcm"].fn(
            mode="batch", vcm_target="WRITE_MASTER_SVTSOLL", write_file_path=str(svt_b),
            vin=vin_a, voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert vcm_svt_blk["ok"] is False and vcm_svt_blk["error_code"] == "ERR_VIN_MISMATCH", vcm_svt_blk

        # 10. [P2] vehicle_health_report keeps scan_status and partial_scan consistent (2/10 -> partial + partial_scan=True)
        def _fake_hr_two(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                sg = str(p.get("sgbd") or "").lower()
                if jb == "IDENT" and sg in ("g_cas", "g_motor"):
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "dme_bx8", "FGNR": vin_a}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
            return {"ok": False}
        monkeypatch.setattr(orch.ista_net, "call", _fake_hr_two)
        hr_2 = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.20", include_psdz_ecu_health=False,
        ))
        assert hr_2["ok"] is True and hr_2["scan_status"] == "partial" and hr_2["partial_scan"] is True, hr_2

        # 11. [P2] ediabas_clear_faults returns verified=False when post-clear FS_LESEN still contains stored DTCs!
        clr_dry = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc"], vin=vin_a, voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert clr_dry["ok"] is True
        def _fake_clr_stubborn(cmd, params=None, **kw):
            jb = str((params or {}).get("job") or "").upper()
            if jb == "FS_LESEN":
                return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "KL30B"}]}
            if jb == "FS_LOESCHEN":
                return {"ok": True, "job_status": "OKAY"}
            return {"ok": False}
        monkeypatch.setattr(orch.ista_net, "call", _fake_clr_stubborn)
        clr_live = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc"], vin=vin_a, voltage_v=13.5, rpm=0, dry_run=False, confirm_plan_hash=clr_dry["plan_hash"],
        ))
        assert clr_live["ok"] is False and clr_live["cleared_ok"] == 0, clr_live
        assert clr_live["results"][0]["verified"] is False and clr_live["results"][0]["remaining_dtcs"] == ["8040B9"], clr_live

        # 12. [P2] esys_secure_diagnostics respects dry_run=True on kds_check and live token_request!
        java_live_calls: list[dict] = []
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, params=None, **kw: (java_live_calls.append({"cmd": cmd}) or {"ok": True}))
        kds_dry = json.loads(tools["esys_secure_diagnostics"].fn(action="kds_check", vin=vin_a, dry_run=True))
        assert kds_dry["ok"] is True and kds_dry["dry_run"] is True and kds_dry["live_executed"] is False, kds_dry
        tok_dry = json.loads(tools["esys_secure_diagnostics"].fn(
            action="token_request", vin=vin_a, tal_xml_path="t.xml", svt_ist_xml_path="i.xml", svt_soll_xml_path="s.xml", dry_run=True,
        ))
        assert tok_dry["ok"] is True and tok_dry["dry_run"] is True and tok_dry["live_executed"] is False, tok_dry
        assert len(java_live_calls) == 0, java_live_calls

        # 13 & 14. [P2/P3] ista_vehicle_test rejects unknown scan_mode AND reports ok=False / fault_count=None when FS_LESEN fails!
        vt_bad_mode = json.loads(tools["ista_vehicle_test"].fn(scan_mode="typo_mode"))
        assert vt_bad_mode["ok"] is False and vt_bad_mode["error_code"] == "ERR_INVALID_INPUT", vt_bad_mode
        hr_bad_mode = json.loads(tools["vehicle_health_report"].fn(scan_mode="typo_mode", enet_ip="169.254.1.20"))
        assert hr_bad_mode["ok"] is False and hr_bad_mode["error_code"] == "ERR_INVALID_INPUT", hr_bad_mode

        def _fake_vt_fs_fail(cmd, params=None, **kw):
            jb = str((params or {}).get("job") or "").upper()
            if jb == "IDENT":
                return {"ok": True, "sets": [{"VARIANTE": "bdc"}]}
            if jb == "FS_LESEN":
                return {"ok": False, "error_text": "IFH-0009"}
            return {"ok": False}
        monkeypatch.setattr(orch.ista_net, "call", _fake_vt_fs_fail)
        vt_fail = json.loads(tools["ista_vehicle_test"].fn(sgbd_list=["g_cas"], enet_ip="169.254.1.20", compact=True))
        assert vt_fail["ok"] is False and vt_fail["dtc_reads_ok"] == 0 and vt_fail["dtc_reads_failed"] == 1, vt_fail
        assert vt_fail["ecus"][0]["dtc_read_ok"] is False and vt_fail["ecus"][0]["fault_count"] is None, vt_fail
    finally:
        orch.close()

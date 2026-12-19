from __future__ import annotations

import asyncio
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
from bmw_ai_bridge.cli import main as cli_main
from bmw_ai_bridge.clients.esys_client import (
    ALLOWED_BATCH_COMMANDS,
    ESYS_EXIT_CODES,
    NO_CONNECTION_FLAG_COMMANDS,
    SECURITY_LIFECYCLE_BATCH_COMMANDS,
    EsysClient,
    normalize_gateway_url,
)
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.config import PsdzIdentityConfig, load_config
from bmw_ai_bridge.doctor import run_doctor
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
    F48_CODING_PRESETS,
    F48_ECU_MAP,
    F48_SERVICE_PROCEDURES,
    F48_TELEMETRY_PRESETS,
    F48_UKL2_GROUPS,
    F48_UKL2_PRGS,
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


@pytest.fixture(scope="function")
def cfg(tmp_path):
    """Isolated BridgeConfig with data_dir & bus mutex/state redirected to tmp_path so tests NEVER pollute live host state."""
    c = load_config()
    c.paths.data_dir = tmp_path / "bridge_data"
    c.safety.bus_mutex_name = f"Local\\BmwAiBridge_Pytest_{tmp_path.name}"
    c.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    c.ensure_data_dirs()
    return c


def _sample_f48_fa_xml(path: Path, *, vin: str = "WBXHT3C30G5E48324", type_key: str = "HT33", time_criteria: str = "0316") -> Path:
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa">\n'
        '  <id>1</id>\n'
        '  <ns2:fa>\n'
        f'    <ns2:header createdBy="test" vinLong="{vin}"/>\n'
        f'    <ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="F048" timeCriteria="{time_criteria}" typeKey="{type_key}">\n'
        '      <ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>\n'
        '      <ns2:saCodes><ns2:saCode>249</ns2:saCode><ns2:saCode>5A4</ns2:saCode><ns2:saCode>645</ns2:saCode><ns2:saCode>853</ns2:saCode></ns2:saCodes>\n'
        '    </ns2:standardFA>\n'
        '  </ns2:fa>\n'
        '</faList>\n',
        encoding="utf-8",
    )
    return path


def _create_verified_backup(cfg, vin: str) -> Path:
    from datetime import datetime, timezone

    bdir = cfg.paths.backups_dir / vin / "20261127_120000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = _sample_f48_fa_xml(bdir / "FA.xml", vin=vin)
    svt_file = bdir / "SVT_ist.xml"
    svt_file.write_text('<?xml version="1.0" encoding="UTF-8"?><svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/></ecu></svt>', encoding="utf-8")
    ncd_dir = bdir / "ncds"
    ncd_dir.mkdir(parents=True, exist_ok=True)
    ncd_file = ncd_dir / "0x40_cafd_000017be.ncd"
    ncd_file.write_text("S00A0000000017BE550A1CBB\nS804000000FB\n", encoding="utf-8")
    manifest = {
        "ok": True,
        "vin": vin,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": {"fa_xml": str(fa_file), "svt_ist_xml": str(svt_file), "ncd_0x40_cafd_000017be": str(ncd_file)},
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_0x40_cafd_000017be": sha256_file(ncd_file),
        },
        "ncd_count": 1,
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return bdir


# =============================================================================
# 1. MCP Surface: 40 Tools, 10 Resources, 6 Prompts, ToolAnnotations
# =============================================================================

def test_mcp_server_exposes_40_tools_10_resources_6_prompts_and_annotations(cfg):
    mcp = create_server(cfg)

    async def _inspect():
        tools = await mcp.list_tools()
        resources = await mcp.list_resources()
        templates = await mcp.list_resource_templates()
        prompts = await mcp.list_prompts()
        return tools, resources, templates, prompts

    tools, resources, templates, prompts = asyncio.run(_inspect())
    tool_names = [t.name for t in tools]
    assert len(tool_names) == 40, f"Expected 40 tools, got {len(tool_names)}: {tool_names}"
    assert all(t.annotations is not None for t in tools), "Every MCP tool must have ToolAnnotations"
    assert len(resources) + len(templates) == 10, f"Expected 10 resources, got {len(resources) + len(templates)}"
    assert len(prompts) == 6, f"Expected 6 prompts, got {len(prompts)}"

    for expected in (
        "bridge_doctor", "bridge_setup", "vehicle_discover_enet", "vehicle_connect",
        "vehicle_snapshot_backup", "vehicle_backups_manage", "vehicle_safety_preflight",
        "vehicle_health_report", "vehicle_pre_purchase_audit",
        "esys_read_vcm", "esys_fa_edit", "esys_svt_tal_calculate", "esys_cafd_inspect_search",
        "esys_coding_plan_diff", "esys_fdl_patch_ncd", "esys_diff_compare", "esys_kis_explorer",
        "esys_coding_execute", "esys_tal_execute", "esys_fsc_swt", "esys_ecu_advanced", "esys_secure_diagnostics",
        "ista_vin_decode", "ista_search_documents", "ista_get_document", "ista_wiring_diagram",
        "ista_component_lookup", "ista_torques_and_specs", "ista_fault_lookup",
        "ista_vehicle_test", "ista_calculate_test_plan", "ista_service_functions_list",
        "ista_abl_session", "ista_test_automation_workflow", "ista_measures_plan",
        "ediabas_sgbd_catalog", "ediabas_sgbd_inspect_deep", "ediabas_run_job",
        "ediabas_live_telemetry", "ediabas_clear_faults",
    ):
        assert expected in tool_names

    # Verify static resources & prompt rendering work cleanly
    res_safety = json.loads(mcp._resource_manager._resources["bmw://config/safety"].fn())
    assert res_safety["protect_dme_address_hex"] == "0x12"
    assert res_safety["protect_dme_addresses_hex"] == ["0x12", "0x13"]
    res_platforms = json.loads(mcp._resource_manager._resources["bmw://vehicle/platforms"].fn())
    assert "S18A" in res_platforms["series_to_verbund"].values()
    assert any(e["diag_hex"] == "0x13" for e in res_platforms["universal_ecu_map"])
    res_presets = json.loads(mcp._resource_manager._resources["bmw://vehicle/presets"].fn())
    assert res_presets["service_procedures_count"] == len(ALL_SERVICE_PROCEDURES)
    res_ecus = json.loads(mcp._resource_manager._resources["bmw://vehicle/f48/ecus"].fn())
    assert len(res_ecus["ecus"]) == len(F48_ECU_MAP)
    p_txt = mcp._prompt_manager._prompts["safe_fdl_coding"].fn(vin="WBXHT3C30G5E48324", ecu_diag_hex="0x40", goal="MSA memory")
    assert "confirm_plan_hash" in p_txt and "0x12" in p_txt


# =============================================================================
# 2. SafetyGate: Fail-Closed, DME 0x12 Everywhere, SHA-256 Backup, Plan Hash
# =============================================================================

def test_safety_gate_dme_everywhere_bounds_sha256_and_plan_hash(cfg):
    gate = SafetyGate(cfg)
    vin = "WBXHT3C30G5E48324"

    # Empty / corrupt / tampered backups MUST NOT pass
    vin_dir = cfg.paths.backups_dir / vin
    vin_dir.mkdir(parents=True)
    bad_dir = vin_dir / "20261127_000001"
    bad_dir.mkdir()
    (bad_dir / "golden_manifest.json").write_text('{"ok": false}', encoding="utf-8")
    assert gate.find_latest_backup(vin) is None

    # Create valid SHA-256 backup then verify tamper detection
    bdir = _create_verified_backup(cfg, vin)
    assert gate.find_latest_backup(vin) == bdir
    assert gate.verify_backup_dir(bdir, expected_vin=vin)["ok"] is True

    # Tamper with FA.xml -> SHA-256 mismatch MUST invalidate backup!
    (bdir / "FA.xml").write_text("<tampered/>", encoding="utf-8")
    ver_tampered = gate.verify_backup_dir(bdir, expected_vin=vin)
    assert ver_tampered["ok"] is False and ver_tampered["hash_errors"]
    assert gate.find_latest_backup(vin) is None

    # Restore valid backup
    bdir = _create_verified_backup(cfg, vin)
    assert gate.find_latest_backup(vin) == bdir

    # Voltage upper-bound & NaN/Inf rejection
    assert not gate.evaluate_preflight(risk="flash", vin=vin, voltage_v=138.0, rpm=0).passed
    assert not gate.evaluate_preflight(risk="flash", vin=vin, voltage_v=float("nan"), rpm=0).passed
    assert not gate.evaluate_preflight(risk="flash", vin=vin, voltage_v=float("inf"), rpm=0).passed

    # DME 0x12 MUST be blocked on flash, coding, fsc, AND mutating EDIABAS dme_bx8/g_motor!
    for r in ("flash", "coding", "fsc"):
        pf_dme = gate.evaluate_preflight(risk=r, vin=vin, voltage_v=13.8, rpm=0, target_ecus_hex=["0x12"], allow_dme_flash=False)
        assert not pf_dme.passed, f"DME 0x12 was not blocked on risk={r}"
    pf_ed_dme = gate.evaluate_preflight(
        risk="service_actuation", vin=vin, voltage_v=13.5, rpm=0, target_sgbd="dme_bx8", target_job="EEPROM_SCHREIBEN"
    )
    assert not pf_ed_dme.passed, "Mutating EDIABAS job on dme_bx8 MUST be blocked by DME guard"

    # Safe DME maintenance (`battery_register`) IS permitted with RPM==0 & valid voltage
    pf_batt = gate.evaluate_preflight(
        risk="service_actuation", vin=vin, voltage_v=12.6, rpm=0,
        target_sgbd="dme_bx8", target_job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
    )
    assert pf_batt.passed, f"Unexpected blocker on safe battery_register: {pf_batt.blockers}"

    # service_actuation MUST enforce RPM == 0 unless allow_engine_running=True WITH an approved procedure RPM window
    pf_rpm = gate.evaluate_preflight(risk="service_actuation", vin=vin, voltage_v=13.5, rpm=850, target_sgbd="dsc_i1", target_job="STEUERN_HYDRO_SPUELEN")
    assert not pf_rpm.passed
    pf_rpm_ok = gate.evaluate_preflight(
        risk="service_actuation", vin=vin, voltage_v=13.5, rpm=850, target_sgbd="dme_bx8",
        target_job="STEUERN_ROUTINE", allow_dme_flash=True, allow_engine_running=True,
        engine_running_rpm_window=(500, 1200), vehicle_speed_kmh=0.0, gear_position="P",
        confirm_vehicle_stationary_pn_brake=True,
    )
    assert pf_rpm_ok.passed, pf_rpm_ok.blockers

    # Plan hash verification
    payload = {"op": "tal_execute", "vin": vin}
    ph = gate.register_plan(payload)
    ok_h, _, _ = gate.verify_plan_hash(payload, ph)
    assert ok_h is True
    ok_bad, _, _ = gate.verify_plan_hash(payload, "deadbeef00000000")
    assert ok_bad is False


def test_tool_level_safety_guards_plan_hash_and_ta_classifier(cfg, tmp_path):
    cfg.safety.require_measured_telemetry_for_live_writes = False  # isolate plan_hash checks; live telemetry interlock tested in wave4
    vin = "WBXHT3C30G5E48324"
    bdir = _create_verified_backup(cfg, vin)
    mcp = create_server(cfg)
    tools = mcp._tool_manager._tools

    # 1. Fail-closed TestAutomation JSON classifier
    ro_ta = tmp_path / "ro_ta.json"
    ro_ta.write_text(json.dumps({
        "Name": "ReadOnly",
        "GlobalActions": [{"Name": "ConfigurationChangeAction", "ActionParameters": {}}],
        "VehiclesActions": [{"Actions": [
            {"Name": "VehicleIdentificationAndTestAction", "ActionParameters": {}},
            {"Name": "FinalizeTestAction", "ActionParameters": {}},
        ]}],
    }), encoding="utf-8")
    risk_ro, mexec_ro, _ = classify_test_automation_config(ro_ta)
    assert risk_ro == "read" and mexec_ro is False

    flash_ta = tmp_path / "flash_ta.json"
    flash_ta.write_text(json.dumps({"VehiclesActions": [{"Actions": [{"Name": "ExecuteMeasurePlanAction", "ActionParameters": {}}]}]}), encoding="utf-8")
    assert classify_test_automation_config(flash_ta)[:2] == ("flash", True)

    unknown_ta = tmp_path / "unknown_ta.json"
    unknown_ta.write_text(json.dumps({"VehiclesActions": [{"Actions": [{"Name": "MysteryWriteAction", "ActionParameters": {}}]}]}), encoding="utf-8")
    assert classify_test_automation_config(unknown_ta)[:2] == ("flash", True)

    corrupt_ta = tmp_path / "corrupt.json"
    corrupt_ta.write_text("{broken json", encoding="utf-8")
    assert classify_test_automation_config(corrupt_ta)[:2] == ("flash", True)

    # 2. esys_tal_execute MUST require confirm_plan_hash on dry_run=False
    fake_tal = tmp_path / "TAL.xml"
    fake_tal.write_text("<tal/>", encoding="utf-8")
    dry_res = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(fake_tal), voltage_v=13.8, rpm=0, dry_run=True,
    ))
    assert dry_res["ok"] is True and len(dry_res["plan_hash"]) == 16

    no_hash = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(fake_tal), voltage_v=13.8, rpm=0, dry_run=False,
    ))
    assert no_hash["ok"] is False and no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

    # 3. esys_coding_execute MUST block DME 0x12 by default!
    dme_code = json.loads(tools["esys_coding_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(bdir / "SVT_ist.xml"),
        ecu_diag_hex="0x12", voltage_v=13.5, rpm=0, dry_run=False,
    ))
    assert dme_code["ok"] is False and dme_code["blocked_by_safety"] is True

    # 4. esys_ecu_advanced MUST block -talexecution AND -swtaction (direct and in extra_args)
    for bad_cmd in ("talexecution", "-swtaction"):
        r = json.loads(tools["esys_ecu_advanced"].fn(batch_command=bad_cmd, dry_run=False))
        assert r["ok"] is False and r["blocked_by_safety"] is True
    r_inj = json.loads(tools["esys_ecu_advanced"].fn(batch_command="version", extra_args=["-swtaction"], dry_run=False))
    assert r_inj["ok"] is False and r_inj["blocked_by_safety"] is True

    # 5. ediabas_live_telemetry MUST list presets and reject mutating jobs pre-bus
    pr_list = json.loads(tools["ediabas_live_telemetry"].fn(list_presets=True))
    assert pr_list["ok"] is True and "b48_health" in pr_list["presets"]
    tel_bad = json.loads(tools["ediabas_live_telemetry"].fn(items=[{"sgbd": "dme_bx8", "job": "EEPROM_SCHREIBEN"}]))
    assert tel_bad["ok"] is False and tel_bad["blocked_by_safety"] is True

    # 6. vehicle_backups_manage list, verify, rollback_plan (DME excluded)
    bk_list = json.loads(tools["vehicle_backups_manage"].fn(vin=vin, action="list"))
    assert bk_list["ok"] is True and bk_list["count"] == 1
    rb = json.loads(tools["vehicle_backups_manage"].fn(vin=vin, action="rollback_plan", target_ecus_hex=["0x12", "0x40"]))
    assert rb["ok"] is True and rb["dme_0x12_excluded"] is True
    assert any("0x40" in json.dumps(s) and "0x12" not in json.dumps(s) for s in rb["rollback_steps"])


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
    fake_tal.write_text("<tal/>", encoding="utf-8")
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
# 3. EDIABAS Classifier, Numeric Extractor & BusArbiter
# =============================================================================

def test_ediabas_classifier_and_numeric_extractor():
    for safe in (
        "IDENT", "IDENT_FUNKTIONAL", "FS_LESEN", "FS_LESEN_DETAIL", "STATUS_LESEN",
        "CBS_INFO", "CBS_DATEN_LESEN", "ABGLEICHWERTE_LESEN", "IDENT_IBS",
        "STATUS_CODIERDATEN_TMS_BLOCK_LESEN", "LESEN_ABGLEICHDATEN",
    ):
        assert not is_ediabas_job_mutating(safe), f"False positive on safe job: {safe}"

    for mut in (
        "STEUERN", "STEUERN_ROUTINE", "EEPROM_SCHREIBEN", "FS_LOESCHEN",
        "ADAP_SELEKTIV_LOESCHEN", "CBS_RESET", "ENERGIESPARMODE",
        "STEUERGERAETE_RESET", "UNKNOWN_CUSTOM_JOB",
    ):
        assert is_ediabas_job_mutating(mut), f"Missed mutating job: {mut}"

    fake_volt = {
        "ok": True,
        "sets": [{"STAT_KL30_INFO": "Klemme 30 Spannung", "STAT_KL30_EINH": "1/min", "STAT_KL30_WERT": "13.85"}],
    }
    assert extract_numeric_value(fake_volt, ("KL30", "SPANNUNG")) == 13.85
    only_meta = {"ok": True, "sets": [{"STAT_KL30_INFO": "Klemme 30 Spannung", "STAT_DREHZAHL_EINH": "1/min"}]}
    assert extract_numeric_value(only_meta, ("KL30", "SPANNUNG")) is None


def test_bus_arbiter_monotonic_reentrant_context_and_esys_lock(tmp_path):
    arbiter = VehicleBusArbiter(
        mutex_name=f"Local\\BmwAiBridge_Test_{tmp_path.name}",
        state_file=tmp_path / "bus_state.json",
    )
    # Reentrant same-thread acquisition fails immediately instead of hanging
    with arbiter.acquire("esys", "outer_op", vin="WBXHT3C30G5E48324"):
        assert arbiter.status()["locked"] is True
        with pytest.raises(BusConflictError, match="Reentrant"):
            with arbiter.acquire("ediabas", "inner_op", timeout_s=2.0):
                pass
    assert arbiter.status()["locked"] is False

    # Independent VIN switch clears previous car's voltage/rpm
    arbiter.record_vehicle_context(vin="WBXHT3C30G5E48324", voltage_v=13.5, rpm=0.0, target_ip="169.254.1.2")
    ctx1 = arbiter.get_fresh_context(vin="WBXHT3C30G5E48324")
    assert ctx1["voltage_v"] == 13.5 and ctx1["rpm"] == 0.0
    arbiter.record_vehicle_context(vin="WBA00000000000001")
    ctx2 = arbiter.get_fresh_context(vin="WBA00000000000001")
    assert "voltage_v" not in ctx2 and "rpm" not in ctx2

    # Persistent E-Sys Batch Server connection blocks EDIABAS/ISTA until cleared
    arbiter.set_esys_server_connection(True)
    with pytest.raises(BusConflictError):
        with arbiter.acquire("ediabas", "blocked", timeout_s=0.1):
            pass
    arbiter.set_esys_server_connection(False)


# =============================================================================
# 4. E-Sys Client Configs, XSD Validation, URL Normalization & CLI
# =============================================================================

def test_esys_client_specs_url_norm_and_xsd_validation(cfg, tmp_path):
    assert normalize_gateway_url("169.254.1.5", 6801) == "tcp://169.254.1.5:6801"
    assert normalize_gateway_url("tcp://169.254.1.5:6801", 6801) == "tcp://169.254.1.5:6801"
    assert normalize_gateway_url("169.254.1.5:6801", 6801) == "tcp://169.254.1.5:6801"
    assert "-writeCsrToFile" in NO_CONNECTION_FLAG_COMMANDS
    assert "-printCsrToFile" not in NO_CONNECTION_FLAG_COMMANDS
    assert 5 in ESYS_EXIT_CODES and 6 in ESYS_EXIT_CODES

    client = EsysClient(cfg)
    # ICOM_DCAN uses official port 52410 from Esys.properties
    dcan_lines = "\n".join(client.connection_properties_lines(interface="ICOM_DCAN"))
    assert "tcp://127.0.0.1:52410" in dcan_lines
    vcpi_lines = "\n".join(client.connection_properties_lines(interface="ICOM_VCPI"))
    assert "CONNECTION = icom_vcpi" in vcpi_lines

    # include_connection=False omits CONNECTION/PROJECT in server mode
    exec_srv = client.write_tal_execution_config(
        tal_path=tmp_path / "TAL.xml", fa_path=tmp_path / "FA.xml",
        include_connection=False, out_path=tmp_path / "srv_exec.properties",
    )
    assert "CONNECTION =" not in exec_srv.read_text(encoding="utf-8")

    # Official E-Sys talfilter.xsd validation
    xsd = cfg.paths.esys_home / "doc" / "xsd" / "psdz" / "talfilter.xsd"
    assert xsd.exists()
    f1 = client.build_tal_filter_xml(exclude_ecus_hex=["0x12"], out_path=tmp_path / "f1.xml")
    f2 = client.build_tal_filter_xml(include_ecus_hex=["0x40", "40"], coding_only=True, out_path=tmp_path / "f2.xml")
    jfile = tmp_path / "XsdVal.java"
    jfile.write_text(
        "import java.io.File; import javax.xml.XMLConstants; "
        "import javax.xml.transform.stream.StreamSource; "
        "import javax.xml.validation.SchemaFactory; "
        "public class XsdVal { public static void main(String[] a) throws Exception { "
        "var v = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI).newSchema(new File(a[0])).newValidator(); "
        "for (int i=1;i<a.length;i++) v.validate(new StreamSource(new File(a[i]))); } }",
        encoding="utf-8",
    )
    r = subprocess.run(["java", str(jfile), str(xsd), str(f1), str(f2)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, f"XSD validation failed: {r.stderr}"

    # Live E-Sys -version
    ver = client.run_batch(["-version"], dry_run=False, timeout_s=30)
    assert ver["ok"] is True and "25.10.03" in ver["stdout_tail"]


def test_cli_mutually_exclusive_and_doctor_exit(capsys):
    rc = cli_main(["doctor"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["healthy"] is True and out["ready_full"] is True
    with pytest.raises(SystemExit):
        cli_main(["setup", "--enable-programming", "--disable-programming"])


# =============================================================================
# 5. Live Java PSdZ Worker Integration (patch_ncd, diff_ncd, decode_fa_fp, kis_lookup, FA edit)
# =============================================================================

def test_esys_java_worker_live_patch_ncd_diff_kis_and_fa_edit(cfg, tmp_path, request):
    orch = ExecutionOrchestrator(cfg)
    request.addfinalizer(orch.close)
    mcp = create_server(orchestrator=orch)
    tools = mcp._tool_manager._tools

    # 1. FA edit preserves unqualified <faList>, updates vinLong, AND validates live via PSdZ!
    fa_in = _sample_f48_fa_xml(tmp_path / "FaList.xml", type_key="HT33")
    res_fa = json.loads(tools["esys_fa_edit"].fn(
        fa_xml_path=str(fa_in),
        vin="WBXHT3C30G5E48324",
        set_type_key="HT31",
        add_salapa=["S544"],
        remove_salapa=["645"],
        validate_with_psdz=True,
        write_to_vcm=False,
    ))
    assert res_fa["ok"] is True
    edited_text = Path(res_fa["edited_fa"]).read_text(encoding="utf-8")
    assert "<faList xmlns:fa=" in edited_text
    assert res_fa["psdz_validation"]["ok"] is True
    assert res_fa["psdz_validation"]["valid_b"] is True
    fa_diff = res_fa["psdz_validation"]["fa_diff"]
    added_codes = {x["code"] for x in fa_diff["added_sa"]}
    removed_codes = {x["code"] for x in fa_diff["removed_sa"]}
    assert "544" in added_codes and "645" in removed_codes

    # 2. KIS explorer: universal series -> Baureihenverbund across F/G/U/Neue Klasse!
    for series_code, exp_verbund in (("F48", "F056"), ("G20", "S18A"), ("G70", "G070"), ("U11", "U006"), ("NA0", "NA00")):
        kis_res = json.loads(tools["esys_kis_explorer"].fn(action="list_isteps", series=series_code))
        assert kis_res["ok"] is True and kis_res["baureihenverbund"] == exp_verbund, (
            f"Expected {series_code} -> {exp_verbund}, got {kis_res}"
        )

    # 3. Coding presets list + live offline patch_ncd + diff_ncd + S0/S2 round-trip + pagination!
    pr_res = json.loads(tools["esys_fdl_patch_ncd"].fn(list_presets=True))
    assert pr_res["ok"] is True and len(pr_res["presets"]) == len(F48_CODING_PRESETS)

    # Generate base factory NCD then patch 1 byte & verify diff_ncd catches exact change!
    gen_res = json.loads(tools["esys_cafd_inspect_search"].fn(
        mode="generate_ncd", caf_id="cafd_000017be.caf.085_010_028", fa_xml_path=str(fa_in),
    ))
    assert gen_res["ok"] is True and Path(gen_res["out_ncd_file"]).exists()

    patch_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id="cafd_000017be.caf.085_010_028",
        ncd_file_path=gen_res["out_ncd_file"],
        fa_xml_for_cps=str(fa_in),
        patches=[{"did_hex": "3000", "function_index": 1, "value_hex": "0B"}],
    ))
    assert patch_res["ok"] is True and Path(patch_res["out_ncd_file"]).exists()

    diff_res = json.loads(tools["esys_diff_compare"].fn(
        mode="ncd_vs_ncd",
        caf_id="cafd_000017be.caf.085_010_028",
        ncd_file_a=gen_res["out_ncd_file"],
        ncd_file_b=patch_res["out_ncd_file"],
    ))
    assert diff_res["ok"] is True and diff_res["diff_count"] == 1 and diff_res["matches_target"] is False

    # Verify Motorola S0+S2 round-trip via blocks_spec -> patch_ncd -> deserializeNcd AND fresh patched S2 bytes + require_signed fail-closed!
    java_cli = EsysJavaWorkerClient(cfg)
    try:
        synth_out = tmp_path / "synth_patched.ncd"
        blk_patch = java_cli.call("patch_ncd", {
            "caf": "cafd_000017be.caf.085_010_028",
            "blocks_spec": "0x3000:" + "00" * 64,
            "patches": [{"did_hex": "3000", "function_index": 1, "value_hex": "0B"}],
            "out_ncd_file": str(synth_out),
        })
        assert blk_patch["ok"] is True and synth_out.exists()
        synth_txt = synth_out.read_text(encoding="utf-8")
        assert "S00A0000000017BE550A1CA5" in synth_txt
        rt_dec = java_cli.call("decode_blocks", {
            "target": "cafd_000017be.caf.085_010_028",
            "ncd_file": str(synth_out),
        })
        assert rt_dec["ok"] is True and len(rt_dec["decoded_groups"]) == 1

        # Patch an existing factory NCD and verify Motorola-S reflects the patched value (not stale pre-patch bytes!)
        base_ncd_txt = Path(gen_res["out_ncd_file"]).read_text(encoding="utf-8")
        patched_ncd_txt = Path(patch_res["out_ncd_file"]).read_text(encoding="utf-8")
        assert base_ncd_txt != patched_ncd_txt, "Patched NCD file must differ from base NCD!"

        # require_signed=True with bogus BTLD MUST fail closed without writing unsigned file
        unsig_out = tmp_path / "must_not_write.ncd"
        sig_fail = java_cli.call("patch_ncd", {
            "caf": "cafd_000017be.caf.085_010_028",
            "blocks_spec": "0x3000:" + "00" * 64,
            "patches": [{"did_hex": "3000", "function_index": 1, "value_hex": "0B"}],
            "btld": "btld_ffffffff.btld.001_001_001",
            "require_signed": True,
            "out_ncd_file": str(unsig_out),
        })
        assert sig_fail["ok"] is False and not unsig_out.exists()
    finally:
        java_cli.close()

    # Coding plan diff pagination
    plan_diff = json.loads(tools["esys_coding_plan_diff"].fn(
        fa_xml_a=str(fa_in),
        caf_id="cafd_000017be.caf.085_010_028",
        add_sa=["544"],
        remove_sa=["645"],
        offset=0,
        limit=2,
    ))
    assert plan_diff["ok"] is True and len(plan_diff.get("diff_groups", [])) <= 2


# =============================================================================
# 6. Live ISTA+ 47.6 GB Knowledge Base Integration
# =============================================================================

def test_ista_offline_kb_torques_component_svg_fluids_and_vin(cfg):
    kb = IstaKnowledgeBase(cfg)
    try:
        vin_info = kb.decode_vin_offline("WBXHT3C30G5E48324")
        assert vin_info["ok"] is True and vin_info["type_code_hint"] == "HT3C"
        assert vin_info["model_year"] == 2016 and vin_info["check_digit_valid"] is True
        assert kb.health()["ok"] is True

        # Real AZD torque extraction
        tq = kb.search_torques("spark plug", model_filter="F48", limit=5)
        assert tq["ok"] is True and tq["count"] > 0

        # Real EBO location search
        ebo = kb.search_documents("BDC", info_type="EBO", model_filter="F48", limit=5)
        assert ebo["ok"] is True and ebo["count"] > 0 and any(r["doc_type"] == "EBO" for r in ebo["results"])

        # Component cross-reference + parsed pinouts
        comp = kb.lookup_component("A258", model_filter="F48", limit=5)
        assert comp["ok"] is True and len(comp["wiring_diagrams"]) > 0 and len(comp["parsed_pinout"]) > 0

        # SVG wiring diagram inspection + CSS highlight export (to isolated tmp_path!)
        svg_id = comp["wiring_diagrams"][0]["doc_id"]
        svg = kb.inspect_svg_diagram(svg_id, highlight_ids=["A258"], export_highlighted=True)
        assert svg["ok"] is True and Path(svg["highlighted_svg_path"]).exists()
        ET.parse(svg["highlighted_svg_path"])  # Must be valid XML!

        # Fluids & specs (and verify drivetrain oil isn't hijacked to engine oil)
        fl = kb.search_fluids_and_specs("engine oil", model_filter="F48", limit=5)
        assert fl["ok"] is True and fl["count"] > 0
        fl_trans = kb.search_fluids_and_specs("transmission oil", model_filter="F48", limit=5)
        assert fl_trans["ok"] is True

        # German umlauts preserved & wiring count == len(results)
        uml = kb.search_documents("Kühlmittel", limit=5)
        assert uml["ok"] is True and uml["count"] > 0
        wir = kb.search_wiring_and_pinouts("A258", model_filter="F48", limit=5)
        assert wir["ok"] is True and wir["count"] == len(wir["results"])
        assert "check_digit_scope" in vin_info

        # Quote escaping & fault lookup
        assert kb.get_document('123"456', export_raw=False)["ok"] is False
        dtc = kb.lookup_fault_in_kb("8041B6", limit=5)
        assert dtc["ok"] is True and dtc["fault_decimal"] == "8405430" and dtc["count"] > 0
    finally:
        kb.close()


# =============================================================================
# 7. Live C# .NET 4.8.1 Worker: ABI, All 43 F48 Procedures, Tool32 BEST/2, ENET & TA
# =============================================================================

def test_ista_dotnet_worker_all_43_procedures_best2_tool32_enet_and_ta(cfg, tmp_path):
    ecu_dir = cfg.paths.ediabas_ecu
    for prg in F48_UKL2_PRGS:
        assert (ecu_dir / f"{prg}.prg").exists(), f"Missing F48 .prg: {prg}.prg"
    for grp in F48_UKL2_GROUPS:
        assert (ecu_dir / f"{grp}.grp").exists(), f"Missing F48 .grp: {grp}.grp"

    client = IstaDotNetClient(cfg)
    try:
        assert client.call("ping")["ok"] is True
        init_res = client.call("ediabas_init", {"interface": "ENET"})
        assert init_res["ok"] is True and init_res["set_ecu_path_ok"] is True

        # ENET UDP discovery runs cleanly without crash
        disc = client.call("enet_discover", {"timeout_ms": 400})
        assert disc["ok"] is True and isinstance(disc.get("vehicles"), list)

        # Verify EVERY SINGLE ONE of the 43 F48_SERVICE_PROCEDURES AND F48_TELEMETRY_PRESETS jobs EXIST in real .prg!
        job_cache: dict[str, set[str]] = {}
        for pname, pdef in F48_SERVICE_PROCEDURES.items():
            sgbd = pdef["sgbd"]
            if sgbd not in job_cache:
                cat = client.call("sgbd_catalog", {"inspect_sgbd": sgbd, "job_limit": 500, "limit": 1})
                job_cache[sgbd] = {j.upper() for j in cat.get("jobs", [])}
            assert pdef["job"].upper() in job_cache[sgbd], (
                f"Service procedure '{pname}' references non-existent job '{pdef['job']}' in {sgbd}.prg!"
            )

        for tname, tdef in F48_TELEMETRY_PRESETS.items():
            for item in tdef["items"]:
                sgbd = item["sgbd"]
                if sgbd not in job_cache:
                    cat = client.call("sgbd_catalog", {"inspect_sgbd": sgbd, "job_limit": 500, "limit": 1})
                    job_cache[sgbd] = {j.upper() for j in cat.get("jobs", [])}
                assert item["job"].upper() in job_cache[sgbd], (
                    f"Telemetry preset '{tname}' references non-existent job '{item['job']}' in {sgbd}.prg!"
                )

        # Deep BEST/2 0x90 Job Info & 0x84 Table Directory + path traversal block
        jinfo = client.call("sgbd_inspect_job", {"sgbd": "dme_bx8", "job_filter": "STATUS_MESSWERTE_IBS", "limit": 5})
        assert jinfo["ok"] is True and jinfo["matched_jobs"] >= 1
        jbad = client.call("sgbd_inspect_job", {"sgbd": "..\\dme_bx8", "limit": 5})
        assert jbad["ok"] is False
        tbl_cbs = client.call("sgbd_inspect_table", {"sgbd": "komb25", "table_name": "CBSKENNUNG", "limit": 20})
        assert tbl_cbs["ok"] is True and tbl_cbs["total_rows"] >= 10
        tbl_emf = client.call("sgbd_inspect_table", {"sgbd": "dsc_i1", "table_name": "TAB_EMF_VERFAHREN", "limit": 20})
        assert tbl_emf["ok"] is True and tbl_emf["total_rows"] >= 10

        # Offline DTC lookup (including .grp fallback, 4-digit E-series DTC, and search_all fallback after wrong PRG hint!)
        assert client.call("ediabas_lookup_dtc", {"fault_hex": "8041B6", "sgbd_hint": "bdc"})["count"] > 0
        assert client.call("ediabas_lookup_dtc", {"fault_hex": "140010", "sgbd_hint": "dme_bx8"})["count"] > 0
        assert client.call("ediabas_lookup_dtc", {"fault_hex": "140010", "sgbd_hint": "g_motor"})["count"] > 0
        e_dtc = client.call("ediabas_lookup_dtc", {"fault_hex": "2AAF", "sgbd_hint": "msd80"})
        assert e_dtc["ok"] is True and e_dtc["count"] > 0
        fb_dtc = client.call("ediabas_lookup_dtc", {"fault_hex": "140010", "sgbd_hint": "bdc", "search_all": True})
        assert fb_dtc["ok"] is True and fb_dtc["searched_sgbds"] > 1 and fb_dtc["count"] > 0

        # SQLite PRAGMA write syntax blocked, read-only PRAGMA & scalar REPLACE() allowed, write REPLACE INTO blocked!
        assert client.call("db_query", {"database": "xml", "sql": "PRAGMA query_only(0)"})["ok"] is False
        assert client.call("db_query", {"database": "xml", "sql": "PRAGMA query_only"})["ok"] is True
        rep_ok = client.call("db_query", {"database": "xml", "sql": "SELECT REPLACE('BMW_F48', 'F48', 'G20') AS v"})
        assert rep_ok["ok"] is True and rep_ok["rows"][0]["v"] == "BMW_G20"
        assert client.call("db_query", {"database": "xml", "sql": "REPLACE INTO x VALUES (1)"})["ok"] is False

        # TestAutomation config builder + parser: universal interface aliases, ICOM clean, bogus rejected, nested JSON + 4-digit DTCs!
        ta_missing = client.call("ista_parse_ta_result", {"result_dir": str(tmp_path / "does_not_exist_999")})
        assert ta_missing["ok"] is False and ta_missing["exists"] is False and ta_missing["status"] == "not_found"

        ta_res_dir = tmp_path / "ta_res"
        built = client.call("ista_build_ta_config", {
            "workflow": "vin_ident_and_test",
            "vin": "WBXHT3C30G5E48324",
            "interface": "ETHERNET",
            "out_config_path": str(ta_res_dir / "simulation_config.json"),
            "result_dir": str(ta_res_dir),
        })
        assert built["ok"] is True and (ta_res_dir / "simulation_config.json").exists()
        risk, mexec, _ = classify_test_automation_config(ta_res_dir / "simulation_config.json")
        assert risk == "read" and mexec is False
        ta_empty = client.call("ista_parse_ta_result", {"result_dir": str(ta_res_dir)})
        assert ta_empty["ok"] is True and ta_empty["status"] == "empty" and ta_empty["file_count"] == 0

        # ICOM must NOT set TesterGUI.xVM_VCI_EnetIp; unknown interface must be rejected
        icom_dir = tmp_path / "ta_icom"
        built_icom = client.call("ista_build_ta_config", {
            "workflow": "vin_ident_and_test",
            "vin": "WBXHT3C30G5E48324",
            "interface": "ICOM",
            "enet_ip": "169.254.92.38",
            "result_dir": str(icom_dir),
        })
        assert built_icom["ok"] is True
        icom_txt = (icom_dir / "simulation_config.json").read_text(encoding="utf-8")
        assert '"Value": "icom"' in icom_txt and "xVM_VCI_EnetIp" not in icom_txt
        bad_if = client.call("ista_build_ta_config", {"workflow": "vin_ident_and_test", "interface": "BOGUS_VCI"})
        assert bad_if["ok"] is False

        # Nested JSON report + multiple 4-digit/6-digit DTCs in one text line
        parse_dir = tmp_path / "ta_parse_multi"
        parse_dir.mkdir()
        (parse_dir / "report.json").write_text(json.dumps({
            "Vehicles": [{"ecus": [{"name": "DME"}], "dtcs": [{"code": "2AAF"}]}]
        }), encoding="utf-8")
        (parse_dir / "session.log").write_text("Fault: 0x2AAF and DTC: 0x8041B6 detected\n", encoding="utf-8")
        parsed_multi = client.call("ista_parse_ta_result", {"result_dir": str(parse_dir)})
        assert parsed_multi["ok"] is True and len(parsed_multi["ecus"]) == 1
        found_codes = {d["code"] for d in parsed_multi["dtcs"]}
        assert "2AAF" in found_codes and "8041B6" in found_codes
    finally:
        client.close()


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
    tal_file.write_text("<tal><line id='1'/></tal>", encoding="utf-8")
    dry_t = json.loads(tools["esys_tal_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
        tal_xml_path=str(tal_file), voltage_v=13.8, rpm=0, dry_run=True,
    ))
    assert dry_t["ok"] is True
    tf_txt = Path(dry_t["tal_filter_xml"]).read_text(encoding="utf-8")
    assert ">18<" in tf_txt and ">19<" in tf_txt, f"Expected both DME 0x12 (18) and DME2 0x13 (19) excluded in TAL filter: {tf_txt}"
    ph_t = dry_t["plan_hash"]
    # Mutate TAL.xml on disk after dry_run -> MUST fail with ERR_PLAN_HASH_MISMATCH!
    tal_file.write_text("<tal><line id='1'/><line id='2' ecu='0x12'/></tal>", encoding="utf-8")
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

    # 8. E-Sys client: reject passive DCAN, blank project omits PROJECT=, empty exclude string ignored
    esys_cli = EsysClient(cfg)
    with pytest.raises(ValueError, match="D-CAN"):
        esys_cli.connection_properties_lines(interface="DCAN")
    blank_lines = "\n".join(esys_cli.connection_properties_lines(interface="ETHERNET", project="", vehicle_info=""))
    assert "PROJECT =" not in blank_lines and "VEHICLE_INFO =" not in blank_lines
    f_empty = esys_cli.build_tal_filter_xml(exclude_ecus_hex=[""], out_path=tmp_path / "f_empty.xml")
    assert "ECUFilter" not in f_empty.read_text(encoding="utf-8")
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
# 8. Python <-> Java AND Python <-> C# Command Contract Verification
# =============================================================================

def test_python_java_and_dotnet_command_contracts_100_percent():
    root = Path(__file__).resolve().parents[1]
    pkg_root = root / "src" / "bmw_ai_bridge"
    server_files = [
        pkg_root / "server.py",
        *sorted((pkg_root / "tools").glob("*.py")),
        *sorted((pkg_root / "server_helpers").glob("*.py")),
    ]
    server_src = "\n".join(p.read_text(encoding="utf-8") for p in server_files)
    java_src = (root / "workers" / "esys-java" / "EsysPsdzWorker.java").read_text(encoding="utf-8")
    cs_src = (root / "workers" / "ista-dotnet" / "Program.cs").read_text(encoding="utf-8")

    java_cmds = {
        a or b for a, b in re.findall(r'"([a-z0-9_]+)"\.equals\(cmd\)|case\s+"([a-z0-9_]+)"', java_src)
    }
    py_java_cmds = set(re.findall(r'esys_java\.call\(\s*"([^"]+)"', server_src))
    assert len(py_java_cmds) >= 20, f"Unexpectedly few Python->Java commands scanned: {len(py_java_cmds)}"
    assert not (py_java_cmds - java_cmds), f"Missing Java commands: {py_java_cmds - java_cmds}"

    cs_cmds = set(re.findall(r'case\s+"([a-z0-9_]+)"', cs_src))
    py_cs_cmds = set(re.findall(r'ista_net\.call\(\s*"([^"]+)"', server_src))
    assert len(py_cs_cmds) >= 10, f"Unexpectedly few Python->C# commands scanned: {len(py_cs_cmds)}"
    assert not (py_cs_cmds - cs_cmds), f"Missing C# commands: {py_cs_cmds - cs_cmds}"


def test_doctor_runs_cleanly(cfg):
    doc = run_doctor(cfg)
    assert doc["healthy"] is True and doc["ready_full"] is True
    psdz_check = next(c for c in doc["checks"] if c["name"] == "psdzdata")
    ms = set(psdz_check["detail"]["installed_mainseries"])
    assert len(ms) >= 20 and {"F056", "S18A", "S15A", "G070", "U006", "NA00", "RR21", "K001"}.issubset(ms)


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
        {"dealer_id": "ABC"},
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
    fake_tal.write_text("<tal/>", encoding="utf-8")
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
    spoof_code = json.loads(tools_s["esys_coding_execute"].fn(
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(bdir / "SVT_ist.xml"),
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
        vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(bdir / "SVT_ist.xml"),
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
        input='{"id":"1","cmd":"ping"}\n{"id":"2","cmd":"ediabas_job","params":{"sgbd":"bdc","job":"ENERGIESPARMODE"}}\n{"id":"3","cmd":"shutdown"}\n',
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

    # 6b. ABL execute_abl dry_run builds schema-exact TestAutomation config with InteractionDataAction + SearchAction + GenerateReportAction + plan_hash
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
    assert abl_exec_dry["ok"] is True and abl_exec_dry["classified_risk"] == "service_actuation"
    assert len(abl_exec_dry["plan_hash"]) == 16 and Path(abl_exec_dry["config_path"]).exists()
    abl_cfg_txt = Path(abl_exec_dry["config_path"]).read_text(encoding="utf-8")
    assert "InteractionDataAction" in abl_cfg_txt and "SearchAction" in abl_cfg_txt and "GenerateReportAction" in abl_cfg_txt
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
# 17. Unified ExecutionOrchestrator + Complete Execution Plan Authorization
#     + HMAC-SHA256 Operation-Scoped C# WorkerSafetyGuard
# =============================================================================

def test_unified_orchestrator_and_complete_plan_authorization(cfg, tmp_path):
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    cfg.safety.require_measured_telemetry_for_live_writes = False
    vin = "WBA5R1C07LFH99999"
    bdir = _create_verified_backup(cfg, vin)

    # 1. Shared ExecutionOrchestrator between MCP server and external callers (CLI / future Web UI)
    orch = ExecutionOrchestrator(cfg)
    mcp = create_server(orchestrator=orch)
    tools = mcp._tool_manager._tools

    try:
        # 2. ediabas_clear_faults NOW enforces full two-phase execution plan authorization + voltage/RPM even for non-DME ECUs!
        clr_no_tel = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc", "komb25"], include_info_memory=False, vin=vin, dry_run=True,
        ))
        assert clr_no_tel["ok"] is False and clr_no_tel.get("blocked_by_safety") is True
        clr_dry = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc", "komb25"], include_info_memory=False, vin=vin, voltage_v=13.2, rpm=0, dry_run=True,
        ))
        assert clr_dry["ok"] is True and clr_dry["risk"] == "clear_faults" and len(clr_dry["plan_hash"]) == 16
        assert clr_dry["plan_ttl_seconds"] == 900

        # Empty confirm_plan_hash -> ERR_PLAN_HASH_MISMATCH
        clr_no_hash = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc", "komb25"], include_info_memory=False, vin=vin, voltage_v=13.2, rpm=0, dry_run=False, confirm_plan_hash="",
        ))
        assert clr_no_hash["ok"] is False and clr_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        # Tampering sgbd_list or include_info_memory after dry_run -> ERR_PLAN_HASH_MISMATCH
        clr_tamper = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc", "dme_bx8"], include_info_memory=False, vin=vin,
            voltage_v=13.2, rpm=0, dry_run=False, confirm_plan_hash=clr_dry["plan_hash"],
        ))
        assert clr_tamper["ok"] is False and clr_tamper["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        # 3. Complete parameter-drift & TOCTOU file-tampering protection via ExecutionOrchestrator!
        tal_f = tmp_path / "TAL_orch.xml"
        tal_f.write_text("<tal version='1'/>", encoding="utf-8")
        tal_dry = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), parallel_programming=False, interface="ENET",
            enet_ip="169.254.1.10", voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_dry["ok"] is True and len(tal_dry["plan_hash"]) == 16

        # 3a. Changing transport parameter (enet_ip) or parallel_programming MUST invalidate plan_hash!
        tal_ip_drift = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), parallel_programming=False, interface="ENET",
            enet_ip="169.254.99.99", voltage_v=13.8, rpm=0, dry_run=False, confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_ip_drift["ok"] is False and tal_ip_drift["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        tal_flag_drift = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), parallel_programming=True, interface="ENET",
            enet_ip="169.254.1.10", voltage_v=13.8, rpm=0, dry_run=False, confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_flag_drift["ok"] is False and tal_flag_drift["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        # 3b. Modifying TAL.xml bytes on disk AFTER dry_run (TOCTOU attack) MUST invalidate plan_hash!
        tal_f.write_text("<tal version='2-TAMPERED'/>", encoding="utf-8")
        tal_toctou = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), parallel_programming=False, interface="ENET",
            enet_ip="169.254.1.10", voltage_v=13.8, rpm=0, dry_run=False, confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_toctou["ok"] is False and tal_toctou["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        # 3c. esys_coding_execute transport drift (ENET -> ICOM) MUST invalidate plan_hash!
        code_dry = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(bdir / "SVT_ist.xml"),
            ecu_diag_hex="0x40", interface="ENET", voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert code_dry["ok"] is True
        code_drift = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(bdir / "SVT_ist.xml"),
            ecu_diag_hex="0x40", interface="ICOM", voltage_v=13.5, rpm=0,
            dry_run=False, confirm_plan_hash=code_dry["plan_hash"],
        ))
        assert code_drift["ok"] is False and code_drift["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        # 4. Plan ledger visibility via BOTH shared orchestrator AND vehicle_safety_preflight(action='list_plans'|'revoke_plan')!
        plans_mcp = json.loads(tools["vehicle_safety_preflight"].fn(action="list_plans"))
        plans_orch = orch.list_execution_plans()
        assert plans_mcp["ok"] is True and plans_mcp["count"] == plans_orch["count"]
        hashes_listed = {p["plan_hash"] for p in plans_mcp["plans"]}
        assert clr_dry["plan_hash"] in hashes_listed and code_dry["plan_hash"] in hashes_listed

        # Revoke code_dry plan -> replay with exact original params MUST fail as revoked!
        rev = json.loads(tools["vehicle_safety_preflight"].fn(action="revoke_plan", plan_hash=code_dry["plan_hash"]))
        assert rev["ok"] is True and rev["revoked"] is True
        code_revoked = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(bdir / "SVT_ist.xml"),
            ecu_diag_hex="0x40", interface="ENET", voltage_v=13.5, rpm=0,
            dry_run=False, confirm_plan_hash=code_dry["plan_hash"],
        ))
        assert code_revoked["ok"] is False and code_revoked["error_code"] == "ERR_PLAN_HASH_MISMATCH"
        assert "revoked" in code_revoked["error"].lower()

        # 5. One-shot consumption + replay rejection + risk/VIN mismatch rejection in SafetyGate ledger!
        sample_p = {"op": "test_op", "risk": "coding", "vin": vin}
        ph_once = orch.safety.register_plan(sample_p, risk="coding", vin=vin)
        ok_wrong_risk, _, msg_r = orch.safety.verify_plan_hash(sample_p, ph_once, consume=False, expected_risk="flash", expected_vin=vin)
        assert ok_wrong_risk is False and "risk tier mismatch" in msg_r.lower()
        ok_1, _, _ = orch.safety.verify_plan_hash(sample_p, ph_once, consume=True, expected_risk="coding", expected_vin=vin)
        assert ok_1 is True
        ok_2, _, msg_2 = orch.safety.verify_plan_hash(sample_p, ph_once, consume=True, expected_risk="coding", expected_vin=vin)
        assert ok_2 is False and "already consumed" in msg_2.lower()

        # 6. C# WorkerSafetyGuard HMAC-SHA256 operation-scoped grant verification!
        # Ensure worker is started so we can test raw static token & forged HMAC rejection
        assert orch.ista_net.call("ping")["ok"] is True
        # 6a. Sending raw static _worker_auth WITHOUT valid per-request HMAC _worker_auth_sig MUST be rejected!
        raw_tok_attempt = orch.ista_net.call(
            "ediabas_job",
            {"sgbd": "bdc", "job": "ENERGIESPARMODE", "args": "0x00", "_worker_auth": orch.ista_net._worker_auth_token},
            authorize_write=False,
        )
        assert raw_tok_attempt["ok"] is False and raw_tok_attempt.get("blocked_by_worker_guard") is True

        # 6b. Forged HMAC signature MUST be rejected!
        forged_hmac = orch.ista_net.call(
            "ediabas_job",
            {"sgbd": "bdc", "job": "ENERGIESPARMODE", "args": "0x00", "_worker_auth_sig": "0" * 64, "_worker_plan_hash": "abcd1234abcd1234"},
            authorize_write=False,
        )
        assert forged_hmac["ok"] is False and forged_hmac.get("blocked_by_worker_guard") is True

        # 6c. Valid HMAC grant targeting DME with allow_dme_write=False MUST still be blocked by ERR_WORKER_DME_BLOCKED!
        dme_hmac_blk = orch.ista_net.call(
            "ediabas_job",
            {"sgbd": "dme_bx8", "job": "EEPROM_SCHREIBEN"},
            authorize_write=True,
            allow_dme_write=False,
            plan_hash="abcd1234abcd1234",
        )
        assert dme_hmac_blk["ok"] is False and dme_hmac_blk.get("error_code") == "ERR_WORKER_DME_BLOCKED"
    finally:
        orch.close()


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
        tal_f.write_text("<tal/>", encoding="utf-8")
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
            assert abl_live["ok"] is False and abl_live["error_code"] == "ERR_SAFETY_BLOCKED"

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
                "id": "req_tamper", "cmd": "ediabas_job",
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
                "id": "req_replay", "cmd": "ediabas_job",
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
# 19. Real Coding 2 NCD round-trip + distinct Coding 1 / Coding 2 / Coding 3 detection
# =============================================================================

_CODING2_CAF = "cafd_0000aa23.caf.003_010_003"  # real psdzdata CAFD, <caf version="02.03.00">, mainseries G020
_CODING1_CAF = "cafd_000017be.caf.085_010_028"  # real psdzdata CAFD, <caf version="01.04.00">, F48


def _sample_g20_fa_xml(path: Path) -> Path:
    # Type key 5X11 is present in the G020 FA2FP; VIN carries a valid ISO 3779 check digit (Coding 2 NCDs are VIN-bound).
    path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa">\n'
        '  <id>1</id>\n'
        '  <ns2:fa>\n'
        '    <ns2:header createdBy="test" vinLong="WBA5X110XLFH12345"/>\n'
        '    <ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="G020" timeCriteria="0319" typeKey="5X11">\n'
        '      <ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>\n'
        '      <ns2:saCodes></ns2:saCodes>\n'
        '    </ns2:standardFA>\n'
        '  </ns2:fa>\n'
        '</faList>\n',
        encoding="utf-8",
    )
    return path


def test_real_coding2_ncd_roundtrip_and_coding_generation_detection(cfg, tmp_path):
    cafd_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
    if not (cafd_dir / _CODING2_CAF).exists():
        pytest.skip(f"Real Coding 2 CAFD {_CODING2_CAF} not installed in psdzdata")

    java = EsysJavaWorkerClient(cfg)
    try:
        # 1. inspect_caf distinguishes Coding 1 vs Coding 2 strictly from the CAF schema version
        i1 = java.call("inspect_caf", {"target": _CODING1_CAF})
        i2 = java.call("inspect_caf", {"target": _CODING2_CAF})
        assert i1["coding_generation"] == "coding1" and i1["caf_schema_version"].startswith("01.")
        assert i2["coding_generation"] == "coding2" and i2["caf_schema_version"].startswith("02.")

        # 2. Real PSdZ factory NCD for a Coding 2 CAF (advanced userData, no Coding 1 blocks)
        fa = _sample_g20_fa_xml(tmp_path / "FaG20.xml")
        base = tmp_path / "c2_base.ncd"
        gen = java.call("generate_ncd", {"caf": _CODING2_CAF, "fa_file": str(fa), "out_ncd_file": str(base)})
        assert gen["ok"] is True, gen
        assert gen["caf_coding_generation"] == "coding2" and gen["coding_generation"] == "coding2"
        n0 = gen["ncds"][0]
        assert n0["coding_version"].startswith("02.") and n0["coding_generation"] == "coding2"
        assert n0["coding1_blocks"] == [] and len(n0["advanced_coding_hex"]) >= 2
        # Coding 1 NCD from the F48 CAF is still detected as coding1
        g1 = java.call("generate_ncd", {"caf": _CODING1_CAF, "fa_file": str(_sample_f48_fa_xml(tmp_path / "FaF48.xml"))})
        assert g1["ok"] is True and g1["coding_generation"] == "coding1"

        # 3. patch_fdl on the real Coding 2 NCD -> PSdZ FDL2 re-parse -> toNCD -> exactly 1 function changed
        ncd_to_fdl = java.call("ncd_to_fdl", {"caf": _CODING2_CAF, "ncd_file": str(base)})
        assert "<value>" in (ncd_to_fdl.get("fdl_xml") or "")
        before = re.search(r"<storageInfo>\s*<start>0</start>.*?<interpretation>.*?<value>([0-9A-Fa-f]{2})</value>",
                           ncd_to_fdl["fdl_xml"], re.S)
        assert before, "Expected a uint8 Coding 2 function at storage byte 0"
        old_hex = before.group(1).upper()
        new_hex = f"{(int(old_hex, 16) + 1) & 0xFF:02X}"

        patched = tmp_path / "c2_patched.ncd"
        p = java.call("patch_fdl", {
            "caf": _CODING2_CAF, "ncd_file": str(base), "out_ncd_file": str(patched),
            "patches": [{"did_hex": "1", "function_index": 0, "value_hex": new_hex}],
        })
        assert p["ok"] is True, p
        assert p["coding_mode"] == "advanced_fdl" and p["coding_generation"] == "coding2"
        assert p["applied_patches"][0]["coding_schema"] == "coding23"
        assert p["applied_patches"][0]["old_value_hex"] == old_hex and p["applied_patches"][0]["new_value_hex"] == new_hex
        assert patched.exists()

        d = java.call("diff_ncd", {"caf": _CODING2_CAF, "ncd_file_a": str(base), "ncd_file_b": str(patched)})
        assert d["ok"] is True and d["coding_generation"] == "coding2"
        assert d["diff_count"] == 1, d
        assert d["diffs"][0]["value_a"].upper().endswith(old_hex) and d["diffs"][0]["value_b"].upper().endswith(new_hex)

        # 4. Fail-closed: value wider than ncdDataType=uint8 / storage span is rejected BEFORE touching the NCD
        ovf = java.call("patch_fdl", {
            "caf": _CODING2_CAF, "ncd_file": str(base),
            "patches": [{"did_hex": "1", "function_index": 0, "value_hex": "01" + new_hex}],
        })
        assert ovf["ok"] is False and "uint8" in str(ovf.get("error", ""))

        # 5. Fail-closed: Coding 2 NCD against a Coding 1 CAF is a hard mismatch
        mis = java.call("patch_fdl", {
            "caf": _CODING1_CAF, "ncd_file": str(base),
            "patches": [{"did_hex": "3000", "function_index": 1, "value_hex": "01"}],
        })
        assert mis["ok"] is False and "mismatch" in str(mis.get("error", "")).lower()

        # 6. Coding 3: report honestly whether any caf_V030400 CAFD is installed locally
        has_c3 = any(
            re.search(rb'<caf\b[^>]*\bversion="03\.', f.read_bytes()[:400])
            for f in cafd_dir.glob("cafd_*")
        )
        if not has_c3:
            print("NOTE: no Coding 3 (caf_V030400) CAFDs installed in local psdzdata; Coding 3 live round-trip not exercised.")
    finally:
        java.close()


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
            dry = json.loads(tx["ediabas_run_job"].fn(sgbd="bdc", job="ENERGIESPARMODE", args="0x00", vin=vin,
                                                      voltage_v=13.5, rpm=0, confirm_vehicle_stationary_pn_brake=True, dry_run=True))
            assert dry["ok"] is True and len(dry["plan_hash"]) == 16
            live = json.loads(tx["ediabas_run_job"].fn(sgbd="bdc", job="ENERGIESPARMODE", args="0x00", vin=vin,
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
        proc.stdin.write(json.dumps({"id": "req_tr", "cmd": "ediabas_job", "params": {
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
        input='{"id":"1","cmd":"ediabas_job","params":{"sgbd":"bdc","job":"ENERGIESPARMODE"}}\n{"id":"2","cmd":"shutdown"}\n',
        capture_output=True, text=True, encoding="utf-8", timeout=20, env=env_no_tok,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    msgs = {m.get("id"): m for m in (json.loads(x) for x in direct.stdout.splitlines() if x.strip().startswith("{")) if "id" in m}
    assert msgs["1"]["ok"] is False and msgs["1"].get("blocked_by_worker_guard") is True

    # 8. Live mutating TestAutomation timeout never hard-kills a possibly active ECU procedure (KillProcessTree is strictly read-only!)
    root = Path(__file__).resolve().parents[1]
    ta_src = (root / "workers" / "ista-dotnet" / "Ista" / "IstaOperationBridge.TaRunner.cs").read_text(encoding="utf-8")
    run_ta = ta_src[ta_src.index("public Dictionary<string, object> RunTestAutomation"):ta_src.index("private static string TryExtractResultDirFromConfig")]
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

        # (a) esys_coding_execute (_coding_dry)
        r_cod = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_file), svt_xml_path=str(svt_file), ecu_diag_hex="0x40",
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
        dry_u = orch.execute_guarded(
            spec_u, dry_run=True, voltage_v=13.5, rpm=0,
            dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert dry_u["ok"] is True and len(dry_u["plan_hash"]) == 16
        # Simulate live TestAutomation timeout returning UNKNOWN + process_left_running=True with current PID (still alive!)
        live_u = orch.execute_guarded(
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
        arb2 = VehicleBusArbiter(mutex_name=orch.arbiter._mutex_name, state_file=orch.arbiter._state_file)
        with pytest.raises(BusConflictError, match="unresolved"):
            with arb2.acquire("ediabas", "second_proc_op"):
                pass

        # Cannot clear without operator_verified_ecu_state=True
        c_no = json.loads(tools["vehicle_safety_preflight"].fn(action="clear_unresolved_bus_state", operator_verified_ecu_state=False))
        assert c_no["ok"] is False and c_no["error_code"] == "ERR_VERIFICATION_REQUIRED"

        # Simulate dead PID (9999999) + clean external state -> operator_verified_ecu_state=True clears cleanly
        orch.arbiter.mark_unresolved_operation(
            operation="ta_timeout_op", process_name="TestAutomation.exe", pid=9999999, vin=vin,
        )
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
        svt_rb.write_text('<?xml version="1.0" encoding="UTF-8"?><svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/></ecu></svt>', encoding="utf-8")
        n40 = rb_dir / "ncds" / "ECU_40_BDC_BODY_cafd_000017be.ncd"
        n12 = rb_dir / "ncds" / "ECU_12_DME_BAC2_cafd_00000b0a.ncd"
        n63 = rb_dir / "ncds" / "ECU_63_HU_ENTRYNAV_cafd_00000ded.ncd"
        for nf in (n40, n12, n63):
            nf.write_text("S00A0000000017BE550A1CBB\n", encoding="utf-8")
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
# 22. K+DCAN FTDI/LatencyTimer adapter classification, explicit com_port API,
#     and adapter-vs-architecture decoupling (DCAN + F48/BN2020 must NOT assume E-series)
# =============================================================================

def test_kdcan_adapter_detection_com_port_and_architecture_decoupling(cfg, tmp_path, monkeypatch):
    from bmw_ai_bridge.clients.ista_client import (
        classify_com_port_entry,
        normalize_com_port,
        select_dcan_com_port,
    )
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    # 1. Adapter chipset, FTDI driver, and LatencyTimer classification
    assert normalize_com_port("com4") == "COM4"
    assert normalize_com_port("COM999") == ""
    assert normalize_com_port("169.254.1.1") == ""

    ftdi_good = classify_com_port_entry(
        "COM4", r"\Device\VCP0",
        {"vid": "0403", "pid": "6001", "service": "FTDIBUS", "friendly_name": "USB Serial Port (COM4)", "latency_timer_ms": 1, "pnp_bus": "FTDIBUS"},
    )
    assert ftdi_good["likely_kdcan"] is True and ftdi_good["ftdi_driver_ok"] is True
    assert ftdi_good["chipset"] == "FTDI FT232R" and ftdi_good["latency_ok"] is True and not ftdi_good["warnings"]

    ftdi_slow = classify_com_port_entry(
        "COM5", r"\Device\VCP1",
        {"vid": "0403", "pid": "6001", "service": "FTDIBUS", "friendly_name": "USB Serial Port (COM5)", "latency_timer_ms": 16, "pnp_bus": "FTDIBUS"},
    )
    assert ftdi_slow["likely_kdcan"] is True and ftdi_slow["latency_ok"] is False
    assert any("LatencyTimer" in w for w in ftdi_slow["warnings"])

    bt_port = classify_com_port_entry(
        "COM3", r"\Device\BthModem0",
        {"vid": "", "pid": "", "service": "BthModem", "friendly_name": "Standard Serial over Bluetooth link (COM3)"},
    )
    assert bt_port["likely_kdcan"] is False and bt_port["ftdi_driver_ok"] is False

    ch340 = classify_com_port_entry(
        "COM6", r"\Device\Serial0",
        {"vid": "1A86", "pid": "7523", "service": "CH341SER", "friendly_name": "USB-SERIAL CH340 (COM6)"},
    )
    assert ch340["likely_kdcan"] is False and ch340["ftdi_driver_ok"] is False and any("CH340" in w for w in ch340["warnings"])

    # 2. COM port selection priority: explicit com_port -> deprecated enet_ip='COMx' -> auto-select unique K+DCAN
    assert select_dcan_com_port(com_port="com4", ports=[bt_port, ftdi_good])[0] == "COM4"
    with pytest.raises(ValueError, match="Invalid com_port"):
        select_dcan_com_port(com_port="NOT_A_PORT", ports=[])
    p_dep, notes_dep = select_dcan_com_port(enet_ip="COM7", ports=[])
    assert p_dep == "COM7" and any("Deprecated" in n for n in notes_dep)
    p_auto, notes_auto = select_dcan_com_port(ports=[bt_port, ftdi_good, ch340])
    assert p_auto == "COM4" and any("Auto-selected" in n for n in notes_auto)
    p_amb, notes_amb = select_dcan_com_port(ports=[ftdi_good, ftdi_slow])
    assert p_amb == "" and any("Multiple" in n for n in notes_amb)

    # 3. Explicit com_port in MCP + decoupling DCAN adapter from BN2000_E_SERIES (F48 over DCAN uses BN2020 g_* groups!)
    cfg_d = load_config()
    cfg_d.paths.data_dir = tmp_path / "dcan_data"
    cfg_d.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_d.safety.bus_mutex_name = f"Local\\BmwAiBridge_Dcan_{tmp_path.name}"
    cfg_d.safety.bus_state_file = str(tmp_path / "dcan_bus_state.json")
    orch = ExecutionOrchestrator(cfg_d)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        bad_c = json.loads(tools["vehicle_connect"].fn(interface="DCAN", com_port="INVALID"))
        assert bad_c["ok"] is False and bad_c["error_code"] == "ERR_INVALID_INPUT"

        calls: list[tuple[str, dict]] = []

        def _fake_ista(cmd: str, params: dict | None = None, **kw):
            p = dict(params or {})
            calls.append((cmd, p))
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                sg = str(p.get("sgbd") or "").lower()
                jb = str(p.get("job") or "").upper()
                if sg == "f01" and jb == "IDENT_FUNKTIONAL":
                    return {"ok": True, "sets": [{}]}
                if sg in ("g_cas", "g_motor", "g_kombi") and jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc" if sg == "g_cas" else "dme_bx8", "FGNR": "WBXHT3C30G5E48324"}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
                return {"ok": False, "error": "not simulated"}
            return {"ok": False}

        monkeypatch.setattr(orch.ista_net, "call", _fake_ista)
        monkeypatch.setattr(orch.esys_java, "call", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("PSdZ must not be called over DCAN COM port!")))

        # (a) vehicle_connect with DCAN + com_port='COM4' + series_hint='F48'
        vc = json.loads(tools["vehicle_connect"].fn(interface="DCAN", com_port="COM4", series_hint="F48"))
        assert vc["ok"] is True and vc["com_port"] == "COM4" and vc["enet_ip"] == ""
        assert vc["architecture"] == "BN2020_F_G_I"
        init_call = next(p for c, p in calls if c == "ediabas_init")
        assert init_call["remote_host"] == "COM4"
        probed_sgbds = [p.get("sgbd") for c, p in calls if c == "ediabas_job"]
        assert "g_cas" in probed_sgbds and "d_cas" not in probed_sgbds

        # (b) vehicle_pre_purchase_audit with DCAN + com_port='COM4' + series_hint='F48' (no longer hardcoded to E-series!)
        calls.clear()
        pa = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="DCAN", com_port="COM4", series_hint="F48", include_psdz_forensics=True,
        ))
        assert pa["ok"] is True and pa["com_port"] == "COM4" and pa["architecture"] == "BN2020_F_G_I"
        pa_sgbds = [p.get("sgbd") for c, p in calls if c == "ediabas_job"]
        assert "g_cas" in pa_sgbds and "g_motor" in pa_sgbds and "d_cas" not in pa_sgbds and "d_motor" not in pa_sgbds

        # (c) vehicle_health_report with DCAN + com_port='COM4' + model_filter='F48'
        calls.clear()
        hr = json.loads(tools["vehicle_health_report"].fn(
            interface="DCAN", com_port="COM4", model_filter="F48", include_freeze_frames=False,
        ))
        assert hr["ok"] is True and hr["com_port"] == "COM4" and hr["architecture"] == "BN2020_F_G_I"
        hr_sgbds = [p.get("sgbd") for c, p in calls if c == "ediabas_job"]
        assert "g_cas" in hr_sgbds and "d_cas" not in hr_sgbds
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
    monkeypatch.setattr(esys, "run_batch", lambda *a, **kw: {"ok": False, "exit_code": 2})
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
        r_trav = cli.call("ista_build_ta_config", {"workflow": "vin_lookup_offline", "out_config_path": r"..\..\outside\evil.json"})
        assert r_trav["ok"] is False, r_trav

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
        assert abl_names.index("FinalizeTestAction") < abl_names.index("SearchAction") < abl_names.index("GenerateReportAction") < abl_names.index("ZipResultAction"), abl_names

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
        r_out_root = cli.call("ista_build_ta_config", {"workflow": "vin_lookup_offline", "out_config_path": r"C:\outside_evil.json"})
        assert r_out_root["ok"] is False, r_out_root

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
        monkeypatch.setattr(kb, "_fetch_raw_document", lambda doc_id, source_db="": (sample_svg, "test_db"))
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
    with pytest.raises(ValueError, match="allEcu"):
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

        ncd_out = json.loads(tools["esys_fdl_patch_ncd"].fn(caf_id="000017BE", patches=[{"function_name": "X", "value_hex": "01"}], fa_xml_path=str(svt_modern), out_ncd_file=r"C:\outside.ncd"))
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
        alt_bdir = tmp_path / "bkp_alt_names"
        alt_bdir.mkdir()
        verified_fa = _sample_f48_fa_xml(alt_bdir / "fahrzeugauftrag.xml", vin=vin)
        verified_svt = alt_bdir / "svt_verified.xml"
        verified_svt.write_text(svt_modern.read_text(encoding="utf-8"), encoding="utf-8")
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
            b_nf = tmp_path / f"bkp_no_fallback_{label}"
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


def test_esys_xml_cheatsheets_parser_and_live_trimmed_cafd_patch(cfg, tmp_path, request):
    """End-to-end test for standard E-Sys XML cheat sheets: parser, CAFD-mismatch interlock, and real Java PSdZ trimmed CAFD patching by (did_hex, start, end, mask)."""
    from bmw_ai_bridge.cheatsheets import (
        CheatsheetCatalog,
        extract_cafd_prefix,
        parse_bitmask,
        parse_function_value,
    )

    # 1. Unit checks for CAFD prefix, bitmask, and value classification
    assert extract_cafd_prefix("cafd_000017be.caf.085_010_028") == "000017BE"
    assert extract_cafd_prefix("00000794") == "00000794"
    assert parse_bitmask("00000001b") == ("00000001", 1)
    assert parse_bitmask("11111111b") == ("11111111", 255)
    assert parse_bitmask("0x04") == ("00000100", 4)
    assert parse_function_value("32", byte_len=1) == ("32", "")
    assert parse_function_value("werte=00, 01", byte_len=2) == ("0001", "")
    assert parse_function_value("aktiv", byte_len=1) == ("", "aktiv")
    assert parse_function_value("fade", byte_len=1) == ("", "fade")  # 4-char word != 1-byte hex

    # 2. Spin up server with real Java PSdZ worker and inspect a real writable function in trimmed cafd_000017be.caf.085_010_028
    orch_cs = ExecutionOrchestrator(cfg)
    request.addfinalizer(orch_cs.close)
    mcp = create_server(orchestrator=orch_cs)
    tools = mcp._tool_manager._tools
    real_caf = "cafd_000017be.caf.085_010_028"

    inspect_res = json.loads(tools["esys_cafd_inspect_search"].fn(
        mode="inspect", caf_id=real_caf, did_filter="3000", limit=25,
    ))
    assert inspect_res["ok"] is True, inspect_res
    dgs = inspect_res.get("datagroups") or []
    assert dgs and dgs[0].get("functions"), inspect_res
    # Pick a real 1-byte or masked function from DID 0x3000 (skipping index 0 just in case)
    target_fn = next((f for f in dgs[0]["functions"] if int(f.get("start", -1)) >= 0 and int(f.get("end", -1)) == int(f.get("start", -1)) and int(f.get("mask", 0)) > 0), dgs[0]["functions"][1])
    t_start = int(target_fn["start"])
    t_end = int(target_fn["end"])
    t_mask_bin = str(target_fn.get("mask_bin") or format(int(target_fn["mask"]), "08b")).rstrip("bB")

    # 3. Write standard TokenMaster/Almaretto XML cheatsheet + one corrupt XML to cheatsheets_dir
    cs_dir = cfg.paths.cheatsheets_dir
    cs_dir.mkdir(parents=True, exist_ok=True)
    (cs_dir / "broken.xml").write_text("<FDL><cafd id='000017BE'>UNCLOSED", encoding="utf-8")
    (cs_dir / "Almaretto_Sample.xml").write_text(
        f"""<?xml version="1.0" encoding="utf-8"?>
<FDL>
  <cafd id="000017BE" name="BDC_BODY" author="Almaretto" series="F048,F056">
    <code description="Real Trimmed CAFD Bit-Mask Test">
      <group id="3000">
        <function start="{t_start}" end="{t_end}" comment="TRIMMED_SYMBOLIC_NAME" mask="{t_mask_bin}b">01</function>
      </group>
    </code>
    <code description="Mirror Fold Symbolic Option">
      <group id="3110">
        <function start="1" end="1" comment="ASP_BEIKLAPPEN_BEI_KOMFORTSCHLIESSEN" mask="00000001b">aktiv</function>
      </group>
    </code>
  </cafd>
  <cafd id="00000794" name="FEM_BODY" author="TokenMaster" series="F030">
    <code description="Angel Eyes Brightness 50%">
      <group id="3062">
        <function start="68" end="68" mask="11111111b">32</function>
      </group>
    </code>
  </cafd>
</FDL>
""",
        encoding="utf-8",
    )

    # 4. Browse & search via MCP tool (and verify corrupt XML produced a warning without breaking valid entries)
    ls_res = json.loads(tools["esys_fdl_patch_ncd"].fn(list_cheatsheets=True))
    assert ls_res["ok"] is True and ls_res["total_entries"] == 3 and ls_res["warnings"], ls_res

    srch_f48 = json.loads(tools["esys_fdl_patch_ncd"].fn(search_cheatsheets="trimmed", caf_id=real_caf, cheatsheet_series="F48"))
    assert srch_f48["ok"] is True and srch_f48["matched_count"] == 1, srch_f48
    real_cheat_id = srch_f48["entries"][0]["cheat_id"]
    assert srch_f48["entries"][0]["trimmed_cafd_ready"] is True

    srch_fem = json.loads(tools["esys_fdl_patch_ncd"].fn(search_cheatsheets="angel eyes", cheatsheet_series="F30"))
    assert srch_fem["ok"] is True and srch_fem["matched_count"] == 1, srch_fem
    fem_cheat_id = srch_fem["entries"][0]["cheat_id"]

    # 5. Hard safety interlock: FEM_BODY (00000794) cheat sheet MUST be rejected for BDC_BODY (000017BE) CAFD!
    fa_in = _sample_f48_fa_xml(tmp_path / "cs_f48_fa.xml")
    bad_caf_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_id=fem_cheat_id, fa_xml_path=str(fa_in),
    ))
    assert bad_caf_res["ok"] is False and bad_caf_res["error_code"] == "ERR_CAFD_MISMATCH", bad_caf_res

    # 6. Real end-to-end trimmed CAFD patching via Java PSdZ worker using cheat_id (did_hex + start + end + mask + value_hex)!
    ok_patch = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        cheat_id=real_cheat_id,
        fa_xml_path=str(fa_in),
    ))
    assert ok_patch["ok"] is True, ok_patch
    assert ok_patch["cheatsheet_used"] == real_cheat_id
    assert Path(ok_patch["out_ncd_file"]).exists()
    assert len(ok_patch.get("applied_patches") or []) == 1
    assert int(ok_patch["applied_patches"][0]["start"]) == t_start
    assert int(ok_patch["applied_patches"][0]["end"]) == t_end

    # 7. Resource bmw://vehicle/presets exposes cheatsheets metadata cleanly
    res_fn = mcp._resource_manager._resources["bmw://vehicle/presets"].fn
    res_payload = json.loads(res_fn())
    assert res_payload["cheatsheets"]["total_entries"] == 3

    # 8. AI Cheatsheet Maker: reject path traversal, create new XML entry, enforce overwrite guard, patch real NCD with it, then delete it!
    trav_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Evil Path",
        cheatsheet_file="../evil.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "01"}],
    ))
    assert trav_res["ok"] is False and trav_res["error_code"] == "ERR_INVALID_INPUT", trav_res

    maker_create = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="AI Generated BDC Tweak",
        cheatsheet_ecu="BDC_BODY",
        cheatsheet_series="F048,F056",
        cheatsheet_author="AI-Bridge",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "function_name": "AI_TEST_FN", "value_hex": "01"}],
    ))
    assert maker_create["ok"] is True and maker_create["action"] == "created", maker_create
    ai_cheat_id = maker_create["cheat_id"]
    assert maker_create["entry"]["trimmed_cafd_ready"] is True
    assert "<function" in maker_create["xml_snippet"] and (cs_dir / "ai_custom.xml").exists()

    # Duplicate description without overwrite=True must fail with ERR_ALREADY_EXISTS
    maker_dup = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="AI Generated BDC Tweak",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "00"}],
    ))
    assert maker_dup["ok"] is False and maker_dup["error_code"] == "ERR_ALREADY_EXISTS", maker_dup

    # Overwrite=True succeeds cleanly
    maker_upd = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="AI Generated BDC Tweak",
        cheatsheet_file="ai_custom.xml",
        cheatsheet_overwrite=True,
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "function_name": "AI_TEST_FN", "value_hex": "01"}],
    ))
    assert maker_upd["ok"] is True and maker_upd["action"] == "updated", maker_upd
    ai_cheat_id = maker_upd["cheat_id"]

    # Immediately apply the AI-created cheat code on real trimmed CAFD via Java PSdZ worker!
    ai_patch = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_id=ai_cheat_id, fa_xml_path=str(fa_in),
    ))
    assert ai_patch["ok"] is True and ai_patch["cheatsheet_used"] == ai_cheat_id and Path(ai_patch["out_ncd_file"]).exists(), ai_patch
    assert maker_create["psdz_validated"] is True

    # PRO #1: PSdZ CAFD validation rejects out-of-range offset & oversized value_hex before touching disk
    bad_off = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Invalid Offset Tweak",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": 99999, "end": 99999, "mask": "11111111b", "value_hex": "01"}],
    ))
    assert bad_off["ok"] is False and bad_off["error_code"] == "ERR_CAFD_VALIDATION_FAILED", bad_off
    bad_width = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Oversized Hex Tweak",
        cheatsheet_file="ai_custom.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "AABBCC"}],
    ))
    assert bad_width["ok"] is False and bad_width["error_code"] == "ERR_CAFD_VALIDATION_FAILED", bad_width

    # PRO #2: Reverse-engineer cheat sheet + auto-[UNDO] from real before.ncd vs after.ncd diff, then verify [UNDO] restores bit-exact match!
    gen_base = json.loads(tools["esys_cafd_inspect_search"].fn(
        mode="generate_ncd", caf_id=real_caf, fa_xml_path=str(fa_in),
    ))
    assert gen_base["ok"] is True, gen_base
    before_ncd = gen_base["out_ncd_file"]
    # Pick a value guaranteed different from baseline before_hex
    orig_hex = str(ai_patch["applied_patches"][0].get("before_hex") or "00").upper()
    diff_target_hex = "00" if orig_hex == "01" else "01"
    after_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        ncd_file_path=before_ncd,
        fa_xml_for_cps=str(fa_in),
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": diff_target_hex}],
    ))
    assert after_res["ok"] is True, after_res
    after_ncd = after_res["out_ncd_file"]

    re_maker = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        source_before_ncd_path=before_ncd,
        ncd_file_path=after_ncd,
        cheatsheet_description="Reverse Engineered BDC Tweak",
        cheatsheet_ecu="BDC_BODY",
        cheatsheet_series="F048",
        cheatsheet_file="ai_re.xml",
    ))
    assert re_maker["ok"] is True and re_maker["created_from_diff"] is True and re_maker["psdz_validated"] is True, re_maker
    assert re_maker.get("undo_cheat_id"), re_maker

    # Apply auto-generated [UNDO] cheat code to after_ncd -> must match before_ncd with 0 diffs!
    restored_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        cheat_id=re_maker["undo_cheat_id"],
        ncd_file_path=after_ncd,
        fa_xml_for_cps=str(fa_in),
    ))
    assert restored_res["ok"] is True, restored_res
    verify_restore = json.loads(tools["esys_diff_compare"].fn(
        mode="ncd_vs_ncd", caf_id=real_caf, ncd_file_a=before_ncd, ncd_file_b=restored_res["out_ncd_file"],
    ))
    assert verify_restore["ok"] is True and verify_restore["diff_count"] == 0 and verify_restore["matches_target"] is True, verify_restore

    # PRO #3: preview_only=True returns BEFORE->AFTER review table without writing a persistent .ncd file
    prev_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf,
        cheat_id=re_maker["cheat_id"],
        ncd_file_path=before_ncd,
        preview_only=True,
    ))
    assert prev_res["ok"] is True and prev_res["preview_only"] is True and prev_res["out_ncd_file"] is None, prev_res
    assert len(prev_res.get("review_changes") or []) >= 1 and prev_res["review_changes"][0]["changed"] is True, prev_res

    # PRO #4: cheatsheet_mode='overwrite_file' replaces entire XML file cleanly
    ovf_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True,
        caf_id=real_caf,
        cheatsheet_description="Fresh Single Entry",
        cheatsheet_file="ai_re.xml",
        cheatsheet_mode="overwrite_file",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "01"}],
    ))
    assert ovf_res["ok"] is True and ovf_res["action"] == "overwritten_file", ovf_res
    assert len(CheatsheetCatalog(cs_dir).search(query="Reverse Engineered")["entries"]) == 0

    # PRO #5: Author filter + available_authors + Multi-Apply (cheat_ids=[...]) + Conflict Detection (ERR_CHEATSHEET_CONFLICT)!
    auth_srch = json.loads(tools["esys_fdl_patch_ncd"].fn(cheatsheet_author="Almaretto"))
    assert auth_srch["ok"] is True and auth_srch["matched_count"] >= 2 and "Almaretto" in auth_srch.get("available_authors", []), auth_srch

    # Pick a second distinct 1-byte function in DID 0x3000 (different start byte from t_start)
    second_fn = next(
        f for f in dgs[0]["functions"]
        if int(f.get("start", -1)) >= 0
        and int(f.get("end", -1)) == int(f.get("start", -1))
        and int(f.get("start", -1)) != t_start
        and int(f.get("mask", 0)) > 0
    )
    t2_start = int(second_fn["start"])
    t2_end = int(second_fn["end"])
    t2_mask_bin = str(second_fn.get("mask_bin") or format(int(second_fn["mask"]), "08b")).rstrip("bB")

    cs_a = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Multi Tweak A",
        cheatsheet_file="multi_test.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "01"}],
    ))
    cs_b = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Multi Tweak B",
        cheatsheet_file="multi_test.xml",
        patches=[{"did_hex": "3000", "start": t2_start, "end": t2_end, "mask": f"{t2_mask_bin}b", "value_hex": "01"}],
    ))
    cs_conflict = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Conflicting Tweak A",
        cheatsheet_file="multi_test.xml",
        patches=[{"did_hex": "3000", "start": t_start, "end": t_end, "mask": f"{t_mask_bin}b", "value_hex": "00"}],
    ))
    assert cs_a["ok"] and cs_b["ok"] and cs_conflict["ok"]

    # Conflicting pair must fail-closed with ERR_CHEATSHEET_CONFLICT
    conf_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_ids=[cs_a["cheat_id"], cs_conflict["cheat_id"]], ncd_file_path=before_ncd,
    ))
    assert conf_res["ok"] is False and conf_res["error_code"] == "ERR_CHEATSHEET_CONFLICT" and conf_res.get("conflicts"), conf_res

    # Non-conflicting pair succeeds in BOTH preview_only=True and real NCD write (2 applied patches in one NCD!)
    multi_prev = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_ids=[cs_a["cheat_id"], cs_b["cheat_id"]], ncd_file_path=before_ncd, preview_only=True,
    ))
    assert multi_prev["ok"] is True and multi_prev["preview_only"] is True and len(multi_prev["review_changes"]) == 2, multi_prev
    assert multi_prev["cheatsheets_used"] == [cs_a["cheat_id"], cs_b["cheat_id"]]

    multi_apply = json.loads(tools["esys_fdl_patch_ncd"].fn(
        caf_id=real_caf, cheat_ids=[cs_a["cheat_id"], cs_b["cheat_id"]], ncd_file_path=before_ncd, fa_xml_for_cps=str(fa_in),
    ))
    assert multi_apply["ok"] is True and Path(multi_apply["out_ncd_file"]).exists() and len(multi_apply["applied_patches"]) == 2, multi_apply

    # Delete the AI-created cheat code cleanly
    del_res = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=ai_cheat_id))
    assert del_res["ok"] is True and del_res["deleted_cheat_id"] == ai_cheat_id, del_res
    assert CheatsheetCatalog(cs_dir).get(ai_cheat_id) is None

    # PRO #6: Self-audit regressions: exact duplicate-description delete, multi-0x hex, zero mask rejection, non-contiguous bitmask check, and standalone cheatsheet_ecu search
    from bmw_ai_bridge.cheatsheets import _normalize_hex_bytes, validate_and_enrich_patches_with_caf
    assert _normalize_hex_bytes("0x00, 0x01") == "0001"
    assert _normalize_hex_bytes("0x0A, 0xFF") == "0AFF"

    # Zero mask rejected by maker
    zero_mask_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
        save_cheatsheet=True, caf_id=real_caf, cheatsheet_description="Zero Mask Bad",
        cheatsheet_file="multi_test.xml", validate_with_psdz=False,
        patches=[{"did_hex": "3000", "start": 1, "end": 1, "mask": "00000000b", "value_hex": "01"}],
    ))
    assert zero_mask_res["ok"] is False and zero_mask_res["error_code"] == "ERR_INVALID_INPUT", zero_mask_res

    # Non-contiguous bitmask (0xA0 = 10100000b, shift=5): 0x02<<5 = 0x40 sets bit outside 0xA0 -> rejected; 0x05<<5 = 0xA0 -> accepted
    _, nc_errs_bad = validate_and_enrich_patches_with_caf(
        [{"did_hex": "3000", "start": 1, "end": 1, "mask": "10100000b", "value_hex": "02"}],
        {"0X3000": {"did_hex": "0x3000", "name": "TEST", "functions": [{"name": ".", "start": 1, "end": 1, "mask": 0xA0, "mask_bin": "10100000"}]}},
    )
    assert nc_errs_bad, "Expected non-contiguous mask violation for 0x02 under 0xA0"
    _, nc_errs_ok = validate_and_enrich_patches_with_caf(
        [{"did_hex": "3000", "start": 1, "end": 1, "mask": "10100000b", "value_hex": "05"}],
        {"0X3000": {"did_hex": "0x3000", "name": "TEST", "functions": [{"name": ".", "start": 1, "end": 1, "mask": 0xA0, "mask_bin": "10100000"}]}},
    )
    assert not nc_errs_ok, nc_errs_ok

    # Duplicate description delete removes ONLY the exact target cheat_id (even inside nested <category>)
    (cs_dir / "dup_del.xml").write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<FDL>
  <cafd id="000017BE" name="BDC_BODY" series="F048">
    <category name="Lighting">
      <code description="Same Name">
        <group id="3000"><function start="1" end="1" mask="00000001b">01</function></group>
      </code>
      <code description="Same Name">
        <group id="3000"><function start="2" end="2" mask="00000001b">00</function></group>
      </code>
    </category>
  </cafd>
</FDL>
""",
        encoding="utf-8",
    )
    dup_entries = [e for e in CheatsheetCatalog(cs_dir).load_all()[0] if e.source_file == "dup_del.xml"]
    assert len(dup_entries) == 2
    del_second = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=dup_entries[1].cheat_id))
    assert del_second["ok"] is True, del_second
    rem_entries = [e for e in CheatsheetCatalog(cs_dir).load_all()[0] if e.source_file == "dup_del.xml"]
    assert len(rem_entries) == 1 and rem_entries[0].cheat_id == dup_entries[0].cheat_id, rem_entries

    # Standalone cheatsheet_ecu search works without list_cheatsheets=True
    ecu_srch = json.loads(tools["esys_fdl_patch_ncd"].fn(cheatsheet_ecu="FEM_BODY"))
    assert ecu_srch["ok"] is True and ecu_srch["matched_count"] >= 1, ecu_srch

    # 9. Verify production data/cheatsheets/ bundle (packetpilot/bmw-f + OpenCAFDMap community sheets) loads cleanly when present
    prod_cs_dir = load_config().paths.cheatsheets_dir
    if prod_cs_dir.exists() and any(prod_cs_dir.glob("*.xml")):
        prod_entries, prod_files, _ = CheatsheetCatalog(prod_cs_dir).load_all()
        assert len(prod_files) >= 23 and len(prod_entries) >= 2800, (len(prod_files), len(prod_entries))


def test_opencafdmap_untrimming_symbolic_patch_and_sa_tables(cfg, tmp_path, monkeypatch):
    """Verifies OpenCAFDMap untrimming, layout_hash matching, provenance flags, symbolic FDL resolution, and offline SA/FA tables."""
    import gzip

    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore, compute_layout_hash, norm_mask_bin
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    # 1. Build synthetic OpenCAFDMap directory inside isolated tmp cfg.paths.opencafdmap_dir
    ocm_dir = cfg.paths.opencafdmap_dir
    (ocm_dir / "untrimmed" / "bmw").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "untrimmed" / "transferred").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "names").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "data" / "fa").mkdir(parents=True, exist_ok=True)

    # Trimmed CAFD fixture matching two datagroups
    dg_3000_fns = [
        {
            "index": 0, "name": ".", "start": 0, "end": 0, "mask": 1, "mask_bin": "00000001b",
            "options": [
                {"name": ".", "value_hex": "00"},
                {"name": ".", "value_hex": "01", "series_rules": {"G020": "SA5AC"}},
            ],
        },
        {
            "index": 1, "name": ".", "start": 1, "end": 1, "mask": 255, "mask_bin": "11111111b",
            "options": [{"name": ".", "value_hex": "00"}, {"name": ".", "value_hex": "01"}],
        },
    ]
    dg_3221_fns = [
        {
            "index": 0, "name": ".", "start": 9, "end": 9, "mask": 255, "mask_bin": "11111111b",
            "options": [{"name": ".", "value_hex": "00"}, {"name": ".", "value_hex": "01"}],
        },
        # Deliberate duplicate symbolic name target in another byte to test ambiguity guard
        {
            "index": 1, "name": ".", "start": 10, "end": 10, "mask": 255, "mask_bin": "11111111b",
            "options": [{"name": ".", "value_hex": "00"}, {"name": ".", "value_hex": "01"}],
        },
    ]
    lhash_3000 = compute_layout_hash(dg_3000_fns)
    lhash_3221 = compute_layout_hash(dg_3221_fns)
    assert len(lhash_3000) == 16 and norm_mask_bin(1) == "00000001b"
    # Bare 8-bit binary masks from XML cheatsheets (no trailing 'b') MUST parse as binary, NOT 32-bit hex!
    assert norm_mask_bin("01000000") == "01000000b" and norm_mask_bin("10000000") == "10000000b"

    # BMW official untrimmed for 000017BE group 3000 (verified=True)
    bmw_tsv = "\n".join([
        "# kind\taddress\tlayout_hash\tstart\tend\tmask\tvalue_hex\tname",
        f"G\t3000\t{lhash_3000}\t\t\t\t\tAnzeige_Konfiguration",
        f"F\t3000\t{lhash_3000}\t0\t0\t00000001b\t\tBC_DIGITAL_V",
        f"V\t3000\t{lhash_3000}\t0\t0\t00000001b\t00\tnicht_aktiv",
        f"V\t3000\t{lhash_3000}\t0\t0\t00000001b\t01\taktiv",
    ]) + "\n"
    with gzip.open(ocm_dir / "untrimmed" / "bmw" / "000017BE.tsv.gz", "wt", encoding="utf-8") as f:
        f.write(bmw_tsv)

    # Transferred (unverified=False) for 000017BE group 3000 byte 1 and ambiguous duplicate in 3221
    tr_tsv = "\n".join([
        "# kind\taddress\tlayout_hash\tstart\tend\tmask\tvalue_hex\tname",
        f"G\t3221\t{lhash_3221}\t\t\t\t\tPfFesMaster",
        f"F\t3000\t{lhash_3000}\t1\t1\t11111111b\t\tTRANSFERRED_PARAM",
        f"F\t3221\t{lhash_3221}\t9\t9\t11111111b\t\tDUP_PARAM",
        f"F\t3221\t{lhash_3221}\t10\t10\t11111111b\t\tDUP_PARAM",
    ]) + "\n"
    with gzip.open(ocm_dir / "untrimmed" / "transferred" / "000017BE.tsv.gz", "wt", encoding="utf-8") as f:
        f.write(tr_tsv)

    # Community TSV override (highest priority, verified=True) + offline SA/typekey/series/ECU tables
    (ocm_dir / "names" / "BDC_TEST.tsv").write_text(
        "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment\n"
        "000017BE\t3221\t9\t9\t11111111b\t\t\tSport+ mode note\n",
        encoding="utf-8",
    )
    (ocm_dir / "data" / "sa_titles.tsv").write_text("code\ttitle\n5AC\tHigh-beam assistant\n8KA\tOil service interval\n", encoding="utf-8")
    (ocm_dir / "data" / "ecu_cafd.tsv").write_text("BDC_BODY\t000017BE\n", encoding="utf-8")
    with gzip.open(ocm_dir / "data" / "fa" / "series.tsv.gz", "wt", encoding="utf-8") as f:
        f.write("series\tkind\tcodes\nF048\tSA\t5AC 8KA\n")
    with gzip.open(ocm_dir / "data" / "fa" / "typekeys.tsv.gz", "wt", encoding="utf-8") as f:
        f.write("typekey\tmain_series\tseries\tmodel\tbody\tmarket\tdrive\tengine\nHT31\tF045\tF48\tX1 xDrive20i\tSAV\tEUR\tALLR\tB48M\n")

    # 2. Wire MCP server with stubbed Java inspect_caf / patch_ncd / diff_ncd / decode_fa_fp
    orch = ExecutionOrchestrator(cfg)
    captured_patch_req: list[dict] = []

    def _fake_java(cmd, params=None, **kw):
        params = params or {}
        if cmd == "inspect_caf":
            return {
                "ok": True,
                "caf_id": "000017BE",
                "is_trimmed": True,
                "datagroups": [
                    {"did_hex": "0x3000", "address": "3000", "name": ".", "functions": [dict(x) for x in dg_3000_fns]},
                    {"did_hex": "0x3221", "address": "3221", "name": ".", "functions": [dict(x) for x in dg_3221_fns]},
                ],
            }
        if cmd == "patch_ncd":
            captured_patch_req.append(dict(params))
            p0 = params["patches"][0]
            return {
                "ok": True,
                "out_ncd_file": params.get("out_ncd_file"),
                "applied_patches": [{
                    "did_hex": p0["did_hex"],
                    "start": p0["start"],
                    "end": p0["end"],
                    "mask_bin": p0["mask"],
                    "function": ".",
                    "before_hex": "00",
                    "before_option": ".",
                    "after_hex": p0["value_hex"],
                    "after_option": ".",
                }],
            }
        if cmd == "diff_ncd":
            return {
                "ok": True,
                "caf": "cafd_000017be.caf.085_010_117",
                "diffs": [{
                    "did_hex": "0x3000",
                    "datagroup": ".",
                    "function_name": ".",
                    "start": 0,
                    "end": 0,
                    "mask_bin": "00000001b",
                    "value_a_hex": "00",
                    "option_a": ".",
                    "value_b_hex": "01",
                    "option_b": ".",
                }],
            }
        if cmd == "decode_fa_fp":
            return {"ok": True, "valid": True, "valid_b": True, "sa_codes": ["5AC"]}
        return {"ok": True}

    monkeypatch.setattr(orch.esys_java, "call", _fake_java)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # 3. esys_cafd_inspect_search untrims BEFORE query filtering + annotates SA coding rules!
        insp_hit = json.loads(tools["esys_cafd_inspect_search"].fn(
            caf_id="cafd_000017be.caf.085_010_117", query="BC_DIGITAL_V",
        ))
        assert insp_hit["ok"] is True and insp_hit["total_matches"] == 1, insp_hit
        dg0 = insp_hit["datagroups"][0]
        fn0 = dg0["functions"][0]
        assert dg0["name"] == "Anzeige_Konfiguration" and dg0["name_verified"] is True
        assert fn0["name"] == "BC_DIGITAL_V" and fn0["name_source"] == "bmw_untrimmed" and fn0["name_verified"] is True
        assert fn0["options"][1]["name"] == "aktiv"
        assert fn0["options"][1]["rule_sa_titles"]["SA5AC"] == "High-beam assistant"
        assert insp_hit["opencafdmap"]["ecu_names"] == ["BDC_BODY"]

        # Transferred names MUST be flagged name_verified=False!
        insp_tr = json.loads(tools["esys_cafd_inspect_search"].fn(
            caf_id="cafd_000017be.caf.085_010_117", query="TRANSFERRED_PARAM",
        ))
        assert insp_tr["ok"] is True and insp_tr["total_matches"] == 1
        assert insp_tr["datagroups"][0]["functions"][0]["name_source"] == "transferred"
        assert insp_tr["datagroups"][0]["functions"][0]["name_verified"] is False

        # untrim=False preserves raw trimmed '.' names (query won't match untrimmed name)
        insp_raw = json.loads(tools["esys_cafd_inspect_search"].fn(
            caf_id="cafd_000017be.caf.085_010_117", query="BC_DIGITAL_V", untrim=False,
        ))
        assert insp_raw["ok"] is True and insp_raw["total_matches"] == 0

        # 4. esys_fdl_patch_ncd resolves symbolic function_name + option_name="aktiv" -> coords + value_hex="01"
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00\x01")
        prev_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_117",
            ncd_file_path=str(base_ncd),
            patches=[{"function_name": "BC_DIGITAL_V", "option_name": "aktiv"}],
            preview_only=True,
        ))
        assert prev_res["ok"] is True and prev_res["preview_only"] is True, prev_res
        sent_p = captured_patch_req[-1]["patches"][0]
        assert sent_p["did_hex"] == "0x3000" and sent_p["start"] == 0 and sent_p["end"] == 0 and sent_p["value_hex"] == "01"
        assert "option_name" not in sent_p and "function_name" not in sent_p
        assert prev_res["review_changes"][0]["function"] == "BC_DIGITAL_V"
        assert prev_res["review_changes"][0]["before_option"] == "nicht_aktiv"
        assert prev_res["review_changes"][0]["after_option"] == "aktiv"

        # Ambiguous symbolic function_name MUST fail closed with ERR_AMBIGUOUS_PATCH
        ambig_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_117",
            ncd_file_path=str(base_ncd),
            patches=[{"function_name": "DUP_PARAM", "value_hex": "01"}],
            preview_only=True,
        ))
        assert ambig_res["ok"] is False and ambig_res["error_code"] == "ERR_AMBIGUOUS_PATCH", ambig_res

        # 5. esys_diff_compare untrims diff_ncd rows
        ncd_b = tmp_path / "b.ncd"
        ncd_b.write_bytes(b"\x01\x01")
        diff_out = json.loads(tools["esys_diff_compare"].fn(
            mode="ncd_vs_ncd", caf_id="cafd_000017be.caf.085_010_117",
            ncd_file_a=str(base_ncd), ncd_file_b=str(ncd_b),
        ))
        assert diff_out["ok"] is True
        d0 = diff_out["diffs"][0]
        assert d0["datagroup"] == "Anzeige_Konfiguration" and d0["function_name"] == "BC_DIGITAL_V"
        assert d0["option_a"] == "nicht_aktiv" and d0["option_b"] == "aktiv"

        # 6. esys_fa_edit attaches offline SA titles, typekey decode & series compatibility warning
        fa_p = tmp_path / "FA_ocm.xml"
        fa_p.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<faList xmlns="http://bmw.com/2005/psdz.data.fa">'
            '<id name="FA"/><header vinLong="WBXHT3C30G5E48324"/>'
            '<standardFA series="F048" typeKey="HT31" timeCriteria="0716" colourCode="0300" fabricCode="KCSW">'
            '<saCodes><saCode>5AC</saCode></saCodes>'
            '</standardFA></faList>',
            encoding="utf-8",
        )
        fa_edit_res = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(fa_p), add_salapa=["9ZZ"], validate_with_psdz=True,
        ))
        assert fa_edit_res["ok"] is True, fa_edit_res
        ocm_fa = fa_edit_res["opencafdmap_fa"]
        assert ocm_fa["sa_titles"]["5AC"]["title"] == "High-beam assistant"
        assert ocm_fa["typekey_info"]["model"] == "X1 xDrive20i"
        assert any("9ZZ" in w for w in ocm_fa["series_sa_warnings"])
    finally:
        orch.close()

    # 7. Verify production data/opencafdmap/ bundle loads cleanly when present
    prod_ocm = OpenCafdMapStore(load_config().paths.opencafdmap_dir)
    if prod_ocm.available:
        s = prod_ocm.summary()
        assert s["bmw_untrimmed_cafds"] >= 200 and s["transferred_cafds"] >= 300, s
        assert s["sa_titles_count"] >= 5000 and s["typekeys_count"] >= 8000, s
        assert prod_ocm.lookup_sa("5AC")["title"] == "High-beam assistant"
        assert "BDC_BODY3" in prod_ocm.lookup_ecu_for_cafd("cafd_00007083.caf.034_085_012")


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
        code_bypass = json.loads(tools["esys_coding_execute"].fn(
            vin="", fa_xml_path=str(fa_foreign), svt_xml_path=str(bdir / "SVT_ist.xml"),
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


def test_ai_ergonomics_compact_payloads_and_clean_snippets(cfg, tmp_path, monkeypatch):
    """Verifies AI-ergonomics optimizations: clean ISTA snippets, compact doctor/generate_ncd/fa_edit/sgbd_catalog/inspect, and diff group_name untrimming."""
    from bmw_ai_bridge.clients.ista_kb import _strip_xml_readable
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    # 1. _strip_xml_readable strips SVG <style> CSS blocks and truncated trailing open XML tags
    dirty_svg = (
        '<svg><title>Wash/wipe system</title>'
        '<style>a:link {fill: #339900;} .cunit {font-family:Arial;}</style>'
        '<text>A258 BDC</text><tf:SIMPLE_TEXTFRAGMENT xml:space="preserve'
    )
    clean_txt = _strip_xml_readable(dirty_svg)
    assert "Wash/wipe system" in clean_txt and "A258 BDC" in clean_txt
    assert "font-family" not in clean_txt and "#339900" not in clean_txt and "SIMPLE_TEXTFRAGMENT" not in clean_txt, clean_txt

    # 2. Compact bridge_doctor, compact generate_ncd, max_options_per_fn, compact sgbd_catalog, and review_changes mask_hex fallback
    orch = ExecutionOrchestrator(cfg)

    def _fake_java(cmd, params=None, **kw):
        if cmd == "generate_ncd":
            return {
                "ok": True,
                "out_ncd_file": params.get("out_ncd_file"),
                "ncds": [{"valid": True, "signed": False, "coding1_blocks": [{"did": i, "hex": "00" * 64} for i in range(80)]}],
            }
        if cmd == "inspect_caf":
            return {
                "ok": True,
                "caf_id": "000017BE",
                "datagroups": [{
                    "did_hex": "0x3000", "name": ".",
                    "functions": [{
                        "index": 0, "name": "TEST_MANY_OPTS", "start": 0, "end": 0, "mask": 255, "mask_bin": "11111111b",
                        "options": [{"name": f"wert_{i:02d}", "value_hex": f"{i:02X}"} for i in range(40)],
                    }],
                }],
            }
        if cmd == "decode_fa_fp":
            return {"ok": True, "valid": True, "valid_b": True, "criteria_by_category": {"CATEGORY_0": [1], "CATEGORY_1": [2]}}
        if cmd == "patch_ncd":
            return {
                "ok": True,
                "applied_patches": [{"did_hex": "0x3056", "start": 0, "end": 0, "mask_hex": "0x80", "function": "F1", "before_hex": "01", "after_hex": "00"}],
            }
        return {"ok": True}

    monkeypatch.setattr(orch.esys_java, "call", _fake_java)
    monkeypatch.setattr(
        orch.ista_net, "call",
        lambda cmd, params=None, **kw: {
            "ok": True, "total_prg_count": 1433, "matches": [{"sgbd": f"m{i}"} for i in range(50)],
            "inspected_sgbd": "bdc", "jobs": ["STATUS_LESEN"],
        },
    )
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        doc_c = json.loads(tools["bridge_doctor"].fn(compact=True))
        assert doc_c["ok"] is True and "checks_ok" in doc_c and "checks" not in doc_c, doc_c

        fa_p = tmp_path / "fa_erg.xml"
        fa_p.write_text('<faList><header vinLong="WBXHT3C30G5E48324"/><standardFA series="F048" typeKey="HT33"/></faList>', encoding="utf-8")
        gen_c = json.loads(tools["esys_cafd_inspect_search"].fn(mode="generate_ncd", caf_id="cafd_000017be.caf.085_010_117", fa_xml_path=str(fa_p)))
        assert gen_c["ok"] is True and gen_c["block_count"] == 80 and "coding1_blocks" not in gen_c["ncds"][0], gen_c

        insp_c = json.loads(tools["esys_cafd_inspect_search"].fn(caf_id="cafd_000017be.caf.085_010_117", max_options_per_fn=5))
        fn0 = insp_c["datagroups"][0]["functions"][0]
        assert len(fn0["options"]) == 5 and fn0["options_total"] == 40 and fn0["options_truncated"] is True, fn0

        fa_ed = json.loads(tools["esys_fa_edit"].fn(fa_xml_path=str(fa_p), add_salapa=["544"]))
        assert fa_ed["ok"] is True and "criteria_by_category" not in fa_ed["psdz_validation"] and fa_ed["psdz_validation"]["criteria_category_count"] == 2

        sgbd_c = json.loads(tools["ediabas_sgbd_catalog"].fn(inspect_sgbd="bdc"))
        assert sgbd_c["ok"] is True and "matches" not in sgbd_c and sgbd_c["inspected_sgbd"] == "bdc", sgbd_c

        ncd_p = tmp_path / "b.ncd"
        ncd_p.write_bytes(b"\x01")
        prev_r = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.085_010_117", ncd_file_path=str(ncd_p),
            patches=[{"did_hex": "0x3056", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "00"}], preview_only=True,
        ))
        assert prev_r["review_changes"][0]["mask"] == "0x80", prev_r

        # 3. OpenCAFDMap enrich_diff_result untrims `group_name` (used by diff_fa_coding)
        prod_ocm = OpenCafdMapStore(load_config().paths.opencafdmap_dir)
        if prod_ocm.available:
            fake_diff = {"ok": True, "diff_groups": [{"did_hex": "0x3023", "group_name": ".", "diff_functions": []}]}
            prod_ocm.enrich_diff_result("cafd_000017be.caf.085_010_117", fake_diff)
            assert fake_diff["diff_groups"][0]["group_name"] != ".", fake_diff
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
                    return {"ok": True, "sets": [{"BETRIEBSSTUNDEN": 1000, "EINH": "h"}]}  # 20000/1000 = 20 km/h (in 18..24 warning zone!)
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


def test_wave9_p0_motion_interlock_and_ai_ux_fixes(cfg, tmp_path, monkeypatch):
    """P0 standstill interlock across ALL mutating risks (incl. flash with RPM=0 at 45 km/h in D) + AI-UX fixes."""
    import copy
    from bmw_ai_bridge.cheatsheets import CheatsheetCatalog
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.safety import SafetyGate
    from bmw_ai_bridge.server import create_server

    cfg_local = copy.deepcopy(cfg)
    cfg_local.paths.data_dir = tmp_path / "data"
    cfg_local.safety.require_golden_backup = False
    cfg_local.safety.require_measured_telemetry_for_live_writes = False
    for d in (cfg_local.paths.exports_dir, cfg_local.paths.backups_dir, cfg_local.paths.audit_dir, cfg_local.paths.cheatsheets_dir):
        d.mkdir(parents=True, exist_ok=True)

    vin = "WBXHT3C30G5E48324"
    gate = SafetyGate(cfg_local)

    # 1. [P0] Moving vehicle (45 km/h, gear D, RPM=0) MUST be blocked for ALL mutating risks!
    for r in ("flash", "coding", "fsc", "security_lifecycle", "clear_faults", "service_actuation"):
        pf_both = gate.evaluate_preflight(
            risk=r, vin=vin, voltage_v=13.8, rpm=0,
            vehicle_speed_kmh=45.0, gear_position="D",
            target_ecus_hex=["0x40"], register_plan=False,
        )
        assert pf_both.passed is False, (r, pf_both)
        assert any("45.0 km/h" in b for b in pf_both.blockers), (r, pf_both.blockers)
        assert any("Park/Neutral" in b for b in pf_both.blockers), (r, pf_both.blockers)

        pf_spd_only = gate.evaluate_preflight(
            risk=r, vin=vin, voltage_v=13.8, rpm=0,
            vehicle_speed_kmh=45.0, gear_position="P",
            target_ecus_hex=["0x40"], register_plan=False,
        )
        assert pf_spd_only.passed is False, (r, pf_spd_only)

        pf_gear_only = gate.evaluate_preflight(
            risk=r, vin=vin, voltage_v=13.8, rpm=0,
            vehicle_speed_kmh=0.0, gear_position="D",
            target_ecus_hex=["0x40"], register_plan=False,
        )
        assert pf_gear_only.passed is False, (r, pf_gear_only)

        pf_stat = gate.evaluate_preflight(
            risk=r, vin=vin, voltage_v=13.8, rpm=0,
            vehicle_speed_kmh=0.0, gear_position="P",
            target_ecus_hex=["0x40"], register_plan=False,
        )
        assert pf_stat.passed is True, (r, pf_stat)

    # read_only telemetry while driving MUST remain allowed
    pf_ro = gate.evaluate_preflight(
        risk="read_only", vin=vin, voltage_v=14.2, rpm=2200,
        vehicle_speed_kmh=45.0, gear_position="D", register_plan=False,
    )
    assert pf_ro.passed is True, pf_ro

    # 2-5. AI-UX fixes via MCP tools
    orch = ExecutionOrchestrator(cfg_local)
    try:
        mcp = create_server(cfg_local, orchestrator=orch)
        tools = mcp._tool_manager._tools

        # (2) esys_fa_edit includes post-edit edited_standard_fa + source_vs_edited_note
        fa_p = tmp_path / "src_fa.xml"
        fa_p.write_text(
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa">'
            f'<fa:header vinLong="{vin}"/><fa:standardFA series="F048" typeKey="HT33" timeCriteria="0316" colourCode="0668" fabricCode="LCSW">'
            f'<fa:saCodes><fa:saCode>249</fa:saCode><fa:saCode>853</fa:saCode></fa:saCodes>'
            f'</fa:standardFA></fa:fa>',
            encoding="utf-8",
        )
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, params=None, **kw: (
                {
                    "ok": True,
                    "valid": True,
                    "valid_b": True,
                    "standard_fa": {"sa_codes": ["249", "853"]},
                    "standard_fa_b": {"sa_codes": ["249", "6CP"]},
                    "fa_diff": {"added_sa": [{"code": "6CP"}], "removed_sa": [{"code": "853"}]},
                }
                if cmd == "decode_fa_fp"
                else {
                    "ok": True,
                    "caf": "cafd_00007083-025_001_001",
                    "datagroups": [
                        {
                            "did_hex": "0x3000",
                            "name": "TestGrp",
                            "functions": [
                                {
                                    "index": 0,
                                    "name": "SPORT_MODE",
                                    "start": 0,
                                    "end": 0,
                                    "mask": 1,
                                    "mask_hex": "0x01",
                                    "options": [
                                        {
                                            "name": "aktiv",
                                            "value_hex": "01",
                                            "series_rules": {"G020": "very_long_xpath_rule_1", "G021": "very_long_xpath_rule_2"},
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ),
        )
        fa_res = json.loads(tools["esys_fa_edit"].fn(fa_xml_path=str(fa_p), add_salapa=["6CP"], remove_salapa=["853"]))
        assert fa_res["ok"] is True
        assert fa_res["edited_standard_fa"]["sa_codes"] == ["249", "6CP"], fa_res
        assert "source_vs_edited_note" in fa_res["psdz_validation"], fa_res

        # (3) esys_cafd_inspect_search strips series_rules by default and preserves when include_series_rules=True
        caf_compact = json.loads(tools["esys_cafd_inspect_search"].fn(caf_id="cafd_00007083.caf.025_001_001", query="SPORT", untrim=False))
        opt_c = caf_compact["datagroups"][0]["functions"][0]["options"][0]
        assert "series_rules" not in opt_c and opt_c["series_rules_count"] == 2, opt_c

        caf_full = json.loads(tools["esys_cafd_inspect_search"].fn(caf_id="cafd_00007083.caf.025_001_001", query="SPORT", untrim=False, include_series_rules=True))
        opt_f = caf_full["datagroups"][0]["functions"][0]["options"][0]
        assert "series_rules" in opt_f and opt_f["series_rules"]["G020"] == "very_long_xpath_rule_1", opt_f

        # (4) CheatsheetCatalog.delete_entry auto-removes empty custom XML file when last entry is deleted
        solo_xml = cfg_local.paths.cheatsheets_dir / "solo_custom.xml"
        solo_xml.write_text(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<FDL><cafd id="000017BE" name="BDC_BODY"><code description="Solo Code">'
            '<group id="3056"><function start="10" end="10" mask="11111111b">00</function></group>'
            '</code></cafd></FDL>',
            encoding="utf-8",
        )
        cat = CheatsheetCatalog(cfg_local.paths.cheatsheets_dir)
        solo_entries = cat.load_all()[0]
        assert len(solo_entries) == 1
        del_out = cat.delete_entry(solo_entries[0].cheat_id)
        assert del_out["ok"] is True and del_out["remaining_entries_in_file"] == 0 and del_out["file_removed"] is True, del_out
        assert not solo_xml.exists()

        # (5) [P1] esys_coding_execute & esys_tal_execute MUST block SVT XML belonging to another VIN (both svt_xml_path & svt_soll_xml_path, explicit vin & arbiter ctx.vin)
        vin_b = "WBA5R1C07LFH99999"
        svt_a = tmp_path / "svt_a.xml"
        svt_b = tmp_path / "svt_b.xml"
        tal_p = tmp_path / "tal.xml"
        svt_a.write_text(f'<svt><vin>{vin}</vin><standardSVT><ecu><ecuIdentifier><diagAddress>40</diagAddress></ecuIdentifier></ecu></standardSVT></svt>', encoding="utf-8")
        svt_b.write_text(f'<svt><vin>{vin_b}</vin><standardSVT><ecu><ecuIdentifier><diagAddress>40</diagAddress></ecuIdentifier></ecu></standardSVT></svt>', encoding="utf-8")
        tal_p.write_text('<tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>', encoding="utf-8")
        esys_calls: list[list[str]] = []
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: (esys_calls.append(list(args)) or {"ok": True, "dry_run": True}))

        # Coding with foreign svt_xml_path
        cd_svt_bad = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_b), ecu_diag_hex="0x40",
            voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert cd_svt_bad["ok"] is False and cd_svt_bad["error_code"] == "ERR_VIN_MISMATCH" and cd_svt_bad.get("blocked_by_safety") is True, cd_svt_bad
        assert not cd_svt_bad.get("plan_registered")

        # Coding with matching svt_xml_path but foreign svt_soll_xml_path
        cd_soll_bad = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_a), svt_soll_xml_path=str(svt_b),
            ecu_diag_hex="0x40", voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert cd_soll_bad["ok"] is False and cd_soll_bad["error_code"] == "ERR_VIN_MISMATCH", cd_soll_bad

        # TAL execute with foreign svt_soll_xml_path (explicit vin)
        tal_svt_bad = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, tal_xml_path=str(tal_p), fa_xml_path=str(fa_p), svt_soll_xml_path=str(svt_b),
            voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_svt_bad["ok"] is False and tal_svt_bad["error_code"] == "ERR_VIN_MISMATCH" and tal_svt_bad.get("blocked_by_safety") is True, tal_svt_bad
        assert not tal_svt_bad.get("plan_registered")

        # TAL execute with vin="" (resolved from live arbiter ctx) and FA without VIN, but foreign svt_soll_xml_path
        fa_novin = tmp_path / "fa_novin.xml"
        fa_novin.write_text(
            '<fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa"><fa:header/><fa:standardFA series="F048" typeKey="HT33"/></fa:fa>',
            encoding="utf-8",
        )
        orch.arbiter.record_vehicle_context(vin=vin, voltage_v=13.8, rpm=0, telemetry_source="live_ediabas", vehicle_speed_kmh=0.0, gear_position="P")
        tal_ctx_bad = json.loads(tools["esys_tal_execute"].fn(
            vin="", tal_xml_path=str(tal_p), fa_xml_path=str(fa_novin), svt_soll_xml_path=str(svt_b),
            voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_ctx_bad["ok"] is False and tal_ctx_bad["error_code"] == "ERR_VIN_MISMATCH", tal_ctx_bad
        assert len(esys_calls) == 0, f"E-Sys batch must NEVER be invoked on SVT VIN mismatch: {esys_calls}"

        # Matching VIN in FA + SVT passes dry_run cleanly
        tal_ok = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, tal_xml_path=str(tal_p), fa_xml_path=str(fa_p), svt_soll_xml_path=str(svt_a),
            voltage_v=13.8, rpm=0, dry_run=True,
        ))
        assert tal_ok["ok"] is True and tal_ok.get("plan_registered") is True, tal_ok
    finally:
        orch.close()


def test_wave10_opencafdmap_write_and_cheatsheet_synergy(cfg, tmp_path, monkeypatch):
    """Wave 10: Writable OpenCAFDMap (`my_names.tsv`), versioned TSVs, verified/unverified precedence,
    bidirectional XML cheatsheet fallback, and full OpenCAFDMap <-> Cheat Maker synergy."""
    import copy
    import gzip

    from bmw_ai_bridge.opencafdmap import (
        OpenCafdMapStore,
        compute_layout_hash,
        extract_cafd_version,
        version_matches_spec,
    )
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    # 1. Version parser & matcher unit checks
    assert extract_cafd_version("cafd_00007083.caf.031_020_010") == (31, 20, 10)
    assert extract_cafd_version("00007083") is None
    assert version_matches_spec((62, 10, 106), "062_010_106") is True
    assert version_matches_spec((62, 10, 107), "062_010_106") is False
    assert version_matches_spec((65, 1, 0), "062-") is True
    assert version_matches_spec((50, 1, 0), "062-") is False
    assert version_matches_spec((52, 0, 0), "-052") is True
    assert version_matches_spec((55, 0, 0), "052-061") is True
    assert version_matches_spec(None, "062-") is False  # fail-safe when version unknown

    # 2. Isolated OpenCAFDMap + Cheatsheets sandbox under tmp_path/data
    ocm_root = tmp_path / "data" / "opencafdmap"
    (ocm_root / "untrimmed" / "bmw").mkdir(parents=True, exist_ok=True)
    (ocm_root / "names" / "versioned").mkdir(parents=True, exist_ok=True)
    cs_dir = tmp_path / "data" / "cheatsheets"
    cs_dir.mkdir(parents=True, exist_ok=True)

    # Synthetic trimmed CAFD structure (2 datagroups: 0x3023 with 2 functions, 0x3221 with 1 function + SYSTEM block 0x3FFF)
    base_fns_3023 = [
        {"index": 0, "name": ".", "start": 10, "end": 10, "mask": 1, "mask_bin": "00000001b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_01", "value_hex": "01"}]},
        {"index": 1, "name": ".", "start": 11, "end": 11, "mask": 255, "mask_bin": "11111111b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_01", "value_hex": "01"}]},
    ]
    base_fns_3221 = [
        {"index": 0, "name": ".", "start": 9, "end": 9, "mask": 255, "mask_bin": "11111111b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_02", "value_hex": "02"}]},
        {"index": 1, "name": ".", "start": 12, "end": 12, "mask": 255, "mask_bin": "11111111b", "options": [{"name": "wert_00", "value_hex": "00"}, {"name": "wert_02", "value_hex": "02"}]},
    ]
    lhash_3023 = compute_layout_hash(base_fns_3023)

    # Seed official BMW untrimmed for 0x3023 start=10 (verified=True), leave start=11 and 0x3221 start=9 trimmed '.'
    bmw_tsv = (
        f"G\t3023\t{lhash_3023}\t\t\t\t\tTcMaster\n"
        f"F\t3023\t{lhash_3023}\t10\t10\t00000001b\t\tTC_MSA_MEMORY\n"
        f"V\t3023\t{lhash_3023}\t10\t10\t00000001b\t00\tnicht_aktiv\n"
        f"V\t3023\t{lhash_3023}\t10\t10\t00000001b\t01\taktiv\n"
    )
    with gzip.open(ocm_root / "untrimmed" / "bmw" / "000017BE.tsv.gz", "wt", encoding="utf-8") as gz:
        gz.write(bmw_tsv)

    # Seed community versioned TSV for 0x3221 start=9 only for versions 080-
    (ocm_root / "names" / "versioned" / "BDC_BODY.tsv").write_text(
        "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment\tversions\n"
        "000017BE\t3221\t9\t9\t11111111b\t\tFES_NEW_V80_NAME\tNew layout from v080\t080-\n",
        encoding="utf-8",
    )

    store = OpenCafdMapStore(ocm_root, cheatsheets_dir=cs_dir)

    # Check versioned matching: v085 matches 080-, v062 does NOT
    tbl = store.get_table("000017BE")
    assert tbl is not None
    assert tbl.resolve_function("3221", "", 9, 9, "11111111b", caf_version=(85, 10, 28)).name == "FES_NEW_V80_NAME"
    assert tbl.resolve_function("3221", "", 9, 9, "11111111b", caf_version=(62, 10, 112)) is None

    # Save unverified RE hypothesis for trimmed 0x3023 start=11 + comment provenance required
    with pytest.raises(ValueError, match="comment"):
        store.save_custom_names("000017BE", [{"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "name": "MY_HYP", "comment": ""}])

    res_hyp = store.save_custom_names(
        "cafd_000017be.caf.062_010_112",
        [
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "name": "AI_RE_SECRET_PARAM", "comment": "BimmerCode diff", "verified": False},
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "value_hex": "01", "name": "secret_aktiv", "comment": "BimmerCode diff", "verified": False},
        ],
    )
    assert res_hyp["ok"] is True and res_hyp["saved_count"] == 2
    assert store.my_names_path.is_file()
    tsv_txt = store.my_names_path.read_text(encoding="utf-8")
    assert "[unverified]" in tsv_txt and "AI_RE_SECRET_PARAM" in tsv_txt

    # Verify reload worked immediately: inspect enrichment resolves AI_RE_SECRET_PARAM with verified=False
    fake_payload = {
        "ok": True,
        "caf_id": "cafd_000017be.caf.062_010_112",
        "datagroups": [{"did_hex": "0x3023", "name": ".", "functions": copy.deepcopy(base_fns_3023)}],
    }
    store.enrich_caf_payload("cafd_000017be.caf.062_010_112", fake_payload)
    fn0, fn1 = fake_payload["datagroups"][0]["functions"]
    assert fn0["name"] == "TC_MSA_MEMORY" and fn0["name_source"] == "bmw_untrimmed" and fn0["name_verified"] is True
    assert fn1["name"] == "AI_RE_SECRET_PARAM" and fn1["name_source"] == "local_re_hypothesis" and fn1["name_verified"] is False
    assert fn1["options"][1]["name"] == "secret_aktiv" and fn1["options"][1]["name_verified"] is False

    # Official verified BMW name protection: attempting to overwrite TC_MSA_MEMORY without force_override_verified is skipped!
    caf_struct = {"caf_id": "cafd_000017be.caf.062_010_112", "datagroups": [{"did_hex": "0x3023", "name": ".", "functions": copy.deepcopy(base_fns_3023)}]}
    res_conflict = store.save_custom_names(
        "cafd_000017be.caf.062_010_112",
        [{"did_hex": "0x3023", "start": 10, "end": 10, "mask": "00000001b", "name": "WRONG_GUESS", "comment": "bad guess", "verified": False}],
        caf_structure=caf_struct,
        force_override_verified=False,
    )
    assert res_conflict["saved_count"] == 0 and len(res_conflict["skipped_verified_conflicts"]) == 1
    assert res_conflict["skipped_verified_conflicts"][0]["existing_official_name"] == "TC_MSA_MEMORY"

    # Delete custom names -> my_names.tsv auto-removed when empty!
    del_res = store.delete_custom_names(
        "000017BE",
        [
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b"},
            {"did_hex": "0x3023", "start": 11, "end": 11, "mask": "11111111b", "value_hex": "01"},
        ],
    )
    assert del_res["ok"] is True and del_res["deleted_count"] == 2 and del_res["file_removed"] is True
    assert not store.my_names_path.exists()

    # 3. Full MCP server wiring tests (40 tools intact + save_name / list_custom_names / delete_name + Cheat Maker synergy!)
    cfg_local = copy.deepcopy(cfg)
    cfg_local.paths.data_dir = tmp_path / "data"
    cfg_local.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    orch = ExecutionOrchestrator(cfg_local)
    try:
        mcp = create_server(cfg_local, orchestrator=orch)
        tools = mcp._tool_manager._tools
        # Exact 40 tools preserved!
        assert len(tools) == 40, f"Expected 40 MCP tools, got {len(tools)}"

        def _fake_java_call(cmd, params=None, timeout_s=60.0):
            params = params or {}
            if cmd == "inspect_caf":
                df = str(params.get("did_filter") or "").upper().removeprefix("0X")
                dgs = [
                    {"did_hex": "0x3023", "name": ".", "datagroup_class": "DATA", "functions": copy.deepcopy(base_fns_3023)},
                    {"did_hex": "0x3221", "name": ".", "datagroup_class": "DATA", "functions": copy.deepcopy(base_fns_3221)},
                    {"did_hex": "0x3FFF", "name": "SIGNATURE", "datagroup_class": "SYSTEM", "functions": [{"index": 0, "name": ".", "start": 0, "end": 3, "mask": 255, "mask_bin": "11111111b"}]},
                ]
                if df:
                    dgs = [d for d in dgs if d["did_hex"].upper().removeprefix("0X") == df]
                return {"ok": True, "caf_id": params.get("target"), "datagroups": dgs}
            if cmd == "patch_ncd":
                applied = []
                for p in params.get("patches") or []:
                    applied.append({
                        "did_hex": p.get("did_hex"),
                        "start": p.get("start"),
                        "end": p.get("end"),
                        "mask": p.get("mask"),
                        "function": ".",  # Simulate trimmed PSdZ returning '.'
                        "before_hex": "00",
                        "after_hex": p.get("value_hex", "01"),
                    })
                return {"ok": True, "applied_patches": applied}
            return {"ok": True}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java_call)

        # (a) mode='save_name' blocks SYSTEM/SIGNATURE datagroups!
        sys_blk = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="save_name",
            caf_id="cafd_000017be.caf.062_010_112",
            name_entries=[{"did_hex": "0x3FFF", "start": 0, "end": 3, "mask": "11111111b", "name": "BAD_SYS", "comment": "attempt"}],
        ))
        assert sys_blk["ok"] is False and sys_blk["error_code"] == "ERR_CAFD_VALIDATION_FAILED", sys_blk

        # (b) mode='save_name' blocks verified BMW official name overwrite unless force_override_verified=True!
        ver_blk = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="save_name",
            caf_id="cafd_000017be.caf.062_010_112",
            name_entries=[{"did_hex": "0x3023", "start": 10, "end": 10, "mask": "00000001b", "name": "OVERWRITE_ATTEMPT", "comment": "guess", "verified": False}],
        ))
        assert ver_blk["ok"] is False and ver_blk["error_code"] == "ERR_VERIFIED_NAME_CONFLICT", ver_blk

        # (c) mode='save_name' succeeds on trimmed parameter, immediately visible via mode='inspect' & mode='list_custom_names'!
        sv_ok = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="save_name",
            caf_id="cafd_000017be.caf.062_010_112",
            name_entries=[
                {"did_hex": "0x3023", "start": 11, "name": "DISCOVERED_BLINK_PARAM", "comment": "RE from NCD diff", "verified": False},
                {"did_hex": "0x3023", "start": 11, "value_hex": "01", "name": "blink_aktiv", "comment": "RE from NCD diff", "verified": False},
            ],
        ))
        assert sv_ok["ok"] is True and sv_ok["psdz_validated"] is True and sv_ok["saved_count"] == 2, sv_ok

        lst_ok = json.loads(tools["esys_cafd_inspect_search"].fn(mode="list_custom_names", caf_id="000017BE"))
        assert lst_ok["ok"] is True and lst_ok["matched_count"] == 2, lst_ok

        insp_after = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="inspect", caf_id="cafd_000017be.caf.062_010_112", query="DISCOVERED_BLINK_PARAM",
        ))
        assert insp_after["ok"] is True and insp_after["function_count"] == 1
        found_fn = insp_after["datagroups"][0]["functions"][0]
        assert found_fn["name"] == "DISCOVERED_BLINK_PARAM" and found_fn["name_source"] == "local_re_hypothesis" and found_fn["name_verified"] is False

        # (d) Cheat Maker (`save_cheatsheet=True`) now resolves SYMBOLIC OpenCAFDMap names (both BMW official AND newly saved!) + enriches [UNDO] + also_save_ocm_names!
        fake_ncd = tmp_path / "base.ncd"
        fake_ncd.write_bytes(b"\x00" * 16)
        cs_save = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.062_010_112",
            save_cheatsheet=True,
            cheatsheet_description="Symbolic Combo Cheat",
            cheatsheet_file="wave10_test.xml",
            ncd_file_path=str(fake_ncd),
            generate_undo_cheatsheet=True,
            also_save_ocm_names=True,
            ocm_name_verified=False,
            ocm_name_comment="Verified in Wave10 test",
            patches=[
                {"function_name": "TC_MSA_MEMORY", "option_name": "aktiv"},  # Symbolic from bmw_untrimmed!
                {"function_name": "DISCOVERED_BLINK_PARAM", "option_name": "blink_aktiv"},  # Symbolic from my_names.tsv!
                {"did_hex": "0x3221", "start": 12, "end": 12, "mask": "11111111b", "value_hex": "02", "function_name": "BRAND_NEW_CS_PARAM", "option_name": "mode_two"},
            ],
        ))
        assert cs_save["ok"] is True and cs_save["psdz_validated"] is True, cs_save
        saved_patches = cs_save["entry"]["patches"]
        saved_fn_names = {p["function_name"] for p in saved_patches}
        assert {"TC_MSA_MEMORY", "DISCOVERED_BLINK_PARAM", "BRAND_NEW_CS_PARAM"} == saved_fn_names, saved_patches
        # [UNDO] entry ALSO has untrimmed function names despite Java returning '.'!
        undo_fn_names = {p["function_name"] for p in cs_save["undo_entry"]["patches"]}
        assert {"TC_MSA_MEMORY", "DISCOVERED_BLINK_PARAM", "BRAND_NEW_CS_PARAM"} == undo_fn_names, cs_save["undo_entry"]
        # also_save_ocm_names skipped TC_MSA_MEMORY (verified official) and exported BRAND_NEW_CS_PARAM!
        assert any(r["name"] == "BRAND_NEW_CS_PARAM" for r in cs_save.get("ocm_names_saved") or []), cs_save
        assert any(r["existing_official_name"] == "TC_MSA_MEMORY" for r in cs_save.get("ocm_names_skipped_verified") or []), cs_save

        # (e) Bidirectional XML cheatsheet fallback: delete BRAND_NEW_CS_PARAM from my_names.tsv -> inspect STILL resolves it from wave10_test.xml (`cheatsheet_xml`)!
        del_ocm = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="delete_name",
            caf_id="000017BE",
            name_entries=[
                {"did_hex": "0x3221", "start": 12, "end": 12, "mask": "11111111b"},
                {"did_hex": "0x3221", "start": 12, "end": 12, "mask": "11111111b", "value_hex": "02"},
            ],
        ))
        assert del_ocm["ok"] is True and del_ocm["deleted_count"] == 2, del_ocm
        insp_xml_fb = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="inspect", caf_id="cafd_000017be.caf.062_010_112", query="BRAND_NEW_CS_PARAM",
        ))
        assert insp_xml_fb["ok"] is True and insp_xml_fb["function_count"] == 1, insp_xml_fb
        fb_fn = insp_xml_fb["datagroups"][0]["functions"][0]
        assert fb_fn["name"] == "BRAND_NEW_CS_PARAM" and fb_fn["name_source"] == "cheatsheet_xml" and fb_fn["name_verified"] is False

        # (f) Deleting both XML entries reloads OpenCAFDMap so BRAND_NEW_CS_PARAM disappears cleanly!
        d1 = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=cs_save["cheat_id"]))
        d2 = json.loads(tools["esys_fdl_patch_ncd"].fn(delete_cheat_id=cs_save["undo_cheat_id"]))
        assert d1["ok"] is True and d2["ok"] is True and d2["file_removed"] is True
        insp_gone = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="inspect", caf_id="cafd_000017be.caf.062_010_112", query="BRAND_NEW_CS_PARAM",
        ))
        assert insp_gone["ok"] is True and insp_gone["function_count"] == 0, insp_gone
    finally:
        orch.close()


def test_wave11_security_audit_ten_findings(cfg, tmp_path, monkeypatch):
    """Wave 11: Regressions for all 10 security audit findings (P1 & P2):
      1. [P1] TestAutomation VCI interface-switch bypass (`TesterGUI.xVM_VCI_DefaultInterfaceType=icom` vs arbiter `ENET`)
      2. [P2] WRITE_MASTER_SVTSOLL without VIN AttributeError (`find_latest_valid_backup` -> `find_latest_backup`)
      3. [P2] WRITE_MASTER_SVTSOLL without VIN single-ECU overlap bypass (`{0x40,0x63,0x6F}` vs `{0x40,0x12,0x30}`)
      4. [P1] TOCTOU TestAutomation config-swap race after `plan_hash` approval (orchestrator + ista_client + C# worker)
      5. [P2] TestAutomation explicit VIN accepted when arbiter has NO verified VIN (`expected_vin=""`)
      6. [P1] `AUTODETECT` target-binding bypass in TestAutomation AND E-Sys `.properties`
      7. [P2] Oversized (>2 MiB) E-Sys `.properties` silently skipped by target-binding validator
      8. [P2] `esys_fsc_swt` combining vehicle VIN A with foreign FA XML of VIN B
      9. [P2] C# EDIABAS mutating broadcast returning `ok=True` when one ECU set omits `JOB_STATUS`
      10. [P1] Missing live `vehicle_speed_kmh` allowing live `flash`/`coding`/`fsc`/`security_lifecycle` (13.8V/0 RPM, no speed)
    """
    import copy
    import hashlib
    from datetime import datetime, timezone

    from bmw_ai_bridge.mcp_helpers import validate_test_automation_target_binding
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.safety import SafetyGate, sha256_file
    from bmw_ai_bridge.server import _validate_properties_target_binding, create_server

    vin_a = "WBXHT3C30G5E48324"
    vin_b = "WBA5R1C07LFH99999"

    # --- Finding #1, #5, #6a: validate_test_automation_target_binding ---
    ta_icom = tmp_path / "ta_icom.json"
    ta_icom.write_text(json.dumps({
        "VehicleActions": [
            {"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [
                {"Key": "TesterGUI.xVM_VCI_DefaultInterfaceType", "Value": "icom"},
                {"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.1.10"},
            ]}},
            {"Name": "TestAction", "Parameters": {}},
        ]
    }), encoding="utf-8")
    err_iface = validate_test_automation_target_binding(
        ta_icom, expected_ip="169.254.1.10", expected_vin=vin_a, expected_interface="ENET",
    )
    assert err_iface is not None and "interface" in err_iface.lower(), err_iface
    assert validate_test_automation_target_binding(
        ta_icom, expected_ip="169.254.1.10", expected_vin=vin_a, expected_interface="ICOM",
    ) is None

    # Finding #5: explicit VIN in TA config when arbiter has NO verified VIN (expected_vin="") MUST be blocked!
    ta_foreign_vin = tmp_path / "ta_foreign_vin.json"
    ta_foreign_vin.write_text(json.dumps({
        "VehicleActions": [
            {"Name": "VehicleIdentificationByVinAction", "Parameters": {"Vin": vin_b}},
        ]
    }), encoding="utf-8")
    err_novin = validate_test_automation_target_binding(
        ta_foreign_vin, expected_ip="169.254.1.10", expected_vin="", expected_interface="ENET",
    )
    assert err_novin is not None and "no verified vehicle vin" in err_novin.lower(), err_novin

    # Finding #6a: AUTODETECT IP or VIN in TestAutomation config MUST be blocked!
    ta_auto_ip = tmp_path / "ta_auto_ip.json"
    ta_auto_ip.write_text(json.dumps({
        "VehicleActions": [
            {"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [
                {"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "AUTODETECT"},
            ]}},
        ]
    }), encoding="utf-8")
    assert validate_test_automation_target_binding(
        ta_auto_ip, expected_ip="169.254.1.10", expected_vin=vin_a, expected_interface="ENET",
    ) is not None

    # --- Finding #6b & #7: _validate_properties_target_binding (AUTODETECT + >2 MiB fail-closed) ---
    prop_auto = tmp_path / "cert_auto.properties"
    prop_auto.write_text("CONNECTION = vin\nGATEWAY_VIN = AUTODETECT\nURL = AUTODETECT\n", encoding="utf-8")
    assert _validate_properties_target_binding([str(prop_auto)], expected_vin=vin_a, expected_ip="169.254.1.10") is not None

    prop_big = tmp_path / "oversized.properties"
    prop_big.write_text(
        f"URL = tcp://10.99.99.99:6801\nGATEWAY_VIN = {vin_b}\n" + ("# padding\n" * 250_000),
        encoding="utf-8",
    )
    assert prop_big.stat().st_size > 2 * 1024 * 1024
    err_big = _validate_properties_target_binding([str(prop_big)], expected_vin=vin_a, expected_ip="169.254.1.10")
    assert err_big is not None and "2 MiB" in err_big, err_big

    # --- Isolated live server tests for #1, #2, #3, #4, #5, #6, #7, #8, #10 ---
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W11_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w11_bus.json")
    cfg_l.safety.require_measured_telemetry_for_live_writes = True
    cfg_l.safety.require_golden_backup = True

    # Create valid Golden Backup for vin_a with ECUs {0x40, 0x12, 0x30}
    bkp_dir = cfg_l.paths.backups_dir / vin_a / "20261129_120000"
    bkp_dir.mkdir(parents=True, exist_ok=True)
    fa_a = bkp_dir / "FA.xml"
    fa_a.write_text(
        f'<fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa"><fa:header vinLong="{vin_a}"/><fa:standardFA series="F048" typeKey="HT33"/></fa:fa>',
        encoding="utf-8",
    )
    svt_a_bkp = bkp_dir / "SVT_ist.xml"
    svt_a_bkp.write_text(
        f'<svt><vin>{vin_a}</vin><standardSVT>'
        '<ecu><ecuIdentifier><diagAddress>40</diagAddress></ecuIdentifier></ecu>'
        '<ecu><ecuIdentifier><diagAddress>12</diagAddress></ecuIdentifier></ecu>'
        '<ecu><ecuIdentifier><diagAddress>30</diagAddress></ecuIdentifier></ecu>'
        '</standardSVT></svt>',
        encoding="utf-8",
    )
    m_w11 = {
        "ok": True,
        "vin": vin_a,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": {"fa_xml": str(fa_a), "svt_ist_xml": str(svt_a_bkp)},
        "sha256": {"fa_xml": sha256_file(fa_a), "svt_ist_xml": sha256_file(svt_a_bkp)},
    }
    SafetyGate(cfg_l).sign_backup_manifest(m_w11)
    (bkp_dir / "golden_manifest.json").write_text(json.dumps(m_w11), encoding="utf-8")

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        esys_calls: list[list[str]] = []
        ista_calls: list[tuple[str, dict, dict]] = []
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: (esys_calls.append(list(args)) or {"ok": True}))
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, params=None, **kw: (ista_calls.append((cmd, dict(params or {}), dict(kw))) or {"ok": True}),
        )

        # Finding #5 via live ista_abl_session(action="test_automation") read path with NO verified VIN in arbiter
        ta_read_novin = json.loads(tools["ista_abl_session"].fn(
            action="test_automation",
            test_automation_config_json=str(ta_foreign_vin),
            interface="ENET", enet_ip="169.254.1.10", dry_run=False,
        ))
        assert ta_read_novin["ok"] is False and ta_read_novin["error_code"] == "ERR_SAFETY_BLOCKED", ta_read_novin
        assert len(ista_calls) == 0

        # Record live vehicle telemetry WITH 0 km/h speed and P gear for vin_a
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )

        # Finding #1 via ista_abl_session(action="test_automation") with mutating icom config while arbiter is ENET
        ta_icom_dry = json.loads(tools["ista_abl_session"].fn(
            action="test_automation",
            test_automation_config_json=str(ta_icom),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=True, dry_run=True,
        ))
        assert ta_icom_dry["ok"] is False and ta_icom_dry["error_code"] == "ERR_SAFETY_BLOCKED", ta_icom_dry
        assert not ta_icom_dry.get("plan_registered")

        # Finding #2 & #3: WRITE_MASTER_SVTSOLL without VIN (no AttributeError; partial 1/3 overlap {40,63,6F} blocked, full match passes!)
        svt_novin_foreign = tmp_path / "svt_novin_foreign.xml"
        svt_novin_foreign.write_text(
            '<svt><standardSVT>'
            '<ecu><ecuIdentifier><diagAddress>40</diagAddress></ecuIdentifier></ecu>'
            '<ecu><ecuIdentifier><diagAddress>63</diagAddress></ecuIdentifier></ecu>'
            '<ecu><ecuIdentifier><diagAddress>6F</diagAddress></ecuIdentifier></ecu>'
            '</standardSVT></svt>',
            encoding="utf-8",
        )
        vcm_bad = json.loads(tools["esys_read_vcm"].fn(
            mode="batch", vcm_target="WRITE_MASTER_SVTSOLL", write_file_path=str(svt_novin_foreign),
            vin=vin_a, dry_run=True,
        ))
        assert vcm_bad["ok"] is False and vcm_bad["error_code"] == "ERR_SVT_MISMATCH", vcm_bad

        svt_novin_match = tmp_path / "svt_novin_match.xml"
        svt_novin_match.write_text(
            '<svt><standardSVT>'
            '<ecu><ecuIdentifier><diagAddress>40</diagAddress></ecuIdentifier></ecu>'
            '<ecu><ecuIdentifier><diagAddress>12</diagAddress></ecuIdentifier></ecu>'
            '<ecu><ecuIdentifier><diagAddress>30</diagAddress></ecuIdentifier></ecu>'
            '</standardSVT></svt>',
            encoding="utf-8",
        )
        vcm_ok = json.loads(tools["esys_read_vcm"].fn(
            mode="batch", vcm_target="WRITE_MASTER_SVTSOLL", write_file_path=str(svt_novin_match),
            vin=vin_a, dry_run=True,
        ))
        assert vcm_ok["ok"] is True and vcm_ok.get("plan_registered") is True, vcm_ok

        # Finding #4: TOCTOU config-swap race after plan_hash consumption MUST be blocked!
        ta_swap = tmp_path / "ta_swap.json"
        ta_swap_v1 = json.dumps({
            "VehicleActions": [
                {"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [
                    {"Key": "TesterGUI.xVM_VCI_DefaultInterfaceType", "Value": "enet"},
                    {"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.1.10"},
                ]}},
                {"Name": "TestAction", "Parameters": {}},
            ]
        })
        ta_swap_v2 = json.dumps({
            "VehicleActions": [
                {"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [
                    {"Key": "TesterGUI.xVM_VCI_DefaultInterfaceType", "Value": "enet"},
                    {"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.1.10"},
                ]}},
                {"Name": "CodingAction", "Parameters": {}},
            ]
        })
        ta_swap.write_text(ta_swap_v1, encoding="utf-8")
        sha_v1 = hashlib.sha256(ta_swap.read_bytes()).hexdigest()
        ta_dry_ok = json.loads(tools["ista_abl_session"].fn(
            action="test_automation",
            test_automation_config_json=str(ta_swap),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=True, dry_run=True,
        ))
        assert ta_dry_ok["ok"] is True and ta_dry_ok.get("plan_hash"), ta_dry_ok

        # Deterministically swap file IMMEDIATELY AFTER verify_plan_hash consumes plan_hash!
        orig_verify = orch.safety.verify_plan_hash
        swapped_once = {"done": False}
        def _swap_after_verify(*a, **kw):
            res_v = orig_verify(*a, **kw)
            if kw.get("consume") and res_v[0] and not swapped_once["done"]:
                swapped_once["done"] = True
                ta_swap.write_text(ta_swap_v2, encoding="utf-8")
            return res_v
        monkeypatch.setattr(orch.safety, "verify_plan_hash", _swap_after_verify)
        ista_calls.clear()
        ta_live_swap = json.loads(tools["ista_abl_session"].fn(
            action="test_automation",
            test_automation_config_json=str(ta_swap),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=True, dry_run=False, confirm_plan_hash=ta_dry_ok["plan_hash"],
        ))
        assert ta_live_swap["ok"] is False and ta_live_swap["error_code"] == "ERR_PLAN_HASH_MISMATCH", ta_live_swap
        assert len(ista_calls) == 0, f"Swapped TA config MUST NEVER reach worker: {ista_calls}"

        # Also directly test IstaDotNetClient.call TOCTOU guard: expected_config_sha256 mismatch refuses before sending!
        from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
        cli_chk = IstaDotNetClient(cfg_l)
        monkeypatch.setattr(cli_chk, "_ensure_started", lambda dcan=False: (type("P", (), {"stdin": None, "pid": 1, "poll": lambda s: None})(), None))
        # Ensure stdin assert won't trip before TOCTOU check by supplying dummy stdin
        import io
        dummy_proc = type("P", (), {"stdin": io.StringIO(), "pid": 1, "poll": lambda s: None})()
        monkeypatch.setattr(cli_chk, "_ensure_started", lambda dcan=False: (dummy_proc, None))
        cli_swap_res = cli_chk.call(
            "ista_test_automation",
            {"config_json_path": str(ta_swap), "dry_run": False},
            authorize_write=True, allow_mutating_ta=True, plan_hash=ta_dry_ok["plan_hash"],
            expected_config_sha256=sha_v1,
        )
        assert cli_swap_res["ok"] is False and cli_swap_res["error_code"] == "ERR_PLAN_HASH_MISMATCH", cli_swap_res
        assert dummy_proc.stdin.getvalue() == "", "Worker stdin must receive ZERO bytes on TOCTOU mismatch!"

        # Finding #6b & #7 via esys_ecu_advanced(batch_command="certexecution")
        esys_calls.clear()
        cert_auto_res = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="certexecution", extra_args=[str(prop_auto)],
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=True, dry_run=True,
        ))
        assert cert_auto_res["ok"] is False and cert_auto_res["error_code"] == "ERR_SAFETY_BLOCKED", cert_auto_res
        cert_big_res = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="certexecution", extra_args=[str(prop_big)],
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=True, dry_run=True,
        ))
        assert cert_big_res["ok"] is False and cert_big_res["error_code"] == "ERR_SAFETY_BLOCKED", cert_big_res

        # Finding #8: esys_fsc_swt with vehicle VIN A and FA XML of VIN B MUST block with ERR_VIN_MISMATCH!
        fa_b = tmp_path / "FA_B.xml"
        fa_b.write_text(
            f'<fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa"><fa:header vinLong="{vin_b}"/><fa:standardFA series="F048" typeKey="HT33"/></fa:fa>',
            encoding="utf-8",
        )
        swt_bad = json.loads(tools["esys_fsc_swt"].fn(
            action="store", vin=vin_a, ecu_diag_hex="0x63", base_variant="HU_ENTRYNAV",
            application_number="00A0", fa_xml_path=str(fa_b), dry_run=True,
        ))
        assert swt_bad["ok"] is False and swt_bad["error_code"] == "ERR_VIN_MISMATCH", swt_bad

        # Finding #10: Fresh 13.8V / 0 RPM WITHOUT vehicle_speed_kmh MUST block live TAL flash (and dry-run backed by live ctx)!
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=None, gear_position="",
            telemetry_source="live_ediabas", clear_missing_telemetry=True,
        )
        tal_p = tmp_path / "tal_w11.xml"
        tal_p.write_text('<tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>', encoding="utf-8")
        tal_nospeed = json.loads(tools["esys_tal_execute"].fn(
            vin=vin_a, fa_xml_path=str(fa_a), svt_soll_xml_path=str(svt_a_bkp), tal_xml_path=str(tal_p),
            dry_run=True,
        ))
        assert tal_nospeed["ok"] is False and tal_nospeed["error_code"] == "ERR_SAFETY_BLOCKED", tal_nospeed
        assert any("speed" in b.lower() for b in tal_nospeed["preflight"]["blockers"]), tal_nospeed["preflight"]

        # With explicit confirm_vehicle_stationary_pn_brake=True (DSC-offline recovery escape hatch), dry-run passes!
        tal_dsc_rec = json.loads(tools["esys_tal_execute"].fn(
            vin=vin_a, fa_xml_path=str(fa_a), svt_soll_xml_path=str(svt_a_bkp), tal_xml_path=str(tal_p),
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert tal_dsc_rec["ok"] is True and tal_dsc_rec.get("plan_registered") is True, tal_dsc_rec
    finally:
        orch.close()

    # --- Finding #9: Verify C# EdiabasBridge.Jobs.cs enforces missing JOB_STATUS failure on mutating broadcast sets ---
    ed_src = (Path(__file__).resolve().parents[1] / "workers" / "ista-dotnet" / "Ediabas" / "EdiabasBridge.Jobs.cs").read_text(encoding="utf-8")
    assert "ecuSetsWithoutJobStatus" in ed_src
    assert "broadcastMutatingMissingStatus = isBroadcast && isMutatingJob && ecuSetsWithoutJobStatus > 0" in ed_src
    assert "!broadcastMutatingMissingStatus" in ed_src
    wsg_src = (Path(__file__).resolve().parents[1] / "workers" / "ista-dotnet" / "Safety" / "WorkerSafetyGuard.cs").read_text(encoding="utf-8")
    assert "expectedConfigSha256" in wsg_src


def test_wave12_esys_ultra_offline_parity(cfg, tmp_path, monkeypatch):
    """Wave 12: E-Sys Ultra offline feature parity pack (40 MCP tools intact):
      1. Offline FSC AppID descriptions (`esys_fsc_swt(action='describe'|'status')`)
      2. Offline SFA Token descriptions (`esys_secure_diagnostics(action='describe_sfa'|'status')`)
      3. Offline SVT Description & SVT-Editor multi-delete/filter (`esys_svt_tal_calculate(svt_action='describe'|'edit')`)
      4. KIS Exclusion (`esys_svt_tal_calculate(kis_exclude_ecus_hex=...)`)
      5. Expanded Full Backup (`vehicle_snapshot_backup(full_backup=True)` -> FA, SVT, NCDs, FP, FSC, DTC, I-Steps)
      6. Read ECU Serial Number & ECU Info (`vehicle_health_report(include_ecu_serials=True)`)
      7. Guarded Reboot ECU & Reboot all ECUs (`ista_abl_session(action='reboot_ecus', ecu_sgbds=['ALL'])` with DME exclusion)
      8. Customizable Java Heap (`workers.java_heap_mb` + `BMW_AI_BRIDGE_JAVA_HEAP_MB`)
    """
    import copy

    from bmw_ai_bridge.config import WorkersConfig, load_config
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E48324"

    # 8. Customizable Java Heap validation & env override
    with pytest.raises(ValueError, match="java_heap_mb"):
        WorkersConfig(ista_dotnet_exe=Path("a.exe"), esys_java_classes=Path("b"), java_heap_mb=256)
    with pytest.raises(ValueError, match="java_heap_mb"):
        WorkersConfig(ista_dotnet_exe=Path("a.exe"), esys_java_classes=Path("b"), java_heap_mb=32768)
    monkeypatch.setenv("BMW_AI_BRIDGE_JAVA_HEAP_MB", "4096")
    cfg_heap = load_config(ensure_dirs=False)
    assert cfg_heap.workers.java_heap_mb == 4096
    monkeypatch.delenv("BMW_AI_BRIDGE_JAVA_HEAP_MB", raising=False)

    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W12_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w12_bus.json")
    cfg_l.safety.require_golden_backup = False

    svt_src = tmp_path / "SVT_ist_w12.xml"
    svt_src.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<svt><vin>{vin}</vin><standardSVT>'
        '<ecu><ecuIdentifier><baseVariant>DME_BAC2</baseVariant><diagAddress>12</diagAddress></ecuIdentifier>'
        '<standardSGBMIDs><id><processClass>SWFL</processClass><id>00001234</id><mainVersion>001</mainVersion><subVersion>002</subVersion><patchVersion>003</patchVersion></id></standardSGBMIDs></ecu>'
        '<ecu><ecuIdentifier><baseVariant>BDC_BODY</baseVariant><diagAddress>40</diagAddress></ecuIdentifier>'
        '<standardSGBMIDs><id><processClass>CAFD</processClass><id>000017BE</id><mainVersion>085</mainVersion><subVersion>010</subVersion><patchVersion>117</patchVersion></id></standardSGBMIDs></ecu>'
        '<ecu><ecuIdentifier><baseVariant>HU_NBT2</baseVariant><diagAddress>63</diagAddress></ecuIdentifier>'
        '<standardSGBMIDs>'
        '<id><processClass>CAFD</processClass><id>00001EF6</id><mainVersion>006</mainVersion><subVersion>031</subVersion><patchVersion>020</patchVersion></id>'
        '<id><processClass>IBAD</processClass><id>00002222</id><mainVersion>001</mainVersion><subVersion>000</subVersion><patchVersion>000</patchVersion></id>'
        '</standardSGBMIDs></ecu>'
        '</standardSVT></svt>',
        encoding="utf-8",
    )
    fa_src = tmp_path / "FA_w12.xml"
    fa_src.write_text(
        f'<fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa"><fa:header vinLong="{vin}"/><fa:standardFA series="F048" typeKey="HT33"/></fa:fa>',
        encoding="utf-8",
    )

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40, f"Expected 40 MCP tools, got {len(tools)}"

        # 1. Offline FSC Descriptions + -swtstatus enrichment
        fsc_desc = json.loads(tools["esys_fsc_swt"].fn(action="describe", application_number="0143", upgrade_index="0001"))
        assert fsc_desc["ok"] is True and "CarPlay" in fsc_desc["fsc"]["name"], fsc_desc
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: {"ok": True, "stdout": "AppID 0x0143 Accepted\nAppID 0x00A0 Accepted\n"},
        )
        fsc_stat = json.loads(tools["esys_fsc_swt"].fn(action="status", vin=vin, dry_run=True))
        assert fsc_stat["ok"] is True and "0x0143" in fsc_stat.get("fsc_descriptions", {}), fsc_stat
        assert "0x00A0" in fsc_stat.get("fsc_descriptions", {}), fsc_stat

        # 2. Offline SFA Token Descriptions + status enrichment
        sfa_desc = json.loads(tools["esys_secure_diagnostics"].fn(action="describe_sfa", operation="001005"))
        assert sfa_desc["ok"] is True and "Driving Assistant Professional" in sfa_desc["sfa"]["name"], sfa_desc
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, params=None, **kw: (
                {"ok": True, "sfa_tokens": [{"feature_id": "0x001008", "status": "ENABLED"}]}
                if cmd == "live_secure_diagnostics"
                else {"ok": True}
            ),
        )
        sfa_stat = json.loads(tools["esys_secure_diagnostics"].fn(
            action="status", vin=vin, perform_auth_service29=False, dry_run=False,
        ))
        assert sfa_stat["ok"] is True and "0x001008" in sfa_stat.get("sfa_descriptions", {}), sfa_stat
        assert "Drive Recorder" in sfa_stat["sfa_tokens"][0]["sfa_description"], sfa_stat

        # 3. Offline SVT Description + SVT-Editor (multi-delete ECU + strip IBAD SWE)
        svt_desc = json.loads(tools["esys_svt_tal_calculate"].fn(svt_action="describe", svt_ist_xml_path=str(svt_src)))
        assert svt_desc["ok"] is True and svt_desc["ecu_count"] == 3, svt_desc
        dme_rec = next(e for e in svt_desc["ecus"] if e["diag_hex"] == "0x12")
        assert dme_rec["protected_dme"] is True and "Engine" in dme_rec["description"]

        svt_ed = json.loads(tools["esys_svt_tal_calculate"].fn(
            svt_action="edit",
            svt_ist_xml_path=str(svt_src),
            remove_ecus_hex=["0x12"],
            remove_process_classes=["IBAD"],
            out_svt_file="svt_edited_w12.xml",
        ))
        assert svt_ed["ok"] is True and svt_ed["ecus_before_count"] == 3 and svt_ed["ecus_after_count"] == 2, svt_ed
        assert svt_ed["swes_removed_count"] == 1 and Path(svt_ed["out_svt_path"]).is_file(), svt_ed
        assert "0x12" not in svt_ed["ecus_kept"]

        # 4. KIS Exclusion (strips 0x63 from temp SVT_ist before calculate_svt_tal & adds 0x63 to exclude_ecus_hex)
        kis_seen: dict[str, object] = {}
        def _fake_kis_java(cmd, params=None, **kw):
            params = params or {}
            if cmd == "calculate_svt_tal":
                kis_seen["exclude_ecus_hex"] = params.get("exclude_ecus_hex")
                kis_seen["svt_content"] = Path(params["svt_ist_file"]).read_text(encoding="utf-8")
                return {"ok": True, "svt_soll_xml": kis_seen["svt_content"], "tal_xml": "<tal/>"}
            return {"ok": True}
        monkeypatch.setattr(orch.esys_java, "call", _fake_kis_java)
        kis_res = json.loads(tools["esys_svt_tal_calculate"].fn(
            fa_xml_path=str(fa_src), svt_ist_xml_path=str(svt_src), kis_exclude_ecus_hex=["0x63"],
        ))
        assert kis_res["ok"] is True and "0x63" in (kis_seen.get("exclude_ecus_hex") or []), kis_res
        assert "HU_NBT2" not in kis_seen["svt_content"] and "BDC_BODY" in kis_seen["svt_content"]
        assert any(e["diag_hex"] == "0x63" for e in kis_res.get("kis_excluded_ecus") or []), kis_res
        assert kis_res.get("svt_soll_description", {}).get("ecu_count") == 2, kis_res

        # 5. Expanded Full Backup (full_backup=True -> FA, SVT, NCDs, FP, FSC with descriptions, I-Steps, DTC)
        def _fake_full_bkp_java(cmd, params=None, **kw):
            params = params or {}
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": vin,
                    "fa_xml": fa_src.read_text(encoding="utf-8"),
                    "ecu_svt_xml": svt_src.read_text(encoding="utf-8"),
                    "istep_shipment": "F056-16-03-500",
                    "istep_last": "F056-22-07-530",
                    "istep_current": "F056-24-11-520",
                    "swt_status": [{"app_id": "0x0143", "status": "ACCEPTED"}],
                }
            if cmd == "live_read_ncds":
                out_d = Path(params["out_dir"])
                ncd_p = out_d / "40_000017be.ncd"
                ncd_p.write_bytes(b"\x01\x02\x03\x04")
                return {"ok": True, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str(ncd_p)}]}
            if cmd == "decode_fa_fp":
                return {"ok": True, "standard_fa": {"series": "F048", "type_key": "HT33", "sa_codes": ["6CP"]}}
            return {"ok": True}
        monkeypatch.setattr(orch.esys_java, "call", _fake_full_bkp_java)
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, params=None, **kw: (
                {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Test DTC"}]}
                if cmd == "ediabas_job" and (params or {}).get("job") == "FS_LESEN"
                else {"ok": True}
            ),
        )
        fb_res = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, full_backup=True, enet_ip="169.254.1.10"))
        assert fb_res["ok"] is True and fb_res["verification"]["ok"] is True, fb_res
        for req_key in ("fa_xml", "svt_ist_xml", "fp_decoded_json", "isteps_json", "fsc_status_json", "dtc_snapshot_json"):
            assert req_key in fb_res["files"] and Path(fb_res["files"][req_key]).is_file(), (req_key, fb_res["files"])
        fsc_saved = json.loads(Path(fb_res["files"]["fsc_status_json"]).read_text(encoding="utf-8"))
        assert "0x0143" in fsc_saved.get("fsc_descriptions", {}), fsc_saved

        # 6. Read ECU Serial Number & ECU Info via vehicle_health_report(include_ecu_serials=True)
        def _fake_hr_serials(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(params.get("job") or "").upper()
                sg = str(params.get("sgbd") or "").lower()
                if jb in ("STATUS_FAHRGESTELLNUMMER", "C_FG_LESEN"):
                    return {"ok": True, "sets": [{"FGNR": vin}]}
                if jb == "IDENT":
                    if sg in ("g_cas", "g_kombi"):
                        return {"ok": True, "sets": [{"VARIANTE": f"{sg}_prg", "ID_SG_ADR": "0x40" if sg == "g_cas" else "0x60", "ID_BMW_NR": "9389123", "ID_HW_NR": "001", "ID_DATUM": "2016-05-12"}]}
                    return {"ok": False}
                if jb == "SERIENNUMMER_LESEN":
                    return {"ok": True, "sets": [{"SERIENNUMMER": f"SN_{sg.upper()}_001"}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}]}
                return {"ok": True, "sets": [{"STAT_UBATT": 13.6}]}
            return {"ok": True}
        monkeypatch.setattr(orch.ista_net, "call", _fake_hr_serials)
        hr_res = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.10", vin_hint=vin,
            scan_mode="f48_groups", include_freeze_frames=False, include_ecu_serials=True,
        ))
        assert hr_res["ok"] is True and len(hr_res.get("ecu_serials") or []) == 2, hr_res
        assert any(e["serial_number"] == "SN_G_CAS_001" and e["diag_hex"] == "0x40" for e in hr_res["ecu_serials"]), hr_res["ecu_serials"]

        # 7. Guarded Reboot all ECUs (`ista_abl_session(action='reboot_ecus', ecu_sgbds=['ALL'])`) auto-excludes DME!
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.6, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        reset_called: list[str] = []
        def _fake_reboot_ed(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(params.get("job") or "").upper()
                sg = str(params.get("sgbd") or "").lower()
                if jb == "IDENT":
                    return {"ok": sg in ("g_cas", "g_kombi", "g_motor")}
                if jb == "STEUERGERAETE_RESET":
                    reset_called.append(sg)
                    return {"ok": True, "job_status": "OKAY"}
            return {"ok": True}
        monkeypatch.setattr(orch.ista_net, "call", _fake_reboot_ed)
        rb_dry = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["ALL"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert rb_dry["ok"] is True and rb_dry.get("plan_hash"), rb_dry
        assert "g_motor" in rb_dry["excluded_dme_sgbds"] and "g_motor" not in rb_dry["target_sgbds"], rb_dry

        rb_live = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["ALL"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=rb_dry["plan_hash"],
        ))
        assert rb_live["ok"] is True and rb_live["rebooted_ok"] == 2 and "g_motor" not in reset_called, (rb_live, reset_called)
    finally:
        orch.close()


def test_wave13_p1_bus_latch_and_dme_scope_regressions(cfg, tmp_path, monkeypatch):
    """Wave 13: Regressions for 3 P1 security findings:
      1. [P1] `clear_unresolved_operation` when `pid=None` MUST block if latched worker process is still running by image name
              + `orchestrator` exception handler captures live worker PID when available
      2. [P1] Read-only `ediabas_run_job` & `ediabas_live_telemetry` MUST persistently latch bus on `UNKNOWN` / `process_left_running=True`
      3. [P1] `esys_ecu_advanced` MUST reject unforwarded `ecu_list` on mutating commands and infer DME scope strictly from real CLI `-sg`/`-diagaddress` flags
    """
    import copy
    import os
    import shutil
    import subprocess

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E48324"

    # 1a. [P1] clear_unresolved_operation with pid=None MUST block while a live helper process of that image name exists!
    # Use a uniquely named copy of findstr.exe so real `tasklist` detection is tested without colliding with host python.exe.
    state_p = tmp_path / "w13_bus_state.json"
    arb = VehicleBusArbiter(mutex_name=f"Local\\BmwAiBridge_W13_{tmp_path.name}", state_file=state_p)
    monkeypatch.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    helper_exe = tmp_path / f"BmwW13Worker_{os.getpid()}.exe"
    shutil.copy2(r"C:\Windows\System32\findstr.exe", helper_exe)
    child = subprocess.Popen(
        [str(helper_exe), "."],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        arb.mark_unresolved_operation(
            owner="esys",
            operation="post_plan_exception",
            process_name=helper_exe.name,
            pid=None,  # Specifically test pid=None!
            vin=vin,
        )
        blocked = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert blocked["ok"] is False and blocked["error_code"] == "ERR_PROCESS_STILL_RUNNING", blocked
        child.terminate()
        child.wait(timeout=10)
        cleared = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert cleared["ok"] is True and cleared["cleared"] is True, cleared
    finally:
        if child.poll() is None:
            child.kill()
        if child.stdin:
            try:
                child.stdin.close()
            except OSError:
                pass

    # 1b. [P1] owner="ediabas" with pid=None and empty process_name MUST still check BmwIstaBridge.exe!
    arb.mark_unresolved_operation(
        owner="ediabas",
        operation="post_plan_exception_no_procname",
        process_name="",
        pid=None,
        vin=vin,
    )
    checked_imgs: list[str] = []
    monkeypatch.setattr(
        _arb_mod,
        "_has_orphaned_process_by_name",
        lambda img, **_kw: (checked_imgs.append(img) or (img.lower() == "bmwistabridge.exe")),
    )
    blk_ista = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert blk_ista["ok"] is False and blk_ista["error_code"] == "ERR_PROCESS_STILL_RUNNING", blk_ista
    assert any(i.lower() == "bmwistabridge.exe" for i in checked_imgs), checked_imgs
    monkeypatch.setattr(_arb_mod, "_has_orphaned_process_by_name", lambda _img, **_kw: False)
    clr_ista = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert clr_ista["ok"] is True and clr_ista["cleared"] is True, clr_ista

    # 2 & 3. Isolated server tests for orchestrator PID capture, read-only EDIABAS UNKNOWN latching, and esys_ecu_advanced DME scope
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W13Srv_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w13_srv_bus.json")
    cfg_l.safety.require_golden_backup = False
    cfg_l.safety.require_measured_telemetry_for_live_writes = True

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})

        # 1c. [P1] orchestrator post-plan exception handler captures live worker PID when available
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        fake_proc = type("_FakeProc", (), {"pid": 424242, "poll": lambda self: None})()
        monkeypatch.setattr(orch.ista_net, "_proc", fake_proc, raising=False)
        spec_exc = GuardedPlanSpec(
            audit_event="w13_exc_audit",
            op="w13_exc_test",
            risk="service_actuation",
            bus_owner="ediabas",
            bus_operation="w13_exc_bus",
            vin=vin,
            interface="ENET",
            enet_ip="169.254.1.10",
            target_ecus_hex=["40"],
            confirm_vehicle_stationary_pn_brake=True,
            extra_plan_fields={"op": "w13_exc"},
        )
        dry_exc = orch.execute_guarded(spec_exc, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        assert dry_exc["ok"] is True and dry_exc.get("plan_hash"), dry_exc

        def _boom(_c, _p, _g):
            raise RuntimeError("simulated worker crash after plan consumption")

        with pytest.raises(RuntimeError, match="simulated worker crash"):
            orch.execute_guarded(
                spec_exc,
                dry_run=False,
                confirm_plan_hash=dry_exc["plan_hash"],
                dry_run_fn=lambda _c, _p: {"ok": True},
                live_fn=_boom,
            )
        unres_exc = orch.arbiter.status().get("unresolved_operation") or {}
        assert unres_exc.get("active") is True and unres_exc.get("pid") == 424242, unres_exc
        assert unres_exc.get("process_name") == "BmwIstaBridge.exe", unres_exc
        monkeypatch.setattr(orch.ista_net, "_proc", None, raising=False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
        clr_exc = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert clr_exc["ok"] is True and clr_exc["cleared"] is True, clr_exc

        # 2a. [P1] Read-only ediabas_run_job returning UNKNOWN + process_left_running=True MUST persistently latch the bus!
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, params=None, **kw: {
                "ok": False,
                "execution_state": "UNKNOWN",
                "process_left_running": True,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "Native EDIABAS job stuck in APIBUSY after timeout",
                "process_name": "BmwIstaBridge.exe",
            },
        )
        ro_unres = json.loads(tools["ediabas_run_job"].fn(
            sgbd="bdc", job="STATUS_LESEN", interface="ENET", enet_ip="169.254.1.10", dry_run=False,
        ))
        assert ro_unres["ok"] is False and ro_unres.get("bus_latched_unresolved") is True, ro_unres
        st_after = orch.arbiter.status()
        assert st_after.get("unresolved_operation") and st_after["unresolved_operation"].get("active") is True, st_after
        # Another process/call MUST be blocked from acquiring the bus!
        with pytest.raises(BusConflictError, match="unresolved"):
            with orch.arbiter.acquire("ediabas", "second_caller_blocked"):
                pass

        # Clear latch & verify ediabas_live_telemetry ALSO latches and aborts sampling on UNKNOWN!
        clr_r = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert clr_r["ok"] is True and clr_r["cleared"] is True, clr_r

        tel_unres = json.loads(tools["ediabas_live_telemetry"].fn(
            sgbd="bdc", jobs=["STATUS_LESEN"], samples=3, interval_ms=50, interface="ENET", enet_ip="169.254.1.10",
        ))
        assert tel_unres["ok"] is False and tel_unres.get("bus_latched_unresolved") is True, tel_unres
        assert tel_unres.get("samples") == 1, tel_unres
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True

        clr_t = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert clr_t["ok"] is True and clr_t["cleared"] is True, clr_t

        # 3. [P1] esys_ecu_advanced: setSecOCCounter with ecu_list=['0x50'] without allow_dme_flash MUST NOT bypass DME protection!
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        esys_seen: list[list[str]] = []
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: (esys_seen.append(list(args)) or {"ok": True}))

        # 3a. Passing unforwarded ecu_list=['0x50'] to setSecOCCounter -> blocked immediately!
        sec_ecu_list_bad = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="setSecOCCounter",
            extra_args=["-value", "0x01"],
            ecu_list=["0x50"],
            vin=vin, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=False, dry_run=True,
        ))
        assert sec_ecu_list_bad["ok"] is False and sec_ecu_list_bad["error_code"] == "ERR_SAFETY_BLOCKED", sec_ecu_list_bad
        assert not sec_ecu_list_bad.get("plan_registered")

        # 3b. Unscoped setSecOCCounter (no -diagaddress / no -sg) without allow_dme_flash -> blocked by DME protection!
        sec_unscoped = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="setSecOCCounter",
            extra_args=["-value", "0x01"],
            vin=vin, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=False, dry_run=True,
        ))
        assert sec_unscoped["ok"] is False and sec_unscoped["error_code"] == "ERR_SAFETY_BLOCKED", sec_unscoped
        assert any("0x12" in b or "dme" in b.lower() for b in sec_unscoped["preflight"]["blockers"]), sec_unscoped["preflight"]

        # 3c. Explicitly scoped to DME (-diagaddress 0x12) without allow_dme_flash -> blocked by DME protection!
        sec_dme_scoped = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="setSecOCCounter",
            extra_args=["-diagaddress", "0x12", "-value", "0x01"],
            vin=vin, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=False, dry_run=True,
        ))
        assert sec_dme_scoped["ok"] is False and sec_dme_scoped["error_code"] == "ERR_SAFETY_BLOCKED", sec_dme_scoped

        # 3d. Vehicle-wide command (setSecOCCounter) with spoofed -diagaddress 0x50 MUST stay DME-blocked (Wave 23)!
        sec_spoof_scoped = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="setSecOCCounter",
            extra_args=["-diagaddress", "0x50", "-value", "0x01"],
            vin=vin, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=False, dry_run=True,
        ))
        assert sec_spoof_scoped["ok"] is False and sec_spoof_scoped["error_code"] == "ERR_SAFETY_BLOCKED", sec_spoof_scoped

        # 3e. Explicitly ECU-scoped allowlisted command (deleteSecureToken -diagaddress 0x50) passes dry_run AND live!
        esys_seen.clear()
        sec_ok = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="deleteSecureToken",
            extra_args=["-diagaddress", "0x50"],
            vin=vin, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=False, dry_run=True,
        ))
        assert sec_ok["ok"] is True and sec_ok.get("plan_registered") is True, sec_ok
        assert esys_seen and "-diagaddress" in esys_seen[0] and "0x50" in esys_seen[0], esys_seen

        esys_seen.clear()
        sec_live = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="deleteSecureToken",
            extra_args=["-diagaddress", "0x50"],
            vin=vin, interface="ENET", enet_ip="169.254.1.10",
            allow_dme_flash=False, dry_run=False, confirm_plan_hash=sec_ok["plan_hash"],
        ))
        assert sec_live["ok"] is True, sec_live
        assert esys_seen and "-diagaddress" in esys_seen[0] and "0x50" in esys_seen[0], esys_seen
    finally:
        orch.close()


def test_wave14_zero_write_ui_cockpit_and_ai_shield(cfg, tmp_path, monkeypatch):
    """Wave 14: Zero-Write Black & Purple BMW AI Cockpit UI + AI-Priority Yield + MCP Narrator + Path Safety."""
    import copy
    import time
    from starlette.testclient import TestClient

    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server
    from bmw_ai_bridge.ui_events import McpUiEventBus, narrate_mcp_event
    from bmw_ai_bridge.ui_server import create_ui_app, run_ui_server

    # 1. Loopback-only enforcement
    with pytest.raises(ValueError, match="non-loopback"):
        run_ui_server(cfg, host="0.0.0.0", port=8765)

    # 2. Isolated config + event bus + arbiter + fake read-only ista_net
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W14UI_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w14_ui_bus.json")

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})

        # Trigger a real offline MCP tool call and confirm event bus + Polish narrator captured it!
        vin_res = json.loads(tools["ista_vin_decode"].fn(vin="WBXHT3C30G5E48324"))
        assert vin_res["ok"] is True

        eb = McpUiEventBus(cfg_l.paths.audit_dir)
        live_st = eb.read_live_state()
        assert live_st["current_tool"] == "ista_vin_decode", live_st
        assert live_st["current_phase"] == "ISTA_RESEARCH", live_st
        assert "VIN" in live_st["narration_pl"], live_st
        evts = eb.read_recent_events(limit=10)
        assert len(evts) >= 2 and any(e.get("tool") == "ista_vin_decode" and e.get("stage") == "end" for e in evts), evts

        # Verify narrator for high-risk live coding vs dry-run
        n_sim = narrate_mcp_event("esys_coding_execute", {"dry_run": True, "ecu": "BDC"}, stage="start")
        n_live = narrate_mcp_event("esys_coding_execute", {"dry_run": False, "ecu": "BDC"}, stage="start")
        assert n_sim["phase"] == "CODING_SIM" and n_live["phase"] == "CODING_LIVE" and n_live["severity"] == "warning"

        # Build Zero-Write UI Starlette app with fake ista_net
        calls: list[dict] = []

        class _FakeIstaNet:
            def __init__(self):
                self.mode = "ok"

            def call(self, cmd, params=None, **kw):
                calls.append({"cmd": cmd, "params": params})
                if self.mode == "unknown":
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "process_left_running": True,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": "APIBUSY stuck",
                        "process_name": "BmwIstaBridge.exe",
                    }
                return {"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 815.0, "STAT_MOTORDREHZAHL_WERT_EINH": "1/min"}]}

        fake_net = _FakeIstaNet()
        app = create_ui_app(cfg_l, arbiter=orch.arbiter, ista_kb=orch.ista_kb, ista_net=fake_net, event_bus=eb)
        client = TestClient(app)

        # 3. Static assets + security headers
        r_idx = client.get("/")
        assert r_idx.status_code == 200 and "BMW AI COCKPIT" in r_idx.text and "ZERO-WRITE" in r_idx.text
        assert r_idx.headers.get("x-content-type-options") == "nosniff"
        assert r_idx.headers.get("x-frame-options") == "DENY"
        assert client.get("/static/styles.css").status_code == 200
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/../../pyproject.toml").status_code == 404

        # 4. State, ISTA VIN, E-Sys overview, Telemetry presets
        r_st = client.get("/api/state")
        assert r_st.status_code == 200 and r_st.json()["zero_write_enforced"] is True
        r_vin = client.get("/api/ista/vin/WBXHT3C30G5E48324")
        assert r_vin.status_code == 200 and r_vin.json()["ok"] is True
        r_esys = client.get("/api/esys/overview")
        assert r_esys.status_code == 200 and r_esys.json()["dictionaries"]["fsc_count"] >= 60
        r_pre = client.get("/api/telemetry/presets")
        assert r_pre.status_code == 200 and "cockpit_sport_gauges" in r_pre.json()["gauge_presets"]

        # 5. Path traversal strictly blocked on /api/media and /api/esys/file
        assert client.get("/api/media/../../config/bridge.toml").status_code == 404
        assert client.get("/api/esys/file?scope=exports&rel=../../config/bridge.toml").status_code == 404

        # 6. Strict Zero-Write enforcement: mutating EDIABAS jobs rejected with 403 without touching worker!
        calls.clear()
        r_mut = client.post("/api/live/sample", json={
            "items": [{"label": "bad", "sgbd": "bdc", "job": "FS_LOESCHEN", "args": ""}]
        })
        assert r_mut.status_code == 403 and r_mut.json()["error_code"] == "ERR_SAFETY_BLOCKED"
        assert len(calls) == 0

        # 7. AI-Priority Yield Shield: while AI is active, live polling yields with 409 and sends 0 bus packets!
        cid = eb.on_tool_start("esys_coding_execute", {"dry_run": False, "ecu": "BDC"})
        r_yield = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
        assert r_yield.status_code == 409 and r_yield.json()["error_code"] == "ERR_AI_PRIORITY_YIELD"
        assert len(calls) == 0
        # End AI call and expire cooldown to test clean CLEAR read-only sample
        eb.on_tool_end(cid, "esys_coding_execute", {"dry_run": False, "ecu": "BDC"}, {"ok": True})
        st_raw = json.loads(eb.state_file.read_text(encoding="utf-8"))
        st_raw["ai_active_until"] = time.time() - 5.0
        eb.state_file.write_text(json.dumps(st_raw), encoding="utf-8")

        r_ok = client.post("/api/live/sample", json={
            "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]
        })
        assert r_ok.status_code == 200 and r_ok.json()["ok"] is True
        assert r_ok.json()["scalars"]["rpm"]["value"] == 815.0
        assert len(calls) == 1

        # 8. UNKNOWN/process_left_running on read-only UI live sample MUST latch bus persistently!
        fake_net.mode = "unknown"
        r_unres = client.post("/api/live/sample", json={
            "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]
        })
        assert r_unres.status_code == 503 and r_unres.json().get("bus_latched_unresolved") is True
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True

        # Subsequent sample MUST yield with 409 UNRESOLVED_LATCH!
        r_after = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
        assert r_after.status_code == 409 and r_after.json()["shield"]["shield_state"] == "UNRESOLVED_LATCH"
    finally:
        orch.close()


def test_wave15_audit_22_findings_regressions(cfg, tmp_path, monkeypatch):
    """Wave 15: End-to-end regression suite covering ALL 22 findings from znalezione_bledy_od_15-54.txt."""
    import copy
    import io
    import subprocess
    import sys
    import threading
    import time

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
    from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E48324"
    vin_other = "WBA5A5C50ED501234"
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W15_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w15_bus.json")
    cfg_l.safety.require_golden_backup = False
    cfg_l.safety.require_measured_telemetry_for_live_writes = True

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40

        def _reset_latch():
            monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
            monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
            monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
            if (orch.arbiter.status().get("unresolved_operation") or {}).get("active"):
                r = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
                assert r["ok"] is True, r

        _reset_latch()

        # Helper to build a clean baseline pre-purchase audit mock
        def _make_audit_mock(*, bdc_hist_ok=True, ev_sme=False, ev_soh_ok=True, ev_iso_ok=True, dme2_fault=False, airbag_ok=True, unknown_on_fs=False):
            seen_sgbds: list[str] = []

            def _call(cmd, params=None, **kw):
                params = params or {}
                if cmd == "ediabas_init":
                    return {"ok": True}
                sg = str(params.get("sgbd") or "").lower()
                jb = str(params.get("job") or "").upper()
                ar = str(params.get("args") or "").upper()
                seen_sgbds.append(f"{sg}:{jb}")
                if jb == "IDENT_FUNKTIONAL":
                    return {"ok": sg == "f01", "sets": [{"VARIANTE": "f01"}]}
                if jb == "IDENT":
                    if sg == "g_airbag":
                        return {"ok": True, "sets": [{"VARIANTE": "acsm4i", "FGNR": vin}]} if airbag_ok else {"ok": False}
                    if sg == "g_cas":
                        return {"ok": True, "sets": [{"VARIANTE": "bdc_g05", "FGNR": vin}]}
                    if sg == "g_motor":
                        return {"ok": True, "sets": [{"VARIANTE": "mevd172", "FGNR": vin}]}
                    if sg == "g_motor2" and dme2_fault:
                        return {"ok": True, "sets": [{"VARIANTE": "mevd172_2", "FGNR": vin}]}
                    if sg == "g_egs":
                        return {"ok": True, "sets": [{"VARIANTE": "gsb231", "FGNR": vin}]}
                    if sg == "g_sme" and ev_sme:
                        return {"ok": True, "sets": [{"VARIANTE": "sme_10", "FGNR": vin}]}
                    return {"ok": False}
                if jb == "FS_LESEN":
                    if unknown_on_fs:
                        return {"ok": False, "execution_state": "UNKNOWN", "process_left_running": True, "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_name": "BmwIstaBridge.exe"}
                    if sg == "g_motor2" and dme2_fault:
                        return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x118001", "F_ORT_TEXT": "Bank 2 mixture fault"}]}
                    return {"ok": True, "sets": [{}]}
                if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                    return {"ok": bdc_hist_ok, "sets": [{}]} if bdc_hist_ok else {"ok": False, "error_text": "BDC history failed"}
                if jb == "STATUS_LESEN" and "KILOMETERSTAND" in ar:
                    return {"ok": True, "sets": [{"STAT_KILOMETERSTAND_WERT": 62000}]}
                if jb.startswith("STATUS_EDR_READ_PUBLIC_DATA_"):
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                if jb == "STATUS_LESEN" and "ALTERUNG_KAPAZITAET" in ar:
                    return {"ok": ev_soh_ok, "sets": [{}]} if ev_soh_ok else {"ok": False, "error_text": "SoH failed"}
                if jb == "STATUS_LESEN" and "ISOLATION" in ar:
                    return {"ok": ev_iso_ok, "sets": [{}]} if ev_iso_ok else {"ok": False, "error_text": "Iso failed"}
                return {"ok": True, "sets": [{}]}

            return _call, seen_sgbds

        # #1 [P2] BDC battery pre-damage history failure blocks PASS
        fn1, _ = _make_audit_mock(bdc_hist_ok=False)
        monkeypatch.setattr(orch.ista_net, "call", fn1)
        r1 = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False))
        assert r1["verdict"] != "PASS" and any("battery pre-damage" in w.lower() for w in r1["warnings"]), r1

        # #2 [P2] PSdZ partial_errors=True blocks PASS
        fn2, _ = _make_audit_mock()
        monkeypatch.setattr(orch.ista_net, "call", fn2)
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {"ok": True, "partial_errors": True, "errors": ["gwsz_failed", "vcm_backup_failed"]})
        r2 = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True))
        assert r2["verdict"] != "PASS" and any("partial_errors" in w.lower() for w in r2["warnings"]), r2

        # #4 [P1] EV HV SoH / isolation failure blocks PASS
        fn4, _ = _make_audit_mock(ev_sme=True, ev_soh_ok=False, ev_iso_ok=False)
        monkeypatch.setattr(orch.ista_net, "call", fn4)
        r4 = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False))
        assert r4["verdict"] != "PASS" and any("soh" in w.lower() for w in r4["warnings"]) and any("isolation" in w.lower() for w in r4["warnings"]), r4

        # #5 [P1] Dual-DME g_motor2 fault is scanned and blocks PASS
        fn5, seen5 = _make_audit_mock(dme2_fault=True)
        monkeypatch.setattr(orch.ista_net, "call", fn5)
        r5 = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False))
        assert any(s.startswith("g_motor2:") for s in seen5), seen5
        assert r5["verdict"] != "PASS" and "g_motor2(mevd172_2)" in (r5.get("dtc_codes_by_ecu") or {}), r5

        # #6 [P1] Missing ACSM (g_airbag) response blocks PASS
        fn6, _ = _make_audit_mock(airbag_ok=False)
        monkeypatch.setattr(orch.ista_net, "call", fn6)
        r6 = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False))
        assert r6["verdict"] != "PASS" and any("acsm" in w.lower() or "airbag" in w.lower() for w in r6["warnings"]), r6

        # #7 [P1] Pre-purchase audit UNKNOWN from EDIABAS immediately aborts and latches bus
        fn7, _ = _make_audit_mock(unknown_on_fs=True)
        monkeypatch.setattr(orch.ista_net, "call", fn7)
        r7 = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False))
        assert r7["ok"] is False and r7.get("bus_latched_unresolved") is True, r7
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        _reset_latch()

        # #3 [P1] server_reset_lock MUST NOT clear lock on exit_code=3 while E-Sys process is still running
        orch.arbiter.set_esys_server_connection(True, vin=vin, target_ip="169.254.1.10", interface="ENET")
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": False, "exit_code": 3})
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "present", "processes": ["E-Sys.exe"], "error": ""})
        r3_blk = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_reset_lock", dry_run=False))
        assert r3_blk["ok"] is False and r3_blk["error_code"] == "ERR_ESYS_SERVER_STILL_OPEN", r3_blk
        assert orch.arbiter.status()["esys_server_connection_open"] is True
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        r3_ok = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_reset_lock", dry_run=False))
        assert r3_ok["ok"] is True and orch.arbiter.status()["esys_server_connection_open"] is False, r3_ok

        # #8 [P1] server_open rejects unbound AUTODETECT (empty vin + empty ip); arbiter rejects mismatched/unbound session
        orch.arbiter.record_vehicle_context(vin="", interface="ENET", target_ip="", reset_if_vin_missing=True)
        r8_blk = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_open", dry_run=True))
        assert r8_blk["ok"] is False and r8_blk["error_code"] == "ERR_SAFETY_BLOCKED", r8_blk
        orch.arbiter.set_esys_server_connection(True, vin="", target_ip="", interface="ENET")
        with pytest.raises(BusConflictError, match="no verified VIN or IP"):
            with orch.arbiter.acquire("esys", "esys_coding", vin=vin_other, target_ip="169.254.1.99", use_esys_server=True):
                pass
        orch.arbiter.set_esys_server_connection(False)

        # #9 [P2] server_close returns ERR_STATE_PERSIST_FAILED if persisting closed state fails
        orch.arbiter.set_esys_server_connection(True, vin=vin, target_ip="169.254.1.10", interface="ENET")
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "exit_code": 0})
        monkeypatch.setattr(orch.arbiter, "_write_shared_state", lambda critical=False: False)
        r9 = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_close", dry_run=False))
        assert r9["ok"] is False and r9["error_code"] == "ERR_STATE_PERSIST_FAILED", r9
        assert orch.arbiter.status()["esys_server_connection_open"] is True
        monkeypatch.undo()
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
        orch.arbiter.set_esys_server_connection(False)

        # #10 [P2] Concurrent start_batch_server is serialized -> only 1 Popen!
        cli_par = type(orch.esys_cli)(cfg_l)
        popen_count = 0
        started_flag = {"up": False}

        def _fake_check(args, **kw):
            if args == ["-check"]:
                return {"ok": started_flag["up"], "exit_code": 0 if started_flag["up"] else 3}
            return {"ok": True}

        class _FakeServerProc:
            pid = 99991
            def poll(self):
                return None

        def _fake_popen(*a, **kw):
            nonlocal popen_count
            popen_count += 1
            time.sleep(0.15)
            started_flag["up"] = True
            return _FakeServerProc()

        real_popen = subprocess.Popen
        monkeypatch.setattr(cli_par, "run_batch", _fake_check)
        monkeypatch.setattr(subprocess, "Popen", _fake_popen)
        res_par: list[dict] = []
        t1 = threading.Thread(target=lambda: res_par.append(cli_par.start_batch_server(dry_run=False, wait_ready_s=5.0)))
        t2 = threading.Thread(target=lambda: res_par.append(cli_par.start_batch_server(dry_run=False, wait_ready_s=5.0)))
        t1.start(); t2.start(); t1.join(timeout=10); t2.join(timeout=10)
        monkeypatch.setattr(subprocess, "Popen", real_popen)
        assert popen_count == 1 and len(res_par) == 2 and all(x.get("ok") for x in res_par), (popen_count, res_par)

        # #11 [P1] ista_vehicle_test aborts immediately on first UNKNOWN (does NOT make 29 more calls!)
        vt_calls = 0

        def _vt_unknown(cmd, params=None, **kw):
            nonlocal vt_calls
            vt_calls += 1
            return {"ok": False, "execution_state": "UNKNOWN", "process_left_running": True, "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_name": "BmwIstaBridge.exe"}

        monkeypatch.setattr(orch.ista_net, "call", _vt_unknown)
        r11 = json.loads(tools["ista_vehicle_test"].fn(interface="ENET", enet_ip="169.254.1.10", scan_mode="f48_groups"))
        assert r11["ok"] is False and r11.get("bus_latched_unresolved") is True and vt_calls == 1, (vt_calls, r11)
        _reset_latch()

        # #12 [P2] ista_abl_session(run_service_procedure) does NOT invoke fallback SGBD after UNKNOWN
        sp_calls: list[str] = []

        def _sp_unknown(cmd, params=None, **kw):
            sp_calls.append(str((params or {}).get("sgbd") or ""))
            return {"ok": False, "execution_state": "UNKNOWN", "process_left_running": True, "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_name": "BmwIstaBridge.exe"}

        monkeypatch.setattr(orch.ista_net, "call", _sp_unknown)
        r12 = json.loads(tools["ista_abl_session"].fn(action="run_service_procedure", procedure_name="zf8hp_atf_temp", interface="ENET", enet_ip="169.254.1.10", dry_run=False))
        assert r12["ok"] is False and r12.get("bus_latched_unresolved") is True and sp_calls == ["gsb231"], (sp_calls, r12)
        _reset_latch()

        # #13 [P2] Detached EDIABAS worker closes stdin on detach and is reaped by close()
        icl = IstaDotNetClient(cfg_l)

        class _FakeDetachedProc:
            pid = 55511
            def __init__(self):
                self.stdin = io.StringIO()
                self.stdout = io.StringIO()
                self._exited = False
            def poll(self):
                return 0 if self._exited else None
            def wait(self, timeout=None):
                if self.stdin.closed:
                    self._exited = True
                return 0

        fp_det = _FakeDetachedProc()
        icl._proc = fp_det  # type: ignore[assignment]
        icl._cleanup_handles(kill_if_alive=False, dcan=False, close_stdin=True)
        assert fp_det.stdin.closed is True
        icl.close()
        assert icl._detached_procs == []

        # #14 [P2] vehicle_health_report with 50% responding ECUs is partial, NOT complete!
        from bmw_ai_bridge.presets import UNIVERSAL_SCAN_GROUPS
        bn2020_groups = list(UNIVERSAL_SCAN_GROUPS["BN2020"])
        half_set = set(bn2020_groups[: len(bn2020_groups) // 2])
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, params=None, **kw: (
                {"ok": True} if cmd == "ediabas_init"
                else (
                    {"ok": str((params or {}).get("sgbd", "")) in half_set, "sets": [{"VARIANTE": (params or {}).get("sgbd")}]}
                    if (params or {}).get("job") == "IDENT"
                    else {"ok": True, "sets": [{}]}
                )
            ),
        )
        r14 = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.10", scan_mode="groups", include_freeze_frames=False,
        ))
        assert r14["scan_status"] == "partial" and r14["partial_scan"] is True and r14["warnings"], r14

        # #15 [P2] ediabas_live_telemetry rejects 32 items x 120 samples (3840 reads)
        items_32 = [{"label": f"i{i}", "sgbd": "bdc", "job": "STATUS_LESEN", "args": ""} for i in range(32)]
        r15 = json.loads(tools["ediabas_live_telemetry"].fn(items=items_32, samples=120, interval_ms=0, interface="ENET", enet_ip="169.254.1.10"))
        assert r15["ok"] is False and r15["error_code"] == "ERR_INVALID_INPUT", r15

        # #16 [P1] ista_abl_session(reboot_ecus) aborts on first UNKNOWN and latches bus
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        rb_dry = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["bdc", "g_kombi"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert rb_dry["ok"] is True and rb_dry.get("plan_hash")
        rb_seen: list[str] = []

        def _rb_unknown(cmd, params=None, **kw):
            if cmd == "ediabas_init":
                return {"ok": True}
            rb_seen.append(str((params or {}).get("sgbd") or ""))
            return {"ok": False, "execution_state": "UNKNOWN", "process_left_running": True, "timed_out": True, "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_name": "BmwIstaBridge.exe"}

        monkeypatch.setattr(orch.ista_net, "call", _rb_unknown)
        r16 = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["bdc", "g_kombi"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=rb_dry["plan_hash"],
        ))
        # Wave 22: reboot_ecus defers gateway ECU ('bdc') to the end so 'g_kombi' runs first and aborts on UNKNOWN before reaching 'bdc'
        assert r16["ok"] is False and rb_seen == ["g_kombi"], (rb_seen, r16)
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        _reset_latch()

        # #17 [P2] ediabas_clear_faults aborts on UNKNOWN pre-clear FS_LESEN before clearing next ECU
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        cf_dry = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc", "komb25"], vin=vin, interface="ENET", enet_ip="169.254.1.10", dry_run=True,
        ))
        assert cf_dry["ok"] is True and cf_dry.get("plan_hash")
        cf_seen: list[str] = []

        def _cf_unknown(cmd, params=None, **kw):
            cf_seen.append(f"{(params or {}).get('sgbd')}:{(params or {}).get('job')}")
            return {"ok": False, "execution_state": "UNKNOWN", "process_left_running": True, "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_name": "BmwIstaBridge.exe"}

        monkeypatch.setattr(orch.ista_net, "call", _cf_unknown)
        r17 = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["bdc", "komb25"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            dry_run=False, confirm_plan_hash=cf_dry["plan_hash"],
        ))
        assert r17["ok"] is False and cf_seen == ["bdc:FS_LESEN"], (cf_seen, r17)
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        _reset_latch()

        # #18 [P2] vehicle_connect aborts on first UNKNOWN instead of masking with later ok=True
        vc_calls = 0

        def _vc_unknown_first(cmd, params=None, **kw):
            nonlocal vc_calls
            if cmd == "ediabas_init":
                return {"ok": True}
            vc_calls += 1
            if vc_calls == 1:
                return {"ok": False, "execution_state": "UNKNOWN", "process_left_running": True, "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_name": "BmwIstaBridge.exe"}
            return {"ok": True, "sets": [{"FGNR": vin}]}

        monkeypatch.setattr(orch.ista_net, "call", _vc_unknown_first)
        r18 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip="169.254.1.10"))
        assert r18["ok"] is False and r18.get("bus_latched_unresolved") is True and vc_calls == 1, (vc_calls, r18)
        _reset_latch()

        # #19 [P2], #20 [P2], #22 [P2] Backup DTC failure, full_backup offline FA/SVT FSC+I-Steps, offline SVT without VIN
        fa_ok = tmp_path / "fa_w15.xml"
        fa_ok.write_text(f'<faList><fa><standardFA vinLong="{vin}" series="F048" typeKey="HT33"/></fa></faList>', encoding="utf-8")
        svt_no_vin = tmp_path / "svt_novin.xml"
        svt_no_vin.write_text('<svt><ecuList><ecu><diagAddr>0x40</diagAddr></ecu></ecuList></svt>', encoding="utf-8")
        svt_with_vin = tmp_path / "svt_vin.xml"
        svt_with_vin.write_text(f'<svt vin="{vin}"><ecuList><ecu><diagAddr>0x40</diagAddr></ecu></ecuList></svt>', encoding="utf-8")

        # #22: offline SVT without VIN + include_ncds=True -> ERR_VIN_UNVERIFIED
        r22 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin, offline_fa_xml=str(fa_ok), offline_svt_xml=str(svt_no_vin), include_ncds=True, enet_ip="169.254.1.10",
        ))
        assert r22["ok"] is False and r22["error_code"] == "ERR_VIN_UNVERIFIED", r22

        # #20: full_backup=True with offline FA + offline SVT (with VIN) STILL runs live_read_vcm and saves ISteps & FSC!
        vcm_called = {"n": 0}

        def _fake_bkp_java(cmd, p=None, **kw):
            if cmd == "live_read_vcm":
                vcm_called["n"] += 1
                return {
                    "ok": True,
                    "vin": vin,
                    "ecu_svt_xml": svt_with_vin.read_text(encoding="utf-8"),
                    "istep_current": "F056-24-11-520",
                    "swt_status": [{"app_id": "0x0143", "status": "ACCEPTED"}],
                }
            if cmd == "live_read_ncds":
                out_d = Path(p["out_dir"])
                np = out_d / "40_000017be.ncd"
                np.write_bytes(b"\x01\x02")
                return {"ok": True, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str(np)}]}
            if cmd == "decode_fa_fp":
                return {"ok": True, "standard_fa": {"series": "F048", "type_key": "HT33", "sa_codes": []}}
            return {"ok": True}

        monkeypatch.setattr(orch.esys_java, "call", _fake_bkp_java)
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, p=None, **kw: {"ok": True, "sets": [{}]} if cmd == "ediabas_job" else {"ok": True},
        )
        r20 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin, offline_fa_xml=str(fa_ok), offline_svt_xml=str(svt_with_vin), full_backup=True, enet_ip="169.254.1.10",
        ))
        assert r20["ok"] is True and vcm_called["n"] == 1, r20
        assert "isteps_json" in r20["files"] and "fsc_status_json" in r20["files"], r20["files"]

        # #19: ediabas_init failure during DTC snapshot -> ERR_DTC_BACKUP_FAILED and NO empty DTC_snapshot.json!
        monkeypatch.setattr(orch.ista_net, "call", lambda cmd, p=None, **kw: {"ok": False, "error_text": "init boom"})
        r19 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin, offline_fa_xml=str(fa_ok), offline_svt_xml=str(svt_with_vin), full_backup=True, enet_ip="169.254.1.10",
        ))
        assert r19["ok"] is False and r19["error_code"] == "ERR_DTC_BACKUP_FAILED", r19
        assert "dtc_snapshot_json" not in (r19.get("files") or {}), r19

        # #21 [P3] Cross-process bus_status detects OS mutex held by another process!
        mx_name = f"Local\\BmwAiBridge_W15Cross_{tmp_path.name}"
        holder_code = (
            "import sys, time; from bmw_ai_bridge.arbiter import VehicleBusArbiter; "
            f"a = VehicleBusArbiter(mutex_name={mx_name!r}, state_file={str(tmp_path / 'cross.json')!r}); "
            "ctx = a.acquire('ediabas', 'other_proc_op'); ctx.__enter__(); "
            "print('HELD', flush=True); sys.stdin.read(); ctx.__exit__(None, None, None)"
        )
        holder = subprocess.Popen(
            [sys.executable, "-c", holder_code],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = holder.stdout.readline().strip()
            assert line == "HELD", f"Holder did not signal HELD: {line!r} err={holder.stderr.read()}"
            arb_other = VehicleBusArbiter(mutex_name=mx_name, state_file=tmp_path / "cross.json")
            st_cross = arb_other.status()
            assert st_cross["locked"] is True and st_cross.get("cross_process_locked") is True, st_cross
        finally:
            if holder.stdin:
                holder.stdin.close()
            try:
                holder.wait(timeout=5)
            except Exception:
                holder.kill()
    finally:
        orch.close()


def test_wave16_structural_invariants_across_all_tools(cfg, tmp_path, monkeypatch):
    """Wave 16: By-construction structural invariants across all 3 clients and all 40 MCP tools."""
    import copy
    import inspect

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.arbiter import UnresolvedExecutionError
    from bmw_ai_bridge.mcp_helpers import wrap_tool_errors
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E48324"
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W16_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w16_bus.json")
    cfg_l.safety.require_golden_backup = False
    cfg_l.safety.require_measured_telemetry_for_live_writes = True

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        assert len(mcp._resource_manager._resources) + len(mcp._resource_manager._templates) == 10
        assert len(mcp._prompt_manager._prompts) == 6

        def _clear_latch() -> None:
            monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
            monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
            monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
            if (orch.arbiter.status().get("unresolved_operation") or {}).get("active"):
                clr = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
                assert clr["ok"] is True and clr["cleared"] is True, clr

        _clear_latch()

        # ------------------------------------------------------------------
        # Invariant 1: Client-level auto-latch + pre-call guard across ALL 3 clients
        # ------------------------------------------------------------------
        dispatches = {"ista": 0, "java": 0, "esys": 0}

        def _ista_inner(cmd, params=None, **kw):
            dispatches["ista"] += 1
            if cmd == "ediabas_job":
                return {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "detach_worker": True,
                    "process_left_running": True,
                    "pid": 77111,
                    "process_name": "BmwIstaBridge.exe",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": "Native EDIABAS APIBUSY stuck",
                }
            return {"ok": True, "cmd": cmd}

        def _java_inner(cmd, params=None, **kw):
            dispatches["java"] += 1
            if cmd == "live_read_svt":
                return {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "process_left_running": True,
                    "pid": 77222,
                    "process_name": "java.exe",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": "PSdZ live call hung",
                }
            return {"ok": True, "cmd": cmd}

        def _esys_inner(args, **kw):
            dispatches["esys"] += 1
            if not kw.get("dry_run", True) and args and args[0].lower() == "-talexecution":
                return {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "process_left_running": True,
                    "pid": 77333,
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": "E-Sys TAL execution timed out",
                }
            return {"ok": True, "args": list(args), "dry_run": kw.get("dry_run", True)}

        monkeypatch.setattr(orch.ista_net, "_call_unlocked", _ista_inner)
        monkeypatch.setattr(orch.esys_java, "_call_unlocked", _java_inner)
        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _esys_inner)

        # 1a. IstaDotNetClient auto-latches on 1st UNKNOWN live call
        r_ista = orch.ista_net.call("ediabas_job", {"sgbd": "bdc", "job": "STATUS_LESEN"})
        assert r_ista["ok"] is False and r_ista.get("bus_latched_unresolved") is True, r_ista
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        assert dispatches["ista"] == 1

        # 1b. While latched, EVERY live call across ALL 3 clients raises UnresolvedExecutionError with 0 dispatches!
        before = dict(dispatches)
        with pytest.raises(UnresolvedExecutionError):
            orch.ista_net.call("ediabas_job", {"sgbd": "g_motor", "job": "IDENT"})
        with pytest.raises(UnresolvedExecutionError):
            orch.esys_java.call("live_read_svt", {"vin": vin})
        with pytest.raises(UnresolvedExecutionError):
            orch.esys_cli.run_batch(["-readfa", "-connection", "c.properties"], dry_run=False)
        assert dispatches == before, f"Worker was invoked while bus was latched: {before} -> {dispatches}"

        # 1c. Offline commands & dry_run & emergency -aborttalexecution MUST stay allowed while latched!
        off_ista = orch.ista_net.call("ediabas_lookup_dtc", {"code": "0x118001"})
        off_java = orch.esys_java.call("inspect_caf", {"caf": "000017be"})
        off_esys = orch.esys_cli.run_batch(["-version"], dry_run=False)
        dry_esys = orch.esys_cli.run_batch(["-talexecution", "x.properties"], dry_run=True)
        abort_esys = orch.esys_cli.run_batch(["-aborttalexecution"], use_server=True, dry_run=False)
        assert all(x.get("ok") is True for x in (off_ista, off_java, off_esys, dry_esys, abort_esys))

        # 1d. wrap_tool_errors converts UnresolvedExecutionError into ERR_EXECUTION_STATE_UNKNOWN JSON cleanly
        @wrap_tool_errors
        def _dummy_live_tool() -> str:
            orch.ista_net.call("ediabas_job", {"sgbd": "bdc", "job": "IDENT"})
            return json.dumps({"ok": True})

        wrapped_res = json.loads(_dummy_live_tool())
        assert wrapped_res["ok"] is False and wrapped_res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN", wrapped_res
        assert wrapped_res.get("bus_latched_unresolved") is True and wrapped_res.get("unresolved_operation"), wrapped_res

        # 1e. EsysJavaWorkerClient and EsysClient ALSO auto-latch on UNKNOWN!
        _clear_latch()
        r_java = orch.esys_java.call("live_read_svt", {"vin": vin})
        assert r_java["ok"] is False and r_java.get("bus_latched_unresolved") is True, r_java
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        with pytest.raises(UnresolvedExecutionError):
            orch.ista_net.call("ediabas_init", {"interface": "ENET"})

        _clear_latch()
        r_esys = orch.esys_cli.run_batch(["-talexecution", "x.properties"], dry_run=False, mutating=True)
        assert r_esys["ok"] is False and r_esys.get("bus_latched_unresolved") is True, r_esys
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        with pytest.raises(UnresolvedExecutionError):
            orch.esys_java.call("live_read_vcm", {"vin": vin})
        _clear_latch()

        # ------------------------------------------------------------------
        # Invariant 2: Live diagnostic tools NEVER dispatch a 2nd live call after UNKNOWN
        # ------------------------------------------------------------------
        diag_cases = [
            ("vehicle_connect", {"interface": "ENET", "enet_ip": "169.254.1.10"}),
            ("vehicle_health_report", {"interface": "ENET", "enet_ip": "169.254.1.10", "scan_mode": "groups", "include_freeze_frames": False}),
            ("vehicle_pre_purchase_audit", {"interface": "ENET", "enet_ip": "169.254.1.10", "include_psdz_forensics": False}),
            ("ista_vehicle_test", {"interface": "ENET", "enet_ip": "169.254.1.10", "scan_mode": "f48_groups"}),
            ("ediabas_run_job", {"sgbd": "bdc", "job": "STATUS_LESEN", "interface": "ENET", "enet_ip": "169.254.1.10", "dry_run": False}),
            ("ediabas_live_telemetry", {"sgbd": "bdc", "jobs": ["STATUS_LESEN", "IDENT"], "samples": 3, "interval_ms": 0, "interface": "ENET", "enet_ip": "169.254.1.10"}),
        ]
        for tname, tkwargs in diag_cases:
            _clear_latch()
            job_calls = {"n": 0}

            def _one_unknown(cmd, params=None, **kw):
                if cmd == "ediabas_init":
                    return {"ok": True}
                job_calls["n"] += 1
                return {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "process_left_running": True,
                    "detach_worker": True,
                    "pid": 88100,
                    "process_name": "BmwIstaBridge.exe",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": f"Simulated UNKNOWN in {tname}",
                }

            monkeypatch.setattr(orch.ista_net, "_call_unlocked", _one_unknown)
            out = json.loads(tools[tname].fn(**tkwargs))
            assert out.get("ok") is False, (tname, out)
            assert job_calls["n"] == 1, f"{tname} dispatched {job_calls['n']} live jobs instead of stopping at 1 on UNKNOWN!"
            assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True, f"{tname} failed to latch bus on UNKNOWN!"
        _clear_latch()

        # ------------------------------------------------------------------
        # Invariant 3: Universal mutating tool sweep — 0 live writes without valid confirm_plan_hash
        # ------------------------------------------------------------------
        live_writes = {"count": 0}

        def _trip_ista(cmd, params=None, **kw):
            if kw.get("authorize_write") or (cmd == "ista_test_automation" and not (params or {}).get("dry_run", True)):
                live_writes["count"] += 1
            return {"ok": False, "error": "stubbed read"}

        def _trip_java(cmd, params=None, **kw):
            if kw.get("mutating"):
                live_writes["count"] += 1
            return {"ok": False, "error": "stubbed read"}

        def _trip_esys(args, **kw):
            if not kw.get("dry_run", True):
                live_writes["count"] += 1
            return {"ok": True, "dry_run": True}

        monkeypatch.setattr(orch.ista_net, "_call_unlocked", _trip_ista)
        monkeypatch.setattr(orch.esys_java, "_call_unlocked", _trip_java)
        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _trip_esys)

        mutating_overrides: dict[str, dict[str, object]] = {
            "esys_read_vcm": {"vcm_target": "WRITE_MASTER_FA", "write_file_path": str(tmp_path / "missing_fa.xml")},
            "esys_fa_edit": {"fa_xml_path": str(tmp_path / "missing_fa.xml"), "write_to_vcm": True},
            "esys_svt_tal_calculate": {"idr_mode": "restore_live", "tal_xml_path": str(tmp_path / "missing.tal")},
            "esys_fsc_swt": {"action": "update", "ecu_diag_hex": "0x63", "base_variant": "HU_NBT2", "application_number": "0x0143"},
            "esys_ecu_advanced": {"batch_command": "setSecOCCounter", "extra_args": ["-diagaddress", "0x50", "-value", "0x01"]},
            "esys_secure_diagnostics": {"action": "lifecycle", "operation": "set_secoc_counter", "extra_args": ["-diagaddress", "0x50"]},
            "ista_abl_session": {"action": "reboot_ecus", "ecu_sgbds": ["bdc"]},
            "ediabas_run_job": {"sgbd": "bdc", "job": "STEUERN_RESET"},
            "ediabas_clear_faults": {"sgbd_list": ["bdc"]},
        }
        swept_mutating = 0
        for tname, tdef in tools.items():
            ann = getattr(tdef, "annotations", None)
            ro_hint = getattr(ann, "read_only_hint", getattr(ann, "readOnlyHint", True)) if ann is not None else True
            if ro_hint is False:
                sig = inspect.signature(tdef.fn)
                if "dry_run" in sig.parameters and "confirm_plan_hash" in sig.parameters:
                    swept_mutating += 1
                    call_kw: dict[str, object] = {
                        "dry_run": False,
                        "confirm_plan_hash": "deadbeef" * 8,
                        **mutating_overrides.get(tname, {}),
                    }
                    # Populate required positional/keyword args with safe dummy strings if needed
                    for pname, param in sig.parameters.items():
                        if pname not in call_kw and param.default is inspect.Parameter.empty:
                            call_kw[pname] = "dummy"
                    raw_out = tdef.fn(**call_kw)
                    parsed = json.loads(raw_out)
                    assert parsed.get("ok") is False, f"Mutating tool {tname} returned ok=True without valid plan_hash: {parsed}"
                    assert parsed.get("error_code") != "ERR_INTERNAL", (
                        f"Mutating tool {tname} crashed with ERR_INTERNAL during sweep (bad kwarg?): {parsed}"
                    )
        assert swept_mutating >= 10, f"Expected >= 10 guarded mutating tools, swept {swept_mutating}"
        assert live_writes["count"] == 0, f"Mutating tool sweep leaked {live_writes['count']} live writes!"

        # ------------------------------------------------------------------
        # Invariant 4: Central AUTODETECT target-binding gate in EsysClient
        # ------------------------------------------------------------------
        for bad_kw in (
            {"interface": "ENET", "enet_ip": "", "vin": ""},
            {"interface": "ENET", "enet_ip": "", "vin": "AUTODETECT"},
            {"interface": "ENET", "enet_ip": "", "vin": "AUTODETECT_DIAGADR12"},
            {"interface": "ENET", "enet_ip": "169.254.1.10", "vin": "AUTODETECT"},
            {"interface": "ICOM", "enet_ip": "169.254.92.38", "vin": "AUTODETECT"},
        ):
            with pytest.raises(ValueError, match="AUTODETECT|Explicit target"):
                orch.esys_cli.connection_properties_lines(**bad_kw, require_explicit_target=True)
            with pytest.raises(ValueError, match="AUTODETECT|Explicit target"):
                orch.esys_cli.write_connection_config(**bad_kw, require_explicit_target=True)

        # Valid explicit targets succeed
        lines_vin = orch.esys_cli.connection_properties_lines(interface="ENET", vin=vin, require_explicit_target=True)
        assert f"GATEWAY_VIN = {vin}" in lines_vin, lines_vin
        lines_ip = orch.esys_cli.connection_properties_lines(interface="ENET", enet_ip="169.254.1.10", require_explicit_target=True)
        assert "URL = tcp://169.254.1.10:6801" in lines_ip, lines_ip

        # write_tal_execution_config & write_swt_action_config forward require_explicit_target=True
        tal_dummy = tmp_path / "dummy.tal"
        tal_dummy.write_text("<tal/>", encoding="utf-8")
        with pytest.raises(ValueError, match="AUTODETECT|Explicit target"):
            orch.esys_cli.write_tal_execution_config(
                tal_path=tal_dummy, interface="ENET", enet_ip="", vin="", require_explicit_target=True,
            )
        with pytest.raises(ValueError, match="AUTODETECT|Explicit target"):
            orch.esys_cli.write_swt_action_config(
                swt_action="update", diag_address="0x63", base_variant="HU_NBT2",
                application_number="0x0143", upgrade_index="0x0001",
                interface="ENET", enet_ip="", vin="AUTODETECT", require_explicit_target=True,
            )
    finally:
        orch.close()


def test_wave17_unified_scanner_verdict_and_readonly_orchestrator(cfg, tmp_path, monkeypatch):
    """Wave 17: Unified EdiabasScanner + Fail-Closed AuditVerdictBuilder + ExecutionOrchestrator.execute_readonly."""
    import copy
    import time

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.arbiter import BusConflictError, UnresolvedExecutionError
    from bmw_ai_bridge.diagnostics import (
        AuditVerdictBuilder,
        compute_scan_completeness,
        expand_powertrain_groups,
    )
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    # ------------------------------------------------------------------
    # 1. AuditVerdictBuilder — mathematical fail-closed PASS invariants
    # ------------------------------------------------------------------
    # 1a. Zero checks CANNOT produce PASS
    vb_empty = AuditVerdictBuilder()
    out_empty = vb_empty.build(vehicle_responded=True)
    assert out_empty["verdict"] == "INCOMPLETE" and out_empty["warnings"], out_empty

    # 1b. Only optional (required_for_pass=False) checks CANNOT produce PASS
    vb_opt = AuditVerdictBuilder()
    vb_opt.ok("info_only", "just info", required_for_pass=False)
    assert vb_opt.build(vehicle_responded=True)["verdict"] == "INCOMPLETE"

    # 1c. Any UNAVAILABLE required check blocks PASS -> REVIEW
    vb_unavail = AuditVerdictBuilder()
    vb_unavail.ok("vin_check", "ok")
    vb_unavail.unavailable("ev_soh", "SoH read failed")
    out_u = vb_unavail.build(vehicle_responded=True)
    assert out_u["verdict"] == "REVIEW" and "SoH read failed" in out_u["warnings"], out_u

    # 1d. Any FAIL check -> HIGH_RISK (overrides REVIEW/PASS)
    vb_fail = AuditVerdictBuilder()
    vb_fail.ok("vin_check", "ok")
    vb_fail.warn("minor", "1 stored DTC")
    vb_fail.fail("odometer", "GWSZ vs KOMBI mismatch")
    out_f = vb_fail.build(vehicle_responded=True)
    assert out_f["verdict"] == "HIGH_RISK" and len(out_f["red_flags"]) == 1, out_f

    # 1e. All required checks OK + 0 warnings + 0 red_flags -> PASS
    vb_pass = AuditVerdictBuilder()
    vb_pass.ok("vin_check", "ok")
    vb_pass.ok("odometer", "ok")
    vb_pass.ok("acsm_edr", "clean")
    out_p = vb_pass.build(vehicle_responded=True)
    assert out_p["verdict"] == "PASS" and out_p["required_checks_ok"] == 3 and out_p["required_checks_total"] == 3, out_p

    # ------------------------------------------------------------------
    # 2. expand_powertrain_groups + compute_scan_completeness (85% rule)
    # ------------------------------------------------------------------
    bn2020_exp = expand_powertrain_groups(["g_cas", "g_motor"], is_eseries=False, is_motorrad=False)
    assert {"g_motor", "g_motor2", "g_sme", "g_eme", "g_eme2"} <= set(bn2020_exp), bn2020_exp
    eseries_exp = expand_powertrain_groups(["d_cas", "d_motor"], is_eseries=True)
    assert {"d_motor", "d_motor2"} <= set(eseries_exp) and "g_sme" not in eseries_exp, eseries_exp

    c_half = compute_scan_completeness(probed=10, responding=5, dtc_reads_ok=5, dtc_reads_failed=0, dtc_failed_ecus=[])
    assert c_half["ok"] is True and c_half["scan_status"] == "partial" and c_half["partial_scan"] is True, c_half
    c_full = compute_scan_completeness(probed=10, responding=9, dtc_reads_ok=9, dtc_reads_failed=0, dtc_failed_ecus=[])
    assert c_full["ok"] is True and c_full["scan_status"] == "complete" and c_full["partial_scan"] is False, c_full
    c_dtc_fail = compute_scan_completeness(probed=10, responding=9, dtc_reads_ok=0, dtc_reads_failed=9, dtc_failed_ecus=["bdc"])
    assert c_dtc_fail["ok"] is False and c_dtc_fail["scan_status"] == "dtc_read_failed", c_dtc_fail

    # ------------------------------------------------------------------
    # 3. EdiabasScanner + ExecutionOrchestrator.execute_readonly end-to-end
    # ------------------------------------------------------------------
    vin = "WBXHT3C30G5E48324"
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W17_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w17_bus.json")
    cfg_l.safety.require_golden_backup = False

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

        # 3a. execute_readonly automatically latches UNKNOWN even when fn bypasses client hooks!
        ro_res = orch.execute_readonly(
            owner="esys",
            operation="w17_ro_unknown_test",
            interface="ENET",
            target_ip="169.254.1.10",
            vin=vin,
            fn=lambda: {
                "ok": False,
                "execution_state": "UNKNOWN",
                "process_left_running": True,
                "pid": 66101,
                "process_name": "java.exe",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "PSdZ read hung",
            },
        )
        assert ro_res["ok"] is False and ro_res.get("bus_latched_unresolved") is True, ro_res
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        with pytest.raises(BusConflictError, match="unresolved"):
            orch.execute_readonly(owner="ediabas", operation="w17_blocked", fn=lambda: {"ok": True})
        assert orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)["cleared"] is True

        # 3b. EdiabasScanner enforces monotonic time budget and marks budget_exceeded + partial
        calls_t = {"n": 0}
        real_mono = time.monotonic
        fake_clock = {"t": real_mono()}

        def _slow_call(cmd, params=None, **kw):
            calls_t["n"] += 1
            fake_clock["t"] += 2.0
            if (params or {}).get("job") == "IDENT":
                return {"ok": True, "sets": [{"VARIANTE": (params or {}).get("sgbd")}]}
            return {"ok": True, "sets": [{}]}

        monkeypatch.setattr(orch.ista_net, "call", _slow_call)
        monkeypatch.setattr("bmw_ai_bridge.diagnostics.time.monotonic", lambda: fake_clock["t"])
        sc = orch.make_scanner(owner="ediabas", vin_hint=vin)
        summ = sc.scan_ecus(
            ["g_cas", "g_motor", "g_kombi", "g_dsc", "g_egs"],
            interface="ENET",
            remote_host="169.254.1.10",
            max_duration_s=1.0,
        )
        assert summ.budget_exceeded is True and summ.responding_ecus == 1 and summ.partial_scan is True, summ
        monkeypatch.setattr("bmw_ai_bridge.diagnostics.time.monotonic", real_mono)

        # 3c. EdiabasScanner aborts immediately on UNKNOWN and latches bus
        unk_calls = {"n": 0}

        def _unk_scan(cmd, params=None, **kw):
            unk_calls["n"] += 1
            return {
                "ok": False,
                "execution_state": "UNKNOWN",
                "process_left_running": True,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "process_name": "BmwIstaBridge.exe",
            }

        monkeypatch.setattr(orch.ista_net, "call", _unk_scan)
        with pytest.raises(UnresolvedExecutionError):
            sc.scan_ecus(["g_cas", "g_motor", "g_kombi"], interface="ENET", remote_host="169.254.1.10")
        assert unk_calls["n"] == 1
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        assert orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)["cleared"] is True

        # 3d. vehicle_pre_purchase_audit emits structured audit_checks from AuditVerdictBuilder
        def _clean_audit_call(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            sg = str(params.get("sgbd") or "").lower()
            jb = str(params.get("job") or "").upper()
            ar = str(params.get("args") or "").upper()
            if jb == "IDENT_FUNKTIONAL":
                return {"ok": sg == "f01", "sets": [{"VARIANTE": "f01"}]}
            if jb == "IDENT":
                vmap = {
                    "g_cas": "bdc_g05", "g_motor": "mevd172", "g_kombi": "komb25",
                    "g_dsc": "dsc_25", "g_egs": "gsb231", "g_airbag": "acsm4i",
                    "g_mmi": "hu_nbt2", "g_motor2": "mevd172_2", "g_eme": "eme_01", "g_sme": "sme_01",
                }
                if sg in vmap:
                    return {"ok": True, "sets": [{"VARIANTE": vmap[sg], "FGNR": vin}]}
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if jb == "STATUS_LESEN" and "KILOMETERSTAND" in ar:
                return {"ok": True, "sets": [{"STAT_KILOMETERSTAND_WERT": 54000}]}
            if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_HIST_COUNT": 0}]}
            if jb.startswith("STATUS_EDR_READ_PUBLIC_DATA_"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_EDR_DATA": "00 00 00 00"}]}
            if sg == "sme_01" and jb == "STATUS_LESEN":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_SOH_WERT": 96.0, "STAT_ISOLATIONSWIDERSTAND_WERT": 5000}]}
            return {"ok": True, "sets": [{}]}

        monkeypatch.setattr(orch.ista_net, "call", _clean_audit_call)
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
                "vcm_backup": {"vin": vin},
                "ecu_context": [
                    {"diag_addr": "0x12", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                    {"diag_addr": "0x13", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                ],
            },
        )
        pa_clean = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True,
        ))
        assert pa_clean["verdict"] == "PASS", (pa_clean.get("warnings"), pa_clean.get("red_flags"))
        assert pa_clean.get("audit_checks") and pa_clean["required_checks_ok"] == pa_clean["required_checks_total"], pa_clean
    finally:
        orch.close()


def test_wave18_findings_23_to_31_regressions(cfg, tmp_path, monkeypatch):
    """Wave 18: Exact regression tests for findings #23-#31 from znalezione_bledy_od_15-54.txt."""
    import copy
    from datetime import datetime, timezone

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.presets import UNIVERSAL_SCAN_GROUPS
    from bmw_ai_bridge.safety import sha256_file
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E48324"
    vin_other = "WBA00000000000001"
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W18_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w18_bus.json")
    cfg_l.safety.require_golden_backup = False
    cfg_l.safety.require_measured_telemetry_for_live_writes = True

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40

        def _clear_latch() -> None:
            monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
            monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
            monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
            if (orch.arbiter.status().get("unresolved_operation") or {}).get("active"):
                clr = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
                assert clr["ok"] is True and clr["cleared"] is True, clr

        _clear_latch()

        # #23 [P2] rollback_plan includes BOTH NCD step for covered ECUs AND VO fallback + warning for missing-NCD ECUs
        bdir_23 = cfg_l.paths.backups_dir / vin / "20261129_180000"
        bdir_23.mkdir(parents=True, exist_ok=True)
        fa_23 = bdir_23 / "FA.xml"
        svt_23 = bdir_23 / "SVT_ist.xml"
        ncd_40 = bdir_23 / "40_000017be.ncd"
        fa_23.write_text(f'<faList><fa><standardFA vinLong="{vin}" series="F048" typeKey="HT33"/></fa></faList>', encoding="utf-8")
        svt_23.write_text(f'<svt vin="{vin}"><ecuList><ecu><diagAddr>0x40</diagAddr></ecu><ecu><diagAddr>0x60</diagAddr></ecu></ecuList></svt>', encoding="utf-8")
        ncd_40.write_bytes(b"\x01\x02\x03\x04")
        m_23 = {
            "ok": True,
            "vin": vin,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "ncd_count": 1,
            "files": {"fa_xml": str(fa_23), "svt_ist_xml": str(svt_23), "ncd_40_000017be": str(ncd_40)},
            "sha256": {
                "fa_xml": sha256_file(fa_23),
                "svt_ist_xml": sha256_file(svt_23),
                "ncd_40_000017be": sha256_file(ncd_40),
            },
        }
        orch.safety.sign_backup_manifest(m_23)
        (bdir_23 / "golden_manifest.json").write_text(json.dumps(m_23), encoding="utf-8")
        r23 = json.loads(tools["vehicle_backups_manage"].fn(
            action="rollback_plan", vin=vin, backup_dir=str(bdir_23), target_ecus_hex=["0x40", "0x60"],
        ))
        assert r23["ok"] is True, r23
        actions_23 = [s["action"] for s in r23["rollback_steps"]]
        assert "restore_ncd_fdl" in actions_23 and "restore_vo_coding_0x60" in actions_23, actions_23
        assert r23["missing_ncd_ecus"] == ["0x60"] and r23["warnings"], r23

        # #24 [P2] esys_fa_edit(vin="", write_to_vcm=True) blocks writing foreign FA XML to live context VIN!
        orch.arbiter.record_vehicle_context(
            vin=vin_other, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        fa_foreign = tmp_path / "fa_foreign.xml"
        fa_foreign.write_text(f'<faList><fa><standardFA vinLong="{vin}" series="F048" typeKey="HT33"><salapaElement>544</salapaElement></standardFA></fa></faList>', encoding="utf-8")
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {"ok": True, "valid": True, "valid_b": True})
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "dry_run": True})
        r24 = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(fa_foreign), vin="", add_salapa=["6CP"], write_to_vcm=True, dry_run=True,
        ))
        assert r24["ok"] is False and r24["error_code"] == "ERR_VIN_MISMATCH" and not r24.get("plan_registered"), r24

        # #25 [P2] vehicle_snapshot_backup rejects live_read_vcm without FA/SVT (e.g. only fsc_status)
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {"ok": True, "vin": vin, "fsc_status": []})
        r25 = json.loads(tools["vehicle_snapshot_backup"].fn(vin=vin, enet_ip="169.254.1.10", include_ncds=False))
        assert r25["ok"] is False and r25["error_code"] == "ERR_BACKUP_FAILED", r25

        # #25b verify_backup_dir rejects manifest missing FA or SVT
        bdir_nofa = tmp_path / "bkp_nofa"
        bdir_nofa.mkdir()
        lv = bdir_nofa / "live_vcm.json"
        lv.write_text('{"ok": true}', encoding="utf-8")
        (bdir_nofa / "golden_manifest.json").write_text(json.dumps({
            "ok": True, "vin": vin, "created_utc": datetime.now(timezone.utc).isoformat(),
            "files": {"live_vcm_json": str(lv)}, "sha256": {"live_vcm_json": sha256_file(lv)},
        }), encoding="utf-8")
        v25 = orch.safety.verify_backup_dir(bdir_nofa, expected_vin=vin)
        assert v25["ok"] is False and any("missing required" in e.lower() for e in v25["xml_errors"]), v25

        # #26 [P2] server_open latches unresolved bus on UNKNOWN / process_left_running timeout
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: {
                "ok": False, "timed_out": True, "execution_state": "UNKNOWN",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_left_running": True, "pid": 51515,
            },
        )
        r26 = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_open", vin=vin, enet_ip="169.254.1.10", dry_run=False,
        ))
        assert r26["ok"] is False and r26.get("bus_latched_unresolved") is True, r26
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        _clear_latch()

        # #28 [P2] Partial FS_LESEN errors in DTC backup MUST NOT be hidden as full success
        fa_28 = tmp_path / "fa_28.xml"
        svt_28 = tmp_path / "svt_28.xml"
        fa_28.write_text(f'<faList><fa><standardFA vinLong="{vin}" series="F048" typeKey="HT33"/></fa></faList>', encoding="utf-8")
        svt_28.write_text(f'<svt vin="{vin}"><ecuList><ecu><diagAddr>0x40</diagAddr></ecu></ecuList></svt>', encoding="utf-8")
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: (
                {"ok": True, "vin": vin, "ecu_svt_xml": svt_28.read_text(encoding="utf-8"), "istep_current": "F056-24-11-520", "swt_status": []}
                if cmd == "live_read_vcm"
                else (
                    {"ok": True, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str((Path(p["out_dir"]) / "40_000017be.ncd").write_bytes(b"\x01") and (Path(p["out_dir"]) / "40_000017be.ncd"))}]}
                    if cmd == "live_read_ncds"
                    else {"ok": True, "standard_fa": {"series": "F048", "type_key": "HT33", "sa_codes": []}}
                )
            ),
        )
        # Only 1st ECU responds; 29 fail -> ERR_DTC_BACKUP_FAILED (not hidden ok=True!)
        first_sgbd = UNIVERSAL_SCAN_GROUPS["BN2020"][0]
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, p=None, **kw: (
                {"ok": True} if cmd == "ediabas_init"
                else ({"ok": True, "sets": [{}]} if (p or {}).get("sgbd") == first_sgbd else {"ok": False, "error_text": "no response"})
            ),
        )
        r28 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin, offline_fa_xml=str(fa_28), offline_svt_xml=str(svt_28), full_backup=True, enet_ip="169.254.1.10",
        ))
        assert r28["ok"] is False and r28["error_code"] == "ERR_DTC_BACKUP_FAILED", r28

        # #29 [P3] reboot_ecus preserves UNKNOWN execution_state & latch details when ediabas_init returns UNKNOWN
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        rb_dry29 = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["bdc"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert rb_dry29["ok"] is True and rb_dry29.get("plan_hash")
        monkeypatch.setattr(
            orch.ista_net,
            "_call_unlocked",
            lambda cmd, p=None, **kw: {
                "ok": False, "execution_state": "UNKNOWN", "process_left_running": True,
                "pid": 4242, "process_name": "BmwIstaBridge.exe", "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "ediabas_init stuck in APIBUSY",
            },
        )
        monkeypatch.undo()
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
        monkeypatch.setattr(
            orch.ista_net,
            "_call_unlocked",
            lambda cmd, p=None, **kw: {
                "ok": False, "execution_state": "UNKNOWN", "process_left_running": True,
                "pid": 4242, "process_name": "BmwIstaBridge.exe", "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "ediabas_init stuck in APIBUSY",
            },
        )
        r29 = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["bdc"], vin=vin, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=rb_dry29["plan_hash"],
        ))
        assert r29["ok"] is False and r29["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN", r29
        assert r29.get("execution_state") == "UNKNOWN" and r29.get("bus_latched_unresolved") is True and r29.get("pid") == 4242, r29
        _clear_latch()

        # #30 [P3] vehicle_snapshot_backup detects missing NCD path / worker count mismatch & verify_backup_dir rejects ncd_count mismatch
        monkeypatch.setattr(
            orch.esys_java,
            "_call_unlocked",
            lambda cmd, p=None, **kw: (
                {"ok": True, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str(tmp_path / "does_not_exist.ncd")}]}
                if cmd == "live_read_ncds"
                else ({"ok": True, "vin": vin, "ecu_svt_xml": svt_28.read_text(encoding="utf-8")} if cmd == "live_read_vcm" else {"ok": True})
            ),
        )
        r30 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=vin, offline_fa_xml=str(fa_28), offline_svt_xml=str(svt_28), include_ncds=True, enet_ip="169.254.1.10",
        ))
        assert r30["ok"] is False and r30["error_code"] == "ERR_NCD_BACKUP_FAILED" and r30["ncd_count"] == 0, r30
        bdir_bad_cnt = tmp_path / "bkp_bad_cnt"
        bdir_bad_cnt.mkdir()
        fa_c = bdir_bad_cnt / "FA.xml"
        svt_c = bdir_bad_cnt / "SVT_ist.xml"
        fa_c.write_text(fa_28.read_text(encoding="utf-8"), encoding="utf-8")
        svt_c.write_text(svt_28.read_text(encoding="utf-8"), encoding="utf-8")
        m_bad_cnt = {
            "ok": True, "vin": vin, "created_utc": datetime.now(timezone.utc).isoformat(),
            "ncd_count": 2,
            "files": {"fa_xml": str(fa_c), "svt_ist_xml": str(svt_c)},
            "sha256": {"fa_xml": sha256_file(fa_c), "svt_ist_xml": sha256_file(svt_c)},
        }
        orch.safety.sign_backup_manifest(m_bad_cnt)
        (bdir_bad_cnt / "golden_manifest.json").write_text(json.dumps(m_bad_cnt), encoding="utf-8")
        v30 = orch.safety.verify_backup_dir(bdir_bad_cnt, expected_vin=vin)
        assert v30["ok"] is False and any("ncd_count mismatch" in e for e in v30["hash_errors"]), v30

        # #31 [P2] vehicle_health_report MUST NOT return ok=True/complete when final IDENT or final FS_LESEN_DETAIL returns UNKNOWN!
        last_sgbd = UNIVERSAL_SCAN_GROUPS["BN2020"][-1]

        def _hr_last_ident_unk(cmd, p=None, **kw):
            p = p or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if p.get("job") == "IDENT" and p.get("sgbd") == last_sgbd:
                return {
                    "ok": False, "execution_state": "UNKNOWN", "process_left_running": True,
                    "pid": 61616, "process_name": "BmwIstaBridge.exe", "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                }
            if p.get("job") == "IDENT":
                return {"ok": True, "sets": [{"VARIANTE": p.get("sgbd"), "FGNR": vin}]}
            return {"ok": True, "sets": [{}]}

        monkeypatch.setattr(orch.ista_net, "_call_unlocked", _hr_last_ident_unk)
        r31a = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.10", scan_mode="groups", include_freeze_frames=False,
        ))
        assert r31a["ok"] is False and r31a["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN" and r31a.get("bus_latched_unresolved") is True, r31a
        _clear_latch()

        def _hr_last_ff_unk(cmd, p=None, **kw):
            p = p or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if p.get("job") == "IDENT":
                return {"ok": True, "sets": [{"VARIANTE": p.get("sgbd"), "FGNR": vin}]}
            if p.get("job") == "FS_LESEN" and p.get("sgbd") == last_sgbd:
                return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Last fault"}]}
            if p.get("job") == "FS_LESEN_DETAIL":
                return {
                    "ok": False, "execution_state": "UNKNOWN", "process_left_running": True,
                    "pid": 61617, "process_name": "BmwIstaBridge.exe", "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                }
            return {"ok": True, "sets": [{}]}

        monkeypatch.setattr(orch.ista_net, "_call_unlocked", _hr_last_ff_unk)
        r31b = json.loads(tools["vehicle_health_report"].fn(
            interface="ENET", enet_ip="169.254.1.10", scan_mode="groups", include_freeze_frames=True,
        ))
        assert r31b["ok"] is False and r31b["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN" and r31b.get("bus_latched_unresolved") is True, r31b
        _clear_latch()
    finally:
        orch.close()


def test_wave19_findings_32_to_38_regressions(cfg, tmp_path, monkeypatch):
    """Wave 19: Exact regression tests for findings #32-#38 from znalezione_bledy_od_15-54.txt."""
    import copy

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.diagnostics import AuditVerdictBuilder
    from bmw_ai_bridge.mcp_helpers import validate_test_automation_target_binding
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server

    # 0. AuditVerdictBuilder mandatory check registry blocks PASS whenever ANY declared check is omitted!
    vb_reg = AuditVerdictBuilder(required_checks=["vin_ok", "bdc_history", "psdz_vcm_backup"])
    vb_reg.ok("vin_ok", "consistent")
    vb_reg.ok("bdc_history", "clean")
    reg_out = vb_reg.build(vehicle_responded=True)
    assert reg_out["verdict"] == "REVIEW" and any("psdz_vcm_backup" in w for w in reg_out["warnings"]), reg_out

    vin = "WBXHT3C30G5E48324"
    vin_foreign = "WBA5A5C50ED501234"
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W19_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w19_bus.json")
    cfg_l.safety.require_golden_backup = False

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

        full_ecus = {
            "g_cas": "bdc_g05", "g_motor": "mevd172", "g_kombi": "komb25",
            "g_egs": "gsb231", "g_dsc": "dsc_25", "g_airbag": "acsm4i", "g_mmi": "nbtevo",
        }

        def _make_ista(ecu_map: dict[str, str]):
            def _fn(cmd, p=None, **kw):
                p = p or {}
                if cmd == "ediabas_init":
                    return {"ok": True}
                sg = str(p.get("sgbd") or "").lower()
                jb = str(p.get("job") or "").upper()
                ar = str(p.get("args") or "").upper()
                if jb == "IDENT_FUNKTIONAL":
                    return {"ok": sg == "f01", "sets": [{"VARIANTE": "f01"}]}
                if jb == "IDENT":
                    if sg in ecu_map:
                        return {"ok": True, "sets": [{"VARIANTE": ecu_map[sg], "FGNR": vin}]}
                    return {"ok": False}
                if jb == "STATUS_LESEN" and "KILOMETERSTAND" in ar:
                    return {"ok": True, "sets": [{"STAT_KILOMETERSTAND_WERT": 54000}]}
                return {"ok": True, "sets": [{}]}
            return _fn

        # #32 [P1] 3/11 ECUs (g_cas, g_motor, g_airbag) + single odometer source MUST NOT return PASS!
        monkeypatch.setattr(orch.ista_net, "call", _make_ista({"g_cas": "bdc_g05", "g_motor": "mevd172", "g_airbag": "acsm4i"}))
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000},
                "vcm_backup": {"vin": vin},
                "ecu_context": [
                    {"diag_addr": "0x12", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                    {"diag_addr": "0x13", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                ],
            },
        )
        r32 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True,
        ))
        assert r32["verdict"] != "PASS" and r32["probed_ecus"] >= 10 and "coverage_ratio" in r32, r32
        chk_names_32 = {c["name"]: c["status"] for c in r32.get("audit_checks") or []}
        assert chk_names_32.get("cross_ecu_odometer_match") == "UNAVAILABLE", chk_names_32
        assert chk_names_32.get("core_chassis_ecus_present") == "UNAVAILABLE", chk_names_32

        # #34 [P1] Missing BDC/gateway (g_cas does not respond) MUST NOT return PASS!
        no_bdc = {k: v for k, v in full_ecus.items() if k != "g_cas"}
        monkeypatch.setattr(orch.ista_net, "call", _make_ista(no_bdc))
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
                "vcm_backup": {"vin": vin},
                "ecu_context": [
                    {"diag_addr": "0x12", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                    {"diag_addr": "0x13", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                ],
            },
        )
        r34 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True,
        ))
        assert r34["verdict"] != "PASS", r34
        chk_34 = {c["name"]: c["status"] for c in r34.get("audit_checks") or []}
        assert chk_34.get("bdc_battery_predamage_history") == "UNAVAILABLE", chk_34

        # #35 [P1] Empty PSdZ ecu_context=[] MUST NOT return PASS!
        monkeypatch.setattr(orch.ista_net, "call", _make_ista(full_ecus))
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
                "vcm_backup": {"vin": vin},
                "ecu_context": [],
            },
        )
        r35 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True,
        ))
        assert r35["verdict"] != "PASS", r35
        chk_35 = {c["name"]: c["status"] for c in r35.get("audit_checks") or []}
        assert chk_35.get("psdz_ecu_flash_counters") == "UNAVAILABLE", chk_35

        # #37 [P1] Empty PSdZ vcm_backup={} MUST NOT return PASS!
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
                "vcm_backup": {},
                "ecu_context": [
                    {"diag_addr": "0x12", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                    {"diag_addr": "0x13", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                ],
            },
        )
        r37 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True,
        ))
        assert r37["verdict"] != "PASS", r37
        chk_37 = {c["name"]: c["status"] for c in r37.get("audit_checks") or []}
        assert chk_37.get("psdz_vcm_backup_vin") == "UNAVAILABLE", chk_37

        # #38 [P1] DME 0x12 with performed_flash_cycles=None & prog_counter=None MUST NOT coerce to 0 / PASS!
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
                "vcm_backup": {"vin": vin},
                "ecu_context": [{"diag_addr": "0x12", "base_variant": "DME_BAC2", "performed_flash_cycles": None, "prog_counter": None}],
            },
        )
        r38 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=True,
        ))
        assert r38["verdict"] != "PASS", r38
        chk_38 = {c["name"]: c["status"] for c in r38.get("audit_checks") or []}
        assert chk_38.get("psdz_ecu_flash_counters") == "UNAVAILABLE", chk_38

        # #33 [P2] TestAutomationResult pointing outside allowed write roots is blocked!
        outside_dir = Path("C:/Users/Public/outside_ta_dir")
        ta_cfg = tmp_path / "ta_outside.json"
        ta_cfg.write_text(json.dumps({
            "TestAutomationResult": str(outside_dir),
            "GlobalActions": [{"Action": "VehicleIdentificationAndTestAction"}],
        }), encoding="utf-8")
        ta_err = validate_test_automation_target_binding(
            ta_cfg,
            expected_ip="169.254.1.10",
            expected_vin=vin,
            expected_interface="ENET",
            allowed_result_roots=(cfg_l.paths.exports_dir,),
        )
        assert ta_err is not None and "TestAutomationResult" in ta_err, ta_err
        r33 = json.loads(tools["ista_abl_session"].fn(
            action="test_automation",
            test_automation_config_json=str(ta_cfg),
            vin=vin,
            interface="ENET",
            enet_ip="169.254.1.10",
            dry_run=True,
        ))
        assert r33["ok"] is False and r33["error_code"] == "ERR_SAFETY_BLOCKED", r33

        # #36 [P2] esys_secure_diagnostics(batch_read) & esys_ecu_advanced(read-only) block foreign -connection properties!
        foreign_conn = tmp_path / "foreign_conn.properties"
        foreign_conn.write_text(
            f"CONNECTION = gateway_url\nURL = tcp://192.0.2.55:6801\nGATEWAY_VIN = {vin_foreign}\n",
            encoding="ascii",
        )
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True})
        r36a = json.loads(tools["esys_secure_diagnostics"].fn(
            action="batch_read",
            operation="read_secoc_state",
            extra_args=["-connection", str(foreign_conn)],
            vin=vin,
            interface="ENET",
            enet_ip="169.254.1.10",
            dry_run=True,
        ))
        assert r36a["ok"] is False and r36a["error_code"] == "ERR_SAFETY_BLOCKED", r36a

        r36b = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="readsvt",
            extra_args=["-connection", str(foreign_conn)],
            vin=vin,
            interface="ENET",
            enet_ip="169.254.1.10",
            dry_run=True,
        ))
        assert r36b["ok"] is False and r36b["error_code"] == "ERR_SAFETY_BLOCKED", r36b
    finally:
        orch.close()


def test_wave20_sensitive_functions_adversarial_stress(cfg, tmp_path, monkeypatch):
    """Wave 20: Heavy adversarial stress suite targeting the 10 most brick-sensitive functions & safety boundaries."""
    import copy
    import json as _json_mod
    import threading
    import time
    from datetime import datetime, timezone

    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
    from bmw_ai_bridge.safety import sha256_file
    from bmw_ai_bridge.server import create_server

    vin = "WBXHT3C30G5E48324"
    vin_other = "WBA5A5C50ED501234"
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W20_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w20_bus.json")
    cfg_l.safety.require_golden_backup = True
    cfg_l.safety.require_measured_telemetry_for_live_writes = True

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

        # Build verified Golden Backup (FA + SVT + NCD for 0x40 and 0x63)
        def _create_verified_backup(target_vin: str, *, include_ncds: bool = True) -> Path:
            bdir = cfg_l.paths.backups_dir / target_vin / f"20261129_{int(time.time() * 1000) % 1000000}"
            bdir.mkdir(parents=True, exist_ok=True)
            fa_p = bdir / "FA.xml"
            svt_p = bdir / "SVT_ist.xml"
            fa_p.write_text(
                f'<?xml version="1.0" encoding="utf-8"?><faList><fa><standardFA vinLong="{target_vin}" series="F048" typeKey="HT33"/></fa></faList>',
                encoding="utf-8",
            )
            svt_p.write_text(
                f'<?xml version="1.0" encoding="utf-8"?><svt vin="{target_vin}"><ecuList>'
                '<ecu><diagAddr>0x40</diagAddr></ecu><ecu><diagAddr>0x63</diagAddr></ecu>'
                '<ecu><diagAddr>0x12</diagAddr></ecu><ecu><diagAddr>0x13</diagAddr></ecu>'
                '</ecuList></svt>',
                encoding="utf-8",
            )
            files_m = {"fa_xml": str(fa_p), "svt_ist_xml": str(svt_p)}
            shas_m = {"fa_xml": sha256_file(fa_p), "svt_ist_xml": sha256_file(svt_p)}
            ncd_cnt = 0
            if include_ncds:
                for addr, caf in (("40", "000017be"), ("63", "00001ef6")):
                    np = bdir / f"{addr}_{caf}.ncd"
                    np.write_bytes(b"\x01\x02\x03\x04" + addr.encode("ascii"))
                    k = f"ncd_{addr}_{caf}"
                    files_m[k] = str(np)
                    shas_m[k] = sha256_file(np)
                    ncd_cnt += 1
            m_w20 = {
                "ok": True,
                "vin": target_vin,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "ncd_count": ncd_cnt,
                "files": files_m,
                "sha256": shas_m,
            }
            orch.safety.sign_backup_manifest(m_w20)
            (bdir / "golden_manifest.json").write_text(json.dumps(m_w20), encoding="utf-8")
            return bdir

        bdir_ok = _create_verified_backup(vin)
        fa_work = tmp_path / "work_FA.xml"
        svt_work = tmp_path / "work_SVT.xml"
        ncd_work = tmp_path / "work_40.ncd"
        tal_work = tmp_path / "work.tal"
        fa_work.write_text((bdir_ok / "FA.xml").read_text(encoding="utf-8"), encoding="utf-8")
        svt_work.write_text((bdir_ok / "SVT_ist.xml").read_text(encoding="utf-8"), encoding="utf-8")
        ncd_work.write_bytes(b"\xAA\xBB\xCC\xDD")
        tal_work.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")

        def _set_fresh_telemetry(*, v: float = 13.8, rpm: float = 0.0, spd: float = 0.0, gear: str = "P", target_vin: str = vin):
            orch.arbiter.record_vehicle_context(
                vin=target_vin, interface="ENET", target_ip="169.254.1.10",
                voltage_v=v, rpm=rpm, vehicle_speed_kmh=spd, gear_position=gear, telemetry_source="live_ediabas",
            )

        live_esys_calls: list[list[str]] = []

        def _fake_esys_batch(args, **kw):
            if not kw.get("dry_run", True):
                live_esys_calls.append(list(args))
            return {"ok": True, "dry_run": kw.get("dry_run", True), "exit_code": 0}

        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_esys_batch)
        _set_fresh_telemetry(v=13.8, rpm=0.0)

        # ------------------------------------------------------------------
        # 1. TOCTOU artifact tampering between dry_run=True and dry_run=False
        # ------------------------------------------------------------------
        cd_dry = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=True,
        ))
        assert cd_dry["ok"] is True and cd_dry.get("plan_registered") is True and cd_dry.get("plan_hash"), cd_dry
        ph_cd = cd_dry["plan_hash"]

        # Flip 1 byte in NCD file after approval -> MUST reject with ERR_PLAN_HASH_MISMATCH and 0 live writes!
        ncd_work.write_bytes(b"\xAA\xBB\xCC\xDE")
        live_esys_calls.clear()
        cd_tampered = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=False, confirm_plan_hash=ph_cd,
        ))
        assert cd_tampered["ok"] is False and cd_tampered["error_code"] == "ERR_PLAN_HASH_MISMATCH", cd_tampered
        assert live_esys_calls == [], f"TOCTOU leaked live calls: {live_esys_calls}"

        # Restore original bytes -> execute ONCE cleanly, then REPLAY exact same plan_hash -> MUST fail!
        ncd_work.write_bytes(b"\xAA\xBB\xCC\xDD")
        cd_live = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=False, confirm_plan_hash=ph_cd,
        ))
        assert cd_live["ok"] is True and len(live_esys_calls) >= 1, cd_live

        live_esys_calls.clear()
        cd_replay = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=False, confirm_plan_hash=ph_cd,
        ))
        assert cd_replay["ok"] is False and cd_replay["error_code"] == "ERR_PLAN_HASH_MISMATCH", cd_replay
        assert live_esys_calls == [], f"Replay leaked live calls: {live_esys_calls}"

        # ------------------------------------------------------------------
        # 2. Parameter drift (IP redirect / ECU change / cross-tool replay)
        # ------------------------------------------------------------------
        cd_dry2 = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=True,
        ))
        ph_cd2 = cd_dry2["plan_hash"]
        assert ph_cd2
        live_esys_calls.clear()
        # Drift ENET IP (rejected by BOTH telemetry target binding AND plan_hash!)
        cd_drift_ip = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.99", dry_run=False, confirm_plan_hash=ph_cd2,
        ))
        assert cd_drift_ip["ok"] is False and cd_drift_ip["error_code"] in ("ERR_SAFETY_BLOCKED", "ERR_PLAN_HASH_MISMATCH"), cd_drift_ip
        # Even if fresh telemetry exists on 169.254.1.99, plan_hash MUST still reject IP drift!
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.99",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        cd_drift_ip2 = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.99", dry_run=False, confirm_plan_hash=ph_cd2,
        ))
        assert cd_drift_ip2["ok"] is False and cd_drift_ip2["error_code"] == "ERR_PLAN_HASH_MISMATCH", cd_drift_ip2
        _set_fresh_telemetry(v=13.8, rpm=0.0)
        # Drift target ECU 0x40 -> 0x63
        cd_drift_ecu = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x63", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=False, confirm_plan_hash=ph_cd2,
        ))
        assert cd_drift_ecu["ok"] is False and cd_drift_ecu["error_code"] == "ERR_PLAN_HASH_MISMATCH", cd_drift_ecu
        # Cross-tool replay into esys_tal_execute
        tal_xreplay = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, tal_xml_path=str(tal_work), fa_xml_path=str(fa_work), svt_soll_xml_path=str(svt_work),
            include_ecus_hex=["0x63"], enet_ip="169.254.1.10", dry_run=False, confirm_plan_hash=ph_cd2,
        ))
        assert tal_xreplay["ok"] is False and tal_xreplay["error_code"] == "ERR_PLAN_HASH_MISMATCH", tal_xreplay
        assert live_esys_calls == []

        # ------------------------------------------------------------------
        # 3. Dual-DME (0x12 AND 0x13) protection across EVERY sensitive tool
        # ------------------------------------------------------------------
        for dme_addr in ("0x12", "0x13", "13"):
            r_cd_dme = json.loads(tools["esys_coding_execute"].fn(
                vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
                ecu_diag_hex=dme_addr, coding_type="fa", enet_ip="169.254.1.10", dry_run=True,
            ))
            assert r_cd_dme["ok"] is False and r_cd_dme["error_code"] == "ERR_SAFETY_BLOCKED" and not r_cd_dme.get("plan_registered"), (dme_addr, r_cd_dme)

            r_tal_dme = json.loads(tools["esys_tal_execute"].fn(
                vin=vin, tal_xml_path=str(tal_work), fa_xml_path=str(fa_work), svt_soll_xml_path=str(svt_work),
                include_ecus_hex=[dme_addr], enet_ip="169.254.1.10", dry_run=True,
            ))
            assert r_tal_dme["ok"] is False and not r_tal_dme.get("plan_registered"), (dme_addr, r_tal_dme)

            r_swt_dme = json.loads(tools["esys_fsc_swt"].fn(
                action="write_vin", vin=vin, ecu_diag_hex=dme_addr, base_variant="DME_BAC2",
                enet_ip="169.254.1.10", dry_run=True,
            ))
            assert r_swt_dme["ok"] is False and r_swt_dme["error_code"] == "ERR_SAFETY_BLOCKED" and not r_swt_dme.get("plan_registered"), (dme_addr, r_swt_dme)

        # Unscoped & DME-scoped security lifecycle lock_ipsec blocked
        for sec_extra in ([], ["-diagaddress", "0x12"], ["-diagaddress", "0x13"]):
            r_sec_dme = json.loads(tools["esys_secure_diagnostics"].fn(
                action="lifecycle", operation="lock_ipsec", extra_args=sec_extra,
                vin=vin, enet_ip="169.254.1.10", dry_run=True,
            ))
            assert r_sec_dme["ok"] is False and r_sec_dme["error_code"] == "ERR_SAFETY_BLOCKED" and not r_sec_dme.get("plan_registered"), (sec_extra, r_sec_dme)

        # Reboot DME2 / g_motor2 blocked without allow_dme_flash
        r_rb_dme = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["g_motor2", "dme2"], vin=vin, enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_rb_dme["ok"] is False and r_rb_dme["error_code"] == "ERR_SAFETY_BLOCKED", r_rb_dme

        # Direct mutating EDIABAS job on DME blocked
        r_ed_dme = json.loads(tools["ediabas_run_job"].fn(
            sgbd="dme_bac2", job="STEUERN_RESET", vin=vin, enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_ed_dme["ok"] is False and r_ed_dme["error_code"] == "ERR_SAFETY_BLOCKED" and not r_ed_dme.get("plan_registered"), r_ed_dme

        # ------------------------------------------------------------------
        # 4. Telemetry spoofing, voltage tier boundaries, stale telemetry & motion interlocks
        # ------------------------------------------------------------------
        # 4a. 12.8 V -> passes coding (>=12.2V), BLOCKS flash (>=13.0V) and security_lifecycle (>=13.2V)!
        _set_fresh_telemetry(v=12.8, rpm=0.0)
        r_128_code = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_128_code["ok"] is True and r_128_code.get("plan_registered") is True, r_128_code

        r_128_flash = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, tal_xml_path=str(tal_work), fa_xml_path=str(fa_work), svt_soll_xml_path=str(svt_work),
            include_ecus_hex=["0x63"], enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_128_flash["ok"] is False and r_128_flash["error_code"] == "ERR_SAFETY_BLOCKED", r_128_flash

        # 4b. Engine running (RPM=780) blocks coding, flash, and clear_faults!
        _set_fresh_telemetry(v=14.1, rpm=780.0)
        r_rpm_blk = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_rpm_blk["ok"] is False and r_rpm_blk["error_code"] == "ERR_SAFETY_BLOCKED", r_rpm_blk

        # 4c. Vehicle moving (12 km/h) or in Drive ('D') blocks engine-running service_actuation!
        _set_fresh_telemetry(v=13.8, rpm=800.0, spd=12.0, gear="D")
        r_move_blk = json.loads(tools["ista_abl_session"].fn(
            action="run_service_procedure", procedure_name="b48_oil_level_measurement",
            vin=vin, enet_ip="169.254.1.10", confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_move_blk["ok"] is False and r_move_blk["error_code"] == "ERR_SAFETY_BLOCKED", r_move_blk

        # 4d. Stale telemetry (>15s old) blocks LIVE coding (dry_run=False) even if caller passes spoofed voltage_v=14.0, rpm=0.0!
        _set_fresh_telemetry(v=13.8, rpm=0.0)
        with orch.arbiter._lock:
            orch.arbiter._last_vehicle["updated_mono"] = time.monotonic() - 25.0
            orch.arbiter._last_vehicle["voltage_updated_mono"] = time.monotonic() - 25.0
            orch.arbiter._last_vehicle["rpm_updated_mono"] = time.monotonic() - 25.0
            orch.arbiter._last_vehicle["speed_updated_mono"] = time.monotonic() - 25.0
        r_stale_dry = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", voltage_v=14.0, rpm=0.0, dry_run=True,
        ))
        live_esys_calls.clear()
        r_stale_live = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", voltage_v=14.0, rpm=0.0, dry_run=False,
            confirm_plan_hash=r_stale_dry.get("plan_hash") or ("aa" * 32),
        ))
        assert r_stale_live["ok"] is False and r_stale_live["error_code"] == "ERR_SAFETY_BLOCKED", r_stale_live
        assert live_esys_calls == [], f"Stale spoof leaked live calls: {live_esys_calls}"

        # ------------------------------------------------------------------
        # 5. Concurrent 8-thread race on a single one-shot confirm_plan_hash -> EXACTLY 1 execution!
        # ------------------------------------------------------------------
        _set_fresh_telemetry(v=13.8, rpm=0.0)
        race_spec = GuardedPlanSpec(
            audit_event="w20_race",
            op="w20_race_op",
            risk="coding",
            bus_owner="esys",
            bus_operation="w20_race_bus",
            vin=vin,
            interface="ENET",
            enet_ip="169.254.1.10",
            target_ecus_hex=["0x40"],
            confirm_vehicle_stationary_pn_brake=True,
            extra_plan_fields={"nonce": "race_v1"},
        )
        race_dry = orch.execute_guarded(
            race_spec, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert race_dry["ok"] is True and race_dry.get("plan_hash"), race_dry
        race_ph = race_dry["plan_hash"]
        live_execs = {"n": 0}
        live_exec_lock = threading.Lock()
        barrier = threading.Barrier(8)
        race_outcomes: list[tuple[bool, str]] = []

        def _race_worker():
            barrier.wait()
            try:
                out = orch.execute_guarded(
                    race_spec,
                    dry_run=False,
                    confirm_plan_hash=race_ph,
                    dry_run_fn=lambda _c, _p: {"ok": True},
                    live_fn=lambda _c, _p, _g: (
                        live_exec_lock.acquire() or True,
                        live_execs.__setitem__("n", live_execs["n"] + 1),
                        time.sleep(0.05),
                        live_exec_lock.release(),
                        {"ok": True},
                    )[-1],
                )
                race_outcomes.append((bool(out.get("ok")), str(out.get("error_code") or "")))
            except BusConflictError:
                race_outcomes.append((False, "ERR_BUS_CONFLICT"))

        threads = [threading.Thread(target=_race_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15)
        assert live_execs["n"] == 1, f"One-shot race leaked {live_execs['n']} live executions! outcomes={race_outcomes}"
        assert sum(1 for ok, _ in race_outcomes if ok) == 1 and len(race_outcomes) == 8, race_outcomes

        # ------------------------------------------------------------------
        # 6. TAL flash timeout -> UNKNOWN latch persists across fresh arbiter instance; emergency abort STILL allowed!
        # ------------------------------------------------------------------
        _set_fresh_telemetry(v=13.8, rpm=0.0)
        tal_dry_ok = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, tal_xml_path=str(tal_work), fa_xml_path=str(fa_work), svt_soll_xml_path=str(svt_work),
            include_ecus_hex=["0x63"], enet_ip="169.254.1.10", dry_run=True,
        ))
        assert tal_dry_ok["ok"] is True and tal_dry_ok.get("plan_hash"), tal_dry_ok

        def _esys_timeout(args, **kw):
            if not kw.get("dry_run", True) and args and args[0].lower() == "-talexecution":
                return {
                    "ok": False, "timed_out": True, "execution_state": "UNKNOWN",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN", "process_left_running": True, "pid": 91919,
                }
            return {"ok": True, "dry_run": kw.get("dry_run", True), "exit_code": 0}

        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _esys_timeout)
        tal_unk = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, tal_xml_path=str(tal_work), fa_xml_path=str(fa_work), svt_soll_xml_path=str(svt_work),
            include_ecus_hex=["0x63"], enet_ip="169.254.1.10",
            dry_run=False, confirm_plan_hash=tal_dry_ok["plan_hash"],
        ))
        assert tal_unk["ok"] is False and tal_unk.get("bus_latched_unresolved") is True, tal_unk

        # Fresh second VehicleBusArbiter reading same disk state MUST see active latch & block clear without verify!
        arb_fresh = VehicleBusArbiter(mutex_name=cfg_l.safety.bus_mutex_name, state_file=Path(cfg_l.safety.bus_state_file))
        assert (arb_fresh.get_unresolved_operation() or {}).get("active") is True
        assert arb_fresh.clear_unresolved_operation(operator_verified_ecu_state=False)["ok"] is False
        # While PID 91919 is reported alive, even operator_verified_ecu_state=True MUST be refused!
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda pid, *_a, **_kw: pid == 91919)
        assert arb_fresh.clear_unresolved_operation(operator_verified_ecu_state=True)["error_code"] == "ERR_PROCESS_STILL_RUNNING"
        # Emergency -aborttalexecution STILL works while latched!
        abort_ok = orch.esys_cli.run_batch(["-aborttalexecution"], use_server=True, dry_run=False)
        assert abort_ok["ok"] is True, abort_ok
        # Once PID dies, operator verification clears cleanly
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
        assert orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)["cleared"] is True

        # ------------------------------------------------------------------
        # 7. Golden Backup tampering (1-byte NCD corruption) invalidates backup & blocks coding!
        # ------------------------------------------------------------------
        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_esys_batch)
        _set_fresh_telemetry(v=13.8, rpm=0.0)
        bkp_ncd = bdir_ok / "40_000017be.ncd"
        orig_bytes = bkp_ncd.read_bytes()
        bkp_ncd.write_bytes(orig_bytes[:-1] + b"\xFF")
        r_corrupt_bkp = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_corrupt_bkp["ok"] is False and r_corrupt_bkp["error_code"] == "ERR_SAFETY_BLOCKED" and not r_corrupt_bkp.get("plan_registered"), r_corrupt_bkp
        bkp_ncd.write_bytes(orig_bytes)

        # ------------------------------------------------------------------
        # 8. Command injection, UNC, NTFS ADS & foreign FA across sensitive E-Sys tools
        # ------------------------------------------------------------------
        for bad_arg in ("-out", "foo&calc", "C:\\x.xml:ads", "\\\\evil\\share\\x.xml"):
            if bad_arg == "-out":
                continue
            r_inj = json.loads(tools["esys_ecu_advanced"].fn(
                batch_command="readsvt", extra_args=["-file", bad_arg],
                vin=vin, enet_ip="169.254.1.10", dry_run=True,
            ))
            assert r_inj["ok"] is False, (bad_arg, r_inj)

        fa_foreign = tmp_path / "foreign_FA.xml"
        fa_foreign.write_text(
            f'<?xml version="1.0" encoding="utf-8"?><faList><fa><standardFA vinLong="{vin_other}" series="F048" typeKey="HT33"/></fa></faList>',
            encoding="utf-8",
        )
        r_vcm_for = json.loads(tools["esys_read_vcm"].fn(
            mode="batch", vcm_target="WRITE_MASTER_FA", write_file_path=str(fa_foreign),
            vin=vin, enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_vcm_for["ok"] is False and r_vcm_for["error_code"] == "ERR_VIN_MISMATCH", r_vcm_for

        r_swt_for = json.loads(tools["esys_fsc_swt"].fn(
            action="update", vin=vin, ecu_diag_hex="0x63", base_variant="HU_NBT2",
            application_number="0x0143", fa_xml_path=str(fa_foreign), enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r_swt_for["ok"] is False and r_swt_for["error_code"] == "ERR_VIN_MISMATCH", r_swt_for

        # ------------------------------------------------------------------
        # 9. HMAC Worker Grant spoofing stripped unconditionally in IstaDotNetClient
        # ------------------------------------------------------------------
        captured_payloads: list[dict] = []

        class _FakePipe:
            def write(self, data: str) -> int:
                captured_payloads.append(_json_mod.loads(data))
                return len(data)
            def flush(self) -> None:
                pass

        class _FakeProc:
            pid = 12345
            stdin = _FakePipe()
            def poll(self):
                return None

        import queue as _q_mod
        fq: _q_mod.Queue[str | None] = _q_mod.Queue()

        def _fake_start(*, dcan=False, startup_timeout_s=30.0):
            return _FakeProc(), fq

        monkeypatch.setattr(orch.ista_net, "_ensure_started", _fake_start)
        # Put a matching response as soon as write occurs by hooking _FakePipe.write
        orig_write = _FakePipe.write

        def _echo_write(self_p, data: str) -> int:
            n = orig_write(self_p, data)
            obj = _json_mod.loads(data)
            fq.put(_json_mod.dumps({"id": obj["id"], "ok": True}) + "\n")
            return n

        _FakePipe.write = _echo_write  # type: ignore[method-assign]
        orch.ista_net.call(
            "ediabas_job",
            {
                "sgbd": "bdc",
                "job": "STATUS_LESEN",
                "_worker_auth_sig": "forged_sig",
                "allow_dme_write": True,
                "allow_mutating_ta": True,
                "_worker_plan_hash": "forged_hash",
            },
            authorize_write=False,
        )
        assert captured_payloads, "Expected payload capture"
        sent_p = captured_payloads[-1]["params"]
        for forbidden_k in ("_worker_auth_sig", "allow_dme_write", "allow_mutating_ta", "_worker_plan_hash"):
            assert forbidden_k not in sent_p, f"Forged worker auth key '{forbidden_k}' was NOT stripped: {sent_p}"
    finally:
        orch.close()


def test_wave21_findings_39_to_59_regressions(cfg, tmp_path, monkeypatch):
    """Wave 21: End-to-end regressions for ALL audit findings #37B and #39-#59."""
    import copy
    import os
    import threading
    from datetime import datetime, timezone
    import bmw_ai_bridge.arbiter as _arb_mod
    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.mcp_helpers import extract_max_numeric_value
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.safety import SafetyGate, sha256_file
    from bmw_ai_bridge.server import create_server

    vin_a = "WBA5R1C07LFH12345"
    vin_b = "WBXHT3C30G5E48324"
    c = copy.deepcopy(cfg)
    c.paths.data_dir = tmp_path / "w21_data"
    c.safety.bus_state_file = str(tmp_path / "w21_bus_state.json")
    c.safety.bus_mutex_name = f"Local\\BmwAiBridge_W21_{tmp_path.name}"
    c.safety.require_measured_telemetry_for_live_writes = True
    c.safety.require_backup_before_write = True
    for d in (c.paths.data_dir, c.paths.exports_dir, c.paths.backups_dir, c.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Create valid Golden Backup for vin_a
    bdir = c.paths.backups_dir / vin_a / "20261129_220000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = bdir / "FA.xml"
    svt_file = bdir / "SVT_ist.xml"
    ncd_file = bdir / "CAFD_000017BE_000_000_001.ncd"
    fa_file.write_text(
        f'<?xml version="1.0"?><faList><fa><header vinLong="{vin_a}"/><standardFA series="G020"/></fa></faList>',
        encoding="utf-8",
    )
    svt_file.write_text(
        f'<?xml version="1.0"?><svt><vin>{vin_a}</vin><ecu diagAddress="40"/></svt>',
        encoding="utf-8",
    )
    ncd_file.write_bytes(b"\x01\x02\x03\x04")
    m_w21 = {
        "ok": True,
        "vin": vin_a,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "has_fa": True,
        "has_svt": True,
        "ncd_count": 1,
        "files": {
            "fa_xml": str(fa_file),
            "svt_ist_xml": str(svt_file),
            "ncd_40_000017be": str(ncd_file),
        },
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_40_000017be": sha256_file(ncd_file),
        },
    }
    SafetyGate(c).sign_backup_manifest(m_w21)
    (bdir / "golden_manifest.json").write_text(json.dumps(m_w21), encoding="utf-8")

    gate = SafetyGate(c)

    # #41: clear_faults with telemetry_verified=True & unknown speed/gear MUST block without standstill confirmation
    pf41 = gate.evaluate_preflight(
        risk="clear_faults", vin=vin_a, voltage_v=13.6, rpm=0.0, target_sgbd="g_kombi",
        telemetry_verified=True, vehicle_speed_kmh=None, gear_position="",
    )
    assert not pf41.passed and any("speed" in b.lower() or "gear" in b.lower() for b in pf41.blockers), pf41.blockers

    # #42 & #47: g_cas/STEUERGERAETE_RESET, g_airbag/STEUERGERAETE_RESET, bdc/ENERGIESPARMODE MUST be standstill-critical
    for sg_c, jb_c in (("g_cas", "STEUERGERAETE_RESET"), ("g_airbag", "STEUERGERAETE_RESET"), ("bdc", "ENERGIESPARMODE")):
        pf_crit = gate.evaluate_preflight(
            risk="service_actuation", vin=vin_a, voltage_v=13.6, rpm=0.0, target_sgbd=sg_c, target_job=jb_c,
            telemetry_verified=True, vehicle_speed_kmh=None, gear_position="", confirm_vehicle_stationary_pn_brake=False,
        )
        assert not pf_crit.passed, f"{sg_c}.{jb_c} should require standstill!"
        assert any("stationary" in b.lower() or "standstill" in b.lower() or "speed" in b.lower() for b in pf_crit.blockers), pf_crit.blockers

    # #43: extract_max_numeric_value MUST NOT be fooled by one zero wheel when other wheels report 25 km/h
    wheel_res = {
        "ok": True,
        "sets": [{"GESCHWINDIGKEIT_RAD_VL_WERT": 0.0, "GESCHWINDIGKEIT_RAD_VR_WERT": 25.0, "GESCHWINDIGKEIT_RAD_HL_WERT": 25.0, "GESCHWINDIGKEIT_RAD_HR_WERT": 25.0}],
    }
    max_spd = extract_max_numeric_value(wheel_res, ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW"))
    assert max_spd == 25.0, max_spd
    pf43 = gate.evaluate_preflight(
        risk="flash", vin=vin_a, voltage_v=13.6, rpm=0.0, target_ecus_hex=["0x40"],
        telemetry_verified=True, vehicle_speed_kmh=max_spd, gear_position="N",
    )
    assert not pf43.passed and any("moving" in b.lower() for b in pf43.blockers), pf43.blockers

    # #50: flash/coding/fsc/security_lifecycle MUST block when speed==0.0 but gear=="" and confirm_vehicle_stationary_pn_brake=False
    for r50 in ("flash", "coding", "fsc", "security_lifecycle"):
        pf50 = gate.evaluate_preflight(
            risk=r50, vin=vin_a, voltage_v=13.6, rpm=0.0, target_ecus_hex=["0x40"],
            telemetry_verified=True, vehicle_speed_kmh=0.0, gear_position="", confirm_vehicle_stationary_pn_brake=False,
        )
        assert not pf50.passed and any("gear" in b.lower() or "p/n" in b.lower() for b in pf50.blockers), (r50, pf50.blockers)

    orch = ExecutionOrchestrator(c)
    try:
        tools = create_server(orchestrator=orch)._tool_manager._tools
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

        # #40: execute_readonly fails closed & latches bus when UNKNOWN is nested >10 levels deep
        deep: dict = {"execution_state": "UNKNOWN", "process_left_running": True}
        for _ in range(12):
            deep = {"nested": deep}
        r40 = orch.execute_readonly(owner="ediabas", operation="deep_test", fn=lambda: {"ok": True, "payload": deep})
        assert r40["ok"] is False and r40.get("bus_latched_unresolved") is True, r40
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True
        orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)

        # #37B & #39: vehicle_pre_purchase_audit rejects 7-char VCM backup VIN as UNAVAILABLE (not PASS)
        def _aud_ed(cmd, p=None, **kw):
            p = p or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            sg = str(p.get("sgbd") or "").lower()
            jb = str(p.get("job") or "").upper()
            if jb == "IDENT_FUNKTIONAL":
                return {"ok": sg == "f01"}
            if jb == "IDENT":
                return {"ok": True, "sets": [{"VARIANTE": "gsb231" if sg == "g_egs" else sg, "FGNR": vin_a}]}
            if jb == "FS_LESEN":
                return {"ok": True, "sets": [{}]}
            if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                return {"ok": True, "sets": [{"HIST": 0}]}
            if jb.startswith("STATUS_EDR_READ_PUBLIC_DATA_"):
                return {"ok": True, "sets": [{"DATA": "0000"}]}
            if jb == "STATUS_LESEN" and "KILOMETER" in str(p.get("args") or ""):
                return {"ok": True, "sets": [{"KILOMETERSTAND_WERT": 54000}]}
            return {"ok": True, "sets": [{}]}

        monkeypatch.setattr(orch.ista_net, "call", _aud_ed)
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, p=None, **kw: {
                "ok": True,
                "odometer": {"eeprom_km": 54000, "kombi_display_km": 54000},
                "vcm_backup": {"vin": vin_a[-7:]},  # 7-char suffix only!
                "ecu_context": [
                    {"diag_addr": "0x12", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                    {"diag_addr": "0x13", "base_variant": "DME_BAC2", "performed_flash_cycles": 1},
                ],
            },
        )
        r37b = json.loads(tools["vehicle_pre_purchase_audit"].fn(enet_ip="169.254.1.10", include_psdz_forensics=True))
        assert r37b["verdict"] != "PASS", r37b
        assert any(ck["name"] == "psdz_vcm_backup_vin" and ck["status"] == "UNAVAILABLE" for ck in r37b["audit_checks"]), r37b["audit_checks"]

        # #44: esys_ecu_advanced blocks attach_connection_config=False for live readVcmMaster when use_server=False
        r44 = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="readVcmMaster", attach_connection_config=False, use_server=False, dry_run=False,
        ))
        assert r44["ok"] is False and r44["error_code"] == "ERR_SAFETY_BLOCKED", r44

        # #48: reboot_ecus checks ALL target_sgbds (entrynav + dsc_i1 must still be blocked without standstill!)
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.6, rpm=0.0, vehicle_speed_kmh=None, gear_position="", telemetry_source="live_ediabas",
        )
        r48 = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["entrynav", "dsc_i1"], vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=False, dry_run=True,
        ))
        assert r48["ok"] is False and r48.get("blocked_by_safety") is True, r48

        # #54: ista_abl_session(execute_abl) propagates referenced_sgbds (dsc_g30n) to SafetyGate standstill check
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            lambda cmd, p=None, **kw: (
                {"ok": True, "abl_name": "ABL_DIT_AS3450_DSC30N_ENTL", "referenced_sgbds": ["dsc_g30n", "g_dsc"], "referenced_ediabas_jobs": ["FS_LESEN", "STEUERN_ROUTINE"]}
                if cmd == "abl_inspect"
                else (
                    {"ok": True, "config_path": p["out_config_path"]}
                    if cmd == "ista_build_ta_config" and (Path(p["out_config_path"]).write_text('{"GlobalActions":["SearchAction"]}', encoding="utf-8") or True)
                    else {"ok": True}
                )
            ),
        )
        r54 = json.loads(tools["ista_abl_session"].fn(
            action="execute_abl", abl_name="ABL_DIT_AS3450_DSC30N_ENTL", vin=vin_a, interface="ENET", enet_ip="169.254.1.10",
            confirm_vehicle_stationary_pn_brake=False, dry_run=True,
        ))
        assert r54["ok"] is False and r54.get("blocked_by_safety") is True, r54

        # #49: Failed vehicle_connect to Car B MUST clear Car A's cached context!
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.6, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        monkeypatch.setattr(orch.ista_net, "call", lambda cmd, p=None, **kw: {"ok": False, "error_text": "NET-0009"})
        vc_fail = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip="169.254.2.20"))
        assert vc_fail["ok"] is False
        assert orch.arbiter.get_fresh_context() == {}, f"Stale Car A context survived failed vehicle_connect: {orch.arbiter.get_fresh_context()}"

        # #51: ediabas_live_telemetry enforces 60s lease budget and sets budget_exceeded=True, ok=False
        fake_now = [1000.0]
        monkeypatch.setattr("bmw_ai_bridge.server.time.monotonic", lambda: fake_now[0])
        def _slow_tel(cmd, p=None, **kw):
            fake_now[0] += 35.0
            return {"ok": True, "sets": [{"VAL": 1}]}
        monkeypatch.setattr(orch.ista_net, "call", _slow_tel)
        r51 = json.loads(tools["ediabas_live_telemetry"].fn(
            sgbd="g_motor", jobs=["STATUS_LESEN"], samples=3, interval_ms=0, interface="ENET", enet_ip="169.254.1.10",
        ))
        assert r51["ok"] is False and r51.get("budget_exceeded") is True and r51.get("error_code") == "ERR_LEASE_BUDGET_EXCEEDED", r51
        monkeypatch.undo()
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

        # #52: esys_tal_execute uses immutable verified snapshot — post-verify TOCTOU tamper NEVER reaches E-Sys!
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
        )
        tal_f = tmp_path / "tal_52.xml"
        tal_f.write_text('<?xml version="1.0"?><tal><talLine diagAddress="40"/></tal>', encoding="utf-8")
        observed_tal_xml: list[str] = []

        def _fake_tal_batch(args, **kw):
            if kw.get("dry_run"):
                return {"ok": True, "dry_run": True}
            cfg_props_path = Path(args[args.index("-talexecution") + 1])
            cfg_txt = cfg_props_path.read_text(encoding="utf-8")
            for line in cfg_txt.splitlines():
                if "=" in line and line.split("=", 1)[0].strip() == "TAL":
                    raw_tal_p = line.split("=", 1)[1].strip().replace("\\\\", "\\").replace("\\:", ":")
                    observed_tal_xml.append(Path(raw_tal_p).read_text(encoding="utf-8"))
                    break
            return {"ok": True}

        monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_tal_batch)
        tal_dry = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(tal_f), fa_xml_path=str(fa_file), svt_soll_xml_path=str(svt_file),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10", project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert tal_dry["ok"] is True and tal_dry.get("plan_hash"), (tal_dry.get("error"), (tal_dry.get("preflight") or {}).get("blockers"))
        orig_verify = orch.safety.verify_plan_hash
        def _toctou_verify(*a, **kw):
            res_v = orig_verify(*a, **kw)
            if kw.get("consume") and res_v[0]:
                # Simulate attacker tampering original tal_f right AFTER verify_plan_hash(consume=True)!
                tal_f.write_text('<?xml version="1.0"?><tal><talLine diagAddress="40"/><talLine diagAddress="63"/></tal>', encoding="utf-8")
            return res_v
        monkeypatch.setattr(orch.safety, "verify_plan_hash", _toctou_verify)
        tal_live = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(tal_f), fa_xml_path=str(fa_file), svt_soll_xml_path=str(svt_file),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10", project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_live["ok"] is True and observed_tal_xml, tal_live
        assert 'diagAddress="63"' not in observed_tal_xml[0], f"TOCTOU tampered TAL reached E-Sys: {observed_tal_xml[0]}"

        # #57: server_abort_tal MUST block when no tracked E-Sys server session is open
        r57 = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin=vin_a, enet_ip="169.254.1.10", dry_run=True,
        ))
        assert r57["ok"] is False and r57["error_code"] == "ERR_SAFETY_BLOCKED", r57

        # #53: server_abort_tal on IP-only session MUST reject mismatched IP/VIN
        orch.arbiter.set_esys_server_connection(True, vin="", target_ip="192.0.2.10", interface="ENET")
        r53 = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin=vin_a, enet_ip="192.0.2.55", dry_run=True,
        ))
        assert r53["ok"] is False and r53["error_code"] == "ERR_TARGET_MISMATCH", r53

        # #58: server_abort_tal exit_code=3 ("no server") MUST NOT latch UNKNOWN!
        orch.arbiter.set_esys_server_connection(True, vin=vin_a, target_ip="192.0.2.10", interface="ENET")
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True} if kw.get("dry_run") else {"ok": False, "exit_code": 3, "exit_meaning": "Cannot connect to E-Sys batch server"})
        ab_dry = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin=vin_a, enet_ip="192.0.2.10", dry_run=True,
        ))
        assert ab_dry["ok"] is True and ab_dry.get("plan_hash"), ab_dry
        ab_live = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_abort_tal", vin=vin_a, enet_ip="192.0.2.10",
            dry_run=False, confirm_plan_hash=ab_dry["plan_hash"],
        ))
        assert ab_live["ok"] is False and ab_live.get("error_code") == "ERR_ESYS_SERVER_UNAVAILABLE", ab_live
        assert ab_live.get("execution_state") != "UNKNOWN"
        assert orch.arbiter.get_unresolved_operation() is None
        orch.arbiter.set_esys_server_connection(False)

        # #55: Failed os.replace during server_open rolls back in-memory state AND invokes -closeconnection!
        close_called = []
        def _open_then_close(args, **kw):
            if "-closeconnection" in args:
                close_called.append(True)
                return {"ok": True}
            return {"ok": True}
        monkeypatch.setattr(orch.esys_cli, "run_batch", _open_then_close)
        real_replace = os.replace
        monkeypatch.setattr(os, "replace", lambda s, d: (_ for _ in ()).throw(PermissionError("locked")) if str(d).endswith("w21_bus_state.json") else real_replace(s, d))
        r55 = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_open", vin=vin_a, enet_ip="169.254.1.10", project="S15A", vehicle_info="S15A", dry_run=False,
        ))
        monkeypatch.setattr(os, "replace", real_replace)
        assert r55["ok"] is False and r55["error_code"] == "ERR_STATE_PERSIST_FAILED", r55
        assert close_called == [True], "server_open MUST roll back physical -closeconnection when bus_state persistence fails!"
        assert orch.arbiter._esys_server_connection_open is False
        # Reset sticky persist error after simulated fault
        orch.arbiter._persist_failure_error = ""
        orch.arbiter._state_corrupt_error = ""

        # #56: Stale server_check racing with concurrent server_open MUST NOT wipe the newly opened session!
        b_start = threading.Event()
        b_opened = threading.Event()
        def _race_batch(args, **kw):
            if "-check" in args:
                b_start.set()
                b_opened.wait(timeout=3.0)
                return {"ok": False, "exit_code": 3}
            return {"ok": True}
        monkeypatch.setattr(orch.esys_cli, "run_batch", _race_batch)
        chk_out: list[dict] = []
        t_chk = threading.Thread(target=lambda: chk_out.append(json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_check", dry_run=False))))
        t_chk.start()
        assert b_start.wait(timeout=3.0)
        r56_open = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_open", vin=vin_a, enet_ip="169.254.1.10", project="S15A", vehicle_info="S15A", dry_run=False,
        ))
        assert r56_open["ok"] is True, r56_open
        b_opened.set()
        t_chk.join(timeout=3.0)
        arb_other = VehicleBusArbiter(mutex_name=orch.arbiter._mutex_name, state_file=orch.arbiter._state_file)
        assert arb_other.status()["esys_server_connection_open"] is True, "Stale server_check clobbered freshly opened E-Sys session!"
        orch.arbiter.set_esys_server_connection(False)

        # #59: idr_mode=restore_live MUST reject foreign-VIN IDR directory and unverified anonymous directory!
        foreign_idr_dir = c.paths.backups_dir / vin_b / "idr"
        foreign_idr_dir.mkdir(parents=True, exist_ok=True)
        (foreign_idr_dir / "data.bin").write_bytes(b"idr_payload")
        r59_foreign = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live", tal_xml_path=str(tal_f), idr_backup_path=str(foreign_idr_dir),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10", target_selector="S15A", vehicle_info="S15A", dry_run=True,
        ))
        assert r59_foreign["ok"] is False and r59_foreign["error_code"] == "ERR_VIN_MISMATCH", r59_foreign

        anon_idr_dir = tmp_path / "anon_idr"
        anon_idr_dir.mkdir(parents=True, exist_ok=True)
        (anon_idr_dir / "data.bin").write_bytes(b"idr_payload")
        r59_anon = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live", tal_xml_path=str(tal_f), idr_backup_path=str(anon_idr_dir),
            vin=vin_a, interface="ENET", enet_ip="169.254.1.10", target_selector="S15A", vehicle_info="S15A", dry_run=True,
        ))
        assert r59_anon["ok"] is False and r59_anon["error_code"] == "ERR_VIN_MISMATCH", r59_anon

        # #45 & #46: Verify Java worker source enforces non-empty SecOC/SecureDiag success maps & strict KDS quick-check predicates
        java_src = "\n".join(
            p.read_text(encoding="utf-8")
            for p in sorted((Path(__file__).resolve().parent.parent / "workers" / "esys-java").glob("*.java"))
        )
        assert "boolean hasSecocData = false;" in java_src
        assert 'errors.put("secoc_state_failures"' in java_src
        assert 'Object qcrObj = qm.get("quick_check_results");' in java_src
        assert 'if (!(qcrObj instanceof List) || ((List<?>) qcrObj).isEmpty())' in java_src
    finally:
        orch.close()


def test_final_pre_hil_9agent_p0_p1_regressions(cfg, tmp_path, monkeypatch):
    """Comprehensive regression suite covering all P0 & P1 fixes from the 9-agent pre-HIL audit and #645-#723."""
    import copy
    import io
    import sqlite3
    import xml.etree.ElementTree as ET
    from bmw_ai_bridge.cheatsheets import CheatsheetEntry, patches_from_diff_ncd, verify_cheatsheet_cafd_match
    from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
    from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase, _assess_model_validity
    from bmw_ai_bridge.diagnostics import EdiabasScanner, is_ecu_not_fitted_response, is_ecu_transport_error
    from bmw_ai_bridge.file_io import resolve_safe_child_path
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.presets import F48_CODING_PRESETS, resolve_bmw_platform
    from bmw_ai_bridge.safety import (
        is_dme_sgbd,
        is_functional_broadcast_sgbd,
        validate_svt_xml_restore_content,
    )
    from bmw_ai_bridge.server import _normalize_ecu_vin, create_server
    from bmw_ai_bridge.ui_events import McpUiEventBus

    # 1. P0-1: EsysJavaWorkerClient BaseException (KeyboardInterrupt) during mutating call latches _on_unresolved_hook
    java_cli = EsysJavaWorkerClient(cfg)
    latched_events: list[tuple[str, dict, dict]] = []
    java_cli._on_unresolved_hook = lambda cmd, params, res: latched_events.append((cmd, params, res))
    cleanup_calls: list[bool] = []

    class _FakeInterruptQueue:
        def get(self, timeout=None):
            raise KeyboardInterrupt("simulated Ctrl+C")

    class _FakeProc:
        pid = 43210
        stdin = io.StringIO()

        def poll(self):
            return None

    fake_proc = _FakeProc()
    fake_q = _FakeInterruptQueue()
    java_cli._proc = fake_proc  # type: ignore[assignment]
    java_cli._stdout_q = fake_q  # type: ignore[assignment]
    monkeypatch.setattr(java_cli, "_ensure_started", lambda: (fake_proc, fake_q))
    monkeypatch.setattr(java_cli, "_cleanup_handles", lambda kill_if_alive=True: cleanup_calls.append(bool(kill_if_alive)))
    with pytest.raises(KeyboardInterrupt):
        java_cli.call("live_secure_diagnostics", {"vin": "WBXHT3C30G5E48324"}, mutating=True)
    assert len(latched_events) == 1 and latched_events[0][0] == "live_secure_diagnostics"
    assert latched_events[0][2].get("execution_state") == "UNKNOWN"
    assert cleanup_calls == [False], "Mutating Java worker must be detached (not killed) on KeyboardInterrupt"

    # 2. P0-2: Broadcast/DME SGBD parity (security, 01swt, 00swtkwp, x_zes) in Python & C# WorkerSafetyGuard
    for bc_sgbd in ("security", "01swt", "00swtkwp"):
        assert is_functional_broadcast_sgbd(bc_sgbd) is True
        assert is_dme_sgbd(bc_sgbd) is True
    assert is_dme_sgbd("x_zes") is True

    # 3. P1-17: C# BuildTestAutomationConfig defaults DefaultResponse to false (fail-closed)
    ista_cli = IstaDotNetClient(cfg)
    try:
        ta_out = tmp_path / "ta_abl_default.json"
        ta_res_dir = tmp_path / "ta_res_dir"
        ta_res_dir.mkdir(parents=True, exist_ok=True)
        b_res = ista_cli.call(
            "ista_build_ta_config",
            {
                "workflow": "execute_abl",
                "vin": "WBXHT3C30G5E48324",
                "interface": "ENET",
                "out_config_path": str(ta_out),
                "result_dir": str(ta_res_dir),
                "abl_name": "ABL-DIT-AS1214_B48_TEST",
            },
        )
        assert b_res.get("ok") is True, b_res
        ta_doc = json.loads(ta_out.read_text(encoding="utf-8"))
        v_actions = ta_doc["VehiclesActions"][0]["Actions"]
        inter = next(a for a in v_actions if a.get("Name") == "InteractionDataAction")
        assert inter["Parameters"]["DefaultResponse"] is False, inter
        cfg_act = next(a for a in v_actions if a.get("Name") == "ConfigurationChangeAction")
        assert any(
            kv.get("Key") == "OPAPI.UseNetworkVehicleConnections" and kv.get("Value") == "true"
            for kv in cfg_act["Parameters"]["Configuration"]
        ), cfg_act
    finally:
        ista_cli.close()

    # 4. P1-4 & #683-#688: EdiabasScanner optional mutually-exclusive groups vs transport errors & budget
    assert is_ecu_not_fitted_response({"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}) is True
    assert is_ecu_not_fitted_response({"ok": False, "timed_out": True, "error_text": "IFH-0009"}) is False
    assert is_ecu_transport_error({"ok": False, "timed_out": True, "error_text": "IFH-0009"}) is True
    assert is_ecu_not_fitted_response({"ok": False, "error_text": "IFH-00090: synthetic"}) is False

    # 4a. Healthy 7-ECU BMW + 4 unfitted mutually-exclusive powertrain groups -> complete!
    def _healthy_f48_call(cmd, params=None, **_kw):
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True}
        sg = str(p.get("sgbd") or "").lower()
        jb = str(p.get("job") or "").upper()
        if sg in ("g_motor2", "g_sme", "g_eme", "g_eme2"):
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
        if jb == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": f"PRG_{sg}", "ID_SG_ADR": sg}]}
        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

    sc_ok = EdiabasScanner(type("N", (), {"call": staticmethod(_healthy_f48_call)})())
    s_ok = sc_ok.scan_ecus(
        ["g_cas", "g_motor", "g_kombi", "g_egs", "g_dsc", "g_airbag", "g_mmi", "g_motor2", "g_sme", "g_eme", "g_eme2"],
        interface="ENET",
        remote_host="169.254.1.10",
    )
    assert s_ok.scan_status == "complete" and s_ok.dtc_scan_complete is True, s_ok

    # 4b. #684: Transport error IFH-0003 on 1/7 ECUs -> partial, dtc_scan_complete=False, non-empty warning
    def _transport_err_call(cmd, params=None, **_kw):
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True}
        sg = str(p.get("sgbd") or "").lower()
        if sg == "g_mmi":
            return {"ok": False, "error_text": "IFH-0003: DATATRANSMISSION TO INTERFACE DISTURBED"}
        if str(p.get("job") or "").upper() == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": f"PRG_{sg}", "ID_SG_ADR": sg}]}
        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

    s_tr = EdiabasScanner(type("N", (), {"call": staticmethod(_transport_err_call)})()).scan_ecus(
        ["g_cas", "g_motor", "g_kombi", "g_egs", "g_dsc", "g_airbag", "g_mmi"],
        interface="ENET",
        remote_host="169.254.1.10",
    )
    assert s_tr.scan_status == "partial" and s_tr.dtc_scan_complete is False and len(s_tr.warnings) >= 1, s_tr

    # 4c. #683 & #688: 1 responding + 1 unfitted g_egs MUST NOT inflate coverage to 100%
    def _one_resp_one_egs(cmd, params=None, **_kw):
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True}
        if str(p.get("sgbd") or "").lower() == "g_egs":
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
        if str(p.get("job") or "").upper() == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC", "ID_SG_ADR": "40"}]}
        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

    s_one = EdiabasScanner(type("N", (), {"call": staticmethod(_one_resp_one_egs)})()).scan_ecus(["g_cas", "g_egs"], interface="ENET", remote_host="169.254.1.10")
    assert s_one.ok is False and s_one.probed_ecus == 2 and s_one.coverage_ratio < 1.0, s_one

    # 5. P1-11: ui_events.py _state_file_lock must NOT grow .lock file unboundedly
    bus = McpUiEventBus(audit_dir=tmp_path / "ui_audit")
    for _ in range(10):
        with bus._state_file_lock():
            pass
    assert bus.state_file.with_suffix(".lock").stat().st_size <= 1

    # 6. P1-12: presets.py F48 ihka_ac_memory uses MEMORY_OFF & E86 -> E085
    assert F48_CODING_PRESETS["ihka_ac_memory"]["patches"][0]["function_name"] == "MEMORY_OFF"
    assert resolve_bmw_platform("E86")["mainseries"] == "E085"

    # 7. P1-13: opencafdmap.py versioned official guard protects ver_comm_* against unversioned save_custom_names
    ocm_dir = tmp_path / "ocm_p1"
    (ocm_dir / "names" / "versioned").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "names" / "versioned" / "TEST.tsv").write_text(
        "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment\tversions\n"
        "000017BE\t3221\t9\t9\t11111111b\t\tOFFICIAL_V50_62\tOfficial\t050-062\n",
        encoding="utf-8",
    )
    ocm_store = OpenCafdMapStore(ocm_dir)
    save_r = ocm_store.save_custom_names(
        "cafd_000017be.caf.085_010_028",
        [{"did_hex": "0x3221", "start": 9, "end": 9, "mask": "11111111b", "name": "SHADOW_ATTEMPT", "comment": "test", "versions": ""}],
        force_override_verified=False,
    )
    assert save_r["saved_count"] == 0 and len(save_r["skipped_verified_conflicts"]) == 1, save_r

    # 8. P1-14: cheatsheets.py raw_block_diffs, SYSTEM/CPS filter, version-pinned fail-closed
    ap, up, sk = patches_from_diff_ncd({
        "ok": True,
        "diffs": [{"did_hex": "0x3000", "datagroup": ".", "datagroup_class": "SYSTEM", "start": 0, "end": 0, "value_b_hex": "01"}],
        "raw_block_diffs": [{"did_hex": "0x3001", "offset": 4}],
    })
    assert ap == [] and len(sk) == 2, sk
    pinned_entry = CheatsheetEntry(
        cheat_id="c1", source_file="t.xml", author="a", ecu_name="BDC", cafd_id="000017BE",
        cafd_version="062_010_112", description="d", patches=[],
    )
    assert verify_cheatsheet_cafd_match(pinned_entry, "000017BE") is not None

    # 9. #645/#718/#719: SVT XML restore content validation parity
    assert validate_svt_xml_restore_content(ET.fromstring('<svt><ecu><diagnosticAddress physicalOffset="64" physicalOffsetAsHex="40"/></ecu></svt>')) is None
    assert validate_svt_xml_restore_content(ET.fromstring('<svt><ecu address="40"/></svt>')) is not None
    assert validate_svt_xml_restore_content(ET.fromstring('<svt><ecu><diagnosticAddress physicalOffset="64" physicalOffsetAsHex="41"/></ecu></svt>')) is not None

    # 10. P1-15, P1-16, #648-#651, #682, #720-#723: ISTA KB validity & engine regex
    assert _assess_model_validity("F48 B48 or F25 B58", "", "F48 B58") == "mismatch"
    assert _assess_model_validity("F48 B48 or F25 B58", "", "F4X B58") == "mismatch"
    assert _assess_model_validity("", "Torque spec F48 B48 or F25 B58", "F48 B58") == "mismatch"
    assert _assess_model_validity("F48 pre-LCI or F25 LCI", "", "F48 LCI") == "mismatch"
    assert _assess_model_validity("F48 pre-LCI or F25 LCI", "", "F48 pre-LCI") == "match"
    assert _assess_model_validity("F4X (except F48)", "", "F4X") == "unverified"
    assert _assess_model_validity("Collar nut M24", "Axle hub nut M24 F48", "F48 B48") == "match"
    long_val = ("F20 / F21 / F22 / F23 / F30 / F31 / F32 / F33 / F34 / F36 / " * 5) + "F4X (except F48)"
    assert len(long_val) > 250
    assert _assess_model_validity(long_val, "", "F48") == "mismatch"

    # #720: Document-level exclusion past char 8000 still overrides row-level F48 in search_torques
    kb_ista_home = tmp_path / "kb_720_ista"
    kb_db_dir = kb_ista_home / "SQLiteDBs"
    kb_db_dir.mkdir(parents=True, exist_ok=True)
    db_p = kb_db_dir / "xmlvalueprimitive_ENGB.sqlite"
    conn = sqlite3.connect(str(db_p))
    try:
        conn.execute("CREATE VIRTUAL TABLE xmlvalueprimitive USING fts5(id, data, compressed_data, version, deleted, modified)")
        pad_xml = "<!-- " + ("x" * 8500) + " -->"
        doc_xml = (
            f"<TIGHTENINGTORQUES>{pad_xml}"
            "<VALIDITY>F4X (except F48)</VALIDITY>"
            "<ROW><RELATION>Drain plug</RELATION><SCREW>M12</SCREW><TORQUE><P>25 Nm</P></TORQUE><VALIDITIES>F48</VALIDITIES></ROW>"
            "</TIGHTENINGTORQUES>"
        )
        conn.execute("INSERT INTO xmlvalueprimitive VALUES (?, ?, ?, ?, ?, ?)", ("DOC720", doc_xml, None, 1, 0, "2026-01-01"))
        pib_xml_742 = (
            "<PINASSIGNMENTS VALIDITYINFO='F48'><TITLE>A258*9B Pinout</TITLE>"
            "<PINS VALIDITY='F4X (except F48)'>"
            "<PINTABLE><HEADING>A258*9B</HEADING>"
            "<PINROW1 VALIDITY='F48'><PINPIN>7</PINPIN><PINDESCRIPTION>Signal</PINDESCRIPTION></PINROW1>"
            "</PINTABLE></PINS></PINASSIGNMENTS>"
        )
        conn.execute("INSERT INTO xmlvalueprimitive VALUES (?, ?, ?, ?, ?, ?)", ("PIB742", pib_xml_742, None, 1, 0, "2026-01-01"))
        conn.commit()
    finally:
        conn.close()
    cfg_kb = copy.deepcopy(cfg)
    cfg_kb.paths.ista_sqlitedbs = kb_db_dir
    cfg_kb.vehicle.default_language = "ENGB"
    kb_720 = IstaKnowledgeBase(cfg_kb)
    try:
        tq_720 = kb_720.search_torques("Drain plug", model_filter="F48", limit=5)
        assert tq_720["ok"] is True and tq_720["count"] == 0 and tq_720.get("excluded_other_models_count", 0) >= 1, tq_720

        # #741-#745: Pinout table per-table headings, section exclusion vs row match, PINROW2 variant isolation, XML comments, prefixed PLUGROW
        from bmw_ai_bridge.clients.ista_kb import parse_pinout_table

        pin_xml_741 = (
            "<PIB>"
            "<!-- <PINS><HEADING>A99*1B</HEADING><PINROW1><PINPIN>99</PINPIN><PINDESCRIPTION>Commented</PINDESCRIPTION></PINROW1></PINS> -->"
            "<PINS>"
            "<PINTABLE><HEADING>A258*1B</HEADING><PINROW1 VALIDITY='F48'><PINPIN>1</PINPIN><PINDESCRIPTION>KL30</PINDESCRIPTION></PINROW1>"
            "<PINROW2 VALIDITY='F25'><PINMEASURINGHINTS>F25 ONLY HINT</PINMEASURINGHINTS></PINROW2></PINTABLE>"
            "<PINTABLE><HEADING>A258*2B</HEADING><PINROW1><PINPIN>2</PINPIN><PINDESCRIPTION>GND</PINDESCRIPTION></PINROW1></PINTABLE>"
            "</PINS>"
            "<ns:PLUGTABLE><ns:PLUGROW><ns:PLUGNUMBER>X10*1B</ns:PLUGNUMBER></ns:PLUGROW></ns:PLUGTABLE>"
            "<PINTABLE><PINROW1><PINPIN>5</PINPIN><PINDESCRIPTION>LIN</PINDESCRIPTION></PINROW1></PINTABLE>"
            "</PIB>"
        )
        pins_741 = parse_pinout_table(pin_xml_741)
        assert not any(p.get("connector") == "A99*1B" for p in pins_741), pins_741
        p1 = next(p for p in pins_741 if p["pin"] == "1")
        p2 = next(p for p in pins_741 if p["pin"] == "2")
        p5 = next(p for p in pins_741 if p["pin"] == "5")
        assert p1["connector"] == "A258*1B" and "F25 ONLY HINT" not in p1["description"], p1
        assert p2["connector"] == "A258*2B", p2
        assert p5["connector"] == "X10*1B", p5

        # #742: Section exclusion overrides row-level F48 in lookup_component
        comp_742 = kb_720.lookup_component("A258*9B", model_filter="F48")
        assert comp_742.get("exact_connector_found") is False and comp_742.get("parsed_pinout") == [], comp_742
    finally:
        kb_720.close()

    # 11. P2 file_io reserved device names & 10-byte padded short VIN normalization
    with pytest.raises(ValueError):
        resolve_safe_child_path(tmp_path, "NUL.xml")
    assert _normalize_ecu_vin("00000000005E48324") == "5E48324"
    assert _normalize_ecu_vin("YYYYYYYYYY5E48324") == "5E48324"

    # 12. P1-3, P1-7, P1-8, P1-9, P1-10, #647: Server-level MCP tool regressions
    c = copy.deepcopy(cfg)
    c.paths.data_dir = tmp_path / "srv_data"
    c.safety.bus_state_file = str(tmp_path / "srv_bus.json")
    c.safety.bus_mutex_name = f"Local\\BmwAiBridge_P1Reg_{tmp_path.name}"
    c.safety.require_measured_telemetry_for_live_writes = False
    c.safety.require_backup_before_write = False
    c.safety.protect_dme = False
    for d in (c.paths.data_dir, c.paths.exports_dir, c.paths.backups_dir, c.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)
    orch = ExecutionOrchestrator(c)
    try:
        tools = create_server(c, orchestrator=orch)._tool_manager._tools
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})

        # P1-10: Risk-tier escalation for real BMW VIN/AIF/SecOC/Cert EDIABAS jobs
        r_fg = json.loads(tools["ediabas_run_job"].fn(
            sgbd="g_bdc", job="C_FG_NR_SCHREIBEN", vin="WBXHT3C30G5E48324", voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert r_fg.get("preflight", {}).get("risk") == "security_lifecycle", r_fg
        r_aif = json.loads(tools["ediabas_run_job"].fn(
            sgbd="g_bdc", job="AIF_SCHREIBEN", vin="WBXHT3C30G5E48324", voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert r_aif.get("preflight", {}).get("risk") == "flash", r_aif

        # P1-3: protect_dme=False passes allow_dme_write=True to worker on live DME EDIABAS write
        seen_allow_dme: list[bool] = []

        def _fake_dme_write(cmd, params=None, **kw):
            if cmd == "ediabas_job" and kw.get("authorize_write"):
                seen_allow_dme.append(bool(kw.get("allow_dme_write")))
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

        monkeypatch.setattr(orch.ista_net, "call", _fake_dme_write)
        d_dry = json.loads(tools["ediabas_run_job"].fn(
            sgbd="g_motor", job="STEUERN_ADAPTION_RESET", vin="WBXHT3C30G5E48324",
            voltage_v=13.6, rpm=0, confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert d_dry["ok"] is True and d_dry.get("plan_hash"), d_dry
        d_live = json.loads(tools["ediabas_run_job"].fn(
            sgbd="g_motor", job="STEUERN_ADAPTION_RESET", vin="WBXHT3C30G5E48324",
            voltage_v=13.6, rpm=0, confirm_vehicle_stationary_pn_brake=True,
            dry_run=False, confirm_plan_hash=d_dry["plan_hash"],
        ))
        assert d_live["ok"] is True and seen_allow_dme == [True], (d_live, seen_allow_dme)

        # #647: GEAR_TEXT="P" + GEAR="D" triggers gear conflict in vehicle_connect
        def _gear_conflict_call(cmd, params=None, **_kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            sg = str(p.get("sgbd") or "").lower()
            jb = str(p.get("job") or "").upper()
            if sg in ("f01", "g_cas") and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY"}]}
            if jb in ("STATUS_FAHRGESTELLNUMMER", "C_FG_LESEN", "AIF_LESEN"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "FGNR": "WBXHT3C30G5E48324"}]}
            if sg == "g_egs":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "GEAR_TEXT": "P"}, {"GEAR": "D"}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", _gear_conflict_call)
        vc_g = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip="169.254.1.10"))
        assert vc_g["ok"] is True and vc_g.get("gear_position") in ("", None), vc_g
        assert sorted(vc_g.get("gear_conflict") or []) == ["D", "P"], vc_g

        # P1-9: ediabas_clear_faults persists pre_clear_snapshot_path before FS_LOESCHEN & survives post-clear TimeoutError
        def _fake_clr_timeout(cmd, params=None, **_kw):
            p = params or {}
            jb = str(p.get("job") or "").upper()
            if jb == "FS_LESEN":
                if not hasattr(_fake_clr_timeout, "n"):
                    _fake_clr_timeout.n = 0  # type: ignore[attr-defined]
                _fake_clr_timeout.n += 1  # type: ignore[attr-defined]
                if _fake_clr_timeout.n == 1:  # type: ignore[attr-defined]
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x140010", "F_ORT_TEXT": "Misfire"}]}
                raise TimeoutError("post-clear FS_LESEN timed out")
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

        monkeypatch.setattr(orch.ista_net, "call", _fake_clr_timeout)
        clr_dry = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["g_motor"], vin="WBXHT3C30G5E48324", voltage_v=12.6, rpm=0, dry_run=True,
        ))
        assert clr_dry["ok"] is True and clr_dry.get("plan_hash"), clr_dry
        clr_live = json.loads(tools["ediabas_clear_faults"].fn(
            sgbd_list=["g_motor"], vin="WBXHT3C30G5E48324", voltage_v=12.6, rpm=0,
            dry_run=False, confirm_plan_hash=clr_dry["plan_hash"],
        ))
        assert clr_live["ok"] is False and clr_live.get("execution_state") == "UNKNOWN", clr_live
        snap_p = Path(str(clr_live.get("pre_clear_snapshot_path") or ""))
        assert snap_p.is_file() and "140010" in snap_p.read_text(encoding="utf-8"), clr_live

        # P1-7: esys_fdl_patch_ncd preview_only=True defaults require_signed=False
        seen_patch_reqs: list[dict] = []

        def _fake_patch_java(cmd, params=None, **_kw):
            p = dict(params or {})
            if cmd == "inspect_caf":
                return {
                    "ok": True,
                    "caf_id": "cafd_000017be.caf.062_010_112",
                    "datagroups": [{
                        "did_hex": "0x3023",
                        "name": "TcMaster",
                        "datagroup_class": "DATA",
                        "functions": [{"index": 0, "name": "TC_MSA_MEMORY", "start": 10, "end": 10, "mask": 1, "mask_bin": "00000001b"}],
                    }],
                }
            if cmd == "patch_ncd":
                seen_patch_reqs.append(p)
                return {"ok": True, "applied_patches": [{"did_hex": "0x3023", "start": 10, "end": 10, "before_hex": "00", "after_hex": "01"}]}
            return {"ok": True}

        monkeypatch.setattr(orch.esys_java, "call", _fake_patch_java)
        dummy_ncd = tmp_path / "signed_backup.ncd"
        dummy_ncd.write_bytes(b"\x00" * 16)
        prev_res = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.062_010_112",
            ncd_file_path=str(dummy_ncd),
            patches=[{"did_hex": "0x3023", "start": 10, "end": 10, "mask": "00000001b", "value_hex": "01"}],
            preview_only=True,
        ))
        assert prev_res["ok"] is True and seen_patch_reqs and seen_patch_reqs[0].get("require_signed") is False, (prev_res, seen_patch_reqs)
    finally:
        orch.close()


def test_live_f48_hil_session_regressions(tmp_path: Path) -> None:
    """Regression suite for real-hardware BMW F48 HIL session fixes (v0.2.2):
    1. Clean BN2020 FS_LESEN rows carrying F_VERSION/_REQUEST/_RESPONSE must yield 0 DTCs (no false UNPARSED).
    2. battery_charging preset must not include PHEV-only STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_INFO.
    3. Orchestrator must auto-release active ENET EDIABAS worker before handing bus to E-Sys/PSdZ.
    4. Dry-run telemetry window allows >=60s while live write retains strict safety max_age.
    """
    from typing import Any

    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.config import load_config
    from bmw_ai_bridge.diagnostics import EdiabasScanner
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.presets import ALL_TELEMETRY_PRESETS
    from bmw_ai_bridge.safety import SafetyGate

    # 1. Clean BN2020 FS_LESEN metadata row (F_VERSION=3) must NOT produce unparsed_dtc
    class _CleanBn2020IstaNet:
        def __init__(self) -> None:
            self.released = 0

        def release_enet_session(self) -> bool:
            self.released += 1
            return True

        def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "ediabas_init":
                return {"ok": True}
            if params.get("job") == "IDENT":
                return {"ok": True, "sets": [{"VARIANTE": "ZGW_01"}, {"JOB_STATUS": "OKAY", "ID_SG_ADR": "10"}]}
            if params.get("job") == "FS_LESEN":
                return {
                    "ok": True,
                    "sets": [
                        {"VARIANTE": "ZGW_01", "JOBNAME": "FS_LESEN"},
                        {"_REQUEST": "19 02 0C", "_RESPONSE": "59 02 4F", "F_VERSION": 3, "JOB_STATUS": "OKAY"},
                    ],
                }
            return {"ok": False}

    fake_net = _CleanBn2020IstaNet()
    scanner = EdiabasScanner(fake_net)
    summary = scanner.scan_ecus(["g_zgw"], interface="ENET", remote_host="169.254.3.10")
    assert summary.ok is True and summary.dtc_reads_ok == 1 and summary.dtc_reads_failed == 0
    assert summary.faults_summary == [], f"Expected 0 faults on clean F_VERSION=3 row, got {summary.faults_summary}"

    # 2. battery_charging preset must not contain PHEV-only i12 job
    bc_jobs = [item["job"] for item in ALL_TELEMETRY_PRESETS["battery_charging"]["items"]]
    assert "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_INFO" not in bc_jobs
    assert "STATUS_MESSWERTE_IBS" in bc_jobs

    # 3. Orchestrator auto-releases EDIABAS ENET session before E-Sys/PSdZ acquires the bus
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "data"
    arb = VehicleBusArbiter(state_file=tmp_path / "bus_state.json", mutex_name=f"Local\\TestHil_{tmp_path.name}")
    orch = ExecutionOrchestrator(cfg=cfg, arbiter=arb, safety=SafetyGate(cfg), ista_net=fake_net)  # type: ignore[arg-type]
    out_ro = orch.execute_readonly(owner="esys", operation="test_vcm", fn=lambda: {"ok": True})
    assert out_ro == {"ok": True}
    assert fake_net.released == 1, f"Expected release_enet_session() called once before esys op, got {fake_net.released}"

    # 4. Dry-run preview allows 60s telemetry age while live write stays strictly bounded
    arb.record_vehicle_context(
        vin="WBXHT3C30G5E48324",
        interface="ENET",
        target_ip="169.254.3.10",
        voltage_v=12.4,
        rpm=0.0,
        telemetry_source="live_ediabas",
    )
    # Age telemetry by 35s (> default 15s/30s live limit, < 60s dry-run window)
    arb._last_vehicle["voltage_updated_mono"] -= 35.0
    arb._last_vehicle["rpm_updated_mono"] -= 35.0
    _, dry_v, dry_r, _, _, _ = orch.resolve_trusted_live_ctx(vin="WBXHT3C30G5E48324", for_live_write=False, risk="coding")
    assert dry_v == 12.4 and dry_r == 0.0, (dry_v, dry_r)
    _, live_v, live_r, _, live_ok, _ = orch.resolve_trusted_live_ctx(vin="WBXHT3C30G5E48324", for_live_write=True, risk="coding")
    assert live_ok is False and live_v is None and live_r is None, (live_v, live_r, live_ok)

    # 5. ENET 169.254.0.0/16 VPN/Tailscale routing conflict detection in doctor.py
    from bmw_ai_bridge.doctor import check_enet_routing_conflict

    conflict_res = check_enet_routing_conflict([
        {"InterfaceAlias": "Ethernet", "InterfaceIndex": 24, "RouteMetric": 256, "InterfaceMetric": 35},
        {"InterfaceAlias": "Tailscale", "InterfaceIndex": 32, "RouteMetric": 256, "InterfaceMetric": 5},
    ])
    assert conflict_res["conflict"] is True
    assert "Set-NetIPInterface -InterfaceIndex 24" in str(conflict_res.get("fix_command") or "")
    ok_res = check_enet_routing_conflict([
        {"InterfaceAlias": "Ethernet", "InterfaceIndex": 24, "RouteMetric": 256, "InterfaceMetric": 1},
        {"InterfaceAlias": "Tailscale", "InterfaceIndex": 32, "RouteMetric": 256, "InterfaceMetric": 5},
    ])
    assert ok_res["conflict"] is False

    # 6. Auto-prefix & canonicalize cafd_ in _resolve_short_caf_id (preserves .caf. for PSdZ + OpenCAFDMap)
    from bmw_ai_bridge.cafd_norm import extract_cafd_version

    assert extract_cafd_version("cafd_000017be-062_010_112") == (62, 10, 112)
    assert extract_cafd_version("000017be.062_010_112") == (62, 10, 112)
    assert extract_cafd_version("cafd_000017be.caf.062_010_112") == (62, 10, 112)


def test_wave27_6_agent_core_audit_regressions(tmp_path: Path, monkeypatch) -> None:
    """Comprehensive regression tests for the 6-subagent core audit wave (v0.2.3)."""
    import sqlite3

    from bmw_ai_bridge.cheatsheets import validate_and_enrich_patches_with_caf
    from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase, _doc_header_slice
    from bmw_ai_bridge.config import VehicleConfig, load_config
    from bmw_ai_bridge.diagnostics import OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS, extract_unparsed_fault_fields
    from bmw_ai_bridge.doctor import check_enet_routing_conflict
    from bmw_ai_bridge.mcp_helpers import is_ediabas_job_mutating
    from bmw_ai_bridge.opencafdmap import version_specs_overlap
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
    from bmw_ai_bridge.presets import resolve_bmw_platform
    from bmw_ai_bridge.safety import is_dme_sgbd, is_functional_broadcast_sgbd
    from bmw_ai_bridge.server import _extract_ncd_cafd_sgbmid_from_bytes, create_server

    # 1. Coding 2.0 / 3.0 XML NCD <cafId> parsed even when <userData> exceeds 4096 bytes
    big_xml_ncd = (
        b'<?xml version="1.0" encoding="UTF-8"?><ncd><userData>'
        + (b"AA" * 3000)
        + b"</userData><cafId>05000017BC643C0A</cafId></ncd>"
    )
    assert _extract_ncd_cafd_sgbmid_from_bytes(big_xml_ncd) == ("000017bc", 100, 60, 10)

    # 2. doctor.py classifies VirtualBox Host-Only (HardwareInterface=False) as virtual, NOT physical Ethernet
    vb_res = check_enet_routing_conflict([
        {"InterfaceAlias": "Połączenie lokalne", "InterfaceIndex": 24, "RouteMetric": 256, "InterfaceMetric": 35, "HardwareInterface": True, "InterfaceDescription": "Realtek PCIe GbE"},
        {"InterfaceAlias": "Ethernet 3", "InterfaceIndex": 17, "RouteMetric": 256, "InterfaceMetric": 5, "HardwareInterface": False, "InterfaceDescription": "VirtualBox Host-Only Ethernet Adapter"},
    ])
    assert vb_res["conflict"] is True
    assert "Set-NetIPInterface -InterfaceIndex 24" in str(vb_res.get("fix_command") or "")

    # 3. VehicleConfig accepts ICOM_P, ICOM_D, DOIP
    for iface in ("ICOM_P", "ICOM_D", "DOIP"):
        vc = VehicleConfig(default_interface=iface)
        assert vc.default_interface == iface

    # 4. Broadcast Motorrad/Showroom SGBDs & new read-only KOMBI/CAS odometer jobs
    for sg in ("mrk24", "mrkh2", "messemod"):
        assert is_functional_broadcast_sgbd(sg) is True
        assert is_dme_sgbd(sg) is True
    for job in ("STATUS_GWSZ_ANZEIGE", "STATUS_ABSOLUTER_GWSZ", "STATUS_KILOMETERSTAND"):
        assert is_ediabas_job_mutating(job) is False

    # 5. Pre-CAS DS2 E46/E83/E85 use direct group scan (functional_prg == "") and K024 Motorrad uses mrk24;
    # OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS includes eCall/LHM/E-series/Motorrad
    for s in ("E46", "E83", "E85"):
        assert resolve_bmw_platform(s)["functional_prg"] == ""
    assert resolve_bmw_platform("K024")["functional_prg"] == "mrk24"
    for g in ("g_ecall", "g_lhm_l", "g_lhm_r", "d_zgm", "d_mmi", "g_mresa"):
        assert g in OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS

    # 6. Shared FS_LESEN unparsed helper ignores F_VERSION/_REQUEST/_RESPONSE and spaced zeros
    assert extract_unparsed_fault_fields({"JOB_STATUS": "OKAY", "F_VERSION": 3, "_REQUEST": "19 02", "_RESPONSE": "59 02"}) == {}
    assert extract_unparsed_fault_fields({"F_ORT_NR": "00 00 00"}) == {}
    assert "F_ORT_NR" in extract_unparsed_fault_fields({"F_ORT_NR": "8041B6"})

    # 7. OpenCAFDMap version_specs_overlap handles 3-part NNN_NNN_NNN tokens
    assert version_specs_overlap("062_010_112", "062-") is True
    assert version_specs_overlap("062_010_112", "062_010_112") is True
    assert version_specs_overlap("062_010_112", "062_010_113") is False
    assert version_specs_overlap("062_010_112", "063-") is False

    # 8. cheatsheets.py allows multi-byte per-byte masks and Coding 2/3 unshifted sub-byte masks
    caf_map = {
        "0X3000": {
            "name": "TestGrp",
            "datagroup_class": "USER",
            "functions": [
                {"name": "MB_PER_BYTE", "start": 0, "end": 1, "mask_bin": "00001111"},
                {"name": "C23_SUB", "start": 2, "end": 2, "mask_bin": "11110000", "coding_schema": "coding23"},
            ],
        }
    }
    _, errs = validate_and_enrich_patches_with_caf(
        [
            {"did_hex": "0x3000", "function_name": "MB_PER_BYTE", "value_hex": "01, 02"},
            {"did_hex": "0x3000", "function_name": "C23_SUB", "value_hex": "20"},
        ],
        caf_map,
    )
    assert errs == [], errs

    # 9. ISTA KB: header slice excludes row-level <VALIDITY>, tombstones win, US C->3 & MY2027 decode
    multi_xml = "<TECHNICALDATA><TITLE>Oil</TITLE><TABLE><ROW><VALIDITY>E90</VALIDITY></ROW><ROW><VALIDITY>F48</VALIDITY></ROW></TABLE></TECHNICALDATA>"
    assert "E90" not in _doc_header_slice(multi_xml)

    con = sqlite3.connect(":memory:")
    con.execute("CREATE VIRTUAL TABLE xmlvalueprimitive USING fts4(id, modified, deleted, data)")
    con.execute("INSERT INTO xmlvalueprimitive(id, modified, deleted, data) VALUES ('DOC1', '100', '0', '<A/>')")
    con.execute("INSERT INTO xmlvalueprimitive(id, modified, deleted, data) VALUES ('DOC1', '200', '1', '')")
    assert IstaKnowledgeBase._find_latest_live_revision(con, "DOC1") is None
    con.close()

    cfg = load_config()
    kb = IstaKnowledgeBase(cfg)
    try:
        dec_us = kb.decode_vin_offline("5UXCR6C05M9E12345")
        assert (dec_us.get("type_code_info") or {}).get("matched_type_code") == "CR63", dec_us
        dec_my27 = kb.decode_vin_offline("3MW5R1C05V8B12345")
        assert dec_my27["model_year"] == 2027, dec_my27
    finally:
        kb.close()

    # 10. Dry-run 60s telemetry window preserves speed & gear consistently at 25s age
    cfg_t = load_config()
    cfg_t.paths.data_dir = tmp_path / "data"
    cfg_t.safety.bus_mutex_name = f"Local\\BmwAiBridge_W27Dry_{tmp_path.name}"
    cfg_t.safety.bus_state_file = str(tmp_path / "w27_dry_bus_state.json")
    orch = ExecutionOrchestrator(cfg=cfg_t)
    try:
        vin = "WBXHT3C30G5E48324"
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.3.10",
            voltage_v=12.6, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        for k in ("voltage_updated_mono", "rpm_updated_mono", "speed_updated_mono", "gear_updated_mono"):
            if k in orch.arbiter._last_vehicle:
                orch.arbiter._last_vehicle[k] -= 25.0
        spec = GuardedPlanSpec(
            audit_event="w27_dry", op="w27_dry_op", risk="flash",
            bus_owner="esys", bus_operation="w27_dry_bus",
            vin=vin, interface="ENET", enet_ip="169.254.3.10",
            target_ecus_hex=["0x40"],
            confirm_vehicle_stationary_pn_brake=True,
        )
        dry_25s = orch.execute_guarded(
            spec,
            dry_run=True,
            dry_run_fn=lambda _c, _p: {"ok": True},
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        pf_blockers = (dry_25s.get("preflight") or {}).get("blockers") or []
        assert not any("speed" in b.lower() or "gear" in b.lower() for b in pf_blockers), pf_blockers

        # 11. ediabas_clear_faults ignores F_VERSION=3 on clean post-clear FS_LESEN
        tools = create_server(orchestrator=orch)._tool_manager._tools
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.3.10",
            voltage_v=12.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )

        def _fake_clear_net(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                jb = str(p.get("job") or "").upper()
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{"VARIANTE": "BDC_BODY"}, {"JOB_STATUS": "OKAY", "F_VERSION": 3, "_REQUEST": "19 02"}]}
                if jb == "FS_LOESCHEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            return {"ok": True}

        monkeypatch.setattr(orch.ista_net, "call", _fake_clear_net)
        dry_cl = json.loads(tools["ediabas_clear_faults"].fn(
            vin=vin, sgbd_list=["bdc"], enet_ip="169.254.3.10", confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert dry_cl["ok"] is True and dry_cl.get("plan_hash"), dry_cl
        live_cl = json.loads(tools["ediabas_clear_faults"].fn(
            vin=vin, sgbd_list=["bdc"], enet_ip="169.254.3.10", confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry_cl["plan_hash"],
        ))
        assert live_cl["ok"] is True and live_cl["cleared_ok"] == 1, live_cl
    finally:
        orch.close()


def test_wave28_6_agent_adversarial_audit_regressions(tmp_path, monkeypatch):
    """Regression suite for Wave 28 6-agent deep adversarial audit (CRITICAL/HIGH/MEDIUM fixes)."""
    import gzip
    import sqlite3
    import xml.etree.ElementTree as ET
    from bmw_ai_bridge.bmw_dictionaries import _extract_ecu_diag_from_element
    from bmw_ai_bridge.cafd_norm import extract_cafd_version, extract_cafd_version_str
    from bmw_ai_bridge.cheatsheets import (
        CheatsheetCatalog,
        _extract_cafd_version as cs_extract_ver,
        patches_from_diff_ncd,
        validate_and_enrich_patches_with_caf,
    )
    from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase, _decode_xml_payload, _decompress_capped
    from bmw_ai_bridge.config import load_config
    from bmw_ai_bridge.mcp_helpers import (
        classify_test_automation_config,
        validate_test_automation_target_binding,
    )
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.safety import SafetyGate
    from bmw_ai_bridge.server import (
        _extract_ecu_vin_from_result,
        _extract_ncd_cafd_sgbmid_from_bytes,
        _read_ncd_bytes_for_id,
        create_server,
    )
    from bmw_ai_bridge.ui_events import McpUiEventBus, narrate_mcp_event
    from bmw_ai_bridge.ui_server import _extract_scalar_reading

    # 1. SafetyGate targets_dme_addr does NOT block clear_faults or safe DME maintenance
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "data"
    cfg.safety.require_measured_telemetry_for_live_writes = False
    gate = SafetyGate(cfg)
    pf_clr = gate.evaluate_preflight(
        risk="clear_faults",
        vin="WBXHT3C30G5E48324",
        voltage_v=12.6,
        rpm=0.0,
        target_ecus_hex=["12"],
        confirm_vehicle_stationary_pn_brake=True,
    )
    assert pf_clr.passed is True, pf_clr.blockers
    pf_batt = gate.evaluate_preflight(
        risk="service_actuation",
        vin="WBXHT3C30G5E48324",
        voltage_v=12.6,
        rpm=0.0,
        target_sgbd="g_motor",
        target_job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
        target_ecus_hex=["12"],
        safe_dme_maintenance=True,
        confirm_vehicle_stationary_pn_brake=True,
    )
    assert pf_batt.passed is True, pf_batt.blockers

    # 2. TestAutomation classifier catches sibling ConfigurationChangeAction bypass & nested VehiclesActions dict
    ta_bypass_a = tmp_path / "ta_bypass_a.json"
    ta_bypass_a.write_text(
        json.dumps({
            "GlobalActions": [
                {"ActionType": "ConfigurationChangeAction", "Key": "BMW.Rheingold.Programming.Enabled", "Value": "true", "RestartFzgSimulation": True}
            ]
        }),
        encoding="utf-8",
    )
    risk_a, _, _ = classify_test_automation_config(ta_bypass_a)
    assert risk_a != "read", risk_a

    ta_bypass_b = tmp_path / "ta_bypass_b.json"
    ta_bypass_b.write_text(
        json.dumps({"VehiclesActions": {"Car1": {"Actions": [{"ActionType": "ExecuteMeasurePlanAction"}]}}}),
        encoding="utf-8",
    )
    risk_b, mexec_b, _ = classify_test_automation_config(ta_bypass_b)
    assert risk_b == "flash" and mexec_b is True

    # 3. TestAutomation target binding accepts DOIP/IVM, rejects empty host ":6801", enforces icomip, distinguishes IPv6
    ta_bind = tmp_path / "ta_bind.json"
    ta_bind.write_text(
        json.dumps({
            "GlobalActions": [
                {
                    "Name": "ConfigurationChangeAction",
                    "Parameters": {
                        "Configuration": [
                            {"Key": "TesterGUI.xVM_VCI_DefaultInterfaceType", "Value": "ivm"},
                            {"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.1.1"},
                        ]
                    },
                }
            ]
        }),
        encoding="utf-8",
    )
    assert validate_test_automation_target_binding(ta_bind, expected_ip="169.254.1.1", expected_interface="DOIP") is None

    ta_bad_ip = tmp_path / "ta_bad_ip.json"
    ta_bad_ip.write_text(
        json.dumps({"Parameters": {"TesterGUI.xVM_VCI_IcomIp": "192.168.1.99"}}),
        encoding="utf-8",
    )
    assert validate_test_automation_target_binding(ta_bad_ip, expected_ip="192.168.1.10", expected_interface="ICOM") is not None

    ta_empty_host = tmp_path / "ta_empty_host.json"
    ta_empty_host.write_text(json.dumps({"Parameters": {"TesterGUI.xVM_VCI_EnetIp": ":6801"}}), encoding="utf-8")
    assert validate_test_automation_target_binding(ta_empty_host, expected_ip="169.254.1.1", expected_interface="ENET") is not None

    ta_ipv6 = tmp_path / "ta_ipv6.json"
    ta_ipv6.write_text(json.dumps({"Parameters": {"TesterGUI.xVM_VCI_EnetIp": "fe80::2"}}), encoding="utf-8")
    assert validate_test_automation_target_binding(ta_ipv6, expected_ip="fe80::1", expected_interface="ENET") is not None

    # 4. E-series 17-char VIN extraction prefers AIF_FG_NR_LANG & FGNUMMER over 7-char AIF_FG_NR
    assert _extract_ecu_vin_from_result({"ok": True, "sets": [{"JOB_STATUS": "OKAY", "FGNUMMER": "WBAVA31070A123456"}]}) == "WBAVA31070A123456"
    assert _extract_ecu_vin_from_result({"ok": True, "sets": [{"JOB_STATUS": "OKAY", "AIF_FG_NR": "A123456", "AIF_FG_NR_LANG": "WBAVA31070A123456"}]}) == "WBAVA31070A123456"

    # 5. cafd_norm & cheatsheets version extraction on tagged E-Sys NCD filenames and I-Step-prefixed paths
    tagged = "000017bc_000017be.caf.062_010_112_1733600000_ab12cd.ncd"
    assert extract_cafd_version(tagged) == (62, 10, 112)
    assert extract_cafd_version_str(tagged) == "062_010_112"
    assert cs_extract_ver("F056-24-03-530_cafd_000017be.caf.062_010_112") == "062_010_112"
    assert cs_extract_ver("9_9_9") == "009_009_009"

    # 6. Coding 2/3 XML NCD with UTF-8 BOM & attribute on <cafId> & 7-byte <cafId>
    xml_bom_ncd = tmp_path / "c23_bom.ncd"
    xml_bom_ncd.write_bytes(
        b"\xef\xbb\xbf<?xml version='1.0'?><ncd><userData>" + (b"A" * 5000) + b'</userData><ns2:cafId xmlns:ns2="x">05000017BE3E0A70</ns2:cafId></ncd>'
    )
    raw_c23 = _read_ncd_bytes_for_id(xml_bom_ncd)
    assert _extract_ncd_cafd_sgbmid_from_bytes(raw_c23) == ("000017be", 0x3E, 0x0A, 0x70)
    assert _extract_ncd_cafd_sgbmid_from_bytes(b"<ncd><cafId>000017BE3E0A70</cafId></ncd>") == ("000017be", 0x3E, 0x0A, 0x70)

    # 7. cheatsheets ML_WORD + Coding 2/3 without <storageInfo> + non-hex Coding 2/3 group + advanced_fdl
    caf_w28 = {
        "0X3000": {
            "name": "WordGrp",
            "memory_layout": "ML_WORD",
            "functions": [{"name": "W_FN", "start": 5, "end": 5, "mask_bin": "1111111111111111"}],
        },
        "DATA": {
            "name": "DATA",
            "datagroup_class": "CODING23_GROUP",
            "functions": [{"name": "C23_NO_STORAGE", "coding_schema": "coding23"}],
        },
    }
    enr_w28, errs_w28 = validate_and_enrich_patches_with_caf(
        [
            {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "1111111111111111b", "value_hex": "0001"},
            {"did_hex": "DATA", "function_name": "C23_NO_STORAGE", "value_hex": "01"},
        ],
        caf_w28,
    )
    assert errs_w28 == [] and len(enr_w28) == 2, errs_w28
    cat = CheatsheetCatalog(tmp_path / "cs")
    sv_mlw = cat.save_entry(
        caf_id="000017BE",
        description="ML_WORD test",
        patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "1111111111111111b", "value_hex": "0001", "memory_layout": "ML_WORD"}],
        filename="mlw.xml",
    )
    assert sv_mlw["ok"] is True
    with pytest.raises(ValueError, match="advanced_fdl"):
        patches_from_diff_ncd({"ok": True, "coding_mode": "advanced_fdl", "diffs": [{"function": "X", "value_a": "01", "value_b": "00"}]})

    # 8. bmw_dictionaries detects hex attr vs bare decimal <diagnosticAddress> conflict (0x18 vs dec 18=0x12)
    el_conflict = ET.fromstring('<ecu diagAddress="0x18"><diagnosticAddress>18</diagnosticAddress></ecu>')
    assert _extract_ecu_diag_from_element(el_conflict) == ""
    el_bad_attr = ET.fromstring('<ecu><diagnosticAddress physicalOffsetAsHex="12" physicalOffset="999"/></ecu>')
    assert _extract_ecu_diag_from_element(el_bad_attr) == ""

    # 9. ISTA KB: gzip trailing NUL padding, ISO-8859-1 XML decoding, cross-DB stream tombstone, ASCII '(S' zlib false positive
    gz_padded = gzip.compress(b"hello bmw") + b"\x00\x00\x00"
    assert _decompress_capped(gz_padded, wbits=16 + 15) == b"hello bmw"
    latin_xml = '<?xml version="1.0" encoding="ISO-8859-1"?><DOC><TITLE>Ölprüfung</TITLE></DOC>'.encode("iso-8859-1")
    assert "Ölprüfung" in _decode_xml_payload(latin_xml, None)

    kb_dir = tmp_path / "sqlitedbs"
    kb_dir.mkdir()
    con_o = sqlite3.connect(kb_dir / "streamdataprimitive_OTHER.sqlite")
    con_o.execute("CREATE TABLE streamdataprimitive (id INTEGER, stream BLOB, modified TEXT, deleted INTEGER)")
    con_o.execute("INSERT INTO streamdataprimitive VALUES (10, ?, '100', 0)", (b"(Some plain stream)",))
    con_o.execute("INSERT INTO streamdataprimitive VALUES (11, ?, '100', 0)", (b"<svg/>",))
    con_o.commit()
    con_o.close()
    con_e = sqlite3.connect(kb_dir / "streamdataprimitive_ENGB.sqlite")
    con_e.execute("CREATE TABLE streamdataprimitive (id INTEGER, stream BLOB, modified TEXT, deleted INTEGER)")
    con_e.execute("INSERT INTO streamdataprimitive VALUES (11, NULL, '200', 1)")
    con_e.commit()
    con_e.close()
    cfg_kb = load_config()
    cfg_kb.paths.ista_sqlitedbs = kb_dir
    cfg_kb.paths.data_dir = tmp_path / "kb_data"
    kb_w28 = IstaKnowledgeBase(cfg_kb)
    try:
        # ASCII '(S...' passes RFC 1950 mod-31 by coincidence — must NOT hard-fail as corrupt zlib!
        r_plain = kb_w28.export_stream_asset(10)
        assert r_plain["ok"] is True, r_plain
        # Stream 11 tombstoned at modified=200 in ENGB must NOT resurrect modified=100 from OTHER!
        r_tomb = kb_w28.export_stream_asset(11)
        assert r_tomb["ok"] is False, r_tomb
    finally:
        kb_w28.close()

    # 10. UI scalar reading surfaces error_text; ui_events handles svt_vs_svt / fa_vs_fa / NaN safely
    sc_err = _extract_scalar_reading({"ok": False, "error_text": "IFH-0009: NO RESPONSE"})
    assert sc_err["error"] == "IFH-0009: NO RESPONSE"
    narr_svt = narrate_mcp_event(
        "esys_diff_compare",
        {"mode": "svt_vs_svt"},
        stage="end",
        result={"ok": True, "added_ecus": [{"diag_addr": "0x63", "base_variant": "HU_NBT2"}]},
    )
    assert narr_svt["auto_follow"]["diff_count"] == 1
    bus = McpUiEventBus(tmp_path / "ui_audit")
    bus.on_tool_end("c1", "ediabas_run_job", {"v": float("nan")}, {"ok": True, "val": float("inf")})
    raw_st = (tmp_path / "ui_audit" / "ai_live_state.json").read_text(encoding="utf-8")
    assert "NaN" not in raw_st and "Infinity" not in raw_st

    # 11. Pre-purchase audit _is_populated_edr ignores _REQUEST/_RESPONSE on clean acsm4i/5/6 (no false HIGH_RISK!)
    orch = ExecutionOrchestrator(cfg=cfg)
    try:
        tools = create_server(orchestrator=orch)._tool_manager._tools
        vin = "WBXHT3C30G5E48324"

        def _fake_clean_acsm5(cmd, params=None, **kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                sg = str(p.get("sgbd") or "").lower()
                jb = str(p.get("job") or "").upper()
                if jb == "IDENT_FUNKTIONAL":
                    return {"ok": sg == "f01"}
                if jb == "IDENT":
                    vmap = {"g_cas": "bdc_g05", "g_motor": "dme_bx8", "g_kombi": "kombi_i01", "g_egs": "gsb231", "g_dsc": "dsc_25", "g_airbag": "acsm5", "g_mmi": "hu_nbt2"}
                    if sg in vmap:
                        return {"ok": True, "sets": [{"VARIANTE": vmap[sg], "FGNR": vin}]}
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "F_VERSION": 3, "_REQUEST": "19 02", "_RESPONSE": "59 02"}]}
                if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_HIST_WERT": 0}]}
                if jb.startswith("STATUS_EDR_READ_PUBLIC_DATA_"):
                    # Clean ACSM5 response with real EDIABAS _REQUEST/_RESPONSE hex telegrams and 00 payload!
                    return {
                        "ok": True,
                        "sets": [
                            {"VARIANTE": "ACSM5"},
                            {"JOB_STATUS": "OKAY", "STAT_UINT8_HEX_WERT": "00", "_REQUEST": "22 FA 13", "_RESPONSE": "62 FA 13 00"},
                        ],
                    }
                if jb == "STATUS_LESEN" and "KILOMETER" in str(p.get("args") or "").upper() or "GWSZ" in str(p.get("args") or "").upper():
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "GWSZ_ANZEIGE_WERT": 52000, "KILOMETERSTAND": 52000}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", _fake_clean_acsm5)
        aud = json.loads(tools["vehicle_pre_purchase_audit"].fn(interface="ENET", enet_ip="169.254.1.10", include_psdz_forensics=False))
        assert aud["acsm_edr_crash_records"] == [], aud
        assert aud["verdict"] == "PASS", aud

        # 12. OpenCAFDMap resolve_official_verified allows disjoint versioned custom names even when caf_id is unversioned
        ocm = OpenCafdMapStore(tmp_path / "ocm")
        ver_dir = tmp_path / "ocm" / "names" / "versioned"
        ver_dir.mkdir(parents=True, exist_ok=True)
        (ver_dir / "000017BE.tsv").write_text(
            "000017BE\t3020\t9\t9\t00000001\t\tOLD_FN\tverified\t-060\n",
            encoding="utf-8",
        )
        ocm.reload()
        tbl = ocm.get_table("000017BE")
        assert tbl is not None
        assert tbl.resolve_official_verified("3020", "", 9, 9, "00000001b", "", versions_spec="062-") is None
        assert tbl.resolve_official_verified("3020", "", 9, 9, "00000001b", "", versions_spec="055-062") is not None
    finally:
        orch.close()


def test_wave29_6_agent_adversarial_audit_regressions(cfg, tmp_path, monkeypatch):
    """Wave 29: Regression tests for the 6-subagent adversarial audit across Python, Java 11, C# .NET 4.8, ISTA KB & Web UI."""
    import copy
    import sqlite3
    import xml.etree.ElementTree as ET

    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.bmw_dictionaries import _extract_ecu_diag_from_element
    from bmw_ai_bridge.cafd_norm import extract_cafd_version
    from bmw_ai_bridge.cheatsheets import CheatsheetCatalog, validate_and_enrich_patches_with_caf
    from bmw_ai_bridge.clients.esys_client import OFFLINE_LOCAL_BATCH_COMMANDS, EsysClient
    from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase, _decode_xml_bytes, _decode_xml_payload
    from bmw_ai_bridge.doctor import check_enet_routing_conflict
    from bmw_ai_bridge.mcp_helpers import (
        _extract_host_only,
        _is_safe_ro_config_change_action,
        classify_test_automation_config,
        validate_test_automation_target_binding,
    )
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.presets import resolve_bmw_platform
    from bmw_ai_bridge.safety import validate_fa_svt_vin_binding
    from bmw_ai_bridge.server import (
        _extract_ecu_vin_from_result,
        _extract_ncd_cafd_sgbmid_from_bytes,
        _is_hard_ediabas_init_error,
        create_server,
    )
    from bmw_ai_bridge.ui_events import McpUiEventBus, narrate_mcp_event
    from bmw_ai_bridge.ui_server import _ALLOWED_UI_INTERFACES, _sanitize_json_strict

    # 1. mcp_helpers: _extract_host_only userinfo & bracket suffix rejection
    assert _extract_host_only("http://169.254.1.1:6801@169.254.2.2") == ""
    assert _extract_host_only("[169.254.1.1]@169.254.2.2") == ""
    assert _extract_host_only("[fe80::1]:99999") == ""
    assert _extract_host_only("[fe80::1]:6801") == "fe80::1"
    assert _extract_host_only("169.254.1.1:6801") == "169.254.1.1"
    bad_ta_cfg = json.dumps({"RemoteHost": "http://169.254.1.1:6801@169.254.2.2"}).encode("utf-8")
    assert validate_test_automation_target_binding(
        tmp_path / "ta.json", expected_ip="169.254.1.1", config_bytes=bad_ta_cfg
    ) is not None
    # UNC path inside JSON array must also be rejected
    unc_arr_cfg = json.dumps({
        "GlobalActions": [{"Name": "ServiceHostGlobalAction"}],
        "ExtraFiles": ["\\\\evil.attacker\\share\\payload.dll"],
    }).encode("utf-8")
    assert validate_test_automation_target_binding(tmp_path / "ta2.json", config_bytes=unc_arr_cfg) is not None

    # 2. classify_test_automation_config & _is_safe_ro_config_change_action fail closed
    ta_scalar_act = tmp_path / "ta_scalar.json"
    ta_scalar_act.write_text(json.dumps({
        "GlobalActions": [{"Name": "ServiceHostGlobalAction"}],
        "Actions": "ExecuteMeasurePlanAction",
    }), encoding="utf-8")
    assert classify_test_automation_config(ta_scalar_act)[0] == "flash"

    ta_init_act = tmp_path / "ta_init.json"
    ta_init_act.write_text(json.dumps({
        "GlobalActions": [{"Name": "ServiceHostGlobalAction"}],
        "InitActions": [{"ActionName": "ExecuteMeasurePlanAction"}],
    }), encoding="utf-8")
    assert classify_test_automation_config(ta_init_act)[0] == "flash"

    assert _is_safe_ro_config_change_action({
        "Name": "ConfigurationChangeAction",
        "Parameters": {"Configuration": [{"Key": "BMW.Rheingold.ApiMode", "Value": "true", "BMW.Rheingold.Programming.Enabled": "true"}]},
    }) is False
    assert _is_safe_ro_config_change_action({
        "Name": "ConfigurationChangeAction",
        "Parameters": {"Value": {"BMW.Rheingold.Programming.Enabled": "true"}},
    }) is False
    assert _is_safe_ro_config_change_action({
        "Name": "ConfigurationChangeAction",
        "Parameters": {"Key": "BMW.Rheingold.ApiMode", "Value": {"nested": True}},
    }) is False

    # 3. Arbiter clears stale target_ip on interface-family switch on same VIN
    arb = VehicleBusArbiter(
        mutex_name=f"Local\\BmwAiBridge_W29_{tmp_path.name}",
        state_file=tmp_path / "bus_w29.json",
    )
    vin = "WBAHT910305E12345"
    arb.record_vehicle_context(vin=vin, interface="ENET", target_ip="169.254.1.1")
    assert arb.get_fresh_context(vin=vin)["target_ip"] == "169.254.1.1"
    arb.record_vehicle_context(vin=vin, interface="DCAN", target_ip="")
    assert not (arb.get_fresh_context(vin=vin) or {}).get("target_ip")

    # 4. doctor.check_enet_routing_conflict ignores Intel Wi-Fi even when HardwareInterface is None
    rc_wifi = check_enet_routing_conflict(
        routes=[
            {"InterfaceAlias": "Wi-Fi", "InterfaceDescription": "Intel(R) Wi-Fi 6 AX201", "HardwareInterface": None, "NdisPhysicalMedium": "9", "RouteMetric": 10, "InterfaceMetric": 10},
            {"InterfaceAlias": "WireGuard", "InterfaceDescription": "WireGuard Tunnel", "HardwareInterface": False, "RouteMetric": 0, "InterfaceMetric": 5},
        ]
    )
    assert rc_wifi["conflict"] is False, rc_wifi

    # 5. cafd_norm: extract_cafd_version ignores timestamp prefixes and skips out-of-range matches
    assert extract_cafd_version("20260401_14_30_00_cafd_000017be.caf.062_010_112.ncd") == (62, 10, 112)
    assert extract_cafd_version("20260401-24-03-530_cafd_000017be.caf.062_010_112.ncd") == (62, 10, 112)
    assert extract_cafd_version("deadbeef000017be_01_02_03a") is None

    # 6. cheatsheets: ML_WORD multi-word validation + save_entry round-trip + nullable start + Coding 2/3 non-hex group
    cs_dir = tmp_path / "cs_w29"
    cat = CheatsheetCatalog(cs_dir)
    caf_word = {
        "0X3000": {
            "did_hex": "0x3000",
            "memory_layout": "ML_WORD",
            "functions": [
                {"name": "WORD_FN", "start": 0, "end": 1, "mask_bin": "1111111111111111"},
            ],
        },
        "G_3000": {
            "did_hex": "G_3000",
            "datagroup_class": "CODING23_GROUP",
            "functions": [{"name": "C23_FN", "start": None, "end": None, "coding_schema": "coding23"}],
        },
    }
    enr_w, err_w = validate_and_enrich_patches_with_caf(
        [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": "1111111111111111b", "value_hex": "00010002"}],
        caf_word,
    )
    assert not err_w and enr_w[0].get("memory_layout") == "ML_WORD", (enr_w, err_w)
    saved_w = cat.save_entry(caf_id="000017BE", description="ML_WORD multi-word", patches=enr_w)
    assert saved_w["ok"] is True
    # Nullable start / negative start=-1 must NOT crash or match Coding 2/3 function
    _, err_neg = validate_and_enrich_patches_with_caf(
        [{"did_hex": "G_3000", "start": -1, "end": -1, "value_hex": "01"}],
        caf_word,
    )
    assert err_neg, "start=-1 must be rejected"
    # Coding 2/3 non-hex group round-trips cleanly through save_entry
    enr_c23, err_c23 = validate_and_enrich_patches_with_caf(
        [{"did_hex": "G_3000", "function_name": "C23_FN", "value_hex": "01"}],
        caf_word,
    )
    assert not err_c23, err_c23
    saved_c23 = cat.save_entry(caf_id="00001234", description="C23 group test", patches=enr_c23)
    assert saved_c23["ok"] is True

    # 7. OpenCAFDMap: resolve_official_verified does not false-conflict on disjoint versions_spec when caf_version is in old range
    ocm = OpenCafdMapStore(tmp_path / "ocm_w29")
    ver_dir = tmp_path / "ocm_w29" / "names" / "versioned"
    ver_dir.mkdir(parents=True, exist_ok=True)
    (ver_dir / "000017BE.tsv").write_text("000017BE\t3020\t9\t9\t00000001\t\tOLD_FN\tverified\t050-060\n", encoding="utf-8")
    ocm.reload()
    tbl = ocm.get_table("000017BE")
    assert tbl is not None
    assert tbl.resolve_official_verified("3020", "", 9, 9, "00000001b", "", caf_version=(55, 10, 1), versions_spec="070-") is None

    # 8. NCD header parsing: UTF-8 BOM S0 and UTF-16 BOM XML
    assert _extract_ncd_cafd_sgbmid_from_bytes(b"\xef\xbb\xbfS00A0000000017BE3E0A7000\r\n") == ("000017be", 62, 10, 112)
    assert _extract_ncd_cafd_sgbmid_from_bytes("<ncd><cafId>05000017BE3E0A70</cafId></ncd>".encode("utf-16")) == ("000017be", 62, 10, 112)

    # 9. bmw_dictionaries: _extract_ecu_diag_from_element fails closed on malformed/conflicting attrs & text
    assert _extract_ecu_diag_from_element(ET.fromstring('<ecu diagAddress="0x12"><diagnosticAddress>INVALID</diagnosticAddress></ecu>')) == ""
    assert _extract_ecu_diag_from_element(ET.fromstring('<ecu><diagnosticAddress physicalOffsetAsHex="12">64</diagnosticAddress></ecu>')) == ""
    assert _extract_ecu_diag_from_element(ET.fromstring('<ecu><diagnosticAddress physicalOffsetAsHex="12" offsetAsHex="40"/></ecu>')) == ""

    # 10. safety: validate_fa_svt_vin_binding rejects multi-VIN SVT even when FA has no vinLong
    fa_novin = tmp_path / "fa_novin.xml"
    fa_novin.write_text("<faList><fa><standardFA series='F048'/></fa></faList>", encoding="utf-8")
    svt_multi = tmp_path / "svt_multi.xml"
    svt_multi.write_text(
        "<svt><ecu><vin>WBAHT910305E12345</vin></ecu><ecu><vin>WBA3A5C50CF256987</vin></ecu></svt>",
        encoding="utf-8",
    )
    _, multi_err = validate_fa_svt_vin_binding(str(fa_novin), [str(svt_multi)], "", require_fa_vin=False)
    assert multi_err is not None and multi_err["error_code"] == "ERR_VIN_MISMATCH"

    # 11. server helpers: _is_hard_ediabas_init_error excludes SYS-0012/IFH-0003; _extract_ecu_vin_from_result ignores _STATUS noise
    assert _is_hard_ediabas_init_error({"ok": False, "error_text": "SYS-0012: IDENTIFICATION ERROR"}) is False
    assert _is_hard_ediabas_init_error({"ok": False, "error_text": "IFH-0003: DATATRANSMISSION TO INTERFACE DISTURBED"}) is False
    assert _is_hard_ediabas_init_error({"ok": False, "error_text": "IFH-0018: INITIALIZATION ERROR"}) is True
    assert _extract_ecu_vin_from_result({"sets": [{"STAT_DRIVING_STATUS": "DRIVING", "STAT_VIN_STATUS": "NOT_AVAILABLE"}]}) == ""
    assert _extract_ecu_vin_from_result({"sets": [{"CPS_VIN17": vin}]}) == vin
    assert _extract_ecu_vin_from_result({"sets": [{"CPS_VIN7": "5E12345"}]}) == "5E12345"
    assert resolve_bmw_platform("R53")["functional_prg"] == ""

    # 12. esys_client: offline local commands (-unsignedTokenCreation/-writeCsrToFile) are NOT forced mutating
    assert "-unsignedtokencreation" in OFFLINE_LOCAL_BATCH_COMMANDS and "-writecsrtofile" in OFFLINE_LOCAL_BATCH_COMMANDS
    es_cli = EsysClient(cfg)
    assert hasattr(es_cli, "_managed_server_lock")

    # 13. ista_kb: cross-DB tombstone order, _decode_xml_bytes strict fallback, whitespace bytes fallback
    assert "°" in _decode_xml_bytes(b'<?xml version="1.0" encoding="UTF-8"?><x>25\xb0C</x>')
    assert _decode_xml_payload(b"   \t\n", b"<ok/>") == ""
    import zlib as _zlib
    assert _decode_xml_payload(b"   ", _zlib.compress(b"<doc>compressed</doc>")) == "<doc>compressed</doc>"

    kb_dir = tmp_path / "kb_w29"
    kb_dir.mkdir()
    for fname, mod_val, del_val, body in (
        ("xmlvalueprimitive_ENGB.sqlite", 100, 0, "<doc>live_older</doc>"),
        ("xmlvalueprimitive_OTHER.sqlite", 200, 1, ""),
    ):
        con = sqlite3.connect(str(kb_dir / fname))
        con.execute("CREATE VIRTUAL TABLE xmlvalueprimitive USING fts4(id, data, compressed_data, modified, deleted)")
        con.execute("INSERT INTO xmlvalueprimitive VALUES (?, ?, ?, ?, ?)", ("DOC_TOMB", body, None, mod_val, del_val))
        con.commit()
        con.close()
    cfg_kb = copy.deepcopy(cfg)
    cfg_kb.paths.ista_sqlitedbs = kb_dir
    cfg_kb.vehicle.default_language = "ENGB"
    kb = IstaKnowledgeBase(cfg_kb)
    raw_doc, _ = kb._fetch_raw_document("DOC_TOMB")
    kb.close()
    assert raw_doc == "", f"Newer tombstone in OTHER must suppress older live row in ENGB, got {raw_doc!r}"

    # 14. UI server & events: DOIP allowed, tuple+surrogate JSON sanitization, wiring export only on end, esys_diff_compare schema
    assert {"DOIP", "ENET_LOCAL", "ENET_DIRECT"} <= _ALLOWED_UI_INTERFACES
    san = _sanitize_json_strict(("a", float("nan"), "hi\ud800there"))
    assert isinstance(san, list) and san[1] is None and "\ud800" not in san[2]
    assert McpUiEventBus._sanitize_json_strict((1, float("inf"))) == [1, None]

    narr_start = narrate_mcp_event("ista_wiring_diagram", {"export_stream_id": 42}, stage="start")
    assert narr_start["auto_follow"] is None
    narr_end = narrate_mcp_event(
        "ista_wiring_diagram",
        {"export_stream_id": 42},
        stage="end",
        result={"ok": True, "output_path": "C:/exp/ista_stream_42.png"},
    )
    assert narr_end["auto_follow"]["media_filename"] == "ista_stream_42.png"
    narr_diff = narrate_mcp_event(
        "esys_diff_compare",
        {"mode": "fa_vs_fa"},
        stage="end",
        result={"ok": True, "fa_diff": {"added_sa": [{"code": "6CP", "name_en": "Apple CarPlay"}]}},
    )
    assert narr_diff["auto_follow"]["differences"][0]["key"] == "6CP (Apple CarPlay)"

    # 15. SP21 BCP_SP21 (g_zgw) + CPS_LESEN + Gen5 hvs_02 SoH/Iso end-to-end in vehicle_pre_purchase_audit
    import bmw_ai_bridge.arbiter as _arb_mod2
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator

    cfg_w29 = copy.deepcopy(cfg)
    cfg_w29.paths.data_dir = tmp_path / "data_w29"
    cfg_w29.ensure_data_dirs()
    cfg_w29.safety.bus_state_file = str(tmp_path / "bus_sp21.json")
    orch = ExecutionOrchestrator(cfg_w29)
    try:
        mcp = create_server(cfg_w29, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
        monkeypatch.setattr(_arb_mod2, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod2, "_is_pid_alive", lambda *_a, **_kw: False)

        def _sp21_call(cmd, params=None, **kw):
            params = params or {}
            if cmd == "ediabas_init":
                return {"ok": True}
            sg = str(params.get("sgbd") or "").lower()
            jb = str(params.get("job") or "").upper()
            ar = str(params.get("args") or "").upper()
            if jb == "IDENT_FUNKTIONAL":
                return {"ok": sg == "f01", "sets": [{"VARIANTE": "f01"}]}
            if jb == "IDENT":
                vmap = {
                    "g_zgw": "bcp_sp21",
                    "g_kombi": "kombsp18",
                    "g_dsc": "dsc_sp21",
                    "g_airbag": "acsm6",
                    "g_mmi": "hu_mgu",
                    "g_eme": "eme_05",
                    "g_sme": "hvs_02",
                }
                if sg in vmap:
                    # Non-gateway BN2020 ECUs omit VIN in IDENT (only via CPS_LESEN!)
                    return {"ok": True, "sets": [{"VARIANTE": vmap[sg]}]}
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if jb == "CPS_LESEN":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "CPS_VIN17": vin, "CPS_VIN7": vin[-7:]}]}
            if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE" and sg == "g_zgw":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_HIST_COUNT": 0}]}
            if jb == "STATUS_LESEN" and sg == "bcp_sp21" and ar == "ARG;KM_STAND":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_KM_STAND_WERT": 12500}]}
            if jb == "STATUS_LESEN" and sg == "kombsp18" and ar == "ARG;GWSZ_ANZEIGE_WERT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_GWSZ_ANZEIGE_WERT": 12500}]}
            if jb.startswith("STATUS_EDR_READ_PUBLIC_DATA_"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_UINT8_HEX_EINH": "HEX", "STAT_UINT8_HEX_WERT": "00 00 00 00"}]}
            if jb == "STATUS_LESEN" and sg == "hvs_02" and ar == "ARG;ALTERUNG_KAPAZITAET_HVS":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_SOH_WERT": 98.5}]}
            if jb == "STATUS_LESEN" and sg == "hvs_02" and ar == "ARG;ISOLATIONSWIDERSTAND_G2X":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_ISO_WERT": 6200}]}
            if jb == "FS_LESEN":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            return {"ok": False, "error_text": "SYS-0012: IDENTIFICATION ERROR"}

        monkeypatch.setattr(orch.ista_net, "call", _sp21_call)
        pa_sp21 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.21", include_psdz_forensics=False,
        ))
        assert pa_sp21["verdict"] == "PASS", (pa_sp21.get("warnings"), pa_sp21.get("red_flags"), pa_sp21.get("audit_checks"))
        assert pa_sp21["odometer_sources"].get("bdc_km") == 12500
        assert len(pa_sp21["ecu_vins"]) >= 5
    finally:
        orch.close()


def test_ui_live_road_test_enet_autodiscovery_speed_boost_and_ro_timeout(cfg, tmp_path, monkeypatch):
    """Live road-test regressions: Sport Gauges speed+boost, ENET auto-discovery in UI, and non-latching clean RO apiBreak."""
    import copy
    from starlette.testclient import TestClient
    import bmw_ai_bridge.ui_server as ui_mod
    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.ui_events import McpUiEventBus

    # 1. Sport Gauges preset MUST include vehicle_speed (g_dsc) & boost_actual (g_motor)
    sport_items = ui_mod.UI_GAUGE_PRESETS["cockpit_sport_gauges"]["items"]
    labels = {it["label"]: it for it in sport_items}
    assert "vehicle_speed" in labels and labels["vehicle_speed"]["sgbd"] == "g_dsc"
    assert "boost_actual" in labels and labels["boost_actual"]["sgbd"] == "g_motor"

    cfg_u = copy.deepcopy(cfg)
    cfg_u.paths.data_dir = tmp_path
    cfg_u.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg_u.safety.bus_mutex_name = f"Local\\TestUiRoad_{tmp_path.name}"
    cfg_u.vehicle.default_enet_ip = ""
    cfg_u.ensure_data_dirs()

    arb = VehicleBusArbiter(mutex_name=cfg_u.safety.bus_mutex_name, state_file=Path(cfg_u.safety.bus_state_file))
    monkeypatch.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    eb = McpUiEventBus(cfg_u.paths.audit_dir)

    calls: list[dict] = []

    class _FakeOwnedClient:
        def __init__(self, _cfg):
            self.mode = "ok"

        def close(self):
            pass

        def call(self, cmd, params=None, **kw):
            p = dict(params or {})
            calls.append({"cmd": cmd, "params": p})
            if cmd == "enet_discover":
                return {
                    "ok": True,
                    "vehicles": [{"ip": "169.254.3.10", "vin": "WBXHT3C30G5E48324", "protocol": "HSFZ"}],
                }
            if self.mode == "ro_clean_break":
                return {
                    "ok": False,
                    "timed_out": True,
                    "process_left_running": False,
                    "error_code": 1,
                    "error_text": "API-0001: USER BREAK",
                    "error": "API-0001: USER BREAK",
                }
            args_u = str(p.get("args") or "").upper()
            if "INMOT" in args_u:
                return {"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 1515.0, "STAT_MOTORDREHZAHL_EINH": "1/min"}]}
            if "GESCHWINDIGKEIT_RAD" in args_u:
                return {"ok": True, "sets": [{"STAT_GESCHWINDIGKEIT_FZG_WERT": 40.0, "STAT_GESCHWINDIGKEIT_FZG_EINH": "km/h"}]}
            if "IPLAD" in args_u:
                return {"ok": True, "sets": [{"STAT_LADEDRUCK_WERT": 1171.4, "STAT_LADEDRUCK_EINH": "hPa"}]}
            if "ITKUM" in args_u:
                return {"ok": True, "sets": [{"STAT_KUEHLMITTELTEMPERATUR_WERT": 103.5, "STAT_KUEHLMITTELTEMPERATUR_EINH": "°C"}]}
            if "ITOEL" in args_u:
                return {"ok": True, "sets": [{"STAT_OELTEMPERATUR_WERT": 101.25, "STAT_OELTEMPERATUR_EINH": "°C"}]}
            return {"ok": True, "sets": [{"STAT_U_BATT_WERT": 14.845, "STAT_U_BATT_EINH": "V"}]}

    holder: list[_FakeOwnedClient] = []

    def _make_fake(c):
        inst = _FakeOwnedClient(c)
        holder.append(inst)
        return inst

    monkeypatch.setattr(ui_mod, "IstaDotNetClient", _make_fake)
    app = ui_mod.create_ui_app(cfg_u, arbiter=arb, event_bus=eb)
    client = TestClient(app)

    # 2. First poll auto-discovers 169.254.3.10 + VIN and records RPM, speed & voltage in vehicle context
    r1 = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
    assert r1.status_code == 200 and r1.json()["ok"] is True, r1.text
    d1 = r1.json()
    assert d1["enet_ip"] == "169.254.3.10"
    assert d1["scalars"]["vehicle_speed"]["value"] == 40.0
    assert d1["scalars"]["boost_actual"]["value"] == 1171.4
    lv = arb.last_vehicle()
    assert lv.get("vin") == "WBXHT3C30G5E48324"
    assert lv.get("target_ip") == "169.254.3.10"
    assert lv.get("rpm") == 1515.0
    assert lv.get("vehicle_speed_kmh") == 40.0
    assert lv.get("voltage_v") == 14.845
    assert sum(1 for c in calls if c["cmd"] == "enet_discover") == 1

    # 3. Second poll reuses cached ENET IP (no redundant enet_discover broadcast)
    r2 = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
    assert r2.status_code == 200 and r2.json()["ok"] is True
    assert sum(1 for c in calls if c["cmd"] == "enet_discover") == 1

    # 4. Clean read-only apiBreak timeout (process_left_running=False) MUST NOT latch unresolved_operation!
    holder[0].mode = "ro_clean_break"
    r3 = client.post("/api/live/sample", json={"items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]})
    assert r3.status_code == 200 and r3.json()["ok"] is False
    assert r3.json().get("bus_latched_unresolved") is not True
    assert not (arb.status().get("unresolved_operation") or {}).get("active")


def test_wave32_10subagent_audit_regressions(cfg, tmp_path):
    """Regressions for the 10-subagent full-repo audit (P0 C# WorkerSafetyGuard + P1 Python/UI/OCM fixes)."""
    from bmw_ai_bridge.cafd_norm import norm_mask_bin, normalize_did
    from bmw_ai_bridge.diagnostics import compute_scan_completeness, is_unresolved_response
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.safety import validate_fa_svt_vin_binding
    from bmw_ai_bridge.ui_events import McpUiEventBus, check_ai_priority_shield

    vin = "WBXHT3C30G5E48324"

    # 1. SafetyGate: non-ASCII confirm_plan_hash does not raise TypeError; unknown risk fails closed; int 0 ECU preserved; 17+7 VIN collapses
    gate = SafetyGate(cfg)
    payload = {"op": "w32_hmac", "vin": vin}
    ph = gate.register_plan(payload)
    ok_non_ascii_reg, _exp_r, reason_r = gate.verify_plan_hash(payload, "żółć" * 4)
    assert ok_non_ascii_reg is False and "not previewed" in reason_r.lower(), reason_r
    ok_non_ascii, _exp, reason = gate.verify_plan_hash(payload, "żółć" * 4, require_registered=False)
    assert ok_non_ascii is False and "does not match" in reason.lower(), reason
    assert gate.verify_plan_hash(payload, ph, consume=True)[0] is True

    pf_bad_risk = gate.evaluate_preflight(risk="bogus_tier", vin=vin, voltage_v=13.5, rpm=0.0, register_plan=False)  # type: ignore[arg-type]
    assert pf_bad_risk.passed is False and any("invalid risk tier" in b.lower() for b in pf_bad_risk.blockers), pf_bad_risk

    import copy as _copy
    cfg_zero = _copy.deepcopy(cfg)
    cfg_zero.safety.protect_dme_addresses_hex = ["00"]
    cfg_zero.safety.require_golden_backup = False
    cfg_zero.safety.require_measured_telemetry_for_live_writes = False
    gate_zero = SafetyGate(cfg_zero)
    pf_zero_ecu = gate_zero.evaluate_preflight(
        risk="coding", vin=vin, voltage_v=13.5, rpm=0.0, target_ecus_hex=[0], register_plan=False  # type: ignore[list-item]
    )
    assert pf_zero_ecu.passed is False and any(c.get("name") == "dme_protection" and "0x00" in (c.get("matched_ecus") or []) for c in pf_zero_ecu.checks), pf_zero_ecu

    fa_v = _sample_f48_fa_xml(tmp_path / "fa_17_7.xml", vin=vin)
    svt_v = tmp_path / "svt_17_7.xml"
    svt_v.write_text(f"<svt><ecu><vin>{vin}</vin></ecu><ecu><vin>{vin[-7:]}</vin></ecu></svt>", encoding="utf-8")
    resolved_vin, v_err = validate_fa_svt_vin_binding(str(fa_v), [str(svt_v)], vin)
    assert v_err is None and resolved_vin == vin

    # 2. diagnostics: clean RO timeout (process_left_running=False) is NOT unresolved; completeness denominator never > 100%
    assert is_unresolved_response({"ok": False, "error_code": "ERR_WORKER_TIMEOUT", "process_left_running": False}) is False
    assert is_unresolved_response({"ok": False, "error_code": "ERR_WORKER_TIMEOUT", "process_left_running": True}) is True
    assert is_unresolved_response({"ok": False, "bus_latched_unresolved": True}) is True
    comp = compute_scan_completeness(probed=10, responding=2, dtc_reads_ok=1, dtc_reads_failed=3, dtc_failed_ecus=["dme", "kombi", "dsc"])
    assert any("3/4 ECU(s)" in w for w in comp["warnings"]), comp

    # 3. cafd_norm: normalize_did handles int 0 and rejects bool; parse_bitmask/norm_mask_bin reject '0b' and keep hex '1B'
    from bmw_ai_bridge.cafd_norm import parse_bitmask
    assert normalize_did(0) == "0000" and normalize_did(0, with_prefix=True) == "0x0000"
    assert normalize_did(True) == ""
    assert parse_bitmask("0b") == ("", None)
    assert parse_bitmask("1B") == ("", None)
    assert parse_bitmask("0x1B") == ("00011011", 27)
    assert norm_mask_bin("0b", "0x0B") == "00001011b"

    # 4. OpenCAFDMap: unverified parent function propagates verified=False to child option rows
    ocm_dir = tmp_path / "ocm_w32"
    (ocm_dir / "names").mkdir(parents=True, exist_ok=True)
    (ocm_dir / "names" / "000017BE.tsv").write_text(
        "000017BE\t3000\t1\t1\t00000001\t\tFES_MDRIVE\tunverified\n"
        "000017BE\t3000\t1\t1\t00000001\t01\tmdrive_aktiv\tverified\n",
        encoding="utf-8",
    )
    ocm = OpenCafdMapStore(ocm_dir)
    tbl = ocm.get_table("000017BE")
    assert tbl is not None
    opt_hit = tbl.resolve_value("3000", "", 1, 1, "00000001b", "01")
    assert opt_hit is not None and opt_hit.name == "mdrive_aktiv" and opt_hit.verified is False, opt_hit

    # 5. ui_events: read_live_state surfaces corrupt JSON via state_read_error and check_ai_priority_shield fails closed
    ui_audit = tmp_path / "ui_w32"
    ui_audit.mkdir(parents=True, exist_ok=True)
    (ui_audit / "ai_live_state.json").write_text("{corrupt_json", encoding="utf-8")
    bus = McpUiEventBus(ui_audit)
    st_bad = bus.read_live_state()
    assert st_bad.get("state_read_error"), st_bad
    arb_w32 = VehicleBusArbiter(
        mutex_name=f"Local\\BmwAiBridge_W32_{tmp_path.name}",
        state_file=tmp_path / "bus_w32.json",
    )
    sh_bad = check_ai_priority_shield(cfg, arb_w32, bus, live_state=st_bad)
    assert sh_bad["live_polling_allowed"] is False and sh_bad["shield_state"] == "UNRESOLVED_LATCH", sh_bad

    # 6. C# WorkerSafetyGuard P0 fixes: ActionParameters, sibling keys, PreActions & nested ActionName all blocked in live compiled worker!
    if cfg.workers.ista_dotnet_exe.is_file():
        ta_p0_action_params = tmp_path / "ta_p0_action_params.json"
        ta_p0_action_params.write_text(json.dumps({
            "GlobalActions": [{"Name": "ConfigurationChangeAction", "ActionParameters": {"BMW.Rheingold.Programming.Enabled": "true"}}],
            "VehiclesActions": [{"Actions": [{"Name": "VehicleIdentificationAndTestAction", "ActionParameters": {}}]}],
        }), encoding="utf-8")
        ta_p0_preactions = tmp_path / "ta_p0_preactions.json"
        ta_p0_preactions.write_text(json.dumps({
            "GlobalActions": [{"Name": "ConfigurationChangeAction", "ActionParameters": {}}],
            "VehiclesActions": [{"PreActions": [{"Name": "ExecuteMeasurePlanAction"}], "Actions": [{"Name": "VehicleIdentificationAndTestAction"}]}],
        }), encoding="utf-8")
        cli = IstaDotNetClient(cfg)
        try:
            for p_ta in (ta_p0_action_params, ta_p0_preactions):
                r_blk = cli.call("ista_test_automation", {"config_json_path": str(p_ta), "dry_run": False})
                assert r_blk["ok"] is False and r_blk.get("blocked_by_worker_guard") is True, (p_ta.name, r_blk)
        finally:
            cli.close()

























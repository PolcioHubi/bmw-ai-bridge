"""Core MCP 40-tool contract, safety gate, EDIABAS classifier, bus arbiter,
E-Sys client specs, CLI/doctor, orchestrator, and worker command contracts."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
from pathlib import Path

import pytest

from tests._helpers import _create_verified_backup, write_generated_tal

from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
from bmw_ai_bridge.cli import main as cli_main
from bmw_ai_bridge.clients.esys_client import (
    ESYS_EXIT_CODES,
    NO_CONNECTION_FLAG_COMMANDS,
    EsysClient,
    normalize_gateway_url,
)
from bmw_ai_bridge.doctor import run_doctor
from bmw_ai_bridge.mcp_helpers import (
    classify_test_automation_config,
    extract_numeric_value,
    is_ediabas_job_mutating,
)
from bmw_ai_bridge.presets import ALL_SERVICE_PROCEDURES, F48_ECU_MAP
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server import create_server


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
    p_txt = mcp._prompt_manager._prompts["safe_fdl_coding"].fn(vin="WBXHT3C30G5E00001", ecu_diag_hex="0x40", goal="MSA memory")
    assert "confirm_plan_hash" in p_txt and "0x12" in p_txt


# =============================================================================
# 2. SafetyGate: Fail-Closed, DME 0x12 Everywhere, SHA-256 Backup, Plan Hash
# =============================================================================

def test_safety_gate_dme_everywhere_bounds_sha256_and_plan_hash(cfg):
    gate = SafetyGate(cfg)
    vin = "WBXHT3C30G5E00001"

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
    vin = "WBXHT3C30G5E00001"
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
    fake_tal.write_text('<tal><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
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
    with arbiter.acquire("esys", "outer_op", vin="WBXHT3C30G5E00001"):
        assert arbiter.status()["locked"] is True
        with pytest.raises(BusConflictError, match="Reentrant"):
            with arbiter.acquire("ediabas", "inner_op", timeout_s=2.0):
                pass
    assert arbiter.status()["locked"] is False

    # Independent VIN switch clears previous car's voltage/rpm
    arbiter.record_vehicle_context(vin="WBXHT3C30G5E00001", voltage_v=13.5, rpm=0.0, target_ip="169.254.1.2")
    ctx1 = arbiter.get_fresh_context(vin="WBXHT3C30G5E00001")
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
# 17. Unified ExecutionOrchestrator + Complete Execution Plan Authorization
#     + HMAC-SHA256 Operation-Scoped C# WorkerSafetyGuard
# =============================================================================

def test_unified_orchestrator_and_complete_plan_authorization(cfg, tmp_path, monkeypatch):
    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.safety import sha256_file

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
        tal_f.write_text('<tal version="1"><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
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
        tal_f.write_text('<tal version="2-TAMPERED"><talLine diagAddress="63"><swDeploy/></talLine></tal>', encoding="utf-8")
        tal_toctou = json.loads(tools["esys_tal_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_soll_xml_path=str(bdir / "SVT_ist.xml"),
            tal_xml_path=str(tal_f), parallel_programming=False, interface="ENET",
            enet_ip="169.254.1.10", voltage_v=13.8, rpm=0, dry_run=False, confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_toctou["ok"] is False and tal_toctou["error_code"] == "ERR_PLAN_HASH_MISMATCH"

        # 3c. esys_coding_execute transport drift (ENET -> ICOM) MUST invalidate plan_hash!
        # Provide an SVT_ist + matching versioned backup NCD for ECU 0x40 (#13).
        ncd_ver = bdir / "ncds" / "0x40_cafd_000017be.caf.085_010_028.ncd"
        ncd_ver.write_text("S00A0000000017BE550A1CA5\nS804000000FB\n", encoding="utf-8")
        gman = json.loads((bdir / "golden_manifest.json").read_text(encoding="utf-8"))
        gman["files"]["ncd_0x40_cafd_000017be.caf.085_010_028"] = str(ncd_ver)
        gman["sha256"]["ncd_0x40_cafd_000017be.caf.085_010_028"] = sha256_file(ncd_ver)
        gman["ncd_count"] = len([k for k in gman["files"] if k.startswith("ncd_")])
        orch.safety.sign_backup_manifest(gman)
        (bdir / "golden_manifest.json").write_text(json.dumps(gman), encoding="utf-8")

        svt_code = tmp_path / "SVT_ist_code.xml"
        svt_code.write_text(
            f'<?xml version="1.0" encoding="UTF-8"?><svt><vin>{vin}</vin>'
            '<ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
            '<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>'
            '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion>'
            '</standardSGBMID></ecu></svt>',
            encoding="utf-8",
        )
        real_batch = orch.esys_cli.run_batch
        monkeypatch.setattr(
            orch.esys_cli, "run_batch",
            lambda args, **kw: {"ok": True} if not kw.get("dry_run") and write_generated_tal(args) else real_batch(args, **kw),
        )
        code_dry = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(svt_code),
            ecu_diag_hex="0x40", interface="ENET", voltage_v=13.5, rpm=0, dry_run=True,
        ))
        assert code_dry["ok"] is True, code_dry
        code_drift = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(svt_code),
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
            vin=vin, fa_xml_path=str(bdir / "FA.xml"), svt_xml_path=str(svt_code),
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

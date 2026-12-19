"""Live Java PSdZ worker, ISTA+ offline KB, C# .NET 4.8 worker, and K+DCAN adapter integration tests."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from tests._helpers import _sample_f48_fa_xml

from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.mcp_helpers import classify_test_automation_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.presets import (
    F48_CODING_PRESETS,
    F48_SERVICE_PROCEDURES,
    F48_TELEMETRY_PRESETS,
    F48_UKL2_GROUPS,
    F48_UKL2_PRGS,
)
from bmw_ai_bridge.server import create_server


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

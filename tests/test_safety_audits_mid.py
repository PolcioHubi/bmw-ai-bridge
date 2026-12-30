"""Wave 9..Wave 20 motion interlock, security audit, structural invariants, and adversarial stress regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests._helpers import hide_host_processes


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

    vin = "WBXHT3C30G5E00001"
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

    vin_a = "WBXHT3C30G5E00001"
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
        "svt_ist_source": "ecu_direct",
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
        ta_out_w11 = tmp_path / "ta_out_w11"
        ta_swap_v1 = json.dumps({
            "TestAutomationResult": str(ta_out_w11),
            "Vin": vin_a,
            "VehicleActions": [
                {"Name": "ConfigurationChangeAction", "Parameters": {"Configuration": [
                    {"Key": "TesterGUI.xVM_VCI_DefaultInterfaceType", "Value": "enet"},
                    {"Key": "TesterGUI.xVM_VCI_EnetIp", "Value": "169.254.1.10"},
                ]}},
                {"Name": "TestAction", "Parameters": {}},
            ]
        })
        ta_swap_v2 = json.dumps({
            "TestAutomationResult": str(ta_out_w11),
            "Vin": vin_a,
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
    assert "broadcastMissingJobStatusSets" in ed_src
    assert "broadcastMutatingMissingStatus = isBroadcast && isMutatingJob && broadcastMissingJobStatusSets > 0" in ed_src
    assert "!broadcastMutatingMissingStatus" in ed_src
    wsg_src = (Path(__file__).resolve().parents[1] / "workers" / "ista-dotnet" / "Safety" / "WorkerSafetyGuard.cs").read_text(encoding="utf-8")
    assert "expectedConfigSha256" in wsg_src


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

    vin = "WBXHT3C30G5E00001"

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

    vin = "WBXHT3C30G5E00001"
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
            hide_host_processes(monkeypatch)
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
        # (this VIN answered on g_motor2 in the audit above, so 0 RPM needs a reading from both banks)
        orch.arbiter.record_vehicle_context(
            vin=vin, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
            rpm_bank1_measured_mono=time.monotonic(), rpm_bank2_measured_mono=time.monotonic(),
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

        def _fake_bkp_ista(cmd, p=None, **kw):
            if cmd == "ediabas_job":
                jb = str((p or {}).get("job") or "").upper()
                if jb in ("STATUS_FAHRGESTELLNUMMER", "C_FG_LESEN", "AIF_LESEN"):
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "FGNR": vin}]}
                return {"ok": True, "sets": [{}]}
            return {"ok": True}

        monkeypatch.setattr(orch.ista_net, "call", _fake_bkp_ista)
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

    vin = "WBXHT3C30G5E00001"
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
            hide_host_processes(monkeypatch)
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
    vin = "WBXHT3C30G5E00001"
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
            fake_clock["t"] += 12.0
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
            max_duration_s=10.0,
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
        cleared = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert cleared.get("cleared") is True, cleared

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
                    "g_cas": ("bdc_g05", "0x40"), "g_motor": ("mevd172", "0x12"), "g_kombi": ("komb25", "0x60"),
                    "g_dsc": ("dsc_25", "0x29"), "g_egs": ("gsb231", "0x18"), "g_airbag": ("acsm4i", "0x01"),
                    "g_mmi": ("hu_nbt2", "0x63"), "g_motor2": ("mevd172_2", "0x13"), "g_eme": ("eme_01", "0x15"), "g_sme": ("sme_01", "0x07"),
                }
                if sg in vmap:
                    var_name, sg_adr = vmap[sg]
                    return {"ok": True, "sets": [{"VARIANTE": var_name, "ID_SG_ADR": sg_adr, "FGNR": vin}]}
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if jb == "STATUS_LESEN" and "KILOMETERSTAND" in ar:
                return {"ok": True, "sets": [{"STAT_KILOMETERSTAND_WERT": 54000}]}
            if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_BATT_HIST_WERT": 0}]}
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

    vin = "WBXHT3C30G5E00001"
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
            hide_host_processes(monkeypatch)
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
        svt_23.write_text(
            f'<svt vin="{vin}"><ecuList><ecu><diagAddr>0x40</diagAddr><cafd id="000017be"/></ecu>'
            '<ecu><diagAddr>0x60</diagAddr><cafd id="00001234"/></ecu></ecuList></svt>',
            encoding="utf-8",
        )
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

        def _fake_ista_28(cmd, p=None, **kw):
            if cmd == "ediabas_init":
                return {"ok": True}
            jb = str((p or {}).get("job") or "").upper()
            if jb in ("STATUS_FAHRGESTELLNUMMER", "C_FG_LESEN", "AIF_LESEN"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "FGNR": vin}]}
            if (p or {}).get("sgbd") == first_sgbd:
                return {"ok": True, "sets": [{}]}
            return {"ok": False, "error_text": "no response"}

        monkeypatch.setattr(orch.ista_net, "call", _fake_ista_28)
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

    vin = "WBXHT3C30G5E00001"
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

    vin = "WBXHT3C30G5E00001"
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
                '<ecu><diagAddr>0x40</diagAddr><standardSGBMID>'
                '<processClass>CAFD</processClass><id>000017BE</id>'
                '<mainVersion>62</mainVersion><subVersion>10</subVersion><patchVersion>112</patchVersion>'
                '</standardSGBMID></ecu>'
                '<ecu><diagAddr>0x63</diagAddr><standardSGBMID>'
                '<processClass>CAFD</processClass><id>00001EF6</id>'
                '<mainVersion>1</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion>'
                '</standardSGBMID></ecu>'
                '<ecu><diagAddr>0x12</diagAddr><standardSGBMID>'
                '<processClass>CAFD</processClass><id>00000120</id>'
                '<mainVersion>1</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion>'
                '</standardSGBMID></ecu>'
                '<ecu><diagAddr>0x13</diagAddr><standardSGBMID>'
                '<processClass>CAFD</processClass><id>00000130</id>'
                '<mainVersion>1</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion>'
                '</standardSGBMID></ecu>'
                '</ecuList></svt>',
                encoding="utf-8",
            )
            files_m = {"fa_xml": str(fa_p), "svt_ist_xml": str(svt_p)}
            shas_m = {"fa_xml": sha256_file(fa_p), "svt_ist_xml": sha256_file(svt_p)}
            ncd_cnt = 0
            if include_ncds:
                for addr, caf, ver in (("40", "000017be", "062_010_112"), ("63", "00001ef6", "001_000_001")):
                    np = bdir / f"{addr}_cafd_{caf}.caf.{ver}.ncd"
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
        ncd_work = tmp_path / "cafd_000017be.caf.062_010_112.ncd"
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
                if len(args) >= 2 and args[0] == "-talcalculation":
                    tc_txt = Path(args[1]).read_text(encoding="ascii")
                    for line in tc_txt.splitlines():
                        if line.startswith("GENERATED_TAL = "):
                            gen_p = Path(line.split("=", 1)[1].strip())
                            gen_p.parent.mkdir(parents=True, exist_ok=True)
                            gen_p.write_text(
                                f'<tal vin="{vin}"><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
                                encoding="utf-8",
                            )
            return {"ok": True, "dry_run": kw.get("dry_run", True), "exit_code": 0}

        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_esys_batch)
        _set_fresh_telemetry(v=13.8, rpm=0.0)

        # ------------------------------------------------------------------
        # 1. TOCTOU artifact tampering between dry_run=True and dry_run=False
        # ------------------------------------------------------------------
        cd_dry = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", verify_after_write=False, dry_run=True,
        ))
        assert cd_dry["ok"] is True and cd_dry.get("plan_registered") is True and cd_dry.get("plan_hash"), cd_dry
        ph_cd = cd_dry["plan_hash"]

        # Flip 1 byte in NCD file after approval -> MUST reject with ERR_PLAN_HASH_MISMATCH and 0 live writes!
        ncd_work.write_bytes(b"\xAA\xBB\xCC\xDE")
        live_esys_calls.clear()
        cd_tampered = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", verify_after_write=False, dry_run=False, confirm_plan_hash=ph_cd,
        ))
        assert cd_tampered["ok"] is False and cd_tampered["error_code"] == "ERR_PLAN_HASH_MISMATCH", cd_tampered
        assert live_esys_calls == [], f"TOCTOU leaked live calls: {live_esys_calls}"

        # Restore original bytes -> execute ONCE cleanly, then REPLAY exact same plan_hash -> MUST fail!
        ncd_work.write_bytes(b"\xAA\xBB\xCC\xDD")
        cd_live = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", verify_after_write=False, dry_run=False, confirm_plan_hash=ph_cd,
        ))
        assert cd_live["ok"] is True and len(live_esys_calls) >= 1, cd_live

        live_esys_calls.clear()
        cd_replay = json.loads(tools["esys_coding_execute"].fn(
            vin=vin, fa_xml_path=str(fa_work), svt_xml_path=str(svt_work),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(ncd_work)],
            enet_ip="169.254.1.10", verify_after_write=False, dry_run=False, confirm_plan_hash=ph_cd,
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
            target_cafd_ids=["000017be.062_010_112"],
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
        hide_host_processes(monkeypatch)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)
        assert orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)["cleared"] is True

        # ------------------------------------------------------------------
        # 7. Golden Backup tampering (1-byte NCD corruption) invalidates backup & blocks coding!
        # ------------------------------------------------------------------
        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_esys_batch)
        _set_fresh_telemetry(v=13.8, rpm=0.0)
        bkp_ncd = bdir_ok / "40_cafd_000017be.caf.062_010_112.ncd"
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

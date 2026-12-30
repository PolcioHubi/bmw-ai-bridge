"""Wave 21, pre-HIL 9-agent, live F48 HIL, and Wave 27..Wave 32 audit regressions."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from tests._helpers import _sample_f48_fa_xml

from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.safety import SafetyGate


def test_wave21_findings_39_to_59_regressions(cfg, tmp_path, monkeypatch):
    """Wave 21: End-to-end regressions for ALL audit findings #37B and #39-#59."""
    import copy
    import os
    import threading
    from datetime import datetime, timezone
    import bmw_ai_bridge.arbiter as _arb_mod
    import bmw_ai_bridge.arbiter.bus_arbiter as _bus_arb_mod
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
    c.safety.require_golden_backup = True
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
        monkeypatch.setattr(_bus_arb_mod, "_has_live_process_by_name", lambda _img: False)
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
        assert r37b.get("verdict", "PASS") != "PASS", r37b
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
        monkeypatch.setattr(_bus_arb_mod, "_has_live_process_by_name", lambda _img: False)
        monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

        # #52: esys_tal_execute uses immutable verified snapshot — post-verify TOCTOU tamper NEVER reaches E-Sys!
        # The audit above answered on g_motor2 too, so this VIN is a known dual-DME car and 0 RPM needs both banks.
        orch.arbiter.record_vehicle_context(
            vin=vin_a, interface="ENET", target_ip="169.254.1.10",
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P", telemetry_source="live_ediabas",
            rpm_bank1_measured_mono=time.monotonic(), rpm_bank2_measured_mono=time.monotonic(),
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
    c.safety.require_golden_backup = False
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

        # Clear B01 gear_conflict with an unambiguous Park reading before testing P1-9 mutation
        orch.arbiter.record_vehicle_context(
            vin="WBXHT3C30G5E48324",
            interface="ENET",
            target_ip="169.254.1.10",
            voltage_v=12.6,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_source="live_ediabas",
        )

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
                    vmap = {
                        "g_cas": ("bdc_g05", "0x40"),
                        "g_motor": ("dme_bx8", "0x12"),
                        "g_kombi": ("kombi_i01", "0x60"),
                        "g_egs": ("gsb231", "0x18"),
                        "g_dsc": ("dsc_25", "0x29"),
                        "g_airbag": ("acsm5", "0x01"),
                        "g_mmi": ("hu_nbt2", "0x63"),
                    }
                    if sg in vmap:
                        var_name, sg_adr = vmap[sg]
                        return {"ok": True, "sets": [{"VARIANTE": var_name, "ID_SG_ADR": sg_adr, "FGNR": vin}]}
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "F_VERSION": 3, "_REQUEST": "19 02", "_RESPONSE": "59 02"}]}
                if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_BATT_HIST_WERT": 0}]}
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

    # The mocked car has no DME, only EME/SME: that is a complete drivetrain solely for a VIN whose typekey is a BEV.
    vin = "WBY11CF03PCH12345"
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
                    "g_zgw": ("bcp_sp21", "0x10"),
                    "g_kombi": ("kombsp18", "0x60"),
                    "g_dsc": ("dsc_sp21", "0x29"),
                    "g_airbag": ("acsm6", "0x01"),
                    "g_mmi": ("hu_mgu", "0x63"),
                    "g_eme": ("eme_05", "0x12"),
                    "g_sme": ("hvs_02", "0x07"),
                }
                if sg in vmap:
                    # Non-gateway BN2020 ECUs omit VIN in IDENT (only via CPS_LESEN!)
                    var_name, sg_adr = vmap[sg]
                    return {"ok": True, "sets": [{"VARIANTE": var_name, "ID_SG_ADR": sg_adr}]}
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if jb == "CPS_LESEN":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "CPS_VIN17": vin, "CPS_VIN7": vin[-7:]}]}
            if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE" and sg == "g_zgw":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_BATT_HIST_WERT": 0}]}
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
        orch.ista_kb._ocm_store = OpenCafdMapStore(Path(__file__).resolve().parents[1] / "data" / "opencafdmap")
        pa_sp21 = json.loads(tools["vehicle_pre_purchase_audit"].fn(
            interface="ENET", enet_ip="169.254.1.21", include_psdz_forensics=False,
        ))
        assert pa_sp21["verdict"] == "PASS", (pa_sp21.get("warnings"), pa_sp21.get("red_flags"), pa_sp21.get("audit_checks"))
        assert pa_sp21["odometer_sources"].get("bdc_km") == 12500
        assert len(pa_sp21["ecu_vins"]) >= 5
    finally:
        orch.close()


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

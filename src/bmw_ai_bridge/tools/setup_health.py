"""Group A: Setup, discovery, vehicle connect, backup, health report, pre-purchase audit, and safety preflight tools."""

from __future__ import annotations

import math
import re
import shutil
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..arbiter import UnresolvedExecutionError
from ..bmw_dictionaries import (
    _extract_ecu_basevariant,
    _extract_ecu_diag_from_element,
    enrich_fsc_output,
    lookup_ecu_description,
)
from ..clients.ista_client import _DCAN_INTERFACES
from ..diagnostics import (
    AuditVerdictBuilder,
    expand_powertrain_groups,
    is_ecu_not_fitted_response as _is_ecu_not_fitted_response,
)
from ..doctor import run_doctor, run_setup
from ..mcp_helpers import (
    RO_LIVE_ANN,
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    extract_first_value,
    extract_max_numeric_value,
    extract_numeric_value,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..orchestrator import (
    _detect_unresolved_execution,
    extract_series_from_fa as _extract_series_from_fa,
)
from ..presets import (
    F48_ECU_MAP,
    F48_UKL2_GROUPS,
    F48_UKL2_PRGS,
    UNIVERSAL_SCAN_GROUPS,
    resolve_bmw_platform,
)
from ..safety import (
    OperationRisk,
    _extract_sgbd_stem,
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
    svt_vins_match_target,
    validate_fa_xml_restore_content,
    validate_svt_xml_restore_content,
)
from ..server_helpers import (
    _ENGINE_GROUP_KEYS,
    _build_psdz_live_params,
    _extract_ecu_vin_from_result,
    _extract_ecus_from_svt,
    _extract_engine_rpm,
    _extract_voltage_v,
    _fresh_vehicle_ctx,
    _interface_family_3way,
    _normalize_ecu_vin,
    _protected_dme_addrs,
    _resolve_esys_target,
    _resolve_live_ctx,
    _select_discovered_enet_vehicle,
)
from .context import ServerContext, _UnresolvedExecutionAbort


def register_setup_health_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_kb = ctx.ista_kb
    ista_net = ctx.ista_net
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    ui_bus = ctx.ui_bus
    _ediabas_bus_lease = ctx._ediabas_bus_lease
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _latch_if_unresolved = ctx._latch_if_unresolved
    _infer_vehicle_architecture = ctx._infer_vehicle_architecture
    _probe_live_architecture = ctx._probe_live_architecture
    _is_confirmed_non_hybrid_single_dme_ice = ctx._is_confirmed_non_hybrid_single_dme_ice
    _is_usable_svt_xml = ctx._is_usable_svt_xml
    _resolve_transport_target = ctx._resolve_transport_target

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def bridge_doctor(compact: bool = False) -> str:
        """Run full environment diagnostics for E-Sys 25.10, PSdZData 4.62.12, ISTA+ 4.62.11, EDIABAS, compiled workers, external BMW processes, and bus state. Pass `compact=True` for a low-token startup summary."""
        report = run_doctor(cfg)
        bus = arbiter.status(check_external=True)
        kb_h = ista_kb.health()
        kb_ok = bool(kb_h.get("ok"))
        if not kb_ok:
            report["healthy"] = False
            report["ready_full"] = False
            report["error_count"] = int(report.get("error_count") or 0) + 1
            checks_list = report.get("checks")
            if isinstance(checks_list, list):
                checks_list.append({"name": "ista_kb_health", "ok": False, "severity": "error", "detail": kb_h})
        report["ok"] = bool(report.get("healthy"))
        if compact:
            checks_map = {str(c.get("name")): bool(c.get("ok")) for c in report.get("checks") or []}
            failing = [c for c in (report.get("checks") or []) if not c.get("ok") and c.get("severity") in ("error", "warning")]
            raw_ocm_det = next((c.get("detail") for c in (report.get("checks") or []) if c.get("name") == "opencafdmap"), None)
            ocm_det: dict[str, Any] = raw_ocm_det if isinstance(raw_ocm_det, dict) else {}
            return _json({
                "ok": report["ok"],
                "healthy": report.get("healthy"),
                "ready_full": report.get("ready_full"),
                "error_count": report.get("error_count"),
                "warning_count": report.get("warning_count"),
                "checks_ok": checks_map,
                "failing_checks": failing,
                "bus_locked": bool(bus.get("locked")),
                "unresolved_operation": bus.get("unresolved_operation"),
                "external_bmw_processes": bus.get("external_bmw_processes") or [],
                "ista_kb_ok": bool(kb_h.get("ok")),
                "opencafdmap": {
                    "available": bool(ocm_det.get("available")),
                    "bmw_untrimmed_cafds": ocm_det.get("bmw_untrimmed_cafds", 0),
                    "transferred_cafds": ocm_det.get("transferred_cafds", 0),
                    "custom_names_count": ocm_det.get("custom_names_count", 0),
                    "cheatsheet_xml_files": ocm_det.get("cheatsheet_xml_files", 0),
                    "sa_titles_count": ocm_det.get("sa_titles_count", 0),
                },
            })
        report["bus_arbiter"] = bus
        report["ista_kb"] = kb_h
        return _json(report)

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def bridge_setup(
        enable_ista_programming: bool | None = None,
        interface_mode: str | None = None,
        link_data_swi: bool = False,
    ) -> str:
        """Configure ISTA+ programming flags, ENET/ICOM/DCAN interface mode, data_swi NTFS junction, and data directories."""
        res = run_setup(
            cfg,
            enable_ista_programming=enable_ista_programming,
            interface_mode=interface_mode,
            link_data_swi=link_data_swi,
        )
        safety.write_audit("bridge_setup", res)
        return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_discover_enet(timeout_ms: int = 1500, probe_com_ports: bool = False) -> str:
        """Broadcast BMW HSFZ (UDP 6811) + DoIP (UDP 13400) discovery packets to auto-detect ENET gateway IP, VIN, MAC, and protocol, AND inspect Windows USB K+DCAN COM ports (VID/PID, FTDI driver, LatencyTimer, optional non-destructive port open check) + EdiabasLib readiness."""
        res = ista_net.call("enet_discover", {"timeout_ms": max(300, min(int(timeout_ms), 5000))}, timeout_s=15.0)
        res["usb_dcan"] = ista_net.dcan_info(probe_open=probe_com_ports)
        res["external_bmw_processes"] = arbiter.detect_external_bus_holders()
        return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_connect(
        interface: str = "",
        enet_ip: str = "",
        com_port: str = "",
        vin_hint: str = "",
        series_hint: str = "",
        auto_discover_enet: bool = True,
    ) -> str:
        """Universally connect to ANY BMW/MINI/Rolls-Royce/Motorrad vehicle via genuine EDIABAS api64.dll (auto-discovering ENET/DoIP v2/v3 IP or FTDI K+DCAN COM port, decoupled vehicle architecture BN2020/E-series/Motorrad, gateway PRG, VIN, KL30 voltage, and engine/BEV RPM)."""
        interface = (interface or cfg.vehicle.default_interface or "ENET").strip()
        if interface.upper() in ("ENET", "ETHERNET", "DOIP") and not (enet_ip or "").strip() and cfg.vehicle.default_enet_ip:
            enet_ip = cfg.vehicle.default_enet_ip
        try:
            eff_ip, resolved_com, transport_notes = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        req_vin_hint = _normalize_ecu_vin(vin_hint)
        discovery: dict[str, Any] | None = None
        discovered_vin = ""
        if interface.strip().upper() in ("ENET", "ETHERNET", "DOIP") and not eff_ip and auto_discover_enet:
            discovery = ista_net.call("enet_discover", {"timeout_ms": 1200}, timeout_s=10.0)
            eff_ip, discovered_vin, sel_err = _select_discovered_enet_vehicle(
                discovery.get("vehicles") or [], vin_hint=req_vin_hint, discovery=discovery
            )
            if sel_err is not None:
                return sel_err

        ext_state = arbiter.external_bus_state()
        ext_procs = list(ext_state.get("processes") or [])
        inferred_hint_arch = _infer_vehicle_architecture(series_hint=series_hint, vin_hint=discovered_vin or vin_hint)
        plat_hint = resolve_bmw_platform(series_hint) if series_hint else {}

        with _ediabas_bus_lease("ediabas", "vehicle_connect", interface=interface, target_ip=eff_ip, vin=discovered_vin or vin_hint):
            # Capture previous-vehicle context BEFORE clearing so sticky automatic-transmission detection (prev_known_egs) works (MCP-1)
            prev_vc_snapshot = arbiter.get_fresh_context()
            # Invalidate any cached previous-vehicle identity/telemetry BEFORE probing the new target so a failed
            # ediabas_init or probe can NEVER leave Car A's context fresh for subsequent operations!
            arbiter.clear_vehicle_context()
            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_ci = _latch_if_unresolved(init_res, owner="ediabas", operation="vehicle_connect_init", default_proc="BmwIstaBridge.exe")
            if lt_ci is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_connect aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(lt_ci.get("persisted")),
                        "unresolved_operation": lt_ci,
                        "step": "ediabas_init",
                        "detail": init_res,
                    },
                )
            if not init_res.get("ok"):
                return _json({
                    "ok": False,
                    "step": "ediabas_init",
                    "interface": interface,
                    "enet_ip": eff_ip if not resolved_com else "",
                    "com_port": resolved_com,
                    "transport_notes": transport_notes,
                    "discovery": discovery,
                    "external_bmw_processes": ext_procs,
                    "detail": init_res,
                })

            # 1. Dynamic architecture & functional probe — decoupled from adapter type!
            # Always probe BN2020 (f01) AND E-series/Motorrad/RR cleanly, prioritizing explicit series/VIN hint first.
            func_candidates: list[tuple[str, str]] = []
            if plat_hint.get("functional_prg"):
                func_candidates.append((plat_hint["functional_prg"], plat_hint["architecture"]))
            elif inferred_hint_arch == "BN2000_E_SERIES":
                func_candidates += [
                    ("e89x", "BN2000_E_SERIES"), ("e60", "BN2000_E_SERIES"), ("e65", "BN2000_E_SERIES"),
                    ("e70", "BN2000_E_SERIES"), ("r56", "BN2000_E_SERIES"), ("rr1", "BN2000_E_SERIES"),
                ]
            elif inferred_hint_arch == "MOTORRAD":
                func_candidates += [("x_k001", "MOTORRAD"), ("x_ks01", "MOTORRAD"), ("x_x001", "MOTORRAD"), ("mrk24", "MOTORRAD")]
            func_candidates += [
                ("f01", "BN2020_F_G_I"),
                ("e89x", "BN2000_E_SERIES"),
                ("e60", "BN2000_E_SERIES"),
                ("e65", "BN2000_E_SERIES"),
                ("e70", "BN2000_E_SERIES"),
                ("r56", "BN2000_E_SERIES"),
                ("rr1", "BN2000_E_SERIES"),
                ("x_k001", "MOTORRAD"),
                ("x_ks01", "MOTORRAD"),
                ("x_x001", "MOTORRAD"),
                ("mrk24", "MOTORRAD"),
            ]

            def _vc_job(op_tag: str, params: dict[str, Any]) -> dict[str, Any]:
                r = ista_net.call("ediabas_job", params)
                lt = _latch_if_unresolved(
                    r,
                    owner="ediabas",
                    operation=f"vehicle_connect_{op_tag}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=req_vin_hint if is_valid_vin(req_vin_hint) else "",
                )
                if lt is not None:
                    raise _UnresolvedExecutionAbort(r if isinstance(r, dict) else {"raw": r}, lt, f"vehicle_connect_{op_tag}")
                return r

            try:
                func_probe: dict[str, Any] = {"ok": False}
                detected_arch = inferred_hint_arch or plat_hint.get("architecture") or "BN2020_F_G_I"
                detected_func_prg = ""
                seen_fc: set[str] = set()
                for fprg, arch_name in func_candidates:
                    if fprg in seen_fc:
                        continue
                    seen_fc.add(fprg)
                    pr = _vc_job(f"ident_{fprg}", {"sgbd": fprg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                    if pr.get("ok"):
                        func_probe = pr
                        detected_arch = arch_name
                        detected_func_prg = fprg
                        break

                # 2. Dynamic gateway / body controller resolution via .grp (works across CAS/FEM/BDC/BDC_G05/BCP/ZGW/E-series/Motorrad)
                gw_candidates = (
                    ["d_cas", "d_zgm", "d_kombi"] if detected_arch == "BN2000_E_SERIES"
                    else (["g_mrzgw", "g_mrkomb", "x_kombi"] if detected_arch == "MOTORRAD" else ["g_cas", "g_zgw", "g_kombi"])
                )
                gw_ident: dict[str, Any] = {"ok": False}
                gw_sgbd = ""
                gw_prg = ""
                for g in gw_candidates:
                    gi = _vc_job(f"gw_{g}", {"sgbd": g, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if gi.get("ok"):
                        gw_ident = gi
                        gw_sgbd = g
                        gw_prg = str(extract_first_value(gi, ("VARIANTE", "ECU_SGBD")) or g).strip().lower()
                        break

                # 3. Universal VIN extraction (C_FG_LESEN / STATUS_FAHRGESTELLNUMMER / AIF_LESEN / IDENT) — never trust unverified vin_hint as live ECU VIN!
                gw_vin_res: dict[str, Any] = {"ok": False}
                raw_vin = _extract_ecu_vin_from_result(gw_ident)
                if not is_valid_vin(raw_vin):
                    vin_probe_order = ([gw_sgbd] if gw_sgbd else []) + [g for g in gw_candidates if g != gw_sgbd]
                    for v_sgbd in vin_probe_order:
                        for vjob in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN"):
                            vr = _vc_job(f"vin_{v_sgbd}_{vjob}", {"sgbd": v_sgbd, "job": vjob, "interface": interface, "remote_host": eff_ip})
                            if vr.get("ok"):
                                gw_vin_res = vr
                                cand_v = _extract_ecu_vin_from_result(vr)
                                if is_valid_vin(cand_v):
                                    raw_vin = cand_v
                                    break
                        if is_valid_vin(raw_vin):
                            break
                # Compare direct EDIABAS VIN vs ENET discovery VIN whenever BOTH are valid (#157)
                if is_valid_vin(raw_vin) and is_valid_vin(discovered_vin) and raw_vin != discovered_vin:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Conflicting vehicle VINs on '{eff_ip}': ENET discovery reported '{discovered_vin}' while direct EDIABAS ECU read returned '{raw_vin}'. Refusing to bind session context.",
                        extra={
                            "discovered_vin": discovered_vin,
                            "ediabas_vin": raw_vin,
                            "enet_ip": eff_ip if not resolved_com else "",
                            "com_port": resolved_com,
                            "discovery": discovery,
                        },
                    )
                vin_source = "live_ediabas" if is_valid_vin(raw_vin) else ("enet_discovery" if is_valid_vin(discovered_vin) else "none")
                verified_vin = raw_vin if is_valid_vin(raw_vin) else discovered_vin
                if req_vin_hint and verified_vin:
                    vin_ok = (
                        (len(req_vin_hint) == 17 and verified_vin == req_vin_hint)
                        or (len(req_vin_hint) == 7 and verified_vin.endswith(req_vin_hint))
                        or (len(req_vin_hint) not in (7, 17) and verified_vin == req_vin_hint)
                    )
                    if not vin_ok:
                        return err_response(
                            "ERR_VIN_MISMATCH",
                            f"Connected vehicle VIN '{verified_vin}' (IP '{eff_ip}') does NOT match requested vin_hint '{req_vin_hint}'. Refusing to bind session context to a different vehicle.",
                            extra={
                                "requested_vin_hint": req_vin_hint,
                                "actual_vehicle_vin": verified_vin,
                                "enet_ip": eff_ip if not resolved_com else "",
                                "com_port": resolved_com,
                                "discovery": discovery,
                            },
                        )
                vin = verified_vin or (req_vin_hint if is_valid_vin(req_vin_hint) else "")

                # 4. Universal KL30 battery voltage probe (resolved gateway -> motor IBS -> EV SME -> KOMBI)
                volt_probe: dict[str, Any] = {"ok": False}
                voltage_v: float | None = None
                volt_attempts = []
                if gw_sgbd:
                    volt_attempts += [
                        (gw_sgbd, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30L1"),
                        (gw_sgbd, "STATUS_LESEN", "ARG;SPANNUNG_KLEMMEN"),
                        (gw_sgbd, "STATUS_UBATT", ""),
                    ]
                motor_grp = (
                    "d_motor" if detected_arch == "BN2000_E_SERIES"
                    else ("g_mrmot" if detected_arch == "MOTORRAD" else "g_motor")
                )
                kombi_grp_conn = (
                    "d_kombi" if detected_arch == "BN2000_E_SERIES"
                    else ("g_mrkomb" if detected_arch == "MOTORRAD" else "g_kombi")
                )
                volt_attempts += [
                    (motor_grp, "STATUS_MESSWERTE_IBS", ""),
                    (motor_grp, "STATUS_UBATT", ""),
                    ("g_sme", "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
                    (kombi_grp_conn, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
                ]
                if detected_arch == "BN2000_E_SERIES":
                    volt_attempts += [
                        (kombi_grp_conn, "STATUS_KLEMMENSPANNUNG", ""),
                        (kombi_grp_conn, "STATUS_BATTERIESPANNUNG", ""),
                    ]
                zero_volt_probe: dict[str, Any] | None = None
                voltage_measured_mono: float | None = None
                for v_sgbd, v_job, v_args in volt_attempts:
                    vp = _vc_job(f"volt_{v_sgbd}", {"sgbd": v_sgbd, "job": v_job, "args": v_args, "interface": interface, "remote_host": eff_ip})
                    if not vp.get("ok"):
                        continue
                    v_volts = _extract_voltage_v(vp)
                    if v_volts is not None:
                        if v_volts > 0.0:
                            volt_probe = vp
                            voltage_v = v_volts
                            voltage_measured_mono = time.monotonic()
                            break
                        if zero_volt_probe is None:
                            zero_volt_probe = vp
                            voltage_measured_mono = time.monotonic()
                if voltage_v is None and zero_volt_probe is not None:
                    volt_probe = zero_volt_probe
                    voltage_v = 0.0

                # 5. Universal Engine RPM / BEV standstill detection (g_motor -> d_motor -> EV g_eme/g_sme)
                rpm_probe: dict[str, Any] = {"ok": False}
                rpm: float | None = None
                rpm_measured_mono: float | None = None
                drivetrain = "unknown"
                connect_discovered_ecus: dict[str, str] = {}
                if gw_sgbd and gw_prg:
                    connect_discovered_ecus[gw_sgbd.lower()] = gw_prg
                motor_ident = _vc_job(f"motor_{motor_grp}", {"sgbd": motor_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                if motor_ident.get("ok"):
                    motor_prg = str(extract_first_value(motor_ident, ("VARIANTE", "ECU_SGBD")) or "").lower()
                    if motor_prg:
                        connect_discovered_ecus[motor_grp.lower()] = motor_prg
                    drivetrain = "ice_diesel" if (motor_prg.startswith("dde") or bool(re.match(r"^d[4-9]\d", motor_prg))) else "ice_petrol"
                    for r_job, r_args in (
                        ("STATUS_LESEN", "ARG;INMOT"),
                        ("STATUS_MOTORDREHZAHL", ""),
                        ("STATUS_DREHZAHL", ""),
                        ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
                    ):
                        rp = _vc_job(f"rpm_{r_job}", {"sgbd": motor_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                        if rp.get("ok"):
                            rv = _extract_engine_rpm(rp)
                            if rv is not None:
                                rpm_probe = rp
                                rpm = rv
                                rpm_measured_mono = time.monotonic()
                                break
                    # Check for V8/V12 Bank 2 DME2 (0x13) and cross-check RPM across both DMEs (#499 [P1])
                    motor2_grp = "d_motor2" if detected_arch == "BN2000_E_SERIES" else "g_motor2"
                    m2_ident = _vc_job(f"motor2_{motor2_grp}", {"sgbd": motor2_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if m2_ident.get("ok"):
                        drivetrain = "dual_dme"
                        m2_prg = str(extract_first_value(m2_ident, ("VARIANTE", "ECU_SGBD")) or "").lower()
                        if m2_prg:
                            connect_discovered_ecus[motor2_grp.lower()] = m2_prg
                        rpm2: float | None = None
                        rpm2_probe: dict[str, Any] = {"ok": False}
                        for r_job, r_args in (
                            ("STATUS_LESEN", "ARG;INMOT"),
                            ("STATUS_MOTORDREHZAHL", ""),
                            ("STATUS_DREHZAHL", ""),
                            ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
                        ):
                            rp2 = _vc_job(f"rpm2_{r_job}", {"sgbd": motor2_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                            if rp2.get("ok"):
                                rv2 = _extract_engine_rpm(rp2)
                                if rv2 is not None:
                                    rpm2_probe = rp2
                                    rpm2 = rv2
                                    break
                        if rpm is not None and rpm2 is not None:
                            if (rpm <= 0.0 < rpm2) or (rpm2 <= 0.0 < rpm):
                                # Contradictory 0 vs running RPM across Bank 1 & Bank 2 -> fail closed (unknown)
                                rpm = None
                                rpm_measured_mono = None
                            else:
                                if rpm2 > rpm:
                                    rpm_probe = rpm2_probe
                                rpm = max(rpm, rpm2)
                                rpm_measured_mono = time.monotonic()
                        elif rpm is None and rpm2 is not None:
                            if rpm2 > 0.0:
                                rpm = rpm2
                                rpm_probe = rpm2_probe
                                rpm_measured_mono = time.monotonic()
                            else:
                                # Bank 1 RPM unavailable while Bank 2 reads 0 -> cannot confirm both banks stopped
                                rpm = None
                                rpm_measured_mono = None
                        elif rpm is not None and rpm2 is None and rpm <= 0.0:
                            # Bank 1 reads 0 while Bank 2 RPM unavailable -> fail closed (unknown)
                            rpm = None
                            rpm_measured_mono = None
                elif detected_arch != "BN2000_E_SERIES":
                    # EV / PHEV check (#007 [P1]): IFH-0009 on g_motor does NOT prove pure BEV or 0 RPM
                    # (a PHEV with an unresponsive DME can still have a running ICE while wheels are stationary).
                    # Never synthesize rpm=0.0 or drivetrain='bev' without an independent motor RPM measurement.
                    eme_id = _vc_job("bev_eme", {"sgbd": "g_eme", "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    sme_id = _vc_job("bev_sme", {"sgbd": "g_sme", "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if eme_id.get("ok") or sme_id.get("ok"):
                        drivetrain = "phev_or_ev_unconfirmed"

                # 5b. Best-effort live vehicle speed (DSC/MRABS) & gear selector (EGS) probes for standstill verification
                vehicle_speed_kmh: float | None = None
                speed_measured_mono: float | None = None
                gear_position: str = ""
                gear_measured_mono: float | None = None
                dsc_grp = "d_dsc" if detected_arch == "BN2000_E_SERIES" else ("g_mrabs" if detected_arch == "MOTORRAD" else "g_dsc")
                spd_jobs = (
                    (("STATUS_RADGESCHWINDIGKEIT", ""), ("STATUS_LESEN", "ARG;GESCHWINDIGKEIT_RAD"))
                    if detected_arch == "BN2000_E_SERIES"
                    else (("STATUS_LESEN", "ARG;GESCHWINDIGKEIT_RAD"),)
                )
                spd_probe: dict[str, Any] = {"ok": False}
                for sj, sa in spd_jobs:
                    spd_probe = _vc_job(f"speed_{dsc_grp}", {"sgbd": dsc_grp, "job": sj, "args": sa, "interface": interface, "remote_host": eff_ip})
                    if spd_probe.get("ok"):
                        sv = extract_max_numeric_value(spd_probe, ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW"))
                        if sv is not None:
                            vehicle_speed_kmh = round(float(sv), 2)
                            speed_measured_mono = time.monotonic()
                            break
                def _extract_gear_from_probe(gp: dict[str, Any]) -> tuple[str, list[str]]:
                    if not isinstance(gp, dict) or not gp.get("ok"):
                        return "", []
                    _gear_hints = ("WAEHLHEBEL", "STELLUNG", "GANG", "GEAR", "WH_POSITION", "GETRIEBEPOSITION")
                    _textual_gear_tokens = {
                        "P", "N", "D", "R", "S", "M", "L", "B",
                        "PARK", "PARKEN", "NEUT", "NEUTRAL", "LEERLAUF",
                        "DRIVE", "FAHREN", "REVERSE", "RUECKWAERTS", "SPORT", "MANUAL",
                        "M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8",
                        "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8",
                        "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8",
                    }

                    def _norm_gear_label(val: Any, *, is_text: bool) -> tuple[str, bool]:
                        gv_s = re.sub(r"\s+", " ", str(val).strip().upper())
                        if not gv_s:
                            return ("", False)
                        if gv_s in {"P", "PARK", "PARKEN", "POSITION P", "STELLUNG P"}:
                            return ("P", True)
                        if gv_s in {"N", "NEUT", "NEUTRAL", "LEERLAUF", "POSITION N", "STELLUNG N"}:
                            return ("N", True)
                        if gv_s in {"D", "DRIVE", "FAHREN", "POSITION D", "STELLUNG D"}:
                            return ("D", True)
                        if gv_s in {"R", "REVERSE", "RUECKWAERTS", "POSITION R", "STELLUNG R"}:
                            return ("R", True)
                        if is_text or gv_s in _textual_gear_tokens:
                            return (gv_s, True)
                        return (f"RAW:{gv_s}", False)

                    text_labels: set[str] = set()
                    non_text_labels: set[str] = set()
                    for grow in gp.get("sets") or []:
                        if not isinstance(grow, dict):
                            continue
                        for gk, gv_item in grow.items():
                            gku = str(gk).upper()
                            if gv_item in (None, "") or isinstance(gv_item, bool):
                                continue
                            if not any(h in gku for h in _gear_hints):
                                continue
                            if gku.endswith("_TEXT"):
                                nl, _ = _norm_gear_label(gv_item, is_text=True)
                                if nl:
                                    text_labels.add(nl)
                            elif not gku.endswith(("_EINH", "_UNIT", "_INFO", "_MIN", "_MAX", "_STATUS", "_NAME", "_BEZ")):
                                nl, is_textual = _norm_gear_label(gv_item, is_text=False)
                                if nl:
                                    if is_textual:
                                        text_labels.add(nl)
                                    else:
                                        non_text_labels.add(nl)
                    if len(text_labels) == 1:
                        return next(iter(text_labels)), []
                    if len(text_labels) > 1:
                        return "", sorted(text_labels)
                    if len(non_text_labels) == 1:
                        return next(iter(non_text_labels)), []
                    if len(non_text_labels) > 1:
                        return "", sorted(non_text_labels)
                    return "", []

                egs_grp = "d_egs" if detected_arch == "BN2000_E_SERIES" else "g_egs"
                gear_probe: dict[str, Any] = {"ok": False}
                gear_conflict: list[str] = []
                egs_ident_probe: dict[str, Any] = {"ok": False}
                if detected_arch != "MOTORRAD" and drivetrain != "bev":
                    gear_jobs = (
                        (("STATUS_WH_POSITION", ""), ("STATUS_GETRIEBEPOSITION", ""), ("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"))
                        if detected_arch == "BN2000_E_SERIES"
                        else (("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"),)
                    )
                    first_ok_gear_probe: dict[str, Any] | None = None
                    for gj, ga in gear_jobs:
                        cand_gp = _vc_job(f"gear_{egs_grp}", {"sgbd": egs_grp, "job": gj, "args": ga, "interface": interface, "remote_host": eff_ip})
                        if cand_gp.get("ok"):
                            if first_ok_gear_probe is None:
                                first_ok_gear_probe = cand_gp
                            g_lbl, g_conf = _extract_gear_from_probe(cand_gp)
                            if g_lbl or g_conf:
                                gear_probe = cand_gp
                                gear_position = g_lbl
                                gear_conflict = g_conf
                                gear_measured_mono = time.monotonic() if g_lbl else None
                                break
                        elif first_ok_gear_probe is None:
                            gear_probe = cand_gp
                    if not gear_probe.get("ok") and first_ok_gear_probe is not None:
                        gear_probe = first_ok_gear_probe
                    if not gear_probe.get("ok") and spd_probe.get("ok"):
                        # Distinguish manual-transmission BMWs (no EGS fitted) from automatics whose gear read failed
                        egs_ident_probe = _vc_job(f"ident_{egs_grp}", {"sgbd": egs_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
            except _UnresolvedExecutionAbort as ua:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    f"vehicle_connect aborted immediately because '{ua.operation}' returned UNKNOWN/process_left_running; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(ua.latch.get("persisted")),
                        "unresolved_operation": ua.latch,
                        "failed_probe": ua.res,
                    },
                )
            prev_vc_ctx = (
                prev_vc_snapshot
                if (verified_vin and isinstance(prev_vc_snapshot, dict) and prev_vc_snapshot.get("vin") == verified_vin)
                else None
            )
            prev_known_egs = bool(
                prev_vc_ctx
                and (
                    prev_vc_ctx.get("has_egs") is True
                    or any(k in (prev_vc_ctx.get("discovered_ecus") or {}) for k in ("g_egs", "d_egs"))
                )
            )
            fa_known_auto_egs = False
            fa_svt_confirmed_manual = False
            if verified_vin and not prev_known_egs and not gear_probe.get("ok") and not egs_ident_probe.get("ok"):
                # Cross-check verified Golden Backup FA.xml & SVT.xml for automatic vs confirmed manual transmission (P1-01)
                _auto_sa_codes = {"205", "206", "2TB", "2TC", "2TE", "2TF", "2MK"}
                try:
                    bkp_fa_dir = safety.find_latest_backup(verified_vin)
                    if bkp_fa_dir is not None:
                        bkp_info = safety.verify_backup_dir(bkp_fa_dir, expected_vin=verified_vin)
                        vpaths = bkp_info.get("verified_file_paths") or {}
                        fa_p_str = vpaths.get("fa_xml")
                        svt_p_str = vpaths.get("svt_ist_xml") or vpaths.get("svt_vcm_xml")
                        if bkp_info.get("ok") and fa_p_str and Path(fa_p_str).is_file():
                            fa_r = ET.parse(fa_p_str).getroot()
                            fa_sa_count = 0
                            for el_sa in fa_r.iter():
                                if el_sa.tag.split("}")[-1].lower() in ("sacode", "sa", "salapa"):
                                    tok_sa = (el_sa.text or "").strip().upper()
                                    if tok_sa:
                                        fa_sa_count += 1
                                    if tok_sa in _auto_sa_codes:
                                        fa_known_auto_egs = True
                                        break
                            if not fa_known_auto_egs and fa_sa_count >= 1 and svt_p_str and Path(svt_p_str).is_file():
                                svt_r = ET.parse(svt_p_str).getroot()
                                ecu_els = [el for el in svt_r.iter() if el.tag.split("}")[-1].lower() == "ecu"]
                                distinct_svt_addrs: set[str] = set()
                                svt_has_egs = False
                                for ecu_el in ecu_els:
                                    diag_txt = _extract_ecu_diag_from_element(ecu_el)
                                    if diag_txt:
                                        distinct_svt_addrs.add(diag_txt)
                                    base_txt = _extract_ecu_basevariant(ecu_el).upper()
                                    if diag_txt == "18" or any(
                                        base_txt.startswith(p) for p in ("EGS", "DKG", "GSB", "GSA", "GS1", "GS2", "GS3", "GS4", "GS8", "GS9")
                                    ):
                                        svt_has_egs = True
                                        break
                                if not svt_has_egs and len(distinct_svt_addrs) >= 2:
                                    fa_svt_confirmed_manual = True
                except Exception:
                    pass
            if detected_arch == "MOTORRAD" or drivetrain == "bev":
                connect_has_egs: bool | None = False
            elif gear_probe.get("ok"):
                connect_has_egs = True
            elif egs_ident_probe.get("ok"):
                connect_has_egs = True
                egs_prg = str(extract_first_value(egs_ident_probe, ("VARIANTE", "ECU_SGBD")) or "").lower()
                connect_discovered_ecus.setdefault(egs_grp.lower(), egs_prg or egs_grp.lower())
            elif prev_known_egs or fa_known_auto_egs:
                # Sticky automatic detection (from prior session OR verified FA SA205/2TB/2TC): never downgrade to manual
                connect_has_egs = True
            elif (
                fa_svt_confirmed_manual
                and spd_probe.get("ok")
                and motor_ident.get("ok")
                and _is_ecu_not_fitted_response(gear_probe)
                and _is_ecu_not_fitted_response(egs_ident_probe)
            ):
                # Verified Golden Backup FA (no auto SA) + SVT (no EGS) AND EGS returned IFH-0009 -> confirmed manual (#001 [P1])
                connect_has_egs = False
            else:
                # Never infer manual transmission from IFH-0009 alone — an unresponsive automatic EGS also returns IFH-0009 (#001 [P1])
                connect_has_egs = None
            if gear_probe.get("ok"):
                connect_has_egs = True
                connect_discovered_ecus.setdefault(egs_grp.lower(), egs_grp.lower())

            # Infer series & mainseries from VIN decode or series_hint
            vin_info = ista_kb.decode_vin_offline(vin) if is_valid_vin(vin) else {}
            chassis_tokens = str((vin_info.get("type_code_info") or {}).get("chassis") or "").split()
            inferred_series = series_hint.strip().upper() or (chassis_tokens[0].upper() if chassis_tokens else "")
            plat = resolve_bmw_platform(inferred_series) if inferred_series else {"series": "", "mainseries": "", "architecture": detected_arch}

            comm_ok = bool(func_probe.get("ok") or gw_ident.get("ok") or motor_ident.get("ok"))
            if comm_ok:
                arbiter.record_vehicle_context(
                    vin=verified_vin,
                    interface=interface,
                    target_ip=eff_ip,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    vehicle_speed_kmh=vehicle_speed_kmh,
                    gear_position=gear_position,
                    voltage_measured_mono=voltage_measured_mono,
                    rpm_measured_mono=rpm_measured_mono,
                    speed_measured_mono=speed_measured_mono,
                    gear_measured_mono=gear_measured_mono,
                    series=plat.get("series", ""),
                    mainseries=plat.get("mainseries", ""),
                    architecture=detected_arch,
                    drivetrain=drivetrain,
                    gateway_prg=gw_prg,
                    discovered_ecus=connect_discovered_ecus or None,
                    has_egs=connect_has_egs,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    clear_missing_telemetry=True,
                )

            res = {
                "ok": comm_ok,
                "interface": interface,
                "enet_ip": eff_ip if not resolved_com else "",
                "com_port": resolved_com,
                "transport_notes": transport_notes,
                "vin": vin,
                "vin_source": vin_source,
                "vin_verified_from_vehicle": is_valid_vin(raw_vin),
                "series": plat.get("series", ""),
                "mainseries": plat.get("mainseries", ""),
                "architecture": detected_arch,
                "drivetrain": drivetrain,
                "gateway_prg": gw_prg,
                "voltage_v": voltage_v,
                "rpm": rpm,
                "vehicle_speed_kmh": vehicle_speed_kmh,
                "gear_position": gear_position,
                "gear_conflict": gear_conflict or None,
                "has_egs": connect_has_egs,
                "external_bmw_processes": ext_procs,
                "usb_dcan": ista_net.dcan_info() if interface.strip().upper() in _DCAN_INTERFACES else None,
                "discovery": discovery,
                "init": init_res,
                "probes": {
                    "functional_prg": detected_func_prg,
                    "functional_ok": func_probe.get("ok"),
                    "gateway_sgbd": gw_sgbd,
                    "gateway_ident_ok": gw_ident.get("ok"),
                    "vin_probe": gw_vin_res,
                    "voltage_probe": volt_probe,
                    "rpm_probe": rpm_probe,
                },
                "arbiter": arbiter.status(),
            }
            safety.write_audit("vehicle_connect", {"ok": comm_ok, "vin": vin, "arch": detected_arch, "drivetrain": drivetrain, "enet_ip": eff_ip, "voltage_v": voltage_v, "rpm": rpm})
            return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_snapshot_backup(
        vin: str,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        include_ncds: bool = False,
        full_backup: bool = False,
        include_fp: bool = False,
        include_fsc: bool = False,
        include_dtc: bool = False,
        include_isteps: bool = False,
        offline_fa_xml: str = "",
        offline_svt_xml: str = "",
    ) -> str:
        """Create a SHA-256 verified Golden Backup (FA.xml + SVT_ist.xml + optional live `.ncd` coding files + manifest) OR a complete Full Backup (`full_backup=True` adds decoded FP, FSC status with descriptions, live DTC snapshot, and I-Steps) for ANY BMW VIN before coding or flashing. Auto-detects target project and verifies live VIN match."""
        eff_inc_ncds = bool(include_ncds or full_backup)
        eff_inc_fp = bool(include_fp or full_backup)
        eff_inc_fsc = bool(include_fsc or full_backup)
        eff_inc_dtc = bool(include_dtc or full_backup)
        eff_inc_isteps = bool(include_isteps or full_backup)
        vin_clean = vin.strip().upper()
        if not is_valid_vin(vin_clean):
            return err_response("ERR_INVALID_INPUT", f"Invalid VIN '{vin}' (must be 17 alphanumeric characters)")

        if offline_fa_xml:
            if not Path(offline_fa_xml).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"offline_fa_xml not found: {offline_fa_xml}")
            try:
                fa_root = ET.parse(offline_fa_xml).getroot()
            except Exception as e:
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml is not valid XML: {e}")
            fa_root_local = fa_root.tag.split("}")[-1].lower()
            if fa_root_local not in ("falist", "fa", "standardfa"):
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml has unexpected root tag '{fa_root_local}'")
            fa_content_err = validate_fa_xml_restore_content(fa_root)
            if fa_content_err:
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml rejected: {fa_content_err}")
            fa_vins = extract_fa_xml_vins(fa_root)
            if len(fa_vins) > 1:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"offline_fa_xml contains conflicting VINs {fa_vins} — aborted to prevent cross-vehicle backup corruption.",
                    extra={"fa_vins": fa_vins, "target_vin": vin_clean},
                )
            fa_vin = fa_vins[0] if fa_vins else ""
            if not fa_vin or len(fa_vin) != 17:
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    f"offline_fa_xml does not contain a valid 17-character vinLong (found '{fa_vin}'); refusing to save Golden Backup under '{vin_clean}'.",
                )
            if fa_vin != vin_clean:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"offline_fa_xml vinLong '{fa_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
                )
        if offline_svt_xml:
            if not Path(offline_svt_xml).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"offline_svt_xml not found: {offline_svt_xml}")
            try:
                svt_root = ET.parse(offline_svt_xml).getroot()
            except Exception as e:
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml is not valid XML: {e}")
            svt_root_local = svt_root.tag.split("}")[-1].lower()
            if svt_root_local not in ("svt", "standardsvt"):
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml has unexpected root tag '{svt_root_local}'")
            svt_content_err = validate_svt_xml_restore_content(svt_root)
            if svt_content_err:
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml rejected: {svt_content_err}")
            svt_vins = extract_svt_xml_vins(svt_root)
            svt_err = svt_vins_match_target(svt_vins, vin_clean)
            if svt_err:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"{svt_err} — aborted to prevent mixing FA/SVT from different vehicles in Golden Backup.",
                    extra={"svt_vins": svt_vins, "target_vin": vin_clean},
                )
            if eff_inc_ncds and not svt_vins:
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    "offline_svt_xml contains NO embedded VIN; refusing to use an unattributed offline SVT as the ECU list for live NCD backup "
                    "(omit offline_svt_xml so live SVT is read directly from the connected vehicle, or pass an SVT with embedded target VIN).",
                    extra={"svt_vins": svt_vins, "target_vin": vin_clean},
                )

        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=offline_fa_xml, vin=vin_clean, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
        vin_dir = cfg.paths.backups_dir / vin_clean
        vin_dir.mkdir(parents=True, exist_ok=True)
        ts = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}_{unique_tag().rsplit('_', 1)[-1]}"
        out_dir = vin_dir / ts
        out_dir.mkdir(parents=False, exist_ok=False)
        try:
            manifest: dict[str, Any] = {
                "ok": False,
                "vin": vin_clean,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "project": eff_proj,
                "vehicle_info": eff_vinfo,
                "backup_dir": str(out_dir),
                "files": {},
                "sha256": {},
                "ncd_count": 0,
            }

            if offline_fa_xml:
                dst = out_dir / "FA.xml"
                dst.write_bytes(Path(offline_fa_xml).read_bytes())
                manifest["files"]["fa_xml"] = str(dst)
                manifest["sha256"]["fa_xml"] = sha256_file(dst)
            if offline_svt_xml:
                dst = out_dir / "SVT_ist.xml"
                dst.write_bytes(Path(offline_svt_xml).read_bytes())
                manifest["files"]["svt_ist_xml"] = str(dst)
                manifest["sha256"]["svt_ist_xml"] = sha256_file(dst)

            needs_live_vcm = (not offline_fa_xml or not offline_svt_xml) or eff_inc_fsc or eff_inc_isteps or eff_inc_ncds
            needs_live = needs_live_vcm or eff_inc_ncds or eff_inc_dtc
            live_vcm_data: dict[str, Any] | None = None

            def _write_vcm_backup_extras() -> None:
                if eff_inc_fp and "fa_xml" in manifest["files"] and "fp_decoded_json" not in manifest["files"]:
                    try:
                        fp_res = esys_java.call("decode_fa_fp", {"fa_file": manifest["files"]["fa_xml"]}, timeout_s=60.0)
                        if isinstance(fp_res, dict) and fp_res.get("ok") is True and not fp_res.get("fp_error"):
                            if ocm_store.available:
                                std_fa = fp_res.get("standard_fa") or {}
                                ocm_store.enrich_fa_decode(
                                    fp_res,
                                    sa_codes_hint=list(std_fa.get("sa_codes") or []),
                                    typekey_hint=str(std_fa.get("type_key") or ""),
                                    series_hint=str(std_fa.get("series") or ""),
                                )
                            fp_p = out_dir / "FP_decoded.json"
                            fp_p.write_text(_json(fp_res), encoding="utf-8")
                            manifest["files"]["fp_decoded_json"] = str(fp_p)
                            manifest["sha256"]["fp_decoded_json"] = sha256_file(fp_p)
                        else:
                            fp_err = (fp_res.get("fp_error") or fp_res.get("error")) if isinstance(fp_res, dict) else "invalid FP response"
                            manifest["fp_decode_ok"] = False
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).append(f"FP decode failed (not saved to manifest): {fp_err}")
                    except Exception as exc:
                        manifest["fp_decode_ok"] = False
                        manifest.setdefault("backup_warnings", []).append(f"FP decode skipped: {exc}")

                if eff_inc_isteps and isinstance(live_vcm_data, dict) and "isteps_json" not in manifest["files"]:
                    raw_ist_trip = live_vcm_data.get("istep_triple")
                    ist_trip: dict[str, Any] = raw_ist_trip if isinstance(raw_ist_trip, dict) else {}
                    ist_ship_raw = str(ist_trip.get("shipment") or live_vcm_data.get("istep_shipment") or "").strip()
                    ist_last_raw = str(ist_trip.get("last") or live_vcm_data.get("istep_last") or "").strip()
                    ist_curr_raw = str(ist_trip.get("current") or live_vcm_data.get("istep_current") or "").strip()
                    _istep_re = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$", re.IGNORECASE)

                    def _valid_istep(val: str) -> str:
                        return val.upper() if (val and _istep_re.match(val)) else ""

                    ist_ship = _valid_istep(ist_ship_raw)
                    ist_last = _valid_istep(ist_last_raw)
                    ist_curr = _valid_istep(ist_curr_raw)
                    invalid_istep_fields = [
                        name
                        for name, raw_v, valid_v in (
                            ("istep_shipment", ist_ship_raw, ist_ship),
                            ("istep_last", ist_last_raw, ist_last),
                            ("istep_current", ist_curr_raw, ist_curr),
                        )
                        if raw_v and not valid_v
                    ]
                    missing_istep_fields = [
                        name
                        for name, valid_v in (
                            ("istep_shipment", ist_ship),
                            ("istep_last", ist_last),
                            ("istep_current", ist_curr),
                        )
                        if not valid_v
                    ]
                    if any((ist_ship, ist_last, ist_curr)):
                        isteps_complete = not invalid_istep_fields and bool(ist_ship and ist_curr)
                        isteps_obj = {
                            "vin": vin_clean,
                            "istep_shipment": ist_ship or None,
                            "istep_last": ist_last or None,
                            "istep_current": ist_curr or None,
                            "complete": isteps_complete,
                            "invalid_fields": invalid_istep_fields,
                            "missing_fields": missing_istep_fields,
                        }
                        ist_p = out_dir / "ISteps.json"
                        ist_p.write_text(_json(isteps_obj), encoding="utf-8")
                        manifest["files"]["isteps_json"] = str(ist_p)
                        manifest["sha256"]["isteps_json"] = sha256_file(ist_p)
                        manifest["isteps_status"] = {
                            "complete": isteps_complete,
                            "shipment_valid": bool(ist_ship),
                            "last_valid": bool(ist_last),
                            "current_valid": bool(ist_curr),
                            "invalid_fields": invalid_istep_fields,
                            "missing_fields": missing_istep_fields,
                        }
                        if not isteps_complete:
                            manifest["isteps_partial"] = True
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).append(
                                f"ISteps.json is incomplete or had invalid I-Step values (invalid={invalid_istep_fields}, missing={missing_istep_fields})."
                            )
                    else:
                        manifest["isteps_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).append(
                            f"I-Step data was empty or invalid in live VCM response (invalid={invalid_istep_fields}; ISteps.json not written)."
                        )

                if eff_inc_fsc and isinstance(live_vcm_data, dict) and "fsc_status_json" not in manifest["files"]:
                    swt_entries = live_vcm_data.get("swt_entries")
                    swt_st = live_vcm_data.get("swt_status") if live_vcm_data.get("swt_status") is not None else swt_entries
                    fsc_st = live_vcm_data.get("fsc_status") if live_vcm_data.get("fsc_status") is not None else swt_entries
                    swt_ecu_cnt = live_vcm_data.get("swt_ecu_count")
                    swt_ent_cnt = live_vcm_data.get("swt_entry_count")
                    swt_xml_v = live_vcm_data.get("swt_xml")
                    if any(v is not None for v in (swt_st, fsc_st, swt_ecu_cnt, swt_ent_cnt, swt_xml_v)):
                        fsc_obj: dict[str, Any] = {
                            "vin": vin_clean,
                            "swt_status": swt_st,
                            "fsc_status": fsc_st,
                            "swt_ecu_count": swt_ecu_cnt,
                            "swt_entry_count": swt_ent_cnt,
                        }
                        if swt_xml_v:
                            fsc_obj["swt_xml"] = swt_xml_v
                        enrich_fsc_output(fsc_obj)
                        fsc_p = out_dir / "FSC_status.json"
                        fsc_p.write_text(_json(fsc_obj), encoding="utf-8")
                        manifest["files"]["fsc_status_json"] = str(fsc_p)
                        manifest["sha256"]["fsc_status_json"] = sha256_file(fsc_p)
                    else:
                        manifest["fsc_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).append("FSC/SWT data was empty/null in live VCM response (FSC_status.json not written).")

            eff_ip_bkp = ""
            if needs_live:
                # Fail-closed external bus guard (#72): never capture/certify a Golden Backup while an external E-Sys/ISTA tool holds the bus!
                if getattr(cfg.safety, "block_writes_on_external_bus_holders", True):
                    ext_bkp = arbiter.external_bus_state()
                    ext_bkp_state = str(ext_bkp.get("state") or "unknown")
                    ext_bkp_procs = list(ext_bkp.get("processes") or [])
                    if ext_bkp_state == "present" or (
                        ext_bkp_state != "clear" and not getattr(cfg.safety, "allow_unknown_external_bus_state", False)
                    ):
                        shutil.rmtree(out_dir, ignore_errors=True)
                        return err_response(
                            "ERR_BUS_CONFLICT_EXTERNAL",
                            (
                                f"External BMW tool(s) {ext_bkp_procs} may hold the vehicle bus (state={ext_bkp_state}); "
                                "refusing to capture/certify a Golden Backup during concurrent external access."
                                if ext_bkp_state == "present"
                                else f"External bus-holder detection failed (state=unknown: {ext_bkp.get('error')}); refusing live Golden Backup."
                            ),
                            extra={"blocked_by_safety": True, "external_bus": ext_bkp},
                        )
                _, _, _, eff_ip_bkp = _resolve_live_ctx(arbiter, vin=vin_clean, enet_ip=enet_ip, interface=interface)
                if needs_live_vcm or eff_inc_ncds:
                    with arbiter.acquire("esys", "vehicle_snapshot_backup", interface=interface, target_ip=eff_ip_bkp, vin=vin_clean, use_esys_server=False):
                        if hasattr(ista_net, "release_enet_session"):
                            try:
                                ista_net.release_enet_session()
                            except Exception:
                                pass
                        if needs_live_vcm:
                            live = esys_java.call(
                                "live_read_vcm",
                                _build_psdz_live_params(
                                    interface=interface,
                                    enet_ip=eff_ip_bkp,
                                    project=eff_proj,
                                    vehicle_info=eff_vinfo,
                                    vin=vin_clean,
                                    read_ecu_svt=True,
                                    include_swt=True,
                                    include_xml=True,
                                ),
                                timeout_s=120.0,
                            )
                            lt_vcm_bkp = _latch_if_unresolved(live, owner="esys", operation="snapshot_backup_live_read_vcm", default_proc="java.exe")
                            if lt_vcm_bkp is not None:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_vcm state; bus latched safely.",
                                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_vcm_bkp.get("persisted")), "unresolved_operation": lt_vcm_bkp},
                                )
                            live_vcm_data = live if isinstance(live, dict) else None
                            need_fa_from_live = "fa_xml" not in manifest["files"]
                            # When include_ncds=True, ALWAYS require a freshly read live SVT from the connected vehicle
                            # so a stale offline SVT can NEVER drive live NCD backup or be certified as current topology (#71)!
                            need_svt_from_live = ("svt_ist_xml" not in manifest["files"]) or eff_inc_ncds
                            ecu_svt_usable = (
                                live.get("ecu_svt_xml")
                                if _is_usable_svt_xml(live.get("ecu_svt_xml"), live.get("ecu_svt_ecus") if "ecu_svt_ecus" in live else None)
                                else None
                            )
                            vcm_svt_usable = (
                                live.get("vcm_svt_xml")
                                if _is_usable_svt_xml(live.get("vcm_svt_xml"), live.get("vcm_svt_ecus") if "vcm_svt_ecus" in live else None)
                                else None
                            )
                            has_vcm_data = bool(
                                (not need_fa_from_live or live.get("fa_xml"))
                                and (not need_svt_from_live or ecu_svt_usable or vcm_svt_usable)
                                and (
                                    live.get("fa_xml")
                                    or ecu_svt_usable
                                    or vcm_svt_usable
                                    or live.get("swt_status") is not None
                                    or live.get("fsc_status") is not None
                                    or live.get("swt_entries") is not None
                                    or live.get("istep_triple")
                                    or live.get("istep_current")
                                    or live.get("istep_shipment")
                                )
                            )
                            if not live.get("ok"):
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_BACKUP_FAILED",
                                    "Live VCM backup failed — incomplete backup directory discarded.",
                                    extra={"live_vcm": live},
                                )

                            # CRITICAL: Verify live connected car's VIN BEFORE checking SVT/FA completeness
                            # so wrong-vehicle / missing-VIN connections always report ERR_VIN_MISMATCH / ERR_VIN_UNVERIFIED!
                            live_vin = str(live.get("vin") or "").strip().upper()
                            if not live_vin:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_UNVERIFIED",
                                    f"Live VCM did not return a verifiable vehicle VIN (vin_error={live.get('vin_error')}); "
                                    f"refusing to save backup under requested VIN '{vin_clean}' to prevent cross-vehicle backup corruption.",
                                    extra={"live_vcm": live},
                                )
                            # CRITICAL: Require full 17-char exact live VIN match (never accept a 7-char serial suffix as the same car!)
                            if len(live_vin) != 17:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_UNVERIFIED",
                                    f"Connected vehicle returned non-17-char VIN '{live_vin}'; full 17-char live VIN is required to save Golden Backup under '{vin_clean}'.",
                                )
                            if live_vin != vin_clean:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_MISMATCH",
                                    f"Connected vehicle VIN '{live_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
                                )

                            if not has_vcm_data:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_BACKUP_FAILED",
                                    "Live VCM backup omitted required FA.xml / non-empty SVT_ist.xml — incomplete backup directory discarded.",
                                    extra={"live_vcm": live},
                                )

                            if live.get("fa_xml") and "fa_xml" not in manifest["files"]:
                                fa_p = out_dir / "FA.xml"
                                fa_p.write_text(str(live["fa_xml"]), encoding="utf-8")
                                manifest["files"]["fa_xml"] = str(fa_p)
                                manifest["sha256"]["fa_xml"] = sha256_file(fa_p)
                            if vcm_svt_usable:
                                svt_vcm = out_dir / "SVT_vcm.xml"
                                svt_vcm.write_text(str(vcm_svt_usable), encoding="utf-8")
                                manifest["files"]["svt_vcm_xml"] = str(svt_vcm)
                                manifest["sha256"]["svt_vcm_xml"] = sha256_file(svt_vcm)
                            ecu_svt_raw = ecu_svt_usable or vcm_svt_usable
                            svt_ist_source = "ecu_direct" if ecu_svt_usable else ("vcm_fallback" if ecu_svt_raw else "")
                            if ecu_svt_raw and (("svt_ist_xml" not in manifest["files"]) or eff_inc_ncds):
                                svt_ist = out_dir / "SVT_ist.xml"
                                svt_ist.write_text(str(ecu_svt_raw), encoding="utf-8")
                                manifest["files"]["svt_ist_xml"] = str(svt_ist)
                                manifest["sha256"]["svt_ist_xml"] = sha256_file(svt_ist)
                                manifest["svt_ist_source"] = svt_ist_source
                                if svt_ist_source == "vcm_fallback":
                                    manifest["svt_direct_read_failed"] = True
                                    manifest["partial"] = True
                                    manifest.setdefault("backup_warnings", []).append(
                                        "Direct ECU SVT read failed; SVT_ist.xml was populated from VCM fallback (topology unconfirmed from live ECUs)."
                                    )

                            vcm_json_p = out_dir / "live_vcm.json"
                            vcm_json_p.write_text(_json(live), encoding="utf-8")
                            manifest["files"]["live_vcm_json"] = str(vcm_json_p)
                            manifest["sha256"]["live_vcm_json"] = sha256_file(vcm_json_p)

                        if eff_inc_ncds:
                            ncds_dir = out_dir / "ncds"
                            ncds_dir.mkdir(parents=True, exist_ok=True)
                            ncd_res = esys_java.call(
                                "live_read_ncds",
                                _build_psdz_live_params(
                                    interface=interface,
                                    enet_ip=eff_ip_bkp,
                                    project=eff_proj,
                                    vehicle_info=eff_vinfo,
                                    vin=vin_clean,
                                    svt_file=manifest["files"].get("svt_ist_xml", ""),
                                    out_dir=str(ncds_dir),
                                ),
                                timeout_s=240.0,
                            )
                            lt_ncd_bkp = _latch_if_unresolved(ncd_res, owner="esys", operation="snapshot_backup_live_read_ncds", default_proc="java.exe")
                            if lt_ncd_bkp is not None:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_ncds state; bus latched safely.",
                                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_ncd_bkp.get("persisted")), "unresolved_operation": lt_ncd_bkp},
                                )
                            saved_ncd_verified = 0
                            missing_ncd_paths: list[str] = []
                            for item in ncd_res.get("saved_ncds") or []:
                                p_str = item.get("path")
                                if p_str and Path(p_str).is_file():
                                    base_key = f"ncd_{item.get('diag_addr', 'xx')}_{item.get('cafd', 'caf')}"
                                    key = base_key
                                    dup_i = 2
                                    while key in manifest["files"]:
                                        key = f"{base_key}_{dup_i}"
                                        dup_i += 1
                                    manifest["files"][key] = str(Path(p_str))
                                    manifest["sha256"][key] = sha256_file(Path(p_str))
                                    saved_ncd_verified += 1
                                else:
                                    missing_ncd_paths.append(str(p_str or "<empty>"))
                            reported_ncd_count = int(ncd_res.get("count") or 0)
                            ncd_count_mismatch = (reported_ncd_count != saved_ncd_verified) or bool(missing_ncd_paths)
                            ncd_errors_all = list(ncd_res.get("errors") or [])
                            if missing_ncd_paths:
                                ncd_errors_all.append(f"Worker reported missing/non-existent NCD file(s): {missing_ncd_paths}")
                            if reported_ncd_count != saved_ncd_verified:
                                ncd_errors_all.append(
                                    f"NCD count mismatch: worker reported {reported_ncd_count}, verified on disk={saved_ncd_verified}."
                                )
                            manifest["ncd_backup"] = {
                                "ok": bool(ncd_res.get("ok")) and not ncd_count_mismatch and saved_ncd_verified > 0,
                                "count": saved_ncd_verified,
                                "worker_reported_count": reported_ncd_count,
                                "errors": ncd_errors_all,
                                **({"svt_source": manifest["svt_ist_source"]} if manifest.get("svt_ist_source") else {}),
                                **({"topology_unconfirmed": True} if manifest.get("svt_direct_read_failed") else {}),
                            }
                            manifest["ncd_count"] = saved_ncd_verified
                            if saved_ncd_verified == 0 or not ncd_res.get("ok") or ncd_count_mismatch:
                                has_fa_svt = "fa_xml" in manifest["files"] and "svt_ist_xml" in manifest["files"]
                                if manifest["ncd_count"] == 0 and not has_fa_svt:
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "error": "ERR_BACKUP_FAILED", "ncd_count": 0})
                                    except OSError:
                                        pass
                                    return err_response(
                                        "ERR_BACKUP_FAILED",
                                        "Live NCD backup failed (0 NCDs saved) — incomplete backup discarded.",
                                        extra={"ncd_backup": manifest["ncd_backup"]},
                                    )
                                manifest["ok"] = True
                                manifest["ncd_partial_failure"] = manifest["ncd_count"] > 0
                                manifest["partial"] = True
                                _write_vcm_backup_extras()
                                safety.sign_backup_manifest(manifest)
                                manifest_path = out_dir / "golden_manifest.json"
                                manifest_path.write_text(_json(manifest), encoding="utf-8")
                                ver_part = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                                if not ver_part.get("ok"):
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": ver_part})
                                    except OSError:
                                        pass
                                    return err_response("ERR_BACKUP_CORRUPT", "Preserved backup failed verification and was discarded.", extra={"verification": ver_part})
                                err_code = "ERR_NCD_BACKUP_PARTIAL" if manifest["ncd_count"] > 0 else "ERR_NCD_BACKUP_FAILED"
                                err_msg = (
                                    f"Live NCD backup partially failed ({manifest['ncd_count']} NCD(s) saved with errors); verified files were preserved in backup_dir."
                                    if manifest["ncd_count"] > 0
                                    else "Live NCD backup saved 0 NCDs (coding preflight will still require NCDs), but verified FA.xml & SVT_ist.xml were preserved in backup_dir."
                                )
                                audit_warn: str | None = None
                                try:
                                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "error_code": err_code, "ncd_count": manifest["ncd_count"]})
                                except OSError as audit_exc:
                                    audit_warn = f"Audit log write failed (verified backup preserved): {audit_exc}"
                                    manifest.setdefault("backup_warnings", []).append(audit_warn)
                                return err_response(
                                    err_code,
                                    err_msg,
                                    extra={
                                        "backup_dir": str(out_dir),
                                        "fa_svt_preserved": has_fa_svt,
                                        "ncd_count": manifest["ncd_count"],
                                        "ncd_backup": manifest["ncd_backup"],
                                        "verification": ver_part,
                                        **({"audit_warning": audit_warn, "backup_warnings": manifest["backup_warnings"]} if audit_warn else {}),
                                    },
                                )

            # Optional Full Backup extras (FP, FSC with descriptions, I-Steps, live DTC snapshot) — all SHA-256 hashed in manifest!
            _write_vcm_backup_extras()

            dtc_backup_failed_err = ""
            if eff_inc_dtc and needs_live:
                try:
                    fa_bkp_series = _extract_series_from_fa(str(manifest["files"].get("fa_xml") or ""))
                    bkp_arch = _infer_vehicle_architecture(
                        series_hint=fa_bkp_series or eff_proj,
                        vin_hint=vin_clean,
                        ctx_prev=_fresh_vehicle_ctx(arbiter, vin_clean),
                    ) or "BN2020"
                    dtc_targets = list(UNIVERSAL_SCAN_GROUPS.get(bkp_arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))
                    if is_valid_vin(vin_clean) and bkp_arch not in ("BN2000_E_SERIES", "MOTORRAD"):
                        tci_bkp = (ista_kb.decode_vin_offline(vin_clean).get("type_code_info") or {})
                        if _is_confirmed_non_hybrid_single_dme_ice(vin_clean, tci_bkp):
                            dtc_targets = [
                                t for t in dtc_targets
                                if t.lower() not in ("g_motor2", "g_eme", "g_eme2", "g_sme", "g_ccu", "g_kle")
                            ]
                    dtc_scanner = orch.make_scanner(owner="ediabas", vin_hint=vin_clean)

                    def _scan_dtc_with_vin_check() -> Any:
                        # If live_read_vcm did NOT run (offline FA + offline SVT + include_dtc=True), verify live 17-char VIN via EDIABAS first!
                        if not (needs_live_vcm or eff_inc_ncds):
                            init_v = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip_bkp})
                            lt_iv = _latch_if_unresolved(init_v, owner="ediabas", operation="backup_dtc_init", default_proc="BmwIstaBridge.exe")
                            if lt_iv is not None:
                                raise UnresolvedExecutionError(
                                    "DTC backup EDIABAS init ended in UNKNOWN/timeout state; bus latched safely.",
                                    latch=lt_iv,
                                    result=init_v,
                                    operation="backup_dtc_init",
                                )
                            if not init_v.get("ok"):
                                return init_v
                            live_edi_vin = ""
                            probe_grps = (
                                ["g_mrzgw", "g_mrkomb", "g_mrmot"]
                                if bkp_arch == "MOTORRAD"
                                else (["d_cas", "d_zgm", "d_motor"] if bkp_arch == "BN2000_E_SERIES" else ["g_cas", "g_zgw", "g_motor"])
                            )
                            for pg in probe_grps:
                                for vjob in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                                    vr = ista_net.call("ediabas_job", {"sgbd": pg, "job": vjob, "interface": interface, "remote_host": eff_ip_bkp})
                                    lt_vr = _latch_if_unresolved(vr, owner="ediabas", operation=f"backup_vin_{pg}_{vjob}", default_proc="BmwIstaBridge.exe")
                                    if lt_vr is not None:
                                        raise UnresolvedExecutionError(
                                            f"DTC backup VIN probe '{pg}.{vjob}' ended in UNKNOWN state; bus latched safely.",
                                            latch=lt_vr,
                                            result=vr,
                                        )
                                    if vr.get("ok"):
                                        cand_v = _extract_ecu_vin_from_result(vr)
                                        if is_valid_vin(cand_v):
                                            live_edi_vin = cand_v
                                            break
                                if live_edi_vin:
                                    break
                            if not live_edi_vin:
                                return {"__vin_error__": ("ERR_VIN_UNVERIFIED", f"Could not verify live 17-char VIN via EDIABAS before DTC snapshot for '{vin_clean}'.")}
                            if live_edi_vin != vin_clean:
                                return {"__vin_error__": ("ERR_VIN_MISMATCH", f"Live EDIABAS VIN '{live_edi_vin}' does NOT match backup VIN '{vin_clean}'.")}
                        return dtc_scanner.scan_ecus(
                            dtc_targets,
                            interface=interface,
                            remote_host=eff_ip_bkp,
                            op_prefix="backup_dtc",
                            init_first=True,
                            run_ident=True,
                            read_dtcs=True,
                        )

                    dtc_summary = orch.execute_readonly(
                        owner="ediabas",
                        operation="vehicle_snapshot_backup_dtc",
                        interface=interface,
                        target_ip=eff_ip_bkp,
                        vin=vin_clean,
                        fn=_scan_dtc_with_vin_check,
                    )
                    if isinstance(dtc_summary, dict) and "__vin_error__" in dtc_summary:
                        ve_code, ve_msg = dtc_summary["__vin_error__"]
                        shutil.rmtree(out_dir, ignore_errors=True)
                        return err_response(ve_code, ve_msg)
                    if isinstance(dtc_summary, dict):
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {dtc_summary.get('error_text') or dtc_summary.get('error') or 'init_failed'}"
                        manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                    elif not dtc_summary.init_ok:
                        init_dtc = dtc_summary.init_result or {}
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {init_dtc.get('error_text') or init_dtc.get('error') or 'init_failed'}"
                        manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                    else:
                        dtc_snap = [
                            {
                                "sgbd": e.sgbd or e.group,
                                "group": e.group,
                                "dtc_read_ok": bool(e.dtc_read_ok),
                                **({"dtc_read_error": e.dtc_read_error} if not e.dtc_read_ok and e.dtc_read_error else {}),
                                "fault_count": len(e.faults) if e.dtc_read_ok else None,
                                **({"partial_fault_count": len(e.faults)} if not e.dtc_read_ok and e.faults else {}),
                                "faults": [
                                    {
                                        "fault_hex": f["fault_hex"],
                                        "text": f.get("ecu_text", ""),
                                        "status": f.get("status", ""),
                                        **({"raw_code": f["raw_code"]} if f.get("raw_code") is not None else {}),
                                        **({"unparsed_dtc": True} if f.get("unparsed_dtc") else {}),
                                    }
                                    for f in e.faults
                                ],
                            }
                            for e in dtc_summary.ecus
                            if e.responding and (e.dtc_read_ok or bool(e.faults))
                        ]
                        has_dtc_errors = (
                            (dtc_summary.dtc_reads_failed > 0)
                            or dtc_summary.budget_exceeded
                            or (not dtc_summary.ok)
                            or (dtc_summary.scan_status != "complete")
                        )
                        if dtc_snap:
                            dtc_p = out_dir / "DTC_snapshot.json"
                            dtc_p.write_text(
                                _json({
                                    "vin": vin_clean,
                                    "architecture": bkp_arch,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_ok": dtc_summary.dtc_reads_ok,
                                    "dtc_reads_failed": dtc_summary.dtc_reads_failed,
                                    "dtc_failed_ecus": dtc_summary.dtc_failed_ecus,
                                    "ecus": dtc_snap,
                                }),
                                encoding="utf-8",
                            )
                            manifest["files"]["dtc_snapshot_json"] = str(dtc_p)
                            manifest["sha256"]["dtc_snapshot_json"] = sha256_file(dtc_p)
                            if has_dtc_errors:
                                dtc_backup_failed_err = (
                                    f"DTC snapshot incomplete (scan_status={dtc_summary.scan_status}, "
                                    f"ecus_read={len(dtc_snap)}/{dtc_summary.probed_ecus}, "
                                    f"dtc_reads_failed={dtc_summary.dtc_reads_failed}, failed_ecus={dtc_summary.dtc_failed_ecus})."
                                )
                                manifest["dtc_backup"] = {
                                    "ok": False,
                                    "partial_failure": True,
                                    "ecus_read": len(dtc_snap),
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_failed": dtc_summary.dtc_reads_failed,
                                    "dtc_failed_ecus": dtc_summary.dtc_failed_ecus,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                    "error": dtc_backup_failed_err,
                                }
                                manifest.setdefault("backup_warnings", []).extend(dtc_summary.warnings or [dtc_backup_failed_err])
                            else:
                                manifest["dtc_backup"] = {
                                    "ok": True,
                                    "ecus_read": len(dtc_snap),
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_failed": 0,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                }
                                if dtc_summary.warnings:
                                    manifest.setdefault("backup_warnings", []).extend(dtc_summary.warnings)
                        else:
                            dtc_backup_failed_err = "DTC snapshot read 0 responding ECUs; refusing to record empty DTC_snapshot.json as valid."
                            manifest["dtc_backup"] = {"ok": False, "ecus_read": 0, "error": dtc_backup_failed_err}
                            manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                except UnresolvedExecutionError:
                    raise
                except Exception as exc:
                    dtc_backup_failed_err = f"DTC snapshot failed: {exc}"
                    manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                    manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)

            manifest["ok"] = True
            manifest["dtc_partial_failure"] = bool(dtc_backup_failed_err)
            if (
                manifest.get("fp_decode_ok") is False
                or manifest.get("isteps_backup_ok") is False
                or manifest.get("fsc_backup_ok") is False
                or manifest.get("isteps_partial") is True
                or manifest.get("svt_direct_read_failed") is True
                or manifest.get("dtc_partial_failure") is True
            ):
                if manifest.get("dtc_partial_failure") is not True or any(
                    manifest.get(k) is v
                    for k, v in (
                        ("fp_decode_ok", False),
                        ("isteps_backup_ok", False),
                        ("fsc_backup_ok", False),
                        ("isteps_partial", True),
                        ("svt_direct_read_failed", True),
                    )
                ):
                    manifest["extras_partial_failure"] = True
                manifest["partial"] = True
            safety.sign_backup_manifest(manifest)
            manifest_path = out_dir / "golden_manifest.json"
            manifest_path.write_text(_json(manifest), encoding="utf-8")
            verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
            if not verification.get("ok"):
                shutil.rmtree(out_dir, ignore_errors=True)
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": verification})
                err_detail = (
                    verification.get("error")
                    or "; ".join(verification.get("hash_errors") or [])
                    or "; ".join(verification.get("xml_errors") or [])
                    or "unknown verification failure"
                )
                return err_response(
                    "ERR_BACKUP_CORRUPT",
                    f"Golden Backup failed post-write verification and was discarded: {err_detail}",
                    extra={"verification": verification},
                )
            if dtc_backup_failed_err:
                try:
                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "error": dtc_backup_failed_err})
                except OSError as audit_exc:
                    manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (backup preserved): {audit_exc}")
                return err_response(
                    "ERR_DTC_BACKUP_FAILED",
                    f"{dtc_backup_failed_err} (verified FA/SVT/NCD files were preserved in backup_dir without empty DTC_snapshot.json).",
                    extra={"manifest_path": str(manifest_path), "verification": verification, **manifest},
                )
            try:
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": verification.get("ok"), "ncd_count": manifest["ncd_count"]})
            except OSError as audit_exc:
                manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (verified backup preserved): {audit_exc}")
            return _json({"manifest_path": str(manifest_path), "verification": verification, **manifest})
        except Exception:
            shutil.rmtree(out_dir, ignore_errors=True)
            raise

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def vehicle_backups_manage(
        vin: str,
        action: str = "list",
        backup_dir: str = "",
        target_ecus_hex: list[str] | None = None,
    ) -> str:
        """Manage & verify Golden Backups for a VIN: `list` (with SHA-256 + XML integrity checks), `verify` (specific backup_dir), or `rollback_plan` (step-by-step FA + NCD restore plan)."""
        act = action.strip().lower()
        vin_clean = vin.strip().upper()
        if not is_valid_vin(vin_clean):
            return err_response("ERR_INVALID_INPUT", f"Invalid VIN '{vin}' (must be 17 alphanumeric characters)")

        if act == "list":
            try:
                items = safety.list_backups(vin_clean, raise_on_dir_error=True)
            except OSError as exc:
                return err_response(
                    "ERR_BACKUP_DIR_UNREADABLE",
                    f"Cannot read backup directory for VIN {vin_clean}: {exc}",
                    extra={"vin": vin_clean},
                )
            return _json({"ok": True, "vin": vin_clean, "count": len(items), "backups": items})

        if act == "verify":
            bdir = Path(backup_dir) if backup_dir else safety.find_latest_backup(vin_clean)
            if (not bdir or not bdir.exists()) and not backup_dir:
                listed = safety.list_backups(vin_clean)
                if listed:
                    cand_dir = listed[0].get("path") or listed[0].get("backup_dir")
                    if cand_dir:
                        bdir = Path(str(cand_dir))
            if not bdir or not bdir.exists():
                return err_response("ERR_BACKUP_MISSING", f"No backup directory found for VIN {vin_clean}")
            res = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
            return _json(res)

        if act == "rollback_plan":
            bdir = Path(backup_dir) if backup_dir else safety.find_latest_backup(vin_clean)
            if not bdir or not bdir.exists():
                return err_response("ERR_BACKUP_MISSING", f"No verified Golden Backup found for VIN {vin_clean}")
            ver = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
            if not ver.get("ok"):
                return err_response("ERR_BACKUP_CORRUPT", f"Backup integrity failed: {ver}", extra={"verification": ver})
            # Always resolve FA/SVT strictly from SHA-256-verified manifest entries (NEVER raw unverified files on disk!)
            v_paths = ver.get("verified_file_paths") or {}
            fa_p = Path(str(v_paths["fa_xml"])) if v_paths.get("fa_xml") else None
            svt_raw_p = v_paths.get("svt_ist_xml") or v_paths.get("svt_vcm_xml") or ""
            svt_p = Path(str(svt_raw_p)) if svt_raw_p else None
            protected_dme = set(_protected_dme_addrs(cfg))
            explicit_mode = target_ecus_hex is not None
            explicit_req: list[str] = []
            if explicit_mode:
                if len(target_ecus_hex or []) == 0:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "target_ecus_hex was explicitly provided as an empty list; omit target_ecus_hex to auto-discover ECUs from verified SVT, or provide valid 2-digit hex ECU addresses.",
                    )
                seen_norm_req: set[str] = set()
                invalid_req: list[str] = []
                for raw_e in (target_ecus_hex or []):
                    s_e = str(raw_e or "").strip()
                    n_e = normalize_ecu_hex(s_e)
                    if not s_e or not n_e:
                        invalid_req.append(str(raw_e))
                        continue
                    if n_e not in seen_norm_req:
                        seen_norm_req.add(n_e)
                        explicit_req.append(f"0x{n_e.upper()}")
                if invalid_req:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid ECU hex address(es) in target_ecus_hex: {invalid_req}. Provide valid 2-digit hex ECU addresses (e.g. '0x40').",
                    )
            rollback_warnings: list[str] = []
            svt_ecus: list[str] = []
            if svt_p is not None and svt_p.exists():
                try:
                    ET.parse(svt_p)
                except ET.ParseError as exc:
                    return err_response(
                        "ERR_BACKUP_CORRUPT",
                        f"Verified SVT XML '{svt_p.name}' could not be parsed for rollback ECU discovery: {exc}",
                        extra={"verification": ver},
                    )
                svt_ecus = _extract_ecus_from_svt(svt_p)
            svt_ecus_norm = {normalize_ecu_hex(a) for a in svt_ecus if normalize_ecu_hex(a)}
            raw_ecus = explicit_req if explicit_mode else svt_ecus
            ecus = [e for e in raw_ecus if normalize_ecu_hex(e) not in protected_dme]
            if explicit_mode and not ecus:
                return err_response(
                    "ERR_DME_PROTECTED",
                    f"All requested rollback target ECU(s) ({explicit_req}) are protected DME/DDE addresses ({sorted(protected_dme)}) and excluded from automatic rollback.",
                    extra={"blocked_by_safety": True, "protected_dme_excluded": [f"0x{a.upper()}" for a in sorted(protected_dme)]},
                )
            if not explicit_mode and raw_ecus and not ecus:
                rollback_warnings.append(
                    f"Verified SVT contains only protected DME/DDE address(es) ({raw_ecus}), which are excluded from automatic rollback; no VO-coding step generated."
                )
            elif not explicit_mode and not raw_ecus:
                rollback_warnings.append(
                    "No ECU diagnostic addresses found in verified SVT; pass explicit target_ecus_hex to generate per-ECU VO-coding steps (refusing to invent a default 0x40 target)."
                )
            requested_norm = {normalize_ecu_hex(e) for e in ecus if normalize_ecu_hex(e)}
            # Always resolve NCDs from the SHA-256-verified golden_manifest.json ncd_<diag_addr>_<cafd> map
            # (NEVER guess ECU addresses from raw filesystem names like ECU_40_BASE_CAFD.ncd!).
            ncd_files: list[str] = []
            ncd_covered_norm: set[str] = set()
            for entry in ver.get("verified_ncds") or []:
                if not isinstance(entry, dict):
                    continue
                ecu_norm = normalize_ecu_hex(str(entry.get("ecu_norm") or entry.get("ecu_hex") or ""))
                p_str = str(entry.get("path") or "")
                if not p_str or not ecu_norm:
                    continue  # fail-closed: skip unmapped NCDs
                if ecu_norm in protected_dme:
                    continue
                if requested_norm and ecu_norm not in requested_norm:
                    continue
                ncd_files.append(p_str)
                ncd_covered_norm.add(ecu_norm)
            ncd_files = sorted(dict.fromkeys(ncd_files))
            ncd_target_ecus = [e for e in ecus if normalize_ecu_hex(e) in ncd_covered_norm]
            missing_ncd_ecus = [e for e in ecus if normalize_ecu_hex(e) not in ncd_covered_norm]
            ecus_not_in_svt = [
                e for e in missing_ncd_ecus
                if svt_ecus_norm and normalize_ecu_hex(e) not in svt_ecus_norm
            ]
            vo_eligible_ecus = [
                e for e in missing_ncd_ecus
                if not svt_ecus_norm or normalize_ecu_hex(e) in svt_ecus_norm
            ]
            if ecus_not_in_svt:
                rollback_warnings.append(
                    f"Requested ECU(s) {ecus_not_in_svt} are NOT present in verified SVT ({svt_p.name if svt_p else 'SVT'}); skipping VO-coding fallback for unverified ECU(s) (#147)."
                )
            steps: list[dict[str, Any]] = []
            if fa_p is not None and fa_p.exists():
                steps.append({
                    "step": 1,
                    "action": "restore_vcm_fa",
                    "tool": "esys_read_vcm",
                    "params_preview": {"mode": "batch", "vcm_target": "WRITE_MASTER_FA", "write_file_path": str(fa_p), "vin": vin_clean, "dry_run": True},
                })
            if ncd_files:
                steps.append({
                    "step": len(steps) + 1,
                    "action": "restore_ncd_fdl",
                    "tool": "esys_coding_execute",
                    "target_ecus_hex": ncd_target_ecus or [f"0x{a.upper()}" for a in sorted(ncd_covered_norm)],
                    "available_ncds": ncd_files,
                    "note": "Use coding_type='ncd' with the exact ECU's backed-up .ncd file (protected DME addresses excluded by default).",
                })
            if vo_eligible_ecus:
                if ncd_files:
                    rollback_warnings.append(
                        f"Backup has verified NCD files only for {ncd_target_ecus}; missing NCDs for {vo_eligible_ecus} — "
                        + ("added VO coding fallback step(s) from verified FA/SVT." if (fa_p and fa_p.exists() and svt_p and svt_p.exists()) else "FA/SVT unavailable for VO fallback!")
                    )
                if fa_p is not None and fa_p.exists() and svt_p is not None and svt_p.exists():
                    for ecu_addr in vo_eligible_ecus:
                        steps.append({
                            "step": len(steps) + 1,
                            "action": f"restore_vo_coding_{ecu_addr}",
                            "tool": "esys_coding_execute",
                            "params_preview": {"vin": vin_clean, "fa_xml_path": str(fa_p), "svt_xml_path": str(svt_p), "ecu_diag_hex": ecu_addr, "coding_type": "fa", "dry_run": True},
                        })
            steps.append({"step": len(steps) + 1, "action": "clear_transient_faults", "tool": "ediabas_clear_faults"})
            return _json({
                "ok": True,
                "vin": vin_clean,
                "backup_dir": str(bdir),
                "verification": ver,
                "dme_0x12_excluded": "12" in protected_dme,
                "protected_dme_excluded": [f"0x{a.upper()}" for a in sorted(protected_dme)],
                "ncd_covered_ecus": ncd_target_ecus,
                "missing_ncd_ecus": missing_ncd_ecus,
                **({"ecus_not_in_svt": ecus_not_in_svt} if ecus_not_in_svt else {}),
                "warnings": rollback_warnings,
                "rollback_steps": steps,
            })

        return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Use 'list', 'verify', or 'rollback_plan'.")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def vehicle_safety_preflight(
        risk: str = "read",
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        target_ecus_hex: list[str] | None = None,
        target_sgbd: str = "",
        target_job: str = "",
        allow_dme_flash: bool = False,
        allow_engine_running: bool = False,
        vehicle_speed_kmh: float | None = None,
        gear_position: str = "",
        confirm_vehicle_stationary_pn_brake: bool = False,
        action: str = "evaluate",
        plan_hash: str = "",
        include_finished: bool = False,
        operator_verified_ecu_state: bool = False,
    ) -> str:
        """Evaluate fail-closed safety checks (voltage window, RPM==0, standstill, VIN, DME 0x12/0x13 lock, verified Golden Backup) OR inspect/manage plans & bus state (`action='list_plans'|'revoke_plan'|'bus_status'|'clear_unresolved_bus_state'`)."""
        act = (action or "evaluate").strip().lower()
        if act == "list_plans":
            return _json(orch.list_execution_plans(include_finished=include_finished))
        if act == "revoke_plan":
            if not plan_hash.strip():
                return err_response("ERR_INVALID_INPUT", "plan_hash (or 'all') is required for action='revoke_plan'")
            return _json(orch.revoke_execution_plan(plan_hash))
        if act == "bus_status":
            return _json({"ok": True, "bus": arbiter.status(check_external=True), "unresolved_operation": arbiter.get_unresolved_operation()})
        if act == "clear_unresolved_bus_state":
            clr = arbiter.clear_unresolved_operation(operator_verified_ecu_state=operator_verified_ecu_state)
            safety.write_audit("bus_unresolved_clear", {"ok": clr.get("ok"), "cleared": clr.get("cleared"), "operator_verified_ecu_state": operator_verified_ecu_state})
            return _json(clr)
        if act != "evaluate":
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: 'evaluate', 'list_plans', 'revoke_plan', 'bus_status', 'clear_unresolved_bus_state'.")

        allowed_risks = ("read", "clear_faults", "service_actuation", "coding", "flash", "fsc", "security_lifecycle")
        r_norm = risk.strip().lower()
        if r_norm not in allowed_risks:
            return err_response("ERR_INVALID_INPUT", f"Unknown risk '{risk}'. Allowed: {list(allowed_risks)}")
        r: OperationRisk = r_norm  # type: ignore[assignment]
        t_max_age = orch._effective_telemetry_max_age(r)
        fresh_pf = _fresh_vehicle_ctx(arbiter, vin, voltage_max_age_s=t_max_age, rpm_max_age_s=t_max_age)
        raw_disc_pf = fresh_pf.get("discovered_ecus")
        disc_pf: dict[str, Any] = raw_disc_pf if isinstance(raw_disc_pf, dict) else {}
        dyn_eng_pf = {
            _extract_sgbd_stem(str(disc_pf.get(k) or ""))
            for k in _ENGINE_GROUP_KEYS
            if str(disc_pf.get(k) or "").strip()
        }
        tgt_stem_pf = _extract_sgbd_stem(target_sgbd) if target_sgbd else ""
        is_disc_dme_pf = bool(tgt_stem_pf and tgt_stem_pf in dyn_eng_pf)
        req_rpm_pf = True

        eff_vin, eff_v, eff_rpm, _, tel_verified, tel_source = orch.resolve_trusted_live_ctx(
            vin=vin,
            voltage_v=voltage_v,
            rpm=rpm,
            for_live_write=(r != "read"),
            require_rpm=req_rpm_pf,
            require_measured=(r != "read"),
            risk=r,
        )
        live_spd = fresh_pf.get("vehicle_speed_kmh") if fresh_pf.get("speed_source") == "live_ediabas" else None
        live_gear = str(fresh_pf.get("gear_position") or "") if fresh_pf.get("gear_source") == "live_ediabas" else ""
        enforce_live = (r != "read") and bool(getattr(cfg.safety, "require_measured_telemetry_for_live_writes", True))
        eff_speed = live_spd if enforce_live else (vehicle_speed_kmh if vehicle_speed_kmh is not None else live_spd)
        eff_gear = live_gear if enforce_live else (gear_position or live_gear)
        pf_disc_ecus = fresh_pf.get("discovered_ecus") or {}
        pf_raw_has_egs = fresh_pf.get("has_egs")
        pf_dt = str(fresh_pf.get("drivetrain") or "").strip().lower()
        if isinstance(pf_raw_has_egs, bool):
            pf_has_egs: bool | None = pf_raw_has_egs
        elif isinstance(pf_disc_ecus, dict) and any(k in pf_disc_ecus for k in ("g_egs", "d_egs")):
            pf_has_egs = True
        elif str(fresh_pf.get("architecture") or "").strip().upper() == "MOTORRAD" or pf_dt == "bev":
            pf_has_egs = False
        else:
            pf_has_egs = None
        res = safety.evaluate_preflight(
            risk=r,
            vin=eff_vin or vin,
            voltage_v=eff_v,
            rpm=eff_rpm,
            target_ecus_hex=target_ecus_hex,
            target_sgbd=target_sgbd,
            target_job=target_job,
            allow_dme_flash=allow_dme_flash,
            allow_engine_running=allow_engine_running,
            vehicle_speed_kmh=eff_speed,
            gear_position=eff_gear,
            has_egs=pf_has_egs,
            confirm_vehicle_stationary_pn_brake=confirm_vehicle_stationary_pn_brake,
            drivetrain=pf_dt,
            discovered_dme_sgbd=is_disc_dme_pf,
            telemetry_verified=tel_verified,
            telemetry_source=tel_source,
            register_plan=False,
        )
        return _json({"ok": res.passed, "note": "Diagnostic preflight only; run target tool with dry_run=True to obtain its execution confirm_plan_hash.", **res.to_dict()})

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_health_report(
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        vin_hint: str = "",
        scan_mode: str = "auto",
        include_psdz_ecu_health: bool = False,
        include_freeze_frames: bool = True,
        include_ecu_serials: bool = False,
        model_filter: str = "",
        project: str = "",
        vehicle_info: str = "",
    ) -> str:
        """Universal one-shot BMW Group vehicle health report (E/F/G/U/I/MINI/RR/Motorrad, petrol/diesel/V8/EV): discovery + VIN decode + all-ECU DTC scan (enriched with .prg & ISTA KB + freeze frames) + optional ECU Serial Numbers & HW/SW Info (`include_ecu_serials=True`) + adaptive battery/IBS, CBS & powertrain snapshots, saved as Markdown + JSON."""
        try:
            eff_ip, resolved_com, transport_notes = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        req_hr_vin_hint = _normalize_ecu_vin(vin_hint)
        disc_hr_vin = ""
        if interface.strip().upper() in ("ENET", "ETHERNET", "DOIP") and not eff_ip:
            disc = ista_net.call("enet_discover", {"timeout_ms": 1200}, timeout_s=10.0)
            eff_ip, disc_hr_vin, sel_err = _select_discovered_enet_vehicle(
                disc.get("vehicles") or [], vin_hint=req_hr_vin_hint, discovery=disc
            )
            if sel_err is not None:
                return sel_err
            if not vin_hint and disc_hr_vin:
                vin_hint = disc_hr_vin

        if not eff_ip and interface.strip().upper() not in _DCAN_INTERFACES:
            _, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin_hint, enet_ip=eff_ip, interface=interface)

        ctx_prev = _fresh_vehicle_ctx(arbiter, vin_hint)
        # Only inherit cached series into eff_model_filter when interface family & target match (MCP-3)
        prev_matches_target = bool(ctx_prev)
        if prev_matches_target:
            _p_fam = _interface_family_3way(str(ctx_prev.get("interface") or ""))
            _c_fam = _interface_family_3way(interface)
            if _p_fam and _c_fam and _p_fam != _c_fam:
                prev_matches_target = False
            _p_ip = str(ctx_prev.get("target_ip") or "").strip().upper()
            _c_ip = (eff_ip or "").strip().upper()
            if _p_ip and _c_ip and _p_ip != _c_ip:
                prev_matches_target = False
        eff_model_filter = (model_filter or (str(ctx_prev.get("series") or "") if prev_matches_target else "")).strip()
        # Adapter-independent architecture inference (never assume K+DCAN == BN2000_E_SERIES!)
        inferred_arch = _infer_vehicle_architecture(
            series_hint=model_filter.strip(),
            vin_hint=vin_hint,
            ctx_prev=ctx_prev,
            interface=interface,
            target=eff_ip,
        )
        arch = inferred_arch or "BN2020"

        report: dict[str, Any] = {
            "ok": False,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "interface": interface,
            "enet_ip": eff_ip if not resolved_com else "",
            "com_port": resolved_com,
            "transport_notes": transport_notes,
            "architecture": arch,
            "vin": "",
            "vin_hint": req_hr_vin_hint,
            "vin_verified": False,
            "vin_source": "none",
            "vin_decode": {},
            "ecus": [],
            "faults_summary": [],
            "warnings": [],
            "battery_ibs": {},
            "cbs": {},
            "powertrain_awd": {},
            "psdz_ecu_health": None,
        }

        sm = scan_mode.lower().strip()
        valid_hr_scan_modes = {"auto", "groups", "f48_groups", "f48_prg", "eseries", "motorrad"}
        if sm not in valid_hr_scan_modes:
            return err_response("ERR_INVALID_INPUT", f"Unknown scan_mode '{scan_mode}'. Valid: {sorted(valid_hr_scan_modes)}")
        with _ediabas_bus_lease("ediabas", "vehicle_health_report", interface=interface, target_ip=eff_ip, vin=vin_hint):
            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_hi = _latch_if_unresolved(init_res, owner="ediabas", operation="health_report_init", default_proc="BmwIstaBridge.exe")
            if lt_hi is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_health_report aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(lt_hi.get("persisted")),
                        "unresolved_operation": lt_hi,
                        "init": init_res,
                    },
                )
            if not init_res.get("ok"):
                return err_response("ERR_EDIABAS_FAULT", f"EDIABAS init failed: {init_res.get('error_text')}", extra={"init": init_res})

            # Probe live bus whenever caller gave no explicit series/VIN hint (even if ctx_prev had a prior car on same IP/COM port),
            # falling back to inferred_arch if no functional PRG responds.
            if sm == "auto" and (not model_filter.strip() and not is_valid_vin(vin_hint)):
                arch = _probe_live_architecture(interface=interface, target=eff_ip, fallback_arch=inferred_arch or "BN2020_F_G_I")
                report["architecture"] = arch
            elif not inferred_arch and sm == "auto":
                arch = _probe_live_architecture(interface=interface, target=eff_ip)
                report["architecture"] = arch

            if sm == "f48_prg":
                targets = list(F48_UKL2_PRGS)
                arch = "BN2020_F_G_I"
                report["architecture"] = arch
            elif sm == "f48_groups":
                targets = list(F48_UKL2_GROUPS)
                arch = "BN2020_F_G_I"
                report["architecture"] = arch
            elif sm == "eseries":
                targets = list(UNIVERSAL_SCAN_GROUPS["BN2000_E_SERIES"])
                arch = "BN2000_E_SERIES"
                report["architecture"] = arch
            elif sm == "motorrad":
                targets = list(UNIVERSAL_SCAN_GROUPS["MOTORRAD"])
                arch = "MOTORRAD"
                report["architecture"] = arch
            else:
                targets = list(UNIVERSAL_SCAN_GROUPS.get(arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))

            # 1. Universal VIN + voltage + RPM via official .grp auto-routing (with gateway fallback candidates)
            is_eseries = arch == "BN2000_E_SERIES"
            is_motorrad = arch == "MOTORRAD"
            gw_candidates = (
                ["d_cas", "d_zgm", "d_kombi"] if is_eseries
                else (["g_mrzgw", "g_mrkomb", "x_kombi"] if is_motorrad else ["g_cas", "g_zgw", "g_kombi"])
            )
            gw_grp = gw_candidates[0]
            motor_grp = "d_motor" if is_eseries else ("g_mrmot" if is_motorrad else "g_motor")
            kombi_grp = "d_kombi" if is_eseries else ("g_mrkomb" if is_motorrad else "g_kombi")
            dsc_grp = "d_dsc" if is_eseries else ("g_mrabs" if is_motorrad else "g_dsc")
            egs_grp = "d_egs" if is_eseries else "g_egs"

            verified_hr_vin = ""
            for cand_gw in gw_candidates:
                for v_job in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                    gw_vin = ista_net.call("ediabas_job", {"sgbd": cand_gw, "job": v_job, "interface": interface, "remote_host": eff_ip})
                    lt_gv = _latch_if_unresolved(gw_vin, owner="ediabas", operation=f"hr_vin_{cand_gw}_{v_job}", default_proc="BmwIstaBridge.exe")
                    if lt_gv is not None:
                        return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN VIN probe '{cand_gw}.{v_job}'; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_gv})
                    if gw_vin.get("ok"):
                        if gw_grp == gw_candidates[0] and cand_gw != gw_candidates[0]:
                            gw_grp = cand_gw
                        raw_vin = _extract_ecu_vin_from_result(gw_vin)
                        if is_valid_vin(raw_vin):
                            gw_grp = cand_gw
                            verified_hr_vin = raw_vin
                            report["vin"] = raw_vin
                            report["vin_verified"] = True
                            report["vin_source"] = "ecu_ident"
                            break
                if verified_hr_vin:
                    break

            volt_v: float | None = None
            volt_measured_mono: float | None = None
            volt_probes: list[tuple[str, str, str]] = []
            for cand_gw in [gw_grp] + [g for g in gw_candidates if g != gw_grp]:
                volt_probes.append((cand_gw, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30L1"))
                volt_probes.append((cand_gw, "STATUS_LESEN", "ARG;SPANNUNG_KLEMMEN"))
            volt_probes += [
                (motor_grp, "STATUS_MESSWERTE_IBS", ""),
                (motor_grp, "STATUS_UBATT", ""),
                ("g_sme", "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
            ]
            if is_eseries:
                volt_probes += [
                    ("d_kombi", "STATUS_KLEMMENSPANNUNG", ""),
                    ("d_kombi", "STATUS_BATTERIESPANNUNG", ""),
                ]
            saw_zero_volt = False
            for v_sgbd, v_job, v_args in volt_probes:
                vp = ista_net.call("ediabas_job", {"sgbd": v_sgbd, "job": v_job, "args": v_args, "interface": interface, "remote_host": eff_ip})
                lt_vp = _latch_if_unresolved(vp, owner="ediabas", operation=f"hr_volt_{v_sgbd}_{v_job}", default_proc="BmwIstaBridge.exe")
                if lt_vp is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN voltage probe '{v_sgbd}.{v_job}'; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_vp})
                if not vp.get("ok"):
                    continue
                v_volts = _extract_voltage_v(vp)
                if v_volts is not None:
                    if v_volts > 0.0:
                        volt_v = v_volts
                        volt_measured_mono = time.monotonic()
                        break
                    if not saw_zero_volt:
                        volt_measured_mono = time.monotonic()
                    saw_zero_volt = True
            if volt_v is None and saw_zero_volt:
                volt_v = 0.0

            rpm: float | None = None
            rpm_measured_mono: float | None = None
            for r_job, r_args in (
                ("STATUS_LESEN", "ARG;INMOT"),
                ("STATUS_MOTORDREHZAHL", ""),
                ("STATUS_DREHZAHL", ""),
                ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
            ):
                rp = ista_net.call("ediabas_job", {"sgbd": motor_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                lt_rp = _latch_if_unresolved(rp, owner="ediabas", operation=f"hr_rpm_{r_job}", default_proc="BmwIstaBridge.exe")
                if lt_rp is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN RPM probe '{r_job}'; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_rp})
                if rp.get("ok"):
                    rv = _extract_engine_rpm(rp)
                    if rv is not None:
                        rpm = rv
                        rpm_measured_mono = time.monotonic()
                        break
            # Cross-check Bank 2 DME2 (0x13) for dual-DME V8/V12 even when Bank 1 RPM failed or reported 0 RPM
            motor2_grp_hr = "d_motor2" if is_eseries else ("g_motor2" if arch != "MOTORRAD" else "")
            if motor2_grp_hr:
                m2_id_hr = ista_net.call("ediabas_job", {"sgbd": motor2_grp_hr, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                lt_m2 = _latch_if_unresolved(m2_id_hr, owner="ediabas", operation=f"hr_ident_{motor2_grp_hr}", default_proc="BmwIstaBridge.exe")
                if lt_m2 is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor2_grp_hr}.IDENT; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_m2})
                if m2_id_hr.get("ok"):
                    rpm2_hr: float | None = None
                    for r_job, r_args in (("STATUS_LESEN", "ARG;INMOT"), ("STATUS_MOTORDREHZAHL", ""), ("STATUS_DREHZAHL", ""), ("STATUS_LESEN", "ARG;MOTORDREHZAHL")):
                        rp2 = ista_net.call("ediabas_job", {"sgbd": motor2_grp_hr, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                        lt_rp2 = _latch_if_unresolved(rp2, owner="ediabas", operation=f"hr_rpm2_{r_job}", default_proc="BmwIstaBridge.exe")
                        if lt_rp2 is not None:
                            return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor2_grp_hr} RPM probe; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_rp2})
                        if rp2.get("ok"):
                            rv2 = _extract_engine_rpm(rp2)
                            if rv2 is not None:
                                rpm2_hr = rv2
                                break
                    if rpm is None:
                        if rpm2_hr is not None and rpm2_hr > 0.0:
                            rpm = rpm2_hr
                            rpm_measured_mono = time.monotonic()
                    elif rpm2_hr is None and rpm <= 0.0:
                        rpm = None
                        rpm_measured_mono = None
                    elif rpm2_hr is not None:
                        if (rpm <= 0.0 < rpm2_hr) or (rpm2_hr <= 0.0 < rpm):
                            rpm = None
                            rpm_measured_mono = None
                        else:
                            rpm = max(rpm, rpm2_hr)
                            rpm_measured_mono = time.monotonic()
            hr_speed_kmh: float | None = None
            hr_speed_measured_mono: float | None = None
            # Never synthesize rpm=0.0 from IFH-0009 + wheel speed (PHEV with unresponsive DME can have running ICE!)
            report["voltage_v"] = volt_v
            report["rpm"] = rpm
            if hr_speed_kmh is not None:
                report["vehicle_speed_kmh"] = hr_speed_kmh

            if is_valid_vin(report["vin"]):
                vd_pre = ista_kb.decode_vin_offline(report["vin"])
                tci_pre = vd_pre.get("type_code_info") or {}
                # If caller did not pass explicit model_filter, ALWAYS recompute eff_model_filter from live-verified VIN
                # so a stale ctx_prev from another car on the same IP/COM port never poisons series/mainseries!
                if not model_filter.strip():
                    ch_tokens = str(tci_pre.get("chassis") or "").split()
                    if ch_tokens:
                        eff_model_filter = ch_tokens[0].upper()
                    elif str(ctx_prev.get("vin") or "").strip().upper() != report["vin"]:
                        eff_model_filter = ""
                # For known single-DME ICE vehicles in auto scan mode, omit EV/HV & dual-DME V8/V12 groups
                # so coverage_ratio reflects ECUs that can actually exist on the vehicle.
                if sm == "auto" and arch not in ("BN2000_E_SERIES", "MOTORRAD"):
                    if _is_confirmed_non_hybrid_single_dme_ice(verified_hr_vin, tci_pre):
                        targets = [
                            t for t in targets
                            if t.lower() not in ("g_motor2", "g_eme", "g_eme2", "g_sme", "g_ccu", "g_kle")
                        ]

            # 2. All-ECU scan + DTC decoding via unified EdiabasScanner (tracks discovered VARIANTE .prg, FS_LESEN, & 85% completeness)
            discovered_map: dict[str, str] = {}
            hr_ecu_vins: dict[str, str] = {}
            if is_valid_vin(verified_hr_vin):
                hr_ecu_vins["initial_probe"] = verified_hr_vin
            f48_prg_to_grp = {str(e.get("prg") or "").lower(): str(e.get("grp") or "").lower() for e in F48_ECU_MAP if e.get("prg") and e.get("grp")}

            def _hr_on_ident(sgbd: str, real_prg: str, ident: dict[str, Any]) -> dict[str, Any] | None:
                nonlocal verified_hr_vin
                ecu_addr_val = extract_first_value(ident, ("ID_SG_ADR", "ADR", "ECU_ADR"))
                ecu_addr_present = ecu_addr_val is not None and (not isinstance(ecu_addr_val, str) or bool(ecu_addr_val.strip()))
                id_vin = _extract_ecu_vin_from_result(ident)
                if is_valid_vin(id_vin):
                    # Key by unique ECU identity (PRG + diag address / target) so two ECUs sharing a PRG NEVER overwrite each other's VIN (#465 [P1])
                    base_vin_key = real_prg or sgbd
                    vin_key = f"{base_vin_key}@{str(ecu_addr_val).strip()}" if ecu_addr_present else base_vin_key
                    if vin_key in hr_ecu_vins and hr_ecu_vins[vin_key] != id_vin:
                        suffix = 2
                        while f"{vin_key}#{suffix}" in hr_ecu_vins:
                            suffix += 1
                        vin_key = f"{vin_key}#{suffix}"
                    hr_ecu_vins[vin_key] = id_vin
                    if not verified_hr_vin:
                        verified_hr_vin = id_vin
                        report["vin"] = id_vin
                        report["vin_verified"] = True
                        report["vin_source"] = "ecu_ident"
                if real_prg:
                    discovered_map[sgbd.lower()] = real_prg
                if sm == "f48_prg":
                    mapped_grp = f48_prg_to_grp.get(sgbd.lower()) or f48_prg_to_grp.get(real_prg)
                    if mapped_grp:
                        discovered_map[mapped_grp] = real_prg or sgbd.lower()
                if not include_ecu_serials:
                    return None
                ser_val = str(extract_first_value(ident, ("ID_SERIEN_NR", "SERIENNUMMER", "ECU_SERIAL", "SERIAL_NUMBER")) or "").strip()
                if not ser_val:
                    ser_r = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "SERIENNUMMER_LESEN", "interface": interface, "remote_host": eff_ip})
                    lt_sr = _latch_if_unresolved(ser_r, owner="ediabas", operation=f"hr_serial_{sgbd}", default_proc="BmwIstaBridge.exe", vin_hint=verified_hr_vin)
                    if lt_sr is not None:
                        raise UnresolvedExecutionError(
                            f"Health report SERIENNUMMER_LESEN on '{sgbd}' ended in UNKNOWN/timeout state; bus latched safely.",
                            latch=lt_sr,
                            result=ser_r,
                            operation=f"hr_serial_{sgbd}",
                        )
                    if ser_r.get("ok"):
                        ser_val = str(extract_first_value(ser_r, ("SERIENNUMMER", "ID_SERIEN_NR", "SERIAL_NUMBER", "SNR", "STAT_SERIENNUMMER")) or "").strip()
                if not ser_val:
                    aif_r = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "AIF_LESEN", "interface": interface, "remote_host": eff_ip})
                    lt_ar = _latch_if_unresolved(aif_r, owner="ediabas", operation=f"hr_aif_{sgbd}", default_proc="BmwIstaBridge.exe", vin_hint=verified_hr_vin)
                    if lt_ar is not None:
                        raise UnresolvedExecutionError(
                            f"Health report AIF_LESEN on '{sgbd}' ended in UNKNOWN/timeout state; bus latched safely.",
                            latch=lt_ar,
                            result=aif_r,
                            operation=f"hr_aif_{sgbd}",
                        )
                    if aif_r.get("ok"):
                        # Do NOT treat AIF_ZB_NR (assembly part number) as ECU serial number (#480)
                        ser_val = str(extract_first_value(aif_r, ("AIF_SERIEN_NR", "SERIENNUMMER")) or "").strip()
                ecu_desc_info = lookup_ecu_description(ecu_addr_val, real_prg or sgbd) if ecu_addr_present else None
                ecu_info_rec = {
                    "sgbd": real_prg or sgbd,
                    "group": sgbd,
                    "diag_hex": ecu_desc_info["diag_hex"] if ecu_desc_info else (str(ecu_addr_val).strip() if ecu_addr_present else None),
                    "description": ecu_desc_info["name"] if ecu_desc_info else None,
                    "serial_number": ser_val or None,
                    "part_number": extract_first_value(ident, ("ID_BMW_NR", "ID_ZB_NR", "BMW_NR", "PART_NUMBER")),
                    "hw_version": extract_first_value(ident, ("ID_HW_NR", "HW_NR", "HARDWARE_VERSION")),
                    "sw_version": extract_first_value(ident, ("ID_SW_NR_MCV", "ID_SW_NR_FSV", "SW_NR", "SOFTWARE_VERSION")),
                    "coding_index": extract_first_value(ident, ("ID_COD_INDEX", "COD_INDEX")),
                    "diag_index": extract_first_value(ident, ("ID_DIAG_INDEX", "DIAG_INDEX")),
                    "manufacturing_date": extract_first_value(ident, ("ID_DATUM", "DATUM", "PROD_DATUM")),
                    "supplier": extract_first_value(ident, ("ID_LIEF_TEXT", "LIEF_TEXT", "ID_LIEF_NR")),
                }
                ecu_serials = report.setdefault("ecu_serials", [])
                serial_key = (ecu_info_rec.get("sgbd"), ecu_info_rec.get("diag_hex"))
                if not any((r.get("sgbd"), r.get("diag_hex")) == serial_key for r in ecu_serials):
                    ecu_serials.append(ecu_info_rec)
                return {"ecu_info": ecu_info_rec}

            hr_scanner = orch.make_scanner(owner="ediabas", vin_hint=verified_hr_vin or vin_hint)
            hr_scan = hr_scanner.scan_ecus(
                targets,
                interface=interface,
                remote_host=eff_ip,
                op_prefix="health_report",
                init_first=False,
                run_ident=True,
                read_dtcs=True,
                include_freeze_frames=include_freeze_frames,
                decode_prg_dtcs=True,
                decode_kb_dtcs=True,
                model_filter=eff_model_filter,
                on_ident_hook=_hr_on_ident,
            )
            discovered_map.update(hr_scan.discovered_ecus)
            for e in hr_scan.ecus:
                if not e.responding:
                    report["ecus"].append({"sgbd": e.group, "responding": False})
                elif not e.dtc_read_ok:
                    ecu_info_rec = e.extra.get("ecu_info")
                    report["ecus"].append({
                        "sgbd": e.sgbd,
                        "group": e.group,
                        "responding": True,
                        "dtc_read_ok": False,
                        "dtc_read_error": e.dtc_read_error or "FS_LESEN failed",
                        "fault_count": None,
                        **({"ecu_info": ecu_info_rec} if ecu_info_rec is not None else {}),
                    })
                else:
                    ecu_info_rec = e.extra.get("ecu_info")
                    report["ecus"].append({
                        "sgbd": e.sgbd,
                        "group": e.group,
                        "responding": True,
                        "dtc_read_ok": True,
                        "fault_count": len(e.faults),
                        **({"ecu_info": ecu_info_rec} if ecu_info_rec is not None else {}),
                    })
            report["faults_summary"].extend(hr_scan.faults_summary)

            # 3. Adaptive Battery / IBS + CBS + Powertrain / AWD / EV quick snapshots (with per-call unresolved latching!)
            snap_unres: dict[str, Any] | None = None

            def _hr_snap_job(op_tag: str, job_params: dict[str, Any]) -> dict[str, Any]:
                nonlocal snap_unres
                if snap_unres is not None:
                    return {"ok": False, "skipped_due_to_unresolved": True}
                res_j = ista_net.call("ediabas_job", job_params)
                if _latch_if_unresolved(
                    res_j,
                    owner="ediabas",
                    operation=f"vehicle_health_report_{op_tag}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=verified_hr_vin,
                ) is not None:
                    snap_unres = res_j if isinstance(res_j, dict) else {"execution_state": "UNKNOWN"}
                return res_j

            if motor_grp in discovered_map:
                report["battery_ibs"]["ibs_live"] = _hr_snap_job("ibs_live", {"sgbd": motor_grp, "job": "STATUS_MESSWERTE_IBS", "interface": interface, "remote_host": eff_ip})
                report["powertrain_awd"]["coolant_temp"] = _hr_snap_job("coolant_temp", {"sgbd": motor_grp, "job": "STATUS_LESEN", "args": "ARG;ITKUM", "interface": interface, "remote_host": eff_ip})
                report["powertrain_awd"]["oil_temp"] = _hr_snap_job("oil_temp", {"sgbd": motor_grp, "job": "STATUS_LESEN", "args": "ARG;ITOEL", "interface": interface, "remote_host": eff_ip})
            if gw_grp in discovered_map:
                report["battery_ibs"]["gateway_energy_mode"] = _hr_snap_job("energy_mode", {"sgbd": gw_grp, "job": "STATUS_ENERGIESPARMODE", "interface": interface, "remote_host": eff_ip})
            if kombi_grp in discovered_map:
                report["cbs"]["kombi_cbs_info"] = _hr_snap_job("cbs_info", {"sgbd": kombi_grp, "job": "CBS_INFO", "interface": interface, "remote_host": eff_ip})
                report["cbs"]["kombi_cbs_data"] = _hr_snap_job("cbs_data", {"sgbd": kombi_grp, "job": "CBS_DATEN_LESEN", "interface": interface, "remote_host": eff_ip})
            if dsc_grp in discovered_map:
                report["cbs"]["dsc_brakes"] = _hr_snap_job("dsc_brakes", {"sgbd": dsc_grp, "job": "STATUS_LESEN", "args": "ARG;CBS_BREMSE_DETAILS", "interface": interface, "remote_host": eff_ip})
            if discovered_map.get(egs_grp) == "gsaw01":
                report["powertrain_awd"]["aisin_atf_temp"] = _hr_snap_job("aisin_atf", {"sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_OIL_TEMPERATURE_LESEN", "interface": interface, "remote_host": eff_ip})
            if discovered_map.get("g_lmv") == "lmv_f45":
                report["powertrain_awd"]["haldex_clutch_stress"] = _hr_snap_job("haldex_stress", {"sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;STRS_CLUTCH", "interface": interface, "remote_host": eff_ip})
            if "g_sme" in discovered_map:
                report["powertrain_awd"]["ev_sme_prg"] = discovered_map["g_sme"]

            if snap_unres is None:
                snap_unres = _detect_unresolved_execution({
                    "battery_ibs": report["battery_ibs"],
                    "cbs": report["cbs"],
                    "powertrain_awd": report["powertrain_awd"],
                })
            active_latch_hr = arbiter.get_unresolved_operation()
            if snap_unres is not None or (active_latch_hr and active_latch_hr.get("active")):
                lt_hr = _latch_if_unresolved(
                    snap_unres or {"execution_state": "UNKNOWN", "error_code": "ERR_EXECUTION_STATE_UNKNOWN"},
                    owner="ediabas",
                    operation="vehicle_health_report_snapshot",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=verified_hr_vin,
                ) or active_latch_hr or {}
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_health_report encountered an UNKNOWN/unresolved live EDIABAS call; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": True,
                        "unresolved_operation": lt_hr,
                        "scan_status": "incomplete",
                    },
                )

            report["probed_ecus"] = hr_scan.probed_ecus
            report["responding_ecus"] = hr_scan.responding_ecus
            report["dtc_reads_ok"] = hr_scan.dtc_reads_ok
            report["dtc_reads_failed"] = hr_scan.dtc_reads_failed
            report["dtc_failed_ecus"] = hr_scan.dtc_failed_ecus
            report["dtc_scan_complete"] = hr_scan.dtc_scan_complete
            report["coverage_ratio"] = hr_scan.coverage_ratio
            report["discovered_ecus"] = discovered_map
            report["scan_status"] = hr_scan.scan_status
            report["ok"] = hr_scan.ok
            report["partial_scan"] = hr_scan.partial_scan
            report["warnings"].extend(hr_scan.warnings)
            hr_unique_vins: dict[str, list[str]] = {}
            for ecu_v_k, ecu_v_val in hr_ecu_vins.items():
                hr_unique_vins.setdefault(ecu_v_val, []).append(ecu_v_k)
            hr_vin_mismatch = len(hr_unique_vins) > 1
            if hr_ecu_vins:
                report["ecu_vins"] = hr_ecu_vins
            if hr_vin_mismatch:
                report["ok"] = False
                report["vin"] = ""
                report["vin_verified"] = False
                report["vin_mismatch"] = True
                report["conflicting_vins"] = hr_unique_vins
                report["vin_source"] = "conflicting_ecus"
                report["warnings"].append(
                    f"CROSS-ECU VIN MISMATCH detected during health report: {hr_unique_vins}. Vehicle identity is NOT verified."
                )
                if req_hr_vin_hint:
                    hint_matches_any = any(
                        (len(req_hr_vin_hint) == 17 and uv == req_hr_vin_hint)
                        or (len(req_hr_vin_hint) == 7 and uv.endswith(req_hr_vin_hint))
                        or (len(req_hr_vin_hint) not in (7, 17) and uv == req_hr_vin_hint)
                        for uv in hr_unique_vins
                    )
                    if not hint_matches_any:
                        return err_response(
                            "ERR_VIN_MISMATCH",
                            f"Health report cross-ECU VINs {sorted(hr_unique_vins)} do NOT match requested vin_hint '{req_hr_vin_hint}'.",
                            extra={"requested_vin_hint": req_hr_vin_hint, "conflicting_vins": hr_unique_vins, "enet_ip": eff_ip},
                        )
            if is_valid_vin(disc_hr_vin) and is_valid_vin(verified_hr_vin) and not hr_vin_mismatch and disc_hr_vin != verified_hr_vin:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"Health report ENET discovery VIN '{disc_hr_vin}' does NOT match ECU-verified VIN '{verified_hr_vin}'.",
                    extra={"discovered_vin": disc_hr_vin, "actual_vehicle_vin": verified_hr_vin, "enet_ip": eff_ip},
                )
            if req_hr_vin_hint and verified_hr_vin and not hr_vin_mismatch:
                hr_vin_ok = (
                    (len(req_hr_vin_hint) == 17 and verified_hr_vin == req_hr_vin_hint)
                    or (len(req_hr_vin_hint) == 7 and verified_hr_vin.endswith(req_hr_vin_hint))
                    or (len(req_hr_vin_hint) not in (7, 17) and verified_hr_vin == req_hr_vin_hint)
                )
                if not hr_vin_ok:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Health report target VIN '{verified_hr_vin}' does NOT match requested vin_hint '{req_hr_vin_hint}'.",
                        extra={"requested_vin_hint": req_hr_vin_hint, "actual_vehicle_vin": verified_hr_vin, "enet_ip": eff_ip},
                    )
            elif req_hr_vin_hint and not verified_hr_vin:
                report["vin_verified"] = False
                report["vin_source"] = "unverified_hint"
                report["warnings"].append(
                    f"Vehicle VIN was NOT verified by any responding ECU; caller-supplied vin_hint '{req_hr_vin_hint}' is UNVERIFIED and not attributed as vehicle VIN."
                )
            if report["ok"] and not hr_vin_mismatch:
                if not model_filter.strip():
                    # Recompute eff_model_filter from the verified live VIN (or clear if VIN missing/changed from prior car)
                    prev_vin_u = str(ctx_prev.get("vin") or "").strip().upper()
                    if verified_hr_vin and is_valid_vin(verified_hr_vin):
                        vd_hr = ista_kb.decode_vin_offline(verified_hr_vin)
                        ch_hr = str((vd_hr.get("type_code_info") or {}).get("chassis") or "").split()
                        if ch_hr:
                            eff_model_filter = ch_hr[0].strip()
                        elif verified_hr_vin != prev_vin_u:
                            eff_model_filter = ""
                    else:
                        eff_model_filter = ""
                hr_plat = resolve_bmw_platform(eff_model_filter) if eff_model_filter else {}
                prev_hr_ctx = arbiter.get_fresh_context(vin=verified_hr_vin) if verified_hr_vin else None
                prev_hr_egs = bool(
                    prev_hr_ctx
                    and (
                        prev_hr_ctx.get("has_egs") is True
                        or any(k in (prev_hr_ctx.get("discovered_ecus") or {}) for k in ("g_egs", "d_egs"))
                    )
                )
                if arch == "MOTORRAD":
                    hr_has_egs: bool | None = False
                elif any(k in discovered_map for k in ("g_egs", "d_egs")):
                    hr_has_egs = True
                elif prev_hr_egs:
                    hr_has_egs = True
                else:
                    # Never infer manual transmission (has_egs=False) from IFH-0009 alone
                    hr_has_egs = None
                arbiter.record_vehicle_context(
                    vin=verified_hr_vin, interface=interface, target_ip=eff_ip,
                    voltage_v=volt_v, rpm=rpm, vehicle_speed_kmh=hr_speed_kmh,
                    voltage_measured_mono=volt_measured_mono,
                    rpm_measured_mono=rpm_measured_mono,
                    speed_measured_mono=hr_speed_measured_mono,
                    series=str(hr_plat.get("series") or ""),
                    mainseries=str(hr_plat.get("mainseries") or ""),
                    architecture=arch,
                    discovered_ecus=discovered_map,
                    has_egs=hr_has_egs,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    # Do NOT wipe fresh vehicle_speed_kmh / gear_position captured by vehicle_connect on the same VIN,
                    # BUT DO invalidate stale voltage_v/rpm if our live probes failed or saw a dual-DME contradiction!
                    clear_missing_telemetry=False,
                    clear_missing_voltage=True,
                    clear_missing_rpm=True,
                )

        if include_psdz_ecu_health and not is_eseries and interface.strip().upper() not in _DCAN_INTERFACES:
            if not eff_ip:
                report["warnings"].append(
                    "PSdZ live ECU health was requested (include_psdz_ecu_health=True) but gateway IP (enet_ip) could not be resolved; skipped."
                )
            else:
                eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=report["vin"], psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
                hr_psdz = orch.execute_readonly(
                    owner="esys",
                    operation="health_report_psdz",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=report["vin"],
                    use_esys_server=False,
                    fn=lambda: esys_java.call(
                        "live_ecu_health",
                        _build_psdz_live_params(
                            interface=interface,
                            enet_ip=eff_ip,
                            project=eff_proj,
                            vehicle_info=eff_vinfo,
                            vin=report["vin"] if is_valid_vin(report["vin"]) else "",
                            omit_empty_vin=True,
                        ),
                        timeout_s=120.0,
                    ),
                )
                report["psdz_ecu_health"] = hr_psdz
                if isinstance(hr_psdz, dict) and (hr_psdz.get("bus_latched_unresolved") or _detect_unresolved_execution(hr_psdz) is not None):
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        "vehicle_health_report aborted because PSdZ live_ecu_health ended in UNKNOWN/timeout state; bus latched safely.",
                        extra={
                            "execution_state": "UNKNOWN",
                            "bus_latched_unresolved": bool(hr_psdz.get("bus_latched_unresolved", True)),
                            "unresolved_operation": hr_psdz.get("unresolved_operation"),
                            "psdz_ecu_health": hr_psdz,
                        },
                    )

        if is_valid_vin(report["vin"]):
            report["vin_decode"] = ista_kb.decode_vin_offline(report["vin"])

        # Export Markdown + JSON report to exports_dir (always sanitized filename; preserve each format independently, #580, #581)
        export_status: dict[str, str] = {}
        try:
            cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
        except OSError as mk_exc:
            report["warnings"].append(f"Exports directory creation failed: {mk_exc}")
        tag = unique_tag()
        vin_slug = safe_filename_slug(report["vin"] or "UNKNOWN_VIN")
        json_p = cfg.paths.exports_dir / f"health_report_{vin_slug}_{tag}.json"
        md_p = cfg.paths.exports_dir / f"health_report_{vin_slug}_{tag}.md"
        try:
            json_p.write_text(_json(report), encoding="utf-8")
            report["export_json_path"] = str(json_p)
            export_status["json"] = "ok"
        except OSError as j_exc:
            export_status["json"] = f"error: {j_exc}"
            report["export_json_error"] = str(j_exc)
            report["warnings"].append(f"JSON health report export failed: {j_exc}")

        vin_display = (
            report["vin"]
            if report.get("vin_verified") and report.get("vin")
            else (f"UNVERIFIED (hint: {report['vin_hint']})" if report.get("vin_hint") else "UNKNOWN_VIN")
        )
        md_lines = [
            f"# BMW Vehicle Health Report — {vin_display}",
            f"- **Timestamp (UTC):** {report['created_utc']}",
            f"- **VIN Verified by ECU:** `{report.get('vin_verified', False)}` (`{report.get('vin_source', 'none')}`)",
            f"- **Interface / IP:** `{interface}` / `{eff_ip or 'auto'}`",
            f"- **KL30 Voltage:** {report.get('voltage_v')} V | **Engine RPM:** {report.get('rpm')}",
            f"- **Scan Status:** `{report.get('scan_status', 'unknown')}` (coverage: {float(report.get('coverage_ratio') or 0.0):.1%}, complete: `{report.get('dtc_scan_complete', False)}`)",
            f"- **Responding ECUs:** {report.get('responding_ecus', 0)} / {report.get('probed_ecus', len(targets))} | **DTC Reads OK / Failed:** {report.get('dtc_reads_ok', 0)} / {report.get('dtc_reads_failed', 0)}",
            f"- **Total Faults Found:** {len(report['faults_summary'])}",
            "",
            "## Active / Stored Faults (DTCs)",
        ]
        if not report["faults_summary"]:
            if report.get("dtc_reads_ok", 0) == 0:
                md_lines.append("- DTC scan FAILED on all responding ECUs — fault status UNKNOWN (do NOT assume zero faults).")
            elif report.get("dtc_reads_failed", 0) > 0:
                md_lines.append(
                    f"- No faults recorded on {report['dtc_reads_ok']} ECU(s), BUT FS_LESEN failed on {report['dtc_reads_failed']} ECU(s): {report.get('dtc_failed_ecus')} (INCOMPLETE scan)."
                )
            elif not report.get("dtc_scan_complete"):
                md_lines.append(
                    f"- No faults recorded on {report['dtc_reads_ok']} scanned ECU(s), BUT scan was INCOMPLETE (`scan_status={report.get('scan_status')}`); unprobed ECUs could still hold faults."
                )
            else:
                md_lines.append("- No faults recorded across responding ECUs.")
        else:
            for f in report["faults_summary"]:
                kb_titles = "; ".join(k["title"] for k in (f.get("ista_kb_top") or []) if isinstance(k, dict) and k.get("title"))
                code_disp = (
                    f"UNPARSED({f.get('raw_code') or 'unknown'})"
                    if f.get("unparsed_dtc")
                    else f"0x{f.get('fault_hex') or ''}"
                )
                md_lines.append(f"- **`{f.get('sgbd', '')}` `{code_disp}`**: {f.get('ecu_text', '')} ({f.get('status', '')}) — ISTA KB: {kb_titles or 'n/a'}")
            if report.get("dtc_reads_failed", 0) > 0:
                md_lines.append(f"- **WARNING:** FS_LESEN failed on {report['dtc_reads_failed']} additional ECU(s): {report.get('dtc_failed_ecus')}.")
            # Always disclose partial/incomplete ECU scan in Markdown even when DTCs were found (#579)
            if report.get("partial_scan") or not report.get("dtc_scan_complete") or report.get("scan_status") != "complete":
                md_lines.append(
                    f"- **WARNING (INCOMPLETE SCAN):** `scan_status={report.get('scan_status')}`, "
                    f"responding={report.get('responding_ecus', 0)}/{report.get('probed_ecus', len(targets))} "
                    f"(coverage={float(report.get('coverage_ratio') or 0.0):.1%}); non-responding/unprobed ECUs could still hold faults."
                )
        if report.get("warnings"):
            md_lines.extend(["", "## Warnings"])
            for w_item in report["warnings"]:
                md_lines.append(f"- **WARNING:** {w_item}")
        try:
            md_p.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
            report["export_md_path"] = str(md_p)
            export_status["markdown"] = "ok"
        except OSError as md_exc:
            export_status["markdown"] = f"error: {md_exc}"
            report["export_md_error"] = str(md_exc)
            report["warnings"].append(f"Markdown health report export failed: {md_exc}")
        report["export_status"] = export_status
        if ui_bus is not None:
            rec_fn = getattr(ui_bus, "record_health_snapshot", None)
            if callable(rec_fn):
                rec_fn(report)
        try:
            safety.write_audit("vehicle_health_report", {"vin": vin_slug, "ok": report["ok"], "fault_count": len(report["faults_summary"])})
        except OSError as audit_exc:
            report["audit_warning"] = f"Audit log write failed (health reports preserved): {audit_exc}"
            report["warnings"].append(report["audit_warning"])
        return _bounded(report, prefix="health_report")

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_pre_purchase_audit(
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        vin_hint: str = "",
        series_hint: str = "",
        include_psdz_forensics: bool = True,
        project: str = "",
        vehicle_info: str = "",
    ) -> str:
        """One-shot 100% read-only Used BMW Pre-Purchase & Anti-Tamper Forensic Audit: cross-ECU VIN consistency check, KOMBI/GWSZ/EGS odometer vs Diesel DDE operating hours plausibility, ACSM EDR crash data, BDC battery pre-damage history, per-ECU flash/programming counters (tuned DME or swapped ECU detection), ZF 8HP clutch adaptations, Diesel DPF/SCR & EV HV SoH snapshot, saved as Markdown + JSON."""
        try:
            eff_ip, resolved_com, transport_notes = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        req_hr_vin_hint = _normalize_ecu_vin(vin_hint)
        disc_hr_vin = ""
        if interface.strip().upper() in ("ENET", "ETHERNET", "DOIP") and not eff_ip:
            disc = ista_net.call("enet_discover", {"timeout_ms": 1200}, timeout_s=10.0)
            eff_ip, disc_hr_vin, sel_err = _select_discovered_enet_vehicle(
                disc.get("vehicles") or [], vin_hint=req_hr_vin_hint, discovery=disc
            )
            if sel_err is not None:
                return sel_err
            if not vin_hint and disc_hr_vin:
                vin_hint = disc_hr_vin

        if not eff_ip and interface.strip().upper() not in _DCAN_INTERFACES:
            _, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin_hint, enet_ip=eff_ip, interface=interface)

        ctx_prev = _fresh_vehicle_ctx(arbiter, vin_hint)
        inferred_arch = _infer_vehicle_architecture(
            series_hint=series_hint,
            vin_hint=vin_hint,
            ctx_prev=ctx_prev,
            interface=interface,
            target=eff_ip,
        )
        audit: dict[str, Any] = {
            "ok": False,
            "read_only": True,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "interface": interface,
            "enet_ip": eff_ip if not resolved_com else "",
            "com_port": resolved_com,
            "transport_notes": transport_notes,
            "architecture": inferred_arch or "UNKNOWN",
            "vin": "",
            "vin_hint": vin_hint.strip().upper(),
            "vin_verified": False,
            "vin_decode": {},
            "ecu_vins": {},
            "odometer_sources": {},
            "operating_hours": None,
            "implied_avg_speed_kmh": None,
            "acsm_edr_crash_records": [],
            "battery_predamage_history": None,
            "powertrain_wear": {},
            "dtc_counts_by_ecu": {},
            "psdz_forensics": None,
            "red_flags": [],
            "warnings": [],
            "verdict": "INCOMPLETE",
        }

        def _has_ediabas_data_payload(sets_obj: Any) -> bool:
            """Returns True only if EDIABAS sets contain at least one non-header/non-metadata/non-telegram data field."""
            if not isinstance(sets_obj, list) or not sets_obj:
                return False
            header_only_keys = {
                "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SGBD_VERSION", "ORIGIN", "ID", "TABELLE", "SAETZE", "SET", "OBJECT",
            }
            meta_suffixes = ("_EINH", "_UNIT", "_INFO", "_NAME", "_BEZ", "_VERSION")
            data_rows = sets_obj[1:] if len(sets_obj) > 1 else sets_obj
            for row in data_rows:
                if not isinstance(row, dict):
                    continue
                for k, v in row.items():
                    ku = str(k).upper()
                    if ku.startswith("_") or ku in header_only_keys or ku.endswith(meta_suffixes):
                        continue
                    if v not in (None, ""):
                        return True
            return False

        def _is_populated_edr(sets_obj: Any) -> bool:
            """Returns True when an ACSM EDR slot carries non-zero/non-0xFF crash data (strictly ignoring raw _REQUEST/_RESPONSE telegrams)."""
            if not isinstance(sets_obj, list):
                return False
            data_rows = sets_obj[1:] if len(sets_obj) > 1 else sets_obj
            for row in data_rows:
                if not isinstance(row, dict):
                    continue
                for k, v in row.items():
                    ku = str(k).upper()
                    if (
                        ku.startswith("_")
                        or ku in ("JOB_STATUS", "VARIANTE", "ECU_SGBD", "SGBD_VERSION", "ORIGIN", "ID", "TABELLE", "SAETZE", "SET", "OBJECT")
                        or ku.endswith(("_EINH", "_INFO", "_TEXT", "_UNIT", "_NAME", "_BEZ", "_ID", "_VERSION"))
                    ):
                        continue
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and v not in (0, 255, 65535, 0xFFFFFFFF):
                        return True
                    if isinstance(v, str):
                        s_v = v.strip()
                        if not s_v:
                            continue
                        if not re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]+(?:[\s:,-]+(?:0[xX])?[0-9A-Fa-f]+)*", s_v):
                            continue
                        raw_toks = [t for t in re.split(r"[\s:,-]+", s_v) if t]
                        for tok in raw_toks:
                            t_hx = tok[2:] if tok.lower().startswith("0x") else tok
                            if not t_hx:
                                continue
                            if len(t_hx) % 2 == 1:
                                t_hx = "0" + t_hx
                            if not all(t_hx[i : i + 2].upper() in ("00", "FF") for i in range(0, len(t_hx), 2)):
                                return True
            return False

        is_eseries = False
        is_motorrad = False
        vb = AuditVerdictBuilder(
            required_checks=(
                "cross_ecu_vin_consistency",
                "engine_ecu_responded",
                "dtc_read_complete",
                "zero_stored_dtcs",
                "odometer_available",
                "cross_ecu_odometer_match",
                "cross_ecu_coverage",
            )
        )
        with _ediabas_bus_lease("ediabas", "vehicle_pre_purchase_audit", interface=interface, target_ip=eff_ip, vin=vin_hint):
            def _aud_job(op_tag: str, params: dict[str, Any]) -> dict[str, Any]:
                r = ista_net.call("ediabas_job", params)
                lt = _latch_if_unresolved(
                    r,
                    owner="ediabas",
                    operation=f"pre_purchase_{op_tag}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=audit.get("vin") or (vin_hint if is_valid_vin(vin_hint) else ""),
                )
                if lt is not None:
                    raise _UnresolvedExecutionAbort(r if isinstance(r, dict) else {"raw": r}, lt, f"pre_purchase_{op_tag}")
                return r

            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_init = _latch_if_unresolved(init_res, owner="ediabas", operation="pre_purchase_init", default_proc="BmwIstaBridge.exe")
            if lt_init is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "Pre-purchase audit aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_init.get("persisted")), "unresolved_operation": lt_init, "init": init_res},
                )
            if not init_res.get("ok"):
                return err_response("ERR_EDIABAS_FAULT", f"EDIABAS init failed: {init_res.get('error_text')}", extra={"init": init_res})

            # Decoupled architecture resolution: if caller passed no explicit series_hint/vin_hint, probe live bus
            # first (falling back to cached inferred_arch only if no functional PRG responds) so swapping cars on
            # the same IP/COM port never inherits the wrong architecture!
            explicit_arch_hint = inferred_arch if (series_hint.strip() or is_valid_vin(vin_hint)) else ""
            resolved_arch = _probe_live_architecture(
                interface=interface,
                target=eff_ip,
                hint_arch=explicit_arch_hint,
                fallback_arch=inferred_arch or "BN2020_F_G_I",
            )
            audit["architecture"] = resolved_arch
            is_eseries = resolved_arch == "BN2000_E_SERIES"
            is_motorrad = resolved_arch == "MOTORRAD"
            gw_grp = "d_cas" if is_eseries else ("g_mrzgw" if is_motorrad else "g_cas")
            motor_grp = "d_motor" if is_eseries else ("g_mrmot" if is_motorrad else "g_motor")
            kombi_grp = "d_kombi" if is_eseries else ("g_mrkomb" if is_motorrad else "g_kombi")
            egs_grp = "d_egs" if is_eseries else "g_egs"
            dsc_grp = "d_dsc" if is_eseries else ("g_mrabs" if is_motorrad else "g_dsc")
            airbag_grp = "d_sim" if is_eseries else "g_airbag"

            # 1. Cross-ECU IDENT, VIN & DTC counts via unified EdiabasScanner + canonical powertrain expansion (dual-DME & dual-EV!)
            if is_motorrad:
                base_groups = ["g_mrzgw", "g_mrmot", "g_mrkomb", "g_mrabs", "g_mrbco", "g_mrsme"]
            else:
                base_groups = [gw_grp, motor_grp, kombi_grp, egs_grp, dsc_grp, airbag_grp]
                if not is_eseries:
                    # Include g_zgw so SP21/SP25 BCP_SP21 (0x10) gateways are probed alongside F/G g_cas (0x40)
                    base_groups.insert(1, "g_zgw")
                    base_groups.append("g_mmi")
            core_groups = expand_powertrain_groups(base_groups, is_eseries=is_eseries, is_motorrad=is_motorrad)
            discovered_prgs: dict[str, str] = {}
            verified_audit_vin = ""

            def _aud_on_ident(grp: str, real_prg: str, ident: dict[str, Any]) -> dict[str, Any] | None:
                nonlocal verified_audit_vin
                eff_prg = real_prg or grp
                discovered_prgs[grp] = eff_prg
                ecu_vin = _extract_ecu_vin_from_result(ident)
                if not is_valid_vin(ecu_vin):
                    short_fallback = ecu_vin if len(ecu_vin) == 7 else ""
                    for vj in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN"):
                        vr = _aud_job(f"vin_{grp}_{vj}", {"sgbd": grp, "job": vj, "interface": interface, "remote_host": eff_ip})
                        if not isinstance(vr, dict) or not vr.get("ok"):
                            continue
                        cand = _extract_ecu_vin_from_result(vr)
                        if not cand or len(set(cand)) <= 1:
                            continue
                        if is_valid_vin(cand):
                            ecu_vin = cand
                            break
                        if len(cand) == 7 and not short_fallback:
                            short_fallback = cand
                    if not is_valid_vin(ecu_vin) and short_fallback:
                        ecu_vin = short_fallback
                if ecu_vin:
                    aud_vin_key = f"{grp}({eff_prg})"
                    if aud_vin_key in audit["ecu_vins"] and audit["ecu_vins"][aud_vin_key] != ecu_vin:
                        sfx = 2
                        while f"{aud_vin_key}#{sfx}" in audit["ecu_vins"]:
                            sfx += 1
                        aud_vin_key = f"{aud_vin_key}#{sfx}"
                    audit["ecu_vins"][aud_vin_key] = ecu_vin
                    if is_valid_vin(ecu_vin) and not verified_audit_vin:
                        verified_audit_vin = ecu_vin
                        audit["vin"] = ecu_vin
                        audit["vin_verified"] = True
                return {"eff_prg": eff_prg}

            try:
                aud_scanner = orch.make_scanner(owner="ediabas", vin_hint=audit.get("vin") or vin_hint)
                aud_scan = aud_scanner.scan_ecus(
                    core_groups,
                    interface=interface,
                    remote_host=eff_ip,
                    op_prefix="pre_purchase",
                    init_first=False,
                    run_ident=True,
                    read_dtcs=True,
                    include_freeze_frames=False,
                    decode_prg_dtcs=False,
                    decode_kb_dtcs=False,
                    on_ident_hook=_aud_on_ident,
                )
                responding = aud_scan.responding_ecus
                dtc_reads_ok = aud_scan.dtc_reads_ok
                dtc_reads_failed = aud_scan.dtc_reads_failed
                dtc_failed_ecus: list[str] = []
                for e in aud_scan.ecus:
                    if not e.responding:
                        continue
                    eff_prg = str(e.extra.get("eff_prg") or e.sgbd or e.group)
                    ecu_key = f"{e.group}({eff_prg})"
                    fault_codes: list[str] = []
                    for f in e.faults:
                        if f.get("fault_hex"):
                            fault_codes.append(str(f["fault_hex"]))
                        elif f.get("unparsed_dtc"):
                            raw_c = str(f.get("raw_code") or "").strip()
                            fault_codes.append(f"UNPARSED:{raw_c}" if raw_c else "UNPARSED")
                    if not e.dtc_read_ok:
                        dtc_failed_ecus.append(ecu_key)
                        audit.setdefault("dtc_read_errors", {})[ecu_key] = e.dtc_read_error or "FS_LESEN failed"
                        # Preserve any DTCs decoded from a partial ECU read (#506)
                        if fault_codes:
                            audit.setdefault("dtc_codes_by_ecu", {})[ecu_key] = fault_codes
                            if e.group == airbag_grp:
                                vb.warn(
                                    "acsm_fault_memory",
                                    f"ACSM/Airbag ({eff_prg}) has {len(fault_codes)} stored fault(s) from partial read ({fault_codes[:5]}) — inspect crash/restraint history.",
                                )
                        continue
                    audit["dtc_counts_by_ecu"][ecu_key] = len(fault_codes)
                    if fault_codes:
                        audit.setdefault("dtc_codes_by_ecu", {})[ecu_key] = fault_codes
                    if e.group == airbag_grp and fault_codes:
                        vb.warn(
                            "acsm_fault_memory",
                            f"ACSM/Airbag ({eff_prg}) has {len(fault_codes)} stored fault(s) ({fault_codes[:5]}) — inspect crash/restraint history.",
                        )

                # 2. Cross-ECU VIN consistency check (fail-closed via AuditVerdictBuilder):
                unique_vin17: dict[str, list[str]] = {}
                unique_vin7: dict[str, list[str]] = {}
                short_vin_ecus: list[str] = []
                invalid_vin_ecus: list[str] = []
                for ecu_lbl, v_val in audit["ecu_vins"].items():
                    vc = (v_val or "").strip().upper()
                    if not vc or len(set(vc)) <= 1 or set(vc) <= set("0FXY* "):
                        continue
                    if is_valid_vin(vc):
                        unique_vin17.setdefault(vc, []).append(ecu_lbl)
                    elif len(vc) == 17:
                        invalid_vin_ecus.append(f"{ecu_lbl}={vc}")
                        continue
                    elif len(vc) == 7:
                        short_vin_ecus.append(f"{ecu_lbl}={vc}")
                    v7 = vc[-7:] if len(vc) >= 7 else vc
                    if v7 and len(set(v7)) > 1 and not set(v7) <= set("0FXY* "):
                        unique_vin7.setdefault(v7, []).append(ecu_lbl)
                if invalid_vin_ecus:
                    vb.warn(
                        "vin_format_valid",
                        f"Malformed 17-character VIN string(s) returned by {invalid_vin_ecus} (failed strict BMW VIN validation — e.g. illegal I/O/Q characters).",
                    )
                if len(unique_vin17) > 1:
                    vb.fail("cross_ecu_vin_consistency", f"CROSS-ECU FULL 17-CHAR VIN MISMATCH detected across modules: {unique_vin17}")
                elif len(unique_vin7) > 1:
                    vb.fail("cross_ecu_vin_consistency", f"CROSS-ECU VIN MISMATCH detected across modules: {unique_vin7}")
                elif not unique_vin17 and not unique_vin7:
                    vb.unavailable("cross_ecu_vin_consistency", "No valid VIN returned by any responding ECU.")
                else:
                    vb.ok("cross_ecu_vin_consistency", "Cross-ECU VIN strings consistent.")
                if short_vin_ecus and unique_vin17:
                    vb.warn(
                        "vin_short_suffix_only",
                        f"Short 7-char VIN returned by {short_vin_ecus} (only suffix verified; full 17-char prefix unverified on those modules).",
                    )

                # 3. Odometer, operating hours & BDC history
                vb.add_required(
                    "cross_ecu_vin_consistency",
                    "engine_ecu_responded",
                    "dtc_read_complete",
                    "zero_stored_dtcs",
                    "odometer_available",
                    "cross_ecu_odometer_match",
                    "cross_ecu_coverage",
                )
                eff_gw_grp = (
                    gw_grp
                    if gw_grp in discovered_prgs
                    else ("g_zgw" if (not is_eseries and not is_motorrad and "g_zgw" in discovered_prgs) else gw_grp)
                )
                if not is_motorrad and not is_eseries:
                    vb.add_required("core_chassis_ecus_present")
                if not is_eseries and not is_motorrad:
                    if eff_gw_grp in discovered_prgs:
                        gw_prg_hist = str(discovered_prgs[eff_gw_grp] or "").lower()
                        if gw_prg_hist in ("", eff_gw_grp.lower()) or gw_prg_hist.startswith(("bdc", "bcp")):
                            vb.add_required("bdc_battery_predamage_history")
                            bdc_hist = _aud_job(
                                "bdc_battery_history",
                                {"sgbd": eff_gw_grp, "job": "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE", "interface": interface, "remote_host": eff_ip},
                            )
                            audit["battery_predamage_history"] = bdc_hist
                            if not bdc_hist.get("ok") or not _has_ediabas_data_payload(bdc_hist.get("sets")):
                                vb.unavailable(
                                    "bdc_battery_predamage_history",
                                    f"Gateway/BDC ({eff_gw_grp}) battery pre-damage history (STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE) read failed or returned empty payload "
                                    f"({bdc_hist.get('error_text') or bdc_hist.get('error') or 'empty payload'}); battery deep-discharge/abuse history could NOT be verified.",
                                )
                            else:
                                vb.ok("bdc_battery_predamage_history", "Gateway/BDC battery pre-damage history read.")
                        else:
                            audit["battery_predamage_history"] = {
                                "supported": False,
                                "sgbd": gw_prg_hist,
                                "note": f"Gateway PRG '{gw_prg_hist}' (CAS4/FEM/ZGW) does not implement BDC/BCP STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE; check skipped.",
                            }
                    elif responding > 0:
                        vb.add_required("bdc_battery_predamage_history")
                        vb.unavailable(
                            "bdc_battery_predamage_history",
                            f"Gateway/BDC module ({gw_grp}/g_zgw) did not respond to IDENT; battery pre-damage history could NOT be verified.",
                        )
                if egs_grp in discovered_prgs:
                    egs_prg = discovered_prgs[egs_grp]
                    if egs_prg.startswith(("gsb", "gsz")):
                        egs_km = _aud_job("egs_km", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": "ARG;KILOMETERSTAND_WERT", "interface": interface, "remote_host": eff_ip})
                        km_v = extract_numeric_value(egs_km, ("KILOMETER", "KM", "WEGSTRECKE", "WERT"))
                        if km_v is not None and 0 < km_v < 2_000_000:
                            audit["odometer_sources"]["egs_zf8hp_km"] = km_v
                        audit["powertrain_wear"]["zf8hp_clutch_adapt_1"] = _aud_job("egs_fla1", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_1", "interface": interface, "remote_host": eff_ip})
                        audit["powertrain_wear"]["zf8hp_clutch_adapt_2"] = _aud_job("egs_fla2", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_2", "interface": interface, "remote_host": eff_ip})
                if kombi_grp in discovered_prgs:
                    k_prg = discovered_prgs[kombi_grp]
                    for k_job, k_args in (
                        ("STATUS_LESEN", "ARG;GWSZ_ANZEIGE_WERT"),
                        ("STATUS_LESEN", "ARG;KM_STAND"),
                        ("STATUS_GWSZ_ANZEIGE", ""),
                        ("STATUS_LESEN", "ARG;KILOMETERSTAND"),
                    ):
                        k_km = _aud_job(f"kombi_km_{k_job}", {"sgbd": k_prg, "job": k_job, "args": k_args, "interface": interface, "remote_host": eff_ip})
                        if k_km.get("ok"):
                            km_k = extract_numeric_value(k_km, ("GWSZ_ANZEIGE_WERT", "GWSZ_WERT", "GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_k is not None and 0 < km_k < 2_000_000:
                                audit["odometer_sources"]["kombi_km"] = km_k
                                break
                if eff_gw_grp in discovered_prgs:
                    gw_prg_o = discovered_prgs[eff_gw_grp]
                    for gw_job, gw_args in (
                        ("STATUS_LESEN", "ARG;KILOMETERSTAND"),
                        ("STATUS_LESEN", "ARG;KM_STAND"),
                        ("STATUS_KILOMETERSTAND", ""),
                        ("STATUS_ABSOLUTER_GWSZ", ""),
                    ):
                        gw_km = _aud_job(f"bdc_km_{gw_job}", {"sgbd": gw_prg_o, "job": gw_job, "args": gw_args, "interface": interface, "remote_host": eff_ip})
                        if gw_km.get("ok"):
                            km_gw = extract_numeric_value(gw_km, ("GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_gw is not None and 0 < km_gw < 2_000_000:
                                audit["odometer_sources"]["bdc_km"] = km_gw
                                break
                if motor_grp in discovered_prgs:
                    m_prg = discovered_prgs[motor_grp]
                    if m_prg.startswith("dde") or bool(re.match(r"^d[4-9]\d", m_prg)):
                        op_h = _aud_job("dde_hours", {"sgbd": m_prg, "job": "STATUS_BETRIEBSSTUNDENZAEHLER", "interface": interface, "remote_host": eff_ip})
                        hrs_v = extract_numeric_value(op_h, ("BETRIEBSSTUNDEN", "STUNDEN", "ZEIT", "WERT"))
                        if not op_h.get("ok") or hrs_v is None or hrs_v <= 0:
                            vb.unavailable(
                                "dde_operating_hours",
                                f"Diesel DDE ({m_prg}) operating hours (STATUS_BETRIEBSSTUNDENZAEHLER) could not be read or returned no positive value; "
                                "mileage-vs-hours plausibility check could NOT be verified.",
                            )
                        else:
                            unit_raw = str(
                                extract_first_value(op_h, ("BETRIEBSSTUNDENZAEHLER_EINH", "BETRIEBSSTUNDEN_EINH", "EINH", "UNIT"), include_metadata=True) or ""
                            ).strip().lower()
                            if unit_raw in ("s", "sec", "sec.", "sek", "sek.", "sekunden", "seconds"):
                                audit["operating_hours"] = round(hrs_v / 3600.0, 1)
                                vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
                            elif unit_raw in ("min", "min.", "minuten", "minutes"):
                                audit["operating_hours"] = round(hrs_v / 60.0, 1)
                                vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
                            elif unit_raw in ("h", "std", "std.", "stunden", "hours"):
                                audit["operating_hours"] = round(hrs_v, 1)
                                vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
                            else:
                                audit["operating_hours_raw"] = hrs_v
                                audit["operating_hours_unit"] = unit_raw or "unknown"
                                vb.unavailable(
                                    "dde_operating_hours",
                                    f"DDE ({m_prg}) returned operating time raw={hrs_v} without a recognized unit ('{unit_raw or 'missing'}'); "
                                    "skipping operating_hours conversion to avoid seconds/hours misinterpretation.",
                                )
                        audit["powertrain_wear"]["diesel_dpf_regen"] = _aud_job("dde_dpf", {"sgbd": m_prg, "job": "STATUS_REGENERATION_CSF", "interface": interface, "remote_host": eff_ip})
                        audit["powertrain_wear"]["diesel_scr_stats"] = _aud_job("dde_scr", {"sgbd": m_prg, "job": "FASTA_SCR_STATISTIK_LESEN", "interface": interface, "remote_host": eff_ip})
                if not is_motorrad:
                    if airbag_grp in discovered_prgs:
                        if not is_eseries:
                            ab_prg = str(discovered_prgs[airbag_grp] or "").lower()
                            if ab_prg in ("", airbag_grp.lower()) or bool(re.match(r"^acsm(?:4i|[56](?:$|\D))", ab_prg)):
                                vb.add_required("acsm_edr_crash_check")
                                edr_errors: list[str] = []
                                edr_sgbd = ab_prg or airbag_grp
                                for edr_idx in (1, 2):
                                    edr_r = _aud_job(f"acsm_edr_{edr_idx}", {"sgbd": edr_sgbd, "job": f"STATUS_EDR_READ_PUBLIC_DATA_{edr_idx}", "interface": interface, "remote_host": eff_ip})
                                    if not edr_r.get("ok"):
                                        edr_errors.append(f"slot_{edr_idx}: {edr_r.get('error_text') or edr_r.get('error') or 'read failed'}")
                                    elif not _has_ediabas_data_payload(edr_r.get("sets")):
                                        edr_errors.append(f"slot_{edr_idx}: empty/header-only EDR payload")
                                    elif _is_populated_edr(edr_r.get("sets")):
                                        audit["acsm_edr_crash_records"].append({"record": edr_idx, "sets": edr_r.get("sets")})
                                if edr_errors:
                                    audit["acsm_edr_read_errors"] = edr_errors
                                    vb.unavailable(
                                        "acsm_edr_crash_check",
                                        f"ACSM EDR crash recorder read failed on {len(edr_errors)}/2 slot(s) ({ab_prg}: {edr_errors}); crash history could NOT be fully verified.",
                                    )
                                elif audit["acsm_edr_crash_records"]:
                                    vb.fail(
                                        "acsm_edr_crash_check",
                                        f"ACSM EDR CRASH DATA PRESENT: {len(audit['acsm_edr_crash_records'])} populated Event Data Recorder slot(s) found on {ab_prg}!",
                                    )
                                else:
                                    vb.ok("acsm_edr_crash_check", "ACSM EDR crash recorder slots clean.")
                            else:
                                audit["acsm_edr_info"] = {
                                    "supported": False,
                                    "sgbd": ab_prg,
                                    "note": f"Airbag PRG '{ab_prg}' does not implement STATUS_EDR_READ_PUBLIC_DATA_1/2 (available on acsm4i/acsm5/acsm6+); EDR check skipped.",
                                }
                    elif responding > 0 and not is_eseries:
                        vb.add_required("acsm_edr_crash_check")
                        vb.unavailable(
                            "acsm_edr_crash_check",
                            f"ACSM/Airbag module ({airbag_grp}) did not respond to IDENT; restraint faults and EDR crash history could NOT be verified.",
                        )
                sme_key = "g_mrsme" if ("g_mrsme" in discovered_prgs and "g_sme" not in discovered_prgs) else "g_sme"
                if sme_key in discovered_prgs:
                    sme_prg = discovered_prgs[sme_key]
                    sme_low = sme_prg.lower()
                    if sme_low == "sme_i1":
                        soh_args: tuple[str, ...] = ("ARG;ALTERUNG_KAPAZITAET_TS", "ARG;ALTERUNG_KAPAZITAET")
                        iso_args: tuple[str, ...] = ("ARG;ISOLATION", "ARG;ISOLATIONSWIDERSTAND")
                    elif sme_low.startswith("hvs"):
                        soh_args = ("ARG;ALTERUNG_KAPAZITAET_HVS", "ARG;ALTERUNG_EL_KAPAZITAET_HVS", "ARG;ALTERUNG_KAPAZITAET")
                        iso_args = ("ARG;ISOLATIONSWIDERSTAND_G2X", "ARG;ISOLATIONSWIDERSTAND", "ARG;ISOLATION")
                    else:
                        soh_args = ("ARG;ALTERUNG_KAPAZITAET", "ARG;ALTERUNG_KAPAZITAET_HVS", "ARG;ALTERUNG_KAPAZITAET_TS")
                        iso_args = ("ARG;ISOLATIONSWIDERSTAND", "ARG;ISOLATIONSWIDERSTAND_G2X", "ARG;ISOLATION")
                    ev_soh: dict[str, Any] = {"ok": False, "error": "no SoH probe executed"}
                    for s_arg in soh_args:
                        ev_soh = _aud_job("ev_hv_soh", {"sgbd": sme_prg, "job": "STATUS_LESEN", "args": s_arg, "interface": interface, "remote_host": eff_ip})
                        if ev_soh.get("ok") and _has_ediabas_data_payload(ev_soh.get("sets")):
                            break
                    ev_iso: dict[str, Any] = {"ok": False, "error": "no isolation probe executed"}
                    for i_arg in iso_args:
                        ev_iso = _aud_job("ev_hv_iso", {"sgbd": sme_prg, "job": "STATUS_LESEN", "args": i_arg, "interface": interface, "remote_host": eff_ip})
                        if ev_iso.get("ok") and _has_ediabas_data_payload(ev_iso.get("sets")):
                            break
                    audit["powertrain_wear"]["ev_hv_soh"] = ev_soh
                    audit["powertrain_wear"]["ev_hv_isolation"] = ev_iso
                    if not ev_soh.get("ok") or not _has_ediabas_data_payload(ev_soh.get("sets")):
                        vb.unavailable(
                            "ev_hv_soh",
                            f"EV/PHEV HV battery ({sme_prg}) State-of-Health (SoH) read failed or returned empty payload "
                            f"({ev_soh.get('error_text') or ev_soh.get('error') or 'empty payload'}); traction battery degradation could NOT be verified.",
                        )
                    else:
                        vb.ok("ev_hv_soh", "EV/PHEV HV battery SoH read.")
                    if not ev_iso.get("ok") or not _has_ediabas_data_payload(ev_iso.get("sets")):
                        vb.unavailable(
                            "ev_hv_isolation",
                            f"EV/PHEV HV battery ({sme_prg}) isolation resistance read failed or returned empty payload "
                            f"({ev_iso.get('error_text') or ev_iso.get('error') or 'empty payload'}); HV insulation safety could NOT be verified.",
                        )
                    else:
                        vb.ok("ev_hv_isolation", "EV/PHEV HV battery isolation resistance read.")
            except _UnresolvedExecutionAbort as ua:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    f"Pre-purchase audit aborted immediately because '{ua.operation}' returned UNKNOWN/process_left_running; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(ua.latch.get("persisted")),
                        "unresolved_operation": ua.latch,
                        "verdict": "INCOMPLETE",
                        "failed_call": ua.res,
                    },
                )

            audit["discovered_ecus"] = discovered_prgs
            audit["probed_ecus"] = aud_scan.probed_ecus
            audit["responding_ecus"] = responding
            audit["coverage_ratio"] = aud_scan.coverage_ratio
            audit["scan_status"] = aud_scan.scan_status
            audit["dtc_reads_ok"] = dtc_reads_ok
            audit["dtc_reads_failed"] = dtc_reads_failed
            audit["ok"] = responding > 0
            if audit["ok"] and not is_motorrad and not is_eseries:
                req_core_chassis = [eff_gw_grp, kombi_grp, dsc_grp, airbag_grp]
                missing_core = [g for g in req_core_chassis if g not in discovered_prgs]
                vb.require(
                    "core_chassis_ecus_present",
                    not missing_core,
                    ok_message=f"All mandatory core chassis/safety ECUs responded ({req_core_chassis}).",
                    fail_message=f"Mandatory core chassis/safety ECU(s) did not respond to IDENT: {missing_core} (responding={responding}/{aud_scan.probed_ecus}).",
                    unavailable_on_fail=True,
                )
            if responding > 0 and dtc_reads_ok == 0:
                vb.unavailable(
                    "dtc_read_complete",
                    f"Fault memory read (FS_LESEN) failed on ALL {responding} responding ECU(s) ({dtc_failed_ecus}); cannot confirm zero stored faults.",
                )
            elif dtc_reads_failed > 0 or aud_scan.budget_exceeded:
                vb.unavailable(
                    "dtc_read_complete",
                    f"Fault memory read (FS_LESEN) was incomplete (failed={dtc_reads_failed}/{responding}, failed_ecus={dtc_failed_ecus}, budget_exceeded={aud_scan.budget_exceeded}); DTC check is incomplete.",
                )
            elif responding > 0:
                vb.ok("dtc_read_complete", f"FS_LESEN completed on all {dtc_reads_ok} responding ECU(s).")
            disc_ecu_vin_mismatch = bool(
                is_valid_vin(disc_hr_vin) and is_valid_vin(verified_audit_vin) and disc_hr_vin != verified_audit_vin
            )
            if disc_ecu_vin_mismatch:
                vb.fail(
                    "cross_ecu_vin_consistency",
                    f"ENET DISCOVERY vs ECU VIN MISMATCH: discovery={disc_hr_vin} vs ECU={verified_audit_vin}",
                )
            if req_hr_vin_hint and verified_audit_vin and not (len(unique_vin17) > 1 or len(unique_vin7) > 1):
                aud_vin_ok = (
                    (len(req_hr_vin_hint) == 17 and verified_audit_vin == req_hr_vin_hint)
                    or (len(req_hr_vin_hint) == 7 and verified_audit_vin.endswith(req_hr_vin_hint))
                    or (len(req_hr_vin_hint) not in (7, 17) and verified_audit_vin == req_hr_vin_hint)
                )
                if not aud_vin_ok:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Pre-purchase audit vehicle VIN '{verified_audit_vin}' does NOT match requested vin_hint '{req_hr_vin_hint}'.",
                        extra={"requested_vin_hint": req_hr_vin_hint, "actual_vehicle_vin": verified_audit_vin, "enet_ip": eff_ip},
                    )
            if audit["ok"] and not disc_ecu_vin_mismatch and not (len(unique_vin17) > 1 or len(unique_vin7) > 1):
                arbiter.record_vehicle_context(
                    vin=verified_audit_vin,
                    interface=interface,
                    target_ip=eff_ip,
                    architecture=resolved_arch,
                    discovered_ecus=discovered_prgs,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    # Pre-purchase audit does not measure voltage/RPM/speed/gear; preserve fresh telemetry on the same VIN!
                    clear_missing_telemetry=False,
                )

        # 4. PSdZ live forensics: GWSZ RAM/EEPROM/KOMBI odometer + VCM Backup VIN + per-ECU flash counters!
        if include_psdz_forensics and not is_eseries and interface.strip().upper() not in _DCAN_INTERFACES:
            vb.add_required("psdz_forensics_complete", "psdz_vcm_backup_vin", "psdz_ecu_flash_counters")
            if not eff_ip:
                vb.unavailable(
                    "psdz_forensics_complete",
                    "PSdZ live forensics requested (include_psdz_forensics=True) but gateway IP (enet_ip) could not be resolved; pass enet_ip explicitly.",
                )
                vb.unavailable("psdz_vcm_backup_vin", "Skipped because gateway IP (enet_ip) could not be resolved.")
                vb.unavailable("psdz_ecu_flash_counters", "Skipped because gateway IP (enet_ip) could not be resolved.")
            else:
                eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=audit["vin"], psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
                ph = orch.execute_readonly(
                    owner="esys",
                    operation="pre_purchase_psdz_forensics",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=audit["vin"],
                    use_esys_server=False,
                    fn=lambda: esys_java.call(
                        "live_ecu_health",
                        _build_psdz_live_params(
                            interface=interface,
                            enet_ip=eff_ip,
                            project=eff_proj,
                            vehicle_info=eff_vinfo,
                            vin=audit["vin"] if is_valid_vin(audit["vin"]) else "",
                            omit_empty_vin=True,
                        ),
                        timeout_s=120.0,
                    ),
                )
                audit["psdz_forensics"] = ph
                if isinstance(ph, dict) and (ph.get("bus_latched_unresolved") or _detect_unresolved_execution(ph) is not None):
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        "vehicle_pre_purchase_audit aborted because PSdZ live_ecu_health ended in UNKNOWN/timeout state; bus latched safely.",
                        extra={
                            "verdict": "INCOMPLETE",
                            "execution_state": "UNKNOWN",
                            "bus_latched_unresolved": bool(ph.get("bus_latched_unresolved", True)),
                            "unresolved_operation": ph.get("unresolved_operation"),
                            "psdz_forensics": ph,
                        },
                    )
                if ph.get("ok"):
                    ph_errs = ph.get("errors") if isinstance(ph.get("errors"), dict) else {}
                    if ph.get("partial_errors") or ph_errs:
                        vb.unavailable(
                            "psdz_forensics_complete",
                            f"PSdZ live forensics reported partial_errors={ph.get('partial_errors')} ({ph_errs or 'sub-read failure'}); "
                            "GWSZ odometer, VCM backup VIN, or ECU programming counters could NOT be completely verified.",
                        )
                    else:
                        vb.ok("psdz_forensics_complete", "PSdZ live forensics completed without partial errors.")
                    odo = ph.get("odometer") or {}
                    odo_err = (odo.get("error") if isinstance(odo, dict) else None) or ph_errs.get("odometer")
                    if odo_err or (isinstance(odo, dict) and odo.get("ok") is False):
                        vb.unavailable(
                            "psdz_gwsz_odometer",
                            f"PSdZ GWSZ odometer read failed ({odo_err or 'read failed'}); odometer cross-check is incomplete.",
                        )
                    for k in ("ram_km", "eeprom_km", "kombi_display_km"):
                        if (
                            isinstance(odo, dict)
                            and isinstance(odo.get(k), (int, float))
                            and not isinstance(odo.get(k), bool)
                            and math.isfinite(float(odo[k]))
                            and 0 < odo[k] < 2_000_000
                        ):
                            audit["odometer_sources"][f"gwsz_{k}"] = odo[k]
                    if (
                        isinstance(odo, dict)
                        and isinstance(odo.get("eeprom_km"), (int, float))
                        and not isinstance(odo.get("eeprom_km"), bool)
                        and isinstance(odo.get("kombi_display_km"), (int, float))
                        and not isinstance(odo.get("kombi_display_km"), bool)
                        and math.isfinite(float(odo["eeprom_km"]))
                        and math.isfinite(float(odo["kombi_display_km"]))
                        and 0 < odo["eeprom_km"] < 2_000_000
                        and 0 < odo["kombi_display_km"] < 2_000_000
                    ):
                        if abs(odo["eeprom_km"] - odo["kombi_display_km"]) > 500:
                            vb.fail(
                                "psdz_gwsz_kombi_match",
                                f"ODOMETER DISCREPANCY: GWSZ EEPROM ({odo['eeprom_km']} km) vs KOMBI display ({odo['kombi_display_km']} km)!",
                            )
                    vcm_bkp_obj = ph.get("vcm_backup")
                    vcm_bkp_vin = _normalize_ecu_vin(vcm_bkp_obj.get("vin")) if isinstance(vcm_bkp_obj, dict) else ""
                    vcm_bkp_err = (vcm_bkp_obj.get("error") if isinstance(vcm_bkp_obj, dict) else None) or ph_errs.get("vcm_backup_vin") or ph_errs.get("vcm_backup")
                    if not isinstance(vcm_bkp_obj, dict) or vcm_bkp_obj.get("ok") is False or vcm_bkp_err or not vcm_bkp_vin:
                        vb.unavailable(
                            "psdz_vcm_backup_vin",
                            f"PSdZ VCM Backup VIN missing or read failed ({vcm_bkp_err or 'empty vcm_backup'}); VCM backup VIN could NOT be verified.",
                        )
                    elif audit["vin"]:
                        bkp_mismatch = (
                            (len(vcm_bkp_vin) == 17 and len(audit["vin"]) == 17 and vcm_bkp_vin != audit["vin"])
                            or (vcm_bkp_vin[-7:] != audit["vin"][-7:])
                        )
                        if bkp_mismatch:
                            vb.fail("psdz_vcm_backup_vin", f"VCM BACKUP VIN MISMATCH: Backup={vcm_bkp_vin} vs Vehicle={audit['vin']}")
                        elif is_valid_vin(audit["vin"]) and not is_valid_vin(vcm_bkp_vin):
                            vb.unavailable(
                                "psdz_vcm_backup_vin",
                                f"PSdZ VCM Backup returned only partial/non-17-char VIN '{vcm_bkp_vin}' instead of full 17-char VIN '{audit['vin']}'; "
                                "full VCM backup VIN prefix could NOT be verified.",
                            )
                        else:
                            vb.ok("psdz_vcm_backup_vin", f"VCM Backup VIN matches vehicle ({vcm_bkp_vin}).")
                    else:
                        vb.unavailable("psdz_vcm_backup_vin", "Vehicle VIN unavailable to cross-check against VCM Backup VIN.")

                    ecu_ctx_raw = ph.get("ecu_context")
                    ecu_ctx_err = ph.get("ecu_context_error") or ph_errs.get("ecu_context")
                    if ecu_ctx_err or not isinstance(ecu_ctx_raw, list) or len(ecu_ctx_raw) == 0:
                        vb.unavailable(
                            "psdz_ecu_flash_counters",
                            f"PSdZ ECU programming counter read failed or returned empty ecu_context ({ecu_ctx_err or 'empty ecu_context'}); flash cycle counts could NOT be verified.",
                        )
                    else:
                        expected_dme_addrs: set[str] = set()
                        if motor_grp in discovered_prgs:
                            expected_dme_addrs.add("12")
                        if ("g_motor2" in discovered_prgs) or ("d_motor2" in discovered_prgs):
                            expected_dme_addrs.add("13")
                        dme_addrs_seen: set[str] = set()
                        dme_counter_missing = False
                        dme_high_flashes = False
                        for ctx_ecu in ecu_ctx_raw:
                            if not isinstance(ctx_ecu, dict):
                                continue
                            da_norm = normalize_ecu_hex(str(ctx_ecu.get("diag_addr") or "")).upper()
                            if da_norm in ("12", "13"):
                                dme_addrs_seen.add(da_norm)
                                valid_fl_vals = [
                                    float(fv)
                                    for fv in (ctx_ecu.get("performed_flash_cycles"), ctx_ecu.get("prog_counter"))
                                    if isinstance(fv, (int, float)) and not isinstance(fv, bool) and fv >= 0
                                ]
                                if not valid_fl_vals:
                                    dme_counter_missing = True
                                    vb.unavailable(
                                        "psdz_ecu_flash_counters",
                                        f"Engine ECU 0x{da_norm} ({ctx_ecu.get('base_variant')}) returned missing/negative flash counter (performed_flash_cycles/prog_counter); tune/flash history could NOT be verified.",
                                    )
                                else:
                                    max_fl = max(valid_fl_vals)
                                    if max_fl >= 5:
                                        dme_high_flashes = True
                                        vb.warn(
                                            "psdz_ecu_flash_counters",
                                            f"Engine ECU 0x{da_norm} ({ctx_ecu.get('base_variant')}) has {int(max_fl) if max_fl.is_integer() else max_fl} flash/programming cycles (last: {ctx_ecu.get('last_programming_date')}) — verify OEM vs aftermarket tune.",
                                        )
                        missing_dme_addrs = sorted(expected_dme_addrs - dme_addrs_seen)
                        if missing_dme_addrs:
                            miss_lbl = ", ".join(f"0x{a}" for a in missing_dme_addrs)
                            vb.unavailable(
                                "psdz_ecu_flash_counters",
                                f"PSdZ ecu_context is missing Engine ECU counter(s) for {miss_lbl} (seen: {sorted(dme_addrs_seen)}); DME flash/programming counter(s) could NOT be fully verified.",
                            )
                        elif not dme_counter_missing and not dme_high_flashes:
                            vb.ok("psdz_ecu_flash_counters", f"PSdZ ECU programming counters verified ({len(ecu_ctx_raw)} ECU(s), {len(dme_addrs_seen)} DME/DDE).")
                else:
                    vb.unavailable(
                        "psdz_forensics_complete",
                        f"PSdZ live forensics failed ({ph.get('error') or ph.get('error_code') or 'unknown error'}); "
                        "GWSZ odometer, VCM backup VIN, and ECU programming counters could NOT be verified.",
                    )

        # 5. Cross-check EGS vs GWSZ vs KOMBI odometer and Odometer vs Operating Hours plausibility
        # Count INDEPENDENT ECU identities (gwsz_ram_km + gwsz_eeprom_km belong to the SAME GWSZ ECU -> 1 source!)
        _odo_ecu_map = {
            "gwsz_ram_km": "gwsz",
            "gwsz_eeprom_km": "gwsz",
            "bdc_km": "gwsz",
            "gwsz_kombi_display_km": "kombi",
            "kombi_km": "kombi",
            "egs_zf8hp_km": "egs",
        }
        independent_odo_ecus: set[str] = set()
        odo_vals: list[float] = []
        for src_k, src_v in audit["odometer_sources"].items():
            if (
                isinstance(src_v, (int, float))
                and not isinstance(src_v, bool)
                and math.isfinite(float(src_v))
                and 0 < src_v < 2_000_000
            ):
                odo_vals.append(float(src_v))
                independent_odo_ecus.add(_odo_ecu_map.get(src_k, src_k))
        if len(odo_vals) >= 2 and (max(odo_vals) - min(odo_vals)) > 1500:
            vb.fail("cross_ecu_odometer_match", f"CROSS-ECU ODOMETER MISMATCH (>1500 km spread): {audit['odometer_sources']}")
        elif len(independent_odo_ecus) >= 2:
            vb.ok("cross_ecu_odometer_match", f"Cross-ECU odometer sources consistent across {sorted(independent_odo_ecus)} ({audit['odometer_sources']}).")
        elif len(odo_vals) >= 1 and audit["ok"]:
            vb.unavailable(
                "cross_ecu_odometer_match",
                f"Only 1 independent ECU odometer source read ({sorted(independent_odo_ecus)}: {audit['odometer_sources']}); at least 2 independent ECUs are required to cross-verify mileage for PASS.",
            )
        if (
            odo_vals
            and isinstance(audit["operating_hours"], (int, float))
            and not isinstance(audit["operating_hours"], bool)
            and math.isfinite(float(audit["operating_hours"]))
            and audit["operating_hours"] > 50
        ):
            avg_spd = round(max(odo_vals) / float(audit["operating_hours"]), 1)
            audit["implied_avg_speed_kmh"] = avg_spd
            if avg_spd < 18.0 or avg_spd > 115.0:
                vb.fail(
                    "odometer_vs_hours_plausibility",
                    f"ODOMETER vs OPERATING HOURS ANOMALY: {max(odo_vals):.0f} km / {audit['operating_hours']} h = {avg_spd} km/h avg (red-flag thresholds <18 or >115 km/h; typical range 25-85 km/h).",
                )
            elif avg_spd < 25.0 or avg_spd > 85.0:
                vb.warn(
                    "odometer_vs_hours_plausibility",
                    f"Implied average speed {avg_spd} km/h ({max(odo_vals):.0f} km / {audit['operating_hours']} h) is outside typical 25-85 km/h range — inspect driving profile and mileage history.",
                )
            else:
                vb.ok("odometer_vs_hours_plausibility", f"Implied avg speed {avg_spd} km/h within plausible range.")

        if is_valid_vin(audit["vin"]):
            audit["vin_decode"] = ista_kb.decode_vin_offline(audit["vin"])

        engine_ecu_responded = (
            (motor_grp in discovered_prgs)
            or ("g_eme" in discovered_prgs)
            or ("g_sme" in discovered_prgs)
            or ("g_mrsme" in discovered_prgs)
        )
        audit["engine_ecu_responded"] = engine_ecu_responded
        if audit["ok"]:
            vb.require(
                "engine_ecu_responded",
                engine_ecu_responded,
                ok_message="Powertrain ECU responded.",
                fail_message=f"Engine / powertrain ECU ({motor_grp}/g_eme/g_sme/g_mrsme) did not respond to IDENT; powertrain VIN/faults could NOT be verified.",
                unavailable_on_fail=True,
            )
            vb.require(
                "odometer_available",
                bool(odo_vals),
                ok_message=f"Verified {len(odo_vals)} odometer source(s).",
                fail_message="No odometer reading could be retrieved from EGS or GWSZ/KOMBI; mileage consistency could NOT be verified.",
                unavailable_on_fail=True,
            )

        full_vin17_ecu_count = sum(len(ecus) for ecus in unique_vin17.values())
        total_dtcs = sum(audit["dtc_counts_by_ecu"].values())
        if total_dtcs > 0:
            vb.warn(
                "zero_stored_dtcs",
                f"Detected {total_dtcs} stored DTC(s) across ECU(s) ({audit.get('dtc_codes_by_ecu') or audit['dtc_counts_by_ecu']}); inspect faults before purchase.",
            )
        elif audit["ok"] and audit.get("dtc_reads_ok", 0) >= 1 and audit.get("dtc_reads_failed", 0) == 0 and not aud_scan.budget_exceeded:
            vb.ok("zero_stored_dtcs", "0 stored DTCs across all scanned ECUs.")

        # Strict fail-closed PASS criteria enforced by AuditVerdictBuilder!
        sufficient_coverage = (
            audit["ok"]
            and audit["responding_ecus"] >= 2
            and engine_ecu_responded
            and is_valid_vin(audit["vin"])
            and full_vin17_ecu_count >= 2
            and len(odo_vals) >= 1
            and audit.get("dtc_reads_ok", 0) >= 1
            and audit.get("dtc_reads_failed", 0) == 0
            and not aud_scan.budget_exceeded
        )
        if audit["ok"]:
            if aud_scan.partial_scan or aud_scan.scan_status != "complete":
                vb.warn(
                    "scan_completeness",
                    f"Partial ECU scan during pre-purchase audit: {audit['responding_ecus']}/{audit['probed_ecus']} ECUs responded "
                    f"(coverage={float(audit.get('coverage_ratio') or 0.0):.1%}, scan_status={audit.get('scan_status')}); non-responding ECUs were not checked.",
                )
            if sufficient_coverage:
                vb.ok("cross_ecu_coverage", f"Cross-ECU coverage verified ({audit['responding_ecus']} ECUs, {full_vin17_ecu_count} full-VIN ECUs).")
            else:
                vb.unavailable(
                    "cross_ecu_coverage",
                    f"Insufficient cross-ECU verification for PASS (responding_ecus={audit['responding_ecus']}, full_17char_vin_ecus={full_vin17_ecu_count}; require >=2 ECUs with full 17-char VIN).",
                )

        verdict_bundle = vb.build(vehicle_responded=audit["ok"])
        audit["red_flags"] = verdict_bundle["red_flags"]
        audit["warnings"] = verdict_bundle["warnings"]
        audit["verdict"] = verdict_bundle["verdict"]
        audit["audit_checks"] = verdict_bundle["audit_checks"]
        audit["required_checks_total"] = verdict_bundle["required_checks_total"]
        audit["required_checks_ok"] = verdict_bundle["required_checks_ok"]

        aud_export_status: dict[str, str] = {}
        try:
            cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
        except OSError as mk_exc:
            audit["warnings"].append(f"Exports directory creation failed: {mk_exc}")
        tag = unique_tag()
        vin_slug = safe_filename_slug(audit["vin"] or "UNKNOWN_VIN")
        json_p = cfg.paths.exports_dir / f"pre_purchase_audit_{vin_slug}_{tag}.json"
        md_p = cfg.paths.exports_dir / f"pre_purchase_audit_{vin_slug}_{tag}.md"
        try:
            json_p.write_text(_json(audit), encoding="utf-8")
            audit["export_json_path"] = str(json_p)
            aud_export_status["json"] = "ok"
        except OSError as j_exc:
            aud_export_status["json"] = f"error: {j_exc}"
            audit["warnings"].append(f"Pre-purchase JSON export failed: {j_exc}")
        md_lines = [
            f"# BMW Pre-Purchase Forensic Audit — {vin_slug}{'' if audit.get('vin_verified') else ' (VIN UNVERIFIED)'}",
            f"- **Verdict:** `{audit['verdict']}`",
            f"- **Timestamp (UTC):** {audit['created_utc']}",
            f"- **ECU Scan Status:** `{audit.get('scan_status', 'unknown')}` ({audit.get('responding_ecus', 0)}/{audit.get('probed_ecus', 0)} ECUs, coverage {float(audit.get('coverage_ratio') or 0.0):.1%})",
            f"- **Odometer Sources:** {audit['odometer_sources'] or 'N/A'}",
            f"- **Engine Operating Hours:** {audit['operating_hours']} h | **Implied Avg Speed:** {audit['implied_avg_speed_kmh']} km/h",
            f"- **Cross-ECU VINs:** {audit['ecu_vins'] or 'N/A'}",
            "",
            "## Red Flags",
            *(f"- **RED FLAG:** {rf}" for rf in (audit["red_flags"] or ["None detected."])),
            "",
            "## Warnings",
            *(f"- {w}" for w in (audit["warnings"] or ["None."])),
            "",
            "## DTC Counts by ECU",
            *(f"- `{k}`: {v}" for k, v in audit["dtc_counts_by_ecu"].items()),
        ]
        try:
            md_p.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
            audit["export_md_path"] = str(md_p)
            aud_export_status["markdown"] = "ok"
        except OSError as md_exc:
            aud_export_status["markdown"] = f"error: {md_exc}"
            audit["warnings"].append(f"Pre-purchase Markdown export failed: {md_exc}")
        audit["export_status"] = aud_export_status
        try:
            safety.write_audit("vehicle_pre_purchase_audit", {"vin": vin_slug, "verdict": audit["verdict"], "red_flags": len(audit["red_flags"])})
        except OSError as audit_exc:
            audit["audit_warning"] = f"Audit log write failed (pre-purchase reports preserved): {audit_exc}"
            audit["warnings"].append(audit["audit_warning"])
        return _bounded(audit, prefix="pre_purchase_audit")

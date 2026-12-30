"""Environment diagnostics, setup, ENET discovery, and live vehicle connection tools."""

from __future__ import annotations

import inspect
import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..bmw_dictionaries import (
    _extract_ecu_basevariant,
    _extract_ecu_diag_from_element,
)
from ..clients.ista_client import _DCAN_INTERFACES
from ..diagnostics import is_ecu_not_fitted_response as _is_ecu_not_fitted_response
from ..doctor import (
    merge_ista_kb_health,
    run_doctor,
    run_setup,
)
from ..mcp_helpers import (
    RO_LIVE_ANN,
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    extract_first_value,
    extract_max_numeric_value,
    json_dumps as _json,
)
from ..presets import resolve_bmw_platform
from ..safety import is_valid_vin
from ..safety.standstill import is_auto_transmission_sa
from ..safety.validators import master_ecu_hex
from ..server_helpers import (
    _normalize_ecu_vin,
    _select_discovered_enet_vehicle,
)
from ..server_helpers.vin_telemetry import (
    VinObservations,
    classify_gear_evidence,
    ecu_vin_conflict_error,
    extract_ecu_vin_info,
    _extract_engine_rpm_detail,
    _extract_voltage_bounds,
    assess_ediabas_telemetry_completeness,
)
from .context import audit_completed
from .context import (
    ServerContext,
    _UnresolvedExecutionAbort,
)
from .param_types import (
    ComPortParam,
    EnetIpParam,
    InterfaceParam,
    SeriesHintParam,
    TimeoutMsParam,
)


def register_setup_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_kb = ctx.ista_kb
    ista_net = ctx.ista_net
    _ediabas_bus_lease = ctx._ediabas_bus_lease
    wrap_tool_errors = ctx.wrap_tool_errors
    _latch_if_unresolved = ctx._latch_if_unresolved
    _infer_vehicle_architecture = ctx._infer_vehicle_architecture
    _resolve_transport_target = ctx._resolve_transport_target

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def bridge_doctor(
        compact: Annotated[bool, Field(description="Return low-token startup summary instead of full diagnostics.")] = False,
    ) -> str:
        """Run full environment diagnostics for E-Sys (23.10–26.10+), PSdZData, ISTA+ 4.39+, EDIABAS, compiled workers, external BMW processes, and bus state. Pass `compact=True` for a low-token startup summary."""
        report = run_doctor(cfg)
        bus = arbiter.status(check_external=True)
        kb_h = ista_kb.health()
        merge_ista_kb_health(report, kb_h)
        raw_reasons = bus.get("bus_unavailable_reasons")
        bus_reasons = [str(r) for r in raw_reasons] if isinstance(raw_reasons, list) else []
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
                "bus_available": bus.get("bus_available"),
                "bus_unavailable_reasons": bus_reasons,
                "state_corrupt_error": bus.get("state_corrupt_error"),
                "esys_server_connection_open": bool(bus.get("esys_server_connection_open")),
                "unresolved_operation": bus.get("unresolved_operation"),
                "external_bmw_processes": bus.get("external_bmw_processes") or [],
                "external_process_detection_status": bus.get("external_process_detection_status"),
                **(
                    {"external_process_detection_error": bus["external_process_detection_error"]}
                    if bus.get("external_process_detection_error")
                    else {}
                ),
                "ista_kb_ok": isinstance(kb_h, dict) and (kb_h.get("ok") is True),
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
        report["bus_locked"] = bool(bus.get("locked"))
        report["bus_available"] = bus.get("bus_available")
        report["bus_unavailable_reasons"] = bus_reasons
        return _json(report)

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def bridge_setup(
        enable_ista_programming: Annotated[bool | None, Field(description="Toggle ISTA+ programming registry flags (None = leave unchanged).")] = None,
        interface_mode: Annotated[str | None, Field(description="Set EDIABAS interface mode: 'ENET', 'ICOM', or 'DCAN' (None = unchanged).")] = None,
        link_data_swi: Annotated[bool, Field(description="Create NTFS junction linking PSdZData to ISTA data_swi directory.")] = False,
    ) -> str:
        """Configure ISTA+ programming flags, ENET/ICOM/DCAN interface mode, data_swi NTFS junction, and data directories."""
        res = run_setup(
            cfg,
            enable_ista_programming=enable_ista_programming,
            interface_mode=interface_mode,
            link_data_swi=link_data_swi,
        )
        try:
            audit_completed(safety, res, "bridge_setup", res)
        except Exception as audit_err:
            res = dict(res)
            res["audit_write_ok"] = False
            res["audit_write_error"] = f"{type(audit_err).__name__}: {audit_err}"
            res["post_publish_error"] = {"stage": "audit_log", "error": f"{type(audit_err).__name__}: {audit_err}"}
        return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_discover_enet(
        timeout_ms: TimeoutMsParam = 1500,
        probe_com_ports: Annotated[bool, Field(description="Test-open detected FTDI USB K+DCAN COM ports non-destructively.")] = False,
    ) -> str:
        """Broadcast BMW HSFZ (UDP 6811) + DoIP (UDP 13400) discovery packets to auto-detect ENET gateway IP, VIN, MAC, and protocol, AND inspect Windows USB K+DCAN COM ports (VID/PID, FTDI driver, LatencyTimer, optional non-destructive port open check) + EdiabasLib readiness."""
        res = ista_net.call("enet_discover", {"timeout_ms": max(300, min(int(timeout_ms), 5000))}, timeout_s=15.0)
        res["usb_dcan"] = ista_net.dcan_info(probe_open=probe_com_ports)
        res["external_bmw_processes"] = arbiter.detect_external_bus_holders()
        return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_connect(
        interface: InterfaceParam = "",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        vin_hint: Annotated[str, Field(description="Optional 17-char or 7-char VIN hint to match vehicle.")] = "",
        series_hint: SeriesHintParam = "",
        auto_discover_enet: Annotated[bool, Field(description="Auto-discover ENET gateway IP when enet_ip is empty.")] = True,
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
                telemetry_read_loss: dict[str, str] = {}
                func_probe: dict[str, Any] = {"ok": False}
                detected_arch = inferred_hint_arch or plat_hint.get("architecture") or "BN2020_F_G_I"
                detected_func_prg = ""
                seen_fc: set[str] = set()
                for fprg, arch_name in func_candidates:
                    if fprg in seen_fc:
                        continue
                    seen_fc.add(fprg)
                    pr = _vc_job(f"ident_{fprg}", {"sgbd": fprg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                    pr_assess = assess_ediabas_telemetry_completeness(pr, allow_broadcast_partial=True)
                    if pr_assess.has_data_loss:
                        telemetry_read_loss["functional_ident"] = f"{fprg}.IDENT_FUNKTIONAL: {pr_assess.reason}"
                        continue
                    if pr_assess.trusted:
                        telemetry_read_loss.pop("functional_ident", None)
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
                vin_obs = VinObservations()
                gw_sgbd = ""
                gw_prg = ""
                for g in gw_candidates:
                    gi = _vc_job(f"gw_{g}", {"sgbd": g, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if gi.get("ok"):
                        vin_obs.add(extract_ecu_vin_info(gi), source=f"{g}.IDENT")
                        gw_ident = gi
                        gw_sgbd = g
                        gw_prg = str(extract_first_value(gi, ("VARIANTE", "ECU_SGBD")) or g).strip().lower()
                        break

                # 3. Universal VIN extraction (C_FG_LESEN / STATUS_FAHRGESTELLNUMMER / AIF_LESEN / IDENT) — never trust unverified vin_hint as live ECU VIN!
                gw_vin_res: dict[str, Any] = {"ok": False}
                raw_vin = ""
                vin_err = ecu_vin_conflict_error(vin_obs.classify(), source=f"{gw_sgbd}.IDENT")
                if vin_err is None:
                    raw_vin = str(extract_ecu_vin_info(gw_ident)["verified_vin"])
                    vin_probe_order = ([gw_sgbd] if gw_sgbd else []) + [g for g in gw_candidates if g != gw_sgbd]
                    for v_sgbd, vjob in (
                        (s, j)
                        for s in vin_probe_order
                        for j in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN")
                    ):
                        if raw_vin or vin_err is not None:
                            break
                        vr = _vc_job(f"vin_{v_sgbd}_{vjob}", {"sgbd": v_sgbd, "job": vjob, "interface": interface, "remote_host": eff_ip})
                        if vr.get("ok"):
                            gw_vin_res = vr
                            vr_info = extract_ecu_vin_info(vr)
                            vin_obs.add(vr_info, source=f"{v_sgbd}.{vjob}")
                            vin_err = ecu_vin_conflict_error(vr_info, source=f"{v_sgbd}.{vjob}") or ecu_vin_conflict_error(
                                vin_obs.classify(), source=f"{v_sgbd}.{vjob}", detail="across VIN reads"
                            )
                            raw_vin = str(vr_info["verified_vin"])
                if vin_err is not None:
                    arbiter.clear_vehicle_context()
                    return vin_err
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
                if vin_obs.all_vins and not is_valid_vin(raw_vin):
                    # A short VIN or a VIN from an incomplete read verifies nothing, yet it can still prove another car.
                    ref_err = ecu_vin_conflict_error(
                        vin_obs.classify(discovered_vin, req_vin_hint), detail="between ECU reads and ENET discovery / vin_hint"
                    )
                    if ref_err is not None:
                        return ref_err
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
                voltage_min_v: float | None = None
                voltage_max_v: float | None = None
                voltage_conflict: list[float] | None = None
                # Every sample below is dated from before its request: the ECU answered some time after that moment,
                # so the age used by the write gate can only be overstated, never understated.
                for v_sgbd, v_job, v_args in volt_attempts:
                    probe_mono = time.monotonic()
                    vp = _vc_job(f"volt_{v_sgbd}", {"sgbd": v_sgbd, "job": v_job, "args": v_args, "interface": interface, "remote_host": eff_ip})
                    vp_assess = assess_ediabas_telemetry_completeness(vp)
                    if vp_assess.has_data_loss:
                        telemetry_read_loss["voltage"] = f"{v_sgbd}.{v_job}: {vp_assess.reason}"
                        continue
                    if not vp_assess.trusted:
                        continue
                    v_volts, v_min, v_max, v_cands = _extract_voltage_bounds(vp)
                    if v_volts is not None:
                        telemetry_read_loss.pop("voltage", None)
                        if v_volts > 0.0:
                            volt_probe = vp
                            voltage_v = v_volts
                            voltage_min_v = v_min
                            voltage_max_v = v_max
                            if len(v_cands) > 1 and (max(v_cands) - min(v_cands)) >= 0.5:
                                voltage_conflict = sorted(set(v_cands))
                            voltage_measured_mono = probe_mono
                            break
                        if zero_volt_probe is None:
                            zero_volt_probe = vp
                            voltage_measured_mono = probe_mono
                if voltage_v is None and zero_volt_probe is not None:
                    volt_probe = zero_volt_probe
                    voltage_v = 0.0
                    voltage_min_v = 0.0
                    voltage_max_v = 0.0

                # 5. Universal Engine RPM / BEV standstill detection (g_motor -> d_motor -> EV g_eme/g_sme)
                rpm_probe: dict[str, Any] = {"ok": False}
                rpm: float | None = None
                rpm_conflict: str | None = None
                rpm_measured_mono: float | None = None
                rpm1_measured_mono: float | None = None
                rpm2_measured_mono: float | None = None
                drivetrain = "unknown"
                connect_dual_dme: bool | None = None
                prev_vc_same_vin = (
                    prev_vc_snapshot
                    if (verified_vin and isinstance(prev_vc_snapshot, dict) and prev_vc_snapshot.get("vin") == verified_vin)
                    else None
                )
                prev_known_dual_dme = bool(
                    verified_vin
                    and (
                        (hasattr(arbiter, "is_known_dual_dme") and arbiter.is_known_dual_dme(verified_vin))
                        or (
                            prev_vc_same_vin
                            and (
                                prev_vc_same_vin.get("dual_dme") is True
                                or prev_vc_same_vin.get("drivetrain") == "dual_dme"
                                or any(k in (prev_vc_same_vin.get("discovered_ecus") or {}) for k in ("g_motor2", "d_motor2"))
                            )
                        )
                    )
                )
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
                        probe_mono = time.monotonic()
                        rp = _vc_job(f"rpm_{r_job}", {"sgbd": motor_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                        rp_assess = assess_ediabas_telemetry_completeness(rp)
                        if rp_assess.has_data_loss:
                            telemetry_read_loss["rpm"] = f"{motor_grp}.{r_job}: {rp_assess.reason}"
                            continue
                        if rp_assess.trusted:
                            rv, r_conf, _r_vals = _extract_engine_rpm_detail(rp)
                            if r_conf is not None:
                                telemetry_read_loss.pop("rpm", None)
                                rpm_probe = rp
                                rpm = None
                                rpm_conflict = f"{motor_grp}.{r_job}: {r_conf}"
                                rpm1_measured_mono = probe_mono
                                rpm_measured_mono = None
                                break
                            if rv is not None:
                                telemetry_read_loss.pop("rpm", None)
                                rpm_probe = rp
                                rpm = rv
                                rpm1_measured_mono = probe_mono
                                rpm_measured_mono = rpm1_measured_mono
                                break
                    # Check for V8/V12 Bank 2 DME2 (0x13) and cross-check RPM across both DMEs (#499 [P1], #26 [P2], #09 [P1])
                    motor2_grp = "d_motor2" if detected_arch == "BN2000_E_SERIES" else "g_motor2"
                    m2_ident = _vc_job(f"motor2_{motor2_grp}", {"sgbd": motor2_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if m2_ident.get("ok"):
                        drivetrain = "dual_dme"
                        connect_dual_dme = True
                        m2_prg = str(extract_first_value(m2_ident, ("VARIANTE", "ECU_SGBD")) or "").lower()
                        if m2_prg:
                            connect_discovered_ecus[motor2_grp.lower()] = m2_prg
                        rpm2: float | None = None
                        rpm2_conflict: str | None = None
                        rpm2_probe: dict[str, Any] = {"ok": False}
                        for r_job, r_args in (
                            ("STATUS_LESEN", "ARG;INMOT"),
                            ("STATUS_MOTORDREHZAHL", ""),
                            ("STATUS_DREHZAHL", ""),
                            ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
                        ):
                            probe_mono = time.monotonic()
                            rp2 = _vc_job(f"rpm2_{r_job}", {"sgbd": motor2_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                            rp2_assess = assess_ediabas_telemetry_completeness(rp2)
                            if rp2_assess.has_data_loss:
                                telemetry_read_loss["rpm_bank2"] = f"{motor2_grp}.{r_job}: {rp2_assess.reason}"
                                continue
                            if rp2_assess.trusted:
                                rv2, r2_conf, _r2_vals = _extract_engine_rpm_detail(rp2)
                                if r2_conf is not None:
                                    telemetry_read_loss.pop("rpm_bank2", None)
                                    rpm2_probe = rp2
                                    rpm2 = None
                                    rpm2_conflict = f"{motor2_grp}.{r_job}: {r2_conf}"
                                    rpm2_measured_mono = probe_mono
                                    break
                                if rv2 is not None:
                                    telemetry_read_loss.pop("rpm_bank2", None)
                                    rpm2_probe = rp2
                                    rpm2 = rv2
                                    rpm2_measured_mono = probe_mono
                                    break
                        if rpm_conflict or rpm2_conflict:
                            # Never allow a single-bank 0 RPM to clear a conflict on the other bank (#07)
                            parts_rc = [c for c in (rpm_conflict, rpm2_conflict) if c]
                            rpm_conflict = "; ".join(parts_rc)
                            rpm = None
                            rpm_measured_mono = None
                        elif rpm is not None and rpm2 is not None:
                            if (rpm <= 0.0 < rpm2) or (rpm2 <= 0.0 < rpm):
                                # Contradictory 0 vs running RPM across Bank 1 & Bank 2 -> explicit rpm_conflict (#07)
                                rpm_conflict = f"dual_dme_mismatch(bank1={rpm},bank2={rpm2})"
                                rpm = None
                                rpm_measured_mono = None
                            else:
                                if rpm2 > rpm:
                                    rpm_probe = rpm2_probe
                                rpm = max(rpm, rpm2)
                                # #26: Use OLDEST required measurement timestamp across both banks
                                ts_both = [t for t in (rpm1_measured_mono, rpm2_measured_mono) if t is not None]
                                rpm_measured_mono = min(ts_both) if ts_both else time.monotonic()
                        elif rpm is None and rpm2 is not None:
                            if rpm2 > 0.0:
                                rpm = rpm2
                                rpm_probe = rpm2_probe
                                rpm_measured_mono = rpm2_measured_mono
                            else:
                                # Bank 1 RPM unavailable while Bank 2 reads 0 -> cannot confirm both banks stopped
                                rpm = None
                                rpm_measured_mono = None
                        elif rpm is not None and rpm2 is None and rpm <= 0.0:
                            # Bank 1 reads 0 while Bank 2 RPM unavailable -> fail closed (unknown)
                            rpm = None
                            rpm_measured_mono = None
                    elif prev_known_dual_dme:
                        # Previously confirmed dual-DME VIN (#09): Bank 2 comm failure/timeout invalidates zero-only Bank 1 RPM!
                        drivetrain = "dual_dme"
                        connect_dual_dme = True
                        m2_err_txt = str(m2_ident.get("error_text") or m2_ident.get("error") or "unreachable").strip()
                        telemetry_read_loss["rpm_bank2"] = f"{motor2_grp}.IDENT: known_dual_dme_bank2_unreachable({m2_err_txt})"
                        if rpm is not None and rpm <= 0.0:
                            rpm = None
                            rpm_measured_mono = None
                    elif _is_ecu_not_fitted_response(m2_ident):
                        connect_dual_dme = False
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
                    probe_mono = time.monotonic()
                    spd_probe = _vc_job(f"speed_{dsc_grp}", {"sgbd": dsc_grp, "job": sj, "args": sa, "interface": interface, "remote_host": eff_ip})
                    spd_assess = assess_ediabas_telemetry_completeness(spd_probe)
                    if spd_assess.has_data_loss:
                        telemetry_read_loss["speed"] = f"{dsc_grp}.{sj}: {spd_assess.reason}"
                        # Preserve any positive motion reading (> 0 km/h) as a blocking reason, NEVER trust 0 km/h!
                        sv = extract_max_numeric_value(spd_probe, ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW"))
                        if sv is not None and sv > 0.0:
                            vehicle_speed_kmh = float(sv)
                            speed_measured_mono = probe_mono
                            break
                        continue
                    if spd_assess.trusted:
                        sv = extract_max_numeric_value(spd_probe, ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW"))
                        if sv is not None:
                            telemetry_read_loss.pop("speed", None)
                            # Keep exact unrounded km/h after unit conversion so non-zero motion never rounds down to 0.0
                            vehicle_speed_kmh = float(sv)
                            speed_measured_mono = probe_mono
                            break
                def _extract_gear_from_probe(
                    gp: dict[str, Any],
                    *,
                    allow_partial_blocking: bool = False,
                ) -> tuple[str, list[str]]:
                    if not isinstance(gp, dict):
                        return "", []
                    gp_assess = assess_ediabas_telemetry_completeness(gp)
                    if not gp_assess.trusted and not (allow_partial_blocking and gp_assess.has_data_loss):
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
                        lbl = next(iter(text_labels))
                        if not gp_assess.trusted and lbl in {"P", "N"}:
                            return "", []
                        return lbl, []
                    if len(text_labels) > 1:
                        return "", sorted(text_labels)
                    if len(non_text_labels) == 1:
                        lbl = next(iter(non_text_labels))
                        if not gp_assess.trusted and lbl in {"P", "N"}:
                            return "", []
                        return lbl, []
                    if len(non_text_labels) > 1:
                        return "", sorted(non_text_labels)
                    return "", []

                egs_grp = "d_egs" if detected_arch == "BN2000_E_SERIES" else "g_egs"
                gear_probe: dict[str, Any] = {"ok": False}
                gear_conflict: list[str] = []
                gear_conflict_source: str = ""
                gear_conflict_ts_utc: str = ""
                egs_ident_probe: dict[str, Any] = {"ok": False}
                if detected_arch != "MOTORRAD" and drivetrain != "bev":
                    gear_jobs = (
                        (("STATUS_WH_POSITION", ""), ("STATUS_GETRIEBEPOSITION", ""), ("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"))
                        if detected_arch == "BN2000_E_SERIES"
                        else (("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"),)
                    )
                    first_ok_gear_probe: dict[str, Any] | None = None
                    for gj, ga in gear_jobs:
                        probe_mono = time.monotonic()
                        cand_gp = _vc_job(f"gear_{egs_grp}", {"sgbd": egs_grp, "job": gj, "args": ga, "interface": interface, "remote_host": eff_ip})
                        gp_assess = assess_ediabas_telemetry_completeness(cand_gp)
                        if gp_assess.has_data_loss:
                            telemetry_read_loss["gear"] = f"{egs_grp}.{gj}: {gp_assess.reason}"
                            if first_ok_gear_probe is None:
                                first_ok_gear_probe = cand_gp
                            g_lbl, g_conf = _extract_gear_from_probe(cand_gp, allow_partial_blocking=True)
                            if g_lbl or g_conf:
                                gear_probe = cand_gp
                                gear_position = g_lbl
                                gear_conflict = g_conf
                                gear_measured_mono = probe_mono
                                if g_conf:
                                    gear_conflict_source = f"{egs_grp}.{gj}"
                                    gear_conflict_ts_utc = datetime.now(timezone.utc).isoformat()
                                break
                            continue
                        if gp_assess.trusted:
                            if first_ok_gear_probe is None:
                                first_ok_gear_probe = cand_gp
                            g_lbl, g_conf = _extract_gear_from_probe(cand_gp)
                            if g_lbl or g_conf:
                                telemetry_read_loss.pop("gear", None)
                                gear_probe = cand_gp
                                gear_position = g_lbl
                                gear_conflict = g_conf
                                gear_measured_mono = probe_mono
                                if g_conf:
                                    gear_conflict_source = f"{egs_grp}.{gj}"
                                    gear_conflict_ts_utc = datetime.now(timezone.utc).isoformat()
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
                # Cross-check verified Golden Backup FA.xml & SVT_ist.xml for automatic vs confirmed manual transmission (#10)
                try:
                    flb_sig = inspect.signature(safety.find_latest_backup)
                    flb_params = flb_sig.parameters
                    if "max_age_hours" in flb_params and "require_valid_created_utc" in flb_params:
                        bkp_fa_dir = safety.find_latest_backup(
                            verified_vin,
                            require_both_fa_svt=True,
                            max_age_hours=float(cfg.safety.backup_max_age_hours),
                            require_valid_created_utc=True,
                        )
                    else:
                        bkp_fa_dir = safety.find_latest_backup(verified_vin)
                    if bkp_fa_dir is not None:
                        bkp_info = safety.verify_backup_dir(bkp_fa_dir, expected_vin=verified_vin)
                        vpaths = bkp_info.get("verified_file_paths") or {}
                        fa_p_str = vpaths.get("fa_xml")
                        # Strictly require direct-ECU SVT_ist (NEVER svt_vcm_xml / vcm_fallback / offline_import / stale) (#10)
                        svt_ist_p_str = vpaths.get("svt_ist_xml")
                        man_data: dict[str, Any] = {}
                        man_path = Path(bkp_fa_dir) / "golden_manifest.json"
                        if man_path.is_file():
                            try:
                                raw_man = json.loads(man_path.read_text(encoding="utf-8"))
                                if isinstance(raw_man, dict):
                                    man_data = raw_man
                            except Exception:
                                man_data = {}
                        prov_src = str(bkp_info.get("provenance_source") or man_data.get("provenance_source") or "").strip().lower()
                        svt_src = str(bkp_info.get("svt_ist_source") or man_data.get("svt_ist_source") or "").strip().lower()
                        is_offline_import = bool(
                            bkp_info.get("imported_offline")
                            or man_data.get("imported_offline")
                            or "offline" in prov_src
                            or "import" in prov_src
                            or "offline" in svt_src
                            or "import" in svt_src
                        )
                        is_vcm_or_unconfirmed = bool(
                            not bkp_info.get("svt_topology_confirmed")
                            or bkp_info.get("svt_direct_read_failed")
                            or svt_src in ("vcm_fallback", "vcm", "unknown_legacy")
                            or (svt_src and svt_src not in ("ecu_direct", "psdz_ecu_direct", "live_ecu"))
                        )
                        age_h = bkp_info.get("age_hours_exact")
                        is_fresh_backup = bool(
                            bkp_info.get("created_utc_valid")
                            and isinstance(age_h, (int, float))
                            and float(age_h) <= float(cfg.safety.backup_max_age_hours)
                        )
                        if bkp_info.get("ok") and fa_p_str and Path(fa_p_str).is_file():
                            fa_r = ET.parse(fa_p_str).getroot()
                            fa_sa_count = 0
                            for el_sa in fa_r.iter():
                                if el_sa.tag.split("}")[-1].lower() in ("sacode", "sa", "salapa"):
                                    tok_sa = (el_sa.text or "").strip()
                                    if tok_sa:
                                        fa_sa_count += 1
                                    if is_auto_transmission_sa(tok_sa):
                                        fa_known_auto_egs = True
                                        break
                            if (
                                not fa_known_auto_egs
                                and fa_sa_count >= 1
                                and is_fresh_backup
                                and not is_offline_import
                                and not is_vcm_or_unconfirmed
                                and svt_ist_p_str
                                and Path(svt_ist_p_str).is_file()
                            ):
                                svt_r = ET.parse(svt_ist_p_str).getroot()
                                ecu_els = [el for el in svt_r.iter() if el.tag.split("}")[-1].lower() == "ecu"]
                                distinct_svt_addrs: set[str] = set()
                                svt_has_egs = False
                                for ecu_el in ecu_els:
                                    diag_txt = master_ecu_hex(_extract_ecu_diag_from_element(ecu_el))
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

            standstill_loss_markers: list[str] = []
            if "speed" in telemetry_read_loss and vehicle_speed_kmh is None:
                standstill_loss_markers.append(f"TELEMETRY_READ_LOSS:speed({telemetry_read_loss['speed']})")
            if "gear" in telemetry_read_loss and not gear_position and not gear_conflict:
                standstill_loss_markers.append(f"TELEMETRY_READ_LOSS:gear({telemetry_read_loss['gear']})")
            gear_evidence = classify_gear_evidence(connect_has_egs, gear_position, gear_conflict)
            telemetry_missing = [
                k for k, value in (("voltage", voltage_v), ("rpm", rpm), ("speed", vehicle_speed_kmh)) if value is None
            ] + ([] if gear_evidence in ("measured", "not_applicable") else ["gear"])
            conflict_parts: list[str] = []
            if gear_conflict:
                conflict_parts.append(
                    f"{'+'.join(gear_conflict)} (source={gear_conflict_source or egs_grp}, ts_utc={gear_conflict_ts_utc})"
                )
            conflict_parts.extend(standstill_loss_markers)
            gear_conflict_ctx: str | None = "; ".join(conflict_parts) if conflict_parts else None
            comm_ok = bool(func_probe.get("ok") or gw_ident.get("ok") or motor_ident.get("ok"))
            if comm_ok:
                record_kwargs: dict[str, Any] = {
                    "vin": verified_vin,
                    "interface": interface,
                    "target_ip": eff_ip,
                    "voltage_v": voltage_v,
                    "rpm": rpm,
                    "vehicle_speed_kmh": vehicle_speed_kmh,
                    "gear_position": gear_position,
                    "voltage_measured_mono": voltage_measured_mono,
                    "rpm_measured_mono": rpm_measured_mono,
                    "speed_measured_mono": speed_measured_mono,
                    "gear_measured_mono": gear_measured_mono,
                    "series": plat.get("series", ""),
                    "mainseries": plat.get("mainseries", ""),
                    "architecture": detected_arch,
                    "drivetrain": drivetrain,
                    "gateway_prg": gw_prg,
                    "discovered_ecus": connect_discovered_ecus or None,
                    "has_egs": connect_has_egs,
                    "telemetry_source": "live_ediabas",
                    "reset_if_vin_missing": True,
                    "clear_missing_telemetry": True,
                }
                rvc_params: dict[str, inspect.Parameter] = {}
                try:
                    rvc_params = dict(inspect.signature(arbiter.record_vehicle_context).parameters)
                except (TypeError, ValueError):
                    rvc_params = {}
                has_rvc_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in rvc_params.values())
                if "gear_conflict" in rvc_params or has_rvc_var_kw:
                    record_kwargs["gear_conflict"] = gear_conflict_ctx
                if "rpm_bank1_measured_mono" in rvc_params or has_rvc_var_kw:
                    record_kwargs["rpm_bank1_measured_mono"] = rpm1_measured_mono
                    record_kwargs["rpm_bank2_measured_mono"] = rpm2_measured_mono
                if "voltage_min_v" in rvc_params or has_rvc_var_kw:
                    record_kwargs["voltage_min_v"] = voltage_min_v
                    record_kwargs["voltage_max_v"] = voltage_max_v
                if "rpm_conflict" in rvc_params or has_rvc_var_kw:
                    record_kwargs["rpm_conflict"] = rpm_conflict
                if "dual_dme" in rvc_params or has_rvc_var_kw:
                    record_kwargs["dual_dme"] = connect_dual_dme
                arbiter.record_vehicle_context(**record_kwargs)

            res = {
                "ok": comm_ok,
                "interface": interface,
                "enet_ip": eff_ip if not resolved_com else "",
                "com_port": resolved_com,
                "transport_notes": transport_notes,
                "vin": vin,
                "vin_source": vin_source,
                "vin_verified_from_vehicle": is_valid_vin(raw_vin),
                **({"vin_incomplete_reads": vin_obs.incomplete_reads} if vin_obs.incomplete_reads and not is_valid_vin(raw_vin) else {}),
                "series": plat.get("series", ""),
                "mainseries": plat.get("mainseries", ""),
                "architecture": detected_arch,
                "drivetrain": drivetrain,
                "dual_dme": connect_dual_dme,
                "gateway_prg": gw_prg,
                "voltage_v": voltage_v,
                "voltage_min_v": voltage_min_v,
                "voltage_max_v": voltage_max_v,
                "voltage_conflict": voltage_conflict,
                "rpm": rpm,
                "rpm_conflict": rpm_conflict,
                "vehicle_speed_kmh": vehicle_speed_kmh,
                "gear_position": gear_position,
                "gear_conflict": gear_conflict or None,
                "gear_conflict_detail": gear_conflict_ctx,
                "telemetry_read_loss": telemetry_read_loss or None,
                "telemetry_transport_complete": not bool(telemetry_read_loss),
                "telemetry_missing": telemetry_missing,
                "telemetry_complete": bool(
                    comm_ok and not telemetry_missing and not telemetry_read_loss and not voltage_conflict and not rpm_conflict
                ),
                "gear_evidence": gear_evidence,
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
            audit_completed(safety, res,
                "vehicle_connect",
                {
                    "ok": comm_ok,
                    "vin": vin,
                    "arch": detected_arch,
                    "drivetrain": drivetrain,
                    "enet_ip": eff_ip,
                    "voltage_v": voltage_v,
                    "voltage_conflict": voltage_conflict,
                    "rpm": rpm,
                    "gear_conflict": gear_conflict_ctx,
                },
            )
            return _json(res)

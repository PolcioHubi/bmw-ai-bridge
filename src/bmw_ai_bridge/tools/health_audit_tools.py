"""Universal vehicle health report and pre-purchase forensic audit tools."""

from __future__ import annotations

import re
import time
from datetime import (
    datetime,
    timezone,
)
from typing import Annotated, Any

from pydantic import Field

from ..arbiter import UnresolvedExecutionError
from ..clients.ista_client import _DCAN_INTERFACES
from ..diagnostics import (
    AuditVerdictBuilder,
    VehicleFacts,
    expand_powertrain_groups,
    is_ecu_not_fitted_response as _is_ecu_not_fitted_response,
)
from ..diagnostics.scanner import extract_ecu_physical_identity
from ..file_io import atomic_write_text
from ..mcp_helpers import (
    err_response,
    extract_first_value,
    extract_numeric_value,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..mcp_helpers.responses import SNAPSHOT_WRITE_LOCAL_ANN
from ..measurement_policy import is_dead_supply_line, is_unproven_dual_dme_zero, missing_signals
from ..operation_outcome import latched_fields, unknown_fields
from ..enet_link import EnetLinkWatch
from ..orchestrator import _detect_unresolved_execution
from ..presets import (
    F48_ECU_MAP,
    resolve_bmw_platform,
)
from ..safety import is_valid_vin
from ..server_helpers.transport import bind_opened_dcan_port
from ..server_helpers import (
    _build_psdz_live_params,
    _fresh_vehicle_ctx,
    _interface_family_3way,
    _normalize_ecu_vin,
    _resolve_esys_target,
    _resolve_live_ctx,
    _select_discovered_enet_vehicle,
)
from ..vin_policy import vins_agree, vins_conflict
from ..server_helpers.vin_telemetry import (
    VinObservations,
    ecu_vin_conflict_error,
    engine_rpm_probes,
    extract_ecu_vin_info,
    _extract_engine_rpm_detail,
    _extract_voltage_bounds,
)
from ..server_helpers.health_audit_helpers import (
    build_ecu_info_record,
    build_health_report_ecu_entries,
    build_health_report_voltage_probes,
    classify_edr_slot,
    evaluate_health_report_vin_consistency,
    evaluate_odometer_and_hours_plausibility,
    evaluate_psdz_forensics_result,
    finalize_prepurchase_verdict,
    battery_history_count,
    has_battery_measurement,
    is_acsm_edr_supported_prg,
    merge_dual_dme_rpm_detailed,
    parse_dde_operating_hours,
    read_gearbox_odometer,
    render_health_report_markdown,
    resolve_health_report_scan_targets,
    resolve_hv_battery_probe_args,
)
from ..server_helpers.prepurchase_helpers import (
    build_partial_ediabas_snapshot,
    build_prepurchase_dtc_observations,
    evaluate_cross_ecu_vins,
    render_prepurchase_markdown,
)
from ..server_helpers.vin_telemetry import assess_ediabas_telemetry_completeness
from .context import audit_completed
from .context import (
    ServerContext,
    _UnresolvedExecutionAbort,
)
from .param_types import (
    ComPortParam,
    EnetIpParam,
    InterfaceParam,
    ProjectParam,
    SeriesHintParam,
    VehicleInfoParam,
)


def _resolved_prg(ident: dict[str, Any]) -> str:
    """SGBD that EDIABAS loaded for a group, taken from its IDENT reply."""
    return str(extract_first_value(ident, ("VARIANTE", "ECU_SGBD")) or "").strip().lower() if ident.get("ok") else ""


def register_health_audit_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_kb = ctx.ista_kb
    ista_net = ctx.ista_net
    esys_java = ctx.esys_java
    ui_bus = ctx.ui_bus
    _ediabas_bus_lease = ctx._ediabas_bus_lease
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _latch_if_unresolved = ctx._latch_if_unresolved
    _infer_vehicle_architecture = ctx._infer_vehicle_architecture
    _probe_live_architecture = ctx._probe_live_architecture
    _is_confirmed_non_hybrid_single_dme_ice = ctx._is_confirmed_non_hybrid_single_dme_ice
    _resolve_transport_target = ctx._resolve_transport_target

    def _clear_stale_arbiter_vin_if_changed(live_vin: str, *, iface: str, target: str) -> None:
        if not is_valid_vin(live_vin):
            return
        cached = arbiter.get_fresh_context(vin="")
        cached_vin = str(cached.get("vin") or "").strip().upper()
        if not cached_vin or cached_vin == live_vin.strip().upper():
            return
        c_fam = _interface_family_3way(str(cached.get("interface") or ""))
        t_fam = _interface_family_3way(iface)
        if c_fam and t_fam and c_fam != t_fam:
            return
        c_ip = str(cached.get("target_ip") or "").strip().upper()
        t_ip = (target or "").strip().upper()
        if c_ip and t_ip and c_ip != t_ip:
            return
        arbiter.clear_vehicle_context()

    @mcp.tool(annotations=SNAPSHOT_WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def vehicle_health_report(
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        vin_hint: Annotated[str, Field(description="Optional 17-char VIN hint to select vehicle or pre-populate report.")] = "",
        scan_mode: Annotated[str, Field(description="ECU scan mode: 'auto', 'groups', 'f48_prg', 'f48_groups', 'eseries', or 'motorrad'.")] = "auto",
        include_psdz_ecu_health: Annotated[bool, Field(description="Also query live PSdZ/E-Sys ECU health and SVT summary.")] = False,
        include_freeze_frames: Annotated[bool, Field(description="Read DTC freeze-frame environmental data for active faults.")] = True,
        include_ecu_serials: Annotated[bool, Field(description="Query per-ECU serial numbers and HW/SW identification.")] = False,
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter for ISTA KB fault enrichment.")] = "",
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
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
            # Voltage and RPM are measured again below. Drop the older samples first, so that an early return, an
            # exception or a failed read leaves "no evidence" instead of a more favourable value from before.
            arbiter.invalidate_measurements(voltage=True, rpm=True)
            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_hi = _latch_if_unresolved(init_res, owner="ediabas", operation="health_report_init", default_proc="BmwIstaBridge.exe")
            if lt_hi is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_health_report aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={
                        **latched_fields(lt_hi),
                        "init": init_res,
                    },
                )
            if not init_res.get("ok"):
                return err_response("ERR_EDIABAS_FAULT", f"EDIABAS init failed: {init_res.get('error_text')}", extra={"init": init_res})
            eff_ip, port_note = bind_opened_dcan_port(interface, eff_ip, init_res)
            if port_note:
                resolved_com = eff_ip
                transport_notes.append(port_note)

            # Probe live bus whenever caller gave no explicit series/VIN hint (even if ctx_prev had a prior car on same IP/COM port),
            # falling back to inferred_arch if no functional PRG responds.
            if sm == "auto" and (not model_filter.strip() and not is_valid_vin(vin_hint)):
                arch = _probe_live_architecture(interface=interface, target=eff_ip, fallback_arch=inferred_arch or "BN2020_F_G_I")
                report["architecture"] = arch
            elif not inferred_arch and sm == "auto":
                arch = _probe_live_architecture(interface=interface, target=eff_ip)
                report["architecture"] = arch

            targets, arch = resolve_health_report_scan_targets(sm, arch)
            report["architecture"] = arch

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
            # Every VIN seen on this vehicle, verified or not; only a full VIN from a complete read verifies.
            hr_ecu_vins: dict[str, str] = {}
            hr_probe_vins = VinObservations()
            hr_link = EnetLinkWatch(interface, eff_ip)
            for cand_gw in gw_candidates:
                for v_job in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                    gw_vin = ista_net.call("ediabas_job", {"sgbd": cand_gw, "job": v_job, "interface": interface, "remote_host": eff_ip})
                    lt_gv = _latch_if_unresolved(gw_vin, owner="ediabas", operation=f"hr_vin_{cand_gw}_{v_job}", default_proc="BmwIstaBridge.exe")
                    if lt_gv is not None:
                        return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN VIN probe '{cand_gw}.{v_job}'; bus latched.", extra={**latched_fields(lt_gv)})
                    hr_link.check(gw_vin)
                    if gw_vin.get("ok"):
                        if gw_grp == gw_candidates[0] and cand_gw != gw_candidates[0]:
                            gw_grp = cand_gw
                        gw_vin_info = extract_ecu_vin_info(gw_vin)
                        hr_probe_vins.add(gw_vin_info, source=f"{cand_gw}.{v_job}")
                        vin_err = ecu_vin_conflict_error(gw_vin_info, source=f"{cand_gw}.{v_job}")
                        if vin_err is not None:
                            arbiter.clear_vehicle_context()
                            return vin_err
                        if gw_vin_info["verified_vin"]:
                            gw_grp = cand_gw
                            verified_hr_vin = gw_vin_info["verified_vin"]
                            report["vin"] = verified_hr_vin
                            report["vin_verified"] = True
                            report["vin_source"] = "ecu_ident"
                            break
                if verified_hr_vin:
                    break

            volt_v: float | None = None
            volt_min_v: float | None = None
            volt_max_v: float | None = None
            volt_measured_mono: float | None = None
            volt_probes = build_health_report_voltage_probes(gw_grp, gw_candidates, motor_grp, is_eseries)
            hr_telemetry_read_loss: dict[str, str] = {}
            saw_zero_volt = False
            # Samples are dated from before their request, so the age the write gate sees is never too low.
            for v_sgbd, v_job, v_args in volt_probes:
                probe_mono = time.monotonic()
                vp = ista_net.call("ediabas_job", {"sgbd": v_sgbd, "job": v_job, "args": v_args, "interface": interface, "remote_host": eff_ip})
                lt_vp = _latch_if_unresolved(vp, owner="ediabas", operation=f"hr_volt_{v_sgbd}_{v_job}", default_proc="BmwIstaBridge.exe")
                if lt_vp is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN voltage probe '{v_sgbd}.{v_job}'; bus latched.", extra={**latched_fields(lt_vp)})
                vp_a = assess_ediabas_telemetry_completeness(vp)
                if vp_a.has_data_loss:
                    hr_telemetry_read_loss["voltage"] = f"{v_sgbd}.{v_job}: {vp_a.reason}"
                    continue
                if not vp_a.trusted:
                    continue
                v_volts, v_min, v_max, _v_cands = _extract_voltage_bounds(vp)
                if v_volts is not None:
                    hr_telemetry_read_loss.pop("voltage", None)
                    if not is_dead_supply_line(v_volts):
                        volt_v = v_volts
                        volt_min_v = v_min
                        volt_max_v = v_max
                        volt_measured_mono = probe_mono
                        break
                    if not saw_zero_volt:
                        volt_measured_mono = probe_mono
                    saw_zero_volt = True
            if volt_v is None and saw_zero_volt:
                volt_v = 0.0
                volt_min_v = 0.0
                volt_max_v = 0.0

            rpm: float | None = None
            rpm_conflict_hr: str | None = None
            rpm_measured_mono: float | None = None
            rpm1_measured_mono_hr: float | None = None
            rpm2_measured_mono_hr: float | None = None
            hr_dual_dme: bool | None = None
            prev_hr_known_dual_dme = bool(
                verified_hr_vin
                and (
                    (hasattr(arbiter, "is_known_dual_dme") and arbiter.is_known_dual_dme(verified_hr_vin))
                    or (
                        str(ctx_prev.get("vin") or "").strip().upper() == verified_hr_vin
                        and (
                            ctx_prev.get("dual_dme") is True
                            or ctx_prev.get("drivetrain") == "dual_dme"
                            or any(k in (ctx_prev.get("discovered_ecus") or {}) for k in ("g_motor2", "d_motor2"))
                        )
                    )
                )
            )
            # Some engines report their speed only in a job that has to be sent to the resolved SGBD, so ask for its name first.
            m1_id_hr = ista_net.call("ediabas_job", {"sgbd": motor_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
            lt_m1 = _latch_if_unresolved(m1_id_hr, owner="ediabas", operation=f"hr_ident_{motor_grp}", default_proc="BmwIstaBridge.exe")
            if lt_m1 is not None:
                return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor_grp}.IDENT; bus latched.", extra={**latched_fields(lt_m1)})
            for r_sgbd, r_job, r_args in engine_rpm_probes(motor_grp, _resolved_prg(m1_id_hr)):
                probe_mono = time.monotonic()
                rp = ista_net.call("ediabas_job", {"sgbd": r_sgbd, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                lt_rp = _latch_if_unresolved(rp, owner="ediabas", operation=f"hr_rpm_{r_job}", default_proc="BmwIstaBridge.exe")
                if lt_rp is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN RPM probe '{r_job}'; bus latched.", extra={**latched_fields(lt_rp)})
                rp_a = assess_ediabas_telemetry_completeness(rp)
                if rp_a.has_data_loss:
                    hr_telemetry_read_loss["rpm"] = f"{r_sgbd}.{r_job}: {rp_a.reason}"
                    continue
                if rp_a.trusted:
                    rv, r_conf, _r_vals = _extract_engine_rpm_detail(rp)
                    if r_conf is not None:
                        hr_telemetry_read_loss.pop("rpm", None)
                        rpm = None
                        rpm_conflict_hr = f"{r_sgbd}.{r_job}: {r_conf}"
                        rpm1_measured_mono_hr = probe_mono
                        rpm_measured_mono = None
                        break
                    if rv is not None:
                        hr_telemetry_read_loss.pop("rpm", None)
                        rpm = rv
                        rpm1_measured_mono_hr = probe_mono
                        rpm_measured_mono = rpm1_measured_mono_hr
                        break
            # Cross-check Bank 2 DME2 (0x13) for dual-DME V8/V12 even when Bank 1 RPM failed or reported 0 RPM (#26, #09)
            motor2_grp_hr = "d_motor2" if is_eseries else ("g_motor2" if arch != "MOTORRAD" else "")
            if motor2_grp_hr:
                m2_id_hr = ista_net.call("ediabas_job", {"sgbd": motor2_grp_hr, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                lt_m2 = _latch_if_unresolved(m2_id_hr, owner="ediabas", operation=f"hr_ident_{motor2_grp_hr}", default_proc="BmwIstaBridge.exe")
                if lt_m2 is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor2_grp_hr}.IDENT; bus latched.", extra={**latched_fields(lt_m2)})
                if m2_id_hr.get("ok"):
                    hr_dual_dme = True
                    rpm2_hr: float | None = None
                    rpm2_conflict_hr: str | None = None
                    for r_sgbd, r_job, r_args in engine_rpm_probes(motor2_grp_hr, _resolved_prg(m2_id_hr)):
                        probe_mono = time.monotonic()
                        rp2 = ista_net.call("ediabas_job", {"sgbd": r_sgbd, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                        lt_rp2 = _latch_if_unresolved(rp2, owner="ediabas", operation=f"hr_rpm2_{r_job}", default_proc="BmwIstaBridge.exe")
                        if lt_rp2 is not None:
                            return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor2_grp_hr} RPM probe; bus latched.", extra={**latched_fields(lt_rp2)})
                        rp2_a = assess_ediabas_telemetry_completeness(rp2)
                        if rp2_a.has_data_loss:
                            hr_telemetry_read_loss["rpm_bank2"] = f"{r_sgbd}.{r_job}: {rp2_a.reason}"
                            continue
                        if rp2_a.trusted:
                            rv2, r2_conf, _r2_vals = _extract_engine_rpm_detail(rp2)
                            if r2_conf is not None:
                                hr_telemetry_read_loss.pop("rpm_bank2", None)
                                rpm2_hr = None
                                rpm2_conflict_hr = f"{r_sgbd}.{r_job}: {r2_conf}"
                                rpm2_measured_mono_hr = probe_mono
                                break
                            if rv2 is not None:
                                hr_telemetry_read_loss.pop("rpm_bank2", None)
                                rpm2_hr = rv2
                                rpm2_measured_mono_hr = probe_mono
                                break
                    rpm, rpm_measured_mono, rpm_conflict_hr = merge_dual_dme_rpm_detailed(
                        rpm,
                        rpm1_measured_mono_hr,
                        rpm2_hr,
                        rpm2_measured_mono_hr,
                        rpm1_conflict=rpm_conflict_hr,
                        rpm2_conflict=rpm2_conflict_hr,
                    )
                elif prev_hr_known_dual_dme:
                    hr_dual_dme = True
                    m2_err_hr = str(m2_id_hr.get("error_text") or m2_id_hr.get("error") or "unreachable").strip()
                    hr_telemetry_read_loss["rpm_bank2"] = f"{motor2_grp_hr}.IDENT: known_dual_dme_bank2_unreachable({m2_err_hr})"
                    if is_unproven_dual_dme_zero(rpm, rpm1_measured_mono_hr, None):
                        rpm = None
                        rpm_measured_mono = None
                elif _is_ecu_not_fitted_response(m2_id_hr):
                    hr_dual_dme = False
            hr_speed_kmh: float | None = None
            hr_speed_measured_mono: float | None = None
            # Never synthesize rpm=0.0 from IFH-0009 + wheel speed (PHEV with unresponsive DME can have running ICE!)
            report["voltage_v"] = volt_v
            if volt_min_v is not None:
                report["voltage_min_v"] = volt_min_v
            if volt_max_v is not None:
                report["voltage_max_v"] = volt_max_v
            report["rpm"] = rpm
            if rpm_conflict_hr:
                report["rpm_conflict"] = rpm_conflict_hr
            if hr_dual_dme is not None:
                report["dual_dme"] = hr_dual_dme
            if hr_telemetry_read_loss:
                report["telemetry_read_loss"] = hr_telemetry_read_loss
                report["warnings"].append(f"EDIABAS telemetry read loss ({hr_telemetry_read_loss}); affected metrics invalidated.")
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
            if is_valid_vin(verified_hr_vin):
                hr_ecu_vins["initial_probe"] = verified_hr_vin
            for seen_vin in hr_probe_vins.all_vins:
                if seen_vin != verified_hr_vin:
                    hr_ecu_vins[f"unverified_probe_{len(hr_ecu_vins)}"] = seen_vin
            f48_prg_to_grp = {str(e.get("prg") or "").lower(): str(e.get("grp") or "").lower() for e in F48_ECU_MAP if e.get("prg") and e.get("grp")}

            def _hr_on_ident(sgbd: str, real_prg: str, ident: dict[str, Any]) -> dict[str, Any] | None:
                nonlocal verified_hr_vin
                ecu_addr_val = extract_first_value(ident, ("ID_SG_ADR", "ADR", "ECU_ADR"))
                ecu_addr_present = ecu_addr_val is not None and (not isinstance(ecu_addr_val, str) or bool(ecu_addr_val.strip()))
                vin_info = extract_ecu_vin_info(ident)
                if vin_info["vin_conflict"] or vin_info["vin_suffix_conflict"]:
                    for seen in (*vin_info["full_vins"], *vin_info["short_vins"]):
                        hr_ecu_vins[f"conflict_{len(hr_ecu_vins)}"] = seen
                    return None
                id_vin = str(vin_info["best_vin"])
                if id_vin:
                    # Key by unique ECU identity (PRG + diag address / target) so two ECUs sharing a PRG NEVER overwrite each other's VIN (#465 [P1])
                    base_vin_key = real_prg or sgbd
                    vin_key = f"{base_vin_key}@{str(ecu_addr_val).strip()}" if ecu_addr_present else base_vin_key
                    if vin_key in hr_ecu_vins and hr_ecu_vins[vin_key] != id_vin:
                        suffix = 2
                        while f"{vin_key}#{suffix}" in hr_ecu_vins:
                            suffix += 1
                        vin_key = f"{vin_key}#{suffix}"
                    hr_ecu_vins[vin_key] = id_vin
                    if not verified_hr_vin and vin_info["verified_vin"]:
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
                    ser_r = hr_scanner._call_checked(f"hr_serial_{sgbd}", "ediabas_job", {"sgbd": sgbd, "job": "SERIENNUMMER_LESEN", "interface": interface, "remote_host": eff_ip}, deadline=hr_deadline)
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
                    aif_r = hr_scanner._call_checked(f"hr_aif_{sgbd}", "ediabas_job", {"sgbd": sgbd, "job": "AIF_LESEN", "interface": interface, "remote_host": eff_ip}, deadline=hr_deadline)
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
                ecu_info_rec = build_ecu_info_record(sgbd, real_prg, ident, ecu_addr_val, ecu_addr_present, ser_val)
                ecu_serials = report.setdefault("ecu_serials", [])
                serial_key = (ecu_info_rec.get("sgbd"), ecu_info_rec.get("diag_hex"))
                if not any((r.get("sgbd"), r.get("diag_hex")) == serial_key for r in ecu_serials):
                    ecu_serials.append(ecu_info_rec)
                return {"ecu_info": ecu_info_rec}

            hr_scanner = orch.make_scanner(owner="ediabas", vin_hint=verified_hr_vin or vin_hint)
            hr_deadline = time.monotonic() + 120.0

            def _hr_vehicle_facts() -> VehicleFacts:
                known = bool(verified_hr_vin) and arbiter.is_known_dual_dme(verified_hr_vin)
                return VehicleFacts(verified_hr_vin, bool(hr_dual_dme) or prev_hr_known_dual_dme or known)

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
                vehicle_facts=_hr_vehicle_facts,
                defer_descriptions=True,
            )
            discovered_map.update(hr_scan.discovered_ecus)
            if any(k in discovered_map for k in ("g_motor2", "d_motor2")) and rpm2_measured_mono_hr is None:
                # The second engine ECU answered only during the scan, after RPM had been read from the first one.
                hr_dual_dme = True
                report["dual_dme"] = True
                if is_unproven_dual_dme_zero(rpm, rpm1_measured_mono_hr, None):
                    rpm = None
                    rpm_measured_mono = None
                    report["rpm"] = None
                    report["warnings"].append(
                        "Second engine ECU was found after the RPM read; 0 RPM from one bank does not prove that the engine is off."
                    )
            report["ecus"].extend(build_health_report_ecu_entries(hr_scan))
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
                    snap_unres = res_j if isinstance(res_j, dict) else unknown_fields()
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
                    snap_unres or unknown_fields(),
                    owner="ediabas",
                    operation="vehicle_health_report_snapshot",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=verified_hr_vin,
                ) or active_latch_hr or {}
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_health_report encountered an UNKNOWN/unresolved live EDIABAS call; bus latched safely.",
                    extra={
                        **latched_fields(lt_hr),
                        "bus_latched_unresolved": True,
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
            report["powertrain"] = hr_scan.powertrain
            report["scan_status"] = hr_scan.scan_status
            report["ok"] = hr_scan.ok
            report["partial_scan"] = hr_scan.partial_scan
            report["warnings"].extend(hr_scan.warnings)
            report["telemetry_missing"] = missing_signals({"voltage": volt_v, "rpm": rpm})
            if report["telemetry_missing"]:
                report["warnings"].append(
                    f"Not measured: {', '.join(report['telemetry_missing'])}. This report shows partial data; "
                    "a live write needs these readings from vehicle_connect."
                )
            hr_vin_mismatch, clear_arb_ctx, hr_vin_err = evaluate_health_report_vin_consistency(
                hr_ecu_vins=hr_ecu_vins,
                req_hr_vin_hint=req_hr_vin_hint,
                disc_hr_vin=disc_hr_vin,
                verified_hr_vin=verified_hr_vin,
                eff_ip=eff_ip,
                report=report,
            )
            if not verified_hr_vin and hr_probe_vins.incomplete_reads:
                report["vin_incomplete_reads"] = hr_probe_vins.incomplete_reads
                report["warnings"].append(
                    f"VIN was only seen in incomplete EDIABAS responses ({hr_probe_vins.incomplete_reads}); it is NOT verified."
                )
            if clear_arb_ctx:
                arbiter.clear_vehicle_context()
            if hr_vin_err is not None:
                return hr_vin_err
            if not hr_vin_mismatch:
                _clear_stale_arbiter_vin_if_changed(verified_hr_vin, iface=interface, target=eff_ip)
            # Voltage and RPM were measured on this lease whether or not any fault memory could be read afterwards, so an
            # unfavourable value must reach the write gate too. Without a VIN and without a usable scan nothing binds them.
            if not hr_vin_mismatch and (report["ok"] or is_valid_vin(verified_hr_vin)):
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
                known_ecus = dict((prev_hr_ctx or {}).get("discovered_ecus") or {})
                arbiter.record_vehicle_context(
                    vin=verified_hr_vin, interface=interface, target_ip=eff_ip,
                    voltage_v=volt_v, voltage_min_v=volt_min_v, voltage_max_v=volt_max_v,
                    rpm=rpm, rpm_conflict=rpm_conflict_hr,
                    vehicle_speed_kmh=hr_speed_kmh,
                    voltage_measured_mono=volt_measured_mono,
                    rpm_measured_mono=rpm_measured_mono,
                    rpm_bank1_measured_mono=rpm1_measured_mono_hr,
                    rpm_bank2_measured_mono=rpm2_measured_mono_hr,
                    speed_measured_mono=hr_speed_measured_mono,
                    series=str(hr_plat.get("series") or ""),
                    mainseries=str(hr_plat.get("mainseries") or ""),
                    architecture=arch,
                    # A failed scan proves no ECU absent: keep the equipment already known for this VIN.
                    discovered_ecus=discovered_map if report["ok"] else {**known_ecus, **discovered_map},
                    has_egs=hr_has_egs,
                    dual_dme=hr_dual_dme,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    # Do NOT wipe fresh vehicle_speed_kmh / gear_position captured by vehicle_connect on the same VIN,
                    # BUT DO invalidate stale voltage_v/rpm if our live probes failed or saw a dual-DME contradiction!
                    clear_missing_telemetry=False,
                    clear_missing_voltage=True,
                    clear_missing_rpm=True,
                )

        # The vehicle bus is free again: local ISTA KB / OpenCAFDMap lookups may be slow without blocking it.
        report["warnings"].extend(hr_scanner.describe_faults(hr_scan, model_filter=eff_model_filter))
        if hr_scan.description_status:
            report["fault_description_status"] = hr_scan.description_status

        if include_psdz_ecu_health and not is_eseries and interface.strip().upper() not in _DCAN_INTERFACES:
            if not eff_ip:
                report["warnings"].append(
                    "PSdZ live ECU health was requested (include_psdz_ecu_health=True) but gateway IP (enet_ip) could not be resolved; skipped."
                )
            else:
                eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=report["vin"], psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
                try:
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
                except Exception as psdz_exc:  # noqa: BLE001
                    hr_psdz = {"ok": False, "error": f"{type(psdz_exc).__name__}: {psdz_exc}"}
                    report["warnings"].append(f"Optional PSdZ live ECU health failed ({hr_psdz['error']}); EDIABAS results preserved.")
                report["psdz_ecu_health"] = hr_psdz
                vcm_backup = hr_psdz.get("vcm_backup") if isinstance(hr_psdz, dict) else None
                if isinstance(vcm_backup, dict) and (vcm_backup.get("vin_mismatch") or vcm_backup.get("fa_vin_mismatch")):
                    report["warnings"].append(
                        "The VCM backup in this car belongs to another VIN (see psdz_ecu_health.vcm_backup). "
                        "An ECU may come from another car. Do not restore the FA or the I-Steps from this backup."
                    )
                if isinstance(hr_psdz, dict) and _detect_unresolved_execution(hr_psdz) is not None:
                    return _bounded(
                        {
                            "ok": False,
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "error": "vehicle_health_report aborted because PSdZ live_ecu_health ended in UNKNOWN/timeout state; bus latched safely.",
                            "partial": True,
                            **latched_fields(hr_psdz.get("unresolved_operation")),
                            "bus_latched_unresolved": bool(hr_psdz.get("bus_latched_unresolved", True)),
                            "psdz_ecu_health": hr_psdz,
                            "partial_ediabas_report": build_partial_ediabas_snapshot(
                                report, kind="health_report", missing_stages=["psdz_ecu_health"]
                            ),
                        },
                        prefix="health_report_unknown",
                        write_overflow_file=False,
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
        local_files_written: list[str] = []
        # Attach pending session_close BEFORE exporting JSON so disk file and bounded MCP reply stay consistent (#39)
        ctx.consume_pending_session_close(report)
        try:
            atomic_write_text(json_p, _json(report), encoding="utf-8")
            report["export_json_path"] = str(json_p)
            report["report_json_path"] = str(json_p)
            local_files_written.append(str(json_p))
            export_status["json"] = "ok"
        except OSError as j_exc:
            export_status["json"] = f"error: {j_exc}"
            report["export_json_error"] = str(j_exc)
            report["warnings"].append(f"JSON health report export failed: {j_exc}")

        md_text = render_health_report_markdown(report, interface=interface, eff_ip=eff_ip, targets_count=len(targets))
        try:
            atomic_write_text(md_p, md_text, encoding="utf-8")
            report["export_md_path"] = str(md_p)
            local_files_written.append(str(md_p))
            export_status["markdown"] = "ok"
        except OSError as md_exc:
            export_status["markdown"] = f"error: {md_exc}"
            report["export_md_error"] = str(md_exc)
            report["warnings"].append(f"Markdown health report export failed: {md_exc}")
        report["export_status"] = export_status
        report["export_complete"] = export_status.get("json") == "ok" and export_status.get("markdown") == "ok"
        report["local_files_written"] = local_files_written
        report["export_scope"] = "health_report_data_json" if export_status.get("json") == "ok" else ("health_report_md" if local_files_written else "none")
        if ui_bus is not None:
            rec_fn = getattr(ui_bus, "record_health_snapshot", None)
            if callable(rec_fn):
                rec_fn(report)
        try:
            audit_completed(safety, report, "vehicle_health_report", {"vin": vin_slug, "ok": report["ok"], "fault_count": len(report["faults_summary"])})
        except OSError as audit_exc:
            report["audit_warning"] = f"Audit log write failed (health reports preserved): {audit_exc}"
            report["warnings"].append(report["audit_warning"])
        return _bounded(
            report,
            prefix="health_report",
            write_overflow_file=False,
            data_export_path=str(json_p) if export_status.get("json") == "ok" else "",
            data_export_field="report_json_path",
            export_scope=report["export_scope"],
        )

    @mcp.tool(annotations=SNAPSHOT_WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def vehicle_pre_purchase_audit(
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        vin_hint: Annotated[str, Field(description="Optional 17-char VIN hint for vehicle selection and cross-ECU check.")] = "",
        series_hint: SeriesHintParam = "",
        include_psdz_forensics: Annotated[bool, Field(description="Include live PSdZ/E-Sys SVT and flash-counter forensic checks.")] = True,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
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
            aud_link = EnetLinkWatch(interface, eff_ip)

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
                aud_link.check(r)
                return r

            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_init = _latch_if_unresolved(init_res, owner="ediabas", operation="pre_purchase_init", default_proc="BmwIstaBridge.exe")
            if lt_init is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "Pre-purchase audit aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={**latched_fields(lt_init), "init": init_res},
                )
            if not init_res.get("ok"):
                return err_response("ERR_EDIABAS_FAULT", f"EDIABAS init failed: {init_res.get('error_text')}", extra={"init": init_res})
            eff_ip, port_note = bind_opened_dcan_port(interface, eff_ip, init_res)
            if port_note:
                resolved_com = eff_ip
                transport_notes.append(port_note)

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
            ecu_vin_identities: dict[str, tuple[str, str] | None] = {}
            verified_audit_vin = ""

            def _aud_on_ident(grp: str, real_prg: str, ident: dict[str, Any]) -> dict[str, Any] | None:
                nonlocal verified_audit_vin
                eff_prg = real_prg or grp
                discovered_prgs[grp] = eff_prg
                obs = VinObservations()
                ecu_vin = ""

                def _accept(res: dict[str, Any], source: str) -> bool:
                    """Notes the VINs of one response; True when this ECU needs no further VIN read."""
                    nonlocal ecu_vin
                    vin_info = extract_ecu_vin_info(res)
                    obs.add(vin_info, source=f"{grp}({eff_prg}).{source}")
                    ecu_vin = str(vin_info["verified_vin"])
                    agreement = obs.classify()
                    return bool(ecu_vin or agreement["vin_conflict"] or agreement["vin_suffix_conflict"])

                if not _accept(ident, "IDENT"):
                    for vj in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN"):
                        vr = aud_scanner._call_checked(f"vin_{grp}_{vj}", "ediabas_job", {"sgbd": grp, "job": vj, "interface": interface, "remote_host": eff_ip}, deadline=aud_deadline)
                        if isinstance(vr, dict) and vr.get("ok") and _accept(vr, vj):
                            break
                agreement = obs.classify()
                if agreement["vin_conflict"] or agreement["vin_suffix_conflict"]:
                    for seen in obs.all_vins:
                        audit["ecu_vins"][f"conflict_{len(audit['ecu_vins'])}"] = seen
                    return None
                vin_is_verified = bool(ecu_vin)
                if not vin_is_verified:
                    # Still compared with the other ECUs, but neither verified nor counted as an independent source.
                    ecu_vin = str(agreement["best_vin"])
                    if obs.incomplete_reads:
                        audit.setdefault("vin_incomplete_reads", []).extend(obs.incomplete_reads)
                if ecu_vin:
                    aud_vin_key = f"{grp}({eff_prg})"
                    if aud_vin_key in audit["ecu_vins"] and audit["ecu_vins"][aud_vin_key] != ecu_vin:
                        sfx = 2
                        while f"{aud_vin_key}#{sfx}" in audit["ecu_vins"]:
                            sfx += 1
                        aud_vin_key = f"{aud_vin_key}#{sfx}"
                    audit["ecu_vins"][aud_vin_key] = ecu_vin
                    ecu_vin_identities[aud_vin_key] = (
                        extract_ecu_physical_identity(ident, fallback_prg=real_prg) if vin_is_verified else None
                    )
                    if vin_is_verified and not verified_audit_vin:
                        verified_audit_vin = ecu_vin
                        audit["vin"] = ecu_vin
                        audit["vin_verified"] = True
                return {"eff_prg": eff_prg}

            try:
                aud_scanner = orch.make_scanner(owner="ediabas", vin_hint=audit.get("vin") or vin_hint)
                aud_deadline = time.monotonic() + 120.0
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
                    vehicle_facts=lambda: VehicleFacts(
                        verified_audit_vin, bool(verified_audit_vin) and arbiter.is_known_dual_dme(verified_audit_vin)
                    ),
                )
                audit["powertrain"] = aud_scan.powertrain
                responding = aud_scan.responding_ecus
                dtc_reads_ok = aud_scan.dtc_reads_ok
                dtc_reads_failed = aud_scan.dtc_reads_failed
                dtc_bundle = build_prepurchase_dtc_observations(aud_scan, airbag_grp=airbag_grp)
                dtc_failed_ecus = dtc_bundle["dtc_failed_ecus"]
                audit["dtc_observations_by_ecu"] = dtc_bundle["observations"]
                audit["dtc_summary"] = dtc_bundle["dtc_summary"]
                audit["dtc_counts_by_ecu"] = dtc_bundle["dtc_counts_by_ecu"]
                audit["dtc_observed_counts_by_ecu"] = dtc_bundle["dtc_observed_counts_by_ecu"]
                if dtc_bundle["dtc_codes_by_ecu"]:
                    audit["dtc_codes_by_ecu"] = dtc_bundle["dtc_codes_by_ecu"]
                if dtc_bundle["dtc_read_errors"]:
                    audit["dtc_read_errors"] = dtc_bundle["dtc_read_errors"]
                for acsm_w in dtc_bundle["acsm_warnings"]:
                    vb.warn("acsm_fault_memory", acsm_w)

                # 2. Cross-ECU VIN consistency check (fail-closed via AuditVerdictBuilder):
                unique_vin17, unique_vin7, short_vin_ecus, invalid_vin_ecus = evaluate_cross_ecu_vins(
                    audit["ecu_vins"]
                )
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
                            bdc_assess = assess_ediabas_telemetry_completeness(bdc_hist)
                            if not bdc_assess.trusted or not has_battery_measurement(bdc_hist.get("sets"), "history"):
                                if bdc_assess.has_data_loss:
                                    audit.setdefault("incomplete_reads", {})["bdc_battery_predamage_history"] = f"{eff_gw_grp}: {bdc_assess.reason}"
                                bdc_reason = bdc_assess.reason or bdc_hist.get("error_text") or bdc_hist.get("error") or "empty payload"
                                vb.unavailable(
                                    "bdc_battery_predamage_history",
                                    f"Gateway/BDC ({eff_gw_grp}) battery pre-damage history (STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE) read failed or was incomplete "
                                    f"({bdc_reason}); battery deep-discharge/abuse history could NOT be verified.",
                                )
                            elif (hist_n := battery_history_count(bdc_hist.get("sets"))) > 0:
                                vb.warn(
                                    "bdc_battery_predamage_history",
                                    f"Gateway/BDC ({eff_gw_grp}) recorded {hist_n:g} battery pre-damage event(s) (deep discharge or abuse); "
                                    "check the 12 V battery.",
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
                    read_gearbox_odometer(_aud_job, egs_prg, {"interface": interface, "remote_host": eff_ip}, audit, vb)
                    if egs_prg.startswith(("gsb", "gsz")):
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
                        k_km_assess = assess_ediabas_telemetry_completeness(k_km)
                        if k_km_assess.trusted:
                            km_k = extract_numeric_value(k_km, ("GWSZ_ANZEIGE_WERT", "GWSZ_WERT", "GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_k is not None and 0 < km_k < 2_000_000:
                                audit["odometer_sources"]["kombi_km"] = km_k
                                break
                        elif k_km_assess.has_data_loss:
                            audit.setdefault("incomplete_reads", {})["kombi_km"] = f"{k_prg}.{k_job}: {k_km_assess.reason}"
                            km_k_partial = extract_numeric_value(k_km, ("GWSZ_ANZEIGE_WERT", "GWSZ_WERT", "GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_k_partial is not None and 0 < km_k_partial < 2_000_000:
                                audit.setdefault("untrusted_partial_odometer_sources", {})["kombi_km"] = km_k_partial
                if eff_gw_grp in discovered_prgs:
                    gw_prg_o = discovered_prgs[eff_gw_grp]
                    for gw_job, gw_args in (
                        ("STATUS_LESEN", "ARG;KILOMETERSTAND"),
                        ("STATUS_LESEN", "ARG;KM_STAND"),
                        ("STATUS_LESEN", "ARG;GWSZ_ANZEIGE_WERT"),
                        ("STATUS_KILOMETERSTAND", ""),
                        ("STATUS_ABSOLUTER_GWSZ", ""),
                    ):
                        gw_km = _aud_job(f"bdc_km_{gw_job}", {"sgbd": gw_prg_o, "job": gw_job, "args": gw_args, "interface": interface, "remote_host": eff_ip})
                        gw_km_assess = assess_ediabas_telemetry_completeness(gw_km)
                        if gw_km_assess.trusted:
                            km_gw = extract_numeric_value(gw_km, ("GWSZ_ANZEIGE_WERT", "GWSZ_WERT", "GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_gw is not None and 0 < km_gw < 2_000_000:
                                audit["odometer_sources"]["bdc_km"] = km_gw
                                break
                        elif gw_km_assess.has_data_loss:
                            audit.setdefault("incomplete_reads", {})["bdc_km"] = f"{gw_prg_o}.{gw_job}: {gw_km_assess.reason}"
                            km_gw_partial = extract_numeric_value(gw_km, ("GWSZ_ANZEIGE_WERT", "GWSZ_WERT", "GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_gw_partial is not None and 0 < km_gw_partial < 2_000_000:
                                audit.setdefault("untrusted_partial_odometer_sources", {})["bdc_km"] = km_gw_partial
                if motor_grp in discovered_prgs:
                    m_prg = discovered_prgs[motor_grp]
                    if m_prg.startswith("dde") or bool(re.match(r"^d[4-9]\d", m_prg)):
                        op_h = _aud_job("dde_hours", {"sgbd": m_prg, "job": "STATUS_BETRIEBSSTUNDENZAEHLER", "interface": interface, "remote_host": eff_ip})
                        parse_dde_operating_hours(op_h, m_prg, audit, vb)
                        audit["powertrain_wear"]["diesel_dpf_regen"] = _aud_job("dde_dpf", {"sgbd": m_prg, "job": "STATUS_REGENERATION_CSF", "interface": interface, "remote_host": eff_ip})
                        audit["powertrain_wear"]["diesel_scr_stats"] = _aud_job("dde_scr", {"sgbd": m_prg, "job": "FASTA_SCR_STATISTIK_LESEN", "interface": interface, "remote_host": eff_ip})
                if not is_motorrad:
                    if airbag_grp in discovered_prgs:
                        if not is_eseries:
                            ab_prg = str(discovered_prgs[airbag_grp] or "").lower()
                            if is_acsm_edr_supported_prg(ab_prg, airbag_grp):
                                vb.add_required("acsm_edr_crash_check")
                                edr_errors: list[str] = []
                                edr_confirmed_empty = 0
                                edr_slot_states: dict[str, str] = {}
                                edr_sgbd = ab_prg or airbag_grp
                                for edr_idx in (1, 2):
                                    edr_r = _aud_job(f"acsm_edr_{edr_idx}", {"sgbd": edr_sgbd, "job": f"STATUS_EDR_READ_PUBLIC_DATA_{edr_idx}", "interface": interface, "remote_host": eff_ip})
                                    edr_assess = assess_ediabas_telemetry_completeness(edr_r)
                                    # Single 3-state EDR classifier (#38): populated / confirmed_empty / unknown
                                    edr_cls = classify_edr_slot(edr_r, assess=edr_assess)
                                    edr_slot_states[f"slot_{edr_idx}"] = edr_cls.state
                                    if edr_cls.state == "populated":
                                        audit["acsm_edr_crash_records"].append({
                                            "record": edr_idx,
                                            "sets": edr_r.get("sets"),
                                            **({"partial_read": True, "completeness_reason": edr_assess.reason} if edr_cls.partial_read else {}),
                                        })
                                        if edr_cls.partial_read:
                                            edr_errors.append(f"slot_{edr_idx}: {edr_cls.reason or 'incomplete read'}")
                                            if edr_assess.has_data_loss:
                                                audit.setdefault("incomplete_reads", {})[f"acsm_edr_{edr_idx}"] = f"{edr_sgbd}: {edr_assess.reason}"
                                    elif edr_cls.state == "confirmed_empty":
                                        edr_confirmed_empty += 1
                                    else:
                                        edr_errors.append(f"slot_{edr_idx}: {edr_cls.reason}")
                                        if edr_assess.has_data_loss:
                                            audit.setdefault("incomplete_reads", {})[f"acsm_edr_{edr_idx}"] = f"{edr_sgbd}: {edr_assess.reason}"
                                audit["acsm_edr_slot_states"] = edr_slot_states
                                # Evaluate detected EDR crash records INDEPENDENTLY of unreadable/unknown slot errors (#37)
                                if audit["acsm_edr_crash_records"]:
                                    vb.fail(
                                        "acsm_edr_crash_check",
                                        f"ACSM EDR CRASH DATA PRESENT: {len(audit['acsm_edr_crash_records'])} populated Event Data Recorder slot(s) found on {ab_prg}!",
                                    )
                                if edr_errors:
                                    audit["acsm_edr_read_errors"] = edr_errors
                                    if audit["acsm_edr_crash_records"]:
                                        vb.warn(
                                            "acsm_edr_completeness",
                                            f"ACSM EDR crash recorder read was incomplete/unknown on {len(edr_errors)}/2 slot(s) ({ab_prg}: {edr_errors}); populated crash record(s) preserved.",
                                        )
                                    else:
                                        vb.unavailable(
                                            "acsm_edr_crash_check",
                                            f"ACSM EDR crash recorder read failed, was incomplete, or returned unrecognized/metadata-only data on {len(edr_errors)}/2 slot(s) ({ab_prg}: {edr_errors}); crash history could NOT be verified clean.",
                                        )
                                elif not audit["acsm_edr_crash_records"]:
                                    if edr_confirmed_empty == 2:
                                        vb.ok("acsm_edr_crash_check", "ACSM EDR crash recorder slots confirmed empty.")
                                    else:
                                        vb.unavailable(
                                            "acsm_edr_crash_check",
                                            f"ACSM EDR crash recorder confirmed empty on only {edr_confirmed_empty}/2 slot(s) ({ab_prg}); crash history could NOT be verified clean.",
                                        )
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
                    soh_args, iso_args = resolve_hv_battery_probe_args(sme_prg)
                    ev_soh: dict[str, Any] = {"ok": False, "error": "no SoH probe executed"}
                    ev_soh_assess = assess_ediabas_telemetry_completeness(ev_soh)
                    for s_arg in soh_args:
                        ev_soh = _aud_job("ev_hv_soh", {"sgbd": sme_prg, "job": "STATUS_LESEN", "args": s_arg, "interface": interface, "remote_host": eff_ip})
                        ev_soh_assess = assess_ediabas_telemetry_completeness(ev_soh)
                        if ev_soh_assess.trusted and has_battery_measurement(ev_soh.get("sets"), "soh"):
                            break
                    ev_iso: dict[str, Any] = {"ok": False, "error": "no isolation probe executed"}
                    ev_iso_assess = assess_ediabas_telemetry_completeness(ev_iso)
                    for i_arg in iso_args:
                        ev_iso = _aud_job("ev_hv_iso", {"sgbd": sme_prg, "job": "STATUS_LESEN", "args": i_arg, "interface": interface, "remote_host": eff_ip})
                        ev_iso_assess = assess_ediabas_telemetry_completeness(ev_iso)
                        if ev_iso_assess.trusted and has_battery_measurement(ev_iso.get("sets"), "isolation"):
                            break
                    audit["powertrain_wear"]["ev_hv_soh"] = ev_soh
                    audit["powertrain_wear"]["ev_hv_isolation"] = ev_iso
                    if not ev_soh_assess.trusted or not has_battery_measurement(ev_soh.get("sets"), "soh"):
                        if ev_soh_assess.has_data_loss:
                            audit.setdefault("incomplete_reads", {})["ev_hv_soh"] = f"{sme_prg}: {ev_soh_assess.reason}"
                        soh_reason = ev_soh_assess.reason or ev_soh.get("error_text") or ev_soh.get("error") or "empty payload"
                        vb.unavailable(
                            "ev_hv_soh",
                            f"EV/PHEV HV battery ({sme_prg}) State-of-Health (SoH) read failed or was incomplete "
                            f"({soh_reason}); traction battery degradation could NOT be verified.",
                        )
                    else:
                        vb.ok("ev_hv_soh", "EV/PHEV HV battery SoH read.")
                    if not ev_iso_assess.trusted or not has_battery_measurement(ev_iso.get("sets"), "isolation"):
                        if ev_iso_assess.has_data_loss:
                            audit.setdefault("incomplete_reads", {})["ev_hv_isolation"] = f"{sme_prg}: {ev_iso_assess.reason}"
                        iso_reason = ev_iso_assess.reason or ev_iso.get("error_text") or ev_iso.get("error") or "empty payload"
                        vb.unavailable(
                            "ev_hv_isolation",
                            f"EV/PHEV HV battery ({sme_prg}) isolation resistance read failed or was incomplete "
                            f"({iso_reason}); HV insulation safety could NOT be verified.",
                        )
                    else:
                        vb.ok("ev_hv_isolation", "EV/PHEV HV battery isolation resistance read.")
            except _UnresolvedExecutionAbort as ua:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    f"Pre-purchase audit aborted immediately because '{ua.operation}' returned UNKNOWN/process_left_running; bus latched safely.",
                    extra={
                        **latched_fields(ua.latch),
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
            # Unverified and short readings count as well: they can prove another car although they cannot prove this one.
            aud_seen_vins = [v for v in (verified_audit_vin, *audit["ecu_vins"].values()) if v]
            aud_vin_mismatch = vins_conflict(aud_seen_vins)
            disc_ecu_vin_mismatch = is_valid_vin(disc_hr_vin) and any(not vins_agree(disc_hr_vin, v) for v in aud_seen_vins)
            if disc_ecu_vin_mismatch:
                vb.fail(
                    "cross_ecu_vin_consistency",
                    f"ENET DISCOVERY vs ECU VIN MISMATCH: discovery={disc_hr_vin} vs ECU={verified_audit_vin or aud_seen_vins}",
                )
            if disc_ecu_vin_mismatch or aud_vin_mismatch:
                audit["vin"] = ""
                audit["vin_verified"] = False
                audit["vin_mismatch"] = True
                arbiter.clear_vehicle_context()
            if req_hr_vin_hint and not aud_vin_mismatch:
                if any(not vins_agree(req_hr_vin_hint, v) for v in aud_seen_vins):
                    arbiter.clear_vehicle_context()
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Pre-purchase audit vehicle VIN '{verified_audit_vin or aud_seen_vins[0]}' does NOT match requested vin_hint '{req_hr_vin_hint}'.",
                        extra={"requested_vin_hint": req_hr_vin_hint, "actual_vehicle_vin": verified_audit_vin, "enet_ip": eff_ip},
                    )
            if not disc_ecu_vin_mismatch and not aud_vin_mismatch:
                _clear_stale_arbiter_vin_if_changed(verified_audit_vin, iface=interface, target=eff_ip)
            if audit["ok"] and not disc_ecu_vin_mismatch and not aud_vin_mismatch:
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
                try:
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
                except Exception as psdz_exc:  # noqa: BLE001
                    ph = {"ok": False, "error": f"{type(psdz_exc).__name__}: {psdz_exc}"}
                audit["psdz_forensics"] = ph
                if isinstance(ph, dict) and _detect_unresolved_execution(ph) is not None:
                    return _bounded(
                        {
                            "ok": False,
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "error": "vehicle_pre_purchase_audit aborted because PSdZ live_ecu_health ended in UNKNOWN/timeout state; bus latched safely.",
                            "verdict": "INCOMPLETE",
                            "partial": True,
                            **latched_fields(ph.get("unresolved_operation")),
                            "bus_latched_unresolved": bool(ph.get("bus_latched_unresolved", True)),
                            "psdz_forensics": ph,
                            "partial_ediabas_audit": build_partial_ediabas_snapshot(
                                audit, kind="pre_purchase_audit", missing_stages=["psdz_forensics"]
                            ),
                        },
                        prefix="pre_purchase_unknown",
                        write_overflow_file=False,
                    )
                if ph.get("ok"):
                    evaluate_psdz_forensics_result(
                        ph,
                        audit=audit,
                        vb=vb,
                        motor_grp=motor_grp,
                        discovered_prgs=discovered_prgs,
                    )
                else:
                    vb.unavailable(
                        "psdz_forensics_complete",
                        f"PSdZ live forensics failed ({ph.get('error') or ph.get('error_code') or 'unknown error'}); "
                        "GWSZ odometer, VCM backup VIN, and ECU programming counters could NOT be verified.",
                    )

        # 5. Cross-check EGS vs GWSZ vs KOMBI odometer and Odometer vs Operating Hours plausibility
        odo_vals = evaluate_odometer_and_hours_plausibility(audit, vb)

        if is_valid_vin(audit["vin"]):
            audit["vin_decode"] = ista_kb.decode_vin_offline(audit["vin"])

        finalize_prepurchase_verdict(
            audit=audit,
            vb=vb,
            aud_scan=aud_scan,
            motor_grp=motor_grp,
            discovered_prgs=discovered_prgs,
            odo_vals=odo_vals,
            ecu_vin_identities=ecu_vin_identities,
        )

        vin_slug = safe_filename_slug(audit["vin"] or "UNKNOWN_VIN")
        aud_export_status: dict[str, str] = {}
        aud_files_written: list[str] = []
        tag_aud = unique_tag()
        aud_json_p = cfg.paths.exports_dir / f"pre_purchase_audit_{vin_slug}_{tag_aud}.json"
        aud_md_p = cfg.paths.exports_dir / f"pre_purchase_audit_{vin_slug}_{tag_aud}.md"
        # Attach pending session_close BEFORE exporting JSON so disk file and bounded MCP reply stay consistent (#39)
        ctx.consume_pending_session_close(audit)
        try:
            atomic_write_text(aud_json_p, _json(audit), encoding="utf-8")
            audit["export_json_path"] = str(aud_json_p)
            audit["report_json_path"] = str(aud_json_p)
            aud_files_written.append(str(aud_json_p))
            aud_export_status["json"] = "ok"
        except OSError as j_exc:
            aud_export_status["json"] = f"error: {j_exc}"
            audit.setdefault("warnings", []).append(f"Pre-purchase JSON export failed: {j_exc}")
        try:
            atomic_write_text(aud_md_p, render_prepurchase_markdown(audit, vin_slug), encoding="utf-8")
            audit["export_md_path"] = str(aud_md_p)
            aud_files_written.append(str(aud_md_p))
            aud_export_status["markdown"] = "ok"
        except OSError as md_exc:
            aud_export_status["markdown"] = f"error: {md_exc}"
            audit["export_md_error"] = str(md_exc)
            audit.setdefault("warnings", []).append(f"Pre-purchase Markdown export failed: {md_exc}")
        audit["export_status"] = aud_export_status
        audit["export_complete"] = aud_export_status.get("json") == "ok" and aud_export_status.get("markdown") == "ok"
        audit["local_files_written"] = aud_files_written
        audit["export_scope"] = "pre_purchase_audit_data_json" if aud_export_status.get("json") == "ok" else ("pre_purchase_audit_md" if aud_files_written else "none")
        try:
            audit_completed(safety, audit, "vehicle_pre_purchase_audit", {"vin": vin_slug, "verdict": audit["verdict"], "red_flags": len(audit["red_flags"])})
        except OSError as audit_exc:
            audit["audit_warning"] = f"Audit log write failed (pre-purchase reports preserved): {audit_exc}"
            audit["warnings"].append(audit["audit_warning"])
        return _bounded(
            audit,
            prefix="pre_purchase_audit",
            write_overflow_file=False,
            data_export_path=str(aud_json_p) if aud_export_status.get("json") == "ok" else "",
            data_export_field="report_json_path",
            export_scope=audit["export_scope"],
        )

"""ENET/DoIP/ICOM/K+DCAN transport resolution, discovery selection, and cached context helpers."""

from __future__ import annotations

import re
from typing import Any

from ..arbiter import VehicleBusArbiter
from ..clients.esys_client import normalize_gateway_url
from ..clients.ista_client import _DCAN_INTERFACES, normalize_com_port, select_dcan_com_port
from ..mcp_helpers import err_response
from ..safety import is_valid_vin
from ..vin_policy import hint_selects_vin
from .vin_telemetry import _normalize_ecu_vin


def _interface_family_3way(iface: str) -> str:
    u = (iface or "").strip().upper()
    if not u:
        return ""
    if u in _DCAN_INTERFACES:
        return "dcan"
    if u.startswith("ICOM"):
        return "icom"
    return "enet"


def _parse_host_and_port(raw_url: str) -> tuple[str, int | None]:
    """Extracts lowercase host (IPv4/IPv6/hostname) and optional integer port from a gateway URL or IP[:port] string."""
    s = re.sub(r"^(?:tcp|http|https)://", "", (raw_url or "").strip(), flags=re.IGNORECASE)
    authority = re.split(r"[/?#]", s, maxsplit=1)[0].strip()
    if not authority:
        return "", None
    if "@" in authority or any(ch.isspace() or ord(ch) < 32 for ch in authority):
        return "", -1
    if authority.startswith("["):
        end_br = authority.find("]")
        if end_br <= 1:
            return "", -1
        host_v6 = authority[1:end_br].strip().lower()
        rest = authority[end_br + 1 :]
        if not rest:
            return host_v6, None
        if not rest.startswith(":"):
            return "", -1
        port_p = rest[1:].strip()
        if port_p.isascii() and port_p.isdigit():
            pv = int(port_p)
            return (host_v6, pv) if (1 <= pv <= 65535) else (host_v6, -1)
        return host_v6, -1
    if authority.count(":") >= 2:
        return authority.lower(), None
    if ":" in authority:
        host_p, port_p = authority.rsplit(":", 1)
        host_clean = host_p.strip().lower()
        port_clean = port_p.strip()
        if not host_clean:
            return "", -1
        if port_clean.isascii() and port_clean.isdigit():
            pv = int(port_clean)
            return (host_clean, pv) if (1 <= pv <= 65535) else (host_clean, -1)
        return host_clean, -1
    return authority.lower(), None


def _select_discovered_enet_vehicle(
    vehicles: list[Any],
    *,
    vin_hint: str = "",
    discovery: dict[str, Any] | None = None,
) -> tuple[str, str, str | None]:
    """Selects an ENET vehicle safely from `enet_discover` output (fail-closed on multi-car ambiguity or VIN mismatch).

    Returns `(selected_ip, discovered_vin, error_json_or_none)`.
    """
    valid_vs = [v for v in (vehicles or []) if isinstance(v, dict) and v.get("ip")]
    if not valid_vs:
        return "", "", None
    req_vin_hint = _normalize_ecu_vin(vin_hint)
    selected_v: dict[str, Any] | None = None
    if req_vin_hint:
        matched_vs: list[dict[str, Any]] = []
        for v_item in valid_vs:
            if hint_selects_vin(req_vin_hint, _normalize_ecu_vin(v_item.get("vin"))):
                matched_vs.append(v_item)
        if len(matched_vs) == 1:
            selected_v = matched_vs[0]
        elif len(matched_vs) > 1:
            return "", "", err_response(
                "ERR_AMBIGUOUS_VEHICLE",
                f"Multiple discovered ENET vehicles match vin_hint '{req_vin_hint}'. Pass explicit enet_ip or full 17-character vin_hint.",
                extra={"requested_vin_hint": req_vin_hint, "matching_vehicles": matched_vs, "discovery": discovery},
            )
        else:
            labeled = [v for v in valid_vs if _normalize_ecu_vin(v.get("vin"))]
            if labeled or len(valid_vs) > 1:
                return "", "", err_response(
                    "ERR_VIN_MISMATCH",
                    f"None of the {len(valid_vs)} discovered ENET vehicle(s) matched requested vin_hint '{req_vin_hint}'. Refusing to connect to a different vehicle.",
                    extra={"requested_vin_hint": req_vin_hint, "discovered_vehicles": valid_vs, "discovery": discovery},
                )
            selected_v = valid_vs[0]
    else:
        if len(valid_vs) > 1:
            return "", "", err_response(
                "ERR_AMBIGUOUS_VEHICLE",
                f"Multiple ({len(valid_vs)}) BMW ENET vehicles discovered on the network; pass explicit enet_ip or vin_hint to select the intended vehicle.",
                extra={"discovered_vehicles": valid_vs, "discovery": discovery},
            )
        selected_v = valid_vs[0]

    ip = str(selected_v["ip"])
    cand_dv = _normalize_ecu_vin(selected_v.get("vin"))
    return ip, (cand_dv if is_valid_vin(cand_dv) else ""), None


def _default_psdz_port(interface: str) -> int:
    iface_u = (interface or "ENET").strip().upper()
    if iface_u in ("ICOM_DCAN", "ICOM_D"):
        return 52410
    if iface_u == "ICOM_DOIP":
        return 50162
    if iface_u == "ICOM_VCPI":
        return 6801
    if iface_u.startswith("ICOM"):
        return 50160
    if iface_u == "DOIP":
        return 13400
    return 6801


def _build_psdz_live_params(
    *,
    interface: str,
    enet_ip: str,
    project: str,
    vehicle_info: str,
    vin: str = "",
    omit_empty_vin: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    """Single Source of Truth builder for live Java PSdZ worker connection parameters."""
    gw_uri = normalize_gateway_url(enet_ip, _default_psdz_port(interface)) if enet_ip else ""
    params: dict[str, Any] = {
        "gateway_uri": gw_uri,
        "interface": interface,
        "project": project,
        "vehicle_info": vehicle_info,
    }
    if not omit_empty_vin or vin:
        params["vin"] = vin
    params.update(extra)
    return params


def _fresh_vehicle_ctx(
    arbiter: VehicleBusArbiter,
    vin: str = "",
    max_age_s: float = 300.0,
    voltage_max_age_s: float = 90.0,
    rpm_max_age_s: float = 90.0,
) -> dict[str, Any]:
    return arbiter.get_fresh_context(
        vin=vin,
        max_age_s=max_age_s,
        voltage_max_age_s=voltage_max_age_s,
        rpm_max_age_s=rpm_max_age_s,
    )


def _resolve_live_ctx(
    arbiter: VehicleBusArbiter,
    *,
    vin: str = "",
    voltage_v: float | None = None,
    rpm: float | None = None,
    enet_ip: str = "",
    interface: str = "",
    voltage_max_age_s: float = 90.0,
) -> tuple[str, float | None, float | None, str]:
    ctx = _fresh_vehicle_ctx(arbiter, vin, voltage_max_age_s=voltage_max_age_s, rpm_max_age_s=voltage_max_age_s)
    eff_vin = (vin or str(ctx.get("vin") or "")).strip().upper()
    eff_v = voltage_v if voltage_v is not None else ctx.get("voltage_v")
    eff_rpm = rpm if rpm is not None else ctx.get("rpm")
    cached_ip = str(ctx.get("target_ip") or "").strip()
    if not enet_ip and cached_ip and interface.strip():
        req_up = interface.strip().upper()
        req_is_dcan = req_up in _DCAN_INTERFACES
        cached_is_com = bool(normalize_com_port(cached_ip))
        cached_iface = str(ctx.get("interface") or "").strip().upper()
        req_fam = "dcan" if req_is_dcan else ("icom" if req_up.startswith("ICOM") else "enet")
        cached_fam = (
            "dcan" if (cached_iface in _DCAN_INTERFACES or cached_is_com)
            else ("icom" if cached_iface.startswith("ICOM") else ("enet" if cached_iface else ""))
        )
        if req_is_dcan != cached_is_com or (cached_fam and cached_fam != req_fam):
            cached_ip = ""
    eff_ip = (enet_ip or cached_ip).strip()
    return eff_vin, eff_v, eff_rpm, eff_ip

def bind_opened_dcan_port(interface: str, target: str, init_res: dict[str, Any]) -> tuple[str, str]:
    """Names the port of a D-CAN session that was opened without one. Returns `(target, note)`; the note is "" when nothing changed.

    EDIABAS chooses such a port itself (EdiabasLib.config / OBD.INI). It has to be named from then on: the worker refuses a
    write without a named port while a session is open, and the freshness checks compare the recorded channel.
    """
    if target or interface.strip().upper() not in _DCAN_INTERFACES:
        return target, ""
    opened = normalize_com_port(str(init_res.get("remote_host") or ""))
    if opened:
        return opened, f"EDIABAS opened its own configured port {opened}; this session is bound to it."
    return "", "EDIABAS did not report which COM port it opened. Pass com_port, or later writes on this session will be refused."


def resolve_dcan_com_binding(
    *,
    requested_com_port: str = "",
    enet_ip: str = "",
    dcan_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Separates ``requested_com_port`` from ``effective_com_port`` for STD:OBD (#34).

    Never rewrites system ``OBD.INI``. When ``dcan_backend == 'native_obd32'`` and an
    explicit target COM port conflicts with active ``OBD.INI`` (or ``OBD.INI`` cannot be
    confirmed), marks ``com_port_mismatch=True`` and ``com_port_verified=False``.
    """
    explicit_req = normalize_com_port(requested_com_port) or normalize_com_port(enet_ip)
    chosen_com, notes = select_dcan_com_port(com_port=requested_com_port, enet_ip=enet_ip)
    info = dcan_info if isinstance(dcan_info, dict) else {}
    backend = str(info.get("dcan_backend") or "").strip().lower()
    obd_ini_port = normalize_com_port(
        str(info.get("obd_ini_com_port") or info.get("effective_com_port") or "")
    )
    obd_ini_path = str(info.get("obd_ini_path") or "")

    effective_com = ""
    com_port_verified = False
    com_port_mismatch = False
    com_port_source = "unverified"
    error_msg = ""

    if backend == "native_obd32":
        if obd_ini_port:
            effective_com = obd_ini_port
            com_port_source = "obd_ini"
            if explicit_req:
                if explicit_req == obd_ini_port:
                    com_port_verified = True
                else:
                    com_port_mismatch = True
                    com_port_verified = False
                    error_msg = (
                        f"Native OBD32 COM port conflict: requested '{explicit_req}' "
                        f"but active OBD.INI ('{obd_ini_path or 'OBD.INI'}') configures '{obd_ini_port}'. "
                        "OBD.INI is never modified automatically."
                    )
                    notes.append(error_msg)
            else:
                com_port_verified = True
        else:
            effective_com = ""
            com_port_source = "obd_ini_unconfirmed"
            com_port_verified = False
            if explicit_req:
                com_port_mismatch = True
                error_msg = (
                    f"Native OBD32 cannot confirm requested COM port '{explicit_req}' because "
                    "no active OBD.INI with [OBD] Port= was found. OBD.INI is never rewritten automatically."
                )
                notes.append(error_msg)
            else:
                notes.append(
                    "Native OBD32 active COM port could not be confirmed from OBD.INI (com_port_verified=False)."
                )
    elif backend == "ediabaslib":
        # EdiabasLib binds ObdComPort dynamically at ediabas_init; effective_com_port is confirmed by worker readback.
        com_port_source = "ediabaslib_pending_init"
        effective_com = ""
        com_port_verified = False
    else:
        com_port_source = "requested_only"
        effective_com = ""
        com_port_verified = False

    return {
        "requested_com_port": explicit_req or chosen_com,
        "explicit_requested_com_port": explicit_req,
        "effective_com_port": effective_com,
        "com_port_verified": com_port_verified,
        "com_port_mismatch": com_port_mismatch,
        "com_port_source": com_port_source,
        "dcan_backend": backend,
        "obd_ini_path": obd_ini_path,
        "notes": notes,
        "error": error_msg,
    }


def _resolve_transport_target(
    interface: str,
    *,
    enet_ip: str = "",
    com_port: str = "",
    dcan_info: dict[str, Any] | None = None,
) -> tuple[str, str, list[str]]:
    """Resolves ENET IP vs K+DCAN COM port cleanly without conflating transport parameters.

    For STD:OBD when ``dcan_info`` is provided, separates requested COM port from
    verified effective COM port (never reporting an unconfirmed/conflicting requested
    port as the active effective port in native OBD32 mode, #34).
    """
    iface_u = (interface or "ENET").strip().upper()
    if iface_u in _DCAN_INTERFACES:
        if isinstance(dcan_info, dict) and str(dcan_info.get("dcan_backend") or "").strip().lower() == "native_obd32":
            binding = resolve_dcan_com_binding(
                requested_com_port=com_port,
                enet_ip=enet_ip,
                dcan_info=dcan_info,
            )
            # Pass requested port (if explicit) to worker so C# enforces fail-closed conflict rejection,
            # while reporting only the verified effective_com_port as the resolved COM port.
            target_arg = str(binding["explicit_requested_com_port"] or binding["effective_com_port"] or "")
            eff_com = str(binding["effective_com_port"] or "") if binding["com_port_verified"] else ""
            return target_arg, eff_com, list(binding["notes"])
        chosen_com, dcan_notes = select_dcan_com_port(com_port=com_port, enet_ip=enet_ip)
        return chosen_com, chosen_com, dcan_notes
    notes: list[str] = []
    if com_port.strip():
        notes.append(f"Ignoring com_port='{com_port}' because interface='{interface}' is not a serial K+DCAN interface.")
    return enet_ip.strip(), "", notes

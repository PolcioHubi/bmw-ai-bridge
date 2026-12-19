from __future__ import annotations

import ctypes
import re
import sys
from typing import Any

_DCAN_INTERFACES = {"DCAN", "STD:OBD", "OBD", "KDCAN", "K+DCAN", "KCAN", "SERIAL"}
_COM_PORT_RE = re.compile(r"^COM([1-9]\d{0,2})$", re.IGNORECASE)
_VID_PID_RE = re.compile(r"VID_([0-9A-F]{4})(?:&|\+)PID_([0-9A-F]{4})", re.IGNORECASE)

# Known USB-UART chipsets encountered on BMW K+DCAN cables & generic serial adapters
_USB_SERIAL_CHIPSETS: dict[tuple[str, str], tuple[str, bool]] = {
    ("0403", "6001"): ("FTDI FT232R", True),    # Canonical BMW K+DCAN / INPA chipset
    ("0403", "6015"): ("FTDI FT231X", True),    # Newer FTDI X-series K+DCAN cables
    ("0403", "6010"): ("FTDI FT2232", True),    # Dual-channel FTDI
    ("0403", "6014"): ("FTDI FT232H", True),    # High-speed FTDI
    ("1A86", "7523"): ("WCH CH340", False),     # Cheap clone chipset (often unreliable timing on K+DCAN)
    ("10C4", "EA60"): ("Silicon Labs CP210x", False),
    ("067B", "2303"): ("Prolific PL2303", False),
}


def normalize_com_port(raw: str) -> str:
    """Validates and normalizes a Windows COM port name (e.g. 'com4' -> 'COM4', else '')."""
    m = _COM_PORT_RE.fullmatch((raw or "").strip())
    if not m:
        return ""
    num = int(m.group(1))
    return f"COM{num}" if 1 <= num <= 256 else ""


def _read_reg_value(key: Any, name: str) -> Any:
    try:
        import winreg
        val, _ = winreg.QueryValueEx(key, name)
        return val
    except OSError:
        return None


def _active_serial_pnp_instances() -> set[str]:
    """Reads currently active PnP device instance IDs from Windows serial driver Services\\*\\Enum keys."""
    active: set[str] = set()
    try:
        import winreg
    except ImportError:
        return active
    for svc in ("FTSER2K", "FTDIBUS", "usbser", "Silabser", "CH341SER_A64", "Ser2pl", "Serial"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}\Enum") as ek:
                cnt = _read_reg_value(ek, "Count")
                if not isinstance(cnt, int) or cnt <= 0:
                    continue
                for idx in range(min(cnt, 256)):
                    inst = _read_reg_value(ek, str(idx))
                    if isinstance(inst, str) and inst.strip():
                        active.add(inst.strip().upper())
        except OSError:
            continue
    return active


def _scan_pnp_com_metadata() -> dict[str, dict[str, Any]]:
    """Reads PnP USB/FTDIBUS registry metadata (VID/PID, driver service, friendly name, FTDI LatencyTimer) keyed by COM port, preferring actively present PnP instances."""
    meta: dict[str, dict[str, Any]] = {}
    try:
        import winreg
    except ImportError:
        return meta

    active_instances = _active_serial_pnp_instances()
    for bus_name, root_subkey in (("FTDIBUS", r"SYSTEM\CurrentControlSet\Enum\FTDIBUS"), ("USB", r"SYSTEM\CurrentControlSet\Enum\USB")):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root_subkey) as bus_key:
                i = 0
                while True:
                    try:
                        dev_id = winreg.EnumKey(bus_key, i)
                        i += 1
                    except OSError:
                        break
                    try:
                        with winreg.OpenKey(bus_key, dev_id) as dev_key:
                            j = 0
                            while True:
                                try:
                                    inst_id = winreg.EnumKey(dev_key, j)
                                    j += 1
                                except OSError:
                                    break
                                try:
                                    with winreg.OpenKey(dev_key, inst_id) as inst_key:
                                        port_name = ""
                                        latency_ms: int | None = None
                                        try:
                                            with winreg.OpenKey(inst_key, "Device Parameters") as dp_key:
                                                pn = _read_reg_value(dp_key, "PortName")
                                                if isinstance(pn, str):
                                                    port_name = normalize_com_port(pn)
                                                lt = _read_reg_value(dp_key, "LatencyTimer")
                                                if isinstance(lt, int):
                                                    latency_ms = lt
                                        except OSError:
                                            pass
                                        if not port_name:
                                            continue
                                        full_inst = f"{bus_name}\\{dev_id}\\{inst_id}".upper()
                                        is_active = full_inst in active_instances
                                        # Skip disconnected phantom PnP history if we already have an active instance for this COM port
                                        if active_instances and not is_active and port_name in meta and meta[port_name].get("pnp_active"):
                                            continue
                                        m_vp = _VID_PID_RE.search(dev_id)
                                        vid = m_vp.group(1).upper() if m_vp else ""
                                        pid = m_vp.group(2).upper() if m_vp else ""
                                        friendly = str(_read_reg_value(inst_key, "FriendlyName") or "")
                                        mfg = str(_read_reg_value(inst_key, "Mfg") or "")
                                        service = str(_read_reg_value(inst_key, "Service") or "")
                                        prev = meta.get(port_name)
                                        is_ftdibus = bus_name == "FTDIBUS"
                                        prev_active = bool(prev.get("pnp_active")) if prev else False
                                        # Prefer active PnP instance first, then FTDIBUS over generic USB
                                        if prev is None or (is_active and not prev_active) or (is_active == prev_active and is_ftdibus):
                                            meta[port_name] = {
                                                "vid": vid or (prev.get("vid", "") if prev and is_active == prev_active else ""),
                                                "pid": pid or (prev.get("pid", "") if prev and is_active == prev_active else ""),
                                                "friendly_name": friendly or (prev.get("friendly_name", "") if prev and is_active == prev_active else ""),
                                                "manufacturer": mfg or (prev.get("manufacturer", "") if prev and is_active == prev_active else ""),
                                                "service": service or (prev.get("service", "") if prev and is_active == prev_active else ""),
                                                "latency_timer_ms": latency_ms if latency_ms is not None else (prev.get("latency_timer_ms") if prev and is_active == prev_active else None),
                                                "pnp_bus": "FTDIBUS" if is_ftdibus else "USB",
                                                "pnp_active": is_active,
                                            }
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except OSError:
            continue
    return meta


def _probe_com_port_open(port: str) -> tuple[bool, str]:
    """Non-destructive Win32 CreateFileW open/close check to verify a COM port responds and is not locked by another app."""
    if sys.platform != "win32":
        return False, "non-windows"
    norm = normalize_com_port(port)
    if not norm:
        return False, "invalid port name"
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        invalid_handle = ctypes.c_void_p(-1).value
        h = k32.CreateFileW(f"\\\\.\\{norm}", 0x80000000 | 0x40000000, 0, None, 3, 0, None)
        if h is None or h == invalid_handle:
            err = ctypes.get_last_error()
            if err == 5:
                return False, "ACCESS_DENIED (port in use by another process)"
            return False, f"winerr={err}"
        k32.CloseHandle(h)
        return True, "ok"
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {e}"


def classify_com_port_entry(
    port: str,
    device: str,
    pnp_meta: dict[str, Any] | None = None,
    *,
    probe_open: bool = False,
) -> dict[str, Any]:
    """Enriches a raw SERIALCOMM entry with chipset, FTDI driver, LatencyTimer, K+DCAN likelihood & optional open probe."""
    info = dict(pnp_meta or {})
    vid = str(info.get("vid") or "").upper()
    pid = str(info.get("pid") or "").upper()
    friendly = str(info.get("friendly_name") or "")
    service = str(info.get("service") or "")
    dev_lower = (device or "").lower()
    friendly_lower = friendly.lower()
    svc_lower = service.lower()

    chipset, is_ftdi_chip = _USB_SERIAL_CHIPSETS.get((vid, pid), ("FTDI (other)" if vid == "0403" else "unknown", vid == "0403"))
    ftdi_driver_ok = bool(
        is_ftdi_chip
        or "vcp" in dev_lower
        or svc_lower in ("ftdibus", "ftser2k")
        or str(info.get("pnp_bus") or "") == "FTDIBUS"
    )
    is_bt_or_modem = any(k in dev_lower or k in friendly_lower for k in ("bthmodem", "bluetooth", "modem", "communications port"))
    likely_kdcan = (
        (not is_bt_or_modem)
        and (
            ftdi_driver_ok
            or any(k in friendly_lower for k in ("k+dcan", "kdcan", "d-can", "inpa", "bmw"))
        )
    )

    latency_ms = info.get("latency_timer_ms")
    latency_ok: bool | None = (latency_ms == 1) if isinstance(latency_ms, int) else None
    warnings: list[str] = []
    if ftdi_driver_ok and isinstance(latency_ms, int) and latency_ms != 1:
        warnings.append(
            f"FTDI LatencyTimer is {latency_ms} ms (recommended: 1 ms in Device Manager -> Port Settings -> Advanced for reliable BMW K+DCAN)."
        )
    if not ftdi_driver_ok and chipset != "unknown" and not is_bt_or_modem:
        warnings.append(f"Non-FTDI USB-serial chipset ({chipset}) detected; genuine FTDI FT232R/FT231X is recommended for BMW K+DCAN.")

    entry: dict[str, Any] = {
        "port": normalize_com_port(port) or str(port),
        "device": str(device),
        "vid": vid,
        "pid": pid,
        "chipset": chipset,
        "friendly_name": friendly,
        "service": service,
        "ftdi_driver_ok": ftdi_driver_ok,
        "latency_timer_ms": latency_ms,
        "latency_ok": latency_ok,
        "likely_kdcan": likely_kdcan,
        "warnings": warnings,
    }
    if probe_open:
        can_open, probe_msg = _probe_com_port_open(entry["port"])
        entry["port_accessible"] = can_open
        entry["probe_status"] = probe_msg
    return entry


def list_com_ports(*, probe_open: bool = False) -> list[dict[str, Any]]:
    """Lists active Windows serial COM ports enriched with USB/FTDIBUS VID/PID, chipset, FTDI driver & LatencyTimer metadata."""
    ports: list[dict[str, Any]] = []
    try:
        import winreg
    except ImportError:
        return ports
    pnp_map = _scan_pnp_com_metadata()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DEVICEMAP\SERIALCOMM") as key:
            idx = 0
            while True:
                try:
                    dev_name, com_name, _ = winreg.EnumValue(key, idx)
                    norm = normalize_com_port(str(com_name)) or str(com_name)
                    pnp_entry = pnp_map.get(norm)
                    # Guard against stale phantom FTDIBUS PnP history when SERIALCOMM reports a non-FTDI device (e.g. \Device\Serial0 or BthModem)
                    dev_low = str(dev_name).lower()
                    if pnp_entry and not pnp_entry.get("pnp_active"):
                        if pnp_entry.get("pnp_bus") == "FTDIBUS" and "vcp" not in dev_low:
                            pnp_entry = None
                    ports.append(
                        classify_com_port_entry(
                            norm,
                            str(dev_name),
                            pnp_entry,
                            probe_open=probe_open,
                        )
                    )
                    idx += 1
                except OSError:
                    break
    except OSError:
        return ports
    ports.sort(key=lambda x: (int(x["port"][3:]) if x["port"].upper().startswith("COM") and x["port"][3:].isdigit() else 999, x["port"]))
    return ports


def select_dcan_com_port(
    *,
    com_port: str = "",
    enet_ip: str = "",
    ports: list[dict[str, Any]] | None = None,
) -> tuple[str, list[str]]:
    """Resolves the COM port for a K+DCAN interface: explicit com_port -> legacy enet_ip='COMx' -> auto-detect single likely_kdcan port."""
    notes: list[str] = []
    if com_port.strip():
        norm = normalize_com_port(com_port)
        if not norm:
            raise ValueError(f"Invalid com_port '{com_port}' (expected Windows COM port such as 'COM1'..'COM256').")
        return norm, notes
    if enet_ip.strip():
        norm = normalize_com_port(enet_ip)
        if norm:
            notes.append(f"Deprecated: COM port '{norm}' was passed via 'enet_ip'; pass com_port='{norm}' instead.")
            return norm, notes
    avail = ports if ports is not None else list_com_ports()
    kdcan = [p for p in avail if p.get("likely_kdcan")]
    if len(kdcan) == 1:
        chosen = str(kdcan[0]["port"])
        notes.append(f"Auto-selected FTDI/K+DCAN adapter on {chosen} ({kdcan[0].get('chipset') or 'FTDI'}).")
        notes.extend(kdcan[0].get("warnings") or [])
        return chosen, notes
    if len(kdcan) > 1:
        names = [str(p["port"]) for p in kdcan]
        notes.append(f"Multiple K+DCAN/FTDI candidates detected ({names}); specify com_port explicitly.")
    return "", notes

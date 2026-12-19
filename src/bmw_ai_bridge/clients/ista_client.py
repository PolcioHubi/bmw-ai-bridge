from __future__ import annotations

import atexit
import ctypes
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TextIO

from ..config import BridgeConfig
from ._worker_ipc import (
    BusGuardMixin,
    close_proc_streams,
    make_unknown_state_result,
    read_log_tail as _read_log_tail,
    rotate_log_if_large as _rotate_log_if_large,
    terminate_and_reap_process,
)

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


class IstaDotNetClient(BusGuardMixin):
    """Persistent NDJSON client for BmwIstaBridge.exe (.NET Framework 4.8.1).

    Features:
      - Real wall-clock timeouts via dedicated stdout reader thread + Queue
      - Validated startup `ready` banner with timeout
      - Request ID correlation + immediate abort on protocol errors
      - Automatic zombie reaping, log rotation, and single crash-recovery restart for offline commands
    """

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_q: queue.Queue[str | None] | None = None
        self._reader_thread: threading.Thread | None = None
        self._detach_ev: threading.Event | None = None
        self._stderr_file: TextIO | None = None
        self._stderr_log_path: Path = self.cfg.paths.audit_dir / "ista_dotnet_worker.log"
        self._worker_auth_token: str = ""
        # Keep detached live-mutating worker handles referenced so CPython GC never closes proc.stdin mid-write!
        # Tuple: (proc, stderr_file, keep_stdin_open, is_dcan)
        self._detached_procs: list[tuple[subprocess.Popen[str], TextIO | None, bool, bool]] = []
        # Isolated secondary D-CAN worker backed by <ista_home>\EdiabasLib (auto-routed on interface=DCAN/STD:OBD/OBD)
        self._dcan_proc: subprocess.Popen[str] | None = None
        self._dcan_stdout_q: queue.Queue[str | None] | None = None
        self._dcan_reader_thread: threading.Thread | None = None
        self._dcan_detach_ev: threading.Event | None = None
        self._dcan_stderr_file: TextIO | None = None
        self._dcan_stderr_log_path: Path = self.cfg.paths.audit_dir / "ista_dotnet_dcan_worker.log"
        self._dcan_worker_auth_token: str = ""
        self._last_ediabas_dcan: bool = False
        self._pre_live_guard: Callable[[str, dict[str, Any]], None] | None = None
        self._on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None = None
        self._closed = False
        atexit.register(self.close)

    @property
    def ediabas_lib_dir(self) -> Path:
        return self.cfg.paths.ista_home / "EdiabasLib"

    def _has_ediabas_lib_64(self) -> bool:
        lib_dir = self.ediabas_lib_dir
        return lib_dir.is_dir() and ((lib_dir / "api64.dll").exists() or (lib_dir / "Api64.dll").exists())

    def dcan_info(self, *, probe_open: bool = False) -> dict[str, Any]:
        lib_dir = self.ediabas_lib_dir
        ports = list_com_ports(probe_open=probe_open)
        kdcan = [p for p in ports if p.get("likely_kdcan")]
        warnings = [w for p in kdcan for w in (p.get("warnings") or [])]
        return {
            "ediabas_lib_dir": str(lib_dir),
            "ediabas_lib_available": self._has_ediabas_lib_64(),
            "com_ports": ports,
            "kdcan_candidates": kdcan,
            "recommended_com_port": kdcan[0]["port"] if len(kdcan) == 1 else "",
            "warnings": warnings,
        }

    def _should_use_dcan_worker(self, cmd: str, params: dict[str, Any] | None) -> bool:
        if cmd not in ("ediabas_init", "ediabas_job"):
            return False
        iface = str((params or {}).get("interface") or "").strip().upper()
        if not iface:
            # Preserve active D-CAN routing when interface is omitted on subsequent ediabas_job calls
            return self._last_ediabas_dcan and self._has_ediabas_lib_64()
        if iface not in _DCAN_INTERFACES:
            return False
        return self._has_ediabas_lib_64()

    @staticmethod
    def _stdout_pump(
        pipe: Any,
        q: queue.Queue[str | None],
        detach_ev: threading.Event | None = None,
        err_holder: list[str] | None = None,
    ) -> None:
        try:
            for line in pipe:
                if detach_ev is not None and detach_ev.is_set():
                    continue  # Drain pipe without unbounded memory growth after worker detach
                q.put(line)
        except Exception as exc:
            if err_holder is not None:
                err_holder.append(f"{type(exc).__name__}: {exc}")
        finally:
            if detach_ev is None or not detach_ev.is_set():
                q.put(None)

    def detach_active_or_last_worker(self, *, dcan: bool = False, close_stdin: bool = False) -> tuple[int | None, str]:
        """Thread-safely captures & detaches the active worker in preferred channel order (or returns the most recent live detached worker)."""
        with self._lock:
            chan_order = (
                ((True, self._dcan_proc), (False, self._proc))
                if dcan
                else ((False, self._proc), (True, self._dcan_proc))
            )
            for chan_dcan, cand_proc in chan_order:
                if cand_proc is not None and cand_proc.poll() is None and isinstance(getattr(cand_proc, "pid", None), int):
                    pid = int(cand_proc.pid)
                    try:
                        self._cleanup_handles(kill_if_alive=False, dcan=chan_dcan, close_stdin=close_stdin)
                    except TypeError:
                        self._cleanup_handles(kill_if_alive=False, dcan=chan_dcan)
                    return pid, "BmwIstaBridge.exe"
            # Fall back to the most recent live detached worker matching the requested channel first, then any channel
            for want_match in (True, False):
                for dp, _dsf, _keep_in, dp_dcan in reversed(self._detached_procs):
                    if want_match and dp_dcan != dcan:
                        continue
                    if dp.poll() is None and isinstance(getattr(dp, "pid", None), int):
                        return int(dp.pid), "BmwIstaBridge.exe"
            return None, "BmwIstaBridge.exe"

    def _cleanup_handles(self, *, kill_if_alive: bool = True, dcan: bool = False, close_stdin: bool = True) -> None:
        if dcan:
            proc = self._dcan_proc
            reader_t = self._dcan_reader_thread
            det_ev = self._dcan_detach_ev
            self._dcan_proc = None
            self._dcan_stdout_q = None
            self._dcan_reader_thread = None
            self._dcan_detach_ev = None
            stderr_f = self._dcan_stderr_file
            self._dcan_stderr_file = None
            self._dcan_worker_auth_token = ""
            self._last_ediabas_dcan = False
        else:
            proc = self._proc
            reader_t = self._reader_thread
            det_ev = self._detach_ev
            self._proc = None
            self._stdout_q = None
            self._reader_thread = None
            self._detach_ev = None
            stderr_f = self._stderr_file
            self._stderr_file = None
            self._worker_auth_token = ""
        if det_ev is not None:
            det_ev.set()

        # Prune any previously detached workers that have since exited cleanly
        still_detached: list[tuple[subprocess.Popen[str], TextIO | None, bool, bool]] = []
        for dp, dsf, dkeep, ddcan in self._detached_procs:
            if dp.poll() is not None:
                close_proc_streams(dp, dsf)
            else:
                still_detached.append((dp, dsf, dkeep, ddcan))
        self._detached_procs = still_detached

        if proc is not None:
            proc_alive = proc.poll() is None
            # Close proc.stdin when killing, already dead, or detaching on Python-side timeout/EOF (Program.cs
            # finishes its active synchronous command first and then exits cleanly on ReadLine()==null instead of
            # leaking forever). Keep stdin open ONLY when close_stdin=False (explicit C# detach_worker=True where
            # an in-process APIBUSY native thread or redirected TestAutomation.exe child is still running).
            if kill_if_alive or not proc_alive or close_stdin:
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except Exception:
                    pass
            if kill_if_alive and proc_alive:
                terminate_and_reap_process(proc)
                if proc.poll() is None:
                    self._detached_procs.append((proc, stderr_f, False, dcan))
                    return
            elif not proc_alive:
                try:
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
            else:
                # Retain detached live worker along with its keep_stdin_open & channel flags
                self._detached_procs.append((proc, stderr_f, not close_stdin, dcan))
                return
            # Only join reader thread / close stdout when killing or already exited
            if kill_if_alive or proc.poll() is not None:
                if reader_t is not None and reader_t.is_alive():
                    try:
                        reader_t.join(timeout=1.5)
                    except Exception:
                        pass
                try:
                    if proc.stdout is not None:
                        proc.stdout.close()
                except Exception:
                    pass

        if stderr_f is not None and (kill_if_alive or proc is None or proc.poll() is not None):
            try:
                stderr_f.close()
            except Exception:
                pass

    def _ensure_started(
        self,
        *,
        startup_timeout_s: float = 20.0,
        dcan: bool = False,
    ) -> tuple[subprocess.Popen[str], queue.Queue[str | None]]:
        if self._closed:
            self._closed = False
            atexit.register(self.close)
        cur_proc = self._dcan_proc if dcan else self._proc
        cur_q = self._dcan_stdout_q if dcan else self._stdout_q
        if cur_proc is not None and cur_proc.poll() is None and cur_q is not None:
            return cur_proc, cur_q

        self._cleanup_handles(kill_if_alive=True, dcan=dcan)
        exe = self.cfg.workers.ista_dotnet_exe
        if not exe.exists():
            raise FileNotFoundError(
                f"BmwIstaBridge.exe not built at {exe}. Run dotnet build on workers/ista-dotnet."
            )

        self.cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        log_path = self.cfg.paths.audit_dir / ("ista_dotnet_dcan_worker.log" if dcan else "ista_dotnet_worker.log")
        _rotate_log_if_large(log_path)
        stderr_file = log_path.open("a", encoding="utf-8", errors="replace")
        ediabas_bin_dir = self.ediabas_lib_dir if dcan else self.cfg.paths.ediabas_bin
        if dcan:
            self._dcan_stderr_log_path = log_path
            self._dcan_stderr_file = stderr_file
        else:
            self._stderr_log_path = log_path
            self._stderr_file = stderr_file

        cmd = [
            str(exe),
            "--ista-home",
            str(self.cfg.paths.ista_home),
            "--language",
            self.cfg.vehicle.default_language.upper(),
            "--ediabas-bin",
            str(ediabas_bin_dir),
            "--ecu-dir",
            str(self.cfg.paths.ediabas_ecu),
            "--sqlitedbs-dir",
            str(self.cfg.paths.ista_sqlitedbs),
            "--testmodules-dir",
            str(self.cfg.paths.ista_testmodules),
            "--exports-dir",
            str(self.cfg.paths.exports_dir),
        ]
        if dcan:
            cmd.append("--dcan-worker")
        # Per-process cryptographic token passed via environment (never CLI args) for C# WorkerSafetyGuard
        tok = secrets.token_hex(32)
        if dcan:
            self._dcan_worker_auth_token = tok
        else:
            self._worker_auth_token = tok
        env = os.environ.copy()
        env["BMW_BRIDGE_WORKER_TOKEN"] = tok
        worker_cwd = (
            str(self.cfg.paths.ista_release_bin)
            if self.cfg.paths.ista_release_bin.is_dir()
            else str(exe.parent)
        )
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                cwd=worker_cwd,
                env=env,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            self._cleanup_handles(kill_if_alive=True, dcan=dcan)
            raise
        if dcan:
            self._dcan_proc = proc
        else:
            self._proc = proc
        q: queue.Queue[str | None] = queue.Queue()
        det_ev = threading.Event()
        read_err_holder: list[str] = []
        if dcan:
            self._dcan_read_err = read_err_holder
        else:
            self._read_err = read_err_holder
        try:
            t = threading.Thread(
                target=self._stdout_pump,
                args=(proc.stdout, q, det_ev, read_err_holder),
                daemon=True,
                name="ista-dotnet-dcan-stdout" if dcan else "ista-dotnet-stdout",
            )
            t.start()
        except Exception:
            # #765: Clean up spawned worker process & stderr log handle if reader thread fails to start
            self._cleanup_handles(kill_if_alive=True, dcan=dcan)
            raise
        if dcan:
            self._dcan_stdout_q = q
            self._dcan_reader_thread = t
            self._dcan_detach_ev = det_ev
        else:
            self._stdout_q = q
            self._reader_thread = t
            self._detach_ev = det_ev

        deadline = time.monotonic() + max(5.0, startup_timeout_s)
        try:
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    err_tail = _read_log_tail(log_path, 2048)
                    self._cleanup_handles(kill_if_alive=True, dcan=dcan)
                    raise TimeoutError(f"BmwIstaBridge startup timed out after {startup_timeout_s}s. stderr={err_tail[-800:]}")
                try:
                    banner = q.get(timeout=min(rem, 1.0))
                except queue.Empty:
                    if proc.poll() is not None:
                        err_tail = _read_log_tail(log_path, 2048)
                        self._cleanup_handles(kill_if_alive=True, dcan=dcan)
                        raise RuntimeError(f"BmwIstaBridge exited ({proc.returncode}) during startup. stderr={err_tail[-800:]}")
                    continue
                if banner is None:
                    err_tail = _read_log_tail(log_path, 2048)
                    self._cleanup_handles(kill_if_alive=True, dcan=dcan)
                    raise RuntimeError(f"BmwIstaBridge closed stdout before ready banner. stderr={err_tail[-800:]}")
                s = banner.strip()
                if not s.startswith("{"):
                    continue
                try:
                    msg = json.loads(s)
                except json.JSONDecodeError:
                    continue
                if isinstance(msg, dict) and msg.get("event") == "ready":
                    return proc, q
        except BaseException as exc:
            if not isinstance(exc, (TimeoutError, RuntimeError)):
                self._cleanup_handles(kill_if_alive=True, dcan=dcan)
            raise

    def call(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 60.0,
        authorize_write: bool = False,
        allow_dme_write: bool = False,
        allow_mutating_ta: bool = False,
        plan_hash: str = "",
        use_dcan_worker: bool | None = None,
        expected_config_sha256: str = "",
    ) -> dict[str, Any]:
        def _parse_bool_compat(raw_v: Any, default: bool = True) -> bool:
            """Matches C# Program.cs GetBool so string 'false'/'0' never bypasses Python live guards (ISTA-3)."""
            if isinstance(raw_v, bool):
                return raw_v
            if raw_v is None:
                return default
            if isinstance(raw_v, (int, float)):
                return bool(raw_v)
            s_v = str(raw_v).strip().lower()
            if not s_v:
                return default
            if s_v in ("false", "0", "no"):
                return False
            if s_v in ("true", "1", "yes"):
                return True
            return bool(raw_v)

        norm_params = dict(params or {})
        if "dry_run" in norm_params:
            norm_params["dry_run"] = _parse_bool_compat(norm_params.get("dry_run"), default=True)
        is_dry_run = _parse_bool_compat(norm_params.get("dry_run"), default=True)
        is_live_cmd = bool(authorize_write) or cmd in (
            "ediabas_init", "ediabas_job", "ediabas_end", "ista_run_ta", "ista_run_abl",
        ) or (cmd == "ista_test_automation" and not is_dry_run)
        with self._lock:
            if is_live_cmd and self._pre_live_guard is not None:
                self._pre_live_guard(cmd, dict(norm_params))
            res = self._call_unlocked(
                cmd,
                norm_params,
                timeout_s=timeout_s,
                authorize_write=authorize_write,
                allow_dme_write=allow_dme_write,
                allow_mutating_ta=allow_mutating_ta,
                plan_hash=plan_hash,
                use_dcan_worker=use_dcan_worker,
                expected_config_sha256=expected_config_sha256,
                is_live_cmd=is_live_cmd,
            )
            if is_live_cmd and isinstance(res, dict) and self._is_unresolved_result(res):
                if self._on_unresolved_hook is not None:
                    self._on_unresolved_hook(cmd, dict(norm_params), res)
            return res

    def _call_unlocked(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 60.0,
        authorize_write: bool = False,
        allow_dme_write: bool = False,
        allow_mutating_ta: bool = False,
        plan_hash: str = "",
        use_dcan_worker: bool | None = None,
        expected_config_sha256: str = "",
        is_live_cmd: bool | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if is_live_cmd is None:
                is_dry = bool((params or {}).get("dry_run", True))
                is_live_cmd = bool(authorize_write) or cmd in (
                    "ediabas_init", "ediabas_job", "ediabas_end", "ista_run_ta", "ista_run_abl",
                ) or (cmd == "ista_test_automation" and not is_dry)
            dcan = self._should_use_dcan_worker(cmd, params) if use_dcan_worker is None else bool(use_dcan_worker)
            explicit_iface = bool(cmd in ("ediabas_init", "ediabas_job") and str((params or {}).get("interface") or "").strip())
            # #768: Only treat ista_build_ta_config as idempotent when explicit out_config_path & result_dir are provided
            _ta_build_fixed_paths = bool(
                cmd == "ista_build_ta_config"
                and str((params or {}).get("out_config_path") or "").strip()
                and str((params or {}).get("result_dir") or "").strip()
            )
            is_idempotent = (not authorize_write) and (
                cmd in (
                    "ping", "db_health", "db_query", "sgbd_catalog", "sgbd_inspect_job",
                    "sgbd_inspect_table", "ediabas_lookup_dtc", "abl_catalog", "abl_inspect",
                    "ista_op_inspect", "ista_read_sessions", "enet_discover",
                    "ista_parse_ta_result",
                )
                or _ta_build_fixed_paths
            )
            eff_timeout_s = max(1.0, float(timeout_s)) if cmd == "ediabas_end" else max(5.0, float(timeout_s))
            last_err: Exception | None = None
            total_deadline: float | None = None
            for attempt in range(2):
                if total_deadline is not None:
                    rem_startup = max(1.0, total_deadline - time.monotonic())
                    if total_deadline <= time.monotonic():
                        raise TimeoutError(
                            f"BmwIstaBridge timed out after {eff_timeout_s:.1f}s before retry of '{cmd}'"
                        )
                    proc, q = self._ensure_started(dcan=dcan, startup_timeout_s=min(30.0, rem_startup))
                    # #764: Re-check deadline AFTER restart and BEFORE sending retry request to stdin
                    if total_deadline <= time.monotonic():
                        raise TimeoutError(
                            f"BmwIstaBridge timed out after {eff_timeout_s:.1f}s during restart before retry of '{cmd}'"
                        )
                else:
                    proc, q = self._ensure_started(dcan=dcan)
                    # Start command timeout budget AFTER cold worker startup succeeds
                    total_deadline = time.monotonic() + eff_timeout_s
                log_path = self._dcan_stderr_log_path if dcan else self._stderr_log_path
                auth_tok = self._dcan_worker_auth_token if dcan else self._worker_auth_token
                assert proc.stdin is not None
                req_id = uuid.uuid4().hex[:12]
                req_params = dict(params or {})
                # Unconditionally strip any caller-injected worker authorization fields
                for reserved_key in (
                    "_worker_auth_sig", "_worker_auth", "_worker_plan_hash",
                    "_expected_config_sha256",
                    "allow_dme_write", "allow_mutating_ta",
                ):
                    req_params.pop(reserved_key, None)
                # Always resolve relative file/dir paths against Python CWD before sending to C# worker (whose CWD is ISTA bin)
                _rel_path_keys: tuple[str, ...] = ()
                if cmd == "ista_test_automation":
                    _rel_path_keys = ("config_json_path",)
                elif cmd == "ista_build_ta_config":
                    _rel_path_keys = ("out_config_path", "result_dir")
                elif cmd == "ista_parse_ta_result":
                    _rel_path_keys = ("result_dir",)
                for pk in _rel_path_keys:
                    raw_p = str(req_params.get(pk) or "").strip()
                    if raw_p and not raw_p.replace("/", "\\").startswith("\\\\") and not Path(raw_p).is_absolute():
                        try:
                            req_params[pk] = str(Path(raw_p).resolve())
                        except OSError:
                            pass
                exp_cfg_sha = (expected_config_sha256 or "").strip().lower()
                if cmd == "ista_test_automation" and exp_cfg_sha and not bool(req_params.get("dry_run", True)):
                    cfg_p_chk = Path(str(req_params.get("config_json_path") or "").strip())
                    try:
                        cur_cfg_sha = hashlib.sha256(cfg_p_chk.read_bytes()).hexdigest() if cfg_p_chk.is_file() else ""
                    except OSError:
                        cur_cfg_sha = ""
                    if cur_cfg_sha != exp_cfg_sha:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_PLAN_HASH_MISMATCH",
                            "error": (
                                "TestAutomation config file changed on disk after approval/validation "
                                f"(expected sha256={exp_cfg_sha[:12]}..., got {cur_cfg_sha[:12] or 'unreadable'}...); "
                                "refusing execution (TOCTOU guard)."
                            ),
                        }
                    req_params["_expected_config_sha256"] = exp_cfg_sha
                if authorize_write:
                    ph_clean = (plan_hash or "").strip().lower()
                    if cmd == "ediabas_job":
                        raw_args = "" if req_params.get("args") is None else str(req_params.get("args"))
                        args_sha = hashlib.sha256(raw_args.encode("utf-8")).hexdigest()
                        # Bind the transport target too, so a signed grant cannot be replayed against another interface/host
                        raw_iface = "" if req_params.get("interface") is None else str(req_params.get("interface"))
                        raw_host = "" if req_params.get("remote_host") is None else str(req_params.get("remote_host"))
                        transport_sha = hashlib.sha256(
                            (
                                f"{raw_iface.strip().upper()}|"
                                f"{raw_host.strip().lower()}"
                            ).encode("utf-8")
                        ).hexdigest()
                        raw_sgbd = "" if req_params.get("sgbd") is None else str(req_params.get("sgbd"))
                        raw_job = "" if req_params.get("job") is None else str(req_params.get("job"))
                        scope = (
                            f"ediabas_job|{raw_sgbd.strip().lower()}|"
                            f"{raw_job.strip().upper()}|{args_sha}|{transport_sha}|"
                            f"{'1' if allow_dme_write else '0'}"
                        )
                    elif cmd == "ista_test_automation":
                        if exp_cfg_sha:
                            # Sign ONLY the approved plan's config SHA-256 — NEVER re-sign swapped file contents!
                            cfg_sha = exp_cfg_sha
                        else:
                            cfg_p = Path(str(req_params.get("config_json_path") or "").strip())
                            try:
                                cfg_sha = hashlib.sha256(cfg_p.read_bytes()).hexdigest() if cfg_p.is_file() else ""
                            except OSError:
                                cfg_sha = ""
                        scope = f"ista_test_automation|{cfg_sha}|{'1' if allow_mutating_ta else '0'}"
                    else:
                        scope = cmd
                    sig_msg = f"{req_id}|{scope}|{ph_clean}"
                    req_params["_worker_auth_sig"] = hmac.new(
                        auth_tok.encode("utf-8"), sig_msg.encode("utf-8"), hashlib.sha256
                    ).hexdigest()
                    if ph_clean:
                        req_params["_worker_plan_hash"] = ph_clean
                    if allow_dme_write:
                        req_params["allow_dme_write"] = True
                    if allow_mutating_ta:
                        req_params["allow_mutating_ta"] = True
                payload = {"id": req_id, "cmd": cmd, "params": req_params}
                worker_pid = getattr(proc, "pid", None)
                try:
                    proc.stdin.write(json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n")
                    proc.stdin.flush()
                except (BrokenPipeError, OSError) as e:
                    last_err = e
                    still_alive = proc.poll() is None
                    self._cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan)
                    if authorize_write:
                        return make_unknown_state_result(
                            f"BmwIstaBridge pipe failed during mutating '{cmd}': {e}. Execution state is UNKNOWN.",
                            process_name="BmwIstaBridge.exe",
                            pid=worker_pid,
                            process_left_running=still_alive,
                        )
                    if is_live_cmd and proc.poll() is None:
                        return make_unknown_state_result(
                            f"BmwIstaBridge pipe failed during live '{cmd}': {e} and worker (pid={worker_pid}) survived kill; bus latched UNKNOWN.",
                            process_name="BmwIstaBridge.exe",
                            pid=worker_pid,
                            process_left_running=True,
                        )
                    if attempt == 0 and is_idempotent:
                        continue
                    raise RuntimeError(f"BmwIstaBridge pipe failed during '{cmd}': {e}") from e

                try:
                    while True:
                        rem = total_deadline - time.monotonic()
                        if rem <= 0:
                            err_tail = _read_log_tail(log_path, 2048)
                            if authorize_write:
                                # NEVER taskkill /T /F a live mutating worker, but DO close stdin so Program.cs exits ReadLine()
                                # and enters WaitForDetachedBusyHandle (releasing COM port cleanly once ECU finishes, ISTA-1).
                                try:
                                    self._cleanup_handles(kill_if_alive=False, dcan=dcan, close_stdin=True)
                                except TypeError:
                                    self._cleanup_handles(kill_if_alive=False, dcan=dcan)
                                return make_unknown_state_result(
                                    (
                                        f"BmwIstaBridge timed out after {eff_timeout_s:.1f}s during mutating '{cmd}' (id={req_id}). "
                                        "Worker process tree was NOT terminated to avoid interrupting an active ECU procedure. "
                                        f"Execution state is UNKNOWN. stderr={err_tail[-500:]}"
                                    ),
                                    process_name="BmwIstaBridge.exe",
                                    pid=worker_pid,
                                    timed_out=True,
                                    process_left_running=True,
                                )
                            self._cleanup_handles(kill_if_alive=True, dcan=dcan)
                            if is_live_cmd and proc.poll() is None:
                                # Child process tree failed to terminate after timeout -> latch UNKNOWN (RT-8)
                                return make_unknown_state_result(
                                    (
                                        f"BmwIstaBridge timed out after {eff_timeout_s:.1f}s during '{cmd}' (id={req_id}) "
                                        f"and worker process (pid={worker_pid}) did not terminate cleanly; bus latched UNKNOWN. stderr={err_tail[-500:]}"
                                    ),
                                    process_name="BmwIstaBridge.exe",
                                    pid=worker_pid,
                                    timed_out=True,
                                    process_left_running=True,
                                )
                            raise TimeoutError(
                                f"BmwIstaBridge timed out after {eff_timeout_s:.1f}s waiting for '{cmd}' (id={req_id}). stderr={err_tail[-800:]}"
                            )
                        try:
                            line = q.get(timeout=min(rem, 1.0))
                        except queue.Empty:
                            if proc.poll() is not None:
                                # Briefly drain any response already queued right before worker exit
                                try:
                                    line = q.get(timeout=0.2)
                                except queue.Empty:
                                    err_tail = _read_log_tail(log_path, 2048)
                                    rc = proc.returncode
                                    self._cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan)
                                    if authorize_write:
                                        return make_unknown_state_result(
                                            f"BmwIstaBridge exited ({rc}) during mutating '{cmd}'. Execution state is UNKNOWN. stderr={err_tail[-500:]}",
                                            process_name="BmwIstaBridge.exe",
                                            pid=worker_pid,
                                            process_left_running=False,
                                        )
                                    if attempt == 0 and is_idempotent:
                                        last_err = RuntimeError(f"BmwIstaBridge exited ({rc}) during '{cmd}'. stderr={err_tail[-800:]}")
                                        break
                                    raise RuntimeError(
                                        f"BmwIstaBridge exited ({rc}) during '{cmd}'. stderr={err_tail[-1000:]}"
                                    )
                            else:
                                continue
                        if line is None:
                            err_tail = _read_log_tail(log_path, 2048)
                            read_errs = getattr(self, "_dcan_read_err" if dcan else "_read_err", [])
                            read_err_note = f" stdout_read_error={read_errs[-1]}" if read_errs else ""
                            still_alive = proc.poll() is None
                            try:
                                self._cleanup_handles(
                                    kill_if_alive=not authorize_write,
                                    dcan=dcan,
                                    close_stdin=True,
                                )
                            except TypeError:
                                self._cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan)
                            if authorize_write:
                                return make_unknown_state_result(
                                    f"BmwIstaBridge EOF during mutating '{cmd}'.{read_err_note} Execution state is UNKNOWN. stderr={err_tail[-500:]}",
                                    process_name="BmwIstaBridge.exe",
                                    pid=worker_pid,
                                    process_left_running=still_alive,
                                )
                            if is_live_cmd and proc.poll() is None:
                                return make_unknown_state_result(
                                    f"BmwIstaBridge EOF during live '{cmd}'{read_err_note} and worker (pid={worker_pid}) survived kill; bus latched UNKNOWN. stderr={err_tail[-500:]}",
                                    process_name="BmwIstaBridge.exe",
                                    pid=worker_pid,
                                    process_left_running=True,
                                )
                            if attempt == 0 and is_idempotent:
                                last_err = RuntimeError(f"BmwIstaBridge EOF during '{cmd}'.{read_err_note} stderr={err_tail[-800:]}")
                                break
                            raise RuntimeError(f"BmwIstaBridge exited unexpectedly during '{cmd}'.{read_err_note} stderr={err_tail[-1000:]}")

                        s = line.strip()
                        if not s.startswith("{"):
                            continue
                        try:
                            msg = json.loads(s)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(msg, dict):
                            continue
                        msg_id = msg.get("id")
                        if msg_id == req_id:
                            # #766: Validate boolean type of 'ok' so non-bool string "false" never passes bool() as True
                            if "ok" in msg and not isinstance(msg["ok"], bool):
                                raw_ok = msg["ok"]
                                msg["ok"] = False
                                msg["protocol_error"] = f"Invalid non-boolean 'ok' field from worker: {raw_ok!r}"
                                msg.setdefault("error", msg["protocol_error"])
                            if explicit_iface and (msg.get("ok") is True or msg.get("api_ok") is True):
                                self._last_ediabas_dcan = dcan
                            if dcan:
                                msg.setdefault("ediabas_worker", "dcan_ediabaslib")
                            # If C# worker left a live mutating child (e.g. TestAutomation.exe) or APIBUSY native handle,
                            # detach WITHOUT taskkill /T /F and close stdin so Program.cs reaches WaitForDetachedBusyHandle
                            # and releases COM ports cleanly once the ECU transaction finishes (ISTA-1).
                            if msg.get("detach_worker") is True or msg.get("process_left_running") is True:
                                if isinstance(worker_pid, int) and worker_pid > 0:
                                    msg.setdefault("pid", worker_pid)
                                msg.setdefault("process_name", "BmwIstaBridge.exe")
                                self._cleanup_handles(kill_if_alive=False, dcan=dcan, close_stdin=True)
                            elif str(msg.get("execution_state") or "").strip().upper() == "UNKNOWN":
                                if isinstance(worker_pid, int) and worker_pid > 0:
                                    msg.setdefault("pid", worker_pid)
                                msg.setdefault("process_name", "BmwIstaBridge.exe")
                            return msg
                        # Ignore mismatched or empty-id messages so a stale protocol error never hijacks a matching response (#201)
                        continue
                except BaseException as exc:
                    if not isinstance(exc, (TimeoutError, RuntimeError)):
                        flat_params = dict(params or {})
                        try:
                            self._cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan, close_stdin=True)
                        except TypeError:
                            self._cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan)
                        if authorize_write and self._on_unresolved_hook is not None:
                            self._on_unresolved_hook(
                                cmd,
                                flat_params,
                                {
                                    "ok": False,
                                    "execution_state": "UNKNOWN",
                                    "process_left_running": True,
                                    "pid": worker_pid,
                                    "process_name": "BmwIstaBridge.exe",
                                    "error": f"Interrupted during authorized ISTA/EDIABAS write '{cmd}' ({type(exc).__name__}: {exc})",
                                },
                            )
                        elif (
                            not authorize_write
                            and is_live_cmd
                            and proc.poll() is None
                            and self._on_unresolved_hook is not None
                        ):
                            self._on_unresolved_hook(
                                cmd,
                                flat_params,
                                {
                                    "ok": False,
                                    "execution_state": "UNKNOWN",
                                    "process_left_running": True,
                                    "pid": worker_pid,
                                    "process_name": "BmwIstaBridge.exe",
                                    "error": f"Interrupted during live ISTA/EDIABAS command '{cmd}' and worker survived kill ({type(exc).__name__}: {exc})",
                                },
                            )
                    raise
            raise RuntimeError(f"BmwIstaBridge failed during '{cmd}': {last_err}")

    def release_ediabas_session(self) -> bool:
        """Warm-release active EDIABAS handle (__apiEnd) without killing BmwIstaBridge.exe,
        immediately freeing single-client BMW HSFZ TCP 6801 sockets & K+DCAN COM ports between UI and MCP calls."""
        with self._lock:
            if self._closed:
                return False
            if self._pre_live_guard is not None:
                try:
                    self._pre_live_guard("ediabas_end", {})
                except Exception:
                    return False
            released_any = False
            for is_dcan in (False, True):
                proc = self._dcan_proc if is_dcan else self._proc
                if proc is None or proc.poll() is not None:
                    continue
                try:
                    res = self._call_unlocked(
                        "ediabas_end",
                        {},
                        timeout_s=2.0,
                        use_dcan_worker=is_dcan,
                        is_live_cmd=True,
                    )
                    if isinstance(res, dict) and self._is_unresolved_result(res):
                        if self._on_unresolved_hook is not None:
                            self._on_unresolved_hook("ediabas_end", {}, res)
                        continue
                    if isinstance(res, dict) and res.get("released") is True:
                        released_any = True
                except Exception as exc:
                    if proc.poll() is None and self._on_unresolved_hook is not None:
                        self._on_unresolved_hook(
                            "ediabas_end",
                            {},
                            make_unknown_state_result(
                                f"BmwIstaBridge failed during ediabas_end ({type(exc).__name__}: {exc}) and worker survived termination.",
                                process_name="BmwIstaBridge.exe",
                                pid=getattr(proc, "pid", None),
                                process_left_running=True,
                            ),
                        )
            return released_any

    def release_enet_session(self) -> bool:
        """Gracefully close active ENET/ICOM and D-CAN EDIABAS workers so single-client gateways (e.g. F48 BDC 0x10 TCP 6801)
        and exclusive COM ports are free before handing the bus over to E-Sys / PSdZ / TestAutomation. Keeps this client open
        so subsequent EDIABAS calls transparently spawn a fresh worker."""
        with self._lock:
            if self._closed:
                return False
            if self._pre_live_guard is not None:
                try:
                    self._pre_live_guard("shutdown", {})
                except Exception:
                    return False
            released_any = False
            for is_dcan, proc in ((False, self._proc), (True, self._dcan_proc)):
                if proc is None:
                    continue
                if proc.poll() is not None:
                    self._cleanup_handles(kill_if_alive=False, dcan=is_dcan)
                    continue
                try:
                    if proc.stdin is not None and not proc.stdin.closed:
                        proc.stdin.write('{"id":"release","cmd":"shutdown"}\n')
                        proc.stdin.flush()
                    proc.wait(timeout=3.0)
                except Exception:
                    pass
                self._cleanup_handles(kill_if_alive=True, dcan=is_dcan)
                if proc.poll() is None:
                    if self._on_unresolved_hook is not None:
                        self._on_unresolved_hook(
                            "shutdown",
                            {},
                            make_unknown_state_result(
                                f"BmwIstaBridge worker (pid={getattr(proc, 'pid', None)}) survived termination during release_enet_session; bus latched UNKNOWN.",
                                process_name="BmwIstaBridge.exe",
                                pid=getattr(proc, "pid", None),
                                process_left_running=True,
                            ),
                        )
                    continue
                released_any = True
            return released_any

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    atexit.unregister(self.close)
                except Exception:
                    pass
            for is_dcan, proc in ((False, self._proc), (True, self._dcan_proc)):
                if proc is not None and proc.poll() is None:
                    try:
                        if proc.stdin is not None:
                            proc.stdin.write('{"id":"bye","cmd":"shutdown"}\n')
                            proc.stdin.flush()
                        proc.wait(timeout=3.0)
                    except Exception:
                        pass
                self._cleanup_handles(kill_if_alive=True, dcan=is_dcan)
            # Reap exited detached workers; NEVER close stdin on keep_stdin_open=True workers (active APIBUSY / TestAutomation.exe!)
            remaining_detached: list[tuple[subprocess.Popen[str], TextIO | None, bool, bool]] = []
            for dproc, dstderr, keep_stdin, ddcan in self._detached_procs:
                if not keep_stdin:
                    try:
                        if dproc.stdin is not None and not dproc.stdin.closed:
                            dproc.stdin.close()
                    except Exception:
                        pass
                    try:
                        if dproc.poll() is None:
                            dproc.wait(timeout=1.5)
                    except Exception:
                        pass
                if dproc.poll() is not None:
                    for fh in (dproc.stdin, dproc.stdout, dstderr):
                        if fh is not None:
                            try:
                                fh.close()
                            except Exception:
                                pass
                else:
                    remaining_detached.append((dproc, dstderr, keep_stdin, ddcan))
            self._detached_procs = remaining_detached

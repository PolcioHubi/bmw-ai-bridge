from __future__ import annotations

import ctypes
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from .win32_sync import _WIN_WAIT_TIMEOUT

# External BMW desktop/CLI tools that can hold the same ENET/ICOM/D-CAN gateway simultaneously.
# Note: BmwIstaBridge.exe is our own managed worker and is intentionally excluded.
_EXTERNAL_BMW_PROCS = (
    "ISTAGUI.exe",
    "IstaOperation.exe",
    "TestAutomation.exe",
    "PsdzServiceHost.exe",
    "E-Sys.exe",
    "Esys.exe",
    "Tool32.exe",
    "INPALOAD.exe",
    "WINKFP.exe",
    "WINKFPT.exe",  # the real file name of WinKFP
    "NCSExpert.exe",
    "NCSEXPER.exe",  # the real file name of NCS Expert (8.3)
    "IToolRadar.exe",
)

_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


def _pkg_subprocess() -> Any:
    pkg = sys.modules.get(__package__ or "")
    return getattr(pkg, "subprocess", subprocess) if pkg is not None else subprocess


def _pkg_fn(name: str, default: Any) -> Any:
    pkg = sys.modules.get(__package__ or "")
    return getattr(pkg, name, default) if pkg is not None else default


def _get_process_creation_time(pid: int) -> int | None:
    """Returns exact Win32 process creation timestamp (100ns ticks) so PID recycling can NEVER false-match."""
    if sys.platform != "win32" or not isinstance(pid, int) or pid <= 0:
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.GetProcessTimes.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
            ctypes.POINTER(_FILETIME),
        ]
        k32.GetProcessTimes.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if not k32.GetProcessTimes(h, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                return None
            return (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
        finally:
            k32.CloseHandle(h)
    except Exception:  # noqa: BLE001
        return None


_get_pid_creation_time = _get_process_creation_time


def _get_process_image_name(pid: int) -> str | None:
    """Returns basename of the executable image for a Win32 PID (e.g. 'BmwIstaBridge.exe'), or None if unavailable."""
    if sys.platform != "win32" or not isinstance(pid, int) or pid <= 0:
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.QueryFullProcessImageNameW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        k32.QueryFullProcessImageNameW.restype = ctypes.c_int
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            return None
        try:
            buf_len = ctypes.c_uint32(1024)
            buf = ctypes.create_unicode_buffer(buf_len.value)
            if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(buf_len)):
                return None
            full = buf.value
            return Path(full).name if full else None
        finally:
            k32.CloseHandle(h)
    except Exception:  # noqa: BLE001
        return None


def _is_parent_alive_for_child(ppid: int, child_pid: int | None) -> bool:
    """Returns True ONLY if `ppid` is alive AND was created at or before `child_pid` (immune to recycled parent PIDs)."""
    if not isinstance(ppid, int) or ppid <= 0:
        return False
    is_alive_fn = _pkg_fn("_is_pid_alive", _is_pid_alive)
    if is_alive_fn(ppid) is not True:
        return False
    if isinstance(child_pid, int) and child_pid > 0:
        get_ct_fn = _pkg_fn("_get_process_creation_time", _get_process_creation_time)
        p_ct = get_ct_fn(ppid)
        c_ct = get_ct_fn(child_pid)
        if isinstance(p_ct, int) and isinstance(c_ct, int) and p_ct > c_ct:
            return False
    return True


def _query_cim_processes(
    filter_expr: str,
    properties: tuple[str, ...],
) -> list[dict[str, Any]] | None:
    """Runs a strict fail-closed PowerShell CIM Win32_Process query returning a structured JSON envelope.

    Returns a list of process dicts ONLY when PowerShell exits 0 with empty stderr and a valid
    structured JSON envelope `{"ok": true, "procs": [...]}`. Any non-zero exit code, stderr output,
    empty stdout, malformed JSON, `ok != true`, or non-list `procs` returns None (unknown).
    """
    if sys.platform != "win32":
        return []
    prop_list = ",".join(properties)
    ps_cmd = (
        "$ErrorActionPreference='Stop'; "
        "try { "
        f"$p = @(Get-CimInstance Win32_Process -Filter \"{filter_expr}\" -ErrorAction Stop | Select-Object {prop_list}); "
        "@{ ok = $true; procs = @($p) } | ConvertTo-Json -Depth 4 -Compress "
        "} catch { "
        "@{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress; "
        "exit 1 "
        "}"
    )
    sub = _pkg_subprocess()
    try:
        proc = sub.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=getattr(sub, "CREATE_NO_WINDOW", 0),
        )
    except Exception:  # noqa: BLE001
        return None
    if proc.returncode != 0:
        return None
    if (getattr(proc, "stderr", None) or "").strip():
        return None
    raw_out = (proc.stdout or "").strip()
    if not raw_out:
        return None
    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict) or parsed.get("ok") is not True:
        return None
    procs_val = parsed.get("procs")
    if not isinstance(procs_val, list):
        return None
    if any(not isinstance(item, dict) for item in procs_val):
        return None
    return procs_val


def _has_live_esys_java_process(
    *,
    exclude_pids: set[int] | None = None,
    exclude_ppids: set[int] | None = None,
    include_managed_worker: bool = False,
    include_orphaned_managed_worker: bool = False,
    include_foreign_parent: bool = False,
) -> bool | None:
    """Checks whether an E-Sys JVM (or optionally our managed/orphaned EsysPsdzWorker JVM) is active.

    FAIL-CLOSED: If CIM fails, emits stderr/empty output/malformed envelope, or any non-excluded
    java.exe/javaw.exe has an unreadable/null CommandLine (e.g. elevated Administrator E-Sys inspected
    by a standard-user MCP process), returns None ('unknown'), NEVER False!
    """
    if sys.platform != "win32":
        return False
    items = _query_cim_processes(
        "Name='java.exe' OR Name='javaw.exe'",
        ("ProcessId", "ParentProcessId", "Name", "CommandLine"),
    )
    if items is None:
        return None
    excl = exclude_pids or set()
    excl_ppids = exclude_ppids or set()
    parent_alive_fn = _pkg_fn("_is_parent_alive_for_child", _is_parent_alive_for_child)
    saw_unreadable = False
    for item in items:
        pid_val = item.get("ProcessId")
        ppid_val = item.get("ParentProcessId")
        if isinstance(pid_val, int) and pid_val in excl:
            continue
        if isinstance(ppid_val, int) and ppid_val in excl_ppids:
            continue
        cmd = item.get("CommandLine")
        if not isinstance(cmd, str) or not cmd.strip():
            # Elevated java.exe/javaw.exe (e.g. Administrator E-Sys) returns null CommandLine -> fail closed!
            saw_unreadable = True
            continue
        low = cmd.lower()
        if "esyspsdzworker" in low:
            if include_managed_worker:
                return True
            if include_orphaned_managed_worker or include_foreign_parent:
                if include_foreign_parent and isinstance(ppid_val, int) and ppid_val != os.getpid():
                    return True
                if not isinstance(ppid_val, int) or not parent_alive_fn(ppid_val, pid_val if isinstance(pid_val, int) else None):
                    return True
            continue
        if any(tok in low for tok in ("com.bmw.esys", "e-sys", "esys.jar", "esysbatch")):
            return True
    if saw_unreadable:
        return None
    return False


def _image_matches_expected(actual_image: str, expected_process: str) -> bool:
    exp_lower = (expected_process or "").strip().lower()
    act_lower = (actual_image or "").strip().lower()
    if not exp_lower or not act_lower:
        return True
    if act_lower == exp_lower:
        return True
    # E-Sys.bat launches via cmd.exe / java.exe / javaw.exe -> treat wrapper/JVM images conservatively as alive for E-Sys.exe
    if exp_lower in ("e-sys.exe", "e-sys.bat") and act_lower in ("cmd.exe", "java.exe", "javaw.exe"):
        return True
    return False


def _is_pid_alive(
    pid: int,
    expected_process: str = "",
    *,
    expected_creation_time: int | None = None,
) -> bool | None:
    """Check whether a specific process instance (PID + Win32 creation time) is still running. Immune to PID recycling."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            k32.GetExitCodeProcess.restype = ctypes.c_int
            k32.GetProcessTimes.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
                ctypes.POINTER(_FILETIME),
            ]
            k32.GetProcessTimes.restype = ctypes.c_int
            k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k32.WaitForSingleObject.restype = ctypes.c_uint32
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            # Try SYNCHRONIZE | QUERY_LIMITED first so WaitForSingleObject works; fall back to QUERY_LIMITED only
            h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION | 0x00100000, False, pid)
            has_sync = bool(h)
            if not h:
                h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not h:
                err = ctypes.get_last_error()
                # ERROR_INVALID_PARAMETER (87) -> process does not exist
                if err == 87:
                    return False
                # ERROR_ACCESS_DENIED (5) -> fall back to tasklist below
            else:
                try:
                    # Check WaitForSingleObject FIRST so a signaled (exited) process with exit code 259 (STILL_ACTIVE)
                    # can never masquerade as alive even when expected_creation_time is supplied.
                    wrc: int | None = None
                    if has_sync:
                        wrc = int(k32.WaitForSingleObject(h, 0))
                        if wrc == 0:
                            return False
                    code = ctypes.c_uint32(0)
                    if k32.GetExitCodeProcess(h, ctypes.byref(code)) and code.value != _STILL_ACTIVE:
                        return False
                    if expected_creation_time is not None:
                        ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
                        if k32.GetProcessTimes(h, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                            actual_ct = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
                            return actual_ct == int(expected_creation_time)
                        return None
                    # Alive without expected_creation_time: verify image name without spawning tasklist
                    if wrc == _WIN_WAIT_TIMEOUT:
                        get_img_fn = _pkg_fn("_get_process_image_name", _get_process_image_name)
                        actual_img = get_img_fn(pid) or ""
                        return _image_matches_expected(actual_img, expected_process)
                finally:
                    k32.CloseHandle(h)
        except Exception:  # noqa: BLE001
            pass

        # Fallback to tasklist with image-name check (conservative for E-Sys wrapper/JVM images)
        sub = _pkg_subprocess()
        try:
            proc = sub.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=getattr(sub, "CREATE_NO_WINDOW", 0),
            )
        except Exception:  # noqa: BLE001
            return None
        if proc.returncode != 0:
            return None
        out = (proc.stdout or "").strip()
        if not out or f'"{pid}"' not in out:
            return False
        first_line = out.splitlines()[0].strip()
        actual_image = first_line.split('","', 1)[0].strip('"').lower() if first_line.startswith('"') else ""
        if not _image_matches_expected(actual_image, expected_process):
            return False
        if expected_creation_time is not None:
            # OpenProcess failed (e.g. ACCESS_DENIED) and tasklist cannot verify creation time to distinguish PID reuse:
            # fail-closed as None (UNKNOWN) rather than falsely claiming exited or exact match.
            return None
        return True
    try:  # pragma: no cover
        os.kill(pid, 0)
        return True
    except ProcessLookupError:  # pragma: no cover
        return False
    except PermissionError:  # pragma: no cover
        return True
    except Exception:  # pragma: no cover
        return None


def _has_live_process_by_name(image_name: str) -> bool | None:
    """Checks whether ANY other process (PID != os.getpid()) with exact Windows image name is currently running.

    Fail-closed: returns None if process enumeration fails so `clear_unresolved_operation` cannot clear a latch blindly.
    """
    img = Path((image_name or "").strip()).name
    if not img:
        return False
    # Reject unsafe characters before invoking tasklist
    if any(ch in img for ch in ('"', "\r", "\n", "\0", "|", "&", ";", "*", "?")):
        return None
    if sys.platform == "win32":
        sub = _pkg_subprocess()
        try:
            proc = sub.run(
                ["tasklist", "/FI", f"IMAGENAME eq {img}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=getattr(sub, "CREATE_NO_WINDOW", 0),
            )
        except Exception:  # noqa: BLE001
            return None
        if proc.returncode != 0:
            return None
        my_pid = os.getpid()
        img_low = img.lower()
        for raw_line in (proc.stdout or "").splitlines():
            line = raw_line.strip()
            if not line or not line.startswith('"'):
                continue
            cols = [c.strip('"') for c in line.split('","')]
            if len(cols) < 2:
                continue
            if cols[0].strip().lower() != img_low:
                continue
            try:
                p_id = int(cols[1].strip())
            except ValueError:
                return True
            if p_id != my_pid:
                return True
        return False
    return None


def _has_orphaned_process_by_name(image_name: str, *, include_foreign_parent: bool = False) -> bool | None:
    """Checks whether any Windows process with `image_name` is running as an ORPHAN (ParentProcessId dead/unknown),
    or (when `include_foreign_parent=True`) owned by another process (`ParentProcessId != os.getpid()`).

    Used during corrupt-state/kernel-event recovery so a crashed or peer process's live worker blocks reset,
    without deadlocking against the calling process's own idle persistent helper.
    """
    img = Path((image_name or "").strip()).name
    if not img:
        return False
    if any(ch in img for ch in ('"', "'", "\r", "\n", "\0", "|", "&", ";", "*", "?")):
        return None
    if sys.platform != "win32":
        return False
    items = _query_cim_processes(f"Name='{img}'", ("ProcessId", "ParentProcessId"))
    if items is None:
        return None
    my_pid = os.getpid()
    parent_alive_fn = _pkg_fn("_is_parent_alive_for_child", _is_parent_alive_for_child)
    for item in items:
        pid_val = item.get("ProcessId")
        ppid = item.get("ParentProcessId")
        if isinstance(ppid, int) and ppid == my_pid:
            continue
        if include_foreign_parent and isinstance(ppid, int):
            return True
        if not isinstance(ppid, int) or not parent_alive_fn(ppid, pid_val if isinstance(pid_val, int) else None):
            return True
    return False


def detect_external_bus_state(exclude_esys_pids: set[int] | None = None) -> dict[str, Any]:
    """Tri-state external bus-holder detection: 'clear' | 'present' | 'unknown' (detection failure is NEVER 'clear').

    When `exclude_esys_pids` is supplied, only those exact managed Batch Server PID(s) (and their direct
    child JVM spawned by E-Sys.bat) are excluded; any parallel external E-Sys JVM still triggers 'present'.
    """
    sub = _pkg_subprocess()
    try:
        proc = sub.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=getattr(sub, "CREATE_NO_WINDOW", 0),
        )
    except Exception as e:  # noqa: BLE001
        return {"state": "unknown", "processes": [], "error": f"{type(e).__name__}: {e}"}
    if proc.returncode != 0 or not (proc.stdout or "").strip():
        return {"state": "unknown", "processes": [], "error": f"tasklist rc={proc.returncode}"}
    lower_out = proc.stdout.lower()
    ext_procs = _pkg_fn("_EXTERNAL_BMW_PROCS", _EXTERNAL_BMW_PROCS)
    found = [name for name in ext_procs if f'"{name.lower()}"' in lower_out]
    # Also detect standalone E-Sys Batch JVM (java.exe/javaw.exe running E-Sys, excluding our EsysPsdzWorker
    # and optionally our own managed Batch Server PID/PPID)
    if '"java.exe"' in lower_out or '"javaw.exe"' in lower_out:
        has_esys_java = _pkg_fn("_has_live_esys_java_process", _has_live_esys_java_process)
        esys_jvm = (
            has_esys_java(
                exclude_pids=exclude_esys_pids,
                exclude_ppids=exclude_esys_pids,
            )
            if exclude_esys_pids
            else has_esys_java()
        )
        if esys_jvm is True:
            found.append("E-Sys(java.exe)")
        elif esys_jvm is None and not found:
            return {"state": "unknown", "processes": [], "error": "Failed to inspect running java.exe command lines for external E-Sys JVM."}
    return {"state": "present" if found else "clear", "processes": found, "error": ""}

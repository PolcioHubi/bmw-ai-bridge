from __future__ import annotations

import ctypes
import json
import math
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Literal

BusOwner = Literal["none", "esys", "ista_operation", "ediabas"]

# External BMW desktop/CLI tools that can hold the same ENET/ICOM/D-CAN gateway simultaneously.
# Note: BmwIstaBridge.exe is our own managed worker and is intentionally excluded.
_EXTERNAL_BMW_PROCS = (
    "ISTAGUI.exe",
    "IstaOperation.exe",
    "TestAutomation.exe",
    "E-Sys.exe",
    "Esys.exe",
    "Tool32.exe",
    "INPALOAD.exe",
    "WINKFP.exe",
    "NCSExpert.exe",
    "IToolRadar.exe",
)

_DEFAULT_MUTEX_NAME = r"Global\BmwAiBridge_VehicleBus"
_WIN_WAIT_OBJECT_0 = 0x00000000
_WIN_WAIT_ABANDONED = 0x00000080
_WIN_WAIT_TIMEOUT = 0x00000102
_WIN_ERROR_ACCESS_DENIED = 5
_WIN_SYNCHRONIZE_ONLY = 0x00100000  # SYNCHRONIZE (wait/poll only — cannot ResetEvent)
_WIN_EVENT_MODIFY_STATE = 0x0002
_WIN_SYNCHRONIZE_AND_MODIFY = 0x00100001  # SYNCHRONIZE | MUTEX_MODIFY_STATE
_WIN_SDDL_REVISION_1 = 1
# Grant SYSTEM & Administrators full access and Authenticated Users SYNCHRONIZE|MUTEX_MODIFY_STATE
# so processes in different Windows/RDP sessions (or elevation levels) share the same Global\ mutex.
_WIN_GLOBAL_MUTEX_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100001;;;AU)"
# Unresolved-latch OS Event: SYSTEM, Admins, and Owner Rights (OW, S-1-3-4) get GA; other Authenticated Users get SYNCHRONIZE ONLY
# (they can observe the active unresolved latch and fail-closed, but CANNOT reset/bypass it).
_WIN_UNRESOLVED_EVENT_SDDL = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x00100000;;;AU)"
# Shared %PROGRAMDATA%\bmw-ai-bridge directory: PROTECTED DACL (D:P) blocking inherited Users write rights;
# SYSTEM, Admins, and Owner get Full Control; other Authenticated Users get READ-ONLY (GR).
_WIN_SHARED_DIR_SDDL = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;OW)(A;OICI;GR;;;AU)"
_WIN_SE_FILE_OBJECT = 1
_WIN_DACL_SECURITY_INFORMATION = 0x00000004
_WIN_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


def _default_state_file() -> Path:
    """Returns host-wide shared bus state file (%PROGRAMDATA%\\bmw-ai-bridge\\bus_state.json on Windows) so all accounts/sessions share unresolved latches."""
    if sys.platform == "win32":
        base = (
            os.environ.get("PROGRAMDATA")
            or os.environ.get("ALLUSERSPROFILE")
            or os.environ.get("LOCALAPPDATA")
            or tempfile.gettempdir()
        )
    else:
        base = tempfile.gettempdir()
    return Path(base) / "bmw-ai-bridge" / "bus_state.json"


def _get_current_user_sid() -> str:
    """Returns the Win32 string SID (e.g. 'S-1-5-21-...') of the current process user, or '' on failure."""
    if sys.platform != "win32":
        return ""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = ctypes.c_int
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p
        adv.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
        adv.OpenProcessToken.restype = ctypes.c_int
        adv.GetTokenInformation.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        adv.GetTokenInformation.restype = ctypes.c_int
        adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        adv.ConvertSidToStringSidW.restype = ctypes.c_int

        tok = ctypes.c_void_p()
        if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            return ""
        try:
            needed = ctypes.c_uint32(0)
            adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))  # TokenUser = 1
            if needed.value == 0 or needed.value > 65536:
                return ""
            buf = ctypes.create_string_buffer(needed.value)
            if not adv.GetTokenInformation(tok, 1, buf, needed.value, ctypes.byref(needed)):
                return ""
            psid = ctypes.c_void_p.from_buffer(buf).value
            if not psid:
                return ""
            sid_ptr = ctypes.c_void_p()
            if not adv.ConvertSidToStringSidW(psid, ctypes.byref(sid_ptr)) or not sid_ptr.value:
                return ""
            try:
                sid_str = ctypes.wstring_at(sid_ptr.value)
                return sid_str if sid_str.startswith("S-") else ""
            finally:
                k32.LocalFree(sid_ptr)
        finally:
            k32.CloseHandle(tok)
    except Exception:  # noqa: BLE001
        return ""


def _ensure_shared_state_dir_acl(directory: Path) -> None:
    """Applies protected ProgramData DACL: SYSTEM, Admins, current user SID (avoiding UAC split-token lockout), and Owner get GA; other AU get GR."""
    if sys.platform != "win32":
        return
    try:
        prog_data = os.environ.get("PROGRAMDATA") or os.environ.get("ALLUSERSPROFILE") or ""
        if not prog_data:
            return
        dir_res = directory.resolve()
        pd_res = Path(prog_data).resolve()
        if dir_res == pd_res or not dir_res.is_relative_to(pd_res):
            return
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        ]
        adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
        adv.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_int),
        ]
        adv.GetSecurityDescriptorDacl.restype = ctypes.c_int
        adv.SetNamedSecurityInfoW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        adv.SetNamedSecurityInfoW.restype = ctypes.c_uint32
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        k32.LocalFree.restype = ctypes.c_void_p

        user_sid = _get_current_user_sid()
        eff_sddl = (
            f"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{user_sid})(A;OICI;GA;;;OW)(A;OICI;GR;;;AU)"
            if user_sid
            else _WIN_SHARED_DIR_SDDL
        )
        sd = ctypes.c_void_p()
        if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            eff_sddl, _WIN_SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            return
        try:
            present = ctypes.c_int()
            dacl = ctypes.c_void_p()
            defaulted = ctypes.c_int()
            if adv.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) and present.value:
                adv.SetNamedSecurityInfoW(
                    str(directory),
                    _WIN_SE_FILE_OBJECT,
                    _WIN_DACL_SECURITY_INFORMATION | _WIN_PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    dacl,
                    None,
                )
        finally:
            if sd.value:
                k32.LocalFree(sd)
    except Exception:  # noqa: BLE001
        pass


class _CrossProcessBusMutex:
    """OS-level cross-process & cross-session mutex + kernel unresolved-latch event (Windows Named Global\\ objects; POSIX flock fallback)."""

    def __init__(self, name: str, lock_path: Path | None = None) -> None:
        self.name = name
        self._unresolved_event_name = f"{name}_Unresolved" if name else ""
        self._unresolved_ev_handle: Any = None
        self._ev_lock = threading.Lock()
        self._lock_path = lock_path
        self._is_win = sys.platform == "win32"
        self._kernel32 = None
        self._advapi32 = None
        if self._is_win:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
            k32.CreateMutexW.restype = ctypes.c_void_p
            k32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
            k32.OpenMutexW.restype = ctypes.c_void_p
            k32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_wchar_p]
            k32.CreateEventW.restype = ctypes.c_void_p
            k32.OpenEventW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
            k32.OpenEventW.restype = ctypes.c_void_p
            k32.SetEvent.argtypes = [ctypes.c_void_p]
            k32.SetEvent.restype = ctypes.c_int
            k32.ResetEvent.argtypes = [ctypes.c_void_p]
            k32.ResetEvent.restype = ctypes.c_int
            k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k32.WaitForSingleObject.restype = ctypes.c_uint32
            k32.ReleaseMutex.argtypes = [ctypes.c_void_p]
            k32.ReleaseMutex.restype = ctypes.c_int
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            k32.CloseHandle.restype = ctypes.c_int
            k32.LocalFree.argtypes = [ctypes.c_void_p]
            k32.LocalFree.restype = ctypes.c_void_p
            self._kernel32 = k32
            try:
                adv = ctypes.WinDLL("advapi32", use_last_error=True)
                adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                    ctypes.c_wchar_p,
                    ctypes.c_uint32,
                    ctypes.POINTER(ctypes.c_void_p),
                    ctypes.c_void_p,
                ]
                adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int
                self._advapi32 = adv
            except Exception:  # noqa: BLE001
                self._advapi32 = None

    def __del__(self) -> None:
        lock = getattr(self, "_ev_lock", None)
        k32 = getattr(self, "_kernel32", None)
        if k32 is None:
            return
        if lock is not None:
            with lock:
                h = getattr(self, "_unresolved_ev_handle", None)
                if h:
                    try:
                        k32.CloseHandle(h)
                    except Exception:  # noqa: BLE001
                        pass
                    self._unresolved_ev_handle = None
        else:
            h = getattr(self, "_unresolved_ev_handle", None)
            if h:
                try:
                    k32.CloseHandle(h)
                except Exception:  # noqa: BLE001
                    pass
                self._unresolved_ev_handle = None

    def signal_unresolved(self) -> bool:
        """Signals a cross-session OS kernel Manual-Reset Event so editing bus_state.json cannot clear an active unresolved latch."""
        if not (self._is_win and self._kernel32 is not None and self._unresolved_event_name):
            return False
        with self._ev_lock:
            if self._unresolved_ev_handle:
                return bool(self._kernel32.SetEvent(self._unresolved_ev_handle))
            sd = ctypes.c_void_p()
            sa_ptr: Any = None
            if self._unresolved_event_name.startswith("Global\\") and self._advapi32 is not None:
                user_sid = _get_current_user_sid()
                eff_sddl = (
                    f"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})(A;;GA;;;OW)(A;;0x00100000;;;AU)"
                    if user_sid
                    else _WIN_UNRESOLVED_EVENT_SDDL
                )
                if self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    eff_sddl, _WIN_SDDL_REVISION_1, ctypes.byref(sd), None
                ):
                    sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd.value, 0)
                    sa_ptr = ctypes.byref(sa)
            try:
                h = self._kernel32.CreateEventW(sa_ptr, True, True, self._unresolved_event_name)
                if not h and ctypes.get_last_error() == _WIN_ERROR_ACCESS_DENIED:
                    h = self._kernel32.OpenEventW(
                        _WIN_EVENT_MODIFY_STATE | _WIN_SYNCHRONIZE_ONLY,
                        False,
                        self._unresolved_event_name,
                    )
                if h:
                    ok_set = bool(self._kernel32.SetEvent(h))
                    self._unresolved_ev_handle = h
                    return ok_set
                return False
            finally:
                if sd.value:
                    self._kernel32.LocalFree(sd)

    def is_unresolved_signaled(self) -> bool:
        """Checks whether the cross-session kernel unresolved-latch Event is currently signaled (fail-closed on ACCESS_DENIED)."""
        if not (self._is_win and self._kernel32 is not None and self._unresolved_event_name):
            return False
        with self._ev_lock:
            if self._unresolved_ev_handle:
                return int(self._kernel32.WaitForSingleObject(self._unresolved_ev_handle, 0)) == _WIN_WAIT_OBJECT_0
        h = self._kernel32.OpenEventW(_WIN_SYNCHRONIZE_ONLY, False, self._unresolved_event_name)
        if not h:
            err = ctypes.get_last_error()
            # ERROR_ACCESS_DENIED means the event exists under another privilege level -> fail-closed!
            return err == _WIN_ERROR_ACCESS_DENIED
        try:
            return int(self._kernel32.WaitForSingleObject(h, 0)) == _WIN_WAIT_OBJECT_0
        finally:
            self._kernel32.CloseHandle(h)

    def release_if_unsignaled(self) -> None:
        """Closes our cached kernel event handle if another process has already reset the event."""
        if not (self._is_win and self._kernel32 is not None):
            return
        with self._ev_lock:
            if self._unresolved_ev_handle:
                try:
                    if int(self._kernel32.WaitForSingleObject(self._unresolved_ev_handle, 0)) != _WIN_WAIT_OBJECT_0:
                        self._kernel32.CloseHandle(self._unresolved_ev_handle)
                        self._unresolved_ev_handle = None
                except Exception:  # noqa: BLE001
                    pass

    def clear_unresolved(self) -> bool:
        """Resets and closes the kernel unresolved-latch Event (returns False if denied by OS ACL)."""
        if not (self._is_win and self._kernel32 is not None and self._unresolved_event_name):
            return True
        with self._ev_lock:
            if self._unresolved_ev_handle:
                try:
                    ok_reset = bool(self._kernel32.ResetEvent(self._unresolved_ev_handle))
                finally:
                    self._kernel32.CloseHandle(self._unresolved_ev_handle)
                    self._unresolved_ev_handle = None
                return ok_reset
        h = self._kernel32.OpenEventW(_WIN_EVENT_MODIFY_STATE | _WIN_SYNCHRONIZE_ONLY, False, self._unresolved_event_name)
        if not h:
            err = ctypes.get_last_error()
            return err != _WIN_ERROR_ACCESS_DENIED
        try:
            return bool(self._kernel32.ResetEvent(h))
        finally:
            self._kernel32.CloseHandle(h)

    def _open_or_create_win_mutex(self) -> Any:
        assert self._kernel32 is not None
        sd = ctypes.c_void_p()
        sa_ptr: Any = None
        if self.name.startswith("Global\\") and self._advapi32 is not None:
            if self._advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                _WIN_GLOBAL_MUTEX_SDDL, _WIN_SDDL_REVISION_1, ctypes.byref(sd), None
            ):
                sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd.value, 0)
                sa_ptr = ctypes.byref(sa)
        try:
            handle = self._kernel32.CreateMutexW(sa_ptr, False, self.name)
            if not handle:
                err = ctypes.get_last_error()
                if err == _WIN_ERROR_ACCESS_DENIED:
                    # Existing Global\ mutex created by another session/elevation level — open with minimal sync rights
                    handle = self._kernel32.OpenMutexW(_WIN_SYNCHRONIZE_AND_MODIFY, False, self.name)
                    if not handle:
                        err2 = ctypes.get_last_error()
                        raise BusConflictError(
                            f"Failed to open existing Windows bus mutex '{self.name}' (create_err={err}, open_err={err2})."
                        )
                else:
                    raise BusConflictError(f"Failed to open Windows bus mutex '{self.name}' (winerr={err}).")
            return handle
        finally:
            if sd.value:
                self._kernel32.LocalFree(sd)

    def acquire(self, timeout_s: float) -> Any:
        if not self.name:
            return None
        if self._is_win and self._kernel32 is not None:
            handle = self._open_or_create_win_mutex()
            wait_ms = max(0, int(round(timeout_s * 1000.0)))
            rc = int(self._kernel32.WaitForSingleObject(handle, wait_ms))
            if rc == _WIN_WAIT_OBJECT_0:
                return ("win", handle)
            if rc == _WIN_WAIT_ABANDONED:
                # Return abandoned token STILL HELD so caller can persist an unresolved bus latch
                # BEFORE releasing the OS mutex (prevents Windows from clearing abandoned state on retry!).
                return ("win_abandoned", handle)
            self._kernel32.CloseHandle(handle)
            if rc == _WIN_WAIT_TIMEOUT:
                raise BusConflictError(
                    f"Vehicle bus busy in another process (OS mutex '{self.name}' held for >{timeout_s:.1f}s)."
                )
            raise BusConflictError(f"Windows bus mutex wait failed (rc=0x{rc:08X}).")

        # POSIX fallback (fcntl.flock)
        import fcntl  # pragma: no cover

        safe_lock_name = self.name.replace("\\", "_")  # pragma: no cover
        lp = self._lock_path or Path(tempfile.gettempdir()) / f"{safe_lock_name}.lock"  # pragma: no cover
        lp.parent.mkdir(parents=True, exist_ok=True)  # pragma: no cover
        f = open(lp, "a+", encoding="utf-8")  # pragma: no cover
        deadline = time.monotonic() + max(0.0, timeout_s)  # pragma: no cover
        while True:  # pragma: no cover
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]
                return ("posix", f)
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    f.close()
                    raise BusConflictError(f"Vehicle bus busy in another process (lock '{lp}').")
                time.sleep(0.05)

    def probe_busy(self, *, on_abandoned: Callable[[], None] | None = None) -> bool:
        """Non-blocking cross-process check: returns True if another process holds the OS mutex (fail-closed on errors/WAIT_ABANDONED)."""
        if not self.name:
            return False
        if self._is_win and self._kernel32 is not None:
            try:
                handle = self._open_or_create_win_mutex()
            except Exception:
                # Fail closed: if mutex cannot be opened/inspected, never report bus as free!
                return True
            try:
                rc = int(self._kernel32.WaitForSingleObject(handle, 0))
                if rc == _WIN_WAIT_OBJECT_0:
                    self._kernel32.ReleaseMutex(handle)
                    return False
                if rc == _WIN_WAIT_ABANDONED:
                    # CRITICAL: WAIT_ABANDONED means the prior holder died mid-operation!
                    # Signal kernel unresolved latch and notify arbiter BEFORE releasing the mutex so state is never erased.
                    try:
                        self.signal_unresolved()
                        if on_abandoned is not None:
                            on_abandoned()
                    finally:
                        self._kernel32.ReleaseMutex(handle)
                    return True
                if rc == _WIN_WAIT_TIMEOUT:
                    return True
                return True
            finally:
                self._kernel32.CloseHandle(handle)
        return False

    def release(self, token: Any) -> None:
        if not token:
            return
        kind, handle = token
        if kind in ("win", "win_abandoned") and self._kernel32 is not None:
            try:
                self._kernel32.ReleaseMutex(handle)
            finally:
                self._kernel32.CloseHandle(handle)
        elif kind == "posix":  # pragma: no cover
            import fcntl

            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined]
            finally:
                handle.close()


_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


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
    if _is_pid_alive(ppid) is not True:
        return False
    if isinstance(child_pid, int) and child_pid > 0:
        p_ct = _get_process_creation_time(ppid)
        c_ct = _get_process_creation_time(child_pid)
        if isinstance(p_ct, int) and isinstance(c_ct, int) and p_ct > c_ct:
            return False
    return True


def _has_live_esys_java_process(
    *,
    exclude_pids: set[int] | None = None,
    exclude_ppids: set[int] | None = None,
    include_managed_worker: bool = False,
    include_orphaned_managed_worker: bool = False,
    include_foreign_parent: bool = False,
) -> bool | None:
    """Checks whether an E-Sys JVM (or optionally our managed/orphaned EsysPsdzWorker JVM) is active.

    FAIL-CLOSED: If any non-excluded java.exe/javaw.exe has an unreadable/null CommandLine (e.g. elevated
    Administrator E-Sys inspected by a standard-user MCP process), returns None ('unknown'), NEVER False!
    """
    if sys.platform != "win32":
        return False
    try:
        proc = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "$p = @(Get-CimInstance Win32_Process -Filter \"Name='java.exe' OR Name='javaw.exe'\" | Select-Object ProcessId,ParentProcessId,Name,CommandLine); if ($p.Count -eq 0) { '[]' } else { $p | ConvertTo-Json -Compress }",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:  # noqa: BLE001
        return None
    if proc.returncode != 0:
        return None
    raw_out = (proc.stdout or "").strip()
    if not raw_out or raw_out == "[]":
        return False
    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError:
        return None
    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else None)
    if items is None:
        return None
    excl = exclude_pids or set()
    excl_ppids = exclude_ppids or set()
    saw_unreadable = False
    for item in items:
        if not isinstance(item, dict):
            saw_unreadable = True
            continue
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
                if not isinstance(ppid_val, int) or not _is_parent_alive_for_child(ppid_val, pid_val if isinstance(pid_val, int) else None):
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
                        actual_img = _get_process_image_name(pid) or ""
                        return _image_matches_expected(actual_img, expected_process)
                finally:
                    k32.CloseHandle(h)
        except Exception:  # noqa: BLE001
            pass

        # Fallback to tasklist with image-name check (conservative for E-Sys wrapper/JVM images)
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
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
        return _image_matches_expected(actual_image, expected_process)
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
        try:
            proc = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {img}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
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
    try:
        proc = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                f"$p = @(Get-CimInstance Win32_Process -Filter \"Name='{img}'\" | Select-Object ProcessId,ParentProcessId); "
                "if ($p.Count -eq 0) { '[]' } else { $p | ConvertTo-Json -Compress }",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:  # noqa: BLE001
        return None
    if proc.returncode != 0:
        return None
    raw_out = (proc.stdout or "").strip()
    if not raw_out or raw_out == "[]":
        return False
    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError:
        return None
    items = [parsed] if isinstance(parsed, dict) else (parsed if isinstance(parsed, list) else None)
    if items is None:
        return None
    my_pid = os.getpid()
    for item in items:
        if not isinstance(item, dict):
            return None
        pid_val = item.get("ProcessId")
        ppid = item.get("ParentProcessId")
        if isinstance(ppid, int) and ppid == my_pid:
            continue
        if include_foreign_parent and isinstance(ppid, int):
            return True
        if not isinstance(ppid, int) or not _is_parent_alive_for_child(ppid, pid_val if isinstance(pid_val, int) else None):
            return True
    return False


@dataclass
class BusLease:
    owner: BusOwner
    operation: str
    acquired_at: float
    thread_id: int
    interface: str = "ENET"
    target_ip: str = ""
    vin: str = ""


class BusConflictError(RuntimeError):
    """Raised when two BMW engines or processes attempt to use the vehicle bus simultaneously, or when an unresolved operation is still active."""


class UnresolvedExecutionError(BusConflictError):
    """Raised by client pre-call guards when the vehicle bus is latched in an unresolved UNKNOWN execution state."""

    def __init__(
        self,
        message: str,
        *,
        latch: dict[str, Any] | None = None,
        result: dict[str, Any] | None = None,
        operation: str = "",
    ) -> None:
        super().__init__(message)
        self.latch: dict[str, Any] | None = dict(latch) if isinstance(latch, dict) else None
        self.result: dict[str, Any] | None = dict(result) if isinstance(result, dict) else None
        self.operation: str = operation


class VehicleBusArbiter:
    """Exclusive cross-thread AND cross-process ENET / ICOM / D-CAN lease manager.

    Prevents E-Sys PSdZ, ISTA Operation, TestAutomation, EDIABAS, and multiple
    concurrent MCP server processes from colliding on the same vehicle gateway.
    Uses a Windows Named Mutex (or POSIX flock) plus a shared state file for
    persistent E-Sys Batch Server sessions and unresolved timed-out operations.
    """

    def __init__(
        self,
        *,
        mutex_name: str | None = None,
        state_file: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._lease: BusLease | None = None
        self._last_vehicle: dict[str, Any] = {}
        self._esys_server_connection_open: bool = False
        self._esys_server_session: dict[str, str] = {}
        self._session_generation: int = 0
        self._unresolved_operation: dict[str, Any] | None = None
        self._cleared_latch_nonces: list[str] = []
        self._acl_applied: bool = False
        self._state_corrupt_error: str = ""
        # Sticky error set whenever _write_shared_state fails (NEVER cleared by reading an older valid JSON file!)
        self._persist_failure_error: str = ""
        # In-process registry of detached workers (pid -> (process_name, creation_time)) so corrupt/kernel resets cannot ignore them
        self._known_detached_workers: dict[int, tuple[str, int | None]] = {}
        self._mutex_name = _DEFAULT_MUTEX_NAME if mutex_name is None else mutex_name
        self._state_file = Path(state_file) if state_file is not None else _default_state_file()
        self._os_mutex = _CrossProcessBusMutex(
            self._mutex_name,
            lock_path=self._state_file.with_suffix(".lock"),
        )
        self._sync_from_disk()

    def _make_abandoned_latch(self, *, vin: str = "", reason: str = "") -> dict[str, Any]:
        return {
            "active": True,
            "latch_nonce": secrets.token_hex(12),
            "prior_nonces": [],
            "owner": "unknown",
            "operation": "abandoned_os_mutex",
            "reason": reason or (
                f"Previous process holding Windows bus mutex '{self._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
                "Verify no BMW tool/flash is still running and inspect ECU state before clearing."
            ),
            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
            "pid": None,
            "pid_creation_time": None,
            "process_name": "",
            "logical_process_name": "",
            "vin": (vin or "").strip().upper(),
            "marked_at_unix": time.time(),
            "marked_by_pid": os.getpid(),
        }

    def _read_shared_state(self) -> dict[str, Any] | None:
        """Reads shared bus state FAIL-CLOSED: corrupt/unreadable or externally deleted latched state sets sticky _state_corrupt_error."""
        try:
            if not self._state_file.exists():
                if self._unresolved_operation and self._unresolved_operation.get("active"):
                    self._state_corrupt_error = (
                        f"Shared bus state '{self._state_file}' was deleted externally while an unresolved bus latch was active."
                    )
                    return None
                # Keep any existing sticky _state_corrupt_error intact (deleting a corrupt file must NOT unlock the bus!)
                return {}
            text = ""
            for attempt in range(5):
                try:
                    text = self._state_file.read_text(encoding="utf-8")
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.02 * (attempt + 1))
            raw = json.loads(text)
            if not isinstance(raw, dict):
                self._state_corrupt_error = f"Shared bus state '{self._state_file}' has non-object JSON root."
                return None
            # Keep any existing sticky _state_corrupt_error intact (overwriting corrupt bus_state.json with '{}'
            # must NOT bypass clear_unresolved_operation(operator_verified_ecu_state=True), RT-6).
            return raw
        except Exception as e:  # noqa: BLE001
            self._state_corrupt_error = f"Shared bus state '{self._state_file}' is corrupt or unreadable ({type(e).__name__}: {e})."
            return None

    def _write_shared_state(self, *, critical: bool = False) -> bool:
        """Persists shared bus state atomically with Windows replace-retry; write failure sets sticky _persist_failure_error."""
        tmp = self._state_file.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
        try:
            self._state_file.parent.mkdir(parents=True, exist_ok=True)
            if not self._acl_applied:
                _ensure_shared_state_dir_acl(self._state_file.parent)
                self._acl_applied = True
            payload = {
                "esys_server_connection_open": bool(self._esys_server_connection_open),
                "esys_server_session": dict(self._esys_server_session),
                "session_generation": int(self._session_generation),
                "unresolved_operation": dict(self._unresolved_operation) if self._unresolved_operation else None,
                "cleared_latch_nonces": list(self._cleared_latch_nonces[-32:]),
                "updated_at": time.time(),
                "pid": os.getpid(),
            }
            with tmp.open("w", encoding="utf-8") as tf:
                tf.write(json.dumps(payload, indent=2))
                tf.flush()
                try:
                    os.fsync(tf.fileno())
                except OSError:
                    pass
            last_replace_err: OSError | None = None
            for attempt in range(5):
                try:
                    os.replace(tmp, self._state_file)
                    last_replace_err = None
                    break
                except PermissionError as pe:
                    last_replace_err = pe
                    if attempt < 4:
                        time.sleep(0.03 * (attempt + 1))
            if last_replace_err is not None:
                raise last_replace_err
            self._state_corrupt_error = ""
            self._persist_failure_error = ""
            return True
        except Exception as e:  # noqa: BLE001
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            msg = f"Failed to persist shared bus state to '{self._state_file}' ({type(e).__name__}: {e})."
            self._persist_failure_error = msg
            self._state_corrupt_error = msg
            if critical:
                raise BusConflictError(msg) from e
            return False

    def _sync_from_disk(self) -> None:
        data = self._read_shared_state()
        if data is None or not data:
            return
        # If a previous write failed, NEVER let stale on-disk JSON overwrite our stricter in-memory safety latch!
        if self._persist_failure_error:
            return
        if "esys_server_connection_open" in data:
            self._esys_server_connection_open = bool(data.get("esys_server_connection_open"))
            sess = data.get("esys_server_session")
            self._esys_server_session = dict(sess) if (self._esys_server_connection_open and isinstance(sess, dict)) else {}
        if isinstance(data.get("session_generation"), int) and not isinstance(data.get("session_generation"), bool):
            self._session_generation = int(data["session_generation"])
        raw_cleared = data.get("cleared_latch_nonces")
        disk_cleared_set: set[str] = {str(x) for x in raw_cleared if x} if isinstance(raw_cleared, list) else set()
        if data.get("cleared_latch_nonce"):
            disk_cleared_set.add(str(data.get("cleared_latch_nonce")))
        if disk_cleared_set:
            for cn in disk_cleared_set:
                if cn not in self._cleared_latch_nonces:
                    self._cleared_latch_nonces.append(cn)
            self._cleared_latch_nonces = self._cleared_latch_nonces[-32:]
        if "unresolved_operation" in data:
            unres = data.get("unresolved_operation")
            if isinstance(unres, dict) and unres.get("active"):
                self._unresolved_operation = dict(unres)
            else:
                # Never allow silent external JSON tampering to clear an active in-memory unresolved latch without matching clear nonce!
                cur_nonce = str((self._unresolved_operation or {}).get("latch_nonce") or "")
                if self._unresolved_operation and self._unresolved_operation.get("active") and cur_nonce and cur_nonce not in disk_cleared_set:
                    self._state_corrupt_error = (
                        f"Shared bus state '{self._state_file}' had unresolved_operation cleared externally without a valid arbiter clear nonce."
                    )
                else:
                    if cur_nonce and cur_nonce in disk_cleared_set:
                        # Legitimate cross-process clear_unresolved_operation with matching clear nonce clears prior tamper error
                        self._state_corrupt_error = ""
                    self._unresolved_operation = None
                    self._os_mutex.release_if_unsignaled()

    def set_esys_server_connection(
        self,
        is_open: bool,
        *,
        vin: str = "",
        target_ip: str = "",
        interface: str = "",
        project: str = "",
        expected_generation: int | None = None,
    ) -> bool:
        tid = threading.get_ident()
        with self._lock:
            already_holds_os_mutex = self._lease is not None and self._lease.thread_id == tid
        os_token = None
        if not already_holds_os_mutex:
            os_token = self._os_mutex.acquire(2.0)
        try:
            if isinstance(os_token, tuple) and os_token[0] == "win_abandoned":
                with self._lock:
                    self._sync_from_disk()
                    if not (self._unresolved_operation and self._unresolved_operation.get("active")):
                        self._unresolved_operation = self._make_abandoned_latch(vin=vin)
                        self._os_mutex.signal_unresolved()
                        self._write_shared_state(critical=True)
                raise BusConflictError(
                    f"Previous process holding Windows bus mutex '{self._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
                    "Bus has been latched fail-closed; refusing to mutate E-Sys server session state until cleared."
                )
            with self._lock:
                self._sync_from_disk()
                if self._persist_failure_error or self._state_corrupt_error:
                    err_detail = self._persist_failure_error or self._state_corrupt_error
                    raise BusConflictError(
                        f"Refusing to mutate E-Sys server session state while bus state is fail-closed: {err_detail}"
                    )
                if expected_generation is not None and self._session_generation != expected_generation:
                    # Stale background check (e.g. server_check) lost race to a newer server_open/server_close; do NOT overwrite!
                    return False
                prev_open = self._esys_server_connection_open
                prev_sess = dict(self._esys_server_session)
                prev_gen = self._session_generation
                self._esys_server_connection_open = bool(is_open)
                if is_open:
                    self._esys_server_session = {
                        "vin": (vin or "").strip().upper(),
                        "target_ip": (target_ip or "").strip(),
                        "interface": (interface or "").strip().upper(),
                        "project": (project or "").strip(),
                    }
                else:
                    self._esys_server_session = {}
                self._session_generation = prev_gen + 1
                try:
                    persisted = self._write_shared_state(critical=True)
                except BaseException:
                    # Always roll back in-memory session state if atomic disk persistence fails so memory never diverges from disk
                    self._esys_server_connection_open = prev_open
                    self._esys_server_session = prev_sess
                    self._session_generation = prev_gen
                    raise
                if not persisted:
                    self._esys_server_connection_open = prev_open
                    self._esys_server_session = prev_sess
                    self._session_generation = prev_gen
                    return False
                return True
        finally:
            if os_token is not None:
                self._os_mutex.release(os_token)

    def get_esys_server_session_generation(self) -> int:
        with self._lock:
            self._sync_from_disk()
            return int(self._session_generation)

    def clear_vehicle_context(self) -> None:
        """Clears cached vehicle identity and telemetry (e.g., before starting a new vehicle_connect attempt)."""
        with self._lock:
            self._last_vehicle.clear()

    def get_esys_server_session(self) -> dict[str, str]:
        with self._lock:
            self._sync_from_disk()
            return dict(self._esys_server_session) if self._esys_server_connection_open else {}

    def verify_state_writable(self) -> tuple[bool, str]:
        """Pre-flight writability check before starting any live mutating operation so bus latches can always be persisted."""
        with self._lock:
            self._sync_from_disk()
            if self._persist_failure_error or self._state_corrupt_error:
                return False, self._persist_failure_error or self._state_corrupt_error
            ok = self._write_shared_state(critical=False)
            return ok, self._persist_failure_error or self._state_corrupt_error

    def register_detached_worker(
        self,
        pid: int | None,
        *,
        process_name: str = "",
        creation_time: int | None = None,
    ) -> None:
        """Records a detached worker PID so corrupt-state/kernel-event recovery never unlocks while it is still active."""
        if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
            return
        ct = creation_time if isinstance(creation_time, int) else _get_process_creation_time(pid)
        img = _get_process_image_name(pid) or process_name
        with self._lock:
            self._known_detached_workers[pid] = (img, ct)

    def _check_known_detached_workers(self) -> tuple[bool | None, int | None, str]:
        """Checks whether any worker detached by this process is still running; prunes exited entries."""
        with self._lock:
            items = list(self._known_detached_workers.items())
        exited: list[int] = []
        for dpid, (dproc, dct) in items:
            alive = _is_pid_alive(dpid, dproc, expected_creation_time=dct)
            if alive is True:
                return True, dpid, dproc
            if alive is None:
                return None, dpid, dproc
            exited.append(dpid)
        if exited:
            with self._lock:
                for dpid in exited:
                    self._known_detached_workers.pop(dpid, None)
        return False, None, ""

    def attach_unresolved_stage_dir(self, stage_dir_path: str) -> None:
        """Appends a deferred temp staging directory to an existing unresolved latch without overwriting pid/creation_time/nonce."""
        sd = (stage_dir_path or "").strip()
        if not sd:
            return
        with self._lock:
            self._sync_from_disk()
            if isinstance(self._unresolved_operation, dict) and self._unresolved_operation.get("active"):
                dirs = [str(x) for x in (self._unresolved_operation.get("stage_dirs") or []) if x]
                if sd not in dirs:
                    dirs.append(sd)
                    self._unresolved_operation["stage_dirs"] = dirs[-16:]
                    self._write_shared_state(critical=False)

    def mark_unresolved_operation(
        self,
        *,
        operation: str,
        owner: str = "ista_operation",
        process_name: str = "TestAutomation.exe",
        pid: int | None = None,
        vin: str = "",
        error_code: str = "ERR_EXECUTION_STATE_UNKNOWN",
        reason: str = "",
        stage_dir_path: str = "",
    ) -> dict[str, Any]:
        """Persistently latches the vehicle bus after an indeterminate/timed-out operation (with exact Win32 process creation time)."""
        clean_pid = int(pid) if isinstance(pid, int) and pid > 0 else None
        pid_ct = _get_process_creation_time(clean_pid) if clean_pid is not None else None
        actual_img = _get_process_image_name(clean_pid) if clean_pid is not None else None
        eff_proc_name = actual_img or process_name
        tid = threading.get_ident()
        with self._lock:
            already_holds_os_mutex = self._lease is not None and self._lease.thread_id == tid
        os_token = None
        if not already_holds_os_mutex:
            try:
                os_token = self._os_mutex.acquire(3.0)
            except Exception:  # noqa: BLE001
                os_token = None
        try:
            with self._lock:
                self._sync_from_disk()
                prior_nonces: list[str] = []
                preserved_stage_dirs: list[str] = []
                prior_workers: list[dict[str, Any]] = []
                if isinstance(self._unresolved_operation, dict):
                    pn = str(self._unresolved_operation.get("latch_nonce") or "")
                    if pn:
                        prior_nonces.append(pn)
                    for old_n in (self._unresolved_operation.get("prior_nonces") or []):
                        if old_n and str(old_n) not in prior_nonces:
                            prior_nonces.append(str(old_n))
                    for old_sd in (self._unresolved_operation.get("stage_dirs") or []):
                        if old_sd and str(old_sd) not in preserved_stage_dirs:
                            preserved_stage_dirs.append(str(old_sd))
                    # Preserve prior active detached worker PID(s) so a second latch (e.g. emergency_abort) never hides an older live worker (CORE-01)
                    for old_w in (self._unresolved_operation.get("prior_workers") or []):
                        if isinstance(old_w, dict) and isinstance(old_w.get("pid"), int) and old_w["pid"] > 0:
                            prior_workers.append(old_w)
                    old_pid = self._unresolved_operation.get("pid")
                    if isinstance(old_pid, int) and old_pid > 0 and old_pid != clean_pid and old_pid != os.getpid():
                        old_w_entry = {
                            "pid": old_pid,
                            "pid_creation_time": self._unresolved_operation.get("pid_creation_time"),
                            "process_name": str(self._unresolved_operation.get("process_name") or ""),
                        }
                        if not any(w.get("pid") == old_pid for w in prior_workers):
                            prior_workers.append(old_w_entry)
                if stage_dir_path and str(stage_dir_path) not in preserved_stage_dirs:
                    preserved_stage_dirs.append(str(stage_dir_path))
                rec: dict[str, Any] = {
                    "active": True,
                    "latch_nonce": secrets.token_hex(12),
                    "prior_nonces": prior_nonces[-16:],
                    "operation": operation,
                    "owner": owner,
                    "process_name": eff_proc_name,
                    "logical_process_name": process_name,
                    "pid": clean_pid,
                    "pid_creation_time": pid_ct,
                    "vin": (vin or "").strip().upper(),
                    "error_code": error_code,
                    "reason": reason or f"Operation '{operation}' ended in UNKNOWN execution state.",
                    "recorded_at": time.time(),
                    **({"stage_dirs": preserved_stage_dirs[-16:]} if preserved_stage_dirs else {}),
                    **({"prior_workers": prior_workers[-16:]} if prior_workers else {}),
                }
                self._unresolved_operation = rec
                if clean_pid is not None and clean_pid != os.getpid():
                    self._known_detached_workers[clean_pid] = (eff_proc_name, pid_ct)
                self._os_mutex.signal_unresolved()
                persisted = self._write_shared_state(critical=False)
                out = dict(rec)
                out["persisted"] = persisted
                if not persisted:
                    out["persist_error"] = self._state_corrupt_error
                return out
        finally:
            if os_token is not None:
                self._os_mutex.release(os_token)

    def get_unresolved_operation(self) -> dict[str, Any] | None:
        with self._lock:
            self._sync_from_disk()
            if not self._unresolved_operation or not self._unresolved_operation.get("active"):
                if self._os_mutex.is_unresolved_signaled():
                    return {
                        "active": True,
                        "operation": "kernel_unresolved_latch",
                        "owner": "unknown",
                        "error_code": "ERR_BUS_STATE_TAMPERED",
                        "reason": (
                            f"OS kernel unresolved event '{self._os_mutex._unresolved_event_name}' is STILL signaled "
                            "even though disk bus_state.json has no active unresolved_operation."
                        ),
                        "process_alive": None,
                    }
                if self._state_corrupt_error or self._persist_failure_error:
                    return {
                        "active": True,
                        "operation": "corrupt_bus_state_latch",
                        "owner": "unknown",
                        "error_code": "ERR_BUS_STATE_CORRUPT",
                        "reason": self._state_corrupt_error or self._persist_failure_error,
                        "process_alive": None,
                    }
                return None
            rec = dict(self._unresolved_operation)
        pid = rec.get("pid")
        proc_name = str(rec.get("process_name") or "")
        pid_ct = rec.get("pid_creation_time")
        if isinstance(pid, int) and pid > 0:
            rec["process_alive"] = _is_pid_alive(
                pid,
                proc_name,
                expected_creation_time=pid_ct if isinstance(pid_ct, int) else None,
            )
        else:
            rec["process_alive"] = None
        return rec

    def clear_unresolved_operation(self, *, operator_verified_ecu_state: bool = False) -> dict[str, Any]:
        """Clears an unresolved-operation bus latch ONLY after confirming the timed-out process has genuinely exited."""
        if not operator_verified_ecu_state:
            return {
                "ok": False,
                "error_code": "ERR_VERIFICATION_REQUIRED",
                "error": (
                    "Refusing to clear unresolved bus lock without explicit operator confirmation "
                    "(pass operator_verified_ecu_state=True after verifying ECU/fault state)."
                ),
            }
        # Phase 1: Acquire OS mutex briefly ONLY to snapshot state and immediately persist any WAIT_ABANDONED latch
        # so slow subprocess checks (tasklist / Get-CimInstance) NEVER starve mark_unresolved_operation across processes
        # and early returns/interrupts can NEVER lose Windows WAIT_ABANDONED state.
        os_token = self._os_mutex.acquire(5.0)
        try:
            abandoned = isinstance(os_token, tuple) and os_token[0] == "win_abandoned"
            with self._lock:
                self._sync_from_disk()
                cur = dict(self._unresolved_operation) if self._unresolved_operation else None
                corrupt_err = self._persist_failure_error or self._state_corrupt_error
                if abandoned and (not cur or not cur.get("active")):
                    cur = self._make_abandoned_latch(
                        reason=f"Windows bus mutex '{self._os_mutex.name}' was abandoned (WAIT_ABANDONED) before disk state was written.",
                    )
                    self._unresolved_operation = dict(cur)
                    self._os_mutex.signal_unresolved()
                    self._write_shared_state(critical=True)
            os_ev_signaled = self._os_mutex.is_unresolved_signaled()
            if (not cur or not cur.get("active")) and not corrupt_err and not os_ev_signaled:
                return {"ok": True, "cleared": False, "note": "No unresolved bus operation latch was active."}
        finally:
            self._os_mutex.release(os_token)

        def _persist_abandoned_if_blocked() -> None:
            # Abandoned latch was already persisted in Phase 1 before releasing the mutex.
            return

        if True:
            if cur and cur.get("active"):
                pid = cur.get("pid")
                proc_name = str(cur.get("process_name") or "")
                pid_ct = cur.get("pid_creation_time")
                owner_str = str(cur.get("owner") or "").lower()
                if isinstance(pid, int) and pid > 0:
                    alive = _is_pid_alive(
                        pid,
                        proc_name,
                        expected_creation_time=pid_ct if isinstance(pid_ct, int) else None,
                    )
                    if alive is True:
                        _persist_abandoned_if_blocked()
                        return {
                            "ok": False,
                            "error_code": "ERR_PROCESS_STILL_RUNNING",
                            "error": f"Process {proc_name or 'worker'} (PID {pid}) is STILL running; cannot clear bus lock until it finishes.",
                            "unresolved_operation": cur,
                        }
                    if alive is None:
                        _persist_abandoned_if_blocked()
                        return {
                            "ok": False,
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "error": f"Could not verify whether {proc_name or 'worker'} (PID {pid}) has exited; refusing to clear bus lock.",
                            "unresolved_operation": cur,
                        }
                else:
                    # No specific PID recorded (e.g. post-plan exception or abandoned mutex):
                    # verify by image name that the latched worker (incl. BmwIstaBridge.exe for EDIABAS/ISTA/unknown) is NOT still running!
                    names_to_check: list[str] = []
                    if proc_name.strip():
                        names_to_check.append(Path(proc_name.strip()).name)
                    if (
                        owner_str in ("ediabas", "ista_operation", "unknown", "")
                        or owner_str.startswith(("ediabas", "ista"))
                    ) and not any(
                        n.lower() == "bmwistabridge.exe" for n in names_to_check
                    ):
                        names_to_check.append("BmwIstaBridge.exe")
                    include_foreign_active = self._mutex_name == _DEFAULT_MUTEX_NAME or self._mutex_name.startswith("Global\\")
                    for chk_img in names_to_check:
                        # Skip generic non-executable labels that don't end with .exe
                        if not chk_img.lower().endswith(".exe"):
                            continue
                        # java.exe / javaw.exe are checked specifically for E-Sys/PSdZ via _has_live_esys_java_process below
                        # to avoid self-deadlocking against unrelated Java processes on the workstation.
                        if chk_img.lower() in ("java.exe", "javaw.exe"):
                            continue
                        if chk_img.lower() == "bmwistabridge.exe":
                            # Avoid self-deadlocking against this MCP process's own idle persistent BmwIstaBridge.exe
                            # (any detached hung instance from this process is already enforced via _check_known_detached_workers()).
                            try:
                                by_name_alive = _has_orphaned_process_by_name(
                                    chk_img,
                                    include_foreign_parent=include_foreign_active,
                                )
                            except TypeError:
                                by_name_alive = _has_orphaned_process_by_name(chk_img)
                        else:
                            by_name_alive = _has_live_process_by_name(chk_img)
                        if by_name_alive is True:
                            _persist_abandoned_if_blocked()
                            return {
                                "ok": False,
                                "error_code": "ERR_PROCESS_STILL_RUNNING",
                                "error": (
                                    f"Process '{chk_img}' is STILL running (latch had no PID); "
                                    "cannot clear bus lock until all matching worker instances exit."
                                ),
                                "unresolved_operation": cur,
                            }
                        if by_name_alive is None:
                            _persist_abandoned_if_blocked()
                            return {
                                "ok": False,
                                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                "error": (
                                    f"Could not verify whether '{chk_img}' has exited (latch had no PID); "
                                    "refusing to clear bus lock."
                                ),
                                "unresolved_operation": cur,
                            }
                # For E-Sys or unknown/abandoned operations without PID, check E-Sys JVMs (plus orphaned EsysPsdzWorker,
                # or any EsysPsdzWorker when the latch explicitly named java/EsysPsdzWorker without a PID!)
                no_pid = not (isinstance(pid, int) and pid > 0)
                explicit_java_latch = "java" in proc_name.lower() or "esyspsdzworker" in proc_name.lower()
                include_foreign_active = self._mutex_name == _DEFAULT_MUTEX_NAME or self._mutex_name.startswith("Global\\")
                if owner_str in ("esys", "unknown", "") or "e-sys" in proc_name.lower() or "esys" in proc_name.lower() or explicit_java_latch:
                    try:
                        esys_java_alive = _has_live_esys_java_process(
                            include_managed_worker=bool(no_pid and explicit_java_latch),
                            include_orphaned_managed_worker=bool(no_pid),
                            include_foreign_parent=bool(no_pid and include_foreign_active),
                        )
                    except TypeError:
                        try:
                            esys_java_alive = _has_live_esys_java_process(
                                include_managed_worker=bool(no_pid and explicit_java_latch),
                                include_orphaned_managed_worker=bool(no_pid),
                            )
                        except TypeError:
                            esys_java_alive = _has_live_esys_java_process()
                    if esys_java_alive is True:
                        _persist_abandoned_if_blocked()
                        return {
                            "ok": False,
                            "error_code": "ERR_PROCESS_STILL_RUNNING",
                            "error": "An E-Sys / PSdZ JVM (java.exe/javaw.exe) is STILL running; cannot clear bus lock while E-Sys/PSdZ may still be writing.",
                            "unresolved_operation": cur,
                        }
                    if esys_java_alive is None:
                        _persist_abandoned_if_blocked()
                        return {
                            "ok": False,
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "error": "Could not verify whether child E-Sys/PSdZ java.exe processes have exited; refusing to clear bus lock.",
                            "unresolved_operation": cur,
                        }
                # Check all prior_workers preserved across chained latches (cross-process parity, CORE-01)
                for pw in (cur.get("prior_workers") or []):
                    if not isinstance(pw, dict):
                        continue
                    pw_pid = pw.get("pid")
                    if not isinstance(pw_pid, int) or pw_pid <= 0:
                        continue
                    pw_proc = str(pw.get("process_name") or "")
                    pw_ct = pw.get("pid_creation_time")
                    pw_alive = _is_pid_alive(
                        pw_pid,
                        expected_process=pw_proc,
                        expected_creation_time=pw_ct if isinstance(pw_ct, int) else None,
                    )
                    if pw_alive is True:
                        _persist_abandoned_if_blocked()
                        return {
                            "ok": False,
                            "error_code": "ERR_PROCESS_STILL_RUNNING",
                            "error": f"Prior latched worker {pw_proc or 'worker'} (PID {pw_pid}) is STILL running; cannot clear bus lock until it exits.",
                            "unresolved_operation": cur,
                        }
                    if pw_alive is None:
                        _persist_abandoned_if_blocked()
                        return {
                            "ok": False,
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "error": f"Could not verify whether prior latched worker {pw_proc or 'worker'} (PID {pw_pid}) has exited; refusing to clear bus lock.",
                            "unresolved_operation": cur,
                        }
                # Unconditionally check ALL workers detached by this process (never gated on no_pid, CORE-01)
                det_alive, det_pid, det_proc = self._check_known_detached_workers()
                if det_alive is True:
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": f"Detached worker {det_proc or 'worker'} (PID {det_pid}) is STILL running; cannot clear bus lock until it exits.",
                        "unresolved_operation": cur,
                    }
                if det_alive is None:
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"Could not verify whether detached worker {det_proc or 'worker'} (PID {det_pid}) has exited; refusing to clear bus lock.",
                        "unresolved_operation": cur,
                    }
                # Unconditionally verify NO external BMW process (incl. spawned IstaOperation.exe or E-Sys.exe) still holds the bus
                ext = self.external_bus_state()
                if ext.get("state") == "unknown":
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"External process check failed ({ext.get('error')}); refusing to clear bus lock.",
                        "unresolved_operation": cur,
                    }
                if ext.get("state") != "clear":
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": (
                            f"External BMW process(es) STILL running ({ext.get('processes')}); "
                            "wait for all BMW tools/processes to exit before clearing bus lock."
                        ),
                        "unresolved_operation": cur,
                    }
            if corrupt_err or (os_ev_signaled and not (cur and cur.get("active"))):
                # Before clearing a corrupt/tampered state (even if stale `cur` also exists) or kernel unresolved latch,
                # ensure NO detached/external/orphaned/peer workers hold the bus.
                det_alive, det_pid, det_proc = self._check_known_detached_workers()
                if det_alive is True:
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": f"Detached worker {det_proc or 'worker'} (PID {det_pid}) is STILL running; cannot reset corrupt/kernel bus latch until it exits.",
                    }
                if det_alive is None:
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"Could not verify whether detached worker {det_proc or 'worker'} (PID {det_pid}) has exited; refusing to reset corrupt/kernel bus latch.",
                    }
                ext = self.external_bus_state()
                if ext.get("state") != "clear":
                    return {
                        "ok": False,
                        "error_code": "ERR_BUS_CONFLICT_EXTERNAL",
                        "error": f"Cannot reset bus latch while external BMW bus state is '{ext.get('state')}' ({ext.get('processes') or ext.get('error')}).",
                    }
                include_foreign = self._mutex_name == _DEFAULT_MUTEX_NAME or self._mutex_name.startswith("Global\\")
                try:
                    orphaned_ista = _has_orphaned_process_by_name(
                        "BmwIstaBridge.exe",
                        include_foreign_parent=include_foreign,
                    )
                except TypeError:
                    orphaned_ista = _has_orphaned_process_by_name("BmwIstaBridge.exe")
                if orphaned_ista is True:
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": "An orphaned or peer-owned managed worker 'BmwIstaBridge.exe' is STILL running; cannot reset corrupt/kernel bus latch until it exits.",
                    }
                if orphaned_ista is None:
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": "Could not verify whether orphaned 'BmwIstaBridge.exe' processes have exited; refusing to reset corrupt/kernel bus latch.",
                    }
                try:
                    managed_java_alive = _has_live_esys_java_process(
                        include_orphaned_managed_worker=True,
                        include_foreign_parent=include_foreign,
                    )
                except TypeError:
                    try:
                        managed_java_alive = _has_live_esys_java_process(include_orphaned_managed_worker=True)
                    except TypeError:
                        managed_java_alive = _has_live_esys_java_process()
                if managed_java_alive is True:
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": "An E-Sys/PSdZ JVM (java.exe) is STILL running; cannot reset corrupt/kernel bus latch until it exits.",
                    }
                if managed_java_alive is None:
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": "Could not verify whether E-Sys/PSdZ JVM (java.exe) processes have exited; refusing to reset corrupt/kernel bus latch.",
                    }

            # Phase 2: Re-acquire OS mutex ONLY for the fast atomic TOCTOU nonce-check + clear commit!
            stage_dirs_to_clean: list[str] = []
            os_token_commit = self._os_mutex.acquire(5.0)
            try:
                commit_abandoned = isinstance(os_token_commit, tuple) and os_token_commit[0] == "win_abandoned"
                with self._lock:
                    # Re-sync from disk before TOCTOU check so a peer process's newly written latch is never silently overwritten.
                    self._sync_from_disk()
                    if commit_abandoned:
                        ab_rec = self._make_abandoned_latch(
                            reason=f"Windows bus mutex '{self._os_mutex.name}' was abandoned (WAIT_ABANDONED) during clear verification.",
                        )
                        self._unresolved_operation = dict(ab_rec)
                        self._os_mutex.signal_unresolved()
                        self._write_shared_state(critical=True)
                        return {
                            "ok": False,
                            "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                            "error": "Another process abandoned the OS bus mutex while verifying previous latch; verify ECU state and retry.",
                            "unresolved_operation": dict(ab_rec),
                        }
                    # Guard against TOCTOU corruption/tampering arriving between Phase 1 checks and Phase 2 commit:
                    # if state was NOT corrupt in Phase 1 (so orphaned-worker checks were not run) and is corrupt now,
                    # refuse to silently wipe the newly corrupt state.
                    new_corrupt_err = self._persist_failure_error or self._state_corrupt_error
                    if new_corrupt_err and not corrupt_err:
                        return {
                            "ok": False,
                            "error_code": "ERR_BUS_STATE_CORRUPT",
                            "error": (
                                f"Shared bus state became corrupt or tampered while verifying previous latch ({new_corrupt_err}); "
                                "verify all workers have exited and retry clear_unresolved_operation."
                            ),
                        }
                    # Guard against TOCTOU race: if a newer active unresolved latch arrived while we ran slow process checks,
                    # refuse to wipe it without inspecting its live worker PID.
                    cur_nonce = str((cur or {}).get("latch_nonce") or "")
                    live_now = (
                        self._unresolved_operation
                        if (isinstance(self._unresolved_operation, dict) and self._unresolved_operation.get("active"))
                        else None
                    )
                    live_now_nonce = str((live_now or {}).get("latch_nonce") or "")
                    if live_now is not None and (cur is None or not cur.get("active") or live_now_nonce != cur_nonce):
                        return {
                            "ok": False,
                            "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                            "error": (
                                f"A newer unresolved operation '{live_now.get('operation')}' was recorded while clearing the previous latch; "
                                "verify ECU state and retry clear_unresolved_operation."
                            ),
                            "unresolved_operation": dict(live_now),
                        }
                    prev_unres = dict(self._unresolved_operation) if isinstance(self._unresolved_operation, dict) else None
                    prev_corrupt = self._state_corrupt_error
                    prev_persist = self._persist_failure_error
                    prev_nonces = list(self._cleared_latch_nonces)
                    # Clear OS kernel unresolved event FIRST before mutating _cleared_latch_nonces or bus_state.json
                    # so ERR_PERMISSION_DENIED leaves memory, nonces, and on-disk state completely intact.
                    if not self._os_mutex.clear_unresolved():
                        return {
                            "ok": False,
                            "error_code": "ERR_PERMISSION_DENIED",
                            "error": (
                                f"Access denied clearing OS kernel unresolved event '{self._os_mutex._unresolved_event_name}'. "
                                "Only the owning user account or an Administrator can clear an active cross-session unresolved bus lock."
                            ),
                        }
                    for rec_src in (cur, self._unresolved_operation):
                        if isinstance(rec_src, dict):
                            n0 = str(rec_src.get("latch_nonce") or "")
                            if n0 and n0 not in self._cleared_latch_nonces:
                                self._cleared_latch_nonces.append(n0)
                            for pn in (rec_src.get("prior_nonces") or []):
                                ps = str(pn or "")
                                if ps and ps not in self._cleared_latch_nonces:
                                    self._cleared_latch_nonces.append(ps)
                            for sd in (rec_src.get("stage_dirs") or []):
                                if sd and str(sd) not in stage_dirs_to_clean:
                                    stage_dirs_to_clean.append(str(sd))
                    self._cleared_latch_nonces = self._cleared_latch_nonces[-32:]
                    self._unresolved_operation = None
                    self._state_corrupt_error = ""
                    self._persist_failure_error = ""
                    persisted = self._write_shared_state(critical=False)
                    if not persisted:
                        err_msg = self._persist_failure_error or self._state_corrupt_error
                        self._unresolved_operation = prev_unres
                        self._cleared_latch_nonces = prev_nonces
                        if not self._state_corrupt_error:
                            self._state_corrupt_error = prev_corrupt
                        if not self._persist_failure_error:
                            self._persist_failure_error = prev_persist
                        self._os_mutex.signal_unresolved()
                        return {
                            "ok": False,
                            "error_code": "ERR_BUS_STATE_UNWRITABLE",
                            "error": err_msg,
                        }
            finally:
                self._os_mutex.release(os_token_commit)
            # Clean up any deferred staging directories preserved for detached workers (strictly inside tempdir/bmw_verified_*)
            tmp_root = Path(tempfile.gettempdir()).resolve()
            for sd_raw in stage_dirs_to_clean:
                try:
                    sd_p = Path(sd_raw).resolve()
                    if sd_p.is_relative_to(tmp_root) and sd_p.name.startswith("bmw_verified_") and sd_p.is_dir():
                        shutil.rmtree(sd_p, ignore_errors=True)
                except OSError:
                    pass
            return {"ok": True, "cleared": True, "previous_unresolved_operation": cur, "cleared_corrupt_state": bool(corrupt_err or os_ev_signaled)}

    @property
    def state_file(self) -> Path:
        return self._state_file

    def last_vehicle(self) -> dict[str, Any]:
        """Thread-safe snapshot of the last verified vehicle context (VIN, IP, telemetry)."""
        with self._lock:
            return dict(self._last_vehicle)

    @property
    def current_lease(self) -> BusLease | None:
        with self._lock:
            return self._lease

    @staticmethod
    def external_bus_state(exclude_esys_pids: set[int] | None = None) -> dict[str, Any]:
        """Tri-state external bus-holder detection: 'clear' | 'present' | 'unknown' (detection failure is NEVER 'clear').

        When `exclude_esys_pids` is supplied, only those exact managed Batch Server PID(s) (and their direct
        child JVM spawned by E-Sys.bat) are excluded; any parallel external E-Sys JVM still triggers 'present'.
        """
        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception as e:  # noqa: BLE001
            return {"state": "unknown", "processes": [], "error": f"{type(e).__name__}: {e}"}
        if proc.returncode != 0 or not (proc.stdout or "").strip():
            return {"state": "unknown", "processes": [], "error": f"tasklist rc={proc.returncode}"}
        lower_out = proc.stdout.lower()
        found = [name for name in _EXTERNAL_BMW_PROCS if f'"{name.lower()}"' in lower_out]
        # Also detect standalone E-Sys Batch JVM (java.exe/javaw.exe running E-Sys, excluding our EsysPsdzWorker
        # and optionally our own managed Batch Server PID/PPID)
        if '"java.exe"' in lower_out or '"javaw.exe"' in lower_out:
            esys_jvm = (
                _has_live_esys_java_process(
                    exclude_pids=exclude_esys_pids,
                    exclude_ppids=exclude_esys_pids,
                )
                if exclude_esys_pids
                else _has_live_esys_java_process()
            )
            if esys_jvm is True:
                found.append("E-Sys(java.exe)")
            elif esys_jvm is None and not found:
                return {"state": "unknown", "processes": [], "error": "Failed to inspect running java.exe command lines for external E-Sys JVM."}
        return {"state": "present" if found else "clear", "processes": found, "error": ""}

    @staticmethod
    def detect_external_bus_holders() -> list[str]:
        """Advisory list of external BMW GUI/CLI processes that may hold ENET/ICOM (see external_bus_state for tri-state)."""
        procs = VehicleBusArbiter.external_bus_state().get("processes")
        return [str(p) for p in procs] if isinstance(procs, list) else []

    def status(self, *, check_external: bool = False) -> dict[str, object]:
        now_mono = time.monotonic()
        with self._lock:
            self._sync_from_disk()
            lease = self._lease
            lv = dict(self._last_vehicle)
            v_ts = lv.get("voltage_updated_mono")
            r_ts = lv.get("rpm_updated_mono")
            s_ts = lv.get("speed_updated_mono")
            u_ts = lv.get("updated_mono")
            if isinstance(v_ts, (int, float)):
                lv["voltage_age_s"] = round(max(0.0, now_mono - v_ts), 1)
            if isinstance(r_ts, (int, float)):
                lv["rpm_age_s"] = round(max(0.0, now_mono - r_ts), 1)
            if isinstance(s_ts, (int, float)):
                lv["speed_age_s"] = round(max(0.0, now_mono - s_ts), 1)
            if isinstance(u_ts, (int, float)):
                lv["age_s"] = round(max(0.0, now_mono - u_ts), 1)

            def _on_probe_abandoned() -> None:
                self._sync_from_disk()
                if not (self._unresolved_operation and self._unresolved_operation.get("active")):
                    self._unresolved_operation = self._make_abandoned_latch()
                    self._write_shared_state(critical=False)

            cross_locked = False if lease is not None else self._os_mutex.probe_busy(on_abandoned=_on_probe_abandoned)
            eff_locked = (lease is not None) or cross_locked
            eff_unresolved: dict[str, Any] | None = (
                dict(self._unresolved_operation)
                if (self._unresolved_operation and self._unresolved_operation.get("active"))
                else None
            )
            if eff_unresolved is None and self._os_mutex.is_unresolved_signaled():
                eff_unresolved = {
                    "active": True,
                    "operation": "kernel_unresolved_latch",
                    "owner": "unknown",
                    "error_code": "ERR_BUS_STATE_TAMPERED",
                    "reason": (
                        f"OS kernel unresolved event '{self._os_mutex._unresolved_event_name}' is STILL signaled "
                        "even though disk bus_state.json has no active unresolved_operation."
                    ),
                }
            eff_corrupt = self._persist_failure_error or self._state_corrupt_error
            out: dict[str, object] = {
                "locked": eff_locked,
                "cross_process_locked": cross_locked,
                "mutex_name": self._mutex_name,
                "state_file": str(self._state_file),
                "esys_server_connection_open": self._esys_server_connection_open,
                "unresolved_operation": eff_unresolved,
                "state_corrupt_error": eff_corrupt,
                "owner": lease.owner if lease else ("other_process" if cross_locked else "none"),
                "operation": lease.operation if lease else ("cross_process_os_mutex" if cross_locked else ""),
                "held_seconds": round(max(0.0, now_mono - lease.acquired_at), 2) if lease else 0.0,
                "interface": lease.interface if lease else "",
                "target_ip": lease.target_ip if lease else "",
                "vin": lease.vin if lease else "",
                "last_vehicle": lv,
            }
        if check_external:
            ext = self.external_bus_state()
            out["external_bus_state"] = ext
            out["external_bmw_processes"] = list(ext.get("processes") or [])
        return out

    def record_vehicle_context(
        self,
        *,
        vin: str = "",
        interface: str = "",
        target_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        vehicle_speed_kmh: float | None = None,
        gear_position: str = "",
        voltage_measured_mono: float | None = None,
        rpm_measured_mono: float | None = None,
        speed_measured_mono: float | None = None,
        gear_measured_mono: float | None = None,
        series: str = "",
        mainseries: str = "",
        architecture: str = "",
        drivetrain: str = "",
        gateway_prg: str = "",
        discovered_ecus: dict[str, str] | None = None,
        has_egs: bool | None = None,
        telemetry_source: str = "live_ediabas",
        reset_if_vin_missing: bool = False,
        clear_missing_telemetry: bool = False,
        clear_missing_voltage: bool | None = None,
        clear_missing_rpm: bool | None = None,
    ) -> None:
        now_mono = time.monotonic()
        now_wall = time.time()
        with self._lock:
            clean_vin = (vin or "").strip().upper()
            prev_vin = str(self._last_vehicle.get("vin") or "").upper()
            prev_ip = str(self._last_vehicle.get("target_ip") or "").strip()
            new_ip = (target_ip or "").strip()

            def _iface_family(raw_if: str) -> str:
                low = (raw_if or "").strip().lower()
                if not low:
                    return ""
                if low in ("dcan", "k+dcan", "std:obd", "obd", "kcan", "kdcan", "omitec", "serial"):
                    return "dcan"
                if "icom" in low:
                    return "icom"
                if low in ("enet", "ethernet", "doip"):
                    return "enet"
                return low

            prev_if_fam = _iface_family(str(self._last_vehicle.get("interface") or ""))
            new_if_fam = _iface_family(interface)

            # Prevent cross-vehicle context poisoning when VIN changes, blank VIN acquires a VIN, IP changes,
            # VIN-less call has blank-vs-non-blank IP mismatch or unverified telemetry against VIN-bound context,
            # transport family switches without matching VIN, or VIN read fails
            has_telemetry_update = any(x is not None for x in (voltage_v, rpm, vehicle_speed_kmh)) or bool(gear_position)
            vehicle_changed = (
                (bool(clean_vin) and bool(prev_vin) and clean_vin != prev_vin)
                or (bool(clean_vin) and not prev_vin and bool(self._last_vehicle))
                or (bool(new_ip) and bool(prev_ip) and new_ip.lower() != prev_ip.lower() and not clean_vin)
                or (
                    bool(prev_vin)
                    and not clean_vin
                    and (
                        new_ip.lower() != prev_ip.lower()
                        or (not new_ip and not prev_ip and has_telemetry_update)
                    )
                )
                or (bool(new_if_fam) and bool(prev_if_fam) and new_if_fam != prev_if_fam and (not clean_vin or clean_vin != prev_vin))
                or (reset_if_vin_missing and not clean_vin)
            )
            if vehicle_changed:
                self._last_vehicle.clear()

            def _valid_finite_num(val: float | None) -> float | None:
                if val is None or isinstance(val, bool):
                    return None
                try:
                    fv = float(val)
                except (TypeError, ValueError):
                    return None
                return fv if math.isfinite(fv) else None

            eff_v = _valid_finite_num(voltage_v)
            eff_rpm = _valid_finite_num(rpm)
            eff_spd = _valid_finite_num(vehicle_speed_kmh)

            if clean_vin:
                self._last_vehicle["vin"] = clean_vin
            if interface:
                self._last_vehicle["interface"] = interface
            if new_ip:
                self._last_vehicle["target_ip"] = new_ip
            elif new_if_fam and prev_if_fam and new_if_fam != prev_if_fam:
                # Interface family switched on the same VIN without a new target_ip (e.g. ENET -> DCAN or DCAN -> ENET autodetect):
                # clear the stale previous-interface target_ip so it cannot trigger false ip_mismatch write blocks.
                self._last_vehicle.pop("target_ip", None)
            if series:
                self._last_vehicle["series"] = series.strip().upper()
            if mainseries:
                self._last_vehicle["mainseries"] = mainseries.strip().upper()
            if architecture:
                self._last_vehicle["architecture"] = architecture.strip().upper()
            if drivetrain:
                self._last_vehicle["drivetrain"] = drivetrain.strip().lower()
            if gateway_prg:
                self._last_vehicle["gateway_prg"] = gateway_prg.strip().lower()
            if discovered_ecus is not None:
                self._last_vehicle["discovered_ecus"] = dict(discovered_ecus)
            if has_egs is not None:
                self._last_vehicle["has_egs"] = bool(has_egs)
            def _eff_mono(measured: float | None) -> float:
                m = _valid_finite_num(measured)
                return min(m, now_mono) if (m is not None and m >= 0.0) else now_mono

            eff_clear_v = clear_missing_telemetry if clear_missing_voltage is None else bool(clear_missing_voltage)
            eff_clear_rpm = clear_missing_telemetry if clear_missing_rpm is None else bool(clear_missing_rpm)
            if eff_v is not None:
                self._last_vehicle["voltage_v"] = eff_v
                self._last_vehicle["voltage_updated_mono"] = _eff_mono(voltage_measured_mono)
                self._last_vehicle["voltage_source"] = (telemetry_source or "unknown").strip().lower()
            elif eff_clear_v:
                self._last_vehicle.pop("voltage_v", None)
                self._last_vehicle.pop("voltage_updated_mono", None)
                self._last_vehicle.pop("voltage_source", None)
            if eff_rpm is not None:
                self._last_vehicle["rpm"] = eff_rpm
                self._last_vehicle["rpm_updated_mono"] = _eff_mono(rpm_measured_mono)
                self._last_vehicle["rpm_source"] = (telemetry_source or "unknown").strip().lower()
            elif eff_clear_rpm:
                self._last_vehicle.pop("rpm", None)
                self._last_vehicle.pop("rpm_updated_mono", None)
                self._last_vehicle.pop("rpm_source", None)
            if eff_spd is not None:
                self._last_vehicle["vehicle_speed_kmh"] = eff_spd
                self._last_vehicle["speed_updated_mono"] = _eff_mono(speed_measured_mono)
                self._last_vehicle["speed_source"] = (telemetry_source or "unknown").strip().lower()
            elif clear_missing_telemetry:
                self._last_vehicle.pop("vehicle_speed_kmh", None)
                self._last_vehicle.pop("speed_updated_mono", None)
                self._last_vehicle.pop("speed_source", None)
            if gear_position:
                self._last_vehicle["gear_position"] = gear_position.strip().upper()
                self._last_vehicle["gear_updated_mono"] = _eff_mono(gear_measured_mono)
                self._last_vehicle["gear_source"] = (telemetry_source or "unknown").strip().lower()
            elif clear_missing_telemetry:
                self._last_vehicle.pop("gear_position", None)
                self._last_vehicle.pop("gear_updated_mono", None)
                self._last_vehicle.pop("gear_source", None)
            self._last_vehicle["updated_mono"] = now_mono
            self._last_vehicle["updated_at"] = now_wall

    def get_fresh_context(
        self,
        *,
        vin: str = "",
        max_age_s: float = 300.0,
        voltage_max_age_s: float = 15.0,
        rpm_max_age_s: float = 15.0,
    ) -> dict[str, Any]:
        """Return fresh cached vehicle context with independent voltage/RPM/speed TTL and strict VIN binding."""
        now_mono = time.monotonic()
        with self._lock:
            ctx = dict(self._last_vehicle)
        if not ctx:
            return {}
        updated_mono = ctx.get("updated_mono")
        if not isinstance(updated_mono, (int, float)) or (now_mono - updated_mono) > max_age_s:
            return {}
        req_vin = (vin or "").strip().upper()
        ctx_vin = str(ctx.get("vin") or "").strip().upper()
        if req_vin and (not ctx_vin or ctx_vin != req_vin):
            return {}

        out: dict[str, Any] = {
            "vin": ctx_vin,
            "interface": ctx.get("interface", ""),
            "target_ip": ctx.get("target_ip", ""),
            "series": ctx.get("series", ""),
            "mainseries": ctx.get("mainseries", ""),
            "architecture": ctx.get("architecture", ""),
            "drivetrain": ctx.get("drivetrain", ""),
            "gateway_prg": ctx.get("gateway_prg", ""),
            "discovered_ecus": ctx.get("discovered_ecus", {}),
            "has_egs": ctx.get("has_egs"),
            "age_s": round(max(0.0, now_mono - updated_mono), 1),
        }
        v_mono = ctx.get("voltage_updated_mono")
        if isinstance(v_mono, (int, float)) and (now_mono - v_mono) <= voltage_max_age_s and "voltage_v" in ctx:
            out["voltage_v"] = ctx["voltage_v"]
            out["voltage_age_s"] = round(max(0.0, now_mono - v_mono), 1)
            out["voltage_source"] = ctx.get("voltage_source", "live_ediabas")
        r_mono = ctx.get("rpm_updated_mono")
        if isinstance(r_mono, (int, float)) and (now_mono - r_mono) <= rpm_max_age_s and "rpm" in ctx:
            out["rpm"] = ctx["rpm"]
            out["rpm_age_s"] = round(max(0.0, now_mono - r_mono), 1)
            out["rpm_source"] = ctx.get("rpm_source", "live_ediabas")
        s_mono = ctx.get("speed_updated_mono")
        if isinstance(s_mono, (int, float)) and (now_mono - s_mono) <= rpm_max_age_s and "vehicle_speed_kmh" in ctx:
            out["vehicle_speed_kmh"] = ctx["vehicle_speed_kmh"]
            out["speed_age_s"] = round(max(0.0, now_mono - s_mono), 1)
            out["speed_source"] = ctx.get("speed_source", "live_ediabas")
        g_mono = ctx.get("gear_updated_mono")
        if isinstance(g_mono, (int, float)) and (now_mono - g_mono) <= rpm_max_age_s and "gear_position" in ctx:
            out["gear_position"] = ctx["gear_position"]
            out["gear_age_s"] = round(max(0.0, now_mono - g_mono), 1)
            out["gear_source"] = ctx.get("gear_source", "live_ediabas")
        return out

    @contextmanager
    def acquire(
        self,
        owner: BusOwner,
        operation: str,
        *,
        interface: str = "ENET",
        target_ip: str = "",
        vin: str = "",
        use_esys_server: bool | None = None,
        emergency_abort: bool = False,
        timeout_s: float = 5.0,
    ) -> Iterator[BusLease]:
        deadline = time.monotonic() + max(0.0, timeout_s)
        tid = threading.get_ident()
        acquired: BusLease | None = None
        req_vin = (vin or "").strip().upper()
        req_ip = (target_ip or "").strip()

        def _check_esys_server_locked() -> None:
            if not self._esys_server_connection_open:
                return
            # Fail-closed: only explicit use_esys_server=True on owner=="esys" may share an open E-Sys Batch Server session!
            if owner != "esys" or use_esys_server is not True:
                raise BusConflictError(
                    "Vehicle bus held by persistent E-Sys Batch Server connection. "
                    "Call esys_ecu_advanced(batch_command='server_close') before opening a separate connection."
                )
            srv_vin = self._esys_server_session.get("vin", "")
            srv_ip = self._esys_server_session.get("target_ip", "")
            is_srv_mgmt = operation in (
                "esys_server_close",
                "esys_server_stop",
                "esys_server_reset_lock",
                "esys_server_abort_tal",
            )
            if not is_srv_mgmt:
                if not srv_vin and not srv_ip:
                    raise BusConflictError(
                        "Persistent E-Sys server session has no verified VIN or IP binding; close and re-open with explicit VIN/IP."
                    )
                if req_vin and not srv_vin:
                    raise BusConflictError(
                        f"Persistent E-Sys server session has no verified VIN binding, cannot run operation for VIN '{req_vin}'."
                    )
                if req_ip and not srv_ip:
                    raise BusConflictError(
                        f"Persistent E-Sys server session has no verified IP binding, cannot run operation for IP '{req_ip}'."
                    )
            if srv_vin and req_vin and srv_vin != req_vin:
                raise BusConflictError(
                    f"Persistent E-Sys server is connected to VIN '{srv_vin}', cannot run operation for VIN '{req_vin}'."
                )
            if srv_ip and req_ip and srv_ip != req_ip:
                raise BusConflictError(
                    f"Persistent E-Sys server is connected to IP '{srv_ip}', cannot run operation for IP '{req_ip}'."
                )

        # Emergency abort path: bypasses unresolved latch and existing E-Sys lease so operator can send -abortTalExecution,
        # BUT still requires an active tracked E-Sys server session matching the requested target (prevents aborting an untracked/foreign car!).
        if emergency_abort and owner == "esys" and use_esys_server is True:
            with self._lock:
                self._sync_from_disk()
                if not self._esys_server_connection_open:
                    raise BusConflictError(
                        "No active E-Sys Batch Server session is tracked by arbiter; refusing emergency TAL abort against an untracked/external server session."
                    )
                _check_esys_server_locked()
            abort_lease = BusLease(
                owner=owner,
                operation=operation,
                acquired_at=time.monotonic(),
                thread_id=tid,
                interface=interface,
                target_ip=target_ip,
                vin=vin,
            )
            yield abort_lease
            return

        # Step 1: Check same-thread reentrancy & acquire in-process lease first
        while True:
            with self._lock:
                self._sync_from_disk()
                if self._persist_failure_error or self._state_corrupt_error:
                    err_detail = self._persist_failure_error or self._state_corrupt_error
                    raise BusConflictError(
                        f"Vehicle bus fail-closed: {err_detail} "
                        "Verify no BMW tool is running and reset via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                if self._unresolved_operation and self._unresolved_operation.get("active"):
                    u = self._unresolved_operation
                    pid_info = f" (PID {u.get('pid')})" if u.get("pid") else ""
                    raise BusConflictError(
                        f"Vehicle bus latched by unresolved operation '{u.get('operation')}' "
                        f"[{u.get('process_name') or u.get('owner')}{pid_info}, {u.get('error_code')}]. "
                        "Wait for the running operation to finish, verify ECU/fault state, then clear via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                if self._os_mutex.is_unresolved_signaled():
                    raise BusConflictError(
                        f"Vehicle bus latched by OS kernel unresolved event '{self._os_mutex._unresolved_event_name}' "
                        "(disk state cannot bypass an active kernel unresolved latch). "
                        "Verify ECU/fault state, then clear via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                _check_esys_server_locked()
                if self._lease is None:
                    acquired = BusLease(
                        owner=owner,
                        operation=operation,
                        acquired_at=time.monotonic(),
                        thread_id=tid,
                        interface=interface,
                        target_ip=target_ip,
                        vin=vin,
                    )
                    self._lease = acquired
                    break
                cur = self._lease
                if cur.thread_id == tid:
                    raise BusConflictError(
                        f"Reentrant vehicle bus acquisition on same thread: already owned by "
                        f"'{cur.owner}' ({cur.operation}), cannot also acquire '{owner}' ({operation})."
                    )
            if time.monotonic() >= deadline:
                raise BusConflictError(
                    f"Vehicle bus busy: owned by '{cur.owner}' ({cur.operation}) "
                    f"for {time.monotonic() - cur.acquired_at:.1f}s. Cannot acquire for '{owner}' ({operation})."
                )
            time.sleep(0.05)

        # Step 2: Acquire OS-level cross-process mutex so separate MCP server processes cannot collide
        os_token: Any = None
        try:
            rem = max(0.0, deadline - time.monotonic())
            os_token = self._os_mutex.acquire(rem)
            if isinstance(os_token, tuple) and os_token[0] == "win_abandoned":
                # Previous process died while holding OS bus mutex — sync first so we preserve any existing PID/E-Sys session!
                with self._lock:
                    self._sync_from_disk()
                    if not (self._unresolved_operation and self._unresolved_operation.get("active")):
                        self._unresolved_operation = {
                            "active": True,
                            "latch_nonce": secrets.token_hex(12),
                            "owner": "unknown",
                            "operation": "abandoned_os_mutex",
                            "reason": (
                                f"Previous process holding Windows bus mutex '{self._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
                                "Verify no BMW tool/flash is still running and inspect ECU state before clearing."
                            ),
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "pid": None,
                            "pid_creation_time": None,
                            "process_name": "",
                            "logical_process_name": "",
                            "vin": (vin or "").strip().upper(),
                            "marked_at_unix": time.time(),
                            "marked_by_pid": os.getpid(),
                        }
                        self._os_mutex.signal_unresolved()
                        self._write_shared_state(critical=True)
                raise BusConflictError(
                    f"Previous process holding Windows bus mutex '{self._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
                    "Bus has been latched fail-closed; verify ECU state and clear via "
                    "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                )
            # Re-sync shared disk state AFTER acquiring OS mutex in case another process updated unresolved/esys lock!
            with self._lock:
                self._sync_from_disk()
                if self._persist_failure_error or self._state_corrupt_error:
                    err_detail = self._persist_failure_error or self._state_corrupt_error
                    raise BusConflictError(
                        f"Vehicle bus fail-closed: {err_detail} "
                        "Verify no BMW tool is running and reset via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                if self._unresolved_operation and self._unresolved_operation.get("active"):
                    u = self._unresolved_operation
                    raise BusConflictError(
                        f"Vehicle bus latched by unresolved operation '{u.get('operation')}' "
                        f"({u.get('error_code')}). Verify ECU state before clearing."
                    )
                if self._os_mutex.is_unresolved_signaled():
                    raise BusConflictError(
                        f"Vehicle bus latched by OS kernel unresolved event '{self._os_mutex._unresolved_event_name}'. "
                        "Verify ECU state before clearing."
                    )
                _check_esys_server_locked()
            yield acquired
        finally:
            try:
                self._os_mutex.release(os_token)
            finally:
                with self._lock:
                    if self._lease is acquired:
                        self._lease = None

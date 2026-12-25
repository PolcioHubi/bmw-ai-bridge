from __future__ import annotations

import ctypes
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

_DEFAULT_MUTEX_NAME = r"Global\BmwAiBridge_VehicleBus"
_WIN_WAIT_OBJECT_0 = 0x00000000
_WIN_WAIT_ABANDONED = 0x00000080
_WIN_WAIT_TIMEOUT = 0x00000102
_WIN_WAIT_FAILED = 0xFFFFFFFF
_WIN_ERROR_FILE_NOT_FOUND = 2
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


def _resolve_current_user_sid() -> str:
    pkg = sys.modules.get(__package__ or "")
    fn: Any = getattr(pkg, "_get_current_user_sid", _get_current_user_sid) if pkg is not None else _get_current_user_sid
    res: str = fn()
    return res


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

        user_sid = _resolve_current_user_sid()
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
        self._kernel32: Any = None
        self._advapi32: Any = None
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
                user_sid = _resolve_current_user_sid()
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

    def get_unresolved_event_state(self) -> tuple[str, int]:
        """Distinguishes exact Win32 kernel event states: 'signaled' | 'unsignaled' | 'absent' | 'error'.

        NEVER treats WAIT_FAILED or unexpected GetLastError() as unsignaled or absent.
        """
        if not (self._is_win and self._kernel32 is not None and self._unresolved_event_name):
            return ("absent", 0)
        with self._ev_lock:
            if self._unresolved_ev_handle:
                rc = int(self._kernel32.WaitForSingleObject(self._unresolved_ev_handle, 0))
                if rc == _WIN_WAIT_OBJECT_0:
                    return ("signaled", 0)
                if rc == _WIN_WAIT_TIMEOUT:
                    return ("unsignaled", 0)
                if rc == _WIN_WAIT_FAILED:
                    return ("error", int(ctypes.get_last_error() or rc))
                return ("error", rc)
        h = self._kernel32.OpenEventW(_WIN_SYNCHRONIZE_ONLY, False, self._unresolved_event_name)
        if not h:
            err = int(ctypes.get_last_error())
            if err == _WIN_ERROR_FILE_NOT_FOUND:
                return ("absent", 0)
            return ("error", err)
        try:
            rc = int(self._kernel32.WaitForSingleObject(h, 0))
            if rc == _WIN_WAIT_OBJECT_0:
                return ("signaled", 0)
            if rc == _WIN_WAIT_TIMEOUT:
                return ("unsignaled", 0)
            if rc == _WIN_WAIT_FAILED:
                return ("error", int(ctypes.get_last_error() or rc))
            return ("error", rc)
        finally:
            self._kernel32.CloseHandle(h)

    def is_unresolved_signaled(self) -> bool:
        """Checks whether the cross-session kernel unresolved-latch Event is signaled or uncertain (fail-closed on WAIT_FAILED / unexpected Win32 errors)."""
        state, _ = self.get_unresolved_event_state()
        return state in ("signaled", "error")

    def release_if_unsignaled(self) -> None:
        """Closes our cached kernel event handle ONLY when WaitForSingleObject confirms WAIT_TIMEOUT (never on WAIT_FAILED)."""
        if not (self._is_win and self._kernel32 is not None):
            return
        with self._ev_lock:
            if self._unresolved_ev_handle:
                try:
                    rc = int(self._kernel32.WaitForSingleObject(self._unresolved_ev_handle, 0))
                    if rc == _WIN_WAIT_TIMEOUT:
                        self._kernel32.CloseHandle(self._unresolved_ev_handle)
                        self._unresolved_ev_handle = None
                except Exception:  # noqa: BLE001
                    pass

    def clear_unresolved(self) -> bool:
        """Resets and closes the kernel unresolved-latch Event ONLY with positive proof (returns False on ACL denial, ResetEvent failure, or unexpected Win32 error)."""
        if not (self._is_win and self._kernel32 is not None and self._unresolved_event_name):
            return True
        with self._ev_lock:
            if self._unresolved_ev_handle:
                ok_reset = bool(self._kernel32.ResetEvent(self._unresolved_ev_handle))
                if not ok_reset:
                    # Keep handle open when ResetEvent fails so the kernel event is not inadvertently destroyed.
                    return False
                self._kernel32.CloseHandle(self._unresolved_ev_handle)
                self._unresolved_ev_handle = None
                return True
        h = self._kernel32.OpenEventW(_WIN_EVENT_MODIFY_STATE | _WIN_SYNCHRONIZE_ONLY, False, self._unresolved_event_name)
        if not h:
            err = int(ctypes.get_last_error())
            # ONLY ERROR_FILE_NOT_FOUND confirms the kernel event does not exist; ACCESS_DENIED or any other error fails closed!
            return err == _WIN_ERROR_FILE_NOT_FOUND
        try:
            return bool(self._kernel32.ResetEvent(h))
        finally:
            self._kernel32.CloseHandle(h)

    def _open_or_create_win_mutex(self) -> Any:
        from .bus_arbiter import BusConflictError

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
        from .bus_arbiter import BusConflictError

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

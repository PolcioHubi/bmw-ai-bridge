from __future__ import annotations

import atexit
import hashlib
import hmac
import inspect
import json
import os
import queue
import secrets
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TextIO

from ...config import BridgeConfig
from ...doctor import _read_pe_arch
from .._worker_ipc import (
    BusGuardMixin,
    GuardedStdinWrite,
    WorkerNotStartedError,
    close_proc_streams,
    make_unknown_state_result,
    read_log_tail as _read_log_tail,
    rotate_log_if_large as _rotate_log_if_large,
    schedule_detached_stdin_eof,
    terminate_and_reap_process,
    unconfirmed_child_process_fields,
)
from .dcan import _DCAN_INTERFACES, list_com_ports, normalize_com_port

MAX_TA_CONFIG_BYTES = 16 * 1024 * 1024  # 16 MiB cap (synced with C# WorkerSafetyGuard)


def _ta_process_fields(worker_pid: int | None, parent_exited: bool) -> dict[str, Any]:
    """Name/PID pairs of a TestAutomation run that may still go on; the bridge alone knew the child's PID."""
    return unconfirmed_child_process_fields(
        parent_name="BmwIstaBridge.exe",
        parent_pid=worker_pid,
        parent_exited=parent_exited,
        child_name="TestAutomation.exe",
    )


def read_ta_config_bytes_bounded(
    path: Path,
    *,
    max_bytes: int = MAX_TA_CONFIG_BYTES,
) -> bytes:
    """Reads a TestAutomation config file in binary mode capped at `max_bytes + 1` bytes.

    Never reads an unbounded file into memory. Raises `ValueError` immediately if the file
    exceeds `max_bytes`, and `OSError` if the file cannot be opened/read.
    """
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(
            f"TestAutomation config file '{path.name}' exceeds {max_bytes} byte (16 MiB) safety limit."
        )
    return raw


def read_ta_config_text_bounded(
    path: Path,
    *,
    max_bytes: int = MAX_TA_CONFIG_BYTES,
) -> tuple[bytes, str]:
    """Reads at most `max_bytes + 1` bytes in binary mode before UTF-8 decoding (handling UTF-8 BOM cleanly).

    Returns `(raw_bytes, decoded_text)` where `raw_bytes` preserves the exact on-disk bytes for SHA-256
    integrity verification and `decoded_text` strips any leading UTF-8 BOM (`utf-8-sig`).
    """
    raw = read_ta_config_bytes_bounded(path, max_bytes=max_bytes)
    text = raw.decode("utf-8-sig")
    return raw, text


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
        self._read_err: list[str] = []
        # Keep detached live-mutating worker handles referenced so CPython GC never closes proc.stdin mid-write!
        # Tuple: (proc, stderr_file, keep_stdin_open, is_dcan)
        self._detached_procs: list[tuple[subprocess.Popen[str], TextIO | None, bool, bool]] = []
        self._detached_cleanup_threads: list[threading.Thread] = []
        # Isolated secondary D-CAN worker backed by <ista_home>\EdiabasLib (auto-routed on interface=DCAN/STD:OBD/OBD)
        self._dcan_proc: subprocess.Popen[str] | None = None
        self._dcan_stdout_q: queue.Queue[str | None] | None = None
        self._dcan_reader_thread: threading.Thread | None = None
        self._dcan_detach_ev: threading.Event | None = None
        self._dcan_stderr_file: TextIO | None = None
        self._dcan_stderr_log_path: Path = self.cfg.paths.audit_dir / "ista_dotnet_dcan_worker.log"
        self._dcan_worker_auth_token: str = ""
        self._dcan_read_err: list[str] = []
        self._last_ediabas_dcan: bool = False
        self._pre_live_guard: Callable[[str, dict[str, Any]], None] | None = None
        self._on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None = None
        self._closed = False
        atexit.register(self.close)

    @property
    def ediabas_lib_dir(self) -> Path:
        return self.cfg.paths.ista_home / "EdiabasLib"

    def _is_x86_worker_or_ista(self) -> bool:
        worker_arch = _read_pe_arch(self.cfg.workers.ista_dotnet_exe)
        if worker_arch == "x86":
            return True
        if worker_arch == "x64":
            return False
        return _read_pe_arch(self.cfg.paths.ista_release_bin / "ISTAGUI.exe") == "x86"

    def _has_ediabas_lib_64(self) -> bool:
        lib_dir = self.ediabas_lib_dir
        return lib_dir.is_dir() and ((lib_dir / "api64.dll").exists() or (lib_dir / "Api64.dll").exists())

    def _has_ediabas_lib_32(self) -> bool:
        lib_dir = self.ediabas_lib_dir
        return lib_dir.is_dir() and ((lib_dir / "api32.dll").exists() or (lib_dir / "Api32.dll").exists())

    def _has_ediabas_lib(self) -> bool:
        return self._has_ediabas_lib_32() if self._is_x86_worker_or_ista() else self._has_ediabas_lib_64()

    def _has_native_obd32(self) -> bool:
        if not self._is_x86_worker_or_ista():
            return False
        bin_dir = self.cfg.paths.ediabas_bin
        return bin_dir.is_dir() and ((bin_dir / "OBD32.dll").is_file() or (bin_dir / "obd32.dll").is_file())

    @staticmethod
    def _read_obd_ini_port(
        ediabas_bin: Path,
        *,
        windows_dir: Path | None = None,
    ) -> tuple[str, str, bool]:
        """Reads active [OBD] Port= from OBD.INI (read-only; never modifies OBD.INI, #34).

        Returns ``(normalized_com_port, obd_ini_path_str, obd_ini_in_bin_exists)``.
        Checks ``ediabas_bin/OBD.INI`` first; falls back to ``<WINDIR>/OBD.INI`` only if
        no ``OBD.INI`` exists in ``ediabas_bin``.
        """
        bin_candidates = [ediabas_bin / "OBD.INI", ediabas_bin / "obd.ini"]
        bin_obd_ini = next((p for p in bin_candidates if p.is_file()), None)
        obd_ini_in_bin = bin_obd_ini is not None

        candidates: list[Path] = []
        if bin_obd_ini is not None:
            candidates.append(bin_obd_ini)
        else:
            win_root = windows_dir if windows_dir is not None else Path(os.environ.get("WINDIR") or r"C:\Windows")
            for name in ("OBD.INI", "obd.ini"):
                wp = win_root / name
                if wp.is_file():
                    candidates.append(wp)
                    break

        for path in candidates:
            try:
                text = path.read_text(encoding="cp1252", errors="replace")
            except OSError:
                return "", str(path), obd_ini_in_bin
            in_obd = False
            for raw_line in text.splitlines():
                line = raw_line.strip()
                for comment_ch in (";", "#"):
                    idx = line.find(comment_ch)
                    if idx >= 0:
                        line = line[:idx].strip()
                if not line:
                    continue
                if line.startswith("[") and line.endswith("]"):
                    in_obd = line[1:-1].strip().upper() == "OBD"
                    continue
                if not in_obd or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                if key.strip().upper() == "PORT":
                    norm = normalize_com_port(val.strip())
                    if norm:
                        return norm, str(path), obd_ini_in_bin
            return "", str(path), obd_ini_in_bin
        return "", "", obd_ini_in_bin

    def dcan_info(self, *, probe_open: bool = False) -> dict[str, Any]:
        lib_dir = self.ediabas_lib_dir
        ports = list_com_ports(probe_open=probe_open)
        kdcan = [p for p in ports if p.get("likely_kdcan")]
        warnings = [w for p in kdcan for w in (p.get("warnings") or [])]
        ediabas_lib_avail = self._has_ediabas_lib()
        native_obd32_avail = self._has_native_obd32()
        dcan_backend = (
            "ediabaslib"
            if ediabas_lib_avail
            else ("native_obd32" if native_obd32_avail else "none")
        )
        obd_ini_port, obd_ini_path, obd_ini_exists = self._read_obd_ini_port(self.cfg.paths.ediabas_bin)
        effective_com_port = obd_ini_port if dcan_backend == "native_obd32" else ""
        com_port_verified = bool(effective_com_port) if dcan_backend == "native_obd32" else False
        com_port_source = (
            ("obd_ini" if effective_com_port else "obd_ini_unconfirmed")
            if dcan_backend == "native_obd32"
            else ("ediabaslib_runtime" if dcan_backend == "ediabaslib" else "none")
        )
        return {
            "ediabas_lib_dir": str(lib_dir),
            "ediabas_lib_available": ediabas_lib_avail,
            "native_obd32_available": native_obd32_avail,
            "dcan_available": ediabas_lib_avail or native_obd32_avail,
            "dcan_backend": dcan_backend,
            "obd_ini_exists": obd_ini_exists,
            "obd_ini_path": obd_ini_path,
            "obd_ini_com_port": obd_ini_port,
            "effective_com_port": effective_com_port,
            "com_port_verified": com_port_verified,
            "com_port_source": com_port_source,
            "com_ports": ports,
            "kdcan_candidates": kdcan,
            "recommended_com_port": kdcan[0]["port"] if len(kdcan) == 1 else "",
            "warnings": warnings,
        }

    def _should_use_dcan_worker(self, cmd: str, params: dict[str, Any] | None) -> bool:
        if cmd not in ("ediabas_init", "ediabas_job", "ediabas_end"):
            return False
        iface = str((params or {}).get("interface") or "").strip().upper()
        if not iface:
            # Preserve active D-CAN routing when interface is omitted on subsequent ediabas_job/ediabas_end calls
            return self._last_ediabas_dcan and self._has_ediabas_lib()
        if iface not in _DCAN_INTERFACES:
            return False
        # Prefer isolated EdiabasLib worker when available (required on x64 ISTA 4.5x+/4.62);
        # on 32-bit x86 ISTA 4.39.20 with native Ediabas\BIN\OBD32.dll, route to the primary x86 worker directly.
        if self._has_ediabas_lib():
            return True
        if self._has_native_obd32():
            return False
        return False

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

    def _invoke_cleanup_handles(self, *, kill_if_alive: bool, dcan: bool, close_stdin: bool) -> dict[str, bool]:
        """Calls `_cleanup_handles` using signature inspection instead of catching arbitrary `TypeError` (#40, #30)."""
        fn = self._cleanup_handles
        accepts_close_stdin = True
        try:
            sig = inspect.signature(fn)
            accepts_close_stdin = "close_stdin" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_close_stdin = True
        raw_res = (
            fn(kill_if_alive=kill_if_alive, dcan=dcan, close_stdin=close_stdin)
            if accepts_close_stdin
            else fn(kill_if_alive=kill_if_alive, dcan=dcan)
        )
        if isinstance(raw_res, dict):
            return {
                "parent_exited": bool(raw_res.get("parent_exited", False)),
                "tree_terminated": bool(raw_res.get("tree_terminated", False)),
                "tree_kill_confirmed": bool(raw_res.get("tree_kill_confirmed", False)),
            }
        return {"parent_exited": False, "tree_terminated": False, "tree_kill_confirmed": False}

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
                    self._invoke_cleanup_handles(kill_if_alive=False, dcan=chan_dcan, close_stdin=close_stdin)
                    return pid, "BmwIstaBridge.exe"
            # Fall back to the most recent live detached worker matching the requested channel first, then any channel
            for want_match in (True, False):
                for dp, _dsf, _keep_in, dp_dcan in reversed(self._detached_procs):
                    if want_match and dp_dcan != dcan:
                        continue
                    if dp.poll() is None and isinstance(getattr(dp, "pid", None), int):
                        return int(dp.pid), "BmwIstaBridge.exe"
            return None, "BmwIstaBridge.exe"

    def _cleanup_handles(self, *, kill_if_alive: bool = True, dcan: bool = False, close_stdin: bool = True) -> dict[str, bool]:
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

        cleanup_state: dict[str, bool] = {
            "parent_exited": True,
            "tree_terminated": True,
            "tree_kill_confirmed": True,
        }

        if proc is not None:
            proc_alive = proc.poll() is None
            if kill_if_alive and proc_alive:
                # Terminate & reap BEFORE closing stdin so a writer thread blocked in BufferedWriter.write()
                # releases its lock on pipe break instead of deadlocking proc.stdin.close().
                reap_res = terminate_and_reap_process(proc)
                parent_exited = bool(reap_res.get("parent_exited", proc.poll() is not None))
                tree_kill_confirmed = bool(reap_res.get("tree_kill_confirmed", False))
                tree_terminated = bool(reap_res.get("tree_terminated", False))
                cleanup_state = {
                    "parent_exited": parent_exited,
                    "tree_terminated": tree_terminated,
                    "tree_kill_confirmed": tree_kill_confirmed,
                }
                if not parent_exited:
                    self._detached_procs.append((proc, stderr_f, True, dcan))
                    return cleanup_state
                if close_stdin:
                    try:
                        if proc.stdin is not None:
                            proc.stdin.close()
                    except Exception:
                        pass
            elif not proc_alive:
                # Parent already exited before cleanup: parent_exited=True, but child tree exit is NOT confirmed (#30)!
                cleanup_state = {
                    "parent_exited": True,
                    "tree_terminated": False,
                    "tree_kill_confirmed": False,
                }
                if close_stdin:
                    try:
                        if proc.stdin is not None:
                            proc.stdin.close()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
            else:
                # Close proc.stdin when detaching on Python-side read timeout/EOF (Program.cs finishes its active
                # synchronous command first and then exits cleanly on ReadLine()==null instead of leaking forever).
                # Keep stdin open when close_stdin=False (explicit C# detach_worker=True or blocked writer thread).
                cleanup_state = {
                    "parent_exited": False,
                    "tree_terminated": False,
                    "tree_kill_confirmed": False,
                }
                if close_stdin:
                    try:
                        if proc.stdin is not None:
                            proc.stdin.close()
                    except Exception:
                        pass
                # Retain detached live worker along with its keep_stdin_open & channel flags
                self._detached_procs.append((proc, stderr_f, not close_stdin, dcan))
                return cleanup_state
            # Only join reader thread / close stdout when killing or already exited
            if kill_if_alive or proc.poll() is not None:
                if reader_t is not None and reader_t.is_alive():
                    try:
                        reader_t.join(timeout=1.5)
                    except Exception:
                        pass
                if reader_t is None or not reader_t.is_alive():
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
        return cleanup_state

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
            raise WorkerNotStartedError(
                f"BmwIstaBridge.exe not built at {exe}. Run dotnet build on workers/ista-dotnet."
            )

        self.cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        log_path = self.cfg.paths.audit_dir / ("ista_dotnet_dcan_worker.log" if dcan else "ista_dotnet_worker.log")
        _rotate_log_if_large(log_path)
        stderr_file = log_path.open("a", encoding="utf-8", errors="replace")
        use_ediabas_lib = dcan and self._has_ediabas_lib()
        ediabas_bin_dir = self.ediabas_lib_dir if use_ediabas_lib else self.cfg.paths.ediabas_bin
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
        if use_ediabas_lib:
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
        deadline_mono: float | None = None,
        authorize_write: bool = False,
        allow_dme_write: bool = False,
        allow_mutating_ta: bool = False,
        plan_hash: str = "",
        use_dcan_worker: bool | None = None,
        expected_config_sha256: str = "",
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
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
                deadline_mono=deadline_mono,
                authorize_write=authorize_write,
                allow_dme_write=allow_dme_write,
                allow_mutating_ta=allow_mutating_ta,
                plan_hash=plan_hash,
                use_dcan_worker=use_dcan_worker,
                expected_config_sha256=expected_config_sha256,
                is_live_cmd=is_live_cmd,
                assert_fresh=assert_fresh,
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
        deadline_mono: float | None = None,
        authorize_write: bool = False,
        allow_dme_write: bool = False,
        allow_mutating_ta: bool = False,
        plan_hash: str = "",
        use_dcan_worker: bool | None = None,
        expected_config_sha256: str = "",
        is_live_cmd: bool | None = None,
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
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
            is_ta_ro_cmd = bool(is_live_cmd) and not authorize_write and cmd in (
                "ista_test_automation", "ista_run_ta", "ista_run_abl",
            )
            eff_timeout_s = max(1.0, float(timeout_s)) if cmd == "ediabas_end" else max(5.0, float(timeout_s))
            last_err: Exception | None = None
            total_deadline: float | None = None if authorize_write else deadline_mono
            for attempt in range(2):
                if total_deadline is not None:
                    rem_startup = total_deadline - time.monotonic()
                    if deadline_mono is not None and rem_startup < 5.0:
                        return {"ok": False, "error_code": "ERR_SCAN_BUDGET", "execution_outcome": "NOT_SENT"}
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
                # P0-03: Re-check original telemetry freshness AFTER worker startup/restart and BEFORE sending!
                if assert_fresh is not None:
                    stale_pre_send = assert_fresh()
                    if stale_pre_send is not None:
                        return dict(stale_pre_send)
                log_path = self._dcan_stderr_log_path if dcan else self._stderr_log_path
                auth_tok = self._dcan_worker_auth_token if dcan else self._worker_auth_token
                assert proc.stdin is not None
                req_id = uuid.uuid4().hex[:12]
                req_params = dict(params or {})
                if deadline_mono is not None and not authorize_write and cmd == "ediabas_job":
                    remaining_ms = int((deadline_mono - time.monotonic() - 2.0) * 1000)
                    if remaining_ms < 1000:
                        return {"ok": False, "error_code": "ERR_SCAN_BUDGET", "execution_outcome": "NOT_SENT"}
                    req_params["timeout_ms"] = min(remaining_ms, int(req_params.get("timeout_ms") or 60000))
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
                ta_cfg_sha = ""
                if cmd == "ista_test_automation":
                    raw_cfg_path_s = str(req_params.get("config_json_path") or "").strip()
                    if raw_cfg_path_s:
                        cfg_p_chk = Path(raw_cfg_path_s)
                        if cfg_p_chk.is_file():
                            try:
                                ta_raw_bytes, _ta_cfg_text = read_ta_config_text_bounded(cfg_p_chk)
                            except UnicodeDecodeError as ude:
                                return {
                                    "ok": False,
                                    "blocked_by_safety": True,
                                    "error_code": "ERR_INVALID_INPUT",
                                    "error": f"TestAutomation config file '{cfg_p_chk.name}' is not valid UTF-8: {ude}",
                                }
                            except ValueError as size_err:
                                return {
                                    "ok": False,
                                    "blocked_by_safety": True,
                                    "error_code": "ERR_SAFETY_BLOCKED",
                                    "error": str(size_err),
                                }
                            except OSError:
                                ta_raw_bytes = None
                            if ta_raw_bytes is not None:
                                ta_cfg_sha = hashlib.sha256(ta_raw_bytes).hexdigest()
                    if exp_cfg_sha and not bool(req_params.get("dry_run", True)):
                        if ta_cfg_sha != exp_cfg_sha:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_PLAN_HASH_MISMATCH",
                                "error": (
                                    "TestAutomation config file changed on disk after approval/validation "
                                    f"(expected sha256={exp_cfg_sha[:12]}..., got {ta_cfg_sha[:12] or 'unreadable'}...); "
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
                        # Sign ONLY the approved plan's config SHA-256 when provided; otherwise reuse the single bounded read SHA.
                        cfg_sha = exp_cfg_sha if exp_cfg_sha else ta_cfg_sha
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
                line_out = json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n"
                write_err: list[BaseException] = []

                def _write_stdin() -> None:
                    try:
                        assert proc.stdin is not None
                        proc.stdin.write(line_out)
                        proc.stdin.flush()
                    except BaseException as we:
                        write_err.append(we)

                sender = GuardedStdinWrite(
                    _write_stdin,
                    name="ista-dotnet-dcan-stdin-write" if dcan else "ista-dotnet-stdin-write",
                    assert_fresh=assert_fresh,
                )
                send_deadline = total_deadline
                try:
                    # The final freshness check runs inside send(), after everything else is prepared, right before the first byte.
                    # Bound stdin write so >4KB payloads cannot deadlock on Windows 4KB pipe buffer if the worker stalls
                    not_sent = sender.send(lambda: max(0.1, send_deadline - time.monotonic()))
                    if not_sent is not None:
                        return not_sent
                    wt = sender.thread
                    assert wt is not None
                    if wt.is_alive():
                        err_tail = _read_log_tail(log_path, 2048)
                        detached_reader = self._dcan_reader_thread if dcan else self._reader_thread
                        detached_stderr = self._dcan_stderr_file if dcan else self._stderr_file
                        # Keep stdin unclosed when detaching a live mutating worker while wt holds BufferedWriter lock
                        cleanup_info = self._invoke_cleanup_handles(
                            kill_if_alive=not authorize_write,
                            dcan=dcan,
                            close_stdin=not authorize_write,
                        )
                        if authorize_write or proc.poll() is None:
                            t_eof = schedule_detached_stdin_eof(
                                proc,
                                wt,
                                reader_thread=detached_reader,
                                stderr_file=detached_stderr,
                                name="ista-dotnet-dcan-detached-stdin-eof" if dcan else "ista-dotnet-detached-stdin-eof",
                            )
                            self._detached_cleanup_threads = [
                                t for t in self._detached_cleanup_threads if t.is_alive()
                            ] + [t_eof]
                        if authorize_write or (is_live_cmd and proc.poll() is None) or (is_ta_ro_cmd and not cleanup_info.get("tree_terminated")):
                            return make_unknown_state_result(
                                (
                                    f"BmwIstaBridge stdin write timed out after {eff_timeout_s:.1f}s for '{cmd}' (id={req_id}). "
                                    f"stderr={err_tail[-500:]}"
                                ),
                                process_name="BmwIstaBridge.exe",
                                pid=worker_pid,
                                timed_out=True,
                                process_left_running=(proc.poll() is None),
                                **({"tree_terminated": bool(cleanup_info.get("tree_terminated"))} if is_ta_ro_cmd else {}),
                            )
                        raise TimeoutError(
                            f"BmwIstaBridge timed out writing request '{cmd}' to stdin after {eff_timeout_s:.1f}s (id={req_id}). stderr={err_tail[-800:]}"
                        )
                    try:
                        if write_err:
                            raise write_err[0]
                    except (BrokenPipeError, OSError) as e:
                        last_err = e
                        still_alive = proc.poll() is None
                        cleanup_info = self._invoke_cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan, close_stdin=True)
                        if authorize_write:
                            return make_unknown_state_result(
                                f"BmwIstaBridge pipe failed during mutating '{cmd}': {e}. Execution state is UNKNOWN.",
                                process_name="BmwIstaBridge.exe",
                                pid=worker_pid,
                                process_left_running=still_alive,
                            )
                        if is_live_cmd and (proc.poll() is None or (is_ta_ro_cmd and not cleanup_info.get("tree_terminated"))):
                            return make_unknown_state_result(
                                f"BmwIstaBridge pipe failed during live '{cmd}': {e}. Cleanup unconfirmed.",
                                process_name="BmwIstaBridge.exe",
                                pid=worker_pid,
                                process_left_running=proc.poll() is None,
                                **({"tree_terminated": bool(cleanup_info.get("tree_terminated"))} if is_ta_ro_cmd else {}),
                            )
                        if attempt == 0 and is_idempotent:
                            continue
                        raise RuntimeError(f"BmwIstaBridge pipe failed during '{cmd}': {e}") from e

                    while True:
                        rem = total_deadline - time.monotonic()
                        if rem <= 0:
                            err_tail = _read_log_tail(log_path, 2048)
                            if authorize_write:
                                # NEVER taskkill /T /F a live mutating worker, but DO close stdin so Program.cs exits ReadLine()
                                # and enters WaitForDetachedBusyHandle (releasing COM port cleanly once ECU finishes, ISTA-1).
                                self._invoke_cleanup_handles(kill_if_alive=False, dcan=dcan, close_stdin=True)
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
                                    parent_exited=False,
                                    tree_terminated=False,
                                )
                            cleanup_info = self._invoke_cleanup_handles(kill_if_alive=True, dcan=dcan, close_stdin=True)
                            parent_exited = bool(cleanup_info.get("parent_exited", proc.poll() is not None))
                            tree_terminated = bool(cleanup_info.get("tree_terminated", False))
                            if is_ta_ro_cmd and not tree_terminated:
                                # #30: Parent exit alone does NOT prove child TestAutomation.exe exited; keep bus latched!
                                return make_unknown_state_result(
                                    (
                                        f"BmwIstaBridge timed out after {eff_timeout_s:.1f}s during read-only '{cmd}' (id={req_id}) "
                                        f"and child TestAutomation process tree termination could NOT be confirmed "
                                        f"(parent_exited={parent_exited}, tree_terminated=False); bus latched UNKNOWN. stderr={err_tail[-500:]}"
                                    ),
                                    timed_out=True,
                                    process_left_running=True,
                                    parent_exited=parent_exited,
                                    tree_terminated=False,
                                    **_ta_process_fields(worker_pid, parent_exited),
                                )
                            if is_live_cmd and (proc.poll() is None or not parent_exited):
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
                                    parent_exited=parent_exited,
                                    tree_terminated=tree_terminated,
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
                                    cleanup_info = self._invoke_cleanup_handles(kill_if_alive=not authorize_write, dcan=dcan, close_stdin=True)
                                    parent_exited = bool(cleanup_info.get("parent_exited", True))
                                    tree_terminated = bool(cleanup_info.get("tree_terminated", False))
                                    if authorize_write:
                                        return make_unknown_state_result(
                                            f"BmwIstaBridge exited ({rc}) during mutating '{cmd}'. Execution state is UNKNOWN. stderr={err_tail[-500:]}",
                                            process_name="BmwIstaBridge.exe",
                                            pid=worker_pid,
                                            process_left_running=False,
                                            parent_exited=parent_exited,
                                            tree_terminated=tree_terminated,
                                        )
                                    if is_ta_ro_cmd and not tree_terminated:
                                        return make_unknown_state_result(
                                            (
                                                f"BmwIstaBridge exited ({rc}) without response frame during read-only '{cmd}'; "
                                                f"child TestAutomation process exit is NOT confirmed (parent_exited={parent_exited}, tree_terminated=False). "
                                                f"stderr={err_tail[-500:]}"
                                            ),
                                            process_left_running=True,
                                            parent_exited=parent_exited,
                                            tree_terminated=False,
                                            **_ta_process_fields(worker_pid, parent_exited),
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
                            cleanup_info = self._invoke_cleanup_handles(
                                kill_if_alive=not authorize_write,
                                dcan=dcan,
                                close_stdin=True,
                            )
                            parent_exited = bool(cleanup_info.get("parent_exited", proc.poll() is not None))
                            tree_terminated = bool(cleanup_info.get("tree_terminated", False))
                            if authorize_write:
                                return make_unknown_state_result(
                                    f"BmwIstaBridge EOF during mutating '{cmd}'.{read_err_note} Execution state is UNKNOWN. stderr={err_tail[-500:]}",
                                    process_name="BmwIstaBridge.exe",
                                    pid=worker_pid,
                                    process_left_running=still_alive,
                                    parent_exited=parent_exited,
                                    tree_terminated=tree_terminated,
                                )
                            if is_ta_ro_cmd and not tree_terminated:
                                return make_unknown_state_result(
                                    (
                                        f"BmwIstaBridge EOF during read-only '{cmd}'{read_err_note} without confirming child TestAutomation exit "
                                        f"(parent_exited={parent_exited}, tree_terminated=False); bus latched UNKNOWN. stderr={err_tail[-500:]}"
                                    ),
                                    process_left_running=True,
                                    parent_exited=parent_exited,
                                    tree_terminated=False,
                                    **_ta_process_fields(worker_pid, parent_exited),
                                )
                            if is_live_cmd and (proc.poll() is None or not parent_exited):
                                return make_unknown_state_result(
                                    f"BmwIstaBridge EOF during live '{cmd}'{read_err_note} and worker (pid={worker_pid}) survived kill; bus latched UNKNOWN. stderr={err_tail[-500:]}",
                                    process_name="BmwIstaBridge.exe",
                                    pid=worker_pid,
                                    process_left_running=True,
                                    parent_exited=parent_exited,
                                    tree_terminated=tree_terminated,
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
                            elif dcan and cmd == "ediabas_end" and msg.get("ok") is True:
                                self._last_ediabas_dcan = False
                            if dcan:
                                msg.setdefault(
                                    "ediabas_worker",
                                    "dcan_ediabaslib" if self._has_ediabas_lib() else "dcan_native_obd32",
                                )
                            elif (
                                explicit_iface
                                and str((params or {}).get("interface") or "").strip().upper() in _DCAN_INTERFACES
                                and self._has_native_obd32()
                            ):
                                msg.setdefault("ediabas_worker", "native_obd32")
                            # #04: Retire this exact worker channel on ANY UNKNOWN / detached / idle-after-unknown
                            # response by closing stdin (EOF) while draining remaining stdout — NEVER force-kill and
                            # NEVER auto-clear the arbiter lock.
                            is_unknown_resp = (
                                msg.get("detach_worker") is True
                                or msg.get("process_left_running") is True
                                or msg.get("worker_idle_after_unknown") is True
                                or msg.get("unresolved") is True
                                or str(msg.get("execution_state") or "").strip().upper() == "UNKNOWN"
                                or str(msg.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
                            )
                            if is_unknown_resp:
                                # A name without a PID (or the reverse) is the worker's own statement; never complete it with ours.
                                if "pid" not in msg and "process_name" not in msg:
                                    if isinstance(worker_pid, int) and worker_pid > 0:
                                        msg["pid"] = worker_pid
                                    msg["process_name"] = "BmwIstaBridge.exe"
                                self._cleanup_handles(kill_if_alive=False, dcan=dcan, close_stdin=True)
                                msg["worker_channel_retired"] = True
                            return msg
                        # Ignore mismatched or empty-id messages so a stale protocol error never hijacks a matching response (#201)
                        continue
                except BaseException as exc:
                    wt = sender.thread
                    if not isinstance(exc, (TimeoutError, RuntimeError)) and not sender.abandon():
                        flat_params = dict(params or {})
                        wt_alive = wt is not None and wt.is_alive()
                        detached_reader = self._dcan_reader_thread if dcan else self._reader_thread
                        detached_stderr = self._dcan_stderr_file if dcan else self._stderr_file
                        defer_stdin_eof = bool(authorize_write and wt_alive)
                        cleanup_info = self._invoke_cleanup_handles(
                            kill_if_alive=not authorize_write,
                            dcan=dcan,
                            close_stdin=not defer_stdin_eof,
                        )
                        if wt is not None and (defer_stdin_eof or (wt_alive and proc.poll() is None)):
                            t_eof = schedule_detached_stdin_eof(
                                proc,
                                wt,
                                reader_thread=detached_reader,
                                stderr_file=detached_stderr,
                                name="ista-dotnet-dcan-detached-stdin-eof" if dcan else "ista-dotnet-detached-stdin-eof",
                            )
                            self._detached_cleanup_threads = [
                                t for t in self._detached_cleanup_threads if t.is_alive()
                            ] + [t_eof]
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
                            and (proc.poll() is None or (is_ta_ro_cmd and not cleanup_info.get("tree_terminated")))
                            and self._on_unresolved_hook is not None
                        ):
                            self._on_unresolved_hook(
                                cmd,
                                flat_params,
                                {
                                    "ok": False,
                                    "execution_state": "UNKNOWN",
                                    "process_left_running": True,
                                    **(
                                        _ta_process_fields(worker_pid, proc.poll() is not None)
                                        if is_ta_ro_cmd
                                        else {"pid": worker_pid, "process_name": "BmwIstaBridge.exe"}
                                    ),
                                    "tree_terminated": cleanup_info.get("tree_terminated", False),
                                    "error": f"Live ISTA/EDIABAS command '{cmd}' interrupted without confirmed cleanup ({type(exc).__name__}: {exc})",
                                },
                            )
                    raise
            raise RuntimeError(f"BmwIstaBridge failed during '{cmd}': {last_err}")

    def ediabas_end(self) -> dict[str, Any]:
        """Warm-release active EDIABAS handle (__apiEnd) and return structured close status (B11).

        Returns:
          - `{"ok": True, "released": False, "not_running": True}` when no worker is running (never an error).
          - `{"ok": True, "released": bool, "not_running": False}` on clean session release.
          - `{"ok": False, "execution_state": "UNKNOWN", "bus_latched_unresolved": ..., ...}` when closing hits
            an unresolved state so callers can attach `session_close` to MCP responses without losing latch status.
        """
        with self._lock:
            if self._closed:
                return {"ok": True, "released": False, "not_running": True}
            live_channels: list[tuple[bool, subprocess.Popen[str]]] = []
            for is_dcan in (False, True):
                proc = self._dcan_proc if is_dcan else self._proc
                if proc is not None and proc.poll() is None:
                    live_channels.append((is_dcan, proc))
            if not live_channels:
                return {"ok": True, "released": False, "not_running": True}
            if self._pre_live_guard is not None:
                try:
                    self._pre_live_guard("ediabas_end", {})
                except Exception as exc:
                    latch_obj = getattr(exc, "latch", None)
                    err_code = str(getattr(exc, "error_code", "") or "")
                    is_unres = (
                        isinstance(latch_obj, dict)
                        or err_code == "ERR_EXECUTION_STATE_UNKNOWN"
                        or "UNKNOWN" in str(exc).upper()
                    )
                    blocked: dict[str, Any] = {
                        "ok": False,
                        "released": False,
                        "not_running": False,
                        "skipped": True,
                        "error_code": err_code or ("ERR_EXECUTION_STATE_UNKNOWN" if is_unres else "ERR_BUS_GUARD_BLOCKED"),
                        "error": str(exc),
                    }
                    if is_unres:
                        blocked["execution_state"] = "UNKNOWN"
                        blocked["bus_latched_unresolved"] = (
                            bool(latch_obj.get("persisted", True)) if isinstance(latch_obj, dict) else True
                        )
                        if isinstance(latch_obj, dict):
                            blocked["unresolved_operation"] = latch_obj
                    return blocked

            released_any = False
            unresolved_entries: list[dict[str, Any]] = []
            close_errors: list[str] = []
            for is_dcan, proc in live_channels:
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
                        entry: dict[str, Any] = {
                            "ok": False,
                            "released": released_any,
                            "not_running": False,
                            "execution_state": "UNKNOWN",
                            "error_code": str(res.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
                            "error": str(res.get("error") or "BmwIstaBridge ediabas_end ended in UNKNOWN state."),
                            "process_left_running": bool(res.get("process_left_running", proc.poll() is None)),
                            "pid": res.get("pid", getattr(proc, "pid", None)),
                            "process_name": str(res.get("process_name") or "BmwIstaBridge.exe"),
                            "bus_latched_unresolved": bool(res.get("bus_latched_unresolved", False)),
                        }
                        for extra_k in (
                            "unresolved_operation",
                            "bus_latch_persist_failed",
                            "bus_latch_error",
                            "timed_out",
                        ):
                            if extra_k in res:
                                entry[extra_k] = res[extra_k]
                        unresolved_entries.append(entry)
                        continue
                    if isinstance(res, dict) and res.get("ok") is False:
                        close_errors.append(
                            str(res.get("error") or res.get("error_code") or "ediabas_end returned ok=False")
                        )
                        continue
                    if isinstance(res, dict) and res.get("released") is True:
                        released_any = True
                except Exception as exc:
                    if proc.poll() is None:
                        unres = make_unknown_state_result(
                            f"BmwIstaBridge failed during ediabas_end ({type(exc).__name__}: {exc}) and worker survived termination.",
                            process_name="BmwIstaBridge.exe",
                            pid=getattr(proc, "pid", None),
                            process_left_running=True,
                        )
                        if self._on_unresolved_hook is not None:
                            self._on_unresolved_hook("ediabas_end", {}, unres)
                        unres["released"] = released_any
                        unres["not_running"] = False
                        unres.setdefault("bus_latched_unresolved", False)
                        unresolved_entries.append(unres)
                    else:
                        close_errors.append(f"{type(exc).__name__}: {exc}")

            if unresolved_entries:
                out_unres = dict(unresolved_entries[0])
                out_unres["released"] = released_any
                out_unres["not_running"] = False
                if len(unresolved_entries) > 1:
                    out_unres["channels"] = unresolved_entries
                return out_unres
            if close_errors:
                return {
                    "ok": False,
                    "released": released_any,
                    "not_running": False,
                    "execution_state": "FAILED",
                    "error_code": "ERR_SESSION_CLOSE_FAILED",
                    "error": "; ".join(close_errors),
                }
            return {
                "ok": True,
                "released": released_any,
                "not_running": False,
            }

    def release_ediabas_session(self) -> bool:
        """Warm-release active EDIABAS handle (__apiEnd) without killing BmwIstaBridge.exe,
        immediately freeing single-client BMW HSFZ TCP 6801 sockets & K+DCAN COM ports between UI and MCP calls."""
        res = self.ediabas_end()
        return bool(res.get("ok") is True and res.get("released") is True)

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

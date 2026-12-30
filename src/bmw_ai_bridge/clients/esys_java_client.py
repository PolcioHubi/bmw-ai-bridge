from __future__ import annotations

import atexit
import json
import queue
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TextIO

from ..config import BridgeConfig
from ..operation_outcome import not_sent, unknown_fields
from ..worker_contract import ERR_PSDZ_INIT_FAILED, ESYS_JAVA, build_request, check_reply, not_sent_reply, read_reply_line
from .psdz_identity import IDENTITY_COMMANDS, PsdzIdentity, resolve_psdz_identity
from ._worker_ipc import (
    BusGuardMixin,
    GuardedStdinWrite,
    WorkerContractMixin,
    WorkerHandshakeError,
    WorkerNotStartedError,
    ask_starting_worker,
    close_proc_streams,
    make_unknown_state_result,
    read_log_tail as _read_log_tail,
    rotate_log_if_large as _rotate_log_if_large,
    schedule_detached_stdin_eof,
    terminate_and_reap_process,
)


# The first command of a Java process starts PSdZ, which took 17 to 22 s here: longer than a measurement may be old.
PSDZ_START_TIMEOUT_S = 90.0


class EsysJavaWorkerClient(WorkerContractMixin, BusGuardMixin):
    """Persistent stdio NDJSON client for our Java 11/17/21 PSdZ worker (`EsysPsdzWorker`).

    Features:
      - Real wall-clock timeouts via dedicated stdout reader thread + Queue
      - `_req_id` request/response correlation preventing desynchronization
      - Version handshake before the first command of every worker process
      - Automatic zombie reaping, log rotation, and single crash-recovery restart
      - Complete E-Sys 23.10–26.10+ classpath (`PsdZ`, `3rd-party`, `UUID`, `environment`, `xml`, `estcm`, `fs`, `odxchecker`, `txCheck`)
    """

    _worker_name = ESYS_JAVA

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_q: queue.Queue[str | None] | None = None
        self._reader_thread: threading.Thread | None = None
        self._detach_ev: threading.Event | None = None
        self._stderr_file: TextIO | None = None
        self._stderr_log_path: Path = self.cfg.paths.audit_dir / "esys_java_worker.log"
        self._detached_procs: list[tuple[subprocess.Popen[str], TextIO | None]] = []
        self._detached_cleanup_threads: list[threading.Thread] = []
        self._pre_live_guard: Callable[[str, dict[str, Any]], None] | None = None
        self._on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None = None
        self._identity = PsdzIdentity()  # of the running process
        self._psdz_ready_in: subprocess.Popen[str] | None = None  # the process in which PSdZ is known to run
        self._closed = False
        atexit.register(self.close)

    def _java_exe(self) -> Path:
        bundled = self.cfg.paths.java_home / "bin" / "java.exe"
        if bundled.exists():
            return bundled
        found = shutil.which("java")
        if found:
            return Path(found)
        raise WorkerNotStartedError("Java runtime not found")

    def _classpath(self) -> str:
        lib = self.cfg.paths.esys_home / "lib"
        parts = [
            str(self.cfg.workers.esys_java_classes),
            str(lib / "PsdZ" / "*"),
            str(lib / "3rd-party" / "*"),
            str(lib / "UUID" / "*"),
            str(lib / "environment" / "*"),
            str(lib / "xml" / "*"),
            str(lib / "estcm" / "*"),
            str(lib / "fs" / "*"),
            str(lib / "odxchecker" / "*"),
            str(lib / "odxchecker" / "odx201" / "lib" / "*"),
            str(lib / "txCheck" / "*"),
            str(lib / "*"),
        ]
        for entry in parts:
            if ";" in entry:
                raise ValueError(
                    f"Java classpath path contains ';' which breaks Windows JVM classpath splitting: {entry!r}"
                )
        return ";".join(parts)

    @staticmethod
    def _stdout_pump(pipe: Any, q: queue.Queue[str | None], detach_ev: threading.Event | None = None) -> None:
        try:
            for line in pipe:
                if detach_ev is not None and detach_ev.is_set():
                    continue  # Drain pipe without unbounded memory growth after worker detach
                q.put(line)
        except Exception:
            pass
        finally:
            if detach_ev is None or not detach_ev.is_set():
                q.put(None)

    def detach_active_or_last_worker(self) -> tuple[int | None, str]:
        """Thread-safely captures & detaches the active Java PSdZ worker (or returns the most recent live detached JVM PID)."""
        with self._lock:
            proc = self._proc
            if proc is not None and proc.poll() is None and isinstance(getattr(proc, "pid", None), int):
                pid = int(proc.pid)
                self._cleanup_handles(kill_if_alive=False)
                return pid, "java.exe"
            for dp, _dsf in reversed(self._detached_procs):
                if dp.poll() is None and isinstance(getattr(dp, "pid", None), int):
                    return int(dp.pid), "java.exe"
            return None, "java.exe"

    def _cleanup_handles(self, *, kill_if_alive: bool = True, close_stdin: bool = True) -> None:
        proc = self._proc
        reader = self._reader_thread
        det_ev = self._detach_ev
        stderr_f = self._stderr_file
        self._proc = None
        self._stdout_q = None
        self._reader_thread = None
        self._detach_ev = None
        self._stderr_file = None
        if det_ev is not None:
            det_ev.set()

        # Prune previously detached Java workers that have since exited cleanly
        still_detached: list[tuple[subprocess.Popen[str], TextIO | None]] = []
        for dp, dsf in self._detached_procs:
            if dp.poll() is not None:
                close_proc_streams(dp, dsf)
            else:
                still_detached.append((dp, dsf))
        self._detached_procs = still_detached

        if proc is not None:
            proc_alive = proc.poll() is None
            if kill_if_alive and proc_alive:
                # Terminate & reap BEFORE closing stdin so a writer thread blocked in BufferedWriter.write()
                # releases its lock on pipe break instead of deadlocking proc.stdin.close().
                terminate_and_reap_process(proc)
                if proc.poll() is None:
                    # Surviving live JVM after terminate attempt: keep tracked in _detached_procs and do not close active pipes.
                    self._detached_procs.append((proc, stderr_f))
                    return
                if close_stdin:
                    try:
                        if proc.stdin is not None:
                            proc.stdin.close()
                    except Exception:
                        pass
            elif not proc_alive:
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
                if close_stdin:
                    try:
                        if proc.stdin is not None:
                            proc.stdin.close()
                    except Exception:
                        pass
                # Detached live worker: retain handle + stderr_f so OS handles are reaped once it exits
                self._detached_procs.append((proc, stderr_f))
                return
            if kill_if_alive or proc.poll() is not None:
                if reader is not None and reader.is_alive():
                    try:
                        reader.join(timeout=1.0)
                    except Exception:
                        pass
                if reader is None or not reader.is_alive():
                    try:
                        if proc.stdout is not None:
                            proc.stdout.close()
                    except Exception:
                        pass

        if stderr_f is not None:
            try:
                stderr_f.close()
            except Exception:
                pass

    def _resolve_identity(self) -> PsdzIdentity:
        return resolve_psdz_identity(getattr(self.cfg, "psdz", None), self.cfg.paths.esys_home)

    def _ensure_started(self) -> tuple[subprocess.Popen[str], queue.Queue[str | None]]:
        if self._closed:
            self._closed = False
            atexit.register(self.close)
        if self._proc is not None and self._proc.poll() is None and self._stdout_q is not None:
            return self._proc, self._stdout_q

        self._cleanup_handles(kill_if_alive=True)
        cls_file = self.cfg.workers.esys_java_classes / "EsysPsdzWorker.class"
        if not cls_file.exists():
            raise WorkerNotStartedError(
                f"EsysPsdzWorker.class not compiled at {cls_file}. Compile workers/esys-java first."
            )

        java_exe = self._java_exe()
        psdz_root = self.cfg.paths.psdz_home
        self.cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        self._stderr_log_path = self.cfg.paths.audit_dir / "esys_java_worker.log"
        _rotate_log_if_large(self._stderr_log_path)

        heap_mb = max(512, min(int(getattr(self.cfg.workers, "java_heap_mb", 2048) or 2048), 16384))
        cmd = [
            str(java_exe),
            f"-Xmx{heap_mb}m",
            "-XX:ThreadStackSize=1024",
            "--add-opens=java.base/java.lang=ALL-UNNAMED",
            "-cp",
            self._classpath(),
            "EsysPsdzWorker",
            "--psdz-root",
            str(psdz_root),
            "--write-root",
            str(self.cfg.paths.exports_dir),
            "--write-root",
            str(self.cfg.paths.backups_dir),
            "--stdio",
        ]
        # Read at every start, so that a change in E-Sys or in its settings file does not need a new bridge process.
        self._identity = self._resolve_identity()
        cmd += self._identity.worker_args()
        try:
            self._stderr_file = self._stderr_log_path.open("a", encoding="utf-8", errors="replace")
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self._stderr_file,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                cwd=str(self.cfg.paths.esys_home / "lib" / "environment"),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self._proc = proc
            q: queue.Queue[str | None] = queue.Queue()
            det_ev = threading.Event()
            t = threading.Thread(target=self._stdout_pump, args=(proc.stdout, q, det_ev), daemon=True, name="esys-java-stdout")
            self._stdout_q = q
            self._reader_thread = t
            self._detach_ev = det_ev
            t.start()
        except Exception:
            self._cleanup_handles(kill_if_alive=True)
            raise
        return proc, q

    @staticmethod
    def _infer_mutating(cmd: str, params: dict[str, Any] | None, explicit_mutating: bool) -> bool:
        if explicit_mutating:
            return True
        p = params or {}
        mode_lower = str(p.get("mode") or "").strip().lower()
        is_live_idr = cmd == "idr_tal" and mode_lower.endswith("_live")
        if cmd == "idr_tal" and mode_lower == "restore_live":
            return True
        if cmd.startswith("live_") or is_live_idr:
            if bool(p.get("unlock_gateway")):
                return True
            if bool(p.get("perform_auth_service29")):
                return True
            if p.get("perform_auth_service29") is None and bool(p.get("perform_auth29")):
                return True
        if cmd == "live_secure_diagnostics":
            # EsysPsdzWorker defaults perform_auth_service29 to true when omitted; only pure status without auth/unlock is RO.
            if p.get("perform_auth_service29") is not False:
                return True
        return False

    @staticmethod
    def _has_unresolved_connection_close(res: dict[str, Any]) -> bool:
        """True when Java PSdZ worker could not confirm connection close (#05)."""
        if res.get("connection_close_ok") is False:
            return True
        return str(res.get("connection_close_state") or "").strip().lower() == "unknown"

    def call(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 120.0,
        mutating: bool = False,
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
    ) -> dict[str, Any]:
        eff_mutating = self._infer_mutating(cmd, params, mutating)
        is_live_cmd = eff_mutating or cmd.startswith("live_") or (
            cmd == "idr_tal" and str((params or {}).get("mode", "")).strip().lower().endswith("_live")
        )
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                # PSdZ refuses to start with these values. Say so here, instead of starting a worker that must fail.
                config_error = self._resolve_identity().config_error
                if config_error:
                    return not_sent(
                        error_code="ERR_CONFIG_INVALID", error=f"{config_error} Nothing was sent.",
                        remediation="Correct the [psdz] section, or leave its fields empty to use the values of the installed E-Sys.",
                    )
            if is_live_cmd and self._pre_live_guard is not None:
                self._pre_live_guard(cmd, dict(params or {}))
            res = self._call_unlocked(
                cmd,
                params,
                timeout_s=timeout_s,
                mutating=eff_mutating,
                assert_fresh=assert_fresh,
            )
            if cmd in IDENTITY_COMMANDS and self._identity.warning and isinstance(res, dict):
                res["psdz_identity_warning"] = self._identity.warning
            if is_live_cmd and isinstance(res, dict):
                close_unres = self._has_unresolved_connection_close(res)
                if close_unres:
                    res.setdefault("primary_ok", bool(res.get("ok")))
                    if res.get("error") is not None:
                        res.setdefault("primary_error", str(res["error"]))
                    if res.get("error_code") is not None:
                        res.setdefault("primary_error_code", str(res["error_code"]))
                    res["connection_close_ok"] = False
                    res.setdefault("connection_close_state", "unknown")
                    res["connection_close_unresolved"] = True
                    res.setdefault("process_name", "java.exe")
                    # #31: Retire this exact JVM channel from reuse and send stdin EOF while draining stdout
                    # so the idle JVM exits cleanly instead of staying alive waiting on stdin, while keeping
                    # the arbiter latch active until explicit operator verification.
                    resp_pid = res.get("pid")
                    if self._proc is not None and (
                        resp_pid is None or getattr(self._proc, "pid", None) == resp_pid
                    ):
                        if resp_pid is None and isinstance(getattr(self._proc, "pid", None), int):
                            res["pid"] = int(self._proc.pid)
                        self._cleanup_handles(kill_if_alive=False, close_stdin=True)
                        res["worker_channel_retired"] = True
                    if self._on_unresolved_hook is not None:
                        close_err_msg = str(
                            res.get("connection_close_error")
                            or f"PSdZ connection close for '{cmd}' ended in unknown state."
                        )
                        latch_probe: dict[str, Any] = {
                            **unknown_fields("ERR_PSDZ_CONNECTION_CLOSE_UNKNOWN"),
                            "error": close_err_msg,
                            "pid": res.get("pid"),
                            "process_name": res.get("process_name", "java.exe"),
                        }
                        self._on_unresolved_hook(cmd, dict(params or {}), latch_probe)
                        res["bus_latched_unresolved"] = bool(latch_probe.get("bus_latched_unresolved"))
                        if latch_probe.get("bus_latch_persist_failed"):
                            res["bus_latch_persist_failed"] = True
                            if latch_probe.get("bus_latch_error"):
                                res["bus_latch_error"] = latch_probe["bus_latch_error"]
                        if "unresolved_operation" in latch_probe:
                            res["unresolved_operation"] = latch_probe["unresolved_operation"]
                    res["execution_state"] = str(res.get("execution_state") or "UNKNOWN")
                    res["ok"] = False
                elif self._is_unresolved_result(res):
                    if self._on_unresolved_hook is not None:
                        self._on_unresolved_hook(cmd, dict(params or {}), res)
            return res

    # #18: Explicitly allowlisted pure read-only offline commands that are safe to auto-retry on IPC loss.
    # NEVER auto-retry local write commands (patch_ncd, patch_fdl, generate_ncd, sign_ncd, fwl_to_ncd, etc.).
    _READONLY_RETRYABLE_COMMANDS: frozenset[str] = frozenset({
        "ping",
        "version",
        "info",
        "list_targets",
        "list_projects",
        "list_cafs",
        "inspect_caf",
        "decrypt_caf",
        "decode_blocks",
        "decode_fa_fp",
        "diff_ncd",
        "diff_fa_coding",
        "diff_svt",
        "inspect_tal",
        "ncd_to_fdl",
        "verify_ncd",
        "detect_caf_for_swe",
        "parse_fa_stream",
        "read_ncd",
        "inspect_ncd",
        "decode_ncd",
    })

    def prepare_live_use(self) -> dict[str, Any]:
        """Starts PSdZ during a dry run, because the start takes longer than a measurement stays valid.

        Offline and best effort: returns {} when PSdZ runs, otherwise a warning for the preview. The live call checks again.
        """
        proc = self._proc
        if proc is not None and proc is self._psdz_ready_in and proc.poll() is None:
            return {}
        try:
            reply = self.call("info", {}, timeout_s=PSDZ_START_TIMEOUT_S)
        except Exception as exc:  # noqa: BLE001
            reply = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if reply.get("ok") is True:
            return {}
        return {"worker_start_warning": f"PSdZ could not be started yet: {str(reply.get('error') or 'unknown error')[:300]}"}

    def _start_psdz(self, proc: Any, q: queue.Queue[str | None], cmd: str, *, version: int | None, deadline: float) -> dict[str, Any] | None:
        """Starts PSdZ with an offline question, so that the freshness check of `cmd` comes after the slow part of the start.

        Returns None when PSdZ runs, otherwise the NOT_SENT reply for `cmd`.
        """
        deadline = min(deadline, time.monotonic() + PSDZ_START_TIMEOUT_S)
        try:
            reply = ask_starting_worker(proc, q, "info", worker=ESYS_JAVA, deadline=deadline, version=version)
            if reply.get("ok") is True:
                self._psdz_ready_in = proc
                return None
            code, why = str(reply.get("error_code") or ERR_PSDZ_INIT_FAILED), str(reply.get("error") or "'info' failed")
        except WorkerHandshakeError as exc:
            code, why = ERR_PSDZ_INIT_FAILED, f"{exc}. stderr={_read_log_tail(self._stderr_log_path, 2048)[-800:]}"
        # This process has never run a vehicle command, so it can be ended; the next call starts a new one.
        self._cleanup_handles(kill_if_alive=True)
        return {
            **not_sent_reply(code, f"PSdZ was not ready for '{cmd}': {why}"),
            "remediation": "Check the PSdZ and E-Sys paths with `bmw-ai-bridge doctor`, then measure again and create a new plan.",
        }

    def _call_unlocked(
        self,
        cmd: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_s: float = 120.0,
        mutating: bool = False,
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            mutating = self._infer_mutating(cmd, params, mutating)
            is_live_cmd = mutating or cmd.startswith("live_") or (
                cmd == "idr_tal" and str((params or {}).get("mode", "")).strip().lower().endswith("_live")
            )
            has_local_write_output = any(
                bool(str((params or {}).get(k) or "").strip())
                for k in ("out_ncd_file", "out_tal_file", "out_file", "out_dir")
            )
            can_auto_retry = (
                (not is_live_cmd)
                and (not mutating)
                and (not has_local_write_output)
                and (cmd in self._READONLY_RETRYABLE_COMMANDS)
            )
            last_err: Exception | None = None
            total_deadline = time.monotonic() + max(5.0, float(timeout_s))
            for attempt in range(2):
                proc, q = self._ensure_started()
                if time.monotonic() >= total_deadline:
                    raise TimeoutError(
                        f"E-Sys Java worker startup exceeded timeout ({timeout_s}s) before sending '{cmd}'."
                    )
                assert proc.stdin is not None
                try:
                    agreement, refusal = self._agreement_or_refusal(
                        proc, q, cmd, deadline=total_deadline, live=is_live_cmd, log_path=self._stderr_log_path,
                        drop_worker=lambda: self._cleanup_handles(kill_if_alive=True),
                    )
                except WorkerHandshakeError as hs_err:
                    if attempt == 0 and can_auto_retry:
                        last_err = hs_err
                        continue
                    raise
                if refusal is not None:
                    return refusal
                version = agreement.version if agreement is not None else None
                if is_live_cmd and self._psdz_ready_in is not proc:
                    not_ready = self._start_psdz(proc, q, cmd, version=version, deadline=total_deadline)
                    if not_ready is not None:
                        return not_ready
                req_id = uuid.uuid4().hex[:10]
                worker_pid = getattr(proc, "pid", None)
                # Resolve relative file/directory paths against Python CWD before sending to Java worker (whose CWD is E-Sys lib\environment)
                norm_params = dict(params or {})
                for pk in (
                    "fa_file", "fa_file_a", "fa_file_b", "fa_file_for_cps", "fa_soll_file",
                    "svt_file", "svt_ist_file", "svt_soll_file", "svt_file_a", "svt_file_b",
                    "ncd_file", "ncd_file_a", "ncd_file_b", "out_ncd_file", "fwl_file",
                    "tal_file", "tal_filter_file", "out_tal_file", "backup_dir", "out_dir", "out_file",
                    "base_path",
                ):
                    raw_pv = norm_params.get(pk)
                    if isinstance(raw_pv, str) and raw_pv.strip():
                        s_pv = raw_pv.strip()
                        if not s_pv.replace("/", "\\").startswith("\\\\") and not Path(s_pv).is_absolute():
                            try:
                                norm_params[pk] = str(Path(s_pv).resolve())
                            except OSError:
                                pass
                ambiguous_path_keys: tuple[str, ...] = (
                    ("target", "caf")
                    if cmd in ("decrypt_caf", "inspect_caf", "decode_blocks")
                    else ("caf",)
                )
                for pk in ambiguous_path_keys:
                    raw_pv = norm_params.get(pk)
                    if isinstance(raw_pv, str) and raw_pv.strip():
                        s_pv = raw_pv.strip()
                        if not s_pv.replace("/", "\\").startswith("\\\\") and not Path(s_pv).is_absolute():
                            p_cand = Path(s_pv)
                            if "/" in s_pv or "\\" in s_pv or p_cand.is_file():
                                try:
                                    norm_params[pk] = str(p_cand.resolve())
                                except OSError:
                                    pass
                payload = build_request(ESYS_JAVA, cmd, norm_params, request_id=req_id, protocol_version=version)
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
                    name="esys-java-stdin-write",
                    assert_fresh=assert_fresh,
                )
                send_deadline = total_deadline
                try:
                    # The final freshness check runs inside send(), after everything else is prepared, right before the first byte.
                    # Bound stdin write so >4KB payloads cannot deadlock on Windows 4KB pipe buffer if the worker stalls
                    not_sent = sender.send(lambda: max(0.5, send_deadline - time.monotonic()))
                    if not_sent is not None:
                        return not_sent
                    wt = sender.thread
                    assert wt is not None
                    if wt.is_alive():
                        err_tail = _read_log_tail(self._stderr_log_path, 2048)
                        detached_reader = self._reader_thread
                        detached_stderr = self._stderr_file
                        # Keep stdin unclosed when detaching a live mutating worker while wt holds BufferedWriter lock
                        try:
                            self._cleanup_handles(kill_if_alive=not mutating, close_stdin=not mutating)
                        except TypeError:
                            self._cleanup_handles(kill_if_alive=not mutating)
                        if mutating or proc.poll() is None:
                            t_eof = schedule_detached_stdin_eof(
                                proc,
                                wt,
                                reader_thread=detached_reader,
                                stderr_file=detached_stderr,
                                name="esys-java-detached-stdin-eof",
                            )
                            self._detached_cleanup_threads = [
                                t for t in self._detached_cleanup_threads if t.is_alive()
                            ] + [t_eof]
                        if mutating or (is_live_cmd and proc.poll() is None):
                            return make_unknown_state_result(
                                (
                                    f"EsysPsdzWorker stdin write timed out after {timeout_s:.1f}s for '{cmd}' (req_id={req_id}). "
                                    f"stderr={err_tail[-500:]}"
                                ),
                                process_name="java.exe",
                                pid=worker_pid,
                                timed_out=True,
                                process_left_running=(proc.poll() is None),
                            )
                        raise TimeoutError(
                            f"EsysPsdzWorker timed out writing request '{cmd}' to stdin after {timeout_s:.1f}s. stderr={err_tail[-800:]}"
                        )
                    try:
                        if write_err:
                            raise write_err[0]
                    except (BrokenPipeError, OSError) as e:
                        last_err = e
                        alive = proc.poll() is None
                        self._cleanup_handles(kill_if_alive=not mutating)
                        if mutating:
                            return {
                                **unknown_fields(),
                                "process_left_running": alive,
                                "pid": worker_pid,
                                "process_name": "java.exe",
                                "error": f"EsysPsdzWorker pipe failed during mutating '{cmd}': {e}. Execution state is UNKNOWN.",
                            }
                        if is_live_cmd and proc.poll() is None:
                            return make_unknown_state_result(
                                f"EsysPsdzWorker pipe failed during live '{cmd}': {e} and JVM (pid={worker_pid}) survived kill; bus latched UNKNOWN.",
                                process_name="java.exe",
                                pid=worker_pid,
                                process_left_running=True,
                            )
                        if attempt == 0 and can_auto_retry:
                            continue
                        raise RuntimeError(f"EsysPsdzWorker pipe failed during '{cmd}': {e}") from e

                    unmatched_err: dict[str, Any] | None = None
                    unmatched_deadline: float | None = None
                    while True:
                        now = time.monotonic()
                        remaining = total_deadline - now
                        if unmatched_deadline is not None and now >= unmatched_deadline:
                            assert unmatched_err is not None
                            if mutating:
                                err_msg = str(unmatched_err.get("error") or unmatched_err)
                                self._cleanup_handles(kill_if_alive=False)
                                return make_unknown_state_result(
                                    (
                                        f"EsysPsdzWorker emitted unmatched error during mutating '{cmd}' (req_id={req_id}) "
                                        f"and no matching response arrived: {err_msg}"
                                    ),
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    process_left_running=(proc.poll() is None),
                                )
                            self._cleanup_handles(kill_if_alive=True)
                            if is_live_cmd and proc.poll() is None:
                                return make_unknown_state_result(
                                    (
                                        f"EsysPsdzWorker emitted unmatched error during live '{cmd}' (req_id={req_id}) "
                                        f"and JVM (pid={worker_pid}) survived kill; bus latched UNKNOWN."
                                    ),
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    process_left_running=True,
                                )
                            return unmatched_err
                        if remaining <= 0:
                            err_tail = _read_log_tail(self._stderr_log_path, 2048)
                            if mutating:
                                # Detach without killing a live mutating PSdZ JVM operation
                                self._cleanup_handles(kill_if_alive=False)
                                extra_err = (
                                    f" unmatched_error={unmatched_err.get('error')}"
                                    if isinstance(unmatched_err, dict) and unmatched_err.get("error")
                                    else ""
                                )
                                return make_unknown_state_result(
                                    (
                                        f"EsysPsdzWorker timed out after {timeout_s:.1f}s during mutating '{cmd}' (req_id={req_id}). "
                                        f"Worker was NOT terminated. Execution state is UNKNOWN.{extra_err} stderr={err_tail[-500:]}"
                                    ),
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    timed_out=True,
                                )
                            self._cleanup_handles(kill_if_alive=True)
                            if is_live_cmd and proc.poll() is None:
                                # Live PSdZ JVM failed to terminate after timeout -> latch UNKNOWN so ENET session cannot collide
                                return make_unknown_state_result(
                                    (
                                        f"EsysPsdzWorker timed out after {timeout_s:.1f}s during live '{cmd}' (req_id={req_id}) "
                                        f"and JVM process (pid={worker_pid}) did not terminate cleanly; bus latched UNKNOWN. stderr={err_tail[-500:]}"
                                    ),
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    timed_out=True,
                                )
                            if unmatched_err is not None:
                                return unmatched_err
                            raise TimeoutError(
                                f"EsysPsdzWorker timed out after {timeout_s:.1f}s waiting for '{cmd}' (req_id={req_id}). stderr={err_tail[-800:]}"
                            )
                        wait_slice = min(remaining, 1.0)
                        if unmatched_deadline is not None:
                            wait_slice = min(wait_slice, max(0.05, unmatched_deadline - now))
                        try:
                            line = q.get(timeout=wait_slice)
                        except queue.Empty:
                            if proc.poll() is not None:
                                # Briefly drain any final response already flushed before exit
                                try:
                                    line = q.get(timeout=0.2)
                                except queue.Empty:
                                    err_tail = _read_log_tail(self._stderr_log_path, 2048)
                                    rc = proc.returncode
                                    self._cleanup_handles(kill_if_alive=True)
                                    if mutating:
                                        extra_err = (
                                            f" unmatched_error={unmatched_err.get('error')}"
                                            if isinstance(unmatched_err, dict) and unmatched_err.get("error")
                                            else ""
                                        )
                                        return {
                                            **unknown_fields(),
                                            "process_left_running": False,
                                            "pid": worker_pid,
                                            "process_name": "java.exe",
                                            "error": f"EsysPsdzWorker exited ({rc}) during mutating '{cmd}'. Execution state is UNKNOWN.{extra_err} stderr={err_tail[-500:]}",
                                        }
                                    if unmatched_err is not None:
                                        return unmatched_err
                                    if attempt == 0 and can_auto_retry:
                                        last_err = RuntimeError(f"EsysPsdzWorker exited ({rc}) during '{cmd}'. stderr={err_tail[-800:]}")
                                        break
                                    raise RuntimeError(f"EsysPsdzWorker exited ({rc}) during '{cmd}'. stderr={err_tail[-1000:]}")
                            else:
                                continue

                        if line is None:
                            err_tail = _read_log_tail(self._stderr_log_path, 2048)
                            still_alive = proc.poll() is None
                            self._cleanup_handles(kill_if_alive=not mutating)
                            if mutating:
                                extra_err = (
                                    f" unmatched_error={unmatched_err.get('error')}"
                                    if isinstance(unmatched_err, dict) and unmatched_err.get("error")
                                    else ""
                                )
                                return {
                                    **unknown_fields(),
                                    "process_left_running": still_alive,
                                    "pid": worker_pid,
                                    "process_name": "java.exe",
                                    "error": f"EsysPsdzWorker EOF during mutating '{cmd}'. Execution state is UNKNOWN.{extra_err} stderr={err_tail[-500:]}",
                                }
                            if is_live_cmd and proc.poll() is None:
                                return make_unknown_state_result(
                                    f"EsysPsdzWorker EOF during live '{cmd}' and JVM (pid={worker_pid}) survived kill; bus latched UNKNOWN. stderr={err_tail[-500:]}",
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    process_left_running=True,
                                )
                            if unmatched_err is not None:
                                return unmatched_err
                            if attempt == 0 and can_auto_retry:
                                last_err = RuntimeError(f"EsysPsdzWorker EOF during '{cmd}'. stderr={err_tail[-800:]}")
                                break  # retry once for allowlisted read-only commands
                            raise RuntimeError(f"EsysPsdzWorker exited during '{cmd}'. stderr={err_tail[-1000:]}")

                        kind, msg = read_reply_line(ESYS_JAVA, line, req_id)
                        if kind == "reply":
                            msg.pop("_req_id", None)
                            msg = check_reply(ESYS_JAVA, cmd, msg, live=is_live_cmd, mutating=mutating, version=version)
                            if msg.get("error_code") == ERR_PSDZ_INIT_FAILED:
                                # Nothing ran in this worker. A new process starts from the then current files and settings.
                                self._cleanup_handles(kill_if_alive=True)
                            elif msg.get("blocked_by_worker_guard") is not True:
                                self._psdz_ready_in = proc  # every command that was not refused has started PSdZ
                            unresolved = is_live_cmd and self._is_unresolved_result(msg)
                            if unresolved or self._has_unresolved_connection_close(msg):
                                if isinstance(worker_pid, int) and worker_pid > 0:
                                    msg.setdefault("pid", worker_pid)
                                msg.setdefault("process_name", "java.exe")
                            if unresolved:
                                # The lock names this process. Idle, it would wait on stdin forever, and a lock cannot be released
                                # while its process runs. EOF lets it end by itself; it is never killed.
                                self._cleanup_handles(kill_if_alive=False, close_stdin=True)
                                msg["worker_channel_retired"] = True
                            return msg
                        if kind == "unmatched_error":
                            # Record unmatched protocol/process error and allow a brief grace window
                            # for any already-queued matching req_id or EOF before returning/latching.
                            if unmatched_err is None:
                                unmatched_err = msg
                                unmatched_deadline = min(total_deadline, time.monotonic() + 0.5)
                            continue
                except BaseException as exc:
                    wt = sender.thread
                    if not isinstance(exc, (TimeoutError, RuntimeError)) and not sender.abandon():
                        wt_alive = wt is not None and wt.is_alive()
                        detached_reader = self._reader_thread
                        detached_stderr = self._stderr_file
                        defer_stdin_eof = bool(mutating and wt_alive)
                        try:
                            self._cleanup_handles(
                                kill_if_alive=not mutating,
                                close_stdin=not defer_stdin_eof,
                            )
                        except TypeError:
                            self._cleanup_handles(kill_if_alive=not mutating)
                        if wt is not None and (defer_stdin_eof or (wt_alive and proc.poll() is None)):
                            t_eof = schedule_detached_stdin_eof(
                                proc,
                                wt,
                                reader_thread=detached_reader,
                                stderr_file=detached_stderr,
                                name="esys-java-detached-stdin-eof",
                            )
                            self._detached_cleanup_threads = [
                                t for t in self._detached_cleanup_threads if t.is_alive()
                            ] + [t_eof]
                        if mutating and self._on_unresolved_hook is not None:
                            self._on_unresolved_hook(
                                cmd,
                                dict(params or {}),
                                make_unknown_state_result(
                                    f"Interrupted during mutating PSdZ Java command '{cmd}' ({type(exc).__name__}: {exc})",
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    process_left_running=True,
                                ),
                            )
                        elif (
                            not mutating
                            and is_live_cmd
                            and proc.poll() is None
                            and self._on_unresolved_hook is not None
                        ):
                            self._on_unresolved_hook(
                                cmd,
                                dict(params or {}),
                                make_unknown_state_result(
                                    f"Interrupted during live PSdZ Java command '{cmd}' and JVM survived kill ({type(exc).__name__}: {exc})",
                                    process_name="java.exe",
                                    pid=worker_pid,
                                    process_left_running=True,
                                ),
                            )
                    raise
            raise RuntimeError(f"EsysPsdzWorker failed during '{cmd}': {last_err}")

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                try:
                    atexit.unregister(self.close)
                except Exception:
                    pass
            proc = self._proc
            if proc is not None and proc.poll() is None:
                try:
                    if proc.stdin is not None:
                        proc.stdin.write('{"cmd":"quit"}\n')
                        proc.stdin.flush()
                    proc.wait(timeout=3.0)
                except Exception:
                    pass
            self._cleanup_handles(kill_if_alive=True)

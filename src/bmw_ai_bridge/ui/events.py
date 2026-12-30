from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .narrator import (
    _extract_snapshot_dtcs,
    _sanitize_kwargs_preview,
    is_live_bus_event,
    narrate_mcp_event,
)

_MAX_LOG_BYTES = 1_500_000
_KEEP_TAIL_LINES = 300


def _strict_finite_float(val: Any) -> float:
    """Parses a numeric timestamp/deadline strictly, rejecting booleans, non-numeric strings, and NaN/Inf."""
    if val is None or val == "":
        return 0.0
    if isinstance(val, bool):
        raise ValueError(f"Expected numeric value, got bool {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"Expected finite float, got {val!r}")
    return f


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None or val == "" or isinstance(val, bool):
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return default
    try:
        return int(val)
    except (TypeError, ValueError, OverflowError):
        return default


def _sanitize_json_strict(obj: Any) -> Any:
    """Recursively replaces non-finite floats (NaN/Inf), tuples, and lone UTF-16 surrogates."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
            return obj.encode("utf-8", errors="replace").decode("utf-8")
        return obj
    if isinstance(obj, dict):
        return {
            (_sanitize_json_strict(k) if isinstance(k, str) else k): _sanitize_json_strict(v)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_sanitize_json_strict(v) for v in obj]
    return obj


class McpUiEventBus:
    """Thread-safe, fail-silent event bus shared between the MCP server and the Zero-Write Cockpit UI."""

    def __init__(self, audit_dir: Path, *, cooldown_s: float = 12.0) -> None:
        self.audit_dir = Path(audit_dir)
        self.events_file = self.audit_dir / "mcp_live_events.jsonl"
        self.state_file = self.audit_dir / "ai_live_state.json"
        self.cooldown_s = float(cooldown_s)
        self._lock = threading.RLock()
        self._inflight: dict[str, dict[str, Any]] = {}
        self._tool_call_count = 0
        self._last_auto_follow: dict[str, Any] | None = None
        self._last_health_snapshot: dict[str, Any] | None = None
        self._last_health_attempt: dict[str, Any] | None = None
        self._last_telemetry_snapshot: dict[str, Any] | None = None
        self._pending_plan_hash_prefix = ""
        self._pending_plan_until = 0.0
        self._pending_plan_tool = ""
        self._cooldown_until = 0.0

    def _ensure_dir(self) -> None:
        self.audit_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _sanitize_json_strict(obj: Any) -> Any:
        return _sanitize_json_strict(obj)

    @staticmethod
    def _is_pid_alive(pid_str: str) -> bool:
        try:
            pid = int(pid_str)
            if pid <= 0:
                return False
            if pid == os.getpid():
                return True
        except (TypeError, ValueError):
            return False
        if os.name == "nt":
            try:
                import ctypes as _ct
                k32 = _ct.WinDLL("kernel32", use_last_error=True)
                k32.OpenProcess.argtypes = [_ct.c_uint32, _ct.c_int, _ct.c_uint32]
                k32.OpenProcess.restype = _ct.c_void_p
                k32.GetExitCodeProcess.argtypes = [_ct.c_void_p, _ct.POINTER(_ct.c_uint32)]
                k32.GetExitCodeProcess.restype = _ct.c_int
                k32.CloseHandle.argtypes = [_ct.c_void_p]
                k32.CloseHandle.restype = _ct.c_int
                h = k32.OpenProcess(0x1000, 0, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
                if not h:
                    # ERROR_ACCESS_DENIED (5) means process exists under another elevation; treat as alive
                    return _ct.get_last_error() == 5
                try:
                    code = _ct.c_uint32(0)
                    if k32.GetExitCodeProcess(h, _ct.byref(code)):
                        return code.value == 259  # STILL_ACTIVE
                    return True
                finally:
                    k32.CloseHandle(h)
            except Exception:
                return True
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    @staticmethod
    def _replace_with_retry(src: Path, dst: Path) -> None:
        last_err: OSError | None = None
        try:
            for attempt in range(5):
                try:
                    os.replace(src, dst)
                    return
                except PermissionError as exc:
                    last_err = exc
                    time.sleep(0.01 * (attempt + 1))
            if last_err is not None:
                raise last_err
        finally:
            try:
                if src.exists():
                    src.unlink(missing_ok=True)
            except OSError:
                pass

    def _append_jsonl(self, rec: dict[str, Any]) -> None:
        self._ensure_dir()
        safe_rec = self._sanitize_json_strict(rec)
        line = json.dumps(safe_rec, ensure_ascii=False, allow_nan=False, default=str) + "\n"
        with self._state_file_lock():
            with self.events_file.open("a", encoding="utf-8") as fh:
                fh.write(line)
            try:
                if self.events_file.stat().st_size > _MAX_LOG_BYTES:
                    lines = self.events_file.read_text(encoding="utf-8", errors="replace").splitlines()
                    trimmed = "\n".join(lines[-_KEEP_TAIL_LINES:]) + "\n"
                    tmp = self.events_file.with_suffix(f".{os.getpid()}.{threading.get_ident()}.jsonl.tmp")
                    tmp.write_text(trimmed, encoding="utf-8")
                    self._replace_with_retry(tmp, self.events_file)
            except Exception:
                pass

    @classmethod
    def _build_health_snapshot(cls, report: dict[str, Any], *, tool_name: str, now: float, vin_fallback: str = "") -> dict[str, Any]:
        snap_dtcs = cls._extract_snapshot_dtcs(report)
        all_ecus = report.get("ecus") or []
        if not isinstance(all_ecus, list):
            all_ecus = []
        fault_ecu_ids = sorted({
            str(d.get("sgbd") or d.get("ecu") or d.get("group") or "").strip().upper()
            for d in snap_dtcs
            if isinstance(d, dict) and str(d.get("sgbd") or d.get("ecu") or d.get("group") or "").strip()
        })
        return {
            "ts": now,
            "tool": tool_name,
            "vin": report.get("vin") or vin_fallback or "",
            "voltage_v": report.get("voltage_v"),
            "rpm": report.get("rpm"),
            "historical": False,
            "total_dtcs": len(snap_dtcs),
            "total_ecus": len(all_ecus),
            "dtcs_truncated": len(snap_dtcs) > 60,
            "ecus_truncated": len(all_ecus) > 60,
            "fault_ecu_ids": fault_ecu_ids,
            "dtcs": snap_dtcs[:60],
            "ecus": all_ecus[:60],
            "export_path": report.get("export_json_path") or report.get("export_md_path") or report.get("export_path") or "",
        }

    def _record_health_unlocked(
        self,
        report: dict[str, Any],
        *,
        tool_name: str,
        now: float,
        vin_fallback: str = "",
        fail_vin_fallback: str = "",
        respect_truncated: bool = False,
    ) -> None:
        """Single Source of Truth for updating `_last_health_attempt` and `_last_health_snapshot` under `self._lock`."""
        self._last_health_attempt = {
            "ts": now,
            "tool": tool_name,
            "ok": bool(report.get("ok")),
            "vin": report.get("vin") or vin_fallback or "",
            "error": str(report.get("error") or report.get("error_code") or ""),
        }
        if report.get("ok"):
            if not (respect_truncated and report.get("truncated")):
                self._last_health_snapshot = self._build_health_snapshot(
                    report,
                    tool_name=tool_name,
                    now=now,
                    vin_fallback=vin_fallback,
                )
        elif self._last_health_snapshot is not None:
            snap_vin = str(self._last_health_snapshot.get("vin") or "").strip().upper()
            fail_vin = str(report.get("vin") or fail_vin_fallback or vin_fallback or "").strip().upper()
            if (not snap_vin) or (not fail_vin) or (snap_vin == fail_vin):
                self._last_health_snapshot = {
                    **self._last_health_snapshot,
                    "historical": True,
                    "superseded_by_failed_attempt_ts": now,
                }

    def _build_live_state_payload(
        self,
        *,
        ai_active: bool,
        ai_live_bus_active: bool,
        ai_active_until: float,
        current_tool: str,
        narr: dict[str, Any],
        now: float,
    ) -> dict[str, Any]:
        """Single Source of Truth for the persisted live-state JSON payload written on tool start/end."""
        pending_active = now < self._pending_plan_until
        return {
            "ai_active": ai_active,
            "ai_live_bus_active": ai_live_bus_active,
            "ai_active_until": ai_active_until,
            "current_tool": current_tool,
            "current_phase": narr["phase"],
            "badge": narr["badge"],
            "severity": narr["severity"],
            "narration_pl": narr["title_pl"],
            "narration_en": narr["title_en"],
            "detail_pl": narr["detail_pl"],
            "detail_en": narr["detail_en"],
            "target_ecu": narr["target_ecu"],
            "vin": narr["vin"],
            "inflight_count": len(self._inflight),
            "tool_call_count": self._tool_call_count,
            "pending_plan_hash_prefix": self._pending_plan_hash_prefix if pending_active else "",
            "pending_plan_until": self._pending_plan_until if pending_active else 0.0,
            "pending_plan_tool": self._pending_plan_tool if pending_active else "",
            "last_auto_follow": self._last_auto_follow,
            "last_health_snapshot": self._last_health_snapshot,
            "last_health_attempt": self._last_health_attempt,
            "last_telemetry_snapshot": self._last_telemetry_snapshot,
            "last_event_ts": now,
            "mcp_pid": os.getpid(),
        }

    def record_health_snapshot(self, report: dict[str, Any], *, tool_name: str = "vehicle_health_report") -> None:
        """Records full untruncated health/audit snapshot before MCP json_bounded truncation (#57, #142, #143)."""
        if not isinstance(report, dict):
            return
        now = time.time()
        with self._lock:
            self._record_health_unlocked(report, tool_name=tool_name, now=now)

    @staticmethod
    def _extract_snapshot_dtcs(parsed: dict[str, Any]) -> list[dict[str, Any]]:
        return _extract_snapshot_dtcs(parsed)

    @contextmanager
    def _state_file_lock(self) -> Any:
        lock_path = self.state_file.with_suffix(".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = lock_path.open("a+b")
        try:
            if os.name == "nt":
                import msvcrt
                fh.seek(0, os.SEEK_END)
                if fh.tell() == 0:
                    try:
                        fh.write(b"\x00")
                        fh.flush()
                    except OSError:
                        pass
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                getattr(fcntl, "flock")(fh.fileno(), getattr(fcntl, "LOCK_EX"))
            yield
        finally:
            try:
                if os.name == "nt":
                    import msvcrt
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    getattr(fcntl, "flock")(fh.fileno(), getattr(fcntl, "LOCK_UN"))
            except Exception:
                pass
            fh.close()

    def _write_state(
        self,
        state: dict[str, Any],
        *,
        increment_count: bool = False,
        clear_pending_plan_prefix: str = "",
    ) -> None:
        self._ensure_dir()
        with self._state_file_lock():
            now = time.time()
            my_pid = str(os.getpid())
            existing: dict[str, Any] = {}
            try:
                if self.state_file.is_file():
                    loaded = json.loads(self.state_file.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(loaded, dict):
                        existing = loaded
            except Exception:
                existing = {}

            # Merge per-PID active operations so one MCP process finishing never hides another MCP's active op (#53, #186)
            raw_by_pid = existing.get("active_by_pid")
            active_by_pid: dict[str, dict[str, Any]] = dict(raw_by_pid) if isinstance(raw_by_pid, dict) else {}
            # Prune stale/corrupt entries (> 10 min old) OR dead OS PIDs from crashed MCP processes
            for pid_k in list(active_by_pid.keys()):
                ent = active_by_pid.get(pid_k)
                if not isinstance(ent, dict):
                    active_by_pid.pop(pid_k, None)
                    continue
                try:
                    ent_ts = _strict_finite_float(ent.get("ts"))
                except (TypeError, ValueError):
                    active_by_pid.pop(pid_k, None)
                    continue
                if (now - ent_ts) > 600.0 or (pid_k != my_pid and not self._is_pid_alive(pid_k)):
                    active_by_pid.pop(pid_k, None)
            if state.get("ai_active"):
                active_by_pid[my_pid] = {
                    "ai_active": True,
                    "ai_live_bus_active": bool(state.get("ai_live_bus_active")),
                    "inflight_count": int(state.get("inflight_count") or 1),
                    "current_tool": str(state.get("current_tool") or ""),
                    "ts": now,
                }
            else:
                active_by_pid.pop(my_pid, None)

            merged = dict(state)
            # Preserve prior/newer persisted snapshots across multi-PID writers (#331)
            for keep_k in ("last_auto_follow", "last_health_snapshot", "last_health_attempt", "last_telemetry_snapshot"):
                cur_val = merged.get(keep_k)
                ex_val = existing.get(keep_k)
                if cur_val is None and ex_val is not None:
                    merged[keep_k] = ex_val
                elif isinstance(cur_val, dict) and isinstance(ex_val, dict):
                    try:
                        if _strict_finite_float(ex_val.get("ts")) > _strict_finite_float(cur_val.get("ts")):
                            merged[keep_k] = ex_val
                    except (TypeError, ValueError):
                        pass

            # Preserve unexpired pending_plan_* across multi-PID writers unless explicitly cleared by matching hash
            ex_plan_prefix = str(existing.get("pending_plan_hash_prefix") or "").strip().lower()
            try:
                ex_plan_until = _strict_finite_float(existing.get("pending_plan_until"))
            except (TypeError, ValueError):
                ex_plan_until = 0.0
            cur_plan_prefix = str(merged.get("pending_plan_hash_prefix") or "").strip().lower()
            merged["pending_plan_hash_prefix"] = cur_plan_prefix
            try:
                cur_plan_until = _strict_finite_float(merged.get("pending_plan_until"))
            except (TypeError, ValueError):
                cur_plan_until = 0.0
            norm_clear_prefix = str(clear_pending_plan_prefix or "").strip().lower()
            cleared_existing = bool(
                len(norm_clear_prefix) >= 12
                and len(ex_plan_prefix) >= 12
                and norm_clear_prefix[:12] == ex_plan_prefix[:12]
            )
            if not cur_plan_prefix and ex_plan_prefix and ex_plan_until > now and not cleared_existing:
                merged["pending_plan_hash_prefix"] = ex_plan_prefix
                merged["pending_plan_until"] = ex_plan_until
                merged["pending_plan_tool"] = str(existing.get("pending_plan_tool") or "")
            elif cur_plan_prefix and ex_plan_prefix and ex_plan_until > cur_plan_until and not cleared_existing:
                merged["pending_plan_hash_prefix"] = ex_plan_prefix
                merged["pending_plan_until"] = ex_plan_until
                merged["pending_plan_tool"] = str(existing.get("pending_plan_tool") or "")

            # Preserve longer live-bus cooldown window across concurrent MCP processes
            try:
                ex_cooldown = _strict_finite_float(existing.get("ai_active_until"))
            except (TypeError, ValueError):
                ex_cooldown = 0.0
            try:
                cur_cooldown = _strict_finite_float(merged.get("ai_active_until"))
            except (TypeError, ValueError):
                cur_cooldown = 0.0
            if ex_cooldown > cur_cooldown and ex_cooldown > now:
                merged["ai_active_until"] = ex_cooldown

            prev_cnt = _safe_int(existing.get("tool_call_count"), 0)
            cur_cnt = _safe_int(merged.get("tool_call_count"), 0)
            if prev_cnt >= cur_cnt:
                merged["tool_call_count"] = prev_cnt + (1 if increment_count else 0)
            merged["active_by_pid"] = active_by_pid
            if active_by_pid:
                merged["ai_active"] = True
                merged["ai_live_bus_active"] = any(bool(v.get("ai_live_bus_active")) for v in active_by_pid.values())
                merged["inflight_count"] = sum(max(1, _safe_int(v.get("inflight_count"), 1)) for v in active_by_pid.values())
                if my_pid not in active_by_pid:
                    other = max(active_by_pid.values(), key=lambda ev: _strict_finite_float(ev.get("ts")))
                    merged["current_tool"] = other.get("current_tool") or merged.get("current_tool") or ""

            safe_merged = self._sanitize_json_strict(merged)
            tmp = self.state_file.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(safe_merged, ensure_ascii=False, indent=2, allow_nan=False, default=str), encoding="utf-8")
            self._replace_with_retry(tmp, self.state_file)

    def on_tool_start(self, tool_name: str, kwargs: dict[str, Any]) -> str:
        call_id = uuid.uuid4().hex[:12]
        now = time.time()
        try:
            narr = narrate_mcp_event(tool_name, kwargs, stage="start")
            is_live_bus = is_live_bus_event(tool_name, kwargs)
            with self._lock:
                self._inflight[call_id] = {
                    "tool": tool_name,
                    "ts_start": now,
                    "ts_mono_start": time.monotonic(),
                    "is_live_bus": is_live_bus,
                    "kwargs_preview": _sanitize_kwargs_preview(kwargs),
                }
                rec = {
                    "id": call_id,
                    "ts": now,
                    "stage": "start",
                    "tool": tool_name,
                    "is_live_bus": is_live_bus,
                    "kwargs": _sanitize_kwargs_preview(kwargs),
                    **{k: v for k, v in narr.items() if k != "auto_follow"},
                }
                try:
                    self._append_jsonl(rec)
                except Exception:
                    pass
                if narr.get("auto_follow"):
                    self._last_auto_follow = {"ts": now, **narr["auto_follow"]}
                live_inflight = any(x.get("is_live_bus") for x in self._inflight.values())
                if is_live_bus or live_inflight:
                    self._cooldown_until = max(self._cooldown_until, now + self.cooldown_s)
                self._write_state(
                    self._build_live_state_payload(
                        ai_active=True,
                        ai_live_bus_active=live_inflight,
                        ai_active_until=max(self._cooldown_until, now + 3.0),
                        current_tool=tool_name,
                        narr=narr,
                        now=now,
                    )
                )
        except Exception:
            pass
        return call_id

    def on_tool_end(self, call_id: str, tool_name: str, kwargs: dict[str, Any], raw_result: Any) -> None:
        now = time.time()
        try:
            parsed: dict[str, Any] = {}
            if isinstance(raw_result, dict):
                parsed = raw_result
            elif isinstance(raw_result, str) and raw_result.lstrip().startswith("{"):
                try:
                    tmp_p = json.loads(raw_result)
                    if isinstance(tmp_p, dict):
                        parsed = tmp_p
                except Exception:
                    parsed = {}

            with self._lock:
                meta = self._inflight.pop(call_id, None)
                if meta and "ts_mono_start" in meta:
                    dur_ms = max(0.0, (time.monotonic() - float(meta["ts_mono_start"])) * 1000.0)
                elif meta:
                    dur_ms = max(0.0, (now - float(meta["ts_start"])) * 1000.0)
                else:
                    dur_ms = None
                self._tool_call_count += 1

                narr = narrate_mcp_event(tool_name, kwargs, stage="end", result=parsed, duration_ms=dur_ms)
                is_live_bus = is_live_bus_event(tool_name, kwargs)

                # Track pending plan_hash (engages Coding/Flash Shield in UI; honor full TTL & match plan_hash on clear, #48)
                clear_plan_prefix = ""
                if parsed.get("plan_registered") and parsed.get("plan_hash"):
                    try:
                        ttl = _strict_finite_float(parsed.get("plan_ttl_seconds") or 180.0)
                    except (TypeError, ValueError):
                        ttl = 180.0
                    self._pending_plan_hash_prefix = str(parsed["plan_hash"]).strip().lower()[:12]
                    self._pending_plan_until = now + max(ttl, 30.0)
                    self._pending_plan_tool = tool_name
                elif kwargs.get("dry_run") is False and kwargs.get("confirm_plan_hash"):
                    submitted_h = str(kwargs.get("confirm_plan_hash") or "").strip().lower()
                    err_code_u = str(parsed.get("error_code") or "").strip().upper()
                    plan_rejected = bool(parsed.get("blocked_by_safety")) or err_code_u in (
                        "ERR_INVALID_PLAN_HASH",
                        "ERR_PLAN_HASH_MISMATCH",
                        "ERR_SAFETY_BLOCKED",
                        "ERR_BUS_CONFLICT",
                        "ERR_INVALID_INPUT",
                        "ERR_FILE_NOT_FOUND",
                        "ERR_PERMISSION_DENIED",
                        "ERR_INVALID_XML",
                    )
                    if len(submitted_h) >= 12 and (parsed.get("ok") is True or not plan_rejected):
                        clear_plan_prefix = submitted_h[:12]
                        matches_pending = bool(
                            len(self._pending_plan_hash_prefix) >= 12
                            and clear_plan_prefix == self._pending_plan_hash_prefix.strip().lower()[:12]
                        )
                        if matches_pending:
                            self._pending_plan_hash_prefix = ""
                            self._pending_plan_until = 0.0
                            self._pending_plan_tool = ""

                if narr.get("auto_follow"):
                    self._last_auto_follow = {"ts": now, **narr["auto_follow"]}

                # Piggyback health / telemetry snapshots so UI updates with ZERO extra bus traffic!
                # Do NOT overwrite a full untruncated snapshot with a truncated json_bounded summary (#57),
                # preserve full counts/fault_ecu_ids before slicing (#143), and track failed attempts (#142).
                if tool_name in ("vehicle_health_report", "vehicle_pre_purchase_audit"):
                    self._record_health_unlocked(
                        parsed,
                        tool_name=tool_name,
                        now=now,
                        vin_fallback=str(kwargs.get("vin") or ""),
                        fail_vin_fallback=str(kwargs.get("vin") or kwargs.get("vin_hint") or ""),
                        respect_truncated=True,
                    )
                if tool_name == "ediabas_live_telemetry" and (parsed.get("latest_sample") is not None or parsed.get("data")):
                    latest_sample = parsed.get("latest_sample")
                    if latest_sample is None and isinstance(parsed.get("data"), list) and parsed["data"]:
                        latest_sample = parsed["data"][-1]
                    self._last_telemetry_snapshot = {
                        "ts": now,
                        "preset": parsed.get("preset") or "",
                        "sgbd": parsed.get("sgbd") or "",
                        "latest": latest_sample,
                    }

                rec = {
                    "id": call_id,
                    "ts": now,
                    "stage": "end",
                    "tool": tool_name,
                    "ok": parsed.get("ok") if "ok" in parsed else True,
                    "error_code": parsed.get("error_code") or "",
                    "blocked_by_safety": bool(parsed.get("blocked_by_safety")),
                    "plan_registered": bool(parsed.get("plan_registered")),
                    "duration_ms": round(dur_ms, 1) if dur_ms is not None else None,
                    "is_live_bus": is_live_bus,
                    **{k: v for k, v in narr.items() if k != "auto_follow"},
                }
                try:
                    self._append_jsonl(rec)
                except Exception:
                    pass

                still_inflight = bool(self._inflight)
                live_inflight = any(x.get("is_live_bus") for x in self._inflight.values())
                # If another call is still running, report THAT tool as current_tool instead of the finished one (#329)
                eff_current_tool = (
                    str(next(iter(self._inflight.values())).get("tool") or tool_name)
                    if still_inflight
                    else tool_name
                )
                if is_live_bus or live_inflight:
                    self._cooldown_until = max(self._cooldown_until, now + self.cooldown_s)
                cooldown_until = self._cooldown_until if self._cooldown_until > now else 0.0
                self._write_state(
                    self._build_live_state_payload(
                        ai_active=still_inflight,
                        ai_live_bus_active=live_inflight,
                        ai_active_until=cooldown_until,
                        current_tool=eff_current_tool,
                        narr=narr,
                        now=now,
                    ),
                    increment_count=True,
                    clear_pending_plan_prefix=clear_plan_prefix,
                )
        except Exception:
            pass

    def read_live_state(self) -> dict[str, Any]:
        default_state: dict[str, Any] = {
            "ai_active": False,
            "ai_live_bus_active": False,
            "ai_active_until": 0.0,
            "current_tool": "",
            "current_phase": "IDLE",
            "badge": "STANDBY",
            "severity": "info",
            "narration_pl": "Gotowy — AI w trybie czuwania (oczekiwanie na polecenie MCP)",
            "narration_en": "Ready — AI on standby (waiting for an MCP command)",
            "detail_pl": "Cockpit pasywnie nasłuchuje strumienia MCP i działa tylko do odczytu.",
            "detail_en": "The Cockpit listens passively to the MCP stream and is read-only.",
            "target_ecu": "",
            "vin": "",
            "inflight_count": 0,
            "tool_call_count": 0,
            "pending_plan_hash_prefix": "",
            "pending_plan_until": 0.0,
            "pending_plan_tool": "",
            "last_auto_follow": None,
            "last_health_snapshot": None,
            "last_health_attempt": None,
            "last_telemetry_snapshot": None,
            "last_event_ts": 0.0,
        }
        if not self.state_file.exists():
            return default_state

        raw_text: str | None = None
        last_err: Exception | None = None
        for attempt in range(5):
            try:
                raw_text = self.state_file.read_text(encoding="utf-8")
                break
            except FileNotFoundError:
                return default_state
            except (PermissionError, OSError) as exc:
                last_err = exc
                if attempt < 4:
                    time.sleep(0.02 * (attempt + 1))

        if raw_text is None:
            return {**default_state, "state_read_error": f"Unable to read {self.state_file.name}: {last_err}"}

        try:
            data = json.loads(raw_text)
        except Exception as exc:
            return {**default_state, "state_read_error": f"Corrupt JSON in {self.state_file.name}: {exc}"}

        if not isinstance(data, dict):
            return {**default_state, "state_read_error": f"Invalid root object in {self.state_file.name}"}

        merged = {**default_state, **data}
        now = time.time()
        try:
            # Validate all shield-relevant timestamps upfront so malformed fields fail closed via state_read_error
            last_event_ts = _strict_finite_float(merged.get("last_event_ts"))
            pending_plan_until = _strict_finite_float(merged.get("pending_plan_until"))
            ai_active_until = _strict_finite_float(merged.get("ai_active_until"))
            merged["last_event_ts"] = last_event_ts
            merged["pending_plan_until"] = pending_plan_until
            merged["ai_active_until"] = ai_active_until

            # Expire stale ai_active after 600s OR when all tracked active_by_pid processes are dead (#332)
            raw_abp = merged.get("active_by_pid")
            if raw_abp is not None and not isinstance(raw_abp, dict):
                raise ValueError("active_by_pid must be an object")
            if isinstance(raw_abp, dict) and raw_abp:
                live_abp: dict[str, dict[str, Any]] = {}
                for pk, ev in raw_abp.items():
                    if not isinstance(ev, dict):
                        raise ValueError(f"active_by_pid[{pk!r}] must be an object")
                    ev_ts = _strict_finite_float(ev.get("ts"))
                    if (now - ev_ts) <= 600.0 and self._is_pid_alive(str(pk)):
                        live_abp[pk] = ev
                merged["active_by_pid"] = live_abp
                if not live_abp:
                    merged["ai_active"] = False
                    merged["ai_live_bus_active"] = False
                    merged["inflight_count"] = 0
                    merged["current_tool"] = ""
                elif len(live_abp) < len(raw_abp):
                    # Recompute aggregate flags when a subset of tracked PIDs died
                    merged["ai_active"] = True
                    merged["ai_live_bus_active"] = any(
                        bool(ev.get("ai_live_bus_active") or ev.get("is_live_bus")) for ev in live_abp.values()
                    )
                    merged["inflight_count"] = sum(
                        max(1, _safe_int(ev.get("inflight_count"), 1)) for ev in live_abp.values()
                    )
                    newest_ev = max(live_abp.values(), key=lambda ev: _strict_finite_float(ev.get("ts")))
                    merged["current_tool"] = str(
                        newest_ev.get("current_tool") or newest_ev.get("tool") or merged.get("current_tool") or ""
                    )
            elif merged.get("ai_active") and (now - last_event_ts) > 600.0:
                merged["ai_active"] = False
                merged["ai_live_bus_active"] = False
                merged["inflight_count"] = 0
            if pending_plan_until <= now:
                merged["pending_plan_hash_prefix"] = ""
                merged["pending_plan_until"] = 0.0
                merged["pending_plan_tool"] = ""
        except (TypeError, ValueError) as exc:
            return {**default_state, "state_read_error": f"Malformed field in {self.state_file.name}: {exc}"}
        return merged

    def read_recent_events(self, limit: int = 80) -> list[dict[str, Any]]:
        cap = max(1, min(int(limit), 300))
        try:
            if not self.events_file.exists():
                return []
            raw_text: str | None = None
            for attempt in range(5):
                try:
                    raw_text = self.events_file.read_text(encoding="utf-8", errors="replace")
                    break
                except FileNotFoundError:
                    return []
                except (PermissionError, OSError):
                    if attempt < 4:
                        time.sleep(0.02 * (attempt + 1))
            if raw_text is None:
                return []
            lines = raw_text.splitlines()
            out: list[dict[str, Any]] = []
            for ln in reversed(lines):
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        out.append(obj)
                        if len(out) >= cap:
                            break
                except Exception:
                    continue
            return out
        except Exception:
            return []

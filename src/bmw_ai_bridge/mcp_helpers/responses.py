from __future__ import annotations

import json
import math
import re
import time
import uuid
from pathlib import Path
from typing import Any

try:
    from mcp.types import ToolAnnotations
except ImportError:  # pragma: no cover
    ToolAnnotations = None  # type: ignore[misc, assignment]


def _ann(*, read_only: bool, destructive: bool = False, idempotent: bool = True, open_world: bool = False) -> Any:
    if ToolAnnotations is None:
        return None
    return ToolAnnotations(
        read_only_hint=read_only,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=open_world,
    )


RO_OFFLINE_ANN = _ann(read_only=True, destructive=False, idempotent=True, open_world=False)
RO_LIVE_ANN = _ann(read_only=True, destructive=False, idempotent=True, open_world=True)
WRITE_LOCAL_ANN = _ann(read_only=False, destructive=False, idempotent=False, open_world=False)
WRITE_LOCAL_DESTRUCTIVE_ANN = _ann(read_only=False, destructive=True, idempotent=False, open_world=False)
MIXED_LOCAL_VEHICLE_RO_ANN = _ann(read_only=False, destructive=True, idempotent=False, open_world=True)
SNAPSHOT_WRITE_LOCAL_ANN = _ann(read_only=False, destructive=False, idempotent=False, open_world=True)
MUTATING_VEHICLE_ANN = _ann(read_only=False, destructive=True, idempotent=False, open_world=True)
FLASH_VEHICLE_ANN = _ann(read_only=False, destructive=True, idempotent=False, open_world=True)

_META_SUFFIXES = ("_EINH", "_INFO", "_TEXT", "_UNIT", "_NAME", "_BEZ")


def unique_tag() -> str:
    return f"{int(time.time())}_{uuid.uuid4().hex[:6]}"


def safe_filename_slug(raw: str, max_len: int = 80) -> str:
    """Sanitizes arbitrary strings or file paths into safe Windows filename slugs."""
    name = Path(raw).name if raw else "item"
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", name).strip("_")
    return (slug or "item")[:max_len]


def parse_dtc_hex(row: dict[str, Any]) -> str | None:
    """Safely extracts an uppercase hex BMW DTC from an EDIABAS `FS_LESEN` result set row.

    Preserves 4-char width for 16-bit E-series/KWP2000/Motorrad DTCs (e.g. `2AAF`, `4530`)
    and 6-char width for 24-bit BN2020/UDS DTCs (e.g. `8041B6`, `140010`), without ever
    corrupting all-digit hex codes via base-10 conversion or emitting zero/negative phantom DTCs.
    """
    def _fmt_hex(hx: str) -> str | None:
        # Allow up to 8 hex chars (32-bit EDIABAS DWORD e.g. '008041B6'), reject oversized strings like '0000002AAF' (#475)
        if not hx or len(hx) > 8 or all(c == "0" for c in hx):
            return None
        try:
            num_val = int(hx, 16)
        except ValueError:
            return None
        if num_val <= 0 or num_val > 0xFFFFFF:
            return None
        if len(hx) == 6:
            # Preserve explicit 6-hex-char 24-bit UDS width (e.g. '004530' stays '004530')
            return hx
        trimmed = hx.lstrip("0")
        if not trimmed:
            return None
        return trimmed.zfill(4) if len(trimmed) <= 4 else trimmed.zfill(6)

    def _fmt_int(val: int) -> str | None:
        if val <= 0 or val > 0xFFFFFF:
            return None
        return f"{val:04X}" if val <= 0xFFFF else f"{val:06X}"

    # Normalize row keys case-insensitively (#474)
    row_u = {str(k).upper(): v for k, v in row.items()}

    # 1. Explicit hex binary/string fields (`F_HEX_CODE`, `F_ORT_HEX`) (#733)
    for hkey in ("F_HEX_CODE", "F_ORT_HEX"):
        if hkey in row_u and row_u[hkey] not in (None, ""):
            raw = str(row_u[hkey]).strip().upper().removeprefix("0X").replace(" ", "")
            if raw and re.fullmatch(r"[0-9A-F]+", raw):
                res = _fmt_hex(raw)
                if res:
                    return res

    # 2. Numeric / decimal `F_ORT_NR` or hex `F_ORT`
    for key in ("F_ORT_NR", "F_ORT"):
        if key not in row_u or row_u[key] in (None, ""):
            continue
        val = row_u[key]
        if isinstance(val, int) and not isinstance(val, bool):
            res = _fmt_int(val)
            if res:
                return res
            continue
        s = str(val).strip().upper()
        if s.startswith("0X"):
            hx = s[2:].replace(" ", "")
            if hx and re.fullmatch(r"[0-9A-F]+", hx):
                res = _fmt_hex(hx)
                if res:
                    return res
        elif key == "F_ORT_NR" and re.fullmatch(r"\d+", s):
            # EDIABAS `F_ORT_NR` is returned as decimal integer string; guard length before int() (#736)
            s_strip = s.lstrip("0")
            if not s_strip or len(s_strip) > 10:
                continue
            res = _fmt_int(int(s_strip, 10))
            if res:
                return res
        else:
            hx = s.replace(" ", "")
            if hx and re.fullmatch(r"[0-9A-F]+", hx):
                res = _fmt_hex(hx)
                if res:
                    return res
    return None


def parse_all_dtc_hex_candidates(row: dict[str, Any]) -> list[tuple[str, str]]:
    """Extracts all syntactically valid `(field_name, normalized_hex)` DTC codes from a single row for conflict detection (#735)."""
    row_u = {str(k).upper(): v for k, v in row.items()}
    found: list[tuple[str, str]] = []
    for k in ("F_HEX_CODE", "F_ORT_HEX", "F_ORT_NR", "F_ORT"):
        if k in row_u and row_u[k] not in (None, ""):
            c = parse_dtc_hex({k: row_u[k]})
            if c:
                found.append((k, c))
    return found


def extract_first_value(
    job_res: dict[str, Any],
    key_hints: tuple[str, ...],
    *,
    include_metadata: bool = False,
) -> Any:
    """Safely extracts first non-metadata string/scalar value honoring match tier, key_hints order, and _WERT preference (#479)."""
    if not job_res.get("ok"):
        return None
    hints_u = tuple(h.upper() for h in key_hints)
    best_rank: tuple[int, int, int] | None = None
    best_val: Any = None
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if v in (None, ""):
                continue
            if not include_metadata and ku.endswith(("_EINH", "_INFO", "_UNIT", "_BEZ")):
                continue
            is_wert = ku.endswith("_WERT")
            base_k = ku[:-5] if is_wert else ku
            match_tier: int | None = None
            hint_idx = -1
            for idx, h in enumerate(hints_u):
                if ku == h or base_k == h:
                    match_tier = 0
                    hint_idx = idx
                    break
            if match_tier is None:
                for idx, h in enumerate(hints_u):
                    if h in ku:
                        match_tier = 1
                        hint_idx = idx
                        break
            if match_tier is None:
                continue
            rank = (match_tier, hint_idx, 0 if is_wert else 1)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_val = v
    return best_val


def parse_finite_float(val: Any) -> float | None:
    """Strictly parses a finite float from int/float/str (rejects bool, NaN, Inf, and non-numeric strings)."""
    if val in (None, "") or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        num = float(val)
    else:
        s = str(val).strip().replace(",", ".")
        if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
            return None
        num = float(s)
    return num if math.isfinite(num) else None


def extract_numeric_value(job_res: dict[str, Any], key_hints: tuple[str, ...]) -> float | None:
    """Safely extracts a numeric measurement honoring `key_hints` priority order (ignoring bools and metadata fields)."""
    if not job_res.get("ok"):
        return None
    best_rank: tuple[int, int] | None = None  # (hint_index, 0 if _WERT else 1) — lower is better
    best_val: float | None = None
    hints_u = tuple(h.upper() for h in key_hints)
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            hint_idx: int | None = None
            for idx, h in enumerate(hints_u):
                if h in ku:
                    hint_idx = idx
                    break
            if hint_idx is None:
                continue
            num = parse_finite_float(v)
            if num is None:
                continue
            rank = (hint_idx, 0 if ku.endswith("_WERT") else 1)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_val = num
                if rank == (0, 0):
                    return best_val
    return best_val


def _unit_scale_to_kmh(row: dict[str, Any], key: str) -> float:
    """Returns a scale factor to km/h if a matching speed unit field is present in `row`, else 1.0."""
    ku = str(key).upper()
    base = re.sub(r"_(?:WERT|VAL|VALUE)$", "", ku)
    cand_keys = (f"{base}_EINH", f"{base}_UNIT", f"{ku}_EINH", f"{ku}_UNIT", "EINH", "UNIT")
    raw_unit = ""
    for ck in cand_keys:
        for rk, rv in row.items():
            if str(rk).upper() == ck and rv not in (None, ""):
                raw_unit = str(rv).strip().lower().replace(" ", "")
                break
        if raw_unit:
            break
    if not raw_unit:
        return 1.0
    if raw_unit in ("m/s", "mps", "meter/s", "m/sec", "m/sek"):
        return 3.6
    if raw_unit in ("cm/s", "cm/sec", "cm/sek"):
        return 0.036
    if raw_unit in ("mm/s", "mm/sec", "mm/sek"):
        return 0.0036
    if raw_unit in ("mph", "mi/h", "miles/h"):
        return 1.609344
    return 1.0


def extract_max_numeric_value(
    job_res: dict[str, Any],
    key_hints: tuple[str, ...],
    *,
    allow_partial: bool = False,
) -> float | None:
    """Safely extracts the MAXIMUM absolute numeric reading across ALL matching fields/sets.

    Critical for multi-wheel speed telemetry (e.g. DSC GESCHWINDIGKEIT_RAD returning VL/VR/HL/HR):
    a single faulty or zero wheel sensor reading (in either *_WERT or non-*_WERT format) MUST NEVER
    mask motion reported by any other wheel or field.

    When `allow_partial=False` (default), enforces EDIABAS read-completeness: on partial/corrupted reads,
    a `0.0` speed reading is NEVER trusted as standstill (returns None), while any positive motion
    reading (`> 0.0`) is preserved as a blocking reason.
    """
    if not isinstance(job_res, dict):
        return None
    from ..server_helpers.vin_telemetry import assess_ediabas_telemetry_completeness

    assessment = assess_ediabas_telemetry_completeness(job_res)
    hints_u = tuple(h.upper() for h in key_hints)
    is_speed_hint = any(
        tok in h for h in hints_u for tok in ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW")
    )
    if not assessment.trusted and not allow_partial:
        if not (assessment.has_data_loss and is_speed_hint):
            return None
    all_vals: list[float] = []
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            if not any(h in ku for h in hints_u):
                continue
            num = parse_finite_float(v)
            if num is None:
                continue
            scale = _unit_scale_to_kmh(row, str(k)) if is_speed_hint else 1.0
            all_vals.append(abs(num) * scale)
    if all_vals:
        max_val = max(all_vals)
        if not assessment.trusted and not allow_partial:
            return max_val if max_val > 0.0 else None
        return max_val
    return None


def _sanitize_json_strict(val: Any) -> Any:
    """Replaces non-finite floats (NaN/Inf) with None so MCP JSON output is always RFC 8259 compliant (#367)."""
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        return {k: _sanitize_json_strict(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_json_strict(v) for v in val]
    if isinstance(val, tuple):
        return [_sanitize_json_strict(v) for v in val]
    return val


def json_dumps(data: Any) -> str:
    return json.dumps(_sanitize_json_strict(data), indent=2, ensure_ascii=False, allow_nan=False, default=str)


def json_bounded(
    data: Any,
    *,
    exports_dir: Path | None = None,
    max_bytes: int = 80_000,
    spill_prefix: str = "mcp_output",
    write_overflow_file: bool = True,
    existing_export_path: str = "",
) -> str:
    """Serializes to JSON and spills oversized payloads (> max_bytes) cleanly to exports_dir."""
    if int(max_bytes) < 64:
        raise ValueError(f"max_bytes must be >= 64 to fit minimal JSON envelope, got {max_bytes}")
    txt = json_dumps(data)
    if len(txt.encode("utf-8")) <= max_bytes or (exports_dir is None and write_overflow_file and not existing_export_path):
        return txt
    spill_path_str = existing_export_path or ""
    export_err = ""
    if not spill_path_str and write_overflow_file and exports_dir is not None:
        from ..file_io import atomic_write_text

        try:
            exports_dir.mkdir(parents=True, exist_ok=True)
            tag = unique_tag()
            spill_path = exports_dir / f"{safe_filename_slug(spill_prefix)}_{tag}.json"
            # Atomic write with Windows PermissionError retry so transient locks/interruptions never leave corrupt JSON (#584, #715)
            atomic_write_text(spill_path, txt)
            spill_path_str = str(spill_path)
        except OSError as exc:
            export_err = f"{type(exc).__name__}: {exc}"
    existing_files: list[str] = []
    if isinstance(data, dict):
        raw_lfw = data.get("local_files_written")
        if isinstance(raw_lfw, list):
            for fp in raw_lfw:
                fps = str(fp or "").strip()
                if fps and fps not in existing_files:
                    existing_files.append(fps)
    local_files_written = list(existing_files)
    if spill_path_str and spill_path_str not in local_files_written:
        local_files_written.append(spill_path_str)
    spilled_now = bool(spill_path_str and spill_path_str != (existing_export_path or ""))
    export_scope = (
        "overflow_response_json"
        if spilled_now
        else (
            str(data.get("export_scope"))
            if isinstance(data, dict) and data.get("export_scope")
            else ("existing_export" if spill_path_str else "none")
        )
    )
    summary: dict[str, Any] = {
        "ok": data.get("ok", True) if isinstance(data, dict) else True,
        "truncated": True,
        "full_output_bytes": len(txt.encode("utf-8")),
        "full_output_path": spill_path_str,
        "local_files_written": local_files_written,
        "export_scope": export_scope,
        "note": (
            f"Response exceeded {max_bytes} bytes; full JSON saved to disk."
            if spill_path_str
            else (
                f"Response exceeded {max_bytes} bytes; full export failed ({export_err}), returning bounded summary."
                if export_err
                else f"Response exceeded {max_bytes} bytes; overflow file export disabled, returning bounded summary."
            )
        ),
    }
    if export_err:
        summary["export_error"] = export_err
    # Always preserve critical error & unresolved-bus metadata BEFORE data preview keys even under tight max_bytes (#585)
    priority_err_keys = (
        "error_code",
        "error",
        "remediation",
        "blocked_by_safety",
        "execution_state",
        "bus_latched_unresolved",
        "unresolved_operation",
    )
    if isinstance(data, dict):
        for ek in priority_err_keys:
            if ek in data and ek not in summary:
                ev = data[ek]
                if isinstance(ev, str) and len(ev) > 220:
                    ev = ev[:220] + "..."
                summary[ek] = ev
                if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                    if isinstance(ev, str) and len(ev) > 64:
                        summary[ek] = ev[:64] + "..."
                        if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                            del summary[ek]
                    else:
                        del summary[ek]
        omitted_keys: list[str] = []
        base_overhead = len(json_dumps(summary).encode("utf-8"))
        # Reserve room for omitted_keys metadata so final UTF-8 size strictly respects max_bytes
        budget_limit = max(0, max_bytes - min(256, max_bytes // 4))
        for k, v in data.items():
            if k in summary:
                continue
            cur_size = len(json_dumps(summary).encode("utf-8"))
            remaining_budget = budget_limit - cur_size
            if remaining_budget <= 128:
                omitted_keys.append(k)
                continue
            if isinstance(v, (str, int, float, bool)) or v is None:
                val = v if not isinstance(v, str) or len(v) <= 500 else v[:500] + "... [truncated]"
                summary[k] = val
                if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                    del summary[k]
                    omitted_keys.append(k)
            elif isinstance(v, list):
                cnt_key = f"{k}_count"
                if cnt_key in data or cnt_key in summary:
                    cnt_key = f"_{k}_truncated_count"
                prev_key = f"{k}_preview"
                if prev_key in data or prev_key in summary:
                    prev_key = f"_{k}_truncated_preview"
                summary[cnt_key] = len(v)
                preview = []
                item_budget = min(4096, max(0, budget_limit - len(json_dumps(summary).encode("utf-8"))))
                for item in v[:5]:
                    s_item = json_dumps(item)
                    if len(s_item.encode("utf-8")) <= item_budget:
                        preview.append(item)
                        item_budget -= len(s_item.encode("utf-8"))
                    else:
                        if item_budget >= 360:
                            preview.append({"_truncated_item": True, "preview": s_item[:260] + "..."})
                        break
                summary[prev_key] = preview
                if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                    del summary[prev_key]
                    if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                        del summary[cnt_key]
                        omitted_keys.append(k)
            elif isinstance(v, dict):
                s_dict = json_dumps(v)
                d_bytes = len(s_dict.encode("utf-8"))
                if d_bytes <= min(2000, remaining_budget):
                    summary[k] = v
                    if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                        del summary[k]
                        omitted_keys.append(k)
                else:
                    sum_key = f"{k}_summary"
                    if sum_key in data or sum_key in summary:
                        sum_key = f"_{k}_truncated_summary"
                    sum_obj = {
                        "ok": v.get("ok") if "ok" in v else None,
                        "keys": list(v.keys())[:20],
                        "bytes": d_bytes,
                    }
                    summary[sum_key] = sum_obj
                    if len(json_dumps(summary).encode("utf-8")) > budget_limit:
                        del summary[sum_key]
                        omitted_keys.append(k)
        if omitted_keys:
            summary["omitted_keys"] = omitted_keys[:40]
            if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                summary["omitted_keys"] = omitted_keys[:10]
                if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                    del summary["omitted_keys"]
        _ = base_overhead
    out = json_dumps(summary)
    if len(out.encode("utf-8")) <= max_bytes:
        return out
    # Pull error metadata from original `data` (not trimmed `summary`) so compact fallbacks never lose error_code/error/latch
    src_err: dict[str, Any] = {}
    if isinstance(data, dict):
        for ek in ("error_code", "error", "export_error", "execution_state", "bus_latched_unresolved"):
            if ek in data and data[ek] is not None:
                src_err[ek] = data[ek]
    if export_err and "export_error" not in src_err:
        src_err["export_error"] = export_err
    minimal: dict[str, Any] = {
        "ok": summary.get("ok", True),
        "truncated": True,
        "full_output_bytes": summary["full_output_bytes"],
        "full_output_path": summary["full_output_path"],
    }
    for ek in ("error_code", "error", "export_error", "execution_state", "bus_latched_unresolved"):
        if ek in src_err:
            ev = src_err[ek]
            if isinstance(ev, str) and len(ev) > 120:
                ev = ev[:120] + "..."
            minimal[ek] = ev
    compact = json.dumps(_sanitize_json_strict(minimal), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
    if len(compact.encode("utf-8")) <= max_bytes:
        return compact
    tiny_obj: dict[str, Any] = {"ok": summary.get("ok", True), "truncated": True}
    for ek in ("error_code", "execution_state", "bus_latched_unresolved"):
        if ek in src_err:
            tiny_obj[ek] = src_err[ek]
    if "error" in src_err:
        ev_s = str(src_err["error"])
        tiny_obj["error"] = ev_s[:64] + ("..." if len(ev_s) > 64 else "")
    if summary.get("full_output_path"):
        tiny_obj["full_output_name"] = Path(str(summary["full_output_path"])).name
    tiny = json.dumps(_sanitize_json_strict(tiny_obj), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
    if len(tiny.encode("utf-8")) <= max_bytes:
        return tiny
    if "error_code" in src_err:
        min_err = json.dumps(_sanitize_json_strict({"ok": summary.get("ok", True), "truncated": True, "error_code": src_err["error_code"]}), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
        if len(min_err.encode("utf-8")) <= max_bytes:
            return min_err
    return json.dumps(_sanitize_json_strict({"ok": summary.get("ok", True), "truncated": True}), separators=(",", ":"), allow_nan=False, default=str)


def err_response(code: str, message: str, *, remediation: str = "", extra: dict[str, Any] | None = None) -> str:
    """Always guarantees top-level `ok=False`, `error_code`, and `error` (extra can NEVER overwrite them!)."""
    payload: dict[str, Any] = {}
    if extra:
        payload.update(extra)
    payload["ok"] = False
    payload["error_code"] = code
    payload["error"] = message
    if remediation:
        payload["remediation"] = remediation
    return json_dumps(payload)

from __future__ import annotations

import json
import math
import re
import time
import uuid
from pathlib import Path
from typing import Any

from ..telemetry_completeness import assess_ediabas_telemetry_completeness

try:
    from mcp.types import ToolAnnotations
except ImportError:  # pragma: no cover
    ToolAnnotations = None  # type: ignore[misc, assignment]


def _ann(*, read_only: bool, destructive: bool = False, idempotent: bool = True, open_world: bool = False) -> Any:
    if ToolAnnotations is None:
        return None
    ann_cls: Any = ToolAnnotations
    fields = getattr(ann_cls, "model_fields", None) or {}
    if "read_only_hint" in fields:
        return ann_cls(
            read_only_hint=read_only,
            destructive_hint=destructive,
            idempotent_hint=idempotent,
            open_world_hint=open_world,
        )
    return ann_cls(
        readOnlyHint=read_only,
        destructiveHint=destructive,
        idempotentHint=idempotent,
        openWorldHint=open_world,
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

    # 1. Explicit hex binary/string fields (`F_HEX_CODE`, `F_ORT_HEX`) (#733, #40)
    for hkey in ("F_HEX_CODE", "F_ORT_HEX"):
        if hkey in row_u and row_u[hkey] not in (None, ""):
            val = row_u[hkey]
            if isinstance(val, bool):
                continue
            if isinstance(val, int):
                res = _fmt_int(val)
                if res:
                    return res
                continue
            raw = str(val).strip().upper().removeprefix("0X").replace(" ", "")
            if raw and re.fullmatch(r"[0-9A-F]+", raw):
                res = _fmt_hex(raw)
                if res:
                    return res

    # 2. Numeric / decimal `F_ORT_NR` or hex `F_ORT`
    for key in ("F_ORT_NR", "F_ORT"):
        if key not in row_u or row_u[key] in (None, ""):
            continue
        val = row_u[key]
        if isinstance(val, bool):
            continue
        if isinstance(val, int):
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


_VIN_EXTRACT_KEYS_ORDERED: tuple[str, ...] = (
    "AIF_FG_NR_LANG",
    "CPS_VIN17",
    "FGNUMMER",
    "STAT_FGNR17_WERT",
    "FGNR17",
    "VIN17",
    "FAHRGESTELLNUMMER_LANG",
    "FAHRGESTELLNUMMER",
    "FGNR",
    "FG_NR",
    "VIN",
    "FAHRGESTELL",
    "CPS_VIN7",
    "AIF_FG_NR",
    "ID_FGN",
)

_VIN17_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")
_VIN7_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{7}$")


def _is_valid_vin17_local(vin: str) -> bool:
    return bool(_VIN17_RE.fullmatch(vin)) and len(set(vin)) > 1


def normalize_ecu_vin(raw: Any) -> str:
    """Normalizes a VIN read from an ECU (handling 18-char CAS FGNR and 10-byte padded 7-char short VINs)."""
    if raw is None or isinstance(raw, bool):
        return ""
    s = str(raw).strip().upper()
    if len(s) == 18 and _is_valid_vin17_local(s[:17]):
        s = s[:17]
    if len(s) == 17 and len(set(s[:10])) == 1 and s[0] in ("0", "F", "X", "Y", "Z"):
        tail7 = s[10:]
        if _VIN7_RE.fullmatch(tail7) and len(set(tail7)) > 1:
            return tail7
    return s


def classify_vin_candidates(full_vins: list[str], short_vins: list[str]) -> dict[str, Any]:
    """Single agreement rule for VIN readings, whether from one response or gathered over several.

    `vin_conflict` means two different full VINs. `vin_suffix_conflict` means the last seven characters disagree
    (a full VIN next to a foreign short VIN, or two different short VINs). Either one leaves `best_vin` empty.
    """
    fulls = list(dict.fromkeys(full_vins))
    shorts = list(dict.fromkeys(short_vins))
    vin_conflict = len(fulls) > 1
    vin_suffix_conflict = bool(shorts) and len({v[-7:] for v in (*fulls, *shorts)}) > 1
    best_vin = ""
    if not vin_conflict and not vin_suffix_conflict:
        best_vin = next(iter((*fulls, *shorts)), "")
    return {
        "best_vin": best_vin,
        "full_vins": fulls,
        "short_vins": shorts,
        "vin_conflict": vin_conflict,
        "vin_suffix_conflict": vin_suffix_conflict,
    }


def collect_ediabas_vin_candidates(res: Any) -> dict[str, Any]:
    """Collects ALL valid 17-char and 7-char VIN candidates across all EDIABAS result sets/rows (#41).

    Never stops on the first placeholder or first valid full VIN: inspects every matching row/key and applies
    `classify_vin_candidates`. `verified_vin` is the full VIN only when nothing disagrees with it and the worker
    delivered the whole response; a lost result set could have held a contradicting VIN. `best_vin` is just an observation.
    """
    empty_out: dict[str, Any] = {
        **classify_vin_candidates([], []),
        "verified_vin": "",
        "read_complete": False,
        "read_loss_reason": "",
        "candidates": [],
    }
    if not isinstance(res, dict) or res.get("ok") is False or (res.get("ok") is None and res.get("error")):
        return empty_out
    sets = res.get("sets")
    rows = sets if isinstance(sets, list) else []
    full_vins: list[str] = []
    short_vins: list[str] = []
    candidates: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    def _record_raw(rk: str, raw_val: Any) -> None:
        cand = normalize_ecu_vin(raw_val)
        if not cand or len(set(cand)) <= 1:
            return
        if _is_valid_vin17_local(cand):
            if cand not in full_vins:
                full_vins.append(cand)
            pair = (rk, cand)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                candidates.append({"key": rk, "value": cand, "kind": "full_17"})
        elif _VIN7_RE.fullmatch(cand) and not (set(cand) <= set("0FXY")):
            if cand not in short_vins:
                short_vins.append(cand)
            pair = (rk, cand)
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                candidates.append({"key": rk, "value": cand, "kind": "short_7"})

    # Pass 1: exact key matches in priority order across ALL sets/rows
    for vk in _VIN_EXTRACT_KEYS_ORDERED:
        vku = vk.upper()
        for row in rows:
            if not isinstance(row, dict):
                continue
            for rk, rv in row.items():
                if str(rk).upper() == vku and rv not in (None, ""):
                    _record_raw(str(rk), rv)

    # Pass 2: safe substring matches across ALL sets/rows (excluding metadata noise)
    for vk in _VIN_EXTRACT_KEYS_ORDERED:
        vku = vk.upper()
        for row in rows:
            if not isinstance(row, dict):
                continue
            for rk, rv in row.items():
                rku = str(rk).upper()
                if rku == vku or rku.startswith("_") or rku.endswith(("_STATUS", "_TEXT", "_EINH", "_INFO", "_UNIT", "_BEZ", "_NAME")):
                    continue
                if vku in rku and rv not in (None, ""):
                    _record_raw(str(rk), rv)

    out = classify_vin_candidates(full_vins, short_vins)
    assessment = assess_ediabas_telemetry_completeness(res)
    out["verified_vin"] = out["best_vin"] if assessment.trusted and len(out["best_vin"]) == 17 else ""
    out["read_complete"] = assessment.trusted
    out["read_loss_reason"] = assessment.reason
    out["candidates"] = candidates
    return out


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


def _unit_scale_to_kmh(row: dict[str, Any], key: str) -> float | None:
    """Treat absent units as native km/h, reject incompatible explicit units."""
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
    return 1.0 if raw_unit in ("km/h", "kmh", "kph", "km/std", "km/hrs", "kmph") else None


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
    from ..telemetry_completeness import assess_ediabas_telemetry_completeness

    assessment = assess_ediabas_telemetry_completeness(job_res)
    hints_u = tuple(h.upper() for h in key_hints)
    is_speed_hint = any(
        tok in h for h in hints_u for tok in ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW")
    )
    if not assessment.trusted and not allow_partial:
        if not (assessment.has_data_loss and is_speed_hint):
            return None
    invalid_channel = False
    all_vals: list[float] = []
    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_META_SUFFIXES) or not any(h in ku for h in hints_u):
                continue
            if is_speed_hint and re.search(r"(?:^|_)(?:STATUS|STATE|ID|TARGET|SOLL|FLAG|VALID|MAX|MIN|INDEX|ERROR|LIMIT)(?:_|$)", ku):
                continue
            num = None if isinstance(v, bool) else parse_finite_float(v)
            scale = _unit_scale_to_kmh(row, str(k)) if is_speed_hint else 1.0
            if num is None or scale is None or not math.isfinite(num * scale):
                invalid_channel = True
                continue
            if is_speed_hint and num == 0 and not re.fullmatch(
                r"(?:STAT_)?(?:DSC_)?(?:VEHICLE_|VEH_|WHEEL_|RAD_?)?(?:GESCHWINDIGKEIT|SPEED|V_RAD|RAD_GESCHW)"
                r"(?:_RAD)?(?:_(?:VL|VR|HL|HR|FL|FR|RL|RR|FZG))?(?:_(?:WERT|VAL|VALUE))?", ku
            ):
                continue
            all_vals.append(abs(num) * scale)
    if all_vals:
        max_val = max(all_vals)
        if (invalid_channel and is_speed_hint) or (not assessment.trusted and not allow_partial):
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
    data_export_path: str = "",
    data_export_field: str = "",
    export_scope: str = "",
) -> str:
    """Serializes to JSON and enforces UTF-8 max_bytes (spilling to exports_dir only when enabled) (#46, #47).

    - Always enforces `max_bytes` even when `exports_dir is None` (`exports_dir=None` disables spill writes, NOT size limiting).
    - Reserves UTF-8 budget for critical operation/session-close/bus-latch flags BEFORE paths or previews, and raises
      `ValueError` if `max_bytes` is too small to preserve them.
    - Distinguishes data export files (`data_export_path` / `report_json_path` / `samples_export_path` + `export_scope`)
      from complete MCP response copies (`full_output_path`).
    """
    if int(max_bytes) < 64:
        raise ValueError(f"max_bytes must be >= 64 to fit minimal JSON envelope, got {max_bytes}")
    txt = json_dumps(data)
    txt_bytes = len(txt.encode("utf-8"))
    if txt_bytes <= max_bytes:
        return txt

    # Reserve UTF-8 budget for critical operation / session-close / bus-latch flags BEFORE paths & previews (#46)
    critical_state_keys = (
        "session_close_unresolved",
        "bus_latch_persist_failed",
        "do_not_retry_vehicle_operation",
        "bus_latched_unresolved",
        "execution_state",
        "error_code",
    )
    ok_val = data.get("ok", True) if isinstance(data, dict) else True
    reserved_core: dict[str, Any] = {"ok": ok_val, "truncated": True}
    if isinstance(data, dict):
        for ck in critical_state_keys:
            if ck in data and data[ck] is not None:
                reserved_core[ck] = data[ck]
    core_json = json.dumps(
        _sanitize_json_strict(reserved_core),
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
        default=str,
    )
    core_bytes = len(core_json.encode("utf-8"))
    if core_bytes > max_bytes:
        raise ValueError(
            f"max_bytes ({max_bytes}) is too small to preserve critical response state "
            f"({core_bytes} UTF-8 bytes required for {sorted(reserved_core.keys())})"
        )

    eff_data_export_path = str(data_export_path or "").strip()
    eff_data_export_field = str(data_export_field or "data_export_path").strip() or "data_export_path"
    spill_path_str = str(existing_export_path or "").strip()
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
    if eff_data_export_path and eff_data_export_path not in local_files_written:
        local_files_written.append(eff_data_export_path)

    spilled_now = bool(spill_path_str and spill_path_str != str(existing_export_path or "").strip())
    eff_export_scope = (
        "overflow_response_json"
        if spilled_now
        else (
            str(export_scope).strip()
            if str(export_scope or "").strip()
            else (
                str(data.get("export_scope")).strip()
                if isinstance(data, dict) and str(data.get("export_scope") or "").strip()
                else (
                    "full_response_json"
                    if spill_path_str
                    else ("data_export_json" if eff_data_export_path else "none")
                )
            )
        )
    )
    if spill_path_str:
        note_text = f"Response exceeded {max_bytes} bytes; full MCP response JSON saved to disk."
    elif eff_data_export_path:
        note_text = (
            f"Response exceeded {max_bytes} bytes; data export ({eff_export_scope}) is at '{eff_data_export_field}' "
            "(not a full MCP response copy); final warnings and status are preserved in this bounded summary."
        )
    elif export_err:
        note_text = f"Response exceeded {max_bytes} bytes; full export failed ({export_err}), returning bounded summary."
    else:
        note_text = f"Response exceeded {max_bytes} bytes; overflow file export disabled, returning bounded summary."

    summary: dict[str, Any] = {
        **reserved_core,
        "full_output_bytes": txt_bytes,
        "full_output_path": spill_path_str,
        **({eff_data_export_field: eff_data_export_path} if eff_data_export_path else {}),
        "local_files_written": local_files_written,
        "export_scope": eff_export_scope,
        "note": note_text,
    }
    if export_err:
        summary["export_error"] = export_err
    # Always preserve critical error, unresolved-bus, session_close, and final warning metadata BEFORE data preview keys (#585, #39, #46, #47)
    priority_err_keys = (
        "session_close_unresolved",
        "bus_latch_persist_failed",
        "do_not_retry_vehicle_operation",
        "bus_latched_unresolved",
        "execution_state",
        "error_code",
        "session_close_warning",
        "bus_latch_error",
        "error",
        "remediation",
        "blocked_by_safety",
        "unresolved_operation",
        "session_close",
        "export_md_error",
        "audit_warning",
        "warnings",
    )
    if isinstance(data, dict):
        for ek in priority_err_keys:
            if ek in data and ek not in summary:
                ev = data[ek]
                if ek == "session_close" and isinstance(ev, dict):
                    ev_compact: dict[str, Any] = {}
                    for sc_k in ("ok", "released", "not_running", "skipped", "reason", "execution_state", "bus_latched_unresolved", "error_code", "error"):
                        if sc_k in ev:
                            sc_v = ev[sc_k]
                            if isinstance(sc_v, str) and len(sc_v) > 220:
                                sc_v = sc_v[:220] + "..."
                            ev_compact[sc_k] = sc_v
                    summary[ek] = ev
                    if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                        summary[ek] = ev_compact
                        if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                            if isinstance(ev_compact.get("error"), str) and len(ev_compact["error"]) > 64:
                                ev_compact["error"] = ev_compact["error"][:64] + "..."
                            summary[ek] = ev_compact
                            if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                                del summary[ek]
                    continue
                if ek == "warnings" and isinstance(ev, list):
                    trimmed_w = [
                        (str(w)[:220] + "...") if len(str(w)) > 220 else w
                        for w in ev[:10]
                    ]
                    summary[ek] = trimmed_w
                    if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                        summary[ek] = [
                            (str(w)[:80] + "...") if len(str(w)) > 80 else w
                            for w in ev[:3]
                        ]
                        if len(json_dumps(summary).encode("utf-8")) > max_bytes:
                            del summary[ek]
                    continue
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

    # Compact fallback cascade: ALWAYS starts from `reserved_core` so critical flags are NEVER dropped (#46)
    def _try_add(base: dict[str, Any], key: str, val: Any) -> None:
        if key in base or val in (None, ""):
            return
        cand = {**base, key: val}
        s = json.dumps(_sanitize_json_strict(cand), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)
        if len(s.encode("utf-8")) <= max_bytes:
            base[key] = val

    compact_obj: dict[str, Any] = dict(reserved_core)
    if isinstance(data, dict):
        for ek in ("session_close_warning", "bus_latch_error", "error", "export_md_error", "audit_warning"):
            if ek in data and data[ek] not in (None, ""):
                sv = str(data[ek])
                _try_add(compact_obj, ek, sv[:120] + "..." if len(sv) > 120 else sv)
                if ek not in compact_obj:
                    _try_add(compact_obj, ek, sv[:48] + "..." if len(sv) > 48 else sv)
        if isinstance(data.get("warnings"), list) and data["warnings"]:
            w_first = [str(w)[:80] + ("..." if len(str(w)) > 80 else "") for w in data["warnings"][:3]]
            _try_add(compact_obj, "warnings", w_first)
    if export_err:
        _try_add(compact_obj, "export_error", export_err[:120] + ("..." if len(export_err) > 120 else ""))
    _try_add(compact_obj, "full_output_bytes", txt_bytes)
    _try_add(compact_obj, "export_scope", eff_export_scope)
    if spill_path_str:
        _try_add(compact_obj, "full_output_path", spill_path_str)
        if "full_output_path" not in compact_obj:
            _try_add(compact_obj, "full_output_name", Path(spill_path_str).name)
    if eff_data_export_path:
        _try_add(compact_obj, eff_data_export_field, eff_data_export_path)
        if eff_data_export_field not in compact_obj:
            _try_add(compact_obj, f"{eff_data_export_field}_name", Path(eff_data_export_path).name)
    return json.dumps(_sanitize_json_strict(compact_obj), separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)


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

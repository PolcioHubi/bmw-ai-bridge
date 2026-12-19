from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[attr-defined, no-redef]

from .arbiter import BusOwner, UnresolvedExecutionError, VehicleBusArbiter
from .diagnostics import (
    AuditVerdictBuilder,
    expand_powertrain_groups,
    extract_unparsed_fault_fields,
    is_ecu_not_fitted_response as _is_ecu_not_fitted_response,
)
from .bmw_dictionaries import (
    FSC_DESCRIPTIONS,
    SFA_TOKEN_DESCRIPTIONS,
    _extract_ecu_basevariant,
    _extract_ecu_diag_from_element,
    describe_svt_xml,
    edit_svt_xml,
    enrich_fsc_output,
    enrich_sfa_output,
    lookup_ecu_description,
    lookup_fsc_description,
    lookup_sfa_description,
)
from .cheatsheets import (
    CheatsheetCatalog,
    merge_cheatsheet_entries,
    normalize_did_hex as _normalize_cs_did_hex,
    patches_from_diff_ncd,
    validate_and_enrich_patches_with_caf,
    verify_cheatsheet_cafd_match,
)
from .clients.esys_client import (
    ALLOWED_BATCH_COMMANDS,
    ESYS_BATCH_CATALOG,
    FLASH_BATCH_COMMANDS,
    NO_CONNECTION_FLAG_COMMANDS,
    READ_ONLY_BATCH_COMMANDS,
    SAFE_AUX_PARAM_FLAGS,
    SECURITY_LIFECYCLE_BATCH_COMMANDS,
    SERVER_BATCH_COMMANDS,
    extract_cafd_id_from_name,
    format_esys_ncd_filename,
    is_nhtsa_valid_vin,
    is_valid_esys_ncd_filename,
    normalize_gateway_url,
    parse_cafd_sgbmid,
    resolve_installed_esys_project,
)
from .clients.ista_client import (
    _DCAN_INTERFACES,
    normalize_com_port,
    select_dcan_com_port,
)
from .config import BridgeConfig, load_config
from .doctor import run_doctor, run_setup
from .mcp_helpers import (
    FLASH_VEHICLE_ANN,
    MUTATING_VEHICLE_ANN,
    RO_LIVE_ANN,
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    classify_test_automation_config,
    err_response,
    extract_first_value,
    extract_max_numeric_value,
    extract_numeric_value,
    is_ediabas_job_mutating,
    json_bounded,
    json_dumps,
    parse_dtc_hex,
    safe_filename_slug,
    set_tool_observer,
    unique_tag,
    validate_test_automation_target_binding,
)
from .mcp_resources_prompts import register_resources_and_prompts
from .ui_events import McpUiEventBus
from .opencafdmap import (
    OpenCafdMapStore,
    _parse_strict_bool as _ocm_parse_strict_bool,
    is_trimmed_name as _ocm_is_trimmed_name,
    is_trimmed_option_name as _ocm_is_trimmed_opt,
    norm_did_addr as _ocm_norm_did,
    norm_mask_bin as _ocm_norm_mask_bin,
)
from .orchestrator import (
    ExecutionOrchestrator,
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _detect_unresolved_execution,
    extract_series_from_fa as _extract_series_from_fa,
)
from .presets import (
    ALL_SERVICE_PROCEDURES,
    ALL_TELEMETRY_PRESETS,
    F48_CODING_PRESETS,
    F48_ECU_MAP,
    F48_UKL2_GROUPS,
    F48_UKL2_PRGS,
    UNIVERSAL_SCAN_GROUPS,
    resolve_bmw_platform,
)
from .safety import (
    OperationRisk,
    _extract_sgbd_stem,
    extract_cafd_id_and_version,
    extract_fa_xml_vin,
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    fa_vins_match_target,
    is_dme_sgbd,
    is_valid_sgbd_name,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
    svt_vins_match_target,
    validate_fa_svt_vin_binding,
    validate_fa_xml_restore_content,
    validate_svt_xml_restore_content,
)

# Backward-compatible helper aliases
_is_ediabas_job_mutating = is_ediabas_job_mutating
_extract_first_value = extract_first_value
_extract_numeric_value = extract_numeric_value
_json = json_dumps

# Universal engine group keys (ICE, dual-DME V8/V12, E-series, Motorrad, i3 REx, generic DME/DDE addresses)
_ENGINE_GROUP_KEYS = ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013")

# Full 17-char VIN result keys checked BEFORE 7-char short VIN keys (e.g. cas.prg AIF_LESEN returns BOTH AIF_FG_NR_LANG and AIF_FG_NR,
# and cas.prg STATUS_FAHRGESTELLNUMMER returns FGNUMMER!).
_VIN_EXTRACT_KEYS_ORDERED = (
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


def _extract_ecu_vin_from_result(res: Any) -> str:
    """Extracts the best normalized VIN from an EDIABAS result, strictly preferring a valid 17-char VIN over 7-char serials."""
    if not isinstance(res, dict) or res.get("ok") is False or (res.get("ok") is None and res.get("error")):
        return ""
    short_fallback = ""
    sets = res.get("sets")
    rows = sets if isinstance(sets, list) else []
    for vk in _VIN_EXTRACT_KEYS_ORDERED:
        vku = vk.upper()
        matched_vals: list[Any] = []
        # Exact key match first across all sets, then safe suffix/prefix match excluding _STATUS/_TEXT/_EINH/_INFO noise
        for row in rows:
            if not isinstance(row, dict):
                continue
            for rk, rv in row.items():
                rku = str(rk).upper()
                if rku == vku and rv not in (None, ""):
                    matched_vals.append(rv)
        if not matched_vals:
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for rk, rv in row.items():
                    rku = str(rk).upper()
                    if rku.startswith("_") or rku.endswith(("_STATUS", "_TEXT", "_EINH", "_INFO", "_UNIT", "_BEZ", "_NAME")):
                        continue
                    if vku in rku and rv not in (None, ""):
                        matched_vals.append(rv)
        for raw_val in matched_vals:
            cand = _normalize_ecu_vin(raw_val)
            if not cand or len(set(cand)) <= 1:
                continue
            if is_valid_vin(cand):
                return cand
            if (
                len(cand) == 7
                and re.fullmatch(r"[A-HJ-NPR-Z0-9]{7}", cand)
                and not (set(cand) <= set("0FXY"))
                and not short_fallback
            ):
                short_fallback = cand
    return short_fallback


def _interface_family_3way(iface: str) -> str:
    u = (iface or "").strip().upper()
    if not u:
        return ""
    if u in _DCAN_INTERFACES:
        return "dcan"
    if u.startswith("ICOM"):
        return "icom"
    return "enet"


def _is_hard_ediabas_init_error(res: Any) -> bool:
    """Returns True when an EDIABAS job failed due to transport/interface init failure (no point probing 30 more ECUs)."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    ec = res.get("error_code")
    if ec == 37:
        return True
    err = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    return any(
        tok in err
        for tok in (
            "UNSUPPORTED EDIABAS INTERFACE",
            "STD:OBD (D-CAN) IS NOT INCLUDED",
            "IFH-0018",
            "IFH-0019",
            "IFH-0020",
            "IFH-0027",
            "IFH-0035",
            "IFH-0036",
        )
    )


def _normalize_ecu_vin(raw: Any) -> str:
    """Normalizes a VIN read from an ECU (handling 18-char CAS FGNR and 10-byte padded 7-char short VINs)."""
    if raw is None:
        return ""
    s = str(raw).strip().upper()
    if len(s) == 18 and is_valid_vin(s[:17]):
        s = s[:17]
    if len(s) == 17 and len(set(s[:10])) == 1 and s[0] in ("0", "F", "X", "Y", "Z"):
        return s[10:]
    return s


_VOLTAGE_KL30_PRIMARY_HINTS = (
    "KLEMME_30",
    "KLEMME30",
    "KL_30",
    "KL30",
    "KLEMMENSPANNUNG",
    "U_BATT",
    "UBATT",
    "VBATT",
    "V_BATT",
    "BATTERIESPANNUNG",
    "SPANNUNG_BATTERIE",
    "BATT_SPANNUNG",
    "BORDNETZSPANNUNG",
    "VERSORGUNGSSPANNUNG",
    "IBS_SPANNUNG",
    "SPANNUNG_IBS",
)
_VOLTAGE_GENERIC_EXACT_KEYS = frozenset({
    "STAT_SPANNUNG_WERT",
    "SPANNUNG_WERT",
    "STAT_SPANNUNG",
    "SPANNUNG",
    "U_KL30",
    "U_KL30_WERT",
    "STAT_U_KL30_WERT",
    "STAT_VERSORGUNG_WERT",
    "STAT_KLEMMENSPANNUNG_WERT",
})
_VOLTAGE_EXCLUDE_TOKEN_RE = re.compile(
    r"(?:^|_)(?:SENSOR|SONDE|LAMBDA|KL15|KL_15|KLEMME_15|KLEMME15|KLR|KL_R|KLEMME_R|"
    r"KL50|KL_50|KLEMME_50|KL58|KL_58|KLEMME_58|SOLL|TARGET|DIFF|OFFSET|MIN|MAX|"
    r"GRENZ|SCHWELLE|ZELLE|CELL|HV|HOCHVOLT|REF|DIAGNOSE|TEST|AKTOR|PWM|5V|3V3)(?:_|$)"
)
_VOLTAGE_SECONDARY_KL30_RE = re.compile(r"(?:^|_)(?:KL30[BF]|KLEMME_30[BF])(?:_|$)")
_VOLTAGE_META_SUFFIXES = ("_EINH", "_UNIT", "_TEXT", "_INFO", "_NAME", "_BEZ", "_ID", "_VERSION")


def _scale_voltage_candidate(ku: str, val: float, upper_row: dict[str, Any]) -> float | None:
    """Converts a candidate numeric voltage reading to Volts using its own `_EINH`/`_UNIT` metadata."""
    stem = ku[:-5] if ku.endswith("_WERT") else ku
    raw_unit: Any = None
    # Strictly prefer exact stem-paired unit metadata so a neighboring sensor's mV unit never poisons KL30!
    for cand_uk in (f"{stem}_EINH", f"{stem}_UNIT", f"{ku}_EINH", f"{ku}_UNIT"):
        if cand_uk in upper_row and upper_row[cand_uk] not in (None, ""):
            raw_unit = upper_row[cand_uk]
            break
    if raw_unit is None:
        for generic_uk in ("EINH", "UNIT"):
            if generic_uk in upper_row and upper_row[generic_uk] not in (None, ""):
                raw_unit = upper_row[generic_uk]
                break

    if raw_unit is not None:
        u = re.sub(r"\s+", "", str(raw_unit).strip().lower()).replace(",", ".")
        if u:
            if u in ("mv", "millivolt", "millivolts"):
                return round(val / 1000.0, 3)
            if u in ("100mv", "0.1v", "dv", "decivolt", "decivolts", "1/10v"):
                return round(val / 10.0, 2)
            if u in ("10mv", "0.01v", "cv", "centivolt", "centivolts", "1/100v"):
                return round(val / 100.0, 2)
            if u in ("v", "volt", "volts"):
                return round(val, 2)
            # Explicit non-voltage unit (e.g. %, A, Ohm) — fail-closed
            return None

    # Unit-less fallback heuristics (only when ECU omitted _EINH/_UNIT)
    if val >= 1000.0:
        return round(val / 1000.0, 2)
    if 60.0 <= val <= 200.0:
        return round(val / 10.0, 2)
    if 200.0 < val < 1000.0:
        return round(val / 1000.0, 3)
    return round(val, 2)


def _extract_voltage_v(job_res: dict[str, Any]) -> float | None:
    """Extracts battery/KL30 voltage in Volts with strict KL30/UBATT priority and `_EINH`/`_UNIT` scaling.

    Prevents:
    - arbitrary `STAT_SPANNUNG_*` fields (e.g. `STAT_SPANNUNG_SENSOR_WERT`, `STAT_SPANNUNG_KL15_WERT`) beating KL30/UBATT
    - mis-scaling `0.1 V` steps (e.g. raw `132` -> `13.2 V`, never `0.13 V`)
    - mistaking dead `mV` readings (e.g. raw `13` with `_EINH='mV'` -> `0.013 V`, never `13.0 V`).
    """
    if not isinstance(job_res, dict) or not job_res.get("ok"):
        return None

    # Each candidate: (priority_tuple, scaled_volts) — lower priority_tuple wins
    best_rank: tuple[int, int, int, int] | None = None
    best_volts: float | None = None

    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        upper_row = {str(k).upper(): v for k, v in row.items()}
        for ku, v in upper_row.items():
            if ku.endswith(_VOLTAGE_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            if _VOLTAGE_EXCLUDE_TOKEN_RE.search(ku):
                continue

            tier: int | None = None
            sub_tier = 0
            if any(h in ku for h in _VOLTAGE_KL30_PRIMARY_HINTS):
                tier = 0
                sub_tier = 1 if _VOLTAGE_SECONDARY_KL30_RE.search(ku) else 0
            elif ku in _VOLTAGE_GENERIC_EXACT_KEYS:
                tier = 1
            else:
                continue

            if isinstance(v, (int, float)):
                num = float(v)
            else:
                s = str(v).strip().replace(",", ".")
                if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
                    continue
                num = float(s)
            if not math.isfinite(num):
                continue

            scaled = _scale_voltage_candidate(ku, num, upper_row)
            if scaled is None:
                continue
            # Within the same KL30/UBATT tier, prefer explicit *_WERT and positive (>0V) channels over unused 0V lines
            rank = (tier, sub_tier, 0 if scaled > 0.0 else 1, 0 if ku.endswith("_WERT") else 1)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_volts = scaled

    return best_volts


_RPM_PRIMARY_HINTS = (
    "MOTORDREHZAHL",
    "MOTOR_DREHZAHL",
    "KURBELWELLE_DREHZAHL",
    "ENGINE_RPM",
    "ENGINE_SPEED",
    "N_MOT",
    "NMOT",
    "INMOT",
)
_RPM_GENERIC_EXACT_KEYS = frozenset({
    "STAT_DREHZAHL_WERT",
    "DREHZAHL_WERT",
    "STAT_DREHZAHL",
    "DREHZAHL",
    "STAT_RPM_WERT",
    "RPM_WERT",
    "STAT_RPM",
    "RPM",
    "STAT_IST_DREHZAHL_WERT",
    "STAT_DREHZAHL_IST_WERT",
    "IST_DREHZAHL_WERT",
    "DREHZAHL_IST_WERT",
})
_RPM_EXCLUDE_TOKEN_RE = re.compile(
    r"(?:^|_)(?:SOLL|TARGET|WUNSCH|ANFORDERUNG|MIN|MAX|GRENZ|SCHWELLE|DIFF|OFFSET|"
    r"LUEFTER|FAN|PUMPE|PUMP|TURBO|LADER|RAD|WHEEL|GETRIEBE|ABTRIEB|ANTRIEB|"
    r"KLIMA|KOMPRESSOR|GENERATOR|LICHTMASCHINE|VERDACHT|FEHLER|ERSATZ)(?:_|$)"
)


def _extract_engine_rpm(job_res: dict[str, Any]) -> float | None:
    """Extracts actual engine RPM while rejecting target/setpoint (`SOLL`) and accessory speeds (fan/turbo/wheel).

    Fail-safe for SafetyGate: never returns a false 0 RPM from `STAT_SOLL_DREHZAHL_WERT`, and if allowed
    actual-RPM fields contradict each other (one reads 0 while another reads > 0 across tiers), returns
    None (unknown) so `engine_off` never passes on contradictory telemetry (#156).
    """
    if not isinstance(job_res, dict) or not job_res.get("ok"):
        return None

    all_vals: list[float] = []
    best_tier: int | None = None
    tier_vals: list[float] = []

    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_VOLTAGE_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            if _RPM_EXCLUDE_TOKEN_RE.search(ku):
                continue

            if any(h in ku for h in _RPM_PRIMARY_HINTS):
                tier = 0
            elif ku in _RPM_GENERIC_EXACT_KEYS:
                tier = 1
            else:
                continue

            if isinstance(v, (int, float)):
                num = float(v)
            else:
                s = str(v).strip().replace(",", ".")
                if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
                    continue
                num = float(s)
            if not math.isfinite(num):
                continue
            # Fail closed on negative RPM fault sentinels (e.g. -1, -32768) so they can never be masked as 0.0 RPM!
            if num < 0.0:
                return None

            all_vals.append(num)
            if best_tier is None or tier < best_tier:
                best_tier = tier
                tier_vals = [num]
            elif tier == best_tier:
                tier_vals.append(num)

    if not tier_vals:
        return None
    has_zero = any(abs(x) <= 0.5 for x in all_vals)
    has_running = any(x > 0.5 for x in all_vals)
    if has_zero and has_running:
        return None
    return max(tier_vals)


_CONFIG_TEXT_SUFFIXES = {".properties", ".config", ".cfg", ".conf", ".ini", ".txt", ""}


def _unescape_java_prop(s: str) -> str:
    """Unescapes Java Properties escape sequences (\\t, \\n, \\r, \\f, \\uXXXX, \\:, \\=, \\\\, etc.)."""
    out: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "t":
                out.append("\t")
                i += 2
            elif nxt == "n":
                out.append("\n")
                i += 2
            elif nxt == "r":
                out.append("\r")
                i += 2
            elif nxt == "f":
                out.append("\f")
                i += 2
            elif nxt == "u" and i + 6 <= n and re.fullmatch(r"[0-9a-fA-F]{4}", s[i + 2 : i + 6]):
                out.append(chr(int(s[i + 2 : i + 6], 16)))
                i += 6
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _iter_java_prop_kvs(text: str) -> list[tuple[str, str]]:
    """Parses Java Properties text matching java.util.Properties.load (line continuations, = / : / whitespace delimiters, escapes)."""
    logical_lines: list[str] = []
    buf = ""
    # java.util.Properties.load treats ONLY \r\n, \n, \r as line terminators (NOT \f, which is a key/value whitespace delimiter!)
    for raw_line in re.split(r"\r\n|\n|\r", text):
        part = raw_line.lstrip(" \t\f")
        if not buf and (not part or part[0] in ("#", "!")):
            continue
        # Count trailing backslashes to detect logical-line continuation
        bs = 0
        idx = len(part) - 1
        while idx >= 0 and part[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 1:
            buf += part[:-1]
            continue
        logical_lines.append(buf + part)
        buf = ""
    if buf:
        logical_lines.append(buf)

    pairs: list[tuple[str, str]] = []
    for line in logical_lines:
        kv = _split_java_prop_kv(line)
        if kv is not None:
            pairs.append(kv)
    return pairs


def _split_java_prop_kv(line: str) -> tuple[str, str] | None:
    """Splits a logical Java Properties line on first unescaped '=', ':', or whitespace (' ', '\\t', '\\f') and unescapes key/value."""
    st = line.lstrip(" \t\f")
    if not st or st.startswith(("#", "!")):
        return None
    n = len(st)
    i = 0
    escaped = False
    while i < n:
        ch = st[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch in ("=", ":", " ", "\t", "\f"):
            break
        i += 1
    raw_k = st[:i]
    j = i
    # Skip whitespace before optional '=' or ':' delimiter, then skip whitespace after delimiter
    while j < n and st[j] in (" ", "\t", "\f"):
        j += 1
    if j < n and st[j] in ("=", ":"):
        j += 1
        while j < n and st[j] in (" ", "\t", "\f"):
            j += 1
    raw_v = st[j:]
    k = _unescape_java_prop(raw_k).strip()
    v = _unescape_java_prop(raw_v).strip()
    if not k:
        return None
    return k, v


def _is_esys_config_candidate(p: Path, *, inspect_all_text: bool = False) -> bool:
    if not p.is_file():
        return False
    suf = p.suffix.lower()
    if suf in _CONFIG_TEXT_SUFFIXES:
        return True
    # Java java.util.Properties.load() ignores filename extensions -> when inspect_all_text=True,
    # NEVER skip files just because they end in .xml / .bin / etc.!
    if inspect_all_text:
        return True
    return False


def _is_esys_config_file(p: Path, *, inspect_all_text: bool = False) -> bool:
    if not _is_esys_config_candidate(p, inspect_all_text=inspect_all_text):
        return False
    try:
        size = p.stat().st_size
    except OSError:
        return False
    if size <= 0 or size > 2 * 1024 * 1024:
        return False
    return True


def _resolve_existing_path_candidates(raw: str, *base_dirs: Path | None) -> Path | None:
    """Resolves a path token matching E-Sys runtime CWD semantics: relative paths check base_dirs (e.g. esys_home) FIRST before process CWD."""
    try:
        p = Path(raw)
        if p.is_absolute():
            return p if p.exists() else None
        # Relative path: check explicit base_dirs (esys_home / config parent) FIRST so validation ALWAYS inspects
        # the exact same file that E-Sys (cwd=esys_home) will open, never shadowed by MCP process CWD!
        for bd in base_dirs:
            if bd is not None:
                cand = bd / p
                if cand.exists():
                    return cand
        if p.exists():
            return p
    except OSError:
        return None
    return None


_BATCH_OUTPUT_FLAGS = frozenset({"-out", "-file", "-dir", "-trace", "-log"})


def _collect_existing_artifact_paths(
    tokens: list[str],
    *,
    inspect_all_text: bool = False,
    base_dir: Path | None = None,
    extra_base_dirs: tuple[Path | None, ...] = (),
    cmd_lower: str = "",
) -> dict[str, str]:
    """Extracts existing input file/directory paths from CLI argument lists (skipping output flags so outputs are never snapshotted into ephemeral stage dirs)."""
    out: dict[str, str] = {}
    search_bases = (base_dir, *extra_base_dirs)
    skip_next = False
    for idx, tok in enumerate(tokens):
        s = str(tok or "").strip()
        if skip_next:
            skip_next = False
            continue
        if idx == 0 and cmd_lower == "-setlogpath":
            continue
        if s.lower() in _BATCH_OUTPUT_FLAGS:
            skip_next = True
            continue
        if not s or s.startswith("-"):
            continue
        p = _resolve_existing_path_candidates(s, *search_bases)
        if p is not None:
            out[f"arg_path_{idx}"] = str(p)
            if _is_esys_config_file(p, inspect_all_text=inspect_all_text):
                try:
                    for ln_idx, (_, raw_v) in enumerate(_iter_java_prop_kvs(p.read_bytes().decode("latin-1"))):
                        for sub_idx, part in enumerate(raw_v.split(";")):
                            pv = part.strip()
                            if not pv or pv.startswith(("tcp://", "http://", "https://")):
                                continue
                            sub_p = _resolve_existing_path_candidates(pv, p.parent, *search_bases)
                            if sub_p is not None:
                                out[f"prop_{idx}_{ln_idx}_{sub_idx}"] = str(sub_p)
                except OSError:
                    pass
    return out


def _escape_java_prop_str(s: str, *, is_key: bool = False) -> str:
    """Escapes a string safely for java.util.Properties.load() (backslashes, whitespace/controls, non-ASCII)."""
    out: list[str] = []
    for idx, ch in enumerate(s):
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\f":
            out.append("\\f")
        elif is_key and ch in ("=", ":", " ", "#", "!"):
            out.append("\\" + ch)
        elif not is_key and idx == 0 and ch == " ":
            out.append("\\ ")
        elif ord(ch) < 0x20 or ord(ch) > 0x7E:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _count_trailing_backslashes(line: str) -> int:
    n = 0
    for ch in reversed(line):
        if ch == "\\":
            n += 1
        else:
            break
    return n


def _rewrite_snapshotted_properties_files(
    snap_tokens: list[str],
    path_map: dict[str, str],
    *,
    inspect_all_text: bool = False,
    base_dirs: tuple[Path | None, ...] = (),
) -> None:
    """Rewrites nested file path values inside snapshotted .properties copies to point at their verified snapshot copies (closes nested TOCTOU).

    Properly handles Java .properties backslash continuation lines, resolves relative nested paths against the ORIGINAL
    .properties parent directory (via inverse path_map), and escapes backslashes/controls on keys AND all value parts.
    """
    if not path_map:
        return
    # Map snapshotted resolved path -> original Path (so relative nested paths resolve against original parent dir!)
    snap_to_orig: dict[str, Path] = {}
    resolved_path_map: dict[str, str] = {}
    for orig_k, snap_v in path_map.items():
        if not orig_k or not snap_v:
            continue
        try:
            s_res = str(Path(snap_v).resolve())
            snap_to_orig[s_res] = Path(orig_k)
        except OSError:
            pass
        resolved_path_map[orig_k] = snap_v
        try:
            resolved_path_map[str(Path(orig_k).resolve())] = snap_v
        except OSError:
            pass
    for tok in snap_tokens:
        s = str(tok or "").strip()
        if not s or s.startswith("-"):
            continue
        p = Path(s)
        try:
            p_res = str(p.resolve())
            if not p.is_file() or p_res not in snap_to_orig:
                continue
        except OSError:
            continue
        if not _is_esys_config_file(p, inspect_all_text=inspect_all_text):
            continue
        orig_prop_parent = snap_to_orig[p_res].parent
        try:
            raw_prop_text = p.read_bytes().decode("latin-1")
            raw_lines = [m.group(0) for m in re.finditer(r"[^\r\n]+(?:\r\n|\n|\r)?|(?:\r\n|\n|\r)", raw_prop_text)]
        except OSError:
            continue

        # Group physical lines into logical Java .properties entries (matching java.util.Properties.load:
        # split ONLY on \r\n|\n|\r, NEVER continue comment '#'/'!' or blank lines on trailing '\')
        logical_entries: list[tuple[list[str], str]] = []
        i_ln = 0
        while i_ln < len(raw_lines):
            chunk = [raw_lines[i_ln]]
            stripped_body = raw_lines[i_ln].rstrip("\r\n")
            first_non_ws = stripped_body.lstrip(" \t\f")
            if not first_non_ws or first_non_ws[0] in ("#", "!"):
                logical_entries.append((chunk, stripped_body))
                i_ln += 1
                continue
            joined = stripped_body
            while _count_trailing_backslashes(stripped_body) % 2 == 1 and i_ln + 1 < len(raw_lines):
                i_ln += 1
                chunk.append(raw_lines[i_ln])
                stripped_body = raw_lines[i_ln].rstrip("\r\n")
                joined = joined[:-1] + stripped_body.lstrip(" \t\f")
            logical_entries.append((chunk, joined))
            i_ln += 1

        changed = False
        new_lines: list[str] = []
        for chunk, logical_line in logical_entries:
            kv = _split_java_prop_kv(logical_line)
            if kv is None:
                new_lines.extend(chunk)
                continue
            k_name, v_val = kv
            if not v_val or v_val.startswith(("tcp://", "http://", "https://")):
                new_lines.extend(chunk)
                continue
            parts = v_val.split(";")
            new_parts: list[str] = []
            line_changed = False
            for part in parts:
                pv = part.strip()
                repl = ""
                if pv in resolved_path_map:
                    repl = resolved_path_map[pv]
                else:
                    cand = _resolve_existing_path_candidates(pv, orig_prop_parent, *base_dirs)
                    if cand is not None:
                        repl = resolved_path_map.get(str(cand), "")
                        if not repl:
                            try:
                                repl = resolved_path_map.get(str(cand.resolve()), "")
                            except OSError:
                                repl = ""
                if repl and repl != pv:
                    new_parts.append(_escape_java_prop_str(repl, is_key=False))
                    line_changed = True
                else:
                    new_parts.append(_escape_java_prop_str(part, is_key=False))
            if line_changed:
                last_raw = chunk[-1]
                if last_raw.endswith("\r\n"):
                    eol = "\r\n"
                elif last_raw.endswith("\n"):
                    eol = "\n"
                elif last_raw.endswith("\r"):
                    eol = "\r"
                else:
                    eol = ""
                new_lines.append(f"{_escape_java_prop_str(k_name, is_key=True)} = {';'.join(new_parts)}{eol}")
                changed = True
            else:
                new_lines.extend(chunk)
        if changed:
            try:
                p.write_bytes("".join(new_lines).encode("latin-1"))
            except OSError:
                pass


def _parse_host_and_port(raw_url: str) -> tuple[str, int | None]:
    """Extracts lowercase host (IPv4/IPv6/hostname) and optional integer port from a gateway URL or IP[:port] string."""
    s = re.sub(r"^(?:tcp|http|https)://", "", (raw_url or "").strip(), flags=re.IGNORECASE)
    authority = re.split(r"[/?#]", s, maxsplit=1)[0].strip()
    if not authority:
        return "", None
    if "@" in authority or any(ch.isspace() or ord(ch) < 32 for ch in authority):
        return "", -1
    if authority.startswith("["):
        end_br = authority.find("]")
        if end_br <= 1:
            return "", -1
        host_v6 = authority[1:end_br].strip().lower()
        rest = authority[end_br + 1 :]
        if not rest:
            return host_v6, None
        if not rest.startswith(":"):
            return "", -1
        port_p = rest[1:].strip()
        if port_p.isascii() and port_p.isdigit():
            pv = int(port_p)
            return (host_v6, pv) if (1 <= pv <= 65535) else (host_v6, -1)
        return host_v6, -1
    if authority.count(":") >= 2:
        return authority.lower(), None
    if ":" in authority:
        host_p, port_p = authority.rsplit(":", 1)
        host_clean = host_p.strip().lower()
        port_clean = port_p.strip()
        if not host_clean:
            return "", -1
        if port_clean.isascii() and port_clean.isdigit():
            pv = int(port_clean)
            return (host_clean, pv) if (1 <= pv <= 65535) else (host_clean, -1)
        return host_clean, -1
    return authority.lower(), None


def _validate_properties_target_binding(
    tokens: list[str],
    *,
    expected_vin: str,
    expected_ip: str,
    expected_port: int | None = None,
    base_dir: Path | None = None,
    extra_base_dirs: tuple[Path | None, ...] = (),
    require_bound_target: bool = False,
) -> str | None:
    """Verifies any .properties/.config/.cfg file passed to NO_CONNECTION_FLAG_COMMANDS cannot redirect URL (host or port) or GATEWAY_VIN away from the verified vehicle.

    Fail-closed on oversized (>2 MiB) or unreadable config files, blocks wildcard `AUTODETECT`/`AUTO` whenever
    target binding (VIN or IP) is known, and when `require_bound_target=True` requires at least one verified
    URL or GATEWAY_VIN entry so omitted/empty keys cannot fall back to E-Sys AUTODETECT (RT-5).
    """
    exp_vin = (expected_vin or "").strip().upper()
    exp_host, exp_ip_port = _parse_host_and_port(expected_ip)
    eff_exp_port = (
        exp_ip_port
        if (exp_ip_port is not None and exp_ip_port > 0)
        else (expected_port if expected_port is not None else 6801)
    )
    search_bases = (base_dir, *extra_base_dirs)
    saw_verified_url = False
    saw_verified_vin = False
    _url_conn_modes = frozenset({"gateway_url", "icom_ethernet", "icom_d_can", "icom_vcpi"})
    for tok in tokens:
        s = str(tok or "").strip()
        if not s or s.startswith("-"):
            continue
        p = _resolve_existing_path_candidates(s, *search_bases)
        if p is None or not _is_esys_config_candidate(p, inspect_all_text=True):
            continue
        try:
            size = p.stat().st_size
        except OSError as exc:
            return f"Properties file '{p.name}' cannot be inspected for target binding (stat failed: {exc}); refusing execution."
        if size > 2 * 1024 * 1024:
            return (
                f"Properties file '{p.name}' ({size} bytes) exceeds 2 MiB safety limit for target-binding inspection; "
                "refusing unverified E-Sys config file."
            )
        if size <= 0:
            continue
        try:
            raw_text = p.read_bytes().decode("latin-1")
        except OSError as exc:
            return f"Properties file '{p.name}' could not be read for target-binding inspection ({exc}); refusing execution."
        # Preserve exact case-sensitive Java Properties last-key-wins semantics (java.util.Properties / Hashtable is case-sensitive!)
        exact_props: dict[str, str] = {}
        for k_raw, v_raw in _iter_java_prop_kvs(raw_text):
            exact_props[k_raw] = v_raw
        target_variants: dict[str, list[tuple[str, str]]] = {}
        for k_exact, val in exact_props.items():
            ku = k_exact.upper()
            if ku in ("URL", "GATEWAY_VIN", "VIN", "CONNECTION"):
                target_variants.setdefault(ku, []).append((k_exact, val))
        for ku, variants in target_variants.items():
            if len(variants) > 1:
                names = [v[0] for v in variants]
                return (
                    f"Properties file '{p.name}' defines ambiguous mixed-case duplicate '{ku}' keys {names}; "
                    "refusing execution (fail-closed)."
                )
        file_verified_url = False
        file_verified_vin = False
        file_conn_mode = ""
        for k_exact, val in exact_props.items():
            ku = k_exact.upper()
            if ku == "CONNECTION" and val:
                if k_exact != "CONNECTION" and require_bound_target:
                    return (
                        f"Properties file '{p.name}' uses non-uppercase key '{k_exact}' instead of exact 'CONNECTION' "
                        "(Java Properties is case-sensitive); refusing unbound AUTODETECT execution."
                    )
                if k_exact == "CONNECTION":
                    file_conn_mode = val.strip().lower()
            if ku == "URL" and val:
                vu_url = val.strip().upper()
                if vu_url in ("AUTODETECT", "AUTO"):
                    return (
                        f"Properties file '{p.name}' sets URL='{val}', which bypasses arbiter-locked target IP binding "
                        f"('{exp_host or 'unbound'}'); specify exact gateway URL."
                    )
                host, port = _parse_host_and_port(val)
                if not exp_host:
                    return (
                        f"Properties file '{p.name}' specifies explicit URL '{val}', but no verified vehicle target IP "
                        "(expected_ip) is bound; pass enet_ip or connect to the vehicle first."
                    )
                if not host or host != exp_host:
                    return f"Properties file '{p.name}' URL host '{host}' does not match verified vehicle target '{exp_host}'."
                if port is not None and port != eff_exp_port:
                    return (
                        f"Properties file '{p.name}' URL port '{port}' does not match expected vehicle gateway port '{eff_exp_port}'."
                    )
                if k_exact == "URL":
                    file_verified_url = True
                    saw_verified_url = True
                elif require_bound_target:
                    return (
                        f"Properties file '{p.name}' uses non-uppercase key '{k_exact}' instead of exact 'URL' "
                        "(Java Properties is case-sensitive); refusing unbound AUTODETECT execution."
                    )
            if ku in ("GATEWAY_VIN", "VIN") and val:
                vu = val.strip().upper().split("_DIAGADR", 1)[0].strip()
                if vu in ("AUTODETECT", "AUTO"):
                    return (
                        f"Properties file '{p.name}' sets {ku}='{val}', which bypasses arbiter-locked target VIN binding "
                        f"('{exp_vin or 'unbound'}'); specify exact 17-char verified vehicle VIN."
                    )
                if not exp_vin:
                    return (
                        f"Properties file '{p.name}' specifies explicit {ku}='{val}', but no verified vehicle VIN is bound."
                    )
                if not vu or len(vu) != 17 or vu != exp_vin:
                    return (
                        f"Properties file '{p.name}' {ku}='{val}' must match exact 17-char verified vehicle VIN '{exp_vin}'."
                    )
                if k_exact == "GATEWAY_VIN":
                    file_verified_vin = True
                    saw_verified_vin = True
                elif ku == "GATEWAY_VIN" and require_bound_target:
                    return (
                        f"Properties file '{p.name}' uses non-uppercase key '{k_exact}' instead of exact 'GATEWAY_VIN' "
                        "(Java Properties is case-sensitive); refusing unbound AUTODETECT execution."
                    )
        if require_bound_target and file_conn_mode:
            if file_conn_mode == "vin" and not file_verified_vin:
                return (
                    f"Properties file '{p.name}' sets CONNECTION=vin without exact verified GATEWAY_VIN "
                    f"(expected_vin='{exp_vin}'); refusing unbound AUTODETECT execution."
                )
            if file_conn_mode in _url_conn_modes and not file_verified_url:
                return (
                    f"Properties file '{p.name}' sets CONNECTION={file_conn_mode} without exact verified URL "
                    f"(expected_ip='{exp_host}'); refusing unbound AUTODETECT execution."
                )
            if file_conn_mode != "vin" and file_conn_mode not in _url_conn_modes:
                return (
                    f"Properties file '{p.name}' uses unsupported CONNECTION='{file_conn_mode}'; "
                    "refusing unbound AUTODETECT execution."
                )
    if require_bound_target and (exp_host or exp_vin) and not (saw_verified_url or saw_verified_vin):
        return (
            "Properties configuration for standalone live command omits explicit verified URL or GATEWAY_VIN "
            f"(expected_ip='{exp_host}', expected_vin='{exp_vin}'); refusing unbound AUTODETECT execution."
        )
    return None


def _extract_ecus_from_svt(svt_xml_path: Path) -> list[str]:
    """Reads diagnostic hex addresses from an SVT_ist.xml file (supports modern <diagnosticAddress physicalOffset=.../> & legacy <diagAddress>)."""
    if not svt_xml_path.exists():
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add_addr(raw: str, *, default_base: int = 10) -> None:
        s = (raw or "").strip()
        if not s:
            return
        try:
            if s.lower().startswith("0x"):
                val = int(s, 16)
            elif default_base == 16:
                val = int(s, 16)
            else:
                val = int(s, 10)
            if 0 <= val <= 0xFF:
                hx = f"0x{val:02X}"
                if hx not in seen:
                    seen.add(hx)
                    found.append(hx)
        except ValueError:
            pass

    try:
        root = ET.parse(svt_xml_path).getroot()
        saw_ecu = False
        for el in root.iter():
            if el.tag.split("}")[-1].lower() == "ecu":
                saw_ecu = True
                norm = _extract_ecu_diag_from_element(el)
                if norm:
                    _add_addr(norm, default_base=16)
        if not saw_ecu:
            for el in root.iter():
                local = el.tag.split("}")[-1].lower()
                if local == "diagnosticaddress":
                    hx_attr = el.attrib.get("physicalOffsetAsHex") or el.attrib.get("offsetAsHex")
                    dec_attr = el.attrib.get("physicalOffset") or el.attrib.get("offset")
                    if hx_attr:
                        _add_addr(hx_attr, default_base=16)
                    elif dec_attr:
                        _add_addr(dec_attr, default_base=10)
                    elif el.text and el.text.strip():
                        _add_addr(el.text, default_base=10)
                elif local == "diagaddress" and el.text:
                    _add_addr(el.text, default_base=16)
    except Exception:
        pass
    return found


def _extract_ecus_from_tal(tal_xml_path: Path) -> list[str]:
    """Reads ECU diagnostic hex addresses from a PSdZ TAL XML file (<talLine diagAddress="...">).

    NOTE: Per official BMW PSdZ `psdz-api.jar!/xsd/psdz/tal.xsd` (`[a-fA-F0-9]{2}` / `{6}`) and
    `TalLineConverter` (`Integer.parseInt(diagAddress, 16)` / `NumberFormats.formatAsTwoDigitHex`),
    `<talLine diagAddress>` is HEX (e.g. `"12"` = DME 0x12, `"40"` = BDC 0x40), unlike `talfilter.xsd`
    `<diagAdr>` which is `xsd:unsignedByte` decimal (`"18"`, `"64"`).
    """
    if not tal_xml_path.exists():
        return []
    found: list[str] = []
    seen: set[str] = set()
    try:
        root = ET.parse(tal_xml_path).getroot()
        for el in root.iter():
            local = el.tag.split("}")[-1].lower()
            if local == "talline":
                raw = (el.attrib.get("diagAddress") or "").strip()
                if raw:
                    try:
                        val = int(raw, 16)
                        if 0 <= val <= 0xFF:
                            hx = f"0x{val:02X}"
                            if hx not in seen:
                                seen.add(hx)
                                found.append(hx)
                    except ValueError:
                        pass
    except Exception:
        pass
    return found


def _select_discovered_enet_vehicle(
    vehicles: list[Any],
    *,
    vin_hint: str = "",
    discovery: dict[str, Any] | None = None,
) -> tuple[str, str, str | None]:
    """Selects an ENET vehicle safely from `enet_discover` output (fail-closed on multi-car ambiguity or VIN mismatch).

    Returns `(selected_ip, discovered_vin, error_json_or_none)`.
    """
    valid_vs = [v for v in (vehicles or []) if isinstance(v, dict) and v.get("ip")]
    if not valid_vs:
        return "", "", None
    req_vin_hint = _normalize_ecu_vin(vin_hint)
    selected_v: dict[str, Any] | None = None
    if req_vin_hint:
        matched_vs: list[dict[str, Any]] = []
        for v_item in valid_vs:
            v_vin = _normalize_ecu_vin(v_item.get("vin"))
            if not v_vin:
                continue
            if len(req_vin_hint) == 17 and v_vin == req_vin_hint:
                matched_vs.append(v_item)
            elif len(req_vin_hint) == 7 and len(v_vin) >= 7 and v_vin[-7:] == req_vin_hint:
                matched_vs.append(v_item)
        if len(matched_vs) == 1:
            selected_v = matched_vs[0]
        elif len(matched_vs) > 1:
            return "", "", err_response(
                "ERR_AMBIGUOUS_VEHICLE",
                f"Multiple discovered ENET vehicles match vin_hint '{req_vin_hint}'. Pass explicit enet_ip or full 17-character vin_hint.",
                extra={"requested_vin_hint": req_vin_hint, "matching_vehicles": matched_vs, "discovery": discovery},
            )
        else:
            labeled = [v for v in valid_vs if _normalize_ecu_vin(v.get("vin"))]
            if labeled or len(valid_vs) > 1:
                return "", "", err_response(
                    "ERR_VIN_MISMATCH",
                    f"None of the {len(valid_vs)} discovered ENET vehicle(s) matched requested vin_hint '{req_vin_hint}'. Refusing to connect to a different vehicle.",
                    extra={"requested_vin_hint": req_vin_hint, "discovered_vehicles": valid_vs, "discovery": discovery},
                )
            selected_v = valid_vs[0]
    else:
        if len(valid_vs) > 1:
            return "", "", err_response(
                "ERR_AMBIGUOUS_VEHICLE",
                f"Multiple ({len(valid_vs)}) BMW ENET vehicles discovered on the network; pass explicit enet_ip or vin_hint to select the intended vehicle.",
                extra={"discovered_vehicles": valid_vs, "discovery": discovery},
            )
        selected_v = valid_vs[0]

    ip = str(selected_v["ip"])
    cand_dv = _normalize_ecu_vin(selected_v.get("vin"))
    return ip, (cand_dv if is_valid_vin(cand_dv) else ""), None


def _extract_svt_cafds_for_ecu(svt_xml_path: Path, ecu_norm_hex: str) -> set[str]:
    """Extracts 8-hex-char uppercase CAFD IDs assigned to a given ECU diagnostic address in an SVT XML file."""
    out: set[str] = set()
    if not svt_xml_path.exists() or not ecu_norm_hex:
        return out
    target = normalize_ecu_hex(ecu_norm_hex)
    try:
        root = ET.parse(svt_xml_path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1].lower() != "ecu":
                continue
            ecu_addr_norm = _extract_ecu_diag_from_element(el)
            if ecu_addr_norm != target:
                continue
            # Collect CAFD 8-char hex IDs under this <ecu> (official svt.xsd uses <partIdentification>, legacy/mock uses <sgbmId>/<cafd>)
            for sub in el.iter():
                loc = sub.tag.split("}")[-1].lower()
                if loc in ("partidentification", "sgbmid", "id"):
                    pc = ""
                    sid = ""
                    for c in list(sub):
                        cl = c.tag.split("}")[-1].lower()
                        if cl == "processclass" and c.text:
                            pc = c.text.strip().upper()
                        elif cl == "id" and c.text:
                            sid = c.text.strip().upper()
                    if pc == "CAFD" and re.fullmatch(r"[0-9A-F]{8}", sid):
                        out.add(sid)
                elif loc == "cafd":
                    cid = (sub.attrib.get("id") or sub.text or "").strip().upper()
                    m = re.search(r"([0-9A-F]{8})", cid)
                    if m:
                        out.add(m.group(1))
    except Exception:
        pass
    return out


def _extract_svt_ecu_cafd_sgbmids(
    svt_xml_path: Path, ecu_norm_hex: str
) -> tuple[list[tuple[str, int, int, int]], str]:
    """Extracts full (cafd8_lower, main, sub, patch) tuples and optional 8-hex BTLD ID for an ECU from SVT XML."""
    cafds: list[tuple[str, int, int, int]] = []
    seen_cafds: set[tuple[str, int, int, int]] = set()
    btld8 = ""
    if not svt_xml_path.exists() or not ecu_norm_hex:
        return cafds, btld8
    target = normalize_ecu_hex(ecu_norm_hex)
    try:
        root = ET.parse(svt_xml_path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1].lower() != "ecu":
                continue
            if _extract_ecu_diag_from_element(el) != target:
                continue
            for sub in el.iter():
                loc = sub.tag.split("}")[-1].lower()
                if loc not in ("partidentification", "sgbmid", "id"):
                    continue
                pc = ""
                sid = ""
                ma = su = pa = ""
                for c in list(sub):
                    cl = c.tag.split("}")[-1].lower()
                    txt = (c.text or "").strip()
                    if cl == "processclass":
                        pc = txt.upper()
                    elif cl == "id":
                        sid = txt.lower()
                    elif cl == "mainversion":
                        ma = txt
                    elif cl == "subversion":
                        su = txt
                    elif cl == "patchversion":
                        pa = txt
                if pc == "BTLD" and not btld8 and re.fullmatch(r"[0-9a-f]{8}", sid):
                    btld8 = sid
                elif pc == "CAFD" and re.fullmatch(r"[0-9a-f]{8}", sid) and ma.isdigit() and su.isdigit() and pa.isdigit():
                    mi, si, pi = int(ma), int(su), int(pa)
                    if 0 <= mi <= 255 and 0 <= si <= 255 and 0 <= pi <= 255:
                        tup = (sid, mi, si, pi)
                        if tup not in seen_cafds:
                            seen_cafds.add(tup)
                            cafds.append(tup)
    except Exception:
        pass
    return cafds, btld8


def _strip_utf8_bom_bytes(raw: bytes) -> bytes:
    return raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw


def _looks_like_xml_ncd_head(head: bytes) -> bool:
    if not head:
        return False
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return head[:128].decode("utf-16", errors="ignore").lstrip().startswith("<")
        except UnicodeError:
            return False
    return _strip_utf8_bom_bytes(head).lstrip().startswith(b"<")


def _decode_ncd_header_text(raw_head: bytes) -> str:
    """Decodes raw NCD header bytes plus any Motorola S0 hex-record ASCII payload."""
    if not raw_head:
        return ""
    if raw_head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_head[:4096].decode("utf-16", errors="ignore")
    clean_head = _strip_utf8_bom_bytes(raw_head)
    head_txt = clean_head[:4096].decode("latin-1", errors="ignore")
    parts: list[str] = [head_txt]
    for line in head_txt.splitlines()[:4]:
        ls = line.strip()
        if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
            try:
                parts.append(bytes.fromhex(ls[8:-2]).decode("latin-1", errors="ignore"))
            except ValueError:
                pass
    return "\n".join(parts)


_XML_NCD_CAFID_RE = re.compile(
    r"<(?:[A-Za-z0-9_-]+:)?cafId\b[^>]*>\s*([0-9A-Fa-f]{14,16})\s*</(?:[A-Za-z0-9_-]+:)?cafId>",
    re.IGNORECASE,
)


def _read_ncd_bytes_for_id(path: Path, max_xml_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Reads initial bytes for Coding 1 S0/ASCII NCDs, or full bytes (up to max_xml_bytes) for Coding 2/3 XML NCDs whose <cafId> follows <userData>."""
    with path.open("rb") as fh:
        head = fh.read(4096)
        if _looks_like_xml_ncd_head(head) and len(head) == 4096:
            rest = fh.read(max(0, max_xml_bytes - len(head)))
            return head + rest
        return head


def _extract_ncd_cafd_sgbmid_from_bytes(data: bytes) -> tuple[str, int, int, int] | None:
    """Extracts full (cafd8_lower, main, sub, patch) from Coding 1 Motorola S0, Coding 2/3 XML <cafId>, or ASCII header (RT-2)."""
    if not data:
        return None
    if _looks_like_xml_ncd_head(data):
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            xml_txt = data.decode("utf-16", errors="ignore")
        else:
            xml_txt = _strip_utf8_bom_bytes(data).decode("utf-8", errors="ignore")
        m_caf = _XML_NCD_CAFID_RE.search(xml_txt)
        if m_caf:
            try:
                raw_id = bytes.fromhex(m_caf.group(1))
                if len(raw_id) == 8 and raw_id[0] == 0x05:
                    cafd8 = raw_id[1:5].hex().lower()
                    return (cafd8, int(raw_id[5]), int(raw_id[6]), int(raw_id[7]))
                if len(raw_id) == 7:
                    cafd8 = raw_id[:4].hex().lower()
                    return (cafd8, int(raw_id[4]), int(raw_id[5]), int(raw_id[6]))
            except ValueError:
                pass
    clean_data = _strip_utf8_bom_bytes(data)
    head_txt = clean_data[:4096].decode("latin-1", errors="ignore")
    for line in head_txt.splitlines()[:4]:
        ls = line.strip()
        if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
            try:
                s0_bytes = bytes.fromhex(ls[8:-2])
                if len(s0_bytes) == 7:
                    # Standard PSdZ Coding 1 S0 payload: [4-byte CAFD ID][main][sub][patch]
                    cafd8 = s0_bytes[:4].hex().lower()
                    return (cafd8, int(s0_bytes[4]), int(s0_bytes[5]), int(s0_bytes[6]))
            except ValueError:
                pass
    return parse_cafd_sgbmid(_decode_ncd_header_text(data))


def _stage_ncd_files_for_esys(
    ncd_paths: list[str],
    ecu_norm_hex: str,
    svt_paths: list[Path],
    *,
    stage_root: Path,
    inside_snapshot_dir: bool = False,
) -> tuple[list[str], list[dict[str, str]], list[str], str | None]:
    """Ensures every NCD passed to E-Sys 25.10 NCD_LIST matches DomainUtils.createCafdSGBMIDfromNcdFilename().

    Files already matching `<8hex>_<8hex>.caf.<m>_<s>_<p>.*` are passed verbatim. Non-matching files
    (e.g. Golden Backup `ECU_40_BDC_BODY_cafd_...ncd` or `CAFD_XXXXXXXX_MMM_SSS_PPP.ncd`) are staged
    under an E-Sys-canonical filename preserving exact bytes.
    """
    svt_cafds: list[tuple[str, int, int, int]] = []
    seen_svt: set[tuple[str, int, int, int]] = set()
    cafd_to_btld: dict[tuple[str, int, int, int], str] = {}
    svt_btld = ""
    for sp in svt_paths:
        if sp and sp.exists():
            ecu_list_stage = [ecu_norm_hex] if ecu_norm_hex else _extract_ecus_from_svt(sp)
            for e_h in ecu_list_stage:
                c_list, b_id = _extract_svt_ecu_cafd_sgbmids(sp, e_h)
                if b_id and not svt_btld:
                    svt_btld = b_id
                for tup in c_list:
                    if b_id and tup not in cafd_to_btld:
                        cafd_to_btld[tup] = b_id
                    if tup not in seen_svt:
                        seen_svt.add(tup)
                        svt_cafds.append(tup)

    effective: list[str] = []
    staged: list[dict[str, str]] = []
    warnings: list[str] = []
    used_names: set[str] = set()

    for idx, raw_np in enumerate(ncd_paths):
        p = Path(raw_np)
        if is_valid_esys_ncd_filename(p.name):
            effective.append(raw_np)
            continue

        resolved = parse_cafd_sgbmid(p.name)
        raw_head = b""
        if resolved is None and p.is_file():
            try:
                raw_head = _read_ncd_bytes_for_id(p)
                resolved = _extract_ncd_cafd_sgbmid_from_bytes(raw_head)
            except OSError:
                raw_head = b""

        if resolved is None and svt_cafds:
            hint_id = extract_cafd_id_from_name(p.name)
            if not hint_id and raw_head:
                hint_id = extract_cafd_id_from_name(_decode_ncd_header_text(raw_head))
            if hint_id:
                matches = [tup for tup in svt_cafds if tup[0] == hint_id]
                if len(matches) == 1:
                    resolved = matches[0]
                elif len(matches) > 1:
                    ecu_lbl = f" on ECU 0x{ecu_norm_hex.upper()}" if ecu_norm_hex else ""
                    return (
                        effective,
                        staged,
                        warnings,
                        (
                            f"NCD file '{p.name}' does not match E-Sys 25.10 filename contract "
                            "`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` and SVT lists multiple versions "
                            f"for CAFD {hint_id.upper()}{ecu_lbl}."
                        ),
                    )
            else:
                # Never blindly rename an unidentifiable NCD to the sole SVT CAFD (RT-2)
                ecu_lbl = f" for ECU 0x{ecu_norm_hex.upper()}" if ecu_norm_hex else ""
                return (
                    effective,
                    staged,
                    warnings,
                    (
                        f"NCD file '{p.name}' does not match E-Sys 25.10 filename contract "
                        "`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` and contains no identifiable CAFD SGBMID"
                        f"{ecu_lbl}; refusing to rename blindly."
                    ),
                )

        if resolved is None:
            warnings.append(
                f"NCD file '{p.name}' does not match E-Sys 25.10 filename contract "
                "`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` and no CAFD SGBMID was found in filename, "
                "NCD header, or SVT XML (real E-Sys 25.10 -talexecution will reject it with C256)."
            )
            effective.append(raw_np)
            continue

        cafd8, ma, su, pa = resolved
        # In multi-ECU TAL runs (ecu_norm_hex == ""), NEVER stamp ECU #1's BTLD onto a different ECU's NCD!
        eff_btld = cafd_to_btld.get(resolved, svt_btld if ecu_norm_hex else "")
        canon_name = format_esys_ncd_filename(f"cafd_{cafd8}.caf.{ma:03d}_{su:03d}_{pa:03d}", btld=eff_btld)
        assert canon_name is not None
        if inside_snapshot_dir:
            dst_dir = p.parent if canon_name.lower() not in used_names else (p.parent / f"s{idx}")
        else:
            dst_dir = stage_root if canon_name.lower() not in used_names else (stage_root / f"s{idx}")
        used_names.add(canon_name.lower())
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / canon_name
        shutil.copyfile(p, dst, follow_symlinks=False)
        effective.append(str(dst))
        staged.append({"original": raw_np, "staged": str(dst), "canonical_name": canon_name})

    return effective, staged, warnings, None


def _validate_ncd_files_for_ecu(
    ncd_paths: list[str],
    ecu_norm_hex: str,
    svt_paths: list[Path],
    *,
    require_svt_cafds: bool = False,
) -> str | None:
    """Validates that every NCD file is non-empty and matches target ECU's SVT CAFD ID AND version (RT-2, ESYS-01)."""
    target_ecu = normalize_ecu_hex(ecu_norm_hex)
    svt_cafds: set[str] = set()
    svt_sgbmids: set[tuple[str, int, int, int]] = set()
    svt_has_any_svk = False
    for sp in svt_paths:
        if sp and sp.exists():
            svt_cafds |= _extract_svt_cafds_for_ecu(sp, target_ecu)
            c_tups, _ = _extract_svt_ecu_cafd_sgbmids(sp, target_ecu)
            svt_sgbmids.update(c_tups)
            if not svt_has_any_svk:
                try:
                    raw_svt = sp.read_text(encoding="utf-8", errors="ignore")
                    if re.search(r"<(?:[A-Za-z0-9_]+:)?(?:standardSVK|partIdentification|sgbmId|sgbmIds|cafd)\b", raw_svt, re.IGNORECASE):
                        svt_has_any_svk = True
                except OSError:
                    pass
    if require_svt_cafds and svt_has_any_svk and not svt_sgbmids and not svt_cafds:
        return f"ECU 0x{target_ecu.upper()} has no CAFD entries in SVT; cannot match NCD file."

    for raw_np in ncd_paths:
        p = Path(raw_np)
        if not p.is_file():
            return f"NCD file not found: {raw_np}"
        try:
            data = p.read_bytes()
        except OSError as exc:
            return f"Cannot read NCD file '{p.name}': {exc}"
        if not data:
            return f"NCD file '{p.name}' is empty (0 bytes)."

        # 1. Check for explicit mismatched ECU address prefix in filename (e.g. '0x12_cafd_...' or 'ECU_63_...' when target is 0x40)
        m_ecu = re.match(r"^(?:0x|ecu[_-])([0-9a-fA-F]{1,2})[_-]", p.name, re.IGNORECASE)
        if m_ecu:
            file_ecu = normalize_ecu_hex(m_ecu.group(1))
            if file_ecu and file_ecu != target_ecu:
                return (
                    f"NCD file '{p.name}' indicates ECU 0x{file_ecu.upper()}, which does NOT match target ecu_diag_hex=0x{target_ecu.upper()}."
                )

        # 2. Extract full (cafd8, main, sub, patch) from BOTH filename and internal binary S0 / ASCII header (RT-2)
        name_sgbmid = parse_cafd_sgbmid(p.name)
        hdr_sgbmid = _extract_ncd_cafd_sgbmid_from_bytes(data)
        if name_sgbmid is not None and hdr_sgbmid is not None and name_sgbmid != hdr_sgbmid:
            return (
                f"NCD file '{p.name}' filename SGBMID {name_sgbmid[0].upper()}.{name_sgbmid[1]:03d}_{name_sgbmid[2]:03d}_{name_sgbmid[3]:03d} "
                f"disagrees with internal NCD header SGBMID {hdr_sgbmid[0].upper()}.{hdr_sgbmid[1]:03d}_{hdr_sgbmid[2]:03d}_{hdr_sgbmid[3]:03d}."
            )

        file_cafds: set[str] = set()
        if name_sgbmid is not None:
            file_cafds.add(name_sgbmid[0].upper())
        if hdr_sgbmid is not None:
            file_cafds.add(hdr_sgbmid[0].upper())
        name_cafd = extract_cafd_id_from_name(p.name)
        if name_cafd:
            file_cafds.add(name_cafd.upper())
        for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", p.name, re.IGNORECASE):
            file_cafds.add(m.group(1).upper())
        head_txt = (
            data[:4096].decode("utf-16", errors="ignore")
            if data.startswith((b"\xff\xfe", b"\xfe\xff"))
            else _strip_utf8_bom_bytes(data)[:4096].decode("latin-1", errors="ignore")
        )
        for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", head_txt, re.IGNORECASE):
            file_cafds.add(m.group(1).upper())
        for line in head_txt.splitlines()[:4]:
            ls = line.strip()
            if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
                try:
                    s0_bytes = bytes.fromhex(ls[8:-2])
                    if len(s0_bytes) == 7:
                        file_cafds.add(s0_bytes[:4].hex().upper())
                    s0_ascii = s0_bytes.decode("latin-1", errors="ignore")
                    for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", s0_ascii, re.IGNORECASE):
                        file_cafds.add(m.group(1).upper())
                except ValueError:
                    pass

        if svt_sgbmids:
            eff_sgbmid = hdr_sgbmid or name_sgbmid
            if eff_sgbmid is not None:
                if eff_sgbmid not in svt_sgbmids:
                    svt_fmt = sorted(f"{c.upper()}.{ma:03d}_{su:03d}_{pa:03d}" for c, ma, su, pa in svt_sgbmids)
                    got_fmt = f"{eff_sgbmid[0].upper()}.{eff_sgbmid[1]:03d}_{eff_sgbmid[2]:03d}_{eff_sgbmid[3]:03d}"
                    return (
                        f"NCD file '{p.name}' targets CAFD version {got_fmt}, which does NOT match any CAFD version assigned to ECU "
                        f"0x{target_ecu.upper()} in SVT ({svt_fmt})."
                    )
            elif not file_cafds:
                return (
                    f"NCD file '{p.name}' has no identifiable CAFD ID/version in filename or header; refusing to apply unverified NCD "
                    f"to ECU 0x{target_ecu.upper()}."
                )
            elif svt_cafds and not (file_cafds & svt_cafds):
                return (
                    f"NCD file '{p.name}' targets CAFD {sorted(file_cafds)}, which does NOT match any CAFD assigned to ECU 0x{target_ecu.upper()} "
                    f"in SVT ({sorted(svt_cafds)})."
                )
        elif svt_cafds and not file_cafds:
            return (
                f"NCD file '{p.name}' has no identifiable CAFD ID/version in filename or header; refusing to apply unverified NCD "
                f"to ECU 0x{target_ecu.upper()}."
            )
        elif svt_cafds and not (file_cafds & svt_cafds):
            return (
                f"NCD file '{p.name}' targets CAFD {sorted(file_cafds)}, which does NOT match any CAFD assigned to ECU 0x{target_ecu.upper()} "
                f"in SVT ({sorted(svt_cafds)})."
            )
    return None


def _default_psdz_port(interface: str) -> int:
    iface_u = (interface or "ENET").strip().upper()
    if iface_u in ("ICOM_DCAN", "ICOM_D"):
        return 52410
    if iface_u == "ICOM_DOIP":
        return 50162
    if iface_u == "ICOM_VCPI":
        return 6801
    if iface_u.startswith("ICOM"):
        return 50160
    if iface_u == "DOIP":
        return 13400
    return 6801


def _build_psdz_live_params(
    *,
    interface: str,
    enet_ip: str,
    project: str,
    vehicle_info: str,
    vin: str = "",
    omit_empty_vin: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    """Single Source of Truth builder for live Java PSdZ worker connection parameters."""
    gw_uri = normalize_gateway_url(enet_ip, _default_psdz_port(interface)) if enet_ip else ""
    params: dict[str, Any] = {
        "gateway_uri": gw_uri,
        "interface": interface,
        "project": project,
        "vehicle_info": vehicle_info,
    }
    if not omit_empty_vin or vin:
        params["vin"] = vin
    params.update(extra)
    return params


_WIN_RESERVED_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])$",
    re.IGNORECASE,
)


def _has_windows_reserved_device_component(raw_path: str) -> str | None:
    """Returns the offending Windows DOS device name if any path segment is reserved (e.g. NUL, CON, PRN.txt, COM1.log)."""
    parts = [p for p in re.split(r"[\\/]+", str(raw_path or "")) if p and p not in (".", "..")]
    for idx, part in enumerate(parts):
        # Skip leading Windows drive specifier (e.g. 'C:')
        if idx == 0 and len(part) == 2 and part[1] == ":" and part[0].isalpha():
            continue
        cleaned = part.rstrip(" .")
        if not cleaned:
            continue
        base = cleaned.split(".", 1)[0]
        if _WIN_RESERVED_DEVICE_RE.fullmatch(base):
            return part
    return None


def _resolve_safe_export_path(
    raw_path: str,
    exports_dir: Path,
    *,
    allowed_exts: set[str] | None = None,
    allow_dir: bool = False,
) -> Path:
    """Validates a user-supplied output path is safely rooted inside exports_dir (blocks UNC, ADS, DOS devices & traversal)."""
    s = str(raw_path or "").strip()
    if not s:
        raise ValueError("Output path must not be empty")
    if "\x00" in s or s.startswith(("\\\\", "//")):
        raise ValueError(f"UNC/device/NUL path is not allowed: {raw_path!r}")
    colon_start = 2 if (len(s) >= 2 and s[1] == ":" and s[0].isalpha()) else 0
    if ":" in s[colon_start:]:
        raise ValueError(f"NTFS Alternate Data Stream (':') is not allowed: {raw_path!r}")
    bad_dev = _has_windows_reserved_device_component(s)
    if bad_dev is not None:
        raise ValueError(f"Windows reserved device name '{bad_dev}' is not allowed in output path: {raw_path!r}")
    root = exports_dir.resolve()
    cand = Path(s)
    if not cand.is_absolute():
        cand = root / cand
    resolved = cand.resolve()
    bad_resolved_dev = _has_windows_reserved_device_component(str(resolved))
    if bad_resolved_dev is not None:
        raise ValueError(f"Windows reserved device name '{bad_resolved_dev}' is not allowed in resolved path: {raw_path!r}")
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Output path must stay inside exports directory ({root}); got {raw_path!r}") from exc
    if allowed_exts and not allow_dir:
        if resolved.suffix.lower() not in allowed_exts:
            raise ValueError(f"Output path must end with one of {sorted(allowed_exts)}; got {raw_path!r}")
    return resolved


def _validate_idr_backup_vin_shared(backup_dir_str: str, target_vin: str, *, op_label: str = "restore_live") -> dict[str, Any] | None:
    """Shared fail-closed VIN provenance check for IDR restore_live and TAL allow_id_restore."""
    tgt_v = (target_vin or "").strip().upper()
    if not is_valid_vin(tgt_v):
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": f"{op_label} requires a verified 17-char target VIN (got '{target_vin}').",
        }
    bdir = Path(backup_dir_str)
    if not bdir.exists() or not bdir.is_dir():
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_FILE_NOT_FOUND",
            "error": f"IDR backup directory does not exist: {backup_dir_str}",
        }
    resolved_bdir = bdir.resolve()
    found_vins: set[str] = set()
    # 1. Inspect backup directory name (and exact VIN-named parent dirs) ONLY to reject foreign 17-char VINs —
    # NEVER match substrings of UUIDs or arbitrary parent temp paths (#69, #165)!
    path_foreign_vins: set[str] = set()
    uuid_stripped_name = re.sub(
        r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}",
        " ",
        resolved_bdir.name.upper(),
    )
    for tok in re.findall(r"(?<![A-Z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Z0-9])", uuid_stripped_name):
        if is_valid_vin(tok) and tok != tgt_v:
            path_foreign_vins.add(tok)
    for part in resolved_bdir.parts[:-1]:
        p_up = part.strip().upper()
        if len(p_up) == 17 and is_valid_vin(p_up) and p_up != tgt_v:
            path_foreign_vins.add(p_up)
    # 2. Inspect explicit idr_manifest.json / golden_manifest.json inside backup_dir (positive provenance!)
    for cand_manifest in (
        resolved_bdir / "idr_manifest.json",
        resolved_bdir / "golden_manifest.json",
    ):
        if cand_manifest.is_file():
            try:
                mdata = json.loads(cand_manifest.read_text(encoding="utf-8"))
                mvin = str(mdata.get("vin") or "").strip().upper() if isinstance(mdata, dict) else ""
                if is_valid_vin(mvin):
                    found_vins.add(mvin)
            except Exception:
                pass
    # 3. Inspect ALL XML files inside backup_dir for VINs (no silent truncation; fail-closed on symlinks or excessive file count!)
    xml_count = 0
    max_xml_scan = 2000
    for dirpath, dirnames, filenames in os.walk(resolved_bdir, followlinks=False):
        dp = Path(dirpath)
        for dn in sorted(dirnames, key=str.lower):
            sub = dp / dn
            if sub.is_symlink() or getattr(sub, "is_junction", lambda: False)():
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"Refusing symlink/junction inside IDR backup directory: {sub}",
                }
        for fn in sorted(filenames, key=str.lower):
            fp = dp / fn
            if fp.is_symlink():
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"Refusing symlink file inside IDR backup directory: {fp}",
                }
            if fp.suffix.lower() != ".xml":
                continue
            xml_count += 1
            if xml_count > max_xml_scan:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"IDR backup directory '{backup_dir_str}' contains >{max_xml_scan} XML files; refusing unverified directory fail-closed.",
                }
            fv = extract_fa_xml_vin(fp)
            if fv and is_valid_vin(fv):
                found_vins.add(fv)
            for sv in extract_svt_xml_vins(fp):
                if is_valid_vin(sv):
                    found_vins.add(sv)
    foreign_vins = sorted((v for v in (found_vins | path_foreign_vins) if v != tgt_v))
    if foreign_vins:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' is bound to foreign VIN(s) {foreign_vins}, "
                f"NOT target vehicle VIN '{tgt_v}'; refusing {op_label}."
            ),
            "foreign_vins": foreign_vins,
            "target_vin": tgt_v,
        }
    if tgt_v not in found_vins:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' has NO recorded VIN provenance inside the backup "
                f"(missing idr_manifest.json / golden_manifest.json or VIN-bearing XML matching '{tgt_v}'; "
                f"directory path names alone are not trusted); refusing {op_label} fail-closed."
            ),
            "target_vin": tgt_v,
        }
    return None


def _validate_batch_output_args(extras: list[str], exports_dir: Path, *, cmd_lower: str = "") -> str | None:
    """Validates output file/dir arguments passed after -out/-file/-dir/-trace/-log (and positional -setLogPath) stay inside exports_dir, rewriting relative paths in place."""
    if cmd_lower == "-setlogpath":
        if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
            return "Missing output directory path for '-setLogPath'"
        try:
            extras[0] = str(_resolve_safe_export_path(str(extras[0]), exports_dir, allow_dir=True))
        except ValueError as ve:
            return f"Unsafe output path for '-setLogPath': {ve}"
    out_flags = {"-out", "-file", "-dir", "-trace", "-log"}
    i = 0
    while i < len(extras):
        tok = str(extras[i] or "").strip()
        if tok.lower() in out_flags:
            if i + 1 >= len(extras):
                return f"Missing output path after '{tok}'"
            val = str(extras[i + 1] or "").strip()
            if not val or val.startswith("-"):
                return f"Missing or invalid output path after '{tok}': {val!r}"
            try:
                resolved = _resolve_safe_export_path(val, exports_dir, allow_dir=True)
            except ValueError as ve:
                return f"Unsafe output path for '{tok}': {ve}"
            # Always rewrite to the resolved absolute path inside exports_dir so E-Sys.bat (cwd=esys_home) cannot write relative files into E-Sys install dir!
            extras[i + 1] = str(resolved)
            i += 2
            continue
        i += 1
    return None


def _protected_dme_addrs(cfg: BridgeConfig) -> list[str]:
    if not getattr(cfg.safety, "protect_dme", True):
        return []
    raw = getattr(cfg.safety, "protect_dme_addresses_hex", None) or [cfg.safety.protect_dme_address_hex, "13"]
    out: list[str] = []
    for a in raw:
        n = normalize_ecu_hex(a)
        if n and n not in out:
            out.append(n)
    return out or ["12", "13"]


def _stage_nhtsa_safe_fa_for_vcm_write(fa_path: str | Path, stage_dir: Path) -> tuple[str, bool]:
    """Stages an ephemeral FA.xml copy without non-NHTSA `vinLong` for E-Sys 25.10 VCM writes (-writeVcmMaster/Backup FA).

    E-Sys 25.10 VcmBatchLogic -> FalLogic.getModelAsPsdz() -> FA.parseXML() -> Header.setVIN() enforces US NHTSA
    mod-11 check digit on `<header vinLong>` and throws PsdzException("C080") on ~91% of real European (ECE/RoW) BMWs,
    even though VCM writeFA(StandardFA) never writes the header VIN. Called ONLY AFTER Python SafetyGate & VIN-binding
    have already verified the authentic 17-char ECE VIN in the original FA.xml!
    """
    src = Path(fa_path)
    fa_vin = extract_fa_xml_vin(src)
    if not fa_vin or is_nhtsa_valid_vin(fa_vin):
        return str(src), False
    try:
        raw_bytes = src.read_bytes()
        # Honor XML encoding declaration (e.g. ISO-8859-1 European BMW FA.xml) with UTF-8 / Latin-1 fallback
        decl_enc = "utf-8"
        m_enc = re.search(rb'<\?xml[^>]*encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']', raw_bytes[:256], re.IGNORECASE)
        if m_enc:
            decl_enc = m_enc.group(1).decode("ascii", errors="ignore").strip() or "utf-8"
        try:
            if raw_bytes.startswith(b"\xef\xbb\xbf") and decl_enc.lower() in ("utf-8", "utf8"):
                raw_xml = raw_bytes.decode("utf-8-sig")
            else:
                raw_xml = raw_bytes.decode(decl_enc)
        except (LookupError, UnicodeDecodeError):
            try:
                raw_xml = raw_bytes.decode("utf-8-sig")
                decl_enc = "utf-8"
            except UnicodeDecodeError:
                raw_xml = raw_bytes.decode("iso-8859-1")
                decl_enc = "iso-8859-1"
        # Preserve original XML namespaces/prefixes verbatim (ElementTree rewrites default xmlns to ns0:,
        # which breaks BMW PSdZ FA.parseXML's non-namespace getElementsByTagName("header") lookup!).
        def _strip_vin_long(m: re.Match[str]) -> str:
            return re.sub(r"""\s+vinLong\s*=\s*(?:"[^"]*"|'[^']*')""", "", m.group(0))

        patched_xml = re.sub(r"<(?:[A-Za-z0-9_.-]+:)?header\b[^>]*>", _strip_vin_long, raw_xml)
        if patched_xml == raw_xml:
            return str(src), False
        stage_dir.mkdir(parents=True, exist_ok=True)
        dst = stage_dir / f"vcm_ece_safe_{src.name}"
        try:
            dst.write_bytes(patched_xml.encode(decl_enc))
        except (LookupError, UnicodeEncodeError):
            dst.write_text(patched_xml, encoding="utf-8")
        return str(dst), True
    except Exception:
        return str(src), False


def _resolve_esys_target(
    arbiter: VehicleBusArbiter,
    *,
    project: str = "",
    vehicle_info: str = "",
    fa_xml_path: str = "",
    vin: str = "",
    psdzdata_dir: Path | None = None,
    backups_dir: Path | None = None,
    safety: Any | None = None,
) -> tuple[str, str]:
    """Universally resolves E-Sys (project, vehicle_info) expanded to installed versioned MCD project under psdzdata."""
    eff_psdz = psdzdata_dir if psdzdata_dir is not None else load_config(ensure_dirs=False).paths.psdzdata_dir
    p = (project or "").strip()
    v = (vehicle_info or "").strip()
    if p or v:
        return resolve_installed_esys_project(eff_psdz, project=p, vehicle_info=v)
    fa_series = _extract_series_from_fa(fa_xml_path)
    if fa_series:
        plat_fa = resolve_bmw_platform(fa_series, prefer_chassis=True)
        if not plat_fa.get("supports_esys") and plat_fa.get("architecture") != "UNKNOWN":
            raise ValueError(
                f"FA series '{fa_series}' (architecture={plat_fa.get('architecture')}) is not supported by E-Sys/PSdZ."
            )
        ms = plat_fa.get("mainseries", "")
        if ms:
            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
    ctx = _fresh_vehicle_ctx(arbiter, vin)
    ctx_ms = str(ctx.get("mainseries") or "").strip()
    if ctx_ms:
        return resolve_installed_esys_project(eff_psdz, project=ctx_ms, vehicle_info=ctx_ms)
    ctx_ser = str(ctx.get("series") or "").strip()
    if ctx_ser:
        ms = resolve_bmw_platform(ctx_ser, prefer_chassis=True).get("mainseries", "")
        if ms:
            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
    vin_u = (vin or "").strip().upper()
    if backups_dir is not None and is_valid_vin(vin_u):
        vin_bdir = backups_dir / vin_u
        if vin_bdir.is_dir():
            try:
                sub_dirs = sorted(
                    (d for d in vin_bdir.iterdir() if d.is_dir()),
                    key=lambda d: d.stat().st_mtime,
                    reverse=True,
                )
            except OSError:
                sub_dirs = []
            for bd in sub_dirs:
                # Require a valid, matching Golden Backup manifest & FA SHA-256 + VIN binding + HMAC verification (#554)
                man_p = bd / "golden_manifest.json"
                if not man_p.is_file():
                    continue
                if safety is not None and hasattr(safety, "verify_backup_dir"):
                    v_res = safety.verify_backup_dir(bd, expected_vin=vin_u)
                    if not isinstance(v_res, dict) or not v_res.get("ok"):
                        continue
                    v_fa = str((v_res.get("verified_file_paths") or {}).get("fa_xml") or "").strip()
                    if not v_fa or not Path(v_fa).is_file():
                        continue
                    b_fa = Path(v_fa)
                    fa_vins_v = extract_fa_xml_vins(b_fa)
                    if not fa_vins_v or fa_vins_match_target(fa_vins_v, vin_u) is not None:
                        continue
                    bkp_ser = _extract_series_from_fa(str(b_fa))
                    if bkp_ser:
                        ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                        if ms:
                            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
                    continue
                try:
                    man = json.loads(man_p.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(man, dict) or man.get("ok") is not True:
                    continue
                if str(man.get("vin") or "").strip().upper() != vin_u:
                    continue
                if str(man.get("provenance_source") or "").strip() != "vehicle_snapshot_backup" or not str(man.get("manifest_hmac") or "").strip():
                    continue
                raw_mf = man.get("files")
                man_files: dict[str, Any] = raw_mf if isinstance(raw_mf, dict) else {}
                raw_ms = man.get("sha256")
                man_shas: dict[str, Any] = raw_ms if isinstance(raw_ms, dict) else {}
                raw_fa = str(man_files.get("fa_xml") or "").strip()
                expected_fa_sha = str(man_shas.get("fa_xml") or "").strip()
                if not raw_fa or not expected_fa_sha:
                    continue
                b_fa = Path(raw_fa) if Path(raw_fa).is_absolute() else (bd / raw_fa)
                if not b_fa.is_file():
                    b_fa = bd / Path(raw_fa).name
                if not b_fa.is_file():
                    continue
                try:
                    b_fa.resolve().relative_to(bd.resolve())
                except (ValueError, OSError):
                    continue
                if sha256_file(b_fa) != expected_fa_sha:
                    continue
                fa_vins_b = extract_fa_xml_vins(b_fa)
                if not fa_vins_b or fa_vins_match_target(fa_vins_b, vin_u) is not None:
                    continue
                bkp_ser = _extract_series_from_fa(str(b_fa))
                if bkp_ser:
                    ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                    if ms:
                        return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
                # Continue checking older verified backups if this FA series was unrecognized (#555)
    return "", ""


def _fresh_vehicle_ctx(
    arbiter: VehicleBusArbiter,
    vin: str = "",
    max_age_s: float = 300.0,
    voltage_max_age_s: float = 90.0,
    rpm_max_age_s: float = 90.0,
) -> dict[str, Any]:
    return arbiter.get_fresh_context(
        vin=vin,
        max_age_s=max_age_s,
        voltage_max_age_s=voltage_max_age_s,
        rpm_max_age_s=rpm_max_age_s,
    )


def _resolve_live_ctx(
    arbiter: VehicleBusArbiter,
    *,
    vin: str = "",
    voltage_v: float | None = None,
    rpm: float | None = None,
    enet_ip: str = "",
    interface: str = "",
    voltage_max_age_s: float = 90.0,
) -> tuple[str, float | None, float | None, str]:
    ctx = _fresh_vehicle_ctx(arbiter, vin, voltage_max_age_s=voltage_max_age_s, rpm_max_age_s=voltage_max_age_s)
    eff_vin = (vin or str(ctx.get("vin") or "")).strip().upper()
    eff_v = voltage_v if voltage_v is not None else ctx.get("voltage_v")
    eff_rpm = rpm if rpm is not None else ctx.get("rpm")
    cached_ip = str(ctx.get("target_ip") or "").strip()
    if not enet_ip and cached_ip and interface.strip():
        req_up = interface.strip().upper()
        req_is_dcan = req_up in _DCAN_INTERFACES
        cached_is_com = bool(normalize_com_port(cached_ip))
        cached_iface = str(ctx.get("interface") or "").strip().upper()
        req_fam = "dcan" if req_is_dcan else ("icom" if req_up.startswith("ICOM") else "enet")
        cached_fam = (
            "dcan" if (cached_iface in _DCAN_INTERFACES or cached_is_com)
            else ("icom" if cached_iface.startswith("ICOM") else ("enet" if cached_iface else ""))
        )
        if req_is_dcan != cached_is_com or (cached_fam and cached_fam != req_fam):
            cached_ip = ""
    eff_ip = (enet_ip or cached_ip).strip()
    return eff_vin, eff_v, eff_rpm, eff_ip


def create_server(
    cfg: BridgeConfig | None = None,
    orchestrator: ExecutionOrchestrator | None = None,
) -> MCPServer:
    cfg = orchestrator.cfg if orchestrator is not None else (cfg or load_config())
    orch = orchestrator or ExecutionOrchestrator(cfg)
    arbiter = orch.arbiter
    safety = orch.safety
    ista_kb = orch.ista_kb
    ista_net = orch.ista_net
    esys_cli = orch.esys_cli
    esys_java = orch.esys_java
    ocm_store = OpenCafdMapStore(cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir)
    _ocm_caf_struct_cache: dict[str, dict[str, Any]] = {}
    _ocm_caf_struct_lock = threading.Lock()

    _VER_CAFD_RE = re.compile(
        r"^(?:cafd[_-]?)?([0-9a-fA-F]{8})(?:\.caf\.|[_.\-])(\d{1,3})[_.](\d{1,3})[_.](\d{1,3})$",
        re.IGNORECASE,
    )

    def _normalize_versioned_caf_id(raw_caf: str) -> str:
        """Canonicalizes explicit versioned CAFD IDs (e.g. '000017be-062_010_112', 'cafd_000017be-062_010_112',
        'CAFD-000017BE-062.010.112') to 'cafd_000017be.caf.062_010_112' without guessing versions for bare 8-hex IDs."""
        eff = (raw_caf or "").strip()
        vm = _VER_CAFD_RE.fullmatch(eff)
        if vm:
            return f"cafd_{vm.group(1).lower()}.caf.{int(vm.group(2)):03d}_{int(vm.group(3)):03d}_{int(vm.group(4)):03d}"
        return eff

    def _is_confirmed_non_hybrid_single_dme_ice(vin_str: str, tci: dict[str, Any]) -> bool:
        """True ONLY when VIN + typekey confirm a single-bank ICE engine with NO PHEV/EV hybrid drive."""
        v_u = (vin_str or "").strip().upper()
        if v_u.startswith("WBY"):
            return False
        ch_u = str(tci.get("chassis") or "").strip().upper().split(" ")[0]
        if ch_u in ("I01", "I12", "I15", "I20", "J01", "J03", "J05"):
            return False
        eng_u = str(tci.get("engine") or "").strip().upper()
        if not eng_u.startswith(("B37", "B38", "B46", "B47", "B48", "B57", "B58", "N20", "N26", "N47", "N55", "N57")):
            return False
        mdl_l = str(tci.get("model") or "").strip().lower()
        if not mdl_l:
            return False
        if re.search(
            r"(?:edrive|phev|hybrid|electric|iperformance|\bi[34578x]\b|(?:cooper|countryman|clubman|aceman)\s+s\s*e\b|\bm?\d{2,3}x?l?e\b)",
            mdl_l,
        ):
            return False
        return True

    def _is_usable_svt_xml(xml_raw: Any, ecus_list: Any = None) -> bool:
        if not isinstance(xml_raw, str) or not xml_raw.strip():
            return False
        if ecus_list is not None:
            return isinstance(ecus_list, list) and len(ecus_list) > 0
        return "<ecu" in xml_raw.lower()

    def _resolve_short_caf_id(raw_caf: str) -> tuple[str, dict[str, Any]]:
        """Resolves a short 8-hex CAFD ID (e.g. '000017BE' or 'cafd_000017be') to latest installed PSdZData CAFD,
        and canonicalizes versioned CAFD IDs to 'cafd_<8hex>.caf.<MMM>_<SSS>_<PPP>'."""
        eff = (raw_caf or "").strip()
        meta: dict[str, Any] = {}
        canon_ver = _normalize_versioned_caf_id(eff)
        if canon_ver != eff:
            return canon_ver, {"normalized_from": eff, "resolved_caf_id": canon_ver}
        short_m = re.fullmatch(r"(?:cafd[_-])?([0-9a-fA-F]{8})", eff, re.IGNORECASE)
        if short_m:
            cid_low = short_m.group(1).lower()
            swe_cafd_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
            if swe_cafd_dir.is_dir():
                caf_ver_re = re.compile(rf"^cafd_{re.escape(cid_low)}\.caf\.(\d+)_(\d+)_(\d+)$", re.IGNORECASE)
                matched_cands: list[tuple[tuple[int, int, int], str]] = []
                for p in swe_cafd_dir.glob(f"cafd_{cid_low}.caf.*"):
                    if not p.is_file():
                        continue
                    vm = caf_ver_re.fullmatch(p.name)
                    if vm:
                        matched_cands.append(((int(vm.group(1)), int(vm.group(2)), int(vm.group(3))), p.name))
                matched_cands.sort(key=lambda item: (item[0], item[1]))
                cands = [name for _, name in matched_cands]
                if cands:
                    eff = cands[-1]
                    meta = {
                        "resolved_from_short_id": raw_caf.strip(),
                        "resolved_caf_id": eff,
                        "available_versions_count": len(cands),
                        "available_versions_latest": cands[-5:],
                    }
        return eff, meta

    def _get_ocm_caf_struct(caf_target: str) -> dict[str, Any] | None:
        key = (caf_target or "").strip().lower()
        if not key or not ocm_store.available:
            return None
        with _ocm_caf_struct_lock:
            cached = _ocm_caf_struct_cache.get(key)
        if cached is not None:
            return cached
        try:
            insp = esys_java.call("inspect_caf", {"target": caf_target}, timeout_s=60.0)
            if isinstance(insp, dict) and insp.get("ok"):
                with _ocm_caf_struct_lock:
                    if len(_ocm_caf_struct_cache) >= 32 and key not in _ocm_caf_struct_cache:
                        _ocm_caf_struct_cache.pop(next(iter(_ocm_caf_struct_cache)))
                    _ocm_caf_struct_cache[key] = insp
                return insp
        except Exception:
            return None
        return None

    class _BmwMcpServer(MCPServer):
        """MCPServer subclass that sets MCP CallToolResult.is_error=True whenever a tool returns ok=False (#164)."""

        async def call_tool(self, name: str, arguments: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
            result = await super().call_tool(name, arguments, *args, **kwargs)
            try:
                content = getattr(result, "content", None)
                if isinstance(content, list) and len(content) == 1:
                    txt = getattr(content[0], "text", None)
                    if isinstance(txt, str) and txt.lstrip().startswith("{"):
                        parsed = json.loads(txt)
                        if isinstance(parsed, dict) and parsed.get("ok") is False:
                            if hasattr(result, "is_error"):
                                result.is_error = True
                            elif hasattr(result, "isError"):
                                result.isError = True
            except Exception:
                pass
            return result

    mcp = _BmwMcpServer(
        "bmw-ai-bridge",
        instructions=(
            "100% Universal BMW Group E-Sys 25.10 + PSdZData 4.62.12 (all 23 Baureihenverbunde) + OpenCAFDMap untrimmer + 23 XML Cheat Sheets (2,970+ codes) + ISTA+ 4.62.11 + EDIABAS 7.7.3 + EdiabasLib USB K+DCAN MCP Bridge "
            "(40 tools, 10 resources `bmw://...`, 6 guided prompts). "
            "QUICK WORKFLOW MAP:\n"
            "- Startup: call `bridge_doctor(compact=True)` (low-token health check), then `vehicle_discover_enet` -> `vehicle_connect`.\n"
            "- Diagnostics & Pre-Purchase Audit: `vehicle_health_report` or `vehicle_pre_purchase_audit` -> `ista_calculate_test_plan`, `ista_fault_lookup`, `ista_component_lookup`, `ista_wiring_diagram`, `ista_torques_and_specs`.\n"
            "- FDL Coding & RE Knowledge Base (E/F/I/classic G CAFDs): `vehicle_snapshot_backup(vin=..., include_ncds=True)` -> search ready codes via `esys_fdl_patch_ncd(search_cheatsheets='...', caf_id=...)` OR search untrimmed BMW parameter names via `esys_cafd_inspect_search(caf_id='000017BE', query='...')` (OpenCAFDMap auto-untrims trimmed PSdZData 4.62.12 CAFDs & resolves symbolic function/option names; warn the user whenever `name_verified=False`) -> persist newly reverse-engineered trimmed '.' parameter names via `esys_cafd_inspect_search(mode='save_name', caf_id=..., name_entries=[...])` (upstream OpenCAFDMap `my_names.tsv` format with verified/unverified provenance) AND save PSdZ-validated XML cheat codes (+ `[UNDO]`) via `esys_fdl_patch_ncd(save_cheatsheet=True, also_save_ocm_names=True)` -> preview via `esys_fdl_patch_ncd(preview_only=True)` -> write patched `.ncd` & verify with `esys_diff_compare(mode='ncd_vs_ncd')` -> `esys_coding_execute(coding_type='ncd', dry_run=True)` -> refresh `vehicle_connect` if >10s elapsed -> `esys_coding_execute(..., dry_run=False, confirm_plan_hash=...)`.\n"
            "- VO/FA Retrofit: `esys_fa_edit` (validates via PSdZ + offline SA/typekey dictionary) -> `esys_coding_plan_diff` -> `esys_fa_edit(write_to_vcm=True)` -> `esys_coding_execute(coding_type='fa')`.\n"
            "- Service / Adaptations / Clear DTCs: `ista_abl_session(action='service_procedures'|'run_service_procedure'|'inspect_abl'|'execute_abl')`, `ediabas_clear_faults`.\n"
            "- Safety & Limits: ALL mutating tools default to `dry_run=True`, enforce fresh live EDIABAS telemetry (max age 15s; 10s for flash — re-run `vehicle_connect` right before live writes), require one-shot SHA-256 `confirm_plan_hash`, and protect DME/DDE `0x12` & `0x13` by default. Newest Secure Coding 2.0 (NCD 2.0 / CAFD2) ECUs require online BMW cryptographic signing."
        ),
    )

    register_resources_and_prompts(mcp, cfg=cfg, arbiter=arbiter, safety=safety, ista_kb=ista_kb)
    ui_bus = McpUiEventBus(cfg.paths.audit_dir)
    set_tool_observer(ui_bus)
    from .mcp_helpers import wrap_tool_errors as _base_wrap_tool_errors

    @contextlib.contextmanager
    def _ediabas_bus_lease(owner: BusOwner, operation: str, **kwargs: Any) -> Any:
        """Acquires arbiter bus lease and warm-releases EDIABAS session (__apiEnd) BEFORE dropping the bus mutex."""
        with arbiter.acquire(owner, operation, **kwargs):
            try:
                yield
            finally:
                try:
                    if not arbiter.get_unresolved_operation() and hasattr(ista_net, "release_ediabas_session"):
                        ista_net.release_ediabas_session()
                except Exception:
                    pass

    def wrap_tool_errors(fn: Any) -> Any:
        return _base_wrap_tool_errors(fn, observer=ui_bus)

    def _bounded(data: Any, prefix: str = "mcp_output", max_bytes: int = 80_000) -> str:
        return json_bounded(data, exports_dir=cfg.paths.exports_dir, max_bytes=max_bytes, spill_prefix=prefix)

    class _UnresolvedExecutionAbort(Exception):
        def __init__(self, res: dict[str, Any], latch: dict[str, Any], operation: str) -> None:
            super().__init__(str(res.get("error") or res.get("error_text") or f"Operation '{operation}' ended in UNKNOWN state"))
            self.res = res
            self.latch = latch
            self.operation = operation

    def _latch_if_unresolved(
        res: Any,
        *,
        owner: str,
        operation: str,
        default_proc: str = "BmwIstaBridge.exe",
        vin_hint: str = "",
    ) -> dict[str, Any] | None:
        """Delegates to ExecutionOrchestrator.latch_unresolved_result (SSOT for UNKNOWN bus latching)."""
        latch = orch.latch_unresolved_result(
            res,
            owner=owner,
            operation=operation,
            default_proc=default_proc,
            vin_hint=vin_hint,
        )
        if latch is not None and isinstance(res, dict):
            res["ok"] = False
        return latch

    def _allowed_ta_result_roots(*, include_extended_parse_roots: bool = False) -> tuple[Path, ...]:
        """Single Source of Truth for allowed ISTA TestAutomation result directories (synced with C# GetAllowedWriteRoots)."""
        ispi_proto_root = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "BMW" / "ISPI" / "data" / "protocols" / "ISTA"
        if include_extended_parse_roots:
            # parse_result must NOT allow arbitrary directories under system %TEMP%
            return (
                cfg.paths.exports_dir,
                cfg.paths.data_dir / "ista_results",
                cfg.paths.ista_home / "Temp",
                cfg.paths.ista_home / "Logs",
                cfg.paths.ista_release_bin / "TestAutomationResult",
                ispi_proto_root,
            )
        return (
            cfg.paths.exports_dir,
            cfg.paths.data_dir / "ista_results",
            Path(tempfile.gettempdir()),
            cfg.paths.ista_home / "Temp",
            cfg.paths.ista_home / "Logs",
            cfg.paths.ista_release_bin / "TestAutomationResult",
            ispi_proto_root,
        )

    def _build_guarded_esys_batch_callbacks(
        *,
        cmd: str,
        extras: list[str],
        no_conn_lower: set[str],
        should_attach_conn: bool,
        use_server: bool,
        log_prefix: str,
        secure_diagnostics: bool = False,
    ) -> tuple[Any, Any]:
        """Single Source of Truth for TOCTOU snapshot-rewriting, .properties target binding, and dry/live E-Sys batch runners."""
        esys_cwd = cfg.paths.esys_home / "lib" / "environment"
        cmd_l = cmd.lower()
        prop_target_cmds = {"-anflash", "-executefv", "-certexecution"}

        def _map_arg(a: str, pm: dict[str, str]) -> str:
            s = str(a or "").strip()
            if s in pm:
                return pm[s]
            cand = _resolve_existing_path_candidates(s, esys_cwd, cfg.paths.esys_home)
            if cand is not None and str(cand) in pm:
                return pm[str(cand)]
            return a

        def _build_args(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            path_map: dict[str, str] | None = None,
        ) -> tuple[list[str], str]:
            pm = path_map or {}
            b_args = [cmd] + [_map_arg(a, pm) for a in extras]
            c_str = ""
            if should_attach_conn and not use_server:
                c_cfg = esys_cli.write_connection_config(
                    project=ctx.project,
                    vehicle_info=ctx.vehicle_info,
                    interface=ctx.interface,
                    enet_ip=ctx.enet_ip,
                    vin=ctx.vin,
                    secure_diagnostics=secure_diagnostics,
                    require_explicit_target=explicit_target,
                )
                c_str = str(c_cfg)
                b_args += ["-connection", c_str]
            return b_args, c_str

        def _dry_cb(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            if cmd_l in no_conn_lower:
                prop_err = _validate_properties_target_binding(
                    extras,
                    expected_vin=ctx.vin,
                    expected_ip=ctx.enet_ip,
                    expected_port=_default_psdz_port(ctx.interface),
                    base_dir=esys_cwd,
                    extra_base_dirs=(cfg.paths.esys_home,),
                    require_bound_target=(not use_server and cmd_l in prop_target_cmds),
                )
                if prop_err:
                    return {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "blocked_by_safety": True, "error": prop_err}
            try:
                b_args, c_str = _build_args(ctx, explicit_target=bool(getattr(pf, "passed", False)))
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            r = esys_cli.run_batch(b_args, use_server=use_server, dry_run=True, log_prefix=log_prefix)
            if c_str:
                r["connection_config"] = c_str
            return r

        def _live_cb(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            snap_extras = [_map_arg(a, grant.verified_path_map) for a in extras]
            _rewrite_snapshotted_properties_files(
                snap_extras,
                grant.verified_path_map,
                inspect_all_text=(cmd_l in no_conn_lower),
                base_dirs=(esys_cwd, cfg.paths.esys_home),
            )
            if cmd_l in no_conn_lower:
                prop_err = _validate_properties_target_binding(
                    snap_extras,
                    expected_vin=ctx.vin,
                    expected_ip=ctx.enet_ip,
                    expected_port=_default_psdz_port(ctx.interface),
                    base_dir=esys_cwd,
                    extra_base_dirs=(cfg.paths.esys_home,),
                    require_bound_target=(not use_server and cmd_l in prop_target_cmds),
                )
                if prop_err:
                    return {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "blocked_by_safety": True, "error": prop_err}
            try:
                b_args, c_str = _build_args(ctx, explicit_target=True, path_map=grant.verified_path_map)
            except ValueError as ve:
                return {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
            r = esys_cli.run_batch(b_args, use_server=use_server, dry_run=False, log_prefix=log_prefix)
            if c_str:
                r["connection_config"] = c_str
            return r

        return _dry_cb, _live_cb

    def _resolve_transport_target(
        interface: str,
        *,
        enet_ip: str = "",
        com_port: str = "",
    ) -> tuple[str, str, list[str]]:
        """Resolves ENET IP vs K+DCAN COM port cleanly without conflating transport parameters."""
        iface_u = (interface or "ENET").strip().upper()
        if iface_u in _DCAN_INTERFACES:
            chosen_com, dcan_notes = select_dcan_com_port(com_port=com_port, enet_ip=enet_ip)
            return chosen_com, chosen_com, dcan_notes
        notes: list[str] = []
        if com_port.strip():
            notes.append(f"Ignoring com_port='{com_port}' because interface='{interface}' is not a serial K+DCAN interface.")
        return enet_ip.strip(), "", notes

    def _infer_vehicle_architecture(
        *,
        series_hint: str = "",
        vin_hint: str = "",
        ctx_prev: dict[str, Any] | None = None,
        interface: str = "",
        target: str = "",
    ) -> str:
        """Infers BMW vehicle architecture from series/VIN/cached context — NEVER from the adapter type (ENET vs K+DCAN)!"""
        if series_hint.strip():
            arch = str(resolve_bmw_platform(series_hint).get("architecture") or "")
            if arch and arch != "UNKNOWN":
                return arch
        if is_valid_vin(vin_hint):
            vd = ista_kb.decode_vin_offline(vin_hint.strip().upper())
            ch = str((vd.get("type_code_info") or {}).get("chassis") or "").split()
            if ch:
                arch = str(resolve_bmw_platform(ch[0]).get("architecture") or "")
                if arch and arch != "UNKNOWN":
                    return arch
        if ctx_prev and ctx_prev.get("architecture"):
            # Only reuse cached architecture when 3-way interface family (dcan/icom/enet) & target match (#161)
            prev_fam = _interface_family_3way(str(ctx_prev.get("interface") or ""))
            cur_fam = _interface_family_3way(interface)
            if cur_fam and prev_fam and prev_fam != cur_fam:
                return ""
            prev_tgt = str(ctx_prev.get("target_ip") or "").strip().upper()
            cur_tgt = (target or "").strip().upper()
            if cur_tgt and prev_tgt and cur_tgt != prev_tgt:
                return ""
            return str(ctx_prev["architecture"])
        return ""

    def _probe_live_architecture_with_prg(
        *,
        interface: str,
        target: str,
        hint_arch: str = "",
        fallback_arch: str = "BN2020_F_G_I",
        owner: str = "ediabas",
    ) -> tuple[str, str]:
        """Probes functional SGBDs (BN2020 f01 vs BN2000 E-series vs Motorrad) and returns `(arch, matched_func_prg)`."""
        if hint_arch:
            return hint_arch, ""
        for fprg, arch_name in (
            ("f01", "BN2020_F_G_I"),
            ("e89x", "BN2000_E_SERIES"),
            ("e60", "BN2000_E_SERIES"),
            ("e65", "BN2000_E_SERIES"),
            ("e70", "BN2000_E_SERIES"),
            ("r56", "BN2000_E_SERIES"),
            ("rr1", "BN2000_E_SERIES"),
            ("x_k001", "MOTORRAD"),
            ("x_ks01", "MOTORRAD"),
            ("x_x001", "MOTORRAD"),
            ("mrk24", "MOTORRAD"),
        ):
            pr = ista_net.call("ediabas_job", {"sgbd": fprg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": target})
            lt_pr = _latch_if_unresolved(pr, owner=owner, operation=f"probe_arch_{fprg}", default_proc="BmwIstaBridge.exe")
            if lt_pr is not None:
                raise UnresolvedExecutionError(
                    f"Live architecture probe '{fprg}.IDENT_FUNKTIONAL' ended in UNKNOWN/timeout state; bus latched safely.",
                    latch=lt_pr,
                    result=pr,
                    operation=f"probe_arch_{fprg}",
                )
            if pr.get("ok"):
                return arch_name, fprg
            if _is_hard_ediabas_init_error(pr):
                break
        return fallback_arch or "BN2020_F_G_I", ""

    def _probe_live_architecture(
        *,
        interface: str,
        target: str,
        hint_arch: str = "",
        fallback_arch: str = "BN2020_F_G_I",
        owner: str = "ediabas",
    ) -> str:
        """Probes functional SGBDs (BN2020 f01 vs BN2000 E-series vs Motorrad) inside an active EDIABAS session."""
        arch_out, _ = _probe_live_architecture_with_prg(
            interface=interface, target=target, hint_arch=hint_arch, fallback_arch=fallback_arch, owner=owner
        )
        return arch_out

    # =========================================================================
    # GROUP A: Setup, Discovery, Backup, Health & Safety (8 tools)
    # =========================================================================

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def bridge_doctor(compact: bool = False) -> str:
        """Run full environment diagnostics for E-Sys 25.10, PSdZData 4.62.12, ISTA+ 4.62.11, EDIABAS, compiled workers, external BMW processes, and bus state. Pass `compact=True` for a low-token startup summary."""
        report = run_doctor(cfg)
        bus = arbiter.status(check_external=True)
        kb_h = ista_kb.health()
        kb_ok = bool(kb_h.get("ok"))
        if not kb_ok:
            report["healthy"] = False
            report["ready_full"] = False
            report["error_count"] = int(report.get("error_count") or 0) + 1
            checks_list = report.get("checks")
            if isinstance(checks_list, list):
                checks_list.append({"name": "ista_kb_health", "ok": False, "severity": "error", "detail": kb_h})
        report["ok"] = bool(report.get("healthy"))
        if compact:
            checks_map = {str(c.get("name")): bool(c.get("ok")) for c in report.get("checks") or []}
            failing = [c for c in (report.get("checks") or []) if not c.get("ok") and c.get("severity") in ("error", "warning")]
            raw_ocm_det = next((c.get("detail") for c in (report.get("checks") or []) if c.get("name") == "opencafdmap"), None)
            ocm_det: dict[str, Any] = raw_ocm_det if isinstance(raw_ocm_det, dict) else {}
            return _json({
                "ok": report["ok"],
                "healthy": report.get("healthy"),
                "ready_full": report.get("ready_full"),
                "error_count": report.get("error_count"),
                "warning_count": report.get("warning_count"),
                "checks_ok": checks_map,
                "failing_checks": failing,
                "bus_locked": bool(bus.get("locked")),
                "unresolved_operation": bus.get("unresolved_operation"),
                "external_bmw_processes": bus.get("external_bmw_processes") or [],
                "ista_kb_ok": bool(kb_h.get("ok")),
                "opencafdmap": {
                    "available": bool(ocm_det.get("available")),
                    "bmw_untrimmed_cafds": ocm_det.get("bmw_untrimmed_cafds", 0),
                    "transferred_cafds": ocm_det.get("transferred_cafds", 0),
                    "custom_names_count": ocm_det.get("custom_names_count", 0),
                    "cheatsheet_xml_files": ocm_det.get("cheatsheet_xml_files", 0),
                    "sa_titles_count": ocm_det.get("sa_titles_count", 0),
                },
            })
        report["bus_arbiter"] = bus
        report["ista_kb"] = kb_h
        return _json(report)

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def bridge_setup(
        enable_ista_programming: bool | None = None,
        interface_mode: str | None = None,
        link_data_swi: bool = False,
    ) -> str:
        """Configure ISTA+ programming flags, ENET/ICOM/DCAN interface mode, data_swi NTFS junction, and data directories."""
        res = run_setup(
            cfg,
            enable_ista_programming=enable_ista_programming,
            interface_mode=interface_mode,
            link_data_swi=link_data_swi,
        )
        safety.write_audit("bridge_setup", res)
        return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_discover_enet(timeout_ms: int = 1500, probe_com_ports: bool = False) -> str:
        """Broadcast BMW HSFZ (UDP 6811) + DoIP (UDP 13400) discovery packets to auto-detect ENET gateway IP, VIN, MAC, and protocol, AND inspect Windows USB K+DCAN COM ports (VID/PID, FTDI driver, LatencyTimer, optional non-destructive port open check) + EdiabasLib readiness."""
        res = ista_net.call("enet_discover", {"timeout_ms": max(300, min(int(timeout_ms), 5000))}, timeout_s=15.0)
        res["usb_dcan"] = ista_net.dcan_info(probe_open=probe_com_ports)
        res["external_bmw_processes"] = arbiter.detect_external_bus_holders()
        return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_connect(
        interface: str = "",
        enet_ip: str = "",
        com_port: str = "",
        vin_hint: str = "",
        series_hint: str = "",
        auto_discover_enet: bool = True,
    ) -> str:
        """Universally connect to ANY BMW/MINI/Rolls-Royce/Motorrad vehicle via genuine EDIABAS api64.dll (auto-discovering ENET/DoIP v2/v3 IP or FTDI K+DCAN COM port, decoupled vehicle architecture BN2020/E-series/Motorrad, gateway PRG, VIN, KL30 voltage, and engine/BEV RPM)."""
        interface = (interface or cfg.vehicle.default_interface or "ENET").strip()
        if interface.upper() in ("ENET", "ETHERNET", "DOIP") and not (enet_ip or "").strip() and cfg.vehicle.default_enet_ip:
            enet_ip = cfg.vehicle.default_enet_ip
        try:
            eff_ip, resolved_com, transport_notes = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        req_vin_hint = _normalize_ecu_vin(vin_hint)
        discovery: dict[str, Any] | None = None
        discovered_vin = ""
        if interface.strip().upper() in ("ENET", "ETHERNET", "DOIP") and not eff_ip and auto_discover_enet:
            discovery = ista_net.call("enet_discover", {"timeout_ms": 1200}, timeout_s=10.0)
            eff_ip, discovered_vin, sel_err = _select_discovered_enet_vehicle(
                discovery.get("vehicles") or [], vin_hint=req_vin_hint, discovery=discovery
            )
            if sel_err is not None:
                return sel_err

        ext_state = arbiter.external_bus_state()
        ext_procs = list(ext_state.get("processes") or [])
        inferred_hint_arch = _infer_vehicle_architecture(series_hint=series_hint, vin_hint=discovered_vin or vin_hint)
        plat_hint = resolve_bmw_platform(series_hint) if series_hint else {}

        with _ediabas_bus_lease("ediabas", "vehicle_connect", interface=interface, target_ip=eff_ip, vin=discovered_vin or vin_hint):
            # Capture previous-vehicle context BEFORE clearing so sticky automatic-transmission detection (prev_known_egs) works (MCP-1)
            prev_vc_snapshot = arbiter.get_fresh_context()
            # Invalidate any cached previous-vehicle identity/telemetry BEFORE probing the new target so a failed
            # ediabas_init or probe can NEVER leave Car A's context fresh for subsequent operations!
            arbiter.clear_vehicle_context()
            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_ci = _latch_if_unresolved(init_res, owner="ediabas", operation="vehicle_connect_init", default_proc="BmwIstaBridge.exe")
            if lt_ci is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_connect aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(lt_ci.get("persisted")),
                        "unresolved_operation": lt_ci,
                        "step": "ediabas_init",
                        "detail": init_res,
                    },
                )
            if not init_res.get("ok"):
                return _json({
                    "ok": False,
                    "step": "ediabas_init",
                    "interface": interface,
                    "enet_ip": eff_ip if not resolved_com else "",
                    "com_port": resolved_com,
                    "transport_notes": transport_notes,
                    "discovery": discovery,
                    "external_bmw_processes": ext_procs,
                    "detail": init_res,
                })

            # 1. Dynamic architecture & functional probe — decoupled from adapter type!
            # Always probe BN2020 (f01) AND E-series/Motorrad/RR cleanly, prioritizing explicit series/VIN hint first.
            func_candidates: list[tuple[str, str]] = []
            if plat_hint.get("functional_prg"):
                func_candidates.append((plat_hint["functional_prg"], plat_hint["architecture"]))
            elif inferred_hint_arch == "BN2000_E_SERIES":
                func_candidates += [
                    ("e89x", "BN2000_E_SERIES"), ("e60", "BN2000_E_SERIES"), ("e65", "BN2000_E_SERIES"),
                    ("e70", "BN2000_E_SERIES"), ("r56", "BN2000_E_SERIES"), ("rr1", "BN2000_E_SERIES"),
                ]
            elif inferred_hint_arch == "MOTORRAD":
                func_candidates += [("x_k001", "MOTORRAD"), ("x_ks01", "MOTORRAD"), ("x_x001", "MOTORRAD"), ("mrk24", "MOTORRAD")]
            func_candidates += [
                ("f01", "BN2020_F_G_I"),
                ("e89x", "BN2000_E_SERIES"),
                ("e60", "BN2000_E_SERIES"),
                ("e65", "BN2000_E_SERIES"),
                ("e70", "BN2000_E_SERIES"),
                ("r56", "BN2000_E_SERIES"),
                ("rr1", "BN2000_E_SERIES"),
                ("x_k001", "MOTORRAD"),
                ("x_ks01", "MOTORRAD"),
                ("x_x001", "MOTORRAD"),
                ("mrk24", "MOTORRAD"),
            ]

            def _vc_job(op_tag: str, params: dict[str, Any]) -> dict[str, Any]:
                r = ista_net.call("ediabas_job", params)
                lt = _latch_if_unresolved(
                    r,
                    owner="ediabas",
                    operation=f"vehicle_connect_{op_tag}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=req_vin_hint if is_valid_vin(req_vin_hint) else "",
                )
                if lt is not None:
                    raise _UnresolvedExecutionAbort(r if isinstance(r, dict) else {"raw": r}, lt, f"vehicle_connect_{op_tag}")
                return r

            try:
                func_probe: dict[str, Any] = {"ok": False}
                detected_arch = inferred_hint_arch or plat_hint.get("architecture") or "BN2020_F_G_I"
                detected_func_prg = ""
                seen_fc: set[str] = set()
                for fprg, arch_name in func_candidates:
                    if fprg in seen_fc:
                        continue
                    seen_fc.add(fprg)
                    pr = _vc_job(f"ident_{fprg}", {"sgbd": fprg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                    if pr.get("ok"):
                        func_probe = pr
                        detected_arch = arch_name
                        detected_func_prg = fprg
                        break

                # 2. Dynamic gateway / body controller resolution via .grp (works across CAS/FEM/BDC/BDC_G05/BCP/ZGW/E-series/Motorrad)
                gw_candidates = (
                    ["d_cas", "d_zgm", "d_kombi"] if detected_arch == "BN2000_E_SERIES"
                    else (["g_mrzgw", "g_mrkomb", "x_kombi"] if detected_arch == "MOTORRAD" else ["g_cas", "g_zgw", "g_kombi"])
                )
                gw_ident: dict[str, Any] = {"ok": False}
                gw_sgbd = ""
                gw_prg = ""
                for g in gw_candidates:
                    gi = _vc_job(f"gw_{g}", {"sgbd": g, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if gi.get("ok"):
                        gw_ident = gi
                        gw_sgbd = g
                        gw_prg = str(extract_first_value(gi, ("VARIANTE", "ECU_SGBD")) or g).strip().lower()
                        break

                # 3. Universal VIN extraction (C_FG_LESEN / STATUS_FAHRGESTELLNUMMER / AIF_LESEN / IDENT) — never trust unverified vin_hint as live ECU VIN!
                gw_vin_res: dict[str, Any] = {"ok": False}
                raw_vin = _extract_ecu_vin_from_result(gw_ident)
                if not is_valid_vin(raw_vin):
                    vin_probe_order = ([gw_sgbd] if gw_sgbd else []) + [g for g in gw_candidates if g != gw_sgbd]
                    for v_sgbd in vin_probe_order:
                        for vjob in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN"):
                            vr = _vc_job(f"vin_{v_sgbd}_{vjob}", {"sgbd": v_sgbd, "job": vjob, "interface": interface, "remote_host": eff_ip})
                            if vr.get("ok"):
                                gw_vin_res = vr
                                cand_v = _extract_ecu_vin_from_result(vr)
                                if is_valid_vin(cand_v):
                                    raw_vin = cand_v
                                    break
                        if is_valid_vin(raw_vin):
                            break
                # Compare direct EDIABAS VIN vs ENET discovery VIN whenever BOTH are valid (#157)
                if is_valid_vin(raw_vin) and is_valid_vin(discovered_vin) and raw_vin != discovered_vin:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Conflicting vehicle VINs on '{eff_ip}': ENET discovery reported '{discovered_vin}' while direct EDIABAS ECU read returned '{raw_vin}'. Refusing to bind session context.",
                        extra={
                            "discovered_vin": discovered_vin,
                            "ediabas_vin": raw_vin,
                            "enet_ip": eff_ip if not resolved_com else "",
                            "com_port": resolved_com,
                            "discovery": discovery,
                        },
                    )
                vin_source = "live_ediabas" if is_valid_vin(raw_vin) else ("enet_discovery" if is_valid_vin(discovered_vin) else "none")
                verified_vin = raw_vin if is_valid_vin(raw_vin) else discovered_vin
                if req_vin_hint and verified_vin:
                    vin_ok = (
                        (len(req_vin_hint) == 17 and verified_vin == req_vin_hint)
                        or (len(req_vin_hint) == 7 and verified_vin.endswith(req_vin_hint))
                        or (len(req_vin_hint) not in (7, 17) and verified_vin == req_vin_hint)
                    )
                    if not vin_ok:
                        return err_response(
                            "ERR_VIN_MISMATCH",
                            f"Connected vehicle VIN '{verified_vin}' (IP '{eff_ip}') does NOT match requested vin_hint '{req_vin_hint}'. Refusing to bind session context to a different vehicle.",
                            extra={
                                "requested_vin_hint": req_vin_hint,
                                "actual_vehicle_vin": verified_vin,
                                "enet_ip": eff_ip if not resolved_com else "",
                                "com_port": resolved_com,
                                "discovery": discovery,
                            },
                        )
                vin = verified_vin or (req_vin_hint if is_valid_vin(req_vin_hint) else "")

                # 4. Universal KL30 battery voltage probe (resolved gateway -> motor IBS -> EV SME -> KOMBI)
                volt_probe: dict[str, Any] = {"ok": False}
                voltage_v: float | None = None
                volt_attempts = []
                if gw_sgbd:
                    volt_attempts += [
                        (gw_sgbd, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30L1"),
                        (gw_sgbd, "STATUS_LESEN", "ARG;SPANNUNG_KLEMMEN"),
                        (gw_sgbd, "STATUS_UBATT", ""),
                    ]
                motor_grp = (
                    "d_motor" if detected_arch == "BN2000_E_SERIES"
                    else ("g_mrmot" if detected_arch == "MOTORRAD" else "g_motor")
                )
                kombi_grp_conn = (
                    "d_kombi" if detected_arch == "BN2000_E_SERIES"
                    else ("g_mrkomb" if detected_arch == "MOTORRAD" else "g_kombi")
                )
                volt_attempts += [
                    (motor_grp, "STATUS_MESSWERTE_IBS", ""),
                    (motor_grp, "STATUS_UBATT", ""),
                    ("g_sme", "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
                    (kombi_grp_conn, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
                ]
                if detected_arch == "BN2000_E_SERIES":
                    volt_attempts += [
                        (kombi_grp_conn, "STATUS_KLEMMENSPANNUNG", ""),
                        (kombi_grp_conn, "STATUS_BATTERIESPANNUNG", ""),
                    ]
                zero_volt_probe: dict[str, Any] | None = None
                voltage_measured_mono: float | None = None
                for v_sgbd, v_job, v_args in volt_attempts:
                    vp = _vc_job(f"volt_{v_sgbd}", {"sgbd": v_sgbd, "job": v_job, "args": v_args, "interface": interface, "remote_host": eff_ip})
                    if not vp.get("ok"):
                        continue
                    v_volts = _extract_voltage_v(vp)
                    if v_volts is not None:
                        if v_volts > 0.0:
                            volt_probe = vp
                            voltage_v = v_volts
                            voltage_measured_mono = time.monotonic()
                            break
                        if zero_volt_probe is None:
                            zero_volt_probe = vp
                            voltage_measured_mono = time.monotonic()
                if voltage_v is None and zero_volt_probe is not None:
                    volt_probe = zero_volt_probe
                    voltage_v = 0.0

                # 5. Universal Engine RPM / BEV standstill detection (g_motor -> d_motor -> EV g_eme/g_sme)
                rpm_probe: dict[str, Any] = {"ok": False}
                rpm: float | None = None
                rpm_measured_mono: float | None = None
                drivetrain = "unknown"
                connect_discovered_ecus: dict[str, str] = {}
                if gw_sgbd and gw_prg:
                    connect_discovered_ecus[gw_sgbd.lower()] = gw_prg
                motor_ident = _vc_job(f"motor_{motor_grp}", {"sgbd": motor_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                if motor_ident.get("ok"):
                    motor_prg = str(extract_first_value(motor_ident, ("VARIANTE", "ECU_SGBD")) or "").lower()
                    if motor_prg:
                        connect_discovered_ecus[motor_grp.lower()] = motor_prg
                    drivetrain = "ice_diesel" if (motor_prg.startswith("dde") or bool(re.match(r"^d[4-9]\d", motor_prg))) else "ice_petrol"
                    for r_job, r_args in (
                        ("STATUS_LESEN", "ARG;INMOT"),
                        ("STATUS_MOTORDREHZAHL", ""),
                        ("STATUS_DREHZAHL", ""),
                        ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
                    ):
                        rp = _vc_job(f"rpm_{r_job}", {"sgbd": motor_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                        if rp.get("ok"):
                            rv = _extract_engine_rpm(rp)
                            if rv is not None:
                                rpm_probe = rp
                                rpm = rv
                                rpm_measured_mono = time.monotonic()
                                break
                    # Check for V8/V12 Bank 2 DME2 (0x13) and cross-check RPM across both DMEs (#499 [P1])
                    motor2_grp = "d_motor2" if detected_arch == "BN2000_E_SERIES" else "g_motor2"
                    m2_ident = _vc_job(f"motor2_{motor2_grp}", {"sgbd": motor2_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if m2_ident.get("ok"):
                        drivetrain = "dual_dme"
                        m2_prg = str(extract_first_value(m2_ident, ("VARIANTE", "ECU_SGBD")) or "").lower()
                        if m2_prg:
                            connect_discovered_ecus[motor2_grp.lower()] = m2_prg
                        rpm2: float | None = None
                        rpm2_probe: dict[str, Any] = {"ok": False}
                        for r_job, r_args in (
                            ("STATUS_LESEN", "ARG;INMOT"),
                            ("STATUS_MOTORDREHZAHL", ""),
                            ("STATUS_DREHZAHL", ""),
                            ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
                        ):
                            rp2 = _vc_job(f"rpm2_{r_job}", {"sgbd": motor2_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                            if rp2.get("ok"):
                                rv2 = _extract_engine_rpm(rp2)
                                if rv2 is not None:
                                    rpm2_probe = rp2
                                    rpm2 = rv2
                                    break
                        if rpm is not None and rpm2 is not None:
                            if (rpm <= 0.0 < rpm2) or (rpm2 <= 0.0 < rpm):
                                # Contradictory 0 vs running RPM across Bank 1 & Bank 2 -> fail closed (unknown)
                                rpm = None
                                rpm_measured_mono = None
                            else:
                                if rpm2 > rpm:
                                    rpm_probe = rpm2_probe
                                rpm = max(rpm, rpm2)
                                rpm_measured_mono = time.monotonic()
                        elif rpm is None and rpm2 is not None:
                            if rpm2 > 0.0:
                                rpm = rpm2
                                rpm_probe = rpm2_probe
                                rpm_measured_mono = time.monotonic()
                            else:
                                # Bank 1 RPM unavailable while Bank 2 reads 0 -> cannot confirm both banks stopped
                                rpm = None
                                rpm_measured_mono = None
                        elif rpm is not None and rpm2 is None and rpm <= 0.0:
                            # Bank 1 reads 0 while Bank 2 RPM unavailable -> fail closed (unknown)
                            rpm = None
                            rpm_measured_mono = None
                elif detected_arch != "BN2000_E_SERIES":
                    # EV / PHEV check (#007 [P1]): IFH-0009 on g_motor does NOT prove pure BEV or 0 RPM
                    # (a PHEV with an unresponsive DME can still have a running ICE while wheels are stationary).
                    # Never synthesize rpm=0.0 or drivetrain='bev' without an independent motor RPM measurement.
                    eme_id = _vc_job("bev_eme", {"sgbd": "g_eme", "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    sme_id = _vc_job("bev_sme", {"sgbd": "g_sme", "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                    if eme_id.get("ok") or sme_id.get("ok"):
                        drivetrain = "phev_or_ev_unconfirmed"

                # 5b. Best-effort live vehicle speed (DSC/MRABS) & gear selector (EGS) probes for standstill verification
                vehicle_speed_kmh: float | None = None
                speed_measured_mono: float | None = None
                gear_position: str = ""
                gear_measured_mono: float | None = None
                dsc_grp = "d_dsc" if detected_arch == "BN2000_E_SERIES" else ("g_mrabs" if detected_arch == "MOTORRAD" else "g_dsc")
                spd_jobs = (
                    (("STATUS_RADGESCHWINDIGKEIT", ""), ("STATUS_LESEN", "ARG;GESCHWINDIGKEIT_RAD"))
                    if detected_arch == "BN2000_E_SERIES"
                    else (("STATUS_LESEN", "ARG;GESCHWINDIGKEIT_RAD"),)
                )
                spd_probe: dict[str, Any] = {"ok": False}
                for sj, sa in spd_jobs:
                    spd_probe = _vc_job(f"speed_{dsc_grp}", {"sgbd": dsc_grp, "job": sj, "args": sa, "interface": interface, "remote_host": eff_ip})
                    if spd_probe.get("ok"):
                        sv = extract_max_numeric_value(spd_probe, ("GESCHWINDIGKEIT", "SPEED", "V_RAD", "RAD_GESCHW"))
                        if sv is not None:
                            vehicle_speed_kmh = round(float(sv), 2)
                            speed_measured_mono = time.monotonic()
                            break
                def _extract_gear_from_probe(gp: dict[str, Any]) -> tuple[str, list[str]]:
                    if not isinstance(gp, dict) or not gp.get("ok"):
                        return "", []
                    _gear_hints = ("WAEHLHEBEL", "STELLUNG", "GANG", "GEAR", "WH_POSITION", "GETRIEBEPOSITION")
                    _textual_gear_tokens = {
                        "P", "N", "D", "R", "S", "M", "L", "B",
                        "PARK", "PARKEN", "NEUT", "NEUTRAL", "LEERLAUF",
                        "DRIVE", "FAHREN", "REVERSE", "RUECKWAERTS", "SPORT", "MANUAL",
                        "M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8",
                        "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8",
                        "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8",
                    }

                    def _norm_gear_label(val: Any, *, is_text: bool) -> tuple[str, bool]:
                        gv_s = re.sub(r"\s+", " ", str(val).strip().upper())
                        if not gv_s:
                            return ("", False)
                        if gv_s in {"P", "PARK", "PARKEN", "POSITION P", "STELLUNG P"}:
                            return ("P", True)
                        if gv_s in {"N", "NEUT", "NEUTRAL", "LEERLAUF", "POSITION N", "STELLUNG N"}:
                            return ("N", True)
                        if gv_s in {"D", "DRIVE", "FAHREN", "POSITION D", "STELLUNG D"}:
                            return ("D", True)
                        if gv_s in {"R", "REVERSE", "RUECKWAERTS", "POSITION R", "STELLUNG R"}:
                            return ("R", True)
                        if is_text or gv_s in _textual_gear_tokens:
                            return (gv_s, True)
                        return (f"RAW:{gv_s}", False)

                    text_labels: set[str] = set()
                    non_text_labels: set[str] = set()
                    for grow in gp.get("sets") or []:
                        if not isinstance(grow, dict):
                            continue
                        for gk, gv_item in grow.items():
                            gku = str(gk).upper()
                            if gv_item in (None, "") or isinstance(gv_item, bool):
                                continue
                            if not any(h in gku for h in _gear_hints):
                                continue
                            if gku.endswith("_TEXT"):
                                nl, _ = _norm_gear_label(gv_item, is_text=True)
                                if nl:
                                    text_labels.add(nl)
                            elif not gku.endswith(("_EINH", "_UNIT", "_INFO", "_MIN", "_MAX", "_STATUS", "_NAME", "_BEZ")):
                                nl, is_textual = _norm_gear_label(gv_item, is_text=False)
                                if nl:
                                    if is_textual:
                                        text_labels.add(nl)
                                    else:
                                        non_text_labels.add(nl)
                    if len(text_labels) == 1:
                        return next(iter(text_labels)), []
                    if len(text_labels) > 1:
                        return "", sorted(text_labels)
                    if len(non_text_labels) == 1:
                        return next(iter(non_text_labels)), []
                    if len(non_text_labels) > 1:
                        return "", sorted(non_text_labels)
                    return "", []

                egs_grp = "d_egs" if detected_arch == "BN2000_E_SERIES" else "g_egs"
                gear_probe: dict[str, Any] = {"ok": False}
                gear_conflict: list[str] = []
                egs_ident_probe: dict[str, Any] = {"ok": False}
                if detected_arch != "MOTORRAD" and drivetrain != "bev":
                    gear_jobs = (
                        (("STATUS_WH_POSITION", ""), ("STATUS_GETRIEBEPOSITION", ""), ("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"))
                        if detected_arch == "BN2000_E_SERIES"
                        else (("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"),)
                    )
                    first_ok_gear_probe: dict[str, Any] | None = None
                    for gj, ga in gear_jobs:
                        cand_gp = _vc_job(f"gear_{egs_grp}", {"sgbd": egs_grp, "job": gj, "args": ga, "interface": interface, "remote_host": eff_ip})
                        if cand_gp.get("ok"):
                            if first_ok_gear_probe is None:
                                first_ok_gear_probe = cand_gp
                            g_lbl, g_conf = _extract_gear_from_probe(cand_gp)
                            if g_lbl or g_conf:
                                gear_probe = cand_gp
                                gear_position = g_lbl
                                gear_conflict = g_conf
                                gear_measured_mono = time.monotonic() if g_lbl else None
                                break
                        elif first_ok_gear_probe is None:
                            gear_probe = cand_gp
                    if not gear_probe.get("ok") and first_ok_gear_probe is not None:
                        gear_probe = first_ok_gear_probe
                    if not gear_probe.get("ok") and spd_probe.get("ok"):
                        # Distinguish manual-transmission BMWs (no EGS fitted) from automatics whose gear read failed
                        egs_ident_probe = _vc_job(f"ident_{egs_grp}", {"sgbd": egs_grp, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
            except _UnresolvedExecutionAbort as ua:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    f"vehicle_connect aborted immediately because '{ua.operation}' returned UNKNOWN/process_left_running; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(ua.latch.get("persisted")),
                        "unresolved_operation": ua.latch,
                        "failed_probe": ua.res,
                    },
                )
            prev_vc_ctx = (
                prev_vc_snapshot
                if (verified_vin and isinstance(prev_vc_snapshot, dict) and prev_vc_snapshot.get("vin") == verified_vin)
                else None
            )
            prev_known_egs = bool(
                prev_vc_ctx
                and (
                    prev_vc_ctx.get("has_egs") is True
                    or any(k in (prev_vc_ctx.get("discovered_ecus") or {}) for k in ("g_egs", "d_egs"))
                )
            )
            fa_known_auto_egs = False
            fa_svt_confirmed_manual = False
            if verified_vin and not prev_known_egs and not gear_probe.get("ok") and not egs_ident_probe.get("ok"):
                # Cross-check verified Golden Backup FA.xml & SVT.xml for automatic vs confirmed manual transmission (P1-01)
                _auto_sa_codes = {"205", "206", "2TB", "2TC", "2TE", "2TF", "2MK"}
                try:
                    bkp_fa_dir = safety.find_latest_backup(verified_vin)
                    if bkp_fa_dir is not None:
                        bkp_info = safety.verify_backup_dir(bkp_fa_dir, expected_vin=verified_vin)
                        vpaths = bkp_info.get("verified_file_paths") or {}
                        fa_p_str = vpaths.get("fa_xml")
                        svt_p_str = vpaths.get("svt_ist_xml") or vpaths.get("svt_vcm_xml")
                        if bkp_info.get("ok") and fa_p_str and Path(fa_p_str).is_file():
                            fa_r = ET.parse(fa_p_str).getroot()
                            fa_sa_count = 0
                            for el_sa in fa_r.iter():
                                if el_sa.tag.split("}")[-1].lower() in ("sacode", "sa", "salapa"):
                                    tok_sa = (el_sa.text or "").strip().upper()
                                    if tok_sa:
                                        fa_sa_count += 1
                                    if tok_sa in _auto_sa_codes:
                                        fa_known_auto_egs = True
                                        break
                            if not fa_known_auto_egs and fa_sa_count >= 1 and svt_p_str and Path(svt_p_str).is_file():
                                svt_r = ET.parse(svt_p_str).getroot()
                                ecu_els = [el for el in svt_r.iter() if el.tag.split("}")[-1].lower() == "ecu"]
                                distinct_svt_addrs: set[str] = set()
                                svt_has_egs = False
                                for ecu_el in ecu_els:
                                    diag_txt = _extract_ecu_diag_from_element(ecu_el)
                                    if diag_txt:
                                        distinct_svt_addrs.add(diag_txt)
                                    base_txt = _extract_ecu_basevariant(ecu_el).upper()
                                    if diag_txt == "18" or any(
                                        base_txt.startswith(p) for p in ("EGS", "DKG", "GSB", "GSA", "GS1", "GS2", "GS3", "GS4", "GS8", "GS9")
                                    ):
                                        svt_has_egs = True
                                        break
                                if not svt_has_egs and len(distinct_svt_addrs) >= 2:
                                    fa_svt_confirmed_manual = True
                except Exception:
                    pass
            if detected_arch == "MOTORRAD" or drivetrain == "bev":
                connect_has_egs: bool | None = False
            elif gear_probe.get("ok"):
                connect_has_egs = True
            elif egs_ident_probe.get("ok"):
                connect_has_egs = True
                egs_prg = str(extract_first_value(egs_ident_probe, ("VARIANTE", "ECU_SGBD")) or "").lower()
                connect_discovered_ecus.setdefault(egs_grp.lower(), egs_prg or egs_grp.lower())
            elif prev_known_egs or fa_known_auto_egs:
                # Sticky automatic detection (from prior session OR verified FA SA205/2TB/2TC): never downgrade to manual
                connect_has_egs = True
            elif (
                fa_svt_confirmed_manual
                and spd_probe.get("ok")
                and motor_ident.get("ok")
                and _is_ecu_not_fitted_response(gear_probe)
                and _is_ecu_not_fitted_response(egs_ident_probe)
            ):
                # Verified Golden Backup FA (no auto SA) + SVT (no EGS) AND EGS returned IFH-0009 -> confirmed manual (#001 [P1])
                connect_has_egs = False
            else:
                # Never infer manual transmission from IFH-0009 alone — an unresponsive automatic EGS also returns IFH-0009 (#001 [P1])
                connect_has_egs = None
            if gear_probe.get("ok"):
                connect_has_egs = True
                connect_discovered_ecus.setdefault(egs_grp.lower(), egs_grp.lower())

            # Infer series & mainseries from VIN decode or series_hint
            vin_info = ista_kb.decode_vin_offline(vin) if is_valid_vin(vin) else {}
            chassis_tokens = str((vin_info.get("type_code_info") or {}).get("chassis") or "").split()
            inferred_series = series_hint.strip().upper() or (chassis_tokens[0].upper() if chassis_tokens else "")
            plat = resolve_bmw_platform(inferred_series) if inferred_series else {"series": "", "mainseries": "", "architecture": detected_arch}

            comm_ok = bool(func_probe.get("ok") or gw_ident.get("ok") or motor_ident.get("ok"))
            if comm_ok:
                arbiter.record_vehicle_context(
                    vin=verified_vin,
                    interface=interface,
                    target_ip=eff_ip,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    vehicle_speed_kmh=vehicle_speed_kmh,
                    gear_position=gear_position,
                    voltage_measured_mono=voltage_measured_mono,
                    rpm_measured_mono=rpm_measured_mono,
                    speed_measured_mono=speed_measured_mono,
                    gear_measured_mono=gear_measured_mono,
                    series=plat.get("series", ""),
                    mainseries=plat.get("mainseries", ""),
                    architecture=detected_arch,
                    drivetrain=drivetrain,
                    gateway_prg=gw_prg,
                    discovered_ecus=connect_discovered_ecus or None,
                    has_egs=connect_has_egs,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    clear_missing_telemetry=True,
                )

            res = {
                "ok": comm_ok,
                "interface": interface,
                "enet_ip": eff_ip if not resolved_com else "",
                "com_port": resolved_com,
                "transport_notes": transport_notes,
                "vin": vin,
                "vin_source": vin_source,
                "vin_verified_from_vehicle": is_valid_vin(raw_vin),
                "series": plat.get("series", ""),
                "mainseries": plat.get("mainseries", ""),
                "architecture": detected_arch,
                "drivetrain": drivetrain,
                "gateway_prg": gw_prg,
                "voltage_v": voltage_v,
                "rpm": rpm,
                "vehicle_speed_kmh": vehicle_speed_kmh,
                "gear_position": gear_position,
                "gear_conflict": gear_conflict or None,
                "has_egs": connect_has_egs,
                "external_bmw_processes": ext_procs,
                "usb_dcan": ista_net.dcan_info() if interface.strip().upper() in _DCAN_INTERFACES else None,
                "discovery": discovery,
                "init": init_res,
                "probes": {
                    "functional_prg": detected_func_prg,
                    "functional_ok": func_probe.get("ok"),
                    "gateway_sgbd": gw_sgbd,
                    "gateway_ident_ok": gw_ident.get("ok"),
                    "vin_probe": gw_vin_res,
                    "voltage_probe": volt_probe,
                    "rpm_probe": rpm_probe,
                },
                "arbiter": arbiter.status(),
            }
            safety.write_audit("vehicle_connect", {"ok": comm_ok, "vin": vin, "arch": detected_arch, "drivetrain": drivetrain, "enet_ip": eff_ip, "voltage_v": voltage_v, "rpm": rpm})
            return _json(res)

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_snapshot_backup(
        vin: str,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        include_ncds: bool = False,
        full_backup: bool = False,
        include_fp: bool = False,
        include_fsc: bool = False,
        include_dtc: bool = False,
        include_isteps: bool = False,
        offline_fa_xml: str = "",
        offline_svt_xml: str = "",
    ) -> str:
        """Create a SHA-256 verified Golden Backup (FA.xml + SVT_ist.xml + optional live `.ncd` coding files + manifest) OR a complete Full Backup (`full_backup=True` adds decoded FP, FSC status with descriptions, live DTC snapshot, and I-Steps) for ANY BMW VIN before coding or flashing. Auto-detects target project and verifies live VIN match."""
        eff_inc_ncds = bool(include_ncds or full_backup)
        eff_inc_fp = bool(include_fp or full_backup)
        eff_inc_fsc = bool(include_fsc or full_backup)
        eff_inc_dtc = bool(include_dtc or full_backup)
        eff_inc_isteps = bool(include_isteps or full_backup)
        vin_clean = vin.strip().upper()
        if not is_valid_vin(vin_clean):
            return err_response("ERR_INVALID_INPUT", f"Invalid VIN '{vin}' (must be 17 alphanumeric characters)")

        if offline_fa_xml:
            if not Path(offline_fa_xml).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"offline_fa_xml not found: {offline_fa_xml}")
            try:
                fa_root = ET.parse(offline_fa_xml).getroot()
            except Exception as e:
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml is not valid XML: {e}")
            fa_root_local = fa_root.tag.split("}")[-1].lower()
            if fa_root_local not in ("falist", "fa", "standardfa"):
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml has unexpected root tag '{fa_root_local}'")
            fa_content_err = validate_fa_xml_restore_content(fa_root)
            if fa_content_err:
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml rejected: {fa_content_err}")
            fa_vins = extract_fa_xml_vins(fa_root)
            if len(fa_vins) > 1:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"offline_fa_xml contains conflicting VINs {fa_vins} — aborted to prevent cross-vehicle backup corruption.",
                    extra={"fa_vins": fa_vins, "target_vin": vin_clean},
                )
            fa_vin = fa_vins[0] if fa_vins else ""
            if not fa_vin or len(fa_vin) != 17:
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    f"offline_fa_xml does not contain a valid 17-character vinLong (found '{fa_vin}'); refusing to save Golden Backup under '{vin_clean}'.",
                )
            if fa_vin != vin_clean:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"offline_fa_xml vinLong '{fa_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
                )
        if offline_svt_xml:
            if not Path(offline_svt_xml).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"offline_svt_xml not found: {offline_svt_xml}")
            try:
                svt_root = ET.parse(offline_svt_xml).getroot()
            except Exception as e:
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml is not valid XML: {e}")
            svt_root_local = svt_root.tag.split("}")[-1].lower()
            if svt_root_local not in ("svt", "standardsvt"):
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml has unexpected root tag '{svt_root_local}'")
            svt_content_err = validate_svt_xml_restore_content(svt_root)
            if svt_content_err:
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml rejected: {svt_content_err}")
            svt_vins = extract_svt_xml_vins(svt_root)
            svt_err = svt_vins_match_target(svt_vins, vin_clean)
            if svt_err:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"{svt_err} — aborted to prevent mixing FA/SVT from different vehicles in Golden Backup.",
                    extra={"svt_vins": svt_vins, "target_vin": vin_clean},
                )
            if eff_inc_ncds and not svt_vins:
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    "offline_svt_xml contains NO embedded VIN; refusing to use an unattributed offline SVT as the ECU list for live NCD backup "
                    "(omit offline_svt_xml so live SVT is read directly from the connected vehicle, or pass an SVT with embedded target VIN).",
                    extra={"svt_vins": svt_vins, "target_vin": vin_clean},
                )

        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=offline_fa_xml, vin=vin_clean, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
        vin_dir = cfg.paths.backups_dir / vin_clean
        vin_dir.mkdir(parents=True, exist_ok=True)
        ts = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}_{unique_tag().rsplit('_', 1)[-1]}"
        out_dir = vin_dir / ts
        out_dir.mkdir(parents=False, exist_ok=False)
        try:
            manifest: dict[str, Any] = {
                "ok": False,
                "vin": vin_clean,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "project": eff_proj,
                "vehicle_info": eff_vinfo,
                "backup_dir": str(out_dir),
                "files": {},
                "sha256": {},
                "ncd_count": 0,
            }

            if offline_fa_xml:
                dst = out_dir / "FA.xml"
                dst.write_bytes(Path(offline_fa_xml).read_bytes())
                manifest["files"]["fa_xml"] = str(dst)
                manifest["sha256"]["fa_xml"] = sha256_file(dst)
            if offline_svt_xml:
                dst = out_dir / "SVT_ist.xml"
                dst.write_bytes(Path(offline_svt_xml).read_bytes())
                manifest["files"]["svt_ist_xml"] = str(dst)
                manifest["sha256"]["svt_ist_xml"] = sha256_file(dst)

            needs_live_vcm = (not offline_fa_xml or not offline_svt_xml) or eff_inc_fsc or eff_inc_isteps or eff_inc_ncds
            needs_live = needs_live_vcm or eff_inc_ncds or eff_inc_dtc
            live_vcm_data: dict[str, Any] | None = None

            def _write_vcm_backup_extras() -> None:
                if eff_inc_fp and "fa_xml" in manifest["files"] and "fp_decoded_json" not in manifest["files"]:
                    try:
                        fp_res = esys_java.call("decode_fa_fp", {"fa_file": manifest["files"]["fa_xml"]}, timeout_s=60.0)
                        if isinstance(fp_res, dict) and fp_res.get("ok") is True and not fp_res.get("fp_error"):
                            if ocm_store.available:
                                std_fa = fp_res.get("standard_fa") or {}
                                ocm_store.enrich_fa_decode(
                                    fp_res,
                                    sa_codes_hint=list(std_fa.get("sa_codes") or []),
                                    typekey_hint=str(std_fa.get("type_key") or ""),
                                    series_hint=str(std_fa.get("series") or ""),
                                )
                            fp_p = out_dir / "FP_decoded.json"
                            fp_p.write_text(_json(fp_res), encoding="utf-8")
                            manifest["files"]["fp_decoded_json"] = str(fp_p)
                            manifest["sha256"]["fp_decoded_json"] = sha256_file(fp_p)
                        else:
                            fp_err = (fp_res.get("fp_error") or fp_res.get("error")) if isinstance(fp_res, dict) else "invalid FP response"
                            manifest["fp_decode_ok"] = False
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).append(f"FP decode failed (not saved to manifest): {fp_err}")
                    except Exception as exc:
                        manifest["fp_decode_ok"] = False
                        manifest.setdefault("backup_warnings", []).append(f"FP decode skipped: {exc}")

                if eff_inc_isteps and isinstance(live_vcm_data, dict) and "isteps_json" not in manifest["files"]:
                    raw_ist_trip = live_vcm_data.get("istep_triple")
                    ist_trip: dict[str, Any] = raw_ist_trip if isinstance(raw_ist_trip, dict) else {}
                    ist_ship_raw = str(ist_trip.get("shipment") or live_vcm_data.get("istep_shipment") or "").strip()
                    ist_last_raw = str(ist_trip.get("last") or live_vcm_data.get("istep_last") or "").strip()
                    ist_curr_raw = str(ist_trip.get("current") or live_vcm_data.get("istep_current") or "").strip()
                    _istep_re = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$", re.IGNORECASE)

                    def _valid_istep(val: str) -> str:
                        return val.upper() if (val and _istep_re.match(val)) else ""

                    ist_ship = _valid_istep(ist_ship_raw)
                    ist_last = _valid_istep(ist_last_raw)
                    ist_curr = _valid_istep(ist_curr_raw)
                    invalid_istep_fields = [
                        name
                        for name, raw_v, valid_v in (
                            ("istep_shipment", ist_ship_raw, ist_ship),
                            ("istep_last", ist_last_raw, ist_last),
                            ("istep_current", ist_curr_raw, ist_curr),
                        )
                        if raw_v and not valid_v
                    ]
                    missing_istep_fields = [
                        name
                        for name, valid_v in (
                            ("istep_shipment", ist_ship),
                            ("istep_last", ist_last),
                            ("istep_current", ist_curr),
                        )
                        if not valid_v
                    ]
                    if any((ist_ship, ist_last, ist_curr)):
                        isteps_complete = not invalid_istep_fields and bool(ist_ship and ist_curr)
                        isteps_obj = {
                            "vin": vin_clean,
                            "istep_shipment": ist_ship or None,
                            "istep_last": ist_last or None,
                            "istep_current": ist_curr or None,
                            "complete": isteps_complete,
                            "invalid_fields": invalid_istep_fields,
                            "missing_fields": missing_istep_fields,
                        }
                        ist_p = out_dir / "ISteps.json"
                        ist_p.write_text(_json(isteps_obj), encoding="utf-8")
                        manifest["files"]["isteps_json"] = str(ist_p)
                        manifest["sha256"]["isteps_json"] = sha256_file(ist_p)
                        manifest["isteps_status"] = {
                            "complete": isteps_complete,
                            "shipment_valid": bool(ist_ship),
                            "last_valid": bool(ist_last),
                            "current_valid": bool(ist_curr),
                            "invalid_fields": invalid_istep_fields,
                            "missing_fields": missing_istep_fields,
                        }
                        if not isteps_complete:
                            manifest["isteps_partial"] = True
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).append(
                                f"ISteps.json is incomplete or had invalid I-Step values (invalid={invalid_istep_fields}, missing={missing_istep_fields})."
                            )
                    else:
                        manifest["isteps_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).append(
                            f"I-Step data was empty or invalid in live VCM response (invalid={invalid_istep_fields}; ISteps.json not written)."
                        )

                if eff_inc_fsc and isinstance(live_vcm_data, dict) and "fsc_status_json" not in manifest["files"]:
                    swt_entries = live_vcm_data.get("swt_entries")
                    swt_st = live_vcm_data.get("swt_status") if live_vcm_data.get("swt_status") is not None else swt_entries
                    fsc_st = live_vcm_data.get("fsc_status") if live_vcm_data.get("fsc_status") is not None else swt_entries
                    swt_ecu_cnt = live_vcm_data.get("swt_ecu_count")
                    swt_ent_cnt = live_vcm_data.get("swt_entry_count")
                    swt_xml_v = live_vcm_data.get("swt_xml")
                    if any(v is not None for v in (swt_st, fsc_st, swt_ecu_cnt, swt_ent_cnt, swt_xml_v)):
                        fsc_obj: dict[str, Any] = {
                            "vin": vin_clean,
                            "swt_status": swt_st,
                            "fsc_status": fsc_st,
                            "swt_ecu_count": swt_ecu_cnt,
                            "swt_entry_count": swt_ent_cnt,
                        }
                        if swt_xml_v:
                            fsc_obj["swt_xml"] = swt_xml_v
                        enrich_fsc_output(fsc_obj)
                        fsc_p = out_dir / "FSC_status.json"
                        fsc_p.write_text(_json(fsc_obj), encoding="utf-8")
                        manifest["files"]["fsc_status_json"] = str(fsc_p)
                        manifest["sha256"]["fsc_status_json"] = sha256_file(fsc_p)
                    else:
                        manifest["fsc_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).append("FSC/SWT data was empty/null in live VCM response (FSC_status.json not written).")

            eff_ip_bkp = ""
            if needs_live:
                # Fail-closed external bus guard (#72): never capture/certify a Golden Backup while an external E-Sys/ISTA tool holds the bus!
                if getattr(cfg.safety, "block_writes_on_external_bus_holders", True):
                    ext_bkp = arbiter.external_bus_state()
                    ext_bkp_state = str(ext_bkp.get("state") or "unknown")
                    ext_bkp_procs = list(ext_bkp.get("processes") or [])
                    if ext_bkp_state == "present" or (
                        ext_bkp_state != "clear" and not getattr(cfg.safety, "allow_unknown_external_bus_state", False)
                    ):
                        shutil.rmtree(out_dir, ignore_errors=True)
                        return err_response(
                            "ERR_BUS_CONFLICT_EXTERNAL",
                            (
                                f"External BMW tool(s) {ext_bkp_procs} may hold the vehicle bus (state={ext_bkp_state}); "
                                "refusing to capture/certify a Golden Backup during concurrent external access."
                                if ext_bkp_state == "present"
                                else f"External bus-holder detection failed (state=unknown: {ext_bkp.get('error')}); refusing live Golden Backup."
                            ),
                            extra={"blocked_by_safety": True, "external_bus": ext_bkp},
                        )
                _, _, _, eff_ip_bkp = _resolve_live_ctx(arbiter, vin=vin_clean, enet_ip=enet_ip, interface=interface)
                if needs_live_vcm or eff_inc_ncds:
                    with arbiter.acquire("esys", "vehicle_snapshot_backup", interface=interface, target_ip=eff_ip_bkp, vin=vin_clean, use_esys_server=False):
                        if hasattr(ista_net, "release_enet_session"):
                            try:
                                ista_net.release_enet_session()
                            except Exception:
                                pass
                        if needs_live_vcm:
                            live = esys_java.call(
                                "live_read_vcm",
                                _build_psdz_live_params(
                                    interface=interface,
                                    enet_ip=eff_ip_bkp,
                                    project=eff_proj,
                                    vehicle_info=eff_vinfo,
                                    vin=vin_clean,
                                    read_ecu_svt=True,
                                    include_swt=True,
                                    include_xml=True,
                                ),
                                timeout_s=120.0,
                            )
                            lt_vcm_bkp = _latch_if_unresolved(live, owner="esys", operation="snapshot_backup_live_read_vcm", default_proc="java.exe")
                            if lt_vcm_bkp is not None:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_vcm state; bus latched safely.",
                                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_vcm_bkp.get("persisted")), "unresolved_operation": lt_vcm_bkp},
                                )
                            live_vcm_data = live if isinstance(live, dict) else None
                            need_fa_from_live = "fa_xml" not in manifest["files"]
                            # When include_ncds=True, ALWAYS require a freshly read live SVT from the connected vehicle
                            # so a stale offline SVT can NEVER drive live NCD backup or be certified as current topology (#71)!
                            need_svt_from_live = ("svt_ist_xml" not in manifest["files"]) or eff_inc_ncds
                            ecu_svt_usable = (
                                live.get("ecu_svt_xml")
                                if _is_usable_svt_xml(live.get("ecu_svt_xml"), live.get("ecu_svt_ecus") if "ecu_svt_ecus" in live else None)
                                else None
                            )
                            vcm_svt_usable = (
                                live.get("vcm_svt_xml")
                                if _is_usable_svt_xml(live.get("vcm_svt_xml"), live.get("vcm_svt_ecus") if "vcm_svt_ecus" in live else None)
                                else None
                            )
                            has_vcm_data = bool(
                                (not need_fa_from_live or live.get("fa_xml"))
                                and (not need_svt_from_live or ecu_svt_usable or vcm_svt_usable)
                                and (
                                    live.get("fa_xml")
                                    or ecu_svt_usable
                                    or vcm_svt_usable
                                    or live.get("swt_status") is not None
                                    or live.get("fsc_status") is not None
                                    or live.get("swt_entries") is not None
                                    or live.get("istep_triple")
                                    or live.get("istep_current")
                                    or live.get("istep_shipment")
                                )
                            )
                            if not live.get("ok"):
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_BACKUP_FAILED",
                                    "Live VCM backup failed — incomplete backup directory discarded.",
                                    extra={"live_vcm": live},
                                )

                            # CRITICAL: Verify live connected car's VIN BEFORE checking SVT/FA completeness
                            # so wrong-vehicle / missing-VIN connections always report ERR_VIN_MISMATCH / ERR_VIN_UNVERIFIED!
                            live_vin = str(live.get("vin") or "").strip().upper()
                            if not live_vin:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_UNVERIFIED",
                                    f"Live VCM did not return a verifiable vehicle VIN (vin_error={live.get('vin_error')}); "
                                    f"refusing to save backup under requested VIN '{vin_clean}' to prevent cross-vehicle backup corruption.",
                                    extra={"live_vcm": live},
                                )
                            # CRITICAL: Require full 17-char exact live VIN match (never accept a 7-char serial suffix as the same car!)
                            if len(live_vin) != 17:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_UNVERIFIED",
                                    f"Connected vehicle returned non-17-char VIN '{live_vin}'; full 17-char live VIN is required to save Golden Backup under '{vin_clean}'.",
                                )
                            if live_vin != vin_clean:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_MISMATCH",
                                    f"Connected vehicle VIN '{live_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
                                )

                            if not has_vcm_data:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_BACKUP_FAILED",
                                    "Live VCM backup omitted required FA.xml / non-empty SVT_ist.xml — incomplete backup directory discarded.",
                                    extra={"live_vcm": live},
                                )

                            if live.get("fa_xml") and "fa_xml" not in manifest["files"]:
                                fa_p = out_dir / "FA.xml"
                                fa_p.write_text(str(live["fa_xml"]), encoding="utf-8")
                                manifest["files"]["fa_xml"] = str(fa_p)
                                manifest["sha256"]["fa_xml"] = sha256_file(fa_p)
                            if vcm_svt_usable:
                                svt_vcm = out_dir / "SVT_vcm.xml"
                                svt_vcm.write_text(str(vcm_svt_usable), encoding="utf-8")
                                manifest["files"]["svt_vcm_xml"] = str(svt_vcm)
                                manifest["sha256"]["svt_vcm_xml"] = sha256_file(svt_vcm)
                            ecu_svt_raw = ecu_svt_usable or vcm_svt_usable
                            svt_ist_source = "ecu_direct" if ecu_svt_usable else ("vcm_fallback" if ecu_svt_raw else "")
                            if ecu_svt_raw and (("svt_ist_xml" not in manifest["files"]) or eff_inc_ncds):
                                svt_ist = out_dir / "SVT_ist.xml"
                                svt_ist.write_text(str(ecu_svt_raw), encoding="utf-8")
                                manifest["files"]["svt_ist_xml"] = str(svt_ist)
                                manifest["sha256"]["svt_ist_xml"] = sha256_file(svt_ist)
                                manifest["svt_ist_source"] = svt_ist_source
                                if svt_ist_source == "vcm_fallback":
                                    manifest["svt_direct_read_failed"] = True
                                    manifest["partial"] = True
                                    manifest.setdefault("backup_warnings", []).append(
                                        "Direct ECU SVT read failed; SVT_ist.xml was populated from VCM fallback (topology unconfirmed from live ECUs)."
                                    )

                            vcm_json_p = out_dir / "live_vcm.json"
                            vcm_json_p.write_text(_json(live), encoding="utf-8")
                            manifest["files"]["live_vcm_json"] = str(vcm_json_p)
                            manifest["sha256"]["live_vcm_json"] = sha256_file(vcm_json_p)

                        if eff_inc_ncds:
                            ncds_dir = out_dir / "ncds"
                            ncds_dir.mkdir(parents=True, exist_ok=True)
                            ncd_res = esys_java.call(
                                "live_read_ncds",
                                _build_psdz_live_params(
                                    interface=interface,
                                    enet_ip=eff_ip_bkp,
                                    project=eff_proj,
                                    vehicle_info=eff_vinfo,
                                    vin=vin_clean,
                                    svt_file=manifest["files"].get("svt_ist_xml", ""),
                                    out_dir=str(ncds_dir),
                                ),
                                timeout_s=240.0,
                            )
                            lt_ncd_bkp = _latch_if_unresolved(ncd_res, owner="esys", operation="snapshot_backup_live_read_ncds", default_proc="java.exe")
                            if lt_ncd_bkp is not None:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_ncds state; bus latched safely.",
                                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_ncd_bkp.get("persisted")), "unresolved_operation": lt_ncd_bkp},
                                )
                            saved_ncd_verified = 0
                            missing_ncd_paths: list[str] = []
                            for item in ncd_res.get("saved_ncds") or []:
                                p_str = item.get("path")
                                if p_str and Path(p_str).is_file():
                                    base_key = f"ncd_{item.get('diag_addr', 'xx')}_{item.get('cafd', 'caf')}"
                                    key = base_key
                                    dup_i = 2
                                    while key in manifest["files"]:
                                        key = f"{base_key}_{dup_i}"
                                        dup_i += 1
                                    manifest["files"][key] = str(Path(p_str))
                                    manifest["sha256"][key] = sha256_file(Path(p_str))
                                    saved_ncd_verified += 1
                                else:
                                    missing_ncd_paths.append(str(p_str or "<empty>"))
                            reported_ncd_count = int(ncd_res.get("count") or 0)
                            ncd_count_mismatch = (reported_ncd_count != saved_ncd_verified) or bool(missing_ncd_paths)
                            ncd_errors_all = list(ncd_res.get("errors") or [])
                            if missing_ncd_paths:
                                ncd_errors_all.append(f"Worker reported missing/non-existent NCD file(s): {missing_ncd_paths}")
                            if reported_ncd_count != saved_ncd_verified:
                                ncd_errors_all.append(
                                    f"NCD count mismatch: worker reported {reported_ncd_count}, verified on disk={saved_ncd_verified}."
                                )
                            manifest["ncd_backup"] = {
                                "ok": bool(ncd_res.get("ok")) and not ncd_count_mismatch and saved_ncd_verified > 0,
                                "count": saved_ncd_verified,
                                "worker_reported_count": reported_ncd_count,
                                "errors": ncd_errors_all,
                                **({"svt_source": manifest["svt_ist_source"]} if manifest.get("svt_ist_source") else {}),
                                **({"topology_unconfirmed": True} if manifest.get("svt_direct_read_failed") else {}),
                            }
                            manifest["ncd_count"] = saved_ncd_verified
                            if saved_ncd_verified == 0 or not ncd_res.get("ok") or ncd_count_mismatch:
                                has_fa_svt = "fa_xml" in manifest["files"] and "svt_ist_xml" in manifest["files"]
                                if manifest["ncd_count"] == 0 and not has_fa_svt:
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "error": "ERR_BACKUP_FAILED", "ncd_count": 0})
                                    except OSError:
                                        pass
                                    return err_response(
                                        "ERR_BACKUP_FAILED",
                                        "Live NCD backup failed (0 NCDs saved) — incomplete backup discarded.",
                                        extra={"ncd_backup": manifest["ncd_backup"]},
                                    )
                                manifest["ok"] = True
                                manifest["ncd_partial_failure"] = manifest["ncd_count"] > 0
                                manifest["partial"] = True
                                _write_vcm_backup_extras()
                                safety.sign_backup_manifest(manifest)
                                manifest_path = out_dir / "golden_manifest.json"
                                manifest_path.write_text(_json(manifest), encoding="utf-8")
                                ver_part = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                                if not ver_part.get("ok"):
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": ver_part})
                                    except OSError:
                                        pass
                                    return err_response("ERR_BACKUP_CORRUPT", "Preserved backup failed verification and was discarded.", extra={"verification": ver_part})
                                err_code = "ERR_NCD_BACKUP_PARTIAL" if manifest["ncd_count"] > 0 else "ERR_NCD_BACKUP_FAILED"
                                err_msg = (
                                    f"Live NCD backup partially failed ({manifest['ncd_count']} NCD(s) saved with errors); verified files were preserved in backup_dir."
                                    if manifest["ncd_count"] > 0
                                    else "Live NCD backup saved 0 NCDs (coding preflight will still require NCDs), but verified FA.xml & SVT_ist.xml were preserved in backup_dir."
                                )
                                audit_warn: str | None = None
                                try:
                                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "error_code": err_code, "ncd_count": manifest["ncd_count"]})
                                except OSError as audit_exc:
                                    audit_warn = f"Audit log write failed (verified backup preserved): {audit_exc}"
                                    manifest.setdefault("backup_warnings", []).append(audit_warn)
                                return err_response(
                                    err_code,
                                    err_msg,
                                    extra={
                                        "backup_dir": str(out_dir),
                                        "fa_svt_preserved": has_fa_svt,
                                        "ncd_count": manifest["ncd_count"],
                                        "ncd_backup": manifest["ncd_backup"],
                                        "verification": ver_part,
                                        **({"audit_warning": audit_warn, "backup_warnings": manifest["backup_warnings"]} if audit_warn else {}),
                                    },
                                )

            # Optional Full Backup extras (FP, FSC with descriptions, I-Steps, live DTC snapshot) — all SHA-256 hashed in manifest!
            _write_vcm_backup_extras()

            dtc_backup_failed_err = ""
            if eff_inc_dtc and needs_live:
                try:
                    fa_bkp_series = _extract_series_from_fa(str(manifest["files"].get("fa_xml") or ""))
                    bkp_arch = _infer_vehicle_architecture(
                        series_hint=fa_bkp_series or eff_proj,
                        vin_hint=vin_clean,
                        ctx_prev=_fresh_vehicle_ctx(arbiter, vin_clean),
                    ) or "BN2020"
                    dtc_targets = list(UNIVERSAL_SCAN_GROUPS.get(bkp_arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))
                    if is_valid_vin(vin_clean) and bkp_arch not in ("BN2000_E_SERIES", "MOTORRAD"):
                        tci_bkp = (ista_kb.decode_vin_offline(vin_clean).get("type_code_info") or {})
                        if _is_confirmed_non_hybrid_single_dme_ice(vin_clean, tci_bkp):
                            dtc_targets = [
                                t for t in dtc_targets
                                if t.lower() not in ("g_motor2", "g_eme", "g_eme2", "g_sme", "g_ccu", "g_kle")
                            ]
                    dtc_scanner = orch.make_scanner(owner="ediabas", vin_hint=vin_clean)

                    def _scan_dtc_with_vin_check() -> Any:
                        # If live_read_vcm did NOT run (offline FA + offline SVT + include_dtc=True), verify live 17-char VIN via EDIABAS first!
                        if not (needs_live_vcm or eff_inc_ncds):
                            init_v = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip_bkp})
                            lt_iv = _latch_if_unresolved(init_v, owner="ediabas", operation="backup_dtc_init", default_proc="BmwIstaBridge.exe")
                            if lt_iv is not None:
                                raise UnresolvedExecutionError(
                                    "DTC backup EDIABAS init ended in UNKNOWN/timeout state; bus latched safely.",
                                    latch=lt_iv,
                                    result=init_v,
                                    operation="backup_dtc_init",
                                )
                            if not init_v.get("ok"):
                                return init_v
                            live_edi_vin = ""
                            probe_grps = (
                                ["g_mrzgw", "g_mrkomb", "g_mrmot"]
                                if bkp_arch == "MOTORRAD"
                                else (["d_cas", "d_zgm", "d_motor"] if bkp_arch == "BN2000_E_SERIES" else ["g_cas", "g_zgw", "g_motor"])
                            )
                            for pg in probe_grps:
                                for vjob in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                                    vr = ista_net.call("ediabas_job", {"sgbd": pg, "job": vjob, "interface": interface, "remote_host": eff_ip_bkp})
                                    lt_vr = _latch_if_unresolved(vr, owner="ediabas", operation=f"backup_vin_{pg}_{vjob}", default_proc="BmwIstaBridge.exe")
                                    if lt_vr is not None:
                                        raise UnresolvedExecutionError(
                                            f"DTC backup VIN probe '{pg}.{vjob}' ended in UNKNOWN state; bus latched safely.",
                                            latch=lt_vr,
                                            result=vr,
                                        )
                                    if vr.get("ok"):
                                        cand_v = _extract_ecu_vin_from_result(vr)
                                        if is_valid_vin(cand_v):
                                            live_edi_vin = cand_v
                                            break
                                if live_edi_vin:
                                    break
                            if not live_edi_vin:
                                return {"__vin_error__": ("ERR_VIN_UNVERIFIED", f"Could not verify live 17-char VIN via EDIABAS before DTC snapshot for '{vin_clean}'.")}
                            if live_edi_vin != vin_clean:
                                return {"__vin_error__": ("ERR_VIN_MISMATCH", f"Live EDIABAS VIN '{live_edi_vin}' does NOT match backup VIN '{vin_clean}'.")}
                        return dtc_scanner.scan_ecus(
                            dtc_targets,
                            interface=interface,
                            remote_host=eff_ip_bkp,
                            op_prefix="backup_dtc",
                            init_first=True,
                            run_ident=True,
                            read_dtcs=True,
                        )

                    dtc_summary = orch.execute_readonly(
                        owner="ediabas",
                        operation="vehicle_snapshot_backup_dtc",
                        interface=interface,
                        target_ip=eff_ip_bkp,
                        vin=vin_clean,
                        fn=_scan_dtc_with_vin_check,
                    )
                    if isinstance(dtc_summary, dict) and "__vin_error__" in dtc_summary:
                        ve_code, ve_msg = dtc_summary["__vin_error__"]
                        shutil.rmtree(out_dir, ignore_errors=True)
                        return err_response(ve_code, ve_msg)
                    if isinstance(dtc_summary, dict):
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {dtc_summary.get('error_text') or dtc_summary.get('error') or 'init_failed'}"
                        manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                    elif not dtc_summary.init_ok:
                        init_dtc = dtc_summary.init_result or {}
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {init_dtc.get('error_text') or init_dtc.get('error') or 'init_failed'}"
                        manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                    else:
                        dtc_snap = [
                            {
                                "sgbd": e.sgbd or e.group,
                                "group": e.group,
                                "dtc_read_ok": bool(e.dtc_read_ok),
                                **({"dtc_read_error": e.dtc_read_error} if not e.dtc_read_ok and e.dtc_read_error else {}),
                                "fault_count": len(e.faults) if e.dtc_read_ok else None,
                                **({"partial_fault_count": len(e.faults)} if not e.dtc_read_ok and e.faults else {}),
                                "faults": [
                                    {
                                        "fault_hex": f["fault_hex"],
                                        "text": f.get("ecu_text", ""),
                                        "status": f.get("status", ""),
                                        **({"raw_code": f["raw_code"]} if f.get("raw_code") is not None else {}),
                                        **({"unparsed_dtc": True} if f.get("unparsed_dtc") else {}),
                                    }
                                    for f in e.faults
                                ],
                            }
                            for e in dtc_summary.ecus
                            if e.responding and (e.dtc_read_ok or bool(e.faults))
                        ]
                        has_dtc_errors = (
                            (dtc_summary.dtc_reads_failed > 0)
                            or dtc_summary.budget_exceeded
                            or (not dtc_summary.ok)
                            or (dtc_summary.scan_status != "complete")
                        )
                        if dtc_snap:
                            dtc_p = out_dir / "DTC_snapshot.json"
                            dtc_p.write_text(
                                _json({
                                    "vin": vin_clean,
                                    "architecture": bkp_arch,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_ok": dtc_summary.dtc_reads_ok,
                                    "dtc_reads_failed": dtc_summary.dtc_reads_failed,
                                    "dtc_failed_ecus": dtc_summary.dtc_failed_ecus,
                                    "ecus": dtc_snap,
                                }),
                                encoding="utf-8",
                            )
                            manifest["files"]["dtc_snapshot_json"] = str(dtc_p)
                            manifest["sha256"]["dtc_snapshot_json"] = sha256_file(dtc_p)
                            if has_dtc_errors:
                                dtc_backup_failed_err = (
                                    f"DTC snapshot incomplete (scan_status={dtc_summary.scan_status}, "
                                    f"ecus_read={len(dtc_snap)}/{dtc_summary.probed_ecus}, "
                                    f"dtc_reads_failed={dtc_summary.dtc_reads_failed}, failed_ecus={dtc_summary.dtc_failed_ecus})."
                                )
                                manifest["dtc_backup"] = {
                                    "ok": False,
                                    "partial_failure": True,
                                    "ecus_read": len(dtc_snap),
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_failed": dtc_summary.dtc_reads_failed,
                                    "dtc_failed_ecus": dtc_summary.dtc_failed_ecus,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                    "error": dtc_backup_failed_err,
                                }
                                manifest.setdefault("backup_warnings", []).extend(dtc_summary.warnings or [dtc_backup_failed_err])
                            else:
                                manifest["dtc_backup"] = {
                                    "ok": True,
                                    "ecus_read": len(dtc_snap),
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_failed": 0,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                }
                                if dtc_summary.warnings:
                                    manifest.setdefault("backup_warnings", []).extend(dtc_summary.warnings)
                        else:
                            dtc_backup_failed_err = "DTC snapshot read 0 responding ECUs; refusing to record empty DTC_snapshot.json as valid."
                            manifest["dtc_backup"] = {"ok": False, "ecus_read": 0, "error": dtc_backup_failed_err}
                            manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                except UnresolvedExecutionError:
                    raise
                except Exception as exc:
                    dtc_backup_failed_err = f"DTC snapshot failed: {exc}"
                    manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                    manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)

            manifest["ok"] = True
            manifest["dtc_partial_failure"] = bool(dtc_backup_failed_err)
            if (
                manifest.get("fp_decode_ok") is False
                or manifest.get("isteps_backup_ok") is False
                or manifest.get("fsc_backup_ok") is False
                or manifest.get("isteps_partial") is True
                or manifest.get("svt_direct_read_failed") is True
                or manifest.get("dtc_partial_failure") is True
            ):
                if manifest.get("dtc_partial_failure") is not True or any(
                    manifest.get(k) is v
                    for k, v in (
                        ("fp_decode_ok", False),
                        ("isteps_backup_ok", False),
                        ("fsc_backup_ok", False),
                        ("isteps_partial", True),
                        ("svt_direct_read_failed", True),
                    )
                ):
                    manifest["extras_partial_failure"] = True
                manifest["partial"] = True
            safety.sign_backup_manifest(manifest)
            manifest_path = out_dir / "golden_manifest.json"
            manifest_path.write_text(_json(manifest), encoding="utf-8")
            verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
            if not verification.get("ok"):
                shutil.rmtree(out_dir, ignore_errors=True)
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": verification})
                err_detail = (
                    verification.get("error")
                    or "; ".join(verification.get("hash_errors") or [])
                    or "; ".join(verification.get("xml_errors") or [])
                    or "unknown verification failure"
                )
                return err_response(
                    "ERR_BACKUP_CORRUPT",
                    f"Golden Backup failed post-write verification and was discarded: {err_detail}",
                    extra={"verification": verification},
                )
            if dtc_backup_failed_err:
                try:
                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "error": dtc_backup_failed_err})
                except OSError as audit_exc:
                    manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (backup preserved): {audit_exc}")
                return err_response(
                    "ERR_DTC_BACKUP_FAILED",
                    f"{dtc_backup_failed_err} (verified FA/SVT/NCD files were preserved in backup_dir without empty DTC_snapshot.json).",
                    extra={"manifest_path": str(manifest_path), "verification": verification, **manifest},
                )
            try:
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": verification.get("ok"), "ncd_count": manifest["ncd_count"]})
            except OSError as audit_exc:
                manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (verified backup preserved): {audit_exc}")
            return _json({"manifest_path": str(manifest_path), "verification": verification, **manifest})
        except Exception:
            shutil.rmtree(out_dir, ignore_errors=True)
            raise

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def vehicle_backups_manage(
        vin: str,
        action: str = "list",
        backup_dir: str = "",
        target_ecus_hex: list[str] | None = None,
    ) -> str:
        """Manage & verify Golden Backups for a VIN: `list` (with SHA-256 + XML integrity checks), `verify` (specific backup_dir), or `rollback_plan` (step-by-step FA + NCD restore plan)."""
        act = action.strip().lower()
        vin_clean = vin.strip().upper()
        if not is_valid_vin(vin_clean):
            return err_response("ERR_INVALID_INPUT", f"Invalid VIN '{vin}' (must be 17 alphanumeric characters)")

        if act == "list":
            try:
                items = safety.list_backups(vin_clean, raise_on_dir_error=True)
            except OSError as exc:
                return err_response(
                    "ERR_BACKUP_DIR_UNREADABLE",
                    f"Cannot read backup directory for VIN {vin_clean}: {exc}",
                    extra={"vin": vin_clean},
                )
            return _json({"ok": True, "vin": vin_clean, "count": len(items), "backups": items})

        if act == "verify":
            bdir = Path(backup_dir) if backup_dir else safety.find_latest_backup(vin_clean)
            if (not bdir or not bdir.exists()) and not backup_dir:
                listed = safety.list_backups(vin_clean)
                if listed:
                    cand_dir = listed[0].get("path") or listed[0].get("backup_dir")
                    if cand_dir:
                        bdir = Path(str(cand_dir))
            if not bdir or not bdir.exists():
                return err_response("ERR_BACKUP_MISSING", f"No backup directory found for VIN {vin_clean}")
            res = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
            return _json(res)

        if act == "rollback_plan":
            bdir = Path(backup_dir) if backup_dir else safety.find_latest_backup(vin_clean)
            if not bdir or not bdir.exists():
                return err_response("ERR_BACKUP_MISSING", f"No verified Golden Backup found for VIN {vin_clean}")
            ver = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
            if not ver.get("ok"):
                return err_response("ERR_BACKUP_CORRUPT", f"Backup integrity failed: {ver}", extra={"verification": ver})
            # Always resolve FA/SVT strictly from SHA-256-verified manifest entries (NEVER raw unverified files on disk!)
            v_paths = ver.get("verified_file_paths") or {}
            fa_p = Path(str(v_paths["fa_xml"])) if v_paths.get("fa_xml") else None
            svt_raw_p = v_paths.get("svt_ist_xml") or v_paths.get("svt_vcm_xml") or ""
            svt_p = Path(str(svt_raw_p)) if svt_raw_p else None
            protected_dme = set(_protected_dme_addrs(cfg))
            explicit_mode = target_ecus_hex is not None
            explicit_req: list[str] = []
            if explicit_mode:
                if len(target_ecus_hex or []) == 0:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "target_ecus_hex was explicitly provided as an empty list; omit target_ecus_hex to auto-discover ECUs from verified SVT, or provide valid 2-digit hex ECU addresses.",
                    )
                seen_norm_req: set[str] = set()
                invalid_req: list[str] = []
                for raw_e in (target_ecus_hex or []):
                    s_e = str(raw_e or "").strip()
                    n_e = normalize_ecu_hex(s_e)
                    if not s_e or not n_e:
                        invalid_req.append(str(raw_e))
                        continue
                    if n_e not in seen_norm_req:
                        seen_norm_req.add(n_e)
                        explicit_req.append(f"0x{n_e.upper()}")
                if invalid_req:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid ECU hex address(es) in target_ecus_hex: {invalid_req}. Provide valid 2-digit hex ECU addresses (e.g. '0x40').",
                    )
            rollback_warnings: list[str] = []
            svt_ecus: list[str] = []
            if svt_p is not None and svt_p.exists():
                try:
                    ET.parse(svt_p)
                except ET.ParseError as exc:
                    return err_response(
                        "ERR_BACKUP_CORRUPT",
                        f"Verified SVT XML '{svt_p.name}' could not be parsed for rollback ECU discovery: {exc}",
                        extra={"verification": ver},
                    )
                svt_ecus = _extract_ecus_from_svt(svt_p)
            svt_ecus_norm = {normalize_ecu_hex(a) for a in svt_ecus if normalize_ecu_hex(a)}
            raw_ecus = explicit_req if explicit_mode else svt_ecus
            ecus = [e for e in raw_ecus if normalize_ecu_hex(e) not in protected_dme]
            if explicit_mode and not ecus:
                return err_response(
                    "ERR_DME_PROTECTED",
                    f"All requested rollback target ECU(s) ({explicit_req}) are protected DME/DDE addresses ({sorted(protected_dme)}) and excluded from automatic rollback.",
                    extra={"blocked_by_safety": True, "protected_dme_excluded": [f"0x{a.upper()}" for a in sorted(protected_dme)]},
                )
            if not explicit_mode and raw_ecus and not ecus:
                rollback_warnings.append(
                    f"Verified SVT contains only protected DME/DDE address(es) ({raw_ecus}), which are excluded from automatic rollback; no VO-coding step generated."
                )
            elif not explicit_mode and not raw_ecus:
                rollback_warnings.append(
                    "No ECU diagnostic addresses found in verified SVT; pass explicit target_ecus_hex to generate per-ECU VO-coding steps (refusing to invent a default 0x40 target)."
                )
            requested_norm = {normalize_ecu_hex(e) for e in ecus if normalize_ecu_hex(e)}
            # Always resolve NCDs from the SHA-256-verified golden_manifest.json ncd_<diag_addr>_<cafd> map
            # (NEVER guess ECU addresses from raw filesystem names like ECU_40_BASE_CAFD.ncd!).
            ncd_files: list[str] = []
            ncd_covered_norm: set[str] = set()
            for entry in ver.get("verified_ncds") or []:
                if not isinstance(entry, dict):
                    continue
                ecu_norm = normalize_ecu_hex(str(entry.get("ecu_norm") or entry.get("ecu_hex") or ""))
                p_str = str(entry.get("path") or "")
                if not p_str or not ecu_norm:
                    continue  # fail-closed: skip unmapped NCDs
                if ecu_norm in protected_dme:
                    continue
                if requested_norm and ecu_norm not in requested_norm:
                    continue
                ncd_files.append(p_str)
                ncd_covered_norm.add(ecu_norm)
            ncd_files = sorted(dict.fromkeys(ncd_files))
            ncd_target_ecus = [e for e in ecus if normalize_ecu_hex(e) in ncd_covered_norm]
            missing_ncd_ecus = [e for e in ecus if normalize_ecu_hex(e) not in ncd_covered_norm]
            ecus_not_in_svt = [
                e for e in missing_ncd_ecus
                if svt_ecus_norm and normalize_ecu_hex(e) not in svt_ecus_norm
            ]
            vo_eligible_ecus = [
                e for e in missing_ncd_ecus
                if not svt_ecus_norm or normalize_ecu_hex(e) in svt_ecus_norm
            ]
            if ecus_not_in_svt:
                rollback_warnings.append(
                    f"Requested ECU(s) {ecus_not_in_svt} are NOT present in verified SVT ({svt_p.name if svt_p else 'SVT'}); skipping VO-coding fallback for unverified ECU(s) (#147)."
                )
            steps: list[dict[str, Any]] = []
            if fa_p is not None and fa_p.exists():
                steps.append({
                    "step": 1,
                    "action": "restore_vcm_fa",
                    "tool": "esys_read_vcm",
                    "params_preview": {"mode": "batch", "vcm_target": "WRITE_MASTER_FA", "write_file_path": str(fa_p), "vin": vin_clean, "dry_run": True},
                })
            if ncd_files:
                steps.append({
                    "step": len(steps) + 1,
                    "action": "restore_ncd_fdl",
                    "tool": "esys_coding_execute",
                    "target_ecus_hex": ncd_target_ecus or [f"0x{a.upper()}" for a in sorted(ncd_covered_norm)],
                    "available_ncds": ncd_files,
                    "note": "Use coding_type='ncd' with the exact ECU's backed-up .ncd file (protected DME addresses excluded by default).",
                })
            if vo_eligible_ecus:
                if ncd_files:
                    rollback_warnings.append(
                        f"Backup has verified NCD files only for {ncd_target_ecus}; missing NCDs for {vo_eligible_ecus} — "
                        + ("added VO coding fallback step(s) from verified FA/SVT." if (fa_p and fa_p.exists() and svt_p and svt_p.exists()) else "FA/SVT unavailable for VO fallback!")
                    )
                if fa_p is not None and fa_p.exists() and svt_p is not None and svt_p.exists():
                    for ecu_addr in vo_eligible_ecus:
                        steps.append({
                            "step": len(steps) + 1,
                            "action": f"restore_vo_coding_{ecu_addr}",
                            "tool": "esys_coding_execute",
                            "params_preview": {"vin": vin_clean, "fa_xml_path": str(fa_p), "svt_xml_path": str(svt_p), "ecu_diag_hex": ecu_addr, "coding_type": "fa", "dry_run": True},
                        })
            steps.append({"step": len(steps) + 1, "action": "clear_transient_faults", "tool": "ediabas_clear_faults"})
            return _json({
                "ok": True,
                "vin": vin_clean,
                "backup_dir": str(bdir),
                "verification": ver,
                "dme_0x12_excluded": "12" in protected_dme,
                "protected_dme_excluded": [f"0x{a.upper()}" for a in sorted(protected_dme)],
                "ncd_covered_ecus": ncd_target_ecus,
                "missing_ncd_ecus": missing_ncd_ecus,
                **({"ecus_not_in_svt": ecus_not_in_svt} if ecus_not_in_svt else {}),
                "warnings": rollback_warnings,
                "rollback_steps": steps,
            })

        return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Use 'list', 'verify', or 'rollback_plan'.")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def vehicle_safety_preflight(
        risk: str = "read",
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        target_ecus_hex: list[str] | None = None,
        target_sgbd: str = "",
        target_job: str = "",
        allow_dme_flash: bool = False,
        allow_engine_running: bool = False,
        vehicle_speed_kmh: float | None = None,
        gear_position: str = "",
        confirm_vehicle_stationary_pn_brake: bool = False,
        action: str = "evaluate",
        plan_hash: str = "",
        include_finished: bool = False,
        operator_verified_ecu_state: bool = False,
    ) -> str:
        """Evaluate fail-closed safety checks (voltage window, RPM==0, standstill, VIN, DME 0x12/0x13 lock, verified Golden Backup) OR inspect/manage plans & bus state (`action='list_plans'|'revoke_plan'|'bus_status'|'clear_unresolved_bus_state'`)."""
        act = (action or "evaluate").strip().lower()
        if act == "list_plans":
            return _json(orch.list_execution_plans(include_finished=include_finished))
        if act == "revoke_plan":
            if not plan_hash.strip():
                return err_response("ERR_INVALID_INPUT", "plan_hash (or 'all') is required for action='revoke_plan'")
            return _json(orch.revoke_execution_plan(plan_hash))
        if act == "bus_status":
            return _json({"ok": True, "bus": arbiter.status(check_external=True), "unresolved_operation": arbiter.get_unresolved_operation()})
        if act == "clear_unresolved_bus_state":
            clr = arbiter.clear_unresolved_operation(operator_verified_ecu_state=operator_verified_ecu_state)
            safety.write_audit("bus_unresolved_clear", {"ok": clr.get("ok"), "cleared": clr.get("cleared"), "operator_verified_ecu_state": operator_verified_ecu_state})
            return _json(clr)
        if act != "evaluate":
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: 'evaluate', 'list_plans', 'revoke_plan', 'bus_status', 'clear_unresolved_bus_state'.")

        allowed_risks = ("read", "clear_faults", "service_actuation", "coding", "flash", "fsc", "security_lifecycle")
        r_norm = risk.strip().lower()
        if r_norm not in allowed_risks:
            return err_response("ERR_INVALID_INPUT", f"Unknown risk '{risk}'. Allowed: {list(allowed_risks)}")
        r: OperationRisk = r_norm  # type: ignore[assignment]
        t_max_age = orch._effective_telemetry_max_age(r)
        fresh_pf = _fresh_vehicle_ctx(arbiter, vin, voltage_max_age_s=t_max_age, rpm_max_age_s=t_max_age)
        raw_disc_pf = fresh_pf.get("discovered_ecus")
        disc_pf: dict[str, Any] = raw_disc_pf if isinstance(raw_disc_pf, dict) else {}
        dyn_eng_pf = {
            _extract_sgbd_stem(str(disc_pf.get(k) or ""))
            for k in _ENGINE_GROUP_KEYS
            if str(disc_pf.get(k) or "").strip()
        }
        tgt_stem_pf = _extract_sgbd_stem(target_sgbd) if target_sgbd else ""
        is_disc_dme_pf = bool(tgt_stem_pf and tgt_stem_pf in dyn_eng_pf)
        req_rpm_pf = True

        eff_vin, eff_v, eff_rpm, _, tel_verified, tel_source = orch.resolve_trusted_live_ctx(
            vin=vin,
            voltage_v=voltage_v,
            rpm=rpm,
            for_live_write=(r != "read"),
            require_rpm=req_rpm_pf,
            require_measured=(r != "read"),
            risk=r,
        )
        live_spd = fresh_pf.get("vehicle_speed_kmh") if fresh_pf.get("speed_source") == "live_ediabas" else None
        live_gear = str(fresh_pf.get("gear_position") or "") if fresh_pf.get("gear_source") == "live_ediabas" else ""
        enforce_live = (r != "read") and bool(getattr(cfg.safety, "require_measured_telemetry_for_live_writes", True))
        eff_speed = live_spd if enforce_live else (vehicle_speed_kmh if vehicle_speed_kmh is not None else live_spd)
        eff_gear = live_gear if enforce_live else (gear_position or live_gear)
        pf_disc_ecus = fresh_pf.get("discovered_ecus") or {}
        pf_raw_has_egs = fresh_pf.get("has_egs")
        pf_dt = str(fresh_pf.get("drivetrain") or "").strip().lower()
        if isinstance(pf_raw_has_egs, bool):
            pf_has_egs: bool | None = pf_raw_has_egs
        elif isinstance(pf_disc_ecus, dict) and any(k in pf_disc_ecus for k in ("g_egs", "d_egs")):
            pf_has_egs = True
        elif str(fresh_pf.get("architecture") or "").strip().upper() == "MOTORRAD" or pf_dt == "bev":
            pf_has_egs = False
        else:
            pf_has_egs = None
        res = safety.evaluate_preflight(
            risk=r,
            vin=eff_vin or vin,
            voltage_v=eff_v,
            rpm=eff_rpm,
            target_ecus_hex=target_ecus_hex,
            target_sgbd=target_sgbd,
            target_job=target_job,
            allow_dme_flash=allow_dme_flash,
            allow_engine_running=allow_engine_running,
            vehicle_speed_kmh=eff_speed,
            gear_position=eff_gear,
            has_egs=pf_has_egs,
            confirm_vehicle_stationary_pn_brake=confirm_vehicle_stationary_pn_brake,
            drivetrain=pf_dt,
            discovered_dme_sgbd=is_disc_dme_pf,
            telemetry_verified=tel_verified,
            telemetry_source=tel_source,
            register_plan=False,
        )
        return _json({"ok": res.passed, "note": "Diagnostic preflight only; run target tool with dry_run=True to obtain its execution confirm_plan_hash.", **res.to_dict()})

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_health_report(
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        vin_hint: str = "",
        scan_mode: str = "auto",
        include_psdz_ecu_health: bool = False,
        include_freeze_frames: bool = True,
        include_ecu_serials: bool = False,
        model_filter: str = "",
        project: str = "",
        vehicle_info: str = "",
    ) -> str:
        """Universal one-shot BMW Group vehicle health report (E/F/G/U/I/MINI/RR/Motorrad, petrol/diesel/V8/EV): discovery + VIN decode + all-ECU DTC scan (enriched with .prg & ISTA KB + freeze frames) + optional ECU Serial Numbers & HW/SW Info (`include_ecu_serials=True`) + adaptive battery/IBS, CBS & powertrain snapshots, saved as Markdown + JSON."""
        try:
            eff_ip, resolved_com, transport_notes = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        req_hr_vin_hint = _normalize_ecu_vin(vin_hint)
        disc_hr_vin = ""
        if interface.strip().upper() in ("ENET", "ETHERNET", "DOIP") and not eff_ip:
            disc = ista_net.call("enet_discover", {"timeout_ms": 1200}, timeout_s=10.0)
            eff_ip, disc_hr_vin, sel_err = _select_discovered_enet_vehicle(
                disc.get("vehicles") or [], vin_hint=req_hr_vin_hint, discovery=disc
            )
            if sel_err is not None:
                return sel_err
            if not vin_hint and disc_hr_vin:
                vin_hint = disc_hr_vin

        if not eff_ip and interface.strip().upper() not in _DCAN_INTERFACES:
            _, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin_hint, enet_ip=eff_ip, interface=interface)

        ctx_prev = _fresh_vehicle_ctx(arbiter, vin_hint)
        # Only inherit cached series into eff_model_filter when interface family & target match (MCP-3)
        prev_matches_target = bool(ctx_prev)
        if prev_matches_target:
            _p_fam = _interface_family_3way(str(ctx_prev.get("interface") or ""))
            _c_fam = _interface_family_3way(interface)
            if _p_fam and _c_fam and _p_fam != _c_fam:
                prev_matches_target = False
            _p_ip = str(ctx_prev.get("target_ip") or "").strip().upper()
            _c_ip = (eff_ip or "").strip().upper()
            if _p_ip and _c_ip and _p_ip != _c_ip:
                prev_matches_target = False
        eff_model_filter = (model_filter or (str(ctx_prev.get("series") or "") if prev_matches_target else "")).strip()
        # Adapter-independent architecture inference (never assume K+DCAN == BN2000_E_SERIES!)
        inferred_arch = _infer_vehicle_architecture(
            series_hint=model_filter.strip(),
            vin_hint=vin_hint,
            ctx_prev=ctx_prev,
            interface=interface,
            target=eff_ip,
        )
        arch = inferred_arch or "BN2020"

        report: dict[str, Any] = {
            "ok": False,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "interface": interface,
            "enet_ip": eff_ip if not resolved_com else "",
            "com_port": resolved_com,
            "transport_notes": transport_notes,
            "architecture": arch,
            "vin": "",
            "vin_hint": req_hr_vin_hint,
            "vin_verified": False,
            "vin_source": "none",
            "vin_decode": {},
            "ecus": [],
            "faults_summary": [],
            "warnings": [],
            "battery_ibs": {},
            "cbs": {},
            "powertrain_awd": {},
            "psdz_ecu_health": None,
        }

        sm = scan_mode.lower().strip()
        valid_hr_scan_modes = {"auto", "groups", "f48_groups", "f48_prg", "eseries", "motorrad"}
        if sm not in valid_hr_scan_modes:
            return err_response("ERR_INVALID_INPUT", f"Unknown scan_mode '{scan_mode}'. Valid: {sorted(valid_hr_scan_modes)}")
        with _ediabas_bus_lease("ediabas", "vehicle_health_report", interface=interface, target_ip=eff_ip, vin=vin_hint):
            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_hi = _latch_if_unresolved(init_res, owner="ediabas", operation="health_report_init", default_proc="BmwIstaBridge.exe")
            if lt_hi is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_health_report aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(lt_hi.get("persisted")),
                        "unresolved_operation": lt_hi,
                        "init": init_res,
                    },
                )
            if not init_res.get("ok"):
                return err_response("ERR_EDIABAS_FAULT", f"EDIABAS init failed: {init_res.get('error_text')}", extra={"init": init_res})

            # Probe live bus whenever caller gave no explicit series/VIN hint (even if ctx_prev had a prior car on same IP/COM port),
            # falling back to inferred_arch if no functional PRG responds.
            if sm == "auto" and (not model_filter.strip() and not is_valid_vin(vin_hint)):
                arch = _probe_live_architecture(interface=interface, target=eff_ip, fallback_arch=inferred_arch or "BN2020_F_G_I")
                report["architecture"] = arch
            elif not inferred_arch and sm == "auto":
                arch = _probe_live_architecture(interface=interface, target=eff_ip)
                report["architecture"] = arch

            if sm == "f48_prg":
                targets = list(F48_UKL2_PRGS)
                arch = "BN2020_F_G_I"
                report["architecture"] = arch
            elif sm == "f48_groups":
                targets = list(F48_UKL2_GROUPS)
                arch = "BN2020_F_G_I"
                report["architecture"] = arch
            elif sm == "eseries":
                targets = list(UNIVERSAL_SCAN_GROUPS["BN2000_E_SERIES"])
                arch = "BN2000_E_SERIES"
                report["architecture"] = arch
            elif sm == "motorrad":
                targets = list(UNIVERSAL_SCAN_GROUPS["MOTORRAD"])
                arch = "MOTORRAD"
                report["architecture"] = arch
            else:
                targets = list(UNIVERSAL_SCAN_GROUPS.get(arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))

            # 1. Universal VIN + voltage + RPM via official .grp auto-routing (with gateway fallback candidates)
            is_eseries = arch == "BN2000_E_SERIES"
            is_motorrad = arch == "MOTORRAD"
            gw_candidates = (
                ["d_cas", "d_zgm", "d_kombi"] if is_eseries
                else (["g_mrzgw", "g_mrkomb", "x_kombi"] if is_motorrad else ["g_cas", "g_zgw", "g_kombi"])
            )
            gw_grp = gw_candidates[0]
            motor_grp = "d_motor" if is_eseries else ("g_mrmot" if is_motorrad else "g_motor")
            kombi_grp = "d_kombi" if is_eseries else ("g_mrkomb" if is_motorrad else "g_kombi")
            dsc_grp = "d_dsc" if is_eseries else ("g_mrabs" if is_motorrad else "g_dsc")
            egs_grp = "d_egs" if is_eseries else "g_egs"

            verified_hr_vin = ""
            for cand_gw in gw_candidates:
                for v_job in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                    gw_vin = ista_net.call("ediabas_job", {"sgbd": cand_gw, "job": v_job, "interface": interface, "remote_host": eff_ip})
                    lt_gv = _latch_if_unresolved(gw_vin, owner="ediabas", operation=f"hr_vin_{cand_gw}_{v_job}", default_proc="BmwIstaBridge.exe")
                    if lt_gv is not None:
                        return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN VIN probe '{cand_gw}.{v_job}'; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_gv})
                    if gw_vin.get("ok"):
                        if gw_grp == gw_candidates[0] and cand_gw != gw_candidates[0]:
                            gw_grp = cand_gw
                        raw_vin = _extract_ecu_vin_from_result(gw_vin)
                        if is_valid_vin(raw_vin):
                            gw_grp = cand_gw
                            verified_hr_vin = raw_vin
                            report["vin"] = raw_vin
                            report["vin_verified"] = True
                            report["vin_source"] = "ecu_ident"
                            break
                if verified_hr_vin:
                    break

            volt_v: float | None = None
            volt_measured_mono: float | None = None
            volt_probes: list[tuple[str, str, str]] = []
            for cand_gw in [gw_grp] + [g for g in gw_candidates if g != gw_grp]:
                volt_probes.append((cand_gw, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30L1"))
                volt_probes.append((cand_gw, "STATUS_LESEN", "ARG;SPANNUNG_KLEMMEN"))
            volt_probes += [
                (motor_grp, "STATUS_MESSWERTE_IBS", ""),
                (motor_grp, "STATUS_UBATT", ""),
                ("g_sme", "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
            ]
            if is_eseries:
                volt_probes += [
                    ("d_kombi", "STATUS_KLEMMENSPANNUNG", ""),
                    ("d_kombi", "STATUS_BATTERIESPANNUNG", ""),
                ]
            saw_zero_volt = False
            for v_sgbd, v_job, v_args in volt_probes:
                vp = ista_net.call("ediabas_job", {"sgbd": v_sgbd, "job": v_job, "args": v_args, "interface": interface, "remote_host": eff_ip})
                lt_vp = _latch_if_unresolved(vp, owner="ediabas", operation=f"hr_volt_{v_sgbd}_{v_job}", default_proc="BmwIstaBridge.exe")
                if lt_vp is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN voltage probe '{v_sgbd}.{v_job}'; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_vp})
                if not vp.get("ok"):
                    continue
                v_volts = _extract_voltage_v(vp)
                if v_volts is not None:
                    if v_volts > 0.0:
                        volt_v = v_volts
                        volt_measured_mono = time.monotonic()
                        break
                    if not saw_zero_volt:
                        volt_measured_mono = time.monotonic()
                    saw_zero_volt = True
            if volt_v is None and saw_zero_volt:
                volt_v = 0.0

            rpm: float | None = None
            rpm_measured_mono: float | None = None
            for r_job, r_args in (
                ("STATUS_LESEN", "ARG;INMOT"),
                ("STATUS_MOTORDREHZAHL", ""),
                ("STATUS_DREHZAHL", ""),
                ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
            ):
                rp = ista_net.call("ediabas_job", {"sgbd": motor_grp, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                lt_rp = _latch_if_unresolved(rp, owner="ediabas", operation=f"hr_rpm_{r_job}", default_proc="BmwIstaBridge.exe")
                if lt_rp is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN RPM probe '{r_job}'; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_rp})
                if rp.get("ok"):
                    rv = _extract_engine_rpm(rp)
                    if rv is not None:
                        rpm = rv
                        rpm_measured_mono = time.monotonic()
                        break
            # Cross-check Bank 2 DME2 (0x13) for dual-DME V8/V12 even when Bank 1 RPM failed or reported 0 RPM
            motor2_grp_hr = "d_motor2" if is_eseries else ("g_motor2" if arch != "MOTORRAD" else "")
            if motor2_grp_hr:
                m2_id_hr = ista_net.call("ediabas_job", {"sgbd": motor2_grp_hr, "job": "IDENT", "interface": interface, "remote_host": eff_ip})
                lt_m2 = _latch_if_unresolved(m2_id_hr, owner="ediabas", operation=f"hr_ident_{motor2_grp_hr}", default_proc="BmwIstaBridge.exe")
                if lt_m2 is not None:
                    return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor2_grp_hr}.IDENT; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_m2})
                if m2_id_hr.get("ok"):
                    rpm2_hr: float | None = None
                    for r_job, r_args in (("STATUS_LESEN", "ARG;INMOT"), ("STATUS_MOTORDREHZAHL", ""), ("STATUS_DREHZAHL", ""), ("STATUS_LESEN", "ARG;MOTORDREHZAHL")):
                        rp2 = ista_net.call("ediabas_job", {"sgbd": motor2_grp_hr, "job": r_job, "args": r_args, "interface": interface, "remote_host": eff_ip})
                        lt_rp2 = _latch_if_unresolved(rp2, owner="ediabas", operation=f"hr_rpm2_{r_job}", default_proc="BmwIstaBridge.exe")
                        if lt_rp2 is not None:
                            return err_response("ERR_EXECUTION_STATE_UNKNOWN", f"vehicle_health_report aborted on UNKNOWN {motor2_grp_hr} RPM probe; bus latched.", extra={"execution_state": "UNKNOWN", "unresolved_operation": lt_rp2})
                        if rp2.get("ok"):
                            rv2 = _extract_engine_rpm(rp2)
                            if rv2 is not None:
                                rpm2_hr = rv2
                                break
                    if rpm is None:
                        if rpm2_hr is not None and rpm2_hr > 0.0:
                            rpm = rpm2_hr
                            rpm_measured_mono = time.monotonic()
                    elif rpm2_hr is None and rpm <= 0.0:
                        rpm = None
                        rpm_measured_mono = None
                    elif rpm2_hr is not None:
                        if (rpm <= 0.0 < rpm2_hr) or (rpm2_hr <= 0.0 < rpm):
                            rpm = None
                            rpm_measured_mono = None
                        else:
                            rpm = max(rpm, rpm2_hr)
                            rpm_measured_mono = time.monotonic()
            hr_speed_kmh: float | None = None
            hr_speed_measured_mono: float | None = None
            # Never synthesize rpm=0.0 from IFH-0009 + wheel speed (PHEV with unresponsive DME can have running ICE!)
            report["voltage_v"] = volt_v
            report["rpm"] = rpm
            if hr_speed_kmh is not None:
                report["vehicle_speed_kmh"] = hr_speed_kmh

            if is_valid_vin(report["vin"]):
                vd_pre = ista_kb.decode_vin_offline(report["vin"])
                tci_pre = vd_pre.get("type_code_info") or {}
                # If caller did not pass explicit model_filter, ALWAYS recompute eff_model_filter from live-verified VIN
                # so a stale ctx_prev from another car on the same IP/COM port never poisons series/mainseries!
                if not model_filter.strip():
                    ch_tokens = str(tci_pre.get("chassis") or "").split()
                    if ch_tokens:
                        eff_model_filter = ch_tokens[0].upper()
                    elif str(ctx_prev.get("vin") or "").strip().upper() != report["vin"]:
                        eff_model_filter = ""
                # For known single-DME ICE vehicles in auto scan mode, omit EV/HV & dual-DME V8/V12 groups
                # so coverage_ratio reflects ECUs that can actually exist on the vehicle.
                if sm == "auto" and arch not in ("BN2000_E_SERIES", "MOTORRAD"):
                    if _is_confirmed_non_hybrid_single_dme_ice(verified_hr_vin, tci_pre):
                        targets = [
                            t for t in targets
                            if t.lower() not in ("g_motor2", "g_eme", "g_eme2", "g_sme", "g_ccu", "g_kle")
                        ]

            # 2. All-ECU scan + DTC decoding via unified EdiabasScanner (tracks discovered VARIANTE .prg, FS_LESEN, & 85% completeness)
            discovered_map: dict[str, str] = {}
            hr_ecu_vins: dict[str, str] = {}
            if is_valid_vin(verified_hr_vin):
                hr_ecu_vins["initial_probe"] = verified_hr_vin
            f48_prg_to_grp = {str(e.get("prg") or "").lower(): str(e.get("grp") or "").lower() for e in F48_ECU_MAP if e.get("prg") and e.get("grp")}

            def _hr_on_ident(sgbd: str, real_prg: str, ident: dict[str, Any]) -> dict[str, Any] | None:
                nonlocal verified_hr_vin
                ecu_addr_val = extract_first_value(ident, ("ID_SG_ADR", "ADR", "ECU_ADR"))
                ecu_addr_present = ecu_addr_val is not None and (not isinstance(ecu_addr_val, str) or bool(ecu_addr_val.strip()))
                id_vin = _extract_ecu_vin_from_result(ident)
                if is_valid_vin(id_vin):
                    # Key by unique ECU identity (PRG + diag address / target) so two ECUs sharing a PRG NEVER overwrite each other's VIN (#465 [P1])
                    base_vin_key = real_prg or sgbd
                    vin_key = f"{base_vin_key}@{str(ecu_addr_val).strip()}" if ecu_addr_present else base_vin_key
                    if vin_key in hr_ecu_vins and hr_ecu_vins[vin_key] != id_vin:
                        suffix = 2
                        while f"{vin_key}#{suffix}" in hr_ecu_vins:
                            suffix += 1
                        vin_key = f"{vin_key}#{suffix}"
                    hr_ecu_vins[vin_key] = id_vin
                    if not verified_hr_vin:
                        verified_hr_vin = id_vin
                        report["vin"] = id_vin
                        report["vin_verified"] = True
                        report["vin_source"] = "ecu_ident"
                if real_prg:
                    discovered_map[sgbd.lower()] = real_prg
                if sm == "f48_prg":
                    mapped_grp = f48_prg_to_grp.get(sgbd.lower()) or f48_prg_to_grp.get(real_prg)
                    if mapped_grp:
                        discovered_map[mapped_grp] = real_prg or sgbd.lower()
                if not include_ecu_serials:
                    return None
                ser_val = str(extract_first_value(ident, ("ID_SERIEN_NR", "SERIENNUMMER", "ECU_SERIAL", "SERIAL_NUMBER")) or "").strip()
                if not ser_val:
                    ser_r = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "SERIENNUMMER_LESEN", "interface": interface, "remote_host": eff_ip})
                    lt_sr = _latch_if_unresolved(ser_r, owner="ediabas", operation=f"hr_serial_{sgbd}", default_proc="BmwIstaBridge.exe", vin_hint=verified_hr_vin)
                    if lt_sr is not None:
                        raise UnresolvedExecutionError(
                            f"Health report SERIENNUMMER_LESEN on '{sgbd}' ended in UNKNOWN/timeout state; bus latched safely.",
                            latch=lt_sr,
                            result=ser_r,
                            operation=f"hr_serial_{sgbd}",
                        )
                    if ser_r.get("ok"):
                        ser_val = str(extract_first_value(ser_r, ("SERIENNUMMER", "ID_SERIEN_NR", "SERIAL_NUMBER", "SNR", "STAT_SERIENNUMMER")) or "").strip()
                if not ser_val:
                    aif_r = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "AIF_LESEN", "interface": interface, "remote_host": eff_ip})
                    lt_ar = _latch_if_unresolved(aif_r, owner="ediabas", operation=f"hr_aif_{sgbd}", default_proc="BmwIstaBridge.exe", vin_hint=verified_hr_vin)
                    if lt_ar is not None:
                        raise UnresolvedExecutionError(
                            f"Health report AIF_LESEN on '{sgbd}' ended in UNKNOWN/timeout state; bus latched safely.",
                            latch=lt_ar,
                            result=aif_r,
                            operation=f"hr_aif_{sgbd}",
                        )
                    if aif_r.get("ok"):
                        # Do NOT treat AIF_ZB_NR (assembly part number) as ECU serial number (#480)
                        ser_val = str(extract_first_value(aif_r, ("AIF_SERIEN_NR", "SERIENNUMMER")) or "").strip()
                ecu_desc_info = lookup_ecu_description(ecu_addr_val, real_prg or sgbd) if ecu_addr_present else None
                ecu_info_rec = {
                    "sgbd": real_prg or sgbd,
                    "group": sgbd,
                    "diag_hex": ecu_desc_info["diag_hex"] if ecu_desc_info else (str(ecu_addr_val).strip() if ecu_addr_present else None),
                    "description": ecu_desc_info["name"] if ecu_desc_info else None,
                    "serial_number": ser_val or None,
                    "part_number": extract_first_value(ident, ("ID_BMW_NR", "ID_ZB_NR", "BMW_NR", "PART_NUMBER")),
                    "hw_version": extract_first_value(ident, ("ID_HW_NR", "HW_NR", "HARDWARE_VERSION")),
                    "sw_version": extract_first_value(ident, ("ID_SW_NR_MCV", "ID_SW_NR_FSV", "SW_NR", "SOFTWARE_VERSION")),
                    "coding_index": extract_first_value(ident, ("ID_COD_INDEX", "COD_INDEX")),
                    "diag_index": extract_first_value(ident, ("ID_DIAG_INDEX", "DIAG_INDEX")),
                    "manufacturing_date": extract_first_value(ident, ("ID_DATUM", "DATUM", "PROD_DATUM")),
                    "supplier": extract_first_value(ident, ("ID_LIEF_TEXT", "LIEF_TEXT", "ID_LIEF_NR")),
                }
                ecu_serials = report.setdefault("ecu_serials", [])
                serial_key = (ecu_info_rec.get("sgbd"), ecu_info_rec.get("diag_hex"))
                if not any((r.get("sgbd"), r.get("diag_hex")) == serial_key for r in ecu_serials):
                    ecu_serials.append(ecu_info_rec)
                return {"ecu_info": ecu_info_rec}

            hr_scanner = orch.make_scanner(owner="ediabas", vin_hint=verified_hr_vin or vin_hint)
            hr_scan = hr_scanner.scan_ecus(
                targets,
                interface=interface,
                remote_host=eff_ip,
                op_prefix="health_report",
                init_first=False,
                run_ident=True,
                read_dtcs=True,
                include_freeze_frames=include_freeze_frames,
                decode_prg_dtcs=True,
                decode_kb_dtcs=True,
                model_filter=eff_model_filter,
                on_ident_hook=_hr_on_ident,
            )
            discovered_map.update(hr_scan.discovered_ecus)
            for e in hr_scan.ecus:
                if not e.responding:
                    report["ecus"].append({"sgbd": e.group, "responding": False})
                elif not e.dtc_read_ok:
                    ecu_info_rec = e.extra.get("ecu_info")
                    report["ecus"].append({
                        "sgbd": e.sgbd,
                        "group": e.group,
                        "responding": True,
                        "dtc_read_ok": False,
                        "dtc_read_error": e.dtc_read_error or "FS_LESEN failed",
                        "fault_count": None,
                        **({"ecu_info": ecu_info_rec} if ecu_info_rec is not None else {}),
                    })
                else:
                    ecu_info_rec = e.extra.get("ecu_info")
                    report["ecus"].append({
                        "sgbd": e.sgbd,
                        "group": e.group,
                        "responding": True,
                        "dtc_read_ok": True,
                        "fault_count": len(e.faults),
                        **({"ecu_info": ecu_info_rec} if ecu_info_rec is not None else {}),
                    })
            report["faults_summary"].extend(hr_scan.faults_summary)

            # 3. Adaptive Battery / IBS + CBS + Powertrain / AWD / EV quick snapshots (with per-call unresolved latching!)
            snap_unres: dict[str, Any] | None = None

            def _hr_snap_job(op_tag: str, job_params: dict[str, Any]) -> dict[str, Any]:
                nonlocal snap_unres
                if snap_unres is not None:
                    return {"ok": False, "skipped_due_to_unresolved": True}
                res_j = ista_net.call("ediabas_job", job_params)
                if _latch_if_unresolved(
                    res_j,
                    owner="ediabas",
                    operation=f"vehicle_health_report_{op_tag}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=verified_hr_vin,
                ) is not None:
                    snap_unres = res_j if isinstance(res_j, dict) else {"execution_state": "UNKNOWN"}
                return res_j

            if motor_grp in discovered_map:
                report["battery_ibs"]["ibs_live"] = _hr_snap_job("ibs_live", {"sgbd": motor_grp, "job": "STATUS_MESSWERTE_IBS", "interface": interface, "remote_host": eff_ip})
                report["powertrain_awd"]["coolant_temp"] = _hr_snap_job("coolant_temp", {"sgbd": motor_grp, "job": "STATUS_LESEN", "args": "ARG;ITKUM", "interface": interface, "remote_host": eff_ip})
                report["powertrain_awd"]["oil_temp"] = _hr_snap_job("oil_temp", {"sgbd": motor_grp, "job": "STATUS_LESEN", "args": "ARG;ITOEL", "interface": interface, "remote_host": eff_ip})
            if gw_grp in discovered_map:
                report["battery_ibs"]["gateway_energy_mode"] = _hr_snap_job("energy_mode", {"sgbd": gw_grp, "job": "STATUS_ENERGIESPARMODE", "interface": interface, "remote_host": eff_ip})
            if kombi_grp in discovered_map:
                report["cbs"]["kombi_cbs_info"] = _hr_snap_job("cbs_info", {"sgbd": kombi_grp, "job": "CBS_INFO", "interface": interface, "remote_host": eff_ip})
                report["cbs"]["kombi_cbs_data"] = _hr_snap_job("cbs_data", {"sgbd": kombi_grp, "job": "CBS_DATEN_LESEN", "interface": interface, "remote_host": eff_ip})
            if dsc_grp in discovered_map:
                report["cbs"]["dsc_brakes"] = _hr_snap_job("dsc_brakes", {"sgbd": dsc_grp, "job": "STATUS_LESEN", "args": "ARG;CBS_BREMSE_DETAILS", "interface": interface, "remote_host": eff_ip})
            if discovered_map.get(egs_grp) == "gsaw01":
                report["powertrain_awd"]["aisin_atf_temp"] = _hr_snap_job("aisin_atf", {"sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_OIL_TEMPERATURE_LESEN", "interface": interface, "remote_host": eff_ip})
            if discovered_map.get("g_lmv") == "lmv_f45":
                report["powertrain_awd"]["haldex_clutch_stress"] = _hr_snap_job("haldex_stress", {"sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;STRS_CLUTCH", "interface": interface, "remote_host": eff_ip})
            if "g_sme" in discovered_map:
                report["powertrain_awd"]["ev_sme_prg"] = discovered_map["g_sme"]

            if snap_unres is None:
                snap_unres = _detect_unresolved_execution({
                    "battery_ibs": report["battery_ibs"],
                    "cbs": report["cbs"],
                    "powertrain_awd": report["powertrain_awd"],
                })
            active_latch_hr = arbiter.get_unresolved_operation()
            if snap_unres is not None or (active_latch_hr and active_latch_hr.get("active")):
                lt_hr = _latch_if_unresolved(
                    snap_unres or {"execution_state": "UNKNOWN", "error_code": "ERR_EXECUTION_STATE_UNKNOWN"},
                    owner="ediabas",
                    operation="vehicle_health_report_snapshot",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=verified_hr_vin,
                ) or active_latch_hr or {}
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "vehicle_health_report encountered an UNKNOWN/unresolved live EDIABAS call; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": True,
                        "unresolved_operation": lt_hr,
                        "scan_status": "incomplete",
                    },
                )

            report["probed_ecus"] = hr_scan.probed_ecus
            report["responding_ecus"] = hr_scan.responding_ecus
            report["dtc_reads_ok"] = hr_scan.dtc_reads_ok
            report["dtc_reads_failed"] = hr_scan.dtc_reads_failed
            report["dtc_failed_ecus"] = hr_scan.dtc_failed_ecus
            report["dtc_scan_complete"] = hr_scan.dtc_scan_complete
            report["coverage_ratio"] = hr_scan.coverage_ratio
            report["discovered_ecus"] = discovered_map
            report["scan_status"] = hr_scan.scan_status
            report["ok"] = hr_scan.ok
            report["partial_scan"] = hr_scan.partial_scan
            report["warnings"].extend(hr_scan.warnings)
            hr_unique_vins: dict[str, list[str]] = {}
            for ecu_v_k, ecu_v_val in hr_ecu_vins.items():
                hr_unique_vins.setdefault(ecu_v_val, []).append(ecu_v_k)
            hr_vin_mismatch = len(hr_unique_vins) > 1
            if hr_ecu_vins:
                report["ecu_vins"] = hr_ecu_vins
            if hr_vin_mismatch:
                report["ok"] = False
                report["vin"] = ""
                report["vin_verified"] = False
                report["vin_mismatch"] = True
                report["conflicting_vins"] = hr_unique_vins
                report["vin_source"] = "conflicting_ecus"
                report["warnings"].append(
                    f"CROSS-ECU VIN MISMATCH detected during health report: {hr_unique_vins}. Vehicle identity is NOT verified."
                )
                if req_hr_vin_hint:
                    hint_matches_any = any(
                        (len(req_hr_vin_hint) == 17 and uv == req_hr_vin_hint)
                        or (len(req_hr_vin_hint) == 7 and uv.endswith(req_hr_vin_hint))
                        or (len(req_hr_vin_hint) not in (7, 17) and uv == req_hr_vin_hint)
                        for uv in hr_unique_vins
                    )
                    if not hint_matches_any:
                        return err_response(
                            "ERR_VIN_MISMATCH",
                            f"Health report cross-ECU VINs {sorted(hr_unique_vins)} do NOT match requested vin_hint '{req_hr_vin_hint}'.",
                            extra={"requested_vin_hint": req_hr_vin_hint, "conflicting_vins": hr_unique_vins, "enet_ip": eff_ip},
                        )
            if is_valid_vin(disc_hr_vin) and is_valid_vin(verified_hr_vin) and not hr_vin_mismatch and disc_hr_vin != verified_hr_vin:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"Health report ENET discovery VIN '{disc_hr_vin}' does NOT match ECU-verified VIN '{verified_hr_vin}'.",
                    extra={"discovered_vin": disc_hr_vin, "actual_vehicle_vin": verified_hr_vin, "enet_ip": eff_ip},
                )
            if req_hr_vin_hint and verified_hr_vin and not hr_vin_mismatch:
                hr_vin_ok = (
                    (len(req_hr_vin_hint) == 17 and verified_hr_vin == req_hr_vin_hint)
                    or (len(req_hr_vin_hint) == 7 and verified_hr_vin.endswith(req_hr_vin_hint))
                    or (len(req_hr_vin_hint) not in (7, 17) and verified_hr_vin == req_hr_vin_hint)
                )
                if not hr_vin_ok:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Health report target VIN '{verified_hr_vin}' does NOT match requested vin_hint '{req_hr_vin_hint}'.",
                        extra={"requested_vin_hint": req_hr_vin_hint, "actual_vehicle_vin": verified_hr_vin, "enet_ip": eff_ip},
                    )
            elif req_hr_vin_hint and not verified_hr_vin:
                report["vin_verified"] = False
                report["vin_source"] = "unverified_hint"
                report["warnings"].append(
                    f"Vehicle VIN was NOT verified by any responding ECU; caller-supplied vin_hint '{req_hr_vin_hint}' is UNVERIFIED and not attributed as vehicle VIN."
                )
            if report["ok"] and not hr_vin_mismatch:
                if not model_filter.strip():
                    # Recompute eff_model_filter from the verified live VIN (or clear if VIN missing/changed from prior car)
                    prev_vin_u = str(ctx_prev.get("vin") or "").strip().upper()
                    if verified_hr_vin and is_valid_vin(verified_hr_vin):
                        vd_hr = ista_kb.decode_vin_offline(verified_hr_vin)
                        ch_hr = str((vd_hr.get("type_code_info") or {}).get("chassis") or "").split()
                        if ch_hr:
                            eff_model_filter = ch_hr[0].strip()
                        elif verified_hr_vin != prev_vin_u:
                            eff_model_filter = ""
                    else:
                        eff_model_filter = ""
                hr_plat = resolve_bmw_platform(eff_model_filter) if eff_model_filter else {}
                prev_hr_ctx = arbiter.get_fresh_context(vin=verified_hr_vin) if verified_hr_vin else None
                prev_hr_egs = bool(
                    prev_hr_ctx
                    and (
                        prev_hr_ctx.get("has_egs") is True
                        or any(k in (prev_hr_ctx.get("discovered_ecus") or {}) for k in ("g_egs", "d_egs"))
                    )
                )
                if arch == "MOTORRAD":
                    hr_has_egs: bool | None = False
                elif any(k in discovered_map for k in ("g_egs", "d_egs")):
                    hr_has_egs = True
                elif prev_hr_egs:
                    hr_has_egs = True
                else:
                    # Never infer manual transmission (has_egs=False) from IFH-0009 alone
                    hr_has_egs = None
                arbiter.record_vehicle_context(
                    vin=verified_hr_vin, interface=interface, target_ip=eff_ip,
                    voltage_v=volt_v, rpm=rpm, vehicle_speed_kmh=hr_speed_kmh,
                    voltage_measured_mono=volt_measured_mono,
                    rpm_measured_mono=rpm_measured_mono,
                    speed_measured_mono=hr_speed_measured_mono,
                    series=str(hr_plat.get("series") or ""),
                    mainseries=str(hr_plat.get("mainseries") or ""),
                    architecture=arch,
                    discovered_ecus=discovered_map,
                    has_egs=hr_has_egs,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    # Do NOT wipe fresh vehicle_speed_kmh / gear_position captured by vehicle_connect on the same VIN,
                    # BUT DO invalidate stale voltage_v/rpm if our live probes failed or saw a dual-DME contradiction!
                    clear_missing_telemetry=False,
                    clear_missing_voltage=True,
                    clear_missing_rpm=True,
                )

        if include_psdz_ecu_health and not is_eseries and interface.strip().upper() not in _DCAN_INTERFACES:
            if not eff_ip:
                report["warnings"].append(
                    "PSdZ live ECU health was requested (include_psdz_ecu_health=True) but gateway IP (enet_ip) could not be resolved; skipped."
                )
            else:
                eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=report["vin"], psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
                hr_psdz = orch.execute_readonly(
                    owner="esys",
                    operation="health_report_psdz",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=report["vin"],
                    use_esys_server=False,
                    fn=lambda: esys_java.call(
                        "live_ecu_health",
                        _build_psdz_live_params(
                            interface=interface,
                            enet_ip=eff_ip,
                            project=eff_proj,
                            vehicle_info=eff_vinfo,
                            vin=report["vin"] if is_valid_vin(report["vin"]) else "",
                            omit_empty_vin=True,
                        ),
                        timeout_s=120.0,
                    ),
                )
                report["psdz_ecu_health"] = hr_psdz
                if isinstance(hr_psdz, dict) and (hr_psdz.get("bus_latched_unresolved") or _detect_unresolved_execution(hr_psdz) is not None):
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        "vehicle_health_report aborted because PSdZ live_ecu_health ended in UNKNOWN/timeout state; bus latched safely.",
                        extra={
                            "execution_state": "UNKNOWN",
                            "bus_latched_unresolved": bool(hr_psdz.get("bus_latched_unresolved", True)),
                            "unresolved_operation": hr_psdz.get("unresolved_operation"),
                            "psdz_ecu_health": hr_psdz,
                        },
                    )

        if is_valid_vin(report["vin"]):
            report["vin_decode"] = ista_kb.decode_vin_offline(report["vin"])

        # Export Markdown + JSON report to exports_dir (always sanitized filename; preserve each format independently, #580, #581)
        export_status: dict[str, str] = {}
        try:
            cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
        except OSError as mk_exc:
            report["warnings"].append(f"Exports directory creation failed: {mk_exc}")
        tag = unique_tag()
        vin_slug = safe_filename_slug(report["vin"] or "UNKNOWN_VIN")
        json_p = cfg.paths.exports_dir / f"health_report_{vin_slug}_{tag}.json"
        md_p = cfg.paths.exports_dir / f"health_report_{vin_slug}_{tag}.md"
        try:
            json_p.write_text(_json(report), encoding="utf-8")
            report["export_json_path"] = str(json_p)
            export_status["json"] = "ok"
        except OSError as j_exc:
            export_status["json"] = f"error: {j_exc}"
            report["export_json_error"] = str(j_exc)
            report["warnings"].append(f"JSON health report export failed: {j_exc}")

        vin_display = (
            report["vin"]
            if report.get("vin_verified") and report.get("vin")
            else (f"UNVERIFIED (hint: {report['vin_hint']})" if report.get("vin_hint") else "UNKNOWN_VIN")
        )
        md_lines = [
            f"# BMW Vehicle Health Report — {vin_display}",
            f"- **Timestamp (UTC):** {report['created_utc']}",
            f"- **VIN Verified by ECU:** `{report.get('vin_verified', False)}` (`{report.get('vin_source', 'none')}`)",
            f"- **Interface / IP:** `{interface}` / `{eff_ip or 'auto'}`",
            f"- **KL30 Voltage:** {report.get('voltage_v')} V | **Engine RPM:** {report.get('rpm')}",
            f"- **Scan Status:** `{report.get('scan_status', 'unknown')}` (coverage: {float(report.get('coverage_ratio') or 0.0):.1%}, complete: `{report.get('dtc_scan_complete', False)}`)",
            f"- **Responding ECUs:** {report.get('responding_ecus', 0)} / {report.get('probed_ecus', len(targets))} | **DTC Reads OK / Failed:** {report.get('dtc_reads_ok', 0)} / {report.get('dtc_reads_failed', 0)}",
            f"- **Total Faults Found:** {len(report['faults_summary'])}",
            "",
            "## Active / Stored Faults (DTCs)",
        ]
        if not report["faults_summary"]:
            if report.get("dtc_reads_ok", 0) == 0:
                md_lines.append("- DTC scan FAILED on all responding ECUs — fault status UNKNOWN (do NOT assume zero faults).")
            elif report.get("dtc_reads_failed", 0) > 0:
                md_lines.append(
                    f"- No faults recorded on {report['dtc_reads_ok']} ECU(s), BUT FS_LESEN failed on {report['dtc_reads_failed']} ECU(s): {report.get('dtc_failed_ecus')} (INCOMPLETE scan)."
                )
            elif not report.get("dtc_scan_complete"):
                md_lines.append(
                    f"- No faults recorded on {report['dtc_reads_ok']} scanned ECU(s), BUT scan was INCOMPLETE (`scan_status={report.get('scan_status')}`); unprobed ECUs could still hold faults."
                )
            else:
                md_lines.append("- No faults recorded across responding ECUs.")
        else:
            for f in report["faults_summary"]:
                kb_titles = "; ".join(k["title"] for k in (f.get("ista_kb_top") or []) if isinstance(k, dict) and k.get("title"))
                code_disp = (
                    f"UNPARSED({f.get('raw_code') or 'unknown'})"
                    if f.get("unparsed_dtc")
                    else f"0x{f.get('fault_hex') or ''}"
                )
                md_lines.append(f"- **`{f.get('sgbd', '')}` `{code_disp}`**: {f.get('ecu_text', '')} ({f.get('status', '')}) — ISTA KB: {kb_titles or 'n/a'}")
            if report.get("dtc_reads_failed", 0) > 0:
                md_lines.append(f"- **WARNING:** FS_LESEN failed on {report['dtc_reads_failed']} additional ECU(s): {report.get('dtc_failed_ecus')}.")
            # Always disclose partial/incomplete ECU scan in Markdown even when DTCs were found (#579)
            if report.get("partial_scan") or not report.get("dtc_scan_complete") or report.get("scan_status") != "complete":
                md_lines.append(
                    f"- **WARNING (INCOMPLETE SCAN):** `scan_status={report.get('scan_status')}`, "
                    f"responding={report.get('responding_ecus', 0)}/{report.get('probed_ecus', len(targets))} "
                    f"(coverage={float(report.get('coverage_ratio') or 0.0):.1%}); non-responding/unprobed ECUs could still hold faults."
                )
        if report.get("warnings"):
            md_lines.extend(["", "## Warnings"])
            for w_item in report["warnings"]:
                md_lines.append(f"- **WARNING:** {w_item}")
        try:
            md_p.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
            report["export_md_path"] = str(md_p)
            export_status["markdown"] = "ok"
        except OSError as md_exc:
            export_status["markdown"] = f"error: {md_exc}"
            report["export_md_error"] = str(md_exc)
            report["warnings"].append(f"Markdown health report export failed: {md_exc}")
        report["export_status"] = export_status
        if ui_bus is not None:
            rec_fn = getattr(ui_bus, "record_health_snapshot", None)
            if callable(rec_fn):
                rec_fn(report)
        try:
            safety.write_audit("vehicle_health_report", {"vin": vin_slug, "ok": report["ok"], "fault_count": len(report["faults_summary"])})
        except OSError as audit_exc:
            report["audit_warning"] = f"Audit log write failed (health reports preserved): {audit_exc}"
            report["warnings"].append(report["audit_warning"])
        return _bounded(report, prefix="health_report")

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def vehicle_pre_purchase_audit(
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        vin_hint: str = "",
        series_hint: str = "",
        include_psdz_forensics: bool = True,
        project: str = "",
        vehicle_info: str = "",
    ) -> str:
        """One-shot 100% read-only Used BMW Pre-Purchase & Anti-Tamper Forensic Audit: cross-ECU VIN consistency check, KOMBI/GWSZ/EGS odometer vs Diesel DDE operating hours plausibility, ACSM EDR crash data, BDC battery pre-damage history, per-ECU flash/programming counters (tuned DME or swapped ECU detection), ZF 8HP clutch adaptations, Diesel DPF/SCR & EV HV SoH snapshot, saved as Markdown + JSON."""
        try:
            eff_ip, resolved_com, transport_notes = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        req_hr_vin_hint = _normalize_ecu_vin(vin_hint)
        disc_hr_vin = ""
        if interface.strip().upper() in ("ENET", "ETHERNET", "DOIP") and not eff_ip:
            disc = ista_net.call("enet_discover", {"timeout_ms": 1200}, timeout_s=10.0)
            eff_ip, disc_hr_vin, sel_err = _select_discovered_enet_vehicle(
                disc.get("vehicles") or [], vin_hint=req_hr_vin_hint, discovery=disc
            )
            if sel_err is not None:
                return sel_err
            if not vin_hint and disc_hr_vin:
                vin_hint = disc_hr_vin

        if not eff_ip and interface.strip().upper() not in _DCAN_INTERFACES:
            _, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin_hint, enet_ip=eff_ip, interface=interface)

        ctx_prev = _fresh_vehicle_ctx(arbiter, vin_hint)
        inferred_arch = _infer_vehicle_architecture(
            series_hint=series_hint,
            vin_hint=vin_hint,
            ctx_prev=ctx_prev,
            interface=interface,
            target=eff_ip,
        )
        audit: dict[str, Any] = {
            "ok": False,
            "read_only": True,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "interface": interface,
            "enet_ip": eff_ip if not resolved_com else "",
            "com_port": resolved_com,
            "transport_notes": transport_notes,
            "architecture": inferred_arch or "UNKNOWN",
            "vin": "",
            "vin_hint": vin_hint.strip().upper(),
            "vin_verified": False,
            "vin_decode": {},
            "ecu_vins": {},
            "odometer_sources": {},
            "operating_hours": None,
            "implied_avg_speed_kmh": None,
            "acsm_edr_crash_records": [],
            "battery_predamage_history": None,
            "powertrain_wear": {},
            "dtc_counts_by_ecu": {},
            "psdz_forensics": None,
            "red_flags": [],
            "warnings": [],
            "verdict": "INCOMPLETE",
        }

        def _has_ediabas_data_payload(sets_obj: Any) -> bool:
            """Returns True only if EDIABAS sets contain at least one non-header/non-metadata/non-telegram data field."""
            if not isinstance(sets_obj, list) or not sets_obj:
                return False
            header_only_keys = {
                "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SGBD_VERSION", "ORIGIN", "ID", "TABELLE", "SAETZE", "SET", "OBJECT",
            }
            meta_suffixes = ("_EINH", "_UNIT", "_INFO", "_NAME", "_BEZ", "_VERSION")
            data_rows = sets_obj[1:] if len(sets_obj) > 1 else sets_obj
            for row in data_rows:
                if not isinstance(row, dict):
                    continue
                for k, v in row.items():
                    ku = str(k).upper()
                    if ku.startswith("_") or ku in header_only_keys or ku.endswith(meta_suffixes):
                        continue
                    if v not in (None, ""):
                        return True
            return False

        def _is_populated_edr(sets_obj: Any) -> bool:
            """Returns True when an ACSM EDR slot carries non-zero/non-0xFF crash data (strictly ignoring raw _REQUEST/_RESPONSE telegrams)."""
            if not isinstance(sets_obj, list):
                return False
            data_rows = sets_obj[1:] if len(sets_obj) > 1 else sets_obj
            for row in data_rows:
                if not isinstance(row, dict):
                    continue
                for k, v in row.items():
                    ku = str(k).upper()
                    if (
                        ku.startswith("_")
                        or ku in ("JOB_STATUS", "VARIANTE", "ECU_SGBD", "SGBD_VERSION", "ORIGIN", "ID", "TABELLE", "SAETZE", "SET", "OBJECT")
                        or ku.endswith(("_EINH", "_INFO", "_TEXT", "_UNIT", "_NAME", "_BEZ", "_ID", "_VERSION"))
                    ):
                        continue
                    if isinstance(v, (int, float)) and not isinstance(v, bool) and v not in (0, 255, 65535, 0xFFFFFFFF):
                        return True
                    if isinstance(v, str):
                        s_v = v.strip()
                        if not s_v:
                            continue
                        if not re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]+(?:[\s:,-]+(?:0[xX])?[0-9A-Fa-f]+)*", s_v):
                            continue
                        raw_toks = [t for t in re.split(r"[\s:,-]+", s_v) if t]
                        for tok in raw_toks:
                            t_hx = tok[2:] if tok.lower().startswith("0x") else tok
                            if not t_hx:
                                continue
                            if len(t_hx) % 2 == 1:
                                t_hx = "0" + t_hx
                            if not all(t_hx[i : i + 2].upper() in ("00", "FF") for i in range(0, len(t_hx), 2)):
                                return True
            return False

        is_eseries = False
        is_motorrad = False
        vb = AuditVerdictBuilder(
            required_checks=(
                "cross_ecu_vin_consistency",
                "engine_ecu_responded",
                "dtc_read_complete",
                "zero_stored_dtcs",
                "odometer_available",
                "cross_ecu_odometer_match",
                "cross_ecu_coverage",
            )
        )
        with _ediabas_bus_lease("ediabas", "vehicle_pre_purchase_audit", interface=interface, target_ip=eff_ip, vin=vin_hint):
            def _aud_job(op_tag: str, params: dict[str, Any]) -> dict[str, Any]:
                r = ista_net.call("ediabas_job", params)
                lt = _latch_if_unresolved(
                    r,
                    owner="ediabas",
                    operation=f"pre_purchase_{op_tag}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=audit.get("vin") or (vin_hint if is_valid_vin(vin_hint) else ""),
                )
                if lt is not None:
                    raise _UnresolvedExecutionAbort(r if isinstance(r, dict) else {"raw": r}, lt, f"pre_purchase_{op_tag}")
                return r

            init_res = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip})
            lt_init = _latch_if_unresolved(init_res, owner="ediabas", operation="pre_purchase_init", default_proc="BmwIstaBridge.exe")
            if lt_init is not None:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    "Pre-purchase audit aborted on UNKNOWN ediabas_init; bus latched safely.",
                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_init.get("persisted")), "unresolved_operation": lt_init, "init": init_res},
                )
            if not init_res.get("ok"):
                return err_response("ERR_EDIABAS_FAULT", f"EDIABAS init failed: {init_res.get('error_text')}", extra={"init": init_res})

            # Decoupled architecture resolution: if caller passed no explicit series_hint/vin_hint, probe live bus
            # first (falling back to cached inferred_arch only if no functional PRG responds) so swapping cars on
            # the same IP/COM port never inherits the wrong architecture!
            explicit_arch_hint = inferred_arch if (series_hint.strip() or is_valid_vin(vin_hint)) else ""
            resolved_arch = _probe_live_architecture(
                interface=interface,
                target=eff_ip,
                hint_arch=explicit_arch_hint,
                fallback_arch=inferred_arch or "BN2020_F_G_I",
            )
            audit["architecture"] = resolved_arch
            is_eseries = resolved_arch == "BN2000_E_SERIES"
            is_motorrad = resolved_arch == "MOTORRAD"
            gw_grp = "d_cas" if is_eseries else ("g_mrzgw" if is_motorrad else "g_cas")
            motor_grp = "d_motor" if is_eseries else ("g_mrmot" if is_motorrad else "g_motor")
            kombi_grp = "d_kombi" if is_eseries else ("g_mrkomb" if is_motorrad else "g_kombi")
            egs_grp = "d_egs" if is_eseries else "g_egs"
            dsc_grp = "d_dsc" if is_eseries else ("g_mrabs" if is_motorrad else "g_dsc")
            airbag_grp = "d_sim" if is_eseries else "g_airbag"

            # 1. Cross-ECU IDENT, VIN & DTC counts via unified EdiabasScanner + canonical powertrain expansion (dual-DME & dual-EV!)
            if is_motorrad:
                base_groups = ["g_mrzgw", "g_mrmot", "g_mrkomb", "g_mrabs", "g_mrbco", "g_mrsme"]
            else:
                base_groups = [gw_grp, motor_grp, kombi_grp, egs_grp, dsc_grp, airbag_grp]
                if not is_eseries:
                    # Include g_zgw so SP21/SP25 BCP_SP21 (0x10) gateways are probed alongside F/G g_cas (0x40)
                    base_groups.insert(1, "g_zgw")
                    base_groups.append("g_mmi")
            core_groups = expand_powertrain_groups(base_groups, is_eseries=is_eseries, is_motorrad=is_motorrad)
            discovered_prgs: dict[str, str] = {}
            verified_audit_vin = ""

            def _aud_on_ident(grp: str, real_prg: str, ident: dict[str, Any]) -> dict[str, Any] | None:
                nonlocal verified_audit_vin
                eff_prg = real_prg or grp
                discovered_prgs[grp] = eff_prg
                ecu_vin = _extract_ecu_vin_from_result(ident)
                if not is_valid_vin(ecu_vin):
                    short_fallback = ecu_vin if len(ecu_vin) == 7 else ""
                    for vj in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN"):
                        vr = _aud_job(f"vin_{grp}_{vj}", {"sgbd": grp, "job": vj, "interface": interface, "remote_host": eff_ip})
                        if not isinstance(vr, dict) or not vr.get("ok"):
                            continue
                        cand = _extract_ecu_vin_from_result(vr)
                        if not cand or len(set(cand)) <= 1:
                            continue
                        if is_valid_vin(cand):
                            ecu_vin = cand
                            break
                        if len(cand) == 7 and not short_fallback:
                            short_fallback = cand
                    if not is_valid_vin(ecu_vin) and short_fallback:
                        ecu_vin = short_fallback
                if ecu_vin:
                    aud_vin_key = f"{grp}({eff_prg})"
                    if aud_vin_key in audit["ecu_vins"] and audit["ecu_vins"][aud_vin_key] != ecu_vin:
                        sfx = 2
                        while f"{aud_vin_key}#{sfx}" in audit["ecu_vins"]:
                            sfx += 1
                        aud_vin_key = f"{aud_vin_key}#{sfx}"
                    audit["ecu_vins"][aud_vin_key] = ecu_vin
                    if is_valid_vin(ecu_vin) and not verified_audit_vin:
                        verified_audit_vin = ecu_vin
                        audit["vin"] = ecu_vin
                        audit["vin_verified"] = True
                return {"eff_prg": eff_prg}

            try:
                aud_scanner = orch.make_scanner(owner="ediabas", vin_hint=audit.get("vin") or vin_hint)
                aud_scan = aud_scanner.scan_ecus(
                    core_groups,
                    interface=interface,
                    remote_host=eff_ip,
                    op_prefix="pre_purchase",
                    init_first=False,
                    run_ident=True,
                    read_dtcs=True,
                    include_freeze_frames=False,
                    decode_prg_dtcs=False,
                    decode_kb_dtcs=False,
                    on_ident_hook=_aud_on_ident,
                )
                responding = aud_scan.responding_ecus
                dtc_reads_ok = aud_scan.dtc_reads_ok
                dtc_reads_failed = aud_scan.dtc_reads_failed
                dtc_failed_ecus: list[str] = []
                for e in aud_scan.ecus:
                    if not e.responding:
                        continue
                    eff_prg = str(e.extra.get("eff_prg") or e.sgbd or e.group)
                    ecu_key = f"{e.group}({eff_prg})"
                    fault_codes: list[str] = []
                    for f in e.faults:
                        if f.get("fault_hex"):
                            fault_codes.append(str(f["fault_hex"]))
                        elif f.get("unparsed_dtc"):
                            raw_c = str(f.get("raw_code") or "").strip()
                            fault_codes.append(f"UNPARSED:{raw_c}" if raw_c else "UNPARSED")
                    if not e.dtc_read_ok:
                        dtc_failed_ecus.append(ecu_key)
                        audit.setdefault("dtc_read_errors", {})[ecu_key] = e.dtc_read_error or "FS_LESEN failed"
                        # Preserve any DTCs decoded from a partial ECU read (#506)
                        if fault_codes:
                            audit.setdefault("dtc_codes_by_ecu", {})[ecu_key] = fault_codes
                            if e.group == airbag_grp:
                                vb.warn(
                                    "acsm_fault_memory",
                                    f"ACSM/Airbag ({eff_prg}) has {len(fault_codes)} stored fault(s) from partial read ({fault_codes[:5]}) — inspect crash/restraint history.",
                                )
                        continue
                    audit["dtc_counts_by_ecu"][ecu_key] = len(fault_codes)
                    if fault_codes:
                        audit.setdefault("dtc_codes_by_ecu", {})[ecu_key] = fault_codes
                    if e.group == airbag_grp and fault_codes:
                        vb.warn(
                            "acsm_fault_memory",
                            f"ACSM/Airbag ({eff_prg}) has {len(fault_codes)} stored fault(s) ({fault_codes[:5]}) — inspect crash/restraint history.",
                        )

                # 2. Cross-ECU VIN consistency check (fail-closed via AuditVerdictBuilder):
                unique_vin17: dict[str, list[str]] = {}
                unique_vin7: dict[str, list[str]] = {}
                short_vin_ecus: list[str] = []
                invalid_vin_ecus: list[str] = []
                for ecu_lbl, v_val in audit["ecu_vins"].items():
                    vc = (v_val or "").strip().upper()
                    if not vc or len(set(vc)) <= 1 or set(vc) <= set("0FXY* "):
                        continue
                    if is_valid_vin(vc):
                        unique_vin17.setdefault(vc, []).append(ecu_lbl)
                    elif len(vc) == 17:
                        invalid_vin_ecus.append(f"{ecu_lbl}={vc}")
                        continue
                    elif len(vc) == 7:
                        short_vin_ecus.append(f"{ecu_lbl}={vc}")
                    v7 = vc[-7:] if len(vc) >= 7 else vc
                    if v7 and len(set(v7)) > 1 and not set(v7) <= set("0FXY* "):
                        unique_vin7.setdefault(v7, []).append(ecu_lbl)
                if invalid_vin_ecus:
                    vb.warn(
                        "vin_format_valid",
                        f"Malformed 17-character VIN string(s) returned by {invalid_vin_ecus} (failed strict BMW VIN validation — e.g. illegal I/O/Q characters).",
                    )
                if len(unique_vin17) > 1:
                    vb.fail("cross_ecu_vin_consistency", f"CROSS-ECU FULL 17-CHAR VIN MISMATCH detected across modules: {unique_vin17}")
                elif len(unique_vin7) > 1:
                    vb.fail("cross_ecu_vin_consistency", f"CROSS-ECU VIN MISMATCH detected across modules: {unique_vin7}")
                elif not unique_vin17 and not unique_vin7:
                    vb.unavailable("cross_ecu_vin_consistency", "No valid VIN returned by any responding ECU.")
                else:
                    vb.ok("cross_ecu_vin_consistency", "Cross-ECU VIN strings consistent.")
                if short_vin_ecus and unique_vin17:
                    vb.warn(
                        "vin_short_suffix_only",
                        f"Short 7-char VIN returned by {short_vin_ecus} (only suffix verified; full 17-char prefix unverified on those modules).",
                    )

                # 3. Odometer, operating hours & BDC history
                vb.add_required(
                    "cross_ecu_vin_consistency",
                    "engine_ecu_responded",
                    "dtc_read_complete",
                    "zero_stored_dtcs",
                    "odometer_available",
                    "cross_ecu_odometer_match",
                    "cross_ecu_coverage",
                )
                eff_gw_grp = (
                    gw_grp
                    if gw_grp in discovered_prgs
                    else ("g_zgw" if (not is_eseries and not is_motorrad and "g_zgw" in discovered_prgs) else gw_grp)
                )
                if not is_motorrad and not is_eseries:
                    vb.add_required("core_chassis_ecus_present")
                if not is_eseries and not is_motorrad:
                    if eff_gw_grp in discovered_prgs:
                        gw_prg_hist = str(discovered_prgs[eff_gw_grp] or "").lower()
                        if gw_prg_hist in ("", eff_gw_grp.lower()) or gw_prg_hist.startswith(("bdc", "bcp")):
                            vb.add_required("bdc_battery_predamage_history")
                            bdc_hist = _aud_job(
                                "bdc_battery_history",
                                {"sgbd": eff_gw_grp, "job": "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE", "interface": interface, "remote_host": eff_ip},
                            )
                            audit["battery_predamage_history"] = bdc_hist
                            if not bdc_hist.get("ok") or not _has_ediabas_data_payload(bdc_hist.get("sets")):
                                vb.unavailable(
                                    "bdc_battery_predamage_history",
                                    f"Gateway/BDC ({eff_gw_grp}) battery pre-damage history (STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE) read failed or returned empty payload "
                                    f"({bdc_hist.get('error_text') or bdc_hist.get('error') or 'empty payload'}); battery deep-discharge/abuse history could NOT be verified.",
                                )
                            else:
                                vb.ok("bdc_battery_predamage_history", "Gateway/BDC battery pre-damage history read.")
                        else:
                            audit["battery_predamage_history"] = {
                                "supported": False,
                                "sgbd": gw_prg_hist,
                                "note": f"Gateway PRG '{gw_prg_hist}' (CAS4/FEM/ZGW) does not implement BDC/BCP STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE; check skipped.",
                            }
                    elif responding > 0:
                        vb.add_required("bdc_battery_predamage_history")
                        vb.unavailable(
                            "bdc_battery_predamage_history",
                            f"Gateway/BDC module ({gw_grp}/g_zgw) did not respond to IDENT; battery pre-damage history could NOT be verified.",
                        )
                if egs_grp in discovered_prgs:
                    egs_prg = discovered_prgs[egs_grp]
                    if egs_prg.startswith(("gsb", "gsz")):
                        egs_km = _aud_job("egs_km", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": "ARG;KILOMETERSTAND_WERT", "interface": interface, "remote_host": eff_ip})
                        km_v = extract_numeric_value(egs_km, ("KILOMETER", "KM", "WEGSTRECKE", "WERT"))
                        if km_v is not None and 0 < km_v < 2_000_000:
                            audit["odometer_sources"]["egs_zf8hp_km"] = km_v
                        audit["powertrain_wear"]["zf8hp_clutch_adapt_1"] = _aud_job("egs_fla1", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_1", "interface": interface, "remote_host": eff_ip})
                        audit["powertrain_wear"]["zf8hp_clutch_adapt_2"] = _aud_job("egs_fla2", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_2", "interface": interface, "remote_host": eff_ip})
                if kombi_grp in discovered_prgs:
                    k_prg = discovered_prgs[kombi_grp]
                    for k_job, k_args in (
                        ("STATUS_LESEN", "ARG;GWSZ_ANZEIGE_WERT"),
                        ("STATUS_LESEN", "ARG;KM_STAND"),
                        ("STATUS_GWSZ_ANZEIGE", ""),
                        ("STATUS_LESEN", "ARG;KILOMETERSTAND"),
                    ):
                        k_km = _aud_job(f"kombi_km_{k_job}", {"sgbd": k_prg, "job": k_job, "args": k_args, "interface": interface, "remote_host": eff_ip})
                        if k_km.get("ok"):
                            km_k = extract_numeric_value(k_km, ("GWSZ_ANZEIGE_WERT", "GWSZ_WERT", "GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_k is not None and 0 < km_k < 2_000_000:
                                audit["odometer_sources"]["kombi_km"] = km_k
                                break
                if eff_gw_grp in discovered_prgs:
                    gw_prg_o = discovered_prgs[eff_gw_grp]
                    for gw_job, gw_args in (
                        ("STATUS_LESEN", "ARG;KILOMETERSTAND"),
                        ("STATUS_LESEN", "ARG;KM_STAND"),
                        ("STATUS_KILOMETERSTAND", ""),
                        ("STATUS_ABSOLUTER_GWSZ", ""),
                    ):
                        gw_km = _aud_job(f"bdc_km_{gw_job}", {"sgbd": gw_prg_o, "job": gw_job, "args": gw_args, "interface": interface, "remote_host": eff_ip})
                        if gw_km.get("ok"):
                            km_gw = extract_numeric_value(gw_km, ("GWSZ", "KILOMETERSTAND", "KILOMETER", "KM_STAND", "KM"))
                            if km_gw is not None and 0 < km_gw < 2_000_000:
                                audit["odometer_sources"]["bdc_km"] = km_gw
                                break
                if motor_grp in discovered_prgs:
                    m_prg = discovered_prgs[motor_grp]
                    if m_prg.startswith("dde") or bool(re.match(r"^d[4-9]\d", m_prg)):
                        op_h = _aud_job("dde_hours", {"sgbd": m_prg, "job": "STATUS_BETRIEBSSTUNDENZAEHLER", "interface": interface, "remote_host": eff_ip})
                        hrs_v = extract_numeric_value(op_h, ("BETRIEBSSTUNDEN", "STUNDEN", "ZEIT", "WERT"))
                        if not op_h.get("ok") or hrs_v is None or hrs_v <= 0:
                            vb.unavailable(
                                "dde_operating_hours",
                                f"Diesel DDE ({m_prg}) operating hours (STATUS_BETRIEBSSTUNDENZAEHLER) could not be read or returned no positive value; "
                                "mileage-vs-hours plausibility check could NOT be verified.",
                            )
                        else:
                            unit_raw = str(
                                extract_first_value(op_h, ("BETRIEBSSTUNDENZAEHLER_EINH", "BETRIEBSSTUNDEN_EINH", "EINH", "UNIT"), include_metadata=True) or ""
                            ).strip().lower()
                            if unit_raw in ("s", "sec", "sec.", "sek", "sek.", "sekunden", "seconds"):
                                audit["operating_hours"] = round(hrs_v / 3600.0, 1)
                                vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
                            elif unit_raw in ("min", "min.", "minuten", "minutes"):
                                audit["operating_hours"] = round(hrs_v / 60.0, 1)
                                vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
                            elif unit_raw in ("h", "std", "std.", "stunden", "hours"):
                                audit["operating_hours"] = round(hrs_v, 1)
                                vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
                            else:
                                audit["operating_hours_raw"] = hrs_v
                                audit["operating_hours_unit"] = unit_raw or "unknown"
                                vb.unavailable(
                                    "dde_operating_hours",
                                    f"DDE ({m_prg}) returned operating time raw={hrs_v} without a recognized unit ('{unit_raw or 'missing'}'); "
                                    "skipping operating_hours conversion to avoid seconds/hours misinterpretation.",
                                )
                        audit["powertrain_wear"]["diesel_dpf_regen"] = _aud_job("dde_dpf", {"sgbd": m_prg, "job": "STATUS_REGENERATION_CSF", "interface": interface, "remote_host": eff_ip})
                        audit["powertrain_wear"]["diesel_scr_stats"] = _aud_job("dde_scr", {"sgbd": m_prg, "job": "FASTA_SCR_STATISTIK_LESEN", "interface": interface, "remote_host": eff_ip})
                if not is_motorrad:
                    if airbag_grp in discovered_prgs:
                        if not is_eseries:
                            ab_prg = str(discovered_prgs[airbag_grp] or "").lower()
                            if ab_prg in ("", airbag_grp.lower()) or bool(re.match(r"^acsm(?:4i|[56](?:$|\D))", ab_prg)):
                                vb.add_required("acsm_edr_crash_check")
                                edr_errors: list[str] = []
                                edr_sgbd = ab_prg or airbag_grp
                                for edr_idx in (1, 2):
                                    edr_r = _aud_job(f"acsm_edr_{edr_idx}", {"sgbd": edr_sgbd, "job": f"STATUS_EDR_READ_PUBLIC_DATA_{edr_idx}", "interface": interface, "remote_host": eff_ip})
                                    if not edr_r.get("ok"):
                                        edr_errors.append(f"slot_{edr_idx}: {edr_r.get('error_text') or edr_r.get('error') or 'read failed'}")
                                    elif not _has_ediabas_data_payload(edr_r.get("sets")):
                                        edr_errors.append(f"slot_{edr_idx}: empty/header-only EDR payload")
                                    elif _is_populated_edr(edr_r.get("sets")):
                                        audit["acsm_edr_crash_records"].append({"record": edr_idx, "sets": edr_r.get("sets")})
                                if edr_errors:
                                    audit["acsm_edr_read_errors"] = edr_errors
                                    vb.unavailable(
                                        "acsm_edr_crash_check",
                                        f"ACSM EDR crash recorder read failed on {len(edr_errors)}/2 slot(s) ({ab_prg}: {edr_errors}); crash history could NOT be fully verified.",
                                    )
                                elif audit["acsm_edr_crash_records"]:
                                    vb.fail(
                                        "acsm_edr_crash_check",
                                        f"ACSM EDR CRASH DATA PRESENT: {len(audit['acsm_edr_crash_records'])} populated Event Data Recorder slot(s) found on {ab_prg}!",
                                    )
                                else:
                                    vb.ok("acsm_edr_crash_check", "ACSM EDR crash recorder slots clean.")
                            else:
                                audit["acsm_edr_info"] = {
                                    "supported": False,
                                    "sgbd": ab_prg,
                                    "note": f"Airbag PRG '{ab_prg}' does not implement STATUS_EDR_READ_PUBLIC_DATA_1/2 (available on acsm4i/acsm5/acsm6+); EDR check skipped.",
                                }
                    elif responding > 0 and not is_eseries:
                        vb.add_required("acsm_edr_crash_check")
                        vb.unavailable(
                            "acsm_edr_crash_check",
                            f"ACSM/Airbag module ({airbag_grp}) did not respond to IDENT; restraint faults and EDR crash history could NOT be verified.",
                        )
                sme_key = "g_mrsme" if ("g_mrsme" in discovered_prgs and "g_sme" not in discovered_prgs) else "g_sme"
                if sme_key in discovered_prgs:
                    sme_prg = discovered_prgs[sme_key]
                    sme_low = sme_prg.lower()
                    if sme_low == "sme_i1":
                        soh_args: tuple[str, ...] = ("ARG;ALTERUNG_KAPAZITAET_TS", "ARG;ALTERUNG_KAPAZITAET")
                        iso_args: tuple[str, ...] = ("ARG;ISOLATION", "ARG;ISOLATIONSWIDERSTAND")
                    elif sme_low.startswith("hvs"):
                        soh_args = ("ARG;ALTERUNG_KAPAZITAET_HVS", "ARG;ALTERUNG_EL_KAPAZITAET_HVS", "ARG;ALTERUNG_KAPAZITAET")
                        iso_args = ("ARG;ISOLATIONSWIDERSTAND_G2X", "ARG;ISOLATIONSWIDERSTAND", "ARG;ISOLATION")
                    else:
                        soh_args = ("ARG;ALTERUNG_KAPAZITAET", "ARG;ALTERUNG_KAPAZITAET_HVS", "ARG;ALTERUNG_KAPAZITAET_TS")
                        iso_args = ("ARG;ISOLATIONSWIDERSTAND", "ARG;ISOLATIONSWIDERSTAND_G2X", "ARG;ISOLATION")
                    ev_soh: dict[str, Any] = {"ok": False, "error": "no SoH probe executed"}
                    for s_arg in soh_args:
                        ev_soh = _aud_job("ev_hv_soh", {"sgbd": sme_prg, "job": "STATUS_LESEN", "args": s_arg, "interface": interface, "remote_host": eff_ip})
                        if ev_soh.get("ok") and _has_ediabas_data_payload(ev_soh.get("sets")):
                            break
                    ev_iso: dict[str, Any] = {"ok": False, "error": "no isolation probe executed"}
                    for i_arg in iso_args:
                        ev_iso = _aud_job("ev_hv_iso", {"sgbd": sme_prg, "job": "STATUS_LESEN", "args": i_arg, "interface": interface, "remote_host": eff_ip})
                        if ev_iso.get("ok") and _has_ediabas_data_payload(ev_iso.get("sets")):
                            break
                    audit["powertrain_wear"]["ev_hv_soh"] = ev_soh
                    audit["powertrain_wear"]["ev_hv_isolation"] = ev_iso
                    if not ev_soh.get("ok") or not _has_ediabas_data_payload(ev_soh.get("sets")):
                        vb.unavailable(
                            "ev_hv_soh",
                            f"EV/PHEV HV battery ({sme_prg}) State-of-Health (SoH) read failed or returned empty payload "
                            f"({ev_soh.get('error_text') or ev_soh.get('error') or 'empty payload'}); traction battery degradation could NOT be verified.",
                        )
                    else:
                        vb.ok("ev_hv_soh", "EV/PHEV HV battery SoH read.")
                    if not ev_iso.get("ok") or not _has_ediabas_data_payload(ev_iso.get("sets")):
                        vb.unavailable(
                            "ev_hv_isolation",
                            f"EV/PHEV HV battery ({sme_prg}) isolation resistance read failed or returned empty payload "
                            f"({ev_iso.get('error_text') or ev_iso.get('error') or 'empty payload'}); HV insulation safety could NOT be verified.",
                        )
                    else:
                        vb.ok("ev_hv_isolation", "EV/PHEV HV battery isolation resistance read.")
            except _UnresolvedExecutionAbort as ua:
                return err_response(
                    "ERR_EXECUTION_STATE_UNKNOWN",
                    f"Pre-purchase audit aborted immediately because '{ua.operation}' returned UNKNOWN/process_left_running; bus latched safely.",
                    extra={
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(ua.latch.get("persisted")),
                        "unresolved_operation": ua.latch,
                        "verdict": "INCOMPLETE",
                        "failed_call": ua.res,
                    },
                )

            audit["discovered_ecus"] = discovered_prgs
            audit["probed_ecus"] = aud_scan.probed_ecus
            audit["responding_ecus"] = responding
            audit["coverage_ratio"] = aud_scan.coverage_ratio
            audit["scan_status"] = aud_scan.scan_status
            audit["dtc_reads_ok"] = dtc_reads_ok
            audit["dtc_reads_failed"] = dtc_reads_failed
            audit["ok"] = responding > 0
            if audit["ok"] and not is_motorrad and not is_eseries:
                req_core_chassis = [eff_gw_grp, kombi_grp, dsc_grp, airbag_grp]
                missing_core = [g for g in req_core_chassis if g not in discovered_prgs]
                vb.require(
                    "core_chassis_ecus_present",
                    not missing_core,
                    ok_message=f"All mandatory core chassis/safety ECUs responded ({req_core_chassis}).",
                    fail_message=f"Mandatory core chassis/safety ECU(s) did not respond to IDENT: {missing_core} (responding={responding}/{aud_scan.probed_ecus}).",
                    unavailable_on_fail=True,
                )
            if responding > 0 and dtc_reads_ok == 0:
                vb.unavailable(
                    "dtc_read_complete",
                    f"Fault memory read (FS_LESEN) failed on ALL {responding} responding ECU(s) ({dtc_failed_ecus}); cannot confirm zero stored faults.",
                )
            elif dtc_reads_failed > 0 or aud_scan.budget_exceeded:
                vb.unavailable(
                    "dtc_read_complete",
                    f"Fault memory read (FS_LESEN) was incomplete (failed={dtc_reads_failed}/{responding}, failed_ecus={dtc_failed_ecus}, budget_exceeded={aud_scan.budget_exceeded}); DTC check is incomplete.",
                )
            elif responding > 0:
                vb.ok("dtc_read_complete", f"FS_LESEN completed on all {dtc_reads_ok} responding ECU(s).")
            disc_ecu_vin_mismatch = bool(
                is_valid_vin(disc_hr_vin) and is_valid_vin(verified_audit_vin) and disc_hr_vin != verified_audit_vin
            )
            if disc_ecu_vin_mismatch:
                vb.fail(
                    "cross_ecu_vin_consistency",
                    f"ENET DISCOVERY vs ECU VIN MISMATCH: discovery={disc_hr_vin} vs ECU={verified_audit_vin}",
                )
            if req_hr_vin_hint and verified_audit_vin and not (len(unique_vin17) > 1 or len(unique_vin7) > 1):
                aud_vin_ok = (
                    (len(req_hr_vin_hint) == 17 and verified_audit_vin == req_hr_vin_hint)
                    or (len(req_hr_vin_hint) == 7 and verified_audit_vin.endswith(req_hr_vin_hint))
                    or (len(req_hr_vin_hint) not in (7, 17) and verified_audit_vin == req_hr_vin_hint)
                )
                if not aud_vin_ok:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Pre-purchase audit vehicle VIN '{verified_audit_vin}' does NOT match requested vin_hint '{req_hr_vin_hint}'.",
                        extra={"requested_vin_hint": req_hr_vin_hint, "actual_vehicle_vin": verified_audit_vin, "enet_ip": eff_ip},
                    )
            if audit["ok"] and not disc_ecu_vin_mismatch and not (len(unique_vin17) > 1 or len(unique_vin7) > 1):
                arbiter.record_vehicle_context(
                    vin=verified_audit_vin,
                    interface=interface,
                    target_ip=eff_ip,
                    architecture=resolved_arch,
                    discovered_ecus=discovered_prgs,
                    telemetry_source="live_ediabas",
                    reset_if_vin_missing=True,
                    # Pre-purchase audit does not measure voltage/RPM/speed/gear; preserve fresh telemetry on the same VIN!
                    clear_missing_telemetry=False,
                )

        # 4. PSdZ live forensics: GWSZ RAM/EEPROM/KOMBI odometer + VCM Backup VIN + per-ECU flash counters!
        if include_psdz_forensics and not is_eseries and interface.strip().upper() not in _DCAN_INTERFACES:
            vb.add_required("psdz_forensics_complete", "psdz_vcm_backup_vin", "psdz_ecu_flash_counters")
            if not eff_ip:
                vb.unavailable(
                    "psdz_forensics_complete",
                    "PSdZ live forensics requested (include_psdz_forensics=True) but gateway IP (enet_ip) could not be resolved; pass enet_ip explicitly.",
                )
                vb.unavailable("psdz_vcm_backup_vin", "Skipped because gateway IP (enet_ip) could not be resolved.")
                vb.unavailable("psdz_ecu_flash_counters", "Skipped because gateway IP (enet_ip) could not be resolved.")
            else:
                eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=audit["vin"], psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
                ph = orch.execute_readonly(
                    owner="esys",
                    operation="pre_purchase_psdz_forensics",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=audit["vin"],
                    use_esys_server=False,
                    fn=lambda: esys_java.call(
                        "live_ecu_health",
                        _build_psdz_live_params(
                            interface=interface,
                            enet_ip=eff_ip,
                            project=eff_proj,
                            vehicle_info=eff_vinfo,
                            vin=audit["vin"] if is_valid_vin(audit["vin"]) else "",
                            omit_empty_vin=True,
                        ),
                        timeout_s=120.0,
                    ),
                )
                audit["psdz_forensics"] = ph
                if isinstance(ph, dict) and (ph.get("bus_latched_unresolved") or _detect_unresolved_execution(ph) is not None):
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        "vehicle_pre_purchase_audit aborted because PSdZ live_ecu_health ended in UNKNOWN/timeout state; bus latched safely.",
                        extra={
                            "verdict": "INCOMPLETE",
                            "execution_state": "UNKNOWN",
                            "bus_latched_unresolved": bool(ph.get("bus_latched_unresolved", True)),
                            "unresolved_operation": ph.get("unresolved_operation"),
                            "psdz_forensics": ph,
                        },
                    )
                if ph.get("ok"):
                    ph_errs = ph.get("errors") if isinstance(ph.get("errors"), dict) else {}
                    if ph.get("partial_errors") or ph_errs:
                        vb.unavailable(
                            "psdz_forensics_complete",
                            f"PSdZ live forensics reported partial_errors={ph.get('partial_errors')} ({ph_errs or 'sub-read failure'}); "
                            "GWSZ odometer, VCM backup VIN, or ECU programming counters could NOT be completely verified.",
                        )
                    else:
                        vb.ok("psdz_forensics_complete", "PSdZ live forensics completed without partial errors.")
                    odo = ph.get("odometer") or {}
                    odo_err = (odo.get("error") if isinstance(odo, dict) else None) or ph_errs.get("odometer")
                    if odo_err or (isinstance(odo, dict) and odo.get("ok") is False):
                        vb.unavailable(
                            "psdz_gwsz_odometer",
                            f"PSdZ GWSZ odometer read failed ({odo_err or 'read failed'}); odometer cross-check is incomplete.",
                        )
                    for k in ("ram_km", "eeprom_km", "kombi_display_km"):
                        if (
                            isinstance(odo, dict)
                            and isinstance(odo.get(k), (int, float))
                            and not isinstance(odo.get(k), bool)
                            and math.isfinite(float(odo[k]))
                            and 0 < odo[k] < 2_000_000
                        ):
                            audit["odometer_sources"][f"gwsz_{k}"] = odo[k]
                    if (
                        isinstance(odo, dict)
                        and isinstance(odo.get("eeprom_km"), (int, float))
                        and not isinstance(odo.get("eeprom_km"), bool)
                        and isinstance(odo.get("kombi_display_km"), (int, float))
                        and not isinstance(odo.get("kombi_display_km"), bool)
                        and math.isfinite(float(odo["eeprom_km"]))
                        and math.isfinite(float(odo["kombi_display_km"]))
                        and 0 < odo["eeprom_km"] < 2_000_000
                        and 0 < odo["kombi_display_km"] < 2_000_000
                    ):
                        if abs(odo["eeprom_km"] - odo["kombi_display_km"]) > 500:
                            vb.fail(
                                "psdz_gwsz_kombi_match",
                                f"ODOMETER DISCREPANCY: GWSZ EEPROM ({odo['eeprom_km']} km) vs KOMBI display ({odo['kombi_display_km']} km)!",
                            )
                    vcm_bkp_obj = ph.get("vcm_backup")
                    vcm_bkp_vin = _normalize_ecu_vin(vcm_bkp_obj.get("vin")) if isinstance(vcm_bkp_obj, dict) else ""
                    vcm_bkp_err = (vcm_bkp_obj.get("error") if isinstance(vcm_bkp_obj, dict) else None) or ph_errs.get("vcm_backup_vin") or ph_errs.get("vcm_backup")
                    if not isinstance(vcm_bkp_obj, dict) or vcm_bkp_obj.get("ok") is False or vcm_bkp_err or not vcm_bkp_vin:
                        vb.unavailable(
                            "psdz_vcm_backup_vin",
                            f"PSdZ VCM Backup VIN missing or read failed ({vcm_bkp_err or 'empty vcm_backup'}); VCM backup VIN could NOT be verified.",
                        )
                    elif audit["vin"]:
                        bkp_mismatch = (
                            (len(vcm_bkp_vin) == 17 and len(audit["vin"]) == 17 and vcm_bkp_vin != audit["vin"])
                            or (vcm_bkp_vin[-7:] != audit["vin"][-7:])
                        )
                        if bkp_mismatch:
                            vb.fail("psdz_vcm_backup_vin", f"VCM BACKUP VIN MISMATCH: Backup={vcm_bkp_vin} vs Vehicle={audit['vin']}")
                        elif is_valid_vin(audit["vin"]) and not is_valid_vin(vcm_bkp_vin):
                            vb.unavailable(
                                "psdz_vcm_backup_vin",
                                f"PSdZ VCM Backup returned only partial/non-17-char VIN '{vcm_bkp_vin}' instead of full 17-char VIN '{audit['vin']}'; "
                                "full VCM backup VIN prefix could NOT be verified.",
                            )
                        else:
                            vb.ok("psdz_vcm_backup_vin", f"VCM Backup VIN matches vehicle ({vcm_bkp_vin}).")
                    else:
                        vb.unavailable("psdz_vcm_backup_vin", "Vehicle VIN unavailable to cross-check against VCM Backup VIN.")

                    ecu_ctx_raw = ph.get("ecu_context")
                    ecu_ctx_err = ph.get("ecu_context_error") or ph_errs.get("ecu_context")
                    if ecu_ctx_err or not isinstance(ecu_ctx_raw, list) or len(ecu_ctx_raw) == 0:
                        vb.unavailable(
                            "psdz_ecu_flash_counters",
                            f"PSdZ ECU programming counter read failed or returned empty ecu_context ({ecu_ctx_err or 'empty ecu_context'}); flash cycle counts could NOT be verified.",
                        )
                    else:
                        expected_dme_addrs: set[str] = set()
                        if motor_grp in discovered_prgs:
                            expected_dme_addrs.add("12")
                        if ("g_motor2" in discovered_prgs) or ("d_motor2" in discovered_prgs):
                            expected_dme_addrs.add("13")
                        dme_addrs_seen: set[str] = set()
                        dme_counter_missing = False
                        dme_high_flashes = False
                        for ctx_ecu in ecu_ctx_raw:
                            if not isinstance(ctx_ecu, dict):
                                continue
                            da_norm = normalize_ecu_hex(str(ctx_ecu.get("diag_addr") or "")).upper()
                            if da_norm in ("12", "13"):
                                dme_addrs_seen.add(da_norm)
                                valid_fl_vals = [
                                    float(fv)
                                    for fv in (ctx_ecu.get("performed_flash_cycles"), ctx_ecu.get("prog_counter"))
                                    if isinstance(fv, (int, float)) and not isinstance(fv, bool) and fv >= 0
                                ]
                                if not valid_fl_vals:
                                    dme_counter_missing = True
                                    vb.unavailable(
                                        "psdz_ecu_flash_counters",
                                        f"Engine ECU 0x{da_norm} ({ctx_ecu.get('base_variant')}) returned missing/negative flash counter (performed_flash_cycles/prog_counter); tune/flash history could NOT be verified.",
                                    )
                                else:
                                    max_fl = max(valid_fl_vals)
                                    if max_fl >= 5:
                                        dme_high_flashes = True
                                        vb.warn(
                                            "psdz_ecu_flash_counters",
                                            f"Engine ECU 0x{da_norm} ({ctx_ecu.get('base_variant')}) has {int(max_fl) if max_fl.is_integer() else max_fl} flash/programming cycles (last: {ctx_ecu.get('last_programming_date')}) — verify OEM vs aftermarket tune.",
                                        )
                        missing_dme_addrs = sorted(expected_dme_addrs - dme_addrs_seen)
                        if missing_dme_addrs:
                            miss_lbl = ", ".join(f"0x{a}" for a in missing_dme_addrs)
                            vb.unavailable(
                                "psdz_ecu_flash_counters",
                                f"PSdZ ecu_context is missing Engine ECU counter(s) for {miss_lbl} (seen: {sorted(dme_addrs_seen)}); DME flash/programming counter(s) could NOT be fully verified.",
                            )
                        elif not dme_counter_missing and not dme_high_flashes:
                            vb.ok("psdz_ecu_flash_counters", f"PSdZ ECU programming counters verified ({len(ecu_ctx_raw)} ECU(s), {len(dme_addrs_seen)} DME/DDE).")
                else:
                    vb.unavailable(
                        "psdz_forensics_complete",
                        f"PSdZ live forensics failed ({ph.get('error') or ph.get('error_code') or 'unknown error'}); "
                        "GWSZ odometer, VCM backup VIN, and ECU programming counters could NOT be verified.",
                    )

        # 5. Cross-check EGS vs GWSZ vs KOMBI odometer and Odometer vs Operating Hours plausibility
        # Count INDEPENDENT ECU identities (gwsz_ram_km + gwsz_eeprom_km belong to the SAME GWSZ ECU -> 1 source!)
        _odo_ecu_map = {
            "gwsz_ram_km": "gwsz",
            "gwsz_eeprom_km": "gwsz",
            "bdc_km": "gwsz",
            "gwsz_kombi_display_km": "kombi",
            "kombi_km": "kombi",
            "egs_zf8hp_km": "egs",
        }
        independent_odo_ecus: set[str] = set()
        odo_vals: list[float] = []
        for src_k, src_v in audit["odometer_sources"].items():
            if (
                isinstance(src_v, (int, float))
                and not isinstance(src_v, bool)
                and math.isfinite(float(src_v))
                and 0 < src_v < 2_000_000
            ):
                odo_vals.append(float(src_v))
                independent_odo_ecus.add(_odo_ecu_map.get(src_k, src_k))
        if len(odo_vals) >= 2 and (max(odo_vals) - min(odo_vals)) > 1500:
            vb.fail("cross_ecu_odometer_match", f"CROSS-ECU ODOMETER MISMATCH (>1500 km spread): {audit['odometer_sources']}")
        elif len(independent_odo_ecus) >= 2:
            vb.ok("cross_ecu_odometer_match", f"Cross-ECU odometer sources consistent across {sorted(independent_odo_ecus)} ({audit['odometer_sources']}).")
        elif len(odo_vals) >= 1 and audit["ok"]:
            vb.unavailable(
                "cross_ecu_odometer_match",
                f"Only 1 independent ECU odometer source read ({sorted(independent_odo_ecus)}: {audit['odometer_sources']}); at least 2 independent ECUs are required to cross-verify mileage for PASS.",
            )
        if (
            odo_vals
            and isinstance(audit["operating_hours"], (int, float))
            and not isinstance(audit["operating_hours"], bool)
            and math.isfinite(float(audit["operating_hours"]))
            and audit["operating_hours"] > 50
        ):
            avg_spd = round(max(odo_vals) / float(audit["operating_hours"]), 1)
            audit["implied_avg_speed_kmh"] = avg_spd
            if avg_spd < 18.0 or avg_spd > 115.0:
                vb.fail(
                    "odometer_vs_hours_plausibility",
                    f"ODOMETER vs OPERATING HOURS ANOMALY: {max(odo_vals):.0f} km / {audit['operating_hours']} h = {avg_spd} km/h avg (red-flag thresholds <18 or >115 km/h; typical range 25-85 km/h).",
                )
            elif avg_spd < 25.0 or avg_spd > 85.0:
                vb.warn(
                    "odometer_vs_hours_plausibility",
                    f"Implied average speed {avg_spd} km/h ({max(odo_vals):.0f} km / {audit['operating_hours']} h) is outside typical 25-85 km/h range — inspect driving profile and mileage history.",
                )
            else:
                vb.ok("odometer_vs_hours_plausibility", f"Implied avg speed {avg_spd} km/h within plausible range.")

        if is_valid_vin(audit["vin"]):
            audit["vin_decode"] = ista_kb.decode_vin_offline(audit["vin"])

        engine_ecu_responded = (
            (motor_grp in discovered_prgs)
            or ("g_eme" in discovered_prgs)
            or ("g_sme" in discovered_prgs)
            or ("g_mrsme" in discovered_prgs)
        )
        audit["engine_ecu_responded"] = engine_ecu_responded
        if audit["ok"]:
            vb.require(
                "engine_ecu_responded",
                engine_ecu_responded,
                ok_message="Powertrain ECU responded.",
                fail_message=f"Engine / powertrain ECU ({motor_grp}/g_eme/g_sme/g_mrsme) did not respond to IDENT; powertrain VIN/faults could NOT be verified.",
                unavailable_on_fail=True,
            )
            vb.require(
                "odometer_available",
                bool(odo_vals),
                ok_message=f"Verified {len(odo_vals)} odometer source(s).",
                fail_message="No odometer reading could be retrieved from EGS or GWSZ/KOMBI; mileage consistency could NOT be verified.",
                unavailable_on_fail=True,
            )

        full_vin17_ecu_count = sum(len(ecus) for ecus in unique_vin17.values())
        total_dtcs = sum(audit["dtc_counts_by_ecu"].values())
        if total_dtcs > 0:
            vb.warn(
                "zero_stored_dtcs",
                f"Detected {total_dtcs} stored DTC(s) across ECU(s) ({audit.get('dtc_codes_by_ecu') or audit['dtc_counts_by_ecu']}); inspect faults before purchase.",
            )
        elif audit["ok"] and audit.get("dtc_reads_ok", 0) >= 1 and audit.get("dtc_reads_failed", 0) == 0 and not aud_scan.budget_exceeded:
            vb.ok("zero_stored_dtcs", "0 stored DTCs across all scanned ECUs.")

        # Strict fail-closed PASS criteria enforced by AuditVerdictBuilder!
        sufficient_coverage = (
            audit["ok"]
            and audit["responding_ecus"] >= 2
            and engine_ecu_responded
            and is_valid_vin(audit["vin"])
            and full_vin17_ecu_count >= 2
            and len(odo_vals) >= 1
            and audit.get("dtc_reads_ok", 0) >= 1
            and audit.get("dtc_reads_failed", 0) == 0
            and not aud_scan.budget_exceeded
        )
        if audit["ok"]:
            if aud_scan.partial_scan or aud_scan.scan_status != "complete":
                vb.warn(
                    "scan_completeness",
                    f"Partial ECU scan during pre-purchase audit: {audit['responding_ecus']}/{audit['probed_ecus']} ECUs responded "
                    f"(coverage={float(audit.get('coverage_ratio') or 0.0):.1%}, scan_status={audit.get('scan_status')}); non-responding ECUs were not checked.",
                )
            if sufficient_coverage:
                vb.ok("cross_ecu_coverage", f"Cross-ECU coverage verified ({audit['responding_ecus']} ECUs, {full_vin17_ecu_count} full-VIN ECUs).")
            else:
                vb.unavailable(
                    "cross_ecu_coverage",
                    f"Insufficient cross-ECU verification for PASS (responding_ecus={audit['responding_ecus']}, full_17char_vin_ecus={full_vin17_ecu_count}; require >=2 ECUs with full 17-char VIN).",
                )

        verdict_bundle = vb.build(vehicle_responded=audit["ok"])
        audit["red_flags"] = verdict_bundle["red_flags"]
        audit["warnings"] = verdict_bundle["warnings"]
        audit["verdict"] = verdict_bundle["verdict"]
        audit["audit_checks"] = verdict_bundle["audit_checks"]
        audit["required_checks_total"] = verdict_bundle["required_checks_total"]
        audit["required_checks_ok"] = verdict_bundle["required_checks_ok"]

        aud_export_status: dict[str, str] = {}
        try:
            cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
        except OSError as mk_exc:
            audit["warnings"].append(f"Exports directory creation failed: {mk_exc}")
        tag = unique_tag()
        vin_slug = safe_filename_slug(audit["vin"] or "UNKNOWN_VIN")
        json_p = cfg.paths.exports_dir / f"pre_purchase_audit_{vin_slug}_{tag}.json"
        md_p = cfg.paths.exports_dir / f"pre_purchase_audit_{vin_slug}_{tag}.md"
        try:
            json_p.write_text(_json(audit), encoding="utf-8")
            audit["export_json_path"] = str(json_p)
            aud_export_status["json"] = "ok"
        except OSError as j_exc:
            aud_export_status["json"] = f"error: {j_exc}"
            audit["warnings"].append(f"Pre-purchase JSON export failed: {j_exc}")
        md_lines = [
            f"# BMW Pre-Purchase Forensic Audit — {vin_slug}{'' if audit.get('vin_verified') else ' (VIN UNVERIFIED)'}",
            f"- **Verdict:** `{audit['verdict']}`",
            f"- **Timestamp (UTC):** {audit['created_utc']}",
            f"- **ECU Scan Status:** `{audit.get('scan_status', 'unknown')}` ({audit.get('responding_ecus', 0)}/{audit.get('probed_ecus', 0)} ECUs, coverage {float(audit.get('coverage_ratio') or 0.0):.1%})",
            f"- **Odometer Sources:** {audit['odometer_sources'] or 'N/A'}",
            f"- **Engine Operating Hours:** {audit['operating_hours']} h | **Implied Avg Speed:** {audit['implied_avg_speed_kmh']} km/h",
            f"- **Cross-ECU VINs:** {audit['ecu_vins'] or 'N/A'}",
            "",
            "## Red Flags",
            *(f"- **RED FLAG:** {rf}" for rf in (audit["red_flags"] or ["None detected."])),
            "",
            "## Warnings",
            *(f"- {w}" for w in (audit["warnings"] or ["None."])),
            "",
            "## DTC Counts by ECU",
            *(f"- `{k}`: {v}" for k, v in audit["dtc_counts_by_ecu"].items()),
        ]
        try:
            md_p.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
            audit["export_md_path"] = str(md_p)
            aud_export_status["markdown"] = "ok"
        except OSError as md_exc:
            aud_export_status["markdown"] = f"error: {md_exc}"
            audit["warnings"].append(f"Pre-purchase Markdown export failed: {md_exc}")
        audit["export_status"] = aud_export_status
        try:
            safety.write_audit("vehicle_pre_purchase_audit", {"vin": vin_slug, "verdict": audit["verdict"], "red_flags": len(audit["red_flags"])})
        except OSError as audit_exc:
            audit["audit_warning"] = f"Audit log write failed (pre-purchase reports preserved): {audit_exc}"
            audit["warnings"].append(audit["audit_warning"])
        return _bounded(audit, prefix="pre_purchase_audit")

    # =========================================================================
    # GROUP B: E-Sys 25.10 & PSdZ 4.62.12 — >100% Coverage (12 tools)
    # =========================================================================

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_read_vcm(
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        mode: str = "java_psdz",
        vcm_target: str = "FA",
        write_file_path: str = "",
        istep_shipment: str = "",
        istep_last: str = "",
        istep_current: str = "",
        read_ecu_svt: bool = True,
        include_swt: bool = False,
        include_xml: bool = False,
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Full VCM Master & Backup manager (universal across all BMW series): read FA/SVT/SVT_REF/SVT_SMAC/FP/ISTUFEN/SVTSOLL/VIN/STATUS/VERSIONS/VCP/BACKUP_* or write FA/ISTUFEN/SVTSOLL (write requires mode='batch' + SafetyGate preflight)."""
        vt = vcm_target.upper().strip()
        m_mode = mode.strip().lower()
        if m_mode not in ("java_psdz", "psdz_live", "batch"):
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: 'java_psdz', 'psdz_live', 'batch'.")
        is_write = vt.startswith("WRITE_")
        if is_write and m_mode != "batch":
            return err_response("ERR_INVALID_INPUT", f"vcm_target='{vt}' is a write operation and requires mode='batch'.")
        if is_write and write_file_path and not Path(write_file_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"write_file_path not found: {write_file_path}")

        if is_write:
            if vt in ("WRITE_MASTER_FA", "WRITE_MASTER_SVTSOLL", "WRITE_BACKUP_FA") and not write_file_path:
                return err_response("ERR_INVALID_INPUT", f"write_file_path required for {vt}")
            if vt in ("WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN") and not write_file_path and not (istep_shipment and istep_last and istep_current):
                return err_response("ERR_INVALID_INPUT", "Provide write_file_path or istep_shipment + istep_last + istep_current")
            if vt not in ("WRITE_MASTER_FA", "WRITE_MASTER_SVTSOLL", "WRITE_BACKUP_FA", "WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN"):
                return err_response("ERR_INVALID_INPUT", f"Unknown write vcm_target '{vcm_target}'.")

            def _validate_svtsoll_for_vin(svt_path: Path, target_vin: str) -> dict[str, Any] | None:
                try:
                    svt_root = ET.parse(svt_path).getroot()
                except (ET.ParseError, OSError, UnicodeError) as exc:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"SVT_soll XML '{svt_path}' is not valid XML: {exc}",
                    }
                svt_local = svt_root.tag.split("}")[-1].lower()
                if svt_local not in ("svt", "standardsvt"):
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"SVT_soll XML '{svt_path}' has unexpected root tag '{svt_local}' (expected <svt>/<standardSVT>).",
                    }
                svt_ecus = _extract_ecus_from_svt(svt_path)
                if not svt_ecus:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"SVT_soll XML '{svt_path}' contains no recognizable ECU diagnostic addresses; refusing VCM write.",
                    }
                svt_vins = extract_svt_xml_vins(svt_root)
                if target_vin and is_valid_vin(target_vin):
                    if svt_vins:
                        svt_err = svt_vins_match_target(svt_vins, target_vin)
                        if svt_err:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_VIN_MISMATCH",
                                "error": f"{svt_err}; refusing to write foreign SVT_soll to VCM.",
                                "svt_vins": svt_vins,
                                "target_vin": target_vin.strip().upper(),
                            }
                    else:
                        # No VIN embedded in SVT_soll -> strictly cross-check ECU topology against verified Golden Backup SVT_ist!
                        vin_clean = target_vin.strip().upper()
                        bkp_dir = safety.find_latest_backup(vin_clean)
                        bkp_info = safety.verify_backup_dir(bkp_dir, expected_vin=vin_clean) if bkp_dir is not None else None
                        bkp_svt_path_str = (
                            (bkp_info.get("verified_file_paths") or {}).get("svt_ist_xml")
                            or (bkp_info.get("verified_file_paths") or {}).get("svt_vcm_xml")
                            if (bkp_info and bkp_info.get("ok"))
                            else ""
                        )
                        if not bkp_svt_path_str:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_SVT_UNVERIFIED",
                                "error": (
                                    f"SVT_soll '{svt_path.name}' contains no embedded VIN and no verified Golden Backup SVT_ist "
                                    f"exists for VIN '{vin_clean}' to confirm ECU topology; refusing VCM write."
                                ),
                            }
                        bkp_svt_ecus = set(_extract_ecus_from_svt(Path(bkp_svt_path_str)))
                        svt_ecu_set = set(svt_ecus)
                        if not bkp_svt_ecus:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_SVT_UNVERIFIED",
                                "error": f"Golden Backup SVT_ist for VIN '{vin_clean}' contains no ECU addresses; cannot verify VIN-less SVT_soll.",
                            }
                        common_ecus = bkp_svt_ecus & svt_ecu_set
                        bkp_cov = len(common_ecus) / len(bkp_svt_ecus)
                        svt_cov = len(common_ecus) / len(svt_ecu_set)
                        if bkp_cov < 0.75 or svt_cov < 0.75:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_SVT_MISMATCH",
                                "error": (
                                    f"VIN-less SVT_soll '{svt_path.name}' ECU topology does NOT match verified Golden Backup SVT_ist "
                                    f"for VIN '{vin_clean}' (common={sorted(common_ecus)[:8]}, foreign_in_svt={sorted(svt_ecu_set - bkp_svt_ecus)[:8]}, "
                                    f"missing_from_svt={sorted(bkp_svt_ecus - svt_ecu_set)[:8]}; overlap {bkp_cov:.0%}/{svt_cov:.0%} < 75%); refusing VCM write."
                                ),
                            }
                return None

            fa_file_vin = ""
            if vt in ("WRITE_MASTER_FA", "WRITE_BACKUP_FA"):
                fa_file_vin = extract_fa_xml_vin(Path(write_file_path))
                if not is_valid_vin(fa_file_vin):
                    return err_response(
                        "ERR_INVALID_XML",
                        f"FA XML '{write_file_path}' is missing a valid 17-character header vinLong (got {fa_file_vin!r}); refusing to write unverified FA to VCM.",
                        extra={"blocked_by_safety": True},
                    )
                if vin and is_valid_vin(vin) and fa_file_vin != vin.strip().upper():
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"FA XML vinLong '{fa_file_vin}' does NOT match requested vehicle VIN '{vin.strip().upper()}'; refusing to write foreign FA to VCM.",
                        extra={"blocked_by_safety": True, "fa_xml_vin": fa_file_vin, "target_vin": vin.strip().upper()},
                    )
            elif vt == "WRITE_MASTER_SVTSOLL":
                svt_early_err = _validate_svtsoll_for_vin(Path(write_file_path), vin)
                if svt_early_err is not None:
                    return _json(svt_early_err)

            def _check_vcm_fa_vin(ctx: ResolvedExecutionContext, *, file_override: str | None = None) -> dict[str, Any] | None:
                eff_p = Path(file_override or write_file_path)
                if vt in ("WRITE_MASTER_FA", "WRITE_BACKUP_FA"):
                    cur_fa_vin = extract_fa_xml_vin(eff_p)
                    if not is_valid_vin(cur_fa_vin):
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_INVALID_XML",
                            "error": f"FA XML '{eff_p}' lacks a valid 17-character vinLong.",
                        }
                    if ctx.vin and cur_fa_vin != ctx.vin.strip().upper():
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_VIN_MISMATCH",
                            "error": f"FA XML vinLong '{cur_fa_vin}' does NOT match verified target vehicle VIN '{ctx.vin}'; refusing VCM write.",
                        }
                    # Validate FA via PSdZ decode_fa_fp before VCM write (RT-4)
                    try:
                        v_fa = esys_java.call("decode_fa_fp", {"fa_file": str(eff_p)}, timeout_s=60.0)
                    except Exception as fa_exc:
                        v_fa = {"ok": False, "error": f"PSdZ FA validation failed: {fa_exc}"}
                    if isinstance(v_fa, dict):
                        v_ok = bool(v_fa.get("ok"))
                        v_valid = v_fa.get("valid")
                        v_fp_err = v_fa.get("fp_error")
                        if (not v_ok) or (v_valid is False) or bool(v_fp_err):
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_INVALID_FA",
                                "error": (
                                    f"PSdZ FA validation failed for '{eff_p.name}' "
                                    f"({v_fp_err or v_fa.get('error') or 'invalid FA'}); refusing VCM write."
                                ),
                                "psdz_validation": v_fa,
                            }
                elif vt in ("WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN"):
                    # Validate strict BMW I-Step format & consistent mainseries prefix (RT-4)
                    istep_re = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$")
                    if file_override or write_file_path:
                        try:
                            raw_lines = [ln.strip().upper() for ln in eff_p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                        except OSError as exc:
                            return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_FILE_NOT_FOUND", "error": f"Unreadable I-Step file '{eff_p}': {exc}"}
                        if len(raw_lines) != 3:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_INVALID_INPUT",
                                "error": f"I-Step file '{eff_p.name}' must contain exactly 3 non-empty BMW I-Step lines (shipment, last, current); found {len(raw_lines)}.",
                            }
                        istep_vals = raw_lines
                    else:
                        istep_vals = [s.strip().upper() for s in (istep_shipment, istep_last, istep_current)]
                    bad_isteps = [s for s in istep_vals if not istep_re.fullmatch(s)]
                    if bad_isteps:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_INVALID_INPUT",
                            "error": f"Invalid BMW I-Step format {bad_isteps}; expected 'XXXX-YY-MM-NNN' (e.g. 'F056-24-03-530').",
                        }
                    prefixes = {s.split("-", 1)[0] for s in istep_vals}
                    if len(prefixes) > 1:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_INVALID_INPUT",
                            "error": f"Inconsistent I-Step mainseries prefixes {sorted(prefixes)} across shipment/last/current; refusing VCM write.",
                        }
                elif vt == "WRITE_MASTER_SVTSOLL":
                    return _validate_svtsoll_for_vin(eff_p, ctx.vin)
                return None

            def _build_vcm_write(
                ctx: ResolvedExecutionContext,
                *,
                explicit_target: bool = False,
                write_file_override: str | None = None,
            ) -> tuple[list[str], Path | None, Path]:
                eff_wf = write_file_override or write_file_path
                out_d = cfg.paths.exports_dir / f"vcm_{unique_tag()}"
                out_d.mkdir(parents=True, exist_ok=True)
                c_cfg: Path | None = None
                conn_args: list[str] = []
                if not use_server:
                    c_cfg = esys_cli.write_connection_config(
                        project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface,
                        enet_ip=ctx.enet_ip, vin=ctx.vin, out_path=out_d / "connection.properties",
                        require_explicit_target=explicit_target,
                    )
                    conn_args = ["-connection", str(c_cfg)]
                cmd_name = "-writeVcmBackup" if "BACKUP" in vt else "-writeVcmMaster"
                if "ISTUFEN" in vt:
                    in_file = eff_wf or str(
                        esys_cli.write_istufen_file(
                            istep_shipment=istep_shipment, istep_last=istep_last, istep_current=istep_current,
                            out_path=out_d / "istufen.txt",
                        )
                    )
                    return [cmd_name, "ISTUFEN", *conn_args, "-in", in_file], c_cfg, out_d
                obj_name = "SVTSOLL" if "SVTSOLL" in vt else "FA"
                vcm_in_file = eff_wf
                if obj_name == "FA" and eff_wf:
                    vcm_in_file, _ = _stage_nhtsa_safe_fa_for_vcm_write(eff_wf, out_d)
                return [cmd_name, obj_name, *conn_args, "-in", vcm_in_file], c_cfg, out_d

            def _vcm_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                fa_err = _check_vcm_fa_vin(ctx)
                if fa_err is not None:
                    return fa_err
                try:
                    w_args, c_cfg, out_d = _build_vcm_write(ctx, explicit_target=bool(getattr(_pf, "passed", False)))
                except ValueError as ve:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(w_args, use_server=use_server, dry_run=True, log_prefix="vcm")
                if c_cfg is not None:
                    r["connection_config"] = str(c_cfg)
                r["out_dir"] = str(out_d)
                return r

            def _vcm_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                snap_wf = grant.verified_snapshots.get("write_file", write_file_path)
                fa_err = _check_vcm_fa_vin(ctx, file_override=snap_wf)
                if fa_err is not None:
                    return fa_err
                try:
                    w_args, c_cfg, out_d = _build_vcm_write(ctx, explicit_target=True, write_file_override=snap_wf)
                except ValueError as ve:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(w_args, use_server=use_server, dry_run=False, log_prefix="vcm")
                if c_cfg is not None:
                    r["connection_config"] = str(c_cfg)
                r["out_dir"] = str(out_d)
                return r

            spec = GuardedPlanSpec(
                audit_event="esys_read_vcm",
                op=f"vcm_{vt}",
                risk="security_lifecycle",
                bus_owner="esys",
                bus_operation=f"esys_vcm_{vt}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=write_file_path if "FA" in vt else "",
                use_server=use_server,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={"write_file": write_file_path} if write_file_path else {},
                extra_plan_fields={"vcm_target": vt, "istep": [istep_shipment, istep_last, istep_current]},
                blocked_message=f"SafetyGate blocked VCM write '{vt}'.",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_vcm_dry,
                    live_fn=_vcm_live,
                )
            )

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if m_mode == "batch":
            out_dir = cfg.paths.exports_dir / f"vcm_{unique_tag()}"
            out_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg: Path | None = None
            conn_args: list[str] = []
            if not use_server:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin,
                    out_path=out_dir / "connection.properties",
                )
                conn_args = ["-connection", str(conn_cfg)]
            if vt == "FA":
                args = ["-readfa", *conn_args, "-out", str(out_dir)]
            elif vt == "SVT":
                args = ["-readsvt", *conn_args, "-out", str(out_dir)]
            elif vt == "SVT_REF":
                args = ["-readSvtReference", *conn_args, "-out", str(out_dir)]
            elif vt == "SVT_SMAC":
                args = ["-readsvtsmac", *conn_args, "-out", str(out_dir)]
            elif vt == "VCP":
                args = ["-readVcmVcp", *conn_args, "-out", str(out_dir)]
            elif vt in ("FP", "ISTUFEN", "SVTSOLL"):
                args = ["-readVcmMaster", vt, *conn_args, "-out", str(out_dir)]
            elif vt in ("BACKUP_FA", "BACKUP_ISTUFEN"):
                args = ["-readVcmBackup", vt.removeprefix("BACKUP_"), *conn_args, "-out", str(out_dir)]
            elif vt == "VIN":
                args = ["-readVinFromMaster", *conn_args]
            elif vt == "BACKUP_VIN":
                args = ["-readVinFromBackup", *conn_args]
            elif vt == "STATUS":
                args = ["-readVcmStatusMaster", *conn_args]
            elif vt == "BACKUP_STATUS":
                args = ["-readVcmStatusBackup", *conn_args]
            elif vt == "VERSIONS":
                args = ["-readVcmVersionsinfoMaster", *conn_args]
            elif vt == "BACKUP_VERSIONS":
                args = ["-readVcmVersionsinfoBackup", *conn_args]
            else:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"Unknown vcm_target '{vcm_target}'. Valid: FA, SVT, SVT_REF, SVT_SMAC, VCP, FP, ISTUFEN, SVTSOLL, VIN, STATUS, VERSIONS, BACKUP_FA, BACKUP_ISTUFEN, BACKUP_VIN, BACKUP_STATUS, BACKUP_VERSIONS, WRITE_MASTER_FA, WRITE_MASTER_ISTUFEN, WRITE_MASTER_SVTSOLL, WRITE_BACKUP_FA, WRITE_BACKUP_ISTUFEN, DISCOVER.",
                )

            res = orch.execute_readonly(
                owner="esys",
                operation=f"esys_vcm_{vt}",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=use_server,
                fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix="vcm"),
            )
            if conn_cfg is not None:
                res["connection_config"] = str(conn_cfg)
            res["out_dir"] = str(out_dir)
            safety.write_audit("esys_read_vcm", {"target": vt, "ok": res.get("ok"), "dry_run": False})
            return _json(res)

        if vt == "DISCOVER":
            return _json(esys_java.call("live_discover_vehicles", timeout_s=30.0))

        res = orch.execute_readonly(
            owner="esys",
            operation=f"esys_vcm_{vt}",
            interface=interface,
            target_ip=eff_ip,
            vin=eff_vin,
            use_esys_server=False,
            fn=lambda: esys_java.call(
                "live_read_vcm",
                _build_psdz_live_params(
                    interface=interface,
                    enet_ip=eff_ip,
                    project=eff_proj,
                    vehicle_info=eff_vinfo,
                    vin=eff_vin,
                    istep_hint=istep_shipment or istep_current,
                    read_ecu_svt=read_ecu_svt,
                    include_swt=include_swt,
                    include_xml=include_xml,
                ),
                timeout_s=120.0,
            ),
        )
        return _bounded(res, prefix="vcm_live")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_fa_edit(
        fa_xml_path: str,
        vin: str = "",
        set_type_key: str = "",
        set_series: str = "",
        set_time_criteria: str = "",
        set_colour_code: str = "",
        set_fabric_code: str = "",
        add_salapa: list[str] | None = None,
        remove_salapa: list[str] | None = None,
        add_e_codes: list[str] | None = None,
        remove_e_codes: list[str] | None = None,
        add_ho_codes: list[str] | None = None,
        remove_ho_codes: list[str] | None = None,
        validate_with_psdz: bool = True,
        include_fp_criteria: bool = False,
        allow_vin_change: bool = False,
        write_to_vcm: bool = False,
        write_backup_too: bool = False,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """XSD-compliant universal BMW FA/VO XML editor with mandatory PSdZ validation before live VCM writes, English/German SALAPA diff (`decode_fa_fp`), header `vinLong` sync, and safe VCM Master+Backup write."""
        if vin and vin.strip() and not is_valid_vin(vin):
            return err_response(
                "ERR_INVALID_INPUT",
                f"Invalid vin '{vin}': must be a valid 17-character BMW VIN (alphanumeric, no I/O/Q).",
            )
        src = Path(fa_xml_path)
        if not src.exists():
            return err_response("ERR_FILE_NOT_FOUND", f"FA XML not found: {src}")

        fa_ns = "http://bmw.com/2005/psdz.data.fa"
        ET.register_namespace("fa", fa_ns)
        # Preserve source XML namespace prefixes (including prefixes used only in xsi:type values, #565)
        fa_ns_map: dict[str, str] = {}
        fa_uri_to_prefix: dict[str, str] = {}
        fa_prefix_uris: dict[str, set[str]] = {}
        for _, elem_ns in ET.iterparse(src, events=("start-ns",)):
            pfx, uri = elem_ns
            if re.fullmatch(r"ns\d+", pfx or ""):
                continue
            fa_prefix_uris.setdefault(pfx, set()).add(uri)
            if pfx not in fa_ns_map:
                fa_ns_map[pfx] = uri
            if uri not in fa_uri_to_prefix:
                fa_uri_to_prefix[uri] = pfx
        for pfx, uris in fa_prefix_uris.items():
            if len(uris) == 1:
                ET.register_namespace(pfx, next(iter(uris)))
        tree = ET.parse(src)
        root = tree.getroot()
        root_local_fa = root.tag.split("}")[-1].lower()
        if root_local_fa not in ("falist", "fa", "standardfa"):
            return err_response("ERR_INVALID_XML", f"Invalid BMW FA XML: unexpected root element <{root_local_fa}>")
        fa_els = [e for e in root.iter() if e.tag.split("}")[-1].lower() == "fa"]
        if len(fa_els) > 1:
            return err_response("ERR_INVALID_XML", f"Ambiguous FAList XML contains {len(fa_els)} <fa> entries; provide a single-vehicle FA XML.")
        changes: list[str] = []

        std_fa_els = [e for e in root.iter() if e.tag.split("}")[-1] == "standardFA"]
        if not std_fa_els:
            return err_response("ERR_INVALID_XML", "Invalid BMW FA XML: missing <standardFA> element")
        if len(std_fa_els) > 1:
            return err_response("ERR_INVALID_XML", f"Ambiguous FA XML contains {len(std_fa_els)} <standardFA> blocks; provide a single <standardFA>.")
        std_fa = std_fa_els[0]

        # Update <header vinLong="..."> (creating <header> if missing, #412, and syncing all VIN elements consistently, #413)
        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip)
        header_el = next((e for e in root.iter() if e.tag.split("}")[-1] == "header"), None)
        ns_prefix = std_fa.tag[: std_fa.tag.rfind("}") + 1] if "}" in std_fa.tag else ""
        if is_valid_vin(vin):
            new_vin = vin.strip().upper()
            existing_vins = extract_fa_xml_vins(root)
            foreign_vins = [ev for ev in existing_vins if ev != new_vin]
            if foreign_vins and not allow_vin_change:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"Source FA '{src.name}' already belongs to VIN '{foreign_vins[0]}', which differs from requested vin='{new_vin}'. "
                    "Refusing to silently overwrite a foreign vehicle's FA header (pass allow_vin_change=True only if intentionally migrating an FA template).",
                    extra={"blocked_by_safety": True, "source_fa_vin": foreign_vins[0], "requested_vin": new_vin},
                )
            if header_el is None:
                header_el = ET.Element(f"{ns_prefix}header", {"vinLong": new_vin})
                if root_local_fa == "standardfa":
                    new_root = ET.Element(f"{ns_prefix}fa")
                    new_root.append(header_el)
                    new_root.append(root)
                    root = new_root
                    tree = ET.ElementTree(root)
                    root_local_fa = "fa"
                else:
                    fa_parent = fa_els[0] if fa_els else root
                    fa_parent.insert(0, header_el)
                changes.append(f"vinLong: (created header) -> {new_vin}")
            else:
                old_vin = (header_el.get("vinLong", "") or "").strip().upper()
                if old_vin != new_vin:
                    header_el.set("vinLong", new_vin)
                    changes.append(f"vinLong: {old_vin} -> {new_vin}")
            # Synchronize any additional <vin>/<vinLong> elements/attributes (including namespaced attributes, #561)
            for el_v in root.iter():
                loc_v = el_v.tag.split("}")[-1].lower()
                if loc_v in ("vin", "vinlong", "vin17") and el_v.text and el_v.text.strip().upper() != new_vin:
                    el_v.text = new_vin
                for ak in list(el_v.attrib.keys()):
                    al = ak.split("}")[-1].lower()
                    if al in ("vinlong", "vin", "vin17") and el_v.attrib[ak].strip().upper() != new_vin:
                        el_v.attrib[ak] = new_vin

        def _norm_sa(code: str) -> str:
            c = code.strip().upper().lstrip("$+-")
            if len(c) == 6 and c.startswith("S0") and c.endswith("A"):
                c = c[2:-1]
            elif len(c) == 6 and c.startswith("SA0"):
                c = c[3:]
            elif len(c) == 5 and c.startswith("S0"):
                c = c[2:]
            elif len(c) == 5 and c.startswith("SA"):
                c = c[2:]
            elif len(c) == 4 and c[0] in ("S", "0"):
                c = c[1:]
            return c

        for attr, val in (
            ("typeKey", set_type_key),
            ("series", set_series),
            ("timeCriteria", set_time_criteria),
            ("colourCode", set_colour_code),
            ("fabricCode", set_fabric_code),
        ):
            new_v = (val or "").strip().upper()
            if new_v:
                old = (std_fa.get(attr, "") or "").strip().upper()
                if new_v != old:
                    std_fa.set(attr, new_v)
                    changes.append(f"{attr}: {old} -> {new_v}")

        seq_order = ["eCodes", "saCodes", "hoCodes"]

        def _edit_code_list(container_local: str, item_local: str, add_list: list[str] | None, rem_list: list[str] | None, norm_fn=lambda x: x.strip().upper().lstrip("+-")) -> None:
            if not add_list and not rem_list:
                return
            containers = [c for c in std_fa if c.tag.split("}")[-1] == container_local]
            if not containers:
                if not add_list:
                    return
                container = ET.Element(f"{ns_prefix}{container_local}")
                my_idx = seq_order.index(container_local)
                insert_pos = len(list(std_fa))
                for idx, child in enumerate(list(std_fa)):
                    cloc = child.tag.split("}")[-1]
                    if cloc in seq_order and seq_order.index(cloc) > my_idx:
                        insert_pos = idx
                        break
                std_fa.insert(insert_pos, container)
                containers = [container]

            # Track codes across ALL matching containers so remove/add never miss a second container (#563)
            existing: dict[str, list[tuple[ET.Element, ET.Element]]] = {}
            for cont in containers:
                for el in list(cont):
                    if el.tag.split("}")[-1] == item_local and el.text:
                        norm_k = norm_fn(el.text)
                        if norm_k:
                            existing.setdefault(norm_k, []).append((cont, el))
            for raw in rem_list or []:
                c = norm_fn(raw)
                if c in existing:
                    for cont_rem, el_rem in existing.pop(c):
                        cont_rem.remove(el_rem)
                    changes.append(f"remove {item_local} {c}")
            primary_container = containers[0]
            for raw in add_list or []:
                c = norm_fn(raw)
                if c and c not in existing:
                    el = ET.SubElement(primary_container, f"{ns_prefix}{item_local}")
                    el.text = c
                    existing[c] = [(primary_container, el)]
                    changes.append(f"add {item_local} {c}")

        _edit_code_list("eCodes", "eCode", add_e_codes, remove_e_codes)
        _edit_code_list("saCodes", "saCode", add_salapa, remove_salapa, norm_fn=_norm_sa)
        _edit_code_list("hoCodes", "hoCode", add_ho_codes, remove_ho_codes)

        # Re-attach xmlns:<prefix> declarations needed by xsi:type QName values (#565)
        used_fa_uris: set[str] = set()
        xsi_fa_prefixes: set[str] = set()
        for el_ns in root.iter():
            if el_ns.tag.startswith("{") and "}" in el_ns.tag:
                used_fa_uris.add(el_ns.tag[1 : el_ns.tag.index("}")])
            for ak, av in el_ns.attrib.items():
                if ak.startswith("{") and "}" in ak:
                    used_fa_uris.add(ak[1 : ak.index("}")])
                if ak.endswith("}type") or ak.lower() == "xsi:type":
                    if isinstance(av, str) and ":" in av:
                        xsi_fa_prefixes.add(av.split(":", 1)[0].strip())
        for xp in sorted(xsi_fa_prefixes):
            if xp and xp in fa_ns_map and f"xmlns:{xp}" not in root.attrib:
                uri = fa_ns_map[xp]
                if uri not in used_fa_uris or fa_uri_to_prefix.get(uri) != xp:
                    root.set(f"xmlns:{xp}", uri)

        ET.indent(tree, space="  ")
        fa_xml_bytes = b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(tree.getroot(), encoding="utf-8")
        if write_to_vcm:
            # Deterministic content-addressed filename so dry_run=True and dry_run=False bind identical edited_fa path in plan_hash!
            fa_det_hash = hashlib.sha256(fa_xml_bytes).hexdigest()[:12]
            out_fa = cfg.paths.exports_dir / f"FA_edited_{fa_det_hash}.xml"
        else:
            out_fa = cfg.paths.exports_dir / f"FA_edited_{unique_tag()}.xml"
        out_fa.parent.mkdir(parents=True, exist_ok=True)
        out_fa.write_bytes(fa_xml_bytes)

        psdz_validation: dict[str, Any] | None = None
        must_validate = validate_with_psdz or write_to_vcm
        if must_validate:
            try:
                # Forward diff: fa_file=original src -> fa_file_b=edited out_fa (checks valid_b for edited FA!)
                psdz_validation = esys_java.call("decode_fa_fp", {"fa_file": str(src), "fa_file_b": str(out_fa)}, timeout_s=60.0)
                if isinstance(psdz_validation, dict):
                    if not include_fp_criteria and isinstance(psdz_validation.get("criteria_by_category"), dict):
                        psdz_validation["criteria_category_count"] = len(psdz_validation.pop("criteria_by_category"))
                    if "standard_fa" in psdz_validation:
                        psdz_validation["source_vs_edited_note"] = (
                            "standard_fa reflects source_fa (BEFORE edit); final post-edit FA is in edited_standard_fa (and psdz_validation.standard_fa_b)."
                        )
            except Exception as e:
                psdz_validation = {"ok": False, "warning": f"PSdZ FA validation failed: {e}"}

        def _extract_codes(container_local: str, item_local: str, norm_fn=lambda x: x.strip().upper()) -> list[str]:
            codes_out: list[str] = []
            for cont in std_fa:
                if cont.tag.split("}")[-1] != container_local:
                    continue
                for el in cont:
                    if el.tag.split("}")[-1] == item_local and el.text and el.text.strip():
                        codes_out.append(norm_fn(el.text))
            return codes_out

        hdr_vin = (header_el.get("vinLong", "") or "").strip().upper() if header_el is not None else ""
        edited_standard_fa: dict[str, Any] = {
            "vin": hdr_vin or extract_fa_xml_vin(root),
            "series": (std_fa.get("series", "") or "").strip().upper(),
            "type_key": (std_fa.get("typeKey", "") or "").strip().upper(),
            "time_criteria": (std_fa.get("timeCriteria", "") or "").strip().upper(),
            "colour_code": (std_fa.get("colourCode", "") or "").strip().upper(),
            "fabric_code": (std_fa.get("fabricCode", "") or "").strip().upper(),
            "sa_codes": _extract_codes("saCodes", "saCode", norm_fn=_norm_sa),
            "e_codes": _extract_codes("eCodes", "eCode"),
            "ho_codes": _extract_codes("hoCodes", "hoCode"),
        }

        res: dict[str, Any] = {
            "ok": True,
            "source_fa": str(src),
            "edited_fa": str(out_fa),
            "changes": changes,
            "edited_standard_fa": edited_standard_fa,
            "psdz_validation": psdz_validation,
            "write_to_vcm": write_to_vcm,
            "dry_run": dry_run,
        }
        if validate_with_psdz and psdz_validation is not None:
            v_ok_chk = bool(psdz_validation.get("ok"))
            # Require explicit valid_b (edited FA result); never treat source-only valid=True as edited validation (#418)
            edited_valid_chk = psdz_validation.get("valid_b") if "valid_b" in psdz_validation else False
            edited_fp_err_chk = psdz_validation.get("fp_error_b")
            if (not v_ok_chk) or (edited_valid_chk is not True) or bool(edited_fp_err_chk):
                res["ok"] = False
                res["validation_failed"] = True
                res["error_code"] = "ERR_INVALID_FA"
                res["error"] = (
                    str(edited_fp_err_chk or psdz_validation.get("error") or psdz_validation.get("warning") or "")
                    or "PSdZ FA validation failed or did not confirm edited FA validity (valid_b)."
                )
        if ocm_store.available:
            cur_sas = [
                _norm_sa(el.text)
                for el in std_fa.iter()
                if el.tag.split("}")[-1] == "saCode" and el.text and el.text.strip()
            ]
            # Only check compatibility for codes actually present in edited FA (not removed codes, #420)
            ocm_store.enrich_fa_decode(
                res,
                sa_codes_hint=list(dict.fromkeys(cur_sas)),
                typekey_hint=(std_fa.get("typeKey", "") or "").strip().upper(),
                series_hint=(std_fa.get("series", "") or "").strip().upper(),
            )
        if write_to_vcm:
            if not dry_run:
                v_ok = bool(psdz_validation and psdz_validation.get("ok"))
                edited_valid = (
                    psdz_validation.get("valid_b")
                    if (psdz_validation and "valid_b" in psdz_validation)
                    else False
                )
                edited_fp_err = psdz_validation.get("fp_error_b") if psdz_validation else None
                if (not v_ok) or (edited_valid is not True) or bool(edited_fp_err):
                    return err_response("ERR_INVALID_FA", "PSdZ FA validation failed or reported invalid edited FA — VCM write blocked.", extra=res)

            def _check_edited_fa_vin_against_ctx(ctx: ResolvedExecutionContext, fa_path_check: Path | None = None) -> dict[str, Any] | None:
                check_p = fa_path_check or out_fa
                cur_fa_vin = extract_fa_xml_vin(check_p)
                tgt_vin = (ctx.vin or "").strip().upper()
                if tgt_vin and is_valid_vin(tgt_vin):
                    if not cur_fa_vin:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_VIN_UNVERIFIED",
                            "error": f"Edited FA XML ({check_p.name}) has no valid vinLong; refusing VCM write to target vehicle '{tgt_vin}'.",
                            "target_vin": tgt_vin,
                        }
                    if cur_fa_vin != tgt_vin:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_VIN_MISMATCH",
                            "error": (
                                f"Edited FA XML vinLong '{cur_fa_vin}' does NOT match verified target vehicle VIN '{tgt_vin}'; "
                                f"refusing VCM write with foreign FA (pass vin='{tgt_vin}' explicitly only if intentionally updating FA VIN)."
                            ),
                            "fa_xml_vin": cur_fa_vin,
                            "target_vin": tgt_vin,
                        }
                return None

            def _fa_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                fa_vin_err = _check_edited_fa_vin_against_ctx(ctx)
                if fa_vin_err is not None:
                    return {**res, **fa_vin_err}
                conn_args: list[str] = []
                out_d = dict(res)
                if not use_server:
                    try:
                        c_cfg = esys_cli.write_connection_config(
                            project=ctx.project,
                            vehicle_info=ctx.vehicle_info,
                            interface=ctx.interface,
                            enet_ip=ctx.enet_ip,
                            vin=ctx.vin,
                            require_explicit_target=bool(getattr(_pf, "passed", False)),
                        )
                    except ValueError as ve:
                        return {**out_d, "ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                    out_d["connection_config"] = str(c_cfg)
                    conn_args = ["-connection", str(c_cfg)]
                vcm_fa_dry, vcm_ece_staged_dry = _stage_nhtsa_safe_fa_for_vcm_write(
                    out_fa, cfg.paths.exports_dir / f"vcm_fa_stage_{unique_tag()}"
                )
                if vcm_ece_staged_dry:
                    out_d["vcm_staged_ece_fa"] = vcm_fa_dry
                args_m = ["-writeVcmMaster", "FA", *conn_args, "-in", vcm_fa_dry]
                m_res = esys_cli.run_batch(args_m, use_server=use_server, dry_run=True, log_prefix="vcm_write")
                out_d["vcm_write_master"] = m_res
                b_ok = True
                if write_backup_too:
                    args_b = ["-writeVcmBackup", "FA", *conn_args, "-in", vcm_fa_dry]
                    b_res = esys_cli.run_batch(args_b, use_server=use_server, dry_run=True, log_prefix="vcm_write_bkp")
                    out_d["vcm_write_backup"] = b_res
                    b_ok = bool(b_res.get("ok"))
                val_ok = True
                if psdz_validation is not None:
                    edited_valid = psdz_validation.get("valid_b") if "valid_b" in psdz_validation else False
                    edited_fp_err = psdz_validation.get("fp_error_b")
                    val_ok = (
                        bool(psdz_validation.get("ok"))
                        and (edited_valid is True)
                        and not bool(edited_fp_err)
                    )
                out_d["ok"] = bool(m_res.get("ok")) and b_ok and val_ok
                return out_d

            def _fa_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                snap_fa = grant.verified_snapshots.get("edited_fa", str(out_fa))
                fa_vin_err = _check_edited_fa_vin_against_ctx(ctx, Path(snap_fa))
                if fa_vin_err is not None:
                    return {**res, **fa_vin_err}
                conn_args: list[str] = []
                out_l = dict(res)
                if not use_server:
                    try:
                        c_cfg = esys_cli.write_connection_config(
                            project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface,
                            enet_ip=ctx.enet_ip, vin=ctx.vin, require_explicit_target=True,
                        )
                    except ValueError as ve:
                        return {**out_l, "ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                    out_l["connection_config"] = str(c_cfg)
                    conn_args = ["-connection", str(c_cfg)]
                vcm_fa_live, vcm_ece_staged_live = _stage_nhtsa_safe_fa_for_vcm_write(
                    snap_fa, Path(snap_fa).parent
                )
                if vcm_ece_staged_live:
                    out_l["vcm_staged_ece_fa"] = vcm_fa_live
                args_m = ["-writeVcmMaster", "FA", *conn_args, "-in", vcm_fa_live]
                m_res = esys_cli.run_batch(args_m, use_server=use_server, dry_run=False, log_prefix="vcm_write")
                out_l["vcm_write_master"] = m_res
                if not m_res.get("ok"):
                    out_l["ok"] = False
                    if write_backup_too:
                        out_l["vcm_write_backup"] = {"ok": False, "skipped": True, "reason": "Aborted backup write because Master VCM write failed."}
                elif write_backup_too:
                    args_b = ["-writeVcmBackup", "FA", *conn_args, "-in", vcm_fa_live]
                    b_res = esys_cli.run_batch(args_b, use_server=use_server, dry_run=False, log_prefix="vcm_write_bkp")
                    out_l["vcm_write_backup"] = b_res
                    out_l["ok"] = bool(b_res.get("ok"))
                return out_l

            spec = GuardedPlanSpec(
                audit_event="esys_fa_edit",
                op="write_fa",
                risk="security_lifecycle",
                bus_owner="esys",
                bus_operation="esys_fa_write_vcm",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=str(out_fa),
                use_server=use_server,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={"source_fa": str(src), "edited_fa": str(out_fa)},
                extra_plan_fields={
                    "edited_fa_sha256": sha256_file(out_fa),
                    "changes": changes,
                    "write_backup_too": write_backup_too,
                },
                blocked_message="SafetyGate blocked FA VCM write.",
            )
            g_res = orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_fa_dry,
                live_fn=_fa_live,
                extra_block_details=lambda _ctx: res,
            )
            return _bounded(g_res, prefix="fa_edit")
        safety.write_audit("esys_fa_edit", {"edited_fa": str(out_fa), "changes": changes, "write_to_vcm": False, "ok": res["ok"]})
        return _bounded(res, prefix="fa_edit")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_svt_tal_calculate(
        fa_xml_path: str = "",
        svt_ist_xml_path: str = "",
        target_selector: str = "",
        vehicle_info: str = "",
        istep_shipment: str = "",
        istep_target: str = "",
        svt_soll_xml_path: str = "",
        exclude_ecus_hex: list[str] | None = None,
        include_ecus_hex: list[str] | None = None,
        kis_exclude_ecus_hex: list[str] | None = None,
        svt_action: str = "",
        remove_ecus_hex: list[str] | None = None,
        keep_ecus_hex: list[str] | None = None,
        remove_process_classes: list[str] | None = None,
        set_vin: str = "",
        out_svt_file: str = "",
        allow_dme_flash: bool = False,
        coding_only: bool = False,
        tal_type: str = "normal",
        idr_backup_path: str = "",
        idr_mode: str = "",
        tal_xml_path: str = "",
        include_xml: bool = False,
        use_batch_talcalc: bool = False,
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool | None = None,
    ) -> str:
        """Calculate SVT_soll and TAL offline via Java PSdZ 4.62 (with real TALFilter, KIS Exclusion `kis_exclude_ecus_hex`, per-ECU TAL breakdown, DME 0x12 alert, human-readable SVT descriptions, offline SVT-Editor `svt_action='describe'|'edit'`, and native PSdZ Idr backup/restore TAL via `idr_mode='restore_offline'|'backup_live'|'restore_live'`) OR official E-Sys `-talcalculation`."""
        svt_act = (svt_action or "").strip().lower()
        if svt_act and svt_act not in ("describe", "edit"):
            return err_response("ERR_INVALID_INPUT", f"Invalid svt_action '{svt_action}'. Allowed: '', 'describe', 'edit'.")
        if svt_act in ("describe", "edit"):
            target_svt = svt_ist_xml_path or svt_soll_xml_path
            if not target_svt:
                return err_response("ERR_INVALID_INPUT", f"svt_ist_xml_path (or svt_soll_xml_path) is required for svt_action='{svt_act}'.")
            if not Path(target_svt).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"SVT XML file not found: {target_svt}")
            if svt_act == "describe":
                try:
                    return _bounded(describe_svt_xml(target_svt, include_swes=True), prefix="svt_describe")
                except Exception as exc:
                    return err_response("ERR_INVALID_XML", f"Failed to parse SVT XML '{target_svt}': {exc}")
            # svt_act == "edit" (offline SVT-Editor — always writes to exports_dir, never mutates backups in-place!)
            if out_svt_file:
                try:
                    out_svt_p = _resolve_safe_export_path(out_svt_file, cfg.paths.exports_dir, allowed_exts={".xml"})
                except ValueError as ve:
                    return err_response("ERR_INVALID_INPUT", str(ve))
            else:
                out_svt_p = cfg.paths.exports_dir / f"SVT_edited_{unique_tag()}.xml"
            try:
                ed_res = edit_svt_xml(
                    target_svt,
                    out_svt_p,
                    remove_ecus_hex=remove_ecus_hex,
                    keep_ecus_hex=keep_ecus_hex,
                    remove_process_classes=remove_process_classes,
                    set_vin=set_vin,
                )
            except (ValueError, FileNotFoundError) as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            except Exception as exc:
                return err_response("ERR_INVALID_XML", f"SVT edit failed: {exc}")
            try:
                safety.write_audit(
                    "esys_svt_edit",
                    {
                        "source_svt": target_svt,
                        "out_svt": str(out_svt_p),
                        "removed_count": len(ed_res.get("ecus_removed") or []),
                        "swes_removed": ed_res.get("swes_removed_count", 0),
                        "ok": True,
                    },
                )
            except OSError as audit_exc:
                ed_res["audit_warning"] = f"Audit log write failed (edited SVT preserved at {out_svt_p}): {audit_exc}"
            return _bounded(ed_res, prefix="svt_edit")

        if idr_mode.strip():
            im = idr_mode.strip().lower()
            if not tal_xml_path or not idr_backup_path:
                return err_response("ERR_INVALID_INPUT", "tal_xml_path and idr_backup_path are required when idr_mode is set.")
            if not Path(tal_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"tal_xml_path not found: {tal_xml_path}")
            if im == "backup_live":
                idr_resolved = ""
                idr_root_err = ""
                for root_c in (cfg.paths.backups_dir, cfg.paths.exports_dir):
                    try:
                        idr_resolved = str(_resolve_safe_export_path(idr_backup_path, root_c, allow_dir=True))
                        break
                    except ValueError as ve:
                        idr_root_err = str(ve)
                if not idr_resolved:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"idr_backup_path '{idr_backup_path}' for idr_mode='backup_live' must reside under backups_dir or exports_dir: {idr_root_err}",
                        extra={"blocked_by_safety": True},
                    )
                idr_backup_path = idr_resolved
            out_idr_tal = cfg.paths.exports_dir / f"TAL_IDR_{safe_filename_slug(im)}_{unique_tag()}.xml"
            out_idr_tal.parent.mkdir(parents=True, exist_ok=True)
            eff_idr_excl: list[str] = []
            excl_norm_set: set[str] = set()
            for raw_ex in (exclude_ecus_hex or []):
                s_ex = str(raw_ex or "").strip()
                if not s_ex:
                    continue
                n_ex = normalize_ecu_hex(s_ex)
                if not n_ex:
                    return err_response("ERR_INVALID_INPUT", f"Invalid ECU hex address in exclude_ecus_hex: {raw_ex!r}")
                if n_ex not in excl_norm_set:
                    excl_norm_set.add(n_ex)
                    eff_idr_excl.append(f"0x{n_ex.upper()}")
            tal_ecus = _extract_ecus_from_tal(Path(tal_xml_path))
            clean_idr_incl: list[str] = []
            if include_ecus_hex is not None:
                for raw_inc in include_ecus_hex:
                    s_inc = str(raw_inc or "").strip()
                    if not s_inc:
                        continue
                    n_inc = normalize_ecu_hex(s_inc)
                    if not n_inc:
                        return err_response("ERR_INVALID_INPUT", f"Invalid ECU hex address in include_ecus_hex: {raw_inc!r}")
                    clean_idr_incl.append(n_inc)
                if not clean_idr_incl:
                    return err_response("ERR_INVALID_INPUT", "include_ecus_hex cannot be empty or whitespace-only; omit include_ecus_hex to target all non-excluded TAL ECUs.")
            if clean_idr_incl:
                idr_targets = [e for e in clean_idr_incl if e not in excl_norm_set]
                if not idr_targets:
                    return err_response("ERR_INVALID_INPUT", "All requested include_ecus_hex targets were excluded by exclude_ecus_hex.")
            else:
                if im in ("backup_live", "restore_live") and not allow_dme_flash:
                    # Auto-exclude protected DME addrs when not explicitly requested
                    for dme_a in _protected_dme_addrs(cfg):
                        if dme_a not in excl_norm_set:
                            eff_idr_excl.append(dme_a)
                            excl_norm_set.add(dme_a)
                idr_targets = [e for e in tal_ecus if normalize_ecu_hex(e) not in excl_norm_set]
                if im in ("backup_live", "restore_live") and not idr_targets:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"TAL '{Path(tal_xml_path).name}' contains 0 eligible non-excluded target ECU(s) for idr_mode='{im}' "
                        f"(extracted={tal_ecus}, excluded={eff_idr_excl}); refusing to run unguarded live IDR with empty target_ecus_hex.",
                        extra={"blocked_by_safety": True},
                    )
            idr_p: dict[str, Any] = {
                "mode": im,
                "tal_file": tal_xml_path,
                "backup_dir": idr_backup_path,
                "out_tal_file": str(out_idr_tal),
                "coding_only": coding_only,
                "include_xml": include_xml,
            }
            if eff_idr_excl:
                idr_p["exclude_ecus_hex"] = eff_idr_excl
            if clean_idr_incl:
                idr_p["include_ecus_hex"] = clean_idr_incl
            if im in ("backup_live", "restore_live"):
                # Live PSdZ IDR sessions default to dry_run=True and go through full ExecutionOrchestrator (voltage, RPM, VIN, plan_hash)!
                eff_idr_dry = True if dry_run is None else bool(dry_run)
                idr_risk: OperationRisk = "coding" if im == "restore_live" else "service_actuation"

                def _validate_idr_backup_vin(backup_dir_str: str, target_vin: str) -> dict[str, Any] | None:
                    return _validate_idr_backup_vin_shared(backup_dir_str, target_vin, op_label="idr_mode='restore_live'")

                def _idr_build(ctx: ResolvedExecutionContext) -> dict[str, Any]:
                    p_live = dict(idr_p)
                    p_live["gateway_uri"] = normalize_gateway_url(ctx.enet_ip, _default_psdz_port(ctx.interface)) if ctx.enet_ip else ""
                    p_live["interface"] = ctx.interface
                    p_live["project"] = ctx.project
                    p_live["vehicle_info"] = ctx.vehicle_info
                    p_live["vin"] = ctx.vin
                    return p_live

                def _idr_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                    if im == "restore_live":
                        vin_err = _validate_idr_backup_vin(idr_backup_path, ctx.vin)
                        if vin_err is not None:
                            return vin_err
                    return {
                        "ok": True,
                        "idr_mode": im,
                        "target_ecus_hex": idr_targets,
                        "excluded_ecus_hex": eff_idr_excl,
                        "note": f"Dry-run preview for live PSdZ IDR '{im}'. Pass dry_run=False with confirm_plan_hash to execute.",
                        "params_preview": _idr_build(ctx),
                    }

                def _idr_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                    p_call = _idr_build(ctx)
                    if "tal_xml" in grant.verified_snapshots:
                        p_call["tal_file"] = grant.verified_snapshots["tal_xml"]
                    if im == "restore_live":
                        # Validate original path (for foreign-VIN path check) AND immutable snapshot directory directly — NEVER synthesize a manifest!
                        vin_err = _validate_idr_backup_vin(idr_backup_path, ctx.vin)
                        if vin_err is not None:
                            return vin_err
                        snap_idr = grant.verified_snapshots.get("idr_backup")
                        if snap_idr:
                            snap_vin_err = _validate_idr_backup_vin(snap_idr, ctx.vin)
                            if snap_vin_err is not None:
                                return snap_vin_err
                            p_call["backup_dir"] = snap_idr
                    r_idr = esys_java.call("idr_tal", p_call, timeout_s=120.0, mutating=(im == "restore_live"))
                    if im == "backup_live" and isinstance(r_idr, dict) and r_idr.get("ok") and is_valid_vin(ctx.vin):
                        try:
                            bdir_p = Path(idr_backup_path)
                            bdir_p.mkdir(parents=True, exist_ok=True)
                            (bdir_p / "idr_manifest.json").write_text(
                                json.dumps(
                                    {
                                        "vin": ctx.vin,
                                        "created_utc": datetime.now(timezone.utc).isoformat(),
                                        "source": "bmw-ai-bridge",
                                        "mode": "backup_live",
                                    },
                                    indent=2,
                                ),
                                encoding="utf-8",
                            )
                        except OSError:
                            pass
                    return r_idr

                idr_spec = GuardedPlanSpec(
                    audit_event=f"esys_idr_{im}",
                    op=f"idr_{im}",
                    risk=idr_risk,
                    bus_owner="esys",
                    bus_operation=f"esys_idr_{im}",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    project=target_selector,
                    vehicle_info=vehicle_info,
                    fa_xml_for_target=fa_xml_path,
                    target_ecus_hex=idr_targets,
                    allow_dme_flash=allow_dme_flash,
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    artifact_paths={
                        "tal_xml": tal_xml_path,
                        **({"idr_backup": idr_backup_path} if (im == "restore_live" and idr_backup_path) else {}),
                    },
                    extra_plan_fields={
                        "idr_mode": im,
                        "coding_only": coding_only,
                        "exclude": eff_idr_excl,
                        **({"idr_backup_path": str(Path(idr_backup_path).resolve())} if idr_backup_path else {}),
                    },
                    blocked_message=f"SafetyGate blocked live IDR operation '{im}'.",
                )
                return _bounded(
                    orch.execute_guarded(
                        idr_spec,
                        dry_run=eff_idr_dry,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=_idr_dry,
                        live_fn=_idr_live,
                    ),
                    prefix="idr_tal",
                )
            return _bounded(esys_java.call("idr_tal", idr_p, timeout_s=120.0), prefix="idr_tal")

        # Live E-Sys batch -talcalculation defaults to dry_run=True; offline PSdZ Java calc defaults to dry_run=False
        dry_run = bool(use_batch_talcalc) if dry_run is None else bool(dry_run)

        if not fa_xml_path or not svt_ist_xml_path:
            return err_response("ERR_INVALID_INPUT", "fa_xml_path and svt_ist_xml_path are required unless idr_mode is set.")
        if use_batch_talcalc:
            if kis_exclude_ecus_hex:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "kis_exclude_ecus_hex is not supported with use_batch_talcalc=True; use offline PSdZ Java mode (use_batch_talcalc=False) or pass exclude_ecus_hex.",
                )
            if tal_type.strip().lower() != "normal":
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"use_batch_talcalc=True only supports offline/normal TAL calculation (got tal_type='{tal_type}'). "
                    "For live vehicle IDR backup/restore, use guarded idr_mode='backup_live' or idr_mode='restore_live' with SafetyGate preflight & confirm_plan_hash.",
                    extra={"blocked_by_safety": True},
                )
            if not svt_soll_xml_path:
                return err_response("ERR_INVALID_INPUT", "svt_soll_xml_path is required when use_batch_talcalc=True")
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            out_tal = cfg.paths.exports_dir / f"TAL_{safe_filename_slug(tal_type)}_{unique_tag()}.xml"
            filt = (
                esys_cli.build_tal_filter_xml(exclude_ecus_hex=exclude_ecus_hex, include_ecus_hex=include_ecus_hex, coding_only=coding_only)
                if (exclude_ecus_hex or include_ecus_hex or coding_only)
                else None
            )
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=target_selector, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            tcfg = esys_cli.write_tal_calculation_config(
                svt_ist_path=svt_ist_xml_path,
                svt_soll_path=svt_soll_xml_path,
                generated_tal_path=out_tal,
                tal_filter_path=filt,
                tal_type=tal_type,
                idr_backup_path=idr_backup_path or None,
                include_connection=not use_server,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                interface=interface,
                enet_ip=eff_ip,
                vin=eff_vin,
            )
            if dry_run:
                res = esys_cli.run_batch(["-talcalculation", str(tcfg)], use_server=use_server, dry_run=True, log_prefix="talcalc")
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_tal_calculation",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(["-talcalculation", str(tcfg)], use_server=use_server, dry_run=False, log_prefix="talcalc"),
                )
            res["tal_calculation_config"] = str(tcfg)
            res["generated_tal"] = str(out_tal)
            if filt:
                res["tal_filter_xml"] = str(filt)
            return _json(res)

        eff_svt_ist_for_kis = svt_ist_xml_path
        kis_tmp_svt: Path | None = None
        kis_excluded_info: list[dict[str, Any]] = []
        eff_exclude_ecus = list(exclude_ecus_hex or [])
        if kis_exclude_ecus_hex:
            kis_clean: list[str] = []
            for raw_k in kis_exclude_ecus_hex:
                sk = str(raw_k or "").strip()
                if not sk:
                    continue
                nk = normalize_ecu_hex(sk)
                if not nk:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid ECU hex address in kis_exclude_ecus_hex: {raw_k!r} (expected 0x00..0xFF).",
                    )
                hx = f"0x{nk.upper()}"
                if hx not in kis_clean:
                    kis_clean.append(hx)
            if kis_clean:
                kis_tmp_svt = cfg.paths.exports_dir / f"_kis_excl_svt_{unique_tag()}.xml"
                try:
                    kis_ed = edit_svt_xml(svt_ist_xml_path, kis_tmp_svt, remove_ecus_hex=kis_clean)
                    eff_svt_ist_for_kis = str(kis_tmp_svt)
                    kis_excluded_info = kis_ed.get("ecus_removed") or []
                    for kc in kis_clean:
                        if kc not in eff_exclude_ecus:
                            eff_exclude_ecus.append(kc)
                except Exception as exc:
                    if kis_tmp_svt.exists():
                        kis_tmp_svt.unlink(missing_ok=True)
                    return err_response("ERR_INVALID_XML", f"KIS Exclusion SVT preprocessing failed: {exc}")

        params: dict[str, Any] = {
            "fa_file": fa_xml_path,
            "svt_ist_file": eff_svt_ist_for_kis,
            "include_xml": True,
            "coding_only": coding_only,
        }
        if istep_shipment:
            params["istep_shipment"] = istep_shipment
        if istep_target:
            params["istep_target"] = istep_target
        if target_selector:
            params["project"] = target_selector
        if vehicle_info:
            params["vehicle_info"] = vehicle_info
        if vin:
            params["vin"] = vin
        if eff_exclude_ecus:
            params["exclude_ecus_hex"] = eff_exclude_ecus
        if include_ecus_hex:
            params["include_ecus_hex"] = include_ecus_hex

        try:
            res = esys_java.call("calculate_svt_tal", params, timeout_s=180.0)
        finally:
            if kis_tmp_svt is not None and kis_tmp_svt.exists():
                kis_tmp_svt.unlink(missing_ok=True)
        tag = unique_tag()
        saved: dict[str, str] = {}
        for xml_key, fname in (("svt_soll_xml", f"SVT_soll_{tag}.xml"), ("tal_xml", f"TAL_{tag}.xml")):
            if res.get(xml_key):
                out_p = cfg.paths.exports_dir / fname
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(str(res[xml_key]), encoding="utf-8")
                saved[xml_key + "_path"] = str(out_p)
                if not include_xml:
                    res.pop(xml_key, None)
        if not include_xml:
            res.pop("svt_ist_xml", None)
        if saved:
            res["saved_files"] = saved
            if saved.get("svt_soll_xml_path"):
                try:
                    res["svt_soll_description"] = describe_svt_xml(saved["svt_soll_xml_path"], include_swes=False)
                except Exception:
                    pass
        if kis_excluded_info:
            res["kis_excluded_ecus"] = kis_excluded_info
        if res.get("has_dme_0x12") or res.get("has_dme2_0x13"):
            res["dme_warning"] = "ALERT: Engine ECU 0x12 (DME/DDE) and/or 0x13 (V8/V12 DME2) is present in this TAL! Protected ECUs are automatically excluded by esys_tal_execute unless allow_dme_flash=True."
        return _bounded(res, prefix="svt_tal_calc")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def esys_cafd_inspect_search(
        caf_id: str = "",
        query: str = "",
        did_filter: str = "",
        include_xml: bool = False,
        mode: str = "inspect",
        fa_xml_path: str = "",
        svt_xml_path: str = "",
        ncd_file_path: str = "",
        blocks_spec: str = "",
        fwl_paths: list[str] | None = None,
        swe_id: str = "",
        ecu_addr: str = "",
        istep: str = "",
        btld: str = "",
        raw_fa_hex: str = "",
        add_sa: list[str] | None = None,
        remove_sa: list[str] | None = None,
        add_e_words: list[str] | None = None,
        remove_e_words: list[str] | None = None,
        summary_only: bool = False,
        offset: int = 0,
        limit: int = 80,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        use_server: bool = False,
        dry_run: bool = True,
        untrim: bool = True,
        include_blocks: bool = False,
        max_options_per_fn: int = 12,
        include_series_rules: bool = False,
        name_entries: list[dict[str, Any]] | None = None,
        force_override_verified: bool = False,
    ) -> str:
        """Complete E-Sys CAFD/NCD/FDL toolkit with automatic OpenCAFDMap untrimming (`untrim=True`), short 8-hex CAFD ID auto-resolution (`caf_id='000017BE'`), compact `generate_ncd` (`include_blocks=False`), compact `options` (`max_options_per_fn=12`, `include_series_rules=False`), and writable local OpenCAFDMap RE knowledge base (`save_name`, `list_custom_names`, `delete_name` -> `names/my_names.tsv` with PSdZ coordinate validation & verified/unverified provenance): `inspect`, `decrypt`, `decode_blocks`, `generate_ncd`, `sign_ncd`, `parse_fa_stream`, `info`, `list_targets`, `catalog`, `version`, `properties`, `read_ncd_live`, `ncd_to_fdl`, `fwl_to_ncd`, `verify_ncd`, `detect_caf_for_swe`, `save_name`, `list_custom_names`, `delete_name`."""
        m = mode.lower().strip()
        valid_modes = {
            "inspect", "decrypt", "decode_blocks", "generate_ncd", "sign_ncd", "parse_fa_stream",
            "info", "list_targets", "catalog", "version", "properties", "read_ncd_live",
            "ncd_to_fdl", "fwl_to_ncd", "verify_ncd", "detect_caf_for_swe",
            "save_name", "list_custom_names", "delete_name",
        }
        if m not in valid_modes:
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid modes: {sorted(valid_modes)}")

        if m == "list_custom_names":
            if not ocm_store.available:
                return err_response("ERR_NOT_FOUND", f"OpenCAFDMap directory not found at {cfg.paths.opencafdmap_dir}.")
            return _bounded(
                ocm_store.list_custom_names(caf_id=caf_id, did_hex=did_filter, query=query, limit=limit),
                prefix="ocm_custom_names",
            )
        if m == "delete_name":
            if not ocm_store.available:
                return err_response("ERR_NOT_FOUND", f"OpenCAFDMap directory not found at {cfg.paths.opencafdmap_dir}.")
            if not caf_id:
                return err_response("ERR_INVALID_INPUT", "caf_id is required for mode='delete_name'.")
            if not name_entries:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "name_entries list is required for mode='delete_name' (e.g. [{'did_hex':'0x3221','start':9,'end':9,'mask':'11111111b'}]).",
                )
            try:
                del_res = ocm_store.delete_custom_names(caf_id, name_entries)
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            safety.write_audit(
                "esys_ocm_delete_name",
                {"caf_id": caf_id, "deleted_count": del_res.get("deleted_count", 0), "ok": True},
            )
            return _json(del_res)
        if m == "save_name":
            if not ocm_store.available:
                return err_response("ERR_NOT_FOUND", f"OpenCAFDMap directory not found at {cfg.paths.opencafdmap_dir}.")
            if not caf_id:
                return err_response("ERR_INVALID_INPUT", "caf_id (8-hex or full CAFD ID) is required for mode='save_name'.")
            if not name_entries or not isinstance(name_entries, list):
                return err_response(
                    "ERR_INVALID_INPUT",
                    "name_entries list is required for mode='save_name' "
                    "(each item: {did_hex, start?, end?, mask?, value_hex?, name?, comment, verified?, versions?}).",
                )
            eff_caf_target, resolved_short_meta = _resolve_short_caf_id(caf_id)
            validated_entries = [dict(e) if isinstance(e, dict) else e for e in name_entries]
            psdz_validated = False
            caf_struct_for_save: dict[str, Any] | None = None
            if ".caf." in eff_caf_target.lower():
                unique_dids: list[str] = []
                for idx_e, raw_e in enumerate(validated_entries):
                    if not isinstance(raw_e, dict):
                        return err_response("ERR_INVALID_INPUT", f"name_entries[{idx_e}] must be a dict.")
                    raw_dn_str = str(raw_e.get("did_hex") or raw_e.get("address") or raw_e.get("group") or raw_e.get("did") or "").strip()
                    dn = _normalize_cs_did_hex(raw_dn_str) or raw_dn_str
                    if not dn:
                        return err_response("ERR_INVALID_INPUT", f"name_entries[{idx_e}]: valid did_hex/address is required.")
                    if dn not in unique_dids:
                        unique_dids.append(dn)
                caf_by_did: dict[str, dict[str, Any]] = {}
                for dn in unique_dids:
                    insp = esys_java.call("inspect_caf", {"target": eff_caf_target, "did_filter": dn.removeprefix("0x")}, timeout_s=60.0)
                    if not insp.get("ok"):
                        return err_response(
                            "ERR_CAFD_VALIDATION_FAILED",
                            f"PSdZ inspect_caf failed for '{eff_caf_target}' DID {dn}: {insp.get('error')}",
                        )
                    insp_ml = str(insp.get("memory_layout") or "").strip()
                    for dg in insp.get("datagroups") or []:
                        dg_rec = dict(dg)
                        if insp_ml and not dg_rec.get("memory_layout"):
                            dg_rec["memory_layout"] = insp_ml
                        raw_gd = str(dg_rec.get("did_hex") or "").strip()
                        gd = _normalize_cs_did_hex(raw_gd)
                        if gd:
                            caf_by_did[gd.upper()] = dg_rec
                        elif raw_gd and str(dg_rec.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP":
                            caf_by_did[raw_gd.upper()] = dg_rec
                val_errs: list[str] = []
                for idx_e, ent in enumerate(validated_entries):
                    raw_dn_str = str(ent.get("did_hex") or ent.get("address") or ent.get("group") or ent.get("did") or "").strip()
                    dn = _normalize_cs_did_hex(raw_dn_str) or raw_dn_str
                    dg = caf_by_did.get(dn.upper())
                    if dg is None:
                        val_errs.append(f"Entry #{idx_e}: datagroup {dn} does not exist in {eff_caf_target}.")
                        continue
                    dg_class = str(dg.get("datagroup_class") or "").strip().upper()
                    dg_name = str(dg.get("name") or "")
                    if dg_class == "SYSTEM" or any(tok in dg_name.upper() for tok in ("SIGNATURE", "TL_ID", "CAF_ID")):
                        val_errs.append(f"Entry #{idx_e}: refusing to annotate protected SYSTEM/signature datagroup {dn} ({dg_name}).")
                        continue
                    if not _normalize_cs_did_hex(dn):
                        val_errs.append(
                            f"Entry #{idx_e}: OpenCAFDMap TSV custom names only support hex-DID Coding 1 datagroups (got Coding 2/3 non-hex group '{dn}')."
                        )
                        continue
                    if ent.get("start") is not None and str(ent.get("start")).strip() != "":
                        # Validate function coordinates + optional value_hex width/mask via shared validator
                        probe_patch: dict[str, Any] = {
                            "did_hex": dn,
                            "start": ent.get("start"),
                            **({"end": ent["end"]} if ent.get("end") is not None and str(ent.get("end")).strip() != "" else {}),
                            **({"value_hex": ent["value_hex"]} if str(ent.get("value_hex") or "").strip() else {}),
                        }
                        # Preserve mask=0 and mask_hex without falsy-dropping invalid zero masks
                        for _mk_k in ("mask", "mask_bin", "mask_hex"):
                            if _mk_k in ent and ent[_mk_k] is not None and str(ent[_mk_k]).strip() != "":
                                probe_patch[_mk_k] = ent[_mk_k]
                                break
                        enr, p_errs = validate_and_enrich_patches_with_caf([probe_patch], caf_by_did, require_value=False)
                        if p_errs:
                            val_errs.extend(f"Entry #{idx_e}: {pe}" for pe in p_errs)
                            continue
                        if enr:
                            ent["did_hex"] = enr[0]["did_hex"]
                            if "start" in enr[0]:
                                ent["start"] = enr[0]["start"]
                            if "end" in enr[0]:
                                ent["end"] = enr[0]["end"]
                            if enr[0].get("mask"):
                                ent["mask"] = enr[0]["mask"]
                    # Scope verified names to the inspected CAFD version when caller left versions empty (#320)
                    try:
                        ent_is_verified = _ocm_parse_strict_bool(ent.get("verified"), "verified", idx_e)
                    except ValueError:
                        ent_is_verified = False
                    if ent_is_verified and not str(ent.get("versions") or "").strip():
                        m_cver = re.search(r"\.caf\.(\d+_\d+_\d+)", eff_caf_target, re.IGNORECASE)
                        if m_cver:
                            ent["versions"] = m_cver.group(1)
                if val_errs:
                    return err_response(
                        "ERR_CAFD_VALIDATION_FAILED",
                        "OpenCAFDMap entry validation against PSdZ CAFD failed: " + "; ".join(val_errs),
                        extra={"validation_errors": val_errs, "caf_id": eff_caf_target},
                    )
                psdz_validated = True
                caf_struct_for_save = {"caf_id": eff_caf_target, "datagroups": list(caf_by_did.values())}
            try:
                save_res = ocm_store.save_custom_names(
                    eff_caf_target,
                    validated_entries,
                    caf_structure=caf_struct_for_save,
                    force_override_verified=force_override_verified,
                )
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            save_res["psdz_validated"] = psdz_validated
            if resolved_short_meta:
                save_res.update(resolved_short_meta)
            if save_res.get("skipped_verified_conflicts") and not save_res.get("saved_count"):
                return err_response(
                    "ERR_VERIFIED_NAME_CONFLICT",
                    "Refused to overwrite existing verified official/community OpenCAFDMap name(s); pass force_override_verified=True to override.",
                    extra=save_res,
                )
            safety.write_audit(
                "esys_ocm_save_name",
                {
                    "caf_id": eff_caf_target,
                    "saved_count": save_res.get("saved_count", 0),
                    "skipped_conflicts": len(save_res.get("skipped_verified_conflicts") or []),
                    "psdz_validated": psdz_validated,
                    "ok": True,
                },
            )
            return _json(save_res)

        if m == "catalog":
            return _json({"ok": True, "esys_batch_catalog": ESYS_BATCH_CATALOG})
        if m == "version":
            if use_server:
                return _json(
                    orch.execute_readonly(
                        owner="esys",
                        operation="esys_version",
                        use_esys_server=True,
                        fn=lambda: esys_cli.run_batch(["-version"], use_server=True, dry_run=False, timeout_s=60),
                    )
                )
            return _json(esys_cli.run_batch(["-version"], use_server=False, dry_run=False, timeout_s=60))
        if m == "properties":
            if use_server:
                return _json(
                    orch.execute_readonly(
                        owner="esys",
                        operation="esys_properties",
                        use_esys_server=True,
                        fn=lambda: esys_cli.run_batch(["-properties", "-list"], use_server=True, dry_run=False, timeout_s=60),
                    )
                )
            return _json(esys_cli.run_batch(["-properties", "-list"], use_server=False, dry_run=False, timeout_s=60))
        if m == "info":
            return _json(esys_java.call("info"))
        if m == "list_targets":
            return _json(esys_java.call("list_targets"))
        if m == "read_ncd_live":
            if not svt_xml_path:
                return err_response("ERR_INVALID_INPUT", "svt_xml_path is required for mode='read_ncd_live'")
            if str(svt_xml_path).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", f"Invalid svt_xml_path (leading '-' rejected): {svt_xml_path!r}")
            if not Path(svt_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            out_dir = cfg.paths.exports_dir / f"ncd_read_{unique_tag()}"
            out_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg: Path | None = None
            read_args = ["-readNcd", svt_xml_path]
            if not use_server:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin,
                    out_path=out_dir / "connection.properties",
                )
                read_args += ["-connection", str(conn_cfg)]
            read_args += ["-out", str(out_dir)]
            if dry_run:
                res = esys_cli.run_batch(read_args, use_server=use_server, dry_run=True)
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_read_ncd",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(read_args, use_server=use_server, dry_run=False),
                )
            res["out_dir"] = str(out_dir)
            if conn_cfg is not None:
                res["connection_config"] = str(conn_cfg)
            return _json(res)
        if m in ("decode_blocks", "generate_ncd", "ncd_to_fdl", "verify_ncd", "sign_ncd") and caf_id:
            caf_id, _short_caf_meta = _resolve_short_caf_id(caf_id)
        else:
            _short_caf_meta = {}
        if m == "decode_blocks":
            if not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "caf_id and (blocks_spec or ncd_file_path) are required for mode='decode_blocks'")
            p: dict[str, Any] = {"target": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            dec_res = esys_java.call("decode_blocks", p)
            if untrim and ocm_store.available:
                ocm_store.enrich_caf_payload(caf_id, dec_res)
            if _short_caf_meta and isinstance(dec_res, dict):
                dec_res.update(_short_caf_meta)
            return _bounded(dec_res, prefix="decode_blocks")
        if m == "generate_ncd":
            if not fa_xml_path or not caf_id:
                return err_response("ERR_INVALID_INPUT", "fa_xml_path and caf_id are required for mode='generate_ncd'")
            gen_esys_name = format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
            out_ncd = cfg.paths.exports_dir / (gen_esys_name or f"gen_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            out_ncd.parent.mkdir(parents=True, exist_ok=True)
            p = {"fa_file": fa_xml_path, "caf": caf_id, "out_ncd_file": str(out_ncd)}
            if add_sa:
                p["add_sa"] = add_sa
            if remove_sa:
                p["remove_sa"] = remove_sa
            if add_e_words:
                p["add_e_words"] = add_e_words
            if remove_e_words:
                p["remove_e_words"] = remove_e_words
            gen_res = esys_java.call("generate_ncd", p)
            if isinstance(gen_res, dict) and gen_res.get("ok"):
                cur_gen = Path(str(gen_res.get("out_ncd_file") or out_ncd))
                if cur_gen.is_file() and not is_valid_esys_ncd_filename(cur_gen.name):
                    gen_ncds = gen_res.get("ncds")
                    first_ncd_caf = (
                        str(gen_ncds[0].get("caf") or "")
                        if isinstance(gen_ncds, list) and gen_ncds and isinstance(gen_ncds[0], dict)
                        else ""
                    )
                    gen_caf = str(gen_res.get("caf_id") or gen_res.get("caf") or gen_res.get("sgbmid") or first_ncd_caf or caf_id)
                    canon_gen = format_esys_ncd_filename(gen_caf, btld=btld, tag=unique_tag())
                    if canon_gen:
                        new_gen = cur_gen.parent / canon_gen
                        try:
                            cur_gen.replace(new_gen)
                            gen_res["out_ncd_file"] = str(new_gen)
                        except OSError:
                            pass
            if isinstance(gen_res, dict) and gen_res.get("ok") and not include_blocks and isinstance(gen_res.get("ncds"), list):
                compact_ncds = []
                for ncd_item in gen_res["ncds"]:
                    if not isinstance(ncd_item, dict):
                        continue
                    blocks = ncd_item.get("coding1_blocks") or []
                    c_item = {k: v for k, v in ncd_item.items() if k not in ("coding1_blocks", "advanced_coding_hex")}
                    c_item["block_count"] = len(blocks)
                    if ncd_item.get("advanced_coding_hex"):
                        c_item["advanced_coding_bytes"] = len(str(ncd_item["advanced_coding_hex"])) // 2
                    compact_ncds.append(c_item)
                gen_res["ncds"] = compact_ncds
                if compact_ncds:
                    gen_res.setdefault("block_count", compact_ncds[0].get("block_count"))
                    gen_res.setdefault("signed", compact_ncds[0].get("signed"))
                    gen_res.setdefault("valid", compact_ncds[0].get("valid"))
            if _short_caf_meta and isinstance(gen_res, dict):
                gen_res.update(_short_caf_meta)
            return _bounded(gen_res, prefix="generate_ncd")
        if m == "ncd_to_fdl":
            if not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "caf_id and (blocks_spec or ncd_file_path) are required for mode='ncd_to_fdl'")
            p = {"caf": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            res = esys_java.call("ncd_to_fdl", p)
            if res.get("fdl_xml") and not include_xml:
                fdl_p = cfg.paths.exports_dir / f"fdl_{safe_filename_slug(caf_id)}_{unique_tag()}.xml"
                fdl_p.parent.mkdir(parents=True, exist_ok=True)
                fdl_p.write_text(str(res.pop("fdl_xml")), encoding="utf-8")
                res["saved_fdl_xml"] = str(fdl_p)
            return _bounded(res, prefix="ncd_to_fdl")
        if m == "verify_ncd":
            if not fa_xml_path or not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "fa_xml_path, caf_id, and (blocks_spec or ncd_file_path) are required for mode='verify_ncd'")
            p = {"fa_file": fa_xml_path, "caf": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            return _bounded(esys_java.call("verify_ncd", p), prefix="verify_ncd")
        if m == "sign_ncd":
            if not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "caf_id and (blocks_spec or ncd_file_path) are required for mode='sign_ncd'")
            sign_esys_name = (
                format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
                or (format_esys_ncd_filename(Path(ncd_file_path).name, btld=btld, tag=unique_tag()) if ncd_file_path else None)
            )
            out_ncd = cfg.paths.exports_dir / (sign_esys_name or f"signed_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            out_ncd.parent.mkdir(parents=True, exist_ok=True)
            p = {"caf": caf_id, "out_ncd_file": str(out_ncd)}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            if btld:
                p["btld"] = btld
            if svt_xml_path:
                p["svt_file"] = svt_xml_path
            sign_res = esys_java.call("sign_ncd", p)
            if isinstance(sign_res, dict) and sign_res.get("ok"):
                cur_sig = Path(str(sign_res.get("out_ncd_file") or out_ncd))
                if cur_sig.is_file() and not is_valid_esys_ncd_filename(cur_sig.name):
                    canon_sig = format_esys_ncd_filename(
                        str(sign_res.get("caf") or caf_id),
                        btld=str(sign_res.get("btld") or btld or ""),
                        tag=unique_tag(),
                    )
                    if canon_sig:
                        new_sig = cur_sig.parent / canon_sig
                        try:
                            cur_sig.replace(new_sig)
                            sign_res["out_ncd_file"] = str(new_sig)
                        except OSError:
                            pass
            return _json(sign_res)
        if m == "parse_fa_stream":
            if not raw_fa_hex:
                return err_response("ERR_INVALID_INPUT", "raw_fa_hex is required for mode='parse_fa_stream'")
            p = {"raw_hex": raw_fa_hex}
            if vin:
                p["vin"] = vin
            return _json(esys_java.call("parse_fa_stream", p))
        if m == "detect_caf_for_swe":
            swe = swe_id or caf_id
            if not swe:
                return err_response("ERR_INVALID_INPUT", "swe_id (or caf_id) is required for mode='detect_caf_for_swe'")
            p = {"swe": swe}
            if ecu_addr:
                p["ecu_addr"] = ecu_addr
            if istep:
                p["istep"] = istep
            if btld:
                p["btld"] = btld
            return _json(esys_java.call("detect_caf_for_swe", p))
        if m == "fwl_to_ncd":
            if not fwl_paths:
                return err_response("ERR_INVALID_INPUT", "fwl_paths is required for mode='fwl_to_ncd'")
            if fa_xml_path and len(fwl_paths) > 1:
                out_dir = cfg.paths.exports_dir / f"ncd_from_fwl_{unique_tag()}"
                out_dir.mkdir(parents=True, exist_ok=True)
                fcfg = esys_cli.write_fwl2ncd_config(fa_path=fa_xml_path, ncd_dir=out_dir, fwl_files=fwl_paths)
                if use_server and not dry_run:
                    res = orch.execute_readonly(
                        owner="esys",
                        operation="esys_fwl2ncd",
                        use_esys_server=True,
                        fn=lambda: esys_cli.run_batch(["-fwl2Ncd", str(fcfg)], use_server=True, dry_run=False),
                    )
                else:
                    res = esys_cli.run_batch(["-fwl2Ncd", str(fcfg)], use_server=use_server, dry_run=dry_run)
                res["fwl2ncd_config"] = str(fcfg)
                res["ncd_dir"] = str(out_dir)
                return _json(res)
            def _canonicalize_fwl_out(r_fwl: dict[str, Any], fallback_path: Path, src_fwl: str) -> None:
                if not isinstance(r_fwl, dict) or not r_fwl.get("ok"):
                    return
                cur_f = Path(str(r_fwl.get("out_ncd_file") or fallback_path))
                if not cur_f.is_file() or is_valid_esys_ncd_filename(cur_f.name):
                    return
                caf_hint = str(r_fwl.get("caf_id") or r_fwl.get("caf") or r_fwl.get("sgbmid") or "")
                if not caf_hint and isinstance(r_fwl.get("ncds"), list) and r_fwl["ncds"] and isinstance(r_fwl["ncds"][0], dict):
                    caf_hint = str(r_fwl["ncds"][0].get("caf_id") or r_fwl["ncds"][0].get("caf") or r_fwl["ncds"][0].get("sgbmid") or "")
                canon_fwl = (
                    format_esys_ncd_filename(caf_hint, tag=unique_tag())
                    or format_esys_ncd_filename(Path(src_fwl).name, tag=unique_tag())
                )
                if canon_fwl:
                    new_f = cur_f.parent / canon_fwl
                    try:
                        cur_f.replace(new_f)
                        r_fwl["out_ncd_file"] = str(new_f)
                    except OSError:
                        pass

            if len(fwl_paths) > 1:
                batch_items: list[dict[str, Any]] = []
                all_ok = True
                for idx_f, fp in enumerate(fwl_paths):
                    fwl_out_i = cfg.paths.exports_dir / (
                        format_esys_ncd_filename(Path(fp).name, tag=unique_tag()) or f"fwl_{idx_f}_{unique_tag()}.ncd"
                    )
                    p_i: dict[str, Any] = {
                        "fwl_file": fp,
                        "out_ncd_file": str(fwl_out_i),
                    }
                    r_i = esys_java.call("fwl_to_ncd", p_i)
                    _canonicalize_fwl_out(r_i, fwl_out_i, fp)
                    if not r_i.get("ok"):
                        all_ok = False
                    batch_items.append(r_i)
                return _bounded({"ok": all_ok, "count": len(batch_items), "results": batch_items}, prefix="fwl_to_ncd")
            fwl_out_0 = cfg.paths.exports_dir / (
                format_esys_ncd_filename(Path(fwl_paths[0]).name, tag=unique_tag()) or f"fwl_{unique_tag()}.ncd"
            )
            p = {"fwl_file": fwl_paths[0], "out_ncd_file": str(fwl_out_0)}
            if fa_xml_path:
                p["fa_file"] = fa_xml_path
                # Implicit FA CPS refresh must not fail ~91% of ECE Coding 2/3 BMWs on Header.setVIN
                p["require_cps_update"] = False
            fwl_res = esys_java.call("fwl_to_ncd", p)
            _canonicalize_fwl_out(fwl_res, fwl_out_0, fwl_paths[0])
            return _bounded(fwl_res, prefix="fwl_to_ncd")

        # mode == 'inspect' or 'decrypt'
        if not caf_id:
            return err_response("ERR_INVALID_INPUT", "caf_id is required for mode='inspect'/'decrypt'")
        eff_caf_target, resolved_short_meta = _resolve_short_caf_id(caf_id)
        cmd_name = "decrypt_caf" if m == "decrypt" else "inspect_caf"
        params: dict[str, Any] = {"target": eff_caf_target, "include_xml": include_xml or (m == "decrypt")}
        if did_filter:
            params["did_filter"] = did_filter
        res = esys_java.call(cmd_name, params)
        if resolved_short_meta and isinstance(res, dict):
            res.update(resolved_short_meta)

        if m == "decrypt" and res.get("xml"):
            out_xml = cfg.paths.exports_dir / f"cafd_{safe_filename_slug(eff_caf_target)}_{unique_tag()}.xml"
            out_xml.parent.mkdir(parents=True, exist_ok=True)
            out_xml.write_text(str(res["xml"]), encoding="utf-8")
            res["saved_xml_path"] = str(out_xml)
            if not include_xml:
                res["xml_length"] = len(str(res.pop("xml")))
            return _bounded(res, prefix="caf_decrypt")

        # Enrich trimmed PSdZData CAFDs with OpenCAFDMap BEFORE summary/query filtering so search works by real BMW names!
        if untrim and ocm_store.available and res.get("ok") and isinstance(res.get("datagroups"), list):
            ocm_store.enrich_caf_payload(eff_caf_target, res)

        # Paginate & filter `datagroups` to avoid flooding MCP with multi-MB BDC_BODY payloads
        if res.get("ok") and isinstance(res.get("datagroups"), list):
            q = query.lower().strip()
            cap = max(1, min(int(limit), 200))
            off = max(0, int(offset))
            if summary_only:
                all_sum = [
                    {
                        "did_hex": dg.get("did_hex"),
                        "name": dg.get("name"),
                        **({"name_source": dg["name_source"], "name_verified": dg.get("name_verified")} if dg.get("name_source") else {}),
                        "function_count": len(dg.get("functions", [])),
                    }
                    for dg in res["datagroups"]
                    if not q or q in f"{dg.get('did_hex', '')} {dg.get('name', '')}".lower()
                ]
                total_sum = len(all_sum)
                paged_sum = all_sum[off : off + cap]
                res["datagroups"] = paged_sum
                res["datagroup_count"] = len(paged_sum)
                res["total_matches"] = total_sum
                res["offset"] = off
                res["limit"] = cap
                res["truncated"] = (off + len(paged_sum)) < total_sum
                if q:
                    res["filtered_by"] = query
                return _bounded(res, prefix="caf_summary")

            opt_cap = max(0, int(max_options_per_fn))
            filtered_groups = []
            total_matches = 0
            returned_fns = 0
            for dg in res["datagroups"]:
                dg_header = f"{dg.get('did_hex', '')} {dg.get('name', '')}".lower()
                dg_did_clean = str(dg.get("did_hex") or "").lower().removeprefix("0x")
                q_did_clean = q.removeprefix("0x")
                dg_exact_did = bool(q_did_clean) and (dg_did_clean == q_did_clean)
                dg_matches_header = bool(q) and (q in dg_header or dg_exact_did)
                dg_fns = dg.get("functions", [])
                matched_fns = []
                for fn in dg_fns:
                    if not q or dg_matches_header or q in json.dumps(fn, ensure_ascii=False).lower():
                        if off <= total_matches < off + cap:
                            fn_copy = dict(fn)
                            raw_opts = fn.get("options")
                            if isinstance(raw_opts, list):
                                if opt_cap > 0 and len(raw_opts) > opt_cap:
                                    fn_copy["options_total"] = len(raw_opts)
                                    opts_slice = list(raw_opts[:opt_cap])
                                    # Ensure query-matched options beyond opt_cap are included in preview (#372)
                                    if q:
                                        extra_hits = [
                                            o for o in raw_opts[opt_cap:]
                                            if q in json.dumps(o, ensure_ascii=False).lower()
                                        ]
                                        if extra_hits:
                                            keep_head = max(0, opt_cap - len(extra_hits))
                                            opts_slice = list(raw_opts[:keep_head]) + extra_hits[:opt_cap]
                                    fn_copy["options_truncated"] = True
                                else:
                                    opts_slice = raw_opts
                                if not include_series_rules:
                                    compact_opts = []
                                    for opt in opts_slice:
                                        if isinstance(opt, dict) and "series_rules" in opt:
                                            o_c = {k: v for k, v in opt.items() if k != "series_rules"}
                                            sr = opt.get("series_rules")
                                            if isinstance(sr, dict) and sr:
                                                o_c["series_rules_count"] = len(sr)
                                            compact_opts.append(o_c)
                                        else:
                                            compact_opts.append(opt)
                                    fn_copy["options"] = compact_opts
                                else:
                                    fn_copy["options"] = opts_slice
                            matched_fns.append(fn_copy)
                            returned_fns += 1
                        total_matches += 1
                if matched_fns or (dg_exact_did and not dg_fns):
                    empty_dg_counted = False
                    if not matched_fns:
                        if not (off <= total_matches < off + cap):
                            total_matches += 1
                            continue
                        total_matches += 1
                        empty_dg_counted = True
                    fg_item: dict[str, Any] = {
                        "did_hex": dg.get("did_hex"),
                        "name": dg.get("name"),
                        "function_count": len(matched_fns),
                        "functions": matched_fns,
                    }
                    if dg.get("datagroup_class"):
                        fg_item["datagroup_class"] = dg["datagroup_class"]
                    if dg.get("layout_hash"):
                        fg_item["layout_hash"] = dg["layout_hash"]
                    if dg.get("name_source"):
                        fg_item["name_source"] = dg["name_source"]
                        fg_item["name_verified"] = dg.get("name_verified")
                    filtered_groups.append(fg_item)
                    if empty_dg_counted:
                        returned_fns += 1
            res["datagroups"] = filtered_groups
            res["datagroup_count"] = len(filtered_groups)
            res["function_count"] = sum(len(g.get("functions") or []) for g in filtered_groups)
            res["total_matches"] = total_matches
            res["offset"] = off
            res["limit"] = cap
            res["truncated"] = (off + returned_fns) < total_matches
            if q:
                res["filtered_by"] = query
        return _bounded(res, prefix="caf_inspect")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def esys_coding_plan_diff(
        fa_xml_a: str,
        caf_id: str,
        fa_xml_b: str = "",
        override_type_key: str = "",
        override_series: str = "",
        override_time_criteria: str = "",
        add_sa: list[str] | None = None,
        remove_sa: list[str] | None = None,
        add_e_words: list[str] | None = None,
        remove_e_words: list[str] | None = None,
        add_ho_words: list[str] | None = None,
        remove_ho_words: list[str] | None = None,
        did_filter: str = "",
        offset: int = 0,
        limit: int = 100,
        untrim: bool = True,
    ) -> str:
        """Compute exact FDL/coding diff via native PSdZ `diff_fa_coding` (either FA A vs FA B, or FA A vs inline what-if overrides like `override_type_key='HT31'`), with automatic OpenCAFDMap untrimming."""
        eff_caf_id, caf_res_meta = _resolve_short_caf_id(caf_id)
        p: dict[str, Any] = {"fa_file_a": fa_xml_a, "caf": eff_caf_id}
        if fa_xml_b:
            p["fa_file_b"] = fa_xml_b
        if override_type_key:
            p["override_type_key"] = override_type_key
        if override_series:
            p["override_series"] = override_series
        if override_time_criteria:
            p["override_time_criteria"] = override_time_criteria
        if add_sa:
            p["add_sa"] = add_sa
        if remove_sa:
            p["remove_sa"] = remove_sa
        if add_e_words:
            p["add_e_words"] = add_e_words
        if remove_e_words:
            p["remove_e_words"] = remove_e_words
        if add_ho_words:
            p["add_ho_words"] = add_ho_words
        if remove_ho_words:
            p["remove_ho_words"] = remove_ho_words
        if did_filter:
            p["did_filter"] = did_filter
        res = esys_java.call("diff_fa_coding", p)
        if caf_res_meta and isinstance(res, dict):
            res.update(caf_res_meta)
        if untrim and ocm_store.available and res.get("ok") and (res.get("diff_groups") or res.get("diffs")):
            caf_struct = None
            try:
                insp = esys_java.call("inspect_caf", {"target": eff_caf_id, **({"did_filter": did_filter} if did_filter else {})}, timeout_s=60.0)
                if insp.get("ok"):
                    caf_struct = insp
            except Exception:
                caf_struct = None
            ocm_store.enrich_diff_result(eff_caf_id, res, caf_structure=caf_struct)
        if res.get("ok") and isinstance(res.get("diff_groups"), list):
            off = max(0, int(offset))
            lim = max(1, min(int(limit), 300))
            paged_groups = []
            total_fns = 0
            returned_fns = 0
            for dg in res["diff_groups"]:
                fns = dg.get("diff_functions") or dg.get("functions") or []
                if fns:
                    kept = []
                    for fn in fns:
                        if off <= total_fns < off + lim:
                            kept.append(fn)
                            returned_fns += 1
                        total_fns += 1
                    if kept:
                        dg_clean = {k: v for k, v in dg.items() if k != "functions"}
                        paged_groups.append({**dg_clean, "diff_functions": kept, "diff_function_count": len(kept)})
                else:
                    # Preserve raw-only changed blocks that have no decoded function entries (#126)
                    if off <= total_fns < off + lim:
                        paged_groups.append({**dg, "diff_functions": [], "diff_function_count": 0, "raw_only": True})
                        returned_fns += 1
                    total_fns += 1
            res["diff_groups"] = paged_groups
            res["total_diffs"] = total_fns
            res["returned_diffs"] = returned_fns
            res["offset"] = off
            res["limit"] = lim
            res["truncated"] = (off + returned_fns) < total_fns
        elif res.get("ok") and isinstance(res.get("diffs"), list):
            off = max(0, int(offset))
            lim = max(1, min(int(limit), 300))
            all_diffs = res["diffs"]
            sliced = all_diffs[off : off + lim]
            res["diffs"] = sliced
            res["total_diffs"] = len(all_diffs)
            res["returned_diffs"] = len(sliced)
            res["offset"] = off
            res["limit"] = lim
            res["truncated"] = (off + len(sliced)) < len(all_diffs)
        return _bounded(res, prefix="coding_diff")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def esys_fdl_patch_ncd(
        caf_id: str = "",
        patches: list[dict[str, Any]] | None = None,
        preset: str = "",
        list_presets: bool = False,
        cheat_id: str = "",
        cheat_ids: list[str] | None = None,
        list_cheatsheets: bool = False,
        search_cheatsheets: str = "",
        cheatsheet_series: str = "",
        save_cheatsheet: bool = False,
        delete_cheat_id: str = "",
        cheatsheet_description: str = "",
        cheatsheet_ecu: str = "",
        cheatsheet_author: str = "",
        cheatsheet_file: str = "ai_custom.xml",
        cheatsheet_overwrite: bool = False,
        cheatsheet_mode: str = "append",
        source_before_ncd_path: str = "",
        did_filter: str = "",
        validate_with_psdz: bool = True,
        generate_undo_cheatsheet: bool | None = None,
        also_save_ocm_names: bool = False,
        ocm_name_verified: bool = False,
        ocm_name_comment: str = "",
        preview_only: bool = False,
        ncd_file_path: str = "",
        fa_xml_path: str = "",
        fa_xml_for_cps: str = "",
        btld: str = "",
        svt_xml_path: str = "",
        out_ncd_file: str = "",
        mode: str = "auto",
        require_signed: bool | None = None,
    ) -> str:
        """Offline FDL editor, re-signer & AI E-Sys XML Cheatsheet Suite PRO (`mode='auto'|'coding1'|'fdl_xml'`): patch parameters (`{function_name?, did_hex?, function_index?, start?, end?, mask?, option_name? | value_hex?}`), preview BEFORE->AFTER changes (`preview_only=True`), apply curated F48 presets (`list_presets=True`), search/filter community XML cheat sheets (`list_cheatsheets=True`, `search_cheatsheets='...'`, `cheatsheet_series='...'`, `cheatsheet_author='...'`), apply ONE or MANY cheat codes in a single NCD with automatic conflict detection (`cheat_id='...'` or `cheat_ids=[...]`), OR create/update/delete PSdZ-validated & OpenCAFDMap-enriched E-Sys XML cheat codes (`save_cheatsheet=True`: manually via `patches` with symbolic OpenCAFDMap resolution, OR auto-reverse-engineered from `source_before_ncd_path` vs `ncd_file_path` / `ncd_file_path` vs `fa_xml_path`, with automatic `[UNDO]` cheat sheet generation, optional `also_save_ocm_names=True` export to `names/my_names.tsv`, and `cheatsheet_mode='append'|'overwrite_entry'|'overwrite_file'`)!"""
        cs_catalog = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
        if save_cheatsheet:
            try:
                cs_catalog._resolve_safe_xml_path(cheatsheet_file)
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            eff_psdz_caf, _ = _resolve_short_caf_id(caf_id) if caf_id else ("", {})
            eff_save_patches = [dict(p) if isinstance(p, dict) else p for p in (patches or [])]
            undo_patches: list[dict[str, Any]] = []
            diff_skipped: list[str] = []
            created_from_diff = False
            save_ocm_resolutions: list[dict[str, Any]] = []
            caf_struct_for_ocm: dict[str, Any] | None = None

            # Mode A: Auto-reverse-engineer cheat code directly from real PSdZ NCD-vs-NCD or NCD-vs-FA diff!
            if not eff_save_patches and (source_before_ncd_path or (ncd_file_path and fa_xml_path)):
                if not eff_psdz_caf:
                    return err_response("ERR_INVALID_INPUT", "caf_id (full CAFD name or 8-hex ID, e.g. 'cafd_000017be.caf.085_010_028') is required to build a cheatsheet from NCD diff.")
                if not ncd_file_path:
                    return err_response("ERR_INVALID_INPUT", "ncd_file_path (the target/modified .ncd) is required to build a cheatsheet from NCD diff.")
                diff_req: dict[str, Any] = {"caf": eff_psdz_caf}
                if did_filter:
                    diff_req["did_filter"] = did_filter
                if source_before_ncd_path:
                    diff_req["ncd_file_a"] = source_before_ncd_path
                    diff_req["ncd_file_b"] = ncd_file_path
                    direction = "b_is_target"
                else:
                    diff_req["ncd_file_a"] = ncd_file_path
                    diff_req["fa_file_b"] = fa_xml_path
                    direction = "a_is_target"
                diff_res = esys_java.call("diff_ncd", diff_req, timeout_s=120.0)
                if ocm_store.available and diff_res.get("ok") and diff_res.get("diffs"):
                    try:
                        insp_cs = esys_java.call("inspect_caf", {"target": eff_psdz_caf, **({"did_filter": did_filter} if did_filter else {})}, timeout_s=60.0)
                        if insp_cs.get("ok"):
                            caf_struct_for_ocm = insp_cs
                        ocm_store.enrich_diff_result(eff_psdz_caf, diff_res, caf_structure=insp_cs if insp_cs.get("ok") else None)
                    except Exception:
                        ocm_store.enrich_diff_result(eff_psdz_caf, diff_res)
                try:
                    eff_save_patches, undo_patches, diff_skipped = patches_from_diff_ncd(diff_res, direction=direction)
                except ValueError as exc:
                    return err_response("ERR_INVALID_INPUT", str(exc))
                if not eff_save_patches:
                    return err_response(
                        "ERR_NO_DIFF",
                        "No writable FDL differences found between baseline and target NCD; nothing to save as a cheat code.",
                        extra={"skipped": diff_skipped},
                    )
                created_from_diff = True

            # Preserve explicit option_names before symbolic OpenCAFDMap resolution (for optional OCM export)
            orig_opt_names: list[str] = [
                str(p.get("option_name") or "").strip() if isinstance(p, dict) else ""
                for p in eff_save_patches
            ]

            # Resolve symbolic OpenCAFDMap function_name / option_name BEFORE PSdZ validation on trimmed CAFDs
            if ocm_store.available and eff_save_patches and ".caf." in eff_psdz_caf.lower():
                needs_sym_save = any(
                    isinstance(rp, dict)
                    and (
                        (bool(rp.get("function_name")) and (rp.get("start") is None or not (rp.get("did_hex") or rp.get("group") or rp.get("did"))))
                        or (bool(rp.get("option_name")) and not str(rp.get("value_hex") or "").strip())
                    )
                    for rp in eff_save_patches
                )
                if needs_sym_save:
                    ocm_struct_save = _get_ocm_caf_struct(eff_psdz_caf)
                    if ocm_struct_save is not None:
                        caf_struct_for_ocm = ocm_struct_save
                        eff_save_patches, save_ocm_resolutions, save_ocm_errs = ocm_store.resolve_symbolic_patches(
                            eff_psdz_caf,
                            eff_save_patches,
                            ocm_struct_save,
                            allow_unverified=True,
                            preserve_function_name=True,
                        )
                        if save_ocm_errs:
                            return err_response(
                                "ERR_AMBIGUOUS_PATCH",
                                "; ".join(save_ocm_errs),
                                extra={"opencafdmap_errors": save_ocm_errs, "caf_id": eff_psdz_caf},
                            )

            # Mode B: Validate & auto-enrich patches against real PSdZ CAFD + OpenCAFDMap untrimmed names
            psdz_validated = False
            if validate_with_psdz and eff_save_patches and ".caf." in eff_psdz_caf.lower():
                unique_dids: list[str] = []
                for rp in eff_save_patches:
                    if isinstance(rp, dict):
                        raw_dn_s = str(rp.get("did_hex") or rp.get("group") or rp.get("did") or "").strip()
                        dn = _normalize_cs_did_hex(raw_dn_s) or raw_dn_s
                        if dn and dn not in unique_dids:
                            unique_dids.append(dn)
                caf_by_did: dict[str, dict[str, Any]] = {}
                for dn in unique_dids:
                    insp = esys_java.call("inspect_caf", {"target": eff_psdz_caf, "did_filter": dn.removeprefix("0x")}, timeout_s=60.0)
                    if not insp.get("ok"):
                        return err_response(
                            "ERR_CAFD_VALIDATION_FAILED",
                            f"PSdZ inspect_caf failed for '{eff_psdz_caf}' DID {dn}: {insp.get('error')}",
                        )
                    if ocm_store.available:
                        ocm_store.enrich_caf_payload(eff_psdz_caf, insp)
                    insp_ml = str(insp.get("memory_layout") or "").strip()
                    for dg in insp.get("datagroups") or []:
                        dg_rec = dict(dg)
                        if insp_ml and not dg_rec.get("memory_layout"):
                            dg_rec["memory_layout"] = insp_ml
                        raw_gd = str(dg_rec.get("did_hex") or "").strip()
                        gd = _normalize_cs_did_hex(raw_gd)
                        if gd:
                            caf_by_did[gd.upper()] = dg_rec
                        elif raw_gd and str(dg_rec.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP":
                            caf_by_did[raw_gd.upper()] = dg_rec
                if caf_by_did:
                    caf_struct_for_ocm = {"caf_id": eff_psdz_caf, "datagroups": list(caf_by_did.values())}
                enriched_patches, val_errs = validate_and_enrich_patches_with_caf(eff_save_patches, caf_by_did)
                if val_errs:
                    return err_response(
                        "ERR_CAFD_VALIDATION_FAILED",
                        "Cheatsheet validation against PSdZ CAFD failed: " + "; ".join(val_errs),
                        extra={"validation_errors": val_errs},
                    )
                eff_save_patches = enriched_patches
                psdz_validated = True

            # Optional: derive [UNDO] before-values for manual patches if a baseline NCD or FA was provided
            want_undo = (created_from_diff if generate_undo_cheatsheet is None else bool(generate_undo_cheatsheet))
            if want_undo and not undo_patches and (ncd_file_path or fa_xml_path) and ".caf." in eff_psdz_caf.lower():
                fn_name_by_coord: dict[tuple[str, int, int, str], str] = {}
                for sp in eff_save_patches:
                    if isinstance(sp, dict) and sp.get("start") is not None and sp.get("did_hex"):
                        s_fn = str(sp.get("function_name") or "").strip()
                        if s_fn and not _ocm_is_trimmed_name(s_fn):
                            s_did = _ocm_norm_did(sp["did_hex"])
                            s_st = int(sp["start"])
                            raw_s_en = sp.get("end")
                            s_en = int(raw_s_en) if raw_s_en is not None else s_st
                            s_mk = _ocm_norm_mask_bin(sp.get("mask"), sp.get("mask_bin"))
                            fn_name_by_coord[(s_did, s_st, s_en, s_mk)] = s_fn
                tmp_probe_ncd = cfg.paths.exports_dir / f"_probe_undo_{unique_tag()}.ncd"
                tmp_probe_ncd.parent.mkdir(parents=True, exist_ok=True)
                try:
                    probe_req: dict[str, Any] = {
                        "caf": eff_psdz_caf,
                        "patches": [dict(p, allow_trimmed_coord_fallback=True) for p in eff_save_patches],
                        "out_ncd_file": str(tmp_probe_ncd),
                        "require_signed": False,
                    }
                    if ncd_file_path:
                        probe_req["ncd_file"] = ncd_file_path
                    if fa_xml_path:
                        probe_req["fa_file"] = fa_xml_path
                    probe_res = esys_java.call("patch_ncd", probe_req, timeout_s=120.0)
                    if not probe_res.get("ok") and (
                        probe_res.get("fallback_command") == "patch_fdl"
                        or any(
                            kw in str(probe_res.get("error") or "")
                            for kw in ("Coding 2/3", "ML_WORD", "Word-layout CAF", "use patch_fdl", "advanced-coding")
                        )
                    ):
                        probe_res = esys_java.call("patch_fdl", probe_req, timeout_s=120.0)
                    if not probe_res.get("ok"):
                        if generate_undo_cheatsheet is True:
                            return err_response(
                                "ERR_UNDO_GENERATION_FAILED",
                                f"Requested generate_undo_cheatsheet=True failed while deriving before-values: {probe_res.get('error') or 'patch_ncd probe failed'}",
                                extra={"probe_result": probe_res},
                            )
                    if probe_res.get("ok"):
                        for idx_ap, ap in enumerate(probe_res.get("applied_patches") or []):
                            b_hex = str(ap.get("before_hex") or "").strip().upper()
                            if b_hex:
                                src_p = (
                                    eff_save_patches[idx_ap]
                                    if idx_ap < len(eff_save_patches) and isinstance(eff_save_patches[idx_ap], dict)
                                    else {}
                                )
                                up: dict[str, Any] = {
                                    "did_hex": ap.get("did_hex") or src_p.get("did_hex"),
                                    "start": ap.get("start") if ap.get("start") is not None else src_p.get("start"),
                                    "end": ap.get("end") if ap.get("end") is not None else src_p.get("end"),
                                    "value_hex": b_hex,
                                }
                                eff_mask = ap.get("mask_bin") or ap.get("mask") or ap.get("mask_hex") or src_p.get("mask") or src_p.get("mask_bin")
                                if eff_mask:
                                    up["mask"] = eff_mask
                                if src_p.get("memory_layout"):
                                    up["memory_layout"] = src_p["memory_layout"]
                                fn_n = str(ap.get("function") or ap.get("function_name") or "").strip()
                                if _ocm_is_trimmed_name(fn_n) and src_p.get("function_name") and not _ocm_is_trimmed_name(src_p.get("function_name")):
                                    fn_n = str(src_p["function_name"]).strip()
                                if _ocm_is_trimmed_name(fn_n) and up.get("did_hex") and up.get("start") is not None:
                                    u_st = int(up["start"])
                                    raw_u_en = up.get("end")
                                    u_en = int(raw_u_en) if raw_u_en is not None else u_st
                                    k_u = (
                                        _ocm_norm_did(up["did_hex"]),
                                        u_st,
                                        u_en,
                                        _ocm_norm_mask_bin(eff_mask, None),
                                    )
                                    fn_n = fn_name_by_coord.get(k_u, "")
                                if fn_n and not _ocm_is_trimmed_name(fn_n):
                                    up["function_name"] = fn_n
                                undo_patches.append(up)
                finally:
                    tmp_probe_ncd.unlink(missing_ok=True)

            eff_author = (cheatsheet_author or "").strip() or "AI-Bridge"
            try:
                saved = cs_catalog.save_entry(
                    caf_id=caf_id,
                    description=cheatsheet_description,
                    patches=eff_save_patches,
                    ecu_name=cheatsheet_ecu,
                    series=cheatsheet_series,
                    author=eff_author,
                    filename=cheatsheet_file,
                    overwrite=cheatsheet_overwrite,
                    mode=cheatsheet_mode,
                )
            except FileExistsError as exc:
                return err_response("ERR_ALREADY_EXISTS", str(exc))
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))

            saved["created_from_diff"] = created_from_diff
            saved["psdz_validated"] = psdz_validated
            if save_ocm_resolutions:
                saved["opencafdmap_resolutions"] = save_ocm_resolutions
            if diff_skipped:
                saved["diff_skipped"] = diff_skipped

            if want_undo and undo_patches:
                undo_desc = f"[UNDO] {cheatsheet_description.strip()}"
                cs_mode_norm = (cheatsheet_mode or "").strip().lower()
                undo_mode = "overwrite_entry" if (cheatsheet_overwrite or cs_mode_norm in ("overwrite_entry", "overwrite_file")) else "append"
                try:
                    undo_saved = cs_catalog.save_entry(
                        caf_id=caf_id,
                        description=undo_desc,
                        patches=undo_patches,
                        ecu_name=cheatsheet_ecu,
                        series=cheatsheet_series,
                        author=eff_author,
                        filename=cheatsheet_file,
                        overwrite=(undo_mode == "overwrite_entry"),
                        mode=undo_mode,
                    )
                    saved["undo_cheat_id"] = undo_saved["cheat_id"]
                    saved["undo_entry"] = undo_saved["entry"]
                except (FileExistsError, ValueError) as undo_exc:
                    saved.setdefault("warnings", []).append(
                        f"Undo cheat code '{undo_desc}' could not be saved ({type(undo_exc).__name__}: {undo_exc}); primary cheatsheet was saved."
                    )

            # Optionally persist newly discovered parameter/option names into OpenCAFDMap `names/my_names.tsv`
            if also_save_ocm_names and ocm_store.available:
                ocm_export_rows: list[dict[str, Any]] = []
                base_comment = (ocm_name_comment or "").strip() or f"Cheatsheet ({cheatsheet_file}): {cheatsheet_description.strip()}"
                m_ver_exp = re.search(r"\.caf\.(\d+_\d+_\d+)", eff_psdz_caf or caf_id, re.IGNORECASE)
                ver_scope_exp = m_ver_exp.group(1) if (ocm_name_verified and m_ver_exp) else ""
                for idx_p, sp in enumerate(eff_save_patches):
                    if not isinstance(sp, dict) or sp.get("start") is None or not sp.get("did_hex"):
                        continue
                    s_fn = str(sp.get("function_name") or "").strip()
                    if s_fn and not _ocm_is_trimmed_name(s_fn):
                        ocm_export_rows.append({
                            "did_hex": sp["did_hex"],
                            "start": sp["start"],
                            "end": sp.get("end", sp["start"]),
                            "mask": sp.get("mask") or sp.get("mask_bin") or "11111111b",
                            "name": s_fn,
                            "comment": base_comment,
                            "verified": bool(ocm_name_verified),
                            **({"versions": ver_scope_exp} if ver_scope_exp else {}),
                        })
                    s_opt = str(sp.get("option_name") or "").strip() or (orig_opt_names[idx_p] if idx_p < len(orig_opt_names) else "")
                    s_vh = str(sp.get("value_hex") or "").strip()
                    if s_opt and s_vh and not _ocm_is_trimmed_opt(s_opt):
                        ocm_export_rows.append({
                            "did_hex": sp["did_hex"],
                            "start": sp["start"],
                            "end": sp.get("end", sp["start"]),
                            "mask": sp.get("mask") or sp.get("mask_bin") or "11111111b",
                            "value_hex": s_vh,
                            "name": s_opt,
                            "comment": base_comment,
                            "verified": bool(ocm_name_verified),
                            **({"versions": ver_scope_exp} if ver_scope_exp else {}),
                        })
                if ocm_export_rows:
                    try:
                        ocm_exp = ocm_store.save_custom_names(
                            eff_psdz_caf or caf_id,
                            ocm_export_rows,
                            caf_structure=caf_struct_for_ocm,
                            force_override_verified=False,
                        )
                        saved["ocm_names_saved"] = ocm_exp.get("saved", [])
                        if ocm_exp.get("skipped_verified_conflicts"):
                            saved["ocm_names_skipped_verified"] = ocm_exp["skipped_verified_conflicts"]
                    except ValueError as exc:
                        saved.setdefault("warnings", []).append(f"OpenCAFDMap name export skipped: {exc}")

            # Refresh OpenCAFDMap cache so bidirectional XML cheat-sheet fallback & my_names.tsv are live immediately
            if ocm_store.available:
                ocm_store.reload(eff_psdz_caf or caf_id)

            try:
                safety.write_audit(
                    "esys_cheatsheet_save",
                    {
                        "cheat_id": saved.get("cheat_id"),
                        "undo_cheat_id": saved.get("undo_cheat_id"),
                        "file": saved.get("file"),
                        "caf_id": caf_id,
                        "created_from_diff": created_from_diff,
                        "psdz_validated": psdz_validated,
                        "ocm_names_saved_count": len(saved.get("ocm_names_saved") or []),
                        "ok": True,
                    },
                )
            except OSError as audit_exc:
                saved["audit_warning"] = f"Audit log write failed (cheatsheet entry saved): {audit_exc}"
            return _json(saved)
        if delete_cheat_id and delete_cheat_id.strip():
            try:
                deleted = cs_catalog.delete_entry(delete_cheat_id.strip())
            except KeyError as exc:
                return err_response("ERR_NOT_FOUND", str(exc))
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if ocm_store.available:
                ocm_store.reload()
            try:
                safety.write_audit("esys_cheatsheet_delete", {"cheat_id": delete_cheat_id.strip(), "ok": True})
            except OSError as audit_exc:
                deleted["audit_warning"] = f"Audit log write failed (cheatsheet entry deleted): {audit_exc}"
            return _json(deleted)
        has_apply_targets = bool((cheat_id and cheat_id.strip()) or (cheat_ids and any(str(c).strip() for c in cheat_ids)) or patches or preset)
        if (
            list_cheatsheets
            or (search_cheatsheets and search_cheatsheets.strip())
            or (
                (
                    (cheatsheet_series and cheatsheet_series.strip())
                    or (cheatsheet_author and cheatsheet_author.strip())
                    or (cheatsheet_ecu and cheatsheet_ecu.strip())
                )
                and not has_apply_targets
            )
        ):
            has_cs_filter = bool(search_cheatsheets or caf_id or cheatsheet_series or cheatsheet_ecu or cheatsheet_author)
            return _bounded(
                cs_catalog.search(
                    query=search_cheatsheets,
                    caf_id=caf_id,
                    series=cheatsheet_series,
                    ecu=cheatsheet_ecu,
                    author=cheatsheet_author,
                    limit=60,
                    include_files=not has_cs_filter,
                    include_patches=True,
                ),
                prefix="cheatsheets_search",
            )
        if list_presets:
            cs_summary = cs_catalog.search(limit=1)
            return _json({
                "ok": True,
                "count": len(F48_CODING_PRESETS),
                "presets": F48_CODING_PRESETS,
                "cheatsheets_dir": cs_summary["cheatsheets_dir"],
                "cheatsheets_files": cs_summary["files"],
                "cheatsheets_total_entries": cs_summary["total_entries"],
            })

        eff_patches = list(patches or [])
        preset_info = None
        if preset:
            p_key = preset.strip().lower()
            preset_info = F48_CODING_PRESETS.get(p_key)
            if not preset_info:
                return err_response("ERR_INVALID_INPUT", f"Unknown coding preset '{preset}'. Available: {sorted(F48_CODING_PRESETS)}")
            eff_patches = list(preset_info["patches"]) + eff_patches

        req_cheat_ids: list[str] = []
        if cheat_id and cheat_id.strip():
            req_cheat_ids.append(cheat_id.strip())
        for cid_item in (cheat_ids or []):
            s_cid = str(cid_item or "").strip()
            if s_cid and s_cid not in req_cheat_ids:
                req_cheat_ids.append(s_cid)

        cheat_entries = []
        if req_cheat_ids:
            for cid_item in req_cheat_ids:
                ce = cs_catalog.get(cid_item)
                if ce is None:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Unknown cheat_id '{cid_item}'. Call esys_fdl_patch_ncd(list_cheatsheets=True) or search_cheatsheets='...' to browse loaded XML cheat sheets in {cfg.paths.cheatsheets_dir}.",
                    )
                if not caf_id:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"caf_id is required when applying cheat_id '{ce.cheat_id}' (expected CAFD prefix {ce.cafd_id}, e.g. 'cafd_{ce.cafd_id.lower()}.caf.xxx_xxx_xxx').",
                    )
                if ce.incomplete:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Cheat code '{ce.cheat_id}' is marked incomplete ({ce.skipped_functions} skipped/invalid <function> element(s)) and cannot be applied automatically.",
                    )
                caf_mismatch = verify_cheatsheet_cafd_match(ce, caf_id)
                if caf_mismatch:
                    return err_response("ERR_CAFD_MISMATCH", caf_mismatch)
                cheat_entries.append(ce)
            merged_cs_patches, cs_conflicts = merge_cheatsheet_entries(cheat_entries)
            if cs_conflicts:
                return err_response(
                    "ERR_CHEATSHEET_CONFLICT",
                    f"Selected cheat codes conflict on {len(cs_conflicts)} overlapping byte/bit target(s); resolve the conflicting selection before applying.",
                    extra={"conflicts": cs_conflicts, "selected_cheat_ids": [e.cheat_id for e in cheat_entries]},
                )
            eff_patches = merged_cs_patches + eff_patches

        if not caf_id:
            return err_response("ERR_INVALID_INPUT", "caf_id is required (pass exact CAFD from SVT, e.g. 'cafd_000017be.caf.062_010_112').")
        caf_id = _normalize_versioned_caf_id(caf_id)
        if not eff_patches:
            return err_response("ERR_INVALID_INPUT", "Provide `patches` list, `preset`, `cheat_id`, or `cheat_ids` (or pass list_presets=True / list_cheatsheets=True).")
        if not ncd_file_path and not fa_xml_path:
            return err_response("ERR_INVALID_INPUT", "Provide base `ncd_file_path` (from live backup) OR `fa_xml_path` (to generate factory base NCD).")

        # Auto-resolve symbolic function_name / option_name on trimmed CAFDs via OpenCAFDMap (fail-closed on ambiguity)
        ocm_resolutions: list[dict[str, Any]] = []
        ocm_caf_struct: dict[str, Any] | None = None
        needs_symbolic_ocm = any(
            isinstance(rp, dict)
            and (
                (bool(rp.get("function_name")) and (rp.get("start") is None or not (rp.get("did_hex") or rp.get("group") or rp.get("did"))))
                or (bool(rp.get("option_name")) and not str(rp.get("value_hex") or "").strip())
            )
            for rp in eff_patches
        )
        if ocm_store.available:
            ocm_caf_struct = _get_ocm_caf_struct(caf_id)
            if needs_symbolic_ocm and ocm_caf_struct is not None:
                eff_patches, ocm_resolutions, ocm_errs = ocm_store.resolve_symbolic_patches(caf_id, eff_patches, ocm_caf_struct)
                if ocm_errs:
                    return err_response(
                        "ERR_AMBIGUOUS_PATCH",
                        "; ".join(ocm_errs),
                        extra={"opencafdmap_errors": ocm_errs, "caf_id": caf_id},
                    )

        if preview_only:
            out_path = str(cfg.paths.exports_dir / f"_preview_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
        elif out_ncd_file:
            try:
                out_path = str(_resolve_safe_export_path(out_ncd_file, cfg.paths.exports_dir, allowed_exts={".ncd"}))
            except ValueError as ve:
                return err_response("ERR_INVALID_INPUT", str(ve))
        else:
            esys_out_name = (
                format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
                or (
                    format_esys_ncd_filename(Path(ncd_file_path).name, btld=btld, tag=unique_tag())
                    if ncd_file_path
                    else None
                )
            )
            out_path = str(
                cfg.paths.exports_dir
                / (esys_out_name or f"patched_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            )
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        req: dict[str, Any] = {
            "caf": caf_id,
            "patches": eff_patches,
            "out_ncd_file": out_path,
        }
        if ncd_file_path:
            req["ncd_file"] = ncd_file_path
        if fa_xml_path:
            req["fa_file"] = fa_xml_path
        if fa_xml_for_cps:
            req["fa_file_for_cps"] = fa_xml_for_cps
        elif fa_xml_path:
            req["fa_file_for_cps"] = fa_xml_path
            # Implicit FA-derived CPS refresh must not fail ~91% of ECE/RoW Coding 2/3 BMWs whose
            # non-NHTSA VIN check digit is rejected by PSdZ Header.setVIN (existing NCD keeps its authentic CPS).
            req["require_cps_update"] = False
        if btld:
            req["btld"] = btld
        if svt_xml_path:
            req["svt_file"] = svt_xml_path
        if require_signed is not None:
            req["require_signed"] = bool(require_signed)
        elif preview_only:
            req["require_signed"] = False

        m = (mode or "auto").strip().lower()
        if m not in ("auto", "coding1", "fdl_xml"):
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: 'auto', 'coding1', 'fdl_xml'.")
        try:
            if m == "fdl_xml":
                res = esys_java.call("patch_fdl", req, timeout_s=120.0)
            else:
                res = esys_java.call("patch_ncd", req, timeout_s=120.0)
                if m == "auto" and not res.get("ok") and (
                    res.get("fallback_command") == "patch_fdl"
                    or any(
                        kw in str(res.get("error") or "")
                        for kw in ("Coding 2/3", "ML_WORD", "Word-layout CAF", "use patch_fdl", "advanced-coding")
                    )
                ):
                    res = esys_java.call("patch_fdl", req, timeout_s=120.0)
                    res["fallback_from"] = "patch_ncd"
        finally:
            if preview_only:
                Path(out_path).unlink(missing_ok=True)

        if not preview_only and not out_ncd_file and res.get("ok"):
            cur_out = Path(str(res.get("out_ncd_file") or out_path))
            if cur_out.is_file() and not is_valid_esys_ncd_filename(cur_out.name):
                resolved_esys_name = format_esys_ncd_filename(
                    str(res.get("caf") or caf_id),
                    btld=str(res.get("btld") or btld or ""),
                    tag=unique_tag(),
                )
                if resolved_esys_name:
                    new_out = cur_out.parent / resolved_esys_name
                    try:
                        cur_out.replace(new_out)
                        out_path = str(new_out)
                        res["out_ncd_file"] = out_path
                    except OSError:
                        pass

        if ocm_resolutions:
            res["opencafdmap_resolutions"] = ocm_resolutions
        if ocm_store.available and res.get("ok") and isinstance(res.get("applied_patches"), list) and res["applied_patches"]:
            # Enrich applied_patches with OpenCAFDMap human-readable names & option labels
            ocm_store.enrich_diff_result(caf_id, {"ok": True, "diffs": res["applied_patches"]}, caf_structure=ocm_caf_struct)
            for ap in res["applied_patches"]:
                if isinstance(ap, dict) and ap.get("name") and (not ap.get("function") or str(ap.get("function")).strip() == "."):
                    ap["function"] = ap["name"]
        if preview_only:
            res["preview_only"] = True
            res["out_ncd_file"] = None
            review_rows = []
            for ap in res.get("applied_patches") or []:
                b_hex = str(ap.get("before_hex") or "").upper()
                a_hex = str(ap.get("after_hex") or "").upper()
                r_row: dict[str, Any] = {
                    "did_hex": ap.get("did_hex"),
                    "start": ap.get("start"),
                    "end": ap.get("end"),
                    "mask": ap.get("mask_bin") or ap.get("mask") or ap.get("mask_hex"),
                    "function": ap.get("function") or ap.get("function_name") or ap.get("name"),
                    "before_hex": b_hex,
                    "before_option": ap.get("before_option"),
                    "after_hex": a_hex,
                    "after_option": ap.get("after_option"),
                    "changed": b_hex != a_hex,
                }
                if ap.get("name_source"):
                    r_row["name_source"] = ap["name_source"]
                    r_row["name_verified"] = ap.get("name_verified")
                review_rows.append(r_row)
            res["review_changes"] = review_rows
        if preset_info:
            res["preset_used"] = preset.strip().lower()
            res["preset_meta"] = {"ecu": preset_info["ecu"], "diag_hex": preset_info["diag_hex"], "description": preset_info["description"]}
            if not res.get("ok") and preset_info.get("requires_untrimmed_cafd") and "not found" in str(res.get("error") or "").lower():
                res["trimmed_cafd_hint"] = (
                    "Preset uses symbolic FDL names which require an untrimmed CAFD. Installed PSdZData 4.62.12 CAFDs are trimmed "
                    "(dotted '.' placeholder names); inspect the CAFD via esys_cafd_inspect_search and pass explicit "
                    "did_hex + start + end + mask + value_hex patches (or an E-Sys XML cheatsheet with hex values) instead."
                )
        if cheat_entries:
            res["cheatsheets_used"] = [e.cheat_id for e in cheat_entries]
            res["cheatsheet_used"] = cheat_entries[0].cheat_id
            res["cheatsheet_meta"] = (
                cheat_entries[0].to_summary_dict(include_patches=False)
                if len(cheat_entries) == 1
                else [e.to_summary_dict(include_patches=False) for e in cheat_entries]
            )
            if not res.get("ok") and any(not e.trimmed_cafd_ready for e in cheat_entries) and "not found" in str(res.get("error") or "").lower():
                res["trimmed_cafd_hint"] = (
                    "One or more selected XML cheatsheet entries use symbolic option names (e.g. 'aktiv'/'nicht_aktiv') which require an untrimmed CAFD. "
                    "Replace the option name with raw hex (e.g. '01'/'00' or 'werte=01') in the XML or pass explicit value_hex patches."
                )
        safety.write_audit(
            "esys_fdl_patch_ncd",
            {
                "caf_id": caf_id,
                "mode": m,
                "preset": preset,
                "cheat_id": cheat_id,
                "cheat_ids": req_cheat_ids,
                "preview_only": preview_only,
                "out_ncd_file": None if preview_only else out_path,
                "ok": res.get("ok"),
            },
        )
        return _bounded(res, prefix="patch_ncd")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def esys_diff_compare(
        mode: str,
        caf_id: str = "",
        ncd_file_a: str = "",
        ncd_file_b: str = "",
        fa_file_a: str = "",
        fa_file_b: str = "",
        svt_file_a: str = "",
        svt_file_b: str = "",
        tal_file: str = "",
        did_filter: str = "",
    ) -> str:
        """Unified offline PSdZ semantic comparison & inspection engine: `ncd_vs_ncd`, `ncd_vs_fa`, `fa_vs_fa` (with English/German SALAPA decode), `svt_vs_svt` (grouped by process class + removed ECUs), or `inspect_tal` (full per-ECU action & DME 0x12 safety breakdown)."""
        m = mode.strip().lower()
        if m in ("ncd_vs_ncd", "ncd_vs_fa"):
            if not caf_id or not ncd_file_a:
                return err_response("ERR_INVALID_INPUT", f"caf_id and ncd_file_a are required for mode='{m}'")
            eff_caf_d, caf_d_meta = _resolve_short_caf_id(caf_id)
            p: dict[str, Any] = {"caf": eff_caf_d, "ncd_file_a": ncd_file_a}
            if m == "ncd_vs_ncd":
                if not ncd_file_b:
                    return err_response("ERR_INVALID_INPUT", "ncd_file_b is required for mode='ncd_vs_ncd'")
                p["ncd_file_b"] = ncd_file_b
            else:
                fb = fa_file_b or fa_file_a
                if not fb:
                    return err_response("ERR_INVALID_INPUT", "fa_file_b (or fa_file_a) is required for mode='ncd_vs_fa'")
                p["fa_file_b"] = fb
            if did_filter:
                p["did_filter"] = did_filter
            diff_res = esys_java.call("diff_ncd", p)
            if caf_d_meta and isinstance(diff_res, dict):
                diff_res.update(caf_d_meta)
            if ocm_store.available and diff_res.get("ok") and diff_res.get("diffs"):
                caf_struct = None
                try:
                    insp_d = esys_java.call("inspect_caf", {"target": eff_caf_d, **({"did_filter": did_filter} if did_filter else {})}, timeout_s=60.0)
                    if insp_d.get("ok"):
                        caf_struct = insp_d
                except Exception:
                    caf_struct = None
                ocm_store.enrich_diff_result(eff_caf_d, diff_res, caf_structure=caf_struct)
            return _bounded(diff_res, prefix="diff_ncd")

        if m == "fa_vs_fa":
            if not (fa_file_a or "").strip() or not (fa_file_b or "").strip():
                return err_response("ERR_INVALID_INPUT", "Both fa_file_a and fa_file_b are required for mode='fa_vs_fa'")
            p = {"fa_file": fa_file_a, "fa_file_b": fa_file_b}
            fa_res = esys_java.call("decode_fa_fp", p)
            if fa_res.get("ok") and "fa_diff" not in fa_res:
                return err_response("ERR_DIFF_INCOMPLETE", "Worker returned without fa_diff for mode='fa_vs_fa'", extra=fa_res)
            if fa_res.get("ok") and (fa_res.get("fp_error") or fa_res.get("fp_error_b")):
                fa_res["ok"] = False
                fa_res["error_code"] = "ERR_INVALID_FA"
                fa_res["error"] = str(fa_res.get("fp_error_b") or fa_res.get("fp_error"))
            if ocm_store.available and isinstance(fa_res, dict):
                ocm_store.enrich_fa_decode(fa_res)
            return _bounded(fa_res, prefix="diff_fa")

        if m == "svt_vs_svt":
            if not svt_file_a or not svt_file_b:
                return err_response("ERR_INVALID_INPUT", "svt_file_a and svt_file_b are required for mode='svt_vs_svt'")
            return _bounded(esys_java.call("diff_svt", {"svt_file_a": svt_file_a, "svt_file_b": svt_file_b}), prefix="diff_svt")

        if m == "inspect_tal":
            if not tal_file:
                return err_response("ERR_INVALID_INPUT", "tal_file is required for mode='inspect_tal'")
            return _bounded(esys_java.call("inspect_tal", {"tal_file": tal_file}), prefix="inspect_tal")

        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: ncd_vs_ncd, ncd_vs_fa, fa_vs_fa, svt_vs_svt, inspect_tal.")

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def esys_kis_explorer(
        action: str,
        series: str = "",
        project: str = "",
        vehicle_info: str = "",
        istep_shipment: str = "",
        istep: str = "",
        fa_xml_path: str = "",
        svt_xml_path: str = "",
        diag_addrs: list[str] | None = None,
        limit: int = 100,
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
    ) -> str:
        """Universal BMW KIS & PSdZ Intelligence Explorer (all 23 installed Baureihenverbunde): offline `list_isteps`, `update_horizon`, `istep_swes`, `potential_cafds`, `potential_swes`, `check_missing_swes`, `decode_fa_fp`, `odx_inspect` (OdxDataAccess: VCM address, HV support ECUs, RSU/PSdZ/MGU protocol map), OR live read-only `live_ecu_health`."""
        act = action.strip().lower()
        if act == "odx_inspect":
            # Never inherit stale series from a different VIN or when explicit project/vehicle_info is provided (#608)
            ctx_series_odx = (
                ""
                if (project.strip() or vehicle_info.strip())
                else str(_fresh_vehicle_ctx(arbiter, vin=vin).get("series") or "")
            )
            eff_series = (
                series.strip()
                or _extract_series_from_fa(fa_xml_path)
                or ctx_series_odx
            )
            odx_p: dict[str, Any] = {}
            if project:
                odx_p["project"] = project
            if vehicle_info:
                odx_p["vehicle_info"] = vehicle_info
            if eff_series:
                odx_p["series"] = eff_series
            if istep or istep_shipment:
                odx_p["istep_hint"] = istep or istep_shipment
            if svt_xml_path:
                odx_p["svt_file"] = svt_xml_path
            return _bounded(esys_java.call("odx_inspect", odx_p, timeout_s=60.0), prefix="odx_inspect")

        if act == "decode_fa_fp":
            if not fa_xml_path:
                return err_response("ERR_INVALID_INPUT", "fa_xml_path is required for action='decode_fa_fp'")
            fa_fp_res = esys_java.call("decode_fa_fp", {"fa_file": fa_xml_path})
            if ocm_store.available and fa_fp_res.get("ok"):
                ocm_store.enrich_fa_decode(fa_fp_res)
            return _bounded(fa_fp_res, prefix="decode_fa_fp")

        if act == "live_ecu_health":
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_live_ecu_health",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call(
                    "live_ecu_health",
                    _build_psdz_live_params(
                        interface=interface,
                        enet_ip=eff_ip,
                        project=eff_proj,
                        vehicle_info=eff_vinfo,
                        vin=eff_vin,
                        omit_empty_vin=True,
                    ),
                    timeout_s=120.0,
                ),
            )
            return _bounded(res, prefix="live_ecu_health")

        valid_kis = {"list_isteps", "update_horizon", "istep_swes", "potential_cafds", "potential_swes", "check_missing_swes"}
        if act not in valid_kis:
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: {sorted(valid_kis | {'decode_fa_fp', 'odx_inspect', 'live_ecu_health'})}")

        if series.strip() and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,19}", series.strip()):
            return err_response("ERR_INVALID_INPUT", f"Invalid series '{series}': expected BMW series/project identifier (e.g. 'F048', 'G020', 'S15A').")
        norm_diag_addrs: list[str] | None = None
        if diag_addrs is not None:
            norm_diag_addrs = []
            for raw_addr in diag_addrs:
                n_addr = normalize_ecu_hex(str(raw_addr or ""))
                if not n_addr:
                    return err_response("ERR_INVALID_INPUT", f"Invalid ECU hex address in diag_addrs: {raw_addr!r}")
                norm_diag_addrs.append(f"0x{n_addr}")

        # Never inherit stale series from a different VIN or when explicit project/vehicle_info is provided (#608)
        ctx_series_kis = (
            ""
            if (project.strip() or vehicle_info.strip())
            else str(_fresh_vehicle_ctx(arbiter, vin=vin).get("series") or "")
        )
        eff_series = (
            series.strip()
            or _extract_series_from_fa(fa_xml_path)
            or ctx_series_kis
        )
        p: dict[str, Any] = {
            "action": act,
            "limit": max(1, min(int(limit), 500)),
        }
        if eff_series:
            p["series"] = eff_series
        if project:
            p["project"] = project
        if vehicle_info:
            p["vehicle_info"] = vehicle_info
        if istep_shipment:
            p["istep_shipment"] = istep_shipment
        if istep:
            p["istep"] = istep
        if fa_xml_path:
            p["fa_file"] = fa_xml_path
        if svt_xml_path:
            p["svt_file"] = svt_xml_path
        if norm_diag_addrs:
            p["diag_addrs"] = norm_diag_addrs
        return _bounded(esys_java.call("kis_lookup", p, timeout_s=120.0), prefix=f"kis_{act}")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_coding_execute(
        vin: str,
        fa_xml_path: str,
        svt_xml_path: str,
        ecu_diag_hex: str,
        svt_soll_xml_path: str = "",
        tal_xml_path: str = "",
        ncd_paths: list[str] | None = None,
        coding_type: str = "fa",
        allow_dme_flash: bool = False,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Execute VO (`coding_type='fa'`) or FDL (`coding_type='ncd'`) coding across ANY BMW series via official E-Sys 25.10 `-talexecution` with strict `cdDeploy`-only `TAL_FILTER`, DME 0x12/0x13 protection, and SHA-256 content-bound `plan_hash`."""
        ecu_norm = normalize_ecu_hex(ecu_diag_hex)
        if not ecu_norm:
            return err_response("ERR_INVALID_INPUT", f"ecu_diag_hex must be a valid 1-byte ECU diagnostic hex address (e.g. '0x40' or '63'); got {ecu_diag_hex!r}")
        ecu_diag_hex = f"0x{ecu_norm}"
        eff_type = "ncd" if ncd_paths else coding_type.lower().strip()
        if eff_type == "fdl":
            eff_type = "ncd"
        if eff_type not in ("fa", "shipment", "ncd"):
            return err_response("ERR_INVALID_INPUT", f"Unknown coding_type '{coding_type}'. Valid: 'fa', 'shipment', 'ncd'.")
        if eff_type == "ncd" and not ncd_paths:
            return err_response("ERR_INVALID_INPUT", "ncd_paths must be non-empty when coding_type='ncd'")
        if not Path(fa_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
        if not Path(svt_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
        if svt_soll_xml_path and not Path(svt_soll_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_soll_xml_path not found: {svt_soll_xml_path}")
        if tal_xml_path and not Path(tal_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"tal_xml_path not found: {tal_xml_path}")
        for np in ncd_paths or []:
            if not Path(np).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"ncd file not found: {np}")

        eff_svt_soll = svt_soll_xml_path or svt_xml_path
        if ncd_paths:
            ncd_err = _validate_ncd_files_for_ecu(
                list(ncd_paths),
                ecu_norm,
                [Path(svt_xml_path), Path(eff_svt_soll)],
                require_svt_cafds=True,
            )
            if ncd_err:
                ncd_err_code = "ERR_INVALID_NCD_FILENAME" if "no identifiable CAFD" in ncd_err else "ERR_NCD_ECU_MISMATCH"
                return err_response(ncd_err_code, ncd_err, extra={"blocked_by_safety": True, "ecu_diag_hex": ecu_diag_hex})
        fa_coding_vin = extract_fa_xml_vin(Path(fa_xml_path))
        if fa_coding_vin and vin and is_valid_vin(vin) and fa_coding_vin != vin.strip().upper():
            return err_response(
                "ERR_VIN_MISMATCH",
                f"FA XML vinLong '{fa_coding_vin}' does NOT match requested vehicle VIN '{vin.strip().upper()}'.",
                extra={"blocked_by_safety": True, "fa_xml_vin": fa_coding_vin, "target_vin": vin.strip().upper()},
            )

        def _check_coding_vin_binding(
            target_v: str,
            *,
            resolved_label: str = "requested",
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
            svt_soll_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            eff_fa_chk = fa_path_override or fa_xml_path
            eff_svt_chk = svt_path_override or svt_xml_path
            eff_svt_soll_chk = svt_soll_path_override or svt_soll_xml_path
            svt_list: list[Path | str] = [eff_svt_chk]
            if eff_svt_soll_chk and Path(eff_svt_soll_chk).resolve() != Path(eff_svt_chk).resolve():
                svt_list.append(eff_svt_soll_chk)
            _, err_d = validate_fa_svt_vin_binding(
                eff_fa_chk, svt_list, target_v, resolved_label=resolved_label, op_label="coding", require_fa_vin=True
            )
            return err_d

        early_coding_vin_err = _check_coding_vin_binding(vin, resolved_label="requested")
        if early_coding_vin_err is not None:
            return _json(early_coding_vin_err)

        def _check_coding_fa_vin(
            ctx: ResolvedExecutionContext,
            *,
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
            svt_soll_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            return _check_coding_vin_binding(
                ctx.vin,
                resolved_label="verified target",
                fa_path_override=fa_path_override,
                svt_path_override=svt_path_override,
                svt_soll_path_override=svt_soll_path_override,
            )

        def _build_coding_configs(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            verified_snapshots: dict[str, str] | None = None,
            verified_snapshot_lists: dict[str, list[str]] | None = None,
        ) -> tuple[Path, Path, Path, str, list[dict[str, str]], list[str], str | None]:
            snaps = verified_snapshots or {}
            snap_lists = verified_snapshot_lists or {}
            eff_fa_c = snaps.get("fa_xml", fa_xml_path)
            eff_svt_ist_c = snaps.get("svt_xml", svt_xml_path)
            eff_svt_soll_c = snaps.get("svt_soll_xml", eff_svt_ist_c if not svt_soll_xml_path else eff_svt_soll)
            eff_tal_c = snaps.get("tal_xml", tal_xml_path) if tal_xml_path else ""
            raw_ncds_c = snap_lists.get("ncds", ncd_paths)
            staged_ncds: list[dict[str, str]] = []
            ncd_stage_warnings: list[str] = []
            eff_ncds_c = raw_ncds_c
            if eff_type == "ncd" and raw_ncds_c:
                eff_ncds_c, staged_ncds, ncd_stage_warnings, stage_err = _stage_ncd_files_for_esys(
                    list(raw_ncds_c),
                    ecu_norm,
                    [Path(eff_svt_soll_c), Path(eff_svt_ist_c)],
                    stage_root=cfg.paths.exports_dir / f"esys_ncd_stage_{unique_tag()}",
                    inside_snapshot_dir=bool(verified_snapshot_lists and "ncds" in snap_lists),
                )
                if stage_err:
                    return Path(), Path(), Path(), "", staged_ncds, ncd_stage_warnings, stage_err
            f_xml = esys_cli.build_tal_filter_xml(include_ecus_hex=[ecu_diag_hex], coding_only=True)
            t_target = eff_tal_c or str(cfg.paths.exports_dir / f"TAL_cdDeploy_{safe_filename_slug(ecu_diag_hex)}_{unique_tag()}.xml")
            # Per BMW PSdZ CdDeployGenerator, TAL_FILTER cdDeploy='mustBeTreated' generates the cdDeploy TALLine
            # even when SVT_IST == SVT_SOLL (in-place VO/FDL coding without SWFL flash); pass svt_soll_xml_path if CAFD version changes.
            tc_cfg = esys_cli.write_tal_calculation_config(
                svt_ist_path=eff_svt_ist_c, svt_soll_path=eff_svt_soll_c, generated_tal_path=t_target,
                tal_filter_path=f_xml, include_connection=not use_server,
                project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip, vin=ctx.vin,
                require_explicit_target=explicit_target,
            )
            ex_cfg = esys_cli.write_tal_execution_config(
                tal_path=t_target, fa_path=eff_fa_c, svt_path=eff_svt_soll_c, vin=ctx.vin,
                tal_filter_path=f_xml, coding_type=eff_type, ncd_list=eff_ncds_c,
                include_connection=not use_server, project=ctx.project, vehicle_info=ctx.vehicle_info,
                interface=ctx.interface, enet_ip=ctx.enet_ip, require_explicit_target=explicit_target,
            )
            return f_xml, tc_cfg, ex_cfg, t_target, staged_ncds, ncd_stage_warnings, None

        def _coding_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            fa_err = _check_coding_fa_vin(ctx)
            if fa_err is not None:
                return fa_err
            try:
                f_xml, tc_cfg, ex_cfg, _, staged_ncds, ncd_warnings, stage_err = _build_coding_configs(
                    ctx,
                    explicit_target=bool(getattr(pf, "passed", False)),
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            calc_res = (
                esys_cli.run_batch(
                    ["-talcalculation", str(tc_cfg)],
                    use_server=use_server,
                    dry_run=True,
                    log_prefix=f"talcalc_cd_{ecu_diag_hex}",
                    mutating=False,
                )
                if not tal_xml_path
                else {"ok": True, "skipped": True, "tal": tal_xml_path}
            )
            exec_res = esys_cli.run_batch(["-talexecution", str(ex_cfg)], use_server=use_server, dry_run=True, log_prefix=f"coding_{ecu_diag_hex}")
            out_dry: dict[str, Any] = {
                "ok": bool(calc_res.get("ok")) and bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_calc_config": str(tc_cfg),
                "tal_exec_config": str(ex_cfg),
                "tal_calculation": calc_res,
                "execution": exec_res,
            }
            if staged_ncds:
                out_dry["staged_ncd_files"] = staged_ncds
            if ncd_warnings:
                out_dry["ncd_filename_warnings"] = ncd_warnings
            return out_dry

        # Extract exact target CAFD ID(s) + full version when known for version-exact Golden Backup verification (#70, P1-05)!
        coding_target_cafds_set: set[str] = set()
        unresolved_ncd_present = False
        if ncd_paths:
            for raw_np in ncd_paths:
                np_p = Path(raw_np)
                file_cafds: set[str] = set()
                cid_n, ver_n = extract_cafd_id_and_version(np_p.name)
                if cid_n:
                    file_cafds.add(f"{cid_n}.{ver_n}" if ver_n else cid_n)
                for mc in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", np_p.name, re.IGNORECASE):
                    c_low = mc.group(1).lower()
                    if not any(x == c_low or x.startswith(f"{c_low}.") for x in file_cafds):
                        file_cafds.add(c_low)
                if np_p.is_file() and (not file_cafds or all("." not in x for x in file_cafds)):
                    try:
                        raw_head_c = _read_ncd_bytes_for_id(np_p)
                        hdr_sgbm = _extract_ncd_cafd_sgbmid_from_bytes(raw_head_c)
                        if hdr_sgbm:
                            hdr_cid = hdr_sgbm[0].lower()
                            hdr_ver = f"{hdr_sgbm[1]:03d}_{hdr_sgbm[2]:03d}_{hdr_sgbm[3]:03d}"
                            # Authentic header SGBMID supersedes unversioned filename guesses (e.g. date prefix 20260401)
                            file_cafds = {f"{hdr_cid}.{hdr_ver}"}
                        elif not file_cafds:
                            hint_cid, hint_ver = extract_cafd_id_and_version(_decode_ncd_header_text(raw_head_c))
                            if hint_cid:
                                file_cafds.add(f"{hint_cid}.{hint_ver}" if hint_ver else hint_cid)
                    except OSError:
                        pass
                if file_cafds:
                    coding_target_cafds_set.update(file_cafds)
                else:
                    unresolved_ncd_present = True
        if not coding_target_cafds_set or unresolved_ncd_present:
            # Check SVT_ist FIRST so VO coding with CAFD supersession (SVT_soll introducing a brand-new CAFD ID not yet on the vehicle)
            # requires backup of the current SVT_ist CAFD rather than deadlocking on the future SVT_soll CAFD!
            ist_cafds = _extract_svt_cafds_for_ecu(Path(svt_xml_path), ecu_norm) if Path(svt_xml_path).exists() else []
            src_cafds = ist_cafds if ist_cafds else (
                _extract_svt_cafds_for_ecu(Path(eff_svt_soll), ecu_norm) if Path(eff_svt_soll).exists() else []
            )
            for cid in src_cafds:
                c_low = cid.lower()
                if not any(x == c_low or x.startswith(f"{c_low}.") for x in coding_target_cafds_set):
                    coding_target_cafds_set.add(c_low)
        coding_target_cafds = sorted(coding_target_cafds_set)

        def _coding_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            snaps = grant.verified_snapshots
            fa_err = _check_coding_fa_vin(
                ctx,
                fa_path_override=snaps.get("fa_xml"),
                svt_path_override=snaps.get("svt_xml"),
                svt_soll_path_override=snaps.get("svt_soll_xml"),
            )
            if fa_err is not None:
                return fa_err
            snap_ncds_live = grant.verified_snapshot_lists.get("ncds") or (list(ncd_paths) if ncd_paths else [])
            if snap_ncds_live:
                snap_svt_ist = Path(snaps.get("svt_xml") or svt_xml_path)
                snap_svt_soll_raw = (
                    snaps.get("svt_soll_xml")
                    or (snaps.get("svt_xml") if not svt_soll_xml_path else eff_svt_soll)
                    or eff_svt_soll
                )
                snap_svt_soll = Path(snap_svt_soll_raw)
                live_ncd_err = _validate_ncd_files_for_ecu(
                    list(snap_ncds_live),
                    ecu_norm,
                    [snap_svt_ist, snap_svt_soll],
                    require_svt_cafds=True,
                )
                if live_ncd_err:
                    live_ncd_code = "ERR_INVALID_NCD_FILENAME" if "no identifiable CAFD" in live_ncd_err else "ERR_NCD_ECU_MISMATCH"
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": live_ncd_code,
                        "error": live_ncd_err,
                        "ecu_diag_hex": ecu_diag_hex,
                    }
            try:
                f_xml, tc_cfg, ex_cfg, _, staged_ncds, ncd_warnings, stage_err = _build_coding_configs(
                    ctx,
                    explicit_target=True,
                    verified_snapshots=grant.verified_snapshots,
                    verified_snapshot_lists=grant.verified_snapshot_lists,
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            calc_res = (
                esys_cli.run_batch(
                    ["-talcalculation", str(tc_cfg)],
                    use_server=use_server,
                    dry_run=False,
                    log_prefix=f"talcalc_cd_{ecu_diag_hex}",
                    mutating=False,
                )
                if not tal_xml_path
                else {"ok": True, "skipped": True, "tal": tal_xml_path}
            )
            if not calc_res.get("ok"):
                return {
                    "ok": False,
                    "error_code": "ERR_ESYS_EXIT",
                    "error": "TAL calculation failed — aborted before execution",
                    "tal_filter_xml": str(f_xml),
                    "tal_calc_config": str(tc_cfg),
                    "tal_exec_config": str(ex_cfg),
                    "tal_calculation": calc_res,
                }
            exec_res = esys_cli.run_batch(["-talexecution", str(ex_cfg)], use_server=use_server, dry_run=False, log_prefix=f"coding_{ecu_diag_hex}")
            out_live: dict[str, Any] = {
                "ok": bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_calc_config": str(tc_cfg),
                "tal_exec_config": str(ex_cfg),
                "tal_calculation": calc_res,
                "execution": exec_res,
            }
            if staged_ncds:
                out_live["staged_ncd_files"] = staged_ncds
            if ncd_warnings:
                out_live["ncd_filename_warnings"] = ncd_warnings
            return out_live

        spec = GuardedPlanSpec(
            audit_event="esys_coding_execute",
            op="coding",
            risk="coding",
            bus_owner="esys",
            bus_operation=f"esys_coding_{ecu_diag_hex}",
            vin=vin,
            interface=interface,
            enet_ip=enet_ip,
            project=project,
            vehicle_info=vehicle_info,
            fa_xml_for_target=fa_xml_path,
            use_server=use_server,
            target_ecus_hex=[ecu_diag_hex],
            target_cafd_ids=coding_target_cafds,
            allow_dme_flash=allow_dme_flash,
            confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
            artifact_paths={
                "fa_xml": fa_xml_path,
                "svt_xml": svt_xml_path,
                **({"svt_soll_xml": svt_soll_xml_path} if svt_soll_xml_path else {}),
                **({"tal_xml": tal_xml_path} if tal_xml_path else {}),
                **({"ncds": list(ncd_paths or [])} if ncd_paths else {}),
            },
            extra_plan_fields={"coding_type": eff_type},
            blocked_message="SafetyGate blocked coding execution.",
        )
        return _json(
            orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_coding_dry,
                live_fn=_coding_live,
            )
        )

    @mcp.tool(annotations=FLASH_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_tal_execute(
        vin: str,
        fa_xml_path: str,
        svt_soll_xml_path: str,
        tal_xml_path: str,
        exclude_ecus_hex: list[str] | None = None,
        include_ecus_hex: list[str] | None = None,
        allow_dme_flash: bool = False,
        allow_bl_update: bool = True,
        allow_sw_deploy: bool = True,
        allow_cd_deploy: bool = True,
        allow_iba_deploy: bool = True,
        allow_fsc_deploy: bool = False,
        allow_id_restore: bool = False,
        allow_id_backup: bool = True,
        allow_fsc_backup: bool = True,
        allow_ecu_activate: bool = True,
        allow_ecu_poll: bool = True,
        allow_hw_deinstall: bool = False,
        allow_hw_install: bool = False,
        allow_hdd_update: bool = False,
        allow_gateway_table_deploy: bool = False,
        allow_ecu_mirror_deploy: bool = False,
        allow_smac_transfer_start: bool = False,
        allow_smac_transfer_status: bool = False,
        allow_sfa_deploy: bool = False,
        coding_type: str = "fa",
        ncd_paths: list[str] | None = None,
        parallel_programming: bool = False,
        check_programming_counter: bool = True,
        separate_reset_from_coding: bool = False,
        use_local_ncd: bool = True,
        path_ncd: str = "",
        ignore_bathaf: bool = False,
        idr_backup_path: str = "",
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Execute headless E-Sys 25.10 TAL flashing across ANY BMW series with XSD-valid `TAL_FILTER`, mandatory DME 0x12 & 0x13 protection, mandatory SHA-256 content-bound `confirm_plan_hash` on live flash, and full granular flash controls."""
        if not Path(tal_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"tal_xml_path not found: {tal_xml_path}")
        if not Path(fa_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
        if not Path(svt_soll_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_soll_xml_path not found: {svt_soll_xml_path}")
        eff_tal_coding_type = (coding_type or "fa").strip().lower()
        if eff_tal_coding_type == "fdl":
            eff_tal_coding_type = "ncd"
        if eff_tal_coding_type not in {"fa", "shipment", "ncd"}:
            return err_response("ERR_INVALID_INPUT", f"Invalid coding_type '{coding_type}'. Allowed: 'fa', 'shipment', 'ncd'.")
        if ncd_paths and eff_tal_coding_type != "ncd":
            # Match esys_coding_execute: passing ncd_paths promotes coding_type to 'ncd' so NCDs are ALWAYS validated & staged!
            eff_tal_coding_type = "ncd"
        if eff_tal_coding_type == "ncd":
            if not ncd_paths:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "coding_type='ncd' requires non-empty ncd_paths (E-Sys 25.10 throws EsysAppException C547 without NCD_LIST).",
                )
            for raw_tal_ncd in ncd_paths:
                if not Path(raw_tal_ncd).is_file():
                    return err_response("ERR_FILE_NOT_FOUND", f"ncd file not found: {raw_tal_ncd}")
            # Validate NCD files against SVT_soll ECUs that actually carry CAFDs (normalizing ECU hex, ESYS-01)
            svt_soll_p = Path(svt_soll_xml_path)
            raw_tal_ecus = _extract_ecus_from_svt(svt_soll_p)
            inc_norm = {normalize_ecu_hex(a) for a in (include_ecus_hex or []) if normalize_ecu_hex(a)}
            exc_norm = {normalize_ecu_hex(a) for a in (exclude_ecus_hex or []) if normalize_ecu_hex(a)}
            if not allow_dme_flash:
                exc_norm.update(_protected_dme_addrs(cfg))
            scoped_tal_ecus = [
                e_norm for e_hex in raw_tal_ecus
                if (e_norm := normalize_ecu_hex(e_hex))
                and (not inc_norm or e_norm in inc_norm)
                and (e_norm not in exc_norm)
            ]
            cafd_tal_ecus = [
                e_norm for e_norm in scoped_tal_ecus
                if _extract_svt_cafds_for_ecu(svt_soll_p, e_norm) or _extract_svt_ecu_cafd_sgbmids(svt_soll_p, e_norm)[0]
            ]
            if len(cafd_tal_ecus) == 1:
                tal_ncd_err = _validate_ncd_files_for_ecu(ncd_paths, cafd_tal_ecus[0], [svt_soll_p], require_svt_cafds=True)
                if tal_ncd_err:
                    return err_response("ERR_INVALID_NCD", tal_ncd_err, extra={"blocked_by_safety": True})
            elif cafd_tal_ecus:
                for raw_tal_ncd in ncd_paths:
                    ncd_errs = [
                        _validate_ncd_files_for_ecu([raw_tal_ncd], e_norm, [svt_soll_p], require_svt_cafds=True)
                        for e_norm in cafd_tal_ecus
                    ]
                    if all(err is not None for err in ncd_errs):
                        return err_response(
                            "ERR_INVALID_NCD",
                            f"NCD file '{Path(raw_tal_ncd).name}' does not match any CAFD-bearing ECU in SVT_soll ({ncd_errs[0]}).",
                            extra={"blocked_by_safety": True},
                        )
            else:
                return err_response(
                    "ERR_INVALID_NCD",
                    "No CAFD-bearing ECU in scoped SVT_soll targets matches coding_type='ncd'; refusing unverified NCD_LIST.",
                    extra={"blocked_by_safety": True},
                )

        fa_tal_vin = extract_fa_xml_vin(Path(fa_xml_path))
        if fa_tal_vin and vin and is_valid_vin(vin) and fa_tal_vin != vin.strip().upper():
            return err_response(
                "ERR_VIN_MISMATCH",
                f"FA XML vinLong '{fa_tal_vin}' does NOT match requested vehicle VIN '{vin.strip().upper()}'; refusing TAL execution.",
                extra={"blocked_by_safety": True, "fa_xml_vin": fa_tal_vin, "target_vin": vin.strip().upper()},
            )

        def _check_tal_vin_binding(
            target_v: str,
            *,
            resolved_label: str = "requested",
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            eff_fa_p = fa_path_override or fa_xml_path
            eff_svt_p = svt_path_override or svt_soll_xml_path
            _, err_d = validate_fa_svt_vin_binding(
                eff_fa_p, [eff_svt_p], target_v, resolved_label=resolved_label, op_label="TAL execution", require_fa_vin=True
            )
            return err_d

        early_tal_vin_err = _check_tal_vin_binding(vin, resolved_label="requested")
        if early_tal_vin_err is not None:
            return _json(early_tal_vin_err)

        def _check_tal_fa_vin(
            ctx: ResolvedExecutionContext,
            *,
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            return _check_tal_vin_binding(
                ctx.vin,
                resolved_label="verified target",
                fa_path_override=fa_path_override,
                svt_path_override=svt_path_override,
            )

        excl = [e.strip() for e in (exclude_ecus_hex or []) if str(e).strip()]
        excl_norm = {normalize_ecu_hex(e) for e in excl}
        if not allow_dme_flash:
            for dme_addr in _protected_dme_addrs(cfg):
                if dme_addr not in excl_norm:
                    excl.append(dme_addr)
                    excl_norm.add(dme_addr)

        # Prevent silent destruction of new IDR backups inside ephemeral snapshot staging dir:
        # when allow_id_restore=True, idr_backup_path is snapshotted as an immutable INPUT, so disable idBackup in the same TAL run!
        eff_allow_id_backup = False if allow_id_restore else bool(allow_id_backup)
        if eff_allow_id_backup and idr_backup_path:
            idr_resolved_tal = ""
            idr_root_err = ""
            for root_c in (cfg.paths.backups_dir, cfg.paths.exports_dir):
                try:
                    idr_resolved_tal = str(_resolve_safe_export_path(idr_backup_path, root_c, allow_dir=True))
                    break
                except ValueError as ve:
                    idr_root_err = str(ve)
            if not idr_resolved_tal:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"idr_backup_path '{idr_backup_path}' for allow_id_backup=True must reside under backups_dir or exports_dir: {idr_root_err}",
                    extra={"blocked_by_safety": True},
                )
            idr_backup_path = idr_resolved_tal

        def _build_tal_exec_configs(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            verified_snapshots: dict[str, str] | None = None,
            verified_snapshot_lists: dict[str, list[str]] | None = None,
        ) -> tuple[Path, Path, list[str], list[dict[str, str]], list[str], str | None]:
            snaps = verified_snapshots or {}
            snap_lists = verified_snapshot_lists or {}
            eff_tal = snaps.get("tal_xml", tal_xml_path)
            eff_fa = snaps.get("fa_xml", fa_xml_path)
            eff_svt = snaps.get("svt_soll_xml", svt_soll_xml_path)
            eff_path_ncd = snaps.get("path_ncd", path_ncd) if path_ncd else ""
            raw_tal_ncds = snap_lists.get("ncds", ncd_paths)
            staged_tal_ncds: list[dict[str, str]] = []
            tal_ncd_warnings: list[str] = []
            eff_tal_ncds = raw_tal_ncds if eff_tal_coding_type == "ncd" else None
            if eff_tal_coding_type == "ncd" and raw_tal_ncds:
                ecu_hint_tal = normalize_ecu_hex(include_ecus_hex[0]) if (include_ecus_hex and len(include_ecus_hex) == 1) else ""
                eff_tal_ncds, staged_tal_ncds, tal_ncd_warnings, tal_stage_err = _stage_ncd_files_for_esys(
                    list(raw_tal_ncds),
                    ecu_hint_tal,
                    [Path(eff_svt)],
                    stage_root=cfg.paths.exports_dir / f"esys_tal_ncd_stage_{unique_tag()}",
                    inside_snapshot_dir=bool(verified_snapshot_lists and "ncds" in snap_lists),
                )
                if tal_stage_err:
                    return Path(), Path(), [], staged_tal_ncds, tal_ncd_warnings, tal_stage_err
            # Only snapshot idr_backup_path when it is an INPUT (allow_id_restore=True);
            # when eff_allow_id_backup=True without restore, pass the persistent directory so finally: rmtree does NOT delete the vehicle's new IDR backup!
            eff_idr_bkp = (snaps.get("idr_backup_path", idr_backup_path) if allow_id_restore else idr_backup_path) if idr_backup_path else ""
            f_xml = esys_cli.build_tal_filter_xml(
                exclude_ecus_hex=excl, include_ecus_hex=include_ecus_hex,
                allow_bl_update=allow_bl_update, allow_sw_deploy=allow_sw_deploy,
                allow_cd_deploy=allow_cd_deploy, allow_iba_deploy=allow_iba_deploy,
                allow_fsc_deploy=allow_fsc_deploy, allow_id_restore=allow_id_restore,
                allow_id_backup=eff_allow_id_backup, allow_fsc_backup=allow_fsc_backup,
                allow_ecu_activate=allow_ecu_activate, allow_ecu_poll=allow_ecu_poll,
                allow_hw_deinstall=allow_hw_deinstall, allow_hw_install=allow_hw_install,
                allow_hdd_update=allow_hdd_update, allow_gateway_table_deploy=allow_gateway_table_deploy,
                allow_ecu_mirror_deploy=allow_ecu_mirror_deploy,
                allow_smac_transfer_start=allow_smac_transfer_start,
                allow_smac_transfer_status=allow_smac_transfer_status,
                allow_sfa_deploy=allow_sfa_deploy,
            )
            ex_cfg = esys_cli.write_tal_execution_config(
                tal_path=eff_tal, fa_path=eff_fa, svt_path=eff_svt, vin=ctx.vin,
                tal_filter_path=f_xml, idr_backup_path=eff_idr_bkp or None,
                coding_type=eff_tal_coding_type, ncd_list=eff_tal_ncds,
                path_ncd=eff_path_ncd or None, use_local_ncd=use_local_ncd,
                parallel_programming=parallel_programming, check_programming_counter=check_programming_counter,
                separate_reset_from_coding=separate_reset_from_coding, include_connection=not use_server,
                project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip,
                require_explicit_target=explicit_target,
            )
            b_args = ["-talexecution", str(ex_cfg)]
            if ignore_bathaf:
                b_args.append("-ignoreBATHAF")
            return f_xml, ex_cfg, b_args, staged_tal_ncds, tal_ncd_warnings, None

        def _tal_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            fa_err = _check_tal_fa_vin(ctx)
            if fa_err is not None:
                return fa_err
            if allow_id_restore:
                if not idr_backup_path:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": "allow_id_restore=True requires idr_backup_path with verified VIN provenance."}
                idr_err = _validate_idr_backup_vin_shared(idr_backup_path, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                if idr_err is not None:
                    return idr_err
            try:
                f_xml, ex_cfg, b_args, staged_ncds, ncd_warns, stage_err = _build_tal_exec_configs(
                    ctx,
                    explicit_target=bool(getattr(pf, "passed", False)),
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED" if not pf.passed else "ERR_INVALID_INPUT",
                    "error": str(ve),
                    "excluded_ecus_hex": excl,
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            exec_res = esys_cli.run_batch(b_args, use_server=use_server, dry_run=True, timeout_s=7200, log_prefix="tal_exec")
            ok_dry = bool(exec_res.get("ok"))
            out_tal_dry: dict[str, Any] = {
                "ok": ok_dry,
                "next_step": (
                    f"Verify preflight & TAL filter, then re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'."
                    if ok_dry
                    else "Dry-run failed; inspect 'execution' error before retrying."
                ),
                "tal_filter_xml": str(f_xml),
                "tal_exec_config": str(ex_cfg),
                "excluded_ecus_hex": excl,
                "execution": exec_res,
            }
            if staged_ncds:
                out_tal_dry["staged_ncd_files"] = staged_ncds
            if ncd_warns:
                out_tal_dry["ncd_filename_warnings"] = ncd_warns
            return out_tal_dry

        def _tal_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            # Always execute against orchestrator's immutable SHA-256-verified snapshot copies (eliminates post-verify TOCTOU!)
            snaps = grant.verified_snapshots
            fa_err = _check_tal_fa_vin(
                ctx,
                fa_path_override=snaps.get("fa_xml"),
                svt_path_override=snaps.get("svt_soll_xml"),
            )
            if fa_err is not None:
                return fa_err
            if eff_tal_coding_type == "ncd":
                snap_ncds_tal = grant.verified_snapshot_lists.get("ncds") or list(ncd_paths or [])
                snap_svt_soll_p = Path(snaps.get("svt_soll_xml") or svt_soll_xml_path)
                live_tal_ecus = _extract_ecus_from_svt(snap_svt_soll_p)
                live_inc_norm = {normalize_ecu_hex(a) for a in (include_ecus_hex or []) if normalize_ecu_hex(a)}
                live_exc_norm = {normalize_ecu_hex(a) for a in (exclude_ecus_hex or []) if normalize_ecu_hex(a)}
                if not allow_dme_flash:
                    live_exc_norm.update(_protected_dme_addrs(cfg))
                live_scoped_ecus = [
                    e_norm for e_hex in live_tal_ecus
                    if (e_norm := normalize_ecu_hex(e_hex))
                    and (not live_inc_norm or e_norm in live_inc_norm)
                    and (e_norm not in live_exc_norm)
                ]
                live_cafd_ecus = [
                    e_norm for e_norm in live_scoped_ecus
                    if _extract_svt_cafds_for_ecu(snap_svt_soll_p, e_norm) or _extract_svt_ecu_cafd_sgbmids(snap_svt_soll_p, e_norm)[0]
                ]
                if len(live_cafd_ecus) == 1:
                    live_tal_ncd_err = _validate_ncd_files_for_ecu(list(snap_ncds_tal), live_cafd_ecus[0], [snap_svt_soll_p], require_svt_cafds=True)
                    if live_tal_ncd_err:
                        return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_NCD", "error": live_tal_ncd_err}
                elif live_cafd_ecus:
                    for raw_snap_ncd in snap_ncds_tal:
                        snap_errs = [
                            _validate_ncd_files_for_ecu([raw_snap_ncd], e_norm, [snap_svt_soll_p], require_svt_cafds=True)
                            for e_norm in live_cafd_ecus
                        ]
                        if all(err is not None for err in snap_errs):
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_INVALID_NCD",
                                "error": f"NCD file '{Path(raw_snap_ncd).name}' does not match any CAFD-bearing ECU in SVT_soll ({snap_errs[0]}).",
                            }
                else:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_NCD",
                        "error": "No CAFD-bearing ECU in scoped SVT_soll targets matches coding_type='ncd'; refusing unverified NCD_LIST.",
                    }
            if allow_id_restore:
                if not idr_backup_path:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": "allow_id_restore=True requires idr_backup_path with verified VIN provenance."}
                orig_idr_err = _validate_idr_backup_vin_shared(idr_backup_path, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                if orig_idr_err is not None:
                    return orig_idr_err
                idr_snap = snaps.get("idr_backup_path", idr_backup_path)
                if idr_snap != idr_backup_path:
                    idr_err = _validate_idr_backup_vin_shared(idr_snap, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                    if idr_err is not None:
                        return idr_err
            try:
                f_xml, ex_cfg, b_args, staged_ncds, ncd_warns, stage_err = _build_tal_exec_configs(
                    ctx,
                    explicit_target=True,
                    verified_snapshots=snaps,
                    verified_snapshot_lists=grant.verified_snapshot_lists,
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                    "excluded_ecus_hex": excl,
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            exec_res = esys_cli.run_batch(b_args, use_server=use_server, dry_run=False, timeout_s=7200, log_prefix="tal_exec")
            out_tal_live: dict[str, Any] = {
                "ok": bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_exec_config": str(ex_cfg),
                "excluded_ecus_hex": excl,
                "execution": exec_res,
            }
            if staged_ncds:
                out_tal_live["staged_ncd_files"] = staged_ncds
            if ncd_warns:
                out_tal_live["ncd_filename_warnings"] = ncd_warns
            if eff_allow_id_backup and idr_backup_path and exec_res.get("ok"):
                try:
                    idr_dir_p = Path(idr_backup_path)
                    idr_dir_p.mkdir(parents=True, exist_ok=True)
                    idr_man_p = idr_dir_p / "idr_manifest.json"
                    idr_man_p.write_text(
                        _json({
                            "vin": ctx.vin,
                            "created_utc": datetime.now(timezone.utc).isoformat(),
                            "source": "esys_tal_execute",
                            "tal_xml": str(tal_xml_path),
                        }),
                        encoding="utf-8",
                    )
                    out_tal_live["idr_manifest"] = str(idr_man_p)
                except OSError as exc:
                    out_tal_live["idr_manifest_warning"] = f"Failed to write idr_manifest.json: {exc}"
            return out_tal_live

        spec = GuardedPlanSpec(
            audit_event="esys_tal_execute",
            op="tal_execute",
            risk="flash",
            bus_owner="esys",
            bus_operation="esys_tal_execute",
            vin=vin,
            interface=interface,
            enet_ip=enet_ip,
            project=project,
            vehicle_info=vehicle_info,
            fa_xml_for_target=fa_xml_path,
            use_server=use_server,
            target_ecus_hex=list(include_ecus_hex or []),
            allow_dme_flash=allow_dme_flash,
            confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
            artifact_paths={
                "tal_xml": tal_xml_path,
                "fa_xml": fa_xml_path,
                "svt_soll_xml": svt_soll_xml_path,
                **({"ncds": list(ncd_paths)} if ncd_paths else {}),
                **({"path_ncd": path_ncd} if path_ncd else {}),
                **({"idr_backup_path": idr_backup_path} if (idr_backup_path and allow_id_restore) else {}),
            },
            extra_plan_fields={
                "exclude": sorted(normalize_ecu_hex(e) for e in excl),
                "allow_bl_update": allow_bl_update,
                "allow_sw_deploy": allow_sw_deploy,
                "allow_cd_deploy": allow_cd_deploy,
                "allow_iba_deploy": allow_iba_deploy,
                "allow_fsc_deploy": allow_fsc_deploy,
                "allow_id_restore": allow_id_restore,
                "allow_id_backup": eff_allow_id_backup,
                "allow_fsc_backup": allow_fsc_backup,
                "allow_ecu_activate": allow_ecu_activate,
                "allow_ecu_poll": allow_ecu_poll,
                "allow_hw_deinstall": allow_hw_deinstall,
                "allow_hw_install": allow_hw_install,
                "allow_hdd_update": allow_hdd_update,
                "allow_gateway_table_deploy": allow_gateway_table_deploy,
                "allow_ecu_mirror_deploy": allow_ecu_mirror_deploy,
                "allow_smac_transfer_start": allow_smac_transfer_start,
                "allow_smac_transfer_status": allow_smac_transfer_status,
                "allow_sfa_deploy": allow_sfa_deploy,
                "coding_type": eff_tal_coding_type,
                "parallel_programming": parallel_programming,
                "check_programming_counter": check_programming_counter,
                "separate_reset_from_coding": separate_reset_from_coding,
                "use_local_ncd": use_local_ncd,
                "path_ncd": path_ncd,
                "idr_backup_path": idr_backup_path,
                "ignore_bathaf": ignore_bathaf,
            },
            blocked_message="SafetyGate blocked TAL flashing.",
        )
        return _json(
            orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_tal_dry,
                live_fn=_tal_live,
                extra_block_details=lambda ctx: {
                    "excluded_ecus_hex": excl,
                },
            )
        )

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_fsc_swt(
        action: str,
        vin: str = "",
        ecu_diag_hex: str = "",
        base_variant: str = "",
        application_number: str = "",
        upgrade_index: str = "0001",
        fsc_file_path: str = "",
        fa_xml_path: str = "",
        allow_dme_flash: bool = False,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Full BMW FSC/SWT manager via official E-Sys 25.10 Batch + offline FSC AppID descriptions: `describe` (offline FSC AppID lookup), `status` (`-swtstatus` enriched with FSC descriptions) or `write_vin|store|update|upgrade|deactivate` (auto-generates official `swtaction.properties` with DME 0x12/0x13 lock & FA VIN binding)."""
        act = action.lower().strip()
        if act == "describe":
            if application_number and application_number.strip():
                return _json({"ok": True, "action": "describe", "fsc": lookup_fsc_description(application_number, upgrade_index)})
            return _json({"ok": True, "action": "describe", "count": len(FSC_DESCRIPTIONS), "fsc_descriptions": FSC_DESCRIPTIONS})

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if act == "status":
            conn_cfg: Path | None = None
            args = ["-swtstatus"]
            if not use_server:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin
                )
                args += ["-connection", str(conn_cfg)]
            if ecu_diag_hex or base_variant:
                if ecu_diag_hex and base_variant:
                    norm_h = normalize_ecu_hex(ecu_diag_hex)
                    if not norm_h:
                        return err_response("ERR_INVALID_INPUT", f"Invalid ecu_diag_hex '{ecu_diag_hex}' (expected 0x00..0xFF).")
                    bv_clean = base_variant.strip()
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", bv_clean) or bv_clean.startswith("-"):
                        return err_response("ERR_INVALID_INPUT", f"Invalid base_variant '{base_variant}' (must match [A-Za-z0-9_.-], cannot start with '-').")
                    args += ["-diagaddress", f"0x{norm_h.upper()}", "-basevariant", bv_clean]
                else:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "Both ecu_diag_hex and base_variant are required together to scope -swtstatus (omit both to query all ECUs).",
                    )
            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True, log_prefix="swt_status")
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_swt_status",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix="swt_status"),
                )
            if conn_cfg is not None:
                res["connection_config"] = str(conn_cfg)
            enrich_fsc_output(res, app_id_hint=application_number, upgrade_index_hint=upgrade_index)
            safety.write_audit("esys_fsc_swt", {"action": "status", "ok": res.get("ok"), "dry_run": dry_run})
            return _json(res)

        if act in ("write_vin", "store", "update", "upgrade", "deactivate"):
            if fsc_file_path and not Path(fsc_file_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"fsc_file_path not found: {fsc_file_path}")
            def _check_swt_fa_vin(
                target_v: str,
                *,
                resolved_label: str = "requested",
                fa_path_override: str | None = None,
            ) -> dict[str, Any] | None:
                eff_fa_path = fa_path_override or fa_xml_path
                if not eff_fa_path:
                    return None
                fa_p = Path(eff_fa_path)
                if not fa_p.exists():
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_FILE_NOT_FOUND",
                        "error": f"fa_xml_path not found: {eff_fa_path}",
                    }
                cur_fa_vin = extract_fa_xml_vin(fa_p)
                if not is_valid_vin(cur_fa_vin):
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"FA XML ({fa_p.name}) lacks a valid 17-character vinLong; refusing FSC/SWT action '{act}'.",
                    }
                tgt_clean = target_v.strip().upper() if target_v and is_valid_vin(target_v) else ""
                if tgt_clean and cur_fa_vin != tgt_clean:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_VIN_MISMATCH",
                        "error": (
                            f"FA XML ({fa_p.name}) vinLong '{cur_fa_vin}' does NOT match {resolved_label} "
                            f"vehicle VIN '{tgt_clean}'; refusing FSC/SWT action '{act}' with foreign FA."
                        ),
                        "fa_xml_vin": cur_fa_vin,
                        "target_vin": tgt_clean,
                    }
                return None

            early_swt_err = _check_swt_fa_vin(vin or eff_vin, resolved_label="requested")
            if early_swt_err is not None:
                return _json(early_swt_err)

            def _make_swt_cfg(
                ctx: ResolvedExecutionContext,
                *,
                explicit_target: bool = False,
                verified_snapshots: dict[str, str] | None = None,
            ) -> Path:
                snaps = verified_snapshots or {}
                eff_fsc = snaps.get("fsc_file", fsc_file_path)
                eff_fa_s = snaps.get("fa_xml", fa_xml_path)
                return esys_cli.write_swt_action_config(
                    swt_action=act, vin=ctx.vin, diag_address=ecu_diag_hex, base_variant=base_variant,
                    application_number=application_number, upgrade_index=upgrade_index,
                    fsc_path=eff_fsc, fa_path=eff_fa_s, include_connection=not use_server,
                    project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip,
                    require_explicit_target=explicit_target,
                )

            def _swt_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
                fa_err = _check_swt_fa_vin(ctx.vin, resolved_label="verified target")
                if fa_err is not None:
                    return fa_err
                try:
                    s_cfg = _make_swt_cfg(ctx, explicit_target=bool(getattr(pf, "passed", False)))
                except ValueError as ve:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(["-swtaction", str(s_cfg)], use_server=use_server, dry_run=True, log_prefix=f"swt_{act}")
                return {"ok": bool(r.get("ok")), "swt_config": str(s_cfg), "execution": r}

            def _swt_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                fa_err = _check_swt_fa_vin(
                    ctx.vin,
                    resolved_label="verified target",
                    fa_path_override=grant.verified_snapshots.get("fa_xml"),
                )
                if fa_err is not None:
                    return fa_err
                try:
                    s_cfg = _make_swt_cfg(ctx, explicit_target=True, verified_snapshots=grant.verified_snapshots)
                except ValueError as ve:
                    return {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(["-swtaction", str(s_cfg)], use_server=use_server, dry_run=False, log_prefix=f"swt_{act}")
                return {"ok": bool(r.get("ok")), "swt_config": str(s_cfg), "execution": r}

            spec = GuardedPlanSpec(
                audit_event="esys_fsc_swt",
                op=f"swt_{act}",
                risk="fsc",
                bus_owner="esys",
                bus_operation=f"esys_swt_{act}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=fa_xml_path,
                use_server=use_server,
                target_ecus_hex=[ecu_diag_hex] if ecu_diag_hex else [],
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={
                    **({"fsc_file": fsc_file_path} if fsc_file_path else {}),
                    **({"fa_xml": fa_xml_path} if fa_xml_path else {}),
                },
                extra_plan_fields={
                    "action": act,
                    "base_variant": base_variant.strip(),
                    "application_number": application_number.strip().upper(),
                    "upgrade_index": upgrade_index.strip().upper(),
                },
                blocked_message="SafetyGate blocked FSC/SWT action.",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_swt_dry,
                    live_fn=_swt_live,
                )
            )

        return err_response("ERR_INVALID_INPUT", "Unsupported action. Use 'status', 'write_vin', 'store', 'update', 'upgrade', or 'deactivate'.")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_ecu_advanced(
        batch_command: str,
        extra_args: list[str] | None = None,
        attach_connection_config: bool | None = None,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        fa_xml_path: str = "",
        svt_xml_path: str = "",
        svt_mode: str = "svtecu",
        ecu_list: list[str] | None = None,
        allow_dme_flash: bool = False,
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """100% E-Sys 25.10 advanced & server controller: `server_start|server_check|server_open|server_close|server_abort_tal|server_stop|server_reset_lock`, `compare_cvn`, `cvn_calc`, or ANY official `-<batch_command>` (blocks `-talexecution`/`-swtaction`, enforces SafetyGate + DME lock)."""
        raw_cmd = batch_command.strip()
        lc = raw_cmd.lower()
        extras = list(extra_args or [])
        extra_flags_lower = [a.strip().lower() for a in extras if isinstance(a, str) and a.strip().startswith("-")]

        if lc in ("talexecution", "-talexecution") or "-talexecution" in extra_flags_lower:
            return err_response("ERR_SAFETY_BLOCKED", "Use esys_tal_execute (or esys_coding_execute) for -talexecution so XSD TAL_FILTER and DME 0x12 protection are strictly enforced.", extra={"blocked_by_safety": True})
        if lc in ("swtaction", "-swtaction") or "-swtaction" in extra_flags_lower:
            return err_response("ERR_SAFETY_BLOCKED", "Use esys_fsc_swt for -swtaction so FSC SafetyGate and DME 0x12 protection are strictly enforced.", extra={"blocked_by_safety": True})
        if lc in ("writevcmmaster", "-writevcmmaster", "writevcmbackup", "-writevcmbackup") or any(
            fl in ("-writevcmmaster", "-writevcmbackup") for fl in extra_flags_lower
        ):
            return err_response(
                "ERR_SAFETY_BLOCKED",
                "Use esys_read_vcm or esys_fa_edit for VCM Master/Backup writes so VIN, PSdZ FA validation, SVT_soll topology, and I-Step checks are enforced.",
                extra={"blocked_by_safety": True},
            )

        disallowed_secondary_cmds = (
            (ALLOWED_BATCH_COMMANDS - {"-help", "-?"})
            | SERVER_BATCH_COMMANDS
            | {"-server", "-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
        )
        secondary_hits = [fl for fl in extra_flags_lower if fl in disallowed_secondary_cmds]
        if secondary_hits:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Secondary E-Sys batch/server command flag(s) {secondary_hits} are blocked in extra_args; invoke each command via its dedicated tool or primary batch_command.",
                extra={"blocked_by_safety": True, "blocked_flags": secondary_hits},
            )
        # Fail-closed allowlist of benign auxiliary option flags permitted on read-only E-Sys batch commands.
        # Any other flag in extra_args (e.g. -code, -write*, -clear*, -set, unknown flags) is treated as mutating!
        ro_lower = {c.lower() for c in READ_ONLY_BATCH_COMMANDS}
        safe_ro_aux_flags = SAFE_AUX_PARAM_FLAGS

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if lc == "server_start":
            res = esys_cli.start_batch_server(dry_run=dry_run)
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_start", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        def _esys_server_process_confirmed_absent() -> tuple[bool, dict[str, Any]]:
            ext = arbiter.external_bus_state()
            if ext.get("state") != "clear":
                return False, ext
            return True, ext

        if lc == "server_reset_lock":
            # Never blindly clear persistent E-Sys server lock while Batch Server may still hold a live gateway session!
            if dry_run:
                chk = esys_cli.run_batch(["-check"], use_server=True, dry_run=True, timeout_s=30)
                return _json({
                    "ok": bool(chk.get("ok")),
                    "dry_run": True,
                    "esys_server_connection_open": bool(arbiter.status().get("esys_server_connection_open")),
                    "note": "Call with dry_run=False to verify E-Sys Batch Server is closed (or close its connection) before releasing the lock.",
                    "check_preview": chk,
                })
            with arbiter.acquire("esys", "esys_server_reset_lock", use_esys_server=True):
                chk = esys_cli.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=30)
                if chk.get("exit_code") == 3:
                    # Exit code 3 means CANNOT_CONNECT_TO_SERVER; only clear lock if E-Sys process is verified absent!
                    absent, ext_st = _esys_server_process_confirmed_absent()
                    if not absent:
                        safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": False, "reason": "exit_code_3_but_esys_still_running", "external": ext_st})
                        return err_response(
                            "ERR_ESYS_SERVER_STILL_OPEN",
                            "Refusing to clear persistent E-Sys bus lock on exit_code=3 (cannot connect to Batch Server): "
                            "an E-Sys process is still running or could not be verified absent, so it may still hold the vehicle connection.",
                            extra={"esys_server_connection_open": True, "server_check": chk, "external_bus_state": ext_st},
                        )
                    if not arbiter.set_esys_server_connection(False):
                        return err_response(
                            "ERR_STATE_PERSIST_FAILED",
                            "Verified E-Sys server absent, but failed to persist cleared session state to disk.",
                            extra={"esys_server_connection_open": True, "server_check": chk},
                        )
                    safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": True, "server_stopped": True})
                    return _json({
                        "ok": True,
                        "esys_server_connection_open": False,
                        "server_check": chk,
                        "external_bus_state": ext_st,
                        "note": "Verified E-Sys Batch Server is not running (exit_code=3 and no E-Sys process detected); cleared persistent bus lock.",
                    })
                close_res = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=False, timeout_s=30)
                can_clear = bool(close_res.get("ok"))
                if not can_clear and close_res.get("exit_code") == 3:
                    absent2, _ = _esys_server_process_confirmed_absent()
                    can_clear = absent2
                if can_clear:
                    if not arbiter.set_esys_server_connection(False):
                        return err_response(
                            "ERR_STATE_PERSIST_FAILED",
                            "Closed E-Sys Batch Server connection, but failed to persist cleared session state to disk.",
                            extra={"esys_server_connection_open": True, "server_check": chk, "close_connection": close_res},
                        )
                    safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": True, "closed_live_connection": True})
                    return _json({
                        "ok": True,
                        "esys_server_connection_open": False,
                        "server_check": chk,
                        "close_connection": close_res,
                        "note": "Closed active E-Sys Batch Server connection and cleared persistent bus lock.",
                    })
                safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": False, "reason": "closeconnection_failed"})
                return err_response(
                    "ERR_ESYS_SERVER_STILL_OPEN",
                    "Refusing to clear persistent E-Sys bus lock: Batch Server is still running and -closeconnection failed. "
                    "Close or stop the E-Sys Batch Server before releasing the bus.",
                    extra={"esys_server_connection_open": True, "server_check": chk, "close_connection": close_res},
                )
        if lc == "server_check":
            # Snapshot session generation BEFORE running -check/process scan so a concurrent server_open can NEVER be clobbered!
            gen_before = arbiter.get_esys_server_session_generation()
            res = esys_cli.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=30)
            if res.get("exit_code") == 3:
                absent, _ = _esys_server_process_confirmed_absent()
                if absent:
                    arbiter.set_esys_server_connection(False, expected_generation=gen_before)
            return _json(res)
        if lc == "server_stop":
            if dry_run:
                res = esys_cli.run_batch(["-stop"], use_server=True, dry_run=True, timeout_s=30)
            else:
                with arbiter.acquire("esys", "esys_server_stop", use_esys_server=True):
                    res = esys_cli.run_batch(["-stop"], use_server=True, dry_run=False, timeout_s=30)
                    should_clear = bool(res.get("ok"))
                    if not should_clear and res.get("exit_code") == 3:
                        absent, _ = _esys_server_process_confirmed_absent()
                        should_clear = absent
                    if should_clear:
                        if not arbiter.set_esys_server_connection(False):
                            return err_response(
                                "ERR_STATE_PERSIST_FAILED",
                                "E-Sys server stop completed, but failed to persist cleared session state to disk.",
                                extra={"execution": res, "esys_server_connection_open": True},
                            )
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_stop", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        if lc == "server_close":
            if dry_run:
                res = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=True, timeout_s=30)
            else:
                with arbiter.acquire("esys", "esys_server_close", use_esys_server=True):
                    res = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=False, timeout_s=30)
                    should_clear = bool(res.get("ok"))
                    if not should_clear and res.get("exit_code") == 3:
                        absent, _ = _esys_server_process_confirmed_absent()
                        should_clear = absent
                    if should_clear:
                        if not arbiter.set_esys_server_connection(False):
                            return err_response(
                                "ERR_STATE_PERSIST_FAILED",
                                "E-Sys server -closeconnection succeeded, but failed to persist cleared session state to disk; bus lock remains active.",
                                extra={"execution": res, "esys_server_connection_open": True},
                            )
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_close", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        if lc == "server_abort_tal":
            srv_sess = arbiter.get_esys_server_session()
            if not srv_sess:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "No active E-Sys Batch Server session is tracked by arbiter; refusing to send global -aborttalexecution against an untracked/external session.",
                    extra={"blocked_by_safety": True},
                )
            sess_vin = str(srv_sess.get("vin") or "").strip().upper()
            sess_ip = str(srv_sess.get("target_ip") or "").strip()
            req_vin = (eff_vin or "").strip().upper()
            req_ip = (eff_ip or "").strip()
            if sess_vin and req_vin and sess_vin != req_vin:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"Active E-Sys Batch Server session is bound to VIN '{sess_vin}', cannot abort TAL for VIN '{req_vin}'.",
                    extra={"blocked_by_safety": True, "session_vin": sess_vin, "requested_vin": req_vin},
                )
            if sess_ip and req_ip and sess_ip.lower() != req_ip.lower():
                return err_response(
                    "ERR_TARGET_MISMATCH",
                    f"Active E-Sys Batch Server session is bound to IP '{sess_ip}', cannot abort TAL for IP '{req_ip}'.",
                    extra={"blocked_by_safety": True, "session_ip": sess_ip, "requested_ip": req_ip},
                )
            if not sess_vin and req_vin:
                # Session is IP-only: refuse unverified VIN targeting unless caller also matched the exact session IP (and no conflicting VIN)
                if not sess_ip or not req_ip or req_ip.lower() != sess_ip.lower():
                    return err_response(
                        "ERR_TARGET_MISMATCH",
                        f"Active E-Sys Batch Server session is IP-only (IP='{sess_ip}', VIN unbound); pass exact matching enet_ip='{sess_ip}' without an unrelated VIN/IP to abort.",
                        extra={"blocked_by_safety": True, "session_ip": sess_ip, "requested_vin": req_vin, "requested_ip": req_ip},
                    )
            bound_vin = sess_vin or req_vin
            bound_ip = sess_ip or req_ip
            post_abort_steps = [
                "Keep stabilized power supply connected — do NOT switch off ignition until ECU states are verified.",
                "Run esys_read_vcm(mode='psdz_live') to inspect SVT_ist and verify no ECU is left in Bootloader/Programming mode (missing SWFL/CAFD).",
                "Run vehicle_health_report() / FS_LESEN across affected ECUs to inspect stored faults before any retry or recovery TAL.",
            ]

            def _abort_dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
                r = esys_cli.run_batch(["-aborttalexecution"], use_server=True, dry_run=True, timeout_s=30, log_prefix="abort_tal")
                return {
                    "ok": bool(r.get("ok")),
                    "emergency_abort": True,
                    "warning": "Emergency TAL abort interrupts an active flashing/coding transaction and may leave an ECU in bootloader mode.",
                    "next_step": f"Re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}' to confirm emergency TAL abort.",
                    "post_abort_verification_steps": post_abort_steps,
                    "execution": r,
                }

            def _abort_live(_ctx: ResolvedExecutionContext, _pf: Any, _grant: LiveExecutionGrant) -> dict[str, Any]:
                r = esys_cli.run_batch(["-aborttalexecution"], use_server=True, dry_run=False, timeout_s=30, log_prefix="abort_tal")
                out_a: dict[str, Any] = {
                    "ok": bool(r.get("ok")),
                    "emergency_abort": True,
                    "requires_ecu_state_verification": True,
                    "post_abort_verification_steps": post_abort_steps,
                    "execution": r,
                }
                if not r.get("ok"):
                    # Deterministic exit_code=3 ("Cannot connect to E-Sys batch server") means the abort never reached the server:
                    # do NOT spuriously latch the bus as UNKNOWN unless execution_state is already UNKNOWN or process was left running!
                    if (
                        r.get("exit_code") == 3
                        and str(r.get("execution_state") or "").upper() != "UNKNOWN"
                        and not r.get("process_left_running")
                    ):
                        out_a["error_code"] = "ERR_ESYS_SERVER_UNAVAILABLE"
                        out_a["error"] = "E-Sys Batch Server is not reachable (exit_code=3); abort command did not reach the server."
                    else:
                        out_a["execution_state"] = "UNKNOWN"
                        out_a["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
                        out_a["error"] = "Emergency TAL abort failed — execution state is UNKNOWN; verify ECU state before any further bus operation."
                return out_a

            abort_spec = GuardedPlanSpec(
                audit_event="esys_server_abort_tal",
                op="server_abort_tal",
                risk="flash",
                bus_owner="esys",
                bus_operation="esys_server_abort_tal",
                vin=bound_vin,
                interface=interface,
                enet_ip=bound_ip,
                use_server=True,
                confirm_vehicle_stationary_pn_brake=False,
                emergency_abort=True,
                require_rpm=False,
                require_measured_telemetry=False,
                extra_plan_fields={"esys_server_session_open": True, "session_ip": sess_ip, "session_vin": sess_vin},
                blocked_message="SafetyGate blocked emergency TAL abort.",
            )
            return _json(
                orch.execute_guarded(
                    abort_spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_abort_dry,
                    live_fn=_abort_live,
                )
            )
        if lc == "server_open":
            # Never open an unbound AUTODETECT persistent E-Sys server session without explicit VIN or gateway IP!
            eff_vin_clean = (eff_vin or "").strip().upper()
            eff_ip_clean = (eff_ip or "").strip()
            if eff_vin_clean == "AUTODETECT" or (not eff_vin_clean and not eff_ip_clean):
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "server_open requires an explicit vehicle VIN or gateway IP (unbound AUTODETECT sessions are blocked to prevent cross-vehicle routing).",
                    extra={"blocked_by_safety": True},
                )
            conn_cfg = esys_cli.write_connection_config(
                project=eff_proj, vehicle_info=eff_vinfo, interface=interface,
                enet_ip=eff_ip_clean, vin=eff_vin_clean, require_explicit_target=True,
            )
            if dry_run:
                res = esys_cli.run_batch(["-openconnection", str(conn_cfg)], use_server=True, dry_run=True, timeout_s=60, mutating=False)
            else:
                with arbiter.acquire("esys", "esys_server_open", interface=interface, target_ip=eff_ip_clean, vin=eff_vin_clean, use_esys_server=True):
                    if hasattr(ista_net, "release_enet_session"):
                        try:
                            ista_net.release_enet_session()
                        except Exception:
                            pass
                    res = esys_cli.run_batch(["-openconnection", str(conn_cfg)], use_server=True, dry_run=False, timeout_s=60, mutating=False)
                    lt_so = _latch_if_unresolved(
                        res,
                        owner="esys",
                        operation="esys_server_open",
                        default_proc="E-Sys.exe",
                        vin_hint=eff_vin_clean,
                    )
                    if lt_so is not None:
                        res["ok"] = False
                        res["execution_state"] = "UNKNOWN"
                        res.setdefault("error_code", "ERR_EXECUTION_STATE_UNKNOWN")
                    elif res.get("ok"):
                        persist_ok = False
                        persist_err_msg = ""
                        try:
                            persist_ok = bool(
                                arbiter.set_esys_server_connection(
                                    True,
                                    vin=eff_vin_clean,
                                    target_ip=eff_ip_clean,
                                    interface=interface,
                                    project=eff_proj,
                                )
                            )
                        except BaseException as persist_exc:
                            persist_ok = False
                            persist_err_msg = f"{type(persist_exc).__name__}: {persist_exc}"
                        if not persist_ok:
                            # Immediately close the just-opened E-Sys Batch Server connection so no other MCP process can collide on the bus!
                            rollback_close: dict[str, Any] = {}
                            try:
                                rollback_close = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=False, timeout_s=30)
                            except Exception as close_exc:
                                rollback_close = {"ok": False, "error": f"{type(close_exc).__name__}: {close_exc}"}
                            if not rollback_close.get("ok"):
                                arbiter.mark_unresolved_operation(
                                    operation="esys_server_open_rollback",
                                    owner="esys",
                                    process_name="E-Sys.exe",
                                    vin=eff_vin_clean,
                                    error_code="ERR_STATE_PERSIST_FAILED",
                                    reason=(
                                        f"Failed to persist open E-Sys session ({persist_err_msg}) AND rollback -closeconnection failed; "
                                        "bus latched fail-closed."
                                    ),
                                )
                            return err_response(
                                "ERR_STATE_PERSIST_FAILED",
                                f"E-Sys server opened a connection, but failed to persist session lock to disk ({persist_err_msg or 'write failed'}); "
                                f"attempted immediate rollback -closeconnection (ok={bool(rollback_close.get('ok'))}).",
                                extra={
                                    "execution": res,
                                    "rollback_close": rollback_close,
                                    "connection_config": str(conn_cfg),
                                },
                            )
            res["connection_config"] = str(conn_cfg)
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_open", "dry_run": dry_run, "ok": res.get("ok"), "vin": eff_vin_clean, "ip": eff_ip_clean})
            return _json(res)
        if lc == "compare_cvn":
            sm_clean = svt_mode.strip().lower().lstrip("-")
            if sm_clean not in ("svtecu", "svtvcmist", "svtvcmsoll", "svt"):
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"Invalid svt_mode '{svt_mode}' for compare_cvn. Allowed: 'svtecu', 'svtvcmist', 'svtvcmsoll', 'svt'.",
                    extra={"blocked_by_safety": True},
                )
            if sm_clean == "svt":
                if not svt_xml_path:
                    return err_response("ERR_INVALID_INPUT", "svt_xml_path required when svt_mode='svt'")
                if str(svt_xml_path).strip().startswith("-"):
                    return err_response("ERR_INVALID_INPUT", f"Invalid svt_xml_path (leading '-' rejected): {svt_xml_path!r}")
                if not Path(svt_xml_path).is_file():
                    return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
            if fa_xml_path:
                if str(fa_xml_path).strip().startswith("-"):
                    return err_response("ERR_INVALID_INPUT", f"Invalid fa_xml_path (leading '-' rejected): {fa_xml_path!r}")
                if not Path(fa_xml_path).is_file():
                    return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
            norm_cvn_ecus: list[str] = []
            if ecu_list:
                for raw_e in ecu_list:
                    tok = str(raw_e or "").strip()
                    # E-Sys 25.10 ObdCvnLogic.filterEcus() matches -sg entries against ECU BaseVariant names (e.g. ZGW, DME, BDC_BODY), NOT hex addresses!
                    if not tok or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", tok):
                        return err_response(
                            "ERR_INVALID_INPUT",
                            f"Invalid ECU base variant name in ecu_list: {raw_e!r}. E-Sys -comparecvn -sg expects BMW ECU base variant names (e.g. 'ZGW', 'DME', 'DDE', 'BDC_BODY'), not hex diagnostic addresses.",
                        )
                    norm_cvn_ecus.append(tok.upper())
            trace_dir = cfg.paths.exports_dir / f"cvn_{unique_tag()}"
            trace_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg_cvn: Path | None = None
            mode_flag = f"-{sm_clean}"
            args = ["-comparecvn"]
            if not use_server:
                conn_cfg_cvn = esys_cli.write_connection_config(project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin)
                args += ["-connection", str(conn_cfg_cvn)]
            if mode_flag == "-svt":
                args += ["-svt", svt_xml_path]
            else:
                args.append(mode_flag)
            args += ["-trace", str(trace_dir), "-xmlreport"]
            if fa_xml_path:
                args += ["-fa", fa_xml_path]
            if norm_cvn_ecus:
                args += ["-sg", ",".join(norm_cvn_ecus)]
            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True)
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_compare_cvn",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False),
                )
            res["trace_dir"] = str(trace_dir)
            if conn_cfg_cvn is not None:
                res["connection_config"] = str(conn_cfg_cvn)
            return _json(res)
        if lc == "cvn_calc":
            if "-connection" in extra_flags_lower:
                return err_response("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline cvn_calc.", extra={"blocked_by_safety": True})
            if any(f not in safe_ro_aux_flags for f in extra_flags_lower):
                return err_response("ERR_SAFETY_BLOCKED", "Non-allowlisted batch flags cannot be injected via extra_args into cvn_calc.", extra={"blocked_by_safety": True})
            out_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
            if out_err:
                return err_response("ERR_INVALID_INPUT", out_err)
            if not fa_xml_path:
                return err_response("ERR_INVALID_INPUT", "fa_xml_path required for cvn_calc")
            if str(fa_xml_path).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", f"Invalid fa_xml_path (leading '-' rejected): {fa_xml_path!r}")
            if not Path(fa_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
            out_cvn = cfg.paths.exports_dir / f"cvn_calc_{unique_tag()}.xml"
            args = ["-cvncalculation", fa_xml_path, "-out", str(out_cvn)] + extras
            if use_server and not dry_run:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_cvn_calc",
                    use_esys_server=True,
                    fn=lambda: esys_cli.run_batch(args, use_server=True, dry_run=False),
                )
            else:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run)
            res["out_file"] = str(out_cvn)
            return _json(res)

        cmd = raw_cmd if raw_cmd.startswith("-") else f"-{raw_cmd}"
        cmd_lower = cmd.lower()

        # Mandatory strict allowlist against official ESYS_BATCH_CATALOG (blocks arbitrary uncataloged flags!)
        if cmd_lower not in ALLOWED_BATCH_COMMANDS:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Batch command '{cmd}' is not in the official ESYS_BATCH_CATALOG allowlist (use server_* commands for E-Sys Batch Server management).",
                extra={"blocked_by_safety": True, "command": cmd},
            )

        out_arg_err = _validate_batch_output_args(extras, cfg.paths.exports_dir, cmd_lower=cmd_lower)
        if out_arg_err:
            return err_response("ERR_INVALID_INPUT", out_arg_err)

        if cmd_lower == "-properties":
            is_read_only = bool(extra_flags_lower) and all(f in ("-list", "-get", "-info", "-help", "-key") for f in extra_flags_lower)
        else:
            is_read_only = (cmd_lower in ro_lower) and all(f in safe_ro_aux_flags for f in extra_flags_lower)

        sec_lower = {c.lower() for c in SECURITY_LIFECYCLE_BATCH_COMMANDS}
        flash_lower = {c.lower() for c in FLASH_BATCH_COMMANDS}
        is_sec_cmd = cmd_lower in sec_lower or any(f in sec_lower for f in extra_flags_lower)
        is_flash_cmd = cmd_lower in flash_lower or any(f in flash_lower for f in extra_flags_lower)
        no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}
        should_attach_conn = (cmd_lower not in no_conn_lower) if attach_connection_config is None else attach_connection_config

        if not is_read_only:
            if ecu_list:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "ecu_list is ONLY used by compare_cvn and is NOT forwarded to generic mutating E-Sys batch commands "
                    "(passing ecu_list here would silently run vehicle-wide). Specify the exact E-Sys CLI ECU scoping flag in "
                    "extra_args instead (e.g. ['-diagaddress', '0x50'] or ['-sg', '0x50']).",
                    extra={"blocked_by_safety": True},
                )
            if "-connection" in extra_flags_lower:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Custom '-connection' in extra_args is blocked for mutating E-Sys commands to prevent target/VIN redirect bypass. Pass interface/enet_ip/vin parameters instead.",
                    extra={"blocked_by_safety": True},
                )
            if not should_attach_conn and not use_server and cmd_lower not in no_conn_lower:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"attach_connection_config=False is blocked for mutating E-Sys command '{cmd}' when use_server=False: "
                    "mutating commands MUST be bound to a verified connection.properties (or an explicit E-Sys server session).",
                    extra={"blocked_by_safety": True},
                )
            risk: OperationRisk = "security_lifecycle" if is_sec_cmd else ("flash" if is_flash_cmd else "coding")
            protected_dmes = _protected_dme_addrs(cfg)
            # Strict allowlist of mutating E-Sys 25.10 commands verified in doc/batch_instructions.html
            # to actually scope execution via -diagaddress (and ONLY when -svt is NOT also passed!).
            # All other mutating/lifecycle commands operate vehicle-wide or per-SVT/tokenset -> protect DME 0x12/0x13!
            ecu_scoped_allowlist = {"-deletesecuretoken", "-clearsecuretoken"}
            has_svt_flag = "-svt" in extra_flags_lower
            explicit_targets: list[str] = []
            has_unparseable_diag_tok = False
            idx_e = 0
            while idx_e < len(extras):
                flag_low = str(extras[idx_e] or "").strip().lower()
                if flag_low == "-diagaddress":
                    if idx_e + 1 >= len(extras):
                        has_unparseable_diag_tok = True
                        idx_e += 1
                        continue
                    raw_da_val = str(extras[idx_e + 1] or "").strip()
                    sub_toks = [t for t in re.split(r"[,;=:\s]+", raw_da_val) if t]
                    if not sub_toks:
                        has_unparseable_diag_tok = True
                    for sub_tok in sub_toks:
                        nt = normalize_ecu_hex(sub_tok)
                        if not nt:
                            has_unparseable_diag_tok = True
                        elif nt not in explicit_targets:
                            explicit_targets.append(nt)
                    idx_e += 2
                else:
                    idx_e += 1
            if cmd_lower not in ecu_scoped_allowlist or has_svt_flag or has_unparseable_diag_tok or not explicit_targets:
                inferred_targets: list[str] = list(protected_dmes)
            else:
                inferred_targets = list(explicit_targets)
            for raw_tok in (str(a) for a in extras):
                for sub_tok in re.split(r"[,;=:\s]+", str(raw_tok or "")):
                    norm_t = normalize_ecu_hex(sub_tok)
                    if norm_t in protected_dmes and norm_t not in inferred_targets:
                        inferred_targets.append(norm_t)

            esys_run_cwd = cfg.paths.esys_home / "lib" / "environment"
            adv_artifacts = _collect_existing_artifact_paths(
                extras,
                inspect_all_text=(cmd_lower in no_conn_lower),
                base_dir=esys_run_cwd,
                extra_base_dirs=(cfg.paths.esys_home,),
                cmd_lower=cmd_lower,
            )
            if fa_xml_path and Path(fa_xml_path).exists():
                adv_artifacts["fa_xml"] = fa_xml_path
            if svt_xml_path and Path(svt_xml_path).exists():
                adv_artifacts["svt_xml"] = svt_xml_path

            _adv_dry, _adv_live = _build_guarded_esys_batch_callbacks(
                cmd=cmd,
                extras=extras,
                no_conn_lower=no_conn_lower,
                should_attach_conn=should_attach_conn,
                use_server=use_server,
                log_prefix="esys_adv",
                secure_diagnostics=False,
            )

            spec = GuardedPlanSpec(
                audit_event="esys_ecu_advanced",
                op=cmd_lower,
                risk=risk,
                bus_owner="esys",
                bus_operation=f"esys_adv_{cmd}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=fa_xml_path,
                use_server=use_server,
                target_ecus_hex=inferred_targets,
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths=adv_artifacts,
                extra_plan_fields={
                    "extra_args": extras,
                    "ecu_list": list(ecu_list or []),
                    "attach_connection_config": should_attach_conn,
                },
                blocked_message=f"SafetyGate blocked '{cmd}' (risk={risk}).",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_adv_dry,
                    live_fn=_adv_live,
                )
            )

        if "-connection" in extra_flags_lower:
            prop_err = _validate_properties_target_binding(
                extras,
                expected_vin=eff_vin,
                expected_ip=eff_ip,
                expected_port=_default_psdz_port(interface),
                base_dir=cfg.paths.esys_home / "lib" / "environment",
                extra_base_dirs=(cfg.paths.esys_home,),
                require_bound_target=bool(eff_ip or eff_vin),
            )
            if prop_err:
                return err_response("ERR_SAFETY_BLOCKED", prop_err, extra={"blocked_by_safety": True})

        is_live_vehicle_ro = cmd_lower not in no_conn_lower
        if is_live_vehicle_ro and not should_attach_conn and not use_server and "-connection" not in extra_flags_lower:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"attach_connection_config=False is blocked for live read-only E-Sys command '{cmd}' when use_server=False and no -connection is given "
                "(prevents unbound default connection outside bus/target verification).",
                extra={"blocked_by_safety": True},
            )

        args = [cmd] + extras
        conn_cfg_str = ""
        if should_attach_conn and not use_server and "-connection" not in extra_flags_lower:
            conn_cfg = esys_cli.write_connection_config(
                project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin
            )
            conn_cfg_str = str(conn_cfg)
            args += ["-connection", conn_cfg_str]

        if not dry_run and (is_live_vehicle_ro or should_attach_conn or "-connection" in extra_flags_lower or use_server):
            res = orch.execute_readonly(
                owner="esys",
                operation=f"esys_adv_{cmd}",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=use_server,
                fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix="esys_adv"),
            )
        else:
            res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run, log_prefix="esys_adv")
        if conn_cfg_str:
            res["connection_config"] = conn_cfg_str
        safety.write_audit("esys_ecu_advanced", {"cmd": cmd, "dry_run": dry_run, "ok": res.get("ok")})
        return _json(res)

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_secure_diagnostics(
        action: str = "status",
        operation: str = "",
        sections: list[str] | None = None,
        diag_addrs: list[str] | None = None,
        extra_args: list[str] | None = None,
        perform_auth_service29: bool = True,
        unlock_gateway: bool = False,
        tls_allowed: bool = True,
        secure_diagnostics_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        fa_xml_path: str = "",
        svt_ist_xml_path: str = "",
        svt_soll_xml_path: str = "",
        tal_xml_path: str = "",
        ecu_uids: list[str] | None = None,
        kds_id: str = "",
        kds_sp25: bool = False,
        out_token_file: str = "",
        allow_dme_flash: bool = False,
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """First-class BMW Secure Diagnostics manager (PSdZ 4.62 + E-Sys 25.10 + offline SFA Token descriptions): `action='describe_sfa'` (offline SFA Feature ID lookup); `action='status'` (SecOC, IPsec, MACsec, ACL, SFA with human-readable descriptions, ECU modes/UIDs, CA certs, Service 29); `action='kds_check'` (read-only PSdZ KDS component protection/refurbish check); `action='token_request'` (legal offline ProgrammingTokenManagement request export); `action='batch_read'`; `action='lifecycle'` (guarded `security_lifecycle` operations requiring >=13.2V, live measured telemetry, DME protection, Golden Backup & `confirm_plan_hash`)."""
        act = (action or "status").strip().lower()
        if act == "describe_sfa":
            if operation and operation.strip():
                return _json({"ok": True, "action": "describe_sfa", "sfa": lookup_sfa_description(operation)})
            return _json({"ok": True, "action": "describe_sfa", "count": len(SFA_TOKEN_DESCRIPTIONS), "sfa_descriptions": SFA_TOKEN_DESCRIPTIONS})

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if act == "kds_check":
            kds_p = _build_psdz_live_params(
                interface=interface,
                enet_ip=eff_ip,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                vin=eff_vin,
                sp25=kds_sp25,
                quick_check=True,
            )
            if kds_id:
                kds_p["kds_id"] = kds_id
            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "action": "kds_check",
                    "live_executed": False,
                    "params": kds_p,
                    "next_step": "Pass dry_run=False to execute live PSdZ KDS component protection check against the vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_kds_check",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call("live_kds_check", kds_p, timeout_s=120.0),
            )
            safety.write_audit("esys_secure_diagnostics", {"action": "kds_check", "vin": eff_vin, "ok": res.get("ok")})
            return _bounded(res, prefix="kds_check")

        if act == "token_request":
            exports_root = cfg.paths.exports_dir.resolve()
            if out_token_file:
                try:
                    out_tok = str(_resolve_safe_export_path(out_token_file, exports_root, allowed_exts={".json", ".xml", ".txt", ".bin"}))
                except ValueError as ve:
                    return err_response("ERR_INVALID_INPUT", str(ve))
            else:
                out_tok = str(exports_root / f"prog_token_req_{unique_tag()}.json")
            Path(out_tok).parent.mkdir(parents=True, exist_ok=True)
            if ecu_uids:
                res = esys_java.call(
                    "live_programming_token_request",
                    {"mode": "protection_token_offline", "ecu_uids": ecu_uids, "out_file": out_tok},
                    timeout_s=60.0,
                )
                return _json(res)
            if not (eff_vin and tal_xml_path and svt_ist_xml_path and svt_soll_xml_path):
                return err_response(
                    "ERR_INVALID_INPUT",
                    "Provide ecu_uids (for offline protection_token_offline) OR vin + tal_xml_path + svt_ist_xml_path + svt_soll_xml_path (for live programming_tokens).",
                )
            tok_p = _build_psdz_live_params(
                interface=interface,
                enet_ip=eff_ip,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                vin=eff_vin,
                mode="programming_tokens",
                tal_file=tal_xml_path,
                svt_ist_file=svt_ist_xml_path,
                svt_soll_file=svt_soll_xml_path,
                out_file=out_tok,
            )
            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "action": "token_request",
                    "live_executed": False,
                    "params": tok_p,
                    "next_step": "Pass dry_run=False to execute live PSdZ programming token request against the vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_prog_token_req",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call("live_programming_token_request", tok_p, timeout_s=120.0),
            )
            return _bounded(res, prefix="token_request")

        if act == "status":
            if unlock_gateway:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "unlock_gateway=True is a privileged gateway state-changing action and is NOT permitted in read-only action='status'. Use action='lifecycle', operation='unlock_gateway' with full SafetyGate preflight.",
                    extra={"blocked_by_safety": True},
                )
            if perform_auth_service29 and not is_valid_vin(eff_vin):
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    "perform_auth_service29=True performs live Service 29 authentication on the vehicle and requires a verified 17-character VIN "
                    "(run vehicle_connect first, pass explicit vin=..., or set perform_auth_service29=False for passive read-only status).",
                )
            params = _build_psdz_live_params(
                interface=interface,
                enet_ip=eff_ip,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                vin=eff_vin,
                tls_allowed=tls_allowed,
                perform_auth_service29=perform_auth_service29,
                unlock_gateway=False,
            )
            if sections:
                params["sections"] = sections
            if diag_addrs:
                params["diag_addrs"] = diag_addrs
            if perform_auth_service29:
                # UDS 0x29 authentication mutates live diagnostic session auth state (#67):
                # ALWAYS route through ExecutionOrchestrator.execute_guarded (external_bus_state, confirm_plan_hash, telemetry/standstill)!
                def _auth29_params(ctx: ResolvedExecutionContext) -> dict[str, Any]:
                    p29 = _build_psdz_live_params(
                        interface=ctx.interface,
                        enet_ip=ctx.enet_ip,
                        project=ctx.project,
                        vehicle_info=ctx.vehicle_info,
                        vin=ctx.vin,
                        tls_allowed=tls_allowed,
                        perform_auth_service29=True,
                        unlock_gateway=False,
                    )
                    if sections:
                        p29["sections"] = sections
                    if diag_addrs:
                        p29["diag_addrs"] = diag_addrs
                    return p29

                def _auth29_live(ctx: ResolvedExecutionContext, _pf: Any, _grant: LiveExecutionGrant) -> dict[str, Any]:
                    r29 = esys_java.call("live_secure_diagnostics", _auth29_params(ctx), timeout_s=120.0, mutating=True)
                    enrich_sfa_output(r29)
                    return r29

                auth29_spec = GuardedPlanSpec(
                    audit_event="esys_secure_diagnostics",
                    op="secure_diag_status_auth29",
                    risk="service_actuation",
                    bus_owner="esys",
                    bus_operation="esys_secdiag_auth29",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    project=project,
                    vehicle_info=vehicle_info,
                    fa_xml_for_target=fa_xml_path,
                    use_server=False,
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    extra_plan_fields={
                        "action": "status",
                        "perform_auth_service29": True,
                        "tls_allowed": tls_allowed,
                        "sections": list(sections or []),
                        "diag_addrs": list(diag_addrs or []),
                    },
                    blocked_message="SafetyGate blocked UDS Service 29 authenticated secure diagnostics status.",
                )
                return _bounded(
                    orch.execute_guarded(
                        auth29_spec,
                        dry_run=dry_run,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=lambda ctx, _pf: {
                            "ok": True,
                            "action": "status",
                            "live_executed": False,
                            "would_perform_auth_service29": True,
                            "params": _auth29_params(ctx),
                        },
                        live_fn=_auth29_live,
                    ),
                    prefix="secure_diag",
                )
            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "action": "status",
                    "live_executed": False,
                    "params": params,
                    "note": "Dry-run preview for read-only secure diagnostics status. Pass dry_run=False to query the live vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_secure_diagnostics_status",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call("live_secure_diagnostics", params, timeout_s=120.0),
            )
            enrich_sfa_output(res)
            safety.write_audit("esys_secure_diagnostics", {"action": "status", "vin": eff_vin, "ok": res.get("ok")})
            return _bounded(res, prefix="secure_diag")

        ro_map: dict[str, str] = {
            "read_secoc_state": "-readSecOCState",
            "read_secoc_details": "-readSecOCDetails",
            "get_secoc_counter": "-getSecOCCounter",
            "get_secoc_master_counter": "-getSecOCMasterCounter",
            "read_ipsec_status": "-readIPsecStatus",
            "read_ipsec_bitmask": "-readIpsecBitmask",
            "check_cert": "-checkCERT",
            "check_persistent_cert": "-checkPersistentCert",
            "read_cert": "-readCERT",
            "read_lcs": "-readLcs",
            "read_acl": "-readAcl",
            "read_basic_security_features": "-readBasicSecurityFeatures",
            "discover_all_feature_status": "-discoverAllFeatureStatus",
            "verify_secure_tokens": "-verifySecureTokens",
            "verify_secure_tokens_vehicle": "-verifySecureTokensVehicle",
            "read_token_import_status": "-readSecureTokenImportStatus",
            "print_public_key": "-printPublicKey",
            "print_client_cert_expiry": "-printClientCertificateExpirationDate",
            "get_tls_certificates": "-getTLSCertificates",
            "is_token_for_secure_flash_required": "-isTokenForSecureFlashRequired",
        }
        lifecycle_map: dict[str, str] = {
            "set_secoc_counter": "-setSecOCCounter",
            "set_secoc_master_counter": "-setSecOCMasterCounter",
            "activate_secoc": "-activateSecOC",
            "deactivate_secoc": "-deactivateSecOC",
            "write_ipsec_bitmask": "-writeIpsecBitmask",
            "generate_write_ipsec_bitmask": "-generateWriteIpsecBitmask",
            "activate_ipsec": "-activateIPsec",
            "deactivate_ipsec": "-deactivateIPsec",
            "lock_ipsec": "-lockIPsec",
            "activate_macsec": "-activateMACsec",
            "deactivate_macsec": "-deactivateMACsec",
            "lock_macsec": "-lockMACsec",
            "cert_execution": "-certexecution",
            "write_bindings": "-writeBindings",
            "generate_csr": "-generateCSR",
            "write_csr_to_file": "-writeCsrToFile",
            "delete_cert": "-deleteCert",
            "delete_cert_keys": "-deleteCertKeys",
            "delete_cert_timestamps": "-deleteCertTimestamps",
            "import_client_cert": "-importClientCertificate",
            "import_service29_cert": "-importService29Cert",
            "import_swl_sec_cert": "-importSwlSecCertificate",
            "write_secure_tokens": "-writeSecureTokens",
            "delete_secure_token": "-deleteSecureToken",
            "clear_secure_token": "-clearSecureToken",
            "switch_ecu_mode_field": "-switchEcuModeField",
            "switch_ecu_mode": "-switchEcuMode",
            "set_lcs": "-setLcs",
            "write_lcs_token": "-writeLcsToken",
            "activate_acl": "-activateAcl",
            "deactivate_acl": "-deactivateAcl",
            "auth_sfa": "-authenticationSfa",
            "remove_auth_sfa": "-removeAuthenticationSfa",
            "auth_coding": "-authenticationCoding",
        }

        if act == "list_operations":
            return _json({
                "ok": True,
                "live_status_sections": ["secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "ecu_mode", "sfa"],
                "batch_read_operations": sorted(ro_map),
                "lifecycle_operations": sorted(list(lifecycle_map) + ["unlock_gateway"]),
            })

        op_key = (operation or "").strip().lower()
        extras = list(extra_args or [])
        extra_flags_lower = [a.strip().lower() for a in extras if isinstance(a, str) and a.strip().startswith("-")]
        disallowed_sec_cmds = (
            (ALLOWED_BATCH_COMMANDS - {"-help", "-?"})
            | SERVER_BATCH_COMMANDS
            | {"-server", "-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
        )
        sec_secondary_hits = [fl for fl in extra_flags_lower if fl in disallowed_sec_cmds]
        if sec_secondary_hits:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Blocked forbidden/secondary E-Sys command flag(s) in extra_args: {sec_secondary_hits}.",
                extra={"blocked_by_safety": True, "blocked_flags": sec_secondary_hits},
            )
        sec_out_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
        if sec_out_err:
            return err_response("ERR_INVALID_INPUT", sec_out_err)

        no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}

        if act == "batch_read":
            cmd = ro_map.get(op_key)
            if not cmd:
                return err_response("ERR_INVALID_INPUT", f"Unknown batch_read operation '{operation}'. Valid: {sorted(ro_map)}")
            if any(f not in SAFE_AUX_PARAM_FLAGS for f in extra_flags_lower):
                return err_response("ERR_SAFETY_BLOCKED", "Non-allowlisted flag in batch_read extra_args.", extra={"blocked_by_safety": True})
            if "-connection" in extra_flags_lower:
                prop_err = _validate_properties_target_binding(
                    extras,
                    expected_vin=eff_vin,
                    expected_ip=eff_ip,
                    expected_port=_default_psdz_port(interface),
                    base_dir=cfg.paths.esys_home / "lib" / "environment",
                    extra_base_dirs=(cfg.paths.esys_home,),
                    require_bound_target=bool(eff_ip or eff_vin),
                )
                if prop_err:
                    return err_response("ERR_SAFETY_BLOCKED", prop_err, extra={"blocked_by_safety": True})
            args = [cmd] + extras
            conn_cfg_str = ""
            if cmd.lower() not in no_conn_lower and not use_server and "-connection" not in extra_flags_lower:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin,
                    secure_diagnostics=secure_diagnostics_connection,
                )
                conn_cfg_str = str(conn_cfg)
                args += ["-connection", conn_cfg_str]
            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True, log_prefix=f"secdiag_{op_key}", mutating=False)
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation=f"esys_secdiag_{op_key}",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix=f"secdiag_{op_key}", mutating=False),
                )
            if conn_cfg_str:
                res["connection_config"] = conn_cfg_str
            return _json(res)

        if act == "lifecycle":
            if op_key == "unlock_gateway":
                def _gw_unlock_params(ctx: ResolvedExecutionContext) -> dict[str, Any]:
                    p_u = _build_psdz_live_params(
                        interface=ctx.interface,
                        enet_ip=ctx.enet_ip,
                        project=ctx.project,
                        vehicle_info=ctx.vehicle_info,
                        vin=ctx.vin,
                        tls_allowed=tls_allowed,
                        perform_auth_service29=perform_auth_service29,
                        unlock_gateway=True,
                    )
                    if sections:
                        p_u["sections"] = sections
                    if diag_addrs:
                        p_u["diag_addrs"] = diag_addrs
                    return p_u

                gw_spec = GuardedPlanSpec(
                    audit_event="esys_secure_diagnostics",
                    op="secure_lifecycle_unlock_gateway",
                    risk="security_lifecycle",
                    bus_owner="esys",
                    bus_operation="esys_seclife_unlock_gateway",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    project=project,
                    vehicle_info=vehicle_info,
                    fa_xml_for_target=fa_xml_path,
                    use_server=False,
                    # Gateway unlock targets only the central gateway (not DME 0x12/0x13); still enforces full security_lifecycle gate!
                    target_ecus_hex=[],
                    allow_dme_flash=allow_dme_flash,
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    extra_plan_fields={
                        "operation": "unlock_gateway",
                        "tls_allowed": tls_allowed,
                        "perform_auth_service29": perform_auth_service29,
                        "sections": list(sections or []),
                        "diag_addrs": list(diag_addrs or []),
                    },
                    blocked_message="SafetyGate blocked privileged gateway unlock (risk=security_lifecycle).",
                )
                return _bounded(
                    orch.execute_guarded(
                        gw_spec,
                        dry_run=dry_run,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=lambda ctx, _pf: {"ok": True, "operation": "unlock_gateway", "params_preview": _gw_unlock_params(ctx)},
                        live_fn=lambda ctx, _pf, _g: esys_java.call("live_secure_diagnostics", _gw_unlock_params(ctx), timeout_s=120.0, mutating=True),
                    ),
                    prefix="seclife_unlock_gw",
                )

            if "-connection" in extra_flags_lower:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Custom '-connection' in extra_args is blocked for security_lifecycle operations to prevent target/VIN redirect bypass.",
                    extra={"blocked_by_safety": True},
                )
            cmd = lifecycle_map.get(op_key)
            if not cmd:
                return err_response("ERR_INVALID_INPUT", f"Unknown lifecycle operation '{operation}'. Valid: {sorted(list(lifecycle_map) + ['unlock_gateway'])}")

            esys_life_cwd = cfg.paths.esys_home / "lib" / "environment"
            _life_dry, _life_live = _build_guarded_esys_batch_callbacks(
                cmd=cmd,
                extras=extras,
                no_conn_lower=no_conn_lower,
                should_attach_conn=(cmd.lower() not in no_conn_lower),
                use_server=use_server,
                log_prefix=f"seclife_{op_key}",
                secure_diagnostics=secure_diagnostics_connection,
            )

            life_artifacts = _collect_existing_artifact_paths(
                extras,
                inspect_all_text=(cmd.lower() in no_conn_lower),
                base_dir=esys_life_cwd,
                extra_base_dirs=(cfg.paths.esys_home,),
                cmd_lower=cmd.lower(),
            )
            if fa_xml_path and Path(fa_xml_path).exists():
                life_artifacts["fa_xml"] = fa_xml_path

            life_protected = _protected_dme_addrs(cfg)
            life_scoped_allowlist = {"-deletesecuretoken", "-clearsecuretoken"}
            life_has_svt = any(str(a or "").strip().lower() == "-svt" for a in extras)
            life_explicit_targets: list[str] = []
            life_has_unparseable_diag = False
            idx_l = 0
            while idx_l < len(extras):
                if str(extras[idx_l] or "").strip().lower() == "-diagaddress":
                    if idx_l + 1 >= len(extras):
                        life_has_unparseable_diag = True
                        idx_l += 1
                        continue
                    raw_da_l = str(extras[idx_l + 1] or "").strip()
                    sub_toks_l = [t for t in re.split(r"[,;=:\s]+", raw_da_l) if t]
                    if not sub_toks_l:
                        life_has_unparseable_diag = True
                    for sub_tok in sub_toks_l:
                        nt = normalize_ecu_hex(sub_tok)
                        if not nt:
                            life_has_unparseable_diag = True
                        elif nt not in life_explicit_targets:
                            life_explicit_targets.append(nt)
                    idx_l += 2
                else:
                    idx_l += 1
            life_targets = (
                list(life_explicit_targets)
                if (life_explicit_targets and not life_has_unparseable_diag and cmd.lower() in life_scoped_allowlist and not life_has_svt)
                else list(life_protected)
            )
            for raw_tok in (str(a) for a in extras):
                for sub_tok in re.split(r"[,;=:\s]+", raw_tok):
                    nt = normalize_ecu_hex(sub_tok)
                    if nt in life_protected and nt not in life_targets:
                        life_targets.append(nt)

            spec = GuardedPlanSpec(
                audit_event="esys_secure_diagnostics",
                op=f"secure_lifecycle_{op_key}",
                risk="security_lifecycle",
                bus_owner="esys",
                bus_operation=f"esys_seclife_{op_key}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=fa_xml_path,
                use_server=use_server,
                target_ecus_hex=life_targets,
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths=life_artifacts,
                extra_plan_fields={
                    "cmd": cmd,
                    "operation": op_key,
                    "extra_args": extras,
                    "secure_diagnostics_connection": secure_diagnostics_connection,
                },
                blocked_message=f"SafetyGate blocked security_lifecycle operation '{op_key}'.",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_life_dry,
                    live_fn=_life_live,
                )
            )

        return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: 'status', 'kds_check', 'token_request', 'batch_read', 'lifecycle', 'list_operations'.")

    # =========================================================================
    # GROUP C: ISTA+ 4.62.11 — Offline Knowledge Base & Engineering (7 tools)
    # =========================================================================

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_vin_decode(vin: str) -> str:
        """Decode a 17-character BMW VIN offline (WMI, plant, 1997-2026 model year, ISO 3779 check digit, F48/F56/UKL2 type-code table) and check ISTA+ KB readiness."""
        return _json(ista_kb.decode_vin_offline(vin))

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_search_documents(
        query: str,
        info_type: str = "",
        model_filter: str = "",
        limit: int = 20,
    ) -> str:
        """BM25-ranked FTS5 search across 47.6 GB ISTA+ 4.62.11 ENGB + OTHER databases (REP, SSP, PIB, EBO, CON, AZD, TD, FUB, FEB, SPE, SIT, SBS, TOOL, HINT, INTRO)."""
        return _bounded(ista_kb.search_documents(query, info_type=info_type, model_filter=model_filter, limit=limit), prefix="ista_search")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_get_document(
        doc_id: str,
        export_raw: bool = True,
        export_streams: bool = False,
        export_media: bool = False,
        max_media: int = 12,
        max_chars: int = 12000,
        source_db: str = "",
    ) -> str:
        """Fetch full readable text, metadata, parsed PIB pinout table (if applicable), and optionally export raw XML/SVG plus embedded technical illustrations/stream media (`export_media=True`) from ISTA+."""
        return _bounded(
            ista_kb.get_document(
                doc_id,
                export_raw=export_raw,
                export_streams=export_streams,
                export_media=export_media,
                max_media=max_media,
                max_chars=max_chars,
                source_db=source_db,
            ),
            prefix="ista_doc",
        )

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_wiring_diagram(
        query: str = "",
        model_filter: str = "",
        export_stream_id: int | None = None,
        limit: int = 15,
    ) -> str:
        """Search BMW wiring diagrams (SSP in ENGB+OTHER), connector pinouts (PIB), and plug images (CON), or export a graphic/SVG/PDF stream asset by ID."""
        if export_stream_id is not None:
            return _json(ista_kb.export_stream_asset(export_stream_id))
        if not query.strip():
            return err_response("ERR_INVALID_INPUT", "Provide `query` to search wiring diagrams or `export_stream_id` to export a stream asset.")
        return _bounded(ista_kb.search_wiring_and_pinouts(query, model_filter=model_filter, limit=limit), prefix="ista_wiring")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_component_lookup(
        component_id: str = "",
        mode: str = "lookup",
        doc_id: str = "",
        highlight_ids: list[str] | None = None,
        export_highlighted: bool = True,
        model_filter: str = "",
        limit: int = 5,
        include_full_snippets: bool = False,
    ) -> str:
        """BMW Electrical Engineering Workbench: `mode='lookup'` cross-references any component/connector/fuse/splice (`A258`, `X258*1B`, `F54`, `Z7`) across SSP+PIB+EBO+CON+FUB with parsed pinout table (compact snippets by default, `include_full_snippets=True` for verbose); `mode='inspect_svg'` parses an SVG wiring diagram into control units/fuses/connectors/splices/buses AND exports a CSS-highlighted `.svg`!"""
        m = mode.strip().lower()
        if m == "inspect_svg":
            if not doc_id:
                return err_response("ERR_INVALID_INPUT", "doc_id is required for mode='inspect_svg'")
            return _bounded(
                ista_kb.inspect_svg_diagram(doc_id, highlight_ids=highlight_ids, export_highlighted=export_highlighted),
                prefix="svg_inspect",
            )
        if m == "lookup":
            if not component_id:
                return err_response("ERR_INVALID_INPUT", "component_id is required for mode='lookup' (e.g. 'A258', 'X258*1B', 'F54')")
            return _bounded(
                ista_kb.lookup_component(
                    component_id,
                    model_filter=model_filter,
                    limit=limit,
                    include_full_snippets=include_full_snippets,
                ),
                prefix="comp_lookup",
            )
        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Use 'lookup' or 'inspect_svg'.")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_torques_and_specs(
        query: str,
        mode: str = "torques",
        model_filter: str = "",
        limit: int = 15,
    ) -> str:
        """Workshop specifications extractor: `mode='torques'` parses BMW tightening torques (AZD + `tigh:` Nm / angle / replace-bolt specs); `mode='fluids'` extracts operating fluids, Longlife oil approvals, fill capacities & technical data (`SBS`/`SI-ENCLOSURE`/`TD`)."""
        m = mode.strip().lower()
        if m in ("torques", "azd"):
            return _bounded(ista_kb.search_torques(query, model_filter=model_filter, limit=limit), prefix="ista_torques")
        if m in ("fluids", "specs", "sbs", "td"):
            return _bounded(ista_kb.search_fluids_and_specs(query, model_filter=model_filter, limit=limit), prefix="ista_fluids")
        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Use 'torques' or 'fluids'.")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_fault_lookup(
        fault_hex: str,
        sgbd_hint: str = "",
        model_filter: str = "",
        search_all_prgs: bool = False,
        limit: int = 15,
    ) -> str:
        """Look up a BMW hex DTC (e.g. 8041B6, 140010) in BOTH ISTA+ XML KB (`<FKB>` prioritized, hex + decimal) AND factory `.prg` SGBD fault tables (optional full 1,433-PRG scan)."""
        try:
            kb_res = ista_kb.lookup_fault_in_kb(fault_hex, model_filter=model_filter, limit=limit)
        except Exception as exc:  # noqa: BLE001
            kb_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "results": [], "count": 0}
        try:
            prg_res = ista_net.call("ediabas_lookup_dtc", {"fault_hex": fault_hex, "sgbd_hint": sgbd_hint, "search_all": search_all_prgs, "limit": limit})
        except Exception as exc:  # noqa: BLE001
            prg_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": [], "count": 0}
        kb_ok = bool(kb_res.get("ok"))
        prg_ok = bool(prg_res.get("ok"))
        ok = bool(kb_ok or prg_ok)
        out_fl: dict[str, Any] = {
            "ok": ok,
            "partial": ok and (kb_ok != prg_ok),
            "sources_ok": {"ista_kb": kb_ok, "ediabas_prg": prg_ok},
            "fault_hex": kb_res.get("fault_hex") or fault_hex,
            "fault_decimal": kb_res.get("fault_decimal"),
            "prg_factory_hits": prg_res.get("hits", []),
            "prg_hit_count": prg_res.get("count", 0),
            "ista_kb_hits": kb_res.get("results", []),
            "ista_kb_count": kb_res.get("count", 0),
        }
        if not kb_res.get("ok") and kb_res.get("error"):
            out_fl["kb_error"] = kb_res.get("error")
        if not prg_res.get("ok") and (prg_res.get("error") or prg_res.get("error_text")):
            out_fl["prg_error"] = prg_res.get("error") or prg_res.get("error_text")
        return _bounded(out_fl, prefix="fault_lookup")

    # =========================================================================
    # GROUP D: ISTA+ 4.62.11 — Diagnostics, Test Plan, ABL & TestAutomation (6 tools)
    # =========================================================================

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def ista_vehicle_test(
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        sgbd_list: list[str] | None = None,
        scan_mode: str = "auto",
        series_hint: str = "",
        include_freeze_frames: bool = False,
        decode_faults: bool = True,
        compact: bool = True,
    ) -> str:
        """Universal BMW Group vehicle ECU & fault scan via ISTA's genuine EDIABAS engine (`auto`, `groups`, `eseries`, `motorrad`, `f48_prg`, or `functional`). Covers ALL E/F/G/U/I/MINI/RR/Motorrad ECUs (incl. V8/V12 `g_motor2` & EV `g_sme`/`g_eme`)."""
        mode = scan_mode.lower().strip()
        valid_vt_scan_modes = {"auto", "groups", "f48_groups", "f48_prg", "eseries", "motorrad", "functional"}
        if mode not in valid_vt_scan_modes:
            return err_response("ERR_INVALID_INPUT", f"Unknown scan_mode '{scan_mode}'. Valid: {sorted(valid_vt_scan_modes)}")
        if mode == "functional" and sgbd_list is not None:
            return err_response(
                "ERR_INVALID_INPUT",
                "scan_mode='functional' probes the platform functional PRG and does not accept sgbd_list; omit sgbd_list or use scan_mode='groups'.",
            )
        if sgbd_list is not None:
            cleaned_sgbds = [str(s).strip() for s in sgbd_list if str(s or "").strip()]
            if not cleaned_sgbds:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "sgbd_list cannot be empty; omit sgbd_list to scan default ECU groups.",
                )
            sgbd_list = cleaned_sgbds
        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        _, _, _, eff_ip = _resolve_live_ctx(arbiter, enet_ip=eff_target, interface=interface)
        ctx_now = _fresh_vehicle_ctx(arbiter)
        inferred_arch = _infer_vehicle_architecture(series_hint=series_hint, ctx_prev=ctx_now, interface=interface, target=eff_ip)
        arch = inferred_arch or "BN2020"
        results: list[dict[str, Any]] = []
        dtc_reads_ok = 0
        dtc_reads_failed = 0
        dtc_failed_ecus: list[str] = []
        with _ediabas_bus_lease("ista_operation", "ista_vehicle_test", interface=interface, target_ip=eff_ip):
            probed_func_prg = ""
            if not inferred_arch and mode in ("auto", "functional"):
                arch, probed_func_prg = _probe_live_architecture_with_prg(interface=interface, target=eff_ip, owner="ista_operation")
            if mode == "functional":
                ctx_target_ok = bool(
                    ctx_now
                    and (not eff_ip or not ctx_now.get("target_ip") or str(ctx_now.get("target_ip")).strip().lower() == str(eff_ip).strip().lower())
                    and (not ctx_now.get("interface") or str(ctx_now.get("interface")).strip().upper() == interface.strip().upper())
                )
                eff_ser = (series_hint or (str(ctx_now.get("series") or "") if ctx_target_ok else "")).strip()
                plat_fn = resolve_bmw_platform(eff_ser) if eff_ser else {}
                if plat_fn and plat_fn.get("architecture") != "UNKNOWN" and plat_fn.get("functional_prg") == "":
                    return err_response(
                        "ERR_UNSUPPORTED_OPERATION",
                        f"Series '{plat_fn.get('series') or eff_ser}' (pre-CAS DS2 platform) does not support functional broadcast PRG scanning; use scan_mode='eseries' or scan_mode='groups'.",
                        extra={"series": plat_fn.get("series") or eff_ser, "architecture": plat_fn.get("architecture")},
                    )
                func_prg = str(plat_fn.get("functional_prg") or "") or probed_func_prg or (
                    "e89x" if arch == "BN2000_E_SERIES" else ("x_k001" if arch == "MOTORRAD" else "f01")
                )
                id_res = ista_net.call("ediabas_job", {"sgbd": func_prg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                lt_id = _latch_if_unresolved(id_res, owner="ista_operation", operation=f"vehicle_test_ident_{func_prg}", default_proc="BmwIstaBridge.exe")
                if lt_id is not None:
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        f"ista_vehicle_test aborted on UNKNOWN IDENT_FUNKTIONAL ({func_prg}); bus latched safely.",
                        extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_id.get("persisted")), "unresolved_operation": lt_id, "ident_funktional": id_res},
                    )
                fs_res = ista_net.call("ediabas_job", {"sgbd": func_prg, "job": "FS_LESEN_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                lt_fs = _latch_if_unresolved(fs_res, owner="ista_operation", operation=f"vehicle_test_fs_{func_prg}", default_proc="BmwIstaBridge.exe")
                if lt_fs is not None:
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        f"ista_vehicle_test aborted on UNKNOWN FS_LESEN_FUNKTIONAL ({func_prg}); bus latched safely.",
                        extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_fs.get("persisted")), "unresolved_operation": lt_fs, "ident_funktional": id_res, "fs_lesen_funktional": fs_res},
                    )
                def _norm_func_ecu_key(row_d: dict[str, Any]) -> str:
                    ru = {str(k).upper(): v for k, v in row_d.items()}
                    for ak in ("ID_SG_ADR", "ADR", "ECU_ADR"):
                        if ak in ru and ru[ak] is not None and str(ru[ak]).strip() != "":
                            av = ru[ak]
                            if isinstance(av, int) and not isinstance(av, bool):
                                return f"0x{av:02X}"
                            s_av = str(av).strip()
                            try:
                                if s_av.lower().startswith("0x"):
                                    return f"0x{int(s_av, 16):02X}"
                                if re.fullmatch(r"[0-9A-Fa-f]{1,2}", s_av):
                                    return f"0x{int(s_av, 16):02X}"
                            except ValueError:
                                pass
                            return s_av.upper()
                    return str(ru.get("VARIANTE") or "").strip().upper()

                func_failed_sets: list[dict[str, Any]] = []
                ident_addrs: set[str] = set()
                fs_addrs: set[str] = set()
                worker_read_loss = False
                for job_label, job_res in (("ident_funktional", id_res), ("fs_lesen_funktional", fs_res)):
                    if not isinstance(job_res, dict):
                        continue
                    sets_list = job_res.get("sets") or []
                    saw_missing_in_sets = False
                    for idx_s, row_s in enumerate(sets_list[1:], start=1):
                        if not isinstance(row_s, dict):
                            continue
                        ru_s = {str(k).upper(): v for k, v in row_s.items()}
                        st_val = str(ru_s.get("JOB_STATUS") or ru_s.get("STATUS") or "").strip().upper()
                        ecu_adr = _norm_func_ecu_key(row_s)
                        if st_val in ("OKAY", "OK") and ecu_adr:
                            if job_label == "ident_funktional":
                                ident_addrs.add(ecu_adr)
                            else:
                                fs_addrs.add(ecu_adr)
                        if not st_val or st_val not in ("OKAY", "OK"):
                            if not st_val:
                                saw_missing_in_sets = True
                            func_failed_sets.append({"job": job_label, "set_index": idx_s, "status": st_val or "MISSING_STATUS", "ecu": ecu_adr})
                    if (
                        job_res.get("missing_job_status")
                        or job_res.get("job_status_missing")
                        or int(job_res.get("missing_ecu_job_status_sets") or 0) > 0
                    ) and not saw_missing_in_sets:
                        func_failed_sets.append({"job": job_label, "set_index": 0, "status": "MISSING_STATUS", "ecu": ""})
                    if (
                        job_res.get("partial_ecu_errors")
                        or job_res.get("binary_truncated")
                        or int(job_res.get("unread_sets_count") or 0) > 0
                        or int(job_res.get("unread_fields_count") or 0) > 0
                    ):
                        worker_read_loss = True
                        func_failed_sets.append({
                            "job": job_label,
                            "set_index": 0,
                            "status": "PARTIAL_WORKER_READ_LOSS",
                            "ecu": "",
                        })
                # Compare normalized ECU addresses seen in IDENT_FUNKTIONAL vs FS_LESEN_FUNKTIONAL (#466)
                missing_fs_ecus = sorted(ident_addrs - fs_addrs)
                for m_adr in missing_fs_ecus:
                    func_failed_sets.append({"job": "fs_lesen_funktional", "set_index": 0, "status": "MISSING_IN_FS_LESEN", "ecu": m_adr})
                fs_failed_sets = [f for f in func_failed_sets if f["job"] == "fs_lesen_funktional"]
                ident_ok_flag = bool(id_res.get("ok"))
                fs_ok_flag = bool(fs_res.get("ok"))
                any_func_ecu = bool(ident_addrs or fs_addrs)
                dtc_scan_complete = ident_ok_flag and fs_ok_flag and any_func_ecu and not func_failed_sets and not missing_fs_ecus and not worker_read_loss
                partial_func = bool(func_failed_sets) or (ident_ok_flag != fs_ok_flag) or bool(missing_fs_ecus) or worker_read_loss or (not any_func_ecu and (ident_ok_flag or fs_ok_flag))
                return _bounded({
                    "ok": bool(ident_ok_flag and fs_ok_flag and bool(fs_addrs)),
                    "dtc_read_ok": bool(fs_ok_flag and bool(fs_addrs) and not fs_failed_sets),
                    "dtc_scan_complete": dtc_scan_complete,
                    "partial_scan": partial_func,
                    "functional_failed_sets": func_failed_sets,
                    **({"missing_fs_ecus": missing_fs_ecus} if missing_fs_ecus else {}),
                    "scan_mode": mode,
                    "functional_prg": func_prg,
                    "ident_funktional": id_res,
                    "fs_lesen_funktional": fs_res,
                }, prefix="vehicle_test")

            if sgbd_list:
                targets = list(sgbd_list)
            elif mode == "f48_prg":
                arch = "BN2020"
                targets = list(F48_UKL2_PRGS)
            elif mode == "f48_groups":
                arch = "BN2020"
                targets = list(F48_UKL2_GROUPS)
            elif mode == "eseries":
                arch = "BN2000_E_SERIES"
                targets = list(UNIVERSAL_SCAN_GROUPS["BN2000_E_SERIES"])
            elif mode == "motorrad":
                arch = "MOTORRAD"
                targets = list(UNIVERSAL_SCAN_GROUPS["MOTORRAD"])
            else:
                targets = list(UNIVERSAL_SCAN_GROUPS.get(arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))

            vt_scanner = orch.make_scanner(owner="ista_operation")
            vt_scan = vt_scanner.scan_ecus(
                targets,
                interface=interface,
                remote_host=eff_ip,
                op_prefix="vehicle_test",
                init_first=False,
                run_ident=True,
                read_dtcs=True,
                include_freeze_frames=include_freeze_frames,
                decode_prg_dtcs=decode_faults,
                decode_kb_dtcs=False,
            )
            dtc_reads_ok = vt_scan.dtc_reads_ok
            dtc_reads_failed = vt_scan.dtc_reads_failed
            dtc_failed_ecus = vt_scan.dtc_failed_ecus
            for e in vt_scan.ecus:
                if not e.responding:
                    results.append({"sgbd": e.group, "responding": False, "error": e.extra.get("error", "")})
                    continue
                decoded_dtcs = [
                    {
                        "fault_hex": f["fault_hex"],
                        "ecu_text": f.get("ecu_text", ""),
                        "status": f.get("status", ""),
                        **({"raw_code": f["raw_code"]} if f.get("raw_code") is not None else {}),
                        **({"unparsed_dtc": True} if f.get("unparsed_dtc") else {}),
                        **({"prg_hits": f.get("prg_hits", [])} if decode_faults else {}),
                        **({"prg_lookup_error": f["prg_lookup_error"]} if f.get("prg_lookup_error") else {}),
                        **({"freeze_frame": f.get("freeze_frame")} if include_freeze_frames else {}),
                        **({"freeze_frame_error": f["freeze_frame_error"]} if f.get("freeze_frame_error") else {}),
                    }
                    for f in e.faults
                ]
                if compact:
                    if e.dtc_read_ok:
                        results.append({"sgbd": e.sgbd, "group": e.group, "responding": True, "dtc_read_ok": True, "fault_count": len(decoded_dtcs), "dtcs": decoded_dtcs})
                    else:
                        results.append({
                            "sgbd": e.sgbd,
                            "group": e.group,
                            "responding": True,
                            "dtc_read_ok": False,
                            "dtc_read_error": e.dtc_read_error or "FS_LESEN failed",
                            "fault_count": None,
                            **({"partial_fault_count": len(decoded_dtcs)} if decoded_dtcs else {}),
                            "dtcs": decoded_dtcs,
                        })
                else:
                    results.append({
                        "sgbd": e.sgbd,
                        "group": e.group,
                        "responding": True,
                        "dtc_read_ok": bool(e.dtc_read_ok),
                        "fault_count": len(decoded_dtcs) if e.dtc_read_ok else None,
                        "ident": e.ident,
                        "faults": e.fs_lesen,
                        "decoded_dtcs": decoded_dtcs,
                    })

        ok_count = sum(1 for r in results if r.get("responding"))
        return _bounded({
            "ok": vt_scan.ok,
            "scan_mode": mode,
            "architecture": arch,
            "ecu_count": len(results),
            "responding_ecus": ok_count,
            "coverage_ratio": vt_scan.coverage_ratio,
            "scan_status": vt_scan.scan_status,
            "partial_scan": vt_scan.partial_scan,
            "dtc_reads_ok": dtc_reads_ok,
            "dtc_reads_failed": dtc_reads_failed,
            "dtc_failed_ecus": dtc_failed_ecus,
            "dtc_scan_complete": vt_scan.dtc_scan_complete,
            **({"warnings": vt_scan.warnings} if vt_scan.warnings else {}),
            "ecus": results,
        }, prefix="vehicle_test")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_calculate_test_plan(
        fault_codes_hex: list[str],
        model_filter: str = "",
    ) -> str:
        """Map BMW hex DTCs (both 4-digit E-series and 6-digit F/G/U/I-series) to factory `.prg` fault descriptions, ISTA+ XML docs (`<FKB>` prioritized), and matching official ABL Testmodule DLLs."""
        eff_model = (model_filter or str(_fresh_vehicle_ctx(arbiter).get("series") or "")).strip()
        if not fault_codes_hex:
            return err_response("ERR_INVALID_INPUT", "fault_codes_hex must be a non-empty list of hex DTC codes.")
        validated_codes: list[tuple[str, str]] = []
        seen_norm_codes: set[str] = set()
        for raw_c in fault_codes_hex:
            clean_c = str(raw_c or "").strip().upper().removeprefix("0X")
            stripped_c = clean_c.lstrip("0")
            if not clean_c or not re.fullmatch(r"[0-9A-F]{2,8}", clean_c) or not stripped_c or len(stripped_c) > 6:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"Invalid hex DTC code in fault_codes_hex: {raw_c!r}. Expected non-zero 2-8 hex characters (16-bit or 24-bit BMW DTC, e.g. '8041B6', '2AAF').",
                )
            # Preserve explicit zero-padded width (e.g. '004530') while deduplicating identical normalized strings (#534, #739)
            canonical_c = clean_c if len(clean_c) in (4, 6) else (stripped_c.zfill(4) if len(stripped_c) <= 4 else stripped_c.zfill(6))
            if canonical_c in seen_norm_codes:
                continue
            seen_norm_codes.add(canonical_c)
            validated_codes.append((canonical_c, clean_c))
        from .clients.ista_kb import _assess_model_validity as _assess_abl_model

        plan = []
        any_source_ok = False
        any_source_failed = False
        for canonical_code, clean_code in validated_codes:
            try:
                docs = ista_kb.lookup_fault_in_kb(clean_code, model_filter=eff_model, limit=5)
            except Exception as exc:  # noqa: BLE001
                docs = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "results": []}
            try:
                prg = ista_net.call("ediabas_lookup_dtc", {"fault_hex": clean_code, "limit": 5})
            except Exception as exc:  # noqa: BLE001
                prg = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": []}
            try:
                abls = ista_net.call("abl_catalog", {"query": canonical_code, "limit": 50})
            except Exception as exc:  # noqa: BLE001
                abls = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "matches": []}
            # Filter ABL matches by exact alphanumeric token boundary matching canonical_code, clean_code, and stripped form (#531, #532, #739, #740)
            raw_abls = list(abls.get("matches") or []) if abls.get("ok") else []
            stripped_c = canonical_code.lstrip("0")
            tok_set = list(dict.fromkeys([t for t in (canonical_code, clean_code, stripped_c) if t]))
            tok_alts = "|".join(re.escape(t) for t in tok_set)
            code_boundary_re = re.compile(rf"(?<![A-Za-z0-9])(?:{tok_alts})(?![A-Za-z0-9])", re.IGNORECASE)
            filtered_abls: list[str] = []
            for abl_m in raw_abls:
                abl_s = str(abl_m)
                if not code_boundary_re.search(abl_s):
                    continue
                if eff_model and _assess_abl_model(abl_s, "", eff_model) == "mismatch":
                    continue
                filtered_abls.append(abl_s)
                if len(filtered_abls) >= 5:
                    break
            src_status = {
                "ista_kb": bool(docs.get("ok")),
                "ediabas_prg": bool(prg.get("ok")),
                "abl_catalog": bool(abls.get("ok")),
            }
            if any(src_status.values()):
                any_source_ok = True
            if not all(src_status.values()):
                any_source_failed = True
            plan.append({
                "fault_hex": canonical_code,
                "fault_decimal": docs.get("fault_decimal"),
                "sources_ok": src_status,
                "source_errors": {
                    k: str(r.get("error") or r.get("error_text") or "failed")
                    for k, r in (("ista_kb", docs), ("ediabas_prg", prg), ("abl_catalog", abls))
                    if not r.get("ok")
                },
                "prg_factory_hits": prg.get("hits", []),
                "ista_docs": docs.get("results", []),
                "matching_abls": filtered_abls,
            })
        if not any_source_ok:
            return err_response(
                "ERR_TEST_PLAN_SOURCES_FAILED",
                "All test plan sources (ISTA KB, EDIABAS PRG DTC lookup, ABL catalog) failed.",
                extra={"model_filter": eff_model, "test_plan": plan},
            )
        return _bounded(
            {
                "ok": True,
                "partial": any_source_failed,
                "model_filter": eff_model,
                "test_plan": plan,
            },
            prefix="test_plan",
        )

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_service_functions_list(query: str = "", limit: int = 50) -> str:
        """Search all 23,437 official BMW ISTA+ 4.62.11 ABL Testmodule DLLs (cached sub-ms) AND list all universal + F48/UKL2 EDIABAS service procedures."""
        q_clean = (query or "").strip()
        cap = max(1, min(int(limit), 200))
        abls = ista_net.call("abl_catalog", {"query": q_clean, "limit": cap})
        q = q_clean.lower()
        procs_all = {
            k: v for k, v in ALL_SERVICE_PROCEDURES.items()
            if not q or q in k.lower() or q in v["description"].lower() or q in v["sgbd"].lower()
        }
        def _applies_to_f48(proc_key: str, proc_val: dict[str, Any]) -> bool:
            sg = str(proc_val.get("sgbd") or "").lower()
            desc = str(proc_val.get("description") or "").upper()
            kl = proc_key.lower()
            is_universal_desc = "UNIVERSAL" in desc or "F/G" in desc or "F48" in desc or "UKL" in desc
            if sg.startswith(("d_", "g_mr")) or "MOTORRAD" in desc:
                return False
            if not is_universal_desc and ("E-SERIES" in desc or "E90" in desc or "E60" in desc or "E46" in desc):
                return False
            if "f48" in kl or "ukl" in kl or is_universal_desc or sg.startswith("g_") or sg in F48_UKL2_PRGS:
                return True
            return False
        f48_procs_all = {k: v for k, v in procs_all.items() if _applies_to_f48(k, v)}
        procs = dict(list(procs_all.items())[:cap])
        f48_procs = dict(list(f48_procs_all.items())[:cap])
        abls["service_procedures_count"] = len(procs)
        abls["service_procedures_total"] = len(procs_all)
        abls["service_procedures_truncated"] = len(procs_all) > len(procs)
        abls["service_procedures"] = procs
        abls["f48_service_procedures_count"] = len(f48_procs)
        abls["f48_service_procedures_total"] = len(f48_procs_all)
        abls["f48_service_procedures_truncated"] = len(f48_procs_all) > len(f48_procs)
        abls["f48_service_procedures"] = f48_procs
        return _bounded(abls, prefix="service_list")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ista_abl_session(
        action: str = "inspect_contract",
        abl_name: str = "",
        procedure_name: str = "",
        test_automation_config_json: str = "",
        interaction_responses: list[dict[str, str]] | None = None,
        default_response: bool = False,
        vin: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        allow_dme_flash: bool = False,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        timeout_sec: int = 360,
        ecu_sgbds: list[str] | None = None,
        dry_run: bool = True,
    ) -> str:
        """Full ISTA+ Operations, ABL Inspection & Execution hub: `inspect_contract`, `search`, `inspect_abl` (offline deep CLR/IL inspection of any of 23,437 ABL Testmodule DLLs: methods, SGBDs, EDIABAS jobs & args), `execute_abl` (official BMW `TestAutomation.exe` ABL execution with `InteractionDataAction` dialog responder + `SearchAction` + `GenerateReportAction` + SafetyGate + `confirm_plan_hash`), `service_procedures`, `run_service_procedure` (59 verified direct EDIABAS procedures), `reboot_ecus` (guarded `STEUERGERAETE_RESET` on one, many, or `['ALL']` ECUs with automatic DME/DDE protection), `read_sessions`, or `test_automation`."""
        act = action.lower().strip()
        valid_actions = {
            "inspect_contract", "read_sessions", "service_procedures",
            "test_automation", "run_service_procedure", "reboot_ecus", "search",
            "inspect_abl", "execute_abl",
        }
        if act not in valid_actions:
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: {sorted(valid_actions)}")

        if act == "reboot_ecus":
            raw_targets = [str(x).strip() for x in (ecu_sgbds or []) if str(x).strip()]
            if not raw_targets:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "ecu_sgbds is required for action='reboot_ecus' (pass e.g. ['bdc'], ['bdc', 'entrynav'], or ['ALL']).",
                )
            eff_vin_rb, _, _, eff_ip_rb = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            ctx_prev_rb = _fresh_vehicle_ctx(arbiter, eff_vin_rb)
            is_all_reboot = any(t.upper() == "ALL" for t in raw_targets)
            if is_all_reboot:
                arch_rb = _infer_vehicle_architecture(vin_hint=eff_vin_rb, ctx_prev=ctx_prev_rb, interface=interface, target=eff_ip_rb) or "BN2020"
                cand_sgbds = list(UNIVERSAL_SCAN_GROUPS.get(arch_rb, UNIVERSAL_SCAN_GROUPS["BN2020"]))
            else:
                invalid_rb = [sg for sg in raw_targets if not is_valid_sgbd_name(sg)]
                if invalid_rb:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid SGBD name(s) in ecu_sgbds: {invalid_rb} (expected ASCII [A-Za-z0-9_.-]).",
                    )
                cand_sgbds = raw_targets

            disc_rb = ctx_prev_rb.get("discovered_ecus") or {}
            dyn_dme_rb = {
                _extract_sgbd_stem(str(disc_rb.get(k) or ""))
                for k in ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013")
                if disc_rb.get(k)
            }
            dyn_dme_rb.discard("")

            excluded_dme_sgbds: list[str] = []
            target_sgbds: list[str] = []
            for sg in cand_sgbds:
                sg_stem = _extract_sgbd_stem(sg)
                if (is_dme_sgbd(sg) or (sg_stem and sg_stem in dyn_dme_rb)) and not allow_dme_flash:
                    excluded_dme_sgbds.append(sg)
                    continue
                if sg not in target_sgbds:
                    target_sgbds.append(sg)
            if not target_sgbds:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"All requested reboot targets ({cand_sgbds}) are protected DME/DDE SGBDs; pass allow_dme_flash=True to explicitly authorize engine ECU reset.",
                    extra={"blocked_by_safety": True, "excluded_dme_sgbds": excluded_dme_sgbds},
                )
            # Defer central gateway ECUs (BDC/BCP/FEM/CAS/ZGW/ZGM/JBBFE incl. .prg/.grp suffixes) to the END of reboot list
            # so resetting the gateway does NOT cut ENET/DoIP/D-CAN routing for all subsequent ECUs!
            _gw_reboot_exact = {
                "g_cas", "g_zgw", "d_zgm", "d_cas", "g_mrzgw", "g_jbbfe", "d_jbbfe",
                "bdc", "bcp", "fem", "zgw", "zgm", "cas", "jbbfe",
            }
            _gw_reboot_prefixes = ("bdc", "bcp", "fem", "zgw", "zgm", "cas", "jbbfe", "g_jbbfe", "d_jbbfe")

            def _is_gw_reboot(sg_name: str) -> bool:
                st = _extract_sgbd_stem(sg_name)
                return st in _gw_reboot_exact or st.startswith(_gw_reboot_prefixes)

            non_gw_sgbds = [sg for sg in target_sgbds if not _is_gw_reboot(sg)]
            gw_sgbds = [sg for sg in target_sgbds if _is_gw_reboot(sg)]
            target_sgbds = non_gw_sgbds + gw_sgbds

            def _reboot_dry(_ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                return {
                    "ok": True,
                    "action": "reboot_ecus",
                    "reboot_all_mode": is_all_reboot,
                    "target_sgbds": target_sgbds,
                    "excluded_dme_sgbds": excluded_dme_sgbds,
                    "job": "STEUERGERAETE_RESET",
                }

            def _reboot_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                init_r = ista_net.call("ediabas_init", {"interface": ctx.interface, "remote_host": ctx.enet_ip})
                unres_init = _detect_unresolved_execution(init_r)
                if unres_init is not None:
                    return {
                        "ok": False,
                        "action": "reboot_ecus",
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "process_left_running": bool(unres_init.get("process_left_running")),
                        "pid": unres_init.get("pid"),
                        "process_name": unres_init.get("process_name") or "BmwIstaBridge.exe",
                        "error": str(unres_init.get("error") or "EDIABAS init returned UNKNOWN/process_left_running; bus latched safely."),
                        "init": init_r,
                    }
                if not init_r.get("ok"):
                    return {"ok": False, "error_code": "ERR_EDIABAS_FAULT", "error": f"EDIABAS init failed: {init_r.get('error_text')}", "init": init_r}
                results_rb: list[dict[str, Any]] = []
                ok_cnt = 0
                fail_cnt = 0
                for sg in target_sgbds:
                    if is_all_reboot:
                        # Only reset actually fitted/responding ECUs when rebooting ALL
                        id_r = ista_net.call("ediabas_job", {"sgbd": sg, "job": "IDENT", "interface": ctx.interface, "remote_host": ctx.enet_ip})
                        unres_id = _detect_unresolved_execution(id_r)
                        if unres_id is not None:
                            results_rb.append({"sgbd": sg, "ok": False, "execution_state": "UNKNOWN", "error": unres_id.get("error_text") or unres_id.get("error")})
                            return {
                                "ok": False,
                                "action": "reboot_ecus",
                                "execution_state": "UNKNOWN",
                                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                "process_left_running": bool(unres_id.get("process_left_running")),
                                "pid": unres_id.get("pid"),
                                "process_name": unres_id.get("process_name") or "BmwIstaBridge.exe",
                                "error": f"IDENT on '{sg}' returned UNKNOWN/process_left_running; aborted remaining ECU reboots.",
                                "rebooted_ok": ok_cnt,
                                "rebooted_failed": fail_cnt + 1,
                                "excluded_dme_sgbds": excluded_dme_sgbds,
                                "results": results_rb,
                            }
                        if not id_r.get("ok"):
                            results_rb.append({"sgbd": sg, "skipped": True, "reason": "not_responding_to_ident"})
                            continue
                    r_rst = ista_net.call(
                        "ediabas_job",
                        {"sgbd": sg, "job": "STEUERGERAETE_RESET", "args": "", "interface": ctx.interface, "remote_host": ctx.enet_ip, "timeout_ms": 30000},
                        timeout_s=45.0,
                        authorize_write=True,
                        allow_dme_write=grant.allow_dme_write,
                        plan_hash=grant.plan_hash,
                    )
                    unres_rst = _detect_unresolved_execution(r_rst)
                    if unres_rst is not None or r_rst.get("timed_out"):
                        fail_cnt += 1
                        results_rb.append({
                            "sgbd": sg,
                            "ok": False,
                            "execution_state": "UNKNOWN",
                            "timed_out": bool(r_rst.get("timed_out")),
                            "process_left_running": bool(r_rst.get("process_left_running")),
                            "error": r_rst.get("error_text") or r_rst.get("error"),
                        })
                        return {
                            "ok": False,
                            "action": "reboot_ecus",
                            "execution_state": "UNKNOWN",
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "timed_out": bool(r_rst.get("timed_out")),
                            "process_left_running": bool(r_rst.get("process_left_running") or (unres_rst and unres_rst.get("process_left_running"))),
                            "pid": r_rst.get("pid") or (unres_rst.get("pid") if unres_rst else None),
                            "process_name": r_rst.get("process_name") or (unres_rst.get("process_name") if unres_rst else "BmwIstaBridge.exe"),
                            "error": f"STEUERGERAETE_RESET on '{sg}' ended in UNKNOWN state; aborted remaining ECU reboots.",
                            "rebooted_ok": ok_cnt,
                            "rebooted_failed": fail_cnt,
                            "excluded_dme_sgbds": excluded_dme_sgbds,
                            "results": results_rb,
                        }
                    if r_rst.get("ok"):
                        ok_cnt += 1
                    else:
                        fail_cnt += 1
                    results_rb.append({"sgbd": sg, "ok": bool(r_rst.get("ok")), "job_status": r_rst.get("job_status"), "error": r_rst.get("error_text") or r_rst.get("error")})
                return {
                    "ok": (ok_cnt > 0 and fail_cnt == 0),
                    "action": "reboot_ecus",
                    "rebooted_ok": ok_cnt,
                    "rebooted_failed": fail_cnt,
                    "excluded_dme_sgbds": excluded_dme_sgbds,
                    "results": results_rb,
                }

            rb_spec = GuardedPlanSpec(
                audit_event="ista_reboot_ecus",
                op="reboot_ecus",
                risk="service_actuation",
                bus_owner="ediabas",
                bus_operation="ediabas_reboot_ecus",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                target_sgbd=target_sgbds[0],
                target_sgbds=list(target_sgbds),
                target_job="STEUERGERAETE_RESET",
                target_ecus_hex=(["0x12"] if any(is_dme_sgbd(s) for s in target_sgbds) else []),
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                require_rpm=True,
                extra_plan_fields={"target_sgbds": target_sgbds, "excluded_dme_sgbds": excluded_dme_sgbds, "reboot_all_mode": is_all_reboot},
                blocked_message="SafetyGate blocked ECU reboot.",
            )
            return _bounded(
                orch.execute_guarded(
                    rb_spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_reboot_dry,
                    live_fn=_reboot_live,
                ),
                prefix="reboot_ecus",
            )

        if act == "inspect_contract":
            return _json(ista_net.call("ista_op_inspect"))
        if act == "read_sessions":
            return _bounded(ista_net.call("ista_read_sessions", {"limit": 15, "tail_lines": 40}), prefix="ista_sessions")
        if act == "service_procedures":
            return _json({"ok": True, "count": len(ALL_SERVICE_PROCEDURES), "procedures": ALL_SERVICE_PROCEDURES})
        if act == "inspect_abl":
            if not abl_name.strip():
                return err_response("ERR_INVALID_INPUT", "abl_name is required for action='inspect_abl'")
            return _bounded(ista_net.call("abl_inspect", {"abl_name": abl_name.strip()}), prefix=f"abl_inspect_{safe_filename_slug(abl_name)}")
        if act == "execute_abl":
            clean_abl = abl_name.strip()
            if not clean_abl:
                return err_response("ERR_INVALID_INPUT", "abl_name is required for action='execute_abl'")
            insp = ista_net.call("abl_inspect", {"abl_name": clean_abl})
            if not insp.get("ok"):
                return err_response("ERR_FILE_NOT_FOUND", str(insp.get("error") or f"ABL Testmodule not found: {clean_abl}"))

            abl_real_name = str(insp.get("abl_name") or clean_abl)
            abl_slug = safe_filename_slug(clean_abl)
            eff_timeout = max(30, min(int(timeout_sec), 3600))
            ref_sgbds = [str(s) for s in (insp.get("referenced_sgbds") or []) if str(s).strip()]
            dme_ref_sgbds = [s for s in ref_sgbds if is_dme_sgbd(s)]
            abl_name_hints_dme = bool(re.search(r"(?:^|_)(?:DME|DDE|EDME|RDME|MRBMS|MOTOR|MEVD|MEV|MED|MSV|MSD|MSS|MD1|MG1|BMS)[A-Z0-9]*(?:_|$)", abl_real_name.upper()))
            if test_automation_config_json.strip():
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Custom test_automation_config_json is NOT accepted in action='execute_abl' (prevents SearchAction/Pattern "
                    "swap bypassing ABL inspection). Use action='test_automation' for custom SimulationConfig JSON files.",
                    extra={"blocked_by_safety": True},
                )
            abl_target_sgbd = dme_ref_sgbds[0] if dme_ref_sgbds else ("g_motor" if abl_name_hints_dme else "")
            abl_dll_path = str(insp.get("dll_path") or "")
            eff_vin_abl, _, _, eff_ip_abl = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)

            # Deterministic config path per exact ABL inputs so dry-run & live hash and execute the EXACT SAME JSON file!
            det_key = hashlib.sha256(
                json.dumps(
                    {
                        "abl": abl_real_name,
                        "vin": eff_vin_abl,
                        "interface": interface.strip().upper(),
                        "enet_ip": eff_ip_abl,
                        "interaction_responses": interaction_responses or [],
                        "default_response": bool(default_response),
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()[:12]
            cfg_out_path = cfg.paths.exports_dir / f"abl_ta_{abl_slug}_{det_key}.json"
            res_dir_path = str(cfg.paths.exports_dir / f"abl_result_{abl_slug}_{det_key}")

            if dry_run:
                built = ista_net.call("ista_build_ta_config", {
                    "workflow": "execute_abl",
                    "abl_name": abl_real_name,
                    "vin": eff_vin_abl,
                    "interface": interface.strip().upper(),
                    "enet_ip": eff_ip_abl,
                    "out_config_path": str(cfg_out_path),
                    "result_dir": res_dir_path,
                    "interaction_responses": interaction_responses or [],
                    "default_response": bool(default_response),
                })
                if not built.get("ok"):
                    return err_response("ERR_DRY_RUN_FAILED", str(built.get("error") or "Failed to build ABL TestAutomation config"))
                cfg_out_path = Path(str(built.get("config_path") or cfg_out_path))
            else:
                if not cfg_out_path.exists():
                    return err_response(
                        "ERR_PLAN_HASH_MISMATCH",
                        f"ABL TestAutomation config '{cfg_out_path.name}' from dry-run does not exist. Run execute_abl with dry_run=True first.",
                        extra={"blocked_by_safety": True},
                    )

            t_risk, _, t_actions = classify_test_automation_config(cfg_out_path)
            # Escalate risk fail-closed: combine TestAutomation classifier + ABL name/job coding/flash hints
            _risk_rank: dict[str, int] = {
                "read": 0, "clear_faults": 1, "service_actuation": 2,
                "coding": 3, "fsc": 4, "flash": 5, "security_lifecycle": 6,
            }
            eff_abl_risk: OperationRisk = "service_actuation"
            if _risk_rank.get(t_risk, 5) > _risk_rank[eff_abl_risk]:
                eff_abl_risk = t_risk
            abl_upper = abl_real_name.upper()
            ref_jobs_upper = " ".join(str(x).upper() for x in (insp.get("referenced_ediabas_jobs") or []))
            if any(k in abl_upper or k in ref_jobs_upper for k in ("FLASH", "PROGRAMMIER", "PROGRAMMING", "TAL_EXEC", "BTLD", "SWFL")):
                if _risk_rank["flash"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "flash"
            elif any(k in abl_upper or k in ref_jobs_upper for k in ("CODIER", "CODING", "CAFD", "FA_SCHREIBEN")):
                if _risk_rank["coding"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "coding"

            _ta_allowed_roots = (
                cfg.paths.exports_dir,
                Path(tempfile.gettempdir()),
                cfg.paths.ista_home / "Temp",
                cfg.paths.ista_home / "Logs",
                cfg.paths.ista_release_bin / "TestAutomationResult",
            )

            def _abl_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                ta_bind_err = validate_test_automation_target_binding(
                    cfg_out_path,
                    expected_ip=ctx.enet_ip,
                    expected_vin=ctx.vin,
                    expected_interface=ctx.interface,
                    allowed_result_roots=_ta_allowed_roots,
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                dry_exec = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_out_path), "dry_run": True, "timeout_sec": eff_timeout})
                return {
                    "ok": bool(dry_exec.get("ok")),
                    "abl_name": abl_real_name,
                    "classified_risk": eff_abl_risk,
                    "detected_actions": t_actions,
                    "dme_referenced_sgbds": dme_ref_sgbds,
                    "abl_inspection": {
                        "referenced_sgbds": ref_sgbds,
                        "referenced_ediabas_jobs": insp.get("referenced_ediabas_jobs", [])[:30],
                        "interaction_hints": insp.get("interaction_hints", [])[:15],
                    },
                    "config_path": str(cfg_out_path),
                    "result_dir": res_dir_path,
                    "execution": dry_exec,
                }

            def _abl_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                exp_abl_sha = str((grant.artifact_hashes.get("ta_config") or {}).get("sha256") or "").strip().lower()
                snap_cfg = Path(grant.verified_snapshots.get("ta_config", str(cfg_out_path)))
                ta_bind_err = validate_test_automation_target_binding(
                    snap_cfg,
                    expected_ip=ctx.enet_ip,
                    expected_vin=ctx.vin,
                    expected_interface=ctx.interface,
                    allowed_result_roots=_ta_allowed_roots,
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                if hasattr(ista_net, "release_enet_session"):
                    try:
                        ista_net.release_enet_session()
                    except Exception:
                        pass
                run_res = ista_net.call(
                    "ista_test_automation",
                    {"config_json_path": str(snap_cfg), "dry_run": False, "timeout_sec": eff_timeout},
                    timeout_s=float(max(60, eff_timeout + 30)),
                    authorize_write=True,
                    allow_mutating_ta=grant.allow_mutating_ta,
                    plan_hash=grant.plan_hash,
                    expected_config_sha256=exp_abl_sha,
                )
                return {
                    "ok": bool(run_res.get("ok")),
                    "abl_name": abl_real_name,
                    "classified_risk": eff_abl_risk,
                    "detected_actions": t_actions,
                    "config_path": str(cfg_out_path),
                    "result_dir": res_dir_path,
                    "execution": run_res,
                }

            abl_artifacts: dict[str, str] = {"ta_config": str(cfg_out_path)}
            if abl_dll_path and Path(abl_dll_path).exists():
                abl_artifacts["abl_dll"] = abl_dll_path

            abl_ref_jobs = [str(j).strip() for j in (insp.get("referenced_ediabas_jobs") or []) if str(j).strip()]
            abl_dme_refs = list(insp.get("dme_referenced_sgbds") or [])
            abl_sgbds_truncated = bool(insp.get("referenced_sgbds_truncated"))
            abl_dme_protected = eff_abl_risk in ("coding", "flash") or bool(abl_dme_refs) or abl_sgbds_truncated
            spec = GuardedPlanSpec(
                audit_event="ista_execute_abl",
                op="execute_abl",
                risk=eff_abl_risk,
                bus_owner="ista_operation",
                bus_operation=f"abl_exec_{abl_slug}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                target_sgbd=abl_target_sgbd,
                target_sgbds=list(dict.fromkeys(list(ref_sgbds) + abl_dme_refs)),
                target_job=abl_real_name,
                target_jobs=abl_ref_jobs,
                # Fail-closed DME/DDE protection whenever risk is coding/flash, any DME SGBD is referenced (pre-truncation), or SGBD list was truncated (RT-7)
                target_ecus_hex=_protected_dme_addrs(cfg) if abl_dme_protected else [],
                allow_dme_flash=allow_dme_flash,
                allow_mutating_ta=True,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths=abl_artifacts,
                extra_plan_fields={
                    "abl_name": abl_real_name,
                    "interaction_responses": interaction_responses or [],
                    "default_response": bool(default_response),
                    "timeout_sec": eff_timeout,
                },
                blocked_message=f"SafetyGate blocked ABL execution '{clean_abl}' (risk={eff_abl_risk}).",
            )
            return _bounded(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_abl_dry,
                    live_fn=_abl_live,
                ),
                prefix=f"abl_{'dry' if dry_run else 'run'}_{abl_slug}",
            )

        if act == "test_automation":
            cfg_p = Path(test_automation_config_json) if test_automation_config_json else None
            if not cfg_p or not cfg_p.exists():
                return err_response("ERR_FILE_NOT_FOUND", f"test_automation_config_json not found: {test_automation_config_json}")

            eff_ta_timeout = max(30, min(int(timeout_sec), 7200))
            try:
                initial_cfg_bytes = cfg_p.read_bytes()
            except OSError as exc:
                return err_response("ERR_FILE_NOT_FOUND", f"Unreadable test_automation_config_json '{cfg_p}': {exc}")
            initial_cfg_sha = hashlib.sha256(initial_cfg_bytes).hexdigest()
            ta_risk, contains_measure_exec, ta_actions = classify_test_automation_config(cfg_p, config_bytes=initial_cfg_bytes)
            if ta_risk == "read":
                eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
                ta_bind_err = validate_test_automation_target_binding(
                    cfg_p, expected_ip=eff_ip, expected_vin=eff_vin, expected_interface=interface,
                    config_bytes=initial_cfg_bytes,
                    allowed_result_roots=_allowed_ta_result_roots(),
                )
                if ta_bind_err:
                    return err_response("ERR_SAFETY_BLOCKED", ta_bind_err, extra={"blocked_by_safety": True})
                if dry_run:
                    res = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_p), "dry_run": True, "timeout_sec": eff_ta_timeout})
                    res["classified_risk"] = ta_risk
                    res["detected_actions"] = ta_actions
                    return _json(res)
                with arbiter.acquire("ista_operation", "ista_test_automation", interface=interface, target_ip=eff_ip, vin=eff_vin):
                    if hasattr(ista_net, "release_enet_session"):
                        try:
                            ista_net.release_enet_session()
                        except Exception:
                            pass
                    res = ista_net.call(
                        "ista_test_automation",
                        {"config_json_path": str(cfg_p), "dry_run": False, "timeout_sec": eff_ta_timeout},
                        timeout_s=float(max(60, eff_ta_timeout + 30)),
                        expected_config_sha256=initial_cfg_sha,
                    )
                    lt_ta = _latch_if_unresolved(
                        res,
                        owner="ista_operation",
                        operation="ista_test_automation",
                        default_proc="TestAutomation.exe",
                        vin_hint=eff_vin,
                    )
                if lt_ta is not None:
                    res["ok"] = False
                    res["execution_state"] = "UNKNOWN"
                    res["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
                    res["bus_latched_unresolved"] = bool(lt_ta.get("persisted"))
                    res["unresolved_operation"] = lt_ta
                res["classified_risk"] = ta_risk
                res["detected_actions"] = ta_actions
                safety.write_audit("ista_test_automation", {"config": str(cfg_p), "risk": ta_risk, "dry_run": False, "ok": res.get("ok")})
                return _bounded(res, prefix="test_automation")

            def _ta_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                ta_bind_err = validate_test_automation_target_binding(
                    cfg_p, expected_ip=ctx.enet_ip, expected_vin=ctx.vin, expected_interface=ctx.interface,
                    allowed_result_roots=_allowed_ta_result_roots(),
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                r = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_p), "dry_run": True, "timeout_sec": eff_ta_timeout})
                r["classified_risk"] = ta_risk
                r["detected_actions"] = ta_actions
                return r

            def _ta_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                expected_cfg_sha = str((grant.artifact_hashes.get("ta_config") or {}).get("sha256") or "").strip().lower()
                if not expected_cfg_sha:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_PLAN_HASH_MISMATCH",
                        "error": "Approved plan is missing bound SHA-256 for ta_config; refusing TestAutomation execution.",
                    }
                snap_ta_cfg = Path(grant.verified_snapshots.get("ta_config", str(cfg_p)))
                # First verify original cfg_p was not tampered on disk after plan approval; then execute immutable snap_ta_cfg
                try:
                    live_cfg_bytes = cfg_p.read_bytes()
                except OSError as exc:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_FILE_NOT_FOUND",
                        "error": f"Unable to read TestAutomation config '{cfg_p}' during live execution: {exc}",
                    }
                live_cfg_sha = hashlib.sha256(live_cfg_bytes).hexdigest()
                if live_cfg_sha != expected_cfg_sha:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_PLAN_HASH_MISMATCH",
                        "error": (
                            f"TestAutomation config '{cfg_p.name}' was modified on disk after plan approval "
                            f"(expected sha256={expected_cfg_sha[:12]}..., got {live_cfg_sha[:12]}...); refusing execution."
                        ),
                    }
                try:
                    snap_cfg_bytes = snap_ta_cfg.read_bytes()
                except OSError as exc:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_FILE_NOT_FOUND",
                        "error": f"Unable to read staged TestAutomation config '{snap_ta_cfg}' during live execution: {exc}",
                    }
                if hashlib.sha256(snap_cfg_bytes).hexdigest() != expected_cfg_sha:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_PLAN_HASH_MISMATCH",
                        "error": f"Staged TestAutomation snapshot '{snap_ta_cfg.name}' hash mismatch; refusing execution.",
                    }
                live_risk, _, live_actions = classify_test_automation_config(snap_ta_cfg, config_bytes=snap_cfg_bytes)
                if live_risk != ta_risk:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_PLAN_HASH_MISMATCH",
                        "error": f"TestAutomation config risk changed from '{ta_risk}' to '{live_risk}' after plan approval; refusing execution.",
                        "detected_actions": live_actions,
                    }
                ta_bind_err = validate_test_automation_target_binding(
                    snap_ta_cfg, expected_ip=ctx.enet_ip, expected_vin=ctx.vin, expected_interface=ctx.interface,
                    config_bytes=snap_cfg_bytes,
                    allowed_result_roots=_allowed_ta_result_roots(),
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                r = ista_net.call(
                    "ista_test_automation",
                    {"config_json_path": str(snap_ta_cfg), "dry_run": False, "timeout_sec": eff_ta_timeout},
                    timeout_s=float(max(60, eff_ta_timeout + 30)),
                    authorize_write=True,
                    allow_mutating_ta=grant.allow_mutating_ta,
                    plan_hash=grant.plan_hash,
                    expected_config_sha256=expected_cfg_sha,
                )
                r["classified_risk"] = live_risk
                r["detected_actions"] = live_actions
                return r

            spec = GuardedPlanSpec(
                audit_event="ista_test_automation",
                op="ista_test_automation",
                risk=ta_risk,
                bus_owner="ista_operation",
                bus_operation="ista_test_automation",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                # Fail-closed DME protection on ALL non-read TestAutomation configs (not just ExecuteMeasurePlan!)
                target_ecus_hex=_protected_dme_addrs(cfg),
                allow_dme_flash=allow_dme_flash,
                allow_mutating_ta=True,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={"ta_config": str(cfg_p)},
                extra_plan_fields={"actions": ta_actions, "contains_measure_exec": contains_measure_exec, "timeout_sec": eff_ta_timeout},
                blocked_message="SafetyGate blocked TestAutomation execution.",
            )
            return _bounded(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_ta_dry,
                    live_fn=_ta_live,
                    extra_block_details=lambda _ctx: {"classified_risk": ta_risk, "detected_actions": ta_actions},
                ),
                prefix="test_automation",
            )

        if act == "run_service_procedure":
            proc_key = procedure_name.strip().lower()
            proc = ALL_SERVICE_PROCEDURES.get(proc_key)
            if not proc:
                return err_response("ERR_INVALID_INPUT", f"Unknown procedure '{procedure_name}'. Available: {sorted(ALL_SERVICE_PROCEDURES)}")
            is_safe_dme_maint = bool(proc.get("safe_dme_maintenance"))
            primary_sgbd = str(proc["sgbd"])
            fallback_sgbd = str(proc.get("fallback_grp") or "")
            # On BN2000 E-series vehicles, promote verified d_* fallback group to primary SGBD BEFORE dry-run/plan_hash!
            if fallback_sgbd.lower().startswith("d_") and _fresh_vehicle_ctx(arbiter, vin).get("architecture") == "BN2000_E_SERIES":
                primary_sgbd = fallback_sgbd
                fallback_sgbd = ""

            def _run_proc_ediabas(ctx: ResolvedExecutionContext, grant: LiveExecutionGrant | None) -> dict[str, Any]:
                is_mut = bool(proc["mutating"])
                call_kw: dict[str, Any] = {
                    "timeout_s": 90.0,
                    "authorize_write": is_mut,
                    "allow_dme_write": grant.allow_dme_write if grant else bool(allow_dme_flash or is_safe_dme_maint),
                    "plan_hash": grant.plan_hash if grant else "",
                }
                res = ista_net.call(
                    "ediabas_job",
                    {
                        "sgbd": primary_sgbd, "job": proc["job"], "args": proc["args"],
                        "interface": ctx.interface, "remote_host": ctx.enet_ip,
                        "timeout_ms": 60000 if is_mut else 30000,
                    },
                    **call_kw,
                )
                # Never invoke fallback SGBD if the primary call ended in UNKNOWN / process_left_running / timed_out!
                if _detect_unresolved_execution(res) is not None or res.get("timed_out"):
                    return {"procedure": proc_key, **res}
                err_txt = str(res.get("error_text") or res.get("error") or "").upper()
                is_prebus_sgbd_missing = (
                    (not res.get("timed_out"))
                    and (not res.get("job_status"))
                    and (
                        res.get("error_code") in (92, 95, 110)
                        or "SYS-0002" in err_txt
                        or "SYS-0005" in err_txt
                        or "OBJECT FILE NOT FOUND" in err_txt
                        or "SGBD FILE NOT FOUND" in err_txt
                    )
                )
                can_fallback = (
                    (not res.get("ok"))
                    and bool(fallback_sgbd)
                    and ((not is_mut) or is_prebus_sgbd_missing)
                )
                if can_fallback:
                    fb = ista_net.call(
                        "ediabas_job",
                        {
                            "sgbd": fallback_sgbd, "job": proc["job"], "args": proc["args"],
                            "interface": ctx.interface, "remote_host": ctx.enet_ip,
                            "timeout_ms": 60000 if is_mut else 30000,
                        },
                        **call_kw,
                    )
                    res = {"primary_attempt": res, "used_fallback_grp": fallback_sgbd, **fb}
                return {"procedure": proc_key, **res}

            if proc["mutating"]:
                spec = GuardedPlanSpec(
                    audit_event="ista_service_procedure",
                    op=f"service_{proc_key}",
                    risk="service_actuation",
                    bus_owner="ista_operation",
                    bus_operation=f"service_{proc_key}",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    target_sgbd=primary_sgbd,
                    fallback_sgbd=fallback_sgbd,
                    target_job=proc["job"],
                    allow_dme_flash=allow_dme_flash,
                    safe_dme_maintenance=is_safe_dme_maint,
                    allow_engine_running=bool(proc.get("allow_engine_running")),
                    engine_running_rpm_window=(
                        tuple(proc["rpm_window"]) if proc.get("allow_engine_running") and proc.get("rpm_window") else None
                    ),
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    require_rpm=True,
                    extra_plan_fields={"procedure": proc_key, "args": proc["args"]},
                    blocked_message=f"SafetyGate blocked service procedure '{proc_key}'.",
                )
                return _json(
                    orch.execute_guarded(
                        spec,
                        dry_run=dry_run,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=lambda _ctx, _pf: {"ok": True, "procedure": proc_key, **proc},
                        live_fn=lambda ctx, _pf, grant: _run_proc_ediabas(ctx, grant),
                    )
                )

            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            ro_ctx = ResolvedExecutionContext(
                vin=eff_vin, voltage_v=None, rpm=None, enet_ip=eff_ip,
                interface=interface.strip().upper(), project="", vehicle_info="",
                drivetrain="", telemetry_verified=None, telemetry_source="",
            )
            with _ediabas_bus_lease("ista_operation", f"service_{proc_key}", interface=interface, target_ip=eff_ip, vin=eff_vin):
                res = _run_proc_ediabas(ro_ctx, None)
                lt_svc = _latch_if_unresolved(
                    res,
                    owner="ista_operation",
                    operation=f"service_{proc_key}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=eff_vin,
                )
            if lt_svc is not None:
                res["ok"] = False
                res["execution_state"] = "UNKNOWN"
                res["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
                res["bus_latched_unresolved"] = bool(lt_svc.get("persisted"))
                res["unresolved_operation"] = lt_svc
            safety.write_audit("ista_service_procedure", {"procedure": proc_key, "ok": res.get("ok")})
            return _json(res)

        # action == 'search'
        matches = ista_net.call("abl_catalog", {"query": abl_name, "limit": 20})
        return _json({
            "ok": bool(matches.get("ok")),
            "action": act,
            "abl_name": abl_name,
            "matching_modules": matches,
            "ista_operation_exe": str(cfg.paths.ista_release_bin / "IstaOperation.exe"),
            "test_automation_exe": str(cfg.paths.ista_release_bin / "TestAutomation.exe"),
        })

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ista_test_automation_workflow(
        mode: str = "build",
        workflow: str = "vin_ident_and_test",
        vin: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        result_dir: str = "",
        config_json_path: str = "",
        extra_actions: list[dict[str, Any]] | None = None,
        timeout_sec: int = 300,
        dry_run: bool = True,
    ) -> str:
        """Schema-exact BMW signed `TestAutomation.exe` manager: `mode='build'` generates official `SimulationConfig` JSON (auto-ENET override; workflows: `vin_ident_and_test`, `calculate_test_plan`, `calculate_measure_plan`, `vin_lookup_offline`, `zip_results`); `mode='run'` uses an existing `config_json_path` (if it exists) or builds+executes with SafetyGate; `mode='parse_result'` parses output XML/HTML/JSON reports!"""
        m = mode.strip().lower()
        if m == "parse_result":
            if not result_dir:
                return err_response("ERR_INVALID_INPUT", "result_dir is required for mode='parse_result'")
            allowed_roots = list(_allowed_ta_result_roots(include_extended_parse_roots=True))
            resolved_dir: Path | None = None
            last_err = ""
            for root_cand in allowed_roots:
                try:
                    resolved_dir = _resolve_safe_export_path(result_dir, root_cand, allow_dir=True)
                    break
                except ValueError as ve:
                    last_err = str(ve)
            if resolved_dir is None:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"result_dir '{result_dir}' is outside allowed ISTA/exports directories ({[str(r) for r in allowed_roots]}): {last_err}",
                    extra={"blocked_by_safety": True},
                )
            return _bounded(ista_net.call("ista_parse_ta_result", {"result_dir": str(resolved_dir)}), prefix="ta_result")

        if m in ("build", "run"):
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            tag = unique_tag()
            if m == "run" and config_json_path and not Path(config_json_path).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"config_json_path not found: {config_json_path}")
            existing_cfg = Path(config_json_path) if (m == "run" and config_json_path and Path(config_json_path).exists()) else None
            built: dict[str, Any] | None = None
            if existing_cfg is not None:
                cfg_p = existing_cfg
                cfg_res_dir = ""
                try:
                    raw_ta_obj = json.loads(existing_cfg.read_text(encoding="utf-8-sig", errors="replace"))
                    if isinstance(raw_ta_obj, dict):
                        raw_ta_low = {str(k).lower(): v for k, v in raw_ta_obj.items()}
                        for rk in ("testautomationresult", "resultdir", "result_dir"):
                            rv = raw_ta_low.get(rk)
                            if isinstance(rv, str) and rv.strip():
                                cfg_res_dir = rv.strip()
                                break
                except Exception:
                    cfg_res_dir = ""
                if result_dir:
                    try:
                        caller_res_dir = str(_resolve_safe_export_path(result_dir, cfg.paths.exports_dir, allow_dir=True))
                    except ValueError as ve:
                        return err_response("ERR_INVALID_INPUT", str(ve))
                    if cfg_res_dir and Path(cfg_res_dir).resolve() != Path(caller_res_dir).resolve():
                        return err_response(
                            "ERR_INVALID_INPUT",
                            f"Caller result_dir '{caller_res_dir}' conflicts with existing config's TestAutomationResult '{cfg_res_dir}'. Omit result_dir or match the config.",
                        )
                    out_res_dir = caller_res_dir
                else:
                    out_res_dir = cfg_res_dir or str(existing_cfg.parent)
            else:
                if config_json_path:
                    try:
                        out_cfg = str(_resolve_safe_export_path(config_json_path, cfg.paths.exports_dir, allowed_exts={".json"}))
                    except ValueError as ve:
                        return err_response("ERR_INVALID_INPUT", str(ve))
                else:
                    out_cfg = str(cfg.paths.exports_dir / f"ta_{safe_filename_slug(workflow)}_{tag}.json")
                if result_dir:
                    try:
                        out_res_dir = str(_resolve_safe_export_path(result_dir, cfg.paths.exports_dir, allow_dir=True))
                    except ValueError as ve:
                        return err_response("ERR_INVALID_INPUT", str(ve))
                else:
                    out_res_dir = str(cfg.paths.exports_dir / f"ta_result_{safe_filename_slug(workflow)}_{tag}")
                build_params: dict[str, Any] = {
                    "workflow": workflow,
                    "vin": eff_vin,
                    "interface": interface,
                    "enet_ip": eff_ip,
                    "out_config_path": out_cfg,
                    "result_dir": out_res_dir,
                }
                if extra_actions:
                    build_params["extra_actions"] = extra_actions
                built = ista_net.call("ista_build_ta_config", build_params)
                if not built.get("ok") or m == "build":
                    return _json(built)
                cfg_p = Path(str(built.get("config_path") or out_cfg))

            try:
                wf_cfg_bytes = cfg_p.read_bytes()
            except OSError as exc:
                return err_response("ERR_FILE_NOT_FOUND", f"Unreadable TestAutomation config '{cfg_p}': {exc}")
            wf_cfg_sha = hashlib.sha256(wf_cfg_bytes).hexdigest()
            ta_risk, _, ta_actions = classify_test_automation_config(cfg_p, config_bytes=wf_cfg_bytes)
            ta_bind_err = validate_test_automation_target_binding(
                cfg_p, expected_ip=eff_ip, expected_vin=eff_vin, expected_interface=interface,
                config_bytes=wf_cfg_bytes,
                allowed_result_roots=_allowed_ta_result_roots(),
            )
            if ta_bind_err:
                return err_response("ERR_SAFETY_BLOCKED", ta_bind_err, extra={"blocked_by_safety": True, "config_path": str(cfg_p)})
            eff_timeout = max(30, min(int(timeout_sec), 7200))
            if dry_run:
                run_res = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_p), "dry_run": True, "timeout_sec": eff_timeout})
                return _json({"ok": bool(run_res.get("ok")), "dry_run": True, "classified_risk": ta_risk, "detected_actions": ta_actions, "built": built, "config_path": str(cfg_p), "execution": run_res})

            if ta_risk != "read":
                return err_response("ERR_SAFETY_BLOCKED", f"Workflow '{workflow}' classified as '{ta_risk}'; execute via ista_abl_session(action='test_automation') with full safety preflight.", extra={"classified_risk": ta_risk})

            with arbiter.acquire("ista_operation", f"ta_{workflow}", interface=interface, target_ip=eff_ip, vin=eff_vin):
                if hasattr(ista_net, "release_enet_session"):
                    try:
                        ista_net.release_enet_session()
                    except Exception:
                        pass
                run_res = ista_net.call(
                    "ista_test_automation",
                    {"config_json_path": str(cfg_p), "dry_run": False, "timeout_sec": eff_timeout},
                    timeout_s=float(max(60, eff_timeout + 30)),
                    expected_config_sha256=wf_cfg_sha,
                )
                lt_ta = _latch_if_unresolved(
                    run_res,
                    owner="ista_operation",
                    operation=f"ta_{workflow}",
                    default_proc="TestAutomation.exe",
                    vin_hint=eff_vin,
                )
            safety.write_audit("ista_test_automation_workflow", {"workflow": workflow, "ok": run_res.get("ok"), "result_dir": out_res_dir, "unresolved": bool(lt_ta)})
            if lt_ta is not None:
                return _bounded(
                    {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(lt_ta.get("persisted")),
                        "unresolved_operation": lt_ta,
                        "workflow": workflow,
                        "config_path": str(cfg_p),
                        "result_dir": out_res_dir,
                        "execution": run_res,
                    },
                    prefix="ta_run",
                )
            return _bounded({"ok": bool(run_res.get("ok")), "workflow": workflow, "config_path": str(cfg_p), "result_dir": out_res_dir, "execution": run_res}, prefix="ta_run")

        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Use 'build', 'run', or 'parse_result'.")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def ista_measures_plan(
        fa_xml_path: str,
        svt_ist_xml_path: str,
        istep_target: str = "",
        exclude_ecus_hex: list[str] | None = None,
        include_xml: bool = False,
    ) -> str:
        """Calculate a programming measures plan (SVT_soll + structured TAL summary + DME 0x12 alert) using shared ISTA/E-Sys PSdZ 4.62 data_swi, saving XMLs to exports_dir."""
        # Cross-validate FA.xml vs SVT_ist.xml VINs (fail-closed on cross-vehicle mismatch!)
        if not Path(fa_xml_path).is_file():
            return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
        if not Path(svt_ist_xml_path).is_file():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_ist_xml_path not found: {svt_ist_xml_path}")
        fa_mp_vin = extract_fa_xml_vin(Path(fa_xml_path))
        _, mp_vin_err = validate_fa_svt_vin_binding(
            fa_xml_path,
            [svt_ist_xml_path],
            fa_mp_vin or "",
            resolved_label="FA XML",
            op_label="measures plan calculation",
            require_fa_vin=False,
        )
        if mp_vin_err is not None:
            return _json(mp_vin_err)
        params: dict[str, Any] = {"fa_file": fa_xml_path, "svt_ist_file": svt_ist_xml_path, "include_xml": True}
        if istep_target:
            params["istep_target"] = istep_target
        if exclude_ecus_hex:
            params["exclude_ecus_hex"] = exclude_ecus_hex
        res = esys_java.call("calculate_svt_tal", params, timeout_s=180.0)
        tag = unique_tag()
        saved: dict[str, str] = {}
        for xml_key, fname in (("svt_soll_xml", f"ISTA_SVT_soll_{tag}.xml"), ("tal_xml", f"ISTA_TAL_{tag}.xml")):
            if res.get(xml_key):
                out_p = cfg.paths.exports_dir / fname
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(str(res[xml_key]), encoding="utf-8")
                saved[xml_key + "_path"] = str(out_p)
                if not include_xml:
                    res.pop(xml_key, None)
        if not include_xml:
            res.pop("svt_ist_xml", None)
        if saved:
            res["saved_files"] = saved
        res["ista_data_swi"] = str(cfg.paths.ista_data_swi)
        res["ista_data_swi_linked"] = cfg.paths.ista_data_swi.exists()
        if res.get("has_dme_0x12") or res.get("has_dme2_0x13"):
            res["dme_warning"] = "ALERT: Engine ECU 0x12 (DME/DDE) and/or 0x13 (V8/V12 DME2) is in this measures plan! Keep allow_dme_flash=False during execution to preserve OBD unlock / tune."
        if res.get("tal_error") or (res.get("ok") and not saved.get("tal_xml_path") and not res.get("tal_xml")):
            res["ok"] = False
            res["partial"] = bool(saved.get("svt_soll_xml_path"))
            res.setdefault("error", str(res.get("tal_error") or "TAL generation failed in measures plan calculation."))
        return _bounded(res, prefix="measures_plan")

    # =========================================================================
    # GROUP E: EDIABAS 7.7.3 Native — Fast Diagnostics & Tool32 Inspector (5 tools)
    # =========================================================================

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ediabas_sgbd_catalog(
        query: str = "",
        inspect_sgbd: str = "",
        job_query: str = "",
        job_limit: int = 100,
        limit: int = 50,
    ) -> str:
        """Search all 1,433 `.prg` + 433 `.grp` BMW SGBDs in ISTA\\Ecu (cached sub-ms) and list BEST/2 job names with optional `job_query` filter."""
        res = ista_net.call("sgbd_catalog", {"query": query, "inspect_sgbd": inspect_sgbd, "job_query": job_query, "job_limit": job_limit, "limit": limit})
        if isinstance(res, dict) and inspect_sgbd.strip() and not query.strip():
            res.pop("matches", None)
        return _bounded(res, prefix="sgbd_catalog")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ediabas_sgbd_inspect_deep(
        sgbd: str,
        mode: str = "jobs",
        job_filter: str = "",
        table_name: str = "",
        query: str = "",
        limit: int = 50,
    ) -> str:
        """Offline Tool32-grade BEST/2 `.prg` inspector: `mode='jobs'` parses header `0x90` Job Info (`JOBCOMMENT`, `ARG`/`ARGTYPE`/`ARGCOMMENT`, `RESULT`/`RESULTTYPE`/`RESULTCOMMENT`); `mode='table'` parses header `0x84` Table Directory & decodes any table (`SG_FUNKTIONEN`, `CBSKENNUNG`, `TAB_EMF_VERFAHREN`, `FARTTEXTE`)!"""
        m = mode.strip().lower()
        if m == "jobs":
            return _bounded(
                ista_net.call("sgbd_inspect_job", {"sgbd": sgbd, "job_filter": job_filter, "limit": max(1, min(int(limit), 200))}),
                prefix=f"sgbd_jobs_{sgbd}",
            )
        if m in ("table", "tables"):
            return _bounded(
                ista_net.call("sgbd_inspect_table", {"sgbd": sgbd, "table_name": table_name, "query": query, "limit": max(1, min(int(limit), 500))}),
                prefix=f"sgbd_table_{sgbd}",
            )
        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Use 'jobs' or 'table'.")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ediabas_run_job(
        sgbd: str,
        job: str,
        args: str = "",
        result_filter: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        allow_dme_flash: bool = False,
        allow_engine_running: bool = False,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        timeout_ms: int = 30000,
        dry_run: bool | None = None,
    ) -> str:
        """Execute any genuine EDIABAS SGBD job via `api64.dll` (checking UDS `JOB_STATUS`). Fail-closed mutating classifier: non-read jobs default to `dry_run=True` and enforce SafetyGate (trusted live voltage/RPM, DME guard, and mandatory `confirm_plan_hash`)."""
        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        job_u = job.strip().upper()
        is_mutating = is_ediabas_job_mutating(job_u)
        effective_dry = is_mutating if dry_run is None else dry_run
        t_ms = max(1000, min(int(timeout_ms), 300000))

        if is_mutating:
            if allow_engine_running:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "allow_engine_running is not accepted for arbitrary EDIABAS jobs. Engine-running routines are only "
                    "available as approved procedures with an enforced RPM window via ista_abl_session(action='run_service_procedure').",
                    extra={"blocked_by_safety": True, "risk": "service_actuation"},
                )

            def _ed_dry(_ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                return {
                    "ok": True,
                    "mutating": True,
                    "sgbd": sgbd,
                    "job": job_u,
                    "args": args,
                    "note": "Dry-run preview. Pass dry_run=False with confirm_plan_hash (and fresh live voltage/RPM via vehicle_connect) to execute.",
                }

            def _ed_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                return ista_net.call(
                    "ediabas_job",
                    {
                        "sgbd": sgbd,
                        "job": job_u,
                        "args": args,
                        "result_filter": result_filter,
                        "interface": ctx.interface,
                        "remote_host": ctx.enet_ip,
                        "timeout_ms": t_ms,
                    },
                    timeout_s=max(45.0, t_ms / 1000.0 + 15.0),
                    authorize_write=True,
                    allow_dme_write=grant.allow_dme_write,
                    plan_hash=grant.plan_hash,
                )

            # Escalate risk tier for flashing/coding/security/FSC EDIABAS jobs so Golden Backup & flash voltage floor are enforced (RT-1)
            eff_ed_risk: Any = "service_actuation"
            if any(tok in job_u for tok in ("FLASH", "PROGRAMMIER", "BOOT", "BTLD", "SWFL", "AIF_SCHREIBEN", "PROG_START", "PROG_ENDE", "C_PROG_")):
                eff_ed_risk = "flash"
            elif any(tok in job_u for tok in (
                "EWS", "ISN", "SK_SCHREIBEN", "SFA", "C_FG_SCHREIBEN", "FG_NR_SCHREIBEN", "FG_SCHREIBEN",
                "FAHRGESTELLNUMMER", "VIN_SCHREIBEN", "SECOC", "IPSEC", "MACSEC", "CERT", "ZERTIFIKAT",
                "TOKEN", "LCS", "ACL", "KEY_SCHREIBEN", "SCHLUESSEL",
            )):
                eff_ed_risk = "security_lifecycle"
            elif any(tok in job_u for tok in ("FSC", "SWT")):
                eff_ed_risk = "fsc"
            elif any(tok in job_u for tok in ("CODIER", "CAFD", "FA_SCHREIBEN")):
                eff_ed_risk = "coding"

            spec = GuardedPlanSpec(
                audit_event="ediabas_run_job",
                op="ediabas_job",
                risk=eff_ed_risk,
                bus_owner="ediabas",
                bus_operation=f"ediabas_{sgbd}_{job_u}",
                vin=vin,
                interface=interface,
                enet_ip=eff_target,
                target_sgbd=sgbd,
                target_job=job_u,
                allow_dme_flash=allow_dme_flash,
                allow_engine_running=False,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                require_rpm=True,
                extra_plan_fields={"args": args, "result_filter": result_filter},
                blocked_message=f"SafetyGate blocked mutating EDIABAS job '{sgbd}.{job_u}' (risk={eff_ed_risk}).",
            )
            return _bounded(
                orch.execute_guarded(
                    spec,
                    dry_run=effective_dry,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_ed_dry,
                    live_fn=_ed_live,
                ),
                prefix=f"ediabas_{sgbd}",
            )

        if effective_dry:
            return _json({
                "ok": True,
                "dry_run": True,
                "mutating": False,
                "sgbd": sgbd,
                "job": job_u,
                "args": args,
                "note": "Read-only EDIABAS job dry-run preview.",
            })

        eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=eff_target, interface=interface)
        res = orch.execute_readonly(
            owner="ediabas",
            operation=f"ediabas_{sgbd}_{job_u}",
            interface=interface,
            target_ip=eff_ip,
            vin=eff_vin,
            fn=lambda: ista_net.call(
                "ediabas_job",
                {
                    "sgbd": sgbd,
                    "job": job_u,
                    "args": args,
                    "result_filter": result_filter,
                    "interface": interface,
                    "remote_host": eff_ip,
                    "timeout_ms": t_ms,
                },
                timeout_s=max(45.0, t_ms / 1000.0 + 15.0),
            ),
        )
        safety.write_audit("ediabas_run_job", {"sgbd": sgbd, "job": job_u, "mutating": False, "ok": res.get("ok"), "job_status": res.get("job_status")})
        return _bounded(res, prefix=f"ediabas_{sgbd}")

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def ediabas_live_telemetry(
        sgbd: str = "",
        jobs: list[str] | None = None,
        items: list[dict[str, str]] | None = None,
        preset: str = "",
        list_presets: bool = False,
        samples: int = 1,
        interval_ms: int = 500,
        inline_limit: int = 20,
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        save_export: bool = True,
    ) -> str:
        """Sample strictly read-only live telemetry via EDIABAS. Supports modern `STATUS_LESEN` with `args` via `items: [{sgbd, job, args, label?}]`, legacy `sgbd`+`jobs`, OR verified multi-ECU `preset` (`b48_health`, `b48_boost_fuel`, `aisin_trans`, `battery_charging`, `chassis_dsc_haldex`)! Blocks any mutating job pre-bus."""
        if list_presets:
            return _json({"ok": True, "count": len(ALL_TELEMETRY_PRESETS), "presets": ALL_TELEMETRY_PRESETS})

        plan_items: list[dict[str, str]] = []
        if preset:
            pr = ALL_TELEMETRY_PRESETS.get(preset.strip().lower())
            if not pr:
                return err_response("ERR_INVALID_INPUT", f"Unknown telemetry preset '{preset}'. Available: {sorted(ALL_TELEMETRY_PRESETS)}")
            plan_items.extend(pr["items"])
        if items:
            for idx, it in enumerate(items):
                if not isinstance(it, dict) or not it.get("job"):
                    return err_response("ERR_INVALID_INPUT", f"Invalid telemetry item at index {idx}: must contain 'job'")
                eff_sgbd = str(it.get("sgbd") or sgbd).strip()
                if not eff_sgbd:
                    return err_response("ERR_INVALID_INPUT", f"Invalid telemetry item at index {idx}: missing 'sgbd' (and top-level sgbd is empty)")
                plan_items.append({
                    "label": str(it.get("label") or f"{eff_sgbd}_{it['job']}_{idx}"),
                    "sgbd": eff_sgbd,
                    "job": str(it["job"]),
                    "args": str(it.get("args") or ""),
                })
        elif jobs:
            if not sgbd:
                return err_response("ERR_INVALID_INPUT", "sgbd is required when passing `jobs` list")
            for j in jobs:
                plan_items.append({"label": j, "sgbd": sgbd, "job": j, "args": ""})

        if not plan_items:
            return err_response("ERR_INVALID_INPUT", "Provide `preset`, `items`, or `sgbd`+`jobs` (or pass list_presets=True).")
        if len(plan_items) > 32:
            return err_response(
                "ERR_INVALID_INPUT",
                f"Too many telemetry items ({len(plan_items)}); maximum is 32 items per call to prevent bus lock starvation.",
            )

        # Disambiguate duplicate labels tracking ALL allocated labels so e.g. ['foo', 'foo', 'foo_2'] never collide (#51)
        allocated_labels: set[str] = set()
        dedup_plan_items: list[dict[str, str]] = []
        for it in plan_items:
            base_lbl = str(it.get("label") or f"{it['sgbd']}_{it['job']}")
            eff_lbl = base_lbl
            suffix = 2
            while eff_lbl in allocated_labels:
                eff_lbl = f"{base_lbl}_{suffix}"
                suffix += 1
            allocated_labels.add(eff_lbl)
            dedup_plan_items.append({**it, "label": eff_lbl})
        plan_items = dedup_plan_items

        blocked = [f"{it['sgbd']}.{it['job']}" for it in plan_items if is_ediabas_job_mutating(it["job"])]
        if blocked:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"ediabas_live_telemetry only allows read-only jobs; rejected mutating job(s): {blocked}. Use ediabas_run_job instead.",
                extra={"blocked_by_safety": True},
            )

        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        _, _, _, eff_ip = _resolve_live_ctx(arbiter, enet_ip=eff_target, interface=interface)
        n_samples = max(1, min(int(samples), 120))
        eff_interval = max(0, min(int(interval_ms), 10000))
        total_planned_reads = n_samples * len(plan_items)
        if total_planned_reads > 256:
            return err_response(
                "ERR_INVALID_INPUT",
                f"Requested telemetry call count ({total_planned_reads} = {n_samples} samples x {len(plan_items)} items) exceeds maximum 256 EDIABAS reads per bus lease.",
            )
        total_wait_s = ((n_samples - 1) * eff_interval) / 1000.0
        if total_wait_s > 60.0:
            return err_response(
                "ERR_INVALID_INPUT",
                f"Requested telemetry sampling window ({total_wait_s:.1f}s for samples={n_samples}, interval_ms={eff_interval}) exceeds the 60.0s maximum vehicle bus lease budget.",
            )
        rows = []
        aborted_unresolved = False
        tel_latch: dict[str, Any] | None = None
        budget_exceeded = False
        hard_init_error = ""
        lease_start = time.monotonic()
        lease_budget_s = 60.0
        lease_deadline = lease_start + lease_budget_s
        with _ediabas_bus_lease("ediabas", f"telemetry_{preset or sgbd or 'multi'}", interface=interface, target_ip=eff_ip):
            for idx in range(n_samples):
                if idx > 0 and time.monotonic() >= lease_deadline:
                    budget_exceeded = True
                    break
                snap: dict[str, Any] = {"sample": idx + 1, "ts": time.time(), "readings": {}}
                for it in plan_items:
                    rem_call_s = lease_deadline - time.monotonic()
                    if rem_call_s <= 0.5:
                        budget_exceeded = True
                        break
                    per_call_s = min(30.0, rem_call_s)
                    try:
                        rd = ista_net.call(
                            "ediabas_job",
                            {
                                "sgbd": it["sgbd"],
                                "job": it["job"],
                                "args": it.get("args", ""),
                                "interface": interface,
                                "remote_host": eff_ip,
                                "timeout_ms": max(1000, int(per_call_s * 1000)),
                            },
                            timeout_s=max(2.0, per_call_s + 2.0),
                        )
                    except (TimeoutError, RuntimeError) as tel_exc:
                        rd = {"ok": False, "error": f"{type(tel_exc).__name__}: {tel_exc}"}
                        snap["readings"][it["label"]] = rd
                        if isinstance(tel_exc, TimeoutError):
                            budget_exceeded = True
                            break
                        continue
                    snap["readings"][it["label"]] = rd
                    lt_tel = _latch_if_unresolved(
                        rd,
                        owner="ediabas",
                        operation=f"telemetry_{it['sgbd']}_{it['job']}",
                        default_proc="BmwIstaBridge.exe",
                    )
                    if lt_tel is not None:
                        tel_latch = lt_tel
                        aborted_unresolved = True
                        break
                    if _is_hard_ediabas_init_error(rd):
                        # Fail fast on hard transport/interface init failure instead of repeating samples * items calls
                        hard_init_error = str(rd.get("error_text") or rd.get("error") or "EDIABAS interface/transport init error")
                        budget_exceeded = False
                        aborted_unresolved = False
                        rows.append(snap)
                        snap = {"sample": idx + 1, "ts": time.time(), "readings": {}}
                        n_samples = 0
                        break
                    if time.monotonic() > lease_deadline:
                        budget_exceeded = True
                        break
                if snap["readings"]:
                    rows.append(snap)
                if aborted_unresolved or budget_exceeded or n_samples == 0:
                    break
                if idx + 1 < n_samples and eff_interval > 0:
                    rem_s = lease_deadline - time.monotonic()
                    if rem_s <= 0:
                        budget_exceeded = True
                        break
                    time.sleep(min(eff_interval / 1000.0, rem_s))
        elapsed_lease_s = time.monotonic() - lease_start
        if elapsed_lease_s > lease_budget_s:
            budget_exceeded = True

        export_path = ""
        export_error = ""
        if save_export:
            from .file_io import atomic_write_text

            try:
                cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
                slug = safe_filename_slug(preset or sgbd or "multi")
                p = cfg.paths.exports_dir / f"telemetry_{slug}_{unique_tag()}.json"
                atomic_write_text(p, _json(rows))
                export_path = str(p)
            except OSError as exc:
                export_error = f"{type(exc).__name__}: {exc}"

        cap = max(1, min(int(inline_limit), 50))
        ok_reads = sum(
            1 for snap in rows for r in (snap.get("readings") or {}).values() if isinstance(r, dict) and r.get("ok")
        )
        total_reads = sum(len(snap.get("readings") or {}) for snap in rows)
        failed_reads = total_reads - ok_reads
        inline_rows = list(rows[:cap])
        tel_payload: dict[str, Any] = {
            "ok": (not aborted_unresolved) and (not budget_exceeded) and total_reads > 0 and ok_reads == total_reads,
            "partial_ok": (not aborted_unresolved) and ((0 < ok_reads < total_reads) or (budget_exceeded and ok_reads > 0)),
            "budget_exceeded": budget_exceeded,
            "elapsed_s": round(elapsed_lease_s, 2),
            "lease_budget_s": lease_budget_s,
            "failed_reads": failed_reads,
            "ok_reads": ok_reads,
            "total_reads": total_reads,
            "preset": preset or None,
            "sgbd": sgbd or None,
            "samples": len(rows),
            "returned_samples": len(inline_rows),
            "omitted_samples": max(0, len(rows) - len(inline_rows)),
            "truncated": len(rows) > len(inline_rows),
            "export_path": export_path,
            **({"export_error": export_error} if export_error else {}),
            "latest_sample": rows[-1] if rows else None,
            "data": inline_rows,
        }
        if hard_init_error:
            tel_payload["error_code"] = "ERR_EDIABAS_INIT"
            tel_payload["error"] = f"Telemetry aborted on hard EDIABAS interface/transport init error: {hard_init_error}"
        if budget_exceeded:
            tel_payload["error_code"] = "ERR_LEASE_BUDGET_EXCEEDED"
            tel_payload["error"] = f"Telemetry sampling exceeded the {lease_budget_s:.0f}s vehicle bus lease budget ({elapsed_lease_s:.1f}s)."
        if aborted_unresolved:
            tel_payload["bus_latched_unresolved"] = bool((tel_latch or {}).get("persisted"))
            if tel_latch is not None:
                tel_payload["unresolved_operation"] = tel_latch
            tel_payload["execution_state"] = "UNKNOWN"
            tel_payload["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
        # Trim inline_rows to fit UTF-8 MCP budget BEFORE json_bounded so returned_samples/omitted_samples stay accurate (#582)
        tel_budget = 60_000
        trimmed_for_bytes = False
        while inline_rows and len(_json(tel_payload).encode("utf-8")) > tel_budget:
            trimmed_for_bytes = True
            inline_rows.pop()
            tel_payload["data"] = inline_rows
            tel_payload["returned_samples"] = len(inline_rows)
            tel_payload["omitted_samples"] = max(0, len(rows) - len(inline_rows))
            tel_payload["truncated"] = len(rows) > len(inline_rows)
        if not inline_rows and len(_json(tel_payload).encode("utf-8")) > tel_budget:
            trimmed_for_bytes = True
            tel_payload["latest_sample"] = None
            tel_payload["returned_samples"] = 0
            tel_payload["omitted_samples"] = len(rows)
            tel_payload["truncated"] = len(rows) > 0
        if tel_payload["omitted_samples"] > 0 and not save_export:
            if trimmed_for_bytes or cap >= 50:
                tel_payload["truncation_note"] = (
                    f"{tel_payload['omitted_samples']} additional sample(s) omitted due to the {tel_budget}-byte MCP response size limit with save_export=False; "
                    "set save_export=True to persist all samples to disk."
                )
            else:
                tel_payload["truncation_note"] = (
                    f"{tel_payload['omitted_samples']} additional sample(s) omitted due to inline_limit={cap} with save_export=False; "
                    "set save_export=True or raise inline_limit (up to 50) to retain more samples."
                )
        # Reuse existing export_path instead of writing a duplicate telemetry_*.json overflow file (#583)
        return json_bounded(
            tel_payload,
            exports_dir=cfg.paths.exports_dir if (save_export and not export_path) else None,
            spill_prefix="telemetry",
            write_overflow_file=bool(save_export and not export_path),
            existing_export_path=export_path,
        )

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ediabas_clear_faults(
        sgbd_list: list[str],
        include_info_memory: bool = False,
        interface: str = "ENET",
        enet_ip: str = "",
        com_port: str = "",
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        dry_run: bool = True,
    ) -> str:
        """2-pass DTC clear across specified SGBDs (read before -> `FS_LOESCHEN` -> optional `IS_LOESCHEN` -> read after) via unified ExecutionOrchestrator with mandatory two-phase `confirm_plan_hash`. Engine/DME SGBDs enforce engine OFF (RPM==0) & safe battery voltage."""
        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        targets = [s.strip() for s in (sgbd_list or []) if str(s).strip()]
        if not targets:
            return err_response("ERR_INVALID_INPUT", "sgbd_list must contain at least one non-empty SGBD/group name.")
        invalid_sgbds = [t for t in targets if not is_valid_sgbd_name(t)]
        if invalid_sgbds:
            return err_response("ERR_INVALID_INPUT", f"Invalid SGBD name(s) in sgbd_list: {invalid_sgbds}")
        ctx_clr = _fresh_vehicle_ctx(arbiter, vin)
        raw_disc_ecus = ctx_clr.get("discovered_ecus")
        disc_ecus: dict[str, Any] = raw_disc_ecus if isinstance(raw_disc_ecus, dict) else {}
        dyn_engine_prgs = {
            _extract_sgbd_stem(str(disc_ecus.get(k) or ""))
            for k in _ENGINE_GROUP_KEYS
            if str(disc_ecus.get(k) or "").strip()
        }
        dme_targets: list[str] = []
        for t in targets:
            t_low = t.strip().lower()
            t_stem = _extract_sgbd_stem(t)
            mapped_prg = str(disc_ecus.get(t_low) or "").strip().lower()
            if is_dme_sgbd(t) or (mapped_prg and is_dme_sgbd(mapped_prg)) or (t_stem and t_stem in dyn_engine_prgs):
                dme_targets.append(t)

        def _clr_dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "sgbd_list": targets,
                "include_info_memory": include_info_memory,
                "note": f"Pass dry_run=False with confirm_plan_hash='{pf.plan_hash}' (and valid VIN) to clear fault memories.",
            }

        def _clr_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            report: list[dict[str, Any]] = []
            pre_clear_snaps: dict[str, Any] = {}
            pre_clear_snap_path = cfg.paths.exports_dir / f"pre_clear_dtc_{safe_filename_slug(ctx.vin or 'vehicle')}_{unique_tag()}.json"

            def _persist_pre_clear_snapshot() -> str:
                if not pre_clear_snaps:
                    return ""
                try:
                    pre_clear_snap_path.parent.mkdir(parents=True, exist_ok=True)
                    pre_clear_snap_path.write_text(
                        _json({"vin": ctx.vin, "ts": time.time(), "ecus": pre_clear_snaps}),
                        encoding="utf-8",
                    )
                    return str(pre_clear_snap_path)
                except OSError:
                    return ""

            for sgbd in targets:
                try:
                    before = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "FS_LESEN", "interface": ctx.interface, "remote_host": ctx.enet_ip})
                except (TimeoutError, RuntimeError) as before_exc:
                    before = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(before_exc).__name__}: {before_exc}"}
                    report.append({"sgbd": sgbd, "before": before, "clear_fs": None, "clear_is": None, "after": None, "verified": False})
                    snap_saved = _persist_pre_clear_snapshot()
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"Pre-clear FS_LESEN on '{sgbd}' failed ({before_exc}) — aborted remaining targets before any FS_LOESCHEN.",
                        "results": report,
                        **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
                    }
                unres_before = _detect_unresolved_execution(before)
                if unres_before is not None or (isinstance(before, dict) and before.get("timed_out")):
                    report.append({"sgbd": sgbd, "before": before, "clear_fs": None, "clear_is": None, "after": None, "verified": False})
                    snap_saved = _persist_pre_clear_snapshot()
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "process_left_running": bool((before.get("process_left_running") if isinstance(before, dict) else False) or (unres_before and unres_before.get("process_left_running"))),
                        "pid": (before.get("pid") if isinstance(before, dict) else None) or (unres_before.get("pid") if unres_before else None),
                        "process_name": (before.get("process_name") if isinstance(before, dict) else None) or "BmwIstaBridge.exe",
                        "error": f"Pre-clear FS_LESEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets before any FS_LOESCHEN.",
                        "results": report,
                        **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
                    }
                before_partial_loss = isinstance(before, dict) and bool(
                    before.get("partial_ecu_errors")
                    or before.get("binary_truncated")
                    or int(before.get("unread_sets_count") or 0) > 0
                    or int(before.get("unread_fields_count") or 0) > 0
                )
                if not isinstance(before, dict) or not before.get("ok") or before_partial_loss:
                    report.append({
                        "sgbd": sgbd,
                        "before": before,
                        "clear_fs": None,
                        "clear_is": None,
                        "after": None,
                        "verified": False,
                        "skipped_reason": (
                            "Pre-clear FS_LESEN suffered partial worker read loss; refusing to run FS_LOESCHEN without complete prior fault state."
                            if before_partial_loss
                            else "Pre-clear FS_LESEN failed; refusing to run FS_LOESCHEN without recording prior fault state."
                        ),
                    })
                    continue
                # Persist pre-clear DTC snapshot to disk BEFORE erasing fault memory on the ECU
                pre_clear_snaps[sgbd] = before
                _persist_pre_clear_snapshot()
                clr_fs = ista_net.call(
                    "ediabas_job",
                    {"sgbd": sgbd, "job": "FS_LOESCHEN", "interface": ctx.interface, "remote_host": ctx.enet_ip},
                    authorize_write=True,
                    allow_dme_write=True,  # Clearing DTCs (FS_LOESCHEN) is explicitly permitted on engine SGBD
                    plan_hash=grant.plan_hash,
                )
                unres_fs = _detect_unresolved_execution(clr_fs)
                if unres_fs is not None or (isinstance(clr_fs, dict) and clr_fs.get("timed_out")):
                    report.append({"sgbd": sgbd, "before": before, "clear_fs": clr_fs, "clear_is": None, "after": None, "verified": False})
                    snap_saved = _persist_pre_clear_snapshot()
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "process_left_running": bool((clr_fs.get("process_left_running") if isinstance(clr_fs, dict) else False) or (unres_fs and unres_fs.get("process_left_running"))),
                        "pid": (clr_fs.get("pid") if isinstance(clr_fs, dict) else None) or (unres_fs.get("pid") if unres_fs else None),
                        "process_name": (clr_fs.get("process_name") if isinstance(clr_fs, dict) else None) or "BmwIstaBridge.exe",
                        "error": f"FS_LOESCHEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                        "results": report,
                        **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
                    }
                clr_is = (
                    ista_net.call(
                        "ediabas_job",
                        {"sgbd": sgbd, "job": "IS_LOESCHEN", "interface": ctx.interface, "remote_host": ctx.enet_ip},
                        authorize_write=True,
                        allow_dme_write=True,
                        plan_hash=grant.plan_hash,
                    )
                    if include_info_memory
                    else None
                )
                unres_is = _detect_unresolved_execution(clr_is) if isinstance(clr_is, dict) else None
                if isinstance(clr_is, dict) and (unres_is is not None or clr_is.get("timed_out")):
                    report.append({"sgbd": sgbd, "before": before, "clear_fs": clr_fs, "clear_is": clr_is, "after": None, "verified": False})
                    snap_saved = _persist_pre_clear_snapshot()
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "process_left_running": bool(clr_is.get("process_left_running") or (unres_is and unres_is.get("process_left_running"))),
                        "pid": clr_is.get("pid") or (unres_is.get("pid") if unres_is else None),
                        "process_name": clr_is.get("process_name") or "BmwIstaBridge.exe",
                        "error": f"IS_LOESCHEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                        "results": report,
                        **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
                    }
                try:
                    after = ista_net.call("ediabas_job", {"sgbd": sgbd, "job": "FS_LESEN", "interface": ctx.interface, "remote_host": ctx.enet_ip})
                except (TimeoutError, RuntimeError) as after_exc:
                    after = {"ok": False, "execution_state": "UNKNOWN", "error": f"{type(after_exc).__name__}: {after_exc}"}
                    report.append({"sgbd": sgbd, "before": before, "clear_fs": clr_fs, "clear_is": clr_is, "after": after, "verified": False})
                    snap_saved = _persist_pre_clear_snapshot()
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"Post-clear FS_LESEN on '{sgbd}' failed ({after_exc}) — pre-clear snapshot preserved.",
                        "results": report,
                        **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
                    }
                unres_after = _detect_unresolved_execution(after)
                if unres_after is not None or (isinstance(after, dict) and after.get("timed_out")):
                    report.append({"sgbd": sgbd, "before": before, "clear_fs": clr_fs, "clear_is": clr_is, "after": after, "verified": False})
                    snap_saved = _persist_pre_clear_snapshot()
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "process_left_running": bool((after.get("process_left_running") if isinstance(after, dict) else False) or (unres_after and unres_after.get("process_left_running"))),
                        "pid": (after.get("pid") if isinstance(after, dict) else None) or (unres_after.get("pid") if unres_after else None),
                        "process_name": (after.get("process_name") if isinstance(after, dict) else None) or "BmwIstaBridge.exe",
                        "error": f"Post-clear FS_LESEN on '{sgbd}' ended in UNKNOWN state — aborted remaining targets.",
                        "results": report,
                        **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
                    }
                after_partial_loss = isinstance(after, dict) and bool(
                    after.get("partial_ecu_errors")
                    or after.get("binary_truncated")
                    or int(after.get("unread_sets_count") or 0) > 0
                    or int(after.get("unread_fields_count") or 0) > 0
                )
                after_ok = isinstance(after, dict) and bool(after.get("ok")) and not after_partial_loss
                remaining_dtcs: list[str] = []
                remaining_unparsed_rows = 0

                if after_ok:
                    for r in (after.get("sets") or [])[1:]:
                        if not isinstance(r, dict):
                            continue
                        code = parse_dtc_hex(r)
                        if code:
                            remaining_dtcs.append(code)
                        elif extract_unparsed_fault_fields(r):
                            remaining_unparsed_rows += 1
                total_remaining_faults = len(remaining_dtcs) + remaining_unparsed_rows
                item_verified = (
                    isinstance(before, dict) and bool(before.get("ok"))
                    and isinstance(clr_fs, dict) and bool(clr_fs.get("ok"))
                    and ((not include_info_memory) or (isinstance(clr_is, dict) and bool(clr_is.get("ok"))))
                    and after_ok
                    and total_remaining_faults == 0
                )
                report.append({
                    "sgbd": sgbd,
                    "before": before,
                    "clear_fs": clr_fs,
                    "clear_is": clr_is,
                    "after": after,
                    "remaining_dtcs": remaining_dtcs,
                    "remaining_unparsed_fault_count": remaining_unparsed_rows,
                    "remaining_dtc_count": total_remaining_faults,
                    "verified": item_verified,
                })
            cleared_ok = sum(1 for item in report if item.get("verified") is True)
            all_ok = cleared_ok == len(targets)
            snap_saved = _persist_pre_clear_snapshot()
            return {
                "ok": all_ok,
                "partial_ok": 0 < cleared_ok < len(targets),
                "cleared_ok": cleared_ok,
                "total": len(targets),
                "results": report,
                **({"pre_clear_snapshot_path": snap_saved} if snap_saved else {}),
            }

        spec = GuardedPlanSpec(
            audit_event="ediabas_clear_faults",
            op="clear_faults",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="ediabas_clear_faults",
            vin=vin,
            interface=interface,
            enet_ip=eff_target,
            target_sgbd=dme_targets[0] if dme_targets else "",
            target_sgbds=list(targets),
            allow_dme_write_override=True,
            confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
            require_rpm=True,
            require_measured_telemetry=True,
            extra_plan_fields={"sgbd_list": [t.lower() for t in targets], "include_info_memory": include_info_memory},
            blocked_message="SafetyGate blocked fault memory clear.",
        )
        return _bounded(
            orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_clr_dry,
                live_fn=_clr_live,
            ),
            prefix="clear_faults",
        )

    return mcp

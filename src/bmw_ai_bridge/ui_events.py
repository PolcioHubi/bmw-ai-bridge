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

from .arbiter import VehicleBusArbiter
from .config import BridgeConfig

# Tools that actively talk to the vehicle bus (ENET / ICOM / K+DCAN)
LIVE_BUS_TOOLS: frozenset[str] = frozenset({
    "vehicle_discover_enet",
    "vehicle_connect",
    "vehicle_snapshot_backup",
    "vehicle_safety_preflight",
    "vehicle_health_report",
    "vehicle_pre_purchase_audit",
    "esys_read_vcm",
    "esys_fa_edit",
    "esys_svt_tal_calculate",
    "esys_coding_execute",
    "esys_tal_execute",
    "esys_fsc_swt",
    "esys_ecu_advanced",
    "esys_secure_diagnostics",
    "ista_vehicle_test",
    "ista_calculate_test_plan",
    "ista_abl_session",
    "ista_test_automation_workflow",
    "ista_measures_plan",
    "ediabas_run_job",
    "ediabas_live_telemetry",
    "ediabas_clear_faults",
})

# High-risk mutating tools whose live execution engages the Coding/Flash Shield
HIGH_RISK_MUTATING_TOOLS: frozenset[str] = frozenset({
    "esys_coding_execute",
    "esys_tal_execute",
    "esys_fsc_swt",
    "esys_ecu_advanced",
    "esys_secure_diagnostics",
    "esys_fa_edit",
    "esys_read_vcm",
    "esys_svt_tal_calculate",
    "ista_abl_session",
    "ista_test_automation_workflow",
    "ediabas_clear_faults",
    "ediabas_run_job",
})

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


def _short_val(val: Any, max_len: int = 64) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return "tak" if val else "nie"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, list):
        if not val:
            return "[]"
        head = ", ".join(str(x) for x in val[:4])
        return f"[{head}{', ...' if len(val) > 4 else ''}]"
    s = str(val).strip()
    if len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def _sanitize_kwargs_preview(kwargs: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in kwargs.items():
        if v in (None, "", [], {}):
            continue
        if k == "confirm_plan_hash" and isinstance(v, str) and len(v) > 12:
            out[k] = v[:12] + "..."
        elif isinstance(v, (str, int, float, bool)):
            out[k] = v if not isinstance(v, str) or len(v) <= 120 else v[:117] + "..."
        elif isinstance(v, list):
            out[k] = f"[{len(v)} items]"
        elif isinstance(v, dict):
            out[k] = f"{{{len(v)} keys}}"
    return out


def narrate_mcp_event(
    tool_name: str,
    kwargs: dict[str, Any],
    *,
    stage: str = "start",
    result: dict[str, Any] | None = None,
    duration_ms: float | None = None,
) -> dict[str, Any]:
    """Deterministic bilingual (PL/EN) Mission-Control narrator for all 40 MCP tools (zero LLM tokens, zero latency).

    Every branch MUST assign ``title_pl``/``title_en`` and ``detail_pl``/``detail_en`` in lockstep. The cockpit
    picks the arm matching the operator's selected language; it never translates Polish on the client (#3).
    """
    t = (tool_name or "").strip()
    kw = kwargs or {}
    res = result if isinstance(result, dict) else {}

    dry_run = kw.get("dry_run")
    if t == "esys_read_vcm":
        is_live_write = (dry_run is False) and str(kw.get("vcm_target") or "").strip().upper().startswith("WRITE_")
    elif t == "esys_svt_tal_calculate":
        is_live_write = (dry_run is False) and str(kw.get("idr_mode") or "").strip().lower() in ("backup_live", "restore_live")
    else:
        is_live_write = (t in HIGH_RISK_MUTATING_TOOLS) and (dry_run is False)
    vin = str(kw.get("vin") or res.get("vin") or "").strip().upper()
    raw_sgbd_list = kw.get("sgbd_list")
    sgbd_list_str = ",".join(str(x).strip() for x in raw_sgbd_list if str(x).strip()) if isinstance(raw_sgbd_list, list) else str(raw_sgbd_list or "").strip()
    ecu = str(kw.get("sgbd") or kw.get("ecu") or kw.get("ecu_addr_hex") or kw.get("ecu_diag_hex") or sgbd_list_str or kw.get("caf_id") or "").strip()

    phase = "SYSTEM"
    badge = "READ"
    severity = "info"
    title_pl = f"AI wywołuje narzędzie {t}"
    title_en = f"AI is calling tool {t}"
    detail_pl = ""
    detail_en = ""
    auto_follow: dict[str, Any] | None = None

    if t in ("bridge_doctor", "bridge_setup"):
        phase = "SYSTEM"
        title_pl = "Sprawdzanie kondycji mostka (E-Sys, PSdZData, ISTA+, EDIABAS)"
        title_en = "Checking bridge health (E-Sys, PSdZData, ISTA+, EDIABAS)"
        detail_pl = "Weryfikacja workerów, baz SQLite i konfiguracji interfejsu."
        detail_en = "Verifying workers, SQLite databases and interface configuration."
    elif t == "vehicle_discover_enet":
        phase = "CONNECT"
        title_pl = "Wykrywanie interfejsu i pojazdu w sieci (ENET / ICOM / K+DCAN)"
        title_en = "Discovering interface and vehicle on the network (ENET / ICOM / K+DCAN)"
        detail_pl = "Skanowanie bramy ZGW/BDC i dostępnych portów diagnostycznych."
        detail_en = "Scanning the ZGW/BDC gateway and available diagnostic ports."
    elif t == "vehicle_connect":
        phase = "CONNECT"
        title_pl = f"Łączenie z autem i odczyt telemetrii bazowej{f' ({vin})' if vin else ''}"
        title_en = f"Connecting to the vehicle and reading baseline telemetry{f' ({vin})' if vin else ''}"
        detail_pl = "Odczyt VIN, napięcia akumulatora KL30, obrotów silnika i prędkości."
        detail_en = "Reading VIN, KL30 battery voltage, engine RPM and road speed."
    elif t == "vehicle_safety_preflight":
        phase = "SAFETY"
        badge = "SAFETY"
        title_pl = f"Weryfikacja warunków bezpieczeństwa (SafetyGate){f' dla {vin}' if vin else ''}"
        title_en = f"Verifying safety preconditions (SafetyGate){f' for {vin}' if vin else ''}"
        detail_pl = "Sprawdzanie KL30, RPM=0, prędkości 0 km/h, backupu i ochrony DME."
        detail_en = "Checking KL30, RPM=0, 0 km/h road speed, backup presence and DME protection."
    elif t in ("vehicle_health_report", "vehicle_pre_purchase_audit"):
        phase = "DIAGNOSIS"
        title_pl = "Pełny skan zdrowia ECU i pamięci błędów DTC" if t == "vehicle_health_report" else "Audyt przedzakupowy pojazdu (DTC, przebiegi ECU, EDR/ACSM)"
        title_en = "Full ECU health scan and DTC fault memory read" if t == "vehicle_health_report" else "Pre-purchase vehicle audit (DTC, ECU mileages, EDR/ACSM)"
        detail_pl = "Odpytywanie sterowników i korelacja błędów z bazą ISTA+."
        detail_en = "Querying control units and correlating faults against the ISTA+ database."
        if stage == "end" and res.get("ok"):
            raw_dtcs = McpUiEventBus._extract_snapshot_dtcs(res)
            raw_ecus = res.get("ecus") or []
            auto_follow = {
                "type": "health_report",
                "title": "Raport zdrowia pojazdu",
                "title_en": "Vehicle health report",
                "vin": vin,
                "export_path": res.get("export_json_path") or res.get("export_md_path") or res.get("export_path") or "",
                "summary": {
                    "dtc_count": (
                        res.get("total_dtcs")
                        if res.get("total_dtcs") is not None
                        else (res.get("dtc_count") if res.get("dtc_count") is not None else len(raw_dtcs))
                    ),
                    "ecus_scanned": (
                        res.get("responding_ecus")
                        if res.get("responding_ecus") is not None
                        else (res.get("ecus_scanned") if res.get("ecus_scanned") is not None else len(raw_ecus))
                    ),
                    "voltage_v": res.get("voltage_v"),
                    "rpm": res.get("rpm"),
                },
                "dtcs": raw_dtcs[:40],
                "ecus": raw_ecus[:40],
            }
    elif t in ("vehicle_snapshot_backup", "vehicle_backups_manage"):
        phase = "BACKUP"
        badge = "BACKUP"
        title_pl = "Tworzenie kopii zapasowej pojazdu (FA, SVT, NCD, FSC, DTC)" if t == "vehicle_snapshot_backup" else "Przegląd i weryfikacja integralności kopii zapasowych"
        title_en = "Creating vehicle backup (FA, SVT, NCD, FSC, DTC)" if t == "vehicle_snapshot_backup" else "Reviewing and verifying backup integrity"
        detail_pl = f"Archiwizacja / kontrola SHA-256{f' dla VIN {vin}' if vin else ''}."
        detail_en = f"Archiving / SHA-256 verification{f' for VIN {vin}' if vin else ''}."
    elif t == "ista_fault_lookup":
        phase = "ISTA_RESEARCH"
        fc = str(kw.get("fault_code") or kw.get("fault_hex") or "").strip().upper()
        title_pl = f"Analiza błędu DTC {fc or '(zapytanie)'} w bazie ISTA+ 4.62"
        title_en = f"Analysing DTC fault {fc or '(query)'} in the ISTA+ 4.62 database"
        detail_pl = "Wyszukiwanie opisu usterki, możliwych przyczyn i powiązanych dokumentów naprawczych."
        detail_en = "Looking up the fault description, likely causes and related repair documents."
        if fc:
            auto_follow = {"type": "fault", "fault_hex": fc, "title": f"ISTA+ DTC {fc}", "title_en": f"ISTA+ DTC {fc}"}
    elif t == "ista_get_document":
        phase = "ISTA_RESEARCH"
        doc_id = str(kw.get("doc_id") or "").strip()
        title_pl = f"Otwieranie dokumentu naprawczego ISTA+ ({doc_id or 'doc'})"
        title_en = f"Opening ISTA+ repair document ({doc_id or 'doc'})"
        detail_pl = "Ładowanie instrukcji krok-po-kroku, procedur serwisowych i grafik."
        detail_en = "Loading step-by-step instructions, service procedures and illustrations."
        if doc_id:
            auto_follow = {"type": "document", "doc_id": doc_id, "title": f"Dokument ISTA+ {doc_id}", "title_en": f"ISTA+ document {doc_id}"}
    elif t == "ista_wiring_diagram":
        phase = "ISTA_RESEARCH"
        w_ref = str(kw.get("export_stream_id") or kw.get("query") or "").strip()
        title_pl = f"Analiza schematu elektrycznego SSP ({w_ref or 'szukanie'})"
        title_en = f"Analysing SSP wiring diagram ({w_ref or 'search'})"
        detail_pl = "Przegląd pinoutów, połączeń magistrali i schematu SVG."
        detail_en = "Reviewing pinouts, bus connections and the SVG diagram."
        if kw.get("export_stream_id") is not None:
            sid_str = str(kw["export_stream_id"]).strip()
            if stage == "end" and res.get("ok"):
                raw_out_p = str(
                    res.get("path")
                    or res.get("output_path")
                    or res.get("export_path")
                    or res.get("saved_path")
                    or ""
                ).strip()
                media_fname = Path(raw_out_p).name if raw_out_p else ""
                if not media_fname:
                    ext = str(res.get("extension") or res.get("ext") or res.get("format") or "svg").strip().lstrip(".").lower() or "svg"
                    media_fname = f"ista_stream_{sid_str}.{ext}"
                auto_follow = {
                    "type": "wiring",
                    "stream_id": sid_str,
                    "media_filename": media_fname,
                    "title": f"Schemat SSP stream {sid_str}",
                    "title_en": f"SSP diagram stream {sid_str}",
                }
        elif stage == "end" and res.get("ok"):
            top_doc = ""
            top_dtype = ""
            top_source_db = ""
            top_matches = res.get("matches") or res.get("results") or []
            if isinstance(top_matches, list) and top_matches and isinstance(top_matches[0], dict):
                top_doc = str(top_matches[0].get("doc_id") or top_matches[0].get("id") or "").strip()
                top_dtype = str(top_matches[0].get("doc_type") or top_matches[0].get("info_type") or "").strip().upper()
                top_source_db = str(top_matches[0].get("source_db") or "").strip()
            if top_doc:
                is_ssp_hit = (not top_dtype) or ("SSP" in top_dtype)
                auto_follow = {
                    "type": "wiring" if is_ssp_hit else "document",
                    "doc_id": top_doc,
                    **({"source_db": top_source_db} if top_source_db else {}),
                    "title": f"{'Schemat SSP' if is_ssp_hit else 'Dokument ISTA+'} {top_doc}",
                    "title_en": f"{'SSP diagram' if is_ssp_hit else 'ISTA+ document'} {top_doc}",
                }
            elif w_ref:
                auto_follow = {"type": "wiring", "query": w_ref, "title": f"Schemat SSP ({w_ref})", "title_en": f"SSP diagram ({w_ref})"}
        elif w_ref:
            auto_follow = {"type": "wiring", "query": w_ref, "title": f"Schemat SSP ({w_ref})", "title_en": f"SSP diagram ({w_ref})"}
    elif t in ("ista_search_documents", "ista_component_lookup", "ista_torques_and_specs", "ista_vin_decode"):
        phase = "ISTA_RESEARCH"
        q = _short_val(kw.get("query") or kw.get("component_id") or kw.get("doc_id") or kw.get("vin") or "")
        labels = {
            "ista_search_documents": f"Przeszukiwanie bazy dokumentów ISTA+ («{q}»)",
            "ista_component_lookup": f"Analiza komponentu / pinoutu ISTA+ ({q})",
            "ista_torques_and_specs": f"Sprawdzanie momentów dokręcania i płynów ({q})",
            "ista_vin_decode": f"Dekodowanie VIN offline ({q})",
        }
        labels_en = {
            "ista_search_documents": f"Searching the ISTA+ document database («{q}»)",
            "ista_component_lookup": f"Analysing ISTA+ component / pinout ({q})",
            "ista_torques_and_specs": f"Looking up tightening torques and fluids ({q})",
            "ista_vin_decode": f"Decoding VIN offline ({q})",
        }
        title_pl = labels[t]
        title_en = labels_en[t]
        detail_pl = "Zapytanie do lokalnej bazy ISTA+ SQLite (zero ruchu na aucie)."
        detail_en = "Query against the local ISTA+ SQLite database (zero vehicle bus traffic)."
        if t == "ista_component_lookup" and str(kw.get("mode") or "").strip().lower() == "inspect_svg" and kw.get("doc_id"):
            did_str = str(kw["doc_id"]).strip()
            auto_follow = {"type": "wiring", "doc_id": did_str, "title": f"Schemat SSP {did_str}", "title_en": f"SSP diagram {did_str}"}
    elif t in ("ista_vehicle_test", "ista_calculate_test_plan", "ista_measures_plan", "ista_service_functions_list"):
        phase = "DIAGNOSIS"
        title_pl = {
            "ista_vehicle_test": "Test pojazdu ISTA+ (identyfikacja i odczyt błędów)",
            "ista_calculate_test_plan": "Obliczanie planu testów ISTA+ dla wykrytych usterek",
            "ista_measures_plan": "Analiza planu działań (Measures Plan / SVT)",
            "ista_service_functions_list": "Przegląd katalogu procedur serwisowych i ABL",
        }[t]
        title_en = {
            "ista_vehicle_test": "ISTA+ vehicle test (identification and fault read)",
            "ista_calculate_test_plan": "Calculating the ISTA+ test plan for detected faults",
            "ista_measures_plan": "Analysing the measures plan (Measures Plan / SVT)",
            "ista_service_functions_list": "Browsing the service function and ABL catalog",
        }[t]
        detail_pl = "Diagnostyka ekspercka ISTA+."
        detail_en = "ISTA+ expert diagnostics."
    elif t in ("ista_abl_session", "ista_test_automation_workflow"):
        act = str(kw.get("workflow") or kw.get("mode") or kw.get("action") or "workflow").strip()
        if is_live_write:
            phase = "SERVICE_LIVE"
            badge = "LIVE WRITE"
            severity = "warning"
            title_pl = f"Wykonanie procedury serwisowej ISTA/ABL na żywo ({act})"
            title_en = f"Running live ISTA/ABL service procedure ({act})"
            detail_pl = "Aktywna komunikacja serwisowa — nie przerywaj zasilania ani połączenia."
            detail_en = "Active service communication — do not interrupt power or the connection."
        else:
            phase = "DIAGNOSIS"
            badge = "DRY-RUN" if dry_run is True else "READ"
            title_pl = f"Przygotowanie / podgląd procedury ISTA ({act})"
            title_en = f"Preparing / previewing ISTA procedure ({act})"
            detail_pl = "Tryb analizy lub symulacji (bez mutacji pojazdu)."
            detail_en = "Analysis or simulation mode (no vehicle mutation)."
    elif t == "esys_cafd_inspect_search":
        mode = str(kw.get("mode") or "search").strip().lower()
        q = _short_val(kw.get("query") or kw.get("caf_id") or "")
        if mode in ("save_name", "delete_name"):
            phase = "REVERSE_ENG"
            badge = "RE / OCM"
            title_pl = f"Zapisywanie odkrytej nazwy CAFD w OpenCAFDMap ({kw.get('caf_id') or ''})"
            title_en = f"Saving discovered CAFD name to OpenCAFDMap ({kw.get('caf_id') or ''})"
            detail_pl = "Aktualizacja lokalnej bazy reverse-engineering my_names.tsv."
            detail_en = "Updating the local reverse-engineering database my_names.tsv."
        else:
            phase = "CODING_RESEARCH"
            badge = "E-SYS"
            title_pl = f"Dekodowanie i przeszukiwanie CAFD przez OpenCAFDMap ({q})"
            title_en = f"Decoding & searching CAFD via OpenCAFDMap ({q})"
            detail_pl = "Rozwiązywanie skróconych nazw ('.') i mapowanie opcji FDL offline."
            detail_en = "Resolving trimmed names ('.') and mapping FDL options offline."
    elif t == "esys_fdl_patch_ncd":
        phase = "CODING_PREP"
        badge = "FDL / CHEAT"
        if kw.get("search_cheatsheets"):
            title_pl = f"Przeszukiwanie Cheat Sheetów FDL («{_short_val(kw.get('search_cheatsheets'))}»)"
            title_en = f"Searching FDL Cheat Sheets («{_short_val(kw.get('search_cheatsheets'))}»)"
            detail_pl = "Dopasowywanie gotowych kodowań z 23 plików XML."
            detail_en = "Matching ready-made coding recipes from 23 XML files."
        elif kw.get("save_cheatsheet"):
            title_pl = "Zapisywanie zweryfikowanego kodu FDL (+ [UNDO]) do Cheat Sheet XML"
            title_en = "Saving verified FDL code (+ [UNDO]) to a Cheat Sheet XML"
            detail_pl = "Tworzenie trwałego przepisu kodowania zweryfikowanego przez PSdZ."
            detail_en = "Creating a durable coding recipe verified against PSdZ."
        else:
            title_pl = f"Patchowanie pliku NCD offline ({ecu or 'CAFD'})"
            title_en = f"Patching NCD file offline ({ecu or 'CAFD'})"
            detail_pl = "Podgląd / generowanie zmodyfikowanego pliku NCD bez zapisu do auta."
            detail_en = "Previewing / generating a modified NCD file without writing to the vehicle."
    elif t in ("esys_diff_compare", "esys_coding_plan_diff", "esys_kis_explorer"):
        phase = "CODING_PREP"
        badge = "DIFF / E-SYS"
        title_pl = {
            "esys_diff_compare": f"Porównywanie zmian przed/po ({kw.get('mode') or 'diff'})",
            "esys_coding_plan_diff": "Obliczanie różnic planu kodowania (VO/FA vs aktualne NCD)",
            "esys_kis_explorer": "Analiza bazy PSdZ KIS / I-Level / SWE",
        }[t]
        title_en = {
            "esys_diff_compare": f"Comparing before/after changes ({kw.get('mode') or 'diff'})",
            "esys_coding_plan_diff": "Computing coding plan diff (VO/FA vs current NCD)",
            "esys_kis_explorer": "Inspecting PSdZ KIS / I-Level / SWE database",
        }[t]
        detail_pl = "Analiza offline plików E-Sys."
        detail_en = "Offline E-Sys file analysis."
        if t == "esys_diff_compare" and stage == "end" and res.get("ok"):
            raw_diffs = res.get("diffs") or res.get("differences")
            norm_diffs: list[dict[str, Any]] = []
            diff_total: int | None = res.get("diff_count")
            if isinstance(raw_diffs, list):
                norm_diffs = [d for d in raw_diffs if isinstance(d, dict)]
            elif any(k in res for k in ("added_ecus", "removed_ecus", "changed_ecus")):
                for item in res.get("added_ecus") or []:
                    norm_diffs.append({"group": "SVT", "key": str(item.get("diag_addr") or item.get("base_variant") or item) if isinstance(item, dict) else str(item), "before": "—", "after": "ADDED"})
                for item in res.get("removed_ecus") or []:
                    norm_diffs.append({"group": "SVT", "key": str(item.get("diag_addr") or item.get("base_variant") or item) if isinstance(item, dict) else str(item), "before": "PRESENT", "after": "REMOVED"})
                for item in res.get("changed_ecus") or []:
                    if isinstance(item, dict):
                        cbc = item.get("changes_by_class")
                        if isinstance(cbc, dict) and cbc:
                            for cls_name, cls_diff in cbc.items():
                                if isinstance(cls_diff, dict):
                                    b_list = cls_diff.get("a") or cls_diff.get("before") or cls_diff.get("removed") or []
                                    a_list = cls_diff.get("b") or cls_diff.get("after") or cls_diff.get("added") or []
                                    b_str = ", ".join(str(x) for x in b_list) if isinstance(b_list, list) else str(b_list)
                                    a_str = ", ".join(str(x) for x in a_list) if isinstance(a_list, list) else str(a_list)
                                    norm_diffs.append({
                                        "group": f"{item.get('diag_addr') or 'SVT'} {item.get('base_variant') or ''}".strip(),
                                        "key": str(cls_name),
                                        "before": b_str or "—",
                                        "after": a_str or "—",
                                    })
                        else:
                            norm_diffs.append({"group": str(item.get("diag_addr") or "SVT"), "key": str(item.get("base_variant") or item.get("ecu") or "ECU"), "before": str(item.get("before") or item.get("removed_sgbmids") or ""), "after": str(item.get("after") or item.get("added_sgbmids") or "")})
                if diff_total is None:
                    diff_total = len(norm_diffs)
            elif isinstance(res.get("fa_diff"), dict):
                fd = res["fa_diff"]
                for hk, hv in (fd.get("header_changes") or {}).items():
                    if isinstance(hv, dict):
                        norm_diffs.append({"group": "FA_HEADER", "key": str(hk), "before": str(hv.get("before", "")), "after": str(hv.get("after", ""))})
                for code_k, grp_lbl, is_add in (
                    ("added_sa", "SA", True), ("removed_sa", "SA", False),
                    ("added_e", "E-WORD", True), ("removed_e", "E-WORD", False),
                    ("added_ho", "HO-WORD", True), ("removed_ho", "HO-WORD", False),
                ):
                    for c_val in fd.get(code_k) or []:
                        if isinstance(c_val, dict):
                            code_s = str(c_val.get("code") or "")
                            name_s = str(c_val.get("name_en") or c_val.get("name") or "").strip()
                            lbl_s = f"{code_s} ({name_s})" if (code_s and name_s) else (code_s or name_s or str(c_val))
                        else:
                            lbl_s = str(c_val)
                        norm_diffs.append({"group": grp_lbl, "key": lbl_s, "before": "—" if is_add else lbl_s, "after": lbl_s if is_add else "—"})
                if diff_total is None:
                    diff_total = len(norm_diffs)
            elif isinstance(res.get("lines"), list):
                for ln in res["lines"]:
                    if isinstance(ln, dict):
                        cats = ln.get("categories")
                        cats_str = ", ".join(str(x) for x in cats) if isinstance(cats, list) else str(cats or ln.get("category") or "")
                        sgbms = ln.get("sgbmids")
                        sgbms_str = ", ".join(str(x) for x in sgbms) if isinstance(sgbms, list) else str(sgbms or "")
                        norm_diffs.append({
                            "group": str(ln.get("diag_addr") or "TAL"),
                            "key": str(ln.get("base_variant") or ln.get("category") or "line"),
                            "before": cats_str or str(ln.get("status") or ""),
                            "after": sgbms_str or cats_str,
                        })
                if diff_total is None:
                    raw_lc = res.get("line_count")
                    diff_total = int(raw_lc) if isinstance(raw_lc, int) else len(norm_diffs)
            auto_follow = {
                "type": "diff",
                "title": f"Porównanie {kw.get('mode') or 'NCD/SVT'}",
                "title_en": f"{kw.get('mode') or 'NCD/SVT'} comparison",
                "mode": kw.get("mode") or "",
                "diff_count": diff_total if diff_total is not None else len(norm_diffs),
                "differences": norm_diffs[:50],
                "export_path": res.get("export_path") or "",
            }
    elif t == "esys_coding_execute":
        if dry_run is False:
            phase = "CODING_LIVE"
            badge = "LIVE CODING"
            severity = "warning"
            title_pl = f"⚡ KODOWANIE ECU NA ŻYWO ({ecu or kw.get('coding_type') or 'NCD'})"
            title_en = f"⚡ LIVE ECU CODING ({ecu or kw.get('coding_type') or 'NCD'})"
            detail_pl = "Trwa zapis kodowania przez E-Sys — NIE wyłączaj zapłonu i NIE dotykaj kabla!"
            detail_en = "E-Sys coding write in progress — do NOT switch off the ignition and do NOT touch the cable!"
        else:
            phase = "CODING_SIM"
            badge = "DRY-RUN"
            title_pl = f"Symulacja planu kodowania E-Sys ({ecu or kw.get('coding_type') or 'NCD'})"
            title_en = f"Simulating E-Sys coding plan ({ecu or kw.get('coding_type') or 'NCD'})"
            detail_pl = "Sprawdzanie SafetyGate i rejestracja jednorazowego plan_hash (bez zapisu)."
            detail_en = "Checking SafetyGate and registering a single-use plan_hash (no write)."
    elif t == "esys_tal_execute":
        if dry_run is False:
            phase = "FLASH_LIVE"
            badge = "LIVE FLASH"
            severity = "danger"
            title_pl = "🔥 PROGRAMOWANIE / FLASH ECU (TAL) NA ŻYWO"
            title_en = "🔥 LIVE ECU PROGRAMMING / FLASH (TAL)"
            detail_pl = "Krytyczna operacja flashowania — wymagany zasilacz podtrzymujący i bezwzględny spokój na magistrali!"
            detail_en = "Critical flash operation — a battery support power supply is required and the bus must stay absolutely quiet!"
        else:
            phase = "FLASH_SIM"
            badge = "DRY-RUN"
            title_pl = "Symulacja i weryfikacja planu flashowania TAL"
            title_en = "Simulating and verifying the TAL flash plan"
            detail_pl = "Kontrola ochrony DME, napięcia, prędkości i sum kontrolnych TAL."
            detail_en = "Checking DME protection, voltage, road speed and TAL checksums."
    elif t in ("esys_read_vcm", "esys_fa_edit", "esys_svt_tal_calculate", "esys_fsc_swt", "esys_ecu_advanced", "esys_secure_diagnostics"):
        phase = "CODING_LIVE" if is_live_write else "CODING_PREP"
        badge = "LIVE WRITE" if is_live_write else ("DRY-RUN" if dry_run is True else "E-SYS")
        if is_live_write:
            severity = "warning"
        labels_e = {
            "esys_read_vcm": f"Odczyt / operacja VCM ({kw.get('vcm_target') or 'FA/SVT'})",
            "esys_fa_edit": "Analiza / edycja zamówienia pojazdu FA (VO)",
            "esys_svt_tal_calculate": f"Przetwarzanie SVT / obliczanie TAL ({kw.get('svt_action') or 'calculate'})",
            "esys_fsc_swt": f"Obsługa certyfikatów FSC / SWT ({kw.get('action') or 'status'})",
            "esys_ecu_advanced": f"Zaawansowana komenda E-Sys ({kw.get('batch_command') or 'batch'})",
            "esys_secure_diagnostics": f"Diagnostyka Secure Feature Activation / SFA ({kw.get('action') or 'status'})",
        }
        labels_e_en = {
            "esys_read_vcm": f"VCM read / operation ({kw.get('vcm_target') or 'FA/SVT'})",
            "esys_fa_edit": "Analysing / editing the vehicle order FA (VO)",
            "esys_svt_tal_calculate": f"Processing SVT / calculating TAL ({kw.get('svt_action') or 'calculate'})",
            "esys_fsc_swt": f"Handling FSC / SWT certificates ({kw.get('action') or 'status'})",
            "esys_ecu_advanced": f"Advanced E-Sys command ({kw.get('batch_command') or 'batch'})",
            "esys_secure_diagnostics": f"Secure Feature Activation / SFA diagnostics ({kw.get('action') or 'status'})",
        }
        title_pl = labels_e[t]
        title_en = labels_e_en[t]
        detail_pl = "Operacja E-Sys / PSdZData."
        detail_en = "E-Sys / PSdZData operation."
    elif t == "ediabas_live_telemetry":
        phase = "TELEMETRY"
        badge = "TELEMETRY"
        title_pl = f"Odczyt telemetrii live EDIABAS ({kw.get('preset') or ecu or 'multi'})"
        title_en = f"Reading live EDIABAS telemetry ({kw.get('preset') or ecu or 'multi'})"
        detail_pl = "Zbieranie parametrów pracy sterowników (wyniki trafiają prosto do kokpitu)."
        detail_en = "Collecting control unit operating parameters (results stream straight into the cockpit)."
    elif t == "ediabas_run_job":
        job = str(kw.get("job") or "").strip().upper()
        phase = "SERVICE_LIVE" if is_live_write else "DIAGNOSIS"
        badge = "LIVE WRITE" if is_live_write else ("DRY-RUN" if dry_run is True else "EDIABAS")
        if is_live_write:
            severity = "warning"
        title_pl = f"Zapytanie EDIABAS {ecu or 'ECU'}.{job or 'JOB'}"
        title_en = f"EDIABAS query {ecu or 'ECU'}.{job or 'JOB'}"
        detail_pl = "Bezpośrednia komunikacja diagnostyczna przez BmwIstaBridge."
        detail_en = "Direct diagnostic communication via BmwIstaBridge."
    elif t == "ediabas_clear_faults":
        phase = "SERVICE_LIVE" if is_live_write else "DIAGNOSIS"
        badge = "CLEAR DTC" if is_live_write else "DRY-RUN"
        severity = "warning" if is_live_write else "info"
        title_pl = f"Kasowanie pamięci błędów DTC ({ecu or 'ECU'})" if is_live_write else "Plan kasowania pamięci błędów (podgląd)"
        title_en = f"Clearing DTC fault memory ({ecu or 'ECU'})" if is_live_write else "Fault memory clear plan (preview)"
        detail_pl = "Operacja chroniona przez SafetyGate i plan_hash."
        detail_en = "Operation guarded by SafetyGate and plan_hash."
    elif t in ("ediabas_sgbd_catalog", "ediabas_sgbd_inspect_deep"):
        phase = "ISTA_RESEARCH"
        badge = "SGBD"
        title_pl = f"Inspekcja plików PRG/GRP EDIABAS ({_short_val(kw.get('sgbd') or kw.get('query') or '')})"
        title_en = f"Inspecting EDIABAS PRG/GRP files ({_short_val(kw.get('sgbd') or kw.get('query') or '')})"
        detail_pl = "Przegląd dostępnych jobów i parametrów SGBD offline."
        detail_en = "Reviewing available SGBD jobs and parameters offline."

    # Stage & outcome overrides
    if stage == "end" and res:
        if res.get("bus_latched_unresolved"):
            severity = "danger"
            badge = "BUS LATCHED"
            title_pl = f"⛔ ZATRZYMANIE: {title_pl} — nieznany stan operacji!"
            title_en = f"⛔ HALTED: {title_en} — operation state unknown!"
            raw_err = str(res.get("error") or "")
            detail_pl = raw_err or "Magistrala została trwale zablokowana do czasu weryfikacji operatora."
            detail_en = raw_err or "The vehicle bus is latched until an operator verifies the state."
        elif res.get("blocked_by_safety") or res.get("error_code") == "ERR_SAFETY_BLOCKED":
            severity = "warning"
            badge = "SAFETY BLOCKED"
            raw_err = _short_val(res.get("error") or "", 160)
            detail_pl = f"SafetyGate zatrzymał operację: {raw_err or 'niespełnione warunki bezpieczeństwa'}"
            detail_en = f"SafetyGate blocked the operation: {raw_err or 'safety preconditions not met'}"
        elif res.get("ok") is False:
            severity = "danger"
            badge = str(res.get("error_code") or "ERROR")
            raw_err = _short_val(res.get("error") or "", 180)
            detail_pl = raw_err or "Operacja zakończyła się błędem."
            detail_en = raw_err or "The operation failed."
        else:
            severity = "success" if not is_live_write else "success"
            if res.get("plan_registered") and res.get("plan_hash"):
                badge = "PLAN READY"
                detail_pl = f"Zarejestrowano plan_hash {str(res['plan_hash'])[:12]}… (gotowy do zatwierdzenia)."
                detail_en = f"Registered plan_hash {str(res['plan_hash'])[:12]}… (ready to confirm)."
            elif duration_ms is not None:
                detail_pl = f"{detail_pl} ({int(duration_ms)} ms)".strip()
                detail_en = f"{detail_en} ({int(duration_ms)} ms)".strip()

    return {
        "phase": phase,
        "badge": badge,
        "severity": severity,
        "title_pl": title_pl,
        "title_en": title_en,
        "detail_pl": detail_pl,
        "detail_en": detail_en,
        "target_ecu": ecu,
        "vin": vin,
        "auto_follow": auto_follow,
    }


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
        import math as _math
        if isinstance(obj, float):
            return obj if _math.isfinite(obj) else None
        if isinstance(obj, str):
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
                return obj.encode("utf-8", errors="replace").decode("utf-8")
            return obj
        if isinstance(obj, dict):
            return {
                (McpUiEventBus._sanitize_json_strict(k) if isinstance(k, str) else k): McpUiEventBus._sanitize_json_strict(v)
                for k, v in obj.items()
            }
        if isinstance(obj, (list, tuple)):
            return [McpUiEventBus._sanitize_json_strict(v) for v in obj]
        return obj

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
        raw = parsed.get("faults_summary") or parsed.get("dtcs")
        if isinstance(raw, list):
            return raw
        by_ecu = parsed.get("dtc_codes_by_ecu")
        if isinstance(by_ecu, dict):
            flat: list[dict[str, Any]] = []
            for ecu_k, codes in by_ecu.items():
                if isinstance(codes, list):
                    for c in codes:
                        flat.append({"sgbd": str(ecu_k), "fault_hex": str(c)})
            return flat
        return []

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
            ex_plan_prefix = str(existing.get("pending_plan_hash_prefix") or "").strip()
            try:
                ex_plan_until = _strict_finite_float(existing.get("pending_plan_until"))
            except (TypeError, ValueError):
                ex_plan_until = 0.0
            cur_plan_prefix = str(merged.get("pending_plan_hash_prefix") or "").strip()
            try:
                cur_plan_until = _strict_finite_float(merged.get("pending_plan_until"))
            except (TypeError, ValueError):
                cur_plan_until = 0.0
            cleared_existing = bool(
                len(clear_pending_plan_prefix) >= 12
                and len(ex_plan_prefix) >= 12
                and clear_pending_plan_prefix[:12] == ex_plan_prefix[:12]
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
            is_live_bus = tool_name in LIVE_BUS_TOOLS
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
                is_live_bus = tool_name in LIVE_BUS_TOOLS

                # Track pending plan_hash (engages Coding/Flash Shield in UI; honor full TTL & match plan_hash on clear, #48)
                clear_plan_prefix = ""
                if parsed.get("plan_registered") and parsed.get("plan_hash"):
                    try:
                        ttl = _strict_finite_float(parsed.get("plan_ttl_seconds") or 180.0)
                    except (TypeError, ValueError):
                        ttl = 180.0
                    self._pending_plan_hash_prefix = str(parsed["plan_hash"])[:12]
                    self._pending_plan_until = now + max(ttl, 30.0)
                    self._pending_plan_tool = tool_name
                elif kwargs.get("dry_run") is False and kwargs.get("confirm_plan_hash"):
                    submitted_h = str(kwargs.get("confirm_plan_hash") or "").strip()
                    err_code_u = str(parsed.get("error_code") or "").strip().upper()
                    plan_rejected = bool(parsed.get("blocked_by_safety")) or err_code_u in (
                        "ERR_INVALID_PLAN_HASH",
                        "ERR_PLAN_HASH_MISMATCH",
                        "ERR_SAFETY_BLOCKED",
                    )
                    if len(submitted_h) >= 12 and (parsed.get("ok") is True or not plan_rejected):
                        clear_plan_prefix = submitted_h[:12]
                        matches_pending = bool(
                            len(self._pending_plan_hash_prefix) >= 12
                            and clear_plan_prefix == self._pending_plan_hash_prefix[:12]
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
            "detail_pl": "Kokpit nasłuchuje strumienia MCP w trybie pasywnym Zero-Write.",
            "detail_en": "The cockpit is listening to the MCP stream in passive Zero-Write mode.",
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


def check_ai_priority_shield(
    cfg: BridgeConfig,
    arbiter: VehicleBusArbiter,
    event_bus: McpUiEventBus,
    *,
    arbiter_status: dict[str, Any] | None = None,
    live_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Determines whether UI Read-Only Live Telemetry may poll EDIABAS without interfering with AI or vehicle safety."""
    now = time.time()
    arb_st = arbiter_status if isinstance(arbiter_status, dict) else arbiter.status(check_external=True)
    ai_st = live_state if isinstance(live_state, dict) else event_bus.read_live_state()
    if "external_bus_state" not in arb_st:
        try:
            ext_fresh = arbiter.external_bus_state()
            arb_st = {**arb_st, "external_bus_state": ext_fresh}
        except Exception:
            arb_st = {**arb_st, "external_bus_state": {"state": "unknown", "processes": [], "error": "external_bus_state failed"}}

    unres = arb_st.get("unresolved_operation") or arbiter.get_unresolved_operation()
    corrupt_err = str(arb_st.get("state_corrupt_error") or "").strip()
    ai_read_err = str(ai_st.get("state_read_error") or "").strip()
    pending_plan_until = 0.0
    ai_active_until = 0.0
    if not ai_read_err:
        try:
            pending_plan_until = _strict_finite_float(ai_st.get("pending_plan_until"))
            ai_active_until = _strict_finite_float(ai_st.get("ai_active_until"))
        except (TypeError, ValueError) as exc:
            ai_read_err = f"Invalid numeric field in live_state: {exc}"
    if (isinstance(unres, dict) and unres.get("active")) or corrupt_err or ai_read_err:
        return {
            "live_polling_allowed": False,
            "shield_state": "UNRESOLVED_LATCH",
            "reason_pl": "Magistrala zablokowana (stan UNKNOWN lub uszkodzony plik stanu szyny/AI) — odczyt live zablokowany do czasu weryfikacji.",
            "reason_en": "Bus latched (UNKNOWN state or corrupt bus/AI state file) — live read blocked until verified.",
            "cooldown_remaining_s": 0.0,
        }

    ext = arb_st.get("external_bus_state")
    if isinstance(ext, dict) and str(ext.get("state") or "").strip().lower() != "clear":
        procs = ", ".join(ext.get("processes") or []) or "zewnętrzne narzędzie BMW"
        procs_en = ", ".join(ext.get("processes") or []) or "external BMW tool"
        return {
            "live_polling_allowed": False,
            "shield_state": "EXTERNAL_BMW_TOOL",
            "reason_pl": f"Wykryto aktywny proces zewnętrzny ({procs}) — UI wstrzymało polling.",
            "reason_en": f"Active external process detected ({procs_en}) — the UI paused polling.",
            "cooldown_remaining_s": 0.0,
        }

    owner_str = str(arb_st.get("owner") or "").strip()
    is_locked = bool(arb_st.get("locked")) or (bool(owner_str) and owner_str.lower() != "none")
    if is_locked or arb_st.get("esys_server_connection_open"):
        holder = (owner_str if owner_str.lower() != "none" else "") or "esys_server"
        return {
            "live_polling_allowed": False,
            "shield_state": "BUS_LOCKED",
            "reason_pl": f"Magistrala zajęta przez {holder} — UI automatycznie ustępuje pierwszeństwa.",
            "reason_en": f"Bus held by {holder} — the UI automatically yields priority.",
            "cooldown_remaining_s": 0.0,
        }

    if ai_st.get("pending_plan_hash_prefix") and pending_plan_until > now:
        rem = round(pending_plan_until - now, 1)
        return {
            "live_polling_allowed": False,
            "shield_state": "PLAN_PENDING",
            "reason_pl": f"Tarcza Kodowania/Flash: AI zarejestrowało plan ({ai_st.get('pending_plan_tool') or 'mutacja'}, hash {ai_st['pending_plan_hash_prefix']}…) — polling wstrzymany.",
            "reason_en": f"Coding/Flash shield: AI registered a plan ({ai_st.get('pending_plan_tool') or 'mutation'}, hash {ai_st['pending_plan_hash_prefix']}…) — polling paused.",
            "cooldown_remaining_s": rem,
        }

    if ai_st.get("ai_live_bus_active") or ai_st.get("ai_active"):
        return {
            "live_polling_allowed": False,
            "shield_state": "AI_ACTIVE",
            "reason_pl": f"AI aktywnie wykonuje operację ({ai_st.get('current_tool') or 'MCP'}) — polling live wstrzymany.",
            "reason_en": f"AI is actively running an operation ({ai_st.get('current_tool') or 'MCP'}) — live polling paused.",
            "cooldown_remaining_s": 0.0,
        }

    if ai_active_until > now:
        rem = round(ai_active_until - now, 1)
        return {
            "live_polling_allowed": False,
            "shield_state": "AI_COOLDOWN",
            "reason_pl": f"Okno ochronne po operacji AI ({rem:.1f} s) — automatyczny powrót po wyciszeniu.",
            "reason_en": f"Guard window after the AI operation ({rem:.1f} s) — polling resumes automatically once quiet.",
            "cooldown_remaining_s": rem,
        }

    return {
        "live_polling_allowed": True,
        "shield_state": "CLEAR",
        "reason_pl": "Magistrala wolna — odczyt Live Gauges (Read-Only) dozwolony.",
        "reason_en": "Bus free — Live Gauges read (Read-Only) permitted.",
        "cooldown_remaining_s": 0.0,
    }

from __future__ import annotations

from pathlib import Path
from typing import Any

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


def is_live_bus_event(tool_name: str, kwargs: dict[str, Any] | None = None) -> bool:
    """Returns True when an MCP tool invocation actively communicates with the vehicle bus."""
    t = (tool_name or "").strip()
    if t in LIVE_BUS_TOOLS:
        return True
    kw = kwargs if isinstance(kwargs, dict) else {}
    return t == "esys_kis_explorer" and str(kw.get("action") or "").strip().lower() == "live_ecu_health"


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
            raw_dtcs = _extract_snapshot_dtcs(res)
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
        if t == "esys_kis_explorer" and str(kw.get("action") or "").strip().lower() == "live_ecu_health":
            phase = "DIAGNOSIS"
            badge = "LIVE / KIS"
            title_pl = f"Odczyt live zdrowia ECU przez PSdZ / KIS{f' ({ecu})' if ecu else ''}"
            title_en = f"Reading live ECU health via PSdZ / KIS{f' ({ecu})' if ecu else ''}"
            detail_pl = "Aktywny odczyt stanu ECU i danych SWE/KIS bezpośrednio z magistrali pojazdu."
            detail_en = "Active live read of ECU health and SWE/KIS data directly from the vehicle bus."
        else:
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
        detail_pl = "Zbieranie parametrów pracy sterowników (wyniki trafiają prosto do Cockpitu)."
        detail_en = "Collecting control unit operating parameters (results stream straight into the Cockpit)."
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

"""ISTA+ offline knowledge base, VIN decoding, fault/component/torque lookup, test plan, and measures plan tools."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..clients.ista_kb import parse_fault_hex_query
from ..mcp_helpers import (
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    json_dumps as _json,
    unique_tag,
)
from ..orchestrator import _assert_no_symlink_or_junction
from ..presets import ALL_SERVICE_PROCEDURES, F48_UKL2_PRGS
from ..safety import extract_fa_xml_vin, validate_fa_svt_vin_binding
from ..server_helpers import _fresh_vehicle_ctx
from .context import ServerContext
from .param_types import (
    FaXmlPathParam,
    LimitParam,
    QueryParam,
    SvtXmlPathParam,
    VinReqParam,
)


def _is_ocm_dtc_available(ocm_store: Any) -> bool:
    if ocm_store is None:
        return False
    dtc_flag = getattr(ocm_store, "dtc_index_available", None)
    if dtc_flag is not None:
        return bool(dtc_flag)
    return bool(
        getattr(ocm_store, "available", False)
        and getattr(getattr(ocm_store, "_dtc_index", None), "available", False)
    )


def register_ista_kb_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    arbiter = ctx.arbiter
    ista_kb = ctx.ista_kb
    ista_net = ctx.ista_net
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_vin_decode(vin: VinReqParam) -> str:
        """Decode a 17-character BMW VIN offline (WMI, plant, 1997-2026 model year, ISO 3779 check digit, F48/F56/UKL2 type-code table) and check ISTA+ KB readiness."""
        return _json(ista_kb.decode_vin_offline(vin))

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_search_documents(
        query: QueryParam,
        info_type: Annotated[str, Field(description="Optional ISTA info type filter (e.g. 'REP', 'SSP', 'PIB', 'AZD').")] = "",
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter (e.g. 'F48', 'G20', 'E90').")] = "",
        limit: LimitParam = 20,
    ) -> str:
        """BM25-ranked FTS5 search across ISTA+ 4.39+ ENGB + OTHER SQLiteDBs (REP, SSP, PIB, EBO, CON, AZD, TD, FUB, FEB, SPE, SIT, SBS, TOOL, HINT, INTRO)."""
        return _bounded(ista_kb.search_documents(query, info_type=info_type, model_filter=model_filter, limit=limit), prefix="ista_search")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_get_document(
        doc_id: Annotated[str, Field(description="ISTA+ document ID from search results.")],
        export_raw: Annotated[bool, Field(description="Export raw XML/SVG document to exports directory.")] = True,
        export_streams: Annotated[bool, Field(description="Export linked binary/graphic stream assets.")] = False,
        export_media: Annotated[bool, Field(description="Export embedded technical illustrations and stream media.")] = False,
        max_media: Annotated[int, Field(description="Maximum number of embedded media assets to export.")] = 12,
        max_chars: Annotated[int, Field(description="Maximum readable text characters to return inline.")] = 12000,
        source_db: Annotated[str, Field(description="Optional ISTA SQLite DB hint (e.g. 'ENGB', 'OTHER').")] = "",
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
        query: Annotated[str, Field(description="Search query for wiring diagrams, pinouts, or plug images.")] = "",
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter (e.g. 'F48', 'G20').")] = "",
        export_stream_id: Annotated[int | None, Field(description="Graphic/SVG/PDF stream asset ID to export directly.")] = None,
        limit: LimitParam = 15,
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
        component_id: Annotated[str, Field(description="Component, connector, fuse, or splice ID (e.g. 'A258', 'X258*1B', 'F54').")] = "",
        mode: Annotated[str, Field(description="Operation mode: 'lookup' or 'inspect_svg'.")] = "lookup",
        doc_id: Annotated[str, Field(description="SVG wiring diagram document ID for mode='inspect_svg'.")] = "",
        highlight_ids: Annotated[list[str] | None, Field(description="Optional list of component IDs to CSS-highlight in exported SVG.")] = None,
        export_highlighted: Annotated[bool, Field(description="Export CSS-highlighted SVG file in mode='inspect_svg'.")] = True,
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter (e.g. 'F48', 'G20').")] = "",
        limit: LimitParam = 5,
        include_full_snippets: Annotated[bool, Field(description="Include verbose full text snippets instead of compact summaries.")] = False,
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
        query: QueryParam,
        mode: Annotated[str, Field(description="Spec category: 'torques' (AZD) or 'fluids' (SBS/TD).")] = "torques",
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter (e.g. 'F48', 'B48').")] = "",
        limit: LimitParam = 15,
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
        fault_hex: Annotated[str, Field(description="BMW hex DTC code (e.g. '8041B6', '140010', '2AAF').")],
        sgbd_hint: Annotated[str, Field(description="Optional EDIABAS SGBD hint to narrow .prg fault lookup.")] = "",
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter for ISTA KB hits.")] = "",
        search_all_prgs: Annotated[bool, Field(description="Scan all installed .prg files instead of targeted SGBDs.")] = False,
        limit: LimitParam = 15,
    ) -> str:
        """Look up a BMW hex DTC (e.g. 8041B6, 140010) in ISTA+ XML KB (`<FKB>` prioritized, hex + decimal), factory `.prg` SGBD fault tables (optional full PRG scan), AND OpenCAFDMap offline DTC index."""
        fault_err, _, _, _ = parse_fault_hex_query(fault_hex)
        if fault_err is not None:
            return err_response("ERR_INVALID_INPUT", str(fault_err.get("error") or "Invalid fault_hex."))
        try:
            kb_res = ista_kb.lookup_fault_in_kb(fault_hex, model_filter=model_filter, limit=limit)
        except Exception as exc:  # noqa: BLE001
            kb_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "results": [], "count": 0}
        try:
            prg_res = ista_net.call("ediabas_lookup_dtc", {"fault_hex": fault_hex, "sgbd_hint": sgbd_hint, "search_all": search_all_prgs, "limit": limit})
        except Exception as exc:  # noqa: BLE001
            prg_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": [], "count": 0}
        dtc_avail = _is_ocm_dtc_available(ocm_store)
        ocm_res: dict[str, Any] = {"ok": False, "hits": [], "count": 0}
        if dtc_avail and ocm_store is not None:
            try:
                ocm_res = ocm_store.lookup_dtc(fault_hex, limit=limit)
            except Exception as exc:  # noqa: BLE001
                ocm_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": [], "count": 0}
        kb_ok = bool(kb_res.get("ok"))
        prg_ok = bool(prg_res.get("ok"))
        ocm_ok = bool(ocm_res.get("ok")) if dtc_avail else False
        sources_ok = {"ista_kb": kb_ok, "ediabas_prg": prg_ok, "opencafdmap_dtc": ocm_ok}
        active_source_ok = [kb_ok, prg_ok] + ([ocm_ok] if dtc_avail else [])
        ok = any(active_source_ok)
        fault_dec = kb_res.get("fault_decimal")
        if fault_dec is None:
            fault_dec = ocm_res.get("fault_decimal")
        out_fl: dict[str, Any] = {
            "ok": ok,
            "partial": ok and not all(active_source_ok),
            "sources_ok": sources_ok,
            "fault_hex": kb_res.get("fault_hex") or ocm_res.get("fault_hex") or fault_hex,
            "fault_decimal": fault_dec,
            "prg_factory_hits": prg_res.get("hits", []),
            "prg_hit_count": prg_res.get("count", 0),
            "ista_kb_hits": kb_res.get("results", []),
            "ista_kb_count": kb_res.get("count", 0),
            "opencafdmap_dtc_hits": ocm_res.get("hits", []),
            "opencafdmap_dtc_count": ocm_res.get("count", 0),
        }
        if not kb_res.get("ok") and kb_res.get("error"):
            out_fl["kb_error"] = kb_res.get("error")
        if not prg_res.get("ok") and (prg_res.get("error") or prg_res.get("error_text")):
            out_fl["prg_error"] = prg_res.get("error") or prg_res.get("error_text")
        if dtc_avail and not ocm_res.get("ok") and ocm_res.get("error"):
            out_fl["opencafdmap_dtc_error"] = ocm_res.get("error")
        return _bounded(out_fl, prefix="fault_lookup")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def ista_calculate_test_plan(
        fault_codes_hex: Annotated[list[str], Field(description="List of BMW hex DTC codes (4-digit E-series or 6-digit F/G/U/I).")],
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter (empty = active vehicle series).")] = "",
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
        from ..clients.ista_kb import _assess_model_validity as _assess_abl_model

        dtc_avail = _is_ocm_dtc_available(ocm_store)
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
            ocm_dtc: dict[str, Any] = {"ok": False, "hits": []}
            if dtc_avail and ocm_store is not None:
                try:
                    ocm_dtc = ocm_store.lookup_dtc(clean_code, limit=5)
                except Exception as exc:  # noqa: BLE001
                    ocm_dtc = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": []}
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
            ocm_ok = bool(ocm_dtc.get("ok")) if dtc_avail else False
            src_status = {
                "ista_kb": bool(docs.get("ok")),
                "ediabas_prg": bool(prg.get("ok")),
                "abl_catalog": bool(abls.get("ok")),
                "opencafdmap_dtc": ocm_ok,
            }
            active_src_ok = [
                src_status["ista_kb"],
                src_status["ediabas_prg"],
                src_status["abl_catalog"],
            ] + ([ocm_ok] if dtc_avail else [])
            if any(active_src_ok):
                any_source_ok = True
            if not all(active_src_ok):
                any_source_failed = True
            fault_dec_tp = docs.get("fault_decimal")
            if fault_dec_tp is None:
                fault_dec_tp = ocm_dtc.get("fault_decimal")
            err_sources: list[tuple[str, dict[str, Any]]] = [
                ("ista_kb", docs),
                ("ediabas_prg", prg),
                ("abl_catalog", abls),
            ]
            if dtc_avail:
                err_sources.append(("opencafdmap_dtc", ocm_dtc))
            plan.append({
                "fault_hex": canonical_code,
                "fault_decimal": fault_dec_tp,
                "sources_ok": src_status,
                "source_errors": {
                    k: str(r.get("error") or r.get("error_text") or "failed")
                    for k, r in err_sources
                    if not r.get("ok")
                },
                "prg_factory_hits": prg.get("hits", []),
                "ista_docs": docs.get("results", []),
                "opencafdmap_dtc_hits": ocm_dtc.get("hits", []),
                "matching_abls": filtered_abls,
            })
        if not any_source_ok:
            return err_response(
                "ERR_TEST_PLAN_SOURCES_FAILED",
                "All test plan sources (ISTA KB, EDIABAS PRG DTC lookup, ABL catalog, OpenCAFDMap DTC index) failed.",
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
    def ista_service_functions_list(
        query: Annotated[str, Field(description="Optional filter substring for ABL DLLs and EDIABAS procedures.")] = "",
        limit: LimitParam = 50,
    ) -> str:
        """Search all installed official BMW ISTA+ 4.39+ ABL Testmodule DLLs (cached sub-ms) AND list all universal + F48/UKL2 EDIABAS service procedures."""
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

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def ista_measures_plan(
        fa_xml_path: FaXmlPathParam,
        svt_ist_xml_path: SvtXmlPathParam,
        istep_target: Annotated[str, Field(description="Optional target I-Step level (e.g. 'F056-24-03-530'; empty = latest).")] = "",
        exclude_ecus_hex: Annotated[list[str] | None, Field(description="Optional list of ECU hex addresses to exclude from plan.")] = None,
        include_xml: Annotated[bool, Field(description="Include raw SVT_soll and TAL XML strings inline in response.")] = False,
    ) -> str:
        """Calculate a programming measures plan (SVT_soll + structured TAL summary + DME 0x12 alert) using shared ISTA/E-Sys PSdZ data_swi, saving XMLs to exports_dir."""
        # Cross-validate FA.xml vs SVT_ist.xml VINs (fail-closed on cross-vehicle mismatch!)
        fa_p = Path(fa_xml_path)
        svt_p = Path(svt_ist_xml_path)
        try:
            _assert_no_symlink_or_junction(fa_p, "fa_xml_path")
            _assert_no_symlink_or_junction(svt_p, "svt_ist_xml_path")
        except OSError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc))
        if not fa_p.is_file():
            return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
        if not svt_p.is_file():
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

"""ISTA+ offline knowledge base, VIN decoding, fault/component/torque lookup, test plan, and measures plan tools."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..clients.ista_kb.parsers import build_dtc_lookup_variants
from ..file_io import atomic_write_file_set, verify_data_swi_link
from ..mcp_helpers import (
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    json_bounded,
    json_dumps as _json,
    unique_tag,
)
from ..orchestrator import _assert_no_symlink_or_junction
from ..presets import ALL_SERVICE_PROCEDURES, F48_UKL2_PRGS
from ..safety import extract_fa_xml_vin, validate_fa_svt_vin_binding
from ..server_helpers import _fresh_vehicle_ctx
from ..server_helpers.tal_result_checks import add_svt_tal_warnings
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


def _extract_prg_read_errors(r: dict[str, Any]) -> tuple[int, list[str], bool]:
    """Normalize C# PRG search error counters (`failed_files` int vs `read_errors` list[str] or legacy int) (#22).

    Returns `(error_count, error_messages, count_is_lower_bound)`.
    Never calls `int(list)` on a non-empty `read_errors` list.
    """
    if not isinstance(r, dict):
        return 0, [], False
    raw_re = r.get("read_errors")
    raw_re_msgs = r.get("read_error_messages")
    msgs: list[str] = []
    legacy_re_int: int | None = None
    if isinstance(raw_re, list):
        for item in raw_re:
            s = str(item or "").strip()
            if s and s not in msgs:
                msgs.append(s)
    elif isinstance(raw_re, (int, float)) and not isinstance(raw_re, bool):
        legacy_re_int = max(0, int(raw_re))
    if isinstance(raw_re_msgs, list):
        for item in raw_re_msgs:
            s = str(item or "").strip()
            if s and s not in msgs:
                msgs.append(s)

    raw_ff = r.get("failed_files")
    raw_fs = r.get("failed_sgbds")
    if isinstance(raw_ff, (int, float)) and not isinstance(raw_ff, bool):
        return max(max(0, int(raw_ff)), len(msgs)), msgs[:50], False
    if isinstance(raw_fs, (int, float)) and not isinstance(raw_fs, bool):
        return max(max(0, int(raw_fs)), len(msgs)), msgs[:50], False
    if legacy_re_int is not None:
        return max(legacy_re_int, len(msgs)), msgs[:50], False
    if msgs:
        return len(msgs), msgs[:50], True
    return 0, [], False


def _lookup_prg_dtc_with_variants(
    ista_net: Any,
    original_hex: str,
    variants: list[str],
    *,
    sgbd_hint: str = "",
    search_all: bool = False,
    limit: int = 15,
) -> dict[str, Any]:
    """Query ediabas_lookup_dtc across agreed DTC hex variants while prioritizing exact hits (P1-45, P1-46, #22)."""
    cap = max(1, min(int(limit), 200))
    query_order = [v for v in dict.fromkeys([original_hex] + list(variants)) if v]
    merged_hits: list[dict[str, Any]] = []
    seen_records: set[tuple[str, tuple[str, ...]]] = set()
    any_ok = False
    last_error = ""
    any_partial = False
    total_read_errors = 0
    read_error_messages: list[str] = []
    read_errors_lower_bound = False
    searched_all_vals: list[bool] = []
    any_truncated = False
    warnings: list[str] = []

    def _merge_read_errors(resp: dict[str, Any]) -> None:
        nonlocal total_read_errors, any_partial, read_errors_lower_bound
        re_cnt, re_msgs, is_lb = _extract_prg_read_errors(resp)
        for m in re_msgs:
            if len(read_error_messages) < 50 and m not in read_error_messages:
                read_error_messages.append(m)
        if re_cnt > 0:
            if re_cnt > total_read_errors:
                total_read_errors = re_cnt
                read_errors_lower_bound = is_lb
            elif re_cnt == total_read_errors and not is_lb:
                read_errors_lower_bound = False
            any_partial = True

    def _call_one(code_q: str) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "fault_hex": code_q,
            "variants": query_order,
            "limit": cap,
        }
        if sgbd_hint:
            payload["sgbd_hint"] = sgbd_hint
        if search_all:
            payload["search_all"] = True
        try:
            r = ista_net.call("ediabas_lookup_dtc", payload)
            return r if isinstance(r, dict) else {"ok": False, "error": "Invalid worker response", "hits": []}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": []}

    for idx_q, code_q in enumerate(query_order):
        r = _call_one(code_q)
        _merge_read_errors(r)
        if r.get("ok"):
            any_ok = True
            if r.get("partial") is True:
                any_partial = True
            if "searched_all" in r:
                searched_all_vals.append(bool(r.get("searched_all")))
            if r.get("truncated") is True:
                any_truncated = True
            for w in r.get("warnings") or []:
                ws = str(w)
                if ws and ws not in warnings:
                    warnings.append(ws)
            for h in r.get("hits") or []:
                if not isinstance(h, dict):
                    continue
                fields_raw = h.get("fields") or []
                fields_t = tuple(str(x) for x in fields_raw) if isinstance(fields_raw, list) else (str(fields_raw),)
                rec_key = (str(h.get("sgbd") or "").upper(), fields_t)
                if rec_key in seen_records:
                    continue
                seen_records.add(rec_key)
                merged_hits.append(dict(h))
            # If worker already searched all variants in one call, no need to loop further.
            if r.get("variants_searched") is True:
                break
            # If we already have exact hits and reached cap, stop.
            if idx_q == 0 and len(merged_hits) >= cap:
                break
        else:
            err_s = str(r.get("error") or r.get("error_text") or "")
            if err_s:
                last_error = err_s
            for w in r.get("warnings") or []:
                ws = str(w)
                if ws and ws not in warnings:
                    warnings.append(ws)
            # Only continue to fallback canonical variants if worker rejected this width (e.g. 1-digit or 5-digit)
            # or returned a width validation error; abort on hard I/O / missing ECU dir errors.
            if not any(tok in err_s.lower() for tok in ("invalid hex", "expected", "2-8", "length")):
                if not any_ok:
                    break

    exact_needle = f"0X{original_hex.upper()}"

    def _is_exact_hit(hit: dict[str, Any]) -> bool:
        fields_raw = hit.get("fields")
        if isinstance(fields_raw, list) and fields_raw:
            return str(fields_raw[0]).strip().upper() == exact_needle
        return str(hit.get("matched_code") or hit.get("fault_hex") or "").strip().upper().removeprefix("0X") == original_hex.upper()

    merged_hits.sort(key=lambda h: (0 if _is_exact_hit(h) else 1))
    if len(merged_hits) > cap:
        any_truncated = True
        merged_hits = merged_hits[:cap]

    searched_all_eff: bool | None = None
    if searched_all_vals:
        searched_all_eff = all(searched_all_vals)
    if search_all and searched_all_eff is False:
        any_partial = True
        msg = "PRG fault search requested search_all=True, but worker reported searched_all=False (incomplete scan)."
        if msg not in warnings:
            warnings.append(msg)
    if total_read_errors > 0:
        cnt_lbl = f"at least >= {total_read_errors}" if read_errors_lower_bound else str(total_read_errors)
        msg = f"PRG fault lookup encountered {cnt_lbl} unreadable .prg file(s); results may be incomplete."
        if msg not in warnings:
            warnings.append(msg)

    err_extra: dict[str, Any] = {}
    if read_error_messages:
        err_extra["read_error_messages"] = read_error_messages
    if read_errors_lower_bound:
        err_extra["read_errors_is_lower_bound"] = True

    if not any_ok:
        return {
            "ok": False,
            "error": last_error or "EDIABAS PRG DTC lookup failed",
            "fault_hex": original_hex,
            "hits": [],
            "count": 0,
            "partial": True,
            "searched_all": False,
            "failed_files": total_read_errors,
            "read_errors": total_read_errors,
            **err_extra,
            "warnings": warnings,
        }
    return {
        "ok": True,
        "fault_hex": original_hex,
        "hits": merged_hits,
        "count": len(merged_hits),
        "partial": any_partial,
        "truncated": any_truncated,
        "searched_all": searched_all_eff,
        "failed_files": total_read_errors,
        "read_errors": total_read_errors,
        **err_extra,
        "warnings": warnings,
    }


def _search_abl_modules_for_dtc(
    ista_net: Any,
    original_hex: str,
    variants: list[str],
    *,
    eff_model: str,
    assess_model_fn: Any = None,
    max_results: int = 5,
) -> dict[str, Any]:
    """Query abl_catalog across agreed DTC variants, enforce 0x-aware token boundaries before capping, and propagate truncation (P1-30, #35, #36)."""
    from ..clients.ista_kb.xml_decode import assess_abl_module_model_validity

    query_variants = [v for v in dict.fromkeys([original_hex] + list(variants)) if v]
    tok_alts = "|".join(re.escape(t) for t in query_variants)
    code_boundary_re = re.compile(rf"(?<![A-Za-z0-9])(?:0[xX])?(?:{tok_alts})(?![A-Za-z0-9])", re.IGNORECASE)

    any_ok = False
    any_truncated = False
    last_error = ""
    raw_candidates: list[str] = []
    seen_abls: set[str] = set()
    warnings: list[str] = []

    for idx_q, q_code in enumerate(query_variants):
        req_payload: dict[str, Any] = {
            "query": q_code,
            "variants": query_variants,
            "token_boundary": True,
            "limit": 200,
        }
        if eff_model:
            req_payload["model_filter"] = eff_model
        try:
            r = ista_net.call("abl_catalog", req_payload)
        except Exception as exc:  # noqa: BLE001
            r = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "matches": []}
        if isinstance(r, dict) and r.get("ok"):
            any_ok = True
            if r.get("truncated") is True:
                any_truncated = True
            for m in r.get("matches") or []:
                ms = str(m)
                if ms and ms not in seen_abls:
                    seen_abls.add(ms)
                    raw_candidates.append(ms)
            if r.get("variants_searched") is True:
                break
        elif isinstance(r, dict):
            err_s = str(r.get("error") or r.get("error_text") or "")
            if err_s:
                last_error = err_s
            if idx_q == 0 and not any_ok:
                break

    filtered_abls: list[str] = []
    for abl_s in raw_candidates:
        if not code_boundary_re.search(abl_s):
            continue
        if eff_model:
            if assess_model_fn is None or getattr(assess_model_fn, "__name__", "") == "_assess_model_validity":
                m_verdict = assess_abl_module_model_validity(abl_s, eff_model, dtc_codes=query_variants)
            else:
                m_verdict = assess_model_fn(abl_s, "", eff_model)
            if m_verdict == "mismatch":
                continue
        filtered_abls.append(abl_s)

    exact_re = re.compile(rf"(?<![A-Za-z0-9])(?:0[xX])?{re.escape(original_hex)}(?![A-Za-z0-9])", re.IGNORECASE)
    filtered_abls.sort(key=lambda s: (0 if exact_re.search(s) else 1))
    returned = filtered_abls[:max_results]
    filtered_truncated = len(filtered_abls) > max_results
    if any_truncated:
        warnings.append(
            f"ABL catalog search for DTC {original_hex} was truncated by worker limit; matching ABL list and total_filtered_matches are lower bounds."
        )

    return {
        "ok": any_ok,
        "error": "" if any_ok else (last_error or "ABL catalog search failed"),
        "matches": returned,
        "returned_count": len(returned),
        "total_filtered_matches": len(filtered_abls),
        "total_filtered_matches_is_lower_bound": any_truncated,
        "truncated": any_truncated,
        "source_truncated": any_truncated,
        "results_capped": filtered_truncated,
        "partial": (not any_ok) or any_truncated,
        "warnings": warnings,
    }


def _collect_source_completeness(
    *,
    kb_res: dict[str, Any],
    prg_res: dict[str, Any],
    ocm_res: dict[str, Any],
    dtc_avail: bool,
    abl_res: dict[str, Any] | None = None,
) -> tuple[dict[str, bool], dict[str, dict[str, Any]], bool, bool, list[str], bool]:
    """Build unified per-source status, partial flag, warnings, and model_filter_relaxed (P1-45)."""
    warnings: list[str] = []

    def _add_warn(msg: str) -> None:
        m = str(msg or "").strip()
        if m and m not in warnings:
            warnings.append(m)

    kb_ok = bool(kb_res.get("ok"))
    kb_partial = (
        (not kb_ok)
        or bool(kb_res.get("partial"))
        or bool(kb_res.get("partial_errors"))
        or bool(kb_res.get("source_errors"))
    )
    kb_relaxed = bool(kb_res.get("model_filter_relaxed"))
    for w in kb_res.get("warnings") or []:
        _add_warn(str(w))
    for pe in kb_res.get("partial_errors") or []:
        _add_warn(f"ISTA KB partial error: {pe}")
    if kb_relaxed:
        _add_warn(
            f"ISTA KB relaxed model_filter '{kb_res.get('model_filter') or ''}' to find fault documentation."
        )

    prg_ok = bool(prg_res.get("ok"))
    prg_err_cnt, prg_err_msgs, prg_err_lb = _extract_prg_read_errors(prg_res)
    prg_partial = (not prg_ok) or bool(prg_res.get("partial")) or prg_err_cnt > 0
    for w in prg_res.get("warnings") or []:
        _add_warn(str(w))

    ocm_ok = bool(ocm_res.get("ok")) if dtc_avail else False
    ocm_partial = (not ocm_ok) if dtc_avail else False
    if dtc_avail and bool(ocm_res.get("partial")):
        ocm_partial = True

    sources_ok: dict[str, bool] = {
        "ista_kb": kb_ok,
        "ediabas_prg": prg_ok,
        "opencafdmap_dtc": ocm_ok,
    }
    source_status: dict[str, dict[str, Any]] = {
        "ista_kb": {
            "ok": kb_ok,
            "partial": kb_partial,
            "model_filter_relaxed": kb_relaxed,
            "effective_model_filter": kb_res.get("effective_model_filter", kb_res.get("model_filter", "")),
            "error": "" if kb_ok else str(kb_res.get("error") or ""),
        },
        "ediabas_prg": {
            "ok": prg_ok,
            "partial": prg_partial,
            "searched_all": prg_res.get("searched_all"),
            "failed_files": prg_err_cnt,
            "read_errors": prg_err_cnt,
            **({"read_error_messages": prg_err_msgs} if prg_err_msgs else {}),
            **({"read_errors_is_lower_bound": True} if prg_err_lb else {}),
            "truncated": bool(prg_res.get("truncated")),
            "error": "" if prg_ok else str(prg_res.get("error") or prg_res.get("error_text") or ""),
        },
    }
    if dtc_avail:
        source_status["opencafdmap_dtc"] = {
            "ok": ocm_ok,
            "partial": ocm_partial,
            "truncated": bool(ocm_res.get("truncated")),
            "error": "" if ocm_ok else str(ocm_res.get("error") or ""),
        }
    active_ok = [kb_ok, prg_ok] + ([ocm_ok] if dtc_avail else [])
    active_partial = [kb_partial, prg_partial] + ([ocm_partial] if dtc_avail else [])

    if abl_res is not None:
        abl_ok = bool(abl_res.get("ok"))
        abl_src_trunc = bool(abl_res.get("source_truncated", abl_res.get("truncated")))
        abl_partial = (not abl_ok) or bool(abl_res.get("partial")) or abl_src_trunc
        for w in abl_res.get("warnings") or []:
            _add_warn(str(w))
        sources_ok["abl_catalog"] = abl_ok
        source_status["abl_catalog"] = {
            "ok": abl_ok,
            "partial": abl_partial,
            "truncated": abl_src_trunc,
            "source_truncated": abl_src_trunc,
            "results_capped": bool(abl_res.get("results_capped")),
            "returned_count": int(abl_res.get("returned_count", len(abl_res.get("matches") or []))),
            "total_filtered_matches": int(abl_res.get("total_filtered_matches", len(abl_res.get("matches") or []))),
            "error": "" if abl_ok else str(abl_res.get("error") or ""),
        }
        active_ok.append(abl_ok)
        active_partial.append(abl_partial)

    any_ok = any(active_ok)
    is_partial = (not all(active_ok)) or any(active_partial)
    return sources_ok, source_status, any_ok, is_partial, warnings, kb_relaxed


def register_ista_kb_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    arbiter = ctx.arbiter
    ista_kb = ctx.ista_kb
    ista_net = ctx.ista_net
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded

    def _ro_bounded(data: Any, prefix: str = "mcp_output", max_bytes: int = 80_000) -> str:
        """Bounded JSON serializer for strictly read-only tools: never spills overflow files to disk (P2-01)."""
        return json_bounded(
            data,
            exports_dir=cfg.paths.exports_dir,
            max_bytes=max_bytes,
            spill_prefix=prefix,
            write_overflow_file=False,
        )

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
        return _ro_bounded(ista_kb.search_documents(query, info_type=info_type, model_filter=model_filter, limit=limit), prefix="ista_search")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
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
        doc_res = ista_kb.get_document(
            doc_id,
            export_raw=export_raw,
            export_streams=export_streams,
            export_media=export_media,
            max_media=max_media,
            max_chars=max_chars,
            source_db=source_db,
        )
        allow_spill = bool(export_raw or export_streams or export_media)
        return json_bounded(
            doc_res,
            exports_dir=cfg.paths.exports_dir,
            spill_prefix="ista_doc",
            write_overflow_file=allow_spill,
        )

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def ista_wiring_diagram(
        query: Annotated[str, Field(description="Search query for wiring diagrams, pinouts, or plug images.")] = "",
        model_filter: Annotated[str, Field(description="Optional BMW series/model filter (e.g. 'F48', 'G20').")] = "",
        export_stream_id: Annotated[int | None, Field(description="Graphic/SVG/PDF stream asset ID to export directly.")] = None,
        limit: LimitParam = 15,
    ) -> str:
        """Search BMW wiring diagrams (SSP in ENGB+OTHER), connector pinouts (PIB), and plug images (CON), or export a graphic/SVG/PDF stream asset by ID."""
        if export_stream_id is not None:
            exp_res = ista_kb.export_stream_asset(export_stream_id)
            if isinstance(exp_res, dict):
                written_p = str(exp_res.get("path") or "")
                exp_res = dict(exp_res)
                exp_res.setdefault("local_files_written", [written_p] if written_p else [])
                exp_res.setdefault("export_scope", "stream_asset" if written_p else "none")
                if exp_res.get("stream_db_errors"):
                    exp_res["partial"] = True
                    exp_res["latest_revision_verified"] = False
            return _json(exp_res)
        if not query.strip():
            return err_response("ERR_INVALID_INPUT", "Provide `query` to search wiring diagrams or `export_stream_id` to export a stream asset.")
        return _ro_bounded(ista_kb.search_wiring_and_pinouts(query, model_filter=model_filter, limit=limit), prefix="ista_wiring")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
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
            return json_bounded(
                ista_kb.inspect_svg_diagram(doc_id, highlight_ids=highlight_ids, export_highlighted=export_highlighted),
                exports_dir=cfg.paths.exports_dir,
                spill_prefix="svg_inspect",
                write_overflow_file=bool(export_highlighted),
            )
        if m == "lookup":
            if not component_id:
                return err_response("ERR_INVALID_INPUT", "component_id is required for mode='lookup' (e.g. 'A258', 'X258*1B', 'F54')")
            return _ro_bounded(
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
            return _ro_bounded(ista_kb.search_torques(query, model_filter=model_filter, limit=limit), prefix="ista_torques")
        if m in ("fluids", "specs", "sbs", "td"):
            return _ro_bounded(ista_kb.search_fluids_and_specs(query, model_filter=model_filter, limit=limit), prefix="ista_fluids")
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
        fault_err, orig_hex, dec_str, hex_variants = build_dtc_lookup_variants(fault_hex)
        if fault_err is not None:
            return err_response("ERR_INVALID_INPUT", str(fault_err.get("error") or "Invalid fault_hex."))
        try:
            kb_res = ista_kb.lookup_fault_in_kb(orig_hex, model_filter=model_filter, limit=limit)
        except Exception as exc:  # noqa: BLE001
            kb_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "results": [], "count": 0}
        prg_res = _lookup_prg_dtc_with_variants(
            ista_net,
            orig_hex,
            hex_variants,
            sgbd_hint=sgbd_hint,
            search_all=search_all_prgs,
            limit=limit,
        )
        dtc_avail = _is_ocm_dtc_available(ocm_store)
        ocm_res: dict[str, Any] = {"ok": False, "hits": [], "count": 0}
        if dtc_avail and ocm_store is not None:
            try:
                ocm_res = ocm_store.lookup_dtc(orig_hex, limit=limit)
            except Exception as exc:  # noqa: BLE001
                ocm_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": [], "count": 0}
        sources_ok, source_status, ok, is_partial, warnings, kb_relaxed = _collect_source_completeness(
            kb_res=kb_res,
            prg_res=prg_res,
            ocm_res=ocm_res,
            dtc_avail=dtc_avail,
        )
        fault_dec = kb_res.get("fault_decimal")
        if fault_dec is None:
            fault_dec = ocm_res.get("fault_decimal")
        if fault_dec is None and dec_str:
            fault_dec = dec_str
        prg_err_cnt, prg_err_msgs, prg_err_lb = _extract_prg_read_errors(prg_res)
        out_fl: dict[str, Any] = {
            "ok": ok,
            "partial": ok and is_partial,
            "sources_ok": sources_ok,
            "source_status": source_status,
            "model_filter_relaxed": kb_relaxed,
            "warnings": warnings,
            "fault_hex": orig_hex,
            "fault_decimal": fault_dec,
            "prg_factory_hits": prg_res.get("hits", []),
            "prg_hit_count": prg_res.get("count", 0),
            "prg_searched_all": prg_res.get("searched_all"),
            "prg_failed_files": prg_err_cnt,
            "prg_read_errors": prg_err_cnt,
            **({"prg_read_error_messages": prg_err_msgs} if prg_err_msgs else {}),
            **({"prg_read_errors_is_lower_bound": True} if prg_err_lb else {}),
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
        return _ro_bounded(out_fl, prefix="fault_lookup")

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
        validated_codes: list[tuple[str, str, list[str]]] = []
        seen_norm_codes: set[str] = set()
        for raw_c in fault_codes_hex:
            f_err, orig_hex, dec_c, hex_variants = build_dtc_lookup_variants(str(raw_c or ""))
            if f_err is not None:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"Invalid hex DTC code in fault_codes_hex: {raw_c!r}. {f_err.get('error') or 'Expected non-zero 1-8 hex characters.'}",
                )
            # Deduplicate identical original-width inputs while preserving explicit zero-padded width (P1-46)
            if orig_hex in seen_norm_codes:
                continue
            seen_norm_codes.add(orig_hex)
            validated_codes.append((orig_hex, dec_c, hex_variants))
        from ..clients.ista_kb import _assess_model_validity as _assess_abl_model

        dtc_avail = _is_ocm_dtc_available(ocm_store)
        plan = []
        any_source_ok = False
        any_source_partial = False
        any_relaxed = False
        plan_warnings: list[str] = []
        for orig_hex, dec_c, hex_variants in validated_codes:
            try:
                docs = ista_kb.lookup_fault_in_kb(orig_hex, model_filter=eff_model, limit=5)
            except Exception as exc:  # noqa: BLE001
                docs = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "results": []}
            prg = _lookup_prg_dtc_with_variants(ista_net, orig_hex, hex_variants, limit=5)
            abls = _search_abl_modules_for_dtc(
                ista_net,
                orig_hex,
                hex_variants,
                eff_model=eff_model,
                assess_model_fn=_assess_abl_model,
                max_results=5,
            )
            ocm_dtc: dict[str, Any] = {"ok": False, "hits": []}
            if dtc_avail and ocm_store is not None:
                try:
                    ocm_dtc = ocm_store.lookup_dtc(orig_hex, limit=5)
                except Exception as exc:  # noqa: BLE001
                    ocm_dtc = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": []}

            src_ok_map, src_status_map, code_any_ok, code_partial, code_warnings, code_relaxed = (
                _collect_source_completeness(
                    kb_res=docs,
                    prg_res=prg,
                    ocm_res=ocm_dtc,
                    dtc_avail=dtc_avail,
                    abl_res=abls,
                )
            )
            if code_any_ok:
                any_source_ok = True
            if code_partial:
                any_source_partial = True
            if code_relaxed:
                any_relaxed = True
            for cw in code_warnings:
                if cw not in plan_warnings:
                    plan_warnings.append(cw)

            fault_dec_tp = docs.get("fault_decimal")
            if fault_dec_tp is None:
                fault_dec_tp = ocm_dtc.get("fault_decimal")
            if fault_dec_tp is None and dec_c:
                fault_dec_tp = dec_c
            err_sources: list[tuple[str, dict[str, Any]]] = [
                ("ista_kb", docs),
                ("ediabas_prg", prg),
                ("abl_catalog", abls),
            ]
            if dtc_avail:
                err_sources.append(("opencafdmap_dtc", ocm_dtc))
            plan.append({
                "fault_hex": orig_hex,
                "fault_decimal": fault_dec_tp,
                "partial": code_partial,
                "model_filter_relaxed": code_relaxed,
                "warnings": code_warnings,
                "sources_ok": src_ok_map,
                "source_status": src_status_map,
                "source_errors": {
                    k: str(r.get("error") or r.get("error_text") or "failed")
                    for k, r in err_sources
                    if not r.get("ok")
                },
                "prg_factory_hits": prg.get("hits", []),
                "ista_docs": docs.get("results", []),
                "opencafdmap_dtc_hits": ocm_dtc.get("hits", []),
                "matching_abls": abls.get("matches", []),
                "returned_count": int(abls.get("returned_count", len(abls.get("matches") or []))),
                "total_filtered_matches": int(abls.get("total_filtered_matches", len(abls.get("matches") or []))),
                "results_capped": bool(abls.get("results_capped")),
                "source_truncated": bool(abls.get("source_truncated", abls.get("truncated"))),
                "abl_truncated": bool(abls.get("truncated")),
            })
        if not any_source_ok:
            return err_response(
                "ERR_TEST_PLAN_SOURCES_FAILED",
                "All test plan sources (ISTA KB, EDIABAS PRG DTC lookup, ABL catalog, OpenCAFDMap DTC index) failed.",
                extra={"model_filter": eff_model, "warnings": plan_warnings, "test_plan": plan},
            )
        return _ro_bounded(
            {
                "ok": True,
                "partial": any_source_partial,
                "model_filter": eff_model,
                "model_filter_relaxed": any_relaxed,
                "warnings": plan_warnings,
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
        return _ro_bounded(abls, prefix="service_list")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def ista_measures_plan(
        fa_xml_path: FaXmlPathParam,
        svt_ist_xml_path: SvtXmlPathParam,
        istep_target: Annotated[str, Field(description="Optional target I-Step level (e.g. 'F056-24-03-530'; empty = latest).")] = "",
        exclude_ecus_hex: Annotated[list[str] | None, Field(description="Optional list of ECU hex addresses to exclude from plan.")] = None,
        include_xml: Annotated[bool, Field(description="Include raw SVT_soll and TAL XML strings inline in response.")] = False,
        istep_shipment: Annotated[str, Field(description="Shipment I-Step (e.g. 'F056-18-03-520'). Read it from the car with esys_read_vcm; empty = assumed from the FA, not read.")] = "",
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
        if istep_shipment:
            params["istep_shipment"] = istep_shipment
        if istep_target:
            params["istep_target"] = istep_target
        if exclude_ecus_hex:
            params["exclude_ecus_hex"] = exclude_ecus_hex
        res = esys_java.call("calculate_svt_tal", params, timeout_s=180.0)
        tag = unique_tag()
        saved: dict[str, str] = {}
        export_items: list[tuple[Path, str]] = []
        export_keys: list[tuple[str, Path]] = []
        for xml_key, fname in (("svt_soll_xml", f"ISTA_SVT_soll_{tag}.xml"), ("tal_xml", f"ISTA_TAL_{tag}.xml")):
            if res.get(xml_key):
                out_p = cfg.paths.exports_dir / fname
                export_items.append((out_p, str(res[xml_key])))
                export_keys.append((xml_key, out_p))
        if export_items:
            marker = cfg.paths.exports_dir / f"ISTA_{tag}.complete"
            atomic_write_file_set(export_items, encoding="utf-8", marker_path=marker,
                                  marker_payload="\n".join(p.name for _, p in export_keys) + "\n")
            res["export_completion_marker"] = str(marker)
            for xml_key, out_p in export_keys:
                saved[xml_key + "_path"] = str(out_p)
                if not include_xml:
                    res.pop(xml_key, None)
        if not include_xml:
            res.pop("svt_ist_xml", None)
        if saved:
            res["saved_files"] = saved
        add_svt_tal_warnings(res)
        res["local_files_written"] = list(saved.values())
        res["export_scope"] = "measures_plan_svt_tal_xml" if saved else "none"
        swi_info = verify_data_swi_link(cfg.paths.ista_data_swi, cfg.paths.psdz_home)
        res["ista_data_swi"] = str(cfg.paths.ista_data_swi)
        res["ista_data_swi_linked"] = bool(swi_info.get("linked"))
        res["ista_data_swi_status"] = swi_info
        if res.get("has_dme_0x12") or res.get("has_dme2_0x13"):
            res["dme_warning"] = "ALERT: Engine ECU 0x12 (DME/DDE) and/or 0x13 (V8/V12 DME2) is in this measures plan! Keep allow_dme_flash=False during execution to preserve OBD unlock / tune."
        if res.get("tal_error") or (res.get("ok") and not saved.get("tal_xml_path") and not res.get("tal_xml")):
            res["ok"] = False
            res["partial"] = bool(saved.get("svt_soll_xml_path"))
            res.setdefault("error", str(res.get("tal_error") or "TAL generation failed in measures plan calculation."))
        return _bounded(res, prefix="measures_plan")

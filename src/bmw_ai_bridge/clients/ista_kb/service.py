from __future__ import annotations

import base64
import re
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ...file_io import atomic_write_bytes, atomic_write_text
from .db import IstaDbBase
from .parsers import (
    _CHASSIS_ENGINE_FAMILIES,
    _CHASSIS_OR_ENGINE_RE,
    _ECU_ACRONYM_TO_COMPONENT,
    INFO_TYPE_FTS_CLAUSE,
    _expand_model_filter_fts,
    _extract_fluid_specs_from_xml,
    _extract_torques_from_xml,
    _fts_sanitize,
    parse_fault_hex_query,
    parse_pinout_table,
)
from .svg import inspect_svg_xml, sanitize_svg_bytes, sanitize_svg_xml
from .vin import decode_vin_offline_record
from .xml_decode import (
    _ENGINE_CODE_RE,
    _assess_model_validity,
    _doc_header_slice,
    _extract_assets,
    _extract_doc_meta,
    _extract_validity_attr,
    _norm_chassis_code,
    _strip_xml_readable,
    _tag_text,
    _unique_doc_slug,
)


class _SourceAggregator:
    """Tracks per-source status, errors, warnings, partial state, and model-filter relaxation across multi-source KB queries."""

    def __init__(self) -> None:
        self.source_status: dict[str, dict[str, Any]] = {}
        self.source_errors: dict[str, str] = {}
        self.warnings: list[str] = []
        self.any_ok: bool = False
        self.any_failed: bool = False
        self.any_partial: bool = False
        self.any_relaxed: bool = False

    def add_warning(self, msg: str) -> None:
        text = str(msg or "").strip()
        if text and text not in self.warnings:
            self.warnings.append(text)

    @staticmethod
    def tag_record(
        record: dict[str, Any],
        *,
        partial: bool = False,
        model_filter_relaxed: bool = False,
        warnings: list[str] | None = None,
    ) -> dict[str, Any]:
        item = dict(record)
        if model_filter_relaxed or item.get("model_filter_relaxed"):
            item["model_filter_relaxed"] = True
        if partial or item.get("partial"):
            item["partial"] = True
        existing = [str(w).strip() for w in (item.get("warnings") or []) if str(w).strip()]
        extra = [str(w).strip() for w in (warnings or []) if str(w).strip()]
        merged_w = list(dict.fromkeys(existing + extra))
        if merged_w:
            item["warnings"] = merged_w
        return item

    def record_subresult(
        self,
        source: str,
        res: dict[str, Any],
        *,
        relaxed_override: bool = False,
        model_filter: str = "",
        hits_override: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        ok = bool(res.get("ok"))
        err = str(res.get("error") or "").strip()
        sub_partial = bool(res.get("partial"))
        raw_hits = list(hits_override) if hits_override is not None else list(res.get("results") or [])
        sub_relaxed = bool(res.get("model_filter_relaxed")) or (bool(relaxed_override) and bool(raw_hits))
        sub_warnings = [str(w).strip() for w in (res.get("warnings") or []) if str(w).strip()]
        sub_db_errs = [str(e).strip() for e in (res.get("db_errors") or []) if str(e).strip()]
        sub_src_errs = res.get("source_errors")
        if isinstance(sub_src_errs, dict):
            for sk, sv in sub_src_errs.items():
                if sv:
                    self.source_errors[f"{source}:{sk}"] = str(sv)

        if ok:
            self.any_ok = True
            if sub_partial or sub_db_errs:
                self.any_partial = True
                if not err and sub_db_errs:
                    err = "; ".join(sub_db_errs)
                if err:
                    self.source_errors[source] = err
                for w in sub_warnings:
                    self.add_warning(w)
                if not sub_warnings and err:
                    self.add_warning(f"Source '{source}' returned partial results: {err}")
        else:
            self.any_failed = True
            self.any_partial = True
            if not err:
                err = f"Source '{source}' query failed"
            self.source_errors[source] = err
            self.add_warning(f"Source '{source}' failed: {err}")

        relax_warn = ""
        if sub_relaxed:
            self.any_relaxed = True
            relax_warn = (
                f"Source '{source}' relaxed model_filter '{model_filter}' to find fallback matches; verify applicability."
                if model_filter
                else f"Source '{source}' used relaxed model filtering; verify applicability."
            )
            self.add_warning(relax_warn)

        prev = self.source_status.get(source)
        if prev is None:
            self.source_status[source] = {
                "ok": ok,
                "count": len(raw_hits) if ok else 0,
                "error": err,
                "partial": bool(sub_partial or (not ok)),
                "model_filter_relaxed": bool(sub_relaxed),
            }
        else:
            prev["ok"] = bool(prev["ok"]) or ok
            if ok:
                prev["count"] = int(prev["count"]) + len(raw_hits)
            if err and err not in str(prev["error"]):
                prev["error"] = f"{prev['error']}; {err}" if prev["error"] else err
            prev["partial"] = bool(prev["partial"] or sub_partial or (not ok))
            prev["model_filter_relaxed"] = bool(prev["model_filter_relaxed"] or sub_relaxed)

        if not ok:
            return []

        rec_warnings: list[str] = []
        if sub_partial or sub_db_errs:
            for w in sub_warnings:
                if w not in rec_warnings:
                    rec_warnings.append(w)
            if not rec_warnings and err:
                rec_warnings.append(f"Source '{source}' returned partial results: {err}")
        if relax_warn and relax_warn not in rec_warnings:
            rec_warnings.append(relax_warn)

        return [
            self.tag_record(
                hit,
                partial=sub_partial or bool(sub_db_errs),
                model_filter_relaxed=sub_relaxed,
                warnings=rec_warnings,
            )
            for hit in raw_hits
        ]

    def record_direct(
        self,
        source: str,
        *,
        ok: bool,
        count: int,
        error: str = "",
        partial: bool = False,
        model_filter_relaxed: bool = False,
        warnings: list[str] | None = None,
    ) -> None:
        err = str(error or "").strip()
        if ok:
            self.any_ok = True
        else:
            self.any_failed = True
            self.any_partial = True
            if not err:
                err = f"Source '{source}' query failed"
        if partial:
            self.any_partial = True
        if model_filter_relaxed:
            self.any_relaxed = True
        if err:
            self.source_errors[source] = err
            if not ok:
                self.add_warning(f"Source '{source}' failed: {err}")
            elif partial:
                self.add_warning(f"Source '{source}' returned partial results: {err}")
        for w in warnings or ():
            self.add_warning(w)
        prev = self.source_status.get(source)
        if prev is None:
            self.source_status[source] = {
                "ok": ok,
                "count": int(count),
                "error": err,
                "partial": bool(partial or (not ok)),
                "model_filter_relaxed": bool(model_filter_relaxed),
            }
        else:
            prev["ok"] = bool(prev["ok"]) or ok
            prev["count"] = int(prev["count"]) + int(count)
            if err and err not in str(prev["error"]):
                prev["error"] = f"{prev['error']}; {err}" if prev["error"] else err
            prev["partial"] = bool(prev["partial"] or partial or (not ok))
            prev["model_filter_relaxed"] = bool(prev["model_filter_relaxed"] or model_filter_relaxed)

    @property
    def all_failed(self) -> bool:
        return bool(self.source_status) and not self.any_ok

    @property
    def is_partial(self) -> bool:
        return bool(self.any_partial or self.any_failed)

    def first_error(self, fallback: str = "All ISTA KB sources failed") -> str:
        for err in self.source_errors.values():
            if err:
                return err
        for st in self.source_status.values():
            if st.get("error"):
                return str(st["error"])
        return fallback

    def apply_summary(self, payload: dict[str, Any]) -> dict[str, Any]:
        payload["partial"] = self.is_partial
        payload["model_filter_relaxed"] = self.any_relaxed
        payload["source_status"] = self.source_status
        payload["warnings"] = list(self.warnings)
        if self.source_errors:
            payload["source_errors"] = dict(self.source_errors)
        return payload


class IstaKnowledgeBase(IstaDbBase):
    """Fast read-only native FTS5 client over ISTA+ 4.39+ SQLiteDBs."""

    def health(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True, "databases": {}}
        for label, path, ver_table, data_table, required in (
            (self.xml_engb_label, self.xml_engb_path, "RG_VERSION_XMLVALUEPRIMITIVE", "xmlvalueprimitive", True),
            ("xmlvalueprimitive_OTHER", self.xml_other_path, "RG_VERSION_XMLVALUEPRIMITIVE", "xmlvalueprimitive", True),
            ("streamdataprimitive_OTHER", self.stream_other_path, "RG_VERSION_STREAMDATAPRIMITIVE", "streamdataprimitive", True),
            (self.stream_engb_label, self.stream_engb_path, "RG_VERSION_STREAMDATAPRIMITIVE", "streamdataprimitive", False),
        ):
            try:
                con = self._get_conn(path)
                ver = con.execute(f"SELECT * FROM {ver_table} LIMIT 1").fetchall()
                # Also verify actual data table exists and is readable (#399)
                con.execute(f"SELECT 1 FROM {data_table} LIMIT 1").fetchone()
                out["databases"][label] = {
                    "ok": True,
                    "size_gb": round(path.stat().st_size / (1024**3), 2),
                    "version": ver[0] if ver else None,
                }
            except Exception as e:
                if required:
                    out["ok"] = False
                out["databases"][label] = {"ok": False, "optional": not required, "error": str(e)}
        return out

    def _resolve_component_ids_for_query(self, query: str, model_filter: str = "") -> list[str]:
        """Resolves BMW ECU acronyms (e.g. 'BDC') to schematic component IDs (e.g. 'A258')."""
        tokens = [t.upper() for t in re.findall(r"[A-Za-z0-9_-]+", query)]
        found: list[str] = []
        for tok in tokens:
            for cid in _ECU_ACRONYM_TO_COMPONENT.get(tok, []):
                if cid not in found:
                    found.append(cid)
        if found:
            return found

        # Dynamic discovery: check matching SSP/PIB docs for component IDs in titles/links
        q_fts = _fts_sanitize(query)
        m_fts = _expand_model_filter_fts(model_filter)
        if not q_fts:
            return []
        full_q = f"({q_fts} AND {m_fts})" if m_fts else f"({q_fts})"
        for tag in ('"PINASSIGNMENTS"', '"svg"'):
            try:
                hits = self._search_db(self.xml_engb_path, f"{full_q} AND {tag}", limit=3, source_label=self.xml_engb_label)
            except sqlite3.DatabaseError:
                continue
            starred: list[str] = []
            plain_cids: list[str] = []
            for h in hits:
                title_s = str(h.get("title") or "")
                for m_cid in re.finditer(r"\b([A-Z]\d+(?:\*[0-9A-Za-z]+)?)\b", title_s):
                    cand = m_cid.group(1)
                    if "*" in cand:
                        if cand not in starred:
                            starred.append(cand)
                    elif not _CHASSIS_OR_ENGINE_RE.fullmatch(cand):
                        if cand not in plain_cids:
                            plain_cids.append(cand)
            for cid in starred + plain_cids:
                if cid not in found:
                    found.append(cid)
            if found:
                break
        return found[:5]

    def search_documents(
        self,
        query: str,
        *,
        info_type: str = "",
        model_filter: str = "",
        limit: int = 20,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 50))
        q_fts = _fts_sanitize(query)
        m_fts = _expand_model_filter_fts(model_filter)
        base_q = f"({q_fts}) AND ({m_fts})" if (q_fts and m_fts) else (q_fts or m_fts)
        if not base_q:
            return {"ok": False, "error": "Empty search query"}
        missing_err = self._missing_xml_dbs_error(query=query, count=0, results=[])
        if missing_err is not None:
            return missing_err

        raw_type = info_type.strip().upper()
        want_type = "" if raw_type == "ALL" else raw_type
        if want_type == "FKB":
            want_type = "FEB"
        elif want_type == "TED":
            want_type = "TD"
        elif want_type == "SBT":
            want_type = "SIT"
        valid_info_types = set(INFO_TYPE_FTS_CLAUSE.keys()) | {
            "", "ALL", "SSP", "PIB", "EBO", "CON", "FUB", "FEB", "FKB", "AZD", "TD", "TED", "SBS", "SIT", "SBT", "REP", "TOOL", "INTRO", "HINT",
        }
        if raw_type not in valid_info_types:
            hint_abl = (
                " For ISTA ABL testmodules, use ista_abl_session(action='search', query=...)."
                if raw_type == "ABL"
                else ""
            )
            return {
                "ok": False,
                "error": f"Unsupported ISTA info_type '{info_type}'. Valid: {sorted(t for t in valid_info_types if t)}.{hint_abl}",
                "query": query,
                "count": 0,
                "results": [],
            }

        tag_clause = INFO_TYPE_FTS_CLAUSE.get(raw_type) or INFO_TYPE_FTS_CLAUSE.get(want_type, "")
        fts_q = f"({base_q}) AND {tag_clause}" if tag_clause else base_q

        agg = _SourceAggregator()
        db_errors: list[str] = []
        results: list[dict[str, Any]] = []

        def _query_xml_db(db_path: Path, lbl: str, query_str: str, *, q_want_type: str = want_type) -> list[dict[str, Any]]:
            if not db_path.exists():
                return []
            cross_errs: list[str] = []
            try:
                hits = self._search_db(
                    db_path,
                    query_str,
                    want_type=q_want_type,
                    limit=limit,
                    source_label=lbl,
                    cross_db_errors=cross_errs,
                )
            except sqlite3.DatabaseError as exc:
                err_s = f"{lbl}: {exc}"
                if err_s not in db_errors:
                    db_errors.append(err_s)
                agg.record_direct(lbl, ok=False, count=0, error=err_s, partial=True)
                return []
            for ce in cross_errs:
                if ce not in db_errors:
                    db_errors.append(ce)
                sib_lbl = ce.split(":", 1)[0].strip()
                if sib_lbl and sib_lbl != lbl:
                    agg.record_direct(sib_lbl, ok=False, count=0, error=ce, partial=True)
            partial_here = bool(cross_errs)
            err_here = "; ".join(cross_errs)
            agg.record_direct(lbl, ok=True, count=len(hits), error=err_here, partial=partial_here)
            if partial_here:
                warn_msg = f"Source '{lbl}' could not verify revisions against all ISTA databases: {err_here}"
                return [_SourceAggregator.tag_record(h, partial=True, warnings=[warn_msg]) for h in hits]
            return hits

        if self.xml_engb_path.exists():
            results = _query_xml_db(self.xml_engb_path, self.xml_engb_label, fts_q)

        # Supplement from xmlvalueprimitive_OTHER when primary language DB is missing/corrupt or returned < limit hits (D07/D08)
        if self.xml_other_path.exists() and (
            not self.xml_engb_path.exists()
            or bool(db_errors)
            or len(results) < limit
        ):
            seen = {r["doc_id"] for r in results}
            other_hits = _query_xml_db(self.xml_other_path, "xmlvalueprimitive_OTHER", fts_q)
            for item in other_hits:
                if len(results) >= limit:
                    break
                if item["doc_id"] not in seen:
                    seen.add(item["doc_id"])
                    results.append(item)

        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": f"ISTA SQLite database read failed: {'; '.join(db_errors)}",
                    "db_errors": db_errors,
                    "query": query,
                    "count": 0,
                    "results": [],
                }
            )

        # For EBO/CON: modern ISTA XML in OTHER rarely embeds chassis codes or English ECU names (only component IDs like A258)
        if not results and want_type in ("EBO", "CON") and tag_clause:
            def _record_ebo_con_fallback(q_fb: str, *, mark_relaxed: bool) -> list[dict[str, Any]]:
                outcomes: list[tuple[str, bool, int, str, bool]] = []
                hits_fb = self._search_ebo_con_dbs(
                    q_fb,
                    want_type=want_type,
                    model_filter=model_filter,
                    limit=limit,
                    db_errors=db_errors,
                    source_outcomes=outcomes,
                )
                relaxed_applied = bool(mark_relaxed and hits_fb)
                relax_warn = (
                    f"Model filter '{model_filter}' was relaxed for {want_type} fallback matching; verify applicability."
                    if (relaxed_applied and model_filter)
                    else ("Model filter was relaxed for fallback matching; verify applicability." if relaxed_applied else "")
                )
                for lbl, ok_fb, cnt_fb, err_fb, part_fb in outcomes:
                    agg.record_direct(
                        lbl,
                        ok=ok_fb,
                        count=cnt_fb,
                        error=err_fb,
                        partial=part_fb,
                        model_filter_relaxed=bool(relaxed_applied and cnt_fb > 0),
                        warnings=[relax_warn] if (relaxed_applied and cnt_fb > 0 and relax_warn) else None,
                    )
                if not hits_fb:
                    return []
                if relaxed_applied:
                    return [
                        _SourceAggregator.tag_record(
                            h,
                            model_filter_relaxed=True,
                            warnings=[relax_warn] if relax_warn else None,
                        )
                        for h in hits_fb
                    ]
                return hits_fb

            if m_fts and q_fts:
                no_model_q = f"({q_fts}) AND {tag_clause}"
                hits = _record_ebo_con_fallback(no_model_q, mark_relaxed=True)
                if hits:
                    results.extend(hits)
            if not results and q_fts:
                resolved_ids = self._resolve_component_ids_for_query(query, model_filter=model_filter)
                if resolved_ids:
                    id_clause = " OR ".join(_fts_sanitize(cid) for cid in resolved_ids if _fts_sanitize(cid))
                    if id_clause:
                        res_q = f"({id_clause}) AND {tag_clause}"
                        hits = _record_ebo_con_fallback(res_q, mark_relaxed=bool(model_filter))
                        if hits:
                            results.extend(hits)
                            fts_q = res_q

        # Fallback without strict tag clause ONLY for thematic/non-root info types (like SBS)
        if not results and tag_clause and want_type == "SBS" and self.xml_engb_path.exists():
            results = _query_xml_db(self.xml_engb_path, self.xml_engb_label, base_q)

        # Deduplicate while preserving BM25 order
        deduped: list[dict[str, Any]] = []
        seen_final: set[str] = set()
        for item in results:
            if item["doc_id"] not in seen_final:
                seen_final.add(item["doc_id"])
                deduped.append(item)
                if len(deduped) >= limit:
                    break

        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": f"ISTA SQLite database read failed: {'; '.join(db_errors)}",
                    "db_errors": db_errors,
                    "query": query,
                    "count": 0,
                    "results": [],
                }
            )

        out_res: dict[str, Any] = {
            "ok": True,
            "query": query,
            "fts_query": fts_q,
            "info_type": info_type,
            "model_filter": model_filter,
            "count": len(deduped),
            "results": deduped,
        }
        if db_errors:
            out_res["db_errors"] = db_errors
        return agg.apply_summary(out_res)

    def get_document(
        self,
        doc_id: str,
        *,
        source_db: str = "",
        export_raw: bool = True,
        export_streams: bool = False,
        export_media: bool = False,
        max_media: int = 12,
        max_chars: int = 12000,
    ) -> dict[str, Any]:
        doc_id_clean = str(doc_id or "").strip()
        if not doc_id_clean:
            return {"ok": False, "error": "doc_id is required"}
        missing_err = self._missing_xml_dbs_error(doc_id=doc_id_clean)
        if missing_err is not None:
            return missing_err

        self._local.last_fetch_errors = []
        xml_text, resolved_source_db = self._fetch_raw_document(doc_id_clean, source_db=source_db)
        fetch_errs = list(getattr(self._local, "last_fetch_errors", None) or [])
        if not xml_text:
            if fetch_errs:
                return {
                    "ok": False,
                    "error": f"ISTA SQLite database read failed while loading '{doc_id}': {'; '.join(fetch_errs)}",
                    "db_errors": fetch_errs,
                }
            return {"ok": False, "error": f"Document ID '{doc_id}' not found in ISTA XML databases."}
        source_db = resolved_source_db

        meta = _extract_doc_meta(xml_text)
        plain = _strip_xml_readable(xml_text)
        stream_refs, graphic_refs = _extract_assets(xml_text)
        safe_id = _unique_doc_slug(doc_id_clean, source_db=source_db)

        max_chars = max(200, min(int(max_chars), 200_000))
        root_local = (meta["root_tag"] or "").split(":")[-1].lower()
        is_svg_doc = root_local == "svg"
        exported_path = ""
        if export_raw:
            ext = ".svg" if is_svg_doc else ".xml"
            out_p = self.cfg.paths.exports_dir / f"ista_{meta['doc_type'].lower()}_{safe_id}{ext}"
            if is_svg_doc:
                try:
                    raw_to_write = sanitize_svg_xml(xml_text)
                except (ET.ParseError, ValueError) as exc:
                    return {
                        "ok": False,
                        "doc_id": str(doc_id_clean),
                        "error": f"SVG document '{doc_id_clean}' failed sanitization: {exc}",
                    }
            else:
                raw_to_write = xml_text
            atomic_write_text(out_p, raw_to_write, encoding="utf-8")
            exported_path = str(out_p)

        do_media = bool(export_streams or export_media)
        media_cap = max(1, min(int(max_media), 40))
        max_total_media_bytes = 128 * 1024 * 1024  # 128 MiB aggregate cap per call across all exported streams/assets
        total_exported_bytes = 0
        media_budget_exceeded = False
        exported_streams: list[dict[str, Any]] = []
        exported_media: list[dict[str, Any]] = []
        media_errors: list[dict[str, Any]] = []

        if do_media:
            media_dir = self.cfg.paths.exports_dir / f"doc_media_{safe_id}"
            # 1. Referenced numeric stream IDs: count media_cap against SUCCESSFUL exports (not missing/failed streams, #81, #406)
            for sid in stream_refs[: max(media_cap * 3, 20)]:
                if len(exported_media) >= media_cap:
                    break
                rem_budget = max_total_media_bytes - total_exported_bytes
                if rem_budget <= 0:
                    media_budget_exceeded = True
                    break
                sres = self.export_stream_asset(sid, out_dir=media_dir, max_bytes=rem_budget)
                if sres.get("ok"):
                    sz = int(sres.get("size_bytes") or 0)
                    total_exported_bytes += sz
                    exported_streams.append(sres)
                    exported_media.append(
                        {
                            "kind": "stream",
                            "ref": str(sid),
                            "extension": sres["extension"],
                            "size_bytes": sz,
                            "path": sres["path"],
                        }
                    )
                elif sres.get("budget_exceeded"):
                    media_budget_exceeded = True
                    break
                else:
                    media_errors.append({"ref": str(sid), "error": str(sres.get("error") or "export failed")})

            # 2. Inline embedded <svg>...</svg> technical illustrations inside non-SVG XML documents
            if (not media_budget_exceeded) and len(exported_media) < media_cap and (not is_svg_doc) and "<svg" in xml_text.lower():
                for idx, m_svg in enumerate(
                    re.finditer(r"<svg\b(?:[^>/]|/(?!>))*>.*?</svg>", xml_text, re.IGNORECASE | re.DOTALL),
                    start=1,
                ):
                    if len(exported_media) >= media_cap:
                        break
                    svg_body = m_svg.group(0)
                    try:
                        svg_clean = sanitize_svg_xml(svg_body)
                    except (ET.ParseError, ValueError) as exc:
                        media_errors.append({"ref": f"inline_svg_{idx}", "error": f"SVG sanitization failed: {exc}"})
                        continue
                    sz = len(svg_clean.encode("utf-8"))
                    if total_exported_bytes + sz > max_total_media_bytes:
                        media_budget_exceeded = True
                        break
                    svg_p = media_dir / f"inline_{idx}.svg"
                    atomic_write_text(svg_p, svg_clean, encoding="utf-8")
                    total_exported_bytes += sz
                    exported_media.append(
                        {
                            "kind": "inline_svg",
                            "ref": f"inline_svg_{idx}",
                            "extension": ".svg",
                            "size_bytes": sz,
                            "path": str(svg_p),
                        }
                    )

            # 3. Embedded data:image/*;base64,... URIs (if present in REP/FUB/SIT HTML fragments)
            if (not media_budget_exceeded) and len(exported_media) < media_cap and "data:image/" in xml_text.lower():
                for idx, m_b64 in enumerate(
                    re.finditer(
                        r"data:image/(png|jpeg|jpg|gif|webp|svg\+xml);base64,([A-Za-z0-9+/=\r\n]{32,})(?=[\"'<> \t)]|$)",
                        xml_text,
                        re.IGNORECASE,
                    ),
                    start=1,
                ):
                    if len(exported_media) >= media_cap:
                        break
                    fmt = m_b64.group(1).lower()
                    ext_b = ".svg" if "svg" in fmt else (".jpg" if fmt == "jpeg" else f".{fmt}")
                    try:
                        raw_img = base64.b64decode(re.sub(r"\s+", "", m_b64.group(2)), validate=True)
                        if not raw_img:
                            continue
                        if ext_b == ".svg":
                            try:
                                raw_img = sanitize_svg_bytes(raw_img)
                            except (ET.ParseError, ValueError) as exc:
                                media_errors.append({"ref": f"embedded_{idx}", "error": f"SVG sanitization failed: {exc}"})
                                continue
                        if total_exported_bytes + len(raw_img) > max_total_media_bytes:
                            media_budget_exceeded = True
                            break
                        img_p = media_dir / f"embedded_{idx}{ext_b}"
                        atomic_write_bytes(img_p, raw_img)
                        total_exported_bytes += len(raw_img)
                        exported_media.append(
                            {
                                "kind": "embedded_base64",
                                "ref": f"embedded_{idx}",
                                "extension": ext_b,
                                "size_bytes": len(raw_img),
                                "path": str(img_p),
                            }
                        )
                    except Exception:
                        continue

            # 4. If the document itself is an SVG wiring/component diagram and export_raw was False, export it once as media
            if (not media_budget_exceeded) and len(exported_media) < media_cap and is_svg_doc and not exported_path:
                try:
                    svg_doc_clean = sanitize_svg_xml(xml_text)
                except (ET.ParseError, ValueError) as exc:
                    media_errors.append({"ref": doc_id_clean, "error": f"SVG sanitization failed: {exc}"})
                    svg_doc_clean = ""
                if svg_doc_clean:
                    sz = len(svg_doc_clean.encode("utf-8"))
                    if total_exported_bytes + sz <= max_total_media_bytes:
                        svg_p = media_dir / f"diagram_{safe_id}.svg"
                        atomic_write_text(svg_p, svg_doc_clean, encoding="utf-8")
                        total_exported_bytes += sz
                        exported_media.append(
                            {
                                "kind": "document_svg",
                                "ref": doc_id_clean,
                                "extension": ".svg",
                                "size_bytes": sz,
                                "path": str(svg_p),
                            }
                        )
                    else:
                        media_budget_exceeded = True

        local_files_written: list[str] = []
        if exported_path:
            local_files_written.append(exported_path)
        for m_item in exported_media:
            mp = str(m_item.get("path") or "")
            if mp and mp not in local_files_written:
                local_files_written.append(mp)
        if exported_path and exported_media:
            export_scope = "raw_document+media"
        elif exported_path:
            export_scope = "raw_document"
        elif exported_media:
            export_scope = "media"
        else:
            export_scope = "none"

        out: dict[str, Any] = {
            "ok": True,
            "doc_id": str(doc_id_clean),
            "source_db": source_db,
            "doc_type": meta["doc_type"],
            "root_tag": meta["root_tag"],
            "title": meta["title"],
            **({"media_total_bytes": total_exported_bytes, "media_budget_exceeded": media_budget_exceeded} if do_media else {}),
            "validity": meta["validity"],
            "aw_number": meta["aw_number"],
            "raw_length": len(xml_text),
            "exported_path": exported_path,
            "local_files_written": local_files_written,
            "export_scope": export_scope,
            "stream_refs": stream_refs,
            "graphic_refs": graphic_refs,
            "exported_streams": exported_streams,
            "exported_media": exported_media,
            **({"media_errors": media_errors} if media_errors else {}),
            "text": plain[:max_chars] + ("\n... [truncated]" if len(plain) > max_chars else ""),
        }
        if meta["doc_type"] == "PIB":
            out["parsed_pinout"] = parse_pinout_table(xml_text)
        if fetch_errs:
            out["partial"] = True
            out["db_errors"] = fetch_errs
            out["warnings"] = [
                f"Could not verify newer revisions/deletions in all ISTA databases: {'; '.join(fetch_errs)}"
            ]
        return out

    def search_wiring_and_pinouts(self, query: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
        """Searches real BMW SVG wiring diagrams (SSP in ENGB + OTHER), connector pinouts (PIB), and plug images (CON)."""
        if not _fts_sanitize(query) and not _expand_model_filter_fts(model_filter):
            return {"ok": False, "error": "Empty wiring search query", "query": query, "count": 0, "results": []}
        limit = max(1, min(int(limit), 50))
        ssp = self.search_documents(query, info_type="SSP", model_filter=model_filter, limit=limit)
        pib = self.search_documents(query, info_type="PIB", model_filter=model_filter, limit=limit)
        con_docs = self.search_documents(query, info_type="CON", model_filter=model_filter, limit=min(limit, 5))

        agg = _SourceAggregator()
        ssp_hits = agg.record_subresult("SSP", ssp, model_filter=model_filter)
        pib_hits = agg.record_subresult("PIB", pib, model_filter=model_filter)
        con_hits = agg.record_subresult("CON", con_docs, model_filter=model_filter)

        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": agg.first_error("All wiring searches failed"),
                    "query": query,
                    "model_filter": model_filter,
                    "count": 0,
                    "results": [],
                }
            )

        seen: set[str] = set()
        merged: list[dict[str, Any]] = []
        for item in ssp_hits + pib_hits + con_hits:
            if item["doc_id"] not in seen:
                seen.add(item["doc_id"])
                merged.append(item)
        sliced = merged[:limit]
        return agg.apply_summary(
            {
                "ok": True,
                "query": query,
                "model_filter": model_filter,
                "count": len(sliced),
                "results": sliced,
            }
        )

    def lookup_fault_in_kb(self, fault_hex: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
        """Searches ISTA XML KB by BOTH hex code (e.g. 8041B6, 002B15/2B15, 00002AAF) AND decimal (8405430), prioritizing hex & FEB/FKB first (#528-#530)."""
        limit = max(1, min(int(limit), 50))
        parse_err, display_hex, dec_str, terms = parse_fault_hex_query(fault_hex)
        if parse_err is not None:
            return parse_err

        seen_idx: dict[str, int] = {}
        merged: list[dict[str, Any]] = []
        agg = _SourceAggregator()
        partial_errors: list[str] = []

        def _accept_doc(item: dict[str, Any]) -> bool:
            m_st = "unverified"
            if model_filter:
                m_st = _assess_model_validity(
                    str(item.get("validity") or ""),
                    str(item.get("title") or ""),
                    model_filter,
                )
                if m_st == "mismatch":
                    return False
                item = dict(item, model_match=m_st)
            doc_k = item["doc_id"]
            if doc_k in seen_idx:
                prev_i = seen_idx[doc_k]
                # Prefer a 'match' variant from a secondary source_db over an earlier 'unverified' variant (#738)
                if m_st == "match" and merged[prev_i].get("model_match") != "match":
                    merged[prev_i] = item
                    return True
                return False
            seen_idx[doc_k] = len(merged)
            merged.append(item)
            return True

        def _run_search(term: str, *, info_type: str = "", mf: str = "", relaxed: bool = False) -> None:
            src_name = info_type or "general"
            res = self.search_documents(term, info_type=info_type, model_filter=mf, limit=limit)
            raw_hits = list(res.get("results") or [])
            if res.get("ok") and relaxed and model_filter:
                raw_hits = [
                    h
                    for h in raw_hits
                    if _assess_model_validity(str(h.get("validity") or ""), str(h.get("title") or ""), model_filter) != "mismatch"
                ]
            tagged = agg.record_subresult(
                src_name,
                res,
                relaxed_override=bool(relaxed and model_filter and raw_hits),
                model_filter=model_filter,
                hits_override=raw_hits if (res.get("ok") and relaxed and model_filter) else None,
            )
            if res.get("ok"):
                for item in tagged:
                    _accept_doc(item)
            else:
                err_s = str(res.get("error") or "ISTA KB search failed")
                if err_s not in partial_errors:
                    partial_errors.append(err_s)

        # 1. Prioritize FEB / FKB fault description documents first
        missing_err = self._missing_xml_dbs_error(
            fault_hex=display_hex,
            fault_decimal=dec_str or None,
            model_filter=model_filter,
            count=0,
            results=[],
        )
        if missing_err is not None:
            return missing_err
        for term in terms:
            if len(merged) >= limit:
                break
            _run_search(term, info_type="FEB", mf=model_filter)
        if not merged and model_filter:
            # FKB documents rarely embed chassis names in XML; retry FEB without model_filter (still excluding other-model docs!)
            for term in terms:
                if len(merged) >= limit:
                    break
                _run_search(term, info_type="FEB", relaxed=True)

        # 2. Fill remaining slots with general documents
        if len(merged) < limit:
            for term in terms:
                if len(merged) >= limit:
                    break
                _run_search(term, mf=model_filter)
        if not merged and model_filter:
            for term in terms:
                if len(merged) >= limit:
                    break
                _run_search(term, relaxed=True)

        # Never report ok=True with empty results when every underlying SQLite query errored (e.g. corrupt DB) (#529)
        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": agg.first_error("ISTA KB search failed"),
                    "fault_hex": display_hex,
                    "fault_decimal": dec_str or None,
                    "model_filter": model_filter,
                    "count": 0,
                    "results": [],
                }
            )

        out_fault: dict[str, Any] = {
            "ok": True,
            "fault_hex": display_hex,
            "fault_decimal": dec_str or None,
            "model_filter": model_filter,
            "effective_model_filter": "" if agg.any_relaxed else model_filter,
            "count": len(merged[:limit]),
            "results": merged[:limit],
        }
        if partial_errors:
            out_fault["partial_errors"] = partial_errors
        return agg.apply_summary(out_fault)

    def decode_vin_offline(self, vin: str) -> dict[str, Any]:
        def _ocm_lookup(code: str) -> dict[str, Any] | None:
            ocm = getattr(self, "_ocm_store", None)
            if ocm is None:
                from ...opencafdmap import OpenCafdMapStore

                ocm = OpenCafdMapStore(self.cfg.paths.opencafdmap_dir)
                self._ocm_store = ocm
            return ocm.lookup_typekey(code)

        kb_ready = self.xml_engb_path.is_file() or self.xml_other_path.is_file()
        return decode_vin_offline_record(vin, ocm_lookup=_ocm_lookup, kb_ready=kb_ready)

    # ------------------------------------------------------------------
    # Part 2: 5 High-Impact Workshop / Engineering Methods
    # ------------------------------------------------------------------

    @staticmethod
    def parse_pinout_table(xml_text: str) -> list[dict[str, Any]]:
        """Parses <PLUGTABLE> / <PINTABLE> XML rows into structured JSON."""
        return parse_pinout_table(xml_text)

    def lookup_component(
        self,
        component_id: str,
        model_filter: str = "",
        limit: int = 5,
        include_full_snippets: bool = False,
        max_pinout_rows: int = 60,
    ) -> dict[str, Any]:
        """Cross-references a BMW component/connector/fuse/splice ID across SSP, PIB, EBO, CON, and FUB."""
        comp = (component_id or "").strip().upper()
        if not comp:
            return {"ok": False, "error": "component_id is required"}
        missing_err = self._missing_xml_dbs_error(component_id=comp)
        if missing_err is not None:
            return missing_err

        lim = max(1, min(limit, 30))
        base_comp = comp.split("*")[0]

        def _compact_hits(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if include_full_snippets:
                return hits
            out: list[dict[str, Any]] = []
            for h in hits:
                item = dict(h)
                snip = item.get("snippet")
                if isinstance(snip, str) and len(snip) > 280:
                    item["snippet"] = snip[:277].rstrip() + "..."
                out.append(item)
            return out

        def _filter_relaxed_model(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if not model_filter:
                return hits
            return [
                h
                for h in hits
                if _assess_model_validity(str(h.get("validity") or ""), str(h.get("title") or ""), model_filter) != "mismatch"
            ]

        agg = _SourceAggregator()

        def _comp_search(q_txt: str, *, info_type: str, mf: str = "", relaxed: bool = False) -> list[dict[str, Any]]:
            r = self.search_documents(q_txt, info_type=info_type, model_filter=mf, limit=lim)
            if r.get("ok") and relaxed and model_filter:
                filtered = _filter_relaxed_model(list(r.get("results") or []))
                return agg.record_subresult(
                    info_type,
                    r,
                    relaxed_override=bool(filtered),
                    model_filter=model_filter,
                    hits_override=filtered,
                )
            return agg.record_subresult(info_type, r, model_filter=model_filter)

        # 1. Wiring diagrams (SSP across ENGB + OTHER)
        wiring_diagrams = _comp_search(comp, info_type="SSP", mf=model_filter)
        if not wiring_diagrams and model_filter:
            wiring_diagrams = _comp_search(comp, info_type="SSP", relaxed=True)

        # 2. Pinouts (PIB in ENGB) — prefer the component's OWN pinout sheet first
        pib_candidates: list[dict[str, Any]] = []
        pib_seen: set[str] = set()

        def _add_pibs(hits: list[dict[str, Any]]) -> None:
            for h in hits:
                if h["doc_id"] not in pib_seen:
                    pib_seen.add(h["doc_id"])
                    pib_candidates.append(h)

        # For a control unit base ID like 'A258', searching 'A258*1B' finds A258's own master PIB directly!
        m_fts = _expand_model_filter_fts(model_filter)
        if "*" not in comp and re.match(r"^[A-Z]\d+[A-Za-z]?$", comp) and self.xml_engb_path.exists():
            pib_1b_q = f'("{comp} 1B" AND ({m_fts})) AND "PINASSIGNMENTS"' if m_fts else f'"{comp} 1B" AND "PINASSIGNMENTS"'
            hits_1b: list[dict[str, Any]] = []
            cross_1b: list[str] = []
            relaxed_1b = False
            try:
                hits_1b = self._search_db(
                    self.xml_engb_path,
                    pib_1b_q,
                    want_type="PIB",
                    limit=lim,
                    source_label=self.xml_engb_label,
                    cross_db_errors=cross_1b,
                )
                if not hits_1b and m_fts:
                    hits_1b = self._search_db(
                        self.xml_engb_path,
                        f'"{comp} 1B" AND "PINASSIGNMENTS"',
                        want_type="PIB",
                        limit=lim,
                        source_label=self.xml_engb_label,
                        cross_db_errors=cross_1b,
                    )
                    if hits_1b:
                        hits_1b = _filter_relaxed_model(hits_1b)
                        relaxed_1b = bool(hits_1b)
                warn_1b: list[str] = []
                if cross_1b:
                    warn_1b.append(
                        f"Source 'PIB' could not verify revisions against all ISTA databases: {'; '.join(cross_1b)}"
                    )
                if relaxed_1b:
                    warn_1b.append(
                        f"Source 'PIB' relaxed model_filter '{model_filter}' to find fallback matches; verify applicability."
                    )
                agg.record_direct(
                    "PIB",
                    ok=True,
                    count=len(hits_1b),
                    error="; ".join(cross_1b),
                    partial=bool(cross_1b),
                    model_filter_relaxed=relaxed_1b,
                    warnings=warn_1b or None,
                )
                if relaxed_1b or cross_1b:
                    hits_1b = [
                        _SourceAggregator.tag_record(
                            h,
                            partial=bool(cross_1b),
                            model_filter_relaxed=relaxed_1b,
                            warnings=warn_1b,
                        )
                        for h in hits_1b
                    ]
            except sqlite3.DatabaseError as db_exc:
                hits_1b = []
                agg.record_direct("PIB", ok=False, count=0, error=f"xml_engb_db: {db_exc}", partial=True)
            _add_pibs(hits_1b)
        _add_pibs(_comp_search(comp, info_type="PIB", mf=model_filter))
        if len(pib_candidates) < lim and model_filter:
            _add_pibs(_comp_search(comp, info_type="PIB", relaxed=True))
        if not pib_candidates and base_comp != comp:
            if model_filter:
                _add_pibs(_comp_search(base_comp, info_type="PIB", mf=model_filter))
            if not pib_candidates:
                _add_pibs(_comp_search(base_comp, info_type="PIB", relaxed=bool(model_filter)))

        # Rank own component PIB (title starts with comp/base_comp + model match) above cross-referencing PIBs
        mf_up = (model_filter or "").strip().upper()

        def _pib_rank(item: dict[str, Any]) -> tuple[int, int, int]:
            t_up = (item.get("title") or "").upper()
            v_up = (item.get("validity") or "").upper()
            s_up = (item.get("snippet") or "").upper()
            starts_exact = 0 if (t_up.startswith(comp + " ") or t_up == comp or t_up.startswith(base_comp + " ")) else 1
            model_hit = 0 if (not mf_up or mf_up in t_up or mf_up in v_up or mf_up in s_up) else 1
            in_title = 0 if (comp in t_up or base_comp in t_up) else 1
            return (starts_exact, model_hit, in_title)

        pib_candidates.sort(key=_pib_rank)
        excluded_pib_other_models = 0
        if model_filter:
            compatible_pibs: list[dict[str, Any]] = []
            for h in pib_candidates:
                m_st = _assess_model_validity(str(h.get("validity") or ""), str(h.get("title") or ""), model_filter)
                if m_st == "mismatch":
                    excluded_pib_other_models += 1
                    continue
                compatible_pibs.append(h)
            pinouts = compatible_pibs[:lim]
        else:
            pinouts = pib_candidates[:lim]

        # Parse pinout table across matching PIB cards (not just the first card, #273; respecting source_db, #260; excluding mismatched models, #262)
        parsed_pinout: list[dict[str, Any]] = []
        parsed_pinout_total = 0
        parsed_pinout_truncated = False
        parsed_pinout_doc_id = ""
        suggested_connectors: list[str] = []
        exact_connector_found: bool | None = None
        pin_cap = max(1, min(int(max_pinout_rows), 200))

        def _pin_matches_model(pin_row: dict[str, Any], card_title: str) -> bool:
            if not model_filter:
                return True
            if _assess_model_validity(str(pin_row.get("validity") or ""), card_title, model_filter) == "mismatch":
                return False
            for pv in pin_row.get("_parent_validities") or ():
                if _assess_model_validity(str(pv), card_title, model_filter) == "mismatch":
                    return False
            return True

        def _strip_pin_internal(pin_row: dict[str, Any]) -> dict[str, Any]:
            return {k: v for k, v in pin_row.items() if not k.startswith("_")}

        if pinouts:
            if "*" in comp:
                all_suggested: set[str] = set()
                matched_pins: list[dict[str, Any]] = []
                scan_limit = max(6, lim)

                def _scan_pib_cards_for_exact(cards: list[dict[str, Any]]) -> bool:
                    nonlocal matched_pins, exact_connector_found
                    for card in cards[: min(len(cards), scan_limit)]:
                        c_xml, _ = self._fetch_raw_document(card["doc_id"], source_db=str(card.get("source_db") or ""))
                        if not c_xml:
                            continue
                        c_pins = [p for p in parse_pinout_table(c_xml) if _pin_matches_model(p, str(card.get("title") or ""))]
                        filtered = [_strip_pin_internal(p) for p in c_pins if (p.get("connector") or "").upper() == comp]
                        if filtered:
                            matched_pins = filtered
                            exact_connector_found = True
                            return True
                        for p in c_pins:
                            if p.get("connector"):
                                all_suggested.add(str(p.get("connector") or "").upper())
                    return False

                found_exact = _scan_pib_cards_for_exact(pinouts)
                # #746: If exact connector cards yielded 0 matching pins, fall back to base component ID cards
                if not found_exact and base_comp != comp:
                    seen_pib_ids = {str(c.get("doc_id") or "") for c in pinouts}
                    fb_raw = _comp_search(base_comp, info_type="PIB", mf=model_filter)
                    if not fb_raw and model_filter:
                        fb_raw = _comp_search(base_comp, info_type="PIB", relaxed=True)
                    fb_pibs = [c for c in fb_raw if str(c.get("doc_id") or "") not in seen_pib_ids]
                    if fb_pibs:
                        found_exact = _scan_pib_cards_for_exact(fb_pibs)
                if not matched_pins:
                    exact_connector_found = False
                    eff_pins = []
                    suggested_connectors = sorted(all_suggested)
                else:
                    eff_pins = matched_pins
                parsed_pinout_total = len(eff_pins)
                parsed_pinout = eff_pins[:pin_cap]
                parsed_pinout_truncated = (parsed_pinout_total > len(parsed_pinout)) or (not found_exact and len(pinouts) > scan_limit)
            else:
                # #747: Iterate across candidate PIB cards until one yields readable XML/pins (not just pinouts[0])
                for card in pinouts[: min(len(pinouts), max(6, lim))]:
                    top_xml, _ = self._fetch_raw_document(card["doc_id"], source_db=str(card.get("source_db") or ""))
                    if not top_xml:
                        continue
                    eff_pins = [
                        _strip_pin_internal(p)
                        for p in parse_pinout_table(top_xml)
                        if _pin_matches_model(p, str(card.get("title") or ""))
                    ]
                    if eff_pins:
                        parsed_pinout_total = len(eff_pins)
                        parsed_pinout = eff_pins[:pin_cap]
                        parsed_pinout_truncated = parsed_pinout_total > len(parsed_pinout)
                        parsed_pinout_doc_id = str(card.get("doc_id") or "")
                        break

        # 3. Installation locations (EBO across ENGB + OTHER)
        locations = _comp_search(comp, info_type="EBO", mf=model_filter)
        if not locations and base_comp != comp:
            if model_filter:
                locations = _comp_search(base_comp, info_type="EBO", mf=model_filter)
            if not locations:
                locations = _comp_search(base_comp, info_type="EBO", relaxed=bool(model_filter))

        # 4. Connector views (CON / PLUGIMAGE across ENGB + OTHER)
        connector_views = _comp_search(comp, info_type="CON", mf=model_filter)
        if not connector_views and base_comp != comp:
            if model_filter:
                connector_views = _comp_search(base_comp, info_type="CON", mf=model_filter)
            if not connector_views:
                connector_views = _comp_search(base_comp, info_type="CON", relaxed=bool(model_filter))

        # 5. Functional descriptions (FUB in ENGB)
        functional_descriptions = _comp_search(comp, info_type="FUB", mf=model_filter)
        if not functional_descriptions and model_filter:
            functional_descriptions = _comp_search(comp, info_type="FUB", relaxed=True)
        if not functional_descriptions and pinouts:
            # Discover English component name from top PIB title (e.g. 'A258 Body Domain Controller' -> 'Body Domain Controller')
            top_title = pinouts[0].get("title") or ""
            eng_name = re.sub(rf"^{re.escape(base_comp)}\b\s*", "", top_title, flags=re.IGNORECASE).strip()
            if len(eng_name) >= 4:
                functional_descriptions = _comp_search(eng_name, info_type="FUB", mf=model_filter)
                if not functional_descriptions and model_filter:
                    functional_descriptions = _comp_search(eng_name, info_type="FUB", relaxed=True)

        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": agg.first_error("All component lookup sources failed"),
                    "component_id": comp,
                    "model_filter": model_filter,
                }
            )

        out_comp: dict[str, Any] = {
            "ok": True,
            "component_id": comp,
            "model_filter": model_filter,
            "wiring_diagrams": _compact_hits(wiring_diagrams),
            "pinouts": _compact_hits(pinouts),
            "locations": _compact_hits(locations),
            "connector_views": _compact_hits(connector_views),
            "functional_descriptions": _compact_hits(functional_descriptions),
            "parsed_pinout": parsed_pinout,
            "parsed_pinout_total": parsed_pinout_total,
            "parsed_pinout_truncated": parsed_pinout_truncated,
        }
        if exact_connector_found is not None:
            out_comp["exact_connector_found"] = exact_connector_found
        if excluded_pib_other_models:
            out_comp["excluded_other_models_count"] = excluded_pib_other_models
        if suggested_connectors:
            out_comp["suggested_connectors"] = suggested_connectors
        if parsed_pinout_truncated and "*" not in comp:
            connectors = sorted({str(p.get("connector") or "") for p in parsed_pinout if p.get("connector")})
            hint_doc_id = parsed_pinout_doc_id or (pinouts[0]["doc_id"] if pinouts else "")
            out_comp["pinout_hint"] = (
                f"Showing {len(parsed_pinout)} of {parsed_pinout_total} pins. "
                f"Pass an exact connector ID (e.g. '{comp}*1B') or call ista_get_document(doc_id='{hint_doc_id}') for full details."
            )
            if connectors:
                out_comp["connectors_preview"] = connectors[:12]
        return agg.apply_summary(out_comp)

    def inspect_svg_diagram(
        self,
        doc_id: str,
        highlight_ids: list[str] | None = None,
        export_highlighted: bool = True,
        source_db: str = "",
    ) -> dict[str, Any]:
        """Inspects a BMW SVG wiring diagram and optionally exports a highlighted SVG."""
        doc_id_clean = str(doc_id or "").strip()
        if not doc_id_clean:
            return {"ok": False, "error": "doc_id is required"}
        missing_err = self._missing_xml_dbs_error(doc_id=doc_id_clean)
        if missing_err is not None:
            return missing_err

        self._local.last_fetch_errors = []
        xml_text, resolved_source_db = self._fetch_raw_document(doc_id_clean, source_db=source_db)
        fetch_errs = list(getattr(self._local, "last_fetch_errors", None) or [])
        if not xml_text:
            if fetch_errs:
                return {
                    "ok": False,
                    "error": f"ISTA SQLite database read failed while loading SVG '{doc_id_clean}': {'; '.join(fetch_errs)}",
                    "db_errors": fetch_errs,
                }
            return {"ok": False, "error": f"SVG document '{doc_id_clean}' not found in ISTA XML databases."}
        return inspect_svg_xml(
            xml_text,
            doc_id=doc_id_clean,
            source_db=resolved_source_db,
            exports_dir=self.cfg.paths.exports_dir,
            highlight_ids=highlight_ids,
            export_highlighted=export_highlighted,
        )

    def search_torques(
        self,
        query: str,
        model_filter: str = "",
        limit: int = 15,
    ) -> dict[str, Any]:
        """Searches <TIGHTENINGTORQUES> and Tightening_Mod repair docs and parses structured torque specs."""
        q_fts = _fts_sanitize(query)
        if not q_fts:
            return {"ok": False, "error": "Empty torque search query"}

        lim = max(1, min(int(limit), 30))
        missing_err = self._missing_xml_dbs_error(
            query=query,
            model_filter=model_filter,
            count=0,
            torques=[],
        )
        if missing_err is not None:
            return missing_err
        agg = _SourceAggregator()
        search_res = self.search_documents(query, info_type="AZD", model_filter=model_filter, limit=lim)
        docs = agg.record_subresult("AZD", search_res, model_filter=model_filter)
        if not docs and model_filter:
            fb_res = self.search_documents(query, info_type="AZD", limit=lim)
            docs = agg.record_subresult("AZD", fb_res, relaxed_override=True, model_filter=model_filter)

        # Also check standalone <TIGHTENINGTORQUES> tables (fast ~0.01s) if not already at top
        m_fts = _expand_model_filter_fts(model_filter)
        if self.xml_engb_path.exists() and q_fts and not any(d.get("doc_type") == "AZD" for d in docs[:3]):
            tt_q = f'(({q_fts}) AND ({m_fts})) AND "TIGHTENINGTORQUES"' if m_fts else f'({q_fts}) AND "TIGHTENINGTORQUES"'
            tt_cross_errs: list[str] = []
            try:
                tt_hits = self._search_db(
                    self.xml_engb_path,
                    tt_q,
                    want_type="AZD",
                    limit=4,
                    source_label=self.xml_engb_label,
                    cross_db_errors=tt_cross_errs,
                )
                tt_warn = (
                    [f"Source 'TIGHTENINGTORQUES' could not verify revisions against all ISTA databases: {'; '.join(tt_cross_errs)}"]
                    if tt_cross_errs
                    else None
                )
                agg.record_direct(
                    "TIGHTENINGTORQUES",
                    ok=True,
                    count=len(tt_hits),
                    error="; ".join(tt_cross_errs),
                    partial=bool(tt_cross_errs),
                    warnings=tt_warn,
                )
                if tt_cross_errs:
                    tt_hits = [_SourceAggregator.tag_record(h, partial=True, warnings=tt_warn) for h in tt_hits]
            except sqlite3.DatabaseError as db_exc:
                tt_hits = []
                agg.record_direct("TIGHTENINGTORQUES", ok=False, count=0, error=f"xml_engb_db: {db_exc}", partial=True)
            if tt_hits:
                seen_ids = {d["doc_id"] for d in docs}
                docs = [h for h in tt_hits if h["doc_id"] not in seen_ids] + docs
                docs = docs[:lim]
        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": agg.first_error("All torque searches failed"),
                    "query": query,
                    "model_filter": model_filter,
                    "count": 0,
                    "torques": [],
                    "documents": [],
                }
            )

        q_tokens = re.findall(r"[\w-]+", query, flags=re.UNICODE)
        m_tokens = re.findall(r"[\w-]+", model_filter, flags=re.UNICODE)
        for mt in list(m_tokens):
            for fam in _CHASSIS_ENGINE_FAMILIES.get(mt.upper(), []):
                if fam not in m_tokens:
                    m_tokens.append(fam)

        all_torques: list[dict[str, Any]] = []
        excluded_other_models: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str, str, str, str, bool]] = set()

        # Parse top matching documents (cap at 6 docs to guarantee < 2s latency), preserving source_db (#260)
        for doc in docs[: min(lim, 6)]:
            xml_text, _ = self._fetch_raw_document(doc["doc_id"], source_db=str(doc.get("source_db") or ""))
            if not xml_text:
                continue
            doc_hdr = _doc_header_slice(xml_text)
            full_doc_val = (
                _tag_text(doc_hdr, "VALIDITY")
                or _tag_text(doc_hdr, "VALIDITYINFO")
                or _extract_validity_attr(doc_hdr, collapse_ws=True)
                or str(doc.get("validity") or "")
            )
            doc_m_status = (
                _assess_model_validity(full_doc_val, str(doc.get("title") or ""), model_filter)
                if model_filter and full_doc_val
                else "unverified"
            )
            parsed = _extract_torques_from_xml(
                xml_text,
                doc["doc_id"],
                doc.get("title") or "",
                q_tokens,
                m_tokens,
            )
            for t in parsed:
                if doc.get("source_db"):
                    t["source_db"] = doc["source_db"]
                if doc.get("model_filter_relaxed"):
                    t["model_filter_relaxed"] = True
                if doc.get("partial"):
                    t["partial"] = True
                if doc.get("warnings"):
                    t["warnings"] = list(doc["warnings"])
                # Check BOTH document-level and row-level untruncated validity BEFORE deduplication (#261)
                if model_filter:
                    row_val = str(t.get("_full_validity") or t.get("validity") or "")
                    row_m_status = (
                        _assess_model_validity(row_val, str(t.get("doc_title") or ""), model_filter)
                        if row_val
                        else "unverified"
                    )
                    if row_m_status == "mismatch" or doc_m_status == "mismatch":
                        m_status = "mismatch"
                    elif row_m_status == "match":
                        m_status = "match"
                    elif not row_val:
                        m_status = (
                            "match"
                            if doc_m_status == "match"
                            else _assess_model_validity(full_doc_val, str(t.get("doc_title") or ""), model_filter)
                        )
                    else:
                        m_status = "unverified"
                    t["model_match"] = m_status
                    if m_status == "mismatch":
                        excluded_other_models.append({k: v for k, v in t.items() if not k.startswith("_")})
                        continue
                key = (
                    t["component"].lower(),
                    t["bolt_thread"].lower(),
                    "|".join(t["torque_values"]).lower(),
                    str(t.get("validity") or "").lower(),
                    str(t.get("notes") or "").lower(),
                    bool(t.get("replace_bolt")),
                )
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                all_torques.append(t)

        # Rank best-matching torque rows first, then strip internal keys
        all_torques.sort(key=lambda x: (1 if x.get("model_match") == "match" else 0, x.get("_score", 0)), reverse=True)
        final_torques: list[dict[str, Any]] = []
        for t in all_torques[: lim * 2]:
            row = {k: v for k, v in t.items() if not k.startswith("_")}
            final_torques.append(row)

        out_tq: dict[str, Any] = {
            "ok": True,
            "query": query,
            "model_filter": model_filter,
            "count": len(final_torques),
            "torques": final_torques,
            "documents": docs,
        }
        if excluded_other_models:
            out_tq["excluded_other_models_count"] = len(excluded_other_models)
        return agg.apply_summary(out_tq)

    def search_fluids_and_specs(
        self,
        query: str,
        model_filter: str = "",
        limit: int = 15,
    ) -> dict[str, Any]:
        """Searches BMW operating fluids (SBS/SI-ENCLOSURE/SERVICEDOCUMENT) and technical data (TD/TD_OVERVIEW)."""
        q_fts = _fts_sanitize(query)
        if not q_fts:
            return {"ok": False, "error": "Empty fluids/specs search query"}

        lim = max(1, min(int(limit), 30))
        q_tokens = re.findall(r"[\w-]+", query, flags=re.UNICODE)
        missing_err = self._missing_xml_dbs_error(
            query=query,
            model_filter=model_filter,
            count=0,
            specs=[],
        )
        if missing_err is not None:
            return missing_err
        m_tokens = re.findall(r"[\w-]+", model_filter, flags=re.UNICODE)
        explicit_engines = [e.upper() for e in _ENGINE_CODE_RE.findall(model_filter or "")]
        engine_fams: list[str] = []
        if explicit_engines:
            engine_fams = list(dict.fromkeys(explicit_engines))
        else:
            for mt in list(m_tokens):
                mt_norm = _norm_chassis_code(mt.upper())
                for fam in _CHASSIS_ENGINE_FAMILIES.get(mt_norm, []):
                    if fam not in engine_fams:
                        engine_fams.append(fam)
        m_tokens.extend(engine_fams)

        merged_docs: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        def _add_docs(items: list[dict[str, Any]]) -> None:
            for it in items:
                if it["doc_id"] not in seen_ids:
                    seen_ids.add(it["doc_id"])
                    merged_docs.append(it)

        m_fts = _expand_model_filter_fts(model_filter)

        agg = _SourceAggregator()

        def _safe_search_source(source_name: str, fts_query: str, *, q_lim: int) -> list[dict[str, Any]]:
            out_rows: list[dict[str, Any]] = []
            src_errs: list[str] = []
            src_any_ok = False
            for lbl, dbp in ((self.xml_engb_label, self.xml_engb_path), ("xmlvalueprimitive_OTHER", self.xml_other_path)):
                if not dbp.exists():
                    continue
                cross_errs: list[str] = []
                try:
                    rows = self._search_db(
                        dbp,
                        fts_query,
                        limit=q_lim,
                        source_label=lbl,
                        cross_db_errors=cross_errs,
                    )
                    src_any_ok = True
                    for ce in cross_errs:
                        if ce not in src_errs:
                            src_errs.append(ce)
                    out_rows.extend(rows)
                    if len(out_rows) >= q_lim:
                        break
                except sqlite3.DatabaseError as db_exc:
                    err_s = f"{lbl}: {db_exc}"
                    if err_s not in src_errs:
                        src_errs.append(err_s)
            sliced = out_rows[:q_lim]
            err_joined = "; ".join(src_errs)
            partial_src = bool(src_errs)
            warn_src = (
                [f"Source '{source_name}' returned partial results: {err_joined}"]
                if (src_any_ok and partial_src)
                else None
            )
            agg.record_direct(
                source_name,
                ok=src_any_ok,
                count=len(sliced),
                error=err_joined,
                partial=partial_src,
                warnings=warn_src,
            )
            if src_any_ok and partial_src:
                return [_SourceAggregator.tag_record(h, partial=True, warnings=warn_src) for h in sliced]
            return sliced

        # 1. Engine-indexed BMW master fluid bulletins (only rewrite to engine oil Longlife when NOT asking for drivetrain/brake/coolant fluids!)
        q_low = query.lower()
        non_engine_oil_kw = (
            "transmission", "atf", "gear", "diff", "axle", "transfer", "haldex", "brake", "steering", "hydraulic", "coolant", "refrigerant",
            "getriebe", "kühlmittel", "bremsflüssigkeit", "achsgetriebe", "verteilergetriebe",
            "skrzyn", "przekładn", "przekladn", "dyfer", "mostu", "hamulc", "chłodnic", "chlodnic", "wspomagan",
            "boîte", "boite", "pont", "différentiel", "differentiel", "transfert", "frein", "refroidissement",
        )
        is_engine_oil_query = bool(
            re.search(r"\b(?:oil|öl|olej|huile|motorenöl|motoröl|motorenoel|motoroel)\b", q_low)
        ) and not any(k in q_low for k in non_engine_oil_kw)
        if engine_fams:
            eng_clause = " OR ".join(f'"{e}"' for e in engine_fams)
            q_enc = '("Longlife" OR "engine oils" OR "engine oil" OR "Motorenöle" OR "Motoröl")' if is_engine_oil_query else f"({q_fts})"
            enc_fts = f'({q_enc} AND ({eng_clause})) AND "SI-ENCLOSURE"'
            _add_docs(_safe_search_source("SI-ENCLOSURE", enc_fts, q_lim=min(lim, 4)))
            si_fts = f'(({q_fts}) AND ({eng_clause})) AND ("SERVICEDOCUMENT" OR "TECHNICALDATA")'
            _add_docs(_safe_search_source("SERVICEDOCUMENT", si_fts, q_lim=min(lim, 4)))

        # 2. Operating fluids / SBS with model filter
        sbs_res = self.search_documents(query, info_type="SBS", model_filter=model_filter, limit=min(lim, 8))
        _add_docs(agg.record_subresult("SBS", sbs_res, model_filter=model_filter))

        # 3. Technical data (TD / TD_OVERVIEW / TD_GENERAL) with model filter
        td_clause = '("TECHNICALDATA" OR "TECHNISCHEDATEN" OR "TD_OVERVIEW" OR "TD_GENERAL")'
        td_fts = f"(({q_fts}) AND ({m_fts})) AND {td_clause}" if m_fts else f"({q_fts}) AND {td_clause}"
        _add_docs(_safe_search_source("TD", td_fts, q_lim=min(lim, 8)))

        if not engine_fams and len(merged_docs) < lim:
            si_fts = (
                f'(({q_fts}) AND ({m_fts})) AND ("SI-ENCLOSURE" OR "SERVICEDOCUMENT")'
                if m_fts
                else f'({q_fts}) AND ("SI-ENCLOSURE" OR "SERVICEDOCUMENT")'
            )
            _add_docs(_safe_search_source("SI-ENCLOSURE", si_fts, q_lim=min(lim, 6)))
        if agg.all_failed:
            return agg.apply_summary(
                {
                    "ok": False,
                    "error": agg.first_error("All fluids/specs searches failed"),
                    "query": query,
                    "model_filter": model_filter,
                    "count": 0,
                    "specs": [],
                    "documents": [],
                }
            )

        # Prioritize SI-ENCLOSURE / SIT and TD docs ahead of generic REP docs
        def _doc_priority(d: dict[str, Any]) -> int:
            dt = d.get("doc_type") or ""
            title_l = (d.get("title") or "").lower()
            if dt == "SIT" and ("enclosure" in title_l or "oil" in title_l or "fluid" in title_l or "longlife" in title_l):
                return 0
            if dt == "TD":
                return 1
            if dt == "SIT":
                return 2
            if dt == "INTRO":
                return 3
            return 4

        merged_docs.sort(key=_doc_priority)

        all_specs: list[dict[str, Any]] = []
        excluded_other_models: list[dict[str, Any]] = []
        # Parse top 6 highest-priority docs to keep total latency < 1.5s, preserving source_db (#260)
        for doc in merged_docs[: min(lim, 6)]:
            xml_text, _ = self._fetch_raw_document(doc["doc_id"], source_db=str(doc.get("source_db") or ""))
            if not xml_text:
                continue
            doc_hdr = _doc_header_slice(xml_text)
            full_doc_val = (
                _tag_text(doc_hdr, "VALIDITY")
                or _tag_text(doc_hdr, "VALIDITYINFO")
                or _extract_validity_attr(doc_hdr, collapse_ws=True)
                or str(doc.get("validity") or "")
            )
            doc_m_status = (
                _assess_model_validity(full_doc_val, str(doc.get("title") or ""), model_filter)
                if model_filter and full_doc_val
                else "unverified"
            )
            parsed = _extract_fluid_specs_from_xml(
                xml_text,
                doc["doc_id"],
                doc.get("doc_type") or "",
                doc.get("title") or "",
                q_tokens,
                m_tokens,
            )
            for sp in parsed:
                if doc.get("model_filter_relaxed"):
                    sp["model_filter_relaxed"] = True
                if doc.get("partial"):
                    sp["partial"] = True
                if doc.get("warnings"):
                    sp["warnings"] = list(doc["warnings"])
                if model_filter:
                    row_val = str(sp.get("_full_validity") or sp.get("validity") or "")
                    row_m_status = (
                        _assess_model_validity(row_val, str(sp.get("doc_title") or ""), model_filter)
                        if row_val
                        else "unverified"
                    )
                    if row_m_status == "mismatch" or doc_m_status == "mismatch":
                        m_status = "mismatch"
                    elif row_m_status == "match":
                        m_status = "match"
                    elif not row_val:
                        m_status = (
                            "match"
                            if doc_m_status == "match"
                            else _assess_model_validity(full_doc_val, str(sp.get("doc_title") or ""), model_filter)
                        )
                    else:
                        m_status = "unverified"
                    sp["model_match"] = m_status
                    if m_status == "mismatch":
                        excluded_other_models.append({k: v for k, v in sp.items() if not k.startswith("_")})
                        continue
                all_specs.append(sp)

        all_specs.sort(key=lambda x: (1 if x.get("model_match") == "match" else 0, x.get("_score", 0)), reverse=True)
        final_specs = [{k: v for k, v in s.items() if not k.startswith("_")} for s in all_specs[: lim * 2]]

        out_fl: dict[str, Any] = {
            "ok": True,
            "query": query,
            "model_filter": model_filter,
            "engine_hints": engine_fams,
            "count": len(final_specs),
            "specs": final_specs,
            "documents": merged_docs[:lim],
        }
        if excluded_other_models:
            out_fl["excluded_other_models_count"] = len(excluded_other_models)
        return agg.apply_summary(out_fl)

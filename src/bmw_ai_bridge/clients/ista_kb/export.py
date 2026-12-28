from __future__ import annotations

import base64
import binascii
import re
import xml.etree.ElementTree as ET
from typing import TYPE_CHECKING, Any

from ...file_io import atomic_write_bytes, atomic_write_text
from .parsers import parse_pinout_table
from .svg import inspect_svg_xml, sanitize_svg_bytes, sanitize_svg_xml
from .xml_decode import (
    _extract_assets,
    _extract_doc_meta,
    _strip_xml_readable,
    _unique_doc_slug,
    normalize_xml_utf8_declaration,
)

if TYPE_CHECKING:
    from .service import IstaKnowledgeBase

_MAX_TOTAL_MEDIA_BYTES = 128 * 1024 * 1024  # 128 MiB aggregate cap per call across all exported streams/assets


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


def export_document_payload(
    kb: IstaKnowledgeBase,
    doc_id: str,
    *,
    source_db: str = "",
    export_raw: bool = True,
    export_streams: bool = False,
    export_media: bool = False,
    max_media: int = 12,
    max_chars: int = 12000,
) -> dict[str, Any]:
    """Loads an ISTA XML/SVG document, exports raw XML/SVG and referenced/embedded media, and returns the payload."""
    doc_id_clean = str(doc_id or "").strip()
    if not doc_id_clean:
        return {"ok": False, "error": "doc_id is required"}
    missing_err = kb._missing_xml_dbs_error(doc_id=doc_id_clean)
    if missing_err is not None:
        return missing_err

    xml_text, resolved_source_db, _doc_rev, fetch_errs = kb._fetch_raw_document_with_meta(
        doc_id_clean, source_db=source_db
    )
    if not xml_text:
        err_code = str(getattr(kb._local, "last_fetch_error_code", "") or "")
        err_detail = str(getattr(kb._local, "last_fetch_error_detail", "") or "")
        if err_code in ("corrupt_compression", "decompression_limit_exceeded"):
            return {
                "ok": False,
                "doc_id": doc_id_clean,
                "source_db": resolved_source_db,
                "error_code": err_code,
                "error": err_detail or f"Failed to decode document '{doc_id_clean}': {err_code}",
                "db_errors": fetch_errs,
            }
        if fetch_errs:
            return {
                "ok": False,
                "doc_id": doc_id_clean,
                "error_code": "db_error",
                "error": f"ISTA SQLite database read failed while loading '{doc_id}': {'; '.join(fetch_errs)}",
                "db_errors": fetch_errs,
            }
        return {
            "ok": False,
            "doc_id": doc_id_clean,
            "error_code": "not_found",
            "error": f"Document ID '{doc_id}' not found in ISTA XML databases.",
        }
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
        out_p = kb.cfg.paths.exports_dir / f"ista_{meta['doc_type'].lower()}_{safe_id}{ext}"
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
            raw_to_write = normalize_xml_utf8_declaration(xml_text)
        atomic_write_text(out_p, raw_to_write, encoding="utf-8")
        exported_path = str(out_p)

    do_media = bool(export_streams or export_media)
    media_cap = max(1, min(int(max_media), 40))
    max_total_media_bytes = _MAX_TOTAL_MEDIA_BYTES
    total_exported_bytes = 0
    media_budget_exceeded = False
    exported_streams: list[dict[str, Any]] = []
    exported_media: list[dict[str, Any]] = []
    media_errors: list[dict[str, Any]] = []
    stream_db_errors: list[str] = []

    if do_media:
        media_dir = kb.cfg.paths.exports_dir / f"doc_media_{safe_id}"
        # 1. Referenced numeric stream IDs: count media_cap against SUCCESSFUL exports (not missing/failed streams, #81, #406)
        for sid in stream_refs[: max(media_cap * 3, 20)]:
            if len(exported_media) >= media_cap:
                break
            rem_budget = max_total_media_bytes - total_exported_bytes
            if rem_budget <= 0:
                media_budget_exceeded = True
                break
            sres = kb.export_stream_asset(sid, out_dir=media_dir, max_bytes=rem_budget)
            for s_err in sres.get("stream_db_errors") or ():
                if s_err not in stream_db_errors:
                    stream_db_errors.append(str(s_err))
            if sres.get("ok"):
                sz = int(sres.get("size_bytes") or 0)
                total_exported_bytes += sz
                exported_streams.append(sres)
                m_entry: dict[str, Any] = {
                    "kind": "stream",
                    "ref": str(sid),
                    "extension": sres["extension"],
                    "size_bytes": sz,
                    "path": sres["path"],
                }
                if sres.get("partial") or sres.get("stream_db_errors"):
                    m_entry["partial"] = True
                    m_entry["latest_revision_verified"] = False
                    if sres.get("stream_db_errors"):
                        m_entry["stream_db_errors"] = list(sres["stream_db_errors"])
                exported_media.append(m_entry)
            elif sres.get("budget_exceeded"):
                media_budget_exceeded = True
                media_errors.append(
                    {
                        "media_id": str(sid),
                        "ref": str(sid),
                        "reason": "size_limit_exceeded",
                        "error": str(sres.get("error") or "media budget exceeded"),
                    }
                )
                break
            else:
                media_errors.append(
                    {
                        "media_id": str(sid),
                        "ref": str(sid),
                        "reason": "stream_export_error",
                        "error": str(sres.get("error") or "export failed"),
                    }
                )

        # 2. Inline embedded <svg>...</svg> technical illustrations inside non-SVG XML documents
        if (not media_budget_exceeded) and len(exported_media) < media_cap and (not is_svg_doc) and "<svg" in xml_text.lower():
            for idx, m_svg in enumerate(
                re.finditer(r"<svg\b(?:[^>/]|/(?!>))*>.*?</svg>", xml_text, re.IGNORECASE | re.DOTALL),
                start=1,
            ):
                if len(exported_media) >= media_cap:
                    break
                media_id = f"inline_svg_{idx}"
                svg_body = m_svg.group(0)
                try:
                    svg_clean = sanitize_svg_xml(svg_body)
                except (ET.ParseError, ValueError) as exc:
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "svg_sanitization_error",
                            "error": f"SVG sanitization failed: {exc}",
                        }
                    )
                    continue
                sz = len(svg_clean.encode("utf-8"))
                if total_exported_bytes + sz > max_total_media_bytes:
                    media_budget_exceeded = True
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "size_limit_exceeded",
                            "error": f"Inline SVG ({sz} bytes) exceeds remaining media budget ({max_total_media_bytes - total_exported_bytes} bytes).",
                        }
                    )
                    break
                svg_p = media_dir / f"inline_{idx}.svg"
                try:
                    atomic_write_text(svg_p, svg_clean, encoding="utf-8")
                except OSError as exc:
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "write_error",
                            "error": str(exc),
                        }
                    )
                    continue
                total_exported_bytes += sz
                exported_media.append(
                    {
                        "kind": "inline_svg",
                        "ref": media_id,
                        "extension": ".svg",
                        "size_bytes": sz,
                        "path": str(svg_p),
                    }
                )

        # 3. Embedded data:image/*;base64,... URIs (if present in REP/FUB/SIT HTML fragments) (#52)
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
                media_id = f"embedded_{idx}"
                fmt = m_b64.group(1).lower()
                ext_b = ".svg" if "svg" in fmt else (".jpg" if fmt == "jpeg" else f".{fmt}")
                try:
                    raw_img = base64.b64decode(re.sub(r"\s+", "", m_b64.group(2)), validate=True)
                except (binascii.Error, ValueError) as exc:
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "base64_decode_error",
                            "error": str(exc),
                        }
                    )
                    continue
                if not raw_img:
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "empty_payload",
                            "error": "Decoded embedded base64 image is empty.",
                        }
                    )
                    continue
                if ext_b == ".svg":
                    try:
                        raw_img = sanitize_svg_bytes(raw_img)
                    except (ET.ParseError, ValueError) as exc:
                        media_errors.append(
                            {
                                "media_id": media_id,
                                "ref": media_id,
                                "reason": "svg_sanitization_error",
                                "error": f"SVG sanitization failed: {exc}",
                            }
                        )
                        continue
                if total_exported_bytes + len(raw_img) > max_total_media_bytes:
                    media_budget_exceeded = True
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "size_limit_exceeded",
                            "error": f"Embedded image ({len(raw_img)} bytes) exceeds remaining media budget ({max_total_media_bytes - total_exported_bytes} bytes).",
                        }
                    )
                    break
                img_p = media_dir / f"embedded_{idx}{ext_b}"
                try:
                    atomic_write_bytes(img_p, raw_img)
                except OSError as exc:
                    media_errors.append(
                        {
                            "media_id": media_id,
                            "ref": media_id,
                            "reason": "write_error",
                            "error": str(exc),
                        }
                    )
                    continue
                total_exported_bytes += len(raw_img)
                exported_media.append(
                    {
                        "kind": "embedded_base64",
                        "ref": media_id,
                        "extension": ext_b,
                        "size_bytes": len(raw_img),
                        "path": str(img_p),
                    }
                )

        # 4. If the document itself is an SVG wiring/component diagram and export_raw was False, export it once as media
        if (not media_budget_exceeded) and len(exported_media) < media_cap and is_svg_doc and not exported_path:
            try:
                svg_doc_clean = sanitize_svg_xml(xml_text)
            except (ET.ParseError, ValueError) as exc:
                media_errors.append(
                    {
                        "media_id": doc_id_clean,
                        "ref": doc_id_clean,
                        "reason": "svg_sanitization_error",
                        "error": f"SVG sanitization failed: {exc}",
                    }
                )
                svg_doc_clean = ""
            if svg_doc_clean:
                sz = len(svg_doc_clean.encode("utf-8"))
                if total_exported_bytes + sz <= max_total_media_bytes:
                    svg_p = media_dir / f"diagram_{safe_id}.svg"
                    try:
                        atomic_write_text(svg_p, svg_doc_clean, encoding="utf-8")
                    except OSError as exc:
                        media_errors.append(
                            {
                                "media_id": doc_id_clean,
                                "ref": doc_id_clean,
                                "reason": "write_error",
                                "error": str(exc),
                            }
                        )
                    else:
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
                    media_errors.append(
                        {
                            "media_id": doc_id_clean,
                            "ref": doc_id_clean,
                            "reason": "size_limit_exceeded",
                            "error": f"Document SVG ({sz} bytes) exceeds remaining media budget ({max_total_media_bytes - total_exported_bytes} bytes).",
                        }
                    )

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

    out_warnings: list[str] = []
    if fetch_errs:
        out["partial"] = True
        out["db_errors"] = fetch_errs
        out_warnings.append(
            f"Could not verify newer revisions/deletions in all ISTA databases: {'; '.join(fetch_errs)}"
        )
    if stream_db_errors:
        out["partial"] = True
        out["latest_revision_verified"] = False
        out["stream_db_errors"] = stream_db_errors
        out_warnings.append(
            f"Could not verify newer revisions/deletions in all stream databases: {'; '.join(stream_db_errors)}"
        )
    if media_errors or media_budget_exceeded:
        out["partial"] = True
        out_warnings.append(
            f"Document media export completed partially ({len(media_errors)} error(s)"
            + (", media budget exceeded" if media_budget_exceeded else "")
            + ")."
        )
    if out_warnings:
        out["warnings"] = out_warnings
    return out


def inspect_svg_diagram_payload(
    kb: IstaKnowledgeBase,
    doc_id: str,
    *,
    highlight_ids: list[str] | None = None,
    export_highlighted: bool = True,
    source_db: str = "",
) -> dict[str, Any]:
    """Inspects a BMW SVG wiring diagram and optionally exports a highlighted SVG."""
    doc_id_clean = str(doc_id or "").strip()
    if not doc_id_clean:
        return {"ok": False, "error": "doc_id is required"}
    missing_err = kb._missing_xml_dbs_error(doc_id=doc_id_clean)
    if missing_err is not None:
        return missing_err

    xml_text, resolved_source_db, _svg_rev, fetch_errs = kb._fetch_raw_document_with_meta(
        doc_id_clean, source_db=source_db
    )
    if not xml_text:
        err_code = str(getattr(kb._local, "last_fetch_error_code", "") or "")
        err_detail = str(getattr(kb._local, "last_fetch_error_detail", "") or "")
        if err_code in ("corrupt_compression", "decompression_limit_exceeded"):
            return {
                "ok": False,
                "doc_id": doc_id_clean,
                "source_db": resolved_source_db,
                "error_code": err_code,
                "error": err_detail or f"Failed to decode SVG document '{doc_id_clean}': {err_code}",
                "db_errors": fetch_errs,
            }
        if fetch_errs:
            return {
                "ok": False,
                "doc_id": doc_id_clean,
                "error_code": "db_error",
                "error": f"ISTA SQLite database read failed while loading SVG '{doc_id_clean}': {'; '.join(fetch_errs)}",
                "db_errors": fetch_errs,
            }
        return {
            "ok": False,
            "doc_id": doc_id_clean,
            "error_code": "not_found",
            "error": f"SVG document '{doc_id_clean}' not found in ISTA XML databases.",
        }
    svg_res = inspect_svg_xml(
        xml_text,
        doc_id=doc_id_clean,
        source_db=resolved_source_db,
        exports_dir=kb.cfg.paths.exports_dir,
        highlight_ids=highlight_ids,
        export_highlighted=export_highlighted,
    )
    if fetch_errs and isinstance(svg_res, dict):
        svg_res["partial"] = True
        svg_res["db_errors"] = list(fetch_errs)
        svg_res.setdefault("warnings", []).append(
            f"Could not verify newer revisions/deletions in all ISTA databases: {'; '.join(fetch_errs)}"
        )
    return svg_res

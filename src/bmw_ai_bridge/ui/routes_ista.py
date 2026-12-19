from __future__ import annotations

import asyncio
import mimetypes
from typing import TYPE_CHECKING, Any

from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route

from ..clients.ista_kb.parsers import parse_fault_hex_query
from ..config import BridgeConfig
from .helpers import (
    _ALLOWED_MEDIA_EXTS,
    _parse_int_qp,
    _rel_media_url,
    _safe_resolve_under,
    _sanitize_json_strict,
)

if TYPE_CHECKING:
    from ..clients.ista_kb import IstaKnowledgeBase
    from ..opencafdmap import OpenCafdMapStore


def build_ista_routes(
    cfg: BridgeConfig,
    eff_kb: IstaKnowledgeBase,
    ocm_store: OpenCafdMapStore | None = None,
) -> list[Route]:
    """Builds strictly read-only ISTA+ offline Knowledge Base & confined media HTTP routes."""

    async def api_ista_search(request: Request) -> JSONResponse:
        q = (request.query_params.get("q") or "").strip()
        info_type = (request.query_params.get("info_type") or "").strip()
        model = (request.query_params.get("model") or "").strip()
        limit, bad_lim = _parse_int_qp(request, "limit", 20, 1, 50)
        if bad_lim is not None or limit is None:
            return bad_lim or JSONResponse({"ok": False, "error": "Invalid limit"}, status_code=400)
        if not q:
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Provide ?q=..."}, status_code=400)
        res = await asyncio.to_thread(eff_kb.search_documents, q, info_type=info_type, model_filter=model, limit=limit)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_fault(request: Request) -> JSONResponse:
        fhex = str(request.path_params.get("fault_hex") or "").strip()
        fault_err, _, _, _ = parse_fault_hex_query(fhex)
        if fault_err is not None:
            return JSONResponse(
                {
                    "ok": False,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(fault_err.get("error") or "Invalid fault_hex."),
                    "fault_hex": fhex,
                },
                status_code=400,
            )
        model = (request.query_params.get("model") or "").strip()
        raw_res = await asyncio.to_thread(eff_kb.lookup_fault_in_kb, fhex, model_filter=model, limit=20)
        res: dict[str, Any] = dict(raw_res) if isinstance(raw_res, dict) else {"ok": False, "error": "Invalid KB response"}
        dtc_flag = getattr(ocm_store, "dtc_index_available", None) if ocm_store is not None else None
        dtc_avail = (
            bool(dtc_flag)
            if dtc_flag is not None
            else bool(
                ocm_store is not None
                and ocm_store.available
                and getattr(getattr(ocm_store, "_dtc_index", None), "available", False)
            )
        )
        if ocm_store is not None and dtc_avail:
            try:
                ocm_dtc = await asyncio.to_thread(ocm_store.lookup_dtc, fhex, limit=20)
            except Exception as exc:  # noqa: BLE001
                ocm_dtc = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hits": [], "count": 0}
            if isinstance(ocm_dtc, dict):
                res["opencafdmap_dtc_hits"] = ocm_dtc.get("hits", [])
                res["opencafdmap_dtc_count"] = ocm_dtc.get("count", 0)
                if not ocm_dtc.get("ok") and ocm_dtc.get("error"):
                    res["opencafdmap_dtc_error"] = ocm_dtc.get("error")
                if not res.get("ok") and ocm_dtc.get("ok") and int(ocm_dtc.get("count") or 0) > 0:
                    kb_ec = str(res.get("error_code") or "")
                    if kb_ec != "ERR_INVALID_INPUT":
                        kb_err = str(res.pop("error", "") or "")
                        if kb_err:
                            res["kb_error"] = kb_err
                        res["ok"] = True
                        res["offline_fallback"] = True
                        res.setdefault("fault_hex", ocm_dtc.get("fault_hex") or fhex)
                        if res.get("fault_decimal") is None:
                            res["fault_decimal"] = ocm_dtc.get("fault_decimal")
                        res.setdefault("results", [])
                        res.setdefault("count", 0)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_document(request: Request) -> JSONResponse:
        doc_id = str(request.path_params.get("doc_id") or "").strip()
        src_db = (request.query_params.get("source_db") or "").strip()
        res = await asyncio.to_thread(
            eff_kb.get_document,
            doc_id,
            export_raw=True,
            export_media=True,
            max_media=16,
            max_chars=36000,
            source_db=src_db,
        )
        if isinstance(res, dict) and isinstance(res.get("exported_media"), list):
            for item in res["exported_media"]:
                if isinstance(item, dict) and item.get("path"):
                    item["url"] = _rel_media_url(cfg.paths.exports_dir, str(item["path"]))
        if isinstance(res, dict) and res.get("exported_path"):
            res["exported_url"] = _rel_media_url(cfg.paths.exports_dir, str(res["exported_path"]))
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_wiring(request: Request) -> JSONResponse:
        doc_id = str(request.path_params.get("doc_id") or "").strip()
        src_db = (request.query_params.get("source_db") or "").strip()
        hl_raw = (request.query_params.get("highlight") or "").strip()
        hl = [x.strip() for x in hl_raw.split(",") if x.strip()] if hl_raw else None
        res = await asyncio.to_thread(
            eff_kb.inspect_svg_diagram,
            doc_id,
            highlight_ids=hl,
            export_highlighted=True,
            source_db=src_db,
        )
        if isinstance(res, dict):
            svg_path = res.get("highlighted_svg_path") or res.get("exported_svg_path") or res.get("exported_path") or ""
            if svg_path:
                res["svg_url"] = _rel_media_url(cfg.paths.exports_dir, str(svg_path))
        return JSONResponse(_sanitize_json_strict(res))

    async def api_ista_torques(request: Request) -> JSONResponse:
        q = (request.query_params.get("q") or "").strip()
        model = (request.query_params.get("model") or "").strip()
        if not q:
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Provide ?q=..."}, status_code=400)
        torques = await asyncio.to_thread(eff_kb.search_torques, q, model_filter=model, limit=20)
        fluids = await asyncio.to_thread(eff_kb.search_fluids_and_specs, q, model_filter=model, limit=15)
        t_ok = bool(isinstance(torques, dict) and torques.get("ok"))
        f_ok = bool(isinstance(fluids, dict) and fluids.get("ok"))
        errs = []
        if not t_ok:
            errs.append(f"torques: {torques.get('error') if isinstance(torques, dict) else 'failed'}")
        if not f_ok:
            errs.append(f"fluids: {fluids.get('error') if isinstance(fluids, dict) else 'failed'}")
        return JSONResponse(_sanitize_json_strict({
            "ok": t_ok and f_ok,
            "partial_ok": (t_ok or f_ok) and not (t_ok and f_ok),
            **({"error": "; ".join(errs)} if errs else {}),
            "query": q,
            "torques": torques,
            "fluids_and_specs": fluids,
        }))

    async def api_ista_vin(request: Request) -> JSONResponse:
        vin = str(request.path_params.get("vin") or "").strip().upper()
        res = await asyncio.to_thread(eff_kb.decode_vin_offline, vin)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_media(request: Request) -> Response:
        rel = str(request.path_params.get("relpath") or "")
        target = _safe_resolve_under(cfg.paths.exports_dir, rel)
        if target is None or not target.is_file() or target.suffix.lower() not in _ALLOWED_MEDIA_EXTS:
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Media file not found or disallowed"}, status_code=404)
        mt = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        if target.suffix.lower() == ".svg":
            mt = "image/svg+xml"
        return FileResponse(target, media_type=mt)

    return [
        Route("/api/ista/search", api_ista_search, methods=["GET"]),
        Route("/api/ista/fault/{fault_hex:str}", api_ista_fault, methods=["GET"]),
        Route("/api/ista/document/{doc_id:str}", api_ista_document, methods=["GET"]),
        Route("/api/ista/wiring/{doc_id:str}", api_ista_wiring, methods=["GET"]),
        Route("/api/ista/torques", api_ista_torques, methods=["GET"]),
        Route("/api/ista/vin/{vin:str}", api_ista_vin, methods=["GET"]),
        Route("/api/media/{relpath:path}", api_media, methods=["GET"]),
    ]

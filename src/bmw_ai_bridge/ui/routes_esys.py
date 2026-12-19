from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..bmw_dictionaries import (
    FSC_DESCRIPTIONS,
    SFA_TOKEN_DESCRIPTIONS,
    SVT_ECU_DESCRIPTIONS,
    SVT_PROCESS_CLASS_DESCRIPTIONS,
    describe_svt_xml,
)
from ..cheatsheets import CheatsheetCatalog
from ..config import BridgeConfig
from ..opencafdmap import OpenCafdMapStore
from .helpers import (
    _parse_int_qp,
    _safe_path_mtime,
    _safe_resolve_under,
    _sanitize_json_strict,
    _scan_backups,
    _scan_exports,
)


def build_esys_routes(
    cfg: BridgeConfig,
    cs_catalog: CheatsheetCatalog,
    ocm_store: OpenCafdMapStore,
) -> list[Route]:
    """Builds strictly read-only E-Sys offline explorer HTTP routes."""

    async def api_esys_overview(_request: Request) -> JSONResponse:
        def _collect() -> dict[str, Any]:
            backups = _scan_backups(cfg.paths.backups_dir, limit=25)
            exports = _scan_exports(cfg.paths.exports_dir, limit=35)
            cs_search = cs_catalog.search(query="", limit=150, include_files=True, include_patches=True)
            ocm_sum = ocm_store.summary()
            ocm_custom = ocm_store.list_custom_names(limit=100)

            latest_svt: dict[str, Any] | None = None
            svt_candidates: list[tuple[float, str, Path]] = []
            max_svt_bytes = 512_000
            for b in backups:
                if b.get("svt_rel"):
                    sp = _safe_resolve_under(cfg.paths.backups_dir, b["svt_rel"])
                    if sp and sp.is_file():
                        mt_s = _safe_path_mtime(sp)
                        if mt_s is not None:
                            svt_candidates.append((mt_s, f"backups/{b['svt_rel']}", sp))
            # Scan exports_dir directly for XML SVT files so newer JSON exports cannot evict the latest SVT (#591)
            if cfg.paths.exports_dir.is_dir():
                exp_res = cfg.paths.exports_dir.resolve()
                for sp in cfg.paths.exports_dir.rglob("*.xml"):
                    try:
                        if sp.is_symlink() or not sp.is_file():
                            continue
                        mt_s = _safe_path_mtime(sp)
                        if mt_s is not None:
                            rel_s = sp.resolve().relative_to(exp_res).as_posix()
                            svt_candidates.append((mt_s, f"exports/{rel_s}", sp))
                    except (OSError, ValueError):
                        continue
            svt_candidates.sort(key=lambda item: item[0], reverse=True)
            for _mt_s, src_lbl, sp in svt_candidates:
                try:
                    # Enforce same 512 KB read budget as /api/esys/file preview (#590)
                    if sp.stat().st_size > max_svt_bytes:
                        continue
                    cand_svt = describe_svt_xml(sp)
                    if cand_svt.get("ok") and cand_svt.get("ecus"):
                        latest_svt = {"source": src_lbl, **cand_svt}
                        break
                except Exception:
                    pass

            return {
                "ok": True,
                "backups": backups,
                "exports": exports,
                "cheatsheets": cs_search,
                "opencafdmap": {
                    "summary": ocm_sum,
                    "custom_names": ocm_custom,
                },
                "latest_svt": latest_svt,
                "dictionaries": {
                    "fsc_count": len(FSC_DESCRIPTIONS),
                    "sfa_count": len(SFA_TOKEN_DESCRIPTIONS),
                    "svt_ecu_count": len(SVT_ECU_DESCRIPTIONS),
                    "fsc": FSC_DESCRIPTIONS,
                    "sfa": SFA_TOKEN_DESCRIPTIONS,
                    "svt_ecus": SVT_ECU_DESCRIPTIONS,
                    "process_classes": SVT_PROCESS_CLASS_DESCRIPTIONS,
                },
            }

        return JSONResponse(_sanitize_json_strict(await asyncio.to_thread(_collect)))

    async def api_esys_cheatsheets(request: Request) -> JSONResponse:
        q = (request.query_params.get("q") or "").strip()
        caf_id = (request.query_params.get("caf_id") or "").strip()
        ecu = (request.query_params.get("ecu") or "").strip()
        limit, bad_lim = _parse_int_qp(request, "limit", 100, 1, 250)
        if bad_lim is not None or limit is None:
            return bad_lim or JSONResponse({"ok": False, "error": "Invalid limit"}, status_code=400)
        res = await asyncio.to_thread(cs_catalog.search, query=q, caf_id=caf_id, ecu=ecu, limit=limit, include_files=True, include_patches=True)
        return JSONResponse(_sanitize_json_strict(res))

    async def api_esys_file(request: Request) -> JSONResponse:
        scope = (request.query_params.get("scope") or "exports").strip().lower()
        if scope not in ("exports", "backups"):
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Invalid file scope '{scope}'. Allowed: 'exports', 'backups'."},
                status_code=400,
            )
        rel = (request.query_params.get("rel") or "").strip()
        base = cfg.paths.backups_dir if scope == "backups" else cfg.paths.exports_dir
        target = _safe_resolve_under(base, rel)
        if target is None or not target.is_file():
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "File not found or path disallowed"}, status_code=404)
        ext = target.suffix.lower()
        if ext not in (".json", ".xml", ".txt", ".tsv", ".log", ".csv", ".svg", ".md"):
            return JSONResponse({"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": f"Preview disallowed for extension '{ext}'"}, status_code=403)

        def _read_preview() -> tuple[int, bool, str, Any, Any]:
            st_size = target.stat().st_size
            with target.open("rb") as fh:
                head = fh.read(512_001)
            trunc = len(head) > 512_000 or st_size > 512_000
            raw_slice = head[:512_000]
            # Detect UTF-16 & UTF-8 BOM before decoding so JSON with BOM parses cleanly (#592)
            if raw_slice.startswith((b"\xff\xfe", b"\xfe\xff")):
                if trunc and len(raw_slice) % 2 == 1:
                    raw_slice = raw_slice[:-1]
                txt = raw_slice.decode("utf-16", errors="replace")
            elif raw_slice.startswith(b"\xef\xbb\xbf"):
                body = raw_slice[3:]
                if trunc and body:
                    for trim_n in range(min(4, len(body))):
                        try:
                            txt = (body[:-trim_n] if trim_n else body).decode("utf-8")
                            break
                        except UnicodeDecodeError:
                            continue
                    else:
                        txt = body.decode("utf-8", errors="replace")
                else:
                    txt = body.decode("utf-8", errors="replace")
            elif trunc and raw_slice:
                # Trim incomplete trailing UTF-8 multibyte sequence so Polish/Unicode chars at 512 KB boundary aren't garbled (#382)
                for trim_n in range(min(4, len(raw_slice))):
                    try:
                        txt = (raw_slice[:-trim_n] if trim_n else raw_slice).decode("utf-8")
                        break
                    except UnicodeDecodeError:
                        continue
                else:
                    txt = raw_slice.decode("utf-8", errors="replace")
            else:
                txt = raw_slice.decode("utf-8", errors="replace")
            # Sanitize any lone Unicode surrogates so UTF-8 HTTP serialization never fails with 500 (#593)
            txt = txt.encode("utf-8", errors="replace").decode("utf-8")
            p_json: Any = None
            svt_d: Any = None
            if ext == ".json" and not trunc:
                try:
                    cand_j = json.loads(txt)
                    # Reject NaN/Infinity AND lone surrogates that cannot be UTF-8 serialized (#593)
                    json.dumps(cand_j, allow_nan=False, ensure_ascii=False).encode("utf-8")
                    p_json = cand_j
                except Exception:
                    p_json = None
            elif ext == ".xml" and not trunc:
                # Detect SVT XML by document root rather than filename (#589)
                try:
                    svt_d = describe_svt_xml(target)
                except Exception:
                    svt_d = None
            return st_size, trunc, txt, p_json, svt_d

        try:
            size_bytes, truncated, text, parsed_json, svt_described = await asyncio.to_thread(_read_preview)
        except OSError as exc:
            status_c = 403 if isinstance(exc, PermissionError) else (404 if isinstance(exc, FileNotFoundError) else 500)
            return JSONResponse(
                {"ok": False, "error_code": "ERR_FILE_READ_FAILED", "error": f"Failed to read file '{rel}': {exc}"},
                status_code=status_c,
            )
        return JSONResponse(_sanitize_json_strict({
            "ok": True,
            "scope": scope,
            "rel": rel,
            "name": target.name,
            "size_bytes": size_bytes,
            "truncated": truncated,
            "json": parsed_json,
            "svt": svt_described,
            "text": text if parsed_json is None else "",
        }))

    return [
        Route("/api/esys/overview", api_esys_overview, methods=["GET"]),
        Route("/api/esys/cheatsheets", api_esys_cheatsheets, methods=["GET"]),
        Route("/api/esys/file", api_esys_file, methods=["GET"]),
    ]

from __future__ import annotations

import asyncio
import sys
import threading
import time
import webbrowser
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from ..arbiter import UnresolvedExecutionError, VehicleBusArbiter
from ..cheatsheets import CheatsheetCatalog
from ..clients.ista_client import IstaDotNetClient
from ..clients.ista_kb import IstaKnowledgeBase
from ..config import BridgeConfig
from ..opencafdmap import OpenCafdMapStore
from ..presets import UNIVERSAL_ECU_ADDR_MAP
from .events import McpUiEventBus
from .helpers import (
    _ALLOWED_LOOPBACK_HOSTS,
    _ALLOWED_STATIC_FILES,
    STATIC_DIR,
    _is_loopback_host_header,
    _is_same_loopback_origin,
    _read_audit_tail,
    _safe_resolve_under,
    _sanitize_json_strict,
)
from .routes_esys import build_esys_routes
from .routes_ista import build_ista_routes
from .routes_live import LiveRouteContext, build_live_routes
from .shield import check_ai_priority_shield


class _SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        client_host = request.client.host if request.client else ""
        allow_test = client_host == "testclient"
        host_hdr = request.headers.get("host", "")
        if not _is_loopback_host_header(host_hdr, allow_testserver=allow_test):
            return JSONResponse(
                {"ok": False, "error_code": "ERR_FORBIDDEN_HOST", "error": f"Disallowed Host header '{host_hdr}'."},
                status_code=403,
            )
        sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
        origin_hdr = (request.headers.get("origin") or "").strip()
        if request.url.path.startswith("/api/"):
            if sec_fetch and sec_fetch not in ("same-origin", "none"):
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_FORBIDDEN_CROSS_SITE", "error": f"Disallowed Sec-Fetch-Site '{sec_fetch}' on API."},
                    status_code=403,
                )
            if origin_hdr and not _is_same_loopback_origin(origin_hdr, host_hdr):
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_FORBIDDEN_ORIGIN", "error": f"Disallowed Origin '{origin_hdr}' for Host '{host_hdr}'."},
                    status_code=403,
                )
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/media/"):
            resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
        else:
            resp.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
            )
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp


_ORIG_ISTA_DOTNET_CLIENT = IstaDotNetClient
_ORIG_ISTA_KB = IstaKnowledgeBase


def _resolve_ista_dotnet_cls() -> Any:
    """Honors monkeypatches applied to either `bmw_ai_bridge.ui_server.IstaDotNetClient` or `bmw_ai_bridge.ui.server.IstaDotNetClient`."""
    if IstaDotNetClient is not _ORIG_ISTA_DOTNET_CLIENT:
        return IstaDotNetClient
    facade = sys.modules.get("bmw_ai_bridge.ui_server")
    if facade is not None:
        facade_cls = getattr(facade, "IstaDotNetClient", None)
        if facade_cls is not None and facade_cls is not _ORIG_ISTA_DOTNET_CLIENT:
            return facade_cls
    return _ORIG_ISTA_DOTNET_CLIENT


def _resolve_ista_kb_cls() -> Any:
    """Honors monkeypatches applied to either `bmw_ai_bridge.ui_server.IstaKnowledgeBase` or `bmw_ai_bridge.ui.server.IstaKnowledgeBase`."""
    if IstaKnowledgeBase is not _ORIG_ISTA_KB:
        return IstaKnowledgeBase
    facade = sys.modules.get("bmw_ai_bridge.ui_server")
    if facade is not None:
        facade_cls = getattr(facade, "IstaKnowledgeBase", None)
        if facade_cls is not None and facade_cls is not _ORIG_ISTA_KB:
            return facade_cls
    return _ORIG_ISTA_KB


def _serve_allowed_static(rel_path: str) -> Response:
    if rel_path not in _ALLOWED_STATIC_FILES:
        return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Asset not found"}, status_code=404)
    fp = _safe_resolve_under(STATIC_DIR, rel_path)
    if fp is None or not fp.is_file():
        return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Asset missing"}, status_code=404)
    mt = (
        "text/css; charset=utf-8"
        if rel_path.endswith(".css")
        else ("application/javascript; charset=utf-8" if rel_path.endswith(".js") else "text/html; charset=utf-8")
    )
    return FileResponse(fp, media_type=mt)


def create_ui_app(
    cfg: BridgeConfig,
    *,
    arbiter: VehicleBusArbiter | None = None,
    ista_kb: IstaKnowledgeBase | None = None,
    ista_net: IstaDotNetClient | None = None,
    event_bus: McpUiEventBus | None = None,
) -> Starlette:
    """Creates the strictly read-only BMW AI Bridge Cockpit Starlette ASGI app."""
    eff_arbiter = arbiter or VehicleBusArbiter(
        mutex_name=cfg.safety.bus_mutex_name,
        state_file=Path(cfg.safety.bus_state_file) if cfg.safety.bus_state_file else None,
    )
    owns_kb = ista_kb is None
    eff_kb: IstaKnowledgeBase = ista_kb if ista_kb is not None else _resolve_ista_kb_cls()(cfg)
    eff_event_bus = event_bus or McpUiEventBus(cfg.paths.audit_dir)
    cs_catalog = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
    ocm_store = OpenCafdMapStore(cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir)

    _ista_net_lock = threading.Lock()
    _ista_net_holder: dict[str, IstaDotNetClient | None] = {"client": ista_net}
    _owns_ista_net = ista_net is None
    _shutdown_flag = threading.Event()
    _shutdown_holder: dict[str, Any] = {"ev": None, "loop": None}

    def _pre_live_guard(cmd: str, _params: dict[str, Any]) -> None:
        unres = eff_arbiter.get_unresolved_operation()
        arb_st = eff_arbiter.status(check_external=False)
        corrupt_err = str(arb_st.get("state_corrupt_error") or "").strip()
        if (isinstance(unres, dict) and unres.get("active")) or corrupt_err:
            op_name = str((unres.get("operation") if isinstance(unres, dict) else "") or "corrupt_bus_state")
            detail = corrupt_err or str((unres.get("reason") if isinstance(unres, dict) else "") or "unresolved bus state")
            raise UnresolvedExecutionError(
                f"Vehicle bus is LATCHED or CORRUPT ({op_name}: {detail}). "
                f"Refusing UI live 'ista_net:{cmd}' before worker dispatch.",
                latch=unres if isinstance(unres, dict) else None,
                operation=f"ui_ista_net:{cmd}",
            )

    def _on_unresolved_hook(cmd: str, params: dict[str, Any], res: dict[str, Any]) -> None:
        pid_raw = res.get("pid") if isinstance(res, dict) else None
        pid_int = int(pid_raw) if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) and pid_raw > 0 else None
        proc_name = str((res.get("process_name") if isinstance(res, dict) else None) or "BmwIstaBridge.exe").strip() or "BmwIstaBridge.exe"
        vin_val = str((params.get("vin") if isinstance(params, dict) else None) or "").strip().upper()
        if not vin_val:
            try:
                vin_val = str((eff_arbiter.last_vehicle() or {}).get("vin") or "").strip().upper()
            except Exception:
                vin_val = ""
        err_code = (
            res.get("error_code_str")
            or (
                res.get("error_code")
                if isinstance(res.get("error_code"), str) and str(res.get("error_code")).strip()
                else "ERR_EXECUTION_STATE_UNKNOWN"
            )
            if isinstance(res, dict)
            else "ERR_EXECUTION_STATE_UNKNOWN"
        )
        reason = str(
            ((res.get("error_text") or res.get("error")) if isinstance(res, dict) else "")
            or f"UI live 'ista_net:{cmd}' returned unresolved execution state."
        )
        latch = eff_arbiter.mark_unresolved_operation(
            operation=f"ui_ista_net:{cmd}",
            owner="ediabas",
            process_name=proc_name,
            pid=pid_int,
            vin=vin_val,
            error_code=str(err_code),
            reason=reason,
        )
        if isinstance(res, dict):
            res["bus_latched_unresolved"] = bool(latch.get("persisted"))
            res["unresolved_operation"] = latch
            res["ok"] = False

    def _get_ista_net() -> IstaDotNetClient:
        with _ista_net_lock:
            if _shutdown_flag.is_set():
                raise RuntimeError("UI server is shutting down")
            client = _ista_net_holder["client"]
            if client is None:
                client_cls = _resolve_ista_dotnet_cls()
                client = client_cls(cfg)
                setter = getattr(client, "set_bus_guard", None)
                if callable(setter):
                    setter(_pre_live_guard, _on_unresolved_hook)
                _ista_net_holder["client"] = client
            assert client is not None
            return client

    @asynccontextmanager
    async def _lifespan(app_inst: Starlette) -> AsyncIterator[None]:
        _shutdown_flag.clear()
        ev = asyncio.Event()
        loop = asyncio.get_running_loop()
        _shutdown_holder["ev"] = ev
        _shutdown_holder["loop"] = loop
        app_inst.state.shutdown_ev = ev
        app_inst.state.loop = loop
        try:
            yield
        finally:
            _shutdown_flag.set()
            ev.set()
            if _owns_ista_net:
                with _ista_net_lock:
                    c = _ista_net_holder["client"]
                    _ista_net_holder["client"] = None
                if c is not None:
                    try:
                        c.close()
                    except Exception:
                        pass
            if owns_kb:
                try:
                    eff_kb.close()
                except Exception:
                    pass

    _ext_bus_cache_lock = threading.Lock()
    _ext_bus_refresh_lock = threading.Lock()
    _ext_bus_cache: dict[str, Any] = {"ts": 0.0, "data": None}

    def _arbiter_status_cached_external(*, force_refresh: bool = False) -> dict[str, Any]:
        """Always reads fresh arbiter bus/file state, but single-flight caches slow tasklist+PowerShell external scans for 1.5s."""
        st = eff_arbiter.status(check_external=False)
        now_m = time.monotonic()
        cached_ext: dict[str, Any] | None = None
        if not force_refresh:
            with _ext_bus_cache_lock:
                if _ext_bus_cache["data"] is not None and (now_m - float(_ext_bus_cache["ts"])) < 1.5:
                    cached_ext = dict(_ext_bus_cache["data"])
        if cached_ext is None:
            with _ext_bus_refresh_lock:
                now_m2 = time.monotonic()
                if not force_refresh:
                    with _ext_bus_cache_lock:
                        if _ext_bus_cache["data"] is not None and (now_m2 - float(_ext_bus_cache["ts"])) < 1.5:
                            cached_ext = dict(_ext_bus_cache["data"])
                if cached_ext is None:
                    full_st = eff_arbiter.status(check_external=True)
                    ext_part = {
                        "external_bmw_processes": full_st.get("external_bmw_processes") or [],
                        "external_bus_state": full_st.get("external_bus_state") or {},
                    }
                    with _ext_bus_cache_lock:
                        _ext_bus_cache["ts"] = time.monotonic()
                        _ext_bus_cache["data"] = dict(ext_part)
                    return full_st
        st["external_bmw_processes"] = cached_ext["external_bmw_processes"]
        st["external_bus_state"] = cached_ext["external_bus_state"]
        return st

    def _build_state_snapshot() -> dict[str, Any]:
        ai_st = eff_event_bus.read_live_state()
        arb_st = _arbiter_status_cached_external()
        shield = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=arb_st, live_state=ai_st)
        vctx = arb_st.get("last_vehicle") or {}
        dme_addrs = (
            [f"0x{str(a).lower().removeprefix('0x')}" for a in (cfg.safety.protect_dme_addresses_hex or [cfg.safety.protect_dme_address_hex]) if str(a or "").strip()]
            if getattr(cfg.safety, "protect_dme", True)
            else []
        )
        return _sanitize_json_strict({
            "ok": True,
            "ts": time.time(),
            "zero_write_enforced": True,
            "ai_state": ai_st,
            "shield": shield,
            "arbiter": arb_st,
            "vehicle_context": vctx,
            "recent_events": eff_event_bus.read_recent_events(limit=60),
            "audit_tail": _read_audit_tail(cfg.paths.audit_dir, limit=40),
            "safety_config": {
                "dme_protection_enabled": bool(dme_addrs),
                "protected_dme_addresses": dme_addrs,
                "min_voltage_coding_v": cfg.safety.min_voltage_coding_v,
                "min_voltage_flash_v": cfg.safety.min_voltage_flash_v,
                "require_engine_off": cfg.safety.require_engine_off,
                "require_golden_backup": cfg.safety.require_golden_backup,
                "require_measured_telemetry_for_live_writes": cfg.safety.require_measured_telemetry_for_live_writes,
                "allow_mutating_test_automation": False,
                "default_interface": cfg.vehicle.default_interface,
                "default_enet_ip": cfg.vehicle.default_enet_ip,
            },
            "ecu_catalog": UNIVERSAL_ECU_ADDR_MAP[:28],
            "ui_language": getattr(getattr(cfg, "ui", None), "language", "pl"),
        })

    # --- Static frontend ---
    async def index_page(_request: Request) -> Response:
        idx = STATIC_DIR / "index.html"
        if not idx.is_file():
            return HTMLResponse("<h1>BMW AI Bridge Cockpit assets not found</h1>", status_code=500)
        return FileResponse(idx, media_type="text/html; charset=utf-8")

    async def static_asset(request: Request) -> Response:
        fname = str(request.path_params.get("filename") or "")
        return _serve_allowed_static(fname)

    async def static_js_asset(request: Request) -> Response:
        fname = str(request.path_params.get("filename") or "")
        return _serve_allowed_static(f"js/{fname}")

    async def static_css_asset(request: Request) -> Response:
        fname = str(request.path_params.get("filename") or "")
        return _serve_allowed_static(f"css/{fname}")

    async def static_font(request: Request) -> Response:
        fname = str(request.path_params.get("filename") or "")
        fonts_dir = STATIC_DIR / "fonts"
        target = _safe_resolve_under(fonts_dir, fname)
        if target is None or not target.is_file() or target.suffix.lower() != ".woff2":
            return JSONResponse({"ok": False, "error_code": "ERR_NOT_FOUND", "error": "Font not found"}, status_code=404)
        return FileResponse(target, media_type="font/woff2", headers={"Cache-Control": "public, max-age=86400"})

    live_ctx = LiveRouteContext(
        cfg=cfg,
        eff_arbiter=eff_arbiter,
        eff_event_bus=eff_event_bus,
        get_ista_net=_get_ista_net,
        owns_ista_net=_owns_ista_net,
        arbiter_status_cached=_arbiter_status_cached_external,
        build_state_snapshot=_build_state_snapshot,
        shutdown_flag=_shutdown_flag,
        shutdown_holder=_shutdown_holder,
    )

    routes: list[Route] = [
        Route("/", index_page, methods=["GET"]),
        Route("/fonts/{filename:str}", static_font, methods=["GET"]),
        Route("/static/fonts/{filename:str}", static_font, methods=["GET"]),
        Route("/js/{filename:str}", static_js_asset, methods=["GET"]),
        Route("/static/js/{filename:str}", static_js_asset, methods=["GET"]),
        Route("/css/{filename:str}", static_css_asset, methods=["GET"]),
        Route("/static/css/{filename:str}", static_css_asset, methods=["GET"]),
        Route("/static/{filename:str}", static_asset, methods=["GET"]),
        Route("/{filename:str}", static_asset, methods=["GET"]),
        *build_live_routes(live_ctx),
        *build_ista_routes(cfg, eff_kb, ocm_store),
        *build_esys_routes(cfg, cs_catalog, ocm_store),
    ]

    app = Starlette(debug=False, routes=routes, lifespan=_lifespan)
    app.state.shutdown_flag = _shutdown_flag
    app.state.shutdown_ev = None
    app.state.loop = None
    app.add_middleware(_SecurityHeadersMiddleware)
    return app


def run_ui_server(
    cfg: BridgeConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = False,
) -> int:
    """Starts the strictly loopback-only, read-only BMW AI Bridge Cockpit server."""
    h = (host or "127.0.0.1").strip().lower()
    if h not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing to bind BMW AI Bridge Cockpit to non-loopback host '{host}'. Allowed: 127.0.0.1, localhost, ::1.")
    p = int(port)
    if not (1024 <= p <= 65535):
        raise ValueError(f"Port {p} is outside safe range [1024, 65535].")

    import uvicorn

    cfg.ensure_data_dirs()
    app = create_ui_app(cfg)
    url_host = f"[{h}]" if ":" in h else h
    url = f"http://{url_host}:{p}/"

    class _GracefulSseServer(uvicorn.Server):
        async def startup(self, sockets: list[Any] | None = None) -> None:
            await super().startup(sockets=sockets)
            if self.started:
                print(f"[BMW AI Bridge Cockpit, read-only] Listening on {url} (Ctrl+C to stop)")
                if open_browser:
                    threading.Timer(0.4, lambda: webbrowser.open(url)).start()

        def handle_exit(self, sig: int, frame: Any) -> None:
            try:
                flag = getattr(app.state, "shutdown_flag", None)
                if flag is not None:
                    flag.set()
                ev = getattr(app.state, "shutdown_ev", None)
                loop = getattr(app.state, "loop", None)
                if ev is not None:
                    if loop is not None and not loop.is_closed():
                        loop.call_soon_threadsafe(ev.set)
                    else:
                        ev.set()
            except Exception:
                pass
            super().handle_exit(sig, frame)

    uv_cfg = uvicorn.Config(app, host=h, port=p, log_level="warning", timeout_graceful_shutdown=2)
    _GracefulSseServer(uv_cfg).run()
    return 0

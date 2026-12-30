from __future__ import annotations

import asyncio
import json
import math
import threading
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from ..arbiter import BusConflictError, VehicleBusArbiter
from ..clients.ista_client import IstaDotNetClient
from ..config import BridgeConfig
from ..diagnostics import is_unresolved_response
from ..mcp_helpers import is_ediabas_job_mutating
from ..presets import ALL_TELEMETRY_PRESETS
from ..safety import is_valid_sgbd_name, is_valid_vin
from .events import McpUiEventBus
from .helpers import (
    _ALLOWED_UI_INTERFACES,
    _SERIAL_UI_INTERFACES,
    UI_GAUGE_PRESETS,
    _extract_scalar_reading,
    _sanitize_json_strict,
    _ui_iface_family,
    _validate_ui_enet_target,
)
from .shield import check_ai_priority_shield


@dataclass
class LiveRouteContext:
    cfg: BridgeConfig
    eff_arbiter: VehicleBusArbiter
    eff_event_bus: McpUiEventBus
    get_ista_net: Callable[[], IstaDotNetClient]
    owns_ista_net: bool
    arbiter_status_cached: Callable[..., dict[str, Any]]
    build_state_snapshot: Callable[[], dict[str, Any]]
    shutdown_flag: threading.Event
    shutdown_holder: dict[str, Any]


def build_live_routes(ctx: LiveRouteContext) -> list[Route]:
    """Builds state snapshot, SSE live stream (16-client cap), telemetry presets, and Read-Only live sample routes."""
    cfg = ctx.cfg
    eff_arbiter = ctx.eff_arbiter
    eff_event_bus = ctx.eff_event_bus
    _get_ista_net = ctx.get_ista_net
    _owns_ista_net = ctx.owns_ista_net
    _arbiter_status_cached_external = ctx.arbiter_status_cached
    _build_state_snapshot = ctx.build_state_snapshot
    _shutdown_flag = ctx.shutdown_flag
    _shutdown_holder = ctx.shutdown_holder

    _live_poll_lock = threading.Lock()
    _ui_enet_cache_lock = threading.Lock()
    _ui_enet_cache: dict[str, Any] = {"ip": "", "vin": "", "ts": 0.0}
    _sse_clients_lock = threading.Lock()
    _sse_clients_count = 0
    _MAX_SSE_CLIENTS = 16

    async def api_state(_request: Request) -> JSONResponse:
        return JSONResponse(await asyncio.to_thread(_build_state_snapshot))

    def _stat_sig() -> str:
        try:
            sig_parts = []
            for p in (eff_event_bus.state_file, eff_event_bus.events_file, eff_arbiter.state_file):
                if p and p.exists():
                    st = p.stat()
                    sig_parts.append(f"{st.st_mtime_ns}:{st.st_size}")
                else:
                    sig_parts.append("0")
            return "|".join(sig_parts)
        except Exception:
            return str(time.monotonic())

    async def api_events_stream(request: Request) -> Response:
        nonlocal _sse_clients_count
        if request.method == "HEAD":
            return Response(
                status_code=200,
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache"},
            )
        with _sse_clients_lock:
            if _sse_clients_count >= _MAX_SSE_CLIENTS:
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_TOO_MANY_STREAMS", "error": "Maximum concurrent SSE clients reached."},
                    status_code=429,
                )
            _sse_clients_count += 1

        released = False

        def _release_sse_slot() -> None:
            nonlocal _sse_clients_count, released
            with _sse_clients_lock:
                if not released:
                    released = True
                    _sse_clients_count = max(0, _sse_clients_count - 1)

        async def _gen() -> AsyncIterator[str]:
            try:
                last_sig = ""
                heartbeat_at = -10.0
                while not _shutdown_flag.is_set():
                    ev = _shutdown_holder.get("ev")
                    if ev is not None and ev.is_set():
                        break
                    if await request.is_disconnected():
                        break
                    now_m = time.monotonic()
                    sig = await asyncio.to_thread(_stat_sig)
                    if sig != last_sig or (now_m - heartbeat_at) >= 1.5:
                        last_sig = sig
                        heartbeat_at = now_m
                        snap = await asyncio.to_thread(_build_state_snapshot)
                        payload = json.dumps(snap, ensure_ascii=False, allow_nan=False, default=str)
                        yield f"event: state\ndata: {payload}\n\n"
                    if _shutdown_flag.is_set():
                        break
                    if ev is not None:
                        try:
                            await asyncio.wait_for(ev.wait(), timeout=0.45)
                            break
                        except asyncio.TimeoutError:
                            pass
                    else:
                        await asyncio.sleep(0.45)
            finally:
                _release_sse_slot()

        class _TrackedStreamingResponse(StreamingResponse):
            async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
                try:
                    await super().__call__(scope, receive, send)
                finally:
                    _release_sse_slot()

        return _TrackedStreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    async def api_telemetry_presets(_request: Request) -> JSONResponse:
        return JSONResponse({
            "ok": True,
            "gauge_presets": UI_GAUGE_PRESETS,
            "bridge_presets": ALL_TELEMETRY_PRESETS,
        })

    async def api_live_sample(request: Request) -> JSONResponse:
        """Strictly READ-ONLY live EDIABAS gauge sample with CSRF defense, target validation, automatic AI-Priority Yield & unresolved latching."""
        ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_CONTENT_TYPE", "error": "POST /api/live/sample requires Content-Type: application/json."},
                status_code=415,
            )
        try:
            body = await request.json()
        except Exception as exc:
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Invalid JSON body: {exc}"},
                status_code=400,
            )
        if not isinstance(body, dict):
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Expected JSON object"}, status_code=400)

        preset_key = str(body.get("preset") or "cockpit_sport_gauges").strip()
        raw_items = body.get("items")
        max_ui_items = 8
        is_custom_items = "items" in body and raw_items is not None
        if is_custom_items:
            if not isinstance(raw_items, list) or len(raw_items) == 0:
                return JSONResponse(
                    {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "'items' must be a non-empty list of telemetry channel descriptors."},
                    status_code=400,
                )
            full_items = raw_items
        elif preset_key in UI_GAUGE_PRESETS:
            full_items = UI_GAUGE_PRESETS[preset_key]["items"]
        elif preset_key in ALL_TELEMETRY_PRESETS:
            full_items = ALL_TELEMETRY_PRESETS[preset_key]["items"]
        else:
            return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Unknown telemetry preset '{preset_key}'"}, status_code=400)
        items_truncated = len(full_items) > max_ui_items
        items = full_items[:max_ui_items]

        # 1. Enforce strict Read-Only allowlist FIRST (ZERO mutating jobs ever allowed from UI!)
        validated_items: list[dict[str, str]] = []
        allocated_labels: set[str] = set()
        for it in items:
            if not isinstance(it, dict):
                return JSONResponse({"ok": False, "error_code": "ERR_INVALID_INPUT", "error": "Invalid telemetry item"}, status_code=400)
            sgbd = str(it.get("sgbd") or "").strip()
            job = str(it.get("job") or "").strip().upper()
            args_str = str(it.get("args") or "").strip()
            base_label = str(it.get("label") or f"{sgbd}_{job}").strip()[:44]
            label = base_label
            suf = 2
            while label in allocated_labels:
                label = f"{base_label}_{suf}"
                suf += 1
            allocated_labels.add(label)
            if not is_valid_sgbd_name(sgbd):
                return JSONResponse({"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": f"Invalid SGBD '{sgbd}'"}, status_code=403)
            if is_ediabas_job_mutating(job):
                return JSONResponse(
                    {
                        "ok": False,
                        "error_code": "ERR_SAFETY_BLOCKED",
                        "error": f"The read-only Cockpit blocked non-read-only EDIABAS job '{sgbd}.{job}'.",
                        "zero_write_enforced": True,
                    },
                    status_code=403,
                )
            prefer_key = str(it.get("prefer_key") or "").strip()[:64]
            validated_items.append({"label": label, "sgbd": sgbd, "job": job, "args": args_str, "prefer_key": prefer_key})

        # 2. Check AI-Priority Shield in a worker thread (never block asyncio loop with tasklist/PowerShell!)
        def _precheck_shield() -> tuple[dict[str, Any], dict[str, Any]]:
            arb_p = _arbiter_status_cached_external()
            sh_p = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=arb_p)
            return arb_p, sh_p

        arb_pre, shield = await asyncio.to_thread(_precheck_shield)
        if not shield["live_polling_allowed"]:
            return JSONResponse(
                _sanitize_json_strict({
                    "ok": False,
                    "error_code": "ERR_AI_PRIORITY_YIELD",
                    # The shield verdict is bilingual at the source (ui.shield.check_ai_priority_shield);
                    # both arms must be forwarded or the cockpit banner falls back to Polish (#9).
                    "error": shield["reason_pl"],
                    "error_en": shield["reason_en"],
                    "shield": shield,
                }),
                status_code=409,
            )

        raw_vctx = arb_pre.get("last_vehicle")
        vctx: dict[str, Any] = raw_vctx if isinstance(raw_vctx, dict) else {}
        interface = str(body.get("interface") or vctx.get("interface") or cfg.vehicle.default_interface or "ENET").strip().upper()
        if interface not in _ALLOWED_UI_INTERFACES:
            return JSONResponse(
                {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": f"Unsupported UI interface '{interface}'."},
                status_code=400,
            )
        vctx_iface = str(vctx.get("interface") or "").strip().upper()
        same_iface_family = bool(vctx_iface) and (_ui_iface_family(vctx_iface) == _ui_iface_family(interface))
        if interface in _SERIAL_UI_INTERFACES:
            enet_ip = str(body.get("com_port") or body.get("enet_ip") or (vctx.get("target_ip") if same_iface_family else "") or "").strip()
        else:
            enet_ip = str(body.get("enet_ip") or (vctx.get("target_ip") if same_iface_family else "") or cfg.vehicle.default_enet_ip or "").strip()
        target_err = _validate_ui_enet_target(interface, enet_ip)
        if target_err is not None:
            return JSONResponse(
                {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": target_err},
                status_code=403,
            )
        vctx_target = str(vctx.get("target_ip") or "").strip()
        same_target = bool(same_iface_family) and bool(enet_ip) and bool(vctx_target) and (enet_ip.lower() == vctx_target.lower())
        disambig_vin = str(vctx.get("vin") or "").strip().upper() if same_iface_family else ""
        if disambig_vin and not is_valid_vin(disambig_vin):
            disambig_vin = ""
        vin_hint = disambig_vin if same_target else ""

        def _poll_once() -> tuple[int, dict[str, Any]]:
            # Serialize concurrent UI live polls so two tabs cannot tear down each other's shared worker session or race _ui_enet_cache
            if not _live_poll_lock.acquire(blocking=False):
                sh_busy = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external())
                return 409, {
                    "ok": False,
                    "error_code": "ERR_AI_PRIORITY_YIELD",
                    "error": "Inna zakładka UI już wykonuje odczyt live — pominięto nakładającą się próbkę.",
                    "error_en": "Another UI tab is already executing a live sample — overlapping poll skipped.",
                    "shield": sh_busy,
                }
            # Re-verify shield right before bus acquire
            ran_ediabas_job = False
            latched_unresolved = False
            client: IstaDotNetClient | None = None
            try:
                sh2 = check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external())
                if not sh2["live_polling_allowed"]:
                    return 409, {"ok": False, "error_code": "ERR_AI_PRIORITY_YIELD", "error": sh2["reason_pl"], "error_en": sh2["reason_en"], "shield": sh2}
                client = _get_ista_net()
                eff_enet_ip = enet_ip
                eff_vin_hint = vin_hint
                # Auto-discover ENET/DoIP vehicle IP when UI process has no cached/configured target IP
                if _owns_ista_net and _ui_iface_family(interface) == "enet" and not eff_enet_ip:
                    now_m = time.monotonic()
                    with _ui_enet_cache_lock:
                        if _ui_enet_cache["ip"] and (now_m - float(_ui_enet_cache["ts"])) < 30.0:
                            eff_enet_ip = str(_ui_enet_cache["ip"])
                            eff_vin_hint = str(_ui_enet_cache["vin"])
                    if not eff_enet_ip:
                        disc = client.call("enet_discover", {"timeout_ms": 1200}, timeout_s=5.0)
                        if is_unresolved_response(disc):
                            latched_unresolved = True
                            pid_val = disc.get("pid") if isinstance(disc, dict) else None
                            raw_unres_ec = (
                                disc.get("error_code_str")
                                or (disc.get("error_code") if isinstance(disc.get("error_code"), str) and str(disc.get("error_code")).strip() else "ERR_EXECUTION_STATE_UNKNOWN")
                                if isinstance(disc, dict)
                                else "ERR_EXECUTION_STATE_UNKNOWN"
                            )
                            raw_unres_err = (
                                (disc.get("error_text") or disc.get("error"))
                                if isinstance(disc, dict)
                                else ""
                            ) or "UI ENET auto-discovery entered UNKNOWN state"
                            eff_arbiter.mark_unresolved_operation(
                                operation="ui_live_enet_discover",
                                owner="ediabas",
                                process_name=str((disc.get("process_name") if isinstance(disc, dict) else None) or "BmwIstaBridge.exe"),
                                pid=int(pid_val) if isinstance(pid_val, int) and not isinstance(pid_val, bool) and pid_val > 0 else None,
                                vin=eff_vin_hint,
                                error_code=str(raw_unres_ec),
                                reason=str(raw_unres_err),
                            )
                            return 503, {
                                "ok": False,
                                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                "bus_latched_unresolved": True,
                                "error": "ENET discovery returned UNKNOWN/process_left_running; bus latched safely.",
                            }
                        valid_vs = [
                            v for v in (disc.get("vehicles") or [])
                            if isinstance(v, dict) and str(v.get("ip") or "").strip()
                        ]
                        if not valid_vs:
                            return 503, {
                                "ok": False,
                                "error_code": "ERR_VEHICLE_NOT_FOUND",
                                "error": "Nie wykryto BMW po ENET (HSFZ/DoIP). Sprawdź kabel ENET i zapłon lub wpisz IP.",
                                "error_en": "No BMW found over ENET (HSFZ/DoIP). Check the ENET cable and ignition, or enter an IP.",
                                "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                            }
                        chosen_v = valid_vs[0]
                        if len(valid_vs) > 1:
                            matched = [
                                v for v in valid_vs
                                if disambig_vin and str(v.get("vin") or "").strip().upper() == disambig_vin
                            ]
                            if len(matched) != 1:
                                return 409, {
                                    "ok": False,
                                    "error_code": "ERR_AMBIGUOUS_VEHICLE",
                                    "error": f"Wykryto {len(valid_vs)} pojazdy po ENET — podaj konkretne IP pojazdu.",
                                    "error_en": f"Discovered {len(valid_vs)} vehicles over ENET — specify the exact vehicle IP.",
                                    "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                                }
                            chosen_v = matched[0]
                        cand_ip = str(chosen_v.get("ip") or "").strip()
                        cand_err = _validate_ui_enet_target(interface, cand_ip)
                        if cand_err is not None:
                            return 403, {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "error": cand_err}
                        cand_vin = str(chosen_v.get("vin") or "").strip().upper()
                        if cand_vin and not is_valid_vin(cand_vin):
                            cand_vin = ""
                        eff_enet_ip = cand_ip
                        eff_vin_hint = cand_vin
                        with _ui_enet_cache_lock:
                            _ui_enet_cache["ip"] = cand_ip
                            _ui_enet_cache["vin"] = cand_vin
                            _ui_enet_cache["ts"] = time.monotonic()
                        try:
                            eff_arbiter.record_vehicle_context(
                                interface=interface,
                                target_ip=cand_ip,
                                vin=cand_vin,
                            )
                        except Exception:
                            pass
                readings: dict[str, Any] = {}
                scalars: dict[str, Any] = {}
                skipped_channels: list[str] = []
                budget_exceeded = False
                loop_deadline = time.monotonic() + 18.0
                yield_resp: tuple[int, dict[str, Any]] | None = None
                unres_resp: tuple[int, dict[str, Any]] | None = None
                with eff_arbiter.acquire(
                    "ediabas",
                    "ui_live_gauges_ro",
                    interface=interface,
                    target_ip=eff_enet_ip,
                    timeout_s=0.15,
                ):
                    try:
                        for idx_it, it in enumerate(validated_items):
                            if time.monotonic() >= loop_deadline:
                                budget_exceeded = True
                                skipped_channels = [str(x["label"]) for x in validated_items[idx_it:]]
                                break
                            # Yield to AI / external BMW tools / esys_server within 1 channel (<=3s) without
                            # triggering self-`locked` from our own active `ui_live_gauges_ro` lease.
                            ai_it = eff_event_bus.read_live_state()
                            arb_it = _arbiter_status_cached_external()
                            arb_it_unself = {**arb_it, "locked": False, "owner": ""}
                            sh_it = check_ai_priority_shield(
                                cfg,
                                eff_arbiter,
                                eff_event_bus,
                                arbiter_status=arb_it_unself,
                                live_state=ai_it,
                            )
                            if not sh_it["live_polling_allowed"]:
                                yield_resp = (
                                    409,
                                    {
                                        "ok": False,
                                        "error_code": "ERR_AI_PRIORITY_YIELD",
                                        "error": sh_it["reason_pl"],
                                        "error_en": sh_it["reason_en"],
                                        "shield": sh_it,
                                        "readings": readings,
                                        "scalars": scalars,
                                    },
                                )
                                break
                            try:
                                ran_ediabas_job = True
                                rd = client.call(
                                    "ediabas_job",
                                    {
                                        "sgbd": it["sgbd"],
                                        "job": it["job"],
                                        "args": it["args"],
                                        "interface": interface,
                                        "remote_host": eff_enet_ip,
                                        "timeout_ms": 3000,
                                    },
                                    timeout_s=4.0,
                                )
                                readings[it["label"]] = rd
                                scalars[it["label"]] = _extract_scalar_reading(
                                    rd,
                                    prefer_key=it.get("prefer_key", ""),
                                    label=it["label"],
                                )
                                if is_unresolved_response(rd):
                                    latched_unresolved = True
                                    pid_val = rd.get("pid")
                                    raw_unres_ec = rd.get("error_code_str") or (
                                        rd.get("error_code") if isinstance(rd.get("error_code"), str) and str(rd.get("error_code")).strip() else "ERR_EXECUTION_STATE_UNKNOWN"
                                    )
                                    raw_unres_err = rd.get("error_text") or rd.get("error") or "Read-only UI live gauge poll entered UNKNOWN state"
                                    eff_arbiter.mark_unresolved_operation(
                                        operation=f"ui_live_{it['sgbd']}_{it['job']}",
                                        owner="ediabas",
                                        process_name=str(rd.get("process_name") or "BmwIstaBridge.exe"),
                                        pid=int(pid_val) if isinstance(pid_val, int) and not isinstance(pid_val, bool) and pid_val > 0 else None,
                                        vin=eff_vin_hint,
                                        error_code=str(raw_unres_ec),
                                        reason=str(raw_unres_err),
                                    )
                                    unres_resp = (
                                        503,
                                        {
                                            "ok": False,
                                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                            "bus_latched_unresolved": True,
                                            "error": "EDIABAS job returned UNKNOWN/process_left_running; bus latched safely.",
                                            "readings": readings,
                                            "scalars": scalars,
                                        },
                                    )
                                    break
                                if idx_it + 1 < len(validated_items) and time.monotonic() >= loop_deadline:
                                    budget_exceeded = True
                                    skipped_channels = [str(x["label"]) for x in validated_items[idx_it + 1 :]]
                                    break
                            except BusConflictError:
                                raise
                            except Exception as ch_exc:
                                # Isolate per-channel timeout/exception so earlier valid channels are preserved (#292)
                                readings[it["label"]] = {"ok": False, "error": f"{type(ch_exc).__name__}: {ch_exc}"}
                                scalars[it["label"]] = {"ok": False, "value": None, "unit": "", "key": "", "error": f"{type(ch_exc).__name__}: {ch_exc}"}
                                if idx_it + 1 < len(validated_items) and time.monotonic() >= loop_deadline:
                                    budget_exceeded = True
                                    skipped_channels = [str(x["label"]) for x in validated_items[idx_it + 1 :]]
                                    break
                    finally:
                        # Immediately warm-release HSFZ TCP 6801 / COM handle BEFORE releasing the arbiter mutex
                        # so MCP/AI never gets blocked by an open UI socket/COM port!
                        if _owns_ista_net and ran_ediabas_job and not latched_unresolved and client is not None:
                            released = False
                            try:
                                if hasattr(client, "release_ediabas_session"):
                                    released = bool(client.release_ediabas_session())
                            except Exception:
                                released = False
                            if not released and hasattr(client, "release_enet_session"):
                                try:
                                    client.release_enet_session()
                                except Exception:
                                    pass
                if yield_resp is not None:
                    return yield_resp
                if unres_resp is not None:
                    return unres_resp
                ok_channels = sum(
                    1
                    for lbl, r in readings.items()
                    if isinstance(r, dict)
                    and r.get("ok")
                    and isinstance(scalars.get(lbl), dict)
                    and scalars[lbl].get("ok")
                    and scalars[lbl].get("value") is not None
                )
                all_failed = (len(readings) > 0 and ok_channels == 0) or (len(readings) == 0 and budget_exceeded)
                partial_failed = (0 < ok_channels < len(readings)) or (budget_exceeded and ok_channels > 0)
                if all_failed and _owns_ista_net and _ui_iface_family(interface) == "enet":
                    # Invalidate cached ENET IP cleanly (clearing ip/vin/ts so uptime < 30s doesn't keep stale IP alive)
                    with _ui_enet_cache_lock:
                        if _ui_enet_cache["ip"] == eff_enet_ip:
                            _ui_enet_cache.update({"ip": "", "vin": "", "ts": 0.0})
                elif ok_channels > 0:
                    try:
                        def _finite_float_nonbool(sc_obj: dict[str, Any] | None) -> float | None:
                            if not sc_obj or not sc_obj.get("ok"):
                                return None
                            raw_v = sc_obj.get("value")
                            if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
                                return None
                            fv = float(raw_v)
                            return fv if math.isfinite(fv) else None

                        # Only update safety-relevant telemetry (RPM / speed / KL30) from vetted built-in presets,
                        # never from caller-supplied arbitrary custom item labels, and strictly normalize units.
                        rec_rpm: float | None = None
                        rec_speed_kmh: float | None = None
                        rec_volt: float | None = None
                        if not is_custom_items:
                            rpm_sc = scalars.get("rpm") if isinstance(scalars.get("rpm"), dict) else None
                            ibs_sc = scalars.get("ibs") if isinstance(scalars.get("ibs"), dict) else None
                            spd_sc = scalars.get("vehicle_speed") if isinstance(scalars.get("vehicle_speed"), dict) else None

                            rpm_raw = _finite_float_nonbool(rpm_sc)
                            rpm_unit = str((rpm_sc or {}).get("unit") or "").strip().lower()
                            if rpm_raw is not None and rpm_raw >= 0.0 and rpm_unit in ("", "rpm", "1/min", "u/min", "min-1", "/min"):
                                rec_rpm = rpm_raw

                            spd_raw = _finite_float_nonbool(spd_sc)
                            spd_unit = str((spd_sc or {}).get("unit") or "").strip().lower()
                            if spd_raw is not None and spd_raw >= 0.0:
                                if spd_unit in ("", "km/h", "kmh", "kph"):
                                    rec_speed_kmh = spd_raw
                                elif spd_unit in ("m/s", "mps"):
                                    rec_speed_kmh = round(spd_raw * 3.6, 3)
                                elif spd_unit == "mph":
                                    rec_speed_kmh = round(spd_raw * 1.60934, 3)

                            ibs_raw = _finite_float_nonbool(ibs_sc)
                            ibs_unit = str((ibs_sc or {}).get("unit") or "").strip().lower()
                            if ibs_raw is not None and 0.0 < ibs_raw <= 30.0 and ibs_unit in ("v", "volt", "volts"):
                                rec_volt = ibs_raw

                        eff_arbiter.record_vehicle_context(
                            interface=interface,
                            target_ip=eff_enet_ip,
                            vin=eff_vin_hint,
                            rpm=rec_rpm,
                            vehicle_speed_kmh=rec_speed_kmh,
                            voltage_v=rec_volt,
                        )
                    except Exception:
                        pass
                return 200, {
                    "ok": not all_failed,
                    **({"error_code": "ERR_ALL_CHANNELS_FAILED", "error": "All telemetry channel reads failed."} if all_failed else {}),
                    **({"partial": True} if partial_failed else {}),
                    **({"budget_exceeded": True, "skipped_channels": skipped_channels} if budget_exceeded else {}),
                    **({"items_truncated": True, "max_items": max_ui_items, "requested_items_count": len(full_items)} if items_truncated else {}),
                    "ts": time.time(),
                    "preset": preset_key,
                    "interface": interface,
                    "enet_ip": eff_enet_ip,
                    "scalars": scalars,
                    "readings": readings,
                    "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                }
            except BusConflictError as bce:
                return 409, {
                    "ok": False,
                    "error_code": "ERR_AI_PRIORITY_YIELD",
                    "error": f"Magistrala zajęta — UI ustąpiło: {bce}",
                    "error_en": f"Bus busy — the UI yielded: {bce}",
                    "shield": check_ai_priority_shield(cfg, eff_arbiter, eff_event_bus, arbiter_status=_arbiter_status_cached_external()),
                }
            except Exception as exc:
                return 502, {"ok": False, "error_code": "ERR_LIVE_READ_FAILED", "error": f"{type(exc).__name__}: {exc}"}
            finally:
                _live_poll_lock.release()

        status_code, payload = await asyncio.to_thread(_poll_once)
        return JSONResponse(_sanitize_json_strict(payload), status_code=status_code)

    return [
        Route("/api/state", api_state, methods=["GET"]),
        Route("/api/events/stream", api_events_stream, methods=["GET"]),
        Route("/api/telemetry/presets", api_telemetry_presets, methods=["GET"]),
        Route("/api/live/sample", api_live_sample, methods=["POST"]),
    ]

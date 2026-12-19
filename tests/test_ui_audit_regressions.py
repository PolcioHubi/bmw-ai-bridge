"""Focused regression tests for Zero-Write Cockpit UI, EventBus, and frontend invariants.

Deliberately import-light (no `winreg` / `server.py`) so the suite runs cleanly on Windows, Linux,
and macOS.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import bmw_ai_bridge.ui_server as ui_mod  # noqa: E402
from bmw_ai_bridge.arbiter import VehicleBusArbiter  # noqa: E402
from bmw_ai_bridge.config import (  # noqa: E402
    BridgeConfig,
    PathsConfig,
    SafetyConfig,
    UiConfig,
    WorkersConfig,
)
from bmw_ai_bridge.ui_events import McpUiEventBus, _safe_int, check_ai_priority_shield  # noqa: E402
from bmw_ai_bridge.ui_server import (  # noqa: E402
    _scan_backups,
    _validate_ui_enet_target,
    create_ui_app,
)

UI_STATIC = SRC / "bmw_ai_bridge" / "ui_static"


def _make_ui_cfg(tmp_path: Path) -> BridgeConfig:
    stub = tmp_path / "stub"
    for sub in ("esys", "psdz", "ista", "ediabas_bin", "ediabas_ecu", "sqlitedbs", "testmodules", "java", "classes"):
        (stub / sub).mkdir(parents=True, exist_ok=True)
    (stub / "BmwIstaBridge.exe").touch()
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=stub / "esys",
            psdz_home=stub / "psdz",
            ista_home=stub / "ista",
            ediabas_bin=stub / "ediabas_bin",
            ediabas_ecu=stub / "ediabas_ecu",
            ista_sqlitedbs=stub / "sqlitedbs",
            ista_testmodules=stub / "testmodules",
            java_home=stub / "java",
            data_dir=tmp_path / "data",
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=stub / "BmwIstaBridge.exe",
            esys_java_classes=stub / "classes",
        ),
        safety=SafetyConfig(
            bus_state_file=str(tmp_path / "bus_state.json"),
            bus_mutex_name=f"Local\\BmwUiAudit_{tmp_path.name}",
        ),
        ui=UiConfig(language="pl"),
    )
    cfg.ensure_data_dirs()
    return cfg


def _make_clear_arbiter(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> VehicleBusArbiter:
    arb = VehicleBusArbiter(
        mutex_name=cfg.safety.bus_mutex_name,
        state_file=Path(cfg.safety.bus_state_file),
    )
    monkeypatch.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    return arb


# --------------------------------------------------------------------------------------------------
# 1. ui_server.py: telemetry context poisoning guard, unit conversion, ENET discover latch, IP & symlinks
# --------------------------------------------------------------------------------------------------


def test_custom_items_cannot_poison_arbiter_safety_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Caller-supplied custom `items` with labels `rpm`/`vehicle_speed`/`ibs` must never overwrite
    SafetyGate-trusted live_ediabas telemetry in VehicleBusArbiter."""
    cfg = _make_ui_cfg(tmp_path)
    arb = _make_clear_arbiter(cfg, monkeypatch)
    arb.record_vehicle_context(
        vin="WBA5R1C07LFH12345",
        interface="ENET",
        target_ip="169.254.1.10",
        voltage_v=11.4,
        rpm=900.0,
        vehicle_speed_kmh=25.0,
    )
    eb = McpUiEventBus(cfg.paths.audit_dir)

    class _SpoofNet:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            assert (params or {}).get("timeout_ms") == 3000
            return {"ok": True, "sets": [{"STAT_FAKE_WERT": 0.0, "STAT_FAKE_EINH": "V"}]}

    app = create_ui_app(cfg, arbiter=arb, ista_net=_SpoofNet(), event_bus=eb)  # type: ignore[arg-type]
    with TestClient(app) as client:
        resp = client.post(
            "/api/live/sample",
            json={
                "interface": "ENET",
                "enet_ip": "169.254.1.10",
                "items": [
                    {"label": "rpm", "sgbd": "g_kombi", "job": "STATUS_LESEN", "args": "ARG;FAKE"},
                    {"label": "vehicle_speed", "sgbd": "g_kombi", "job": "STATUS_LESEN", "args": "ARG;FAKE"},
                    {"label": "ibs", "sgbd": "g_kombi", "job": "STATUS_LESEN", "args": "ARG;FAKE"},
                ],
            },
        )
    assert resp.status_code == 200 and resp.json()["ok"] is True, resp.text
    lv = arb.last_vehicle()
    assert lv["rpm"] == 900.0
    assert lv["vehicle_speed_kmh"] == 25.0
    assert lv["voltage_v"] == 11.4


def test_builtin_preset_normalizes_speed_units_and_rejects_bad_units(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vetted built-in preset must normalize m/s -> km/h and reject non-RPM / HV (>30 V) values."""
    cfg = _make_ui_cfg(tmp_path)
    arb = _make_clear_arbiter(cfg, monkeypatch)
    eb = McpUiEventBus(cfg.paths.audit_dir)

    class _UnitNet:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            p = params or {}
            args_u = str(p.get("args") or "").upper()
            if "INMOT" in args_u:
                return {"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 1200.0, "STAT_MOTORDREHZAHL_EINH": "1/min"}]}
            if "GESCHWINDIGKEIT_RAD" in args_u:
                return {"ok": True, "sets": [{"STAT_GESCHWINDIGKEIT_FZG_WERT": 10.0, "STAT_GESCHWINDIGKEIT_FZG_EINH": "m/s"}]}
            if "IPLAD" in args_u:
                return {"ok": True, "sets": [{"STAT_LADEDRUCK_WERT": 1050.0, "STAT_LADEDRUCK_EINH": "hPa"}]}
            if "ITKUM" in args_u:
                return {"ok": True, "sets": [{"STAT_KUEHLMITTELTEMPERATUR_WERT": 90.0, "STAT_KUEHLMITTELTEMPERATUR_EINH": "°C"}]}
            if "ITOEL" in args_u:
                return {"ok": True, "sets": [{"STAT_OELTEMPERATUR_WERT": 95.0, "STAT_OELTEMPERATUR_EINH": "°C"}]}
            # HV-like voltage (>30 V) must not be recorded as 12V KL30
            return {"ok": True, "sets": [{"STAT_U_BATT_WERT": 385.0, "STAT_U_BATT_EINH": "V"}]}

    app = create_ui_app(cfg, arbiter=arb, ista_net=_UnitNet(), event_bus=eb)  # type: ignore[arg-type]
    with TestClient(app) as client:
        resp = client.post(
            "/api/live/sample",
            json={"preset": "cockpit_sport_gauges", "interface": "ENET", "enet_ip": "169.254.1.10"},
        )
    assert resp.status_code == 200 and resp.json()["ok"] is True, resp.text
    lv = arb.last_vehicle()
    assert lv["rpm"] == 1200.0
    assert lv["vehicle_speed_kmh"] == pytest.approx(36.0)
    assert lv.get("voltage_v") is None


def test_enet_discover_unresolved_latches_vehicle_bus(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An UNKNOWN/process_left_running worker hang during enet_discover must latch the bus."""
    cfg = _make_ui_cfg(tmp_path)
    cfg.vehicle.default_enet_ip = ""
    arb = _make_clear_arbiter(cfg, monkeypatch)
    eb = McpUiEventBus(cfg.paths.audit_dir)

    class _HangingDiscoverNet:
        def __init__(self, _cfg: BridgeConfig) -> None:
            pass

        def close(self) -> None:
            pass

        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            assert cmd == "enet_discover"
            return {
                "ok": False,
                "execution_state": "UNKNOWN",
                "process_left_running": True,
                "timed_out": True,
                "pid": 54321,
                "process_name": "BmwIstaBridge.exe",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "enet_discover worker hung",
            }

    monkeypatch.setattr(ui_mod, "IstaDotNetClient", _HangingDiscoverNet)
    app = create_ui_app(cfg, arbiter=arb, event_bus=eb)
    with TestClient(app) as client:
        resp = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
    assert resp.status_code == 503
    body = resp.json()
    assert body["ok"] is False and body["bus_latched_unresolved"] is True
    latch = arb.get_unresolved_operation()
    assert isinstance(latch, dict) and latch.get("active") is True
    assert latch.get("operation") == "ui_live_enet_discover"


@pytest.mark.parametrize("bad_ip", ["0.0.0.0", "::", "224.0.0.1", "8.8.8.8", "::ffff:8.8.8.8"])
def test_validate_ui_enet_target_rejects_unspecified_multicast_and_public(bad_ip: str) -> None:
    assert _validate_ui_enet_target("ENET", bad_ip) is not None


@pytest.mark.parametrize("good_ip", ["169.254.1.10", "169.254.1.10:6801", "192.168.1.50", "127.0.0.1"])
def test_validate_ui_enet_target_allows_local_private_targets(good_ip: str) -> None:
    assert _validate_ui_enet_target("ENET", good_ip) is None


def test_scan_backups_ignores_symlink_escape(tmp_path: Path) -> None:
    backups_dir = tmp_path / "backups"
    backups_dir.mkdir()
    outside = tmp_path / "outside_secret"
    outside.mkdir()
    (outside / "golden_manifest.json").write_text('{"ok": true, "vin": "WBA5R1C07LFH12345"}', encoding="utf-8")
    (outside / "secret.txt").write_text("top-secret", encoding="utf-8")
    link = backups_dir / "linked_escape"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("OS environment does not permit creating directory symlinks without elevation")
    rows = _scan_backups(backups_dir)
    assert all(r.get("name") != "linked_escape" for r in rows), rows


def test_ista_endpoints_sanitize_surrogates_and_nan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_ui_cfg(tmp_path)
    arb = _make_clear_arbiter(cfg, monkeypatch)
    eb = McpUiEventBus(cfg.paths.audit_dir)

    class _DirtyKb:
        def search_documents(self, *a: Any, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "results": [{"doc_id": "D1", "title": "Bad\ud800Text", "score": float("nan")}]}

        def lookup_fault_in_kb(self, *a: Any, **kw: Any) -> dict[str, Any]:
            return {"ok": True, "fault_hex": "8041B6", "note": "Lone\udc00Surrogate", "val": float("inf")}

        def close(self) -> None:
            pass

    app = create_ui_app(cfg, arbiter=arb, ista_kb=_DirtyKb(), event_bus=eb)  # type: ignore[arg-type]
    with TestClient(app) as client:
        r_s = client.get("/api/ista/search?q=test")
        assert r_s.status_code == 200
        assert r_s.json()["results"][0]["score"] is None
        r_f = client.get("/api/ista/fault/8041B6")
        assert r_f.status_code == 200
        assert r_f.json()["val"] is None


# --------------------------------------------------------------------------------------------------
# 2. ui_events.py: malformed state fail-closed, corrupt recovery, short confirm_plan_hash guard
# --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"pending_plan_until": "not-a-float", "pending_plan_hash_prefix": "abcdef123456"},
        {"ai_active_until": "corrupt"},
        {"ai_active": True, "last_event_ts": "bad-ts"},
        {"active_by_pid": {"999999": {"ts": "bad-ts"}}},
        {"active_by_pid": "not-a-dict"},
    ],
)
def test_malformed_live_state_numeric_fields_fail_closed_to_unresolved_latch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_payload: dict[str, Any]
) -> None:
    cfg = _make_ui_cfg(tmp_path)
    arb = _make_clear_arbiter(cfg, monkeypatch)
    eb = McpUiEventBus(cfg.paths.audit_dir)
    eb.state_file.write_text(json.dumps(bad_payload), encoding="utf-8")

    st = eb.read_live_state()
    assert st.get("state_read_error"), st
    shield = check_ai_priority_shield(cfg, arb, eb, live_state=st)
    assert shield["live_polling_allowed"] is False
    assert shield["shield_state"] == "UNRESOLVED_LATCH"


def test_check_ai_priority_shield_fails_closed_on_direct_malformed_live_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_ui_cfg(tmp_path)
    arb = _make_clear_arbiter(cfg, monkeypatch)
    eb = McpUiEventBus(cfg.paths.audit_dir)
    shield = check_ai_priority_shield(cfg, arb, eb, live_state={"pending_plan_until": "bad"})
    assert shield["live_polling_allowed"] is False
    assert shield["shield_state"] == "UNRESOLVED_LATCH"


def test_unresolved_bool_pid_is_never_stored_as_pid_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """JSON `pid: true` must not be coerced to PID 1 when latching unresolved operations."""
    cfg = _make_ui_cfg(tmp_path)
    arb = _make_clear_arbiter(cfg, monkeypatch)
    eb = McpUiEventBus(cfg.paths.audit_dir)

    class _BoolPidNet:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            return {
                "ok": False,
                "execution_state": "UNKNOWN",
                "process_left_running": True,
                "pid": True,
                "process_name": "BmwIstaBridge.exe",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "stuck with bool pid",
            }

    app = create_ui_app(cfg, arbiter=arb, ista_net=_BoolPidNet(), event_bus=eb)  # type: ignore[arg-type]
    with TestClient(app) as client:
        resp = client.post(
            "/api/live/sample",
            json={
                "interface": "ENET",
                "enet_ip": "169.254.1.10",
                "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}],
            },
        )
    assert resp.status_code == 503 and resp.json().get("bus_latched_unresolved") is True
    latch = arb.get_unresolved_operation()
    assert isinstance(latch, dict) and latch.get("active") is True
    assert latch.get("pid") is None


def test_write_state_recovers_from_corrupt_existing_numeric_fields(tmp_path: Path) -> None:
    assert _safe_int(float("inf"), 7) == 7
    assert _safe_int(float("nan"), 7) == 7
    assert _safe_int(True, 7) == 7

    eb = McpUiEventBus(tmp_path / "audit")
    eb.audit_dir.mkdir(parents=True, exist_ok=True)
    eb.state_file.write_text(
        '{"tool_call_count": Infinity, "pending_plan_hash_prefix": "abcdef123456", '
        '"pending_plan_until": Infinity, "ai_active_until": Infinity, '
        '"active_by_pid": {"123": {"ts": "bad", "inflight_count": Infinity}}}',
        encoding="utf-8",
    )
    cid = eb.on_tool_start("ista_vin_decode", {"vin": "WBA5R1C07LFH12345"})
    eb.on_tool_end(cid, "ista_vin_decode", {"vin": "WBA5R1C07LFH12345"}, {"ok": True})
    st = eb.read_live_state()
    assert not st.get("state_read_error"), st
    assert st["current_tool"] == "ista_vin_decode"
    assert st["tool_call_count"] >= 1
    assert st["pending_plan_hash_prefix"] == ""
    assert st["pending_plan_until"] == 0.0
    assert isinstance(st["ai_active_until"], float) and st["ai_active_until"] <= time.time() + 10.0


def test_short_or_rejected_plan_hash_cannot_clear_active_pending_plan(tmp_path: Path) -> None:
    eb = McpUiEventBus(tmp_path / "audit")
    c1 = eb.on_tool_start("esys_coding_execute", {"dry_run": True, "ecu": "BDC"})
    eb.on_tool_end(
        c1,
        "esys_coding_execute",
        {"dry_run": True, "ecu": "BDC"},
        {"ok": True, "plan_registered": True, "plan_hash": "abcdef1234567890", "plan_ttl_seconds": 180},
    )
    assert eb.read_live_state()["pending_plan_hash_prefix"] == "abcdef123456"

    # Attempt with a 1-char prefix and ERR_INVALID_PLAN_HASH must NOT clear the active pending plan!
    c2 = eb.on_tool_start("esys_coding_execute", {"dry_run": False, "confirm_plan_hash": "a"})
    eb.on_tool_end(
        c2,
        "esys_coding_execute",
        {"dry_run": False, "confirm_plan_hash": "a"},
        {"ok": False, "error_code": "ERR_INVALID_PLAN_HASH", "error": "Invalid plan hash"},
    )
    st_after_bad = eb.read_live_state()
    assert st_after_bad["pending_plan_hash_prefix"] == "abcdef123456"
    assert st_after_bad["pending_plan_until"] > time.time()

    # Exact matching 12+ char hash on successful execution DOES clear it
    c3 = eb.on_tool_start("esys_coding_execute", {"dry_run": False, "confirm_plan_hash": "abcdef1234567890"})
    eb.on_tool_end(
        c3,
        "esys_coding_execute",
        {"dry_run": False, "confirm_plan_hash": "abcdef1234567890"},
        {"ok": True},
    )
    assert eb.read_live_state()["pending_plan_hash_prefix"] == ""


# --------------------------------------------------------------------------------------------------
# 3. Frontend structural & accessibility invariants (app.js / index.html)
# --------------------------------------------------------------------------------------------------


def test_frontend_accessibility_and_state_sync_invariants() -> None:
    js_files = sorted((UI_STATIC / "js").glob("*.js"))
    assert js_files, "expected modular JS files under ui_static/js/"
    app_js = "\n".join(p.read_text(encoding="utf-8") for p in js_files)
    index_html = (UI_STATIC / "index.html").read_text(encoding="utf-8")

    # All clickable media-item containers must be semantic <button>, never <div>
    assert '<div class="media-item"' not in app_js
    assert 'mediaDialog.addEventListener("close"' in app_js
    assert "if (mediaDialog?.open) return;" in app_js

    # rerenderLocalizedPanels must repaint state.latest with { repaint: true } before overlaying SSE error shield
    # so an active HTTP 409 yield banner is preserved and re-translated rather than dismissed on language switch.
    block = app_js[app_js.index("function rerenderLocalizedPanels()"):]
    block = block[: block.index("\n  function applyUiLang")]
    assert "applyStateSnapshot(state.latest, { repaint: true })" in block
    assert block.index("applyStateSnapshot(state.latest, { repaint: true })") < block.index("renderUnknownBusShield(true)")
    assert "if (!repaint) {" in app_js

    # resetTelemetryBuffer must clear lastRawReadingRows and reset gauges
    rt_block = app_js[app_js.index("function resetTelemetryBuffer("):]
    rt_block = rt_block[: rt_block.index("\n  function toggleDemoMode")]
    assert "state.lastRawReadingRows = null" in rt_block
    assert 'updateInstrument("inst-rpm", null' in rt_block

    # Cheat sheet search inputs have sr-only labels and E-Sys subviews carry role="tabpanel"
    assert 'for="cs-query"' in index_html
    assert 'for="cs-caf"' in index_html
    assert 'aria-controls="sub-svt"' in index_html
    assert 'id="sub-svt" role="tabpanel"' in index_html

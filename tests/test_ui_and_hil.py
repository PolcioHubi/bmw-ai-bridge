"""Wave 14 zero-write UI cockpit & AI shield and UI live road-test ENET autodiscovery regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest


def test_wave14_zero_write_ui_cockpit_and_ai_shield(cfg, tmp_path, monkeypatch):
    """Wave 14: read-only BMW AI Bridge Cockpit + AI-Priority Yield + MCP Narrator + Path Safety."""
    import copy
    import time
    from starlette.testclient import TestClient

    from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
    from bmw_ai_bridge.server import create_server
    from bmw_ai_bridge.ui_events import McpUiEventBus, narrate_mcp_event
    from bmw_ai_bridge.ui_server import create_ui_app, run_ui_server

    # 1. Loopback-only enforcement
    with pytest.raises(ValueError, match="non-loopback"):
        run_ui_server(cfg, host="0.0.0.0", port=8765)

    # 2. Isolated config + event bus + arbiter + fake read-only ista_net
    cfg_l = copy.deepcopy(cfg)
    cfg_l.paths.data_dir = tmp_path / "data"
    cfg_l.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.audit_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.paths.backups_dir.mkdir(parents=True, exist_ok=True)
    cfg_l.safety.bus_mutex_name = f"Local\\BmwAiBridge_W14UI_{tmp_path.name}"
    cfg_l.safety.bus_state_file = str(tmp_path / "w14_ui_bus.json")

    orch = ExecutionOrchestrator(cfg_l)
    try:
        mcp = create_server(cfg_l, orchestrator=orch)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})

        # Trigger a real offline MCP tool call and confirm event bus + Polish narrator captured it!
        vin_res = json.loads(tools["ista_vin_decode"].fn(vin="WBXHT3C30G5E00001"))
        assert vin_res["ok"] is True

        eb = McpUiEventBus(cfg_l.paths.audit_dir)
        live_st = eb.read_live_state()
        assert live_st["current_tool"] == "ista_vin_decode", live_st
        assert live_st["current_phase"] == "ISTA_RESEARCH", live_st
        assert "VIN" in live_st["narration_pl"], live_st
        evts = eb.read_recent_events(limit=10)
        assert len(evts) >= 2 and any(e.get("tool") == "ista_vin_decode" and e.get("stage") == "end" for e in evts), evts

        # Verify narrator for high-risk live coding vs dry-run
        n_sim = narrate_mcp_event("esys_coding_execute", {"dry_run": True, "ecu": "BDC"}, stage="start")
        n_live = narrate_mcp_event("esys_coding_execute", {"dry_run": False, "ecu": "BDC"}, stage="start")
        assert n_sim["phase"] == "CODING_SIM" and n_live["phase"] == "CODING_LIVE" and n_live["severity"] == "warning"

        # Build Zero-Write UI Starlette app with fake ista_net
        calls: list[dict] = []

        class _FakeIstaNet:
            def __init__(self):
                self.mode = "ok"

            def call(self, cmd, params=None, **kw):
                calls.append({"cmd": cmd, "params": params})
                if self.mode == "unknown":
                    return {
                        "ok": False,
                        "execution_state": "UNKNOWN",
                        "process_left_running": True,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": "APIBUSY stuck",
                        "process_name": "BmwIstaBridge.exe",
                    }
                return {"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 815.0, "STAT_MOTORDREHZAHL_WERT_EINH": "1/min"}]}

        fake_net = _FakeIstaNet()
        app = create_ui_app(cfg_l, arbiter=orch.arbiter, ista_kb=orch.ista_kb, ista_net=fake_net, event_bus=eb)
        client = TestClient(app)

        # 3. Static assets + security headers
        r_idx = client.get("/")
        assert r_idx.status_code == 200 and "BMW AI Bridge Cockpit (read-only)" in r_idx.text and "BMW AI Bridge</span>" in r_idx.text
        assert r_idx.headers.get("x-content-type-options") == "nosniff"
        assert r_idx.headers.get("x-frame-options") == "DENY"
        assert client.get("/static/styles.css").status_code == 200
        assert client.get("/static/app.js").status_code == 200
        assert client.get("/boot-lang.js").status_code == 200
        assert client.get("/js/boot.js").status_code == 200
        assert client.get("/css/tokens.css").status_code == 200
        assert client.get("/static/../../pyproject.toml").status_code == 404
        assert client.get("/js/../../pyproject.toml").status_code == 404
        assert client.get("/css/../../pyproject.toml").status_code == 404
        r_sse_head = client.head("/api/events/stream")
        assert r_sse_head.status_code == 200
        assert "text/event-stream" in (r_sse_head.headers.get("content-type") or "")

        # 4. State, ISTA VIN, E-Sys overview, Telemetry presets
        r_st = client.get("/api/state")
        assert r_st.status_code == 200 and r_st.json()["zero_write_enforced"] is True
        r_vin = client.get("/api/ista/vin/WBXHT3C30G5E00001")
        assert r_vin.status_code == 200 and r_vin.json()["ok"] is True
        r_esys = client.get("/api/esys/overview")
        assert r_esys.status_code == 200 and r_esys.json()["dictionaries"]["fsc_count"] >= 60
        r_pre = client.get("/api/telemetry/presets")
        assert r_pre.status_code == 200 and "cockpit_sport_gauges" in r_pre.json()["gauge_presets"]

        # 5. Path traversal strictly blocked on /api/media and /api/esys/file
        assert client.get("/api/media/../../config/bridge.toml").status_code == 404
        assert client.get("/api/esys/file?scope=exports&rel=../../config/bridge.toml").status_code == 404

        # 6. Strict Zero-Write enforcement: mutating EDIABAS jobs rejected with 403 without touching worker!
        calls.clear()
        r_mut = client.post("/api/live/sample", json={
            "items": [{"label": "bad", "sgbd": "bdc", "job": "FS_LOESCHEN", "args": ""}]
        })
        assert r_mut.status_code == 403 and r_mut.json()["error_code"] == "ERR_SAFETY_BLOCKED"
        assert len(calls) == 0

        # 7. AI-Priority Yield Shield: while AI is active, live polling yields with 409 and sends 0 bus packets!
        cid = eb.on_tool_start("esys_coding_execute", {"dry_run": False, "ecu": "BDC"})
        r_yield = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
        assert r_yield.status_code == 409 and r_yield.json()["error_code"] == "ERR_AI_PRIORITY_YIELD"
        assert len(calls) == 0
        # End AI call and expire cooldown to test clean CLEAR read-only sample
        eb.on_tool_end(cid, "esys_coding_execute", {"dry_run": False, "ecu": "BDC"}, {"ok": True})
        st_raw = json.loads(eb.state_file.read_text(encoding="utf-8"))
        st_raw["ai_active_until"] = time.time() - 5.0
        eb.state_file.write_text(json.dumps(st_raw), encoding="utf-8")

        r_ok = client.post("/api/live/sample", json={
            "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]
        })
        assert r_ok.status_code == 200 and r_ok.json()["ok"] is True
        assert r_ok.json()["scalars"]["rpm"]["value"] == 815.0
        assert len(calls) == 1

        # 8. UNKNOWN/process_left_running on read-only UI live sample MUST latch bus persistently!
        fake_net.mode = "unknown"
        r_unres = client.post("/api/live/sample", json={
            "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]
        })
        assert r_unres.status_code == 503 and r_unres.json().get("bus_latched_unresolved") is True
        assert (orch.arbiter.status().get("unresolved_operation") or {}).get("active") is True

        # Subsequent sample MUST yield with 409 UNRESOLVED_LATCH!
        r_after = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
        assert r_after.status_code == 409 and r_after.json()["shield"]["shield_state"] == "UNRESOLVED_LATCH"
    finally:
        orch.close()


def test_ui_live_road_test_enet_autodiscovery_speed_boost_and_ro_timeout(cfg, tmp_path, monkeypatch):
    """Live road-test regressions: Sport Gauges speed+boost, ENET auto-discovery in UI, and non-latching clean RO apiBreak."""
    import copy
    from starlette.testclient import TestClient
    import bmw_ai_bridge.ui_server as ui_mod
    from bmw_ai_bridge.arbiter import VehicleBusArbiter
    from bmw_ai_bridge.ui_events import McpUiEventBus

    # 1. Sport Gauges preset MUST include vehicle_speed (g_dsc) & boost_actual (g_motor)
    sport_items = ui_mod.UI_GAUGE_PRESETS["cockpit_sport_gauges"]["items"]
    labels = {it["label"]: it for it in sport_items}
    assert "vehicle_speed" in labels and labels["vehicle_speed"]["sgbd"] == "g_dsc"
    assert "boost_actual" in labels and labels["boost_actual"]["sgbd"] == "g_motor"

    cfg_u = copy.deepcopy(cfg)
    cfg_u.paths.data_dir = tmp_path
    cfg_u.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg_u.safety.bus_mutex_name = f"Local\\TestUiRoad_{tmp_path.name}"
    cfg_u.vehicle.default_enet_ip = ""
    cfg_u.ensure_data_dirs()

    arb = VehicleBusArbiter(mutex_name=cfg_u.safety.bus_mutex_name, state_file=Path(cfg_u.safety.bus_state_file))
    monkeypatch.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    eb = McpUiEventBus(cfg_u.paths.audit_dir)

    calls: list[dict] = []

    class _FakeOwnedClient:
        def __init__(self, _cfg):
            self.mode = "ok"

        def close(self):
            pass

        def call(self, cmd, params=None, **kw):
            p = dict(params or {})
            calls.append({"cmd": cmd, "params": p})
            if cmd == "enet_discover":
                return {
                    "ok": True,
                    "vehicles": [{"ip": "169.254.3.10", "vin": "WBXHT3C30G5E00001", "protocol": "HSFZ"}],
                }
            if self.mode == "ro_clean_break":
                return {
                    "ok": False,
                    "timed_out": True,
                    "process_left_running": False,
                    "error_code": 1,
                    "error_text": "API-0001: USER BREAK",
                    "error": "API-0001: USER BREAK",
                }
            args_u = str(p.get("args") or "").upper()
            if "INMOT" in args_u:
                return {"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 1515.0, "STAT_MOTORDREHZAHL_EINH": "1/min"}]}
            if "GESCHWINDIGKEIT_RAD" in args_u:
                return {"ok": True, "sets": [{"STAT_GESCHWINDIGKEIT_FZG_WERT": 40.0, "STAT_GESCHWINDIGKEIT_FZG_EINH": "km/h"}]}
            if "IPLAD" in args_u:
                return {"ok": True, "sets": [{"STAT_LADEDRUCK_WERT": 1171.4, "STAT_LADEDRUCK_EINH": "hPa"}]}
            if "ITKUM" in args_u:
                return {"ok": True, "sets": [{"STAT_KUEHLMITTELTEMPERATUR_WERT": 103.5, "STAT_KUEHLMITTELTEMPERATUR_EINH": "°C"}]}
            if "ITOEL" in args_u:
                return {"ok": True, "sets": [{"STAT_OELTEMPERATUR_WERT": 101.25, "STAT_OELTEMPERATUR_EINH": "°C"}]}
            return {"ok": True, "sets": [{"STAT_U_BATT_WERT": 14.845, "STAT_U_BATT_EINH": "V"}]}

    holder: list[_FakeOwnedClient] = []

    def _make_fake(c):
        inst = _FakeOwnedClient(c)
        holder.append(inst)
        return inst

    monkeypatch.setattr(ui_mod, "IstaDotNetClient", _make_fake)
    app = ui_mod.create_ui_app(cfg_u, arbiter=arb, event_bus=eb)
    client = TestClient(app)

    # 2. First poll auto-discovers 169.254.3.10 + VIN and records RPM, speed & voltage in vehicle context
    r1 = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
    assert r1.status_code == 200 and r1.json()["ok"] is True, r1.text
    d1 = r1.json()
    assert d1["enet_ip"] == "169.254.3.10"
    assert d1["scalars"]["vehicle_speed"]["value"] == 40.0
    assert d1["scalars"]["boost_actual"]["value"] == 1171.4
    lv = arb.last_vehicle()
    assert lv.get("vin") == "WBXHT3C30G5E00001"
    assert lv.get("target_ip") == "169.254.3.10"
    assert lv.get("rpm") == 1515.0
    assert lv.get("vehicle_speed_kmh") == 40.0
    assert lv.get("voltage_v") == 14.845
    assert sum(1 for c in calls if c["cmd"] == "enet_discover") == 1

    # 3. Second poll reuses cached ENET IP (no redundant enet_discover broadcast)
    r2 = client.post("/api/live/sample", json={"preset": "cockpit_sport_gauges"})
    assert r2.status_code == 200 and r2.json()["ok"] is True
    assert sum(1 for c in calls if c["cmd"] == "enet_discover") == 1

    # 4. Clean read-only apiBreak timeout (process_left_running=False) MUST NOT latch unresolved_operation!
    holder[0].mode = "ro_clean_break"
    r3 = client.post("/api/live/sample", json={"items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]})
    assert r3.status_code == 200 and r3.json()["ok"] is False
    assert r3.json().get("bus_latched_unresolved") is not True
    assert not (arb.status().get("unresolved_operation") or {}).get("active")

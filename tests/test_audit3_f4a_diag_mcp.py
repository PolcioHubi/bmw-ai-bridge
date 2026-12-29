"""Offline regression tests for Audit 3 Wave 4A (#37-#47): diagnostics, EDR, VIN, DTC, orchestrator, and MCP responses."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from bmw_ai_bridge.arbiter import VehicleBusArbiter  # noqa: E402
from bmw_ai_bridge.config import BridgeConfig, load_config  # noqa: E402
from bmw_ai_bridge.diagnostics import (  # noqa: E402
    AuditVerdictBuilder,
    EdiabasScanner,
    is_ecu_not_fitted_response,
    is_ecu_transport_error,
)
from bmw_ai_bridge.diagnostics.scanner import project_decoded_dtc  # noqa: E402
from bmw_ai_bridge.mcp_helpers.responses import (  # noqa: E402
    collect_ediabas_vin_candidates,
    json_bounded,
    parse_dtc_hex,
)
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec  # noqa: E402
from bmw_ai_bridge.safety import SafetyGate  # noqa: E402
from bmw_ai_bridge.server import create_server  # noqa: E402
from bmw_ai_bridge.server_helpers.health_audit_helpers import (  # noqa: E402
    classify_edr_slot,
    is_populated_edr,
)
from bmw_ai_bridge.server_helpers.vin_telemetry import (  # noqa: E402
    _extract_ecu_vin_from_result,
    extract_ecu_vin_info,
)
from bmw_ai_bridge.tools.context import ServerContext  # noqa: E402
from bmw_ai_bridge.tools.ediabas_tools import register_ediabas_tools  # noqa: E402
from bmw_ai_bridge.tools.ista_live_tools import register_ista_live_tools  # noqa: E402
from bmw_ai_bridge.tools.setup_tools import register_setup_tools  # noqa: E402


class _FakeMcp:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, **kwargs: Any) -> Any:
        def _dec(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _dec


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "data"
    for d in (cfg.paths.data_dir, cfg.paths.backups_dir, cfg.paths.exports_dir, cfg.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)
    cfg.safety.bus_mutex_name = ""
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.block_writes_on_external_bus_holders = False
    return cfg


def _make_ctx(tmp_path: Path, ista_net: Any = None) -> tuple[BridgeConfig, ServerContext, VehicleBusArbiter, SafetyGate]:
    cfg = _make_cfg(tmp_path)
    arbiter = VehicleBusArbiter(mutex_name="", state_file=Path(cfg.safety.bus_state_file))
    safety = SafetyGate(cfg)
    orch = ExecutionOrchestrator(cfg, arbiter=arbiter, safety=safety, ista_net=ista_net)
    ctx = ServerContext(cfg, orch)
    return cfg, ctx, arbiter, safety


# =============================================================================
# #37 & #38 — EDR independent alarm + 3-state classification
# =============================================================================


class TestAudit3Edr37And38:
    def test_38_three_state_edr_classifier(self) -> None:
        # 1. Metadata-only (_TEXT / _ID) MUST stay unknown (never confirmed_empty)
        meta_only = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"EDR_STAT_TEXT": "No crash stored", "EDR_SLOT_ID": 1},
            ],
        }
        c_meta = classify_edr_slot(meta_only)
        assert c_meta.state == "unknown"

        # 2. Unrecognized non-hex text MUST stay unknown
        unrec_text = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"EDR_DATA": "NO_DATA_AVAILABLE"},
            ],
        }
        c_text = classify_edr_slot(unrec_text)
        assert c_text.state == "unknown"
        assert "unrecognized" in c_text.reason.lower()

        # 3. Incomplete read (unread_fields_count > 0) with zero payload MUST stay unknown
        incomplete_empty = {
            "ok": True,
            "unread_fields_count": 1,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"EDR_DATA": "00 00 00 00"},
            ],
        }
        c_inc = classify_edr_slot(incomplete_empty)
        assert c_inc.state == "unknown"
        assert c_inc.partial_read is True

        # 4. Complete read with recognized empty hex / numeric sentinels -> confirmed_empty
        valid_empty = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"EDR_DATA": "00 00 FF FF", "EDR_COUNT": 0},
            ],
        }
        c_empty = classify_edr_slot(valid_empty)
        assert c_empty.state == "confirmed_empty"
        assert is_populated_edr(valid_empty["sets"]) is False

        # 5. Populated crash data -> populated (even if partial read!)
        populated = {
            "ok": True,
            "unread_fields_count": 1,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"EDR_DATA": "00 01 23 45"},
            ],
        }
        c_pop = classify_edr_slot(populated)
        assert c_pop.state == "populated"
        assert c_pop.partial_read is True
        assert is_populated_edr(populated["sets"]) is True

    @pytest.mark.parametrize(
        "slot1,slot2,expected_verdict,expected_records,expect_errors",
        [
            # Both orders: populated + unreadable -> HIGH_RISK (never downgraded to REVIEW!)
            (
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "01 23 45"}]},
                {"ok": False, "error_text": "IFH-0003: timeout"},
                "HIGH_RISK",
                1,
                True,
            ),
            (
                {"ok": False, "error_text": "IFH-0003: timeout"},
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "01 23 45"}]},
                "HIGH_RISK",
                1,
                True,
            ),
            # Both confirmed empty -> PASS (when all other checks pass)
            (
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "00 00 00"}]},
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "FF FF FF"}]},
                "PASS",
                0,
                False,
            ),
            # Both metadata-only / unavailable -> REVIEW (never PASS!)
            (
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_STAT_TEXT": "OK"}]},
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "UNKNOWN_FORMAT"}]},
                "REVIEW",
                0,
                True,
            ),
            # Both populated -> HIGH_RISK with 2 records
            (
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "11 22"}]},
                {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"EDR_DATA": "33 44"}]},
                "HIGH_RISK",
                2,
                False,
            ),
        ],
    )
    def test_37_38_edr_verdict_independence_and_orders(
        self,
        slot1: dict[str, Any],
        slot2: dict[str, Any],
        expected_verdict: str,
        expected_records: int,
        expect_errors: bool,
    ) -> None:
        vb = AuditVerdictBuilder(required_checks=("acsm_edr_crash_check",))
        crash_records: list[dict[str, Any]] = []
        edr_errors: list[str] = []
        confirmed_empty = 0
        for idx, res in ((1, slot1), (2, slot2)):
            cls = classify_edr_slot(res)
            if cls.state == "populated":
                crash_records.append({"record": idx})
                if cls.partial_read:
                    edr_errors.append(f"slot_{idx}: {cls.reason}")
            elif cls.state == "confirmed_empty":
                confirmed_empty += 1
            else:
                edr_errors.append(f"slot_{idx}: {cls.reason}")
        if crash_records:
            vb.fail("acsm_edr_crash_check", f"EDR crash data in {len(crash_records)} slot(s)")
        if edr_errors:
            if crash_records:
                vb.warn("acsm_edr_completeness", f"Unreadable/unknown slot(s): {edr_errors}")
            else:
                vb.unavailable("acsm_edr_crash_check", f"Unreadable/unknown slot(s): {edr_errors}")
        elif not crash_records and confirmed_empty == 2:
            vb.ok("acsm_edr_crash_check", "Confirmed empty")

        bundle = vb.build(vehicle_responded=True)
        assert bundle["verdict"] == expected_verdict
        assert len(crash_records) == expected_records
        assert bool(edr_errors) is expect_errors


# =============================================================================
# #39 — Distinguish optional ECU absence from transport/read error in reboot_ecus
# =============================================================================


class TestAudit3RebootEcus39:
    def test_39_not_fitted_vs_transport_classifier(self) -> None:
        assert is_ecu_not_fitted_response({"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}) is True
        assert is_ecu_not_fitted_response({"ok": False, "error_text": "ECU_NOT_RESPONDING"}) is True
        assert is_ecu_not_fitted_response({"ok": False, "error_text": "IFH-0003: DATATRANSMISSION TO INTERFACE DISTURBED"}) is False
        assert is_ecu_transport_error({"ok": False, "error_text": "IFH-0003: DATATRANSMISSION TO INTERFACE DISTURBED"}) is True

    def test_39_reboot_all_stops_on_ident_transport_error_and_preserves_completed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[tuple[str, str]] = []

        class _FakeIsta:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_init":
                    return {"ok": True}
                sg = str(params.get("sgbd", ""))
                job = str(params.get("job", ""))
                calls.append((sg, job))
                if sg == "g_kombi" and job == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                if sg == "g_kombi" and job == "STEUERGERAETE_RESET":
                    return {"ok": True, "job_status": "OKAY"}
                if sg == "g_dsc" and job == "IDENT":
                    return {"ok": False, "error_text": "IFH-0003: DATATRANSMISSION TO INTERFACE DISTURBED"}
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

            def ediabas_end(self) -> dict[str, Any]:
                return {"ok": True, "released": True}

        cfg, ctx, arbiter, _safety = _make_ctx(tmp_path, ista_net=_FakeIsta())
        arbiter.record_vehicle_context(
            vin="WBA5A5C50FD123456",
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.2,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            architecture="BN2020",
            telemetry_source="live_ediabas",
        )
        monkeypatch.setattr(
            "bmw_ai_bridge.tools.ista_live_tools.UNIVERSAL_SCAN_GROUPS",
            {"BN2020": ["g_kombi", "g_dsc", "g_mmi"]},
        )
        mcp = _FakeMcp()
        register_ista_live_tools(mcp, ctx)
        fn = mcp.tools["ista_abl_session"]

        dry = json.loads(
            fn(
                action="reboot_ecus",
                ecu_sgbds=["ALL"],
                vin="WBA5A5C50FD123456",
                interface="ENET",
                enet_ip="169.254.1.1",
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        assert dry["ok"] is True
        ph = dry["plan_hash"]

        live = json.loads(
            fn(
                action="reboot_ecus",
                ecu_sgbds=["ALL"],
                vin="WBA5A5C50FD123456",
                interface="ENET",
                enet_ip="169.254.1.1",
                confirm_vehicle_stationary_pn_brake=True,
                confirm_plan_hash=ph,
                dry_run=False,
            )
        )
        assert live["ok"] is False
        assert live["error_code"] == "ERR_TRANSPORT_ERROR"
        assert live["rebooted_ok"] == 1
        assert live["rebooted_failed"] == 1
        assert live["completed_steps"] == ["g_kombi"]
        assert live["unexecuted_targets"] == ["g_mmi"]
        # g_mmi must NEVER be called and g_kombi must NOT be retried!
        assert calls == [("g_kombi", "IDENT"), ("g_kombi", "STEUERGERAETE_RESET"), ("g_dsc", "IDENT")]

    @pytest.mark.parametrize("missing,seen", [("g_mmi", False), ("g_mmi", True), ("g_dsc", False)])
    def test_39_reboot_all_skips_absent_optional_ecu_and_succeeds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing: str, seen: bool
    ) -> None:
        class _FakeIsta:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_init":
                    return {"ok": True}
                sg = str(params.get("sgbd", ""))
                job = str(params.get("job", ""))
                if sg == missing and job == "IDENT":
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
                return {"ok": True, "job_status": "OKAY", "sets": [{"JOB_STATUS": "OKAY"}]}

            def ediabas_end(self) -> dict[str, Any]:
                return {"ok": True, "released": True}

        cfg, ctx, arbiter, _safety = _make_ctx(tmp_path, ista_net=_FakeIsta())
        arbiter.record_vehicle_context(
            vin="WBA5A5C50FD123456",
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.2,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            architecture="BN2020",
            discovered_ecus={missing: "known_module"} if seen else {},
            telemetry_source="live_ediabas",
        )
        monkeypatch.setattr(
            "bmw_ai_bridge.tools.ista_live_tools.UNIVERSAL_SCAN_GROUPS",
            {"BN2020": [missing, "g_kombi"]},
        )
        mcp = _FakeMcp()
        register_ista_live_tools(mcp, ctx)
        fn = mcp.tools["ista_abl_session"]

        dry = json.loads(
            fn(
                action="reboot_ecus",
                ecu_sgbds=["ALL"],
                vin="WBA5A5C50FD123456",
                interface="ENET",
                enet_ip="169.254.1.1",
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        live = json.loads(
            fn(
                action="reboot_ecus",
                ecu_sgbds=["ALL"],
                vin="WBA5A5C50FD123456",
                interface="ENET",
                enet_ip="169.254.1.1",
                confirm_vehicle_stationary_pn_brake=True,
                confirm_plan_hash=dry["plan_hash"],
                dry_run=False,
            )
        )
        if seen or missing == "g_dsc":
            assert live["ok"] is False
            assert live["rebooted_ok"] == 0
            assert live["rebooted_failed"] == 1
            assert not any(row.get("skipped") for row in live["results"])
            return
        assert live["ok"] is True
        assert live["rebooted_ok"] == 1
        assert live["rebooted_failed"] == 0
        assert any(r.get("sgbd") == "g_mmi" and r.get("skipped") is True for r in live["results"])


# =============================================================================
# #40 — Integer DTC code conversion for F_HEX_CODE / F_ORT_HEX
# =============================================================================


class TestAudit3DtcInt40:
    def test_40_parse_dtc_hex_int_vs_str_and_guards(self) -> None:
        # int 10927 == 0x2AAF -> MUST be "2AAF", NEVER "010927"!
        assert parse_dtc_hex({"F_HEX_CODE": 10927}) == "2AAF"
        assert parse_dtc_hex({"F_ORT_HEX": 10927}) == "2AAF"
        assert parse_dtc_hex({"F_HEX_CODE": 0x8041B6}) == "8041B6"
        # Text values interpreted per hex field semantics & explicit width preserved
        assert parse_dtc_hex({"F_HEX_CODE": "2AAF"}) == "2AAF"
        assert parse_dtc_hex({"F_HEX_CODE": "004530"}) == "004530"
        assert parse_dtc_hex({"F_ORT_HEX": "10927"}) == "010927"
        # Reject bool, negative, zero, overflow
        assert parse_dtc_hex({"F_HEX_CODE": True}) is None
        assert parse_dtc_hex({"F_HEX_CODE": False}) is None
        assert parse_dtc_hex({"F_ORT_HEX": -1}) is None
        assert parse_dtc_hex({"F_HEX_CODE": 0}) is None
        assert parse_dtc_hex({"F_HEX_CODE": 0x1000000}) is None
        assert parse_dtc_hex({"F_ORT_NR": True}) is None
        assert parse_dtc_hex({"F_ORT_NR": -5}) is None


# =============================================================================
# #41 — Collect all VIN candidates & detect conflicting full VINs across aliases
# =============================================================================


class TestAudit3VinConflict41:
    def test_41_collect_all_vin_candidates_detects_conflict_and_ignores_placeholder(self) -> None:
        vin_a = "WBA5A5C50FD111111"
        vin_b = "WBA5A5C50FD222222"

        # Placeholder in row 1, real VIN in row 2
        res_placeholder = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"FGNUMMER": "00000000000000000"},
                {"FGNUMMER": vin_a},
            ],
        }
        info_p = collect_ediabas_vin_candidates(res_placeholder)
        assert info_p["vin_conflict"] is False
        assert info_p["best_vin"] == vin_a

        # Two distinct full VINs on same key across sets -> vin_conflict=True, best_vin == ""
        res_conflict = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"FGNUMMER": vin_a},
                {"FGNUMMER": vin_b},
            ],
        }
        info_c = extract_ecu_vin_info(res_conflict)
        assert info_c["vin_conflict"] is True
        assert set(info_c["full_vins"]) == {vin_a, vin_b}
        assert info_c["best_vin"] == ""
        assert _extract_ecu_vin_from_result(res_conflict) == ""

    def test_41_scanner_repeated_alias_placeholder_does_not_hide_conflicting_vin(self) -> None:
        vin_a = "WBA5A5C50FD111111"
        vin_b = "WBA5A5C50FD222222"
        hook_calls: list[tuple[str, str, dict[str, Any]]] = []

        class _FakeIsta:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                sg = str(params.get("sgbd", ""))
                job = str(params.get("job", ""))
                if job == "IDENT":
                    if sg == "g_cas":
                        return {
                            "ok": True,
                            "sets": [
                                {"JOB_STATUS": "OKAY", "VARIANTE": "bdc_g05", "ID_SG_ADR": "0x40"},
                                {"FGNUMMER": vin_a},
                            ],
                        }
                    # Repeated alias for same physical ECU (bdc_g05, 0x40): placeholder row 1 + conflicting full VIN row 2 + partial loss
                    return {
                        "ok": True,
                        "unread_fields_count": 1,
                        "sets": [
                            {"JOB_STATUS": "OKAY", "VARIANTE": "bdc_g05", "ID_SG_ADR": "0x40"},
                            {"FGNUMMER": "00000000000000000"},
                            {"FGNUMMER": vin_b},
                        ],
                    }
                if job == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

        scanner = EdiabasScanner(ista_net=_FakeIsta())
        res = scanner.scan_ecus(
            ["g_cas", "g_zgw"],
            interface="ENET",
            remote_host="169.254.1.1",
            init_first=False,
            run_ident=True,
            read_dtcs=True,
            on_ident_hook=lambda sg, prg, ident: hook_calls.append((sg, prg, ident)),
        )
        # Hook MUST be called for BOTH g_cas and repeated alias g_zgw!
        assert [c[0] for c in hook_calls] == ["g_cas", "g_zgw"]
        assert any("Conflicting full 17-char VINs across ECU alias" in w for w in res.warnings)
        assert any("Partial EDIABAS result loss during IDENT" in w for w in res.warnings)


# =============================================================================
# #42 — Null remaining DTC count on failed/missing/partial post-clear read
# =============================================================================


class TestAudit3ClearFaults42:
    @pytest.mark.parametrize("mode", ["clear_rejected", "after_failed", "after_partial", "clean_empty"])
    def test_42_remaining_dtc_count_semantics(self, tmp_path: Path, mode: str) -> None:
        fs_reads = {"n": 0}

        class _FakeIsta:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_init":
                    return {"ok": True}
                job = str(params.get("job", ""))
                if job == "FS_LESEN":
                    fs_reads["n"] += 1
                    if fs_reads["n"] == 1:
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_HEX_CODE": "8041B6"}]}
                    if mode == "after_failed":
                        return {"ok": False, "error_text": "IFH-0003: timeout"}
                    if mode == "after_partial":
                        return {
                            "ok": True,
                            "unread_fields_count": 1,
                            "sets": [{"JOB_STATUS": "OKAY"}, {"F_HEX_CODE": "8041B6"}],
                        }
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                if job == "FS_LOESCHEN":
                    if mode == "clear_rejected":
                        return {"ok": False, "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT", "error_text": "rejected"}
                    return {"ok": True, "job_status": "OKAY"}
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

            def ediabas_end(self) -> dict[str, Any]:
                return {"ok": True, "released": True}

        cfg, ctx, arbiter, _safety = _make_ctx(tmp_path, ista_net=_FakeIsta())
        arbiter.record_vehicle_context(
            vin="WBA5A5C50FD123456",
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.2,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            architecture="BN2020",
            telemetry_source="live_ediabas",
        )
        mcp = _FakeMcp()
        register_ediabas_tools(mcp, ctx)
        fn = mcp.tools["ediabas_clear_faults"]

        dry = json.loads(
            fn(
                sgbd_list=["g_kombi"],
                vin="WBA5A5C50FD123456",
                interface="ENET",
                enet_ip="169.254.1.1",
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        live = json.loads(
            fn(
                sgbd_list=["g_kombi"],
                vin="WBA5A5C50FD123456",
                interface="ENET",
                enet_ip="169.254.1.1",
                confirm_vehicle_stationary_pn_brake=True,
                confirm_plan_hash=dry["plan_hash"],
                dry_run=False,
            )
        )
        item = live["results"][0]
        if mode == "clear_rejected":
            assert item["clear_fs_ok"] is False
            assert item["remaining_dtc_count"] is None
            assert item["remaining_dtc_count_reason"]
            assert item["fs_verified"] is False
        elif mode == "after_failed":
            assert item["clear_fs_ok"] is True
            assert item["remaining_dtc_count"] is None
            assert item["remaining_dtc_count_reason"] == "post_clear_fs_lesen_failed"
            assert item["fs_verified"] is False
        elif mode == "after_partial":
            assert item["clear_fs_ok"] is True
            assert item["remaining_dtc_count"] is None
            assert item["remaining_dtc_count_reason"] == "post_clear_fs_lesen_partial_read_loss"
            assert item["observed_remaining_dtc_count"] == 1
            assert item["fs_verified"] is False
        else:
            assert item["clear_fs_ok"] is True
            assert item["remaining_dtc_count"] == 0
            assert item["fs_verified"] is True
            assert live["ok"] is True


# =============================================================================
# #43 — Unified decoded_dtcs projection (compact vs full)
# =============================================================================


class TestAudit3DecodedDtcsProjection43:
    def test_43_compact_and_full_preserve_ocm_suggestions_uncertainty_and_conflicts(self) -> None:
        exact_fault = {
            "fault_hex": "8041B6",
            "ecu_text": "",
            "status": "present",
            "description": "Headlight driver module fault",
            "description_source": "opencafdmap_dtc",
            "opencafdmap_dtc_hits": [{"ecu_addr": "0x40", "primary_en": "Headlight driver module fault"}],
            "prg_hits": [],
        }
        uncertain_fault = {
            "fault_hex": "2AAF",
            "ecu_text": "",
            "status": "stored",
            "description_uncertain": True,
            "description_uncertainty_reason": "unknown_ecu_address",
            "description_suggestions": [{"ecu_addr": "0x12", "primary_en": "Fuel pump plausibility", "ecu_match": None}],
            "prg_hits": [],
        }
        conflict_fault = {
            "fault_hex": "8041B6",
            "ecu_text": "Conflict test",
            "status": "present",
            "conflicting_codes": {"F_HEX_CODE": "8041B6", "F_ORT_NR": "2AAF"},
            "prg_hits": [],
        }

        p_exact = project_decoded_dtc(exact_fault, decode_faults=True)
        assert p_exact["description"] == "Headlight driver module fault"
        assert p_exact["description_source"] == "opencafdmap_dtc"
        assert p_exact["opencafdmap_dtc_hits"] == exact_fault["opencafdmap_dtc_hits"]

        p_unc = project_decoded_dtc(uncertain_fault, decode_faults=True)
        assert "description" not in p_unc  # Suggestions NEVER promoted to confirmed description!
        assert p_unc["description_uncertain"] is True
        assert p_unc["description_uncertainty_reason"] == "unknown_ecu_address"
        assert len(p_unc["description_suggestions"]) == 1

        p_conf = project_decoded_dtc(conflict_fault, decode_faults=True)
        assert p_conf["conflicting_codes"] == {"F_HEX_CODE": "8041B6", "F_ORT_NR": "2AAF"}


# =============================================================================
# #44 — Public MCP tool name bound to GuardedPlanSpec & no stale instructions
# =============================================================================


class TestAudit3PublicToolName44:
    def test_44_all_guarded_plan_specs_map_to_real_registered_mcp_tools(self) -> None:
        server = create_server()
        tm = getattr(server, "_tool_manager", None)
        registered_tools = set((getattr(tm, "_tools", None) or {}).keys())
        assert len(registered_tools) == 40

        sample_specs = [
            GuardedPlanSpec(audit_event="esys_read_vcm", op="vcm_write_fa", risk="security_lifecycle", bus_owner="esys", bus_operation="esys_vcm_write_fa", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_idr_backup_live", op="idr_backup_live", risk="coding", bus_owner="esys", bus_operation="esys_idr_backup_live", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_tal_execute", op="tal_execute", risk="flash", bus_owner="esys", bus_operation="esys_tal_execute", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_server_abort_tal", op="server_abort_tal", risk="flash", bus_owner="esys", bus_operation="esys_server_abort_tal", confirm_vehicle_stationary_pn_brake=False, emergency_abort=True),
            GuardedPlanSpec(audit_event="esys_coding_execute", op="coding", risk="coding", bus_owner="esys", bus_operation="esys_coding", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_fa_edit", op="write_fa", risk="coding", bus_owner="esys", bus_operation="esys_fa_write", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_fsc_swt", op="swt_write", risk="security_lifecycle", bus_owner="esys", bus_operation="esys_fsc", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_ecu_advanced", op="ecu_reset", risk="service_actuation", bus_owner="esys", bus_operation="esys_ecu_adv", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="esys_secure_diagnostics", op="secure_diag_auth29", risk="security_lifecycle", bus_owner="esys", bus_operation="esys_sec", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="ediabas_run_job", op="ediabas_job", risk="service_actuation", bus_owner="ediabas", bus_operation="ediabas_job", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="ediabas_clear_faults", op="clear_faults", risk="clear_faults", bus_owner="ediabas", bus_operation="ediabas_clear", confirm_vehicle_stationary_pn_brake=True),
            GuardedPlanSpec(audit_event="ista_reboot_ecus", op="reboot_ecus", risk="service_actuation", bus_owner="ediabas", bus_operation="ediabas_reboot", confirm_vehicle_stationary_pn_brake=True),
        ]
        banned = {"esys_vcm_manage", "esys_idr_manage", "esys_flash_execute", "esys_server_session"}
        for sp in sample_specs:
            pub_name = ExecutionOrchestrator._public_tool_name_for_spec(sp)
            assert pub_name not in banned
            assert pub_name in registered_tools, f"{sp.audit_event}/{sp.op} mapped to unknown tool {pub_name!r}"

    def test_44_audit_failure_scrubs_execution_instructions(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, _ctx, arbiter, safety = _make_ctx(tmp_path)
        arbiter.record_vehicle_context(
            vin="WBA5A5C50FD123456",
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.2,
            rpm=0.0,
            telemetry_source="live_ediabas",
        )
        orch = ExecutionOrchestrator(cfg, arbiter=arbiter, safety=safety)

        def _boom(*_a: Any, **_kw: Any) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(safety, "write_audit", _boom)
        spec = GuardedPlanSpec(
            audit_event="esys_read_vcm",
            op="vcm_write_fa",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="esys_vcm_write_fa",
            vin="WBA5A5C50FD123456",
            interface="ENET",
            enet_ip="169.254.1.1",
            confirm_vehicle_stationary_pn_brake=True,
        )
        res = orch.execute_guarded(
            spec,
            dry_run=True,
            dry_run_fn=lambda _c, pf: {
                "ok": True,
                "next_step": f"Re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'",
            },
            live_fn=lambda _c, _pf, _g: {"ok": True},
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_AUDIT_WRITE_FAILED"
        assert res["plan_registered"] is False
        assert "plan_hash" not in res
        assert "dry_run=False" not in str(res.get("next_step") or "")
        assert "confirm_plan_hash" not in str(res.get("next_step") or "")


# =============================================================================
# #45 — Compact bridge_doctor bus availability & reasons
# =============================================================================


class TestAudit3BridgeDoctorBusAvailability45:
    def test_45_corrupt_state_process_failure_and_esys_session_in_compact_and_full(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, ctx, arbiter, _safety = _make_ctx(tmp_path)
        mcp = _FakeMcp()
        register_setup_tools(mcp, ctx)
        doctor = mcp.tools["bridge_doctor"]

        monkeypatch.setattr(
            "bmw_ai_bridge.tools.setup_tools.run_doctor",
            lambda _cfg: {"ok": True, "healthy": True, "ready_full": True, "error_count": 0, "warning_count": 0, "checks": []},
        )
        monkeypatch.setattr(ctx.ista_kb, "health", lambda: {"ok": True})

        # Case 1: corrupt state file
        arbiter._state_corrupt_error = "corrupt bus_state.json"
        monkeypatch.setattr(arbiter, "external_bus_state", lambda: {"state": "clear", "processes": []})
        c1 = json.loads(doctor(compact=True))
        f1 = json.loads(doctor(compact=False))
        assert c1["bus_locked"] is False
        assert c1["bus_available"] is False
        assert any("state_corrupt_error" in r for r in c1["bus_unavailable_reasons"])
        assert f1["bus_available"] is False
        assert f1["bus_unavailable_reasons"] == c1["bus_unavailable_reasons"]

        # Case 2: process-detection failure (empty list, state='unknown') -> bus_available is None
        arbiter._state_corrupt_error = ""
        monkeypatch.setattr(
            arbiter,
            "external_bus_state",
            lambda: {"state": "unknown", "processes": [], "error": "tasklist failed"},
        )
        c2 = json.loads(doctor(compact=True))
        f2 = json.loads(doctor(compact=False))
        assert c2["bus_locked"] is False
        assert c2["bus_available"] is None
        assert c2["external_process_detection_status"] == "unknown"
        assert any("external_process_detection_failed" in r for r in c2["bus_unavailable_reasons"])
        assert f2["bus_available"] is None

        # Case 3: active E-Sys server session
        arbiter._esys_server_connection_open = True
        monkeypatch.setattr(arbiter, "external_bus_state", lambda: {"state": "clear", "processes": []})
        c3 = json.loads(doctor(compact=True))
        assert c3["bus_locked"] is False
        assert c3["bus_available"] is False
        assert c3["esys_server_connection_open"] is True
        assert "esys_server_session_open" in c3["bus_unavailable_reasons"]


# =============================================================================
# #46 & #47 — UTF-8 budget reservation & separate data export from full_output_path
# =============================================================================


class TestAudit3BoundedResponses46And47:
    def test_46_enforces_budget_without_exports_dir_and_preserves_critical_flags(self) -> None:
        payload = {
            "ok": True,
            "session_close_unresolved": True,
            "bus_latch_persist_failed": True,
            "do_not_retry_vehicle_operation": True,
            "bus_latched_unresolved": True,
            "execution_state": "UNKNOWN",
            "session_close_warning": "Primary op done; do NOT retry.",
            "big_multibyte": "żółć" * 2000,
        }
        # exports_dir=None MUST still enforce max_bytes!
        out_str = json_bounded(payload, exports_dir=None, max_bytes=320)
        assert len(out_str.encode("utf-8")) <= 320
        parsed = json.loads(out_str)
        assert parsed["ok"] is True
        assert parsed["truncated"] is True
        assert parsed["session_close_unresolved"] is True
        assert parsed["bus_latch_persist_failed"] is True
        assert parsed["do_not_retry_vehicle_operation"] is True
        assert parsed["bus_latched_unresolved"] is True
        assert parsed["execution_state"] == "UNKNOWN"

        # Impossibly tiny budget that cannot fit critical flags -> ValueError
        with pytest.raises(ValueError, match="too small to preserve critical response state"):
            json_bounded(payload, exports_dir=None, max_bytes=80)

    def test_47_separates_data_export_from_full_output_path_and_preserves_warnings(self, tmp_path: Path) -> None:
        rep_path = str(tmp_path / "health_report_TEST.json")
        payload = {
            "ok": True,
            "report_json_path": rep_path,
            "export_md_error": "PermissionError: md locked",
            "warnings": ["Markdown health report export failed: PermissionError: md locked"],
            "huge_blob": "X" * 5000,
        }
        out_str = json_bounded(
            payload,
            exports_dir=tmp_path,
            max_bytes=1200,
            write_overflow_file=False,
            data_export_path=rep_path,
            data_export_field="report_json_path",
            export_scope="health_report_data_json",
        )
        assert len(out_str.encode("utf-8")) <= 1200
        parsed = json.loads(out_str)
        assert parsed["full_output_path"] == ""
        assert parsed["report_json_path"] == rep_path
        assert parsed["export_scope"] == "health_report_data_json"
        assert "not a full MCP response copy" in parsed["note"]
        assert parsed["export_md_error"] == "PermissionError: md locked"
        assert any("Markdown health report export failed" in w for w in parsed.get("warnings", []))
        # No extra spill file created in tmp_path
        assert list(tmp_path.glob("mcp_output_*.json")) == []

        # Telemetry samples export path
        samp_path = str(tmp_path / "telemetry_samples.json")
        tel_out = json.loads(
            json_bounded(
                {"ok": True, "samples_export_path": samp_path, "data": ["A" * 3000]},
                exports_dir=None,
                max_bytes=800,
                write_overflow_file=False,
                data_export_path=samp_path,
                data_export_field="samples_export_path",
                export_scope="telemetry_samples_json",
            )
        )
        assert tel_out["full_output_path"] == ""
        assert tel_out["samples_export_path"] == samp_path
        assert tel_out["export_scope"] == "telemetry_samples_json"

    def test_46_context_attach_session_close_sets_do_not_retry(self) -> None:
        payload: dict[str, Any] = {"ok": True}
        ServerContext.attach_session_close(
            payload,
            {
                "ok": False,
                "execution_state": "UNKNOWN",
                "bus_latched_unresolved": True,
                "bus_latch_persist_failed": True,
                "bus_latch_error": "disk read-only",
            },
        )
        assert payload["session_close_unresolved"] is True
        assert payload["do_not_retry_vehicle_operation"] is True
        assert payload["bus_latch_persist_failed"] is True

"""Offline regression tests for Wave 3B audit findings: P1-12..P1-17, P1-29, P1-33, P2-13."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, ResolvedExecutionContext
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.coding_readback import (
    evaluate_diff_ncd_result,
    run_coding_readback_verification,
)
from bmw_ai_bridge.server_helpers.coding_validation import (
    compare_svt_metadata_and_software,
    parse_svt_all_ecus,
    resolve_ncd_ecu_bindings,
)
from bmw_ai_bridge.server_helpers.svt_fa import _tal_has_id_backup_step
from bmw_ai_bridge.tools import esys_coding_flash_tools as _cft
from tests._helpers import write_generated_tal

VIN_SYNTH = "WBA5R1C07LFH99001"


def _write_fa(path: Path, vin: str = VIN_SYNTH) -> Path:
    path.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<faList><id>1</id><standardFA vinLong="{vin}" typeKey="HT33" timeCriteria="0716">'
        f"<saCodes><saCode>5A4</saCode></saCodes></standardFA></faList>",
        encoding="utf-8",
    )
    return path


def _make_svt_xml(ecus_xml: str) -> str:
    return f'<?xml version="1.0" encoding="UTF-8"?><svt>{ecus_xml}</svt>'


def _ecu_xml(
    diag_hex: str,
    *,
    btlds: list[str] | None = None,
    cafds: list[tuple[str, int, int, int]] | None = None,
    base_variant: str = "BDC_BODY2",
    ecu_variant: str = "BDC_BODY2_V1",
    svk_version: str = "1",
) -> str:
    parts = [
        f'<ecu baseVariant="{base_variant}" ecuVariant="{ecu_variant}">',
        f'<diagnosticAddress physicalOffsetAsHex="{diag_hex}"/>',
        f'<standardSVK svkVersion="{svk_version}">',
    ]
    for b in btlds or []:
        parts.append(
            f"<standardSGBMID><processClass>BTLD</processClass><id>{b}</id>"
            f"<mainVersion>061</mainVersion><subVersion>010</subVersion><patchVersion>010</patchVersion></standardSGBMID>"
        )
    for cid, ma, su, pa in cafds or []:
        parts.append(
            f"<standardSGBMID><processClass>CAFD</processClass><id>{cid}</id>"
            f"<mainVersion>{ma:03d}</mainVersion><subVersion>{su:03d}</subVersion><patchVersion>{pa:03d}</patchVersion></standardSGBMID>"
        )
    parts.append("</standardSVK></ecu>")
    return "".join(parts)


def _setup_backup_and_orch(
    cfg: BridgeConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    fa: Path,
    svt: Path,
    backup_cafds: list[tuple[str, str]] | None = None,
) -> tuple[ExecutionOrchestrator, Any]:
    monkeypatch.setattr(_cft, "_POST_CODING_SETTLE_S", 0.0)
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_F3B_{tmp_path.name}"
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.require_measured_telemetry_for_live_writes = False

    gate = SafetyGate(cfg)
    bdir = cfg.paths.backups_dir / VIN_SYNTH / "b1"
    (bdir / "ncds").mkdir(parents=True, exist_ok=True)
    b_fa = bdir / "FA.xml"
    b_svt = bdir / "SVT_ist.xml"
    b_fa.write_text(fa.read_text(encoding="utf-8"), encoding="utf-8")
    b_svt.write_text(svt.read_text(encoding="utf-8"), encoding="utf-8")
    files_map: dict[str, str] = {"fa_xml": str(b_fa), "svt_ist_xml": str(b_svt)}
    sha_map: dict[str, str] = {"fa_xml": sha256_file(b_fa), "svt_ist_xml": sha256_file(b_svt)}
    for ecu_h, cafd_spec in backup_cafds or [("40", "000017be.caf.062_010_112")]:
        b_ncd = bdir / "ncds" / f"ECU_{ecu_h}_cafd_{cafd_spec}.ncd"
        b_ncd.write_bytes(b"BACKUP_BYTES_" + cafd_spec.encode("ascii"))
        k = f"ncd_0x{ecu_h}_cafd_{cafd_spec}"
        files_map[k] = str(b_ncd)
        sha_map[k] = sha256_file(b_ncd)
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": VIN_SYNTH,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": files_map,
        "sha256": sha_map,
    }
    gate.sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    mcp = create_server(orchestrator=orch)
    return orch, mcp


def _extract_generated_tal_path_from_tc_cfg(tc_cfg_path: str) -> Path:
    txt = Path(tc_cfg_path).read_text(encoding="utf-8")
    m = re.search(r"GENERATED_TAL\s*=\s*(.+)", txt)
    assert m, f"GENERATED_TAL not found in {tc_cfg_path}:\n{txt}"
    raw = m.group(1).strip().replace("\\\\", "\\").replace("\\:", ":")
    return Path(raw)


def _common_coding_kwargs(fa: Path, svt: Path, **extra: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "vin": VIN_SYNTH,
        "fa_xml_path": str(fa),
        "svt_xml_path": str(svt),
        "ecu_diag_hex": "0x40",
        "project": "F056_26_03_550_V_004_000_000",
        "vehicle_info": "F056",
        "enet_ip": "169.254.1.1",
        "voltage_v": 13.4,
        "rpm": 0.0,
        "confirm_vehicle_stationary_pn_brake": True,
        "verify_after_write": False,
    }
    base.update(extra)
    return base


# ---------------------------------------------------------------------------
# P1-12: Validate auto-generated TAL before freshness check and execution
# ---------------------------------------------------------------------------
class TestP112GeneratedTalValidation:
    @pytest.mark.parametrize(
        "mode,expected_code",
        [
            ("missing_file", "ERR_INVALID_TAL"),
            ("malformed_xml", "ERR_INVALID_TAL"),
            ("wrong_ecu", "ERR_EMPTY_TAL_SCOPE"),
            ("wrong_vin", "ERR_VIN_MISMATCH"),
            ("valid_cd_deploy", None),
        ],
    )
    def test_auto_generated_tal_variants(
        self,
        cfg: BridgeConfig,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        expected_code: str | None,
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT_ist.xml"
        svt.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        orch, mcp = _setup_backup_and_orch(cfg, tmp_path, monkeypatch, fa=fa, svt=svt)
        fn = mcp._tool_manager._tools["esys_coding_execute"].fn

        batch_calls: list[list[str]] = []
        def _fake_batch(args: list[str], *, dry_run: bool = False, **_kw: Any) -> dict[str, Any]:
            batch_calls.append(list(args))
            if not dry_run and args and args[0] == "-talcalculation":
                tal_p = _extract_generated_tal_path_from_tc_cfg(args[1])
                tal_p.parent.mkdir(parents=True, exist_ok=True)
                if mode == "missing_file":
                    pass
                elif mode == "malformed_xml":
                    tal_p.write_text("<tal><broken", encoding="utf-8")
                elif mode == "wrong_ecu":
                    tal_p.write_text('<tal><talLine diagAddress="63"><cdDeploy/></talLine></tal>', encoding="utf-8")
                elif mode == "wrong_vin":
                    tal_p.write_text(
                        '<tal vin="WBA5R1C07LFH99999"><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
                        encoding="utf-8",
                    )
                elif mode == "valid_cd_deploy":
                    tal_p.write_text(
                        f'<tal vin="{VIN_SYNTH}"><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
                        encoding="utf-8",
                    )
            return {"ok": True, "exit_code": 0, "args": list(args)}

        monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)

        dry = json.loads(fn(dry_run=True, **_common_coding_kwargs(fa, svt)))
        if expected_code is not None:
            assert (dry["ok"], dry["error_code"]) == (False, expected_code), dry
            assert not dry.get("plan_hash"), "An unusable TAL must never get an executable plan"
            return
        assert dry["ok"] is True and dry.get("plan_hash"), dry
        assert dry["tal_inspection"]["effective_tal_lines"] == 1
        batch_calls.clear()

        live = json.loads(fn(dry_run=False, confirm_plan_hash=dry["plan_hash"], **_common_coding_kwargs(fa, svt)))
        assert live["ok"] is True, live
        assert [c[0] for c in batch_calls] == ["-talexecution"], "The live phase only sends the TAL prepared by the dry run"
        assert live["tal_inspection"]["effective_tal_lines"] == 1
        assert live["generated_tal_path"] == dry["generated_tal_path"]

    @pytest.mark.parametrize("change", ["tal", "svt"])
    def test_prepared_tal_is_bound_to_the_plan(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT_ist.xml"
        svt.write_text(_make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])), encoding="utf-8")
        orch, mcp = _setup_backup_and_orch(cfg, tmp_path, monkeypatch, fa=fa, svt=svt)
        fn = mcp._tool_manager._tools["esys_coding_execute"].fn
        sent: list[str] = []

        def _fake_batch(args: list[str], *, dry_run: bool = False, **_kw: Any) -> dict[str, Any]:
            if not dry_run:
                sent.append(args[0])
                write_generated_tal(args, vin=VIN_SYNTH)
            return {"ok": True, "exit_code": 0, "args": list(args)}

        monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)
        dry = json.loads(fn(dry_run=True, **_common_coding_kwargs(fa, svt)))
        assert dry["ok"] is True, dry
        changed = Path(dry["generated_tal_path"]) if change == "tal" else svt
        changed.write_text(changed.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        sent.clear()
        live = json.loads(fn(dry_run=False, confirm_plan_hash=dry["plan_hash"], **_common_coding_kwargs(fa, svt)))
        assert (live["ok"], live["error_code"]) == (False, "ERR_PLAN_HASH_MISMATCH"), live
        assert sent == []


# ---------------------------------------------------------------------------
# P1-13: BTLD binding in NCD staging + TAL cdDeploy alignment
# ---------------------------------------------------------------------------
class TestP113BtldBinding:
    def test_single_ecu_btld_mismatch_rejected_even_canonical(self, tmp_path: Path) -> None:
        svt = tmp_path / "SVT.xml"
        svt.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        ncd = tmp_path / "99999999_000017be.caf.062_010_112.ncd"
        ncd.write_bytes(b"NCD_BYTES")
        bindings, code, err = resolve_ncd_ecu_bindings([str(ncd)], ["40"], [svt], require_svt_cafds=True)
        assert not bindings
        assert code == "ERR_NCD_BTLD_MISMATCH"
        assert err and "99999999" in err

    def test_two_ecus_no_matching_btld_never_picks_first(self, tmp_path: Path) -> None:
        e1 = _ecu_xml("40", btlds=["00001111"], cafds=[("000017BE", 62, 10, 112)])
        e2 = _ecu_xml("63", btlds=["00002222"], cafds=[("000017BE", 62, 10, 112)])
        ncd = tmp_path / "99999999_000017be.caf.062_010_112.ncd"
        ncd.write_bytes(b"NCD_BYTES")
        for order_name, xml_body in (("fwd", e1 + e2), ("rev", e2 + e1)):
            svt = tmp_path / f"SVT_{order_name}.xml"
            svt.write_text(_make_svt_xml(xml_body), encoding="utf-8")
            bindings, code, err = resolve_ncd_ecu_bindings([str(ncd)], ["40", "63"], [svt], require_svt_cafds=True)
            assert not bindings, f"Failed for {order_name}"
            assert code == "ERR_NCD_BTLD_MISMATCH"
            assert err

    def test_second_sorted_btld_matches_regardless_of_svt_order(self, tmp_path: Path) -> None:
        e1 = _ecu_xml("40", btlds=["00001111", "00002418"], cafds=[("000017BE", 62, 10, 112)])
        e2 = _ecu_xml("63", btlds=["00003333"], cafds=[("000017BE", 62, 10, 112)])
        ncd = tmp_path / "00002418_000017be.caf.062_010_112.ncd"
        ncd.write_bytes(b"NCD_BYTES")
        for order_name, xml_body in (("fwd", e1 + e2), ("rev", e2 + e1)):
            svt = tmp_path / f"SVT_sec_{order_name}.xml"
            svt.write_text(_make_svt_xml(xml_body), encoding="utf-8")
            bindings, code, err = resolve_ncd_ecu_bindings([str(ncd)], ["40", "63"], [svt], require_svt_cafds=True)
            assert err is None and code is None, (order_name, code, err)
            assert bindings[str(ncd)].ecu_hex == "40"
            assert bindings[str(ncd)].btld8 == "00002418"
            assert bindings[str(ncd)].btld_status == "matched"

    def test_missing_btld_vs_mismatch_and_shared_cafd_ambiguity(self, tmp_path: Path) -> None:
        ncd = tmp_path / "00002418_000017be.caf.062_010_112.ncd"
        ncd.write_bytes(b"NCD_BYTES")
        # Single ECU with missing BTLD data in SVT -> allowed with btld_status='svt_btld_missing'
        svt_single = tmp_path / "SVT_missing_single.xml"
        svt_single.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=[], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        b1, c1, e1 = resolve_ncd_ecu_bindings([str(ncd)], ["40"], [svt_single], require_svt_cafds=True)
        assert e1 is None and c1 is None
        assert b1[str(ncd)].btld_status == "svt_btld_missing"

        # Two ECUs sharing CAFD, both missing BTLD -> ambiguous regardless of order
        x1 = _ecu_xml("40", btlds=[], cafds=[("000017BE", 62, 10, 112)])
        x2 = _ecu_xml("63", btlds=[], cafds=[("000017BE", 62, 10, 112)])
        for tag, body in (("fwd", x1 + x2), ("rev", x2 + x1)):
            svt_both = tmp_path / f"SVT_missing_both_{tag}.xml"
            svt_both.write_text(_make_svt_xml(body), encoding="utf-8")
            b2, c2, e2 = resolve_ncd_ecu_bindings([str(ncd)], ["40", "63"], [svt_both], require_svt_cafds=True)
            assert not b2
            assert c2 == "ERR_AMBIGUOUS_NCD_ECU"

    def test_tal_execute_ncd_must_align_with_cd_deploy_lines(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT_soll.xml"
        svt.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        # TAL has swDeploy only, NO cdDeploy for 0x40
        tal = work / "TAL.xml"
        tal.write_text('<tal><talLine diagAddress="40"><swDeploy/></talLine></tal>', encoding="utf-8")
        ncd = work / "00002418_000017be.caf.062_010_112.ncd"
        ncd.write_bytes(b"NCD_BYTES")

        orch, mcp = _setup_backup_and_orch(cfg, tmp_path, monkeypatch, fa=fa, svt=svt)
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **_kw: {"ok": True, "exit_code": 0})
        fn = mcp._tool_manager._tools["esys_tal_execute"].fn
        res = json.loads(
            fn(
                vin=VIN_SYNTH,
                fa_xml_path=str(fa),
                svt_soll_xml_path=str(svt),
                tal_xml_path=str(tal),
                include_ecus_hex=["0x40"],
                coding_type="ncd",
                ncd_paths=[str(ncd)],
                voltage_v=13.5,
                rpm=0.0,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_INVALID_NCD"
        assert "cdDeploy" in res["error"]


# ---------------------------------------------------------------------------
# P1-14: Staging -> readback identity handoff
# ---------------------------------------------------------------------------
class TestP114StagingToReadbackHandoff:
    def test_unversioned_ncd_single_svt_candidate_succeeds_in_readback(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT_ist.xml"
        svt.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        # Unversioned filename AND unversioned binary body!
        ncd = work / "ECU_40_cafd_000017be.ncd"
        ncd.write_bytes(b"UNVERSIONED_PAYLOAD_BYTES_000017BE")

        orch, mcp = _setup_backup_and_orch(cfg, tmp_path, monkeypatch, fa=fa, svt=svt)
        fn = mcp._tool_manager._tools["esys_coding_execute"].fn

        def _fake_batch(args: list[str], *, dry_run: bool = False, **_kw: Any) -> dict[str, Any]:
            if not dry_run and args and args[0] == "-talcalculation":
                tal_p = _extract_generated_tal_path_from_tc_cfg(args[1])
                tal_p.parent.mkdir(parents=True, exist_ok=True)
                tal_p.write_text('<tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>', encoding="utf-8")
            return {"ok": True, "exit_code": 0, "args": list(args)}

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            rb = Path(params["out_dir"]) / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb.write_bytes(ncd.read_bytes())
            return {
                "ok": True,
                "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}],
            }

        monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)
        monkeypatch.setattr(orch.esys_java, "call", _fake_java)

        kwargs = _common_coding_kwargs(fa, svt, coding_type="ncd", ncd_paths=[str(ncd)], verify_after_write=True)
        dry = json.loads(fn(dry_run=True, **kwargs))
        assert dry["ok"] is True and dry.get("plan_hash"), dry
        live = json.loads(fn(dry_run=False, confirm_plan_hash=dry["plan_hash"], **kwargs))
        assert live["ok"] is True, live
        assert live["readback_verified"] is True
        comp = live["readback_verification"]["comparisons"][0]
        assert comp["cafd_sgbmid"] == "cafd_000017be.caf.062_010_112"
        assert comp["written_ncd_source"] == str(ncd.resolve())
        assert comp.get("staged_ncd")

    def test_unversioned_ncd_two_svt_candidates_refused_before_client_call(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT_ist.xml"
        svt.write_text(
            _make_svt_xml(
                _ecu_xml(
                    "40",
                    btlds=["00002418"],
                    cafds=[("000017BE", 62, 10, 112), ("000017BE", 63, 10, 115)],
                )
            ),
            encoding="utf-8",
        )
        ncd = work / "ECU_40_cafd_000017be.ncd"
        ncd.write_bytes(b"UNVERSIONED_PAYLOAD_BYTES")

        orch, mcp = _setup_backup_and_orch(
            cfg,
            tmp_path,
            monkeypatch,
            fa=fa,
            svt=svt,
            backup_cafds=[("40", "000017be.caf.062_010_112"), ("40", "000017be.caf.063_010_115")],
        )
        fn = mcp._tool_manager._tools["esys_coding_execute"].fn

        client_calls: list[Any] = []
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *a, **kw: client_calls.append(a) or {"ok": True})
        res = json.loads(
            fn(
                dry_run=True,
                **_common_coding_kwargs(fa, svt, coding_type="ncd", ncd_paths=[str(ncd)], verify_after_write=True),
            )
        )
        assert res["ok"] is False
        assert len(client_calls) == 0, "Must refuse ambiguous unversioned NCD before invoking E-Sys client"


# ---------------------------------------------------------------------------
# P1-15: VO readback metadata (SIGNATURE/TL_ID) vs functional config vs integrity
# ---------------------------------------------------------------------------
class TestP115VoReadbackMetadataVsConfig:
    def _run_vo_readback(
        self,
        cfg: BridgeConfig,
        tmp_path: Path,
        *,
        diff_payload: dict[str, Any],
        verify_payload: dict[str, Any] | Exception | None = None,
    ) -> tuple[dict[str, Any], list[str]]:
        cfg.paths.data_dir = tmp_path / "data"
        cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT.xml"
        svt.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        calls: list[str] = []

        class _FakeJava:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                calls.append(cmd)
                if cmd == "live_read_ncds":
                    rb = Path(params["out_dir"]) / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                    rb.write_bytes(b"READBACK_VO_BYTES_V1")
                    return {
                        "ok": True,
                        "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}],
                    }
                if cmd == "generate_ncd":
                    out_p = Path(params["out_ncd_file"])
                    out_p.write_bytes(b"EXPECTED_FA_BYTES_V2")
                    return {
                        "ok": True, "out_ncd_file": str(out_p), "vin_bound": True, "cps_verified": True, "draft_only": False,
                        "target_vin": VIN_SYNTH, "ncds": [{"valid": True}],
                    }
                if cmd == "diff_ncd":
                    return dict(diff_payload)
                if cmd == "verify_ncd":
                    if isinstance(verify_payload, Exception):
                        raise verify_payload
                    return dict(verify_payload or {"ok": False, "error": "unavailable"})
                raise AssertionError(f"Unexpected Java call: {cmd}")

        class _FakeOcm:
            available = False

        ctx = ResolvedExecutionContext(
            vin=VIN_SYNTH,
            voltage_v=13.4,
            rpm=0.0,
            enet_ip="169.254.1.1",
            interface="ENET",
            project="F056_26_03_550",
            vehicle_info="F056",
            drivetrain="ice",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        out_live: dict[str, Any] = {"ok": True, "execution": {"ok": True}}
        res = run_coding_readback_verification(
            cfg=cfg,
            esys_java=_FakeJava(),
            ocm=_FakeOcm(),
            latch_fn=lambda *_a, **_kw: None,
            ctx=ctx,
            ecu_diag_hex="0x40",
            ecu_norm="40",
            eff_type="fa",
            eff_fa_path=str(fa),
            svt_for_rb=str(svt),
            snap_ncds_live=[],
            out_live=out_live,
            rollback_hint="rollback",
            settle_s=0.0,
        )
        return res, calls

    def test_metadata_only_diffs_with_verified_integrity_passes(self, cfg: BridgeConfig, tmp_path: Path) -> None:
        diff_payload = {
            "ok": True,
            "compared_blocks": 5,
            "compared_functions": 20,
            "diff_count": 0,
            "raw_block_diff_count": 2,
            "raw_bytes_equal": False,
            "comparison_evidence": True,
            "matches_target": False,
            "diffs": [],
            "raw_block_diffs": [
                {"did_hex": "0x3000", "datagroup": "SIGNATURE", "datagroup_class": "SIGNATURE", "len_a": 16, "len_b": 16},
                {"did_hex": "0x3001", "datagroup": "TL_ID", "datagroup_class": "TL_ID", "len_a": 8, "len_b": 8},
            ],
        }
        res, calls = self._run_vo_readback(
            cfg, tmp_path, diff_payload=diff_payload, verify_payload={"ok": True, "signature_verified": True}
        )
        assert res["ok"] is True
        assert res["readback_verified"] is True
        assert res["compliance_status"] == "verified_with_metadata_diffs"
        rb = res["readback_verification"]
        assert rb["config_match"] is True
        assert rb["metadata_diff_count"] == 2
        assert rb["integrity_status"] == "verified"
        assert calls.count("live_read_ncds") == 1

    def test_metadata_only_diffs_with_unverified_integrity_never_marks_signature_valid(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        diff_payload = {
            "ok": True,
            "compared_blocks": 4,
            "compared_functions": 10,
            "diff_count": 0,
            "raw_block_diff_count": 1,
            "raw_bytes_equal": False,
            "comparison_evidence": True,
            "matches_target": False,
            "diffs": [],
            "raw_block_diffs": [
                {"did_hex": "0x3000", "datagroup": "SIGNATURE", "datagroup_class": "SIGNATURE"},
            ],
        }
        res, calls = self._run_vo_readback(
            cfg, tmp_path, diff_payload=diff_payload, verify_payload={"ok": False, "error": "cert unavailable"}
        )
        assert res["ok"] is True
        assert res["readback_verified"] is False
        assert res["compliance_status"] == "config_matched_integrity_unverified"
        assert res["readback_verification"]["config_match"] is True
        assert res["readback_verification"]["integrity_status"] == "unverified"
        assert calls.count("live_read_ncds") == 1

    def test_metadata_only_diffs_with_invalid_integrity_fails_integrity_not_mismatch(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        diff_payload = {
            "ok": True,
            "compared_blocks": 4,
            "compared_functions": 10,
            "diff_count": 0,
            "raw_block_diff_count": 1,
            "raw_bytes_equal": False,
            "comparison_evidence": True,
            "matches_target": False,
            "diffs": [],
            "raw_block_diffs": [
                {"did_hex": "0x3000", "datagroup": "SIGNATURE", "datagroup_class": "SIGNATURE"},
            ],
        }
        res, _ = self._run_vo_readback(
            cfg, tmp_path, diff_payload=diff_payload, verify_payload={"ok": True, "signature_valid": False}
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_READBACK_INTEGRITY_FAILED"
        assert res["readback_verification"]["integrity_status"] == "invalid"

    def test_functional_change_still_reports_mismatch(self, cfg: BridgeConfig, tmp_path: Path) -> None:
        diff_payload = {
            "ok": True,
            "compared_blocks": 5,
            "compared_functions": 12,
            "diff_count": 1,
            "raw_block_diff_count": 1,
            "raw_bytes_equal": False,
            "comparison_evidence": True,
            "matches_target": False,
            "diffs": [
                {"did_hex": "0x3020", "datagroup": "3020_TcmLogic", "datagroup_class": "DATA", "function_name": "TC_MSA"},
            ],
            "raw_block_diffs": [
                {"did_hex": "0x3000", "datagroup": "SIGNATURE", "datagroup_class": "SIGNATURE"},
            ],
        }
        res, _ = self._run_vo_readback(cfg, tmp_path, diff_payload=diff_payload)
        assert res["ok"] is False
        assert res["error_code"] == "ERR_READBACK_MISMATCH"
        assert res["readback_verification"]["config_match"] is False
        assert res["readback_verification"]["metadata_diff_count"] == 1

    def test_missing_user_data_blocks_fails_closed(self, cfg: BridgeConfig, tmp_path: Path) -> None:
        diff_payload = {
            "ok": True,
            "compared_blocks": 1,
            "compared_functions": 0,
            "config_compared_blocks": 0,
            "diff_count": 0,
            "raw_block_diff_count": 1,
            "raw_bytes_equal": False,
            "comparison_evidence": True,
            "matches_target": False,
            "diffs": [],
            "raw_block_diffs": [
                {"did_hex": "0x3000", "datagroup": "SIGNATURE", "datagroup_class": "SIGNATURE"},
            ],
        }
        res, _ = self._run_vo_readback(cfg, tmp_path, diff_payload=diff_payload)
        assert res["ok"] is False
        assert res["error_code"] == "ERR_READBACK_FAILED"

    def test_default_fdl_diff_does_not_globally_ignore_signature(self) -> None:
        ev = evaluate_diff_ncd_result(
            {
                "ok": True,
                "compared_blocks": 5,
                "compared_functions": 20,
                "diff_count": 0,
                "raw_block_diff_count": 1,
                "raw_bytes_equal": False,
                "comparison_evidence": True,
                "matches_target": False,
                "diffs": [],
                "raw_block_diffs": [{"did_hex": "0x3000", "datagroup": "SIGNATURE", "datagroup_class": "SIGNATURE"}],
            }
        )
        assert ev.status == "mismatch"


# ---------------------------------------------------------------------------
# P1-16: Batch Server use_server readback rejection / no competing PSdZ session
# ---------------------------------------------------------------------------
class TestP116BatchServerReadback:
    def test_use_server_with_verify_after_write_rejected_at_preview(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT.xml"
        svt.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)])),
            encoding="utf-8",
        )
        orch, mcp = _setup_backup_and_orch(cfg, tmp_path, monkeypatch, fa=fa, svt=svt)
        fn = mcp._tool_manager._tools["esys_coding_execute"].fn

        java_calls: list[str] = []
        batch_calls: list[Any] = []
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, *_a, **_kw: java_calls.append(cmd) or {"ok": True})
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *a, **kw: batch_calls.append(a) or {"ok": True})

        res = json.loads(
            fn(
                dry_run=True,
                **_common_coding_kwargs(fa, svt, use_server=True, verify_after_write=True),
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_UNSUPPORTED_COMBINATION"
        assert len(batch_calls) == 0
        assert len(java_calls) == 0

    def test_readback_helper_refuses_second_psdz_connection_when_use_server_true(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        cfg.paths.data_dir = tmp_path / "data"
        cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
        called = False

        class _RefusingJava:
            def call(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
                nonlocal called
                called = True
                raise AssertionError("Second PSdZ connection must never be opened!")

        class _FakeOcm:
            available = False

        ctx = ResolvedExecutionContext(
            vin=VIN_SYNTH,
            voltage_v=13.4,
            rpm=0.0,
            enet_ip="169.254.1.1",
            interface="ENET",
            project="F056_26_03_550",
            vehicle_info="F056",
            drivetrain="ice",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        out = run_coding_readback_verification(
            cfg=cfg,
            esys_java=_RefusingJava(),
            ocm=_FakeOcm(),
            latch_fn=lambda *_a, **_kw: None,
            ctx=ctx,
            ecu_diag_hex="0x40",
            ecu_norm="40",
            eff_type="fa",
            eff_fa_path="",
            svt_for_rb="",
            snap_ncds_live=[],
            out_live={"ok": True, "execution": {"ok": True}},
            rollback_hint="rollback",
            use_server=True,
            settle_s=0.0,
        )
        assert called is False
        assert out["ok"] is False
        assert out["compliance_status"] == "unsupported_batch_server_readback"


# ---------------------------------------------------------------------------
# P1-17: Unified TAL parser, hex case normalization, partial IDR backup reporting
# ---------------------------------------------------------------------------
class TestP117TalParserAndIdBackup:
    def test_hex_case_and_diagaddr_normalization(self, tmp_path: Path) -> None:
        tal = tmp_path / "TAL.xml"
        tal.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            "<tal>"
            '<talLine diagAddress="5a"><idBackup/></talLine>'
            '<talLine diagAddr="5B"><idBackup/></talLine>'
            '<talLine diagAddress="5C" status="notExecutable"><idBackup/></talLine>'
            '<talLine diagAddress="40"><idBackup/></talLine>'
            "</tal>",
            encoding="utf-8",
        )
        # Include lowercase 0x5a and uppercase 0x5B -> both match!
        has_inc, ecus_inc = _tal_has_id_backup_step(tal, include_ecus_hex=["0x5a", "0x5B"])
        assert has_inc is True
        assert ecus_inc == ["0x5A", "0x5B"]

        # Exclude 0x5A (uppercase) and 0x5b (lowercase) -> only numeric 0x40 remains (0x5C is inactive)
        has_exc, ecus_exc = _tal_has_id_backup_step(tal, exclude_ecus_hex=["0x5A", "0x5b"])
        assert has_exc is True
        assert ecus_exc == ["0x40"]

        # Inactive step alone returns False
        has_inact, ecus_inact = _tal_has_id_backup_step(tal, include_ecus_hex=["0x5c"])
        assert has_inact is False
        assert ecus_inact == []

    def test_expected_idr_backup_missing_or_manifest_error_reports_partial(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT_soll.xml"
        svt.write_text(_make_svt_xml(_ecu_xml("5A", btlds=["00002418"])), encoding="utf-8")
        tal = work / "TAL.xml"
        tal.write_text('<tal><talLine diagAddr="5a"><idBackup/><swDeploy/></talLine></tal>', encoding="utf-8")

        orch, mcp = _setup_backup_and_orch(cfg, tmp_path, monkeypatch, fa=fa, svt=svt)
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **_kw: {"ok": True, "exit_code": 0})
        fn = mcp._tool_manager._tools["esys_tal_execute"].fn

        idr_dir = cfg.paths.backups_dir / VIN_SYNTH / "idr_custom_5a"
        dry = json.loads(
            fn(
                vin=VIN_SYNTH,
                fa_xml_path=str(fa),
                svt_soll_xml_path=str(svt),
                tal_xml_path=str(tal),
                include_ecus_hex=["0x5A"],
                allow_id_backup=True,
                idr_backup_path=str(idr_dir),
                voltage_v=13.5,
                rpm=0.0,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            )
        )
        assert dry["ok"] is True and dry["idr_backup_plan"]["tal_has_id_backup"] is True
        assert dry["idr_backup_plan"]["id_backup_ecus"] == ["0x5A"]

        # Live execution succeeds, but no IDR backup files were produced -> partial=True alongside execution_ok=True
        live = json.loads(
            fn(
                vin=VIN_SYNTH,
                fa_xml_path=str(fa),
                svt_soll_xml_path=str(svt),
                tal_xml_path=str(tal),
                include_ecus_hex=["0x5A"],
                allow_id_backup=True,
                idr_backup_path=str(idr_dir),
                voltage_v=13.5,
                rpm=0.0,
                confirm_vehicle_stationary_pn_brake=True,
                confirm_plan_hash=dry["plan_hash"],
                dry_run=False,
            )
        )
        assert live["execution_ok"] is True
        assert live["idr_backup_created"] is False
        assert live["partial"] is True
        assert live.get("idr_backup_warning")


# ---------------------------------------------------------------------------
# P1-29: SVT repeated diag address ambiguity & metadata vs software separation
# ---------------------------------------------------------------------------
class TestP129SvtDuplicateAddressAndMetadata:
    def test_repeated_diag_address_halted_in_both_orders(self, tmp_path: Path) -> None:
        e_a = _ecu_xml("40", btlds=["00001111"], cafds=[("000017BE", 62, 10, 112)], ecu_variant="BDC_V1")
        e_b = _ecu_xml("40", btlds=["00002222"], cafds=[("000017BF", 62, 10, 112)], ecu_variant="BDC_V2")
        for tag, body in (("fwd", e_a + e_b), ("rev", e_b + e_a)):
            svt = tmp_path / f"SVT_dup_{tag}.xml"
            svt.write_text(_make_svt_xml(body), encoding="utf-8")
            ecus, err = parse_svt_all_ecus(svt)
            assert not ecus
            assert err and "ERR_AMBIGUOUS_SVT_ECU" in err
            diff = compare_svt_metadata_and_software(svt, svt)
            assert diff["ok"] is False and diff["ambiguous"] is True
            assert diff["error_code"] == "ERR_AMBIGUOUS_SVT_ECU"

    def test_variant_only_and_svk_only_changes_reported_separately(self, tmp_path: Path) -> None:
        svt_base = tmp_path / "SVT_base.xml"
        svt_var = tmp_path / "SVT_var.xml"
        svt_svk = tmp_path / "SVT_svk.xml"
        svt_base.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)], ecu_variant="V1", svk_version="1")),
            encoding="utf-8",
        )
        svt_var.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)], ecu_variant="V2", svk_version="1")),
            encoding="utf-8",
        )
        svt_svk.write_text(
            _make_svt_xml(_ecu_xml("40", btlds=["00002418"], cafds=[("000017BE", 62, 10, 112)], ecu_variant="V1", svk_version="2")),
            encoding="utf-8",
        )
        d_var = compare_svt_metadata_and_software(svt_base, svt_var)
        assert d_var["ok"] is True
        assert d_var["has_software_changes"] is False
        assert d_var["has_metadata_only_changes"] is True
        assert "ecu_variant" in d_var["metadata_only_changes"][0]["metadata_changes"]

        d_svk = compare_svt_metadata_and_software(svt_base, svt_svk)
        assert d_svk["ok"] is True
        assert d_svk["has_software_changes"] is False
        assert d_svk["has_metadata_only_changes"] is True
        assert "svk_meta" in d_svk["metadata_only_changes"][0]["metadata_changes"]


# ---------------------------------------------------------------------------
# P1-33: Explicit project vs I-Step preservation in esys_vcm_tal_tools.py
# ---------------------------------------------------------------------------
class TestP133ExplicitProjectVsIstep:
    def test_explicit_project_not_overridden_by_auto_istep(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg.paths.data_dir = tmp_path / "data"
        cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
        work = tmp_path / "work"
        work.mkdir(parents=True, exist_ok=True)
        fa = _write_fa(work / "FA.xml")
        svt = work / "SVT.xml"
        svt.write_text(_make_svt_xml(_ecu_xml("40", btlds=["00002418"])), encoding="utf-8")

        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(orchestrator=orch)
        fn = mcp._tool_manager._tools["esys_svt_tal_calculate"].fn

        seen_params: list[dict[str, Any]] = []

        # 1) Mock Java returning a newer project than explicit older project -> rejected!
        def _java_override(_cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            seen_params.append(dict(params))
            return {"ok": True, "project": "S15A_23_11_530", "vehicle_info": "S15A", "tal_xml": "<tal/>"}

        monkeypatch.setattr(orch.esys_java, "call", _java_override)
        res_bad = json.loads(
            fn(fa_xml_path=str(fa), svt_ist_xml_path=str(svt), target_selector="S15A_21_03_520", dry_run=False)
        )
        assert res_bad["ok"] is False
        assert res_bad["error_code"] == "ERR_PROJECT_ISTEP_CONFLICT"
        assert seen_params[-1]["project"] == "S15A_21_03_520"
        assert seen_params[-1]["explicit_project"] is True
        assert seen_params[-1]["project_is_full"] is True

        # 2) Explicit DIRECT mismatch -> rejected!
        res_dir = json.loads(
            fn(
                fa_xml_path=str(fa),
                svt_ist_xml_path=str(svt),
                target_selector="S15A_23_11_530",
                vehicle_info="S15A_DIRECT",
                dry_run=False,
            )
        )
        assert res_dir["ok"] is False
        assert res_dir["error_code"] == "ERR_PROJECT_ISTEP_CONFLICT"

        # 3) Explicit cross-series conflict rejected BEFORE calling Java!
        pre_count = len(seen_params)
        res_series = json.loads(
            fn(
                fa_xml_path=str(fa),
                svt_ist_xml_path=str(svt),
                target_selector="F056_18_03_520",
                istep_target="G020-23-11-530",
                dry_run=False,
            )
        )
        assert res_series["ok"] is False
        assert res_series["error_code"] == "ERR_PROJECT_ISTEP_CONFLICT"
        assert len(seen_params) == pre_count

        # 4) Matching project + vehicle_info succeeds; no explicit project also succeeds
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda _cmd, p, **_kw: {"ok": True, "project": "S15A_21_03_520", "vehicle_info": "S15A_DIRECT"},
        )
        res_ok = json.loads(
            fn(
                fa_xml_path=str(fa),
                svt_ist_xml_path=str(svt),
                target_selector="S15A_21_03_520",
                vehicle_info="S15A_DIRECT",
                dry_run=False,
            )
        )
        assert res_ok["ok"] is True

        res_auto = json.loads(fn(fa_xml_path=str(fa), svt_ist_xml_path=str(svt), dry_run=False))
        assert res_auto["ok"] is True


# ---------------------------------------------------------------------------
# P2-13: KIS pagination consistency in esys_fa_svt_tools.py
# ---------------------------------------------------------------------------
class TestP213KisPagination:
    def test_check_missing_swes_page_alignment(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg.paths.data_dir = tmp_path / "data"
        cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(orchestrator=orch)
        fn = mcp._tool_manager._tools["esys_kis_explorer"].fn

        # Simulate legacy Java returning truncated missing_sgbmids but un-truncated missing_by_class (3 items, 2 classes)
        def _fake_kis(_cmd: str, p: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            lim = int(p["limit"])
            all_items = ["swfl_00001111.001_000_000", "cafd_00002222.001_000_000", "swfl_00003333.001_000_000"]
            return {
                "ok": True,
                "missing_count": 3,
                "missing_sgbmids": all_items[:lim],
                "missing_by_class": {
                    "SWFL": ["swfl_00001111.001_000_000", "swfl_00003333.001_000_000"],
                    "CAFD": ["cafd_00002222.001_000_000"],
                },
            }

        monkeypatch.setattr(orch.esys_java, "call", _fake_kis)

        r1 = json.loads(fn(action="check_missing_swes", svt_xml_path="dummy.xml", limit=1))
        assert r1["ok"] is True
        assert r1["missing_sgbmids"] == ["swfl_00001111.001_000_000"]
        assert r1["missing_by_class"] == {"SWFL": ["swfl_00001111.001_000_000"]}
        assert r1["total_count"] == 3
        assert r1["returned_count"] == 1
        assert r1["page_size"] == 1
        assert r1["truncated"] is True

        r3 = json.loads(fn(action="check_missing_swes", svt_xml_path="dummy.xml", limit=3))
        assert r3["ok"] is True
        assert len(r3["missing_sgbmids"]) == 3
        assert sum(len(v) for v in r3["missing_by_class"].values()) == 3
        assert r3["total_count"] == 3
        assert r3["returned_count"] == 3
        assert r3["page_size"] == 3
        assert r3["truncated"] is False

    def test_potential_cafds_and_swes_truncation_boundaries(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg.paths.data_dir = tmp_path / "data"
        cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(orchestrator=orch)
        fn = mcp._tool_manager._tools["esys_kis_explorer"].fn

        # potential_cafds: 3 mappings total (5 cafds total)
        def _fake_cafds(_cmd: str, p: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            lim = int(p["limit"])
            rows = [{"btld": f"btld_{i}", "cafds": [f"c{i}a", f"c{i}b"]} for i in range(3)]
            return {
                "ok": True,
                "mapping_count": min(lim, len(rows)),
                "total_mapping_count": len(rows),
                "total_cafd_count": 6,
                "mappings": rows[:lim],
                "errors": [],
            }

        monkeypatch.setattr(orch.esys_java, "call", _fake_cafds)
        rc_eq = json.loads(fn(action="potential_cafds", fa_xml_path="fa.xml", limit=3))
        assert rc_eq["truncated"] is False
        assert rc_eq["total_mapping_count"] == 3
        assert rc_eq["total_cafd_count"] == 6
        assert rc_eq["page_size"] == 3

        rc_trunc = json.loads(fn(action="potential_cafds", fa_xml_path="fa.xml", limit=2))
        assert rc_trunc["truncated"] is True
        assert rc_trunc["returned_count"] == 2
        assert rc_trunc["total_mapping_count"] == 3
        assert rc_trunc["page_size"] == 2

        # potential_swes: 3 ECUs total
        def _fake_swes(_cmd: str, p: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            lim = int(p["limit"])
            ecus = [{"diag_addr": f"0x{i:02x}", "variants": []} for i in range(3)]
            return {
                "ok": True,
                "ecu_count": min(lim, len(ecus)),
                "total_ecu_count": len(ecus),
                "ecus": ecus[:lim],
                "errors": [],
            }

        monkeypatch.setattr(orch.esys_java, "call", _fake_swes)
        rs_eq = json.loads(fn(action="potential_swes", fa_xml_path="fa.xml", limit=3))
        assert rs_eq["truncated"] is False
        assert rs_eq["total_ecu_count"] == 3

        rs_trunc = json.loads(fn(action="potential_swes", fa_xml_path="fa.xml", limit=2))
        assert rs_trunc["truncated"] is True
        assert rs_trunc["returned_count"] == 2
        assert rs_trunc["total_ecu_count"] == 3

"""Regression tests for post-write ECU read-back verification in `esys_coding_execute` (A06, A07, A08, A09)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import UnresolvedExecutionError
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers import coding_readback as _crb
from bmw_ai_bridge.tools import esys_coding_flash_tools as _cft

VIN_SYNTH = "WBA5R1C07LFH99001"


def _make_s0_ncd_bytes(cafd8_hex: str, main: int, sub: int, patch: int, payload: bytes = b"BODY") -> bytes:
    """Builds minimal Coding 1 Motorola S0 header with exact (cafd8, main, sub, patch) + payload."""
    s0_payload = bytes.fromhex(cafd8_hex) + bytes([main, sub, patch])
    # S0 <count=addr(2)+payload(7)+chk(1)=10=0x0A> <addr=0000> <payload> <chk=00>
    count = len(s0_payload) + 3
    s0_line = f"S0{count:02X}0000{s0_payload.hex().upper()}00\n".encode("ascii")
    return s0_line + payload


def _fake_run_batch_with_tal(args: list[str], **kw: Any) -> dict[str, Any]:
    if args and args[0] == "-talcalculation" and len(args) >= 2 and not kw.get("dry_run"):
        cfg_path = Path(args[1])
        if cfg_path.is_file():
            for line in cfg_path.read_text(encoding="utf-8").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    if k.strip() == "GENERATED_TAL":
                        tal_out = Path(v.strip().replace("\\\\", "\\").replace("\\:", ":"))
                        tal_out.parent.mkdir(parents=True, exist_ok=True)
                        tal_out.write_text(
                            '<tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
                            encoding="utf-8",
                        )
                        break
    return {"ok": True, "exit_code": 0, "args": list(args)}


def _prepare_coding_env(
    cfg: BridgeConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Any, Path, Path, Path, ExecutionOrchestrator]:
    """Creates valid FA/SVT/NCD + signed Golden Backup + mocked E-Sys batch for offline live-path tests."""
    monkeypatch.setattr(_cft, "_POST_CODING_SETTLE_S", 0.0)

    cfg_x = cfg
    cfg_x.paths.data_dir = tmp_path / "data"
    cfg_x.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg_x.safety.bus_mutex_name = f"Local\\BmwAiBridge_RB_{tmp_path.name}"
    cfg_x.safety.bus_state_file = str(tmp_path / "rb_bus_state.json")
    cfg_x.safety.require_measured_telemetry_for_live_writes = False

    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    fa = work / "FA.xml"
    fa.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<faList><id>1</id><standardFA vinLong="{VIN_SYNTH}" typeKey="HT33" timeCriteria="0716">'
        f"<saCodes><saCode>5A4</saCode></saCodes></standardFA></faList>",
        encoding="utf-8",
    )
    svt = work / "SVT_ist.xml"
    svt.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
        '<standardSGBMID><processClass>BTLD</processClass><id>00002418</id>'
        '<mainVersion>061</mainVersion><subVersion>010</subVersion><patchVersion>010</patchVersion></standardSGBMID>'
        '<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>'
        '<mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion></standardSGBMID>'
        "</ecu></svt>",
        encoding="utf-8",
    )
    ncd = work / "00002418_000017be.caf.062_010_112.ncd"
    ncd.write_bytes(b"NCD_WRITTEN_BYTES_V1_000017BE")

    # Create signed Golden Backup matching VIN + ECU 0x40 + CAFD 000017be.062_010_112
    gate = SafetyGate(cfg_x)
    bdir = cfg_x.paths.backups_dir / VIN_SYNTH / "b1"
    (bdir / "ncds").mkdir(parents=True, exist_ok=True)
    b_fa = bdir / "FA.xml"
    b_svt = bdir / "SVT_ist.xml"
    b_ncd = bdir / "ncds" / "ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd"
    b_fa.write_text(fa.read_text(encoding="utf-8"), encoding="utf-8")
    b_svt.write_text(svt.read_text(encoding="utf-8"), encoding="utf-8")
    b_ncd.write_bytes(b"NCD_ORIGINAL_BACKUP_000017BE")
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": VIN_SYNTH,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": {
            "fa_xml": str(b_fa),
            "svt_ist_xml": str(b_svt),
            "ncd_0x40_cafd_000017be.caf.062_010_112": str(b_ncd),
        },
        "sha256": {
            "fa_xml": sha256_file(b_fa),
            "svt_ist_xml": sha256_file(b_svt),
            "ncd_0x40_cafd_000017be.caf.062_010_112": sha256_file(b_ncd),
        },
    }
    gate.sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    orch = ExecutionOrchestrator(cfg_x)
    mcp = create_server(orchestrator=orch)
    fn = mcp._tool_manager._tools["esys_coding_execute"].fn

    # Mock E-Sys batch execution & external bus state cleanly
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_run_batch_with_tal)
    return fn, fa, svt, ncd, orch


def _run_two_step(fn: Any, **kwargs: Any) -> dict[str, Any]:
    dry = json.loads(fn(dry_run=True, **kwargs))
    assert dry["ok"] is True and dry.get("plan_hash"), dry
    return json.loads(fn(dry_run=False, confirm_plan_hash=dry["plan_hash"], **kwargs))


def _common_kwargs(fa: Path, svt: Path, **extra: Any) -> dict[str, Any]:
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
        "verify_after_write": True,
    }
    base.update(extra)
    return base


class TestEsysCodingReadbackVerification:
    def test_fdl_readback_sha256_exact_match_succeeds_and_records_persistent_source(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        expected_sha = sha256_file(ncd)
        calls: list[str] = []

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            calls.append(cmd)
            assert cmd == "live_read_ncds"
            assert params.get("ecu_addrs") == ["40"]
            assert "diag_addrs" not in params
            out_dir = Path(params["out_dir"])
            rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb.write_bytes(ncd.read_bytes())
            return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is True, res
            assert res["readback_readable"] is True
            assert res["readback_verified"] is True
            assert res["compliance_status"] == "verified"
            rb = res["readback_verification"]
            assert rb["verified"] is True
            assert rb["compliance_status"] == "verified"
            comp = rb["comparisons"][0]
            assert comp["method"] == "sha256_exact"
            # A09: persistent source path & SHA-256 recorded and still exists after snapshot cleanup!
            assert comp["written_ncd_source"] == str(ncd.resolve())
            assert comp["written_ncd_sha256"] == expected_sha
            assert Path(comp["written_ncd_source"]).is_file()
            assert "bmw_verified_" not in comp["written_ncd"]
            assert rb["written_ncds"][0]["written_ncd_source"] == str(ncd.resolve())
            assert rb["written_ncds"][0]["written_ncd_sha256"] == expected_sha
            assert calls == ["live_read_ncds"]  # diff_ncd skipped on byte-identical SHA-256
        finally:
            orch.close()

    def test_fdl_readback_different_bytes_with_equal_settings_is_not_fully_verified(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                assert params.get("ecu_addrs") == ["40"]
                assert "diag_addrs" not in params
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_RE_SIGNED_SAME_FDL_BYTES")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                assert params.get("caf") == "cafd_000017be.caf.062_010_112"
                assert params.get("ncd_file_a") and params.get("ncd_file_b")
                assert "caf_id" not in params and "ncd_a" not in params and "ncd_b" not in params
                return {
                    "ok": True,
                    "caf": "cafd_000017be.caf.062_010_112",
                    "compared_blocks": 3,
                    "compared_functions": 18,
                    "diff_count": 0,
                    "raw_block_diff_count": 0,
                    "raw_bytes_equal": True,
                    "comparison_evidence": True,
                    "matches_target": True,
                    "diffs": [],
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is True, res
            # Equal decoded settings in a different file do not prove its signature or integrity.
            assert res["readback_verified"] is False
            assert res["compliance_status"] == "config_matched_integrity_unverified"
            assert res["readback_verification"]["comparisons"][0]["method"] == "diff_ncd"
            assert res["readback_verification"]["comparisons"][0]["diff_count"] == 0
        finally:
            orch.close()

    def test_fdl_readback_mismatch_returns_err_readback_mismatch_and_rollback_hint(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                assert params.get("ecu_addrs") == ["40"]
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_STILL_OLD_VALUE_000017BE")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                assert params.get("caf") == "cafd_000017be.caf.062_010_112"
                return {
                    "ok": True,
                    "compared_blocks": 3,
                    "diff_count": 1,
                    "raw_block_diff_count": 1,
                    "raw_bytes_equal": False,
                    "comparison_evidence": True,
                    "matches_target": False,
                    "diffs": [{"did_hex": "0x3056", "function_name": "KOMFORTSCHLIESSUNG_FB", "a_hex": "00", "b_hex": "01"}],
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_MISMATCH"
            assert res["readback_verified"] is False
            assert res["compliance_status"] == "mismatch"
            assert len(res["readback_verification"]["diffs"]) == 1
            assert "Golden Backup" in res["readback_verification"]["rollback_hint"]
            assert "Do not retry" in res["readback_verification"]["rollback_hint"]
            assert "esys_coding_execute(" not in res["readback_verification"]["rollback_hint"]
            assert res["execution"]["ok"] is True  # original execution preserved
        finally:
            orch.close()

    def test_fdl_readback_failure_preserves_execution_and_flags_error(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda _cmd, _params, **_kw: {"ok": False, "error": "ECU 0x40 did not respond after reset"},
        )
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_readable"] is False
            assert res["readback_verified"] is False
            assert res["execution"]["ok"] is True
            assert "Golden Backup" in res["readback_verification"]["rollback_hint"]
            assert "Do not retry" in res["readback_verification"]["rollback_hint"]
            assert "esys_coding_execute(" not in res["readback_verification"]["rollback_hint"]
        finally:
            orch.close()

    def test_verify_after_write_false_skips_readback_cleanly(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _forbid_java(*_a: Any, **_kw: Any) -> dict[str, Any]:
            raise AssertionError("esys_java.call must NOT be called when verify_after_write=False")

        monkeypatch.setattr(orch.esys_java, "call", _forbid_java)
        try:
            res = _run_two_step(
                fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd", verify_after_write=False)
            )
            assert res["ok"] is True, res
            assert res["readback_verification"] == {"enabled": False, "skipped": True}
        finally:
            orch.close()

    def test_fdl_readback_raw_block_diffs_returns_err_readback_mismatch(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_RAW_BLOCK_CHANGED_000017BE")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                return {
                    "ok": True,
                    "compared_blocks": 3,
                    "diff_count": 0,
                    "diffs": [],
                    "raw_block_diff_count": 1,
                    "raw_block_diffs": [{"block": "3056", "offset": 4, "a": "01", "b": "00"}],
                    "matches_target": False,
                    "raw_bytes_equal": False,
                    "comparison_evidence": True,
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_MISMATCH"
            assert "1 coding difference(s)" in res["error"]
            assert res["readback_verified"] is False
            assert len(res["readback_verification"]["diffs"]) == 1
            assert res["execution"]["ok"] is True
        finally:
            orch.close()

    def test_fdl_readback_matches_target_false_with_zero_parsed_diffs_returns_mismatch(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_RAW_MISMATCH_000017BE")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                return {
                    "ok": True,
                    "compared_blocks": 3,
                    "diff_count": 0,
                    "diffs": [],
                    "comparison_evidence": True,
                    "matches_target": False,
                    "raw_bytes_equal": False,
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_MISMATCH"
            assert "1 coding difference(s)" in res["error"]
            assert res["readback_verification"]["diffs"] == [
                {"raw_mismatch": True, "matches_target": False, "raw_bytes_equal": False}
            ]
        finally:
            orch.close()

    def test_fdl_readback_java_exception_returns_err_readback_failed_and_preserves_execution(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _boom(_cmd: str, _params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            raise RuntimeError("java worker pipe closed")

        monkeypatch.setattr(orch.esys_java, "call", _boom)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert "java worker pipe closed" in res["error"]
            assert res["readback_verified"] is False
            assert res["execution"]["ok"] is True
            assert res["tal_calculation"]["ok"] is True
            assert "Golden Backup" in res["rollback_hint"]
            assert "Do not retry" in res["rollback_hint"]
            assert "esys_coding_execute(" not in res["rollback_hint"]
        finally:
            orch.close()

    def test_fdl_readback_diff_ncd_failure_returns_err_readback_failed_not_mismatch(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_DIFFERENT_FOR_DIFF_FAIL")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                return {"ok": False, "error": "CAFD XML not found in PSdZData"}
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert "CAFD XML not found" in res["error"]
            assert res["readback_verified"] is False
            assert res["execution"]["ok"] is True
            assert "Golden Backup" in res["rollback_hint"]
            assert "Do not retry" in res["rollback_hint"]
            assert "esys_coding_execute(" not in res["rollback_hint"]
        finally:
            orch.close()

    # =========================================================================
    # A06: VO (`fa`) & `shipment` read-back compliance separation
    # =========================================================================

    def test_a06_vo_coding_verified_against_generated_expected_ncd(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, _ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        seen_cmds: list[str] = []

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            seen_cmds.append(cmd)
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(_make_s0_ncd_bytes("000017be", 62, 10, 112, b"VO_EXPECTED_PAYLOAD"))
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "generate_ncd":
                assert params.get("caf") == "cafd_000017be.caf.062_010_112"
                assert params.get("vin") == VIN_SYNTH
                assert Path(str(params["fa_file"])).is_file()
                out_p = Path(str(params["out_ncd_file"]))
                out_p.write_bytes(_make_s0_ncd_bytes("000017be", 62, 10, 112, b"VO_EXPECTED_PAYLOAD"))
                return {
                    "ok": True, "out_ncd_file": str(out_p), "sgbmid": "cafd_000017be.caf.062_010_112",
                    "vin_bound": True, "cps_verified": True, "draft_only": False, "target_vin": VIN_SYNTH, "ncds": [{"valid": True}],
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, coding_type="fa"))
            assert res["ok"] is True, res
            assert res["readback_readable"] is True
            assert res["readback_verified"] is True
            assert res["compliance_status"] == "verified"
            assert res["readback_verification"]["mode"] == "fa"
            assert res["readback_verification"]["compliance_status"] == "verified"
            assert seen_cmds == ["live_read_ncds", "generate_ncd"]
        finally:
            orch.close()

    def test_a06_vo_coding_detects_unchanged_ecu_mismatch_against_expected_fa(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, _ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(_make_s0_ncd_bytes("000017be", 62, 10, 112, b"STILL_OLD_SETTINGS"))
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "generate_ncd":
                out_p = Path(str(params["out_ncd_file"]))
                out_p.write_bytes(_make_s0_ncd_bytes("000017be", 62, 10, 112, b"NEW_SA5A4_SETTINGS"))
                return {"ok": True, "out_ncd_file": str(out_p)}
            if cmd == "diff_ncd":
                return {
                    "ok": True,
                    "compared_blocks": 4,
                    "diff_count": 1,
                    "raw_block_diff_count": 1,
                    "raw_bytes_equal": False,
                    "comparison_evidence": True,
                    "matches_target": False,
                    "diffs": [{"did_hex": "0x3060", "function_name": "LED_HEADLIGHT", "value_a_hex": "01", "value_b_hex": "00"}],
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, coding_type="fa"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_MISMATCH"
            assert res["readback_readable"] is True
            assert res["readback_verified"] is False
            assert res["compliance_status"] == "mismatch"
            assert res["execution"]["ok"] is True
        finally:
            orch.close()

    def test_a06_vo_coding_generate_ncd_unavailable_returns_unverified_read_only_without_retry(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, _ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        tal_exec_count = 0

        def _count_batch(args: list[str], **kw: Any) -> dict[str, Any]:
            nonlocal tal_exec_count
            if not kw.get("dry_run") and args and args[0] == "-talexecution":
                tal_exec_count += 1
            return _fake_run_batch_with_tal(args, **kw)

        monkeypatch.setattr(orch.esys_cli, "run_batch", _count_batch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"VO_READBACK_BYTES")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "generate_ncd":
                return {"ok": False, "error": "CAF XML missing from PSdZData"}
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, coding_type="fa"))
            assert res["ok"] is True, res
            assert res["readback_readable"] is True
            assert res["readback_verified"] is False
            assert res["compliance_status"] == "unverified_read_only"
            assert res["readback_verification"]["verified"] is False
            assert res["readback_verification"]["readable"] is True
            assert res["readback_verification"]["compliance_status"] == "unverified_read_only"
            assert "not independently confirmed" in res["readback_verification"]["note"]
            assert tal_exec_count == 1  # never auto-retried
        finally:
            orch.close()

    def test_a06_shipment_coding_returns_unverified_read_only_never_verified(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, _ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        tal_exec_count = 0

        def _count_batch(args: list[str], **kw: Any) -> dict[str, Any]:
            nonlocal tal_exec_count
            if not kw.get("dry_run") and args and args[0] == "-talexecution":
                tal_exec_count += 1
            return _fake_run_batch_with_tal(args, **kw)

        monkeypatch.setattr(orch.esys_cli, "run_batch", _count_batch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb.write_bytes(b"SHIPMENT_READBACK_BYTES")
            return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, coding_type="shipment"))
            assert res["ok"] is True, res
            assert res["readback_readable"] is True
            assert res["readback_verified"] is False
            assert res["compliance_status"] == "unverified_read_only"
            assert res["readback_verification"]["mode"] == "shipment"
            assert res["readback_verification"]["verified"] is False
            assert "not independently confirmed" in res["readback_verification"]["note"]
            assert tal_exec_count == 1
        finally:
            orch.close()

    # =========================================================================
    # A07: Strict ECU address & unique full SGBMID identity in FDL read-back
    # =========================================================================

    def test_a07_foreign_diag_addr_rejected_even_with_identical_bytes(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb = out_dir / "ECU_63_cafd_000017be.caf.062_010_112.ncd"
            rb.write_bytes(ncd.read_bytes())
            # Foreign ECU address 0x63 instead of target 0x40!
            return {"ok": True, "saved_ncds": [{"diag_addr": "63", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_verified"] is False
            assert res["readback_verification"]["ignored_foreign_ncds"][0]["reason"] == "foreign_diag_addr:0x63"
        finally:
            orch.close()

    def test_a07_duplicate_cafd_versions_rejected(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb1 = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb2 = out_dir / "ECU_40_cafd_000017be.caf.062_010_113.ncd"
            rb1.write_bytes(ncd.read_bytes())
            rb2.write_bytes(b"OTHER_VERSION_BYTES")
            return {
                "ok": True,
                "saved_ncds": [
                    {"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb1)},
                    {"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_113", "path": str(rb2)},
                ],
            }

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_verified"] is False
            assert "multiple CAFD versions" in res["error"]
        finally:
            orch.close()

    def test_a07_duplicate_exact_sgbmid_entries_rejected(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb1 = out_dir / "a_ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb2 = out_dir / "b_ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb1.write_bytes(ncd.read_bytes())
            rb2.write_bytes(ncd.read_bytes())
            return {
                "ok": True,
                "saved_ncds": [
                    {"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb1)},
                    {"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb2)},
                ],
            }

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_verified"] is False
            assert "duplicate NCD entries" in res["error"]
        finally:
            orch.close()

    def test_a07_no_saved_ncds_zero_fallback_when_single_file_mismatches_sgbmid(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            # Single file returned, identical bytes, same ECU 0x40, but DIFFERENT version (062_010_113 != 062_010_112)!
            rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_113.ncd"
            rb.write_bytes(ncd.read_bytes())
            return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_113", "path": str(rb)}]}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_verified"] is False
            assert "refusing fallback" in res["error"]
        finally:
            orch.close()

    def test_a07_identical_bytes_with_mismatched_binary_header_rejected_before_sha256(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        # Written NCD has valid S0 header for 000017be.062_010_112
        valid_bytes = _make_s0_ncd_bytes("000017be", 62, 10, 112, b"EXACT_SAME_PAYLOAD")
        ncd.write_bytes(valid_bytes)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            # Binary header says 000017bf.062_010_112 while metadata & filename claim 000017be.062_010_112!
            rb.write_bytes(_make_s0_ncd_bytes("000017bf", 62, 10, 112, b"EXACT_SAME_PAYLOAD"))
            return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_verified"] is False
            assert "binary header SGBMID" in res["error"]
        finally:
            orch.close()

    def test_a07_identical_bytes_with_wrong_header_and_metadata_fails_closed(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Even when written & readback bytes are literally byte-for-byte identical, mismatched metadata vs header MUST fail!"""
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        valid_bytes = _make_s0_ncd_bytes("000017be", 62, 10, 112, b"SAME_BYTES")
        ncd.write_bytes(valid_bytes)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            # Identical bytes to written NCD (header = 062_010_112), but metadata claims 062_010_113!
            rb.write_bytes(valid_bytes)
            return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_113", "path": str(rb)}]}

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert res["readback_verified"] is False
            assert "disagrees with metadata SGBMID" in res["error"]
        finally:
            orch.close()

    # =========================================================================
    # A08: Require positive comparison evidence in `diff_ncd`
    # =========================================================================

    @pytest.mark.parametrize(
        "label,diff_payload",
        [
            ("bare_ok_true", {"ok": True}),
            ("missing_matches_target_and_blocks", {"ok": True, "diff_count": 0, "differences": []}),
            ("matches_target_without_blocks", {"ok": True, "matches_target": True, "diffs": []}),
            (
                "compared_blocks_zero_with_matches_true",
                {"ok": True, "matches_target": True, "compared_blocks": 0, "diffs": [], "raw_bytes_equal": True},
            ),
            (
                "compared_blocks_zero_java_shape",
                {
                    "ok": True,
                    "compared_blocks": 0,
                    "compared_functions": 0,
                    "diff_count": 0,
                    "raw_block_diff_count": 0,
                    "raw_bytes_equal": False,
                    "comparison_evidence": False,
                    "matches_target": False,
                    "diffs": [],
                },
            ),
            (
                "comparison_evidence_false",
                {
                    "ok": True,
                    "compared_blocks": 3,
                    "diff_count": 0,
                    "diffs": [],
                    "raw_bytes_equal": True,
                    "comparison_evidence": False,
                    "matches_target": True,
                },
            ),
        ],
    )
    def test_a08_diff_ncd_without_positive_comparison_evidence_fails_closed(
        self,
        cfg: BridgeConfig,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        label: str,
        diff_payload: dict[str, Any],
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_DIFFERENT_BYTES_FOR_A08")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                return dict(diff_payload)
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False, f"[{label}] unexpectedly succeeded: {res}"
            assert res["error_code"] == "ERR_READBACK_FAILED", f"[{label}] expected ERR_READBACK_FAILED: {res}"
            assert res["readback_verified"] is False
            comp = res["readback_verification"]["comparisons"][0]
            assert comp.get("reason") == "comparison_evidence_missing", f"[{label}] {comp}"
        finally:
            orch.close()

    def test_a08_advanced_fdl_positive_evidence_succeeds(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_ncds":
                out_dir = Path(params["out_dir"])
                rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
                rb.write_bytes(b"NCD_ADV_FDL_RESIGNED")
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}
            if cmd == "diff_ncd":
                return {
                    "ok": True,
                    "coding_mode": "advanced_fdl",
                    "compared_blocks": 1,
                    "compared_functions": 42,
                    "diff_count": 0,
                    "raw_block_diff_count": 0,
                    "raw_bytes_equal": True,
                    "comparison_evidence": True,
                    "matches_target": True,
                    "diffs": [],
                }
            raise AssertionError(f"Unexpected java command: {cmd}")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is True, res
            # Equal decoded settings in a different file do not prove its signature or integrity.
            assert res["readback_verified"] is False
            assert res["compliance_status"] == "config_matched_integrity_unverified"
        finally:
            orch.close()

    # =========================================================================
    # A09: Pre-create readback dir & isolate local OSErrors from UNKNOWN latch
    # =========================================================================

    def test_a09_precreate_readback_dir_oserror_aborts_before_write_without_unknown_latch(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        tal_exec_called = False

        def _track_batch(args: list[str], **kw: Any) -> dict[str, Any]:
            nonlocal tal_exec_called
            if not kw.get("dry_run") and args and args[0] == "-talexecution":
                tal_exec_called = True
            return _fake_run_batch_with_tal(args, **kw)

        monkeypatch.setattr(orch.esys_cli, "run_batch", _track_batch)

        orig_mkdir = Path.mkdir

        def _deny_readback_mkdir(self: Path, *a: Any, **kw: Any) -> None:
            if self.name.startswith("readback_"):
                raise PermissionError("Access denied creating readback dir")
            return orig_mkdir(self, *a, **kw)

        monkeypatch.setattr(Path, "mkdir", _deny_readback_mkdir)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_DIR_UNWRITABLE"
            assert tal_exec_called is False
            assert orch.arbiter.get_unresolved_operation() is None
        finally:
            orch.close()

    def test_a09_post_write_mkdir_oserror_preserves_execution_without_unknown_latch(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        expected_sha = sha256_file(ncd)
        orig_mkdir = Path.mkdir
        post_write_phase = False

        def _batch_sets_phase(args: list[str], **kw: Any) -> dict[str, Any]:
            nonlocal post_write_phase
            if not kw.get("dry_run") and args and args[0] == "-talexecution":
                post_write_phase = True
            return _fake_run_batch_with_tal(args, **kw)

        def _fail_mkdir_after_write(self: Path, *a: Any, **kw: Any) -> None:
            if post_write_phase and self.name.startswith("readback_"):
                raise PermissionError("Disk became read-only after coding write")
            return orig_mkdir(self, *a, **kw)

        monkeypatch.setattr(orch.esys_cli, "run_batch", _batch_sets_phase)
        monkeypatch.setattr(Path, "mkdir", _fail_mkdir_after_write)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert "Disk became read-only" in res["error"]
            assert res["execution"]["ok"] is True
            assert res["tal_calculation"]["ok"] is True
            assert "Golden Backup" in res["rollback_hint"]
            assert "Do not retry" in res["rollback_hint"]
            assert "esys_coding_execute(" not in res["rollback_hint"]
            assert res["readback_verification"]["written_ncds"][0]["written_ncd_source"] == str(ncd.resolve())
            assert res["readback_verification"]["written_ncds"][0]["written_ncd_sha256"] == expected_sha
            assert orch.arbiter.get_unresolved_operation() is None
        finally:
            orch.close()

    def test_a09_post_write_sha256_oserror_preserves_execution_without_unknown_latch(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)
        expected_sha = sha256_file(ncd)

        def _fake_java(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            out_dir = Path(params["out_dir"])
            rb = out_dir / "ECU_40_cafd_000017be.caf.062_010_112.ncd"
            rb.write_bytes(ncd.read_bytes())
            return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": "cafd_000017be.caf.062_010_112", "path": str(rb)}]}

        def _boom_sha(_path: Path) -> str:
            raise OSError("Simulated I/O error reading NCD for SHA-256")

        monkeypatch.setattr(orch.esys_java, "call", _fake_java)
        monkeypatch.setattr(_crb, "sha256_file", _boom_sha)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_READBACK_FAILED"
            assert "Simulated I/O error" in res["error"]
            assert res["execution"]["ok"] is True
            assert res["tal_calculation"]["ok"] is True
            assert "Golden Backup" in res["rollback_hint"]
            assert "Do not retry" in res["rollback_hint"]
            assert "esys_coding_execute(" not in res["rollback_hint"]
            comp = res["readback_verification"]["comparisons"][0]
            assert comp["written_ncd_source"] == str(ncd.resolve())
            assert comp["written_ncd_sha256"] == expected_sha
            # Local SHA-256 read failure MUST NOT latch vehicle bus as UNKNOWN!
            assert orch.arbiter.get_unresolved_operation() is None
        finally:
            orch.close()

    def test_a09_real_unknown_from_live_read_ncds_still_latches_bus(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _unk_java(cmd: str, _params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            return {
                "ok": False,
                "execution_state": "UNKNOWN",
                "process_left_running": True,
                "timed_out": True,
                "pid": 88888,
                "process_name": "java.exe",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "live_read_ncds timed out mid-UDS session",
            }

        monkeypatch.setattr(orch.esys_java, "call", _unk_java)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
            assert res["execution_state"] == "UNKNOWN"
            latch = orch.arbiter.get_unresolved_operation()
            assert latch is not None and latch.get("active") is True
        finally:
            orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
            orch.close()

    def test_a09_unresolved_execution_error_from_live_read_ncds_is_never_swallowed(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fn, fa, svt, ncd, orch = _prepare_coding_env(cfg, tmp_path, monkeypatch)

        def _raise_unresolved(cmd: str, _params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            assert cmd == "live_read_ncds"
            orch.arbiter.mark_unresolved_operation(
                operation="esys_coding_readback_0x40",
                owner="esys",
                process_name="java.exe",
                pid=99999,
                vin=VIN_SYNTH,
                error_code="ERR_EXECUTION_STATE_UNKNOWN",
                reason="Simulated UnresolvedExecutionError from live_read_ncds",
            )
            raise UnresolvedExecutionError("live_read_ncds unresolved timeout")

        monkeypatch.setattr(orch.esys_java, "call", _raise_unresolved)
        try:
            res = _run_two_step(fn, **_common_kwargs(fa, svt, ncd_paths=[str(ncd)], coding_type="ncd"))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
            latch = orch.arbiter.get_unresolved_operation()
            assert latch is not None and latch.get("active") is True
        finally:
            orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
            orch.close()

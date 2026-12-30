"""NCD identity, block, FDL and read-back evidence contracts (B01-B06, B08-B11, C07)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.orchestrator import ResolvedExecutionContext
from bmw_ai_bridge.server_helpers.coding_readback import run_coding_readback_verification
from bmw_ai_bridge.server_helpers.svt_fa import _walk_idr_backup_dir
from bmw_ai_bridge.tools.context import _annotate_ncd_vin_binding_status
from tests._helpers import _sample_f48_fa_xml

VIN = "WBXHT3301PCH12345"
CAFD = "cafd_000017be.caf.062_010_112"


# --------------------------------------------------------------------------- Java worker, driven without PSdZ sessions
@pytest.fixture(scope="module")
def java_probe(tmp_path_factory):
    cfg = load_config()
    javac, java = shutil.which("javac"), shutil.which("java")
    classes = cfg.workers.esys_java_classes
    jars = sorted((cfg.paths.esys_home / "lib").rglob("*.jar"))
    if not javac or not java or not jars or not (classes / "PsdzNcdBlocks.class").is_file():
        pytest.skip("Compile the Java worker and configure the local E-Sys classpath for offline probes")
    work = tmp_path_factory.mktemp("ncd_probe")
    args = work / "classpath.args"
    cp = os.pathsep.join(p.resolve().as_posix() for p in (work, classes, *jars))
    args.write_text(f'-classpath "{cp}"\n', encoding="utf-8")
    probe = Path(__file__).with_name("NcdContractProbe.java")
    built = subprocess.run(
        [javac, "--release", "11", "-proc:none", "-encoding", "UTF-8", f"@{args}", "-d", str(work), str(probe)],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert built.returncode == 0, built.stderr

    def run(*argv: str) -> str:
        res = subprocess.run(
            [java, "-ea", f"@{args}", "NcdContractProbe", *argv], capture_output=True, text=True, timeout=90, check=False, cwd=work,
        )
        assert res.returncode == 0, res.stderr
        return res.stdout.strip()

    return run


@pytest.mark.parametrize("contract", ["identity", "blocks", "selectors", "filter", "encodings", "factory", "short_ids"])
def test_java_ncd_contract(java_probe, tmp_path, contract):
    fa = _sample_f48_fa_xml(tmp_path / "fa.xml")
    java_probe(contract, str(tmp_path), str(fa))


def test_idr_file_limit_is_the_same_at_backup_and_restore(java_probe, tmp_path):
    root = tmp_path / "idr"
    (root / "sub").mkdir(parents=True)
    # A manifest name below the top level is ordinary data for both sides.
    (root / "sub" / "idr_manifest.json").write_bytes(b"x")
    for i in range(4998):
        (root / f"{i}").write_bytes(b"x")
    (root / "IDR_manifest.json").write_text(json.dumps({"vin": VIN, "ok": True, "status": "completed"}), encoding="utf-8")
    (root / "golden_manifest.json").write_text(json.dumps({"vin": VIN}), encoding="utf-8")
    for count in (4999, 5000, 5001):
        files, _, err = _walk_idr_backup_dir(root)
        verdict = java_probe("idr", str(root), VIN)
        if count <= 5000:
            assert err is None and len(files) == count
            assert verdict == "ACCEPTED", (count, verdict)
        else:
            assert err is not None and err["error_code"] == "ERR_SAFETY_BLOCKED"
            assert verdict.startswith("REFUSED") and ">5000 data files" in verdict, verdict
        (root / f"extra{count}").write_bytes(b"x")


# --------------------------------------------------------------------------- read-back evidence
def _generated(**changes: Any) -> dict[str, Any]:
    """`generate_ncd` reply of PsdzNcdPatcher.handleGenerateNcd."""
    return {
        "ok": True, "vin_bound": True, "draft_only": False, "cps_verified": True, "sdk_vin_applied": True, "target_vin": VIN,
        "sgbmid": "CAFD_000017BE_062_010_112", "ncd_count": 1, "ncds": [{"valid": True, "signed": False}], **changes,
    }


def _diffed(valid_a: Any = True, valid_b: Any = True, **changes: Any) -> dict[str, Any]:
    """`diff_ncd` reply of PsdzNcdDiffService for equal blocks (null flags are absent, as Gson writes them)."""
    integrity = {"ncd_a_valid_flag": valid_a, "ncd_b_valid_flag": valid_b, "integrity_status": "unverified"}
    return {
        "ok": True, "comparison_mode": "coding1_decoded", "compared_blocks": 4, "compared_config_blocks": 3, "compared_functions": 20,
        "diff_count": 0, "raw_block_diff_count": 0, "raw_bytes_equal": True, "config_equal": True, "metadata_diff_count": 0,
        "comparison_evidence": True, "matches_target": True, "diffs": [], "integrity_status": "unverified",
        "integrity": {k: v for k, v in integrity.items() if v is not None}, **changes,
    }


CHANGED = {
    "diff_count": 1, "raw_block_diff_count": 1, "raw_bytes_equal": False, "config_equal": False, "matches_target": False,
    "diffs": [{"did_hex": "0x3060", "function_name": "LED_HEADLIGHT", "metadata_block": False, "value_a_hex": "01", "value_b_hex": "00"}],
}


def _s0_ncd(payload: bytes) -> bytes:
    body = bytes([10, 0, 0]) + bytes.fromhex("000017BE3E0A70")
    return b"S0" + (body + bytes([~sum(body) & 0xFF])).hex().upper().encode() + b"\n" + payload


def _readback(cfg, tmp_path, *, mode: str, same_bytes: bool, gen=None, diff=None, verify=None) -> tuple[dict[str, Any], list[str]]:
    fa = _sample_f48_fa_xml(tmp_path / "fa.xml")
    expected = _s0_ncd(b"EXPECTED")
    written = tmp_path / f"00002418_{CAFD[5:]}.ncd"
    written.write_bytes(expected)
    calls: list[str] = []

    class FakeJava:
        def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            calls.append(cmd)
            if cmd == "live_read_ncds":
                rb = Path(params["out_dir"]) / f"ECU_40_{CAFD}.ncd"
                rb.write_bytes(expected if same_bytes else _s0_ncd(b"OTHER FORMATTING"))
                return {"ok": True, "saved_ncds": [{"diag_addr": "40", "cafd": CAFD, "path": str(rb)}]}
            if cmd == "generate_ncd":
                Path(params["out_ncd_file"]).write_bytes(expected)
                return {**(gen or _generated()), "out_ncd_file": params["out_ncd_file"]}
            if cmd == "diff_ncd":
                return diff or _diffed()
            assert cmd == "verify_ncd"
            return verify or {"ok": True, "verified_against_caf_and_fp": True, "ncd_valid_flag": True, "integrity_status": "verified"}

    class NoOcm:
        available = False

    out: dict[str, Any] = {"ok": True, "execution": {"ok": True}}
    res = run_coding_readback_verification(
        cfg=cfg, esys_java=FakeJava(), ocm=NoOcm(), latch_fn=lambda *_a, **_k: None,
        ctx=ResolvedExecutionContext(
            vin=VIN, voltage_v=13.4, rpm=0.0, enet_ip="169.254.1.1", interface="ENET", project="S15A", vehicle_info="S15A",
            drivetrain="ice", telemetry_verified=True, telemetry_source="live_ediabas",
        ),
        ecu_diag_hex="0x40", ecu_norm="40", eff_type=mode, eff_fa_path=str(fa), svt_for_rb="", expected_targets=(CAFD,),
        snap_ncds_live=[str(written)] if mode == "ncd" else [], source_ncd_paths=[str(written)],
        artifact_hashes={"ncds": [{"path": str(written), "sha256": hashlib.sha256(expected).hexdigest()}]},
        out_live=out, rollback_hint="rollback", settle_s=0.0,
    )
    return res, calls


SIGNED = {"ok": True, "verified_against_caf_and_fp": True, "ncd_valid_flag": True, "signature_verified": True}


@pytest.mark.parametrize(("change", "issue"), [
    ({"draft_only": True, "ncds": [{"valid": False}]}, "did not confirm the reference"),
    ({"draft_only": True, "vin_bound": False, "cps_verified": False}, "not bound"),
    ({"draft_only": True, "cps_verified": False}, "CPS"),
    ({"ncds": []}, "did not confirm the reference"),
    ({"target_vin": "WBA00000XAA000001"}, "another VIN"),
])
@pytest.mark.parametrize("same_bytes", [True, False])
def test_draft_reference_proves_settings_but_not_the_ncd(cfg, tmp_path, change, issue, same_bytes):
    res, calls = _readback(cfg, tmp_path, mode="fa", same_bytes=same_bytes, gen=_generated(**change), verify=SIGNED)
    item = res["readback_verification"]["comparisons"][0]
    assert res["ok"] is True and res["readback_verified"] is False
    assert res["compliance_status"] == item["compliance_status"] == "config_matched_integrity_unverified"
    assert item["settings_match"] is True and item["bytes_match"] is same_bytes
    assert item["reference_confirmed"] is False and issue in "; ".join(item["reference_issues"])
    assert "NOT retried" in res["readback_verification"]["note"]
    assert calls.count("live_read_ncds") == 1


def test_confirmed_reference_with_identical_bytes_is_fully_verified(cfg, tmp_path):
    for mode in ("fa", "ncd"):
        res, calls = _readback(cfg, tmp_path, mode=mode, same_bytes=True)
        assert res["readback_verified"] is True and res["compliance_status"] == "verified"
        assert res["readback_verification"]["integrity_status"] == "exact_match"
        assert res["readback_verification"]["bytes_match"] is True
        assert "diff_ncd" not in calls


@pytest.mark.parametrize("mode", ["fa", "ncd"])
@pytest.mark.parametrize(("flags", "status", "ok"), [
    ((True, True), "config_matched_integrity_unverified", True),
    ((None, None), "config_matched_integrity_unverified", True),
    ((False, True), "config_matched_integrity_unverified", True),
    ((True, False), "integrity_failed", False),
])
def test_equal_settings_with_other_bytes_are_never_an_exact_match(cfg, tmp_path, mode, flags, status, ok):
    res, _ = _readback(cfg, tmp_path, mode=mode, same_bytes=False, diff=_diffed(*flags))
    rb = res["readback_verification"]
    item = rb["comparisons"][0]
    assert (res["ok"], res["readback_verified"], res["compliance_status"]) == (ok, False, status)
    assert rb["integrity_status"] == item["integrity_status"] == ("unverified" if ok else "invalid")
    assert item["bytes_match"] is False and item["settings_match"] is True
    assert (item.get("expected_valid_flag"), item.get("readback_valid_flag")) == flags
    assert ok or res["error_code"] == "ERR_READBACK_INTEGRITY_FAILED"


def test_independent_confirmation_still_verifies_a_reformatted_vo_ncd(cfg, tmp_path):
    res, _ = _readback(cfg, tmp_path, mode="fa", same_bytes=False, verify=SIGNED)
    assert res["readback_verified"] is True and res["compliance_status"] == "verified"
    assert res["readback_verification"]["integrity_status"] == "verified"


@pytest.mark.parametrize("mode", ["fa", "ncd"])
def test_changed_setting_stays_a_mismatch(cfg, tmp_path, mode):
    res, _ = _readback(cfg, tmp_path, mode=mode, same_bytes=False, diff=_diffed(**CHANGED))
    item = res["readback_verification"]["comparisons"][0]
    assert res["ok"] is False and res["error_code"] == "ERR_READBACK_MISMATCH"
    assert item["settings_match"] is False and item["integrity_status"] == "not_checked"


# --------------------------------------------------------------------------- VIN binding of a generated NCD
INVALID_WARNING = "Generated NCD is draft_only=true because the SDK marked it invalid."


def test_bound_but_invalid_ncd_reports_the_real_reason():
    res = _generated(draft_only=True, ncds=[{"valid": False}], warning=INVALID_WARNING)
    _annotate_ncd_vin_binding_status(res, requested_vin=VIN, fa_had_vin=True)
    assert res["vin_bound"] is True and res["draft_only"] is True and res["approved_for_vehicle_write"] is False
    assert "valid" in res["draft_reason"] and "VIN" not in res["draft_reason"]


@pytest.mark.parametrize("res", [
    _generated(draft_only=True, cps_placeholder_zero=True),
    _generated(draft_only=True, vin_bound=False, cps_verified=False),
    {"ok": True, "vin_bound": True, "ncds": [{"valid": True}], "warning": "NCD is draft_only: zero CPS"},
])
def test_zero_cps_contradiction_and_old_warnings_still_deny_binding(res):
    _annotate_ncd_vin_binding_status(res, requested_vin=VIN, fa_had_vin=True)
    assert res["vin_bound"] is False and res["draft_only"] is True and "VIN/CPS" in res["draft_reason"]


def test_valid_bound_ncd_is_not_a_draft_yet_never_approved_offline():
    res = _generated()
    _annotate_ncd_vin_binding_status(res, requested_vin=VIN, fa_had_vin=True)
    assert res["vin_bound"] is True and res["draft_only"] is False and "draft_reason" not in res
    assert res["approved_for_vehicle_write"] is False

"""Regression tests for Audit 3 Wave 3B — FDL, VO, FA, NCD & TAL (#11–#21)."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from bmw_ai_bridge.cafd_norm import (
    extract_cafd_id,
    extract_cafd_version,
    validate_mask_width_against_caf,
)
from bmw_ai_bridge.cheatsheets.conflict_merger import (
    resolve_patches_against_caf_struct,
    verify_undo_patches_complete,
    verify_undo_restores_block,
)
from bmw_ai_bridge.clients.esys.constants import (
    extract_cafd_id_from_name,
    extract_esys_ncd_btld,
    is_valid_esys_ncd_filename,
    parse_cafd_sgbmid,
)
from bmw_ai_bridge.clients.esys.properties import EsysPropertiesMixin
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.opencafdmap.store import OpenCafdMapStore
from bmw_ai_bridge.safety.gate import SafetyGate
from bmw_ai_bridge.safety.validators import (
    extract_cafd_id_and_version,
    extract_fa_xml_vins,
)
from bmw_ai_bridge.server_helpers.cafd_tool_helpers import (
    _derive_undo_patches_via_probe,
    normalize_fa_sa_code_lists,
)
from bmw_ai_bridge.server_helpers.coding_validation import (
    resolve_coding_backup_cafds,
    resolve_ncd_ecu_bindings,
    validate_tal_xml_content,
)
from bmw_ai_bridge.server_helpers.ncd_staging import _stage_ncd_files_for_esys
from bmw_ai_bridge.tools.context import ServerContext, _annotate_diff_equality_metadata
from bmw_ai_bridge.tools.esys_cafd_tools import register_esys_cafd_tools
from bmw_ai_bridge.tools.esys_coding_flash_tools import register_esys_coding_flash_tools
from bmw_ai_bridge.tools.esys_fa_svt_tools import register_esys_fa_svt_tools

TEST_VIN_A = "WBA3A5C50CF256987"
TEST_VIN_B = "WBS3M9C50FP123456"


class _DummyMCP:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        def _dec(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _dec


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "bridge_data"
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_Pytest_{tmp_path.name}"
    cfg.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    cfg.ensure_data_dirs()
    return cfg


def _make_ctx(cfg: BridgeConfig, *, java: Any = None, orch: Any = None) -> ServerContext:
    eff_orch = orch if orch is not None else MagicMock()
    if orch is None:
        eff_orch.arbiter = MagicMock()
        eff_orch.safety = MagicMock()
        eff_orch.ista_kb = MagicMock()
        eff_orch.ista_net = MagicMock()
        eff_orch.esys_cli = MagicMock()
        eff_orch.esys_java = java if java is not None else MagicMock()
    else:
        for attr in ("arbiter", "safety", "ista_kb", "ista_net", "esys_cli"):
            if not hasattr(eff_orch, attr):
                setattr(eff_orch, attr, MagicMock())
        if not hasattr(eff_orch, "esys_java"):
            eff_orch.esys_java = java if java is not None else MagicMock()
    return ServerContext(cfg, eff_orch)


def _make_svt_xml(
    path: Path,
    ecus: list[tuple[str, list[tuple[str, str, str, str]], list[str]]],
    *,
    vin: str = TEST_VIN_A,
) -> Path:
    """ecus: [(diag_hex_2char, [(cafd8, main, sub, patch)], [btld8, ...]), ...]"""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>', f'<svt vinLong="{vin}">', "  <ecuList>"]
    for diag, cafds, btlds in ecus:
        diag_dec = int(diag, 16)
        lines.append(
            f'    <ecu><ecuIdentifier><baseVariant>BDC</baseVariant>'
            f'<diagnosticAddress physicalOffsetAsHex="{diag}">{diag_dec}</diagnosticAddress></ecuIdentifier><standardSVK>'
        )
        for b8 in btlds:
            lines.append(
                f'      <partIdentification><processClass>BTLD</processClass><id>{b8}</id>'
                '<mainVersion>001</mainVersion><subVersion>000</subVersion><patchVersion>000</patchVersion></partIdentification>'
            )
        for c8, ma, su, pa in cafds:
            lines.append(
                f'      <partIdentification><processClass>CAFD</processClass><id>{c8}</id>'
                f'<mainVersion>{ma}</mainVersion><subVersion>{su}</subVersion><patchVersion>{pa}</patchVersion></partIdentification>'
            )
        lines.append("    </standardSVK></ecu>")
    lines.append("  </ecuList></svt>")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _make_fa_xml(path: Path, *, header_attrs: str = f'vinLong="{TEST_VIN_A}"', extra_body: str = "", sa_codes: list[str] | None = None) -> Path:
    sa_xml = "".join(f"<saCode>{s}</saCode>" for s in (sa_codes or ["205", "6CP"]))
    xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<fa xmlns="http://bmw.com/2005/psdz.data.fa" xmlns:ns="http://example.com/custom">\n'
        f"  <header {header_attrs} />\n"
        f"  {extra_body}\n"
        '  <standardFA series="F048" typeKey="HT31" timeCriteria="0719" colourCode="0475" fabricCode="KCSW">\n'
        f"    <saCodes>{sa_xml}</saCodes>\n"
        "  </standardFA>\n"
        "</fa>\n"
    )
    path.write_text(xml, encoding="utf-8")
    return path


# =============================================================================
# #11 — Simultaneous selector validation (never overwrite explicit mask/range)
# =============================================================================


def test_11_validate_mask_width_against_caf_rejects_bit_value_and_width_mismatch() -> None:
    # Bit value mismatch on 1-byte span
    with pytest.raises(ValueError, match="conflicts with CAF function mask"):
        validate_mask_width_against_caf("00000001", "00000010", span_units=1, unit_bytes=1)
    # Width mismatch on 2-byte span
    with pytest.raises(ValueError, match="conflicts with CAF function mask"):
        validate_mask_width_against_caf("11111111", "0000000011111111", span_units=2, unit_bytes=1)
    # Width mismatch on 2-word span
    with pytest.raises(ValueError, match="conflicts with CAF function mask"):
        validate_mask_width_against_caf("1111111111111111", "00000000000000001111111111111111", span_units=2, unit_bytes=2)
    # Matching value & width succeeds
    validate_mask_width_against_caf("00000010", "00000010", span_units=1, unit_bytes=1)
    validate_mask_width_against_caf("00000000000000001111111111111111", "00000000000000001111111111111111", span_units=2, unit_bytes=2)


def test_11_resolve_patches_simultaneous_selectors_index_and_name_byte_and_word() -> None:
    caf_byte = {
        "memory_layout": "ML_BYTE",
        "coding_schema": "coding1",
        "datagroups": [
            {
                "did_hex": "0x3020",
                "length_bytes": 4,
                "functions": [
                    {"index": 7, "name": "FUNC_BIT1", "start": 1, "end": 1, "mask": "00000010b"},
                ],
            }
        ],
    }
    # Index 7 has mask 02, caller passes index 7 + mask 01 without start -> MUST FAIL and NOT overwrite mask!
    errs_idx: list[str] = []
    out_idx = resolve_patches_against_caf_struct(
        [{"did_hex": "0x3020", "function_index": 7, "mask": "0x01", "value_hex": "01"}],
        caf_byte,
        errors=errs_idx,
    )
    assert errs_idx, "Expected conflict error for function_index=7 with mask=0x01 vs CAF mask 02"
    assert out_idx[0]["mask"] == "0x01"

    # Name FUNC_BIT1 has mask 02, caller passes name + mask 01 -> MUST FAIL
    errs_name: list[str] = []
    resolve_patches_against_caf_struct(
        [{"did_hex": "0x3020", "function_name": "FUNC_BIT1", "mask": "0x01", "value_hex": "01"}],
        caf_byte,
        errors=errs_name,
    )
    assert errs_name

    # Matching index + omitted mask -> fills missing start/end/mask
    errs_ok: list[str] = []
    out_ok = resolve_patches_against_caf_struct(
        [{"did_hex": "0x3020", "function_index": 7, "value_hex": "01"}],
        caf_byte,
        errors=errs_ok,
    )
    assert not errs_ok
    assert out_ok[0]["start"] == 1 and out_ok[0]["end"] == 1 and out_ok[0]["mask"] == "00000010b"

    # WORD layout: index points to 2-word 0000FFFF, caller passes 16-bit FFFF -> MUST FAIL
    caf_word = {
        "memory_layout": "ML_WORD",
        "coding_schema": "coding23",
        "datagroups": [
            {
                "did_hex": "0x3100",
                "length_bytes": 8,
                "memory_layout": "ML_WORD",
                "functions": [
                    {
                        "index": 3,
                        "name": "WORD_FN",
                        "start": 0,
                        "end": 1,
                        "mask": "00000000000000001111111111111111b",
                    }
                ],
            }
        ],
    }
    errs_w: list[str] = []
    resolve_patches_against_caf_struct(
        [{"did_hex": "0x3100", "function_index": 3, "mask": "0xFFFF", "value_hex": "0001"}],
        caf_word,
        errors=errs_w,
    )
    assert errs_w, "Expected width conflict on ML_WORD 0xFFFF vs 0000FFFF"


def test_11_esys_fdl_patch_ncd_zero_patcher_calls_on_selector_conflict(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    ncd = tmp_path / "00000000_000017be.caf.062_010_112.ncd"
    ncd.write_bytes(b"\x00" * 16)

    patcher_calls: list[str] = []

    class _FakeJava:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return {
                    "ok": True,
                    "caf_id": "cafd_000017be.caf.062_010_112",
                    "memory_layout": "ML_BYTE",
                    "coding_schema": "coding1",
                    "datagroups": [
                        {
                            "did_hex": "0x3020",
                            "length_bytes": 4,
                            "functions": [
                                {"index": 2, "name": "MY_FLAG", "start": 0, "end": 0, "mask": "00000010b"}
                            ],
                        }
                    ],
                }
            patcher_calls.append(cmd)
            return {"ok": True}

    mcp = _DummyMCP()
    register_esys_cafd_tools(mcp, _make_ctx(cfg, java=_FakeJava()))

    for preview in (True, False):
        resp = json.loads(
            mcp.tools["esys_fdl_patch_ncd"](
                caf_id="cafd_000017be.caf.062_010_112",
                ncd_file_path=str(ncd),
                patches=[{"did_hex": "0x3020", "function_index": 2, "mask": "0x01", "value_hex": "01"}],
                preview_only=preview,
            )
        )
        assert resp["ok"] is False
        assert resp["error_code"] == "ERR_INVALID_INPUT"
    assert patcher_calls == [], f"Expected 0 patcher calls on selector conflict, got {patcher_calls}"


# =============================================================================
# #12 — Unique logical (ecu_hex, cafd_id) target across NCDs
# =============================================================================


def test_12_ncd_target_collision_rejected_and_distinct_ecus_allowed(tmp_path: Path) -> None:
    svt = _make_svt_xml(
        tmp_path / "SVT_soll.xml",
        [
            ("40", [("000017be", "062", "010", "112")], ["00001111"]),
            ("63", [("000017be", "062", "010", "112")], ["00002222"]),
        ],
    )
    d1 = tmp_path / "dir1"
    d2 = tmp_path / "dir2"
    d1.mkdir()
    d2.mkdir()
    # Two dirs, same logical target (ECU 0x40, CAFD 000017be), DIFFERENT bytes -> MUST REJECT
    f1 = d1 / "00001111_000017be.caf.062_010_112.ncd"
    f2 = d2 / "00001111_000017be.caf.062_010_112.ncd"
    f1.write_bytes(b"NCD_BYTES_AAA")
    f2.write_bytes(b"NCD_BYTES_BBB")

    bindings, code, err = resolve_ncd_ecu_bindings([str(f1), str(f2)], ["40"], [svt])
    assert code == "ERR_NCD_TARGET_COLLISION"
    assert err and "different contents" in err
    assert bindings == {}

    # Staging also rejects different bytes directly
    _, _, _, st_err = _stage_ncd_files_for_esys([str(f1), str(f2)], "40", [svt], stage_root=tmp_path / "stage1")
    assert st_err and "ERR_NCD_TARGET_COLLISION" in st_err

    # Identical bytes duplicate -> deduplicated to 1 entry
    f2_same = d2 / "00001111_000017be.caf.062_010_112_copy.ncd"
    f2_same.write_bytes(b"NCD_BYTES_AAA")
    b_dup, code_dup, err_dup = resolve_ncd_ecu_bindings([str(f1), str(f2_same)], ["40"], [svt])
    assert code_dup is None and err_dup is None
    assert len(b_dup) == 1

    # Two DISTINCT ECUs (0x40 & 0x63) sharing the SAME CAFD 000017be -> BOTH ALLOWED
    f_ecu63 = d2 / "00002222_000017be.caf.062_010_112.ncd"
    f_ecu63.write_bytes(b"NCD_BYTES_ECU63")
    b_two, code_two, err_two = resolve_ncd_ecu_bindings([str(f1), str(f_ecu63)], ["40", "63"], [svt])
    assert code_two is None and err_two is None
    assert len(b_two) == 2
    assert {b.ecu_hex for b in b_two.values()} == {"40", "63"}

    # Properties NCD_LIST rejects colliding non-zero BTLD+CAFD with different bytes
    class _PropHelper(EsysPropertiesMixin):
        def __init__(self, out_dir: Path) -> None:
            self.cfg = _make_cfg(out_dir)
            self._out = out_dir

        def supports_batch_property(self, name: str) -> bool:
            return False

        def _write_properties_file(self, lines: list[str], *, prefix: str, out_path: Path | None = None) -> Path:
            p = out_path or (self._out / f"{prefix}.properties")
            p.write_text("\n".join(lines), encoding="utf-8")
            return p

    ph = _PropHelper(tmp_path)
    fa = _make_fa_xml(tmp_path / "FA.xml")
    tal = tmp_path / "TAL.xml"
    tal.write_text("<tal/>", encoding="utf-8")
    with pytest.raises(ValueError, match="ERR_NCD_TARGET_COLLISION"):
        ph.write_tal_execution_config(
            tal_path=tal,
            fa_path=fa,
            svt_path=svt,
            vin=TEST_VIN_A,
            coding_type="ncd",
            ncd_list=[str(f1), str(f2)],
            include_connection=False,
        )


# =============================================================================
# #13 — Distinguish ecu_absent / parse_error / present-without-CAFD in coding
# =============================================================================


def test_13_coding_backup_cafds_distinguishes_absent_empty_duplicate_and_v1_to_v2(tmp_path: Path) -> None:
    ncd_v2 = tmp_path / "00001111_000017be.caf.002_000_000.ncd"
    ncd_v2.write_bytes(b"V2_DATA")

    # 1. Target ECU 0x40 absent from SVT_ist (exists only in SVT_soll) -> MUST FAIL (never derive v2 from ncd_v2)
    svt_ist_absent = _make_svt_xml(tmp_path / "SVT_ist_absent.xml", [("63", [("00009999", "001", "000", "000")], ["00002222"])])
    cafds_abs, err_abs = resolve_coding_backup_cafds(svt_ist_absent, "40", fallback_ncd_paths=[str(ncd_v2)])
    assert cafds_abs == []
    assert err_abs and "ecu_absent" in err_abs

    # 2. Target ECU 0x40 present in SVT_ist with NO CAFD entries -> MUST FAIL (never derive v2 from ncd_v2)
    svt_ist_empty = _make_svt_xml(tmp_path / "SVT_ist_empty.xml", [("40", [], ["00001111"])])
    cafds_emp, err_emp = resolve_coding_backup_cafds(svt_ist_empty, "40", fallback_ncd_paths=[str(ncd_v2)])
    assert cafds_emp == []
    assert err_emp and "no CAFD entries" in err_emp

    # 3. Duplicate ECU address in SVT_ist -> parse_error
    svt_ist_dup = _make_svt_xml(
        tmp_path / "SVT_ist_dup.xml",
        [
            ("40", [("000017be", "001", "000", "000")], ["00001111"]),
            ("40", [("000017be", "002", "000", "000")], ["00001111"]),
        ],
    )
    cafds_dup, err_dup = resolve_coding_backup_cafds(svt_ist_dup, "40", fallback_ncd_paths=[str(ncd_v2)])
    assert cafds_dup == []
    assert err_dup is not None

    # 4. Valid v1 -> v2 migration: SVT_ist has v1, target NCD is v2 -> requires backup of v1 (NOT v2!)
    svt_ist_v1 = _make_svt_xml(tmp_path / "SVT_ist_v1.xml", [("40", [("000017be", "001", "000", "000")], ["00001111"])])
    cafds_v1, err_v1 = resolve_coding_backup_cafds(svt_ist_v1, "40", fallback_ncd_paths=[str(ncd_v2)])
    assert err_v1 is None
    assert cafds_v1 == ["000017be.001_000_000"]

    # 5. SafetyGate rejects explicit empty target_cafd_ids=[] for coding
    cfg = _make_cfg(tmp_path)
    gate = SafetyGate(cfg)
    pf = gate.evaluate_preflight(
        risk="coding",
        vin=TEST_VIN_A,
        voltage_v=13.5,
        rpm=0.0,
        target_ecus_hex=["0x40"],
        target_cafd_ids=[],
        confirm_vehicle_stationary_pn_brake=True,
    )
    assert not pf.passed
    assert any("Empty target_cafd_ids" in b for b in pf.blockers)


# =============================================================================
# #14 — Per-ECU TAL action filtering (no global has_implicit_action_lines leak)
# =============================================================================


def test_14_per_ecu_tal_action_filtering_rejects_non_cddeploy_ecus(tmp_path: Path) -> None:
    # ECU A (0x40) has explicit cdDeploy; ECU B (0x63) has unknown/implicit action; ECU C (0x55) is only in SVT_soll
    tal_path = tmp_path / "TAL_mixed.xml"
    tal_path.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<tal>\n"
        '  <talLine diagAddress="40"><cdDeploy /></talLine>\n'
        '  <talLine diagAddress="63" />\n'
        '  <talLine diagAddress="70" category="unknownFutureDeploy" />\n'
        "</tal>\n",
        encoding="utf-8",
    )
    summary, err = validate_tal_xml_content(
        tal_path,
        expected_vin=TEST_VIN_A,
        allowed_categories=frozenset({"cdDeploy", "swDeploy"}),
    )
    assert err is None
    assert summary["cd_deploy_ecus_hex"] == ["0x40"]
    assert summary["implicit_action_ecus_hex"] == ["0x63"]
    # 0x70 had an unrecognized explicit category -> NOT treated as implicit and NOT in cd_deploy_ecus_hex
    assert "0x70" not in summary["implicit_action_ecus_hex"]
    assert "0x70" not in summary["cd_deploy_ecus_hex"]
    assert summary["per_ecu_actions"]["0x40"]["has_cd_deploy"] is True
    assert summary["per_ecu_actions"]["0x63"]["has_cd_deploy"] is False

    # Now test esys_tal_execute(coding_type="ncd", dry_run=True):
    # NCD for ECU B (0x63) and ECU C (0x55, SVT-only) MUST be rejected despite ECU B's implicit TAL line!
    svt_soll = _make_svt_xml(
        tmp_path / "SVT_soll.xml",
        [
            ("40", [("000017be", "062", "010", "112")], ["00001111"]),
            ("63", [("00002222", "010", "000", "000")], ["00002222"]),
            ("55", [("00003333", "010", "000", "000")], ["00003333"]),
        ],
    )
    fa_path = _make_fa_xml(tmp_path / "FA.xml")
    ncd_b = tmp_path / "00002222_00002222.caf.010_000_000.ncd"
    ncd_c = tmp_path / "00003333_00003333.caf.010_000_000.ncd"
    ncd_b.write_bytes(b"NCD_B")
    ncd_c.write_bytes(b"NCD_C")

    cfg = _make_cfg(tmp_path)

    class _FakeOrch:
        def execute_guarded(self, spec: Any, *, dry_run: bool, dry_run_fn: Any, **kwargs: Any) -> dict[str, Any]:
            class _RC:
                vin = TEST_VIN_A
                project = "F048"
                vehicle_info = "F048"
                interface = "ENET"
                enet_ip = "169.254.1.1"

            class _PF:
                passed = True
                plan_hash = "deadbeef"

            return dry_run_fn(_RC(), _PF())

    mcp = _DummyMCP()
    register_esys_coding_flash_tools(mcp, _make_ctx(cfg, orch=_FakeOrch()))

    for bad_ncd in (ncd_b, ncd_c):
        res = json.loads(
            mcp.tools["esys_tal_execute"](
                vin=TEST_VIN_A,
                fa_xml_path=str(fa_path),
                svt_soll_xml_path=str(svt_soll),
                tal_xml_path=str(tal_path),
                coding_type="ncd",
                ncd_paths=[str(bad_ncd)],
                dry_run=True,
            )
        )
        assert res["ok"] is False
        assert res["error_code"] in ("ERR_INVALID_NCD", "ERR_NCD_BTLD_MISMATCH")


# =============================================================================
# #15 — Unified VIN field list (vinLong + vin + vin17) in FA edit & checks
# =============================================================================


def test_15_unified_fa_vin_fields_reject_foreign_vin17_without_writing_file(tmp_path: Path) -> None:
    # 1. vin17 only (attribute)
    fa_attr = _make_fa_xml(tmp_path / "fa_vin17_attr.xml", header_attrs=f'vin17="{TEST_VIN_B}"')
    assert extract_fa_xml_vins(fa_attr) == [TEST_VIN_B]

    # 2. Namespaced <ns:vin17> element conflicting with vinLong
    fa_conflict = _make_fa_xml(
        tmp_path / "fa_conflict.xml",
        header_attrs=f'vinLong="{TEST_VIN_A}"',
        extra_body=f"<ns:vin17>{TEST_VIN_B}</ns:vin17>",
    )
    assert extract_fa_xml_vins(fa_conflict) == [TEST_VIN_A, TEST_VIN_B]

    # 3. Matching duplicate vinLong + vin17 -> single VIN
    fa_match = _make_fa_xml(
        tmp_path / "fa_match.xml",
        header_attrs=f'vinLong="{TEST_VIN_A}" vin17="{TEST_VIN_A}"',
    )
    assert extract_fa_xml_vins(fa_match) == [TEST_VIN_A]

    # 4. esys_fa_edit rejects foreign vin17 when allow_vin_change=False and writes NO output file
    cfg = _make_cfg(tmp_path)

    class _Ctx:
        def __init__(self) -> None:
            self.cfg = cfg
            self.orch = None
            self.arbiter = None
            self.safety = None
            self.esys_cli = None
            self.esys_java = None
            self.ocm_store = OpenCafdMapStore(cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir)

        def wrap_tool_errors(self, fn: Any) -> Any:
            return fn

        def _bounded(self, obj: Any, **k: Any) -> str:
            return json.dumps(obj)

        def _bounded_ro(self, obj: Any, **k: Any) -> str:
            return json.dumps(obj)

    mcp = _DummyMCP()
    register_esys_fa_svt_tools(mcp, _Ctx())  # type: ignore[arg-type]

    before_exports = set(cfg.paths.exports_dir.iterdir())
    res_attr = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_attr),
            vin=TEST_VIN_A,
            allow_vin_change=False,
            validate_with_psdz=False,
        )
    )
    assert res_attr["ok"] is False
    assert res_attr["error_code"] == "ERR_VIN_MISMATCH"
    assert set(cfg.paths.exports_dir.iterdir()) == before_exports, "Must NOT write output file on VIN conflict"

    res_conf = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_conflict),
            vin=TEST_VIN_A,
            allow_vin_change=False,
            validate_with_psdz=False,
        )
    )
    assert res_conf["ok"] is False
    assert res_conf["error_code"] == "ERR_VIN_MISMATCH"
    assert set(cfg.paths.exports_dir.iterdir()) == before_exports


# =============================================================================
# #16 & #17 — UNDO verification on independent baseline + multi-unit mask width
# =============================================================================


def test_16_undo_verification_independent_baseline_and_skipped_entry_downgrade() -> None:
    # Valid range & mask, WRONG previous value (real baseline byte 0 is 0x00, UNDO claims 0x01)
    primary = [{"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "02", "coding_schema": "coding1"}]
    wrong_undo = [{"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "01", "coding_schema": "coding1"}]
    details_bad: dict[str, Any] = {}
    ok_bad, errs_bad, _ = verify_undo_restores_block(
        primary,
        wrong_undo,
        baseline_blocks={"0x3020": bytes([0x00])},
        details_out=details_bad,
    )
    assert ok_bad is False
    assert errs_bad and "independent baseline" in errs_bad[0]
    assert details_bad["undo_verified_against_baseline"] is False

    # Legal non-conflicting overlapping byte (different bitfields in byte 0) with true baseline 0x04
    prim_ov = [
        {"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01", "coding_schema": "coding1"},
        {"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000100b", "value_hex": "00", "coding_schema": "coding1"},
    ]
    undo_ov = [
        {"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00", "coding_schema": "coding1"},
        {"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000100b", "value_hex": "01", "coding_schema": "coding1"},
    ]
    details_ok: dict[str, Any] = {}
    ok_ov, errs_ov, _ = verify_undo_restores_block(
        prim_ov,
        undo_ov,
        baseline_blocks={"0x3020": bytes([0x04])},
        details_out=details_ok,
    )
    assert ok_ov is True and not errs_ov
    assert details_ok["undo_verified_against_baseline"] is True
    assert details_ok["verification_status"] == "verified_against_baseline"

    # Without baseline bytes -> structural consistency only (undo_verified_against_baseline=False)
    details_struct: dict[str, Any] = {}
    ok_st, errs_st, _ = verify_undo_restores_block(prim_ov, undo_ov, details_out=details_struct)
    assert ok_st is True and not errs_st
    assert details_struct["undo_verified_against_baseline"] is False
    assert details_struct["verification_status"] == "structural_consistency_only"

    # Uncomputable / skipped entry (missing value_hex) -> FAILS and downgrades confirmation
    prim_uncomp = [{"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000001b", "option_name": "aktiv", "coding_schema": "coding1"}]
    undo_uncomp = [{"did_hex": "0x3020", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00", "coding_schema": "coding1"}]
    details_skip: dict[str, Any] = {}
    ok_sk, errs_sk, _ = verify_undo_restores_block(prim_uncomp, undo_uncomp, details_out=details_skip)
    assert ok_sk is False
    assert errs_sk
    assert details_skip["verification_status"] == "unverified_skipped_entries"
    assert details_skip["skipped_primary_entries"] == [0]


def test_17_multi_unit_mask_width_preserved_through_undo_probe(tmp_path: Path) -> None:
    # 2-word ML_WORD patch with 32-bit mask 0000FFFF; mock Java probe returns narrowed mask_hex="FFFF"
    src_patches = [
        {
            "did_hex": "0x3100",
            "start": 0,
            "end": 1,
            "mask": "00000000000000001111111111111111b",
            "value_hex": "1234",
            "memory_layout": "ML_WORD",
            "coding_schema": "coding23",
        },
        {
            "did_hex": "0x3020",
            "start": 0,
            "end": 1,
            "mask": "0000000011111111b",
            "value_hex": "AB",
            "memory_layout": "ML_BYTE",
            "coding_schema": "coding1",
        },
    ]

    class _FakeProbeJava:
        def call(self, cmd: str, params: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            return {
                "ok": True,
                "applied_patches": [
                    {
                        "did_hex": "0x3100",
                        "start": 0,
                        "end": 1,
                        "mask_hex": "FFFF",
                        "before_logical_hex": "0001",
                        "memory_layout": "ML_WORD",
                        "coding_schema": "coding23",
                    },
                    {
                        "did_hex": "0x3020",
                        "start": 0,
                        "end": 1,
                        "mask_hex": "FF",
                        "before_logical_hex": "05",
                        "memory_layout": "ML_BYTE",
                        "coding_schema": "coding1",
                    },
                ],
            }

    undo_ps, reason, err = _derive_undo_patches_via_probe(
        _FakeProbeJava(),
        tmp_path,
        eff_psdz_caf="cafd_000017be.caf.062_010_112",
        eff_save_patches=src_patches,
        ncd_file_path="",
        fa_xml_path="",
        generate_undo_cheatsheet=True,
    )
    assert err is None and reason == ""
    assert len(undo_ps) == 2
    assert undo_ps[0]["mask"] == "00000000000000001111111111111111b"
    assert undo_ps[1]["mask"] == "0000000011111111b"
    complete, missing = verify_undo_patches_complete(src_patches, undo_ps)
    assert complete is True and not missing


# =============================================================================
# #18 — No IPC auto-retry on local NCD write commands; reject same in/out path
# =============================================================================


def test_18_no_ipc_auto_retry_on_local_write_but_readonly_retries(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    client = EsysJavaWorkerClient(cfg)
    latched: list[str] = []
    client.set_bus_guard(
        pre_live_guard=None,
        on_unresolved_hook=lambda cmd, params, res: latched.append(cmd),
    )

    out_ncd = cfg.paths.exports_dir / "out.ncd"
    starts = {"count": 0}

    class _FakeStdin:
        def __init__(self, on_write: Any) -> None:
            self._on_write = on_write

        def write(self, data: str) -> int:
            self._on_write(data)
            return len(data)

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    class _FakeProc:
        def __init__(self, on_write: Any) -> None:
            self.pid = 99999
            self.returncode = 1
            self.stdin = _FakeStdin(on_write)
            self.stdout = None

        def poll(self) -> int:
            return 1

    # 1. Local write `patch_ncd` publishes file and drops IPC (EOF) -> MUST NOT retry, MUST NOT latch bus!
    def _ensure_write_eof() -> tuple[Any, Any]:
        import queue

        starts["count"] += 1
        q: queue.Queue[str | None] = queue.Queue()

        def _on_w(_data: str) -> None:
            out_ncd.write_bytes(b"PUBLISHED_ONCE")
            q.put(None)  # EOF before response

        return _FakeProc(_on_w), q

    client._ensure_started = _ensure_write_eof  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="EsysPsdzWorker exited"):
        client.call("patch_ncd", {"out_ncd_file": str(out_ncd), "caf": "cafd_000017be.caf.062_010_112"})
    assert starts["count"] == 1, f"Local write command must NOT auto-retry (got {starts['count']} calls)"
    assert out_ncd.read_bytes() == b"PUBLISHED_ONCE"
    assert latched == [], "Purely local publication error must NOT latch vehicle bus"

    # 2. Control: read-only `inspect_caf` drops IPC on attempt 0 -> automatically retried and succeeds on attempt 1
    ro_starts = {"count": 0}

    def _ensure_ro_retry() -> tuple[Any, Any]:
        import queue

        ro_starts["count"] += 1
        q: queue.Queue[str | None] = queue.Queue()

        def _on_w(data: str) -> None:
            req = json.loads(data)
            if ro_starts["count"] == 1:
                q.put(None)  # EOF on attempt 0
            else:
                q.put(json.dumps({"ok": True, "_req_id": req["_req_id"]}) + "\n")

        return _FakeProc(_on_w), q

    client._ensure_started = _ensure_ro_retry  # type: ignore[method-assign]
    ro_res = client.call("inspect_caf", {"target": "cafd_000017be.caf.062_010_112"})
    assert ro_res["ok"] is True
    assert ro_starts["count"] == 2


def test_18_esys_fdl_patch_ncd_rejects_same_input_and_output_path(tmp_path: Path) -> None:
    cfg = _make_cfg(tmp_path)
    ncd = cfg.paths.exports_dir / "00000000_000017be.caf.062_010_112.ncd"
    ncd.write_bytes(b"\x00" * 16)
    java_calls: list[str] = []

    class _FakeJava:
        def call(self, cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return {"ok": False}
            java_calls.append(cmd)
            return {"ok": True}

    mcp = _DummyMCP()
    register_esys_cafd_tools(mcp, _make_ctx(cfg, java=_FakeJava()))

    # Same path (different case on Windows) -> rejected with 0 patcher calls
    res = json.loads(
        mcp.tools["esys_fdl_patch_ncd"](
            caf_id="cafd_000017be.caf.062_010_112",
            ncd_file_path=str(ncd),
            out_ncd_file=ncd.name.upper(),
            patches=[{"did_hex": "0x3020", "start": 0, "end": 0, "mask": "0x01", "value_hex": "01"}],
            preview_only=False,
        )
    )
    assert res["ok"] is False
    assert res["error_code"] == "ERR_INVALID_INPUT"
    assert "same path" in res["error"].lower()
    assert java_calls == []


# =============================================================================
# #19 — Strict 0..255 patch version boundary in NCD filenames
# =============================================================================


@pytest.mark.parametrize(
    ("name", "expected_valid", "expected_ver"),
    [
        ("00000000_000017be.caf.001_002_1234.ncd", False, None),
        ("00000000_000017be.caf.001_002_256.ncd", False, None),
        ("00000000_000017be.caf.000_000_000.ncd", True, (0, 0, 0)),
        ("00000000_000017be.caf.255_255_255.ncd", True, (255, 255, 255)),
        ("00000000_000017be.caf.001_002_123_tag.ncd", True, (1, 2, 123)),
    ],
)
def test_19_strict_ncd_version_boundary_all_parsers(
    name: str,
    expected_valid: bool,
    expected_ver: tuple[int, int, int] | None,
) -> None:
    assert is_valid_esys_ncd_filename(name) is expected_valid
    sgbmid = parse_cafd_sgbmid(name)
    cid_const = extract_cafd_id_from_name(name)
    btld = extract_esys_ncd_btld(name)
    ver_norm = extract_cafd_version(name)
    cid_norm = extract_cafd_id(name)
    cid_val, ver_val = extract_cafd_id_and_version(name)

    if expected_valid:
        assert expected_ver is not None
        assert sgbmid == ("000017be", *expected_ver)
        assert cid_const == "000017be"
        assert btld == "00000000"
        assert ver_norm == expected_ver
        assert cid_norm == "000017BE"
        assert cid_val == "000017be"
        assert ver_val == f"{expected_ver[0]:03d}_{expected_ver[1]:03d}_{expected_ver[2]:03d}"
    else:
        assert sgbmid is None
        assert cid_const is None, "Must NOT rescue malformed full version by falling back to bare ID"
        assert btld is None
        assert ver_norm is None
        assert cid_norm == "", "cafd_norm.extract_cafd_id must NOT rescue malformed full version"
        assert cid_val == "" and ver_val == ""


# =============================================================================
# #20 — Align Python semantic_equal with Java functional_diffs_count
# =============================================================================


def test_20_semantic_equal_uses_functional_diffs_count_and_keeps_unknown_without_evidence() -> None:
    # 1. Metadata-only diff: functional_diffs_count=0, diff_functions_count=2 -> semantic_equal=True
    res_meta: dict[str, Any] = {
        "ok": True,
        "compared_functions": 10,
        "comparison_evidence": True,
        "functional_diffs_count": 0,
        "diff_functions_count": 2,
        "metadata_diffs_count": 2,
        "raw_bytes_equal": False,
    }
    _annotate_diff_equality_metadata(res_meta)
    assert res_meta["semantic_equal"] is True
    assert res_meta["raw_bytes_equal"] is False

    # 2. Functional diff: functional_diffs_count=1 -> semantic_equal=False
    res_fn: dict[str, Any] = {
        "ok": True,
        "compared_functions": 10,
        "comparison_evidence": True,
        "functional_diffs_count": 1,
        "diff_functions_count": 1,
    }
    _annotate_diff_equality_metadata(res_fn)
    assert res_fn["semantic_equal"] is False

    # 3. Zero compared functions -> semantic_equal=None (unknown)
    res_zero: dict[str, Any] = {
        "ok": True,
        "compared_functions": 0,
        "comparison_evidence": True,
        "functional_diffs_count": 0,
    }
    _annotate_diff_equality_metadata(res_zero)
    assert res_zero["semantic_equal"] is None

    # 4. Unmatched DID filter -> semantic_equal=None
    res_unmatched: dict[str, Any] = {
        "ok": True,
        "filter_matched": False,
        "compared_functions": 5,
        "comparison_evidence": True,
        "functional_diffs_count": 0,
    }
    _annotate_diff_equality_metadata(res_unmatched, did_filter="0x9999")
    assert res_unmatched["semantic_equal"] is None
    assert res_unmatched["semantic_equal_reason"] == "did_filter_unmatched"


# =============================================================================
# #21 — Reject contradictory SA add & remove after normalization
# =============================================================================


def test_21_reject_contradictory_sa_add_and_remove_after_normalization(tmp_path: Path) -> None:
    # Direct helper checks
    with pytest.raises(ValueError, match="Contradictory"):
        normalize_fa_sa_code_lists(["6CP"], ["S06CPA"])

    add_n, rem_n = normalize_fa_sa_code_lists(["6CP", "S06CPA"], ["5AS", "05AS"])
    assert add_n == ["6CP"]
    assert rem_n == ["5AS"]

    # Tool-level checks: esys_fa_edit and esys_coding_plan_diff both reject 6CP vs S06CPA
    cfg = _make_cfg(tmp_path)
    fa_path = _make_fa_xml(tmp_path / "FA.xml")

    mcp = _DummyMCP()
    ctx_21 = _make_ctx(cfg)
    register_esys_fa_svt_tools(mcp, ctx_21)
    register_esys_cafd_tools(mcp, ctx_21)

    res_edit = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_path),
            add_salapa=["6CP"],
            remove_salapa=["S06CPA"],
            validate_with_psdz=False,
        )
    )
    assert res_edit["ok"] is False
    assert res_edit["error_code"] == "ERR_INVALID_INPUT"

    res_sim = json.loads(
        mcp.tools["esys_coding_plan_diff"](
            fa_xml_a=str(fa_path),
            caf_id="cafd_000017be.caf.062_010_112",
            add_sa=["6CP"],
            remove_sa=["S06CPA"],
        )
    )
    assert res_sim["ok"] is False
    assert res_sim["error_code"] == "ERR_INVALID_INPUT"

    # Valid non-overlapping edit works offline and matches expected XML
    res_ok = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_path),
            add_salapa=["5AS", "05AS"],
            remove_salapa=["S0205A"],
            validate_with_psdz=False,
        )
    )
    assert res_ok["ok"] is True
    out_root = ET.parse(res_ok["edited_fa"]).getroot()
    sa_texts = [el.text for el in out_root.iter() if el.tag.split("}")[-1] == "saCode"]
    assert "5AS" in sa_texts and "205" not in sa_texts and "6CP" in sa_texts

"""Offline regression tests for Audit 2 Wave 2B (#06-#14, #27-#29) using real Java worker response shapes."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from bmw_ai_bridge.cafd_norm import (
    extract_canonical_patch_mask,
    normalize_hex_bytes,
    validate_mask_width_against_caf,
)
from bmw_ai_bridge.cheatsheets.catalog import CheatsheetCatalog
from bmw_ai_bridge.cheatsheets.conflict_merger import (
    _dg_length_bytes,
    detect_and_merge_patch_conflicts,
    resolve_patches_against_caf_struct,
    verify_undo_restores_block,
)
from bmw_ai_bridge.cheatsheets.parser import parse_cheatsheet_xml
from bmw_ai_bridge.cheatsheets.validator import (
    merge_cheatsheet_entries,
    save_cheatsheet_entries_atomic,
    validate_and_enrich_patches_with_caf,
    validate_and_normalize_patch_inputs,
)
from bmw_ai_bridge.clients.esys.constants import (
    extract_esys_ncd_btld,
    replace_placeholder_btld_in_ncd_filename,
)
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.opencafdmap.fp_decoder import FpCriteriaDecoder
from bmw_ai_bridge.server_helpers.cafd_tool_helpers import (
    _canonicalize_generated_ncd_file,
    normalize_fa_e_ho_word_lists,
)
from bmw_ai_bridge.server_helpers.coding_readback import (
    _check_vo_ncd_integrity,
    evaluate_diff_ncd_result,
)
from bmw_ai_bridge.tools.context import ServerContext, _annotate_diff_equality_metadata
from bmw_ai_bridge.tools.esys_cafd_tools import register_esys_cafd_tools
from bmw_ai_bridge.tools.esys_fa_svt_tools import register_esys_fa_svt_tools


class _MiniMcp:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, *args: Any, **kwargs: Any) -> Any:
        def _dec(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _dec


def _make_tool_harness(tmp_path: Path, java_mock: MagicMock) -> tuple[_MiniMcp, BridgeConfig]:
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "bridge_data"
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_Pytest_{tmp_path.name}"
    cfg.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    cfg.ensure_data_dirs()
    orch = MagicMock()
    orch.arbiter = MagicMock()
    orch.safety = MagicMock()
    orch.ista_kb = MagicMock()
    orch.ista_net = MagicMock()
    orch.esys_cli = MagicMock()
    orch.esys_java = java_mock
    ctx = ServerContext(cfg, orch)
    mcp = _MiniMcp()
    register_esys_fa_svt_tools(mcp, ctx)
    register_esys_cafd_tools(mcp, ctx)
    return mcp, cfg


def _sample_multibyte_caf() -> dict[str, Any]:
    return {
        "ok": True,
        "coding_schema": "coding1",
        "memory_layout": "ML_BYTE",
        "datagroups": [
            {
                "did_hex": "0x3000",
                "name": "3000_TEST",
                "datagroup_class": "USER",
                "memory_layout": "ML_BYTE",
                "units": 4,
                "byte_length": 4,
                "functions": [
                    {
                        "index": 0,
                        "name": "FN_LOW_BYTE_OF_TWO",
                        "start": 0,
                        "end": 1,
                        "mask": 255,
                        "mask_bin": "0000000011111111b",
                        "mask_hex": "00FF",
                        "coding_schema": "coding1",
                        "options": [
                            {"name": "opt_one", "value_hex": "0001"},
                            {"name": "opt_bb", "value_hex": "00BB"},
                        ],
                    },
                    {
                        "index": 1,
                        "name": "FN_BYTE0_ZERO",
                        "start": 0,
                        "end": 0,
                        "mask": 255,
                        "mask_bin": "11111111b",
                        "mask_hex": "FF",
                        "coding_schema": "coding1",
                        "options": [
                            {"name": "off", "value_hex": "00"},
                            {"name": "aa", "value_hex": "AA"},
                        ],
                    },
                ],
            }
        ],
    }


# ---------------------------------------------------------------------------
# #06: FDL merge mask width vs CAF function
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_mask", ["0xFF", "11111111b", 255])
def test_06_mask_width_conflict_rejected_hex_bin_int(bad_mask: Any) -> None:
    caf = _sample_multibyte_caf()
    raw = [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": bad_mask, "value_hex": "0001"}]
    norm, norm_errs = validate_and_normalize_patch_inputs(raw)
    assert not norm_errs

    res_errs: list[str] = []
    resolve_patches_against_caf_struct(norm, caf, errors=res_errs)
    assert res_errs, f"Expected mask width conflict error for mask={bad_mask!r}"
    assert "conflicts with CAF function mask" in res_errs[0]

    by_did = {"0X3000": caf["datagroups"][0]}
    _, val_errs = validate_and_enrich_patches_with_caf(norm, by_did)
    assert val_errs
    assert "conflicts with CAF function mask" in val_errs[0]


def test_06_conflicting_explicit_mask_fields_on_same_patch_rejected() -> None:
    with pytest.raises(ValueError, match="conflicting bitmask widths"):
        extract_canonical_patch_mask({"mask_hex": "FF", "mask_bin": "0000000011111111b"})
    with pytest.raises(ValueError, match="conflicts with CAF function mask"):
        validate_mask_width_against_caf("11111111", "0000000011111111", span_units=2, unit_bytes=1)


@pytest.mark.parametrize("reverse_order", [False, True])
def test_06_multibyte_00ff_plus_byte0_zero_both_orders_and_undo(reverse_order: bool) -> None:
    caf = _sample_multibyte_caf()
    p1 = {"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0x00FF", "value_hex": "0001"}
    p2 = {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0xFF", "value_hex": "00"}
    patches = [p2, p1] if reverse_order else [p1, p2]

    norm, norm_errs = validate_and_normalize_patch_inputs(patches)
    assert not norm_errs
    res_errs: list[str] = []
    resolved = resolve_patches_against_caf_struct(norm, caf, errors=res_errs)
    assert not res_errs
    merged, conflicts = detect_and_merge_patch_conflicts(resolved, caf_struct=caf)
    assert not conflicts
    assert len(merged) == 2, "Second patch on byte 0 must NOT be dropped!"

    undo_patches = [
        {"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0000000011111111b", "value_hex": "00BB", "coding_schema": "coding1"},
        {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "11111111b", "value_hex": "AA", "coding_schema": "coding1"},
    ]
    ok_undo, undo_errs, undo_conflicts = verify_undo_restores_block(merged, undo_patches, caf_struct=caf)
    assert ok_undo and not undo_errs and not undo_conflicts


def test_06_xml_export_and_merge_preserve_distinct_mask_widths(tmp_path: Path) -> None:
    cat = CheatsheetCatalog(tmp_path)
    entries = save_cheatsheet_entries_atomic(
        cat,
        caf_id="cafd_000017be.caf.062_010_112",
        entries_spec=[
            {
                "description": "Multi-byte 00FF plus Byte0 zero",
                "patches": [
                    {"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0000000011111111b", "value_hex": "0001"},
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "11111111b", "value_hex": "00"},
                ],
            }
        ],
        filename="mask_width.xml",
        file_mode="overwrite_file",
    )
    assert len(entries) == 1
    parsed, warns = parse_cheatsheet_xml(tmp_path / "mask_width.xml")
    assert not warns
    assert len(parsed) == 1
    assert parsed[0].patches[0].mask_bin == "0000000011111111"
    assert parsed[0].patches[1].mask_bin == "11111111"
    merged, conflicts = merge_cheatsheet_entries(parsed)
    assert not conflicts
    assert len(merged) == 2


# ---------------------------------------------------------------------------
# #07: Unambiguous value_hex format & write-back
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("0102", "0102"),
        ("01 02", "0102"),
        ("0x01,0x02", "0102"),
        ("00, 01", "0001"),
        ("00", "00"),
        ("0001", "0001"),
    ],
)
def test_07_valid_value_hex_normalized(raw: str, expected: str) -> None:
    assert normalize_hex_bytes(raw, strict_even=True) == expected


@pytest.mark.parametrize("bad", ["1 2", "1 02", "01 2", "1", "123", "ZZ", "-01"])
def test_07_ambiguous_or_invalid_value_hex_rejected(bad: str) -> None:
    assert normalize_hex_bytes(bad, strict_even=True) == ""
    _, errs = validate_and_normalize_patch_inputs(
        [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0xFFFF", "value_hex": bad}]
    )
    assert errs


def test_07_canonical_value_hex_written_back_without_option_name() -> None:
    caf = _sample_multibyte_caf()
    raw = [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0x00FF", "value_hex": "0x00, 0x01"}]
    norm, errs = validate_and_normalize_patch_inputs(raw)
    assert not errs
    assert norm[0]["value_hex"] == "0001"

    res_errs: list[str] = []
    resolved = resolve_patches_against_caf_struct(
        [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0x00FF", "value_hex": "00 01"}],
        caf,
        errors=res_errs,
    )
    assert not res_errs
    assert resolved[0]["value_hex"] == "0001"

    by_did = {"0X3000": caf["datagroups"][0]}
    enriched, val_errs = validate_and_enrich_patches_with_caf(
        [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0x00FF", "value_hex": "0x00,0x01"}],
        by_did,
    )
    assert not val_errs
    assert enriched[0]["value_hex"] == "0001"


def test_07_value_hex_exceeding_caf_function_width_rejected() -> None:
    caf = _sample_multibyte_caf()
    res_errs: list[str] = []
    resolve_patches_against_caf_struct(
        [{"did_hex": "0x3000", "start": 0, "end": 1, "mask": "0x00FF", "value_hex": "010203"}],
        caf,
        errors=res_errs,
    )
    assert res_errs
    assert "holds only 2 byte(s)" in res_errs[0]


# ---------------------------------------------------------------------------
# #08: compared_config_blocks canonical field in VO readback
# ---------------------------------------------------------------------------


def test_08_vo_readback_metadata_only_zero_config_blocks_fails_closed() -> None:
    # Real Java PsdzNcdDiffService payload when only metadata blocks were identical
    java_payload = {
        "ok": True,
        "compared_blocks": 2,
        "compared_config_blocks": 0,
        "config_equal": False,
        "matches_target": True,
        "raw_bytes_equal": True,
        "comparison_evidence": True,
        "diffs": [],
    }
    ev = evaluate_diff_ncd_result(java_payload, separate_metadata_diffs=True)
    assert ev.status == "evidence_missing"


def test_08_vo_readback_positive_compared_config_blocks_matches() -> None:
    java_payload = {
        "ok": True,
        "compared_blocks": 6,
        "compared_config_blocks": 4,
        "config_equal": True,
        "matches_target": True,
        "raw_bytes_equal": True,
        "comparison_evidence": True,
        "diffs": [],
    }
    ev = evaluate_diff_ncd_result(java_payload, separate_metadata_diffs=True)
    assert ev.status == "match"


def test_08_vo_readback_distinguishes_missing_vs_zero_and_contradiction() -> None:
    # Legacy fallback field = 0 -> evidence_missing
    ev_leg = evaluate_diff_ncd_result(
        {"ok": True, "compared_blocks": 3, "config_compared_blocks": 0, "matches_target": True, "diffs": []},
        separate_metadata_diffs=True,
    )
    assert ev_leg.status == "evidence_missing"

    # Missing compared_config_blocks (None) + config_equal=False contradiction -> evidence_missing
    ev_contra = evaluate_diff_ncd_result(
        {"ok": True, "compared_blocks": 3, "config_equal": False, "matches_target": True, "diffs": []},
        separate_metadata_diffs=True,
    )
    assert ev_contra.status == "evidence_missing"

    # Non-VO full-file comparison still works normally
    ev_full = evaluate_diff_ncd_result(
        {"ok": True, "compared_blocks": 2, "matches_target": True, "raw_bytes_equal": True, "diffs": []},
        separate_metadata_diffs=False,
    )
    assert ev_full.status == "match"


# ---------------------------------------------------------------------------
# #09: verify_ncd structured integrity mapping
# ---------------------------------------------------------------------------


def test_09_verify_ncd_structured_java_shapes(tmp_path: Path) -> None:
    ncd_p = tmp_path / "rb.ncd"
    ncd_p.write_bytes(b"\x01\x02")

    # 1. Confirmed cryptographic signature + CAF/FP
    java = MagicMock()
    java.call.return_value = {
        "ok": True,
        "verified_against_caf_and_fp": True,
        "ncd_valid_flag": True,
        "factory_reference_ok": True,
        "signature_verified": True,
        "integrity_status": "verified",
    }
    st, _, details = _check_vo_ncd_integrity(esys_java=java, eff_fa_path="fa.xml", full_sgbmid="cafd_000017be.caf.062_010_112", readback_path=ncd_p)
    assert st == "verified"
    assert details["signature_verified"] is True
    assert java.call.call_count == 1

    # 2. CAF/FP match alone without signature_verified must NOT be inferred as verified
    java.call.reset_mock()
    java.call.return_value = {
        "ok": True,
        "verified_against_caf_and_fp": True,
        "ncd_valid_flag": True,
        "factory_reference_ok": True,
        "signature_verified": None,
        "integrity_status": "unverified",
    }
    st2, _, _ = _check_vo_ncd_integrity(esys_java=java, eff_fa_path="fa.xml", full_sgbmid="cafd_000017be.caf.062_010_112", readback_path=ncd_p)
    assert st2 == "unverified"
    assert java.call.call_count == 1

    # 3. Explicit rejection with ok=False MUST map to "invalid", NOT "unverified"
    java.call.reset_mock()
    java.call.return_value = {
        "ok": False,
        "verified_against_caf_and_fp": False,
        "ncd_valid_flag": False,
        "factory_reference_ok": True,
        "signature_verified": None,
        "integrity_status": "rejected",
        "error": "NCD rejected against CAF/FP",
    }
    st3, _, _ = _check_vo_ncd_integrity(esys_java=java, eff_fa_path="fa.xml", full_sgbmid="cafd_000017be.caf.062_010_112", readback_path=ncd_p)
    assert st3 == "invalid"
    assert java.call.call_count == 1

    # 4. Inconsistent ncd_valid_flag=False even with ok=True -> "invalid"
    java.call.reset_mock()
    java.call.return_value = {
        "ok": True,
        "verified_against_caf_and_fp": True,
        "ncd_valid_flag": False,
        "factory_reference_ok": True,
        "signature_verified": None,
        "integrity_status": "invalid",
    }
    st4, _, _ = _check_vo_ncd_integrity(esys_java=java, eff_fa_path="fa.xml", full_sgbmid="cafd_000017be.caf.062_010_112", readback_path=ncd_p)
    assert st4 == "invalid"

    # 5. Factory reference generation unavailable -> "unverified"
    java.call.reset_mock()
    java.call.return_value = {
        "ok": False,
        "factory_reference_ok": False,
        "integrity_status": "unverified",
        "error": "Failed to generate reference NCD",
    }
    st5, _, _ = _check_vo_ncd_integrity(esys_java=java, eff_fa_path="fa.xml", full_sgbmid="cafd_000017be.caf.062_010_112", readback_path=ncd_p)
    assert st5 == "unverified"


# ---------------------------------------------------------------------------
# #10: Metadata block classification consistency
# ---------------------------------------------------------------------------


def test_10_metadata_classification_address_only_ocm_and_conflicts() -> None:
    # Address-only unmapped SIGNATURE block recognized by Java -> metadata-only match
    ev_addr = evaluate_diff_ncd_result(
        {
            "ok": True,
            "compared_blocks": 5,
            "compared_config_blocks": 4,
            "config_equal": True,
            "comparison_evidence": True,
            "diffs": [
                {
                    "did_hex": "0x3FFE",
                    "unmapped_block": True,
                    "metadata_block": True,
                    "metadata_kind": "SIGNATURE",
                }
            ],
        },
        separate_metadata_diffs=True,
    )
    assert ev_addr.status == "match"
    assert ev_addr.metadata_diff_count == 1

    # Unknown unmapped block -> config mismatch
    ev_unk = evaluate_diff_ncd_result(
        {
            "ok": True,
            "compared_blocks": 5,
            "compared_config_blocks": 4,
            "config_equal": True,
            "diffs": [{"did_hex": "0x3999", "unmapped_block": True}],
        },
        separate_metadata_diffs=True,
    )
    assert ev_unk.status == "mismatch"

    # OCM dictionary name "SIGNATURE" must NEVER be trusted as metadata
    ev_ocm = evaluate_diff_ncd_result(
        {
            "ok": True,
            "compared_blocks": 5,
            "compared_config_blocks": 4,
            "config_equal": True,
            "diffs": [
                {
                    "did_hex": "0x3000",
                    "datagroup": "SIGNATURE",
                    "name_source": "opencafdmap",
                    "name_verified": False,
                }
            ],
        },
        separate_metadata_diffs=True,
    )
    assert ev_ocm.status == "mismatch"

    # Conflicting metadata_block=True with datagroup_class="USER" -> evidence_missing
    ev_conflict = evaluate_diff_ncd_result(
        {
            "ok": True,
            "compared_blocks": 5,
            "compared_config_blocks": 4,
            "config_equal": True,
            "diffs": [
                {
                    "did_hex": "0x3000",
                    "metadata_block": True,
                    "metadata_kind": "SIGNATURE",
                    "datagroup_class": "USER",
                }
            ],
        },
        separate_metadata_diffs=True,
    )
    assert ev_conflict.status == "evidence_missing"
    assert "ambiguous" in ev_conflict.reason


# ---------------------------------------------------------------------------
# #11: semantic_equal real compared functions
# ---------------------------------------------------------------------------


def test_11_semantic_equal_strictly_requires_compared_functions() -> None:
    # All functions skipped (e.g. invalid masks or block only on one side) -> None
    r_skip = {
        "ok": True,
        "defined_functions": 12,
        "compared_functions": 0,
        "skipped_functions": 12,
        "comparison_evidence": True,
        "raw_bytes_equal": True,
        "diff_functions_count": 0,
        "diffs": [],
    }
    _annotate_diff_equality_metadata(r_skip)
    assert r_skip["semantic_equal"] is None
    assert r_skip["semantic_equal_reason"] == "all_functions_skipped"

    # Real compared functions, 0 diffs -> True
    r_eq = {
        "ok": True,
        "defined_functions": 12,
        "compared_functions": 10,
        "skipped_functions": 2,
        "comparison_evidence": True,
        "raw_bytes_equal": True,
        "diff_functions_count": 0,
        "diffs": [],
    }
    _annotate_diff_equality_metadata(r_eq)
    assert r_eq["semantic_equal"] is True

    # Real compared functions, 1 diff -> False
    r_neq = {
        "ok": True,
        "defined_functions": 12,
        "compared_functions": 10,
        "skipped_functions": 2,
        "comparison_evidence": True,
        "diff_functions_count": 1,
        "diffs": [{"did_hex": "0x3000"}],
    }
    _annotate_diff_equality_metadata(r_neq)
    assert r_neq["semantic_equal"] is False

    # Raw byte equality alone in advanced_bytes mode -> semantic_equal is None
    r_bytes = {
        "ok": True,
        "comparison_mode": "advanced_bytes",
        "comparison_evidence": True,
        "raw_bytes_equal": True,
        "diff_bytes_count": 0,
        "diffs": [],
    }
    _annotate_diff_equality_metadata(r_bytes)
    assert r_bytes["semantic_equal"] is None
    assert r_bytes["semantic_equal_reason"] == "raw_bytes_only_no_function_decoder"


# ---------------------------------------------------------------------------
# #12: CAF group byte_length
# ---------------------------------------------------------------------------


def test_12_dg_length_bytes_known_vs_unknown_layout_and_span_enforcement() -> None:
    assert _dg_length_bytes({"byte_length": 12, "units": 6, "memory_layout": "ML_WORD"}) == 12
    assert _dg_length_bytes({"units": 8, "memory_layout": "ML_BYTE"}) == 8
    assert _dg_length_bytes({"units": 8, "memory_layout": "ML_WORD"}) == 16
    assert _dg_length_bytes({"units": 8, "memory_layout": "UNKNOWN_CUSTOM"}) is None
    assert _dg_length_bytes({"units": 8}) is None

    caf_units_only = {
        "ok": True,
        "coding_schema": "coding1",
        "datagroups": [
            {
                "did_hex": "0x3000",
                "name": "3000_SHORT",
                "datagroup_class": "USER",
                "memory_layout": "ML_BYTE",
                "units": 2,
                "functions": [
                    {"index": 0, "name": "OUT_OF_RANGE", "start": 2, "end": 2, "mask": 255, "mask_bin": "11111111b"}
                ],
            }
        ],
    }
    errs: list[str] = []
    resolve_patches_against_caf_struct(
        [{"did_hex": "0x3000", "start": 2, "end": 2, "mask": "0xFF", "value_hex": "01"}],
        caf_units_only,
        errors=errs,
    )
    assert errs and "exceeds CAF datagroup length (2 bytes)" in errs[0]


# ---------------------------------------------------------------------------
# #13: FA E/HO normalization alignment
# ---------------------------------------------------------------------------


def test_13_e_ho_normalization_aligned_across_editor_and_simulation(tmp_path: Path) -> None:
    add_n, rem_n = normalize_fa_e_ho_word_lists([" +abcd ", "efgh", "ABCD"], [" -wxyz ", "WXYZ"], label="E-word")
    assert add_n == ["ABCD", "EFGH"]
    assert rem_n == ["WXYZ"]

    with pytest.raises(ValueError, match="Contradictory"):
        normalize_fa_e_ho_word_lists(["+ABCD"], ["-abcd"], label="E-word")
    with pytest.raises(ValueError, match="empty or invalid"):
        normalize_fa_e_ho_word_lists(["+-"], None, label="HO-word")

    java = MagicMock()
    java.call.return_value = {"ok": True, "diffs": [], "compared_functions": 1, "comparison_evidence": True}
    mcp, _ = _make_tool_harness(tmp_path, java)

    fa_p = tmp_path / "fa.xml"
    fa_p.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<fa xmlns="http://bmw.com/2005/psdz.data.fa">'
        '<standardFA series="F048" typeKey="HT31" timeCriteria="0719" colourCode="0475" fabricCode="KCSW">'
        '<eCodes><eCode>ABCD</eCode></eCodes>'
        '<saCodes><saCode>6CP</saCode></saCodes>'
        '<hoCodes><hoCode>HO01</hoCode></hoCodes>'
        '</standardFA></fa>',
        encoding="utf-8",
    )

    # Simulation strips +/- and normalizes case identically to editor
    sim_out = json.loads(
        mcp.tools["esys_coding_plan_diff"](
            fa_xml_a=str(fa_p),
            caf_id="cafd_000017be.caf.062_010_112",
            add_e_words=[" +efgh "],
            remove_e_words=["-abcd"],
            add_ho_words=["+ho02"],
            remove_ho_words=[" -HO01 "],
        )
    )
    assert sim_out["ok"] is True
    sent_params = java.call.call_args[0][1]
    assert sent_params["add_e_words"] == ["EFGH"]
    assert sent_params["remove_e_words"] == ["ABCD"]
    assert sent_params["add_ho_words"] == ["HO02"]
    assert sent_params["remove_ho_words"] == ["HO01"]

    # Contradictory E-word rejected in both editor and simulation
    bad_sim = json.loads(
        mcp.tools["esys_coding_plan_diff"](
            fa_xml_a=str(fa_p),
            caf_id="cafd_000017be.caf.062_010_112",
            add_e_words=["+ABCD"],
            remove_e_words=["-abcd"],
        )
    )
    assert bad_sim["ok"] is False and bad_sim["error_code"] == "ERR_INVALID_INPUT"

    bad_edit = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_p),
            add_e_codes=["+ABCD"],
            remove_e_codes=["-abcd"],
            validate_with_psdz=False,
        )
    )
    assert bad_edit["ok"] is False and bad_edit["error_code"] == "ERR_INVALID_INPUT"


# ---------------------------------------------------------------------------
# #14: FA XML namespace alias & QName serialization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decl_order", "xsi_type_val"),
    [
        ('xmlns:a="urn:bmw:alias" xmlns:b="urn:bmw:alias"', "a:TypeA"),
        ('xmlns:a="urn:bmw:alias" xmlns:b="urn:bmw:alias"', "b:TypeB"),
        ('xmlns:b="urn:bmw:alias" xmlns:a="urn:bmw:alias"', "a:TypeA"),
        ('xmlns:b="urn:bmw:alias" xmlns:a="urn:bmw:alias"', "b:TypeB"),
    ],
)
def test_14_fa_xml_duplicate_uri_aliases_and_qname_uri_preserved(
    tmp_path: Path, decl_order: str, xsi_type_val: str
) -> None:
    java = MagicMock()
    mcp, _ = _make_tool_harness(tmp_path, java)

    fa_p = tmp_path / "fa_alias.xml"
    fa_p.write_text(
        f'<?xml version="1.0" encoding="utf-8"?>'
        f'<a:fa xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" {decl_order}>'
        f'<a:standardFA xsi:type="{xsi_type_val}" series="F048" typeKey="HT31" timeCriteria="0719" '
        f'colourCode="0475" fabricCode="KCSW"><a:saCodes><a:saCode>6CP</a:saCode></a:saCodes></a:standardFA>'
        f'</a:fa>',
        encoding="utf-8",
    )

    before_global_ns = dict(getattr(ET, "_namespace_map"))
    out = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_p),
            add_salapa=["5AS"],
            validate_with_psdz=False,
        )
    )
    assert out["ok"] is True
    assert dict(getattr(ET, "_namespace_map")) == before_global_ns

    # Re-parse output and verify QName resolves to exact expected URI
    edited_p = Path(out["edited_fa"])
    ns_map: dict[str, str] = {}
    found_xsi = False
    for ev, obj in ET.iterparse(edited_p, events=("start-ns", "start")):
        if ev == "start-ns":
            ns_map[obj[0]] = obj[1]
        elif ev == "start":
            for ak, av in obj.attrib.items():
                if ak.endswith("}type"):
                    pfx = av.split(":", 1)[0]
                    assert ns_map.get(pfx) == "urn:bmw:alias"
                    found_xsi = True
    assert found_xsi


def test_14_fa_xml_local_prefix_redefinition_rejected(tmp_path: Path) -> None:
    java = MagicMock()
    mcp, cfg = _make_tool_harness(tmp_path, java)

    fa_p = tmp_path / "fa_redef.xml"
    fa_p.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<a:fa xmlns:a="urn:bmw:one">'
        '<a:standardFA xmlns:a="urn:bmw:two" series="F048" typeKey="HT31" timeCriteria="0719"/>'
        '</a:fa>',
        encoding="utf-8",
    )
    out = json.loads(mcp.tools["esys_fa_edit"](fa_xml_path=str(fa_p), validate_with_psdz=False))
    assert out["ok"] is False
    assert out["error_code"] == "ERR_INVALID_XML"
    assert list(cfg.paths.exports_dir.glob("FA_edited_*.xml")) == []


# ---------------------------------------------------------------------------
# #27: Replace placeholder 00000000 BTLD in auto NCD filename
# ---------------------------------------------------------------------------


def test_27_replace_placeholder_btld_and_preserve_custom_and_conflict(tmp_path: Path) -> None:
    assert extract_esys_ncd_btld("00000000_000017be.caf.062_010_112_tag.ncd") == "00000000"
    assert (
        replace_placeholder_btld_in_ncd_filename("00000000_000017be.caf.062_010_112_tag.ncd", "btld_000012ab")
        == "000012ab_000017be.caf.062_010_112_tag.ncd"
    )
    assert replace_placeholder_btld_in_ncd_filename("00009999_000017be.caf.062_010_112.ncd", "000012ab") is None

    # 1. Auto placeholder replaced with worker resolved_btld
    auto_f = tmp_path / "00000000_000017be.caf.062_010_112_t1.ncd"
    auto_f.write_bytes(b"ncd")
    res1: dict[str, Any] = {"ok": True, "out_ncd_file": str(auto_f), "resolved_btld": "000012ab"}
    renamed = _canonicalize_generated_ncd_file(res1, auto_f, prefer_res_btld=True)
    assert renamed is not None
    assert Path(renamed).name == "000012ab_000017be.caf.062_010_112_t1.ncd"
    assert Path(renamed).is_file() and not auto_f.exists()

    # 2. Target conflict -> warns, does NOT overwrite existing file, keeps actual path
    auto_f2 = tmp_path / "00000000_000017be.caf.062_010_112_t2.ncd"
    existing_target = tmp_path / "000012ab_000017be.caf.062_010_112_t2.ncd"
    auto_f2.write_bytes(b"new_ncd")
    existing_target.write_bytes(b"existing_ncd")
    res2: dict[str, Any] = {"ok": True, "out_ncd_file": str(auto_f2), "resolved_btld": "000012ab"}
    actual = _canonicalize_generated_ncd_file(res2, auto_f2, prefer_res_btld=True)
    assert actual == str(auto_f2)
    assert existing_target.read_bytes() == b"existing_ncd"
    assert res2.get("filename_warning")

    # 3. Custom user path (is_auto_filename=False) -> never renamed
    custom_f = tmp_path / "00000000_000017be.caf.062_010_112_custom.ncd"
    custom_f.write_bytes(b"custom")
    res3: dict[str, Any] = {"ok": True, "out_ncd_file": str(custom_f), "resolved_btld": "000012ab"}
    assert _canonicalize_generated_ncd_file(res3, custom_f, prefer_res_btld=True, is_auto_filename=False) is None
    assert custom_f.is_file()


# ---------------------------------------------------------------------------
# #28: Separated diff counters without double-counting
# ---------------------------------------------------------------------------


def test_28_separated_diff_counters_without_double_counting() -> None:
    # 1 byte diff in advanced_bytes mode
    ev1 = evaluate_diff_ncd_result(
        {
            "ok": True,
            "comparison_mode": "advanced_bytes",
            "raw_bytes_fallback": True,
            "diff_count": 1,
            "diff_bytes_count": 1,
            "diff_blocks_count": 1,
            "raw_block_diff_count": 1,
            "diffs": [{"did_hex": "0x3000", "byte_offset": 0}],
        }
    )
    assert ev1.status == "mismatch"
    assert ev1.diff_count == 1
    assert ev1.diff_bytes_count == 1
    assert ev1.raw_block_diff_count == 1
    assert ev1.comparison_mode == "advanced_bytes"

    # 65 bytes diff with 64-entry preview
    ev65 = evaluate_diff_ncd_result(
        {
            "ok": True,
            "comparison_mode": "advanced_bytes",
            "diff_bytes_count": 65,
            "diff_blocks_count": 1,
            "raw_block_diff_count": 1,
            "diffs": [{"did_hex": "0x3000", "byte_offset": i} for i in range(64)],
        }
    )
    assert ev65.status == "mismatch"
    assert ev65.diff_count == 65
    assert ev65.diff_bytes_count == 65
    assert ev65.raw_block_diff_count == 1

    # 3 functions in 1 block + raw_block_diff_count=1 for same block -> 3, not 4
    ev_fns = evaluate_diff_ncd_result(
        {
            "ok": True,
            "comparison_mode": "coding1_decoded",
            "diff_functions_count": 3,
            "diff_blocks_count": 1,
            "raw_block_diff_count": 1,
            "diffs": [
                {"did_hex": "0x3000", "function_name": "F1"},
                {"did_hex": "0x3000", "function_name": "F2"},
                {"did_hex": "0x3000", "function_name": "F3"},
            ],
            "raw_block_diffs": [{"did_hex": "0x3000"}],
        }
    )
    assert ev_fns.status == "mismatch"
    assert ev_fns.diff_count == 3
    assert ev_fns.diff_functions_count == 3
    assert ev_fns.diff_blocks_count == 1
    assert ev_fns.raw_block_diff_count == 1

    # Unmapped raw diff only -> still mismatch
    ev_raw = evaluate_diff_ncd_result(
        {
            "ok": True,
            "comparison_mode": "coding1_decoded",
            "diff_functions_count": 0,
            "raw_block_diff_count": 1,
            "diffs": [],
            "raw_block_diffs": [{"did_hex": "0x3001", "unmapped_block": True}],
        }
    )
    assert ev_raw.status == "mismatch"
    assert ev_raw.diff_count == 1
    assert ev_raw.raw_block_diff_count == 1


# ---------------------------------------------------------------------------
# #29: FA B-profile criteria & fp_error_b
# ---------------------------------------------------------------------------


def test_29_fa_b_profile_criteria_full_compact_and_error(tmp_path: Path) -> None:
    fa_p = tmp_path / "fa_b.xml"
    fa_p.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<fa xmlns="http://bmw.com/2005/psdz.data.fa">'
        '<standardFA series="F048" typeKey="HT31" timeCriteria="0719" colourCode="0475" fabricCode="KCSW">'
        '<saCodes><saCode>6CP</saCode></saCodes></standardFA></fa>',
        encoding="utf-8",
    )

    java = MagicMock()
    java.call.return_value = {
        "ok": True,
        "valid": True,
        "valid_b": True,
        "criteria_by_category": {"SALAPA": [{"crit": 1, "name_en": "A1"}]},
        "criteria_by_category_b": {
            "SALAPA": [{"crit": 1, "name_en": "A1"}],
            "SERIES": [{"crit": 2, "name_en": "F048"}],
        },
    }
    mcp, _ = _make_tool_harness(tmp_path, java)

    # Full mode: keeps both maps AND counts
    out_full = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_p),
            add_salapa=["5AS"],
            validate_with_psdz=True,
            include_fp_criteria=True,
        )
    )
    assert out_full["ok"] is True
    pv_full = out_full["psdz_validation"]
    assert "criteria_by_category" in pv_full and "criteria_by_category_b" in pv_full
    assert pv_full["criteria_category_count"] == 1
    assert pv_full["criteria_category_b_count"] == 2

    # Compact mode: pops maps, preserves BOTH A and B counts
    out_compact = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_p),
            add_salapa=["5AS"],
            validate_with_psdz=True,
            include_fp_criteria=False,
        )
    )
    assert out_compact["ok"] is True
    pv_cmp = out_compact["psdz_validation"]
    assert "criteria_by_category" not in pv_cmp and "criteria_by_category_b" not in pv_cmp
    assert pv_cmp["criteria_category_count"] == 1
    assert pv_cmp["criteria_category_b_count"] == 2

    # fp_error_b surfaced cleanly
    java.call.return_value = {
        "ok": True,
        "valid": True,
        "valid_b": False,
        "criteria_by_category": {"SALAPA": [{"crit": 1}]},
        "fp_error_b": "Invalid SALAPA combination in edited FA",
    }
    out_err = json.loads(
        mcp.tools["esys_fa_edit"](
            fa_xml_path=str(fa_p),
            add_salapa=["9ZZ"],
            validate_with_psdz=True,
            include_fp_criteria=False,
        )
    )
    assert out_err["ok"] is False
    assert out_err["error_code"] == "ERR_INVALID_FA"
    assert out_err["fp_error_b"] == "Invalid SALAPA combination in edited FA"

    # FpCriteriaDecoder skips B summary when fp_error_b is set
    dec = FpCriteriaDecoder(tmp_path / "no_ocm")
    payload: dict[str, Any] = {
        "criteria_by_category_b": {"SALAPA": [{"crit": 1}]},
        "fp_error_b": "decode error",
    }
    dec._enrich_single_payload_locked(payload)
    assert "opencafdmap_fp_summary_b" not in payload

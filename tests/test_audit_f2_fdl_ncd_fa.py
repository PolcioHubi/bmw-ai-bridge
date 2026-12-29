"""Offline regression tests for Wave 2B Python fixes: P1-01..P1-11 and P1-34."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge import cafd_norm
from bmw_ai_bridge.cafd_norm import (
    INT32_MAX,
    extract_canonical_patch_mask,
    extract_logical_value_from_raw_buffer,
    parse_mask_field,
    validate_patch_span_limits,
)
from bmw_ai_bridge.cheatsheets.parser import normalize_patches_for_xml, parse_cheatsheet_xml
from bmw_ai_bridge.cheatsheets.validator import (
    detect_and_merge_patch_conflicts,
    normalize_patch_did_aliases,
    patches_from_diff_ncd,
    resolve_patches_against_caf_struct,
    validate_and_enrich_patches_with_caf,
    validate_and_normalize_patch_inputs,
    verify_undo_restores_block,
)
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.presets import F48_CODING_PRESETS, verify_preset_cafd_match
from bmw_ai_bridge.server import create_server


def _make_server(cfg: BridgeConfig, java_handler: Any):
    orch = ExecutionOrchestrator(cfg)
    calls: list[tuple[str, dict[str, Any]]] = []

    def _wrapped(cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        p = dict(params or {})
        calls.append((cmd, p))
        return java_handler(cmd, p)

    orch.esys_java.call = _wrapped  # type: ignore[method-assign]
    mcp = create_server(cfg, orchestrator=orch)
    return mcp, calls


# =============================================================================
# P1-01: Unambiguous mask syntax across fields + conflict rejection
# =============================================================================
class TestP101MaskSyntax:
    @pytest.mark.parametrize(
        "field,raw,expected_bits,expected_int",
        [
            ("mask", 30, "00011110", 30),
            ("mask", 0x30, "00110000", 48),
            ("mask", "0x30", "00110000", 48),
            ("mask", "30h", "00110000", 48),
            ("mask", "0b00000010", "00000010", 2),
            ("mask", "00000010b", "00000010", 2),
            ("mask_bin", "00000010", "00000010", 2),  # NEVER 16 (0x10)!
            ("mask_bin", "00000010b", "00000010", 2),
            ("mask_bin", "0b10", "00000010", 2),
            ("mask_hex", "30", "00110000", 48),
            ("mask_hex", "0x30", "00110000", 48),
            ("mask_hex", "0FF0", "0000111111110000", 0x0FF0),
            ("mask_hex", "000F", "0000000000001111", 0x000F),  # preserves leading-zero 16-bit width
            ("mask", "0x0FF0", "0000111111110000", 0x0FF0),
        ],
    )
    def test_unambiguous_field_parsing(self, field: str, raw: Any, expected_bits: str, expected_int: int) -> None:
        bits, iv = parse_mask_field(raw, field_name=field)
        assert bits == expected_bits
        assert iv == expected_int

    def test_ambiguous_plain_digits_in_mask_rejected(self) -> None:
        with pytest.raises(ValueError, match="ambiguous|invalid"):
            parse_mask_field("30", field_name="mask")
        with pytest.raises(ValueError, match="strictly binary"):
            parse_mask_field("30", field_name="mask_bin")
        with pytest.raises(ValueError, match="cannot be a bool"):
            parse_mask_field(True, field_name="mask")

    def test_conflicting_mask_fields_rejected_and_agreeing_canonicalized(self) -> None:
        with pytest.raises(ValueError, match="conflicting bitmask"):
            extract_canonical_patch_mask({"mask": "0x01", "mask_bin": "00000010"})
        with pytest.raises(ValueError, match="conflicting bitmask"):
            extract_canonical_patch_mask({"mask_hex": "10", "mask_bin": "00000010"})
        # Agreeing fields pass and canonicalize to trailing 'b' binary
        norm_p, errs = validate_and_normalize_patch_inputs(
            [{"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x02", "mask_bin": "00000010", "value_hex": "01"}]
        )
        assert not errs
        assert norm_p[0]["mask"] == "00000010b"
        assert "mask_bin" not in norm_p[0] and "mask_hex" not in norm_p[0]


# =============================================================================
# P1-02: Coding 2/3 conflict merging & schema propagation
# =============================================================================
class TestP102Coding23ConflictMerging:
    def _c23_caf_struct(self, *, data_type: str = "uint8", memory_layout: str = "ML_BYTE") -> dict[str, Any]:
        return {
            "ok": True,
            "coding_schema": "coding23",
            "memory_layout": memory_layout,
            "datagroups": [
                {
                    "did_hex": "0x3000",
                    "name": "G_3000",
                    "datagroup_class": "CODING23_GROUP",
                    "memory_layout": memory_layout,
                    "length": 16,
                    "functions": [
                        {
                            "index": 0,
                            "name": "C23_FIELD",
                            "start": 0,
                            "end": 0,
                            "mask": 0x80 if memory_layout == "ML_BYTE" else 0x8000,
                            "mask_bin": "10000000b" if memory_layout == "ML_BYTE" else "1000000000000000b",
                            "coding_schema": "coding23",
                            "ncd_data_type": data_type,
                            "memory_layout": memory_layout,
                        }
                    ],
                }
            ],
        }

    @pytest.mark.parametrize("pair", [("00", "80"), ("80", "00")])
    def test_coding23_non_boolean_00_vs_80_conflicts_both_orders(self, pair: tuple[str, str]) -> None:
        caf = self._c23_caf_struct(data_type="uint8")
        patches = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x80", "value_hex": pair[0]},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x80", "value_hex": pair[1]},
        ]
        norm_p, errs = validate_and_normalize_patch_inputs(patches)
        assert not errs
        resolved = resolve_patches_against_caf_struct(norm_p, caf)
        assert all(p.get("coding_schema") == "coding23" for p in resolved)
        assert all(p.get("ncd_data_type") == "uint8" for p in resolved)
        _, conflicts = detect_and_merge_patch_conflicts(resolved, sources=["s1", "s2"], caf_struct=caf)
        assert len(conflicts) == 1
        assert conflicts[0]["source_a"] == "s1" and conflicts[0]["source_b"] == "s2"

    def test_coding23_boolean_01_vs_80_agrees_and_00_vs_01_conflicts(self) -> None:
        caf = self._c23_caf_struct(data_type="boolean")
        p_agree = resolve_patches_against_caf_struct(
            [
                {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "01"},
                {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "80"},
            ],
            caf,
        )
        _, conf_ok = detect_and_merge_patch_conflicts(p_agree, caf_struct=caf)
        assert conf_ok == []
        p_diff = resolve_patches_against_caf_struct(
            [
                {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "00"},
                {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "01"},
            ],
            caf,
        )
        _, conf_bad = detect_and_merge_patch_conflicts(p_diff, caf_struct=caf)
        assert len(conf_bad) == 1

    def test_coding23_word_field_conflict_both_orders(self) -> None:
        caf = self._c23_caf_struct(data_type="uint16", memory_layout="ML_WORD")
        for pair in (("0000", "8000"), ("8000", "0000")):
            resolved = resolve_patches_against_caf_struct(
                [
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x8000", "value_hex": pair[0]},
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x8000", "value_hex": pair[1]},
                ],
                caf,
            )
            _, conflicts = detect_and_merge_patch_conflicts(resolved, caf_struct=caf)
            assert len(conflicts) == 1

    def test_unconfirmed_schema_never_deduplicates_00_and_80(self) -> None:
        # Without CAF struct (unconfirmed schema), 00 and 80 on mask 0x80 must NEVER merge into one entry!
        merged, conflicts = detect_and_merge_patch_conflicts(
            [
                {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "00"},
                {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "10000000b", "value_hex": "80"},
            ],
            caf_struct=None,
        )
        assert len(conflicts) == 1
        assert len(merged) == 2

    def test_mcp_preview_fetches_caf_even_with_full_coords_and_blocks_c23_conflict(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        caf = self._c23_caf_struct(data_type="uint8")
        mcp, calls = _make_server(cfg, lambda cmd, _p: caf if cmd == "inspect_caf" else {"ok": True})
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        ncd = tmp_path / "b.ncd"
        ncd.write_bytes(b"\x00" * 16)
        res = json.loads(
            patch_fn(
                caf_id="cafd_000017be.caf.062_010_112",
                ncd_file_path=str(ncd),
                preview_only=True,
                patches=[
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x80", "value_hex": "00"},
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x80", "value_hex": "80"},
                ],
            )
        )
        assert res["ok"] is False and res["error_code"] == "ERR_PATCH_CONFLICT"
        assert any(c == "inspect_caf" for c, _ in calls)


# =============================================================================
# P1-03: option_name vs value_hex consistency (order-independent)
# =============================================================================
class TestP103OptionNameVsValueHex:
    def _caf_with_options(self) -> dict[str, Any]:
        return {
            "ok": True,
            "coding_schema": "coding1",
            "datagroups": [
                {
                    "did_hex": "0x3000",
                    "name": "G_3000",
                    "length": 16,
                    "functions": [
                        {
                            "index": 0,
                            "name": "FN_A",
                            "start": 1,
                            "end": 1,
                            "mask": 0x03,
                            "mask_bin": "00000011b",
                            "options": [
                                {"name": "nicht_aktiv", "value_hex": "00"},
                                {"name": "aktiv", "value_hex": "01"},
                                {"name": "dup_opt", "value_hex": "02"},
                                {"name": "dup_opt", "value_hex": "03"},
                            ],
                        }
                    ],
                }
            ],
        }

    def test_agreeing_pair_resolves_to_single_canonical_value_hex(self) -> None:
        caf = self._caf_with_options()
        errs: list[str] = []
        res = resolve_patches_against_caf_struct(
            [{"did_hex": "0x3000", "start": 1, "end": 1, "mask": "00000011b", "option_name": "aktiv", "value_hex": "01"}],
            caf,
            errors=errs,
        )
        assert errs == []
        assert res[0]["value_hex"] == "01"
        assert "option_name" not in res[0]
        assert res[0]["resolved_option_name"] == "aktiv"

    def test_conflicting_unresolved_and_ambiguous_pairs_fail(self) -> None:
        caf = self._caf_with_options()
        for opt, vh, substr in (
            ("aktiv", "00", "conflicting"),
            ("missing_opt", "01", "not present"),
            ("dup_opt", "02", "ambiguous"),
        ):
            errs: list[str] = []
            resolve_patches_against_caf_struct(
                [{"did_hex": "0x3000", "start": 1, "end": 1, "mask": "00000011b", "option_name": opt, "value_hex": vh}],
                caf,
                errors=errs,
            )
            assert errs and substr in errs[0].lower(), (opt, vh, errs)

    def test_order_independence(self) -> None:
        caf = self._caf_with_options()
        p1 = {"did_hex": "0x3000", "start": 1, "end": 1, "mask": "00000011b", "option_name": "aktiv", "value_hex": "01"}
        p2 = {"did_hex": "0x3000", "start": 1, "end": 1, "mask": "00000011b", "option_name": "nicht_aktiv", "value_hex": "01"}
        e_ab: list[str] = []
        e_ba: list[str] = []
        resolve_patches_against_caf_struct([p1, p2], caf, errors=e_ab)
        resolve_patches_against_caf_struct([p2, p1], caf, errors=e_ba)
        assert len(e_ab) == 1 and len(e_ba) == 1


# =============================================================================
# P1-04: group_id / did / storage_did alias normalization
# =============================================================================
class TestP104GroupIdAlias:
    def test_two_different_groups_same_symbol_kept_as_two_patches(self) -> None:
        patches = [
            {"group_id": "0x3000", "function_name": "SHARED_FN", "value_hex": "01"},
            {"group_id": "0x3001", "function_name": "SHARED_FN", "value_hex": "01"},
        ]
        norm_p, errs = validate_and_normalize_patch_inputs(patches)
        assert not errs
        assert norm_p[0]["did_hex"] == "0x3000" and norm_p[1]["did_hex"] == "0x3001"
        merged, conflicts = detect_and_merge_patch_conflicts(norm_p)
        assert conflicts == []
        assert len(merged) == 2

    def test_same_target_under_compatible_aliases_deduplicates_to_one(self) -> None:
        patches = [
            {"group_id": "3000", "function_name": "SHARED_FN", "value_hex": "01"},
            {"storage_did": "0x3000", "function_name": "SHARED_FN", "value_hex": "01"},
        ]
        norm_p, errs = validate_and_normalize_patch_inputs(patches)
        assert not errs
        merged, conflicts = detect_and_merge_patch_conflicts(norm_p)
        assert conflicts == []
        assert len(merged) == 1

    def test_missing_group_never_matches_explicit_group(self) -> None:
        patches = [
            {"function_name": "SHARED_FN", "value_hex": "01"},
            {"did_hex": "0x3000", "function_name": "SHARED_FN", "value_hex": "01"},
        ]
        merged, conflicts = detect_and_merge_patch_conflicts(patches)
        assert conflicts == []
        assert len(merged) == 2

    def test_conflicting_simultaneous_aliases_rejected(self) -> None:
        with pytest.raises(ValueError, match="conflicting group/DID aliases"):
            normalize_patch_did_aliases({"did_hex": "0x3000", "group_id": "0x3001"})


# =============================================================================
# P1-05: Strict index validation at MCP/validator boundary
# =============================================================================
class TestP105StrictIndexValidation:
    def test_legal_zero_accepted(self) -> None:
        norm_p, errs = validate_and_normalize_patch_inputs(
            [{"did_hex": "0x3000", "start": 0, "end": 0, "function_index": 0, "value_hex": "01"}]
        )
        assert not errs
        assert norm_p[0]["start"] == 0 and norm_p[0]["end"] == 0 and norm_p[0]["function_index"] == 0

    @pytest.mark.parametrize(
        "bad_patch",
        [
            {"did_hex": "0x3000", "start": 1.5, "end": 2, "value_hex": "01"},
            {"did_hex": "0x3000", "start": 1.0, "end": 1, "value_hex": "01"},
            {"did_hex": "0x3000", "start": True, "end": 1, "value_hex": "01"},
            {"did_hex": "0x3000", "start": -1, "end": 0, "value_hex": "01"},
            {"did_hex": "0x3000", "start": INT32_MAX + 1, "end": INT32_MAX + 1, "value_hex": "01"},
            {"did_hex": "0x3000", "start": 5, "end": 2, "value_hex": "01"},
            {"did_hex": "0x3000", "end": 2, "value_hex": "01"},
            {"did_hex": "0x3000", "function_index": 1.5, "value_hex": "01"},
            {"did_hex": "0x3000", "index": False, "value_hex": "01"},
            {"did_hex": "0x3000", "index": -2, "value_hex": "01"},
            {"did_hex": "0x3000", "index": INT32_MAX + 10, "value_hex": "01"},
        ],
    )
    def test_invalid_indices_rejected_before_java(self, cfg: BridgeConfig, tmp_path: Path, bad_patch: dict[str, Any]) -> None:
        mcp, calls = _make_server(cfg, lambda _cmd, _p: {"ok": True})
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        ncd = tmp_path / "b.ncd"
        ncd.write_bytes(b"\x00" * 16)
        res = json.loads(
            patch_fn(
                caf_id="cafd_000017be.caf.062_010_112",
                ncd_file_path=str(ncd),
                patches=[bad_patch],
            )
        )
        assert res["ok"] is False and res["error_code"] == "ERR_INVALID_INPUT", res
        assert calls == [], "Invalid index must never reach Java worker"


# =============================================================================
# P1-06: Bit-range size limit (bytes vs WORDs) and total patch-set cost cap
# =============================================================================
class TestP106BitRangeSizeLimit:
    def test_boundary_and_exceed_by_one_bytes_and_words(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.setattr(cafd_norm, "MAX_PATCH_SPAN_BYTES", 4)
        monkeypatch.setattr(cafd_norm, "MAX_PATCHSET_BIT_OPS", 64)

        # Bytes: 4 bytes exact -> OK; 5 bytes -> rejected
        assert validate_patch_span_limits(0, 3, unit_bytes=1) == 4
        with pytest.raises(ValueError, match="exceeds maximum"):
            validate_patch_span_limits(0, 4, unit_bytes=1)

        # WORDs: 2 words (4 bytes) exact -> OK; 3 words (6 bytes) -> rejected
        assert validate_patch_span_limits(0, 1, unit_bytes=2) == 4
        with pytest.raises(ValueError, match="exceeds maximum"):
            validate_patch_span_limits(0, 2, unit_bytes=2)

        # CAF group length check
        with pytest.raises(ValueError, match="CAF datagroup length"):
            validate_patch_span_limits(2, 3, unit_bytes=1, group_length_bytes=3)

        # Manual patch-set cumulative cost cap (64 bits = 8 bytes max across patches)
        ok_p, ok_errs = validate_and_normalize_patch_inputs(
            [
                {"did_hex": "0x3000", "start": 0, "end": 3, "value_hex": "01020304"},
                {"did_hex": "0x3000", "start": 4, "end": 7, "value_hex": "01020304"},
            ]
        )
        assert not ok_errs and len(ok_p) == 2
        _, over_errs = validate_and_normalize_patch_inputs(
            [
                {"did_hex": "0x3000", "start": 0, "end": 3, "value_hex": "01020304"},
                {"did_hex": "0x3000", "start": 4, "end": 7, "value_hex": "01020304"},
                {"did_hex": "0x3000", "start": 8, "end": 8, "value_hex": "01"},
            ]
        )
        assert over_errs and "bit-operation cost" in over_errs[0]

        # XML parser rejects huge span BEFORE bit shift
        xml_f = tmp_path / "huge.xml"
        xml_f.write_text(
            '<FDL><cafd id="000017BE"><code description="Huge">'
            '<group id="3000"><function start="0" end="4" mask="11111111b">01</function></group>'
            "</code></cafd></FDL>",
            encoding="utf-8",
        )
        entries, warns = parse_cheatsheet_xml(xml_f)
        assert entries == []
        assert warns


# =============================================================================
# P1-07: F48 preset CAFD family check
# =============================================================================
class TestP107PresetCafdFamilyCheck:
    def test_preset_family_match_helper(self) -> None:
        info = F48_CODING_PRESETS["start_stop_memory"]  # cafd_prefix = 000017BE
        assert verify_preset_cafd_match("start_stop_memory", info, "cafd_000017be.caf.062_010_112") is None
        assert verify_preset_cafd_match("start_stop_memory", info, "000017BE") is None
        assert verify_preset_cafd_match("start_stop_memory", info, "") is not None
        assert verify_preset_cafd_match("start_stop_memory", info, "cafd_000009c8.caf.010_001_001") is not None

    def test_mcp_preset_rejects_wrong_family_and_missing_id_in_preview_and_write(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        mcp, calls = _make_server(cfg, lambda _cmd, _p: {"ok": True, "applied_patches": []})
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        ncd = tmp_path / "b.ncd"
        ncd.write_bytes(b"\x00" * 16)

        for preview in (True, False):
            # Missing caf_id
            r_miss = json.loads(patch_fn(preset="start_stop_memory", caf_id="", ncd_file_path=str(ncd), preview_only=preview))
            assert r_miss["ok"] is False and r_miss["error_code"] == "ERR_INVALID_INPUT"
            # Wrong CAFD family (KOMBI 000009C8 instead of BDC 000017BE)
            r_wrong = json.loads(
                patch_fn(
                    preset="start_stop_memory",
                    caf_id="cafd_000009c8.caf.010_001_001",
                    ncd_file_path=str(ncd),
                    preview_only=preview,
                )
            )
            assert r_wrong["ok"] is False and r_wrong["error_code"] == "ERR_CAFD_MISMATCH"
        assert calls == []

        # Matching CAFD with version succeeds
        r_ok = json.loads(
            patch_fn(
                preset="start_stop_memory",
                caf_id="cafd_000017be.caf.062_010_112",
                ncd_file_path=str(ncd),
                preview_only=True,
            )
        )
        assert r_ok["ok"] is True


# =============================================================================
# P1-08: Validated XML preserves full CAFD version (explicit draft stays unversioned)
# =============================================================================
class TestP108DraftModePreserved:
    def test_offline_draft_remains_unversioned(self, cfg: BridgeConfig) -> None:
        mcp = create_server(cfg)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="Explicit Draft",
                cheatsheet_file="p108_draft.xml",
                validate_with_psdz=False,
                patches=[{"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is True and res["offline_draft"] is True
        assert not res["entry"].get("cafd_version")
        assert 'id="000017BE"' in (cfg.paths.cheatsheets_dir / "p108_draft.xml").read_text(encoding="utf-8")


# =============================================================================
# P1-09: UNDO conflict detection & full block restoration verification
# =============================================================================
class TestP109UndoValidation:
    def test_conflicting_undo_before_hex_rejected(self) -> None:
        # Baseline was 00; overlapping patches mask 01->01 and mask 03->03; buggy probe returned before_hex 00 and 01
        primary = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "03"},
        ]
        corrupt_undo = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00"},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "01"},
        ]
        ok, errs, conflicts = verify_undo_restores_block(primary, corrupt_undo)
        assert ok is False
        assert conflicts and errs

    def test_valid_overlapping_and_disjoint_undo_restores_full_block_both_orders(self) -> None:
        # Consistent overlapping masks (both read baseline 00)
        p_ov = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "03"},
        ]
        u_ov = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00"},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "00"},
        ]
        assert verify_undo_restores_block(p_ov, u_ov)[0] is True
        assert verify_undo_restores_block(list(reversed(p_ov)), list(reversed(u_ov)))[0] is True

        # Disjoint masks in same byte
        p_dis = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "02"},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "11110000b", "value_hex": "0A"},
        ]
        u_dis = [
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "01"},
            {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "11110000b", "value_hex": "05"},
        ]
        assert verify_undo_restores_block(p_dis, u_dis)[0] is True

    def test_explicit_undo_failure_aborts_atomically_without_creating_xml(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        caf = {
            "ok": True,
            "datagroups": [
                {
                    "did_hex": "0x3000",
                    "name": "G_3000",
                    "length": 16,
                    "functions": [
                        {"index": 0, "name": "F1", "start": 0, "end": 0, "mask": 1, "mask_bin": "00000001b"},
                        {"index": 1, "name": "F2", "start": 0, "end": 0, "mask": 3, "mask_bin": "00000011b"},
                    ],
                }
            ],
        }

        def _java(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return caf
            if cmd == "patch_ncd":
                return {
                    "ok": True,
                    "applied_patches": [
                        {"did_hex": "0x3000", "start": 0, "end": 0, "mask_bin": "00000001b", "before_hex": "00", "after_hex": "01"},
                        {"did_hex": "0x3000", "start": 0, "end": 0, "mask_bin": "00000011b", "before_hex": "01", "after_hex": "03"},
                    ],
                }
            return {"ok": True}

        mcp, _ = _make_server(cfg, _java)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        ncd = tmp_path / "base.ncd"
        ncd.write_bytes(b"\x00" * 16)
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id="cafd_000017be.caf.062_010_112",
                cheatsheet_description="Atomic Fail Undo",
                cheatsheet_file="p109_atomic.xml",
                ncd_file_path=str(ncd),
                generate_undo_cheatsheet=True,
                patches=[
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"},
                    {"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000011b", "value_hex": "03"},
                ],
            )
        )
        assert res["ok"] is False and res["error_code"] == "ERR_UNDO_GENERATION_FAILED", res
        assert not (cfg.paths.cheatsheets_dir / "p109_atomic.xml").exists()


# =============================================================================
# P1-10: Multibyte FDL logical vs raw buffer & short baseline rejection
# =============================================================================
class TestP110MultibyteLogicalVsRaw:
    def test_extract_logical_value_0ff0_from_abcd(self) -> None:
        # Mask 0x0FF0 on 2-byte buffer 0xABCD -> logical shifted value is 0xBC (NOT 0xABCD)
        assert extract_logical_value_from_raw_buffer("ABCD", 0x0FF0, span_bytes=2) == "BC"
        # Short or missing baseline buffer must raise ValueError (never zero-pad)
        with pytest.raises(ValueError, match="shorter"):
            extract_logical_value_from_raw_buffer("AB", 0x0FF0, span_bytes=2)
        with pytest.raises(ValueError, match="missing"):
            extract_logical_value_from_raw_buffer("", 0x0FF0, span_bytes=2)

    def test_diff_and_undo_roundtrip_preserves_bits_outside_0ff0_mask(self) -> None:
        diff_res = {
            "ok": True,
            "diffs": [
                {
                    "did_hex": "0x3000",
                    "datagroup": "G_3000",
                    "start": 0,
                    "end": 1,
                    "mask_hex": "0x0FF0",
                    "value_a_hex": "A55D",  # raw buffer in target -> logical 0x55
                    "value_b_hex": "ABCD",  # raw buffer in baseline -> logical 0xBC
                }
            ],
        }
        apply_p, undo_p, skipped = patches_from_diff_ncd(diff_res, direction="a_is_target")
        assert not skipped
        assert apply_p[0]["value_hex"] == "55"
        assert undo_p[0]["value_hex"] == "BC"
        # Full round-trip restore check (verifies untouched nibble bits A and D are preserved!)
        ok, errs, confs = verify_undo_restores_block(apply_p, undo_p)
        assert ok is True and not errs and not confs


# =============================================================================
# P1-11: Explicit VIN in NCD generation & draft_only surfacing
# =============================================================================
class TestP111ExplicitVinNcdGeneration:
    def _write_fa(self, tmp_path: Path, name: str, vin_attr: str = "") -> Path:
        p = tmp_path / name
        hdr = f'<header vinLong="{vin_attr}"/>' if vin_attr else "<header/>"
        p.write_text(f"<fa>{hdr}</fa>", encoding="utf-8")
        return p

    def test_conflicting_vin_rejected_before_java(self, cfg: BridgeConfig, tmp_path: Path) -> None:
        fa = self._write_fa(tmp_path, "fa_with_vin.xml", "WBA3A5C50DF123456")
        mcp, calls = _make_server(cfg, lambda _cmd, _p: {"ok": True})
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        res = json.loads(
            tool(mode="generate_ncd", fa_xml_path=str(fa), caf_id="cafd_000017be.caf.062_010_112", vin="WBA3A5C50DF999999")
        )
        assert res["ok"] is False and res["error_code"] == "ERR_VIN_MISMATCH"
        assert calls == []

    def test_coding23_zero_cps_or_draft_only_surfaces_not_approved_for_vehicle_write(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        fa = self._write_fa(tmp_path, "fa_no_vin.xml", "")
        mcp, _ = _make_server(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "coding_schema": "coding23",
                "cps": "00000000000000000",
                "vin_bound": False,
                "draft_only": True,
                "ncds": [{"caf_id": "cafd_000017be.caf.062_010_112", "advanced_coding_hex": "AABB"}],
            },
        )
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        res = json.loads(
            tool(mode="generate_ncd", fa_xml_path=str(fa), caf_id="cafd_000017be.caf.062_010_112", vin="WBA3A5C50DF123456")
        )
        assert res["ok"] is True
        assert res["draft_only"] is True
        assert res["vin_bound"] is False
        assert res["approved_for_vehicle_write"] is False

    def test_matching_vin_valid_ncd_still_requires_live_approval(self, cfg: BridgeConfig, tmp_path: Path) -> None:
        fa = self._write_fa(tmp_path, "fa_match.xml", "WBA3A5C50DF123456")
        mcp, _ = _make_server(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "coding_schema": "coding1",
                "cps": "WBA3A5C50DF123456",
                "cps_verified": True,
                "ncds": [{"caf_id": "cafd_000017be.caf.062_010_112", "valid": True, "vin_bound": True}],
                "vin_bound": True,
                "draft_only": False,
            },
        )
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        res = json.loads(
            tool(mode="generate_ncd", fa_xml_path=str(fa), caf_id="cafd_000017be.caf.062_010_112", vin="WBA3A5C50DF123456")
        )
        assert res["ok"] is True
        assert res["draft_only"] is False
        assert res["vin_bound"] is True
        assert res["validation_confirmed"] is True
        assert res["approved_for_vehicle_write"] is False


# =============================================================================
# P1-34: parse_fa_stream VIN consistency & non-US VIN preservation
# =============================================================================
class TestP134ParseFaStreamVinConsistency:
    def test_short_invalid_vin_hint_rejected_before_java(self, cfg: BridgeConfig) -> None:
        mcp, calls = _make_server(cfg, lambda _cmd, _p: {"ok": True})
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        res = json.loads(tool(mode="parse_fa_stream", raw_fa_hex="01020304", vin="SHORT123"))
        assert res["ok"] is False and res["error_code"] == "ERR_INVALID_INPUT"
        assert calls == []

    def test_fa_without_vin_and_non_us_valid_vin_confirmed_in_xml(self, cfg: BridgeConfig) -> None:
        ece_vin = "WBA1A11090E123456"  # Valid ISO 3779 ECE VIN (non-US check digit)
        mcp, _ = _make_server(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "valid": True,
                "vin": ece_vin,
                "fa_xml": f'<fa><header vinLong="{ece_vin}"/></fa>',
            },
        )
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        res = json.loads(tool(mode="parse_fa_stream", raw_fa_hex="01020304", vin=ece_vin))
        assert res["ok"] is True
        assert res["vin"] == ece_vin
        assert res["vin_from_fa"] is None
        assert res["vin_hint"] == ece_vin
        assert res["vin_in_xml"] == ece_vin
        assert res["vin_source"] == "vin_hint_xml_header"
        assert res["vin_confirmed_in_xml"] is True

    def test_unpersisted_vin_hint_not_falsely_reported_as_vin(self, cfg: BridgeConfig) -> None:
        syn_vin = "WBA1A11090E123456"
        mcp, _ = _make_server(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "valid": True,
                "vin": syn_vin,
                "fa_xml": "<fa><header/></fa>",  # XML serializer omitted VIN!
            },
        )
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        res = json.loads(tool(mode="parse_fa_stream", raw_fa_hex="01020304", vin=syn_vin))
        assert res["ok"] is True
        assert res["vin"] is None
        assert res["vin_in_xml"] is None
        assert res["vin_hint"] == syn_vin
        assert res["vin_source"] == "unconfirmed_hint"
        assert res["vin_confirmed_in_xml"] is False
        assert res.get("warnings")

    def test_fa_own_vin_matching_and_conflicting_hint(self, cfg: BridgeConfig) -> None:
        fa_vin = "WBA3A5C50DF123456"
        other_vin = "WBA3A5C50DF999999"
        mcp, _ = _make_server(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "valid": True,
                "vin_from_fa": fa_vin,
                "vin": fa_vin,
                "fa_xml": f'<fa><header vinLong="{fa_vin}"/></fa>',
            },
        )
        tool = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn
        # Matching hint -> ok
        r_ok = json.loads(tool(mode="parse_fa_stream", raw_fa_hex="01020304", vin=fa_vin))
        assert r_ok["ok"] is True
        assert r_ok["vin"] == fa_vin
        assert r_ok["vin_from_fa"] == fa_vin
        assert r_ok["vin_source"] == "fa_stream"
        assert r_ok["vin_confirmed_in_xml"] is True
        # Conflicting hint -> ERR_VIN_MISMATCH
        r_bad = json.loads(tool(mode="parse_fa_stream", raw_fa_hex="01020304", vin=other_vin))
        assert r_bad["ok"] is False and r_bad["error_code"] == "ERR_VIN_MISMATCH"

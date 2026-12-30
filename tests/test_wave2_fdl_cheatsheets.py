"""Wave 2B audit regression tests: A05, A15, A16, A17, and D09 (FDL patching, XML cheatsheets, VIN propagation, diff equality)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge.cheatsheets.validator as cs_validator
from bmw_ai_bridge.cheatsheets import CheatsheetCatalog
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server

_TEST_CAF = "cafd_000017be.caf.062_010_112"
_VIN_A = "WBAHT910505G12345"
_VIN_B = "WBAHT910505G99999"


def _write_fa_xml(path: Path, vin: str = _VIN_A) -> Path:
    vin_attr = f' vinLong="{vin}"' if vin else ""
    path.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<faList><fa{vin_attr}><standardFA series="F048" typeKey="HT91" timeCriteria="0717" '
        f'colourCode="0475" fabricCode="KCSW"><eCodes/><salapa>0205 0508</salapa></standardFA></fa></faList>\n',
        encoding="utf-8",
    )
    return path


def _make_sample_caf_struct(*, memory_layout: str = "ML_BYTE") -> dict[str, Any]:
    if memory_layout == "ML_WORD":
        return {
            "ok": True,
            "caf_id": _TEST_CAF,
            "memory_layout": "ML_WORD",
            "datagroups": [
                {
                    "did_hex": "0x3000",
                    "name": "WORD_GROUP",
                    "memory_layout": "ML_WORD",
                    "functions": [
                        {
                            "index": 0,
                            "name": "WORD_LOW_FN",
                            "start": 2,
                            "end": 2,
                            "mask": 0x000F,
                            "mask_bin": "0000000000001111",
                            "options": [
                                {"name": "opt_a", "value_hex": "01"},
                                {"name": "opt_b", "value_hex": "02"},
                            ],
                        },
                        {
                            "index": 1,
                            "name": "WORD_HIGH_FN",
                            "start": 2,
                            "end": 2,
                            "mask": 0xFF00,
                            "mask_bin": "1111111100000000",
                            "options": [{"name": "high_on", "value_hex": "01"}],
                        },
                    ],
                }
            ],
        }
    return {
        "ok": True,
        "caf_id": _TEST_CAF,
        "memory_layout": "ML_BYTE",
        "datagroups": [
            {
                "did_hex": "0x3023",
                "name": "TC_MSA_GROUP",
                "functions": [
                    {
                        "index": 0,
                        "name": "TCM_MSA_MEMORY",
                        "start": 0,
                        "end": 0,
                        "mask": 0x01,
                        "mask_bin": "00000001",
                        "options": [
                            {"name": "nicht_aktiv", "value_hex": "00"},
                            {"name": "aktiv", "value_hex": "01"},
                        ],
                    },
                    {
                        "index": 1,
                        "name": "TC_MSA_EXTRA_BIT",
                        "start": 0,
                        "end": 0,
                        "mask": 0x02,
                        "mask_bin": "00000010",
                        "options": [
                            {"name": "nicht_aktiv", "value_hex": "00"},
                            {"name": "aktiv", "value_hex": "01"},
                        ],
                    },
                ],
            },
            {
                "did_hex": "0x3000",
                "name": "GENERAL_GROUP",
                "functions": [
                    {
                        "index": 0,
                        "name": "BYTE_FN_A",
                        "start": 5,
                        "end": 5,
                        "mask": 0x03,
                        "mask_bin": "00000011",
                    },
                    {
                        "index": 1,
                        "name": "BYTE_FN_B",
                        "start": 5,
                        "end": 5,
                        "mask": 0x06,
                        "mask_bin": "00000110",
                    },
                    {
                        "index": 2,
                        "name": "BYTE_FN_DISJOINT",
                        "start": 5,
                        "end": 5,
                        "mask": 0xF0,
                        "mask_bin": "11110000",
                    },
                    {
                        "index": 3,
                        "name": "MULTIBYTE_FN",
                        "start": 10,
                        "end": 11,
                        "mask": 0xFFFF,
                        "mask_bin": "1111111111111111",
                    },
                ],
            },
        ],
    }


def _seed_cheatsheet(cfg: BridgeConfig, *, filename: str, desc: str, patches: list[dict[str, Any]]) -> str:
    cat = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
    saved = cat.save_entry(
        caf_id=_TEST_CAF,
        description=desc,
        patches=patches,
        ecu_name="BDC_BODY",
        series="F048",
        author="Test",
        filename=filename,
    )
    return str(saved["cheat_id"])


def _make_server_with_fake_java(
    cfg: BridgeConfig,
    handler: Any,
) -> tuple[Any, list[tuple[str, dict[str, Any]]]]:
    calls: list[tuple[str, dict[str, Any]]] = []
    orch = ExecutionOrchestrator(cfg)

    def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kwargs: Any) -> dict[str, Any]:
        p = dict(params or {})
        calls.append((cmd, p))
        return handler(cmd, p)

    orch.esys_java.call = _fake_call  # type: ignore[method-assign]
    mcp = create_server(cfg, orchestrator=orch)
    return mcp, calls


# =============================================================================
# A05: Full cross-source FDL bit-conflict detection
# =============================================================================
class TestA05CrossSourceBitConflicts:
    def test_xml_preset_manual_conflict_rejects_preview_and_write_zero_files(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        caf_struct = _make_sample_caf_struct()
        mcp, calls = _make_server_with_fake_java(
            cfg,
            lambda cmd, _p: caf_struct if cmd == "inspect_caf" else {"ok": True, "applied_patches": []},
        )
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)

        # XML cheatsheet sets TCM_MSA_MEMORY (0x3023@0 bit 0) to 00, while preset 'start_stop_memory' sets TCM_MSA_MEMORY=aktiv (01)
        cid = _seed_cheatsheet(
            cfg,
            filename="a05.xml",
            desc="MSA Off",
            patches=[{"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00"}],
        )
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        for prev in (True, False):
            out_file = cfg.paths.exports_dir / f"should_not_exist_{prev}.ncd"
            res = json.loads(
                patch_fn(
                    caf_id=_TEST_CAF,
                    cheat_id=cid,
                    preset="start_stop_memory",
                    patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "11110000b", "value_hex": "01"}],
                    ncd_file_path=str(base_ncd),
                    out_ncd_file=str(out_file) if not prev else "",
                    preview_only=prev,
                )
            )
            assert res["ok"] is False
            assert res["error_code"] == "ERR_PATCH_CONFLICT"
            assert res.get("conflicts"), res
            c0 = res["conflicts"][0]
            assert "cheatsheet:" in c0["source_a"] and "preset:start_stop_memory" in c0["source_b"]
            assert not out_file.exists()

        # Also verify preset + manual conflict directly (no cheatsheet)
        res_pm = json.loads(
            patch_fn(
                caf_id=_TEST_CAF,
                preset="start_stop_memory",
                patches=[{"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00"}],
                ncd_file_path=str(base_ncd),
                preview_only=False,
            )
        )
        assert res_pm["ok"] is False and res_pm["error_code"] == "ERR_PATCH_CONFLICT"
        assert "preset:start_stop_memory" in res_pm["conflicts"][0]["source_a"]
        assert res_pm["conflicts"][0]["source_b"] == "manual[0]"

        # Java worker must NEVER have received patch_ncd or patch_fdl
        assert not any(c in ("patch_ncd", "patch_fdl") for c, _ in calls)
        assert list(cfg.paths.exports_dir.glob("*.ncd")) == []

    def test_partial_bitmask_overlap_and_reversed_order_conflict(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        mcp, calls = _make_server_with_fake_java(cfg, lambda _cmd, _p: {"ok": True, "applied_patches": []})
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        # 00000011b = 01 (bit1=0, bit0=1) vs 00000110b = 03 (bit2=1, bit1=1) -> bit 1 conflicts!
        p_a = {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}
        p_b = {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000110b", "value_hex": "03"}

        for ordered in ([p_a, p_b], [p_b, p_a]):
            res = json.loads(
                patch_fn(
                    caf_id=_TEST_CAF,
                    patches=ordered,
                    ncd_file_path=str(base_ncd),
                    preview_only=False,
                )
            )
            assert res["ok"] is False
            assert res["error_code"] == "ERR_PATCH_CONFLICT"
            ov = res["conflicts"][0]["overlapping_bytes"][0]
            assert ov["byte_offset"] == 5 and ov["overlap_mask"] == "0x02"

        assert not any(c in ("patch_ncd", "patch_fdl") for c, _ in calls)
        assert list(cfg.paths.exports_dir.glob("*.ncd")) == []

    def test_symbolic_vs_numeric_alias_conflict_both_orders(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        caf_struct = _make_sample_caf_struct()
        mcp, calls = _make_server_with_fake_java(
            cfg,
            lambda cmd, _p: caf_struct if cmd == "inspect_caf" else {"ok": True, "applied_patches": []},
        )
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        p_sym = {"did_hex": "0x3023", "function_name": "TCM_MSA_MEMORY", "option_name": "aktiv"}
        p_num = {"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "00"}

        for ordered in ([p_sym, p_num], [p_num, p_sym]):
            res = json.loads(
                patch_fn(caf_id=_TEST_CAF, patches=ordered, ncd_file_path=str(base_ncd), preview_only=True)
            )
            assert res["ok"] is False
            assert res["error_code"] == "ERR_PATCH_CONFLICT"
            assert res["conflicts"][0]["did_hex"].upper() == "0X3023"

        assert not any(c in ("patch_ncd", "patch_fdl") for c, _ in calls)

    def test_disjoint_bits_coexist_and_identical_duplicates_merge(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        caf_struct = _make_sample_caf_struct()
        sent_patches: list[list[dict[str, Any]]] = []

        def _handler(cmd: str, p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return caf_struct
            if cmd == "patch_ncd":
                sent_patches.append(list(p.get("patches") or []))
                return {"ok": True, "out_ncd_file": p.get("out_ncd_file"), "applied_patches": []}
            return {"ok": True}

        mcp, _ = _make_server_with_fake_java(cfg, _handler)
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        # Symbolic TCM_MSA_MEMORY=aktiv + identical numeric duplicate + disjoint bit 1 in the SAME byte 0x3023@0
        res = json.loads(
            patch_fn(
                caf_id=_TEST_CAF,
                patches=[
                    {"did_hex": "0x3023", "function_name": "TCM_MSA_MEMORY", "option_name": "aktiv"},
                    {"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"},
                    {"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000010b", "value_hex": "01"},
                ],
                ncd_file_path=str(base_ncd),
                preview_only=True,
            )
        )
        assert res["ok"] is True, res
        assert len(sent_patches) == 1
        # Duplicate merged: 3 input patches -> 2 distinct disjoint patches
        assert len(sent_patches[0]) == 2

    def test_multibyte_and_word_layout_conflict_vs_disjoint(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        word_caf = _make_sample_caf_struct(memory_layout="ML_WORD")
        mcp, calls = _make_server_with_fake_java(
            cfg,
            lambda cmd, p: word_caf if cmd == "inspect_caf" else {"ok": True, "out_ncd_file": p.get("out_ncd_file"), "applied_patches": []},
        )
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        # Disjoint high/low bytes in the same 16-bit word -> allowed
        ok_res = json.loads(
            patch_fn(
                caf_id=_TEST_CAF,
                patches=[
                    {"did_hex": "0x3000", "function_name": "WORD_LOW_FN", "option_name": "opt_a"},
                    {"did_hex": "0x3000", "function_name": "WORD_HIGH_FN", "option_name": "high_on"},
                ],
                ncd_file_path=str(base_ncd),
                preview_only=True,
            )
        )
        assert ok_res["ok"] is True, ok_res

        # Conflicting low bits in the same 16-bit word -> rejected
        calls.clear()
        bad_res = json.loads(
            patch_fn(
                caf_id=_TEST_CAF,
                patches=[
                    {"did_hex": "0x3000", "function_name": "WORD_LOW_FN", "option_name": "opt_a"},
                    {"did_hex": "0x3000", "start": 2, "end": 2, "mask": "0000000000001111b", "memory_layout": "ML_WORD", "value_hex": "02"},
                ],
                ncd_file_path=str(base_ncd),
                preview_only=False,
            )
        )
        assert bad_res["ok"] is False
        assert bad_res["error_code"] == "ERR_PATCH_CONFLICT"
        assert not any(c in ("patch_ncd", "patch_fdl") for c, _ in calls)

        # Multi-byte span overlap (bytes 10..11 vs byte 11) with different byte 11 value -> rejected
        bad_mb = json.loads(
            patch_fn(
                caf_id=_TEST_CAF,
                patches=[
                    {"did_hex": "0x3000", "start": 10, "end": 11, "mask": "1111111111111111b", "value_hex": "AABB"},
                    {"did_hex": "0x3000", "start": 11, "end": 11, "mask": "11111111b", "value_hex": "CC"},
                ],
                ncd_file_path=str(base_ncd),
                preview_only=True,
            )
        )
        assert bad_mb["ok"] is False and bad_mb["error_code"] == "ERR_PATCH_CONFLICT"


# =============================================================================
# A15: Never silently skip requested PSdZ XML validation
# =============================================================================
class TestA15PsdzValidationStrictResolution:
    def test_unknown_short_cafd_rejected_when_validate_with_psdz_true(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        cfg.paths.psdz_home = tmp_path / "psdz_root"
        (cfg.paths.psdzdata_dir / "swe" / "cafd").mkdir(parents=True)
        mcp = create_server(cfg)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id="DEADBEEF",
                cheatsheet_description="Should Not Save",
                cheatsheet_file="a15_unknown.xml",
                validate_with_psdz=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_CAFD_VALIDATION_UNRESOLVED"
        assert res["available_versions"] == []
        assert not (cfg.paths.cheatsheets_dir / "a15_unknown.xml").exists()

    def test_multiple_versions_rejected_with_candidates_surfaced(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        cfg.paths.psdz_home = tmp_path / "psdz_root"
        caf_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
        caf_dir.mkdir(parents=True)
        (caf_dir / "cafd_000017be.caf.062_010_112").write_bytes(b"v1")
        (caf_dir / "cafd_000017be.caf.085_010_028").write_bytes(b"v2")

        mcp = create_server(cfg)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="Ambiguous Short ID",
                cheatsheet_file="a15_multi.xml",
                validate_with_psdz=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_CAFD_VALIDATION_UNRESOLVED"
        assert res["reason"] == "ambiguous_multiple_versions"
        assert res["available_versions"] == [
            "cafd_000017be.caf.062_010_112",
            "cafd_000017be.caf.085_010_028",
        ]
        assert not (cfg.paths.cheatsheets_dir / "a15_multi.xml").exists()

    def test_single_version_resolves_and_validates_cleanly(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        cfg.paths.psdz_home = tmp_path / "psdz_root"
        caf_dir = cfg.paths.psdzdata_dir / "swe" / "cafd"
        caf_dir.mkdir(parents=True)
        (caf_dir / "cafd_000017be.caf.062_010_112").write_bytes(b"v1")

        mcp, _ = _make_server_with_fake_java(
            cfg, lambda cmd, _p: _make_sample_caf_struct() if cmd == "inspect_caf" else {"ok": True}
        )
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="Single Version Validated",
                cheatsheet_file="a15_single.xml",
                validate_with_psdz=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is True, res
        assert res["psdz_validated"] is True
        assert res["offline_draft"] is False
        assert res["validation_status"] == "psdz_validated"
        assert res["resolved_caf_id"] == "cafd_000017be.caf.062_010_112"

        # P1-08: Verify saved XML persists the FULL validated CAFD version, accepts A, rejects B
        xml_path = cfg.paths.cheatsheets_dir / "a15_single.xml"
        xml_text = xml_path.read_text(encoding="utf-8")
        assert 'id="000017BE.062_010_112"' in xml_text, xml_text
        assert res["entry"]["cafd_version"] == "062_010_112"

        # Install a second CAFD version B and verify cheat entry accepts A and rejects B
        (caf_dir / "cafd_000017be.caf.085_010_028").write_bytes(b"v2")
        fake_ncd = tmp_path / "base.ncd"
        fake_ncd.write_bytes(b"\x00" * 16)
        ok_a = json.loads(
            patch_fn(
                caf_id="cafd_000017be.caf.062_010_112",
                cheat_id=res["cheat_id"],
                ncd_file_path=str(fake_ncd),
                preview_only=True,
            )
        )
        assert ok_a["ok"] is True, ok_a
        rej_b = json.loads(
            patch_fn(
                caf_id="cafd_000017be.caf.085_010_028",
                cheat_id=res["cheat_id"],
                ncd_file_path=str(fake_ncd),
                preview_only=True,
            )
        )
        assert rej_b["ok"] is False and rej_b["error_code"] == "ERR_CAFD_MISMATCH", rej_b

        # P1-08: Repeat for UNDO and collision-retry (pre-existing [UNDO] entry)
        (caf_dir / "cafd_000017be.caf.085_010_028").unlink()
        mcp_u, _ = _make_server_with_fake_java(
            cfg,
            lambda cmd, p: (
                _make_sample_caf_struct()
                if cmd == "inspect_caf"
                else (
                    {
                        "ok": True,
                        "applied_patches": [
                            {
                                "did_hex": "0x3000",
                                "start": 5,
                                "end": 5,
                                "mask": "00000011b",
                                "before_hex": "00",
                                "after_hex": "01",
                            }
                        ],
                    }
                    if cmd == "patch_ncd"
                    else {"ok": True}
                )
            ),
        )
        patch_u = mcp_u._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res_u = json.loads(
            patch_u(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="Validated With Undo",
                cheatsheet_file="a15_undo.xml",
                validate_with_psdz=True,
                ncd_file_path=str(fake_ncd),
                generate_undo_cheatsheet=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res_u["ok"] is True and res_u["undo_generated"] is True, res_u
        assert res_u["entry"]["cafd_version"] == "062_010_112"
        assert res_u["undo_entry"]["cafd_version"] == "062_010_112"
        undo_xml = (cfg.paths.cheatsheets_dir / "a15_undo.xml").read_text(encoding="utf-8")
        assert 'id="000017BE.062_010_112"' in undo_xml

        # Collision retry: pre-seed [UNDO] entry with same version, save with generate_undo_cheatsheet=None
        res_col = json.loads(
            patch_u(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="Collision Primary",
                cheatsheet_file="a15_col.xml",
                validate_with_psdz=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res_col["ok"] is True
        # Seed colliding [UNDO] entry for "Retry Primary"
        _ = json.loads(
            patch_u(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="[UNDO] Retry Primary",
                cheatsheet_file="a15_col.xml",
                validate_with_psdz=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "00"}],
            )
        )
        res_retry = json.loads(
            patch_u(
                save_cheatsheet=True,
                caf_id="000017BE",
                cheatsheet_description="Retry Primary",
                cheatsheet_file="a15_col.xml",
                validate_with_psdz=True,
                ncd_file_path=str(fake_ncd),
                generate_undo_cheatsheet=None,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res_retry["ok"] is True and res_retry["entry"]["cafd_version"] == "062_010_112", res_retry
        assert 'id="000017BE.062_010_112"' in (cfg.paths.cheatsheets_dir / "a15_col.xml").read_text(encoding="utf-8")

    def test_explicit_offline_draft_succeeds_and_marks_unvalidated(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        cfg.paths.psdz_home = tmp_path / "psdz_root"
        (cfg.paths.psdzdata_dir / "swe" / "cafd").mkdir(parents=True)
        mcp = create_server(cfg)
        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn

        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id="DEADBEEF",
                cheatsheet_description="Offline Draft Entry",
                cheatsheet_file="a15_draft.xml",
                validate_with_psdz=False,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is True, res
        assert res["psdz_validated"] is False
        assert res["offline_draft"] is True
        assert res["validation_status"] == "offline_unvalidated_draft"
        assert (cfg.paths.cheatsheets_dir / "a15_draft.xml").exists()


# =============================================================================
# A16: Atomic primary + UNDO cheatsheet save with complete initial-value check
# =============================================================================
class TestA16AtomicPrimaryAndUndoSave:
    def test_explicit_undo_without_base_leaves_existing_xml_unchanged(
        self, cfg: BridgeConfig
    ) -> None:
        mcp, _ = _make_server_with_fake_java(
            cfg, lambda cmd, _p: _make_sample_caf_struct() if cmd == "inspect_caf" else {"ok": True}
        )
        _seed_cheatsheet(
            cfg,
            filename="a16.xml",
            desc="Existing Entry",
            patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "11110000b", "value_hex": "01"}],
        )
        xml_path = cfg.paths.cheatsheets_dir / "a16.xml"
        before_bytes = xml_path.read_bytes()

        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id=_TEST_CAF,
                cheatsheet_description="Needs Base",
                cheatsheet_file="a16.xml",
                generate_undo_cheatsheet=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_UNDO_GENERATION_FAILED"
        assert xml_path.read_bytes() == before_bytes

    def test_explicit_undo_missing_before_hex_leaves_xml_unchanged(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        def _handler(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return _make_sample_caf_struct()
            if cmd == "patch_ncd":
                # Patch 1 has before_hex, patch 2 is missing before_hex!
                return {
                    "ok": True,
                    "applied_patches": [
                        {"did_hex": "0x3000", "start": 5, "end": 5, "mask_bin": "00000011", "before_hex": "00", "after_hex": "01"},
                        {"did_hex": "0x3000", "start": 5, "end": 5, "mask_bin": "11110000", "before_hex": "", "after_hex": "02"},
                    ],
                }
            return {"ok": True}

        mcp, _ = _make_server_with_fake_java(cfg, _handler)
        _seed_cheatsheet(
            cfg,
            filename="a16_miss.xml",
            desc="Existing Entry",
            patches=[{"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"}],
        )
        xml_path = cfg.paths.cheatsheets_dir / "a16_miss.xml"
        before_bytes = xml_path.read_bytes()
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)

        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id=_TEST_CAF,
                cheatsheet_description="Two Patches Missing One Before",
                cheatsheet_file="a16_miss.xml",
                ncd_file_path=str(base_ncd),
                generate_undo_cheatsheet=True,
                patches=[
                    {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"},
                    {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "11110000b", "value_hex": "02"},
                ],
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_UNDO_GENERATION_FAILED"
        assert res.get("missing_undo_coordinates"), res
        assert xml_path.read_bytes() == before_bytes

    def test_explicit_undo_collision_leaves_existing_xml_unchanged(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        def _handler(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return _make_sample_caf_struct()
            if cmd == "patch_ncd":
                return {
                    "ok": True,
                    "applied_patches": [
                        {"did_hex": "0x3000", "start": 5, "end": 5, "mask_bin": "00000011", "before_hex": "00", "after_hex": "01"},
                    ],
                }
            return {"ok": True}

        mcp, _ = _make_server_with_fake_java(cfg, _handler)
        # Pre-seed ONLY the [UNDO] collision entry (not the primary!)
        _seed_cheatsheet(
            cfg,
            filename="a16_coll.xml",
            desc="[UNDO] Colliding Tweak",
            patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "00"}],
        )
        xml_path = cfg.paths.cheatsheets_dir / "a16_coll.xml"
        before_bytes = xml_path.read_bytes()
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)

        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id=_TEST_CAF,
                cheatsheet_description="Colliding Tweak",
                cheatsheet_file="a16_coll.xml",
                ncd_file_path=str(base_ncd),
                generate_undo_cheatsheet=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_ALREADY_EXISTS"
        # Existing XML MUST be 100% byte-identical (primary was NOT half-saved!)
        assert xml_path.read_bytes() == before_bytes

    def test_atomic_write_failure_leaves_existing_xml_unchanged(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _handler(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return _make_sample_caf_struct()
            if cmd == "patch_ncd":
                return {
                    "ok": True,
                    "applied_patches": [
                        {"did_hex": "0x3000", "start": 5, "end": 5, "mask_bin": "00000011", "before_hex": "00", "after_hex": "01"},
                    ],
                }
            return {"ok": True}

        mcp, _ = _make_server_with_fake_java(cfg, _handler)
        _seed_cheatsheet(
            cfg,
            filename="a16_fail.xml",
            desc="Original Stable Entry",
            patches=[{"did_hex": "0x3023", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"}],
        )
        xml_path = cfg.paths.cheatsheets_dir / "a16_fail.xml"
        before_bytes = xml_path.read_bytes()
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)

        def _boom(*_a: Any, **_kw: Any) -> None:
            raise OSError("Simulated disk full during atomic publish")

        monkeypatch.setattr(cs_validator, "atomic_write_text", _boom)

        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id=_TEST_CAF,
                cheatsheet_description="Should Roll Back",
                cheatsheet_file="a16_fail.xml",
                ncd_file_path=str(base_ncd),
                generate_undo_cheatsheet=True,
                patches=[{"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"}],
            )
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_WRITE_FAILED"
        assert xml_path.read_bytes() == before_bytes

    def test_valid_primary_and_undo_published_in_single_atomic_write(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _handler(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return _make_sample_caf_struct()
            if cmd == "patch_ncd":
                return {
                    "ok": True,
                    "applied_patches": [
                        {"did_hex": "0x3000", "start": 5, "end": 5, "mask_bin": "00000011", "before_hex": "00", "after_hex": "01"},
                        {"did_hex": "0x3000", "start": 5, "end": 5, "mask_bin": "11110000", "before_hex": "03", "after_hex": "02"},
                    ],
                }
            return {"ok": True}

        mcp, _ = _make_server_with_fake_java(cfg, _handler)
        base_ncd = tmp_path / "base.ncd"
        base_ncd.write_bytes(b"\x00" * 32)

        real_atomic_write = cs_validator.atomic_write_text
        write_calls = 0

        def _counting_write(*a: Any, **kw: Any) -> Any:
            nonlocal write_calls
            write_calls += 1
            return real_atomic_write(*a, **kw)

        monkeypatch.setattr(cs_validator, "atomic_write_text", _counting_write)

        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id=_TEST_CAF,
                cheatsheet_description="Atomic Pair Tweak",
                cheatsheet_file="a16_atomic.xml",
                ncd_file_path=str(base_ncd),
                generate_undo_cheatsheet=True,
                patches=[
                    {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "00000011b", "value_hex": "01"},
                    {"did_hex": "0x3000", "start": 5, "end": 5, "mask": "11110000b", "value_hex": "02"},
                ],
            )
        )
        assert res["ok"] is True, res
        assert write_calls == 1, f"Expected ONE atomic XML write for primary+UNDO, got {write_calls}"
        assert res["undo_generated"] is True
        assert res["partial"] is False
        assert res.get("undo_cheat_id")
        assert len(res["undo_entry"]["patches"]) == 2

    def test_auto_undo_marks_partial_when_before_hex_incomplete(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        def _handler(cmd: str, _p: dict[str, Any]) -> dict[str, Any]:
            if cmd == "inspect_caf":
                return _make_sample_caf_struct()
            if cmd == "diff_ncd":
                return {
                    "ok": True,
                    "diffs": [
                        {
                            "did_hex": "0x3000",
                            "start": 5,
                            "end": 5,
                            "mask_bin": "00000011",
                            "value_a_hex": "",  # missing before_hex in b_is_target mode!
                            "value_b_hex": "01",
                        }
                    ],
                }
            return {"ok": True}

        mcp, _ = _make_server_with_fake_java(cfg, _handler)
        before_ncd = tmp_path / "before.ncd"
        after_ncd = tmp_path / "after.ncd"
        before_ncd.write_bytes(b"\x00" * 16)
        after_ncd.write_bytes(b"\x01" * 16)

        patch_fn = mcp._tool_manager._tools["esys_fdl_patch_ncd"].fn
        res = json.loads(
            patch_fn(
                save_cheatsheet=True,
                caf_id=_TEST_CAF,
                source_before_ncd_path=str(before_ncd),
                ncd_file_path=str(after_ncd),
                cheatsheet_description="Auto Diff Missing Before",
                cheatsheet_file="a16_partial.xml",
                generate_undo_cheatsheet=None,
            )
        )
        assert res["ok"] is True, res
        assert res["partial"] is True
        assert res["undo_generated"] is False
        assert res["undo_status"] == "incomplete_missing_initial_values"
        assert res.get("undo_missing_coordinates")


# =============================================================================
# A17: Propagate & validate explicit vin in offline NCD generators
# =============================================================================
class TestA17VinPropagationAndValidation:
    def test_generate_ncd_forwards_matching_vin_and_rejects_mismatch(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        mcp, calls = _make_server_with_fake_java(
            cfg,
            lambda _cmd, p: {"ok": True, "out_ncd_file": p.get("out_ncd_file"), "ncds": []},
        )
        fa_p = _write_fa_xml(tmp_path / "fa.xml", vin=_VIN_A)
        inspect_fn = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn

        # Matching VIN forwarded to Java worker
        ok_res = json.loads(
            inspect_fn(mode="generate_ncd", caf_id=_TEST_CAF, fa_xml_path=str(fa_p), vin=_VIN_A.lower())
        )
        assert ok_res["ok"] is True, ok_res
        assert calls[-1][0] == "generate_ncd"
        assert calls[-1][1].get("vin") == _VIN_A

        # Conflicting VIN rejected fail-closed before calling Java worker
        calls.clear()
        bad_res = json.loads(
            inspect_fn(mode="generate_ncd", caf_id=_TEST_CAF, fa_xml_path=str(fa_p), vin=_VIN_B)
        )
        assert bad_res["ok"] is False
        assert bad_res["error_code"] == "ERR_VIN_MISMATCH"
        assert calls == []

        # No VIN still works without injecting empty vin
        no_vin_res = json.loads(
            inspect_fn(mode="generate_ncd", caf_id=_TEST_CAF, fa_xml_path=str(fa_p))
        )
        assert no_vin_res["ok"] is True
        assert "vin" not in calls[-1][1]

    def test_fwl_to_ncd_single_and_batch_vin_validation(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        mcp, calls = _make_server_with_fake_java(
            cfg,
            # The real worker confirms the CPS it wrote; without that proof the tool refuses an explicit VIN.
            lambda _cmd, p: {
                "ok": True, "out_ncd_file": p.get("out_ncd_file"), "ncds": [],
                "cps_verified": bool(p.get("vin")), "vin_bound": bool(p.get("vin")),
            },
        )
        fa_p = _write_fa_xml(tmp_path / "fa.xml", vin=_VIN_A)
        fwl_1 = tmp_path / "cafd_000017be.fwl"
        fwl_2 = tmp_path / "cafd_000017bc.fwl"
        fwl_1.write_text("fwl1", encoding="utf-8")
        fwl_2.write_text("fwl2", encoding="utf-8")
        inspect_fn = mcp._tool_manager._tools["esys_cafd_inspect_search"].fn

        # Single FWL + matching VIN forwarded
        ok_single = json.loads(
            inspect_fn(mode="fwl_to_ncd", fwl_paths=[str(fwl_1)], fa_xml_path=str(fa_p), vin=_VIN_A)
        )
        assert ok_single["ok"] is True, ok_single
        assert calls[-1][0] == "fwl_to_ncd"
        assert calls[-1][1].get("vin") == _VIN_A

        # Single FWL + conflicting VIN rejected
        calls.clear()
        bad_single = json.loads(
            inspect_fn(mode="fwl_to_ncd", fwl_paths=[str(fwl_1)], fa_xml_path=str(fa_p), vin=_VIN_B)
        )
        assert bad_single["ok"] is False
        assert bad_single["error_code"] == "ERR_VIN_MISMATCH"
        assert calls == []

        # Batch FWL + FA + conflicting VIN rejected
        bad_batch = json.loads(
            inspect_fn(
                mode="fwl_to_ncd",
                fwl_paths=[str(fwl_1), str(fwl_2)],
                fa_xml_path=str(fa_p),
                vin=_VIN_B,
                dry_run=True,
            )
        )
        assert bad_batch["ok"] is False
        assert bad_batch["error_code"] == "ERR_VIN_MISMATCH"

        # FWL without FA + explicit VIN rejected cleanly
        bad_no_fa = json.loads(
            inspect_fn(mode="fwl_to_ncd", fwl_paths=[str(fwl_1)], vin=_VIN_A)
        )
        assert bad_no_fa["ok"] is False
        assert bad_no_fa["error_code"] == "ERR_INVALID_INPUT"


# =============================================================================
# D09 (Python side): Preserve byte/semantic equality flags in coding diffs
# =============================================================================
class TestD09PreserveByteAndSemanticEqualityFlags:
    def test_esys_diff_compare_preserves_raw_bytes_equal_false_with_zero_diffs(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        mcp, _ = _make_server_with_fake_java(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "caf": _TEST_CAF,
                "coding_mode": "advanced_fdl",
                "diff_count": 0,
                "diffs": [],
                "comparison_evidence": True,
                "compared_functions": 1,
                "raw_bytes_equal": False,
                "matches_target": False,
                "raw_block_diffs": [{"did_hex": "0x3000", "len_a": 16, "len_b": 16}],
            },
        )
        ncd_a = tmp_path / "a.ncd"
        ncd_b = tmp_path / "b.ncd"
        ncd_a.write_bytes(b"\x00" * 16)
        ncd_b.write_bytes(b"\x01" * 16)

        diff_fn = mcp._tool_manager._tools["esys_diff_compare"].fn
        res = json.loads(
            diff_fn(
                mode="ncd_vs_ncd",
                caf_id=_TEST_CAF,
                ncd_file_a=str(ncd_a),
                ncd_file_b=str(ncd_b),
                did_filter="0x3000",
            )
        )
        assert res["ok"] is True
        assert res["raw_bytes_equal"] is False
        assert res["matches_target"] is False
        assert res["raw_block_diff_count"] == 1
        assert res["did_filter"] == "0x3000"
        assert res["semantic_equal"] is True

    def test_esys_coding_plan_diff_preserves_equality_flags_and_did_filter(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        fa_a = _write_fa_xml(tmp_path / "fa_a.xml", vin=_VIN_A)
        fa_b = _write_fa_xml(tmp_path / "fa_b.xml", vin=_VIN_A)

        # Case 1: advanced_fdl with 0 decoded diffs but raw_bytes_equal=False, matches_target=False
        mcp1, _ = _make_server_with_fake_java(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "caf": _TEST_CAF,
                "coding_mode": "advanced_fdl",
                "changed_function_count": 0,
                "diffs": [],
                "comparison_evidence": True,
                "compared_functions": 1,
                "raw_bytes_equal": False,
                "matches_target": False,
                "raw_block_diff_count": 2,
            },
        )
        res1 = json.loads(
            mcp1._tool_manager._tools["esys_coding_plan_diff"].fn(
                fa_xml_a=str(fa_a), caf_id=_TEST_CAF, fa_xml_b=str(fa_b)
            )
        )
        assert res1["ok"] is True
        assert res1["total_diffs"] == 0
        assert res1["raw_bytes_equal"] is False
        assert res1["matches_target"] is False
        assert res1["raw_block_diff_count"] == 2
        assert res1["semantic_equal"] is True

        # Case 2: filtered DID diff where difference is outside filter -> preserve both raw_bytes_equal=False AND matches_target=True + did_filter
        mcp2, _ = _make_server_with_fake_java(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "caf": _TEST_CAF,
                "coding_mode": "advanced_fdl",
                "changed_function_count": 0,
                "diffs": [],
                "raw_bytes_equal": False,
                "matches_target": True,
                "filter_matched": True,
            },
        )
        res2 = json.loads(
            mcp2._tool_manager._tools["esys_coding_plan_diff"].fn(
                fa_xml_a=str(fa_a), caf_id=_TEST_CAF, fa_xml_b=str(fa_b), did_filter="0x3000"
            )
        )
        assert res2["ok"] is True
        assert res2["raw_bytes_equal"] is False
        assert res2["matches_target"] is True
        assert res2["filter_matched"] is True
        assert res2["did_filter"] == "0x3000"

        # Case 3: Coding 1 diff_groups with a raw-only changed block (no decoded functions)
        mcp3, _ = _make_server_with_fake_java(
            cfg,
            lambda _cmd, _p: {
                "ok": True,
                "caf": _TEST_CAF,
                "diff_groups": [{"did_hex": "0x3000", "diff_functions": []}],
            },
        )
        res3 = json.loads(
            mcp3._tool_manager._tools["esys_coding_plan_diff"].fn(
                fa_xml_a=str(fa_a), caf_id=_TEST_CAF, fa_xml_b=str(fa_b)
            )
        )
        assert res3["ok"] is True
        assert res3["raw_block_diff_count"] == 1
        assert res3["raw_bytes_equal"] is False
        assert res3["matches_target"] is False

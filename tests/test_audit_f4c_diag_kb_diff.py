"""Offline regression tests for Wave 4C audit findings:
P1-27, P1-28, P1-30 (Python), P1-32 (CAFD), P1-42, P1-43, P1-44, P1-45 (Python), P1-46 (Python).
"""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.clients.ista_kb.parsers import build_dtc_lookup_variants, parse_fault_hex_query
from bmw_ai_bridge.diagnostics.scanner import EdiabasScanner, EcuScanEntry, ScanSummary
from bmw_ai_bridge.diagnostics.verdict import AuditVerdictBuilder
from bmw_ai_bridge.opencafdmap.dtc_index import OfflineDtcIndex
from bmw_ai_bridge.server_helpers.cafd_tool_helpers import (
    _export_cheatsheet_names_to_ocm,
    _paginate_coding_plan_diff,
)
from bmw_ai_bridge.server_helpers.prepurchase_helpers import (
    build_prepurchase_dtc_observations,
    evaluate_prepurchase_dtc_verdict,
    render_prepurchase_markdown,
)
from bmw_ai_bridge.tools.context import _annotate_diff_equality_metadata
from bmw_ai_bridge.tools.ista_kb_tools import (
    _collect_source_completeness,
    _lookup_prg_dtc_with_variants,
    _search_abl_modules_for_dtc,
    register_ista_kb_tools,
)


# ---------------------------------------------------------------------------
# Minimal MCP tool registrar harness for offline tool invocation
# ---------------------------------------------------------------------------

class _DummyMcp:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, **_kwargs: Any):
        def _dec(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn
        return _dec


class _DummyArbiter:
    def get_vehicle_context(self) -> dict[str, Any]:
        return {}

    def get_fresh_context(self, **_kwargs: Any) -> dict[str, Any]:
        return {}


class _DummySafety:
    def __init__(self, fail_audit: bool = False) -> None:
        self.fail_audit = fail_audit
        self.audit_calls: list[tuple[str, dict[str, Any]]] = []

    def write_audit(self, action: str, payload: dict[str, Any]) -> None:
        self.audit_calls.append((action, payload))
        if self.fail_audit:
            raise OSError("disk full on audit.jsonl")


class _DummyPaths:
    def __init__(self, tmp_path: Path) -> None:
        self.exports_dir = tmp_path / "exports"
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.opencafdmap_dir = tmp_path / "ocm"
        self.cheatsheets_dir = tmp_path / "cheatsheets"


class _DummyCfg:
    def __init__(self, tmp_path: Path) -> None:
        self.paths = _DummyPaths(tmp_path)


class _DummyCtx:
    def __init__(
        self,
        tmp_path: Path,
        *,
        ista_kb: Any = None,
        ista_net: Any = None,
        esys_java: Any = None,
        ocm_store: Any = None,
        safety: Any = None,
    ) -> None:
        self.cfg = _DummyCfg(tmp_path)
        self.orch = None
        self.arbiter = _DummyArbiter()
        self.safety = safety or _DummySafety()
        self.ista_kb = ista_kb
        self.ista_net = ista_net
        self.esys_cli = None
        self.esys_java = esys_java
        self.ocm_store = ocm_store

    def wrap_tool_errors(self, fn: Any) -> Any:
        return fn

    def _bounded(self, payload: Any, *, prefix: str = "out") -> str:
        return json.dumps(payload)

    _bounded_ro = _bounded

    def _normalize_versioned_caf_id(self, c: str) -> str:
        return c

    def _resolve_short_caf_id(self, c: str) -> tuple[str, dict[str, Any]]:
        return c, {}

    def _get_ocm_caf_struct(self, *_args: Any, **_kwargs: Any) -> Any:
        return None


# ===========================================================================
# P1-27: semantic_equal requires real function comparison
# ===========================================================================

class TestP127SemanticEqual:
    def test_no_comparison_evidence_sets_semantic_equal_none(self) -> None:
        res: dict[str, Any] = {
            "ok": True,
            "comparison_evidence": False,
            "compared_blocks": 0,
            "compared_functions": 0,
            "diff_count": 0,
            "raw_bytes_equal": False,
        }
        _annotate_diff_equality_metadata(res)
        assert res["semantic_equal"] is None
        assert res["semantic_equal_reason"] == "no_comparison_evidence"
        assert res["raw_bytes_equal"] is False
        assert res["matches_target"] is False

    def test_unmapped_dids_only_sets_semantic_equal_none(self) -> None:
        res: dict[str, Any] = {
            "ok": True,
            "comparison_evidence": True,
            "compared_blocks": 2,
            "compared_functions": 0,
            "changed_function_count": 0,
            "raw_block_diff_count": 1,
            "raw_bytes_equal": False,
        }
        _annotate_diff_equality_metadata(res)
        assert res["semantic_equal"] is None
        assert res["semantic_equal_reason"] == "no_compared_functions"
        assert res["raw_bytes_equal"] is False
        assert res["matches_target"] is False

    def test_identical_advanced_buffers_without_decoder_sets_semantic_equal_none(self) -> None:
        res: dict[str, Any] = {
            "ok": True,
            "coding_mode": "advanced",
            "raw_bytes_fallback": True,
            "comparison_evidence": True,
            "compared_blocks": 1,
            "compared_functions": 0,
            "diff_count": 0,
            "raw_bytes_equal": True,
            "matches_target": True,
        }
        _annotate_diff_equality_metadata(res)
        assert res["semantic_equal"] is None
        assert res["semantic_equal_reason"] == "raw_bytes_only_no_function_decoder"
        assert res["raw_bytes_equal"] is True
        assert res["matches_target"] is True

    def test_real_compared_functions_sets_semantic_equal_bool(self) -> None:
        res_eq: dict[str, Any] = {
            "ok": True,
            "comparison_evidence": True,
            "compared_blocks": 3,
            "compared_functions": 12,
            "functional_diffs_count": 0,
            "raw_bytes_equal": True,
        }
        _annotate_diff_equality_metadata(res_eq)
        assert res_eq["semantic_equal"] is True
        assert "semantic_equal_reason" not in res_eq

        res_neq: dict[str, Any] = {
            "ok": True,
            "comparison_evidence": True,
            "compared_blocks": 3,
            "compared_functions": 12,
            "functional_diffs_count": 2,
            "raw_bytes_equal": False,
        }
        _annotate_diff_equality_metadata(res_neq)
        assert res_neq["semantic_equal"] is False

    def test_unmatched_did_filter_sets_semantic_equal_none(self) -> None:
        res: dict[str, Any] = {
            "ok": False,
            "filter_matched": False,
            "comparison_evidence": False,
            "compared_blocks": 0,
            "compared_functions": 0,
        }
        _annotate_diff_equality_metadata(res, did_filter="0x3000")
        assert res["semantic_equal"] is None
        assert res["semantic_equal_reason"] == "did_filter_unmatched"
        assert res["did_filter"] == "0x3000"


# ===========================================================================
# P1-28: Raw-only unmapped DID in FA paginated diff
# ===========================================================================

class TestP128RawOnlyPagination:
    def test_single_unmapped_did_preserved_without_double_count(self) -> None:
        res: dict[str, Any] = {
            "ok": True,
            "comparison_evidence": True,
            "compared_blocks": 1,
            "compared_functions": 0,
            "changed_function_count": 0,
            "raw_block_diff_count": 1,
            "raw_bytes_equal": False,
            "diff_groups": [
                {
                    "did_hex": "0x9999",
                    "group_name": None,
                    "raw_only": True,
                    "unmapped_block": True,
                    "len_a": 4,
                    "len_b": 4,
                    "hex_a": "01020304",
                    "hex_b": "01020305",
                    "diff_function_count": 0,
                    "diff_functions": [],
                }
            ],
        }
        raw_hint = _paginate_coding_plan_diff(res, offset=0, limit=10)
        _annotate_diff_equality_metadata(res, raw_block_count_hint=raw_hint)
        assert res["total_diffs"] == 1
        assert res["returned_diffs"] == 1
        assert res["raw_block_diff_count"] == 1
        assert res["diff_groups"][0]["did_hex"] == "0x9999"
        assert res["diff_groups"][0]["raw_only"] is True
        assert res["semantic_equal"] is None

    def test_known_plus_unmapped_did_paginated_limit_1_matches_full_report(self) -> None:
        base_groups = [
            {
                "did_hex": "0x3000",
                "group_name": "3000_TEST",
                "len_a": 2,
                "len_b": 2,
                "diff_function_count": 1,
                "diff_functions": [{"function_name": "FN_A", "value_a_hex": "00", "value_b_hex": "01"}],
            },
            {
                "did_hex": "0x9999",
                "group_name": None,
                "raw_only": True,
                "unmapped_block": True,
                "len_a": 2,
                "len_b": 2,
                "hex_a": "AA00",
                "hex_b": "AA01",
                "diff_function_count": 0,
                "diff_functions": [],
            },
        ]
        page0 = {"ok": True, "diff_groups": [dict(g) for g in base_groups]}
        page1 = {"ok": True, "diff_groups": [dict(g) for g in base_groups]}
        _paginate_coding_plan_diff(page0, offset=0, limit=1)
        _paginate_coding_plan_diff(page1, offset=1, limit=1)

        assert page0["total_diffs"] == 2
        assert page0["returned_diffs"] == 1
        assert page0["truncated"] is True
        assert page0["diff_groups"][0]["did_hex"] == "0x3000"

        assert page1["total_diffs"] == 2
        assert page1["returned_diffs"] == 1
        assert page1["truncated"] is False
        assert page1["diff_groups"][0]["did_hex"] == "0x9999"
        assert page1["diff_groups"][0]["raw_only"] is True
        assert page0["returned_diffs"] + page1["returned_diffs"] == 2


# ===========================================================================
# P1-30: ABL test-plan search (variants, token boundaries, >50 spurious, truncation)
# ===========================================================================

class TestP130AblTestPlanSearch:
    def test_variants_boundaries_spurious_50_and_truncation(self) -> None:
        from bmw_ai_bridge.clients.ista_kb import _assess_model_validity

        # 55 spurious hits containing 4530 as a prefix of a longer code, plus genuine ABL_4530_REAL
        spurious = [f"ABL_4530{i:02d}_FAKE" for i in range(55)]
        all_abls = spurious + ["ABL_4530_REAL", "ABL_004530_EXACT", "ABL_14530_NOISE"]

        class _FakeNet:
            def __init__(self, truncate: bool = False) -> None:
                self.truncate = truncate

            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                assert cmd == "abl_catalog"
                q = str(params.get("query") or "").upper()
                lim = int(params.get("limit") or 50)
                matched = [a for a in all_abls if q in a.upper()]
                return {
                    "ok": True,
                    "matches": matched[:lim],
                    "matched_count": len(matched),
                    "truncated": self.truncate or (len(matched) > lim),
                }

        err, orig, _dec, variants = build_dtc_lookup_variants("004530")
        assert err is None
        res = _search_abl_modules_for_dtc(
            _FakeNet(truncate=False),
            orig,
            variants,
            eff_model="",
            assess_model_fn=_assess_model_validity,
            max_results=5,
        )
        assert res["ok"] is True
        assert "ABL_004530_EXACT" in res["matches"]
        assert "ABL_4530_REAL" in res["matches"]
        # Exact width prioritized first
        assert res["matches"][0] == "ABL_004530_EXACT"
        # Spurious longer codes rejected by token boundary
        assert not any("FAKE" in m or "14530" in m for m in res["matches"])
        assert res["truncated"] is False

        # Truncated worker response propagates partial=True + warning
        res_trunc = _search_abl_modules_for_dtc(
            _FakeNet(truncate=True),
            orig,
            variants,
            eff_model="",
            assess_model_fn=_assess_model_validity,
            max_results=5,
        )
        assert res_trunc["truncated"] is True
        assert res_trunc["partial"] is True
        assert any("truncated" in w.lower() for w in res_trunc["warnings"])


# ===========================================================================
# P1-32: CAFD XML/NCD post-publish export/audit error preserves write result
# ===========================================================================

class TestP132CafdPostPublishErrors:
    def test_ocm_export_oserror_preserves_saved_cheatsheet(self) -> None:
        class _BrokenOcm:
            def save_custom_names(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
                raise OSError("permission denied writing my_names.tsv")

        saved: dict[str, Any] = {"ok": True, "cheat_id": "cs_001", "file": "my_cheats.xml"}
        _export_cheatsheet_names_to_ocm(
            _BrokenOcm(),
            eff_psdz_caf="cafd_000017be.caf.052_010_211",
            caf_id="cafd_000017be.caf.052_010_211",
            eff_save_patches=[{"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "function_name": "AUTO_START_STOP"}],
            orig_opt_names=[""],
            caf_struct_for_ocm=None,
            cheatsheet_file="my_cheats.xml",
            cheatsheet_description="Test",
            ocm_name_comment="",
            ocm_name_verified=False,
            saved=saved,
        )
        assert saved["ok"] is True
        assert saved["cheat_id"] == "cs_001"
        assert saved["partial"] is True
        assert "permission denied" in saved["export_error"]
        assert any("OpenCAFDMap name export failed" in w for w in saved["warnings"])

    def test_patch_ncd_audit_oserror_preserves_written_ncd_without_retry(self, tmp_path: Path) -> None:
        from bmw_ai_bridge.tools.esys_cafd_tools import register_esys_cafd_tools

        call_counts = {"patch_ncd": 0}

        class _FakeEsysJava:
            def call(self, cmd: str, params: dict[str, Any], timeout_s: float = 60.0) -> dict[str, Any]:
                if cmd == "patch_ncd":
                    call_counts["patch_ncd"] += 1
                    out_f = Path(params["out_ncd_file"])
                    out_f.write_bytes(b"\x01\x02\x03")
                    return {"ok": True, "out_ncd_file": str(out_f), "applied_patches": []}
                return {"ok": False, "error": "not mocked"}

        class _NoOcm:
            available = False

        mcp = _DummyMcp()
        ctx = _DummyCtx(
            tmp_path,
            esys_java=_FakeEsysJava(),
            ocm_store=_NoOcm(),
            safety=_DummySafety(fail_audit=True),
        )
        ctx.cs_catalog = None
        ctx.resolve_short_caf_id = lambda c: (c, {})
        register_esys_cafd_tools(mcp, ctx)

        src_ncd = tmp_path / "baseline.ncd"
        src_ncd.write_bytes(b"\x00\x01\x02")
        raw = mcp.tools["esys_fdl_patch_ncd"](
            caf_id="cafd_000017be.caf.052_010_211",
            ncd_file_path=str(src_ncd),
            patches=[{"did_hex": "0x3000", "start": 0, "end": 0, "mask": "00000001b", "value_hex": "01"}],
            mode="coding1",
        )
        parsed = json.loads(raw)
        assert parsed["ok"] is True
        assert parsed["out_ncd_file"]
        assert parsed["partial"] is True
        assert "disk full" in parsed["audit_error"]
        assert call_counts["patch_ncd"] == 1


# ===========================================================================
# P1-42: ECU alias merge in DTC scanner
# ===========================================================================

class TestP142EcuAliasMerge:
    def test_alias_fail_then_partial_then_complete_preserves_codes_and_history(self) -> None:
        ident_payload = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY"}, {"VARIANTE": "MEVD172G", "ID_SG_ADR": 0x12}],
        }
        fs_responses = {
            "g_motor": {"ok": False, "error_text": "IFH-0003: datatransmission disturbed"},
            "g_dme": {
                "ok": True,
                "unread_fields_count": 1,
                "sets": [
                    {"JOB_STATUS": "OKAY"},
                    {"F_ORT_NR": "0x2AAF", "F_ORT_TEXT": "Fuel pump plausibility"},
                ],
            },
            "g_dme2": {
                "ok": True,
                "sets": [
                    {"JOB_STATUS": "OKAY"},
                    {"F_ORT_NR": "0x2AAF", "F_ORT_TEXT": "Fuel pump plausibility"},
                    {"F_ORT_NR": "0x140010", "F_ORT_TEXT": "Combustion misfire"},
                ],
            },
        }

        class _FakeNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                job = params.get("job")
                sgbd = params.get("sgbd")
                if job == "IDENT":
                    return ident_payload
                if job == "FS_LESEN":
                    return fs_responses[sgbd]
                return {"ok": True}

        scanner = EdiabasScanner(ista_net=_FakeNet(), ista_kb=None)

        # Stage 1: Alias 1 fails, Alias 2 partial with 1 code -> 1 ECU, 1 visible code, incomplete read
        s1 = scanner.scan_ecus(
            ["g_motor", "g_dme"],
            interface="ENET",
            remote_host="127.0.0.1",
            init_first=False,
            run_ident=True,
            read_dtcs=True,
            decode_prg_dtcs=False,
            decode_kb_dtcs=False,
        )
        assert len(s1.ecus) == 1
        assert s1.responding_ecus == 1
        assert s1.dtc_reads_ok == 0
        assert s1.dtc_reads_failed == 1
        assert s1.ecus[0].dtc_read_ok is False
        assert [f["fault_hex"] for f in s1.ecus[0].faults] == ["2AAF"]
        assert [f["fault_hex"] for f in s1.faults_summary] == ["2AAF"]
        assert [o["status"] for o in s1.ecus[0].extra["dtc_observations"]] == ["failed", "partial"]

        # Stage 2: Add third alias with complete read -> still 1 ECU, resolved state, no duplicates, 3 observations
        s2 = scanner.scan_ecus(
            ["g_motor", "g_dme", "g_dme2"],
            interface="ENET",
            remote_host="127.0.0.1",
            init_first=False,
            run_ident=True,
            read_dtcs=True,
            decode_prg_dtcs=False,
            decode_kb_dtcs=False,
        )
        assert len(s2.ecus) == 1
        assert s2.responding_ecus == 1
        assert s2.dtc_reads_ok == 1
        assert s2.dtc_reads_failed == 0
        assert s2.ecus[0].dtc_read_ok is True
        assert [f["fault_hex"] for f in s2.ecus[0].faults] == ["2AAF", "140010"]
        assert [f["fault_hex"] for f in s2.faults_summary] == ["2AAF", "140010"]
        assert [o["status"] for o in s2.ecus[0].extra["dtc_observations"]] == ["failed", "partial", "complete"]


# ===========================================================================
# P1-43: No cross-ECU DTC description misattribution
# ===========================================================================

class TestP143CrossEcuDtcDescription:
    def _build_dtc_index(self, tmp_path: Path, rows: list[str]) -> OfflineDtcIndex:
        data_dir = tmp_path / "data"
        dtc_dir = data_dir / "dtc"
        dtc_dir.mkdir(parents=True, exist_ok=True)
        with gzip.open(dtc_dir / "modules.tsv.gz", "wt", encoding="utf-8") as fh:
            fh.write("addr\ttitle\n12\tDME | DME\n40\tCAS | CAS\n")
        with gzip.open(dtc_dir / "faults.tsv.gz", "wt", encoding="utf-8") as fh:
            fh.write("addr\tcode\tdesc\n")
            for r in rows:
                fh.write(r + "\n")
        return OfflineDtcIndex(data_dir)

    def _run_single_ecu_scan(
        self,
        ocm_index: OfflineDtcIndex,
        *,
        ecu_addr: int | None,
        ecu_text: str = "",
    ) -> dict[str, Any]:
        ident_set: dict[str, Any] = {"VARIANTE": "MEVD172G"}
        if ecu_addr is not None:
            ident_set["ID_SG_ADR"] = ecu_addr

        class _FakeNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                if params.get("job") == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, ident_set]}
                return {
                    "ok": True,
                    "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x2AAF", "F_ORT_TEXT": ecu_text}],
                }

        class _StoreWrap:
            available = True

            def lookup_dtc(self, code: str, ecu_addr: str = "", limit: int = 10) -> dict[str, Any]:
                return ocm_index.lookup_dtc(code, ecu_addr=ecu_addr, limit=limit)

        scanner = EdiabasScanner(ista_net=_FakeNet(), ista_kb=None)
        scanner._get_ocm_store = lambda: _StoreWrap()  # type: ignore[method-assign]
        summary = scanner.scan_ecus(
            ["g_motor"],
            interface="ENET",
            remote_host="127.0.0.1",
            init_first=False,
            run_ident=True,
            read_dtcs=True,
            decode_prg_dtcs=True,
            decode_kb_dtcs=False,
        )
        return summary.faults_summary[0]

    def test_cross_ecu_only_stored_as_suggestion_not_description(self, tmp_path: Path) -> None:
        idx = self._build_dtc_index(tmp_path, ["40\t2AAF\tCAS key transponder error"])
        fault = self._run_single_ecu_scan(idx, ecu_addr=0x12)
        assert not fault.get("description")
        assert len(fault.get("description_suggestions") or []) == 1
        assert fault["description_suggestions"][0]["ecu_addr"] == "0x40"
        assert fault["description_suggestions"][0]["source"] == "opencafdmap_dtc"
        assert fault["description_suggestions"][0]["ecu_match"] is False

    def test_two_ecus_same_code_picks_exact_ecu_only(self, tmp_path: Path) -> None:
        idx = self._build_dtc_index(
            tmp_path,
            [
                "40\t2AAF\tCAS wrong description",
                "12\t2AAF\tDME fuel pump plausibility",
            ],
        )
        fault = self._run_single_ecu_scan(idx, ecu_addr=0x12)
        assert fault["description"] == "DME fuel pump plausibility"

    def test_unknown_ecu_address_marks_uncertain_and_uses_suggestions(self, tmp_path: Path) -> None:
        idx = self._build_dtc_index(tmp_path, ["12\t2AAF\tDME fuel pump plausibility"])
        fault = self._run_single_ecu_scan(idx, ecu_addr=None)
        assert not fault.get("description")
        assert fault.get("description_uncertain") is True
        assert len(fault.get("description_suggestions") or []) == 1

    def test_existing_local_ecu_text_not_overwritten(self, tmp_path: Path) -> None:
        idx = self._build_dtc_index(tmp_path, ["12\t2AAF\tOpenCAFDMap override text"])
        fault = self._run_single_ecu_scan(idx, ecu_addr=0x12, ecu_text="Direct ECU fault text")
        assert fault["ecu_text"] == "Direct ECU fault text"
        assert not fault.get("description")


# ===========================================================================
# P1-44: Pre-purchase report DTC count consistency
# ===========================================================================

class TestP144PrePurchaseDtcConsistency:
    def test_full_partial_missing_ecus_consistent_across_json_warnings_and_markdown(self) -> None:
        scan = ScanSummary(
            ok=True,
            init_ok=True,
            init_result=None,
            probed_ecus=3,
            responding_ecus=3,
            dtc_reads_ok=1,
            dtc_reads_failed=2,
            dtc_failed_ecus=["fem_20", "dsc_25"],
            dtc_scan_complete=False,
            coverage_ratio=1.0,
            scan_status="partial",
            partial_scan=True,
            discovered_ecus={"g_motor": "mevd172g", "g_cas": "fem_20", "g_dsc": "dsc_25"},
            ecus=[
                EcuScanEntry(
                    group="g_motor",
                    sgbd="mevd172g",
                    responding=True,
                    dtc_read_ok=True,
                    faults=[{"fault_hex": "2AAF"}],
                    extra={"eff_prg": "mevd172g"},
                ),
                EcuScanEntry(
                    group="g_cas",
                    sgbd="fem_20",
                    responding=True,
                    dtc_read_ok=False,
                    dtc_read_error="partial_worker_read_loss",
                    faults=[{"fault_hex": "8041B6"}],
                    extra={"eff_prg": "fem_20"},
                ),
                EcuScanEntry(
                    group="g_dsc",
                    sgbd="dsc_25",
                    responding=True,
                    dtc_read_ok=False,
                    dtc_read_error="IFH-0009: no response",
                    faults=[],
                    extra={"eff_prg": "dsc_25"},
                ),
            ],
            faults_summary=[{"fault_hex": "2AAF"}, {"fault_hex": "8041B6"}],
            warnings=[],
            budget_exceeded=False,
            elapsed_s=0.5,
        )

        bundle = build_prepurchase_dtc_observations(scan, airbag_grp="g_airbag")
        summary = bundle["dtc_summary"]
        assert summary["observed_total"] == 2
        assert summary["exact_total"] is None
        assert summary["is_lower_bound"] is True
        assert summary["display_total"] == ">= 2"
        assert summary["partial_ecus"] == ["g_cas(fem_20)"]
        assert summary["missing_ecus"] == ["g_dsc(dsc_25)"]

        vb = AuditVerdictBuilder()
        vb.unavailable("dtc_read_complete", "Incomplete FS_LESEN on 2 ECUs")
        evaluate_prepurchase_dtc_verdict(
            vb,
            dtc_summary=summary,
            dtc_codes_by_ecu=bundle["dtc_codes_by_ecu"],
            dtc_counts_by_ecu=bundle["dtc_counts_by_ecu"],
            audit_ok=True,
            dtc_reads_ok=1,
            dtc_reads_failed=2,
            budget_exceeded=False,
        )
        verdict = vb.build(vehicle_responded=True)
        # Positive verdict blocked on gaps!
        assert verdict["verdict"] != "PASS"
        assert any(">= 2" in w for w in verdict["warnings"])

        audit_doc: dict[str, Any] = {
            "verdict": verdict["verdict"],
            "created_utc": "2026-12-27T00:00:00Z",
            "vin_verified": True,
            "scan_status": "partial",
            "responding_ecus": 3,
            "probed_ecus": 3,
            "coverage_ratio": 1.0,
            "odometer_sources": {},
            "operating_hours": None,
            "implied_avg_speed_kmh": None,
            "ecu_vins": {},
            "red_flags": verdict["red_flags"],
            "warnings": verdict["warnings"],
            "dtc_summary": summary,
            "dtc_observations_by_ecu": bundle["observations"],
            "dtc_counts_by_ecu": bundle["dtc_counts_by_ecu"],
        }
        md = render_prepurchase_markdown(audit_doc, "WBA12345678901234")
        assert ">= 2" in md
        assert "`g_motor(mevd172g)`: 1" in md
        assert "`g_cas(fem_20)`: >= 1 (partial read)" in md
        assert "`g_dsc(dsc_25)`: N/A (read failed)" in md


# ===========================================================================
# P1-45 & P1-46: Partial DTC lookup completeness & leading-zero / width variants
# ===========================================================================

class TestP145AndP146FaultLookupAndTestPlan:
    def test_p145_partial_kb_and_prg_read_errors_propagate_in_both_tools(self, tmp_path: Path) -> None:
        class _PartialKb:
            def lookup_fault_in_kb(self, fault_hex: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
                return {
                    "ok": True,
                    "partial": True,
                    "model_filter": model_filter,
                    "effective_model_filter": "",
                    "model_filter_relaxed": True,
                    "warnings": ["XML DB OTHER unavailable; partial results only"],
                    "fault_hex": fault_hex,
                    "fault_decimal": str(int(fault_hex, 16)),
                    "count": 1,
                    "results": [{"doc_id": "FEB_1", "title": "Fuel pump"}],
                }

        class _PrgWithReadErrorsNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                if cmd == "ediabas_lookup_dtc":
                    return {
                        "ok": True,
                        "searched_all": False,
                        "read_errors": 1,
                        "variants_searched": True,
                        "count": 1,
                        "hits": [{"sgbd": "MEVD172G", "fields": ["0x2AAF", "Fuel pump"]}],
                    }
                if cmd == "abl_catalog":
                    return {"ok": True, "matches": ["ABL_2AAF_CHECK"], "truncated": False, "variants_searched": True}
                return {"ok": False}

        class _NoOcm:
            available = False
            dtc_index_available = False

        mcp = _DummyMcp()
        ctx = _DummyCtx(tmp_path, ista_kb=_PartialKb(), ista_net=_PrgWithReadErrorsNet(), ocm_store=_NoOcm())
        register_ista_kb_tools(mcp, ctx)

        fl = json.loads(mcp.tools["ista_fault_lookup"](fault_hex="2AAF", model_filter="F48", search_all_prgs=True))
        assert fl["ok"] is True
        assert fl["partial"] is True
        assert fl["model_filter_relaxed"] is True
        assert fl["prg_searched_all"] is False
        assert fl["prg_read_errors"] == 1
        assert fl["ista_kb_count"] == 1
        assert fl["prg_hit_count"] == 1
        assert any("unreadable .prg" in w for w in fl["warnings"])

        tp = json.loads(mcp.tools["ista_calculate_test_plan"](fault_codes_hex=["2AAF"], model_filter="F48"))
        assert tp["ok"] is True
        assert tp["partial"] is True
        assert tp["model_filter_relaxed"] is True
        assert tp["test_plan"][0]["partial"] is True
        assert tp["test_plan"][0]["source_status"]["ista_kb"]["partial"] is True
        assert tp["test_plan"][0]["source_status"]["ediabas_prg"]["read_errors"] == 1
        assert len(tp["test_plan"][0]["prg_factory_hits"]) == 1

    def test_p146_leading_zero_variants_and_single_digit_consistent(self, tmp_path: Path) -> None:
        # Synthetic PRG table has standalone 0x2AAF and 0x000A
        prg_records = {
            "2AAF": [{"sgbd": "MEVD172G", "fields": ["0x2AAF", "Fuel pump plausibility"]}],
            "000A": [{"sgbd": "D_MOTOR", "fields": ["0x000A", "Single digit fault"]}],
        }

        class _SyntheticPrgNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                if cmd == "ediabas_lookup_dtc":
                    code = str(params.get("fault_hex") or "").upper()
                    # Simulate legacy worker rejecting 1-digit or only matching 4/6/8-digit exact key
                    if len(code) < 2:
                        return {"ok": False, "error": "Invalid hex DTC code (expected 2-8 hex chars)"}
                    hits = prg_records.get(code, [])
                    return {"ok": True, "hits": hits, "count": len(hits), "searched_all": False}
                if cmd == "abl_catalog":
                    q = str(params.get("query") or "").upper()
                    matches = ["ABL_2AAF_TEST"] if q == "2AAF" else (["ABL_000A_TEST"] if q == "000A" else [])
                    return {"ok": True, "matches": matches, "truncated": False}
                return {"ok": False}

        class _OkKb:
            def lookup_fault_in_kb(self, fault_hex: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
                return {"ok": True, "fault_hex": fault_hex, "fault_decimal": str(int(fault_hex, 16)), "count": 0, "results": []}

        class _NoOcm:
            available = False
            dtc_index_available = False

        mcp = _DummyMcp()
        ctx = _DummyCtx(tmp_path, ista_kb=_OkKb(), ista_net=_SyntheticPrgNet(), ocm_store=_NoOcm())
        register_ista_kb_tools(mcp, ctx)

        for width_variant in ("2AAF", "02AAF", "002AAF", "00002AAF"):
            fl = json.loads(mcp.tools["ista_fault_lookup"](fault_hex=width_variant))
            assert fl["ok"] is True
            assert fl["fault_hex"] == width_variant
            assert fl["prg_hit_count"] == 1
            assert fl["prg_factory_hits"][0]["sgbd"] == "MEVD172G"

            tp = json.loads(mcp.tools["ista_calculate_test_plan"](fault_codes_hex=[width_variant]))
            assert tp["ok"] is True
            assert tp["test_plan"][0]["fault_hex"] == width_variant
            assert len(tp["test_plan"][0]["prg_factory_hits"]) == 1
            assert "ABL_2AAF_TEST" in tp["test_plan"][0]["matching_abls"]

        # 1-digit hex DTC accepted consistently across parsers, fault lookup, and test plan
        err, orig, dec_s, variants = build_dtc_lookup_variants("A")
        assert err is None
        assert orig == "A"
        assert dec_s == "10"
        assert "000A" in variants

        fl_1 = json.loads(mcp.tools["ista_fault_lookup"](fault_hex="A"))
        assert fl_1["ok"] is True
        assert fl_1["fault_hex"] == "A"
        assert fl_1["prg_hit_count"] == 1

        tp_1 = json.loads(mcp.tools["ista_calculate_test_plan"](fault_codes_hex=["A"]))
        assert tp_1["ok"] is True
        assert tp_1["test_plan"][0]["fault_hex"] == "A"
        assert len(tp_1["test_plan"][0]["prg_factory_hits"]) == 1

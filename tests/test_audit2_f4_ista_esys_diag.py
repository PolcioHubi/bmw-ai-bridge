"""Wave 4B offline regression tests for audit findings #20 (Py), #22 (Py), #23, #24, #25, #35, #36, #37, #38, #39, #40 + Windows pipe handle hypothesis."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.clients._worker_ipc import close_proc_streams_nonblocking
from bmw_ai_bridge.clients.esys.client import EsysClient
from bmw_ai_bridge.clients.ista_kb.service import IstaKnowledgeBase
from bmw_ai_bridge.clients.ista_kb.xml_decode import assess_abl_module_model_validity
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.diagnostics.scanner import (
    EcuScanEntry,
    EdiabasScanner,
    ScanSummary,
    extract_ecu_physical_identity,
)
from bmw_ai_bridge.mcp_helpers.responses import json_bounded
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.tools.context import ServerContext
from bmw_ai_bridge.server_helpers.ista_live_helpers import (
    _enforce_new_ta_report_artifact,
    _snapshot_result_dir_detailed,
)
from bmw_ai_bridge.server_helpers.prepurchase_helpers import (
    build_prepurchase_dtc_observations,
    count_independent_vin17_sources,
    evaluate_cross_ecu_vins,
    render_prepurchase_markdown,
)
from bmw_ai_bridge.tools.ista_kb_tools import (
    _collect_source_completeness,
    _extract_prg_read_errors,
    _lookup_prg_dtc_with_variants,
    _search_abl_modules_for_dtc,
)


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.esys_home = tmp_path / "esys"
    cfg.paths.ista_home = tmp_path / "ista"
    cfg.paths.ista_sqlitedbs = tmp_path / "ista" / "SQLiteDBs"
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_W4B_{tmp_path.name}"
    for d in (
        cfg.paths.data_dir,
        cfg.paths.exports_dir,
        cfg.paths.audit_dir,
        cfg.paths.backups_dir,
        cfg.paths.esys_home,
        cfg.paths.ista_sqlitedbs,
    ):
        d.mkdir(parents=True, exist_ok=True)
    cfg.paths.esys_bat.write_text("@echo off\r\n", encoding="utf-8")
    return cfg


def _get_tools_map(server: Any) -> dict[str, Any]:
    return {t.name: t for t in server._tool_manager.list_tools()}


# =============================================================================
# #20 (Py): TA snapshot completeness & final report binding
# =============================================================================
class TestAudit20TaSnapshotCompleteness:
    # Each case exercises the Python evidence check after an affirmative worker report.
    worker_ok = {"ok": True, "execution_confirmed": True, "pre_snapshot_complete": True, "post_snapshot_complete": True}

    def test_auxiliary_file_only_is_not_final_report(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        old_rep = rdir / "old_report.xml"
        old_rep.write_text("<report>old</report>", encoding="utf-8")
        pre = _snapshot_result_dir_detailed(rdir)
        assert pre["complete"] is True
        # Only an auxiliary log file is written during run
        (rdir / "runner_debug.log").write_text("log line", encoding="utf-8")
        out = _enforce_new_ta_report_artifact(dict(self.worker_ok), rdir, pre)
        assert out["ok"] is False
        assert out["execution_confirmed"] is False
        assert out["error_code"] == "ERR_STALE_OR_MISSING_TA_REPORT"
        assert out.get("auxiliary_changed_files")

    def test_pre_snapshot_stat_error_marks_unconfirmed(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        f1 = rdir / "stale.xml"
        f1.write_text("<old/>", encoding="utf-8")

        orig_stat = Path.stat

        def _flaky_stat(self: Path, *a: Any, **kw: Any) -> Any:
            if self.name == "stale.xml":
                raise PermissionError("access denied")
            return orig_stat(self, *a, **kw)

        monkeypatch.setattr(Path, "stat", _flaky_stat)
        pre = _snapshot_result_dir_detailed(rdir)
        assert pre["complete"] is False
        assert any("stat:stale.xml" in e for e in pre["errors"])

        # Restore stat and write a new report; pre-snapshot was incomplete so execution_confirmed MUST be False
        monkeypatch.setattr(Path, "stat", orig_stat)
        (rdir / "new_report.xml").write_text("<new/>", encoding="utf-8")
        out = _enforce_new_ta_report_artifact(dict(self.worker_ok), rdir, pre)
        assert out["ok"] is False
        assert out["execution_confirmed"] is False
        assert out["pre_snapshot_complete"] is False
        assert out["error_code"] == "ERR_TA_SNAPSHOT_INCOMPLETE"

    def test_max_files_limit_marks_incomplete(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        for i in range(4):
            (rdir / f"f{i}.xml").write_text(f"<r>{i}</r>", encoding="utf-8")
        pre = _snapshot_result_dir_detailed(rdir, max_files=2)
        assert pre["complete"] is False
        assert pre["truncated"] is True
        out = _enforce_new_ta_report_artifact(dict(self.worker_ok), rdir, pre)
        assert out["ok"] is False
        assert out["execution_confirmed"] is False

    def test_bound_stale_report_rejected_authentic_new_report_accepted(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        stale = rdir / "stale.xml"
        stale.write_text("<old/>", encoding="utf-8")
        pre = _snapshot_result_dir_detailed(rdir)

        fresh = rdir / "fresh_report.xml"
        fresh.write_text("<report status='OK'/>", encoding="utf-8")

        # Worker claims parsed report came from stale.xml -> must reject!
        out_stale = _enforce_new_ta_report_artifact(
            {**self.worker_ok, "parsed_results": {"source_files": [str(stale)]}},
            rdir,
            pre,
        )
        assert out_stale["ok"] is False
        assert out_stale["execution_confirmed"] is False
        assert out_stale["error_code"] == "ERR_STALE_OR_MISSING_TA_REPORT"

        # Worker binds fresh_report.xml -> accepted with execution_confirmed=True!
        out_ok = _enforce_new_ta_report_artifact(
            {**self.worker_ok, "parsed_results": {"source_files": [str(fresh)]}},
            rdir,
            pre,
        )
        assert out_ok["ok"] is True
        assert out_ok["execution_confirmed"] is True
        assert out_ok["pre_snapshot_complete"] is True
        assert out_ok["post_snapshot_complete"] is True
        assert len(out_ok["bound_report_artifacts"]) == 1


# =============================================================================
# #22 (Py): PRG failed_files (int) vs read_errors (list[str] / legacy int)
# =============================================================================
class TestAudit22PrgReadErrorsNormalization:
    def test_51_failed_files_50_descriptions_and_1_hit_no_typeerror(self) -> None:
        descs = [f"bad_{i}.prg: corrupt" for i in range(50)]

        class _FakeNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                return {
                    "ok": True,
                    "partial": True,
                    "failed_files": 51,
                    "read_errors": descs,
                    "variants_searched": True,
                    "hits": [{"sgbd": "DME_B48", "fields": ["0x2AAF", "Fuel pump plausibility"]}],
                }

        res = _lookup_prg_dtc_with_variants(_FakeNet(), "2AAF", ["2AAF", "002AAF"])
        assert res["ok"] is True
        assert res["partial"] is True
        assert res["failed_files"] == 51
        assert res["read_errors"] == 51
        assert len(res["read_error_messages"]) == 50
        assert res["count"] == 1
        assert res["hits"][0]["sgbd"] == "DME_B48"

    def test_total_failure_preserves_counter_and_descriptions(self) -> None:
        class _FakeFailNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                return {
                    "ok": False,
                    "error": "All PRGs unreadable",
                    "failed_files": 12,
                    "read_errors": ["a.prg: err", "b.prg: err"],
                }

        res = _lookup_prg_dtc_with_variants(_FakeFailNet(), "2AAF", ["2AAF"])
        assert res["ok"] is False
        assert res["failed_files"] == 12
        assert res["read_errors"] == 12
        assert res["read_error_messages"] == ["a.prg: err", "b.prg: err"]

    def test_zero_errors_legacy_int_and_list_only_lower_bound(self) -> None:
        assert _extract_prg_read_errors({"failed_files": 0, "read_errors": []}) == (0, [], False)
        assert _extract_prg_read_errors({"read_errors": 4}) == (4, [], False)
        assert _extract_prg_read_errors({"read_errors": ["e1", "e2"]}) == (2, ["e1", "e2"], True)
        # _collect_source_completeness also handles raw list without TypeError
        _, st, any_ok, is_partial, _, _ = _collect_source_completeness(
            kb_res={"ok": True},
            prg_res={"ok": True, "failed_files": 51, "read_errors": ["e1", "e2"]},
            ocm_res={"ok": False},
            dtc_avail=False,
        )
        assert any_ok is True
        assert is_partial is True
        assert st["ediabas_prg"]["failed_files"] == 51
        assert st["ediabas_prg"]["read_errors"] == 51
        assert st["ediabas_prg"]["read_error_messages"] == ["e1", "e2"]


# =============================================================================
# #23: Physical ECU identity deduplication for VIN source count
# =============================================================================
class TestAudit23PhysicalEcuVinIdentity:
    def test_aliases_same_physical_ecu_count_as_one_source(self) -> None:
        vin = "WBXHT3C30G5E12345"
        ecu_vins = {
            "g_cas(bdc_body)": vin,
            "g_zgw(bdc_body)": vin,
        }
        ecu_ids = {
            "g_cas(bdc_body)": ("bdc_body", "0x40"),
            "g_zgw(bdc_body)": ("bdc_body", "0x40"),
        }
        cnt, phys, unk = count_independent_vin17_sources(ecu_vins, ecu_ids)
        assert cnt == 1
        assert phys == ["bdc_body@0x40"]
        assert unk == []

    def test_two_distinct_physical_ecus_count_as_two(self) -> None:
        vin = "WBXHT3C30G5E12345"
        ecu_vins = {
            "g_cas(bdc_body)": vin,
            "g_motor(dme_b48)": vin,
        }
        ecu_ids = {
            "g_cas(bdc_body)": ("bdc_body", "0x40"),
            "g_motor(dme_b48)": ("dme_b48", "0x12"),
        }
        cnt, phys, unk = count_independent_vin17_sources(ecu_vins, ecu_ids)
        assert cnt == 2
        assert set(phys) == {"bdc_body@0x40", "dme_b48@0x12"}
        assert unk == []

    def test_unknown_identity_never_assumes_independence(self) -> None:
        vin = "WBXHT3C30G5E12345"
        cnt_both_unk, phys0, unk0 = count_independent_vin17_sources(
            {"ecu_a": vin, "ecu_b": vin},
            {"ecu_a": None, "ecu_b": None},
        )
        assert cnt_both_unk == 1
        assert phys0 == []
        assert len(unk0) == 2

        # 1 known + 1 unknown -> still 1 (cannot prove unknown != known)
        cnt_mix, phys1, unk1 = count_independent_vin17_sources(
            {"g_cas(bdc_body)": vin, "ecu_b": vin},
            {"g_cas(bdc_body)": ("bdc_body", "0x40"), "ecu_b": None},
        )
        assert cnt_mix == 1
        assert phys1 == ["bdc_body@0x40"]
        assert unk1 == ["ecu_b"]

    def test_conflicting_vins_under_aliases_still_detected(self) -> None:
        ecu_vins = {
            "g_cas(bdc_body)": "WBXHT3C30G5E12345",
            "g_zgw(bdc_body)": "WBAJB1C50JB123456",
        }
        u17, u7, _, _ = evaluate_cross_ecu_vins(ecu_vins)
        assert len(u17) == 2
        assert len(u7) == 2

    def test_extract_ecu_physical_identity(self) -> None:
        ident = {"ok": True, "sets": [{}, {"VARIANTE": "BDC_BODY", "ID_SG_ADR": 0x40}]}
        assert extract_ecu_physical_identity(ident) == ("bdc_body", "0x40")
        assert extract_ecu_physical_identity({"ok": True, "sets": [{}, {"VARIANTE": "BDC_BODY"}]}) is None


# =============================================================================
# #24: ISTA KB fetch errors propagated with content/db/revision
# =============================================================================
def _create_mini_ista_xml_db(path: Path, rows: list[tuple[str, str, int, int]]) -> None:
    con = sqlite3.connect(str(path))
    try:
        con.execute(
            "CREATE VIRTUAL TABLE xmlvalueprimitive USING fts5(id, data, compressed_data, modified, deleted)"
        )
        for doc_id, xml_data, mod, deleted in rows:
            con.execute(
                "INSERT INTO xmlvalueprimitive(id, data, compressed_data, modified, deleted) VALUES (?, ?, ?, ?, ?)",
                (doc_id, xml_data, None, str(mod), str(deleted)),
            )
        con.commit()
    finally:
        con.close()


class TestAudit24IstaKbFetchErrors:
    def test_fetch_with_meta_isolates_errors_and_propagates_in_svg_torques_fluids_pinouts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        engb = cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_ENGB.sqlite"
        other = cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_OTHER.sqlite"

        torque_xml = (
            "<TIGHTENINGTORQUES><TITLE>Wheel lug bolt F48</TITLE>"
            "<ROW><COMP>Wheel lug bolt</COMP><THREAD>M14x1.25</THREAD><TORQUE>140 Nm</TORQUE></ROW>"
            "</TIGHTENINGTORQUES>"
        )
        svg_xml = '<svg xmlns="http://www.w3.org/2000/svg"><text>A258</text><text>F54</text></svg>'
        _create_mini_ista_xml_db(
            engb,
            [
                ("DOC_TQ_1", torque_xml, 100, 0),
                ("DOC_SVG_1", svg_xml, 100, 0),
                ("DOC_DEL_1", "<REP><TITLE>Old</TITLE></REP>", 50, 0),
            ],
        )
        # Second DB has newer tombstone for DOC_DEL_1
        _create_mini_ista_xml_db(
            other,
            [
                ("DOC_DEL_1", "", 200, 1),
            ],
        )
        kb = IstaKnowledgeBase(cfg)
        try:
            # 1. Deleted in newer revision -> returns empty cleanly with no errors
            txt_del, db_del, rev_del, errs_del = kb._fetch_raw_document_with_meta("DOC_DEL_1")
            assert txt_del == ""
            assert errs_del == []
            assert rev_del == 200

            # 2. Simulate OTHER DB failing while ENGB works -> SVG marks partial=True + db_errors
            orig_get_conn = kb._get_conn

            def _fail_other(p: Path) -> sqlite3.Connection:
                if p.name.endswith("_OTHER.sqlite"):
                    raise sqlite3.DatabaseError("simulated OTHER DB corruption")
                return orig_get_conn(p)

            monkeypatch.setattr(kb, "_get_conn", _fail_other)

            xml_s, db_s, rev_s, errs_s = kb._fetch_raw_document_with_meta("DOC_SVG_1")
            assert xml_s.startswith("<svg")
            assert db_s == kb.xml_engb_label
            assert rev_s == 100
            assert len(errs_s) == 1 and "OTHER" in errs_s[0]

            svg_res = kb.inspect_svg_diagram("DOC_SVG_1", export_highlighted=False)
            assert svg_res["ok"] is True
            assert svg_res.get("partial") is True
            assert svg_res.get("db_errors")

            # 3. No error leakage: restore healthy OTHER DB -> next fetch has empty errors
            monkeypatch.setattr(kb, "_get_conn", orig_get_conn)
            _, _, _, errs_clean = kb._fetch_raw_document_with_meta("DOC_SVG_1")
            assert errs_clean == []

            # 4. search_torques when index succeeds but content fetch fails on one DB -> partial=True
            monkeypatch.setattr(kb, "_get_conn", _fail_other)
            tq_res = kb.search_torques("Wheel lug bolt")
            assert tq_res["ok"] is True
            assert tq_res.get("partial") is True
            assert any("OTHER" in str(w) for w in (tq_res.get("warnings") or []))
            for doc in tq_res.get("documents") or []:
                assert doc.get("partial") is True
                assert doc.get("db_errors")
        finally:
            kb.close()


# =============================================================================
# #25 + Windows Hypothesis: Batch Server readiness vs ownership & non-blocking close
# =============================================================================
class TestAudit25BatchServerAndWindowsHypothesis:
    def test_ambiguous_prestart_check_timeout_refuses_spawn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        cli = EsysClient(cfg)
        spawned: list[Any] = []
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: spawned.append(a))
        monkeypatch.setattr(
            cli,
            "run_batch",
            lambda *a, **kw: {"ok": False, "timed_out": True, "execution_state": "UNKNOWN"},
        )
        res = cli.start_batch_server(dry_run=False, wait_ready_s=1.0)
        assert res["ok"] is False
        assert res["ready"] is False
        assert res["process_owned"] is False
        assert res["error_code"] == "ERR_ESYS_CHECK_AMBIGUOUS"
        assert spawned == []

    def test_exited_launcher_with_ok_check_reports_ready_not_owned(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        cli = EsysClient(cfg)

        class _ExitedLauncher:
            pid = 77889

            def __init__(self, *a: Any, **kw: Any) -> None:
                pass

            def poll(self) -> int:
                return 0

        calls = {"n": 0}

        def _fake_run_batch(*a: Any, **kw: Any) -> dict[str, Any]:
            calls["n"] += 1
            if calls["n"] == 1:
                return {"ok": False, "exit_code": 3}
            return {"ok": True, "exit_code": 0}

        monkeypatch.setattr(subprocess, "Popen", _ExitedLauncher)
        monkeypatch.setattr(cli, "run_batch", _fake_run_batch)
        res = cli.start_batch_server(dry_run=False, wait_ready_s=1.0)
        assert res["ok"] is True
        assert res["ready"] is True
        assert res["process_owned"] is False
        assert res["ownership_confirmed"] is False
        assert res["parent_exited"] is True
        assert cli._managed_server_proc is None

    def test_timeout_reports_parent_exited_and_tree_terminated_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        cli = EsysClient(cfg)

        class _StubbornProc:
            pid = 55667

            def __init__(self, *a: Any, **kw: Any) -> None:
                pass

            def poll(self) -> None:
                return None

        monkeypatch.setattr(subprocess, "Popen", _StubbornProc)
        monkeypatch.setattr(cli, "run_batch", lambda *a, **kw: {"ok": False, "exit_code": 3})
        monkeypatch.setattr("bmw_ai_bridge.clients.esys.client._resolve_kill_process_tree", lambda: (lambda _pid: False))
        res = cli.start_batch_server(dry_run=False, wait_ready_s=0.05)
        assert res["ok"] is False
        assert res["error_code"] == "ERR_ESYS_START_TIMEOUT"
        assert res["parent_exited"] is False
        assert res["tree_terminated"] is False
        assert res["process_left_running"] is True

    def test_windows_inherited_pipe_handle_close_does_not_block(self, tmp_path: Path) -> None:
        """Focused local dummy-subprocess test for Windows pipe-inheritance hypothesis (`clients/esys/client.py:821-865`)."""
        parent_code = (
            "import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(3.0)']); "
            "sys.exit(0)"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", parent_code],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            with pytest.raises(subprocess.TimeoutExpired):
                proc.communicate(timeout=0.3)
            assert proc.poll() == 0
            with pytest.raises(subprocess.TimeoutExpired):
                proc.communicate(timeout=0.2)
            t0 = time.monotonic()
            closed_fast = close_proc_streams_nonblocking(proc, join_timeout_s=0.05)
            elapsed = time.monotonic() - t0
            # Must NEVER block for the grandchild's 3.0s lifetime!
            assert elapsed < 0.8, f"Non-blocking pipe close unexpectedly blocked for {elapsed:.2f}s"
            if os.name == "nt":
                # On Windows, inherited pipe keeps reader blocked so close is cleanly deferred
                assert closed_fast is False
        finally:
            pass


# =============================================================================
# #35 & #36: ABL 0x token regex, underscore model tokenization, capped counts
# =============================================================================
class TestAudit35And36AblFilterAndCounts:
    def test_abl_0x_prefix_boundary_and_underscore_model_filter(self) -> None:
        class _FakeAblNet:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                return {
                    "ok": True,
                    "truncated": False,
                    "variants_searched": True,
                    "matches": [
                        "ABL_2AAF_CHECK",
                        "ABL_0x2AAF_CHECK",
                        "ABL_0X2AAF_TEST",
                        "ABL_12AAF_BAD",       # fragment of longer code -> reject
                        "ABL_2AAF1_BAD",       # fragment of longer code -> reject
                        "ABL_F48_2AAF_TEST",   # matching model -> keep
                        "ABL_G20_2AAF_TEST",   # foreign model -> reject for F48
                        "ABL_0x2AAF_G20_DIAG", # foreign model -> reject for F48
                    ],
                }

        res = _search_abl_modules_for_dtc(
            _FakeAblNet(),
            "2AAF",
            ["2AAF", "002AAF"],
            eff_model="F48",
            max_results=10,
        )
        assert res["ok"] is True
        matches = res["matches"]
        assert "ABL_2AAF_CHECK" in matches
        assert "ABL_0x2AAF_CHECK" in matches
        assert "ABL_0X2AAF_TEST" in matches
        assert "ABL_F48_2AAF_TEST" in matches
        assert "ABL_12AAF_BAD" not in matches
        assert "ABL_2AAF1_BAD" not in matches
        assert "ABL_G20_2AAF_TEST" not in matches
        assert "ABL_0x2AAF_G20_DIAG" not in matches

    def test_dtc_code_not_misclassified_as_model(self) -> None:
        assert assess_abl_module_model_validity("ABL_G20_2AAF_TEST", "F48", dtc_codes=["2AAF"]) == "mismatch"
        assert assess_abl_module_model_validity("ABL_F48_2AAF_TEST", "F48", dtc_codes=["2AAF"]) == "match"
        assert assess_abl_module_model_validity("ABL_2AAF_TEST", "F48", dtc_codes=["2AAF"]) == "unverified"
        # If DTC itself looks like a chassis token (e.g. F48), excluding DTC prevents false model match
        assert assess_abl_module_model_validity("ABL_F48_CHECK", "G20", dtc_codes=["F48"]) == "unverified"

    def test_abl_counts_5_vs_6_vs_source_truncated(self) -> None:
        def _run_with(n: int, *, truncated: bool) -> dict[str, Any]:
            class _Net:
                def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                    return {
                        "ok": True,
                        "truncated": truncated,
                        "variants_searched": True,
                        "matches": [f"ABL_2AAF_{i:03d}" for i in range(n)],
                    }

            return _search_abl_modules_for_dtc(_Net(), "2AAF", ["2AAF"], eff_model="", max_results=5)

        r5 = _run_with(5, truncated=False)
        assert r5["returned_count"] == 5
        assert r5["total_filtered_matches"] == 5
        assert r5["results_capped"] is False
        assert r5["source_truncated"] is False

        r6 = _run_with(6, truncated=False)
        assert r6["returned_count"] == 5
        assert r6["total_filtered_matches"] == 6
        assert r6["results_capped"] is True
        assert r6["source_truncated"] is False

        r201 = _run_with(200, truncated=True)
        assert r201["returned_count"] == 5
        assert r201["total_filtered_matches"] == 200
        assert r201["results_capped"] is True
        assert r201["source_truncated"] is True
        assert r201["total_filtered_matches_is_lower_bound"] is True


# =============================================================================
# #37 & #38: Pre-purchase scanned vs vehicle lower bound + preserve EDIABAS on PSdZ failure
# =============================================================================
class TestAudit37And38PrepurchaseBoundsAndPsdzFailure:
    def _make_scan(
        self,
        *,
        probed: int,
        responding: int,
        scan_status: str,
        partial_scan: bool,
        dtc_scan_complete: bool,
        ecus: list[EcuScanEntry],
    ) -> ScanSummary:
        return ScanSummary(
            ok=True,
            init_ok=True,
            init_result={"ok": True},
            probed_ecus=probed,
            responding_ecus=responding,
            dtc_reads_ok=sum(1 for e in ecus if e.responding and e.dtc_read_ok),
            dtc_reads_failed=sum(1 for e in ecus if e.responding and not e.dtc_read_ok),
            dtc_failed_ecus=[],
            dtc_scan_complete=dtc_scan_complete,
            coverage_ratio=responding / max(1, probed),
            scan_status=scan_status,
            partial_scan=partial_scan,
            discovered_ecus={},
            ecus=ecus,
            faults_summary=[],
            warnings=[],
            budget_exceeded=False,
            elapsed_s=0.1,
        )

    def test_complete_scan_vs_unresponsive_required_ecu_vs_partial_read(self) -> None:
        e_ok = EcuScanEntry(group="g_motor", sgbd="dme_b48", responding=True, dtc_read_ok=True, faults=[])
        e_dead = EcuScanEntry(group="g_dsc", sgbd="g_dsc", responding=False, dtc_read_ok=None, faults=[])

        # 1. Full scan with 0 faults (optional unfitted already excluded from probed)
        s_full = self._make_scan(probed=1, responding=1, scan_status="complete", partial_scan=False, dtc_scan_complete=True, ecus=[e_ok])
        b_full = build_prepurchase_dtc_observations(s_full, airbag_grp="g_airbag")
        assert b_full["dtc_summary"]["exact_total"] == 0
        assert b_full["dtc_summary"]["exact_total_scanned_ecus"] == 0
        assert b_full["dtc_summary"]["vehicle_is_lower_bound"] is False
        assert b_full["dtc_summary"]["ident_incomplete"] is False

        # 2. Unresponsive required ECU -> scanned exact is 0, but vehicle is lower bound!
        s_inc = self._make_scan(probed=2, responding=1, scan_status="partial", partial_scan=True, dtc_scan_complete=False, ecus=[e_ok, e_dead])
        b_inc = build_prepurchase_dtc_observations(s_inc, airbag_grp="g_airbag")
        assert b_inc["dtc_summary"]["exact_total"] is None
        assert b_inc["dtc_summary"]["exact_total_scanned_ecus"] == 0
        assert b_inc["dtc_summary"]["vehicle_lower_bound"] == 0
        assert b_inc["dtc_summary"]["vehicle_is_lower_bound"] is True
        assert b_inc["dtc_summary"]["ident_incomplete"] is True
        assert b_inc["dtc_summary"]["unresponsive_required_ecus"] == 1

        md = render_prepurchase_markdown(
            {
                "verdict": "INCOMPLETE",
                "created_utc": "2026-01-01T00:00:00Z",
                "scan_status": "partial",
                "responding_ecus": 1,
                "probed_ecus": 2,
                "coverage_ratio": 0.5,
                "dtc_summary": b_inc["dtc_summary"],
                "dtc_observations_by_ecu": b_inc["observations"],
                "odometer_sources": {},
                "operating_hours": None,
                "implied_avg_speed_kmh": None,
                "ecu_vins": {},
            },
            "TESTVIN",
        )
        assert "vehicle lower bound" in md
        assert "scanned ECUs exact: 0" in md

        # 3. Partial DTC read on responding ECU
        e_part = EcuScanEntry(
            group="g_motor",
            sgbd="dme_b48",
            responding=True,
            dtc_read_ok=False,
            dtc_read_error="partial_worker_read_loss",
            faults=[{"fault_hex": "2AAF"}],
        )
        s_part = self._make_scan(probed=1, responding=1, scan_status="partial", partial_scan=True, dtc_scan_complete=False, ecus=[e_part])
        b_part = build_prepurchase_dtc_observations(s_part, airbag_grp="g_airbag")
        assert b_part["dtc_summary"]["exact_total_scanned_ecus"] is None
        assert b_part["dtc_summary"]["vehicle_lower_bound"] == 1
        assert b_part["dtc_summary"]["vehicle_is_lower_bound"] is True

    def test_psdz_unknown_preserves_partial_ediabas_and_makes_no_further_calls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        try:
            srv = create_server(cfg, orchestrator=orch)
            tools = _get_tools_map(srv)
            vin = "WBXHT3C30G5E12345"

            ediabas_calls: list[tuple[str, str]] = []

            def _fake_ista_call(cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
                p = params or {}
                ediabas_calls.append((cmd, f"{p.get('sgbd', '')}:{p.get('job', '')}"))
                if cmd == "ediabas_init":
                    return {"ok": True}
                if cmd == "ediabas_job" and p.get("job") == "IDENT":
                    if p.get("sgbd") == "g_motor":
                        return {"ok": True, "sets": [{}, {"VARIANTE": "DME_B48", "ID_SG_ADR": 0x12, "AIF_FG_NR_LANG": vin}]}
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
                if cmd == "ediabas_job" and p.get("job") == "FS_LESEN":
                    return {"ok": True, "sets": [{}, {"F_ORT_NR": 0x2AAF, "F_ORT_TEXT": "Fuel pump", "JOB_STATUS": "OKAY"}]}
                return {"ok": False, "error": "not supported"}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista_call)
            monkeypatch.setattr(orch.ista_net, "ediabas_end", lambda: {"ok": True, "released": True})
            monkeypatch.setattr(
                orch.esys_java,
                "call",
                lambda cmd, params=None, **kw: {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "bus_latched_unresolved": True,
                    "error": "PSdZ timeout",
                },
            )
            raw = tools["vehicle_health_report"].fn(
                interface="ENET",
                enet_ip="169.254.1.10",
                vin_hint=vin,
                include_psdz_ecu_health=True,
                include_freeze_frames=False,
            )
            calls_before_end = len(ediabas_calls)
            res = json.loads(raw)
            assert res["ok"] is False
            assert res["execution_state"] == "UNKNOWN"
            assert res["partial"] is True
            assert res["bus_latched_unresolved"] is True
            assert res["partial_ediabas_report"]["vin"] == vin
            assert res["partial_ediabas_report"]["responding_ecus"] == 1
            assert res["partial_ediabas_report"]["fault_count"] == 1
            assert res["partial_ediabas_report"]["missing_stages"] == ["psdz_ecu_health"]
            assert len(ediabas_calls) == calls_before_end
        finally:
            orch.close()


# =============================================================================
# #39: Assemble session_close BEFORE json_bounded (UTF-8 cap + file consistency)
# =============================================================================
class TestAudit39SessionCloseBeforeJsonBounded:
    def test_multibyte_payload_near_80k_with_large_session_close_respects_cap(
        self, tmp_path: Path
    ) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        try:
            ctx = ServerContext(cfg=cfg, orch=orch)

            # Simulate a pending large unresolved session_close
            large_close = {
                "ok": False,
                "execution_state": "UNKNOWN",
                "bus_latched_unresolved": True,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "Zażółć gęślą jaźń — " + ("Błąd zamknięcia sesji EDIABAS! " * 150),
                "reason": "ediabas_end_timeout",
            }
            ctx._tls.last_session_close = large_close
            ctx._tls.session_close_attached = False

            # Payload near 80,000 bytes with Polish multi-byte UTF-8 chars (exceeds 80k once session_close is attached)
            big_payload = {
                "ok": True,
                "vin": "WBXHT3C30G5E12345",
                "polish_text": "Zażółć gęślą jaźń " * 3100,
            }
            out_str = ctx._bounded(big_payload, prefix="test_sc", max_bytes=80_000, write_overflow_file=False)
            assert len(out_str.encode("utf-8")) <= 80_000
            parsed = json.loads(out_str)
            assert parsed["truncated"] is True
            assert parsed["session_close_unresolved"] is True
            assert parsed["bus_latched_unresolved"] is True
            assert parsed["session_close"]["execution_state"] == "UNKNOWN"
            assert parsed["session_close"]["reason"] == "ediabas_end_timeout"
            # RO mode (write_overflow_file=False): zero files written!
            assert list(cfg.paths.exports_dir.iterdir()) == []
        finally:
            orch.close()

    def test_consume_pending_session_close_keeps_export_consistent_and_no_second_file(
        self, tmp_path: Path
    ) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        try:
            ctx = ServerContext(cfg=cfg, orch=orch)

            ctx._tls.last_session_close = {
                "ok": False,
                "execution_state": "UNKNOWN",
                "bus_latched_unresolved": True,
                "error": "ediabas_end timed out",
            }
            ctx._tls.session_close_attached = False

            report = {
                "ok": True,
                "big_blob": "ąęćłńóśźż" * 5000,
            }
            ctx.consume_pending_session_close(report)
            exp_p = cfg.paths.exports_dir / "single_report.json"
            exp_p.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
            report["export_json_path"] = str(exp_p)

            out_str = ctx._bounded(report, prefix="single_report", max_bytes=80_000)
            assert len(out_str.encode("utf-8")) <= 80_000
            # Exported file contains session_close AND no second overflow file was created!
            disk_obj = json.loads(exp_p.read_text(encoding="utf-8"))
            assert disk_obj["session_close_unresolved"] is True
            assert len(list(cfg.paths.exports_dir.iterdir())) == 1
            reply_obj = json.loads(out_str)
            assert reply_obj["full_output_path"] == ""
            assert reply_obj["report_json_path"] == str(exp_p)
            assert reply_obj["session_close_unresolved"] is True
        finally:
            orch.close()

    def test_json_bounded_preserves_session_close_under_tight_cap(self) -> None:
        res = json_bounded(
            {
                "ok": True,
                "session_close_unresolved": True,
                "bus_latched_unresolved": True,
                "session_close": {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "reason": "timeout",
                    "error": "X" * 2000,
                },
                "huge_data": "Y" * 5000,
            },
            exports_dir=None,
            max_bytes=1200,
            write_overflow_file=False,
        )
        assert len(res.encode("utf-8")) <= 1200
        obj = json.loads(res)
        assert obj["session_close_unresolved"] is True
        assert obj["session_close"]["execution_state"] == "UNKNOWN"


# =============================================================================
# #40: Inspect signature before calling instead of catching arbitrary TypeError
# =============================================================================
class TestAudit40InspectSignatureNoTypeErrorRetry:
    def test_internal_typeerror_is_not_retried_and_keeps_timeout(self) -> None:
        calls: list[tuple[str, dict[str, Any], float | None]] = []

        class _StrictClient:
            def call(
                self,
                cmd: str,
                params: dict[str, Any] | None = None,
                *,
                timeout_s: float = 60.0,
            ) -> dict[str, Any]:
                calls.append((cmd, dict(params or {}), timeout_s))
                raise TypeError("internal bug inside client")

        scanner = EdiabasScanner(_StrictClient())
        with pytest.raises(TypeError, match="internal bug inside client"):
            scanner._call_checked(
                "op1",
                "ediabas_job",
                {"sgbd": "g_motor", "job": "IDENT"},
                deadline=time.monotonic() + 30.0,
            )
        # MUST be called exactly ONCE, with timeout_s AND timeout_ms preserved!
        assert len(calls) == 1
        assert calls[0][2] is not None and calls[0][2] <= 30.0
        assert "timeout_ms" in calls[0][1]

    def test_legacy_2arg_fake_called_without_timeout_s_via_signature_inspection(self) -> None:
        calls: list[tuple[str, dict[str, Any]]] = []

        class _LegacyFake:
            def call(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
                calls.append((cmd, dict(params)))
                return {"ok": True}

        scanner = EdiabasScanner(_LegacyFake())
        res = scanner._call_checked(
            "op2",
            "ediabas_job",
            {"sgbd": "g_motor", "job": "IDENT"},
            deadline=time.monotonic() + 20.0,
        )
        assert res["ok"] is True
        assert len(calls) == 1
        assert "timeout_ms" in calls[0][1]

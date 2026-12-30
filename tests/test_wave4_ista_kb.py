"""Wave 4D regressions for ISTA KB: D04 (ABL hints), D07 (cross-DB revision/deletion), D08 (multi-source status/warnings)."""

from __future__ import annotations

import copy
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.config import load_config


def _make_kb(tmp_path: Path, name: str = "kb") -> tuple[IstaKnowledgeBase, Path]:
    db_dir = tmp_path / name / "SQLiteDBs"
    db_dir.mkdir(parents=True, exist_ok=True)
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / name / "data"
    cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg.paths.ista_sqlitedbs = db_dir
    cfg.vehicle.default_language = "ENGB"
    return IstaKnowledgeBase(cfg), db_dir


def _create_fts5_xml_db(path: Path, rows: list[tuple[str, str, bytes | None, int, int, int]]) -> None:
    """Creates an FTS5 xmlvalueprimitive table with rows `(id, data, compressed_data, version, deleted, modified)`."""
    con = sqlite3.connect(str(path))
    try:
        con.execute(
            "CREATE VIRTUAL TABLE xmlvalueprimitive USING fts5(id, data, compressed_data, version, deleted, modified)"
        )
        for row in rows:
            con.execute(
                "INSERT INTO xmlvalueprimitive(id, data, compressed_data, version, deleted, modified) VALUES (?, ?, ?, ?, ?, ?)",
                row,
            )
        con.commit()
    finally:
        con.close()


def _create_corrupt_sqlite(path: Path) -> None:
    path.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER_00000000")


# =============================================================================
# D04: ABL action hints must never reference unsupported action='catalog' / 'start_session'
# =============================================================================


def test_d04_abl_hint_uses_valid_search_action_and_no_invalid_actions(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d04")
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", [])
    try:
        res = kb.search_documents("battery reset", info_type="ABL")
        assert res["ok"] is False
        err = str(res.get("error") or "")
        assert "ista_abl_session(action='search'" in err, err
        assert "action='catalog'" not in err and 'action="catalog"' not in err, err
        assert "action='start_session'" not in err and 'action="start_session"' not in err, err
    finally:
        kb.close()

    service_src = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "bmw_ai_bridge"
        / "clients"
        / "ista_kb"
        / "service.py"
    ).read_text(encoding="utf-8")
    assert "action='catalog'" not in service_src
    assert 'action="catalog"' not in service_src
    assert "action='start_session'" not in service_src
    assert 'action="start_session"' not in service_src


# =============================================================================
# D07: Unified cross-DB revision & deletion resolution
# =============================================================================


def test_d07_newer_deletion_in_other_suppresses_older_engb_in_search_and_get(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d07_del")
    engb_rows = [
        (
            "DOC_DEL",
            "<REPAIRMANUALDOCUMENT><TITLE>Turbocharger wastegate calibration</TITLE><P>wastegate wastegate wastegate</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        (
            "DOC_LIVE",
            "<REPAIRMANUALDOCUMENT><TITLE>Wastegate actuator check</TITLE><P>wastegate</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
    ]
    other_rows = [
        ("DOC_DEL", "", None, 2, 1, 200),
    ]
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", engb_rows)
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_OTHER.sqlite", other_rows)

    try:
        # Revision/deletion resolution happens BEFORE applying limit=1:
        # DOC_DEL has higher BM25 score in ENGB, but is tombstoned in OTHER -> DOC_LIVE must fill limit=1!
        res = kb.search_documents("wastegate", limit=1)
        assert res["ok"] is True
        assert res["count"] == 1
        assert [r["doc_id"] for r in res["results"]] == ["DOC_LIVE"], res

        # get_document agrees (even when source_db hints ENGB)
        g_del = kb.get_document("DOC_DEL", export_raw=False)
        assert g_del["ok"] is False, g_del
        g_del_hint = kb.get_document("DOC_DEL", source_db="xmlvalueprimitive_ENGB", export_raw=False)
        assert g_del_hint["ok"] is False, g_del_hint
        g_live = kb.get_document("DOC_LIVE", export_raw=False)
        assert g_live["ok"] is True and g_live["source_db"] == "xmlvalueprimitive_ENGB"
    finally:
        kb.close()


def test_d07_newer_live_revision_reverified_against_query_and_matches_get(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d07_rev")
    engb_rows = [
        (
            "DOC_UPDATED_MATCH",
            "<REPAIRMANUALDOCUMENT><TITLE>Old injector v1</TITLE><P>piezo_needle old</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        (
            "DOC_UPDATED_STALE",
            "<REPAIRMANUALDOCUMENT><TITLE>Old injector stale</TITLE><P>piezo_needle obsolete</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
    ]
    other_rows = [
        (
            "DOC_UPDATED_MATCH",
            "<REPAIRMANUALDOCUMENT><TITLE>New injector v2</TITLE><P>piezo_needle updated</P></REPAIRMANUALDOCUMENT>",
            None,
            2,
            0,
            200,
        ),
        (
            "DOC_UPDATED_STALE",
            "<REPAIRMANUALDOCUMENT><TITLE>Rewritten solenoid doc</TITLE><P>completely different content</P></REPAIRMANUALDOCUMENT>",
            None,
            2,
            0,
            200,
        ),
    ]
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", engb_rows)
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_OTHER.sqlite", other_rows)

    try:
        res = kb.search_documents("piezo_needle", limit=10)
        assert res["ok"] is True
        assert res["count"] == 1, res
        hit = res["results"][0]
        assert hit["doc_id"] == "DOC_UPDATED_MATCH"
        assert hit["source_db"] == "xmlvalueprimitive_OTHER"
        assert "New injector v2" in hit["title"]

        # Must match get_document exactly
        doc = kb.get_document("DOC_UPDATED_MATCH", export_raw=False)
        assert doc["ok"] is True
        assert doc["source_db"] == "xmlvalueprimitive_OTHER"
        assert "New injector v2" in doc["title"]

        # DOC_UPDATED_STALE's winning revision no longer contains piezo_needle -> never returned by search
        assert all(r["doc_id"] != "DOC_UPDATED_STALE" for r in res["results"])
    finally:
        kb.close()


def test_d07_cross_db_tiebreak_ignores_cross_db_rowid_and_reversed_db_order(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d07_tie")
    # Pad ENGB so DOC_TIE_DEL_OTHER gets a MUCH higher rowid (rowid=15) than OTHER's tombstone (rowid=1),
    # and pad OTHER so DOC_TIE_LIVE gets a MUCH higher rowid (rowid=15) than ENGB's row (rowid=1).
    pad_engb = [
        (f"PAD_E_{i}", f"<REPAIRMANUALDOCUMENT><TITLE>PadE {i}</TITLE></REPAIRMANUALDOCUMENT>", None, 1, 0, 50)
        for i in range(14)
    ]
    pad_other = [
        (f"PAD_O_{i}", f"<REPAIRMANUALDOCUMENT><TITLE>PadO {i}</TITLE></REPAIRMANUALDOCUMENT>", None, 1, 0, 50)
        for i in range(14)
    ]

    engb_rows = [
        (
            "DOC_TIE_LIVE",
            "<REPAIRMANUALDOCUMENT><TITLE>Canonical ENGB Title</TITLE><P>tie_token</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        (
            "DOC_TIE_DEL_ENGB",
            "",
            None,
            1,
            1,
            100,
        ),
        (
            "DOC_REV_ENGB_WINS",
            "<REPAIRMANUALDOCUMENT><TITLE>Newer ENGB Revision</TITLE><P>rev_token</P></REPAIRMANUALDOCUMENT>",
            None,
            2,
            0,
            300,
        ),
        (
            "DOC_REV_ENGB_DEL",
            "",
            None,
            2,
            1,
            300,
        ),
        *pad_engb,
        (
            "DOC_TIE_DEL_OTHER",
            "<REPAIRMANUALDOCUMENT><TITLE>Live ENGB High Rowid</TITLE><P>tie_token</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
    ]
    other_rows = [
        ("DOC_TIE_DEL_OTHER", "", None, 1, 1, 100),
        (
            "DOC_REV_ENGB_WINS",
            "<REPAIRMANUALDOCUMENT><TITLE>Older OTHER Revision</TITLE><P>rev_token</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        (
            "DOC_REV_ENGB_DEL",
            "<REPAIRMANUALDOCUMENT><TITLE>Older OTHER Live</TITLE><P>rev_token</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        *pad_other,
        (
            "DOC_TIE_LIVE",
            "<REPAIRMANUALDOCUMENT><TITLE>OTHER High Rowid Title</TITLE><P>tie_token</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        (
            "DOC_TIE_DEL_ENGB",
            "<REPAIRMANUALDOCUMENT><TITLE>Live OTHER High Rowid</TITLE><P>tie_token</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
    ]
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", engb_rows)
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_OTHER.sqlite", other_rows)

    try:
        # 1. Equal-modified tombstone beats live in BOTH directions regardless of rowid!
        s_tie = kb.search_documents("tie_token", limit=10)
        assert s_tie["ok"] is True
        assert [r["doc_id"] for r in s_tie["results"]] == ["DOC_TIE_LIVE"], s_tie
        assert s_tie["results"][0]["source_db"] == "xmlvalueprimitive_ENGB"
        assert s_tie["results"][0]["title"] == "Canonical ENGB Title"

        # Querying OTHER first directly via _search_db must STILL resolve to the exact same canonical winner!
        s_other_first = kb._search_db(
            db_dir / "xmlvalueprimitive_OTHER.sqlite",
            '"tie_token"',
            limit=10,
            source_label="xmlvalueprimitive_OTHER",
        )
        assert [r["doc_id"] for r in s_other_first] == ["DOC_TIE_LIVE"], s_other_first
        assert s_other_first[0]["source_db"] == "xmlvalueprimitive_ENGB"
        assert s_other_first[0]["title"] == "Canonical ENGB Title"

        # get_document agrees on all three tie docs
        assert kb.get_document("DOC_TIE_DEL_OTHER", export_raw=False)["ok"] is False
        assert kb.get_document("DOC_TIE_DEL_ENGB", export_raw=False)["ok"] is False
        g_tie = kb.get_document("DOC_TIE_LIVE", export_raw=False)
        assert g_tie["ok"] is True and g_tie["source_db"] == "xmlvalueprimitive_ENGB"
        assert g_tie["title"] == "Canonical ENGB Title"

        # 2. Reversed direction: newer live/tombstone in ENGB supersedes older live rows in OTHER
        s_rev_other = kb._search_db(
            db_dir / "xmlvalueprimitive_OTHER.sqlite",
            '"rev_token"',
            limit=10,
            source_label="xmlvalueprimitive_OTHER",
        )
        assert [r["doc_id"] for r in s_rev_other] == ["DOC_REV_ENGB_WINS"], s_rev_other
        assert s_rev_other[0]["source_db"] == "xmlvalueprimitive_ENGB"
        assert s_rev_other[0]["title"] == "Newer ENGB Revision"
        assert kb.get_document("DOC_REV_ENGB_DEL", export_raw=False)["ok"] is False
        assert kb.get_document("DOC_REV_ENGB_WINS", export_raw=False)["source_db"] == "xmlvalueprimitive_ENGB"
    finally:
        kb.close()


def test_d07_same_db_rowid_tiebreak_still_applies(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d07_same_db")
    engb_rows = [
        (
            "DOC_SAME_LIVE",
            "<REPAIRMANUALDOCUMENT><TITLE>SameDB First</TITLE><P>samedb_tok</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        (
            "DOC_SAME_LIVE",
            "<REPAIRMANUALDOCUMENT><TITLE>SameDB Second</TITLE><P>samedb_tok</P></REPAIRMANUALDOCUMENT>",
            None,
            2,
            0,
            100,
        ),
        (
            "DOC_SAME_DEL",
            "<REPAIRMANUALDOCUMENT><TITLE>SameDB Deleted First</TITLE><P>samedb_tok</P></REPAIRMANUALDOCUMENT>",
            None,
            1,
            0,
            100,
        ),
        ("DOC_SAME_DEL", "", None, 2, 1, 100),
    ]
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", engb_rows)
    try:
        res = kb.search_documents("samedb_tok", limit=10)
        assert res["ok"] is True
        assert [r["doc_id"] for r in res["results"]] == ["DOC_SAME_LIVE"], res
        assert res["results"][0]["title"] == "SameDB Second"
        assert kb.get_document("DOC_SAME_DEL", export_raw=False)["ok"] is False
        g_live = kb.get_document("DOC_SAME_LIVE", export_raw=False)
        assert g_live["ok"] is True and g_live["title"] == "SameDB Second"
    finally:
        kb.close()


# =============================================================================
# D08: Per-source status, warnings, partial, and model_filter_relaxed preservation
# =============================================================================


def test_d08_wiring_1_source_fail_2_sources_fail_all_fail_and_clean_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kb, db_dir = _make_kb(tmp_path, "d08_wiring")
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", [])
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_OTHER.sqlite", [])

    try:
        # 1. Clean empty hit with all sources healthy -> partial=False, no warnings
        clean = kb.search_wiring_and_pinouts("NONEXISTENT_COMP_XYZ", model_filter="F48", limit=5)
        assert clean["ok"] is True
        assert clean["count"] == 0
        assert clean["results"] == []
        assert clean["partial"] is False
        assert clean["model_filter_relaxed"] is False
        assert clean["warnings"] == []
        assert "source_errors" not in clean
        assert set(clean["source_status"].keys()) == {"SSP", "PIB", "CON"}
        assert all(
            st["ok"] is True and st["partial"] is False and st["count"] == 0
            for st in clean["source_status"].values()
        )

        # 2. 1 source failing (PIB fails, SSP & CON healthy with 0 hits) -> ok=True, partial=True + warnings + source_errors
        def _fail_pib(query: str, *, info_type: str = "", model_filter: str = "", limit: int = 20) -> dict[str, Any]:
            if info_type == "PIB":
                return {"ok": False, "error": "PIB SQLite corrupt", "count": 0, "results": []}
            return {"ok": True, "count": 0, "results": [], "partial": False, "model_filter_relaxed": False, "warnings": []}

        monkeypatch.setattr(kb, "search_documents", _fail_pib)
        one_fail = kb.search_wiring_and_pinouts("A258", model_filter="F48", limit=5)
        assert one_fail["ok"] is True
        assert one_fail["count"] == 0
        assert one_fail["partial"] is True
        assert one_fail["source_status"]["PIB"]["ok"] is False
        assert "PIB SQLite corrupt" in one_fail["source_status"]["PIB"]["error"]
        assert one_fail["source_status"]["SSP"]["ok"] is True
        assert one_fail["source_status"]["CON"]["ok"] is True
        assert "PIB" in one_fail["source_errors"]
        assert any("PIB" in w for w in one_fail["warnings"])

        # 3. 2 sources failing (SSP & PIB fail, CON healthy with 0 hits) -> ok=True, partial=True + warnings + source_errors
        def _fail_two(query: str, *, info_type: str = "", model_filter: str = "", limit: int = 20) -> dict[str, Any]:
            if info_type in ("SSP", "PIB"):
                return {"ok": False, "error": f"{info_type} read failed", "count": 0, "results": []}
            return {"ok": True, "count": 0, "results": [], "partial": False, "model_filter_relaxed": False, "warnings": []}

        monkeypatch.setattr(kb, "search_documents", _fail_two)
        two_fail = kb.search_wiring_and_pinouts("A258", model_filter="F48", limit=5)
        assert two_fail["ok"] is True
        assert two_fail["count"] == 0
        assert two_fail["partial"] is True
        assert two_fail["source_status"]["SSP"]["ok"] is False
        assert two_fail["source_status"]["PIB"]["ok"] is False
        assert two_fail["source_status"]["CON"]["ok"] is True
        assert set(two_fail["source_errors"].keys()) == {"SSP", "PIB"}
        assert len(two_fail["warnings"]) >= 2

        # 4. ALL 3 sources failing -> ok=False (never ok=True with empty list!)
        def _fail_all(query: str, *, info_type: str = "", model_filter: str = "", limit: int = 20) -> dict[str, Any]:
            return {"ok": False, "error": f"{info_type} unavailable", "count": 0, "results": []}

        monkeypatch.setattr(kb, "search_documents", _fail_all)
        all_fail = kb.search_wiring_and_pinouts("A258", model_filter="F48", limit=5)
        assert all_fail["ok"] is False
        assert all_fail["partial"] is True
        assert all_fail["count"] == 0
        assert all_fail["results"] == []
        assert set(all_fail["source_errors"].keys()) == {"SSP", "PIB", "CON"}
        assert all(st["ok"] is False for st in all_fail["source_status"].values())
    finally:
        kb.close()


def test_d08_wiring_preserves_model_filter_relaxed_on_record_and_summary(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d08_relaxed")
    # CON document in OTHER contains component ID A258*1B without chassis code F48 -> triggers model_filter relaxation!
    con_xml = "<PLUGIMAGE><TITLE>A258*1B Connector View</TITLE><P>A258*1B plug image</P></PLUGIMAGE>"
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", [])
    _create_fts5_xml_db(
        db_dir / "xmlvalueprimitive_OTHER.sqlite",
        [("CON_A258_1B", con_xml, None, 1, 0, 100)],
    )

    try:
        wir = kb.search_wiring_and_pinouts("A258*1B", model_filter="F48", limit=5)
        assert wir["ok"] is True
        assert wir["count"] == 1, wir
        assert wir["partial"] is False
        assert wir["model_filter_relaxed"] is True
        assert wir["source_status"]["CON"]["model_filter_relaxed"] is True
        assert wir["source_status"]["SSP"]["model_filter_relaxed"] is False
        assert wir["warnings"], wir
        rec = wir["results"][0]
        assert rec["doc_id"] == "CON_A258_1B"
        assert rec.get("model_filter_relaxed") is True, rec
        assert rec.get("warnings"), rec
    finally:
        kb.close()


def test_d08_search_documents_partial_vs_all_corrupt_dbs(tmp_path: Path) -> None:
    kb, db_dir = _make_kb(tmp_path, "d08_dbs")
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_ENGB.sqlite", [])
    _create_corrupt_sqlite(db_dir / "xmlvalueprimitive_OTHER.sqlite")

    try:
        # 1 healthy DB (0 hits) + 1 corrupt DB -> partial=True with explicit warnings/source_errors
        part = kb.search_documents("nonexistent_xyz", limit=5)
        assert part["ok"] is True
        assert part["count"] == 0
        assert part["partial"] is True
        assert part["source_status"]["xmlvalueprimitive_ENGB"]["ok"] is True
        assert part["source_status"]["xmlvalueprimitive_OTHER"]["ok"] is False
        assert "xmlvalueprimitive_OTHER" in part["source_errors"]
        assert part["warnings"], part
    finally:
        kb.close()

    # Both DBs corrupt -> ok=False
    kb2, db_dir2 = _make_kb(tmp_path, "d08_dbs_all_bad")
    _create_corrupt_sqlite(db_dir2 / "xmlvalueprimitive_ENGB.sqlite")
    _create_corrupt_sqlite(db_dir2 / "xmlvalueprimitive_OTHER.sqlite")
    try:
        all_bad = kb2.search_documents("nonexistent_xyz", limit=5)
        assert all_bad["ok"] is False
        assert all_bad["partial"] is True
        assert all_bad["source_status"]["xmlvalueprimitive_ENGB"]["ok"] is False
        assert all_bad["source_status"]["xmlvalueprimitive_OTHER"]["ok"] is False
        assert len(all_bad["source_errors"]) == 2
    finally:
        kb2.close()


def test_d08_multi_source_aggregators_component_torques_fluids_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    kb, db_dir = _make_kb(tmp_path, "d08_aggs")
    torque_xml = (
        "<TIGHTENINGTORQUES><TITLE>Wheel bolt torque</TITLE>"
        "<ROW><RELATION>Wheel bolt</RELATION><SCREW>M14x1.25</SCREW><TORQUE><P>140 Nm</P></TORQUE></ROW>"
        "</TIGHTENINGTORQUES>"
    )
    _create_fts5_xml_db(
        db_dir / "xmlvalueprimitive_ENGB.sqlite",
        [("TQ_WHEEL", torque_xml, None, 1, 0, 100)],
    )
    _create_fts5_xml_db(db_dir / "xmlvalueprimitive_OTHER.sqlite", [])

    try:
        # 1. search_torques relaxed model_filter preserved on BOTH torque record and summary
        tq = kb.search_torques("Wheel bolt", model_filter="F48", limit=5)
        assert tq["ok"] is True and tq["count"] == 1
        assert tq["model_filter_relaxed"] is True
        assert tq["partial"] is False
        assert tq["torques"][0].get("model_filter_relaxed") is True
        assert tq["documents"][0].get("model_filter_relaxed") is True
        assert tq["warnings"]

        # 2. search_fluids_and_specs clean empty hit -> partial=False
        fl_clean = kb.search_fluids_and_specs("nonexistent_fluid_xyz", model_filter="F48", limit=5)
        assert fl_clean["ok"] is True
        assert fl_clean["count"] == 0
        assert fl_clean["partial"] is False
        assert fl_clean["warnings"] == []
        assert "SBS" in fl_clean["source_status"] and "TD" in fl_clean["source_status"]

        # 3. lookup_component partial failure: FUB & EBO fail, SSP/PIB/CON succeed with 0 hits -> partial=True
        orig_search = kb.search_documents

        def _partial_comp(query: str, *, info_type: str = "", model_filter: str = "", limit: int = 20, **_kw: Any) -> dict[str, Any]:
            if info_type in ("EBO", "FUB"):
                return {"ok": False, "error": f"{info_type} query failed", "count": 0, "results": []}
            return orig_search(query, info_type=info_type, model_filter=model_filter, limit=limit)

        monkeypatch.setattr(kb, "search_documents", _partial_comp)
        comp_part = kb.lookup_component("Z999", model_filter="F48", limit=3)
        assert comp_part["ok"] is True
        assert comp_part["partial"] is True
        assert comp_part["source_status"]["EBO"]["ok"] is False
        assert comp_part["source_status"]["FUB"]["ok"] is False
        assert comp_part["source_status"]["SSP"]["ok"] is True
        assert set(comp_part["source_errors"].keys()) == {"EBO", "FUB"}
        assert comp_part["warnings"]

        # 4. lookup_fault_in_kb partial failure: FEB fails, general succeeds with 0 hits -> partial=True
        def _partial_fault(query: str, *, info_type: str = "", model_filter: str = "", limit: int = 20, **_kw: Any) -> dict[str, Any]:
            if info_type == "FEB":
                return {"ok": False, "error": "FEB table unreadable", "count": 0, "results": []}
            return {"ok": True, "count": 0, "results": [], "partial": False, "model_filter_relaxed": False, "warnings": []}

        monkeypatch.setattr(kb, "search_documents", _partial_fault)
        flt_part = kb.lookup_fault_in_kb("8041B6", limit=5)
        assert flt_part["ok"] is True
        assert flt_part["partial"] is True
        assert flt_part["source_status"]["FEB"]["ok"] is False
        assert flt_part["source_status"]["general"]["ok"] is True
        assert "FEB" in flt_part["source_errors"]
        assert flt_part["warnings"]

        # 5. lookup_component all sources failing -> ok=False
        monkeypatch.setattr(
            kb,
            "search_documents",
            lambda *_a, **_kw: {"ok": False, "error": "DB offline", "count": 0, "results": []},
        )
        comp_all_bad = kb.lookup_component("X10*1B", model_filter="F48", limit=3)
        assert comp_all_bad["ok"] is False
        assert comp_all_bad["partial"] is True
        assert all(st["ok"] is False for st in comp_all_bad["source_status"].values())

        # 6. search_wiring_and_pinouts propagates partial=True from a partial sub-source onto record & summary
        def _mixed_partial_relaxed(
            query: str, *, info_type: str = "", model_filter: str = "", limit: int = 20
        ) -> dict[str, Any]:
            if info_type == "SSP":
                return {
                    "ok": True,
                    "count": 1,
                    "partial": True,
                    "model_filter_relaxed": False,
                    "warnings": ["SSP OTHER DB unreadable"],
                    "db_errors": ["xmlvalueprimitive_OTHER: corrupt"],
                    "results": [{"doc_id": "SSP_1", "doc_type": "SSP", "title": "BDC Power"}],
                }
            if info_type == "CON":
                return {
                    "ok": True,
                    "count": 1,
                    "partial": False,
                    "model_filter_relaxed": True,
                    "warnings": ["CON relaxed model filter"],
                    "results": [{"doc_id": "CON_1", "doc_type": "CON", "title": "A258*1B"}],
                }
            return {"ok": True, "count": 0, "results": [], "partial": False, "model_filter_relaxed": False, "warnings": []}

        monkeypatch.setattr(kb, "search_documents", _mixed_partial_relaxed)
        wir_mix = kb.search_wiring_and_pinouts("A258", model_filter="F48", limit=5)
        assert wir_mix["ok"] is True
        assert wir_mix["partial"] is True
        assert wir_mix["model_filter_relaxed"] is True
        assert wir_mix["count"] == 2
        by_id = {r["doc_id"]: r for r in wir_mix["results"]}
        assert by_id["SSP_1"].get("partial") is True and by_id["SSP_1"].get("warnings")
        assert by_id["CON_1"].get("model_filter_relaxed") is True and by_id["CON_1"].get("warnings")
    finally:
        kb.close()

    # 7. search_fluids_and_specs: 1 corrupt DB -> partial=True; both corrupt DBs -> ok=False
    kb_fl_part, db_fl_part = _make_kb(tmp_path, "d08_fl_part")
    _create_fts5_xml_db(db_fl_part / "xmlvalueprimitive_ENGB.sqlite", [])
    _create_corrupt_sqlite(db_fl_part / "xmlvalueprimitive_OTHER.sqlite")
    try:
        fl_part = kb_fl_part.search_fluids_and_specs("engine oil", model_filter="F48", limit=5)
        assert fl_part["ok"] is True
        assert fl_part["partial"] is True
        assert fl_part["warnings"]
        assert fl_part.get("source_errors")
    finally:
        kb_fl_part.close()

    kb_fl_bad, db_fl_bad = _make_kb(tmp_path, "d08_fl_bad")
    _create_corrupt_sqlite(db_fl_bad / "xmlvalueprimitive_ENGB.sqlite")
    _create_corrupt_sqlite(db_fl_bad / "xmlvalueprimitive_OTHER.sqlite")
    try:
        fl_bad = kb_fl_bad.search_fluids_and_specs("engine oil", model_filter="F48", limit=5)
        assert fl_bad["ok"] is False
        assert fl_bad["partial"] is True
        assert fl_bad.get("source_errors")
    finally:
        kb_fl_bad.close()

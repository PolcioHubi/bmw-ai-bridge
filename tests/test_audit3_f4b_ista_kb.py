"""Regression tests for Audit 3 Wave 4B (#48-#53): ISTA Knowledge Base parsers, validity, streams, XML export, embedded media, and compression errors."""

from __future__ import annotations

import base64
import gzip
import json
import sqlite3
import types
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.clients.ista_kb import (
    IstaKnowledgeBase,
    _extract_torques_from_xml,
)
from bmw_ai_bridge.clients.ista_kb import export as kb_export_mod
from bmw_ai_bridge.clients.ista_kb import xml_decode as kb_xml_mod
from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.tools.ista_kb_tools import register_ista_kb_tools


def _make_kb(tmp_path: Path) -> IstaKnowledgeBase:
    cfg = load_config()
    cfg.paths.ista_sqlitedbs = tmp_path / "SQLiteDBs"
    cfg.paths.ista_sqlitedbs.mkdir(parents=True, exist_ok=True)
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    return IstaKnowledgeBase(cfg)


def _init_xml_db(db_path: Path, rows: list[tuple[str, Any, Any, int, int]]) -> None:
    """Creates an FTS5 xmlvalueprimitive table with `(id, data, compressed_data, modified, deleted)` rows."""
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("CREATE VIRTUAL TABLE xmlvalueprimitive USING fts5(id, data, compressed_data, modified, deleted)")
        for doc_id, data, cdata, modified, deleted in rows:
            con.execute(
                "INSERT INTO xmlvalueprimitive(id, data, compressed_data, modified, deleted) VALUES (?, ?, ?, ?, ?)",
                (doc_id, data, cdata, modified, deleted),
            )
        con.commit()
    finally:
        con.close()


def _init_stream_db(db_path: Path, rows: list[tuple[int, bytes | None, int, int]]) -> None:
    con = sqlite3.connect(str(db_path))
    try:
        con.execute("CREATE TABLE streamdataprimitive (id INTEGER, stream BLOB, modified INTEGER, deleted INTEGER)")
        for sid, blob, modified, deleted in rows:
            con.execute(
                "INSERT INTO streamdataprimitive(id, stream, modified, deleted) VALUES (?, ?, ?, ?)",
                (sid, blob, modified, deleted),
            )
        con.commit()
    finally:
        con.close()


# ---------------------------------------------------------------------------
# #48 [P1] Multi-level model validity on torque specs
# ---------------------------------------------------------------------------


def test_f48_torque_multi_level_validity_classic_attr_and_child_elements(tmp_path: Path) -> None:
    """Doc matches F48, but ROW attribute, child <VALIDITY>, and section/table constraints exclude G20 or mark unknown as unverified (#48)."""
    kb = _make_kb(tmp_path)
    xml_doc = (
        '<TIGHTENINGTORQUES VALIDITY="F48">'
        "<TITLE>Front Axle Wheel Hub F48</TITLE>"
        "<TABLE>"
        "<TBODY>"
        '<ROW VALIDITY="G20">'
        "<ADDRESS>1AZ</ADDRESS><RELATION>Wheel hub bolt attr G20</RELATION><SCREW>M14</SCREW><TORQUE>140 Nm</TORQUE>"
        "</ROW>"
        "<ROW>"
        "<ADDRESS>2AZ</ADDRESS><RELATION>Wheel hub bolt child G20</RELATION><SCREW>M14</SCREW><TORQUE>150 Nm</TORQUE>"
        "<VALIDITY>G20</VALIDITY>"
        "</ROW>"
        "<ROW>"
        "<ADDRESS>3AZ</ADDRESS><RELATION>Wheel hub bolt unknown opt</RELATION><SCREW>M14</SCREW><TORQUE>130 Nm</TORQUE>"
        "<VALIDITY>Option S205A</VALIDITY>"
        "</ROW>"
        "<ROW>"
        "<ADDRESS>4AZ</ADDRESS><RELATION>Wheel hub bolt confirmed</RELATION><SCREW>M14</SCREW><TORQUE>120 Nm</TORQUE>"
        "<VALIDITY>F48</VALIDITY>"
        "</ROW>"
        "</TBODY>"
        "</TABLE>"
        '<TABLE VALIDITY="G20"><TBODY>'
        "<ROW>"
        "<ADDRESS>5AZ</ADDRESS><RELATION>Wheel hub bolt table G20</RELATION><SCREW>M14</SCREW><TORQUE>160 Nm</TORQUE>"
        "<VALIDITIES>F48</VALIDITIES>"
        "</ROW>"
        "</TBODY></TABLE>"
        "</TIGHTENINGTORQUES>"
    )
    _init_xml_db(kb.xml_engb_path, [("DOC_TQ_48", xml_doc, None, 100, 0)])
    try:
        res = kb.search_torques("Wheel hub bolt", model_filter="F48", limit=10)
        assert res["ok"] is True
        by_comp = {t["component"]: t for t in res["torques"]}
        # Explicit G20 mismatches at ROW attr, child <VALIDITY>, and enclosing <TABLE> must ALL be excluded
        assert "Wheel hub bolt attr G20" not in by_comp
        assert "Wheel hub bolt child G20" not in by_comp
        assert "Wheel hub bolt table G20" not in by_comp
        assert res.get("excluded_other_models_count") == 3
        # Confirmed F48 row -> match
        assert by_comp["Wheel hub bolt confirmed"]["model_match"] == "match"
        # Unknown condition (Option S205A) must NEVER be upgraded to confirmed match
        assert by_comp["Wheel hub bolt unknown opt"]["model_match"] == "unverified"
    finally:
        kb.close()


def test_f48_torque_modern_format_child_never_replaces_parent(tmp_path: Path) -> None:
    """In Format A (<INCLUDE_TIGHTENING>/<TIGHTENING>), child validity combines conjunctively with parent and section (#48)."""
    kb = _make_kb(tmp_path)
    xml_doc = (
        '<REPAIRMANUALDOCUMENT VALIDITY="F48">'
        "<TITLE>Brake Caliper Torque F48</TITLE>"
        '<SECTION VALIDITY="G20">'
        '<tigh:INCLUDE_TIGHTENING LINKID="L1" VALIDITY="F48">'
        '<tigh:TIGHTENING VALIDITY="F48">'
        "<tigh:CONNECTION>Caliper bracket section G20</tigh:CONNECTION>"
        "<tigh:TIGHTENING_DATA><tigh:VALUE>110</tigh:VALUE><tigh:UNIT>Nm</tigh:UNIT></tigh:TIGHTENING_DATA>"
        "</tigh:TIGHTENING>"
        "</tigh:INCLUDE_TIGHTENING>"
        "</SECTION>"
        '<tigh:INCLUDE_TIGHTENING LINKID="L2" VALIDITY="G20">'
        '<tigh:TIGHTENING VALIDITY="F48">'
        "<tigh:CONNECTION>Caliper bracket parent G20</tigh:CONNECTION>"
        "<tigh:TIGHTENING_DATA><tigh:VALUE>105</tigh:VALUE><tigh:UNIT>Nm</tigh:UNIT></tigh:TIGHTENING_DATA>"
        "</tigh:TIGHTENING>"
        "</tigh:INCLUDE_TIGHTENING>"
        '<tigh:INCLUDE_TIGHTENING LINKID="L3" VALIDITY="F48">'
        '<tigh:TIGHTENING VALIDITY="B48">'
        "<tigh:CONNECTION>Caliper bracket F48 B48</tigh:CONNECTION>"
        "<tigh:TIGHTENING_DATA><tigh:VALUE>95</tigh:VALUE><tigh:UNIT>Nm</tigh:UNIT></tigh:TIGHTENING_DATA>"
        "</tigh:TIGHTENING>"
        "</tigh:INCLUDE_TIGHTENING>"
        "</REPAIRMANUALDOCUMENT>"
    )
    _init_xml_db(kb.xml_engb_path, [("DOC_TQ_48_MOD", xml_doc, None, 100, 0)])
    try:
        res_f48 = kb.search_torques("Caliper bracket", model_filter="F48", limit=10)
        assert res_f48["ok"] is True
        comps_f48 = {t["component"]: t for t in res_f48["torques"]}
        assert "Caliper bracket section G20" not in comps_f48
        assert "Caliper bracket parent G20" not in comps_f48
        assert res_f48.get("excluded_other_models_count") == 2
        # F48 filter without engine cannot confirm B48 child constraint -> unverified
        assert comps_f48["Caliper bracket F48 B48"]["model_match"] == "unverified"

        # With F48 B48 filter, both F48 parent and B48 child are satisfied -> match
        res_b48 = kb.search_torques("Caliper bracket", model_filter="F48 B48", limit=10)
        assert res_b48["ok"] is True
        comps_b48 = {t["component"]: t for t in res_b48["torques"]}
        assert comps_b48["Caliper bracket F48 B48"]["model_match"] == "match"

        # With F48 N20 filter, B48 child mismatches -> excluded
        res_n20 = kb.search_torques("Caliper bracket", model_filter="F48 N20", limit=10)
        assert res_n20["ok"] is True
        assert res_n20["torques"] == []
    finally:
        kb.close()


# ---------------------------------------------------------------------------
# #49 [P1] Torque multi-stage row merging boundary & link_id safety
# ---------------------------------------------------------------------------


def test_f49_torque_continuation_link_id_and_table_header_boundaries() -> None:
    """Empty link_id never absorbs addressed rows A/B; headers and table boundaries reset merge context; valid continuations stay merged (#49)."""
    xml_doc = (
        "<TIGHTENINGTORQUES>"
        "<TABLE><TBODY>"
        # Entry 0: unaddressed base row + legitimate unaddressed stage-2 continuation
        "<ROW><RELATION>Unaddressed base bolt</RELATION><SCREW>M10</SCREW><TORQUE>50 Nm</TORQUE></ROW>"
        "<ROW><OPERATINGSTEP>Stage 2</OPERATINGSTEP><TORQUE>90 deg</TORQUE></ROW>"
        # Addressed rows A and B with empty RELATION/SCREW must NOT merge into unaddressed Entry 0
        "<ROW><ADDRESS>1AZ</ADDRESS><TORQUE>30 Nm</TORQUE></ROW>"
        "<ROW><ADDRESS>2AZ</ADDRESS><TORQUE>40 Nm</TORQUE></ROW>"
        # Matching non-empty link_id 2AZ continuation MUST merge into Entry 2AZ
        "<ROW><ADDRESS>2AZ</ADDRESS><OPERATINGSTEP>Angle</OPERATINGSTEP><TORQUE>45 deg</TORQUE></ROW>"
        # Header row MUST reset merge context
        "<ROW><TORQUEHEADER>Next Group</TORQUEHEADER></ROW>"
        "<ROW><OPERATINGSTEP>After header</OPERATINGSTEP><TORQUE>25 Nm</TORQUE></ROW>"
        "</TBODY></TABLE>"
        # New TABLE MUST reset merge context
        "<TABLE><TBODY>"
        "<ROW><OPERATINGSTEP>New table row</OPERATINGSTEP><TORQUE>18 Nm</TORQUE></ROW>"
        "</TBODY></TABLE>"
        "</TIGHTENINGTORQUES>"
    )
    entries = _extract_torques_from_xml(xml_doc, "DOC_49", "Suspension Torques", ["bolt"], [])
    assert len(entries) == 5

    assert entries[0]["component"] == "Unaddressed base bolt"
    assert entries[0]["link_id"] == ""
    assert entries[0]["torque_values"] == ["50 Nm", "Stage 2: 90 deg"]

    assert entries[1]["link_id"] == "1AZ"
    assert entries[1]["torque_values"] == ["30 Nm"]

    assert entries[2]["link_id"] == "2AZ"
    assert entries[2]["torque_values"] == ["40 Nm", "Angle: 45 deg"]

    assert entries[3]["link_id"] == ""
    assert entries[3]["notes"] == "After header"
    assert entries[3]["torque_values"] == ["25 Nm"]

    assert entries[4]["link_id"] == ""
    assert entries[4]["notes"] == "New table row"
    assert entries[4]["torque_values"] == ["18 Nm"]


# ---------------------------------------------------------------------------
# #50 [P1] Surface stream_db_errors even when another DB returned a blob
# ---------------------------------------------------------------------------


def test_f50_stream_db_errors_surfaced_on_partial_read_and_tombstone_vs_optional_absent(tmp_path: Path) -> None:
    """Corrupt secondary stream DB sets partial=True & latest_revision_verified=False; optional absent DB stays clean (#50)."""
    kb = _make_kb(tmp_path)
    png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    _init_stream_db(kb.stream_other_path, [(777, png_bytes, 100, 0)])

    # 1. Optional streamdataprimitive_ENGB absent on disk -> clean verified export
    res_opt_absent = kb.export_stream_asset(777)
    assert res_opt_absent["ok"] is True
    assert res_opt_absent["partial"] is False
    assert res_opt_absent["latest_revision_verified"] is True
    assert "stream_db_errors" not in res_opt_absent

    # 2. Corrupt streamdataprimitive_ENGB on disk -> OTHER returns blob, but partial=True + latest_revision_verified=False + stream_db_errors
    kb.stream_engb_path.write_bytes(b"NOT A VALID SQLITE DATABASE FILE")
    res_corrupt = kb.export_stream_asset(777)
    assert res_corrupt["ok"] is True
    assert res_corrupt["partial"] is True
    assert res_corrupt["latest_revision_verified"] is False
    assert res_corrupt["stream_db_errors"]
    assert res_corrupt["warnings"]

    # 2b. Propagates through get_document(export_streams=True)
    doc_xml = '<REPAIRMANUALDOCUMENT><TITLE>Stream Ref Doc</TITLE><GRAPHIC GRAPHICID="777"/></REPAIRMANUALDOCUMENT>'
    _init_xml_db(kb.xml_engb_path, [("DOC_STR_50", doc_xml, None, 100, 0)])
    doc_res = kb.get_document("DOC_STR_50", export_raw=False, export_streams=True)
    assert doc_res["ok"] is True
    assert doc_res["partial"] is True
    assert doc_res["latest_revision_verified"] is False
    assert doc_res["stream_db_errors"]
    assert doc_res["exported_media"][0]["partial"] is True
    assert doc_res["exported_media"][0]["latest_revision_verified"] is False

    # 2c. Propagates through MCP tool ista_wiring_diagram(export_stream_id=777)
    tools: dict[str, Any] = {}

    class _FakeMcp:
        def tool(self, **_kwargs: Any) -> Any:
            def _dec(fn: Any) -> Any:
                tools[fn.__name__] = fn
                return fn

            return _dec

    ctx: Any = types.SimpleNamespace(
        cfg=kb.cfg,
        arbiter=None,
        ista_kb=kb,
        ista_net=None,
        esys_java=None,
        ocm_store=None,
        wrap_tool_errors=lambda fn: fn,
        _bounded=lambda d, **_kw: json.dumps(d),
    )
    register_ista_kb_tools(_FakeMcp(), ctx)
    tool_out = json.loads(tools["ista_wiring_diagram"](export_stream_id=777))
    assert tool_out["ok"] is True
    assert tool_out["partial"] is True
    assert tool_out["latest_revision_verified"] is False
    assert tool_out["stream_db_errors"]

    # 3. Replace corrupt ENGB DB with a readable DB holding a newer tombstone (deleted=1, modified=200) -> not returned
    kb.close()
    kb.stream_engb_path.unlink()
    _init_stream_db(kb.stream_engb_path, [(777, None, 200, 1)])
    res_tomb = kb.export_stream_asset(777)
    assert res_tomb["ok"] is False
    assert "stream_db_errors" not in res_tomb
    kb.close()


# ---------------------------------------------------------------------------
# #51 [P2] XML export encoding declaration consistency
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("decl_encoding", "wire_encoding", "add_utf8_bom"),
    [
        ("UTF-16", "utf-16", False),
        ("Windows-1252", "cp1252", False),
        ("ISO-8859-1", "utf-8", True),
    ],
)
def test_f51_xml_export_synchronizes_utf8_declaration_and_roundtrips(
    tmp_path: Path,
    decl_encoding: str,
    wire_encoding: str,
    add_utf8_bom: bool,
) -> None:
    """Exported UTF-8 XML updates encoding declaration and strips BOM so ET.parse preserves non-ASCII content (#51)."""
    kb = _make_kb(tmp_path)
    sample_text = "Kühlmittel prüfen: Öl 90°C, 25 µm"
    raw_xml_str = f'<?xml version="1.0" encoding="{decl_encoding}"?><REPAIRMANUALDOCUMENT><TITLE>{sample_text}</TITLE></REPAIRMANUALDOCUMENT>'
    raw_bytes = raw_xml_str.encode(wire_encoding)
    if add_utf8_bom:
        raw_bytes = b"\xef\xbb\xbf" + raw_bytes

    _init_xml_db(kb.xml_engb_path, [("DOC_ENC_51", raw_bytes, None, 100, 0)])
    try:
        res = kb.get_document("DOC_ENC_51", export_raw=True)
        assert res["ok"] is True
        exp_path = Path(res["exported_path"])
        exported_bytes = exp_path.read_bytes()
        assert not exported_bytes.startswith(b"\xef\xbb\xbf")
        assert b'encoding="UTF-8"' in exported_bytes[:120]

        root_from_file = ET.parse(str(exp_path)).getroot()
        root_from_bytes = ET.fromstring(exported_bytes)
        assert root_from_file.findtext("TITLE") == sample_text
        assert root_from_bytes.findtext("TITLE") == sample_text
    finally:
        kb.close()


def test_f51_svg_sanitization_preserved(tmp_path: Path) -> None:
    """SVG raw export keeps sanitization intact (strips script tags and event handlers) (#51)."""
    kb = _make_kb(tmp_path)
    svg_xml = (
        '<?xml version="1.0" encoding="UTF-16"?>'
        '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">'
        "<script>alert(2)</script>"
        "<text>Kühlmittel A258</text>"
        "</svg>"
    )
    _init_xml_db(kb.xml_engb_path, [("DOC_SVG_51", svg_xml.encode("utf-16"), None, 100, 0)])
    try:
        res = kb.get_document("DOC_SVG_51", export_raw=True)
        assert res["ok"] is True
        out_txt = Path(res["exported_path"]).read_text(encoding="utf-8")
        assert "script" not in out_txt.lower()
        assert "onload" not in out_txt.lower()
        assert "Kühlmittel A258" in out_txt
    finally:
        kb.close()


# ---------------------------------------------------------------------------
# #52 [P2] Do not swallow OSError when writing embedded document illustrations
# ---------------------------------------------------------------------------


def test_f52_embedded_media_oserror_bad_base64_and_size_limit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OSError on 2nd embedded image records media_errors + partial=True while keeping 1st image; bad base64 & size limit also reported (#52)."""
    kb = _make_kb(tmp_path)
    img1 = b"\x89PNG\r\n\x1a\n" + b"A" * 40
    img2 = b"\x89PNG\r\n\x1a\n" + b"B" * 40
    b64_1 = base64.b64encode(img1).decode("ascii")
    b64_2 = base64.b64encode(img2).decode("ascii")
    # Invalid base64 (length % 4 == 1, passes regex >=32 chars)
    bad_b64 = "A" * 33

    xml_doc = (
        "<REPAIRMANUALDOCUMENT><TITLE>Embedded Media Test</TITLE>"
        f'<IMG SRC="data:image/png;base64,{b64_1}"/>'
        f'<IMG SRC="data:image/png;base64,{b64_2}"/>'
        f'<IMG SRC="data:image/png;base64,{bad_b64}"/>'
        "</REPAIRMANUALDOCUMENT>"
    )
    _init_xml_db(kb.xml_engb_path, [("DOC_MED_52", xml_doc, None, 100, 0)])

    real_write = kb_export_mod.atomic_write_bytes
    calls = {"n": 0}

    def _flaky_write(path: Path, data: bytes) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError(28, "No space left on device")
        real_write(path, data)

    monkeypatch.setattr(kb_export_mod, "atomic_write_bytes", _flaky_write)
    try:
        res = kb.get_document("DOC_MED_52", export_raw=False, export_media=True)
        assert res["ok"] is True
        assert res["partial"] is True
        # First image succeeded and is on disk
        assert len(res["exported_media"]) == 1
        assert res["exported_media"][0]["ref"] == "embedded_1"
        assert Path(res["exported_media"][0]["path"]).read_bytes() == img1

        # Second image (OSError) and third image (bad base64) recorded cleanly in media_errors
        errs_by_id = {e["media_id"]: e for e in res["media_errors"]}
        assert errs_by_id["embedded_2"]["reason"] == "write_error"
        assert "No space left on device" in errs_by_id["embedded_2"]["error"]
        assert errs_by_id["embedded_3"]["reason"] == "base64_decode_error"
    finally:
        monkeypatch.undo()

    # Size-limit validation test
    monkeypatch.setattr(kb_export_mod, "_MAX_TOTAL_MEDIA_BYTES", 60)
    try:
        res_lim = kb.get_document("DOC_MED_52", export_raw=False, export_media=True)
        assert res_lim["ok"] is True
        assert res_lim["partial"] is True
        assert res_lim["media_budget_exceeded"] is True
        assert len(res_lim["exported_media"]) == 1
        assert any(e["media_id"] == "embedded_2" and e["reason"] == "size_limit_exceeded" for e in res_lim["media_errors"])
    finally:
        kb.close()


# ---------------------------------------------------------------------------
# #53 [P2] Distinguish corrupt compression & decompression-limit errors from missing document
# ---------------------------------------------------------------------------


def test_f53_compression_errors_distinguished_from_not_found_and_no_old_revision_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Distinguish corrupt_compression, decompression_limit_exceeded, not_found, valid XML; never fall back to older revision (#53)."""
    kb = _make_kb(tmp_path)
    valid_xml = b"<REPAIRMANUALDOCUMENT><TITLE>Valid Compressed Doc</TITLE></REPAIRMANUALDOCUMENT>"
    valid_gz = gzip.compress(valid_xml)
    corrupt_gz = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xffCORRUPT_PAYLOAD"
    trunc_zlib = zlib.compress(valid_xml)[:-6]
    big_gz = gzip.compress(b"<REPAIRMANUALDOCUMENT><TITLE>" + (b"X" * 1024) + b"</TITLE></REPAIRMANUALDOCUMENT>")

    _init_xml_db(
        kb.xml_engb_path,
        [
            ("DOC_VALID", None, valid_gz, 100, 0),
            ("DOC_CORRUPT_GZ", None, corrupt_gz, 100, 0),
            ("DOC_TRUNC_ZLIB", None, trunc_zlib, 100, 0),
            ("DOC_LIMIT", None, big_gz, 100, 0),
            # Older revision is valid (modified=100), newer revision is corrupt (modified=200): MUST NOT fall back!
            ("DOC_NO_FALLBACK", valid_xml.decode("utf-8"), None, 100, 0),
            ("DOC_NO_FALLBACK", None, corrupt_gz, 200, 0),
        ],
    )
    try:
        r_valid = kb.get_document("DOC_VALID", export_raw=False)
        assert r_valid["ok"] is True
        assert "Valid Compressed Doc" in r_valid["text"]

        r_missing = kb.get_document("DOC_DOES_NOT_EXIST", export_raw=False)
        assert r_missing["ok"] is False
        assert r_missing["error_code"] == "not_found"
        assert r_missing["doc_id"] == "DOC_DOES_NOT_EXIST"

        r_gz = kb.get_document("DOC_CORRUPT_GZ", export_raw=False)
        assert r_gz["ok"] is False
        assert r_gz["error_code"] == "corrupt_compression"
        assert r_gz["doc_id"] == "DOC_CORRUPT_GZ"
        assert r_gz["db_errors"]

        r_zl = kb.get_document("DOC_TRUNC_ZLIB", export_raw=False)
        assert r_zl["ok"] is False
        assert r_zl["error_code"] == "corrupt_compression"
        assert r_zl["doc_id"] == "DOC_TRUNC_ZLIB"

        # Never fall back to older valid revision when latest revision is corrupt
        r_nf = kb.get_document("DOC_NO_FALLBACK", export_raw=False)
        assert r_nf["ok"] is False
        assert r_nf["error_code"] == "corrupt_compression"
        assert r_nf["doc_id"] == "DOC_NO_FALLBACK"

        # Decompression limit exceeded
        monkeypatch.setattr(kb_xml_mod, "_MAX_DECOMPRESSED_BYTES", 256)
        r_lim = kb.get_document("DOC_LIMIT", export_raw=False)
        assert r_lim["ok"] is False
        assert r_lim["error_code"] == "decompression_limit_exceeded"
        assert r_lim["doc_id"] == "DOC_LIMIT"
        assert r_lim["db_errors"]
    finally:
        kb.close()

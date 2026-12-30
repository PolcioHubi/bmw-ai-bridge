"""ISTA validity expressions must be evaluated, not scanned for model codes. All expressions are real ISTA ones, shortened."""

from __future__ import annotations

import json

import pytest

from bmw_ai_bridge.clients.ista_kb import IstaKnowledgeBase
from bmw_ai_bridge.clients.ista_kb.validity_expr import parse_validity
from bmw_ai_bridge.clients.ista_kb.xml_decode import (
    ValidityText,
    _assess_conjunctive_validity,
    _assess_model_validity,
    _extract_doc_meta,
    assess_document,
)

BRANCHES = (
    '((Marke="BMW PKW" AND (EBezeichnung="F48" OR EBezeichnung="F39") AND MOTBaureihe="B38") OR '
    '(Marke="BMW PKW" AND EBezeichnung="G20" AND MOTBaureihe="B48") OR (Marke="JLR" AND MOTBaureihe="N63"))'
)


@pytest.mark.parametrize(("validity", "model", "expected"), [
    # The engine belongs to another car's branch.
    (BRANCHES, "F48 B48", "mismatch"), (BRANCHES, "F48 B38", "match"), (BRANCHES, "G20 B48", "match"),
    (BRANCHES, "G30", "mismatch"), (BRANCHES, "F48", "unverified"), (BRANCHES, "F4X B38", "match"), (BRANCHES, "G3X", "mismatch"),
    ('(Marke="JLR" AND MOTBaureihe="N63")', "N63", "mismatch"), ('(Marke="JLR" AND MOTBaureihe="N63")', "F10 N63", "mismatch"),
    # NOT, and attributes the filter says nothing about.
    ('(Marke="BMW PKW" AND NOT EBezeichnung="F48")', "F48", "mismatch"), ('(Marke="BMW PKW" AND NOT EBezeichnung="F48")', "F39", "match"),
    ('(EBezeichnung="F48" AND NOT FAElement="$1DZ")', "F48", "unverified"),
    ('(EBezeichnung="F48" AND Produktionsdatum>="2018/07/01")', "F48", "unverified"),
    ('(EBezeichnung="F48" AND Produktionsdatum>="2018/07/01")', "G20", "mismatch"),
    # A whole brand, MINI and Rolls-Royce.
    ('(Marke="ROLLS-ROYCE PKW" OR Marke="BMW PKW")', "F48", "match"), ('Marke="MINI PKW"', "F48", "mismatch"),
    ('Marke="MINI PKW"', "F56", "match"), ('(Marke="ROLLS-ROYCE PKW" AND EBezeichnung="RR1")', "RR01", "match"),
    ('(EBezeichnung="NA5" AND Marke="BMW PKW")', "NA5", "match"), ('(EBezeichnung="G50" AND Marke="BMW PKW")', "NA5", "mismatch"),
    # Details of a complete engine code.
    ('(MOTBaureihe="B48" AND MOTLeistungsklasse="O" AND MOTUeberarbeitung="0")', "B48A20O0", "match"),
    ('(MOTBaureihe="B48" AND MOTUeberarbeitung="1")', "B48A20O0", "mismatch"), ('(MOTBaureihe="B48" AND MOTUeberarbeitung="1")', "B48", "unverified"),
    ('MOTBezeichnung="B48B16M2"', "B48", "unverified"), ('MOTBezeichnung="B48B16M2"', "B48A20O0", "mismatch"),
    # Without parentheses AND binds tighter than OR; unquoted values and joined levels also occur.
    ('EBezeichnung="F48" AND MOTBaureihe="B38" OR EBezeichnung="G20"', "G20 B58", "match"),
    ("(Marke=BMW PKW AND EBezeichnung=G11)", "G11", "match"), ("(Marke=BMW PKW AND EBezeichnung=G11)", "F48", "mismatch"),
    ('EBezeichnung="F48"; MOTBaureihe="B38"', "F48 B48", "mismatch"), ('EBezeichnung="F48"; MOTBaureihe="B38"', "F48 B38", "match"),
    # A cut expression proves nothing.
    ('((Marke="BMW PKW" AND EBezeichnung="G30") OR (Marke="BMW PKW" AND EBez...', "F48", "unverified"),
    # Free text keeps its own rules.
    ("BMW F45 F46 F48 F49", "F48", "match"), ("BMW E93", "F48", "mismatch"), ("all except F48", "F48", "mismatch"),
])
def test_validity_expression(validity, model, expected):
    assert _assess_model_validity(validity, "", model) == expected
    assert _assess_conjunctive_validity([validity], "", model) == expected


@pytest.mark.parametrize("text", ["", "BMW F48", '(EBezeichnung="F48"', 'EBezeichnung="F48")', 'AND EBezeichnung="F48"', "(" * 5000, 'NOT ' * 5000])
def test_incomplete_expressions_are_not_parsed(text):
    assert parse_validity(text) is None


def test_long_validity_is_evaluated_whole_but_shown_short():
    others = " OR ".join(f'EBezeichnung="G{n}"' for n in range(10, 40))
    validity = f'(Marke="BMW PKW" AND ({others} OR EBezeichnung="F48"))'
    meta = _extract_doc_meta(f"<REPAIRMANUAL VALIDITYINFO='{validity}'><TITLE>Sump</TITLE></REPAIRMANUAL>")
    assert len(meta["validity"]) == 240 and meta["validity"].endswith("...")
    assert json.loads(json.dumps(meta))["validity"] == str(meta["validity"])
    doc = dict(meta)
    assert assess_document(doc, "F48") == "match"
    assert assess_document(doc, "F39") == "mismatch"
    assert ValidityText("BMW F48", 240) == "BMW F48"


@pytest.mark.parametrize(("doc_type", "title", "expected"), [
    ("PIB", "N47 Satellite receiver", "unverified"), ("EBO", "E40, X355", "unverified"), ("SSP", "Fuse F58", "unverified"),
    ("CON", "E86 connector", "unverified"), ("REP", "Replacing the exhaust turbocharger (N47)", "mismatch"),
])
def test_component_names_in_titles_are_not_models(doc_type, title, expected):
    assert assess_document({"doc_type": doc_type, "title": title}, "F48 B48") == expected


def _torque_doc(validity: str, thread: str) -> str:
    return (
        "<TIGHTENINGTORQUES><TITLE>Oil drain plug</TITLE><TABLE><TBODY>"
        f"<ROW VALIDITYINFO='{validity}'><ADDRESS>1AZ</ADDRESS><RELATION>Oil drain plug</RELATION>"
        f"<SCREW>{thread}</SCREW><TORQUE>25 Nm</TORQUE></ROW></TBODY></TABLE></TIGHTENINGTORQUES>"
    )


def test_other_models_do_not_use_up_the_search_limit(cfg, monkeypatch):
    kb = IstaKnowledgeBase(cfg)
    ours, foreign = '(EBezeichnung="F48")', '(EBezeichnung="G30")'
    seen: list[str] = []

    def head(i: int, validity: str) -> dict[str, str]:
        return {"doc_id": str(i), "doc_type": "AZD", "title": "Oil drain plug", "validity": validity, "source_db": "x"}

    # Rows of the first nine documents are for another car, which only their content shows.
    docs = [head(i, "") for i in range(12)]
    monkeypatch.setattr(kb, "_missing_xml_dbs_error", lambda **_kw: None)
    monkeypatch.setattr(kb, "search_documents", lambda *_a, **_kw: {"ok": True, "count": len(docs), "results": docs})

    def fetch(doc, _errors):
        seen.append(doc["doc_id"])
        i = int(doc["doc_id"])
        return _torque_doc(ours if i >= 9 else foreign, f"M{i}"), "x", []

    monkeypatch.setattr(kb, "_fetch_doc_for_extract", fetch)
    res = kb.search_torques("oil drain plug", model_filter="F48")
    assert res["ok"] is True and res["count"] >= 1, res
    assert "9" in seen and all(t["model_match"] != "mismatch" for t in res["torques"])

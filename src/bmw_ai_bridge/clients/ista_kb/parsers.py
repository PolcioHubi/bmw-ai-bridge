from __future__ import annotations

import re
from typing import Any

from .xml_decode import (
    _clean_xml_inline,
    _doc_header_slice,
    _extract_all_validity_attrs,
    _extract_all_validity_tags,
    _extract_validity_attr,
    _strip_xml_readable,
    _tag_text,
)

# Exact FTS5 clauses verified against live xmlvalueprimitive_ENGB/OTHER.sqlite 4.62.11
INFO_TYPE_FTS_CLAUSE: dict[str, str] = {
    "REP": '("REPAIRMANUALDOCUMENT" OR "REPAIRMANUALDOCUMENT_MOD")',
    "SSP": '"svg"',
    "PIB": '"PINASSIGNMENTS"',
    "EBO": '"INSTALLATIONLOCATION"',
    "CON": '"PLUGIMAGE"',
    "AZD": '("TIGHTENINGTORQUES" OR "INCLUDE_TIGHTENING" OR "TIGHTENING_DATA")',
    "TD": '("TECHNICALDATA" OR "TECHNISCHEDATEN" OR "TD_OVERVIEW" OR "TD_GENERAL")',
    "TED": '("TECHNICALDATA" OR "TECHNISCHEDATEN" OR "TD_OVERVIEW" OR "TD_GENERAL")',
    "FUB": '("FUNCTIONALDESCRIPTION" OR "FUNKTIONSBESCHREIBUNG")',
    "FEB": '("FKB" OR "FEHLERBESCHREIBUNG")',
    "FKB": '("FKB" OR "FEHLERBESCHREIBUNG")',
    "SPE": '"TEXTCOLLECTION"',
    "SIT": '("SERVICEDOCUMENT" OR "SI-ENCLOSURE")',
    "SBT": '("SERVICEDOCUMENT" OR "SI-ENCLOSURE")',
    "SBS": '("Longlife" OR "operating fluids" OR "filling capacity" OR "coolant" OR "transmission fluid" OR "Betriebsstoffe" OR "Füllmengen" OR "Kühlmittel" OR "Getriebeöl" OR "Motorenöle" OR "SI-ENCLOSURE")',
    "TOOL": '"SPECIALTOOLDOCUMENT"',
    "HINT": '"REPAIRMANUALHINT"',
    "INTRO": '"INTRODUCTION"',
}

# Universal BMW Group ECU acronym -> standard schematic component designator(s) (E/F/G/U/I/RR/Motorrad)
_ECU_ACRONYM_TO_COMPONENT: dict[str, list[str]] = {
    "BDC": ["A258"],
    "BCP": ["A258", "A460"],
    "FEM": ["A173"],
    "REM": ["A174"],
    "CAS": ["A149", "A16"],
    "FRM": ["A4011", "A40"],
    "JBE": ["A4010"],
    "JBBFE": ["A4010"],
    "DME": ["A46", "A6000"],
    "DME2": ["A47", "A6001"],
    "DDE": ["A46", "A6000"],
    "DDE2": ["A47", "A6001"],
    "BMS": ["A9500", "A6000"],
    "EME": ["A155", "A242"],
    "SME": ["A151", "A311"],
    "KLE": ["A156"],
    "CCU": ["A391"],
    "DSC": ["A91", "A65"],
    "KOMBI": ["A71", "A2"],
    "EPS": ["A67"],
    "EGS": ["A85", "A7000"],
    "VTG": ["A70", "A7001"],
    "LMV": ["A70", "A153"],
    "ACSM": ["A11", "A12"],
    "ICM": ["A78"],
    "ZGM": ["A51"],
    "ZGW": ["A51"],
    "HU": ["A42"],
    "HEADUNIT": ["A42"],
    "NBT": ["A42"],
    "MGU": ["A42"],
    "IDC": ["A42"],
    "ENTRYNAV": ["A42"],
    "RAM": ["A356"],
    "KAFAS": ["A90"],
    "IHKA": ["A95", "A11"],
    "PMA": ["A190"],
    "TCB": ["A114"],
    "ATM": ["A114"],
    "SAS": ["A243"],
    "HKFM": ["A189"],
    "VDM": ["A16"],
    "FLE": ["E59", "E60"],
}

# Universal BMW Group chassis -> primary engine/drivetrain families (used by search_fluids_and_specs)
_CHASSIS_ENGINE_FAMILIES: dict[str, list[str]] = {
    # E-series & R-series
    "E46": ["M54", "M52", "M47", "M57", "N42", "N46", "S54"],
    "E60": ["N52", "N53", "N54", "N62", "M54", "M57", "N47", "S85"],
    "E61": ["N52", "N53", "N54", "N62", "M54", "M57", "N47", "S85"],
    "E65": ["N62", "N73", "M57", "M67"],
    "E70": ["N52", "N55", "N62", "N63", "M57", "N57", "S63"],
    "E71": ["N54", "N55", "N63", "M57", "N57", "S63"],
    "E84": ["N20", "N46", "N47", "N52", "N55"],
    "E87": ["N43", "N45", "N46", "N47", "N52"],
    "E90": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "M57", "N57", "S65"],
    "E91": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "M57", "N57"],
    "E92": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "M57", "N57", "S65"],
    "E93": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "N57", "S65"],
    "R56": ["N12", "N14", "N16", "N18", "N47"],
    # F-series
    "F01": ["N54", "N55", "N63", "N74", "N57"],
    "F06": ["N55", "N63", "N57", "S63"],
    "F07": ["N55", "N63", "N57"],
    "F10": ["N20", "N52", "N53", "N55", "N63", "N47", "B47", "N57", "S63"],
    "F11": ["N20", "N52", "N53", "N55", "N63", "N47", "B47", "N57"],
    "F15": ["N55", "N63", "N47", "B47", "N57", "S63"],
    "F16": ["N55", "N63", "N57", "S63"],
    "F20": ["N13", "N20", "N55", "B38", "B48", "B58", "N47", "B47"],
    "F22": ["N20", "N55", "B48", "B58", "N47", "B47"],
    "F25": ["N20", "N52", "N55", "N47", "B47", "N57"],
    "F26": ["N20", "N55", "B47", "N57"],
    "F30": ["B38", "B48", "B58", "N13", "N20", "N55", "N47", "B47", "N57"],
    "F31": ["B38", "B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F32": ["B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F34": ["B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F36": ["B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F39": ["B48", "B46", "B38", "B47"],
    "F40": ["B38", "B48", "B37", "B47"],
    "F44": ["B38", "B48", "B47"],
    "F45": ["B48", "B38", "B47"],
    "F46": ["B48", "B38", "B47"],
    "F48": ["B48", "B46", "B38", "B47"],
    "F54": ["B48", "B46", "B38", "B47"],
    "F55": ["B48", "B46", "B38", "B47"],
    "F56": ["B48", "B46", "B38", "B47"],
    "F57": ["B48", "B46", "B38", "B47"],
    "F60": ["B48", "B46", "B38", "B47"],
    "F80": ["S55"],
    "F82": ["S55"],
    "F87": ["N55", "S55"],
    "F90": ["S63"],
    # G-series, U-series & I-series
    "G01": ["B48", "B46", "B58", "B47", "B57"],
    "G02": ["B48", "B46", "B58", "B47", "B57"],
    "G05": ["B58", "B57", "N63", "S68"],
    "G06": ["B58", "B57", "N63", "S68"],
    "G07": ["B58", "B57", "N63", "S68"],
    "G11": ["B48", "B58", "B57", "N63", "N74"],
    "G12": ["B48", "B58", "B57", "N63", "N74"],
    "G20": ["B48", "B58", "B47", "B57"],
    "G21": ["B48", "B58", "B47", "B57"],
    "G22": ["B48", "B58", "B47", "B57"],
    "G26": ["B48", "B58", "B47", "HA0"],
    "G29": ["B48", "B58"],
    "G30": ["B48", "B58", "B47", "B57", "N63"],
    "G31": ["B48", "B58", "B47", "B57"],
    "G42": ["B48", "B58"],
    "G45": ["B48", "B58", "B47"],
    "G60": ["B48", "B58", "B47", "HA0"],
    "G70": ["B58", "B57", "S68", "HA0"],
    "G80": ["S58"],
    "G82": ["S58"],
    "G87": ["S58"],
    "U06": ["B38", "B48", "B47"],
    "U10": ["B38", "B48", "B47"],
    "U11": ["B38", "B48", "B47", "HA0"],
    "U25": ["B38", "B48", "B47", "HA0"],
    "I01": ["IB1", "W20"],
    "I12": ["B38", "IB1"],
    "I20": ["HA0"],
    "J01": ["HA0"],
}

_HAS_ALNUM_RE = re.compile(r"[^\W_]", flags=re.UNICODE)

_CHASSIS_OR_ENGINE_RE = re.compile(
    r"^(?:[EFGURIJK]\d{2}|RR\d{2}|[BMNS]\d{2}[A-Z]?|W20|HA0|IB1)$",
    re.IGNORECASE,
)

_NEGATED_REPLACE_RE = re.compile(
    r"\b(?:do\s+not|don'?t|never|not\s+necessary\s+to|no\s+need\s+to|nicht(?:\s+zu)?|keinesfalls)\s+"
    r"(?:replace|renew|ersetzen|erneuern)\b",
    re.IGNORECASE,
)
_POSITIVE_REPLACE_RE = re.compile(r"\b(?:replace|renew|ersetzen|erneuern|dehnschraube)\b", re.IGNORECASE)


def _fts_sanitize(query: str) -> str:
    """Sanitizes free-text or BMW component IDs into safe FTS5 query clauses.

    Preserves Unicode letters (German umlauts like Kühlmittel, Öl, Entlüftung) and
    starred BMW connector IDs like 'X258*1B' or 'A258*10B' as tight FTS5 phrases.
    Strips leading/trailing dashes/underscores and drops punctuation-only tokens.
    """
    parts: list[str] = []
    for raw_tok in re.findall(r"[\w-]+\*[\w-]+|[\w-]+", query or "", flags=re.UNICODE):
        if "*" in raw_tok:
            sub = [p.strip("-_") for p in raw_tok.split("*")]
            sub = [p for p in sub if p and _HAS_ALNUM_RE.search(p)]
            if sub:
                parts.append('"' + " ".join(sub) + '"')
        else:
            tok = raw_tok.strip("-_")
            if tok and _HAS_ALNUM_RE.search(tok):
                parts.append(f'"{tok}"')
    return " AND ".join(parts)


def _expand_model_filter_fts(model_filter: str) -> str:
    """Builds an FTS5 clause for model_filter with BMW chassis family alias expansion."""
    raw = (model_filter or "").strip()
    if not raw:
        return ""
    tokens = [t.strip("-_") for t in re.findall(r"[\w-]+", raw, flags=re.UNICODE)]
    tokens = [t for t in tokens if t and _HAS_ALNUM_RE.search(t)]
    if not tokens:
        return ""
    clauses: list[str] = []
    for tok in tokens:
        m_fam = re.match(r"^([EFGURIJK])(\d)X$", tok, re.IGNORECASE)
        if m_fam:
            # Expand chassis family (e.g. F4X -> F4X OR F40 OR F040 ... F49 OR F049) (#599)
            ltr = m_fam.group(1).upper()
            dec = m_fam.group(2)
            fam_terms = [f'"{ltr}{dec}X"']
            for d2 in "0123456789":
                fam_terms.append(f'"{ltr}{dec}{d2}"')
                fam_terms.append(f'"{ltr}0{dec}{d2}"')
            clauses.append("(" + " OR ".join(fam_terms) + ")")
            continue
        m4 = re.match(r"^([EFGURIJK])0(\d{2})$", tok, re.IGNORECASE)
        if m4:
            short_u = f"{m4.group(1).upper()}{m4.group(2)}"
            long_u = tok.upper()
            fam = f"{m4.group(1).upper()}{m4.group(2)[0]}x"
            clauses.append(f'("{short_u}" OR "{long_u}" OR "{fam}")')
            continue
        m = re.match(r"^([EFGURIJK])(\d)(\d)$", tok, re.IGNORECASE)
        if m:
            # Symmetrically include 4-char padded chassis code (e.g. F48 -> F48 OR F048 OR F4x, #598)
            ltr = m.group(1).upper()
            d1, d2 = m.group(2), m.group(3)
            code_u = f"{ltr}{d1}{d2}"
            long_u = f"{ltr}0{d1}{d2}"
            fam = f"{ltr}{d1}x"
            clauses.append(f'("{code_u}" OR "{long_u}" OR "{fam}")')
        elif re.match(r"^RR\d{2}$", tok, re.IGNORECASE):
            code_u = tok.upper()
            clauses.append(f'("{code_u}" OR "{code_u[:3]}x")')
        else:
            clauses.append(f'"{tok}"')
    return " AND ".join(clauses)


def build_dtc_lookup_variants(fault_hex: str) -> tuple[dict[str, Any] | None, str, str, list[str]]:
    """Validates a 1-to-8 hex digit BMW DTC and returns `(error_or_none, original_hex, dec_str, hex_variants)`.

    Preserves the caller's original hex width (e.g. '2AAF', '02AAF', '002AAF', '00002AAF', 'A')
    as `original_hex` and places it first in `hex_variants`, followed by canonical stripped/4/6/8-digit
    variants so Python and C# PRG/ABL lookups agree across leading-zero widths (P1-46).
    """
    norm = (fault_hex or "").strip().upper().removeprefix("0X")
    if not norm:
        return {"ok": False, "error": "fault_hex is required"}, "", "", []
    if not re.fullmatch(r"[0-9A-F]{1,8}", norm):
        return (
            {
                "ok": False,
                "error": f"Invalid fault_hex '{fault_hex}': expected 1 to 8 hexadecimal digits (16-bit or 24-bit BMW DTC).",
                "fault_hex": norm,
            },
            norm,
            "",
            [],
        )
    stripped = norm.lstrip("0") or "0"
    if stripped == "0" or len(stripped) > 6:
        return (
            {
                "ok": False,
                "error": f"Invalid fault_hex '{fault_hex}': must be a non-zero 16-bit or 24-bit BMW DTC.",
                "fault_hex": norm,
            },
            norm,
            "",
            [],
        )
    val = int(stripped, 16)
    dec_str = str(val)
    candidates: list[str] = [norm, stripped]
    if len(stripped) <= 4:
        candidates.append(stripped.zfill(4))
    if len(stripped) <= 6:
        candidates.append(stripped.zfill(6))
    candidates.append(stripped.zfill(8))
    hex_variants = [t for t in dict.fromkeys(candidates) if t]
    return None, norm, dec_str, hex_variants


def parse_fault_hex_query(fault_hex: str) -> tuple[dict[str, Any] | None, str, str, list[str]]:
    """Validates and expands a BMW 16-bit/24-bit DTC hex string into normalized hex, decimal, and prioritized FTS search terms.

    Returns `(error_payload_or_none, display_hex, dec_str, terms)`.
    """
    err, display_hex, dec_str, hex_variants = build_dtc_lookup_variants(fault_hex)
    if err is not None:
        return err, display_hex, dec_str, []
    # Prioritize exact hex variants BEFORE decimal mentions so incidental numbers never displace exact hex DTC cards (#528)
    terms = [t for t in dict.fromkeys(hex_variants + [dec_str]) if t]
    return None, display_hex, dec_str, terms


def _detect_replace_bolt(text: str) -> bool:
    """Detects bolt/fastener replacement requirement clause-by-clause so a negation for another part
    (e.g. 'Replace bolt. Do not replace washer.' or 'Replace bolt (do not oil)') does not cancel replace_bolt=True (#266)."""
    if not text:
        return False
    clauses = re.split(
        r"[.;\n()]+|\b(?:and|und|but|aber|however|jedoch)\b|,\s*(?=(?:do\s+not|don'?t|never|nicht|keinesfalls|replace|renew|ersetzen|erneuern|not\s+reusable)\b)",
        text,
        flags=re.IGNORECASE,
    )
    for cl in clauses:
        cl_s = cl.strip()
        if not cl_s:
            continue
        if _POSITIVE_REPLACE_RE.search(cl_s) and not _NEGATED_REPLACE_RE.search(cl_s):
            return True
    return False


def parse_pinout_table(xml_text: str) -> list[dict[str, Any]]:
    """Parses BMW ISTA <PINASSIGNMENTS> (<PINTABLE> and <PLUGTABLE>) into structured rows.

    Returns a list of dicts: [{pin, type, signal, description, connector}].
    """
    rows: list[dict[str, Any]] = []
    if not xml_text:
        return rows
    # Strip XML comments so commented-out example pinouts never leak as real pins (#744)
    xml_text = re.sub(r"<!--.*?-->", "", xml_text, flags=re.DOTALL)

    def _extract_conn_id(chunk_xml: str, *, use_last: bool = False) -> str:
        if use_last:
            headings = [
                _clean_xml_inline(m_h.group(1))
                for m_h in re.finditer(
                    r"<(?:[A-Za-z0-9_-]+:)?HEADING(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</(?:[A-Za-z0-9_-]+:)?HEADING>",
                    chunk_xml,
                    re.IGNORECASE | re.DOTALL,
                )
            ]
            candidates = list(reversed(headings))
        else:
            first_h = _tag_text(chunk_xml, "HEADING")
            candidates = [first_h] if first_h else []
        for heading in candidates:
            if not heading:
                continue
            m_conn = re.search(r"\b([A-Z]\d+\*[0-9A-Za-z]+)\b", heading, re.IGNORECASE)
            if m_conn:
                return m_conn.group(1).upper()
            for m_c in re.finditer(r"\b([A-Z]\d+[A-Za-z]?)\b", heading, re.IGNORECASE):
                cand = m_c.group(1).upper()
                if not _CHASSIS_OR_ENGINE_RE.fullmatch(cand):
                    return cand
        return ""

    # 1. Extract connector metadata from <*:PLUGTABLE> for fallback or enrichment (#745: support XML namespace prefix)
    plug_entries: list[dict[str, Any]] = []
    for m_plug in re.finditer(
        r"<(?:[A-Za-z0-9_-]+:)?PLUGROW\b(?:[^>/]|/(?!>))*>(.*?)</(?:[A-Za-z0-9_-]+:)?PLUGROW>",
        xml_text,
        re.IGNORECASE | re.DOTALL,
    ):
        blk = m_plug.group(1)
        pnum = _tag_text(blk, "PLUGNUMBER")
        ptype = _tag_text(blk, "PLUGTYPE")
        pdesc = _tag_text(blk, "PLUGDESCRIPTION")
        if pnum or pdesc:
            plug_entries.append(
                {
                    "pin": pnum,
                    "type": ptype,
                    "signal": "",
                    "description": pdesc,
                    "connector": pnum,
                }
            )

    # 2. Extract all <*:PINS> sections AND any standalone <*:PINTABLE> blocks outside <PINS> (#447, #448, #449, #741, #742)
    pins_re = re.compile(
        r"<(?:[A-Za-z0-9_-]+:)?PINS\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?PINS>",
        re.IGNORECASE | re.DOTALL,
    )
    pintbl_re = re.compile(
        r"<(?:[A-Za-z0-9_-]+:)?PINTABLE\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?PINTABLE>",
        re.IGNORECASE | re.DOTALL,
    )
    pins_sections = list(pins_re.finditer(xml_text))
    blocks: list[tuple[str, str, tuple[str, ...]]] = []
    covered_spans: list[tuple[int, int]] = []
    if pins_sections:
        for m_sec in pins_sections:
            covered_spans.append((m_sec.start(), m_sec.end()))
            sec_attrs = m_sec.group(1)
            sec_xml = m_sec.group(2)
            sec_val = _extract_validity_attr(sec_attrs)
            sub_tables = list(pintbl_re.finditer(sec_xml))
            # Section-level heading is only the part BEFORE the first <PINTABLE> when multiple tables exist (#741)
            sec_prefix_xml = sec_xml[: sub_tables[0].start()] if sub_tables else sec_xml
            sec_conn_id = _extract_conn_id(sec_prefix_xml) or (
                _extract_conn_id(sec_xml) if len(sub_tables) <= 1 else ""
            )
            if not sec_conn_id and len(plug_entries) == 1:
                sec_conn_id = plug_entries[0]["connector"]
            if sub_tables:
                prev_end = 0
                for m_st in sub_tables:
                    tbl_body = m_st.group(2)
                    between_xml = sec_xml[prev_end : m_st.start()]
                    tbl_conn_id = (
                        _extract_conn_id(tbl_body)
                        or _extract_conn_id(between_xml, use_last=True)
                        or sec_conn_id
                    )
                    prev_end = m_st.end()
                    tbl_own_val = _extract_validity_attr(m_st.group(1))
                    parent_vals = tuple(v for v in (sec_val, tbl_own_val) if v)
                    blocks.append((tbl_conn_id, tbl_body, parent_vals))
            else:
                blocks.append((sec_conn_id, sec_xml, (sec_val,) if sec_val else ()))
    # Also include any standalone <PINTABLE> outside <PINS> spans (#448)
    for m_pt in pintbl_re.finditer(xml_text):
        if any(s <= m_pt.start() and m_pt.end() <= e for s, e in covered_spans):
            continue
        tbl_body = m_pt.group(2)
        conn_id = _extract_conn_id(tbl_body) or (plug_entries[0]["connector"] if len(plug_entries) == 1 else "")
        tbl_val = _extract_validity_attr(m_pt.group(1))
        blocks.append((conn_id, tbl_body, (tbl_val,) if tbl_val else ()))

    for conn_id, sec_xml, parent_vals in blocks:
        block_val = parent_vals[-1] if parent_vals else ""
        # Pair <*:PINROW1> with optional immediately following <*:PINROW2> strictly within the same table (#275, #447, #743)
        row_matches = list(
            re.finditer(
                r"<(?:[A-Za-z0-9_-]+:)?(PINROW1|PINROW2|PINROW)\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?\1>",
                sec_xml,
                re.IGNORECASE | re.DOTALL,
            )
        )
        idx = 0
        while idx < len(row_matches):
            tag_name = row_matches[idx].group(1).upper()
            row_attrs = row_matches[idx].group(2)
            blk = row_matches[idx].group(3)
            if tag_name == "PINROW2":
                idx += 1
                continue

            pin = _tag_text(blk, "PINPIN") or _tag_text(blk, "PIN")
            ptype = _tag_text(blk, "PINTYPE") or _tag_text(blk, "TYPE")
            pdesc = _tag_text(blk, "PINDESCRIPTION") or _tag_text(blk, "DESCRIPTION")
            pport = _tag_text(blk, "PINPORT") or _tag_text(blk, "SIGNAL")
            sig_type = _tag_text(blk, "PINTESTERDISPLAY")
            hints = _tag_text(blk, "PINMEASURINGHINTS")
            row_val = (
                _extract_validity_attr(row_attrs)
                or _tag_text(blk, "VALIDITIES")
                or _tag_text(blk, "VALIDITY")
                or _tag_text(blk, "PINVALIDITY")
            )

            if tag_name == "PINROW1" and idx + 1 < len(row_matches) and row_matches[idx + 1].group(1).upper() == "PINROW2":
                row2_attrs = row_matches[idx + 1].group(2)
                blk2 = row_matches[idx + 1].group(3)
                row2_val = (
                    _extract_validity_attr(row2_attrs)
                    or _tag_text(blk2, "VALIDITIES")
                    or _tag_text(blk2, "VALIDITY")
                    or _tag_text(blk2, "PINVALIDITY")
                )
                # Do NOT merge PINROW2 hints/signal from a different model variant into PINROW1 (#743 [P1])
                row2_conflicts_variant = bool(row2_val and row_val and row2_val.strip().lower() != row_val.strip().lower())
                if not row2_conflicts_variant:
                    sig_type = _tag_text(blk2, "PINTESTERDISPLAY") or sig_type
                    hints = _tag_text(blk2, "PINMEASURINGHINTS") or hints
                    if not row_val and row2_val:
                        row_val = row2_val
                idx += 2
            else:
                idx += 1
            if not row_val:
                row_val = block_val

            if not (pin or pdesc or pport):
                continue

            signal_parts = [p for p in (pport, sig_type) if p]
            signal = " | ".join(signal_parts)
            desc = f"{pdesc} ({hints})" if (pdesc and hints) else (pdesc or hints)
            entry: dict[str, Any] = {
                "pin": pin,
                "type": ptype,
                "signal": signal,
                "description": desc,
            }
            if conn_id:
                entry["connector"] = conn_id
            if row_val:
                entry["validity"] = row_val
            if parent_vals:
                entry["_parent_validities"] = parent_vals
            rows.append(entry)

    # Do NOT return <PLUGTABLE> connector descriptions as fake pinout rows (P2-93).
    return rows


_OPEN_TAG_WITH_VAL_RE = re.compile(
    r"<([A-Za-z0-9_:-]+)\b((?:[^>/]|/(?!>))*\b(?:VALIDITYINFO|VALIDITIES|VALIDITY)\s*=\s*(?:\"[^\"]+\"|'[^']+')[^>]*)>",
    re.IGNORECASE,
)

_TT_TOKEN_RE = re.compile(
    r"<(?:[A-Za-z0-9_-]+:)?ROW\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?ROW>"
    r"|<(/?)(?:[A-Za-z0-9_-]+:)?(TABLE|TBODY|THEAD|SECTION)\b((?:[^>/]|/(?!>))*)(/?)>",
    re.IGNORECASE | re.DOTALL,
)


# Some tables put a procedure step into the SCREW column ("2. Loosen screws"); that is not a new screw position
_SCREW_STEP_RE = re.compile(
    r"\d{1,2}\s*[.)]\s*(?:re-?)?(?:loosen|slacken|release|unscrew|undo|tighten|turn|(?:schrauben?\s+)?(?:l\u00f6sen|anziehen))\b",
    re.IGNORECASE,
)


def _merge_validity_levels(*groups: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Combines multi-level validity strings outer-to-inner, deduplicating while preserving order (#48)."""
    out: list[str] = []
    seen: set[str] = set()
    for grp in groups:
        for raw in grp:
            s = str(raw or "").strip()
            if s and s not in seen:
                seen.add(s)
                out.append(s)
    return tuple(out)


def _collect_enclosing_validity_spans(xml_text: str) -> list[tuple[int, int, tuple[str, ...]]]:
    """Computes `(start, end, validities)` spans for all XML elements carrying a validity attribute (#48)."""
    if not xml_text:
        return []
    tag_names: set[str] = set()
    for m in _OPEN_TAG_WITH_VAL_RE.finditer(xml_text):
        if not m.group(0).rstrip().endswith("/>"):
            tag_names.add(m.group(1))
    if not tag_names:
        return []
    alt = "|".join(re.escape(n) for n in sorted(tag_names, key=len, reverse=True))
    tag_re = re.compile(rf"<(/?)({alt})\b((?:[^>/]|/(?!>))*)(/?)>", re.IGNORECASE)
    stacks: dict[str, list[tuple[int, tuple[str, ...]]]] = {}
    spans: list[tuple[int, int, tuple[str, ...]]] = []
    for m in tag_re.finditer(xml_text):
        is_close = bool(m.group(1))
        tname = m.group(2).lower()
        attrs = m.group(3)
        is_self = bool(m.group(4))
        if is_self:
            continue
        if not is_close:
            vals = tuple(_extract_all_validity_attrs(attrs, collapse_ws=True))
            stacks.setdefault(tname, []).append((m.start(), vals))
        else:
            st = stacks.get(tname)
            if st:
                start_pos, vals = st.pop()
                if vals:
                    spans.append((start_pos, m.end(), vals))
    # Any unclosed outer container tags still enclose up to end of xml_text
    end_all = len(xml_text)
    for st in stacks.values():
        for start_pos, vals in st:
            if vals:
                spans.append((start_pos, end_all, vals))
    spans.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    return spans


def _enclosing_validities_for_span(
    spans: list[tuple[int, int, tuple[str, ...]]],
    start: int,
    end: int,
) -> tuple[str, ...]:
    """Returns outer-to-inner validity constraints from elements strictly enclosing `(start, end)`."""
    if not spans:
        return ()
    groups: list[tuple[str, ...]] = []
    for s, e, vals in spans:
        if s < start and end <= e:
            groups.append(vals)
    return _merge_validity_levels(*groups)


def _extract_torques_from_xml(
    xml_text: str,
    doc_id: str,
    doc_title: str,
    query_tokens: list[str],
    model_tokens: list[str],
) -> list[dict[str, Any]]:
    """Extracts structured torque entries from both <TIGHTENINGTORQUES> and <tigh:INCLUDE_TIGHTENING>."""
    entries: list[dict[str, Any]] = []
    if not xml_text:
        return entries
    # Strip XML comments so commented-out torque blocks never leak as live specs
    xml_text = re.sub(r"<!--.*?-->", "", xml_text, flags=re.DOTALL)
    q_low = [t.lower() for t in query_tokens if len(t) >= 2]
    m_low = [t.lower() for t in model_tokens if len(t) >= 2]
    enclosing_spans = _collect_enclosing_validity_spans(xml_text)

    # Format A: Modern Tightening_Mod (<*:INCLUDE_TIGHTENING> / standalone <*:TIGHTENING> blocks with any namespace prefix, #263, #264)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?(?:INCLUDE_TIGHTENING|TIGHTENING)\b", xml_text, re.IGNORECASE):
        inc_matches = list(
            re.finditer(
                r"<(?:[A-Za-z0-9_-]+:)?INCLUDE_TIGHTENING\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?INCLUDE_TIGHTENING>",
                xml_text,
                re.IGNORECASE | re.DOTALL,
            )
        )
        inc_spans = [(m.start(), m.end()) for m in inc_matches]
        standalone_tigh = [
            m
            for m in re.finditer(
                r"<(?:[A-Za-z0-9_-]+:)?TIGHTENING\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENING>",
                xml_text,
                re.IGNORECASE | re.DOTALL,
            )
            if not any(s <= m.start() and m.end() <= e for s, e in inc_spans)
        ]
        all_containers = sorted(inc_matches + standalone_tigh, key=lambda m: m.start())
        for m_inc in all_containers:
            attrs = m_inc.group(1)
            inc_body = m_inc.group(2)
            m_lid = re.search(r'LINKID\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', attrs, re.IGNORECASE)
            link_id = (m_lid.group(1) or m_lid.group(2) or "") if m_lid else ""
            ancestor_vals = _enclosing_validities_for_span(enclosing_spans, m_inc.start(), m_inc.end())
            inc_attr_vals = _extract_all_validity_attrs(attrs, collapse_ws=True)

            tigh_blocks = list(
                re.finditer(
                    r"<(?:[A-Za-z0-9_-]+:)?TIGHTENING\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENING>",
                    inc_body,
                    re.IGNORECASE | re.DOTALL,
                )
            )
            inc_prefix_vals: list[str] = []
            if tigh_blocks:
                inc_prefix_vals = _extract_all_validity_tags(inc_body[: tigh_blocks[0].start()])
            else:
                tigh_blocks = [m_inc]

            for m_tb in tigh_blocks:
                tb_attrs = m_tb.group(1)
                tb_body = m_tb.group(2)
                tb_attr_vals = _extract_all_validity_attrs(tb_attrs, collapse_ws=True)
                tb_tag_vals = _extract_all_validity_tags(tb_body)

                component = _tag_text(tb_body, "CONNECTION")
                dimension = _tag_text(tb_body, "DIMENSION")
                # Collect ALL <REMARK> and <NOTE> elements instead of only the first (#267)
                extra_notes: list[str] = []
                for n_tag in ("REMARK", "NOTE"):
                    for m_n in re.finditer(
                        rf"<(?:[A-Za-z0-9_-]+:)?{n_tag}\b(?:[^>/]|/(?!>))*>(.*?)</(?:[A-Za-z0-9_-]+:)?{n_tag}>",
                        tb_body,
                        re.IGNORECASE | re.DOTALL,
                    ):
                        nt = _clean_xml_inline(m_n.group(1))
                        if nt and nt not in extra_notes:
                            extra_notes.append(nt)

                values: list[str] = []
                notes_list: list[str] = []
                td_attr_vals: list[str] = []
                for m_td in re.finditer(
                    r"<(?:[A-Za-z0-9_-]+:)?TIGHTENING_DATA\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENING_DATA>",
                    tb_body,
                    re.IGNORECASE | re.DOTALL,
                ):
                    td_attr_vals.extend(_extract_all_validity_attrs(m_td.group(1), collapse_ws=True))
                    td_xml = m_td.group(2)
                    desc = _tag_text(td_xml, "DESCRIPTION")
                    val = _tag_text(td_xml, "VALUE")
                    unit = _tag_text(td_xml, "UNIT")
                    txt_val = _tag_text(td_xml, "TEXTVALUE")
                    min_v = _tag_text(td_xml, "MINVALUE")
                    max_v = _tag_text(td_xml, "MAXVALUE")

                    if val:
                        num_str = f"{val} {unit}".strip()
                        values.append(f"{desc}: {num_str}" if desc else num_str)
                    elif min_v and max_v:
                        rng = f"{min_v}-{max_v} {unit}".strip()
                        values.append(f"{desc}: {rng}" if desc else rng)
                    elif min_v:
                        rng = f"min {min_v} {unit}".strip()
                        values.append(f"{desc}: {rng}" if desc else rng)
                    elif max_v:
                        rng = f"max {max_v} {unit}".strip()
                        values.append(f"{desc}: {rng}" if desc else rng)
                    elif txt_val:
                        values.append(f"{desc}: {txt_val}" if desc else txt_val)
                    elif desc:
                        notes_list.append(desc)

                # Conjunctively preserve all validity levels: ancestor -> INCLUDE_TIGHTENING -> TIGHTENING -> TIGHTENING_DATA (#48)
                val_levels = _merge_validity_levels(
                    ancestor_vals,
                    inc_attr_vals,
                    inc_prefix_vals,
                    tb_attr_vals,
                    tb_tag_vals,
                    td_attr_vals,
                )
                validity = "; ".join(val_levels)

                for nt in extra_notes:
                    if nt not in notes_list:
                        notes_list.append(nt)

                joined_notes = "; ".join(notes_list)
                combined_text = "; ".join(
                    p for p in (component, dimension, "; ".join(values), joined_notes, validity) if p
                ).lower()
                if not (component or values):
                    continue

                replace_bolt = _detect_replace_bolt(combined_text)
                score = sum(2 for t in q_low if t in combined_text) + sum(1 for t in m_low if t in combined_text)
                if any(t in doc_title.lower() for t in q_low):
                    score += 1

                notes_trunc = len(joined_notes) > 400
                entries.append(
                    {
                        "doc_id": doc_id,
                        "doc_title": doc_title,
                        "link_id": link_id,
                        "component": component or doc_title,
                        "bolt_thread": dimension,
                        "torque_values": values,
                        "replace_bolt": replace_bolt,
                        "notes": joined_notes[:400],
                        **({"notes_truncated": True} if notes_trunc else {}),
                        "validity": validity[:200],
                        "_full_validity": validity,
                        "_validity_levels": val_levels,
                        "_score": score,
                    }
                )

    # Format B: Classic <TIGHTENINGTORQUES> (<TABLE>...<TBODY><ROW>) anywhere in document (not just first 600 chars!)
    for m_tt in re.finditer(
        r"<(?:[A-Za-z0-9_-]+:)?TIGHTENINGTORQUES\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENINGTORQUES>",
        xml_text,
        re.IGNORECASE | re.DOTALL,
    ):
        tt_attrs = m_tt.group(1)
        tt_xml = m_tt.group(2)
        tt_ancestor_vals = _enclosing_validities_for_span(enclosing_spans, m_tt.start(), m_tt.end())
        tt_attr_vals = _extract_all_validity_attrs(tt_attrs, collapse_ws=True)
        first_struct = _TT_TOKEN_RE.search(tt_xml)
        tt_hdr_vals = _extract_all_validity_tags(tt_xml[: first_struct.start()] if first_struct else "")
        tt_base_vals = _merge_validity_levels(tt_ancestor_vals, tt_attr_vals, tt_hdr_vals)

        current_entry: dict[str, Any] | None = None
        current_row_own_vals: tuple[str, ...] = ()
        # Position opened by a row that has only SCREW / ADDRESS / validity; its torque steps follow in later rows
        pending: tuple[str, str, tuple[str, ...], tuple[str, ...]] | None = None
        container_stack: list[tuple[str, tuple[str, ...]]] = []

        for m_tok in _TT_TOKEN_RE.finditer(tt_xml):
            if m_tok.group(4) is not None:
                # Structural boundary: TABLE / TBODY / THEAD / SECTION (#48, #49)
                is_close = bool(m_tok.group(3))
                tag_u = m_tok.group(4).upper()
                c_attrs = m_tok.group(5) or ""
                is_self = bool(m_tok.group(6))
                # Always reset merge context at table/tbody/thead/section boundaries (#49)
                current_entry = None
                pending = None
                current_row_own_vals = ()
                if is_self:
                    continue
                if not is_close:
                    c_vals = tuple(_extract_all_validity_attrs(c_attrs, collapse_ws=True))
                    container_stack.append((tag_u, c_vals))
                else:
                    for idx_s in range(len(container_stack) - 1, -1, -1):
                        if container_stack[idx_s][0] == tag_u:
                            del container_stack[idx_s:]
                            break
                continue

            row_attrs = m_tok.group(1) or ""
            row_xml = m_tok.group(2) or ""
            if re.search(r"<(?:[A-Za-z0-9_-]+:)?(?:TYPEHEADER|TORQUEHEADER)\b", row_xml, re.IGNORECASE):
                # Reset merge context at header rows so subsequent rows never merge across headers (#49)
                current_entry = None
                pending = None
                current_row_own_vals = ()
                continue
            rel = _tag_text(row_xml, "RELATION")
            addr = _tag_text(row_xml, "ADDRESS")
            screw = _tag_text(row_xml, "SCREW")
            op_step = _tag_text(row_xml, "OPERATINGSTEP")
            # Capture ALL row-level validities: ROW attributes AND child <VALIDITIES>/<VALIDITY>/<VALIDITYINFO> (#48)
            row_own_vals = _merge_validity_levels(
                _extract_all_validity_attrs(row_attrs, collapse_ws=True),
                _extract_all_validity_tags(row_xml),
            )
            stack_vals = _merge_validity_levels(*(c_vals for _, c_vals in container_stack))
            row_levels = _merge_validity_levels(tt_base_vals, stack_vals, row_own_vals)
            validities = "; ".join(row_levels)

            # Preserve multi-step torque lines inside <TORQUE><P>...</P><P>...</P></TORQUE> BEFORE flattening
            m_tq = re.search(
                r"<(?:[A-Za-z0-9_-]+:)?TORQUE(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</(?:[A-Za-z0-9_-]+:)?TORQUE>",
                row_xml,
                re.IGNORECASE | re.DOTALL,
            )
            t_vals: list[str] = []
            if m_tq:
                raw_tq = re.sub(
                    r"</(?:[A-Za-z0-9_-]+:)?(?:P|PARAGRAPH|LI|DIV|ROW)>|<BR\s*/?>",
                    "\n",
                    m_tq.group(1),
                    flags=re.IGNORECASE,
                )
                for chunk in re.split(r"[\r\n]+", raw_tq):
                    cleaned = _clean_xml_inline(chunk)
                    if cleaned:
                        t_vals.append(cleaned)
            torque = " ".join(t_vals)
            if not (rel or torque or op_step):
                if (addr or screw or row_own_vals) and not _SCREW_STEP_RE.match(screw):
                    current_entry = None
                    current_row_own_vals = ()
                    pending = (addr, screw, row_levels, row_own_vals)
                continue

            position_unclear = False
            if pending is not None:
                p_addr, p_screw, p_levels, p_own_vals = pending
                pending = None
                if not rel and not screw and (not addr or addr == p_addr):
                    if not row_own_vals or [v.lower() for v in row_own_vals] == [v.lower() for v in p_own_vals]:
                        addr, screw = addr or p_addr, p_screw
                        row_levels, row_own_vals = p_levels, p_own_vals
                        validities = "; ".join(row_levels)
                        position_unclear = not (addr or screw)
                    else:
                        position_unclear = True

            # Merge multi-step continuation rows (empty RELATION & empty SCREW) into the previous torque entry
            # ONLY when:
            # - row has NO explicit address (unaddressed stage 2 continuation), OR
            # - BOTH previous entry and row have a confirmed matching NON-EMPTY link_id/address (#49)
            # AND row does not introduce a new/conflicting validity (#88, #265, #48)!
            if current_entry is None:
                same_addr = False
            elif not addr:
                same_addr = True
            else:
                prev_lid = str(current_entry.get("link_id") or "").strip()
                same_addr = bool(prev_lid) and addr.strip() == prev_lid

            if current_entry is None:
                same_val = False
            elif not row_own_vals:
                same_val = True
            else:
                same_val = bool(current_row_own_vals) and tuple(
                    v.strip().lower() for v in row_own_vals
                ) == tuple(v.strip().lower() for v in current_row_own_vals)

            if not rel and not screw and current_entry is not None and same_addr and same_val:
                for tv in t_vals:
                    step_str = f"{op_step}: {tv}" if (op_step and op_step.lower() not in tv.lower()) else tv
                    current_entry["torque_values"].append(step_str)
                if op_step and not t_vals:
                    prev_notes = current_entry.get("notes") or ""
                    current_entry["notes"] = (f"{prev_notes}; {op_step}" if prev_notes else op_step)[:240]
                cont_low = f"{op_step} {torque}".lower()
                if _detect_replace_bolt(cont_low):
                    current_entry["replace_bolt"] = True
                current_entry["_score"] += sum(2 for t in q_low if t in cont_low)
                continue

            if addr and rel.startswith(addr):
                rel_clean = rel[len(addr) :].strip()
            else:
                rel_clean = rel

            combined_text = " ".join([rel_clean, screw, op_step, torque, validities]).lower()
            replace_bolt = _detect_replace_bolt(combined_text)
            score = sum(2 for t in q_low if t in combined_text) + sum(1 for t in m_low if t in combined_text)

            entry = {
                "doc_id": doc_id,
                "doc_title": doc_title,
                "link_id": addr,
                "component": rel_clean or doc_title,
                "bolt_thread": screw,
                "torque_values": t_vals,
                "replace_bolt": replace_bolt,
                "notes": op_step[:240],
                "validity": validities[:200],
                "_full_validity": validities,
                "_validity_levels": row_levels,
                "_score": score,
            }
            if position_unclear:
                entry["position_unclear"] = "The source rows do not state which bolt this value belongs to; check the document."
            entries.append(entry)
            current_entry = entry
            current_row_own_vals = row_own_vals

    return entries


def _extract_fluid_specs_from_xml(
    xml_text: str,
    doc_id: str,
    doc_type: str,
    doc_title: str,
    query_tokens: list[str],
    model_tokens: list[str],
) -> list[dict[str, Any]]:
    """Extracts structured fluid/technical data specs from TD, TD_OVERVIEW, SI-ENCLOSURE, SERVICEDOCUMENT, REP."""
    specs: list[dict[str, Any]] = []
    if not xml_text:
        return specs
    # Strip XML comments so commented-out fluid/spec blocks never leak as live specs
    xml_text = re.sub(r"<!--.*?-->", "", xml_text, flags=re.DOTALL)
    q_low = [t.lower() for t in query_tokens if len(t) >= 2]
    m_low = [t.lower() for t in model_tokens if len(t) >= 2]

    # 1. Modern <*:TD_GENERAL> blocks with any namespace prefix (#263, #271)
    enclosing_spans = _collect_enclosing_validity_spans(xml_text)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?TD_GENERAL\b", xml_text, re.IGNORECASE):
        td_gen_rows: list[dict[str, Any]] = []
        for m_td in re.finditer(
            r"<(?:[A-Za-z0-9_-]+:)?TD_GENERAL\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TD_GENERAL>",
            xml_text,
            re.IGNORECASE | re.DOTALL,
        ):
            attrs = m_td.group(1)
            body = m_td.group(2)
            val_levels = _merge_validity_levels(
                _enclosing_validities_for_span(enclosing_spans, m_td.start(), m_td.end()),
                _extract_all_validity_attrs(attrs, collapse_ws=True),
                _extract_all_validity_tags(body),
            )
            validity = "; ".join(val_levels)
            desc = _tag_text(body, "DESCRIPTION")
            defn = _tag_text(body, "DEFINITION")
            cond_spec = _tag_text(body, "SPECIFICATION")
            val_txt = _tag_text(body, "TEXTVALUE")
            val_num = _tag_text(body, "VALUE")
            unit = _tag_text(body, "UNIT")
            value_str = f"{val_num} {unit}".strip() if val_num else val_txt
            if not value_str:
                value_str = _tag_text(body, "TECHNICALDATA")
            if not (desc or value_str):
                continue
            combined = " ".join([desc, defn, cond_spec, value_str, validity, doc_title]).lower()
            score = sum(2 for t in q_low if t in combined) + sum(2 for t in m_low if t in combined)
            if score == 0 and (q_low or m_low):
                continue
            spec_rec: dict[str, Any] = {
                "doc_id": doc_id,
                "doc_type": doc_type,
                "doc_title": doc_title,
                "parameter": f"{desc} — {cond_spec}".strip(" —") if cond_spec and cond_spec.lower() != desc.lower() else desc,
                "value": value_str[:200],
                "validity": validity[:200],
                "_full_validity": validity,
                "_validity_levels": val_levels,
                "_score": score,
            }
            if defn:
                spec_rec["definition"] = defn[:240]
            td_gen_rows.append(spec_rec)
        td_gen_rows.sort(key=lambda r: r["_score"], reverse=True)
        specs.extend(td_gen_rows)

    # 2. Classic <TECHNICALDATA> table rows anywhere in document (#268, #269, #270, #48)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?TECHNICALDATA\b", xml_text, re.IGNORECASE):
        doc_hdr = _doc_header_slice(xml_text)
        doc_vals = _merge_validity_levels(
            _extract_all_validity_attrs(doc_hdr, collapse_ws=True),
            _extract_all_validity_tags(doc_hdr),
        )
        td_rows: list[dict[str, Any]] = []
        for m_row in re.finditer(
            r"<(?:[A-Za-z0-9_-]+:)?ROW\b((?:[^>/]|/(?!>))*)>(.*?)</(?:[A-Za-z0-9_-]+:)?ROW>",
            xml_text,
            re.IGNORECASE | re.DOTALL,
        ):
            rattrs = m_row.group(1)
            rxml = m_row.group(2)
            rel = _tag_text(rxml, "RELATION")
            unit = _tag_text(rxml, "UNIT")
            meas = _tag_text(rxml, "MEASURE")
            row_levels = _merge_validity_levels(
                doc_vals,
                _enclosing_validities_for_span(enclosing_spans, m_row.start(), m_row.end()),
                _extract_all_validity_attrs(rattrs, collapse_ws=True),
                _extract_all_validity_tags(rxml),
            )
            eff_val = "; ".join(row_levels)
            if not (rel and (meas or unit)):
                continue
            unit_present = bool(unit and re.search(rf"(?<![A-Za-z]){re.escape(unit)}(?![A-Za-z0-9])", meas, re.IGNORECASE))
            val = f"{meas} {unit}".strip() if (unit and not unit_present) else (meas or unit)
            combined = f"{rel} {val} {eff_val} {doc_title}".lower()
            score = sum(2 for t in q_low if t in combined) + sum(1 for t in m_low if t in combined)
            if (q_low or m_low) and score == 0:
                continue
            td_rows.append(
                {
                    "doc_id": doc_id,
                    "doc_type": doc_type,
                    "doc_title": doc_title,
                    "parameter": rel[:200],
                    "value": val[:200],
                    "validity": eff_val[:200],
                    "_full_validity": eff_val,
                    "_validity_levels": row_levels,
                    "_score": score,
                }
            )
        td_rows.sort(key=lambda r: r["_score"], reverse=True)
        specs.extend(td_rows[:25])

    # 3. Operating fluid approvals / viscosity / capacities from MATCHING lines only (#272)
    if not specs:
        plain = _strip_xml_readable(xml_text[:180000])
        matched_lines: list[str] = []
        for ln in plain.splitlines():
            ln_low = ln.lower()
            if len(ln) < 12 or len(ln) > 320:
                continue
            hit_q = any(t in ln_low for t in q_low) if q_low else False
            hit_m = any(t in ln_low for t in m_low) if m_low else False
            hit_spec = bool(
                re.search(
                    r"longlife|sae[ \t]+\d+w|capacity|filling|coolant|atf|dexron|hypoid|dot[ \t]*4|r134a|r1234yf|\d+[.,]\d+[ \t]+l\b",
                    ln_low,
                )
            )
            if (hit_q and hit_spec) or (hit_m and hit_q) or (not q_low and hit_m and hit_spec):
                if ln not in matched_lines:
                    matched_lines.append(ln)
            if len(matched_lines) >= 8:
                break

        scope_text = "\n".join(matched_lines) if (matched_lines or q_low) else plain
        approvals = sorted(
            set(
                re.findall(
                    r"\b(?:BMW[ \t]+)?Longlife[- ]?\d{2}(?:[ \t]*FE\+?)?(?=$|[\s,.;:)\]/])",
                    scope_text,
                    re.IGNORECASE,
                )
            )
        )
        viscosities = sorted(set(re.findall(r"\bSAE[ \t]+\d+W-\d+\b|\b\d+W-\d{2}\b", scope_text, re.IGNORECASE)))
        capacities = sorted(
            set(re.findall(r"\b\d+(?:[.,]\d+)?[ \t]+(?:litres?|liters?|ml|qt|l)\b", scope_text, re.IGNORECASE))
        )[:10]

        if approvals or viscosities or capacities or matched_lines:
            summary_parts: list[str] = []
            if approvals:
                summary_parts.append("Approvals: " + ", ".join(approvals[:8]))
            if viscosities:
                summary_parts.append("Viscosities: " + ", ".join(viscosities[:8]))
            if capacities:
                summary_parts.append("Capacities: " + ", ".join(capacities[:6]))
            type_bonus = 6 if doc_type in ("SIT", "TD") else (2 if doc_type == "INTRO" else 0)
            score = (
                type_bonus
                + (4 if approvals else 0)
                + (2 if viscosities else 0)
                + (2 if capacities else 0)
                + sum(2 for t in m_low if t in plain.lower())
            )
            hdr_s3 = _doc_header_slice(xml_text)
            doc_val_s3 = (
                _tag_text(hdr_s3, "VALIDITY")
                or _tag_text(hdr_s3, "VALIDITYINFO")
                or _extract_validity_attr(hdr_s3, collapse_ws=True)
            )
            specs.append(
                {
                    "doc_id": doc_id,
                    "doc_type": doc_type,
                    "doc_title": doc_title,
                    "parameter": doc_title or "Operating fluid specification",
                    "value": " | ".join(summary_parts) if summary_parts else matched_lines[0],
                    "validity": doc_val_s3[:200],
                    "_full_validity": doc_val_s3,
                    "approvals": approvals[:10],
                    "viscosities": viscosities[:10],
                    "capacities": capacities[:10],
                    "highlights": matched_lines[:5],
                    "_score": score,
                }
            )

    return specs

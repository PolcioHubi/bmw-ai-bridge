from __future__ import annotations

import hashlib
import html
import re
import zlib
from typing import Any

from ...presets import normalize_chassis_code
from .model_facts import assess_expression
from .validity_expr import looks_like_validity_expression, parse_validity

_GENERIC_HEADINGS = {
    "bmw service",
    "bmw service information",
    "notes on bmw diagnosis system",
    "pin assignments",
    "installation position",
    "plug connector details",
    "functional description",
}

_MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MB decompression cap against zip-bomb payloads

_DOC_BODY_START_RE = re.compile(
    r"<(?:[A-Za-z0-9_-]+:)?(?:SECTION|CHAPTER|SUBGROUP|TABLE|TBODY|ROW|TIGHTENING|INCLUDE_TIGHTENING|TD_GENERAL|STEP|PINS|PINTABLE)\b",
    re.IGNORECASE,
)

_XML_DECL_ENC_RE = re.compile(rb'<\?xml[^>]*encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']', re.IGNORECASE)
_XML_DECL_STR_RE = re.compile(r"^(<\?xml\b[^?]*?\?>)", re.IGNORECASE)
_XML_DECL_ENC_STR_RE = re.compile(r'(\bencoding\s*=\s*)(["\'])([A-Za-z0-9._-]+)\2', re.IGNORECASE)

_VALIDITYINFO_ATTR_RE = re.compile(r'\b(?:VALIDITYINFO|VALIDITIES|VALIDITY)\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', re.IGNORECASE)


# In these documents the code in front of a title names a component, not a car or an engine: "Fuse F58", "N47 Satellite receiver".
_COMPONENT_TITLE_DOC_TYPES = frozenset({"PIB", "EBO", "CON", "SSP"})


class ValidityText(str):
    """Validity shortened for display. `full` keeps the whole text, because a cut expression can no longer be evaluated."""

    full: str

    def __new__(cls, text: str, limit: int) -> ValidityText:
        self = super().__new__(cls, text if len(text) <= limit else text[: limit - 3] + "...")
        self.full = text
        return self


def full_validity(value: Any) -> str:
    """The uncut validity text behind a displayed value."""
    return str(getattr(value, "full", value) or "")


class XmlDecodeError(ValueError):
    """Typed error for ISTA XML payload decompression/decode failures (#53)."""

    def __init__(self, code: str, message: str, *, doc_id: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.doc_id = doc_id


class CorruptCompressionError(XmlDecodeError):
    """Raised when a compressed ISTA XML payload has corrupt or truncated gzip/zlib data (#53)."""

    def __init__(self, message: str, *, doc_id: str = "") -> None:
        super().__init__("corrupt_compression", message, doc_id=doc_id)


class DecompressionLimitError(XmlDecodeError):
    """Raised when a compressed ISTA XML payload exceeds decompression safety caps (#53)."""

    def __init__(self, message: str, *, doc_id: str = "") -> None:
        super().__init__("decompression_limit_exceeded", message, doc_id=doc_id)

_CHASSIS_CODE_RE = re.compile(r"\b([EFGIUKRJ]0?\d{2}|RR0?\d{2})\b", re.IGNORECASE)
_CHASSIS_FAMILY_RE = re.compile(r"\b((?:[EFGIUKRJ]\d|RR\d)X)\b", re.IGNORECASE)
# BMW engine codes only: excludes SA option codes (S205A, S02TB, S0544), Baureihenverbunde (S15A/S15C/S18A),
# and metric bolt threads (M10/M12/M14/M16 or M20x1.5), while matching 3-, 4-, 6-, 7-, and 8-char codes
# (B48, B48A20O0, N20B20A, N55B30A, S55B30, S63B44B, W10, P65)
_ENGINE_CODE_RE = re.compile(
    r"\b(?!S1[58][AC]\b)((?:B[3456]\d|N[1-7]\d|M(?:20|21|30|40|42|43|44|47|50|51|52|54|57|60|62|67|70|73|88)|S[1-8]\d)(?:[A-Z]\d{2}[A-Z]\d?|[A-Z]\d{0,2})?|W\d{2}|P\d{2})\b(?![ \t]*[x×]\s*\d)",
    re.IGNORECASE,
)
# Handle both "excl. F48" (dot followed by space — no \b after dot!) and "excl F48".
# Do not cap at 80 chars — scan to the natural clause boundary (., ;, newline) so long exclusion lists never leak into positive matches (#597 [P1]).
_EXCLUSION_CLAUSE_RE = re.compile(
    r"\b(?:except\b|excluding\b|excl\.|excl\b|not\s+for\b|not\s+applicable\s+to\b|without\b|außer\b|ausser\b|nicht\s+für\b|nicht\s+fuer\b|ohne\b|z\s+wyjątkiem\b|oprócz\b)((?:\([^.;\n)]*\)|[^.;\n()])*)",
    re.IGNORECASE,
)
_PRE_LCI_RE = re.compile(r"\b(?:PRE[- ]?LCI|VOR[- ]?LCI)\b", re.IGNORECASE)
_POS_LCI_RE = re.compile(r"(?<!PRE-)(?<!PRE )(?<!VOR-)(?<!VOR )\bLCI\b", re.IGNORECASE)
_VARIANT_CLAUSE_SPLIT_RE = re.compile(r"\s*(?:\bor\b|\boder\b|[;|,/])\s*", re.IGNORECASE)


def _unique_doc_slug(doc_id: str, source_db: str = "") -> str:
    """Collision-free export slug preserving readable prefix + 10-hex SHA-256 of exact (doc_id, source_db) (#77, #172)."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(doc_id or ""))[:48].strip("_") or "doc"
    key = f"{doc_id}|{source_db}" if source_db else str(doc_id or "")
    h10 = hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]
    return f"{safe}_{h10}"


def _decompress_capped(raw: bytes, *, wbits: int, doc_id: str = "") -> bytes:
    """Decompresses gzip (including multi-member gzip streams, #173) or zlib with a hard byte cap."""
    chunks: list[bytes] = []
    total = 0
    remaining = raw
    is_gzip = wbits >= 16
    members = 0
    while True:
        members += 1
        if members > 256:
            raise DecompressionLimitError(
                "Compressed payload exceeds maximum concatenated gzip member count (256)",
                doc_id=doc_id,
            )
        dec = zlib.decompressobj(wbits)
        cap_left = _MAX_DECOMPRESSED_BYTES - total
        try:
            out = dec.decompress(remaining, cap_left + 1)
        except zlib.error as exc:
            raise CorruptCompressionError(f"Corrupt compressed stream: {exc}", doc_id=doc_id) from exc
        total += len(out)
        if total > _MAX_DECOMPRESSED_BYTES or dec.unconsumed_tail:
            raise DecompressionLimitError(
                f"Decompressed payload exceeds {_MAX_DECOMPRESSED_BYTES} byte safety cap",
                doc_id=doc_id,
            )
        chunks.append(out)
        if not dec.eof:
            # Never pass cap_left (~64 MiB) to flush(length), which allocates `length` as initial buffer size!
            try:
                rem = dec.flush()
            except zlib.error as exc:
                raise CorruptCompressionError(f"Corrupt compressed stream during flush: {exc}", doc_id=doc_id) from exc
            total += len(rem)
            if total > _MAX_DECOMPRESSED_BYTES:
                raise DecompressionLimitError(
                    f"Decompressed payload exceeds {_MAX_DECOMPRESSED_BYTES} byte safety cap",
                    doc_id=doc_id,
                )
            chunks.append(rem)
        if not dec.eof:
            raise CorruptCompressionError(
                "Truncated or incomplete compressed stream (missing EOF trailer)",
                doc_id=doc_id,
            )
        if is_gzip and dec.unused_data:
            # Only continue into a concatenated gzip member if remaining bytes start with gzip magic 0x1F 0x8B
            # (ignoring trailing NUL padding after the gzip trailer).
            trimmed_rem = dec.unused_data.lstrip(b"\x00")
            if trimmed_rem.startswith(b"\x1f\x8b"):
                remaining = trimmed_rem
                continue
        break
    return b"".join(chunks)


def _safe_int(val: Any, default: int = 0) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return default


def _clean_xml_inline(fragment: str) -> str:
    txt = re.sub(r"<!--.*?-->", " ", fragment, flags=re.DOTALL)
    txt = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", txt, flags=re.DOTALL)
    txt = re.sub(r"<[^>]+>", " ", txt)
    return re.sub(r"\s+", " ", html.unescape(txt)).strip()


def _tag_text(xml_slice: str, tag: str) -> str:
    """Extracts text inside <tag ...>...</tag>, strictly skipping self-closing <tag .../>."""
    m = re.search(
        rf"<(?:[A-Za-z0-9_-]+:)?{tag}(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</(?:[A-Za-z0-9_-]+:)?{tag}>",
        xml_slice,
        re.IGNORECASE | re.DOTALL,
    )
    return _clean_xml_inline(m.group(1)) if m else ""


def _doc_header_slice(xml_text: str) -> str:
    """Returns only the document header before the first body/row container so row-level <VALIDITY> never poisons doc validity."""
    if not xml_text:
        return ""
    m = _DOC_BODY_START_RE.search(xml_text)
    if m:
        return xml_text[: m.start()]
    return xml_text[:4000]


def _decode_xml_bytes(raw: bytes) -> str:
    """Decodes raw ISTA XML bytes honoring UTF-16/UTF-8 BOM and <?xml encoding="..."?> declaration (fallback UTF-8 -> CP1252)."""
    if not raw:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace")
    m_enc = _XML_DECL_ENC_RE.search(raw[:256])
    if m_enc:
        decl_enc = m_enc.group(1).decode("ascii", errors="ignore").strip()
        if decl_enc:
            try:
                return raw.decode(decl_enc, errors="strict")
            except (LookupError, UnicodeDecodeError):
                pass
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        if exc.start >= len(raw) - 3 and exc.end == len(raw) and exc.reason == "unexpected end of data":
            return raw[: exc.start].decode("utf-8")
        return raw.decode("cp1252", errors="replace")


def normalize_xml_utf8_declaration(xml_text: str) -> str:
    """Strips stray leading BOM and synchronizes any `<?xml ... encoding="..."?>` declaration to UTF-8 (#51)."""
    if not xml_text:
        return ""
    cleaned = xml_text.lstrip("\ufeff")
    m_decl = _XML_DECL_STR_RE.match(cleaned)
    if not m_decl:
        return cleaned
    decl = m_decl.group(1)
    if _XML_DECL_ENC_STR_RE.search(decl):
        new_decl = _XML_DECL_ENC_STR_RE.sub(r'\1"UTF-8"', decl, count=1)
        return new_decl + cleaned[m_decl.end() :]
    return cleaned


def _decode_xml_payload_strict(data: Any, compressed_data: Any, *, doc_id: str = "") -> str:
    """Decodes an ISTA XML payload, raising `CorruptCompressionError` or `DecompressionLimitError` on bad compression (#53)."""
    if isinstance(data, str) and data.strip():
        return data
    if isinstance(data, (bytes, bytearray)) and len(data) > 0:
        decoded_raw = _decode_xml_bytes(bytes(data))
        if decoded_raw.strip():
            return decoded_raw
    if isinstance(compressed_data, (bytes, bytearray)) and len(compressed_data) > 0:
        raw = bytes(compressed_data)
        if raw[:2] == b"\x1f\x8b":
            return _decode_xml_bytes(_decompress_capped(raw, wbits=16 + zlib.MAX_WBITS, doc_id=doc_id))
        if raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
            return _decode_xml_bytes(_decompress_capped(raw, wbits=zlib.MAX_WBITS, doc_id=doc_id))
        last_err: Exception | None = None
        for wbits in (16 + zlib.MAX_WBITS, zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return _decode_xml_bytes(_decompress_capped(raw, wbits=wbits, doc_id=doc_id))
            except DecompressionLimitError:
                raise
            except (CorruptCompressionError, zlib.error, ValueError) as exc:
                last_err = exc
        detail = f": {last_err}" if last_err is not None else ""
        doc_part = f" for document '{doc_id}'" if doc_id else ""
        raise CorruptCompressionError(
            f"Corrupt or unsupported compressed XML payload{doc_part}{detail}",
            doc_id=doc_id,
        )
    return ""


def _decode_xml_payload(data: Any, compressed_data: Any) -> str:
    try:
        return _decode_xml_payload_strict(data, compressed_data)
    except XmlDecodeError:
        return ""


def _extract_validity_attr(attrs: str, *, fallback: str = "", collapse_ws: bool = False) -> str:
    """Extracts and HTML-unescapes a `VALIDITYINFO="..."` or `VALIDITYINFO='...'` XML attribute."""
    m = _VALIDITYINFO_ATTR_RE.search(attrs or "")
    if not m:
        return fallback
    val = html.unescape(m.group(1) or m.group(2) or "")
    if collapse_ws:
        val = re.sub(r"\s+", " ", val).strip()
    return val or fallback


def _extract_all_validity_attrs(attrs: str, *, collapse_ws: bool = False) -> list[str]:
    """Extracts ALL `VALIDITYINFO`/`VALIDITIES`/`VALIDITY` attributes in order, deduplicated."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _VALIDITYINFO_ATTR_RE.finditer(attrs or ""):
        val = html.unescape(m.group(1) or m.group(2) or "")
        if collapse_ws:
            val = re.sub(r"\s+", " ", val).strip()
        else:
            val = val.strip()
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


def _extract_all_validity_tags(xml_slice: str) -> list[str]:
    """Extracts ALL `<VALIDITYINFO>`, `<VALIDITIES>`, and `<VALIDITY>` element texts in order, deduplicated."""
    if not xml_slice:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(
        r"<(?:[A-Za-z0-9_-]+:)?(VALIDITYINFO|VALIDITIES|VALIDITY)(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</(?:[A-Za-z0-9_-]+:)?\1>",
        xml_slice,
        re.IGNORECASE | re.DOTALL,
    ):
        val = _clean_xml_inline(m.group(2))
        if val and val not in seen:
            seen.add(val)
            out.append(val)
    return out


_ROOT_TAG_TO_DOC_TYPE: dict[str, str] = {
    "SVG": "SSP",
    "WIRINGDIAGRAM": "SSP",
    "INSTALLATIONLOCATION": "EBO",
    "PLUGIMAGE": "CON",
    "PINASSIGNMENTS": "PIB",
    "FUNCTIONALDESCRIPTION": "FUB",
    "FUNKTIONSBESCHREIBUNG": "FUB",
    "SPECIALTOOLDOCUMENT": "TOOL",
    "REPAIRMANUALHINT": "HINT",
    "INTRODUCTION": "INTRO",
    "TIGHTENINGTORQUES": "AZD",
    "TIGHTENINGTORQUE": "AZD",
    "SERVICEDOCUMENT": "SIT",
    "SI-ENCLOSURE": "SIT",
    "TECHNICALDATA": "TD",
    "TECHNISCHEDATEN": "TD",
    "TD_OVERVIEW": "TD",
    "TD_GENERAL": "TD",
    "REPAIRMANUALDOCUMENT": "REP",
    "REPAIRMANUALDOCUMENT_MOD": "REP",
    "FKB": "FEB",
    "FEHLERBESCHREIBUNG": "FEB",
    "TEXTCOLLECTION": "SPE",
}


def _extract_doc_meta(xml_text: str) -> dict[str, str]:
    head_raw = xml_text[:1800]
    head_no_comments = re.sub(r"<!--.*?-->", " ", head_raw, flags=re.DOTALL)
    head_no_pi = re.sub(
        r"<\?.*?\?>|<!DOCTYPE\b(?:\[[^\]]*\]|[^>\[])*>",
        " ",
        head_no_comments,
        flags=re.IGNORECASE | re.DOTALL,
    )
    root_m = re.search(r"<([A-Za-z0-9_:-]+)[\s/>]", head_no_pi)
    root_tag = root_m.group(1) if root_m else ""
    root_local_u = root_tag.split(":")[-1].upper()
    head = head_no_comments.upper()
    head_slice = xml_text[:8000]

    # Classify doc_type by root element first (embedded <svg>, <INSTALLATIONLOCATION>, or "WIRINGDIAGRAM" inside REP must NOT misclassify REP, #397!).
    # Note: <DIAGNOSISDOCUMENT> is BMW ISTA+'s generic wrapper around <INSTALLATIONLOCATION> (EBO),
    # <PLUGIMAGE> (CON), <PINASSIGNMENTS> (PIB), <FUNCTIONALDESCRIPTION> (FUB), etc. — check its direct child tag first.
    doc_type = _ROOT_TAG_TO_DOC_TYPE.get(root_local_u, "OTHER")
    if doc_type == "OTHER" and root_local_u == "DIAGNOSISDOCUMENT" and root_m is not None:
        child_m = re.search(r"<([A-Za-z0-9_:-]+)[\s/>]", head_no_pi[root_m.end():])
        if child_m:
            child_local_u = child_m.group(1).split(":")[-1].upper()
            doc_type = _ROOT_TAG_TO_DOC_TYPE.get(child_local_u, "OTHER")
    if doc_type == "OTHER":
        if "<WIRINGDIAGRAM" in head:
            doc_type = "SSP"
        elif "<INSTALLATIONLOCATION" in head:
            doc_type = "EBO"
        elif "<PLUGIMAGE" in head:
            doc_type = "CON"
        elif "<PINASSIGNMENTS" in head or "PINASSIGNMENTS" in head:
            doc_type = "PIB"
        elif "<FUNCTIONALDESCRIPTION" in head or "FUNKTIONSBESCHREIBUNG" in head:
            doc_type = "FUB"
        elif "SPECIALTOOLDOCUMENT" in head:
            doc_type = "TOOL"
        elif "REPAIRMANUALHINT" in head:
            doc_type = "HINT"
        elif "<INTRODUCTION" in head:
            doc_type = "INTRO"
        elif "<TIGHTENINGTORQUES" in head or "<TIGHTENINGTORQUE" in head:
            doc_type = "AZD"
        elif "<SERVICEDOCUMENT" in head or "<SI-ENCLOSURE" in head:
            doc_type = "SIT"
        elif (
            "<TECHNICALDATA" in head
            or "<TED:TD_OVERVIEW" in head
            or "<TD:TD_GENERAL" in head
            or "TECHNISCHEDATEN" in head
        ):
            doc_type = "TD"
        elif "REPAIRMANUALDOCUMENT" in head:
            doc_type = "REP"
        elif "<FKB" in head or "FEHLERBESCHREIBUNG" in head:
            doc_type = "FEB"
        elif "TEXTCOLLECTION" in head:
            doc_type = "SPE"
        elif "DIAGNOSISDOCUMENT" in head:
            doc_type = "DIAG"

    # Extract accurate, human-readable title per document type
    title = ""
    if doc_type == "TD":
        # <TECHNICALDATA><SPLITTITLE><SUBGROUPTITLE> or <ted:TD_OVERVIEW><ted:TITLE>
        m_sub = re.search(
            r"<SPLITTITLE\b(?:[^>/]|/(?!>))*>.*?<SUBGROUPTITLE\b(?:[^>/]|/(?!>))*>(.*?)</SUBGROUPTITLE>",
            head_slice,
            re.IGNORECASE | re.DOTALL,
        )
        if m_sub:
            sub_block = m_sub.group(1)
            mg = _tag_text(sub_block, "MAINGROUPNUMBER")
            sg = _tag_text(sub_block, "SUBGROUPNUMBER")
            sn = _tag_text(sub_block, "SUBGROUPNAME")
            parts = [p for p in (mg, sg, sn) if p]
            title = " ".join(parts) if parts else _clean_xml_inline(sub_block)
        if not title:
            title = _tag_text(head_slice, "TITLE")
    elif doc_type == "SIT":
        if "<SI-ENCLOSURE" in head:
            headline = _tag_text(head_slice, "HEADLINE")
            inner_title = _tag_text(head_slice, "TITLE")
            if headline and inner_title and inner_title.lower() not in headline.lower():
                title = f"{headline} — {inner_title}"
            else:
                title = headline or inner_title
        else:
            # <SERVICEDOCUMENT>: <TOPIC><SUBJECT> + optional <SI-NUMBER>, ignoring generic "BMW Service" heading
            si_num = _tag_text(head_slice, "SI-NUMBER")
            m_topic = re.search(r"<TOPIC\b(?:[^>/]|/(?!>))*>(.*?)</TOPIC>", head_slice, re.IGNORECASE | re.DOTALL)
            subj = _tag_text(m_topic.group(1), "SUBJECT") if m_topic else _tag_text(head_slice, "SUBJECT")
            if si_num and subj:
                title = f"{si_num} — {subj}"
            else:
                title = subj or si_num or _tag_text(head_slice, "HEADLINE")
    elif doc_type == "TOOL":
        tool_num = _tag_text(head_slice, "TOOLNUMBER")
        desig = _tag_text(head_slice, "DESIGNATION")
        if tool_num and desig:
            title = f"{tool_num} — {desig}"
        else:
            title = tool_num or desig
    elif doc_type == "AZD":
        t_main = _tag_text(head_slice, "TITLE")
        t_sub = _tag_text(head_slice, "SUBGROUPTITLE")
        if t_main and t_sub:
            title = f"{t_main} — {t_sub}"
        else:
            title = t_sub or t_main
    elif doc_type == "FEB":
        title = _tag_text(head_slice, "FEHLERORTTEXT")
        if not title:
            m_fkb = re.search(
                r"<BESCHREIBUNG(?:\s+(?:[^>/]|/(?!>))*)?>.*?<PARAGRAPH(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</PARAGRAPH>",
                head_slice,
                re.IGNORECASE | re.DOTALL,
            )
            if m_fkb:
                title = _clean_xml_inline(m_fkb.group(1))
    elif doc_type in ("EBO", "CON"):
        title = _tag_text(head_slice, "DOCUMENTTITLE")
        if not title:
            m_gid = re.search(r'(?:GRAPHICID|SRC)="([^"]+)"', head_slice, re.IGNORECASE)
            if m_gid:
                title = m_gid.group(1)

    # General fallback for REP, SSP, PIB, FUB, SPE, HINT, INTRO, DIAG, OTHER (or empty type-specific title)
    if not title:
        for tag in ("DOCUMENTTITLE", "PROCESSTITLE", "TITLE", "HEADING"):
            cand = _tag_text(head_slice, tag)
            if cand and cand.lower() not in _GENERIC_HEADINGS:
                title = cand
                break
        if not title:
            # Final fallback allowing any non-empty title/heading
            for tag in ("DOCUMENTTITLE", "PROCESSTITLE", "TITLE", "HEADING", "SUBJECT"):
                cand = _tag_text(head_slice, tag)
                if cand:
                    title = cand
                    break

    # Extract document-level validity snippet strictly from header slice (never row-level <PINTABLE>/<ROW> validity!)
    hdr_only = _doc_header_slice(xml_text)
    validity = _tag_text(hdr_only, "VALIDITYINFO")
    if not validity:
        validity = _extract_validity_attr(hdr_only, collapse_ws=True)
    if not validity:
        validity = _tag_text(hdr_only, "VALIDITY")

    # Extract AW / job number if present
    aw_number = ""
    for aw_pat in (
        r"<(?:[A-Za-z0-9_-]+:)?(?:AWNUMBER|AW_NUMBER|WORKUNIT|FRU_NUMBER)\b[^>/]*>(.*?)</(?:[A-Za-z0-9_-]+:)?(?:AWNUMBER|AW_NUMBER|WORKUNIT|FRU_NUMBER)>",
        r'(?:AWNUMBER|AW_NUMBER)="([^"]+)"',
    ):
        m_aw = re.search(aw_pat, head_slice, re.IGNORECASE | re.DOTALL)
        if m_aw:
            aw_cand = _clean_xml_inline(m_aw.group(1))
            if aw_cand:
                aw_number = aw_cand
                break

    return {
        "root_tag": root_tag,
        "doc_type": doc_type,
        "title": title[:240],
        "validity": ValidityText(validity, 240),
        "aw_number": aw_number[:64],
    }


def _strip_xml_readable(xml_text: str) -> str:
    # Strip comments first so commented-out <style>/<script> or CDATA never affect downstream parsing
    s = re.sub(r"<!--.*?-->", " ", xml_text, flags=re.DOTALL)
    # Remove <style> / <script> blocks (especially inline CSS in SVG wiring diagrams) before unwrapping CDATA/tags
    s = re.sub(
        r"<(?:[A-Za-z0-9_-]+:)?(style|script)\b(?:[^>/]|/(?!>))*>.*?(?:</(?:[A-Za-z0-9_-]+:)?\1>|$)",
        " ",
        s,
        flags=re.IGNORECASE | re.DOTALL,
    )
    s = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", s, flags=re.DOTALL)
    s = re.sub(
        r"</(?:[A-Za-z0-9_-]+:)?(p|P|tr|TR|li|LI|STEP|HEADING|TITLE|DOCUMENTTITLE|PROCESSTITLE|ROW|ENTRY|DIV|PARAGRAPH|text|tspan)>",
        "\n",
        s,
    )
    s = re.sub(r"<[^>]+>", " ", s)
    # Strip any truncated trailing open XML tag left by prefix slicing (e.g. `<tf:SIMPLE_TEXTFRAGMENT xml:space=...`)
    s = re.sub(r"<[A-Za-z0-9_:!?/-][^>]*$", " ", s)
    s = html.unescape(s)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in s.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _extract_assets(xml_text: str) -> tuple[list[int], list[str]]:
    """Extracts both numeric stream IDs (streamdataprimitive) and named graphic/link references (#405)."""
    stream_ids: set[int] = set()
    for pat in (
        r"""(?:GRAPHICID|STREAMID|IMAGEID)\s*=\s*(?:"(\d{1,20})"|'(\d{1,20})')""",
        r"streamdataprimitive[^0-9]*(\d{1,20})",
    ):
        for m in re.finditer(pat, xml_text, re.IGNORECASE):
            raw_num = m.group(1) or (m.group(2) if m.lastindex and m.lastindex >= 2 else None)
            if not raw_num:
                continue
            try:
                stream_ids.add(int(raw_num))
            except ValueError:
                pass

    refs: set[str] = set()
    for ref in re.findall(r"GRA-[A-Za-z0-9_.-]+", xml_text):
        refs.add(ref)
    for ref in re.findall(r'SRC="(G_[^"]+)"', xml_text, re.IGNORECASE):
        refs.add(ref)
    for ref in re.findall(r'LINKID="([^"]+)"', xml_text, re.IGNORECASE):
        if ref.strip():
            refs.add(ref.strip())

    return sorted(stream_ids)[:200], sorted(refs)[:80]


def _norm_chassis_code(code: str) -> str:
    """Normalizes 4-char BMW chassis codes like F048 -> F48, F025 -> F25, RR01 -> RR01 (#259)."""
    return normalize_chassis_code(code)


def _extract_excluded_tokens(text: str) -> tuple[set[str], set[str], set[str]]:
    excl_chassis: set[str] = set()
    excl_fams: set[str] = set()
    excl_engines: set[str] = set()
    for m_ex in _EXCLUSION_CLAUSE_RE.finditer(text or ""):
        seg = m_ex.group(1)
        for c in _CHASSIS_CODE_RE.findall(seg):
            excl_chassis.add(_norm_chassis_code(c))
        for f in _CHASSIS_FAMILY_RE.findall(seg):
            excl_fams.add(f.upper())
        for e in _ENGINE_CODE_RE.findall(seg):
            excl_engines.add(e.upper())
    return excl_chassis, excl_fams, excl_engines


def _engine_matches(a: str, b: str) -> bool:
    """Symmetric prefix match for BMW engine codes (e.g. B48 <-> B48A20O0)."""
    return a == b or a.startswith(b) or b.startswith(a)


def _check_variant_clauses_match(
    text_clean: str,
    *,
    req_code: str,
    req_fam: str,
    fam_prefix: str,
    req_engines: list[str],
    req_lci: bool,
    req_pre_lci: bool,
) -> bool:
    """Validates paired chassis+engine (#649, #721, #722) and chassis+LCI (#723) variants within single clauses."""
    clauses = [c.strip() for c in _VARIANT_CLAUSE_SPLIT_RE.split(text_clean or "") if c.strip()]
    if not clauses:
        return True

    def _clause_hits_chassis(cl: str) -> bool:
        cl_codes = {_norm_chassis_code(x) for x in _CHASSIS_CODE_RE.findall(cl)}
        cl_fams = {x.upper() for x in _CHASSIS_FAMILY_RE.findall(cl)}
        if req_code:
            return req_code in cl_codes or req_fam in cl_fams
        return (req_fam in cl_fams) or any(c.startswith(fam_prefix) for c in cl_codes)

    if req_engines:
        paired_eng = [
            c
            for c in clauses
            if (_CHASSIS_CODE_RE.search(c) or _CHASSIS_FAMILY_RE.search(c)) and _ENGINE_CODE_RE.search(c)
        ]
        if len(paired_eng) >= 2:
            matched_eng = False
            for cl in paired_eng:
                if not _clause_hits_chassis(cl):
                    continue
                cl_engs = {x.upper() for x in _ENGINE_CODE_RE.findall(cl)}
                if any(_engine_matches(re_eng, e) for re_eng in req_engines for e in cl_engs):
                    matched_eng = True
                    break
            if not matched_eng:
                return False

    if req_lci or req_pre_lci:
        paired_lci = [
            c
            for c in clauses
            if (_CHASSIS_CODE_RE.search(c) or _CHASSIS_FAMILY_RE.search(c))
            and (_PRE_LCI_RE.search(c) or _POS_LCI_RE.search(c))
        ]
        chassis_lci_clauses = [c for c in paired_lci if _clause_hits_chassis(c)]
        if chassis_lci_clauses:
            compatible = False
            for cl in chassis_lci_clauses:
                cl_pre = bool(_PRE_LCI_RE.search(cl))
                cl_pos = bool(_POS_LCI_RE.search(cl))
                if req_lci and cl_pre and not cl_pos:
                    continue
                if req_pre_lci and cl_pos and not cl_pre:
                    continue
                compatible = True
                break
            if not compatible:
                return False

    return True


def _classify_engine_exclusions(req_engines: list[str], excl_engines: set[str]) -> tuple[bool, bool]:
    """Returns (hard_excluded, subvariant_excluded).

    Hard exclusion: requested engine equals or is more specific than excluded engine (e.g. req B48A20M0 vs excl B48).
    Subvariant exclusion: excluded engine is a narrower subvariant of requested engine (e.g. req B48 vs excl B48A20M0).
    """
    hard = False
    subvar = False
    for re_eng in req_engines:
        for ex_e in excl_engines:
            if re_eng == ex_e or re_eng.startswith(ex_e):
                hard = True
            elif ex_e.startswith(re_eng):
                subvar = True
    return hard, subvar


def _assess_model_validity(validity_text: str, doc_title: str, model_filter: str) -> str:
    """Classifies whether a spec/torque row matches `model_filter`: 'match' | 'mismatch' | 'unverified' (#257, #258, #259, #595-#597)."""
    mf = (model_filter or "").strip().upper()
    if not mf:
        return "unverified"
    m_req = _CHASSIS_CODE_RE.search(mf)
    m_req_fam = _CHASSIS_FAMILY_RE.search(mf) if m_req is None else None
    req_engines = [e.upper() for e in _ENGINE_CODE_RE.findall(mf)]
    req_pre_lci = bool(_PRE_LCI_RE.search(mf))
    req_lci = bool(_POS_LCI_RE.search(mf)) and not req_pre_lci
    val_txt = validity_text or ""
    title_txt = doc_title or ""

    m_new = re.search(r"\b(?:NA|RR)\d\b", mf) if m_req is None and m_req_fam is None else None
    if looks_like_validity_expression(val_txt) and (m_req or m_req_fam or m_new or req_engines):
        if title_txt and _assess_model_validity("", title_txt, mf) == "mismatch":
            return "mismatch"
        node = parse_validity(val_txt)
        if node is None:
            return "unverified"  # cut off or damaged: the missing part may name any car
        code = m_req.group(1) if m_req else m_new.group(0) if m_new else ""
        return assess_expression(
            node,
            chassis=_norm_chassis_code(code),
            family_prefix=m_req_fam.group(1).upper()[:-1] if m_req_fam else "",
            engines=req_engines,
        )

    ex_c_val, ex_f_val, ex_e_val = _extract_excluded_tokens(val_txt)
    ex_c_t, ex_f_t, ex_e_t = _extract_excluded_tokens(title_txt)
    val_clean = _EXCLUSION_CLAUSE_RE.sub(" ", val_txt)
    title_clean = _EXCLUSION_CLAUSE_RE.sub(" ", title_txt)
    val_engines = {e.upper() for e in _ENGINE_CODE_RE.findall(val_clean)}
    title_engines = {e.upper() for e in _ENGINE_CODE_RE.findall(title_clean)}
    # Detect explicit pre-LCI vs LCI qualifiers (#650) and unresolved date/production cutoffs (#600)
    val_has_pre_lci = bool(_PRE_LCI_RE.search(val_clean))
    val_has_pos_lci = bool(_POS_LCI_RE.search(val_clean))
    if req_lci and val_has_pre_lci and not val_has_pos_lci:
        return "mismatch"
    if req_pre_lci and val_has_pos_lci and not val_has_pre_lci:
        return "mismatch"
    title_has_pre_lci = bool(_PRE_LCI_RE.search(title_clean))
    title_has_pos_lci = bool(_POS_LCI_RE.search(title_clean))
    if not val_has_pre_lci and not val_has_pos_lci:
        if req_lci and title_has_pre_lci and not title_has_pos_lci:
            return "mismatch"
        if req_pre_lci and title_has_pos_lci and not title_has_pre_lci:
            return "mismatch"
    has_date_restriction = bool(
        re.search(
            r"\b(?:only\s+)?(?:before|after|until|from|up\s+to|bis|ab|vor|nach)\s+\d{1,2}[./-]\d{2,4}\b",
            val_txt,
            re.IGNORECASE,
        )
    )

    if m_req is None and m_req_fam is not None:
        # Chassis family filter (e.g. F4X -> matches F4X AND concrete members F40..F49, #599)
        req_fam_only = m_req_fam.group(1).upper()
        fam_prefix = req_fam_only[:-1]  # e.g. 'F4' or 'RR0'
        if req_fam_only in ex_f_val or req_fam_only in ex_f_t:
            return "mismatch"
        eng_subvariant_excluded = False
        if req_engines:
            hard_ex, sub_ex = _classify_engine_exclusions(req_engines, ex_e_val | ex_e_t)
            if hard_ex:
                return "mismatch"
            eng_subvariant_excluded = sub_ex
        if req_engines and val_engines and not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in val_engines):
            return "mismatch"
        if (
            req_engines
            and not val_engines
            and title_engines
            and not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in title_engines)
        ):
            return "mismatch"
        fam_member_excluded = any(c.startswith(fam_prefix) for c in (ex_c_val | ex_c_t))
        val_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(val_clean)}
        val_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(val_clean)}
        title_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(title_clean)}
        title_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(title_clean)}
        if val_codes or val_fams:
            fam_hit = (req_fam_only in val_fams) or any(c.startswith(fam_prefix) for c in val_codes)
            if not fam_hit:
                return "mismatch"
            if not _check_variant_clauses_match(
                val_clean,
                req_code="",
                req_fam=req_fam_only,
                fam_prefix=fam_prefix,
                req_engines=req_engines,
                req_lci=req_lci,
                req_pre_lci=req_pre_lci,
            ):
                return "mismatch"
            if (title_codes or title_fams) and not _check_variant_clauses_match(
                title_clean,
                req_code="",
                req_fam=req_fam_only,
                fam_prefix=fam_prefix,
                req_engines=[] if val_engines else req_engines,
                req_lci=False if (val_has_pre_lci or val_has_pos_lci) else req_lci,
                req_pre_lci=False if (val_has_pre_lci or val_has_pos_lci) else req_pre_lci,
            ):
                return "mismatch"
            if fam_member_excluded or eng_subvariant_excluded:
                return "unverified"
            return "unverified" if (req_lci and has_date_restriction and not val_has_pos_lci) else "match"
        if title_codes or title_fams:
            fam_hit = (req_fam_only in title_fams) or any(c.startswith(fam_prefix) for c in title_codes)
            if not fam_hit:
                return "mismatch"
            if not _check_variant_clauses_match(
                title_clean,
                req_code="",
                req_fam=req_fam_only,
                fam_prefix=fam_prefix,
                req_engines=req_engines,
                req_lci=req_lci,
                req_pre_lci=req_pre_lci,
            ):
                return "mismatch"
            if fam_member_excluded or eng_subvariant_excluded:
                return "unverified"
            return "unverified" if (req_lci and has_date_restriction and not val_has_pos_lci) else "match"
        return "unverified"

    if m_req is None:
        # Non-chassis filter (e.g. engine code B48/B58/N55/B47 or generic qualifier like X1/LCI):
        # only run engine matching/exclusion checks when req_engines is non-empty!
        pat = re.compile(rf"\b{re.escape(mf)}\b", re.IGNORECASE)
        eng_subvariant_excluded = False
        if req_engines:
            hard_ex, sub_ex = _classify_engine_exclusions(req_engines, ex_e_val | ex_e_t)
            if hard_ex:
                return "mismatch"
            eng_subvariant_excluded = sub_ex
            if val_engines:
                if not any(_engine_matches(et, e) for et in req_engines for e in val_engines):
                    return "mismatch"
                if eng_subvariant_excluded or (req_lci and has_date_restriction and not val_has_pos_lci):
                    return "unverified"
                return "match"
        if pat.search(val_clean):
            if eng_subvariant_excluded or (req_lci and has_date_restriction and not val_has_pos_lci):
                return "unverified"
            return "match"
        if req_engines and title_engines:
            if not any(_engine_matches(et, e) for et in req_engines for e in title_engines):
                return "mismatch"
            if eng_subvariant_excluded or (req_lci and has_date_restriction and not val_has_pos_lci):
                return "unverified"
            return "match"
        if pat.search(title_clean):
            if eng_subvariant_excluded or (req_lci and has_date_restriction and not val_has_pos_lci):
                return "unverified"
            return "match"
        return "unverified"

    req_code = _norm_chassis_code(m_req.group(1))
    req_fam = (req_code[:3] + "X") if req_code.startswith("RR") else (req_code[:2] + "X")
    req_fam_prefix = req_fam[:-1]

    # 1. Row/validity exclusion & positive restriction check — enforce BOTH chassis AND engine constraints (#257, #595, #596)
    if req_code in ex_c_val or req_fam in ex_f_val:
        return "mismatch"
    eng_subvariant_excluded = False
    if req_engines:
        hard_ex_val, sub_ex_val = _classify_engine_exclusions(req_engines, ex_e_val)
        if hard_ex_val:
            return "mismatch"
        if sub_ex_val:
            eng_subvariant_excluded = True
    if req_engines and val_engines and not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in val_engines):
        return "mismatch"

    val_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(val_clean)}
    val_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(val_clean)}
    val_chassis_matched = False
    if val_codes or val_fams:
        if req_code not in val_codes and req_fam not in val_fams:
            return "mismatch"
        if not _check_variant_clauses_match(
            val_clean,
            req_code=req_code,
            req_fam=req_fam,
            fam_prefix=req_fam_prefix,
            req_engines=req_engines,
            req_lci=req_lci,
            req_pre_lci=req_pre_lci,
        ):
            return "mismatch"
        val_chassis_matched = True

    # 2. Document title check — also enforce chassis & engine exclusions/restrictions from doc_title (#595, #596)
    if req_code in ex_c_t or req_fam in ex_f_t:
        return "mismatch"
    if req_engines:
        hard_ex_t, sub_ex_t = _classify_engine_exclusions(req_engines, ex_e_t)
        if hard_ex_t:
            return "mismatch"
        if sub_ex_t:
            eng_subvariant_excluded = True
    if req_engines and not val_engines and title_engines:
        if not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in title_engines):
            return "mismatch"

    title_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(title_clean)}
    title_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(title_clean)}
    if val_chassis_matched:
        if (title_codes or title_fams) and not _check_variant_clauses_match(
            title_clean,
            req_code=req_code,
            req_fam=req_fam,
            fam_prefix=req_fam_prefix,
            req_engines=[] if val_engines else req_engines,
            req_lci=False if (val_has_pre_lci or val_has_pos_lci) else req_lci,
            req_pre_lci=False if (val_has_pre_lci or val_has_pos_lci) else req_pre_lci,
        ):
            return "mismatch"
        if eng_subvariant_excluded:
            return "unverified"
        # When filter requests LCI but row has a date-based cutoff without explicit LCI confirmation, return 'unverified' (#600)
        if req_lci and has_date_restriction and not val_has_pos_lci:
            return "unverified"
        return "match"
    row_excluded_others_only = bool(ex_c_val or ex_f_val or (req_engines and ex_e_val))

    if title_codes or title_fams:
        if not (req_code in title_codes or req_fam in title_fams):
            return "mismatch"
        if not _check_variant_clauses_match(
            title_clean,
            req_code=req_code,
            req_fam=req_fam,
            fam_prefix=req_fam_prefix,
            req_engines=req_engines,
            req_lci=req_lci,
            req_pre_lci=req_pre_lci,
        ):
            return "mismatch"
        if eng_subvariant_excluded:
            return "unverified"
        return "unverified" if (req_lci and has_date_restriction and not val_has_pos_lci) else "match"
    if row_excluded_others_only:
        return "unverified" if eng_subvariant_excluded else "match"
    return "unverified"


def assess_document(doc: dict[str, Any], model_filter: str) -> str:
    """Model status of a search hit, from its uncut validity and, unless it names a component, its title."""
    title = "" if doc.get("doc_type") in _COMPONENT_TITLE_DOC_TYPES else str(doc.get("title") or "")
    return _assess_model_validity(full_validity(doc.get("validity")), title, model_filter)


def _assess_conjunctive_validity(
    levels: list[str] | tuple[str, ...],
    doc_title: str,
    model_filter: str,
) -> str:
    """Conjunctively evaluates multi-level validity constraints (document, section, table, row, child) (#48).

    Rules:
    - An explicit `mismatch` at ANY level (or in `doc_title`) immediately excludes the entry (`mismatch`).
    - Child constraints NEVER replace or override parent constraints.
    - An unknown / unverified condition at ANY non-empty level is NEVER upgraded to `match`.
    - Returns `match` only when at least one level (or `doc_title`) positively matches `model_filter`
      and EVERY non-empty constraint level is satisfied.
    """
    mf = (model_filter or "").strip()
    if not mf:
        return "unverified"

    clean_levels: list[str] = []
    seen: set[str] = set()
    for raw_lvl in levels or ():
        s = str(raw_lvl or "").strip()
        if s and s not in seen:
            seen.add(s)
            clean_levels.append(s)

    title_s = (doc_title or "").strip()
    title_st = _assess_model_validity("", title_s, mf) if title_s else "unverified"
    if title_st == "mismatch":
        return "mismatch"

    if not clean_levels:
        return title_st

    mf_up = mf.upper()
    has_req_chassis = bool(_CHASSIS_CODE_RE.search(mf_up) or _CHASSIS_FAMILY_RE.search(mf_up))
    req_engines = [e.upper() for e in _ENGINE_CODE_RE.findall(mf_up)]

    any_match = False
    any_unverified = False
    for lvl in clean_levels:
        st = _assess_model_validity(lvl, "", mf)
        if st == "mismatch":
            return "mismatch"
        if st == "match":
            any_match = True
            continue
        # Check if `lvl` is an engine-only constraint satisfied by `model_filter`'s engine when filter has chassis+engine
        if has_req_chassis and req_engines:
            lvl_clean = _EXCLUSION_CLAUSE_RE.sub(" ", lvl)
            lvl_has_chassis = bool(_CHASSIS_CODE_RE.search(lvl_clean) or _CHASSIS_FAMILY_RE.search(lvl_clean))
            lvl_has_engine = bool(_ENGINE_CODE_RE.search(lvl_clean))
            if not lvl_has_chassis and lvl_has_engine:
                eng_st = _assess_model_validity(lvl, "", " ".join(req_engines))
                if eng_st == "mismatch":
                    return "mismatch"
                if eng_st == "match":
                    continue
        any_unverified = True

    if any_unverified:
        return "unverified"
    if any_match or title_st == "match":
        return "match"
    return "unverified"


_ABL_TOKEN_SPLIT_RE = re.compile(r"[^A-Za-z0-9]+")


def assess_abl_module_model_validity(
    abl_name: str,
    model_filter: str,
    *,
    dtc_codes: list[str] | None = None,
) -> str:
    """Evaluates model validity for underscore/separator-delimited ABL module names (audit #35).

    Tokenizes on non-alphanumeric separators (e.g. `ABL_G20_2AAF_TEST` -> `ABL G20 TEST`) so chassis
    and engine tokens embedded between underscores are recognized without altering global repair-doc
    rules, and excludes queried DTC code tokens so a hex DTC is never misclassified as a vehicle model.
    """
    mf = (model_filter or "").strip()
    if not mf:
        return "unverified"
    stem = str(abl_name or "").strip()
    if stem.lower().endswith(".dll"):
        stem = stem[:-4]
    raw_tokens = [tok for tok in _ABL_TOKEN_SPLIT_RE.split(stem) if tok]
    if not raw_tokens:
        return "unverified"
    excluded_dtc_tokens: set[str] = set()
    for code in dtc_codes or ():
        c_up = str(code or "").strip().upper()
        if not c_up:
            continue
        bare = c_up[2:] if c_up.startswith("0X") else c_up
        if bare:
            excluded_dtc_tokens.add(bare)
            excluded_dtc_tokens.add(f"0X{bare}")
    filtered_tokens = [tok for tok in raw_tokens if tok.upper() not in excluded_dtc_tokens]
    if not filtered_tokens:
        return "unverified"
    return _assess_model_validity(" ".join(filtered_tokens), "", mf)

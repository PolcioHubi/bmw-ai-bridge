"""CAFD identity of an NCD file: E-Sys file name and the header inside the file (Motorola S0, XML <cafId> or text)."""

from __future__ import annotations

import re
from pathlib import Path

# Exact E-Sys 23.10–26.10+ DomainUtils.buildCafPartIdentificationType() NCD filename contract:
#   <8-hex BTLD or 00000000>_<8-hex CAFD>.caf.<main>_<sub>_<patch>[suffix].ncd
# Non-matching NCD names in NCD_LIST throw EsysException("C256") before any vehicle I/O.
ESYS_NCD_FILENAME_RE = re.compile(
    r"^([A-Fa-f0-9]{8})_([A-Fa-f0-9]{8})\.(?:CAF|caf)\.(\d{1,3})_(\d{1,3})_(\d{1,3})(?![0-9A-Za-z]).*$"
)
_CAFD_SGBMID_PREFIXED_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])cafd[_-]?([0-9A-Fa-f]{8})(?:\.(?:caf|CAF)\.|[-_])(\d{1,3})_(\d{1,3})_(\d{1,3})(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_CAFD_SGBMID_BARE_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{8})\.(?:caf|CAF)\.(\d{1,3})_(\d{1,3})_(\d{1,3})(?![0-9A-Za-z])"
)


def parse_cafd_sgbmid(text: str) -> tuple[str, int, int, int] | None:
    """Extracts (cafd_hex8_lower, main, sub, patch) from E-Sys/PSdZ CAFD IDs or NCD filenames."""
    s = str(text or "").strip()
    if not s:
        return None
    m = ESYS_NCD_FILENAME_RE.match(Path(s).name)
    if m:
        cafd8, ma, su, pa = m.group(2).lower(), int(m.group(3)), int(m.group(4)), int(m.group(5))
        if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
            return cafd8, ma, su, pa
        return None
    for pat in (_CAFD_SGBMID_PREFIXED_RE, _CAFD_SGBMID_BARE_RE):
        m = pat.search(s)
        if m:
            cafd8, ma, su, pa = m.group(1).lower(), int(m.group(2)), int(m.group(3)), int(m.group(4))
            if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
                return cafd8, ma, su, pa
    return None


def _strip_utf8_bom_bytes(raw: bytes) -> bytes:
    return raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw


def _looks_like_xml_ncd_head(head: bytes) -> bool:
    if not head:
        return False
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return head[:128].decode("utf-16", errors="ignore").lstrip().startswith("<")
        except UnicodeError:
            return False
    return _strip_utf8_bom_bytes(head).lstrip().startswith(b"<")


def _decode_ncd_header_text(raw_head: bytes) -> str:
    """Decodes raw NCD header bytes plus any Motorola S0 hex-record ASCII payload."""
    if not raw_head:
        return ""
    if raw_head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_head[:4096].decode("utf-16", errors="ignore")
    clean_head = _strip_utf8_bom_bytes(raw_head)
    head_txt = clean_head[:4096].decode("latin-1", errors="ignore")
    parts: list[str] = [head_txt]
    for line in head_txt.splitlines()[:4]:
        ls = line.strip()
        if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
            try:
                parts.append(bytes.fromhex(ls[8:-2]).decode("latin-1", errors="ignore"))
            except ValueError:
                pass
    return "\n".join(parts)


_XML_NCD_CAFID_RE = re.compile(
    r"<(?:[A-Za-z0-9_-]+:)?cafId\b[^>]*>\s*([0-9A-Fa-f]{14,16})\s*</(?:[A-Za-z0-9_-]+:)?cafId>",
    re.IGNORECASE,
)


def _read_ncd_bytes_for_id(path: Path, max_xml_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Reads initial bytes for Coding 1 S0/ASCII NCDs, or full bytes (up to max_xml_bytes) for Coding 2/3 XML NCDs whose <cafId> follows <userData>."""
    with path.open("rb") as fh:
        head = fh.read(4096)
        if _looks_like_xml_ncd_head(head) and len(head) == 4096:
            rest = fh.read(max(0, max_xml_bytes - len(head)))
            return head + rest
        return head


def _extract_ncd_cafd_sgbmid_from_bytes(data: bytes) -> tuple[str, int, int, int] | None:
    """Extracts full (cafd8_lower, main, sub, patch) from Coding 1 Motorola S0, Coding 2/3 XML <cafId>, or ASCII header (RT-2)."""
    if not data:
        return None
    if _looks_like_xml_ncd_head(data):
        if data.startswith((b"\xff\xfe", b"\xfe\xff")):
            xml_txt = data.decode("utf-16", errors="ignore")
        else:
            xml_txt = _strip_utf8_bom_bytes(data).decode("utf-8", errors="ignore")
        m_caf = _XML_NCD_CAFID_RE.search(xml_txt)
        if m_caf:
            try:
                raw_id = bytes.fromhex(m_caf.group(1))
                if len(raw_id) == 8 and raw_id[0] == 0x05:
                    cafd8 = raw_id[1:5].hex().lower()
                    return (cafd8, int(raw_id[5]), int(raw_id[6]), int(raw_id[7]))
                if len(raw_id) == 7:
                    cafd8 = raw_id[:4].hex().lower()
                    return (cafd8, int(raw_id[4]), int(raw_id[5]), int(raw_id[6]))
            except ValueError:
                pass
    clean_data = _strip_utf8_bom_bytes(data)
    head_txt = clean_data[:4096].decode("latin-1", errors="ignore")
    for line in head_txt.splitlines()[:4]:
        ls = line.strip()
        if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
            try:
                s0_bytes = bytes.fromhex(ls[8:-2])
                if len(s0_bytes) == 7:
                    # Standard PSdZ Coding 1 S0 payload: [4-byte CAFD ID][main][sub][patch]
                    cafd8 = s0_bytes[:4].hex().lower()
                    return (cafd8, int(s0_bytes[4]), int(s0_bytes[5]), int(s0_bytes[6]))
            except ValueError:
                pass
    return parse_cafd_sgbmid(_decode_ncd_header_text(data))


def header_cafd_info(data: bytes) -> tuple[tuple[str, int, int, int] | None, set[str]]:
    """Returns the full CAFD identity of the header, if it has one, and every CAFD ID (lowercase) the header names."""
    hdr_sgbmid = _extract_ncd_cafd_sgbmid_from_bytes(data)
    hdr_cafds: set[str] = set()
    if hdr_sgbmid is not None:
        hdr_cafds.add(hdr_sgbmid[0].lower())
    head_txt = (
        data[:4096].decode("utf-16", errors="ignore")
        if data.startswith((b"\xff\xfe", b"\xfe\xff"))
        else _strip_utf8_bom_bytes(data)[:4096].decode("latin-1", errors="ignore")
    )
    for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", head_txt, re.IGNORECASE):
        hdr_cafds.add(m.group(1).lower())
    for line in head_txt.splitlines()[:4]:
        ls = line.strip()
        if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
            try:
                s0_bytes = bytes.fromhex(ls[8:-2])
                if len(s0_bytes) == 7:
                    hdr_cafds.add(s0_bytes[:4].hex().lower())
                s0_ascii = s0_bytes.decode("latin-1", errors="ignore")
                for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", s0_ascii, re.IGNORECASE):
                    hdr_cafds.add(m.group(1).lower())
            except ValueError:
                pass
    return hdr_sgbmid, hdr_cafds


def header_contradicts_cafd(path: Path, cafd_id: str, cafd_version: str) -> str:
    """Says how the header of an NCD contradicts the CAFD it is filed under, or "" when it does not. Raises OSError.

    A header without any readable identity is no contradiction: old backups hold such files and the restore itself refuses them.
    """
    sgbmid, ids = header_cafd_info(_read_ncd_bytes_for_id(path))
    wanted = cafd_id.lower()
    if wanted and ids and ids != {wanted}:
        return f"header names CAFD {', '.join(sorted(i.upper() for i in ids))} instead of {wanted.upper()}"
    if sgbmid is not None and cafd_version:
        found = "_".join(f"{part:03d}" for part in sgbmid[1:])
        if found != cafd_version:
            return f"header names CAFD version {found} instead of {cafd_version}"
    return ""

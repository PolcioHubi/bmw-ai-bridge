"""Motorola-S S0 / XML NCD header decoding, CAFD SGBM ID extraction, validation, and E-Sys staging."""

from __future__ import annotations

import re
import shutil
from pathlib import Path

from ..clients.esys_client import (
    extract_cafd_id_from_name,
    format_esys_ncd_filename,
    is_valid_esys_ncd_filename,
    parse_cafd_sgbmid,
)
from ..safety import normalize_ecu_hex
from .svt_fa import (
    _extract_ecus_from_svt,
    _extract_svt_cafds_for_ecu,
    _extract_svt_ecu_cafd_sgbmids,
)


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


def _stage_ncd_files_for_esys(
    ncd_paths: list[str],
    ecu_norm_hex: str,
    svt_paths: list[Path],
    *,
    stage_root: Path,
    inside_snapshot_dir: bool = False,
) -> tuple[list[str], list[dict[str, str]], list[str], str | None]:
    """Ensures every NCD passed to E-Sys 25.10 NCD_LIST matches DomainUtils.createCafdSGBMIDfromNcdFilename().

    Files already matching `<8hex>_<8hex>.caf.<m>_<s>_<p>.*` are passed verbatim. Non-matching files
    (e.g. Golden Backup `ECU_40_BDC_BODY_cafd_...ncd` or `CAFD_XXXXXXXX_MMM_SSS_PPP.ncd`) are staged
    under an E-Sys-canonical filename preserving exact bytes.
    """
    svt_cafds: list[tuple[str, int, int, int]] = []
    seen_svt: set[tuple[str, int, int, int]] = set()
    cafd_to_btld: dict[tuple[str, int, int, int], str] = {}
    svt_btld = ""
    for sp in svt_paths:
        if sp and sp.exists():
            ecu_list_stage = [ecu_norm_hex] if ecu_norm_hex else _extract_ecus_from_svt(sp)
            for e_h in ecu_list_stage:
                c_list, b_id = _extract_svt_ecu_cafd_sgbmids(sp, e_h)
                if b_id and not svt_btld:
                    svt_btld = b_id
                for tup in c_list:
                    if b_id and tup not in cafd_to_btld:
                        cafd_to_btld[tup] = b_id
                    if tup not in seen_svt:
                        seen_svt.add(tup)
                        svt_cafds.append(tup)

    effective: list[str] = []
    staged: list[dict[str, str]] = []
    warnings: list[str] = []
    used_names: set[str] = set()

    for idx, raw_np in enumerate(ncd_paths):
        p = Path(raw_np)
        if p.is_symlink():
            return (
                effective,
                staged,
                warnings,
                f"Refusing symlink NCD file '{p.name}': {raw_np}",
            )
        if is_valid_esys_ncd_filename(p.name):
            effective.append(raw_np)
            continue

        resolved = parse_cafd_sgbmid(p.name)
        raw_head = b""
        if resolved is None and p.is_file():
            try:
                raw_head = _read_ncd_bytes_for_id(p)
                resolved = _extract_ncd_cafd_sgbmid_from_bytes(raw_head)
            except OSError:
                raw_head = b""

        if resolved is None and svt_cafds:
            hint_id = extract_cafd_id_from_name(p.name)
            if not hint_id and raw_head:
                hint_id = extract_cafd_id_from_name(_decode_ncd_header_text(raw_head))
            if hint_id:
                matches = [tup for tup in svt_cafds if tup[0] == hint_id]
                if len(matches) == 1:
                    resolved = matches[0]
                elif len(matches) > 1:
                    ecu_lbl = f" on ECU 0x{ecu_norm_hex.upper()}" if ecu_norm_hex else ""
                    return (
                        effective,
                        staged,
                        warnings,
                        (
                            f"NCD file '{p.name}' does not match E-Sys 25.10 filename contract "
                            "`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` and SVT lists multiple versions "
                            f"for CAFD {hint_id.upper()}{ecu_lbl}."
                        ),
                    )
            else:
                # Never blindly rename an unidentifiable NCD to the sole SVT CAFD (RT-2)
                ecu_lbl = f" for ECU 0x{ecu_norm_hex.upper()}" if ecu_norm_hex else ""
                return (
                    effective,
                    staged,
                    warnings,
                    (
                        f"NCD file '{p.name}' does not match E-Sys 25.10 filename contract "
                        "`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` and contains no identifiable CAFD SGBMID"
                        f"{ecu_lbl}; refusing to rename blindly."
                    ),
                )

        if resolved is None:
            warnings.append(
                f"NCD file '{p.name}' does not match E-Sys 25.10 filename contract "
                "`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` and no CAFD SGBMID was found in filename, "
                "NCD header, or SVT XML (real E-Sys 25.10 -talexecution will reject it with C256)."
            )
            effective.append(raw_np)
            continue

        cafd8, ma, su, pa = resolved
        # In multi-ECU TAL runs (ecu_norm_hex == ""), NEVER stamp ECU #1's BTLD onto a different ECU's NCD!
        eff_btld = cafd_to_btld.get(resolved, svt_btld if ecu_norm_hex else "")
        canon_name = format_esys_ncd_filename(f"cafd_{cafd8}.caf.{ma:03d}_{su:03d}_{pa:03d}", btld=eff_btld)
        assert canon_name is not None
        if inside_snapshot_dir:
            dst_dir = p.parent if canon_name.lower() not in used_names else (p.parent / f"s{idx}")
        else:
            dst_dir = stage_root if canon_name.lower() not in used_names else (stage_root / f"s{idx}")
        used_names.add(canon_name.lower())
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / canon_name
        shutil.copyfile(p, dst, follow_symlinks=False)
        effective.append(str(dst))
        staged.append({"original": raw_np, "staged": str(dst), "canonical_name": canon_name})

    return effective, staged, warnings, None


def _validate_ncd_files_for_ecu(
    ncd_paths: list[str],
    ecu_norm_hex: str,
    svt_paths: list[Path],
    *,
    require_svt_cafds: bool = False,
) -> str | None:
    """Validates that every NCD file is non-empty and matches target ECU's SVT CAFD ID AND version (RT-2, ESYS-01)."""
    target_ecu = normalize_ecu_hex(ecu_norm_hex)
    svt_cafds: set[str] = set()
    svt_sgbmids: set[tuple[str, int, int, int]] = set()
    svt_has_any_svk = False
    for sp in svt_paths:
        if sp and sp.exists():
            svt_cafds |= _extract_svt_cafds_for_ecu(sp, target_ecu)
            c_tups, _ = _extract_svt_ecu_cafd_sgbmids(sp, target_ecu)
            svt_sgbmids.update(c_tups)
            if not svt_has_any_svk:
                try:
                    raw_svt = sp.read_text(encoding="utf-8", errors="ignore")
                    if re.search(r"<(?:[A-Za-z0-9_]+:)?(?:standardSVK|partIdentification|sgbmId|sgbmIds|cafd)\b", raw_svt, re.IGNORECASE):
                        svt_has_any_svk = True
                except OSError:
                    pass
    if require_svt_cafds and svt_has_any_svk and not svt_sgbmids and not svt_cafds:
        return f"ECU 0x{target_ecu.upper()} has no CAFD entries in SVT; cannot match NCD file."

    for raw_np in ncd_paths:
        p = Path(raw_np)
        if p.is_symlink():
            return f"Refusing symlink NCD file '{p.name}': {raw_np}"
        if not p.is_file():
            return f"NCD file not found: {raw_np}"
        try:
            data = p.read_bytes()
        except OSError as exc:
            return f"Cannot read NCD file '{p.name}': {exc}"
        if not data:
            return f"NCD file '{p.name}' is empty (0 bytes)."

        # 1. Check for explicit mismatched ECU address prefix in filename (e.g. '0x12_cafd_...' or 'ECU_63_...' when target is 0x40)
        m_ecu = re.match(r"^(?:0x|ecu[_-])([0-9a-fA-F]{1,2})[_-]", p.name, re.IGNORECASE)
        if m_ecu:
            file_ecu = normalize_ecu_hex(m_ecu.group(1))
            if file_ecu and file_ecu != target_ecu:
                return (
                    f"NCD file '{p.name}' indicates ECU 0x{file_ecu.upper()}, which does NOT match target ecu_diag_hex=0x{target_ecu.upper()}."
                )

        # 2. Extract full (cafd8, main, sub, patch) from BOTH filename and internal binary S0 / ASCII header (RT-2)
        name_sgbmid = parse_cafd_sgbmid(p.name)
        hdr_sgbmid = _extract_ncd_cafd_sgbmid_from_bytes(data)
        if name_sgbmid is not None and hdr_sgbmid is not None and name_sgbmid != hdr_sgbmid:
            return (
                f"NCD file '{p.name}' filename SGBMID {name_sgbmid[0].upper()}.{name_sgbmid[1]:03d}_{name_sgbmid[2]:03d}_{name_sgbmid[3]:03d} "
                f"disagrees with internal NCD header SGBMID {hdr_sgbmid[0].upper()}.{hdr_sgbmid[1]:03d}_{hdr_sgbmid[2]:03d}_{hdr_sgbmid[3]:03d}."
            )

        name_cafds: set[str] = set()
        if name_sgbmid is not None:
            name_cafds.add(name_sgbmid[0].upper())
        name_cafd = extract_cafd_id_from_name(p.name)
        if name_cafd:
            name_cafds.add(name_cafd.upper())
        for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", p.name, re.IGNORECASE):
            name_cafds.add(m.group(1).upper())

        hdr_cafds: set[str] = set()
        if hdr_sgbmid is not None:
            hdr_cafds.add(hdr_sgbmid[0].upper())
        head_txt = (
            data[:4096].decode("utf-16", errors="ignore")
            if data.startswith((b"\xff\xfe", b"\xfe\xff"))
            else _strip_utf8_bom_bytes(data)[:4096].decode("latin-1", errors="ignore")
        )
        for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", head_txt, re.IGNORECASE):
            hdr_cafds.add(m.group(1).upper())
        for line in head_txt.splitlines()[:4]:
            ls = line.strip()
            if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
                try:
                    s0_bytes = bytes.fromhex(ls[8:-2])
                    if len(s0_bytes) == 7:
                        hdr_cafds.add(s0_bytes[:4].hex().upper())
                    s0_ascii = s0_bytes.decode("latin-1", errors="ignore")
                    for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", s0_ascii, re.IGNORECASE):
                        hdr_cafds.add(m.group(1).upper())
                except ValueError:
                    pass

        if name_cafds and hdr_cafds and hdr_cafds != name_cafds:
            return (
                f"NCD file '{p.name}' filename CAFD {sorted(name_cafds)} disagrees with internal NCD header CAFD {sorted(hdr_cafds)}."
            )
        if name_sgbmid is not None and hdr_cafds and hdr_cafds != {name_sgbmid[0].upper()}:
            return (
                f"NCD file '{p.name}' filename SGBMID CAFD {name_sgbmid[0].upper()} disagrees with internal NCD header CAFD {sorted(hdr_cafds)}."
            )
        file_cafds = name_cafds | hdr_cafds

        if svt_sgbmids:
            eff_sgbmid = hdr_sgbmid or name_sgbmid
            if eff_sgbmid is not None:
                if eff_sgbmid not in svt_sgbmids:
                    svt_fmt = sorted(f"{c.upper()}.{ma:03d}_{su:03d}_{pa:03d}" for c, ma, su, pa in svt_sgbmids)
                    got_fmt = f"{eff_sgbmid[0].upper()}.{eff_sgbmid[1]:03d}_{eff_sgbmid[2]:03d}_{eff_sgbmid[3]:03d}"
                    return (
                        f"NCD file '{p.name}' targets CAFD version {got_fmt}, which does NOT match any CAFD version assigned to ECU "
                        f"0x{target_ecu.upper()} in SVT ({svt_fmt})."
                    )
                if svt_cafds and file_cafds and not (file_cafds <= svt_cafds):
                    return (
                        f"NCD file '{p.name}' targets CAFD {sorted(file_cafds)}, which does NOT match any CAFD assigned to ECU 0x{target_ecu.upper()} "
                        f"in SVT ({sorted(svt_cafds)})."
                    )
            elif not file_cafds:
                return (
                    f"NCD file '{p.name}' has no identifiable CAFD ID/version in filename or header; refusing to apply unverified NCD "
                    f"to ECU 0x{target_ecu.upper()}."
                )
            elif svt_cafds and not (file_cafds <= svt_cafds):
                return (
                    f"NCD file '{p.name}' targets CAFD {sorted(file_cafds)}, which does NOT match any CAFD assigned to ECU 0x{target_ecu.upper()} "
                    f"in SVT ({sorted(svt_cafds)})."
                )
        elif svt_cafds and not file_cafds:
            return (
                f"NCD file '{p.name}' has no identifiable CAFD ID/version in filename or header; refusing to apply unverified NCD "
                f"to ECU 0x{target_ecu.upper()}."
            )
        elif svt_cafds and not (file_cafds <= svt_cafds):
            return (
                f"NCD file '{p.name}' targets CAFD {sorted(file_cafds)}, which does NOT match any CAFD assigned to ECU 0x{target_ecu.upper()} "
                f"in SVT ({sorted(svt_cafds)})."
            )
    return None

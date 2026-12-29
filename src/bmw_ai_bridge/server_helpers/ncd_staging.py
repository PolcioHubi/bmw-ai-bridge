"""Motorola-S S0 / XML NCD header decoding, CAFD SGBM ID extraction, validation, and E-Sys staging."""

from __future__ import annotations

import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..clients.esys_client import (
    ESYS_NCD_FILENAME_RE,
    extract_cafd_id_from_name,
    format_esys_ncd_filename,
    is_valid_esys_ncd_filename,
    parse_cafd_sgbmid,
)
from ..safety import normalize_ecu_hex, sha256_file
from .coding_validation import (
    NcdEcuBinding,
    parse_svt_all_ecus,
    parse_svt_ecu_cafds,
)


@dataclass(frozen=True)
class VerifiedNcdHandoff:
    """Verified staging -> read-back identity handoff for a single written NCD (P1-14)."""

    ecu_hex: str  # Canonical lowercase 2-hex
    cafd_id: str  # 8-hex lowercase
    full_sgbmid: str  # e.g. "cafd_000017be.caf.085_010_115"
    btld8: str  # 8-hex lowercase or ""
    source_path: str  # Persistent user-supplied source path
    staged_path: str  # Actual file path passed to E-Sys NCD_LIST
    sha256: str  # SHA-256 of the verified file bytes
    btld_status: str = "matched"
    snapshot_path: str = ""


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
    allowed_ecus_hex: Sequence[str] | None = None,
    ncd_bindings: Mapping[str, NcdEcuBinding] | None = None,
) -> tuple[list[str], list[dict[str, str]], list[str], str | None]:
    """Ensures every NCD passed to E-Sys 25.10 NCD_LIST matches DomainUtils.createCafdSGBMIDfromNcdFilename().

    Files already matching `<8hex>_<8hex>.caf.<m>_<s>_<p>.*` are passed verbatim. Non-matching files
    (e.g. Golden Backup `ECU_40_BDC_BODY_cafd_...ncd` or `CAFD_XXXXXXXX_MMM_SSS_PPP.ncd`) are staged
    under an E-Sys-canonical filename preserving exact bytes.

    Deterministically restricts SVT inspection to allowed target ECU(s) ONLY (never excluded ECUs)
    and fails closed with ERR_AMBIGUOUS_NCD_ECU when an uncanonical NCD matches multiple allowed ECUs
    carrying distinct BTLDs/versions regardless of XML ECU ordering (A04).
    """
    single_ecu_norm = normalize_ecu_hex(ecu_norm_hex)
    if allowed_ecus_hex is not None:
        eff_allowed: list[str] | None = sorted(
            {normalize_ecu_hex(e) for e in allowed_ecus_hex if normalize_ecu_hex(e)}
        )
    elif single_ecu_norm:
        eff_allowed = [single_ecu_norm]
    else:
        eff_allowed = None

    svt_cafds: list[tuple[str, int, int, int]] = []
    seen_svt: set[tuple[str, int, int, int]] = set()
    cafd_to_btlds: dict[tuple[str, int, int, int], set[str]] = {}
    cafd_to_ecus: dict[tuple[str, int, int, int], list[str]] = {}
    ecu_cafds: dict[str, list[tuple[str, int, int, int]]] = {}
    ecu_btlds: dict[str, set[str]] = {}

    for sp in svt_paths:
        if not sp or not sp.exists():
            continue
        all_ecus, parse_err = parse_svt_all_ecus(sp)
        if parse_err is not None:
            return [], [], [], parse_err
        ecu_iter = eff_allowed if eff_allowed is not None else sorted(all_ecus.keys())
        for e_h in ecu_iter:
            entry = all_ecus.get(e_h)
            if entry is None:
                continue
            b_set = ecu_btlds.setdefault(e_h, set())
            b_set.update(entry.btlds)
            e_list = ecu_cafds.setdefault(e_h, [])
            for tup in entry.cafd_sgbmids:
                if tup not in e_list:
                    e_list.append(tup)
                c_ecus = cafd_to_ecus.setdefault(tup, [])
                if e_h not in c_ecus:
                    c_ecus.append(e_h)
                c_btlds = cafd_to_btlds.setdefault(tup, set())
                if entry.btlds:
                    c_btlds.update(entry.btlds)
                else:
                    c_btlds.add("")
                if tup not in seen_svt:
                    seen_svt.add(tup)
                    svt_cafds.append(tup)

    effective: list[str] = []
    staged: list[dict[str, str]] = []
    warnings: list[str] = []
    used_names: set[str] = set()
    seen_logical_targets: dict[tuple[str, str], tuple[str, bytes | None]] = {}

    def _check_logical_target_unique(
        bound_ecu_hex: str,
        cafd_hex8: str,
        src_path: Path,
    ) -> tuple[bool, str | None]:
        """Returns `(is_duplicate_identical, err_msg)` for logical `(ecu_hex, cafd_id)` uniqueness (#12)."""
        e_k = normalize_ecu_hex(bound_ecu_hex)
        c_k = (cafd_hex8 or "").strip().lower()
        if not e_k or not c_k:
            return False, None
        cur_bytes: bytes | None = None
        if src_path.is_file():
            try:
                cur_bytes = src_path.read_bytes()
            except OSError:
                cur_bytes = None
        key = (e_k, c_k)
        if key in seen_logical_targets:
            prev_name, prev_bytes = seen_logical_targets[key]
            if prev_bytes is None or cur_bytes is None or prev_bytes != cur_bytes:
                return (
                    False,
                    f"ERR_NCD_TARGET_COLLISION: Conflicting NCD files target the same logical ECU/CAFD "
                    f"(0x{e_k.upper()}, CAFD {c_k.upper()}): '{prev_name}' vs '{src_path.name}' have different contents.",
                )
            warnings.append(
                f"Deduplicated identical NCD '{src_path.name}' for logical target (0x{e_k.upper()}, CAFD {c_k.upper()})."
            )
            return True, None
        seen_logical_targets[key] = (src_path.name, cur_bytes)
        return False, None

    for idx, raw_np in enumerate(ncd_paths):
        p = Path(raw_np)
        if p.is_symlink():
            return (
                effective,
                staged,
                warnings,
                f"Refusing symlink NCD file '{p.name}': {raw_np}",
            )
        binding = ncd_bindings.get(raw_np) if ncd_bindings is not None else None
        if is_valid_esys_ncd_filename(p.name):
            # P1-13: Even canonical-named NCDs must validate non-zero BTLD against the full SVT BTLD set!
            m_can = ESYS_NCD_FILENAME_RE.match(p.name)
            can_btld = m_can.group(1).lower() if (m_can and m_can.group(1) != "00000000") else ""
            if can_btld:
                if binding is not None:
                    check_ecus = [binding.ecu_hex]
                elif eff_allowed is not None:
                    check_ecus = list(eff_allowed)
                else:
                    check_ecus = sorted(ecu_btlds.keys())
                btld_sets = {e: ecu_btlds.get(e, set()) for e in check_ecus if e in ecu_btlds}
                if btld_sets:
                    has_exact = any(can_btld in bs for bs in btld_sets.values())
                    has_missing = any(not bs for bs in btld_sets.values())
                    if not has_exact and not has_missing:
                        desc = ", ".join(
                            f"0x{e.upper()}(BTLDs={sorted(b.upper() for b in bs)})"
                            for e, bs in sorted(btld_sets.items())
                        )
                        return (
                            effective,
                            staged,
                            warnings,
                            f"ERR_NCD_BTLD_MISMATCH: Canonical NCD file '{p.name}' specifies BTLD {can_btld.upper()}, "
                            f"which does NOT match any BTLD in SVT for candidate ECU(s): {desc}.",
                        )
            can_cafd = m_can.group(2).lower() if m_can else ""
            can_ecu = binding.ecu_hex if binding is not None else single_ecu_norm
            is_dup_can, coll_err_can = _check_logical_target_unique(can_ecu, can_cafd, p)
            if coll_err_can is not None:
                return effective, staged, warnings, coll_err_can
            if is_dup_can:
                continue
            effective.append(raw_np)
            continue

        m_ecu = re.match(r"^(?:0x|ecu[_-])([0-9a-fA-F]{1,2})[_-]", p.name, re.IGNORECASE)
        explicit_ecu = normalize_ecu_hex(m_ecu.group(1)) if m_ecu else ""
        if explicit_ecu and eff_allowed is not None and explicit_ecu not in eff_allowed:
            return (
                effective,
                staged,
                warnings,
                f"NCD file '{p.name}' indicates ECU 0x{explicit_ecu.upper()}, which is not in allowed ECUs "
                f"{[f'0x{e.upper()}' for e in eff_allowed]}.",
            )

        resolved: tuple[str, int, int, int] | None = binding.cafd_sgbmid if binding is not None else None
        if resolved is None:
            resolved = parse_cafd_sgbmid(p.name)
        raw_head = b""
        if resolved is None and p.is_file():
            try:
                raw_head = _read_ncd_bytes_for_id(p)
                resolved = _extract_ncd_cafd_sgbmid_from_bytes(raw_head)
            except OSError:
                raw_head = b""

        pool_ecus = (
            [binding.ecu_hex]
            if binding is not None
            else ([explicit_ecu] if explicit_ecu else (eff_allowed if eff_allowed is not None else sorted(ecu_cafds.keys())))
        )
        pool_cafds: list[tuple[str, int, int, int]] = []
        pool_seen: set[tuple[str, int, int, int]] = set()
        for e_h in pool_ecus:
            for tup in ecu_cafds.get(e_h, []):
                if tup not in pool_seen:
                    pool_seen.add(tup)
                    pool_cafds.append(tup)
        if not pool_cafds and not binding and not explicit_ecu:
            pool_cafds = list(svt_cafds)

        if resolved is None and pool_cafds:
            hint_id = extract_cafd_id_from_name(p.name)
            if not hint_id and raw_head:
                hint_id = extract_cafd_id_from_name(_decode_ncd_header_text(raw_head))
            if hint_id:
                matches = [tup for tup in pool_cafds if tup[0] == hint_id]
                if len(matches) == 1:
                    resolved = matches[0]
                elif len(matches) > 1:
                    ecu_lbl = f" on ECU 0x{single_ecu_norm.upper()}" if single_ecu_norm else ""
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
                ecu_lbl = f" for ECU 0x{single_ecu_norm.upper()}" if single_ecu_norm else ""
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
            can_cafd = m_can.group(2).lower() if m_can else ""
            can_ecu = binding.ecu_hex if binding is not None else single_ecu_norm
            is_dup_can, coll_err_can = _check_logical_target_unique(can_ecu, can_cafd, p)
            if coll_err_can is not None:
                return effective, staged, warnings, coll_err_can
            if is_dup_can:
                continue
            effective.append(raw_np)
            continue

        eff_btld = ""
        if binding is not None:
            eff_btld = binding.btld8
        else:
            if explicit_ecu:
                cand_btlds = sorted(ecu_btlds.get(explicit_ecu, set()))
                if len(cand_btlds) > 1:
                    return (
                        effective,
                        staged,
                        warnings,
                        f"ERR_AMBIGUOUS_NCD_ECU: ECU 0x{explicit_ecu.upper()} lists multiple distinct BTLDs "
                        f"{cand_btlds} in SVT for uncanonical NCD '{p.name}'.",
                    )
                eff_btld = cand_btlds[0] if cand_btlds else ""
            else:
                matched_btlds = sorted(cafd_to_btlds.get(resolved, set()))
                if len(matched_btlds) > 1:
                    ecus_desc = ", ".join(
                        f"0x{e.upper()}(BTLD={','.join(sorted(ecu_btlds.get(e, set()))) or 'NONE'})"
                        for e in sorted(cafd_to_ecus.get(resolved, []))
                    )
                    return (
                        effective,
                        staged,
                        warnings,
                        f"ERR_AMBIGUOUS_NCD_ECU: Uncanonical NCD file '{p.name}' matches multiple allowed ECUs "
                        f"with distinct BTLDs ({ecus_desc}); cannot deterministically choose BTLD.",
                    )
                if len(matched_btlds) == 1:
                    eff_btld = matched_btlds[0]
                elif single_ecu_norm:
                    single_btlds = sorted(ecu_btlds.get(single_ecu_norm, set()))
                    if len(single_btlds) > 1:
                        return (
                            effective,
                            staged,
                            warnings,
                            f"ERR_AMBIGUOUS_NCD_ECU: ECU 0x{single_ecu_norm.upper()} lists multiple distinct BTLDs "
                            f"{single_btlds} in SVT for uncanonical NCD '{p.name}'.",
                        )
                    eff_btld = single_btlds[0] if single_btlds else ""

        cafd8, ma, su, pa = resolved
        bound_ecu = binding.ecu_hex if binding is not None else (explicit_ecu or single_ecu_norm)
        is_dup_st, coll_err_st = _check_logical_target_unique(bound_ecu, cafd8, p)
        if coll_err_st is not None:
            return effective, staged, warnings, coll_err_st
        if is_dup_st:
            continue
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
        full_sgbmid_str = f"cafd_{cafd8}.caf.{ma:03d}_{su:03d}_{pa:03d}"
        staged.append(
            {
                "original": raw_np,
                "staged": str(dst),
                "canonical_name": canon_name,
                "ecu_hex": bound_ecu,
                "cafd_id": cafd8,
                "cafd_sgbmid": full_sgbmid_str,
                "btld8": eff_btld,
            }
        )

    return effective, staged, warnings, None


def build_verified_ncd_handoff(
    *,
    raw_ncds: Sequence[str],
    effective_ncds: Sequence[str],
    ecu_norm: str,
    ncd_bindings: Mapping[str, NcdEcuBinding],
    source_ncd_paths: Sequence[str] | None = None,
    artifact_hashes: Mapping[str, Any] | None = None,
    verified_path_map: Mapping[str, str] | None = None,
) -> tuple[list[VerifiedNcdHandoff], str | None]:
    """Constructs verified staging -> read-back identity handoff entries, refusing unresolved versions pre-write (P1-14)."""
    snap_to_src = {str(snap): str(src) for src, snap in (verified_path_map or {}).items()}
    art_ncds_raw = (artifact_hashes or {}).get("ncds") if artifact_hashes else None
    art_ncds: list[dict[str, Any]] = (
        [e for e in art_ncds_raw if isinstance(e, dict)] if isinstance(art_ncds_raw, list) else []
    )

    handoffs: list[VerifiedNcdHandoff] = []
    for idx, raw_np in enumerate(raw_ncds):
        eff_np = str(effective_ncds[idx]) if idx < len(effective_ncds) else str(raw_np)
        binding = ncd_bindings.get(raw_np)
        if binding is None:
            return [], f"Missing verified ECU binding for NCD file '{Path(raw_np).name}'."
        sgbmid_tup = binding.cafd_sgbmid or parse_cafd_sgbmid(Path(eff_np).name)
        if sgbmid_tup is None:
            return (
                [],
                f"Cannot establish full versioned CAFD SGBMID for NCD '{Path(raw_np).name}' on ECU "
                f"0x{binding.ecu_hex.upper()} before write; refusing unverified coding write.",
            )
        if ecu_norm and binding.ecu_hex != ecu_norm:
            return (
                [],
                f"Verified NCD binding ECU 0x{binding.ecu_hex.upper()} disagrees with target ECU 0x{ecu_norm.upper()}.",
            )
        src_path = snap_to_src.get(str(raw_np), str(raw_np))
        art_entry = next((e for e in art_ncds if Path(str(e.get("path") or "")) == Path(src_path)), None)
        if art_ncds and not art_entry:
            return [], f"Missing plan identity for '{Path(raw_np).name}'."
        try:
            file_sha = sha256_file(Path(raw_np))
            if (art_entry and file_sha != art_entry.get("sha256")) or sha256_file(Path(eff_np)) != file_sha:
                return [], f"NCD bytes do not match the approved file '{Path(raw_np).name}'."
        except OSError as exc:
            return [], f"Unable to verify staged NCD bytes: {exc}"
        full_sgbmid = f"cafd_{sgbmid_tup[0].lower()}.caf.{sgbmid_tup[1]:03d}_{sgbmid_tup[2]:03d}_{sgbmid_tup[3]:03d}"
        handoffs.append(
            VerifiedNcdHandoff(
                ecu_hex=binding.ecu_hex,
                cafd_id=sgbmid_tup[0].lower(),
                full_sgbmid=full_sgbmid,
                btld8=binding.btld8,
                source_path=src_path,
                staged_path=eff_np,
                sha256=file_sha,
                btld_status=binding.btld_status,
                snapshot_path=str(raw_np),
            )
        )
    return handoffs, None


def _validate_ncd_files_for_ecu(
    ncd_paths: list[str],
    ecu_norm_hex: str,
    svt_paths: list[Path],
    *,
    require_svt_cafds: bool = False,
) -> str | None:
    """Validates that every NCD file is non-empty and positively matches target ECU's parsed SVT CAFD ID AND version (A02, RT-2, ESYS-01)."""
    target_ecu = normalize_ecu_hex(ecu_norm_hex)
    if not target_ecu:
        return f"Invalid target ECU diagnostic address: {ecu_norm_hex!r}"

    svt_cafds: set[str] = set()
    svt_sgbmids: set[tuple[str, int, int, int]] = set()
    svt_btlds: set[str] = set()
    ecu_found_any = False
    parsed_any_svt = False
    for sp in svt_paths:
        if not sp:
            continue
        if not sp.exists():
            if require_svt_cafds:
                return f"SVT XML file not found: {sp}"
            continue
        parsed_any_svt = True
        parsed = parse_svt_ecu_cafds(sp, target_ecu)
        if parsed.parse_error is not None:
            return parsed.parse_error
        if parsed.ecu_found:
            ecu_found_any = True
            svt_cafds.update(parsed.cafd_ids)
            svt_sgbmids.update(parsed.cafd_sgbmids)
            svt_btlds.update(parsed.btlds)

    if require_svt_cafds:
        if not parsed_any_svt:
            return f"No SVT XML available to verify NCD assignment for ECU 0x{target_ecu.upper()}."
        if not ecu_found_any:
            return f"Target ECU 0x{target_ecu.upper()} was NOT found in SVT XML; cannot match NCD file."
        if not svt_sgbmids and not svt_cafds:
            return f"ECU 0x{target_ecu.upper()} has no CAFD entries in SVT XML; cannot positively verify NCD file."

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

        # 1b. P1-13: Check non-zero canonical BTLD against full SVT BTLD set for target ECU
        m_canon = ESYS_NCD_FILENAME_RE.match(p.name)
        if m_canon:
            canon_btld = m_canon.group(1).lower()
            if canon_btld != "00000000" and svt_btlds and canon_btld not in svt_btlds:
                return (
                    f"NCD file '{p.name}' specifies BTLD {canon_btld.upper()}, which does NOT match any BTLD "
                    f"for ECU 0x{target_ecu.upper()} in SVT ({sorted(b.upper() for b in svt_btlds)})."
                )

        # 2. Extract full (cafd8, main, sub, patch) from BOTH filename and internal binary S0 / XML / ASCII header (RT-2)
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
                    svt_ids_upper = {c.upper() for c, _, _, _ in svt_sgbmids}
                    if eff_sgbmid[0].upper() in svt_ids_upper:
                        return (
                            f"NCD file '{p.name}' CAFD version {got_fmt} does NOT match target SVT CAFD version for ECU "
                            f"0x{target_ecu.upper()} ({svt_fmt})."
                        )
                    return (
                        f"NCD file '{p.name}' targets CAFD {got_fmt}, which does NOT match any CAFD assigned to ECU "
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
            else:
                for cid_u in sorted(file_cafds):
                    matching_vers = [t for t in svt_sgbmids if t[0].upper() == cid_u]
                    if len(matching_vers) > 1:
                        return (
                            f"NCD file '{p.name}' has no version for CAFD {cid_u} and SVT lists multiple versions "
                            f"on ECU 0x{target_ecu.upper()}."
                        )
        elif svt_cafds:
            if not file_cafds:
                return (
                    f"NCD file '{p.name}' has no identifiable CAFD ID/version in filename or header; refusing to apply unverified NCD "
                    f"to ECU 0x{target_ecu.upper()}."
                )
            if not (file_cafds <= svt_cafds):
                return (
                    f"NCD file '{p.name}' targets CAFD {sorted(file_cafds)}, which does NOT match any CAFD assigned to ECU 0x{target_ecu.upper()} "
                    f"in SVT ({sorted(svt_cafds)})."
                )
    return None

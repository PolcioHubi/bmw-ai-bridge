"""Parsed SVT/TAL XML validation, IST/SOLL CAFD separation, deterministic NCD->ECU->BTLD binding, and single-base NCD path resolution."""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..bmw_dictionaries import _extract_ecu_diag_from_element
from ..clients.esys_client import (
    ESYS_NCD_FILENAME_RE,
    extract_cafd_id_from_name,
    is_valid_esys_ncd_filename,
    parse_cafd_sgbmid,
)
from ..orchestrator import _assert_no_symlink_or_junction
from ..safety import extract_cafd_id_and_version, is_valid_vin, normalize_ecu_hex, sha256_file
from ..safety.validators import normalize_tal_diag_address

_SGBMID_CONTAINER_TAGS: frozenset[str] = frozenset(
    {"partidentification", "sgbmid", "standardsgbmid", "id"}
)
_INACTIVE_TAL_STATUSES: frozenset[str] = frozenset(
    {"notexecutable", "excluded", "mustnotbetreated"}
)
_VIN_XML_NAMES: frozenset[str] = frozenset({"vin", "vinlong", "vin17"})

_TAL_CATEGORY_CANON: dict[str, str] = {
    "blupdate": "blUpdate",
    "blupdateta": "blUpdate",
    "bl_update": "blUpdate",
    "cddeploy": "cdDeploy",
    "cddeployta": "cdDeploy",
    "cd_deploy": "cdDeploy",
    "fscbackup": "fscBackup",
    "fscbackupta": "fscBackup",
    "fsc_backup": "fscBackup",
    "fscdeploy": "fscDeploy",
    "fscdeployta": "fscDeploy",
    "fsc_deploy": "fscDeploy",
    "hwdeinstall": "hwDeinstall",
    "hwdeinstallta": "hwDeinstall",
    "hw_deinstall": "hwDeinstall",
    "hwinstall": "hwInstall",
    "hwinstallta": "hwInstall",
    "hw_install": "hwInstall",
    "idbackup": "idBackup",
    "idbackupta": "idBackup",
    "id_backup": "idBackup",
    "idrestore": "idRestore",
    "idrestoreta": "idRestore",
    "id_restore": "idRestore",
    "swdeploy": "swDeploy",
    "swdeployta": "swDeploy",
    "sw_deploy": "swDeploy",
    "ibadeploy": "ibaDeploy",
    "ibadeployta": "ibaDeploy",
    "iba_deploy": "ibaDeploy",
    "hddupdate": "hddUpdate",
    "hddupdateta": "hddUpdate",
    "hdd_update": "hddUpdate",
    "gatewaytabledeploy": "gatewayTableDeploy",
    "gatewaytabledeployta": "gatewayTableDeploy",
    "gateway_table_deploy": "gatewayTableDeploy",
    "ecuactivate": "ecuActivate",
    "ecuactivateta": "ecuActivate",
    "ecu_activate": "ecuActivate",
    "ecupoll": "ecuPoll",
    "ecupollta": "ecuPoll",
    "ecu_poll": "ecuPoll",
    "ecumirrordeploy": "ecuMirrorDeploy",
    "ecumirrordeployta": "ecuMirrorDeploy",
    "ecu_mirror_deploy": "ecuMirrorDeploy",
    "smactransferstart": "smacTransferStart",
    "smactransferstartta": "smacTransferStart",
    "smac_transfer_start": "smacTransferStart",
    "smactransferstatus": "smacTransferStatus",
    "smactransferstatusta": "smacTransferStatus",
    "smac_transfer_status": "smacTransferStatus",
    "sfadeploy": "sfaDeploy",
    "sfadeployta": "sfaDeploy",
    "sfa_deploy": "sfaDeploy",
}


@dataclass(frozen=True)
class SvtEcuEntry:
    """Parsed CAFD & BTLD inventory for a single ECU diagnostic address in an SVT XML."""

    ecu_hex: str
    cafd_ids: frozenset[str]  # Uppercase 8-hex CAFD IDs
    cafd_sgbmids: tuple[tuple[str, int, int, int], ...]  # (cafd8_lower, main, sub, patch)
    btlds: tuple[str, ...]  # Lowercase 8-hex BTLD IDs (sorted, deduplicated)
    base_variant: str = ""
    ecu_variant: str = ""
    svk_meta: str = ""

    @property
    def primary_btld(self) -> str:
        return self.btlds[0] if self.btlds else ""

    @property
    def full_key(self) -> str:
        return f"{self.ecu_hex}|{self.base_variant}|{self.ecu_variant}"


@dataclass(frozen=True)
class ParsedSvtEcuResult:
    """Structured result of parsing a target ECU from an SVT XML."""

    parse_error: str | None
    ecu_found: bool
    cafd_ids: frozenset[str]
    cafd_sgbmids: tuple[tuple[str, int, int, int], ...]
    btlds: tuple[str, ...]
    base_variant: str = ""
    ecu_variant: str = ""
    svk_meta: str = ""


@dataclass(frozen=True)
class NcdEcuBinding:
    """Deterministic binding of an NCD file to an allowed target ECU, CAFD SGBMID, and BTLD."""

    ncd_path: str
    ecu_hex: str
    cafd_sgbmid: tuple[str, int, int, int] | None
    btld8: str
    btld_status: str = "matched"  # "matched" | "svt_btld_missing" | "unverified_zero_btld"
    svt_btlds: tuple[str, ...] = ()


@dataclass(frozen=True)
class ParsedTalLine:
    """Canonical parsed representation of a single `<talLine>` element (P1-17)."""

    ecu_hex: str  # Canonical lowercase 2-hex (e.g. "5a") or ""
    status: str  # Normalized lowercase status
    is_active: bool
    active_categories: tuple[str, ...]
    has_explicit_categories: bool


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1].lower()


def _extract_ecu_metadata(el: ET.Element) -> tuple[str, str, str]:
    """Extracts `(base_variant, ecu_variant, svk_meta)` from an SVT `<ecu>` element (P1-29)."""
    base_variant = ""
    ecu_variant = ""
    svk_parts: list[str] = []

    for ak, av in el.attrib.items():
        al = _local_tag(ak)
        val = (av or "").strip()
        if not val:
            continue
        if al == "basevariant" and not base_variant:
            base_variant = val
        elif al in ("ecuvariant", "variant") and not ecu_variant:
            ecu_variant = val
        elif al in ("svkversion", "progdepchecked"):
            svk_parts.append(f"{al}={val}")

    for child in el.iter():
        if child is el:
            continue
        cl = _local_tag(child.tag)
        txt = (child.text or "").strip()
        if cl == "basevariant" and txt and not base_variant:
            base_variant = txt
        elif cl in ("ecuvariant", "variant") and txt and not ecu_variant:
            ecu_variant = txt
        elif cl in ("standardsvk", "svk"):
            for sak, sav in sorted(child.attrib.items(), key=lambda kv: _local_tag(kv[0])):
                sal = _local_tag(sak)
                sval = (sav or "").strip()
                if sval:
                    svk_parts.append(f"{sal}={sval}")
            for gc in list(child):
                gcl = _local_tag(gc.tag)
                gtxt = (gc.text or "").strip()
                if gcl in ("svkversion", "progdepchecked", "progdep", "svk") and gtxt:
                    svk_parts.append(f"{gcl}={gtxt}")
        elif cl == "svkversion" and txt:
            entry = f"svkversion={txt}"
            if entry not in svk_parts:
                svk_parts.append(entry)

    svk_meta = ";".join(dict.fromkeys(svk_parts))
    return base_variant, ecu_variant, svk_meta


def parse_svt_ecu_records(svt_path: Path) -> tuple[list[SvtEcuEntry], dict[str, list[SvtEcuEntry]], str | None]:
    """Parses every `<ecu>` element in an SVT XML preserving per-occurrence variant/SVK metadata (P1-29)."""
    if not svt_path.exists() or not svt_path.is_file():
        return [], {}, f"SVT XML file not found: {svt_path}"
    try:
        root = ET.parse(svt_path).getroot()
    except (ET.ParseError, OSError) as exc:
        return [], {}, f"Failed to parse SVT XML '{svt_path.name}': {exc}"

    records: list[SvtEcuEntry] = []
    by_addr: dict[str, list[SvtEcuEntry]] = {}

    for el in root.iter():
        if _local_tag(el.tag) != "ecu":
            continue
        ecu_norm = _extract_ecu_diag_from_element(el)
        if not ecu_norm:
            continue
        base_variant, ecu_variant, svk_meta = _extract_ecu_metadata(el)
        cafds_s: set[str] = set()
        sgbs_l: list[tuple[str, int, int, int]] = []
        sgbs_seen: set[tuple[str, int, int, int]] = set()
        btlds_s: set[str] = set()

        for sub in el.iter():
            loc = _local_tag(sub.tag)
            if loc in _SGBMID_CONTAINER_TAGS:
                pc = ""
                sid = ""
                ma = su = pa = ""
                for child in list(sub):
                    cl = _local_tag(child.tag)
                    txt = (child.text or "").strip()
                    if cl == "processclass":
                        pc = txt.upper()
                    elif cl == "id":
                        sid = txt
                    elif cl == "mainversion":
                        ma = txt
                    elif cl == "subversion":
                        su = txt
                    elif cl == "patchversion":
                        pa = txt
                if pc == "BTLD" and re.fullmatch(r"[0-9A-Fa-f]{8}", sid):
                    btlds_s.add(sid.lower())
                elif pc == "CAFD" and re.fullmatch(r"[0-9A-Fa-f]{8}", sid):
                    cafds_s.add(sid.upper())
                    if ma.isdigit() and su.isdigit() and pa.isdigit():
                        mi, si, pi = int(ma), int(su), int(pa)
                        if 0 <= mi <= 255 and 0 <= si <= 255 and 0 <= pi <= 255:
                            tup = (sid.lower(), mi, si, pi)
                            if tup not in sgbs_seen:
                                sgbs_seen.add(tup)
                                sgbs_l.append(tup)
            elif loc == "cafd":
                cid_raw = (sub.attrib.get("id") or sub.text or "").strip()
                m_c = re.search(r"([0-9A-Fa-f]{8})", cid_raw)
                if m_c:
                    cafds_s.add(m_c.group(1).upper())
                parsed_c = parse_cafd_sgbmid(cid_raw)
                if parsed_c is not None and parsed_c not in sgbs_seen:
                    sgbs_seen.add(parsed_c)
                    sgbs_l.append(parsed_c)

        rec = SvtEcuEntry(
            ecu_hex=ecu_norm,
            cafd_ids=frozenset(cafds_s),
            cafd_sgbmids=tuple(sgbs_l),
            btlds=tuple(sorted(btlds_s)),
            base_variant=base_variant,
            ecu_variant=ecu_variant,
            svk_meta=svk_meta,
        )
        records.append(rec)
        by_addr.setdefault(ecu_norm, []).append(rec)

    return records, by_addr, None


def _format_duplicate_svt_error(svt_path: Path, dup_addrs: dict[str, list[SvtEcuEntry]]) -> str:
    parts: list[str] = []
    for addr in sorted(dup_addrs.keys()):
        variants = sorted(
            f"{r.base_variant or '?'}/{r.ecu_variant or '?'}(svk={r.svk_meta or 'none'})"
            for r in dup_addrs[addr]
        )
        parts.append(f"0x{addr.upper()}[{len(dup_addrs[addr])} entries: {', '.join(variants)}]")
    return (
        f"ERR_AMBIGUOUS_SVT_ECU: SVT XML '{svt_path.name}' contains repeated ECU diagnostic address(es): "
        f"{'; '.join(parts)}. Refusing to silently merge CAFD/BTLD entries across duplicate ECUs."
    )


def parse_svt_all_ecus(
    svt_path: Path,
    *,
    allow_duplicates: bool = False,
) -> tuple[dict[str, SvtEcuEntry], str | None]:
    """Parses all `<ecu>` elements in an SVT XML (namespace-aware), halting on repeated diag addresses (P1-29)."""
    _records, by_addr, err = parse_svt_ecu_records(svt_path)
    if err is not None:
        return {}, err

    dup_addrs = {addr: recs for addr, recs in by_addr.items() if len(recs) > 1}
    if dup_addrs and not allow_duplicates:
        return {}, _format_duplicate_svt_error(svt_path, dup_addrs)

    out: dict[str, SvtEcuEntry] = {}
    for ecu_norm in sorted(by_addr.keys()):
        recs = by_addr[ecu_norm]
        if len(recs) == 1:
            out[ecu_norm] = recs[0]
        else:
            cafds_u: set[str] = set()
            sgbs_u: list[tuple[str, int, int, int]] = []
            sgbs_seen: set[tuple[str, int, int, int]] = set()
            btlds_u: set[str] = set()
            for r in recs:
                cafds_u.update(r.cafd_ids)
                for t in r.cafd_sgbmids:
                    if t not in sgbs_seen:
                        sgbs_seen.add(t)
                        sgbs_u.append(t)
                btlds_u.update(r.btlds)
            out[ecu_norm] = SvtEcuEntry(
                ecu_hex=ecu_norm,
                cafd_ids=frozenset(cafds_u),
                cafd_sgbmids=tuple(sgbs_u),
                btlds=tuple(sorted(btlds_u)),
                base_variant=recs[0].base_variant,
                ecu_variant=recs[0].ecu_variant,
                svk_meta=recs[0].svk_meta,
            )
    return out, None


def compare_svt_metadata_and_software(svt_ist_path: Path, svt_soll_path: Path) -> dict[str, Any]:
    """Compares two SVTs, detecting duplicate-address ambiguity and separating software vs metadata changes (P1-29)."""
    _, by_ist, err_ist = parse_svt_ecu_records(svt_ist_path)
    if err_ist is not None:
        return {"ok": False, "error_code": "ERR_INVALID_SVT", "error": err_ist}
    _, by_soll, err_soll = parse_svt_ecu_records(svt_soll_path)
    if err_soll is not None:
        return {"ok": False, "error_code": "ERR_INVALID_SVT", "error": err_soll}

    dup_ist = {a: rs for a, rs in by_ist.items() if len(rs) > 1}
    dup_soll = {a: rs for a, rs in by_soll.items() if len(rs) > 1}
    if dup_ist or dup_soll:
        ambiguous = sorted(set(dup_ist.keys()) | set(dup_soll.keys()))
        err_msg = (
            _format_duplicate_svt_error(svt_ist_path, dup_ist)
            if dup_ist
            else _format_duplicate_svt_error(svt_soll_path, dup_soll)
        )
        return {
            "ok": False,
            "ambiguous": True,
            "error_code": "ERR_AMBIGUOUS_SVT_ECU",
            "error": err_msg,
            "ambiguous_ecus_hex": [f"0x{a.upper()}" for a in ambiguous],
        }

    software_changes: list[dict[str, Any]] = []
    metadata_only_changes: list[dict[str, Any]] = []
    all_addrs = sorted(set(by_ist.keys()) | set(by_soll.keys()))
    for addr in all_addrs:
        r_ist = by_ist.get(addr, [None])[0]
        r_soll = by_soll.get(addr, [None])[0]
        if r_ist is None or r_soll is None:
            software_changes.append(
                {
                    "ecu_hex": f"0x{addr.upper()}",
                    "change": "added" if r_ist is None else "removed",
                }
            )
            continue
        sw_diff = (
            set(r_ist.cafd_sgbmids) != set(r_soll.cafd_sgbmids)
            or r_ist.cafd_ids != r_soll.cafd_ids
            or set(r_ist.btlds) != set(r_soll.btlds)
        )
        meta_diffs: dict[str, dict[str, str]] = {}
        if r_ist.base_variant != r_soll.base_variant:
            meta_diffs["base_variant"] = {"ist": r_ist.base_variant, "soll": r_soll.base_variant}
        if r_ist.ecu_variant != r_soll.ecu_variant:
            meta_diffs["ecu_variant"] = {"ist": r_ist.ecu_variant, "soll": r_soll.ecu_variant}
        if r_ist.svk_meta != r_soll.svk_meta:
            meta_diffs["svk_meta"] = {"ist": r_ist.svk_meta, "soll": r_soll.svk_meta}

        if sw_diff:
            software_changes.append(
                {
                    "ecu_hex": f"0x{addr.upper()}",
                    "change": "software_changed",
                    "metadata_changes": meta_diffs,
                }
            )
        elif meta_diffs:
            metadata_only_changes.append(
                {
                    "ecu_hex": f"0x{addr.upper()}",
                    "change": "metadata_only",
                    "metadata_changes": meta_diffs,
                }
            )

    return {
        "ok": True,
        "ambiguous": False,
        "software_changes": software_changes,
        "metadata_only_changes": metadata_only_changes,
        "has_software_changes": bool(software_changes),
        "has_metadata_only_changes": bool(metadata_only_changes),
    }


def parse_svt_ecu_cafds(svt_path: Path, ecu_norm_hex: str) -> ParsedSvtEcuResult:
    """Parses CAFD/BTLD entries for a single target ECU from an SVT XML (namespace-aware)."""
    target = normalize_ecu_hex(ecu_norm_hex)
    if not target:
        return ParsedSvtEcuResult(
            parse_error=f"Invalid target ECU diagnostic hex: {ecu_norm_hex!r}",
            ecu_found=False,
            cafd_ids=frozenset(),
            cafd_sgbmids=(),
            btlds=(),
        )
    ecus, err = parse_svt_all_ecus(svt_path)
    if err is not None:
        return ParsedSvtEcuResult(
            parse_error=err,
            ecu_found=False,
            cafd_ids=frozenset(),
            cafd_sgbmids=(),
            btlds=(),
        )
    entry = ecus.get(target)
    if entry is None:
        return ParsedSvtEcuResult(
            parse_error=None,
            ecu_found=False,
            cafd_ids=frozenset(),
            cafd_sgbmids=(),
            btlds=(),
        )
    return ParsedSvtEcuResult(
        parse_error=None,
        ecu_found=True,
        cafd_ids=entry.cafd_ids,
        cafd_sgbmids=entry.cafd_sgbmids,
        btlds=entry.btlds,
        base_variant=entry.base_variant,
        ecu_variant=entry.ecu_variant,
        svk_meta=entry.svk_meta,
    )


def resolve_coding_backup_cafds(
    svt_ist_path: Path,
    ecu_norm_hex: str,
    *,
    fallback_ncd_paths: Sequence[str] | None = None,
) -> tuple[list[str], str | None]:
    """Derives Golden Backup coverage CAFD specs STRICTLY from SVT_ist (preserving full versions for FDL and VO).

    Never reads SVT_soll so CAFD supersession (IST v1 -> SOLL v2) requires a backup of IST v1, not future SOLL v2.
    Falls back to `fallback_ncd_paths` ONLY when SVT_ist contains zero CAFD entries for the ECU (so SafetyGate
    still reports missing CAFD backups before A02 rejects the CAFD-less SVT).
    """
    parsed_ist = parse_svt_ecu_cafds(svt_ist_path, ecu_norm_hex)
    if parsed_ist.parse_error is not None:
        return [], parsed_ist.parse_error

    specs: set[str] = set()
    versioned_ids: set[str] = set()
    for cid_l, ma, su, pa in parsed_ist.cafd_sgbmids:
        specs.add(f"{cid_l}.{ma:03d}_{su:03d}_{pa:03d}")
        versioned_ids.add(cid_l)
    for cid_u in parsed_ist.cafd_ids:
        c_low = cid_u.lower()
        if c_low not in versioned_ids:
            specs.add(c_low)

    if specs:
        return sorted(specs), None

    # Minimal SVT_ist fallback (no CAFD entries in SVT_ist): extract from NCD paths for SafetyGate visibility
    # before A02 rejects the unverified SVT in dry-run/live.
    if fallback_ncd_paths:
        from .ncd_staging import (
            _decode_ncd_header_text,
            _extract_ncd_cafd_sgbmid_from_bytes,
            _read_ncd_bytes_for_id,
        )

        for raw_np in fallback_ncd_paths:
            np_p = Path(raw_np)
            file_cafds: set[str] = set()
            cid_n, ver_n = extract_cafd_id_and_version(np_p.name)
            if cid_n:
                file_cafds.add(f"{cid_n}.{ver_n}" if ver_n else cid_n)
            for mc in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", np_p.name, re.IGNORECASE):
                c_low = mc.group(1).lower()
                if not any(x == c_low or x.startswith(f"{c_low}.") for x in file_cafds):
                    file_cafds.add(c_low)
            if np_p.is_file() and (not file_cafds or all("." not in x for x in file_cafds)):
                try:
                    raw_head_c = _read_ncd_bytes_for_id(np_p)
                    hdr_sgbm = _extract_ncd_cafd_sgbmid_from_bytes(raw_head_c)
                    if hdr_sgbm:
                        file_cafds = {f"{hdr_sgbm[0].lower()}.{hdr_sgbm[1]:03d}_{hdr_sgbm[2]:03d}_{hdr_sgbm[3]:03d}"}
                    elif not file_cafds:
                        hint_cid, hint_ver = extract_cafd_id_and_version(_decode_ncd_header_text(raw_head_c))
                        if hint_cid:
                            file_cafds.add(f"{hint_cid}.{hint_ver}" if hint_ver else hint_cid)
                except OSError:
                    pass
            specs.update(file_cafds)
    return sorted(specs), None


def _validate_local_path_syntax(raw: str, label: str, *, reject_semicolon: bool = False) -> str | None:
    s = str(raw or "")
    if not s or not s.strip():
        return f"{label} must not be empty"
    if "\0" in s or "\r" in s or "\n" in s:
        return f"Invalid {label}: {raw!r}"
    if reject_semicolon and ";" in s:
        return f"Semicolon ';' is not allowed in {label}: {raw!r}"
    norm_s = s.strip().replace("/", "\\")
    if norm_s.startswith("\\\\"):
        return f"Refusing UNC/device path {label}: {raw!r}"
    colon_tail = (
        norm_s[2:]
        if (len(norm_s) >= 3 and norm_s[0].isalpha() and norm_s[1] == ":" and norm_s[2] == "\\")
        else norm_s
    )
    if ":" in colon_tail:
        return f"Refusing NTFS ADS/colon path {label}: {raw!r}"
    return None


def resolve_ncd_paths_once(
    ncd_paths: Sequence[str],
    *,
    path_ncd: str = "",
) -> tuple[list[str], str, tuple[str, str] | None]:
    """Resolves `path_ncd` + every NCD path ONCE before first read so dry-run, snapshot, NCD_LIST, and live share identical bytes.

    Rejects fail-closed with `ERR_AMBIGUOUS_NCD_PATH` when a relative NCD filename exists in BOTH
    current working directory and `path_ncd` with different file contents.
    """
    resolved_base_str = ""
    base_dir: Path | None = None
    if str(path_ncd or "").strip():
        syn_err = _validate_local_path_syntax(path_ncd, "path_ncd", reject_semicolon=True)
        if syn_err is not None:
            return [], "", ("ERR_INVALID_INPUT", syn_err)
        bp = Path(path_ncd)
        try:
            _assert_no_symlink_or_junction(bp, "path_ncd")
        except OSError as exc:
            return [], "", ("ERR_INVALID_INPUT", str(exc))
        if not bp.is_dir():
            return [], "", ("ERR_FILE_NOT_FOUND", f"path_ncd directory not found: {path_ncd}")
        base_dir = bp.resolve()
        resolved_base_str = str(base_dir)

    resolved_ncds: list[str] = []
    for raw_item in ncd_paths:
        syn_err = _validate_local_path_syntax(raw_item, "ncd file", reject_semicolon=True)
        if syn_err is not None:
            return [], resolved_base_str, ("ERR_INVALID_INPUT", syn_err)
        p_raw = Path(str(raw_item).strip())
        if p_raw.is_absolute():
            try:
                _assert_no_symlink_or_junction(p_raw, "ncd file")
            except OSError as exc:
                return [], resolved_base_str, ("ERR_INVALID_INPUT", str(exc))
            if not p_raw.is_file():
                return [], resolved_base_str, ("ERR_FILE_NOT_FOUND", f"ncd file not found: {raw_item}")
            resolved_ncds.append(str(p_raw.resolve()))
            continue

        cwd_cand = Path.cwd() / p_raw
        base_cand: Path | None = None
        if base_dir is not None:
            cand_raw = base_dir / p_raw
            try:
                _assert_no_symlink_or_junction(cand_raw, "ncd file")
                cand_res = cand_raw.resolve()
            except OSError as exc:
                return [], resolved_base_str, ("ERR_INVALID_INPUT", str(exc))
            try:
                cand_res.relative_to(base_dir)
            except ValueError:
                return (
                    [],
                    resolved_base_str,
                    (
                        "ERR_INVALID_INPUT",
                        f"Relative NCD path '{raw_item}' escapes path_ncd directory '{base_dir}'.",
                    ),
                )
            base_cand = cand_res

        cwd_exists = False
        cwd_res: Path | None = None
        if os.path.lexists(cwd_cand):
            try:
                _assert_no_symlink_or_junction(cwd_cand, "ncd file")
            except OSError as exc:
                return [], resolved_base_str, ("ERR_INVALID_INPUT", str(exc))
            if cwd_cand.is_file():
                cwd_exists = True
                cwd_res = cwd_cand.resolve()

        base_exists = base_cand is not None and base_cand.is_file()

        if base_exists and cwd_exists and base_cand is not None and cwd_res is not None:
            if base_cand != cwd_res:
                try:
                    sha_cwd = sha256_file(cwd_res)
                    sha_base = sha256_file(base_cand)
                except OSError as exc:
                    return [], resolved_base_str, ("ERR_INVALID_INPUT", f"Cannot hash NCD candidate '{raw_item}': {exc}")
                if sha_cwd != sha_base:
                    return (
                        [],
                        resolved_base_str,
                        (
                            "ERR_AMBIGUOUS_NCD_PATH",
                            f"Ambiguous relative NCD path '{raw_item}': exists in BOTH current working directory "
                            f"('{cwd_res}', sha256={sha_cwd[:12]}) and path_ncd ('{base_cand}', sha256={sha_base[:12]}) "
                            "with different contents. Pass an explicit absolute path.",
                        ),
                    )
            resolved_ncds.append(str(base_cand))
        elif base_exists and base_cand is not None:
            resolved_ncds.append(str(base_cand))
        elif cwd_exists and cwd_res is not None:
            resolved_ncds.append(str(cwd_res))
        else:
            hint = f" (checked CWD and path_ncd='{base_dir}')" if base_dir is not None else ""
            return [], resolved_base_str, ("ERR_FILE_NOT_FOUND", f"ncd file not found: {raw_item}{hint}")

    return resolved_ncds, resolved_base_str, None


def resolve_ncd_ecu_bindings(
    ncd_paths: Sequence[str],
    allowed_ecus_hex: Sequence[str],
    svt_paths: Sequence[Path],
    *,
    require_svt_cafds: bool = True,
) -> tuple[dict[str, NcdEcuBinding], str | None, str | None]:
    """Deterministically maps each NCD file -> allowed ECU -> full CAFD SGBMID -> BTLD.

    NEVER inspects excluded ECUs in SVT XML. If an uncanonical NCD matches multiple allowed ECUs
    with different BTLDs or different CAFD versions, fails closed with `ERR_AMBIGUOUS_NCD_ECU`
    regardless of XML ECU ordering.
    """
    from .ncd_staging import (
        _decode_ncd_header_text,
        _extract_ncd_cafd_sgbmid_from_bytes,
        _read_ncd_bytes_for_id,
        _validate_ncd_files_for_ecu,
    )

    allowed_sorted = sorted({normalize_ecu_hex(e) for e in allowed_ecus_hex if normalize_ecu_hex(e)})
    if not allowed_sorted:
        return {}, "ERR_INVALID_NCD", "No allowed target ECUs provided for NCD validation."

    # Parse ONLY allowed ECUs across svt_paths (deterministically sorted)
    ecu_cafd_ids: dict[str, set[str]] = {e: set() for e in allowed_sorted}
    ecu_sgbmids: dict[str, list[tuple[str, int, int, int]]] = {e: [] for e in allowed_sorted}
    ecu_sgbmid_seen: dict[str, set[tuple[str, int, int, int]]] = {e: set() for e in allowed_sorted}
    ecu_btlds: dict[str, set[str]] = {e: set() for e in allowed_sorted}
    ecu_found: set[str] = set()

    valid_svts = [sp for sp in svt_paths if sp]
    if not valid_svts:
        return {}, "ERR_INVALID_NCD", "No SVT XML provided for NCD-to-ECU validation."

    for sp in valid_svts:
        all_ecus, parse_err = parse_svt_all_ecus(sp)
        if parse_err is not None:
            return {}, "ERR_INVALID_NCD", parse_err
        for e in allowed_sorted:
            entry = all_ecus.get(e)
            if entry is None:
                continue
            ecu_found.add(e)
            ecu_cafd_ids[e].update(entry.cafd_ids)
            for tup in entry.cafd_sgbmids:
                if tup not in ecu_sgbmid_seen[e]:
                    ecu_sgbmid_seen[e].add(tup)
                    ecu_sgbmids[e].append(tup)
            ecu_btlds[e].update(entry.btlds)

    cafd_bearing_allowed = [
        e for e in allowed_sorted if ecu_cafd_ids[e] or ecu_sgbmids[e]
    ]
    if require_svt_cafds and not cafd_bearing_allowed:
        if not ecu_found:
            return (
                {},
                "ERR_INVALID_NCD",
                f"None of the allowed target ECU(s) {[f'0x{e.upper()}' for e in allowed_sorted]} were found in SVT XML.",
            )
        return (
            {},
            "ERR_INVALID_NCD",
            "No CAFD-bearing ECU in scoped SVT targets matches coding_type='ncd'; refusing unverified NCD_LIST.",
        )

    candidates_pool = cafd_bearing_allowed if cafd_bearing_allowed else allowed_sorted
    bindings: dict[str, NcdEcuBinding] = {}

    for raw_np in ncd_paths:
        p = Path(raw_np)
        is_canon = is_valid_esys_ncd_filename(p.name)
        m_ecu = re.match(r"^(?:0x|ecu[_-])([0-9a-fA-F]{1,2})[_-]", p.name, re.IGNORECASE)
        explicit_ecu = normalize_ecu_hex(m_ecu.group(1)) if m_ecu else ""
        if explicit_ecu and explicit_ecu not in allowed_sorted:
            return (
                {},
                "ERR_INVALID_NCD",
                f"NCD file '{p.name}' indicates ECU 0x{explicit_ecu.upper()}, which is NOT in allowed target ECUs "
                f"{[f'0x{e.upper()}' for e in allowed_sorted]}.",
            )

        name_sgbmid = parse_cafd_sgbmid(p.name)
        hdr_sgbmid: tuple[str, int, int, int] | None = None
        raw_head = b""
        if p.is_file():
            try:
                raw_head = _read_ncd_bytes_for_id(p)
                hdr_sgbmid = _extract_ncd_cafd_sgbmid_from_bytes(raw_head)
            except OSError:
                raw_head = b""
        eff_sgbmid = hdr_sgbmid or name_sgbmid
        hint_id = extract_cafd_id_from_name(p.name) or (
            extract_cafd_id_from_name(_decode_ncd_header_text(raw_head)) if raw_head else None
        )
        m_canon = ESYS_NCD_FILENAME_RE.match(p.name)
        canon_btld = m_canon.group(1).lower() if (m_canon and m_canon.group(1) != "00000000") else ""

        search_ecus = [explicit_ecu] if explicit_ecu else candidates_pool
        # Each entry: (ecu_hex, resolved_sgbmid, full_sorted_btlds_tuple)
        matched: list[tuple[str, tuple[str, int, int, int] | None, tuple[str, ...]]] = []
        per_ecu_errs: list[str] = []

        for e_hex in search_ecus:
            err_e = _validate_ncd_files_for_ecu([raw_np], e_hex, list(valid_svts), require_svt_cafds=require_svt_cafds)
            if err_e is not None:
                per_ecu_errs.append(f"0x{e_hex.upper()}: {err_e}")
                continue
            resolved_tup = eff_sgbmid
            if resolved_tup is None and hint_id:
                vers = [t for t in ecu_sgbmids[e_hex] if t[0] == hint_id.lower()]
                if len(vers) == 1:
                    resolved_tup = vers[0]
                elif len(vers) > 1:
                    return (
                        {},
                        "ERR_AMBIGUOUS_NCD_ECU",
                        f"NCD file '{p.name}' matches multiple CAFD versions on ECU 0x{e_hex.upper()} for CAFD {hint_id.upper()}.",
                    )
            btlds_e = tuple(sorted(ecu_btlds[e_hex]))
            if len(btlds_e) > 1 and not is_canon:
                return (
                    {},
                    "ERR_AMBIGUOUS_NCD_ECU",
                    f"ECU 0x{e_hex.upper()} lists multiple distinct BTLDs {list(btlds_e)} in SVT for uncanonical NCD '{p.name}'.",
                )
            matched.append((e_hex, resolved_tup, btlds_e))

        if not matched:
            first_err = per_ecu_errs[0] if per_ecu_errs else "no matching ECU in SVT"
            err_code_out = (
                "ERR_NCD_BTLD_MISMATCH"
                if "BTLD" in first_err and "does NOT match" in first_err
                else "ERR_INVALID_NCD"
            )
            return (
                {},
                err_code_out,
                f"NCD file '{p.name}' does not match any allowed CAFD-bearing ECU in SVT ({first_err}).",
            )

        # P1-13: Compare non-zero canonical BTLD against the FULL BTLD set of EVERY candidate ECU.
        # Distinguish missing BTLD data in SVT from explicit BTLD mismatch; NEVER pick a mismatched candidate.
        btld_status = "matched"
        chosen_btld = ""
        if canon_btld:
            exact_btld_matches = [m for m in matched if canon_btld in m[2]]
            missing_btld_cands = [m for m in matched if not m[2]]
            mismatched_cands = [m for m in matched if m[2] and canon_btld not in m[2]]
            if exact_btld_matches:
                matched = exact_btld_matches
                btld_status = "matched"
                chosen_btld = canon_btld
            elif missing_btld_cands:
                matched = missing_btld_cands
                btld_status = "svt_btld_missing"
                chosen_btld = canon_btld
            else:
                desc = ", ".join(
                    f"0x{e.upper()}(BTLDs={[b.upper() for b in bs]})"
                    for e, _s, bs in mismatched_cands
                )
                return (
                    {},
                    "ERR_NCD_BTLD_MISMATCH",
                    f"NCD file '{p.name}' specifies non-zero BTLD {canon_btld.upper()}, which explicitly "
                    f"mismatches all candidate ECU BTLD sets in SVT: {desc}.",
                )
        elif is_canon:
            btld_status = "unverified_zero_btld"

        if len(matched) > 1:
            desc = ", ".join(
                f"0x{e.upper()}(BTLDs={[b.upper() for b in bs] or ['MISSING']})" for e, _s, bs in matched
            )
            return (
                {},
                "ERR_AMBIGUOUS_NCD_ECU",
                f"Ambiguous NCD file '{p.name}' matches multiple allowed ECUs ({desc}). "
                "Provide a canonical `<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>.ncd` with matching non-zero BTLD, "
                "prefix with `ECU_<XX>_`, or narrow `include_ecus_hex`.",
            )

        chosen_ecu, chosen_sgbmid, chosen_btlds = matched[0]
        if not chosen_btld:
            chosen_btld = chosen_btlds[0] if chosen_btlds else ""
            if not chosen_btlds and btld_status == "matched":
                btld_status = "svt_btld_missing"
        bindings[raw_np] = NcdEcuBinding(
            ncd_path=raw_np,
            ecu_hex=chosen_ecu,
            cafd_sgbmid=chosen_sgbmid,
            btld8=chosen_btld,
            btld_status=btld_status,
            svt_btlds=chosen_btlds,
        )

    return bindings, None, None


def extract_tal_allowed_categories(
    *,
    allow_bl_update: bool = False,
    allow_sw_deploy: bool = False,
    allow_cd_deploy: bool = False,
    allow_iba_deploy: bool = False,
    allow_fsc_deploy: bool = False,
    allow_id_restore: bool = False,
    allow_id_backup: bool = False,
    allow_fsc_backup: bool = False,
    allow_ecu_activate: bool = False,
    allow_ecu_poll: bool = False,
    allow_hw_deinstall: bool = False,
    allow_hw_install: bool = False,
    allow_hdd_update: bool = False,
    allow_gateway_table_deploy: bool = False,
    allow_ecu_mirror_deploy: bool = False,
    allow_smac_transfer_start: bool = False,
    allow_smac_transfer_status: bool = False,
    allow_sfa_deploy: bool = False,
) -> frozenset[str]:
    flags = {
        "blUpdate": allow_bl_update,
        "swDeploy": allow_sw_deploy,
        "cdDeploy": allow_cd_deploy,
        "ibaDeploy": allow_iba_deploy,
        "fscDeploy": allow_fsc_deploy,
        "idRestore": allow_id_restore,
        "idBackup": allow_id_backup,
        "fscBackup": allow_fsc_backup,
        "ecuActivate": allow_ecu_activate,
        "ecuPoll": allow_ecu_poll,
        "hwDeinstall": allow_hw_deinstall,
        "hwInstall": allow_hw_install,
        "hddUpdate": allow_hdd_update,
        "gatewayTableDeploy": allow_gateway_table_deploy,
        "ecuMirrorDeploy": allow_ecu_mirror_deploy,
        "smacTransferStart": allow_smac_transfer_start,
        "smacTransferStatus": allow_smac_transfer_status,
        "sfaDeploy": allow_sfa_deploy,
    }
    return frozenset(k for k, v in flags.items() if v)


def _parse_tal_diag_address(el: ET.Element) -> str:
    for attr_k, attr_v in el.attrib.items():
        if _local_tag(attr_k) in ("diagaddress", "diagaddr"):
            return normalize_tal_diag_address(attr_v)
    return ""


def parse_tal_lines(root: ET.Element) -> list[ParsedTalLine]:
    """Single canonical `<talLine>` parser supporting both `diagAddress` and `diagAddr` with normalized hex/status (P1-17)."""
    parsed: list[ParsedTalLine] = []
    for el in root.iter():
        if _local_tag(el.tag) != "talline":
            continue
        line_status = ""
        for ak, av in el.attrib.items():
            if _local_tag(ak) == "status":
                line_status = (av or "").strip().lower()
                break
        is_active = line_status not in _INACTIVE_TAL_STATUSES
        ecu_norm = _parse_tal_diag_address(el)

        saw_explicit = False
        line_active_cats: list[str] = []
        for ak, av in el.attrib.items():
            if _local_tag(ak) in ("category", "categories"):
                for tok in re.split(r"[\s,;]+", str(av or "").strip()):
                    if not tok:
                        continue
                    canon = _TAL_CATEGORY_CANON.get(tok.lower())
                    if canon:
                        saw_explicit = True
                        if canon not in line_active_cats:
                            line_active_cats.append(canon)
        for sub in el.iter():
            if sub is el:
                continue
            canon = _TAL_CATEGORY_CANON.get(_local_tag(sub.tag))
            if not canon:
                continue
            saw_explicit = True
            sub_status = ""
            for sak, sav in sub.attrib.items():
                if _local_tag(sak) == "status":
                    sub_status = (sav or "").strip().lower()
                    break
            if sub_status not in _INACTIVE_TAL_STATUSES and canon not in line_active_cats:
                line_active_cats.append(canon)

        parsed.append(
            ParsedTalLine(
                ecu_hex=ecu_norm,
                status=line_status,
                is_active=is_active,
                active_categories=tuple(line_active_cats),
                has_explicit_categories=saw_explicit,
            )
        )
    return parsed


def filter_tal_lines(
    lines: Sequence[ParsedTalLine],
    *,
    include_ecus_hex: Sequence[str] | None = None,
    exclude_ecus_hex: Sequence[str] | None = None,
    allowed_categories: set[str] | frozenset[str] | None = None,
    active_only: bool = True,
    require_explicit_categories: bool = False,
) -> list[tuple[ParsedTalLine, tuple[str, ...]]]:
    """Filters parsed TAL lines normalizing ECU hex case BEFORE include/exclude set comparison (P1-17)."""
    inc_set = {normalize_tal_diag_address(a) for a in (include_ecus_hex or []) if normalize_tal_diag_address(a)}
    exc_set = {normalize_tal_diag_address(a) for a in (exclude_ecus_hex or []) if normalize_tal_diag_address(a)}
    allowed_lower = {c.lower() for c in allowed_categories} if allowed_categories is not None else None

    kept: list[tuple[ParsedTalLine, tuple[str, ...]]] = []
    for ln in lines:
        if active_only and not ln.is_active:
            continue
        if inc_set and (not ln.ecu_hex or ln.ecu_hex not in inc_set):
            continue
        if ln.ecu_hex and ln.ecu_hex in exc_set:
            continue
        if ln.has_explicit_categories:
            cats = tuple(
                c for c in ln.active_categories
                if allowed_lower is None or c.lower() in allowed_lower
            )
            if cats:
                kept.append((ln, cats))
        else:
            if require_explicit_categories:
                continue
            if allowed_lower is None or len(allowed_lower) > 0:
                kept.append((ln, ()))
    return kept


def validate_tal_xml_content(
    tal_path: Path | str,
    *,
    expected_vin: str = "",
    include_ecus_hex: Sequence[str] | None = None,
    exclude_ecus_hex: Sequence[str] | None = None,
    allowed_categories: set[str] | frozenset[str] | None = None,
    require_explicit_cd_deploy: bool = False,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Parses and inspects a supplied TAL XML for structural validity, VIN conflicts, and non-empty post-filter scope.

    Does NOT require every TAL to contain a VIN; rejects explicit conflicting VINs when present.
    """
    tp = Path(tal_path)
    if not tp.is_file():
        return {}, {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_FILE_NOT_FOUND",
            "error": f"TAL XML file not found: {tal_path}",
        }
    try:
        root = ET.parse(tp).getroot()
    except (ET.ParseError, OSError) as exc:
        return {}, {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_INVALID_TAL",
            "error": f"Malformed TAL XML '{tp.name}': {exc}",
        }

    if _local_tag(root.tag) != "tal":
        return {}, {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_INVALID_TAL",
            "error": f"Invalid TAL XML '{tp.name}': expected root element <tal>, got <{root.tag}>.",
        }

    # 1. Inspect explicit VIN attributes/elements if present (VIN-less TALs are valid)
    found_vins: set[str] = set()
    for el in root.iter():
        for ak, av in el.attrib.items():
            if _local_tag(ak) in _VIN_XML_NAMES:
                v_clean = (av or "").strip().upper()
                if v_clean:
                    found_vins.add(v_clean)
        if _local_tag(el.tag) in _VIN_XML_NAMES:
            v_txt = (el.text or "").strip().upper()
            if v_txt:
                found_vins.add(v_txt)

    target_vin = (expected_vin or "").strip().upper()
    if found_vins and target_vin and is_valid_vin(target_vin):
        conflicting: list[str] = []
        for fv in sorted(found_vins):
            if fv == target_vin:
                continue
            if len(fv) == 7 and target_vin.endswith(fv):
                continue
            conflicting.append(fv)
        if conflicting:
            return {}, {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_VIN_MISMATCH",
                "error": (
                    f"TAL XML '{tp.name}' specifies VIN(s) {conflicting} which conflict with "
                    f"target vehicle VIN '{target_vin}'."
                ),
                "tal_vins": sorted(found_vins),
                "target_vin": target_vin,
            }

    # 2. Inspect <talLine> elements via unified parser and compute post-filter effective scope (P1-17)
    all_lines = parse_tal_lines(root)
    kept_lines = filter_tal_lines(
        all_lines,
        include_ecus_hex=include_ecus_hex,
        exclude_ecus_hex=exclude_ecus_hex,
        allowed_categories=allowed_categories,
        active_only=True,
        require_explicit_categories=require_explicit_cd_deploy,
    )

    total_lines = len(all_lines)
    effective_lines = len(kept_lines)
    effective_ecus: set[str] = set()
    effective_cats: set[str] = set()
    cd_deploy_ecus: set[str] = set()
    saw_implicit_action_line = False

    for ln, kept_cats in kept_lines:
        if ln.ecu_hex:
            effective_ecus.add(f"0x{ln.ecu_hex.upper()}")
        if ln.has_explicit_categories:
            effective_cats.update(kept_cats)
            if "cdDeploy" in kept_cats and ln.ecu_hex:
                cd_deploy_ecus.add(f"0x{ln.ecu_hex.upper()}")
        else:
            saw_implicit_action_line = True

    summary: dict[str, Any] = {
        "inspected": True,
        "tal_vins": sorted(found_vins),
        "total_tal_lines": total_lines,
        "effective_tal_lines": effective_lines,
        "effective_ecus_hex": sorted(effective_ecus),
        "effective_categories": sorted(effective_cats),
        "cd_deploy_ecus_hex": sorted(cd_deploy_ecus),
        "has_implicit_action_lines": saw_implicit_action_line,
    }
    if effective_lines == 0:
        scope_hint = "cdDeploy for target ECU" if require_explicit_cd_deploy else "configured ECU/action filters"
        return summary, {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_EMPTY_TAL_SCOPE",
            "error": (
                f"TAL XML '{tp.name}' has an empty effective execution scope after applying {scope_hint} "
                f"(total_tal_lines={total_lines}, effective_tal_lines=0)."
            ),
            "tal_inspection": summary,
        }
    return summary, None

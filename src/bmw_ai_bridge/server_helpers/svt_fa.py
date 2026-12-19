"""SVT/FA/TAL XML parsing, ECU/CAFD extraction, IDR backup VIN validation, and E-Sys target resolution."""

from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..arbiter import VehicleBusArbiter
from ..bmw_dictionaries import _extract_ecu_diag_from_element
from ..clients.esys_client import is_nhtsa_valid_vin, resolve_installed_esys_project
from ..config import BridgeConfig, load_config
from ..orchestrator import extract_series_from_fa as _extract_series_from_fa
from ..presets import resolve_bmw_platform
from ..safety import (
    extract_fa_xml_vin,
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    fa_vins_match_target,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
)
from .transport import _fresh_vehicle_ctx


def _load_config_dynamic(*args: Any, **kwargs: Any) -> BridgeConfig:
    """Resolves `bmw_ai_bridge.server.load_config` dynamically so monkeypatches on server.load_config apply."""
    srv_mod = sys.modules.get("bmw_ai_bridge.server")
    fn = getattr(srv_mod, "load_config", None) if srv_mod is not None else None
    if callable(fn):
        return fn(*args, **kwargs)
    return load_config(*args, **kwargs)


def _is_usable_svt_xml(xml_raw: Any, ecus_list: Any = None) -> bool:
    if not isinstance(xml_raw, str) or not xml_raw.strip():
        return False
    if ecus_list is not None:
        return isinstance(ecus_list, list) and len(ecus_list) > 0
    return "<ecu" in xml_raw.lower()


def _extract_ecus_from_svt(svt_xml_path: Path) -> list[str]:
    """Reads diagnostic hex addresses from an SVT_ist.xml file (supports modern <diagnosticAddress physicalOffset=.../> & legacy <diagAddress>)."""
    if not svt_xml_path.exists():
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add_addr(raw: str, *, default_base: int = 10) -> None:
        s = (raw or "").strip()
        if not s:
            return
        try:
            if s.lower().startswith("0x"):
                val = int(s, 16)
            elif default_base == 16:
                val = int(s, 16)
            else:
                val = int(s, 10)
            if 0 <= val <= 0xFF:
                hx = f"0x{val:02X}"
                if hx not in seen:
                    seen.add(hx)
                    found.append(hx)
        except ValueError:
            pass

    try:
        root = ET.parse(svt_xml_path).getroot()
        saw_ecu = False
        for el in root.iter():
            if el.tag.split("}")[-1].lower() == "ecu":
                saw_ecu = True
                norm = _extract_ecu_diag_from_element(el)
                if norm:
                    _add_addr(norm, default_base=16)
        if not saw_ecu:
            for el in root.iter():
                local = el.tag.split("}")[-1].lower()
                if local == "diagnosticaddress":
                    hx_attr = el.attrib.get("physicalOffsetAsHex") or el.attrib.get("offsetAsHex")
                    dec_attr = el.attrib.get("physicalOffset") or el.attrib.get("offset")
                    if hx_attr:
                        _add_addr(hx_attr, default_base=16)
                    elif dec_attr:
                        _add_addr(dec_attr, default_base=10)
                    elif el.text and el.text.strip():
                        _add_addr(el.text, default_base=10)
                elif local == "diagaddress" and el.text:
                    _add_addr(el.text, default_base=16)
    except Exception:
        pass
    return found


def _extract_ecus_from_tal(tal_xml_path: Path) -> list[str]:
    """Reads ECU diagnostic hex addresses from a PSdZ TAL XML file (<talLine diagAddress="...">).

    NOTE: Per official BMW PSdZ `psdz-api.jar!/xsd/psdz/tal.xsd` (`[a-fA-F0-9]{2}` / `{6}`) and
    `TalLineConverter` (`Integer.parseInt(diagAddress, 16)` / `NumberFormats.formatAsTwoDigitHex`),
    `<talLine diagAddress>` is HEX (e.g. `"12"` = DME 0x12, `"40"` = BDC 0x40), unlike `talfilter.xsd`
    `<diagAdr>` which is `xsd:unsignedByte` decimal (`"18"`, `"64"`).
    """
    if not tal_xml_path.exists():
        return []
    found: list[str] = []
    seen: set[str] = set()
    try:
        root = ET.parse(tal_xml_path).getroot()
        for el in root.iter():
            local = el.tag.split("}")[-1].lower()
            if local == "talline":
                raw = (el.attrib.get("diagAddress") or "").strip()
                if raw:
                    try:
                        val = int(raw, 16)
                        if 0 <= val <= 0xFF:
                            hx = f"0x{val:02X}"
                            if hx not in seen:
                                seen.add(hx)
                                found.append(hx)
                    except ValueError:
                        pass
    except Exception:
        pass
    return found


def _extract_svt_cafds_for_ecu(svt_xml_path: Path, ecu_norm_hex: str) -> set[str]:
    """Extracts 8-hex-char uppercase CAFD IDs assigned to a given ECU diagnostic address in an SVT XML file."""
    out: set[str] = set()
    if not svt_xml_path.exists() or not ecu_norm_hex:
        return out
    target = normalize_ecu_hex(ecu_norm_hex)
    try:
        root = ET.parse(svt_xml_path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1].lower() != "ecu":
                continue
            ecu_addr_norm = _extract_ecu_diag_from_element(el)
            if ecu_addr_norm != target:
                continue
            # Collect CAFD 8-char hex IDs under this <ecu> (official svt.xsd uses <partIdentification>, legacy/mock uses <sgbmId>/<cafd>)
            for sub in el.iter():
                loc = sub.tag.split("}")[-1].lower()
                if loc in ("partidentification", "sgbmid", "id"):
                    pc = ""
                    sid = ""
                    for c in list(sub):
                        cl = c.tag.split("}")[-1].lower()
                        if cl == "processclass" and c.text:
                            pc = c.text.strip().upper()
                        elif cl == "id" and c.text:
                            sid = c.text.strip().upper()
                    if pc == "CAFD" and re.fullmatch(r"[0-9A-F]{8}", sid):
                        out.add(sid)
                elif loc == "cafd":
                    cid = (sub.attrib.get("id") or sub.text or "").strip().upper()
                    m = re.search(r"([0-9A-F]{8})", cid)
                    if m:
                        out.add(m.group(1))
    except Exception:
        pass
    return out


def _extract_svt_ecu_cafd_sgbmids(
    svt_xml_path: Path, ecu_norm_hex: str
) -> tuple[list[tuple[str, int, int, int]], str]:
    """Extracts full (cafd8_lower, main, sub, patch) tuples and optional 8-hex BTLD ID for an ECU from SVT XML."""
    cafds: list[tuple[str, int, int, int]] = []
    seen_cafds: set[tuple[str, int, int, int]] = set()
    btld8 = ""
    if not svt_xml_path.exists() or not ecu_norm_hex:
        return cafds, btld8
    target = normalize_ecu_hex(ecu_norm_hex)
    try:
        root = ET.parse(svt_xml_path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1].lower() != "ecu":
                continue
            if _extract_ecu_diag_from_element(el) != target:
                continue
            for sub in el.iter():
                loc = sub.tag.split("}")[-1].lower()
                if loc not in ("partidentification", "sgbmid", "id"):
                    continue
                pc = ""
                sid = ""
                ma = su = pa = ""
                for c in list(sub):
                    cl = c.tag.split("}")[-1].lower()
                    txt = (c.text or "").strip()
                    if cl == "processclass":
                        pc = txt.upper()
                    elif cl == "id":
                        sid = txt.lower()
                    elif cl == "mainversion":
                        ma = txt
                    elif cl == "subversion":
                        su = txt
                    elif cl == "patchversion":
                        pa = txt
                if pc == "BTLD" and not btld8 and re.fullmatch(r"[0-9a-f]{8}", sid):
                    btld8 = sid
                elif pc == "CAFD" and re.fullmatch(r"[0-9a-f]{8}", sid) and ma.isdigit() and su.isdigit() and pa.isdigit():
                    mi, si, pi = int(ma), int(su), int(pa)
                    if 0 <= mi <= 255 and 0 <= si <= 255 and 0 <= pi <= 255:
                        tup = (sid, mi, si, pi)
                        if tup not in seen_cafds:
                            seen_cafds.add(tup)
                            cafds.append(tup)
    except Exception:
        pass
    return cafds, btld8


def _validate_idr_backup_vin_shared(backup_dir_str: str, target_vin: str, *, op_label: str = "restore_live") -> dict[str, Any] | None:
    """Shared fail-closed VIN provenance check for IDR restore_live and TAL allow_id_restore."""
    tgt_v = (target_vin or "").strip().upper()
    if not is_valid_vin(tgt_v):
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": f"{op_label} requires a verified 17-char target VIN (got '{target_vin}').",
        }
    bdir = Path(backup_dir_str)
    if not bdir.exists() or not bdir.is_dir():
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_FILE_NOT_FOUND",
            "error": f"IDR backup directory does not exist: {backup_dir_str}",
        }
    resolved_bdir = bdir.resolve()
    found_vins: set[str] = set()
    # 1. Inspect backup directory name (and exact VIN-named parent dirs) ONLY to reject foreign 17-char VINs —
    # NEVER match substrings of UUIDs or arbitrary parent temp paths (#69, #165)!
    path_foreign_vins: set[str] = set()
    uuid_stripped_name = re.sub(
        r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}",
        " ",
        resolved_bdir.name.upper(),
    )
    for tok in re.findall(r"(?<![A-Z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Z0-9])", uuid_stripped_name):
        if is_valid_vin(tok) and tok != tgt_v:
            path_foreign_vins.add(tok)
    for part in resolved_bdir.parts[:-1]:
        p_up = part.strip().upper()
        if len(p_up) == 17 and is_valid_vin(p_up) and p_up != tgt_v:
            path_foreign_vins.add(p_up)
    # 2. Inspect explicit idr_manifest.json / golden_manifest.json inside backup_dir (positive provenance!)
    for cand_manifest in (
        resolved_bdir / "idr_manifest.json",
        resolved_bdir / "golden_manifest.json",
    ):
        if cand_manifest.is_file():
            try:
                mdata = json.loads(cand_manifest.read_text(encoding="utf-8"))
                mvin = str(mdata.get("vin") or "").strip().upper() if isinstance(mdata, dict) else ""
                if is_valid_vin(mvin):
                    found_vins.add(mvin)
            except Exception:
                pass
    # 3. Inspect ALL XML files inside backup_dir for VINs (no silent truncation; fail-closed on symlinks or excessive file count!)
    xml_count = 0
    max_xml_scan = 2000
    for dirpath, dirnames, filenames in os.walk(resolved_bdir, followlinks=False):
        dp = Path(dirpath)
        for dn in sorted(dirnames, key=str.lower):
            sub = dp / dn
            if sub.is_symlink() or getattr(sub, "is_junction", lambda: False)():
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"Refusing symlink/junction inside IDR backup directory: {sub}",
                }
        for fn in sorted(filenames, key=str.lower):
            fp = dp / fn
            if fp.is_symlink():
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"Refusing symlink file inside IDR backup directory: {fp}",
                }
            if fp.suffix.lower() != ".xml":
                continue
            xml_count += 1
            if xml_count > max_xml_scan:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"IDR backup directory '{backup_dir_str}' contains >{max_xml_scan} XML files; refusing unverified directory fail-closed.",
                }
            fv = extract_fa_xml_vin(fp)
            if fv and is_valid_vin(fv):
                found_vins.add(fv)
            for sv in extract_svt_xml_vins(fp):
                if is_valid_vin(sv):
                    found_vins.add(sv)
    foreign_vins = sorted((v for v in (found_vins | path_foreign_vins) if v != tgt_v))
    if foreign_vins:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' is bound to foreign VIN(s) {foreign_vins}, "
                f"NOT target vehicle VIN '{tgt_v}'; refusing {op_label}."
            ),
            "foreign_vins": foreign_vins,
            "target_vin": tgt_v,
        }
    if tgt_v not in found_vins:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' has NO recorded VIN provenance inside the backup "
                f"(missing idr_manifest.json / golden_manifest.json or VIN-bearing XML matching '{tgt_v}'; "
                f"directory path names alone are not trusted); refusing {op_label} fail-closed."
            ),
            "target_vin": tgt_v,
        }
    return None


def _protected_dme_addrs(cfg: BridgeConfig) -> list[str]:
    if not getattr(cfg.safety, "protect_dme", True):
        return []
    raw = getattr(cfg.safety, "protect_dme_addresses_hex", None) or [cfg.safety.protect_dme_address_hex, "13"]
    out: list[str] = []
    for a in raw:
        n = normalize_ecu_hex(a)
        if n and n not in out:
            out.append(n)
    return out or ["12", "13"]


def _stage_nhtsa_safe_fa_for_vcm_write(fa_path: str | Path, stage_dir: Path) -> tuple[str, bool]:
    """Stages an ephemeral FA.xml copy without non-NHTSA `vinLong` for E-Sys 25.10 VCM writes (-writeVcmMaster/Backup FA).

    E-Sys 25.10 VcmBatchLogic -> FalLogic.getModelAsPsdz() -> FA.parseXML() -> Header.setVIN() enforces US NHTSA
    mod-11 check digit on `<header vinLong>` and throws PsdzException("C080") on ~91% of real European (ECE/RoW) BMWs,
    even though VCM writeFA(StandardFA) never writes the header VIN. Called ONLY AFTER Python SafetyGate & VIN-binding
    have already verified the authentic 17-char ECE VIN in the original FA.xml!
    """
    src = Path(fa_path)
    fa_vin = extract_fa_xml_vin(src)
    if not fa_vin or is_nhtsa_valid_vin(fa_vin):
        return str(src), False
    try:
        raw_bytes = src.read_bytes()
        # Honor XML encoding declaration (e.g. ISO-8859-1 European BMW FA.xml) with UTF-8 / Latin-1 fallback
        decl_enc = "utf-8"
        m_enc = re.search(rb'<\?xml[^>]*encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']', raw_bytes[:256], re.IGNORECASE)
        if m_enc:
            decl_enc = m_enc.group(1).decode("ascii", errors="ignore").strip() or "utf-8"
        try:
            if raw_bytes.startswith(b"\xef\xbb\xbf") and decl_enc.lower() in ("utf-8", "utf8"):
                raw_xml = raw_bytes.decode("utf-8-sig")
            else:
                raw_xml = raw_bytes.decode(decl_enc)
        except (LookupError, UnicodeDecodeError):
            try:
                raw_xml = raw_bytes.decode("utf-8-sig")
                decl_enc = "utf-8"
            except UnicodeDecodeError:
                raw_xml = raw_bytes.decode("iso-8859-1")
                decl_enc = "iso-8859-1"
        # Preserve original XML namespaces/prefixes verbatim (ElementTree rewrites default xmlns to ns0:,
        # which breaks BMW PSdZ FA.parseXML's non-namespace getElementsByTagName("header") lookup!).
        def _strip_vin_long(m: re.Match[str]) -> str:
            return re.sub(r"""\s+vinLong\s*=\s*(?:"[^"]*"|'[^']*')""", "", m.group(0))

        patched_xml = re.sub(r"<(?:[A-Za-z0-9_.-]+:)?header\b[^>]*>", _strip_vin_long, raw_xml)
        if patched_xml == raw_xml:
            return str(src), False
        stage_dir.mkdir(parents=True, exist_ok=True)
        dst = stage_dir / f"vcm_ece_safe_{src.name}"
        try:
            dst.write_bytes(patched_xml.encode(decl_enc))
        except (LookupError, UnicodeEncodeError):
            dst.write_text(patched_xml, encoding="utf-8")
        return str(dst), True
    except Exception:
        return str(src), False


def _resolve_esys_target(
    arbiter: VehicleBusArbiter,
    *,
    project: str = "",
    vehicle_info: str = "",
    fa_xml_path: str = "",
    vin: str = "",
    psdzdata_dir: Path | None = None,
    backups_dir: Path | None = None,
    safety: Any | None = None,
) -> tuple[str, str]:
    """Universally resolves E-Sys (project, vehicle_info) expanded to installed versioned MCD project under psdzdata."""
    eff_psdz = psdzdata_dir if psdzdata_dir is not None else _load_config_dynamic(ensure_dirs=False).paths.psdzdata_dir
    p = (project or "").strip()
    v = (vehicle_info or "").strip()
    if p or v:
        return resolve_installed_esys_project(eff_psdz, project=p, vehicle_info=v)
    fa_series = _extract_series_from_fa(fa_xml_path)
    if fa_series:
        plat_fa = resolve_bmw_platform(fa_series, prefer_chassis=True)
        if not plat_fa.get("supports_esys") and plat_fa.get("architecture") != "UNKNOWN":
            raise ValueError(
                f"FA series '{fa_series}' (architecture={plat_fa.get('architecture')}) is not supported by E-Sys/PSdZ."
            )
        ms = plat_fa.get("mainseries", "")
        if ms:
            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
    ctx = _fresh_vehicle_ctx(arbiter, vin)
    ctx_ms = str(ctx.get("mainseries") or "").strip()
    if ctx_ms:
        return resolve_installed_esys_project(eff_psdz, project=ctx_ms, vehicle_info=ctx_ms)
    ctx_ser = str(ctx.get("series") or "").strip()
    if ctx_ser:
        ms = resolve_bmw_platform(ctx_ser, prefer_chassis=True).get("mainseries", "")
        if ms:
            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
    vin_u = (vin or "").strip().upper()
    if backups_dir is not None and is_valid_vin(vin_u):
        vin_bdir = backups_dir / vin_u
        if vin_bdir.is_dir():
            try:
                sub_dirs = sorted(
                    (d for d in vin_bdir.iterdir() if d.is_dir()),
                    key=lambda d: d.stat().st_mtime,
                    reverse=True,
                )
            except OSError:
                sub_dirs = []
            for bd in sub_dirs:
                # Require a valid, matching Golden Backup manifest & FA SHA-256 + VIN binding + HMAC verification (#554)
                man_p = bd / "golden_manifest.json"
                if not man_p.is_file():
                    continue
                if safety is not None and hasattr(safety, "verify_backup_dir"):
                    v_res = safety.verify_backup_dir(bd, expected_vin=vin_u)
                    if not isinstance(v_res, dict) or not v_res.get("ok"):
                        continue
                    v_fa = str((v_res.get("verified_file_paths") or {}).get("fa_xml") or "").strip()
                    if not v_fa or not Path(v_fa).is_file():
                        continue
                    b_fa = Path(v_fa)
                    fa_vins_v = extract_fa_xml_vins(b_fa)
                    if not fa_vins_v or fa_vins_match_target(fa_vins_v, vin_u) is not None:
                        continue
                    bkp_ser = _extract_series_from_fa(str(b_fa))
                    if bkp_ser:
                        ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                        if ms:
                            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
                    continue
                try:
                    man = json.loads(man_p.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(man, dict) or man.get("ok") is not True:
                    continue
                if str(man.get("vin") or "").strip().upper() != vin_u:
                    continue
                if str(man.get("provenance_source") or "").strip() != "vehicle_snapshot_backup" or not str(man.get("manifest_hmac") or "").strip():
                    continue
                raw_mf = man.get("files")
                man_files: dict[str, Any] = raw_mf if isinstance(raw_mf, dict) else {}
                raw_ms = man.get("sha256")
                man_shas: dict[str, Any] = raw_ms if isinstance(raw_ms, dict) else {}
                raw_fa = str(man_files.get("fa_xml") or "").strip()
                expected_fa_sha = str(man_shas.get("fa_xml") or "").strip()
                if not raw_fa or not expected_fa_sha:
                    continue
                b_fa = Path(raw_fa) if Path(raw_fa).is_absolute() else (bd / raw_fa)
                if not b_fa.is_file():
                    b_fa = bd / Path(raw_fa).name
                if not b_fa.is_file():
                    continue
                try:
                    b_fa.resolve().relative_to(bd.resolve())
                except (ValueError, OSError):
                    continue
                if sha256_file(b_fa) != expected_fa_sha:
                    continue
                fa_vins_b = extract_fa_xml_vins(b_fa)
                if not fa_vins_b or fa_vins_match_target(fa_vins_b, vin_u) is not None:
                    continue
                bkp_ser = _extract_series_from_fa(str(b_fa))
                if bkp_ser:
                    ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                    if ms:
                        return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
                # Continue checking older verified backups if this FA series was unrecognized (#555)
    return "", ""

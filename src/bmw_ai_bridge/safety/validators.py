from __future__ import annotations

import hashlib
import math
import re
import unicodedata
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

OperationRisk = Literal["read", "clear_faults", "service_actuation", "coding", "flash", "fsc", "security_lifecycle"]

# SGBD prefixes/names that target Engine Control Units (DME/DDE 0x12, V8/V12 DME2/DDE2 0x13, M/MINI/Diesel DDE d40*-d95*, EV/REx/Motorrad)
DME_SGBD_PREFIXES = (
    "dme", "dde", "mevd", "mev", "med", "me7", "me9", "me17",
    "msv", "msd", "mss", "ms4", "ms_", "md1", "mg1", "bms", "x_bms",
    "edme", "x_edme", "rdme", "mrbms", "ems2",
    # M / V8 / V12 / MINI / legacy Bosch/Siemens / Motorrad engine SGBDs verified in ISTA t_grtb.prg & d_0012/d_0013.grp
    "s55", "s63", "n63", "n55", "n62", "n73", "mv17", "mvd17",
    "dm1", "dm3", "dm5", "mrkm", "mrma", "fccu", "h2cu",
)
DME_SGBD_EXACT = {
    "g_motor", "g_motor2", "d_motor", "d_motor2", "d_0012", "d_0013",
    # Engine groups of older cars and the NA5 second engine address; both groups list engine SGBDs only.
    "d_0010", "d_0014", "g_tee4", "tee4_60",
    "g_re_dme", "g_mrmot", "d_mrmot", "d_mrma22", "d_mrma24", "x_ae", "x_zes",
    "dme_bx8", "dme8ff_r", "dme8ff_l", "dme861h", "dme840h", "dme841h",
}
_DIESEL_DDE_NUMERIC_RE = re.compile(r"^d[4-9]\d")
# Functional broadcast SGBDs reach ALL ECUs (including DME 0x12 / DME2 0x13) and can NEVER use SAFE_DME_MAINTENANCE_JOBS
FUNCTIONAL_BROADCAST_SGBDS = {
    "f01", "f01bn2k", "g_fxx", "d_exx", "g_obd", "obd", "obdoneds", "obdonuds",
    "e60", "e65", "e70", "e81", "e87", "e89x", "e90", "r56",
    "rr1", "rr1_2020", "x_k001", "x_ks01", "x_x001", "mrk24", "mrkh2", "messemod",
    "security", "01swt", "00swtkwp",
}
_SAFE_SGBD_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def is_valid_sgbd_name(sgbd: str) -> bool:
    """Strict ASCII SGBD identifier validator (rejects path separators, drive-relative ':', ADS, '..', non-ASCII)."""
    s = (sgbd or "").strip()
    if not s or ".." in s:
        return False
    if any(ord(c) > 0x7F for c in s):
        return False
    return bool(_SAFE_SGBD_NAME_RE.fullmatch(s))


# Safe DME maintenance jobs explicitly allowed on direct engine SGBDs without requiring full flash override
SAFE_DME_MAINTENANCE_JOBS = {
    "STEUERN_BATTERIETAUSCH_REGISTRIEREN",
}

# Strict ISO 3779 17-char VIN (excludes illegal letters I, O, Q; also rejects single-char placeholders like 000...0 / YYY...Y)
_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")


def is_valid_vin(vin: str) -> bool:
    v = (vin or "").strip().upper()
    if not _VIN_RE.fullmatch(v):
        return False
    if len(set(v)) == 1:
        return False
    return True


def _extract_sgbd_stem(sgbd: str) -> str:
    """Canonicalizes SGBD name using NFKC folding, stripping trailing slashes, drive-relative prefix, paths, NTFS ADS (::$DATA), trailing dots, and .prg/.grp extensions."""
    raw = unicodedata.normalize("NFKC", (sgbd or "")).strip().rstrip("\\/ ")
    if not raw:
        return ""
    # Strip any Windows/POSIX directory components first
    name = re.split(r"[\\/]", raw)[-1].strip()
    # Strip Windows drive-relative prefix (e.g. `C:g_motor.prg` -> `g_motor.prg`) BEFORE stripping ADS ':'
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        name = name[2:]
    # Strip NTFS alternate data stream suffix (e.g. g_motor.grp::$DATA)
    if ":" in name:
        name = name.split(":", 1)[0]
    # Strip trailing dots/spaces (Windows NTFS normalizes `g_motor.grp.` -> `g_motor.grp`)
    name = name.rstrip(". ").lower()
    while name.endswith((".prg", ".grp", ".ipo")):
        name = name[:-4].rstrip(". ")
    return name


def is_functional_broadcast_sgbd(sgbd: str) -> bool:
    stem = _extract_sgbd_stem(sgbd)
    return bool(stem) and stem in FUNCTIONAL_BROADCAST_SGBDS


def is_dme_sgbd(sgbd: str) -> bool:
    stem = _extract_sgbd_stem(sgbd)
    if not stem:
        return False
    return (
        stem in DME_SGBD_EXACT
        or stem in FUNCTIONAL_BROADCAST_SGBDS
        or stem.startswith(DME_SGBD_PREFIXES)
        or bool(_DIESEL_DDE_NUMERIC_RE.match(stem))
    )


def normalize_ecu_hex(addr: Any) -> str:
    """Canonical lowercase 2-digit hex ECU address (`0x012` / `0012` / `12` -> `'12'`; invalid/negative/out-of-range -> `''`)."""
    if addr is None or isinstance(addr, bool):
        return ""
    if isinstance(addr, int):
        return f"{addr:02x}" if 0 <= addr <= 0xFF else ""
    raw = unicodedata.normalize("NFKC", str(addr)).strip().lower().removeprefix("0x")
    if not raw or not re.fullmatch(r"[0-9a-f]+", raw):
        return ""
    val = int(raw, 16)
    if val < 0 or val > 0xFF:
        return ""
    return f"{val:02x}"


def normalize_ecu_list(addresses: list[str] | None, *, include: bool = False) -> list[str] | None:
    """Preserve omitted scope and reject any malformed selector."""
    if addresses is None:
        return None
    values = list(dict.fromkeys(normalize_ecu_hex(a) for a in addresses))
    if "" in values or (include and not values):
        raise ValueError("Invalid ECU diagnostic address or empty include_ecus_hex.")
    return values


def normalize_diag_address(addr: Any) -> str:
    """Canonical PSdZ address: `'12'` for an ECU, `'78000b'` for a smart actuator behind master ECU 0x78, else `''`.

    PSdZ allows 0x00..0xFF and 0x010000..0xFFFFFF (`DiagAddress`); values in between, such as 0x1FF, are invalid.
    """
    ecu = normalize_ecu_hex(addr)
    if ecu or addr is None or isinstance(addr, bool):
        return ecu
    if isinstance(addr, int):
        val = addr
    else:
        raw = unicodedata.normalize("NFKC", str(addr)).strip().lower().removeprefix("0x")
        if not re.fullmatch(r"[0-9a-f]+", raw):
            return ""
        val = int(raw, 16)
    return f"{val:06x}" if 0x010000 <= val <= 0xFFFFFF else ""


def master_ecu_hex(diag_address: str) -> str:
    """ECU that answers for a normalized address: the master for a smart actuator, the ECU itself otherwise."""
    return diag_address[:2]


def normalize_tal_diag_address(addr: Any) -> str:
    """2-digit address deciding about a TAL line; smart actuators follow their master, as in E-Sys' one-byte TAL filter (P1-17)."""
    return master_ecu_hex(normalize_diag_address(addr))


FA_VIN_XML_NAMES: frozenset[str] = frozenset({"vinlong", "vin", "vin17"})


def extract_fa_xml_vins(root_xml: ET.Element | Path | str) -> list[str]:
    """Extracts ALL distinct non-empty uppercase VINs (`vinLong` / `vin` / `vin17` attribute or tag, namespace-aware) from an FA XML tree or file (#15)."""
    if isinstance(root_xml, (str, Path)):
        try:
            root_xml = ET.parse(Path(root_xml)).getroot()
        except (ET.ParseError, OSError, UnicodeError):
            return []
    found: list[str] = []
    seen: set[str] = set()
    for el in root_xml.iter():
        for ak, av in el.attrib.items():
            al = ak.split("}")[-1].lower()
            if al in FA_VIN_XML_NAMES and av and av.strip():
                v = av.strip().upper()
                if v not in seen:
                    seen.add(v)
                    found.append(v)
        tag_l = el.tag.split("}")[-1].lower()
        if tag_l in FA_VIN_XML_NAMES and el.text and el.text.strip():
            v = el.text.strip().upper()
            if v not in seen:
                seen.add(v)
                found.append(v)
    return found


def fa_vins_match_target(fa_vins: list[str], target_vin: str) -> str | None:
    """Returns an error string if FA XML contains conflicting VINs or disagrees with `target_vin`."""
    if len(fa_vins) > 1:
        return f"FA.xml contains conflicting vehicle VINs {fa_vins}"
    tgt = (target_vin or "").strip().upper()
    if tgt and fa_vins and fa_vins[0] != tgt:
        return f"FA.xml VIN '{fa_vins[0]}' does NOT match backup VIN '{tgt}'"
    return None


def extract_fa_xml_vin(root_xml: ET.Element | Path | str) -> str:
    """Extracts uppercase VIN from an FA XML tree or XML file path.

    Returns empty string if multiple conflicting VINs are present (fail-closed).
    """
    vins = extract_fa_xml_vins(root_xml)
    if len(vins) == 1:
        return vins[0]
    return ""


def validate_fa_xml_restore_content(root_xml: ET.Element) -> str | None:
    """Validates that FA XML contains minimal vehicle-order data required for restore (not just empty tags/VIN)."""
    vo_attrs = {
        "series", "typekey", "type", "timecriteria", "zeitkriterium",
        "colourcode", "paintcode", "fabriccode", "upholsterycode",
        "baureihe", "typschluessel", "lackcode", "polstercode",
    }
    vo_tags = {
        "type", "typekey", "series", "baureihe", "zeitkriterium", "timecriteria",
        "paintcode", "colourcode", "upholsterycode", "fabriccode",
        "salapa", "sacode", "sacodes", "sa", "ewort", "howort", "option", "options",
    }
    for el in root_xml.iter():
        tag_l = el.tag.split("}")[-1].lower()
        for ak, av in el.attrib.items():
            al = ak.split("}")[-1].lower()
            if al in vo_attrs and av and av.strip():
                return None
        if tag_l in vo_tags:
            if (el.text and el.text.strip()) or any(str(v or "").strip() for v in el.attrib.values()):
                return None
    return "FA.xml lacks vehicle-order restore content (no series/typeKey/zeitkriterium/SALAPA elements found)"


def validate_svt_xml_restore_content(root_xml: ET.Element) -> str | None:
    """Validates that SVT XML contains at least one ECU entry with a valid 1-byte diagnostic address required for restore (#008, #645 [P1])."""
    from ..bmw_dictionaries import _extract_ecu_diag_from_element

    has_ecu = False
    for el in root_xml.iter():
        tag_l = el.tag.split("}")[-1].lower()
        if tag_l != "ecu":
            continue
        has_ecu = True
        if not _extract_ecu_diag_from_element(el):
            return "SVT XML contains <ecu> element(s) without any valid 1-byte ECU diagnostic address"
    if has_ecu:
        return None
    return "SVT XML lacks ECU entries (no <ecu> elements found)"


def extract_cafd_id_and_version(raw: str) -> tuple[str, str]:
    """Extracts `(cafd_id_8hex_lower, version_maj_sub_pat)` from a CAFD token, filename, or manifest key.

    Version is normalized to `NNN_NNN_NNN` (0..255 each) when present, or `""` when unversioned.
    Never rescues a malformed/out-of-range full version (e.g. `256` or `1234`) by falling back to bare ID (#19).
    """
    s = str(raw or "").strip()
    if not s:
        return ("", "")
    segs = [seg for seg in re.split(r"[/\\]+", s) if seg]
    base = segs[-1] if segs else s
    # Versioned canonical: <btld8>_<cafd8>.caf.085_010_115 or cafd_<cafd8>.caf.085_010_115 or <cafd8>.085_010_115
    m_ver = re.search(
        r"(?:^|[^0-9a-fA-F])([0-9a-fA-F]{8})(?:\.caf\.|[_.\-])(\d{1,3})[_.](\d{1,3})[_.](\d{1,3})(?![0-9A-Za-z])",
        base,
        re.IGNORECASE,
    )
    if m_ver:
        ma, su, pa = int(m_ver.group(2)), int(m_ver.group(3)), int(m_ver.group(4))
        if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
            return (m_ver.group(1).lower(), f"{ma:03d}_{su:03d}_{pa:03d}")
        return ("", "")
    if re.search(r"\.caf\.\d+", base, re.IGNORECASE):
        return ("", "")
    m_caf = re.search(r"(?:^|[^0-9a-fA-F])([0-9a-fA-F]{8})\.caf\.", base, re.IGNORECASE)
    if m_caf:
        return (m_caf.group(1).lower(), "")
    m_pref = re.search(r"(?:^|[^0-9a-fA-F])cafd[_-]?([0-9a-fA-F]{8})(?:$|[^0-9a-fA-F])", base, re.IGNORECASE)
    if m_pref:
        return (m_pref.group(1).lower(), "")
    m_gen = re.search(r"(?:^|[^0-9a-fA-F])([0-9a-fA-F]{8})(?:$|[^0-9a-fA-F])", base)
    if m_gen:
        return (m_gen.group(1).lower(), "")
    return ("", "")


def extract_svt_xml_vins(root_xml: ET.Element | Path | str) -> list[str]:
    """Extracts all distinct non-placeholder VINs (`vinLong` / `vin` / `vin17` attrs or tags) from an SVT XML tree or file."""
    if isinstance(root_xml, (str, Path)):
        try:
            root_xml = ET.parse(Path(root_xml)).getroot()
        except (ET.ParseError, OSError, UnicodeError):
            return []
    found: list[str] = []
    seen: set[str] = set()

    def _add(raw: Any) -> None:
        s = str(raw or "").strip().upper()
        if not s or len(s) < 7 or len(set(s)) <= 1 or set(s) <= set("0FXY* "):
            return
        if s not in seen:
            seen.add(s)
            found.append(s)

    for el in root_xml.iter():
        for ak, av in el.attrib.items():
            al = ak.split("}")[-1].lower()
            if al in FA_VIN_XML_NAMES:
                _add(av)
        tag_l = el.tag.split("}")[-1].lower()
        if tag_l in FA_VIN_XML_NAMES:
            _add(el.text)
    return found


def svt_vins_match_target(svt_vins: list[str], target_vin: str) -> str | None:
    """Returns an error string if any VIN embedded in an SVT XML disagrees with `target_vin`."""
    tgt = (target_vin or "").strip().upper()
    if not tgt or not svt_vins:
        return None
    for sv in svt_vins:
        if len(sv) == 17 and len(tgt) == 17:
            if sv != tgt:
                return f"SVT XML VIN '{sv}' does NOT match target vehicle VIN '{tgt}'"
        elif len(sv) == 7 and len(tgt) == 17:
            if not tgt.endswith(sv):
                return f"SVT XML short VIN '{sv}' does NOT match target vehicle VIN '{tgt}'"
        elif sv != tgt:
            return f"SVT XML VIN '{sv}' does NOT match target vehicle VIN '{tgt}'"
    return None


def validate_fa_svt_vin_binding(
    fa_xml_path: Path | str | None,
    svt_paths: list[Path | str],
    target_vin: str,
    *,
    resolved_label: str = "requested",
    op_label: str = "coding",
    require_fa_vin: bool = True,
) -> tuple[str, dict[str, Any] | None]:
    """Single Source of Truth for fail-closed VIN cross-validation of FA.xml + SVT*.xml against target vehicle VIN.

    Returns `(cur_fa_vin, error_dict_or_None)`. Used by both `esys_coding_execute` and `esys_tal_execute`.
    """
    tgt_vin = (target_vin or "").strip().upper()
    cur_fa_vin = ""
    if fa_xml_path:
        fa_p = Path(fa_xml_path)
        try:
            fa_root = ET.parse(fa_p).getroot()
        except (ET.ParseError, OSError, UnicodeError) as exc:
            return "", {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_ARTIFACT_UNREADABLE",
                "error": f"FA XML ({fa_p.name}) could not be parsed ({type(exc).__name__}: {exc}); refusing {op_label}.",
                "target_vin": tgt_vin,
            }
        fa_vins = extract_fa_xml_vins(fa_root)
        if len(fa_vins) > 1:
            return "", {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_VIN_MISMATCH",
                "error": f"FA XML ({fa_p.name}) contains conflicting VINs {fa_vins}; refusing {op_label}.",
                "fa_xml_vins": fa_vins,
                "target_vin": tgt_vin,
            }
        cur_fa_vin = fa_vins[0] if fa_vins else ""
        if require_fa_vin and (not cur_fa_vin or not is_valid_vin(cur_fa_vin)):
            return "", {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_VIN_MISMATCH",
                "error": f"FA XML ({fa_p.name}) lacks a valid 17-character vinLong; refusing {op_label} with VIN-less / unverified FA XML.",
                "fa_xml_vin": cur_fa_vin or "",
                "target_vin": tgt_vin,
            }
        if tgt_vin and is_valid_vin(tgt_vin) and cur_fa_vin and cur_fa_vin != tgt_vin:
            return "", {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_VIN_MISMATCH",
                "error": (
                    f"FA XML ({fa_p.name}) vinLong '{cur_fa_vin}' does NOT match {resolved_label} target vehicle VIN '{tgt_vin}'; "
                    f"refusing cross-vehicle {op_label}."
                ),
                "fa_xml_vin": cur_fa_vin,
                "target_vin": tgt_vin,
            }

    for svt_item in svt_paths:
        if not svt_item:
            continue
        svt_p = Path(svt_item)
        if not svt_p.is_file():
            continue
        try:
            svt_root = ET.parse(svt_p).getroot()
        except (ET.ParseError, OSError, UnicodeError) as exc:
            return cur_fa_vin, {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_ARTIFACT_UNREADABLE",
                "error": f"SVT XML ({svt_p.name}) could not be parsed ({type(exc).__name__}: {exc}); refusing {op_label}.",
                "target_vin": tgt_vin,
            }
        svt_vins = extract_svt_xml_vins(svt_root)
        if len(svt_vins) > 1:
            long_vins = [v for v in svt_vins if len(v) == 17]
            short_vins = [v for v in svt_vins if len(v) == 7]
            other_vins = [v for v in svt_vins if len(v) not in (7, 17)]
            consistent_single_vehicle = (
                len(long_vins) == 1
                and not other_vins
                and all(long_vins[0].endswith(sv) for sv in short_vins)
            )
            if not consistent_single_vehicle:
                return cur_fa_vin, {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_VIN_MISMATCH",
                    "error": (
                        f"SVT XML ({svt_p.name}) contains multiple conflicting VINs ({svt_vins}); "
                        f"refusing cross-vehicle {op_label}."
                    ),
                    "svt_xml_vins": svt_vins,
                    "target_vin": tgt_vin,
                }
        if tgt_vin and is_valid_vin(tgt_vin):
            svt_err = svt_vins_match_target(svt_vins, tgt_vin)
            if svt_err:
                return cur_fa_vin, {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_VIN_MISMATCH",
                    "error": f"SVT XML ({svt_p.name}): {svt_err}; refusing cross-vehicle {op_label}.",
                    "svt_xml_vins": svt_vins,
                    "target_vin": tgt_vin,
                }
        if cur_fa_vin and is_valid_vin(cur_fa_vin):
            svt_fa_err = svt_vins_match_target(svt_vins, cur_fa_vin)
            if svt_fa_err:
                return cur_fa_vin, {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_VIN_MISMATCH",
                    "error": f"SVT XML ({svt_p.name}) disagrees with FA XML VIN '{cur_fa_vin}': {svt_fa_err}; refusing {op_label}.",
                    "svt_xml_vins": svt_vins,
                    "fa_xml_vin": cur_fa_vin,
                }
    return cur_fa_vin, None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def format_voltage_v(vf: float) -> str:
    """Formats voltage with at least 2 decimals while preserving sub-0.01 V precision near thresholds."""
    if round(vf, 2) == vf:
        return f"{vf:.2f}"
    return f"{vf:.4f}".rstrip("0").rstrip(".")


def normalize_gear_conflict(gear_conflict: Any) -> str:
    """Normalizes a gear-conflict description (string or label sequence) to a stripped string ('' if none)."""
    if gear_conflict is None:
        return ""
    if isinstance(gear_conflict, str):
        return gear_conflict.strip()
    if isinstance(gear_conflict, (list, tuple, set)):
        parts = [str(item).strip() for item in gear_conflict if str(item or "").strip()]
        if isinstance(gear_conflict, set):
            parts.sort()
        return "+".join(parts)
    return str(gear_conflict).strip()


@dataclass
class PreflightResult:
    passed: bool
    risk: OperationRisk
    vin: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    plan_hash: str = ""
    plan_registered: bool = False
    diagnostic_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "passed": self.passed,
            "risk": self.risk,
            "vin": self.vin,
            "plan_registered": self.plan_registered,
            "plan_hash": self.plan_hash,
            "blockers": self.blockers,
            "warnings": self.warnings,
            "checks": self.checks,
        }
        if self.diagnostic_digest:
            out["diagnostic_digest"] = self.diagnostic_digest
        return out


_STANDSTILL_CRITICAL_SGBD_PREFIXES = (
    "dsc", "g_dsc", "d_dsc", "emf", "g_emf", "d_emf", "epb", "ib_", "vip_",
    "egs", "g_egs", "d_egs", "gs1", "gs2", "gs3", "gs8", "gsb", "gsd_", "gsf", "gsge", "gsma", "gsz", "gsaw", "dkg",
    "vdp", "icm", "eps", "vdm", "lmv", "vgsg", "ehc", "mrabs", "g_mrabs",
    "cas", "g_cas", "d_cas", "fem", "bdc", "bcp", "zgm", "zgw", "g_zgw", "d_zgm",
    "airbag", "g_airbag", "d_sim", "sim", "acsm", "mrs", "sas", "g_sas", "kafas", "g_kafas",
)
_STANDSTILL_CRITICAL_JOB_TOKENS = (
    "EPB", "EMF", "BREMS", "BRAKE", "WORKSHOP", "WERKSTATT", "ENTLUEFT", "ENTL", "BLEED",
    "HYDRAUL", "SPUEL", "CLUTCH", "KUPPLUNG", "STEER", "LENK", "CALIPER", "SATTEL",
    "STEUERGERAETE_RESET", "ECU_RESET", "SG_RESET", "ENERGIESPARMODE", "TRANSPORTMODUS",
)


def _is_standstill_critical_service(
    target_sgbd: str,
    fallback_sgbd: str,
    target_job: str,
    target_sgbds: list[str] | None = None,
    target_jobs: list[str] | None = None,
) -> bool:
    for sg in (target_sgbd, fallback_sgbd, *(target_sgbds or [])):
        stem = _extract_sgbd_stem(sg)
        if not stem:
            continue
        bare = stem[2:] if stem.startswith(("g_", "d_")) and len(stem) > 2 else stem
        if any(stem == p or stem.startswith(p) or bare == p or bare.startswith(p) for p in _STANDSTILL_CRITICAL_SGBD_PREFIXES):
            return True
    for jb in (target_job, *(target_jobs or [])):
        ju = (jb or "").strip().upper()
        if ju and any(tok in ju for tok in _STANDSTILL_CRITICAL_JOB_TOKENS):
            return True
    return False

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
import unicodedata
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, cast

from .config import BridgeConfig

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


def extract_fa_xml_vins(root_xml: ET.Element | Path | str) -> list[str]:
    """Extracts ALL distinct non-empty uppercase VINs (`vinLong` / `vin` attribute or tag) from an FA XML tree or file."""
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
            if al in ("vinlong", "vin") and av and av.strip():
                v = av.strip().upper()
                if v not in seen:
                    seen.add(v)
                    found.append(v)
        tag_l = el.tag.split("}")[-1].lower()
        if tag_l in ("vinlong", "vin") and el.text and el.text.strip():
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
    from .bmw_dictionaries import _extract_ecu_diag_from_element

    has_ecu = False
    for el in root_xml.iter():
        tag_l = el.tag.split("}")[-1].lower()
        if tag_l != "ecu":
            continue
        has_ecu = True
        if _extract_ecu_diag_from_element(el):
            return None
    if has_ecu:
        return "SVT XML contains <ecu> element(s) without any valid 1-byte ECU diagnostic address"
    return "SVT XML lacks ECU entries (no <ecu> elements found)"


def extract_cafd_id_and_version(raw: str) -> tuple[str, str]:
    """Extracts `(cafd_id_8hex_lower, version_maj_sub_pat)` from a CAFD token, filename, or manifest key.

    Version is normalized to `NNN_NNN_NNN` when present, or `""` when unversioned.
    """
    s = str(raw or "").strip()
    if not s:
        return ("", "")
    segs = [seg for seg in re.split(r"[/\\]+", s) if seg]
    base = segs[-1] if segs else s
    # Versioned canonical: <btld8>_<cafd8>.caf.085_010_115 or cafd_<cafd8>.caf.085_010_115 or <cafd8>.085_010_115
    m_ver = re.search(
        r"(?:^|[^0-9a-fA-F])([0-9a-fA-F]{8})(?:\.caf\.|[_.\-])(\d{3})[_.](\d{3})[_.](\d{3})(?:$|[^0-9a-fA-F])",
        base,
        re.IGNORECASE,
    )
    if m_ver:
        return (m_ver.group(1).lower(), f"{m_ver.group(2)}_{m_ver.group(3)}_{m_ver.group(4)}")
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
            if al in ("vinlong", "vin", "vin17"):
                _add(av)
        tag_l = el.tag.split("}")[-1].lower()
        if tag_l in ("vinlong", "vin", "vin17"):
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


@dataclass
class PreflightResult:
    passed: bool
    risk: OperationRisk
    vin: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    plan_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "risk": self.risk,
            "vin": self.vin,
            "plan_hash": self.plan_hash,
            "blockers": self.blockers,
            "warnings": self.warnings,
            "checks": self.checks,
        }


@dataclass
class ExecutionPlanRecord:
    plan_hash: str
    op: str
    risk: str
    vin: str
    created_utc: str
    expires_at_mono: float
    expires_utc: str
    ttl_s: float
    status: Literal["pending", "consumed", "revoked", "expired"] = "pending"
    consumed_utc: str = ""
    execution_ok: bool | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    content_hash: str = ""

    def to_summary(self, now_mono: float) -> dict[str, Any]:
        eff_status = self.status
        if eff_status == "pending" and self.expires_at_mono <= now_mono:
            eff_status = "expired"
        rem_s = max(0.0, round(self.expires_at_mono - now_mono, 1)) if eff_status == "pending" else 0.0
        return {
            "plan_hash": self.plan_hash,
            "op": self.op,
            "risk": self.risk,
            "vin": self.vin,
            "status": eff_status,
            "created_utc": self.created_utc,
            "expires_utc": self.expires_utc,
            "ttl_remaining_s": rem_s,
            "consumed_utc": self.consumed_utc or None,
            "execution_ok": self.execution_ok,
        }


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


class SafetyGate:
    """Fail-closed safety gate, thread-safe audit logger, TTL one-shot plan-hash ledger, and Golden Backup verifier."""

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._audit_lock = threading.Lock()
        self._plan_lock = threading.Lock()
        self._plans: dict[str, ExecutionPlanRecord] = {}

    def compute_plan_hash(self, payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _prune_old_plans_locked(self, now_mono: float, *, max_records: int = 256) -> None:
        # Mark expired pending plans and bound in-memory ledger size
        for rec in self._plans.values():
            if rec.status == "pending" and rec.expires_at_mono <= now_mono:
                rec.status = "expired"
        if len(self._plans) > max_records:
            ordered = sorted(self._plans.items(), key=lambda kv: kv[1].expires_at_mono)
            for k, _ in ordered[: len(self._plans) - max_records]:
                self._plans.pop(k, None)

    def register_plan(
        self,
        payload: dict[str, Any],
        *,
        risk: str = "",
        vin: str = "",
        ttl_s: float = 900.0,
    ) -> str:
        """Registers a canonical dry-run execution plan with TTL and returns a fresh, unique 16-char plan_hash token.

        Every dry-run gets a NEW random token bound to the canonical content hash, so re-registering an identical
        payload can NEVER resurrect a previously consumed/revoked/expired one-shot authorization.
        """
        content_hash = self.compute_plan_hash(payload)
        now_mono = time.monotonic()
        now_wall = time.time()
        eff_ttl = max(30.0, float(ttl_s))
        eff_risk = (risk or str(payload.get("risk") or "")).strip().lower()
        eff_vin = (vin or str(payload.get("vin") or "")).strip().upper()
        op_name = str(payload.get("op") or "unknown")
        with self._plan_lock:
            self._prune_old_plans_locked(now_mono)
            while True:
                ph = hashlib.sha256(f"{content_hash}|{secrets.token_hex(16)}".encode("utf-8")).hexdigest()[:16]
                if ph not in self._plans:
                    break
            self._plans[ph] = ExecutionPlanRecord(
                plan_hash=ph,
                op=op_name,
                risk=eff_risk,
                vin=eff_vin,
                created_utc=datetime.fromtimestamp(now_wall, tz=timezone.utc).isoformat(),
                expires_at_mono=now_mono + eff_ttl,
                expires_utc=datetime.fromtimestamp(now_wall + eff_ttl, tz=timezone.utc).isoformat(),
                ttl_s=eff_ttl,
                status="pending",
                payload=dict(payload),
                content_hash=content_hash,
            )
        return ph

    def verify_plan_hash(
        self,
        payload: dict[str, Any],
        confirm_plan_hash: str,
        *,
        require_registered: bool = True,
        consume: bool = False,
        expected_risk: str | None = None,
        expected_vin: str | None = None,
    ) -> tuple[bool, str, str]:
        """Verifies a one-shot plan token: registered record, canonical content hash, risk, VIN, TTL & ledger status."""
        content_hash = self.compute_plan_hash(payload)
        supplied = (confirm_plan_hash or "").strip().lower()
        if not supplied:
            return (
                False,
                "",
                "Missing confirm_plan_hash. Run with dry_run=True first and pass the returned plan_hash.",
            )
        now_mono = time.monotonic()
        with self._plan_lock:
            self._prune_old_plans_locked(now_mono)
            rec = self._plans.get(supplied)
            if rec is None:
                return (
                    False,
                    "",
                    (
                        f"Plan '{supplied}' was not previewed via dry_run=True in this session (or was evicted). Run with dry_run=True first."
                        if require_registered
                        else "confirm_plan_hash does not match the current plan (parameters or artifact file contents changed). "
                        "Re-run dry_run=True to preview exact parameters."
                    ),
                )
            if rec.content_hash != content_hash:
                return (
                    False,
                    "",
                    f"confirm_plan_hash '{supplied}' does not match the current plan (parameters or artifact file contents changed). "
                    "Re-run dry_run=True to preview exact parameters.",
                )
            if rec.status == "consumed":
                return (
                    False,
                    "",
                    f"Plan '{supplied}' was already consumed at {rec.consumed_utc} (one-shot token). Re-run dry_run=True for a new authorization.",
                )
            if rec.status == "revoked":
                return (
                    False,
                    "",
                    f"Plan '{supplied}' was revoked. Re-run dry_run=True to create a new execution plan.",
                )
            if rec.status == "expired" or rec.expires_at_mono <= now_mono:
                rec.status = "expired"
                return (
                    False,
                    "",
                    f"Previewed plan '{supplied}' has expired (>{int(rec.ttl_s // 60)} min). Re-run with dry_run=True first.",
                )
            if expected_risk and rec.risk != expected_risk.strip().lower():
                return (
                    False,
                    "",
                    f"Plan '{supplied}' risk tier mismatch: registered='{rec.risk}', current='{expected_risk}'. Re-run dry_run=True.",
                )
            if expected_vin and rec.vin != expected_vin.strip().upper():
                return (
                    False,
                    "",
                    f"Plan '{supplied}' VIN mismatch: registered='{rec.vin}', current='{expected_vin}'. Re-run dry_run=True.",
                )
            if consume:
                rec.status = "consumed"
                rec.consumed_utc = datetime.now(timezone.utc).isoformat()
        return True, supplied, ""

    def mark_plan_outcome(self, plan_hash: str, *, ok: bool) -> None:
        ph = (plan_hash or "").strip().lower()
        if not ph:
            return
        with self._plan_lock:
            rec = self._plans.get(ph)
            if rec is not None:
                rec.execution_ok = bool(ok)

    def list_plans(self, *, include_finished: bool = False) -> list[dict[str, Any]]:
        now_mono = time.monotonic()
        with self._plan_lock:
            self._prune_old_plans_locked(now_mono)
            out = []
            for rec in self._plans.values():
                s = rec.to_summary(now_mono)
                if include_finished or s["status"] == "pending":
                    out.append(s)
        out.sort(key=lambda x: x["created_utc"], reverse=True)
        return out

    def revoke_plan(self, plan_hash: str) -> bool:
        ph = (plan_hash or "").strip().lower()
        with self._plan_lock:
            rec = self._plans.get(ph)
            if rec is not None and rec.status == "pending":
                rec.status = "revoked"
                return True
        return False

    def revoke_all_plans(self) -> int:
        count = 0
        with self._plan_lock:
            for rec in self._plans.values():
                if rec.status == "pending":
                    rec.status = "revoked"
                    count += 1
        return count

    def _backup_hmac_key_path(self) -> Path:
        return self.cfg.paths.data_dir / ".backup_manifest_hmac.key"

    def _load_or_create_backup_hmac_key(self) -> bytes:
        key_p = self._backup_hmac_key_path()
        key_p.parent.mkdir(parents=True, exist_ok=True)
        with self._audit_lock:
            key_bytes = secrets.token_hex(32).encode("ascii")
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_BINARY"):
                flags |= getattr(os, "O_BINARY")
            try:
                fd = os.open(str(key_p), flags, 0o600)
                try:
                    os.write(fd, key_bytes)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                return key_bytes
            except FileExistsError:
                raw = b""
                for _attempt in range(5):
                    try:
                        raw = key_p.read_bytes().strip()
                    except OSError:
                        raw = b""
                    if len(raw) >= 32:
                        break
                    time.sleep(0.02)
                if len(raw) < 32:
                    raise RuntimeError(
                        f"Backup HMAC key file '{key_p}' is corrupt or truncated ({len(raw)} bytes < 32); refusing silent key rotation."
                    )
                return raw

    def _load_existing_backup_hmac_key(self) -> bytes | None:
        """Read-only lookup of the host-local backup HMAC key (NEVER creates a new key during verification)."""
        key_p = self._backup_hmac_key_path()
        if not key_p.exists():
            return None
        try:
            raw = key_p.read_bytes().strip()
        except OSError as exc:
            raise RuntimeError(f"Backup HMAC key file '{key_p}' could not be read: {exc}") from exc
        if len(raw) < 32:
            raise RuntimeError(
                f"Backup HMAC key file '{key_p}' is corrupt or truncated ({len(raw)} bytes < 32); refusing silent key rotation."
            )
        return raw

    def _compute_manifest_hmac(self, data: dict[str, Any], *, key_override: bytes | None = None) -> str:
        key = key_override if key_override is not None else self._load_or_create_backup_hmac_key()
        canonical = json.dumps(
            {
                "ok": bool(data.get("ok")),
                "vin": str(data.get("vin") or "").strip().upper(),
                "created_utc": str(data.get("created_utc") or "").strip(),
                "provenance_source": str(data.get("provenance_source") or "").strip(),
                "ncd_count": data.get("ncd_count", 0),
                "files": data.get("files") or {},
                "sha256": data.get("sha256") or {},
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(key, canonical, hashlib.sha256).hexdigest()

    def sign_backup_manifest(self, manifest: dict[str, Any]) -> str:
        """Certifies a Golden Backup manifest with a host-local HMAC-SHA256 provenance seal."""
        manifest["provenance_source"] = str(manifest.get("provenance_source") or "vehicle_snapshot_backup")
        sig = self._compute_manifest_hmac(manifest)
        manifest["manifest_hmac"] = sig
        return sig

    def verify_backup_dir(self, backup_dir: Path, *, expected_vin: str = "") -> dict[str, Any]:
        """Thoroughly verifies a Golden Backup directory (manifest, files, SHA-256 hashes, XML validity)."""
        manifest_path = backup_dir / "golden_manifest.json"
        if not manifest_path.exists():
            return {"ok": False, "path": str(backup_dir), "error": "Missing golden_manifest.json"}
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as e:
            return {"ok": False, "path": str(backup_dir), "error": f"Corrupt manifest JSON: {e}"}
        if not isinstance(data, dict):
            return {"ok": False, "path": str(backup_dir), "error": f"Manifest JSON root must be an object, got {type(data).__name__}"}

        if data.get("ok") is not True:
            return {"ok": False, "path": str(backup_dir), "error": "Manifest marked ok != true"}

        m_vin = str(data.get("vin") or "").strip().upper()
        if expected_vin:
            exp_clean = expected_vin.strip().upper()
            if not m_vin or m_vin != exp_clean:
                return {"ok": False, "path": str(backup_dir), "error": f"Backup VIN '{m_vin}' != expected '{exp_clean}'"}

        files = data.get("files")
        sha_map = data.get("sha256")
        if files is None:
            files = {}
        if sha_map is None:
            sha_map = {}
        if not isinstance(files, dict):
            return {"ok": False, "path": str(backup_dir), "error": f"Manifest 'files' must be an object, got {type(files).__name__}"}
        if not isinstance(sha_map, dict):
            return {"ok": False, "path": str(backup_dir), "error": f"Manifest 'sha256' must be an object, got {type(sha_map).__name__}"}
        verified_files: list[str] = []
        verified_file_paths: dict[str, str] = {}
        hash_errors: list[str] = []
        xml_errors: list[str] = []

        backup_root_resolved = backup_dir.resolve()
        for key, raw_p in files.items():
            if not isinstance(raw_p, str) or not raw_p.strip():
                hash_errors.append(f"Invalid/empty path entry for '{key}' in manifest")
                continue
            raw_clean = raw_p.strip()
            # Reject NTFS Alternate Data Streams (colon outside drive prefix `X:\`)
            colon_idx = raw_clean.find(":")
            if colon_idx >= 0 and not (colon_idx == 1 and raw_clean[0].isalpha() and (len(raw_clean) == 2 or raw_clean[2] in ("\\", "/")) and ":" not in raw_clean[2:]):
                hash_errors.append(f"Unsafe NTFS ADS/colon path syntax for '{key}': {raw_p}")
                continue
            p_raw = Path(raw_clean)
            if not p_raw.is_absolute():
                # Resolve relative paths strictly against backup_dir first (never CWD!)
                cand_rel = backup_dir / p_raw
                cand_ncd = backup_dir / "ncds" / p_raw.name
                p = cand_rel if cand_rel.exists() else (cand_ncd if cand_ncd.exists() else cand_rel)
            else:
                # For absolute paths (e.g. portable/copied backup while original still exists):
                # prefer the local file inside backup_dir when p_raw points outside backup_root_resolved.
                in_root = False
                try:
                    p_raw.resolve().relative_to(backup_root_resolved)
                    in_root = True
                except (ValueError, OSError):
                    in_root = False
                if in_root and p_raw.exists():
                    p = p_raw
                else:
                    alt = backup_dir / p_raw.name
                    alt_ncd = backup_dir / "ncds" / p_raw.name
                    nested_hit: Path | None = None
                    # Support relocated backups with nested subdirectories such as inputs/FA.xml (#553)
                    raw_parts = [pt for pt in p_raw.parts if pt not in (p_raw.anchor, "", ".", "..")]
                    for depth in range(min(len(raw_parts), 5), 1, -1):
                        cand_nested = backup_dir.joinpath(*raw_parts[-depth:])
                        if cand_nested.exists():
                            nested_hit = cand_nested
                            break
                    if nested_hit is not None:
                        p = nested_hit
                    elif alt.exists():
                        p = alt
                    elif alt_ncd.exists():
                        p = alt_ncd
                    else:
                        p = p_raw
            try:
                if not p.exists():
                    hash_errors.append(f"Missing file for '{key}': {raw_p}")
                    continue
                if not p.is_file():
                    hash_errors.append(f"Not a regular file for '{key}': {raw_p}")
                    continue
                p.resolve().relative_to(backup_root_resolved)
            except ValueError:
                hash_errors.append(f"Path escape outside backup_dir for '{key}': {raw_p}")
                continue
            except OSError as e:
                hash_errors.append(f"Unreadable/inaccessible file path for '{key}' ({raw_p}): {e}")
                continue
            try:
                if p.stat().st_size == 0:
                    hash_errors.append(f"Empty file for '{key}': {p.name}")
                    continue
                if key not in sha_map or not str(sha_map.get(key) or "").strip():
                    hash_errors.append(f"Missing SHA-256 hash entry for '{key}' ({p.name})")
                    continue
                actual_sha = sha256_file(p)
            except OSError as e:
                hash_errors.append(f"Unreadable file for '{key}' ({p.name}): {e}")
                continue
            if actual_sha != sha_map[key]:
                hash_errors.append(f"SHA-256 mismatch for '{key}' ({p.name})")
                continue
            if key in ("fa_xml", "svt_ist_xml", "svt_vcm_xml") or p.suffix.lower() == ".xml":
                try:
                    root_xml = ET.parse(p).getroot()
                    root_local = root_xml.tag.split("}")[-1].lower()
                    if key == "fa_xml":
                        if root_local not in ("falist", "fa", "standardfa"):
                            xml_errors.append(f"Unexpected FA root tag '{root_local}' in {p.name}")
                            continue
                        target_vin = (expected_vin.strip().upper() if expected_vin else m_vin)
                        fa_vins = extract_fa_xml_vins(root_xml)
                        fa_vin_err = fa_vins_match_target(fa_vins, target_vin)
                        if fa_vin_err:
                            xml_errors.append(f"{fa_vin_err} in {p.name}")
                            continue
                        fa_content_err = validate_fa_xml_restore_content(root_xml)
                        if fa_content_err:
                            xml_errors.append(f"{fa_content_err} in {p.name}")
                            continue
                    if key in ("svt_ist_xml", "svt_vcm_xml"):
                        if root_local not in ("svt", "standardsvt"):
                            xml_errors.append(f"Unexpected SVT root tag '{root_local}' in {p.name}")
                            continue
                        target_vin = (expected_vin.strip().upper() if expected_vin else m_vin)
                        svt_vins = extract_svt_xml_vins(root_xml)
                        svt_mismatch = svt_vins_match_target(svt_vins, target_vin)
                        if svt_mismatch:
                            xml_errors.append(f"{svt_mismatch} in {p.name}")
                            continue
                        svt_content_err = validate_svt_xml_restore_content(root_xml)
                        if svt_content_err:
                            xml_errors.append(f"{svt_content_err} in {p.name}")
                            continue
                except (ET.ParseError, OSError, UnicodeError) as e:
                    xml_errors.append(f"Invalid XML in {p.name}: {e}")
                    continue
            verified_files.append(key)
            verified_file_paths[key] = str(p)

        # Require FA/SVT presence strictly via manifest-verified files (no unverified filesystem fallback!)
        has_fa = "fa_xml" in verified_files
        has_svt = "svt_ist_xml" in verified_files or "svt_vcm_xml" in verified_files
        # Only manifest-listed, SHA-256-verified NCDs count (keys: ncd_<diag_addr>_<cafd>)
        verified_ncd_keys = [k for k in verified_files if k.startswith("ncd_")]
        verified_ncds: list[dict[str, str]] = []
        ecu_set: set[str] = set()
        cafds_by_ecu: dict[str, set[str]] = {}
        cafd_versions_by_ecu: dict[str, set[str]] = {}
        for k in verified_ncd_keys:
            parts = k.split("_")
            ecu_norm = normalize_ecu_hex(parts[1]) if len(parts) > 2 else ""
            raw_cafd_tok = "_".join(parts[2:]) if len(parts) > 2 else ""
            file_name_tok = Path(verified_file_paths[k]).name
            cafd_id, cafd_ver = extract_cafd_id_and_version(file_name_tok)
            if not cafd_id:
                cafd_id, cafd_ver = extract_cafd_id_and_version(raw_cafd_tok)
            elif not cafd_ver:
                _, key_ver = extract_cafd_id_and_version(raw_cafd_tok)
                if key_ver:
                    cafd_ver = key_ver
            if ecu_norm:
                ecu_set.add(ecu_norm)
                if cafd_id:
                    cafds_by_ecu.setdefault(ecu_norm, set()).add(cafd_id)
                    ver_tok = f"{cafd_id}.{cafd_ver}" if cafd_ver else cafd_id
                    cafd_versions_by_ecu.setdefault(ecu_norm, set()).add(ver_tok)
            verified_ncds.append({
                "key": k,
                "ecu_norm": ecu_norm,
                "ecu_hex": f"0x{ecu_norm.upper()}" if ecu_norm else "",
                "cafd_id": cafd_id,
                "cafd_version": cafd_ver,
                "path": verified_file_paths[k],
            })
        verified_ncd_ecus = sorted(ecu_set)
        verified_ncd_cafds_by_ecu = {k_ecu: sorted(v_set) for k_ecu, v_set in sorted(cafds_by_ecu.items())}
        verified_ncd_cafd_versions_by_ecu = {k_ecu: sorted(v_set) for k_ecu, v_set in sorted(cafd_versions_by_ecu.items())}
        ncd_count = len(verified_ncd_keys)
        # Cross-check manifest-declared ncd_count against actually verified ncd_* manifest entries (#30)
        raw_claimed_ncds = data.get("ncd_count")
        if isinstance(raw_claimed_ncds, int) and not isinstance(raw_claimed_ncds, bool) and raw_claimed_ncds != ncd_count:
            hash_errors.append(
                f"Manifest ncd_count mismatch: manifest declares {raw_claimed_ncds}, but {ncd_count} verified ncd_* file(s) exist in manifest."
            )
        # Cryptographic provenance verification (#68): reject locally fabricated/unsealed golden_manifest.json files!
        claimed_hmac = str(data.get("manifest_hmac") or "").strip().lower()
        prov_src = str(data.get("provenance_source") or "").strip()
        provenance_ok = False
        if not claimed_hmac or prov_src != "vehicle_snapshot_backup":
            hash_errors.append(
                "Golden Backup manifest lacks valid provenance HMAC seal (manifest was not certified by vehicle_snapshot_backup)."
            )
        else:
            try:
                existing_key = self._load_existing_backup_hmac_key()
            except Exception as hmac_err:
                hash_errors.append(f"Golden Backup manifest HMAC verification failed: {hmac_err}")
            else:
                if existing_key is None:
                    hash_errors.append(
                        "Local backup HMAC key is missing in data_dir (cannot verify signature of a relocated/external backup without its original host key)."
                    )
                else:
                    expected_hmac = self._compute_manifest_hmac(data, key_override=existing_key)
                    if hmac.compare_digest(claimed_hmac.encode("utf-8"), expected_hmac.encode("utf-8")):
                        provenance_ok = True
                    else:
                        hash_errors.append(
                            "Golden Backup manifest provenance HMAC mismatch (manifest was tampered with or fabricated outside vehicle_snapshot_backup)."
                        )
        # Golden Backup integrity requires BOTH FA.xml and SVT XML (#25)
        if not (has_fa and has_svt):
            missing_core = [name for name, present in (("fa_xml", has_fa), ("svt_xml", has_svt)) if not present]
            xml_errors.append(f"Golden Backup is missing required restore artifact(s): {', '.join(missing_core)}.")

        # Backup age: the OLDER of manifest created_utc and directory mtime (copy/unzip cannot make an old backup look fresh)
        try:
            dir_mtime = backup_dir.stat().st_mtime
        except OSError as stat_err:
            hash_errors.append(f"Golden Backup directory vanished or became unreadable during verification: {stat_err}")
            dir_mtime = None
        mtime_age_h = max(0.0, (time.time() - dir_mtime) / 3600.0) if dir_mtime is not None else 0.0
        created_raw = str(data.get("created_utc") or "").strip()
        created_valid = False
        created_age_h: float | None = None
        if created_raw:
            try:
                c_dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
                if c_dt.tzinfo is None:
                    c_dt = c_dt.replace(tzinfo=timezone.utc)
                delta_h = (datetime.now(timezone.utc) - c_dt).total_seconds() / 3600.0
                if delta_h >= -(5.0 / 60.0):  # reject future timestamps beyond 5 min clock skew
                    created_valid = True
                    created_age_h = max(0.0, delta_h)
            except ValueError:
                created_valid = False
        age_hours = round(max(mtime_age_h, created_age_h if created_age_h is not None else 0.0), 2)

        ok = bool(verified_files) and provenance_ok and not hash_errors and not xml_errors
        is_partial = bool(
            data.get("partial")
            or data.get("ncd_partial_failure")
            or data.get("extras_partial_failure")
            or data.get("dtc_partial_failure")
            or data.get("isteps_partial")
            or data.get("svt_direct_read_failed")
        )
        raw_bw = data.get("backup_warnings")
        if isinstance(raw_bw, list):
            norm_bw = [str(w) for w in raw_bw if w not in (None, "")]
        elif isinstance(raw_bw, str) and raw_bw.strip():
            norm_bw = [raw_bw.strip()]
        elif raw_bw not in (None, ""):
            norm_bw = [f"Invalid backup_warnings field type ({type(raw_bw).__name__}): {raw_bw!r}"]
        else:
            norm_bw = []
        return {
            "ok": ok,
            "partial": is_partial,
            "ncd_partial_failure": bool(data.get("ncd_partial_failure")),
            "backup_warnings": norm_bw,
            **({"svt_ist_source": data["svt_ist_source"]} if data.get("svt_ist_source") else {}),
            "path": str(backup_dir),
            "name": backup_dir.name,
            "vin": m_vin,
            "created_utc": data.get("created_utc", ""),
            "created_utc_valid": created_valid,
            "provenance_ok": provenance_ok,
            "age_hours": age_hours,
            "has_fa": has_fa,
            "has_svt": has_svt,
            "has_both_fa_and_svt": has_fa and has_svt,
            "ncd_count": ncd_count,
            "verified_ncd_ecus": [f"0x{a.upper()}" for a in verified_ncd_ecus],
            "verified_ncd_cafds_by_ecu": verified_ncd_cafds_by_ecu,
            "verified_ncd_cafd_versions_by_ecu": verified_ncd_cafd_versions_by_ecu,
            "verified_ncds": verified_ncds,
            "verified_files": verified_files,
            "verified_file_paths": verified_file_paths,
            "hash_errors": hash_errors,
            "xml_errors": xml_errors,
        }

    @staticmethod
    def _safe_dir_mtime(p: Path) -> float:
        try:
            return float(p.stat().st_mtime)
        except OSError:
            return 0.0

    @staticmethod
    def _backup_sort_key(info: dict[str, Any], backup_dir: Path) -> tuple[int, float, float, str]:
        """Deterministic sort key: valid manifest `created_utc` first (newest -> oldest), then dir mtime, then name."""
        created_ts = -1.0
        has_valid_created = 0
        raw_c = str(info.get("created_utc") or "").strip()
        if raw_c and info.get("created_utc_valid"):
            try:
                c_dt = datetime.fromisoformat(raw_c.replace("Z", "+00:00"))
                if c_dt.tzinfo is None:
                    c_dt = c_dt.replace(tzinfo=timezone.utc)
                created_ts = c_dt.timestamp()
                has_valid_created = 1
            except ValueError:
                pass
        return (has_valid_created, created_ts, SafetyGate._safe_dir_mtime(backup_dir), backup_dir.name)

    def _list_verified_backup_pairs(
        self,
        vin_clean: str,
        *,
        raise_on_dir_error: bool = False,
    ) -> list[tuple[Path, dict[str, Any]]]:
        """Enumerates, verifies, and deterministically sorts all backup directories for a validated VIN."""
        if not is_valid_vin(vin_clean):
            return []
        vin_dir = self.cfg.paths.backups_dir / vin_clean
        if not vin_dir.exists():
            return []
        raw_dirs: list[Path] = []
        try:
            entries = list(vin_dir.iterdir())
        except OSError:
            if raise_on_dir_error:
                raise
            return []
        for p in entries:
            try:
                if not p.is_dir():
                    continue
                # Exclude non-Golden-Backup IDR (Instant Data Restore) archive directories from Golden Backup lists (#560)
                if not (p / "golden_manifest.json").is_file():
                    if (p / "idr_manifest.json").is_file() or p.name.lower().startswith("idr_"):
                        continue
                    alt_m = p / "manifest.json"
                    if alt_m.is_file():
                        try:
                            am_data = json.loads(alt_m.read_text(encoding="utf-8"))
                            if isinstance(am_data, dict) and (
                                str(am_data.get("kind") or am_data.get("type") or "").strip().lower() == "idr"
                                or "idr_files" in am_data
                            ):
                                continue
                        except Exception:
                            pass
                raw_dirs.append(p)
            except OSError:
                continue
        verified_pairs: list[tuple[Path, dict[str, Any]]] = []
        for c in raw_dirs:
            try:
                verified_pairs.append((c, self.verify_backup_dir(c, expected_vin=vin_clean)))
            except (OSError, RuntimeError) as exc:
                verified_pairs.append((
                    c,
                    {
                        "ok": False,
                        "partial": False,
                        "ncd_partial_failure": False,
                        "backup_warnings": [f"Backup directory unreadable: {exc}"],
                        "path": str(c),
                        "name": c.name,
                        "vin": vin_clean,
                        "created_utc": "",
                        "created_utc_valid": False,
                        "provenance_ok": False,
                        "age_hours": 0.0,
                        "has_fa": False,
                        "has_svt": False,
                        "has_both_fa_and_svt": False,
                        "ncd_count": 0,
                        "hash_errors": [],
                        "xml_errors": [f"Backup directory unreadable: {exc}"],
                    },
                ))
        verified_pairs.sort(key=lambda pair: self._backup_sort_key(pair[1], pair[0]), reverse=True)
        return verified_pairs

    @staticmethod
    def _evaluate_backup_ncd_coverage(
        binfo: dict[str, Any],
        req_ecus: set[str],
        req_cafd_specs: list[tuple[str, str]],
    ) -> tuple[bool, list[str], list[str]]:
        """Single Source of Truth for checking verified NCD ECU and CAFD/version coverage in a Golden Backup.

        Returns `(has_any_ncd, missing_ecu_hex_list, missing_cafd_list)`.
        """
        have_ncd = {normalize_ecu_hex(x) for x in (binfo.get("verified_ncd_ecus") or []) if normalize_ecu_hex(x)}
        if not have_ncd:
            return False, [f"0x{a.upper()}" for a in sorted(req_ecus) if a], []
        missing_ecus = [f"0x{a.upper()}" for a in sorted(req_ecus) if a and a not in have_ncd]
        missing_cafds: list[str] = []
        if req_cafd_specs and not missing_ecus:
            cafds_map = binfo.get("verified_ncd_cafds_by_ecu") or {}
            vers_map = binfo.get("verified_ncd_cafd_versions_by_ecu") or {}
            pool_ecus = req_ecus if req_ecus else (set(cafds_map.keys()) | set(vers_map.keys()))
            covered_ids: set[str] = set()
            covered_vers: set[str] = set()
            for ea in pool_ecus:
                for c_item in (cafds_map.get(ea) or []):
                    covered_ids.add(str(c_item).lower())
                for v_item in (vers_map.get(ea) or []):
                    covered_vers.add(str(v_item).lower())
            for req_cid, req_ver in req_cafd_specs:
                if req_ver:
                    if f"{req_cid}.{req_ver}" not in covered_vers:
                        missing_cafds.append(
                            f"{req_cid.upper()}.{req_ver}" if req_cid in covered_ids else req_cid.upper()
                        )
                elif req_cid not in covered_ids:
                    missing_cafds.append(req_cid.upper())
        return True, missing_ecus, missing_cafds

    def list_backups(self, vin: str, *, raise_on_dir_error: bool = False) -> list[dict[str, Any]]:
        vin_clean = (vin or "").strip().upper()
        verified_pairs = self._list_verified_backup_pairs(vin_clean, raise_on_dir_error=raise_on_dir_error)
        return [info for _c, info in verified_pairs]

    def find_latest_backup(
        self,
        vin: str,
        *,
        require_both_fa_svt: bool = False,
        max_age_hours: float | None = None,
        require_valid_created_utc: bool = False,
        require_any_ncd: bool = False,
        required_ncd_ecus: set[str] | None = None,
        required_ncd_cafds: set[str] | None = None,
    ) -> Path | None:
        vin_clean = (vin or "").strip().upper()
        verified_pairs = self._list_verified_backup_pairs(vin_clean)
        if not verified_pairs:
            return None
        req_ecus = {normalize_ecu_hex(a) for a in (required_ncd_ecus or set()) if normalize_ecu_hex(a)}
        req_cafd_specs: list[tuple[str, str]] = []
        for c in (required_ncd_cafds or set()):
            cid, cver = extract_cafd_id_and_version(str(c))
            if cid:
                req_cafd_specs.append((cid, cver))
        for cand, info in verified_pairs:
            if not info.get("ok"):
                continue
            if require_both_fa_svt and not info.get("has_both_fa_and_svt"):
                continue
            if require_valid_created_utc and not info.get("created_utc_valid"):
                continue
            if max_age_hours is not None and float(info.get("age_hours", 0.0)) > float(max_age_hours):
                continue
            if require_any_ncd or req_ecus or req_cafd_specs:
                has_any, missing_ecus, missing_cafds = self._evaluate_backup_ncd_coverage(info, req_ecus, req_cafd_specs)
                if not has_any or missing_ecus or missing_cafds:
                    continue
            return cand
        return None

    def evaluate_preflight(
        self,
        *,
        risk: OperationRisk,
        vin: str,
        voltage_v: float | None = None,
        rpm: float | None = None,
        target_ecus_hex: list[str] | None = None,
        target_cafd_ids: list[str] | None = None,
        target_sgbd: str = "",
        fallback_sgbd: str = "",
        target_sgbds: list[str] | None = None,
        target_job: str = "",
        target_jobs: list[str] | None = None,
        allow_dme_flash: bool = False,
        safe_dme_maintenance: bool = False,
        discovered_dme_sgbd: bool = False,
        allow_engine_running: bool = False,
        engine_running_rpm_window: tuple[float, float] | list[float] | None = None,
        vehicle_speed_kmh: float | None = None,
        gear_position: str = "",
        has_egs: bool | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        emergency_abort: bool = False,
        drivetrain: str = "",
        telemetry_verified: bool | None = None,
        telemetry_source: str = "",
        plan_payload: dict[str, Any] | None = None,
        register_plan: bool = True,
    ) -> PreflightResult:
        s = self.cfg.safety
        checks: list[dict[str, Any]] = []
        blockers: list[str] = []
        warnings: list[str] = []

        valid_risks = {"read", "clear_faults", "service_actuation", "coding", "flash", "fsc", "security_lifecycle"}
        risk_norm_str = str(risk or "").strip().lower()
        if risk_norm_str == "read_only":
            risk_norm_str = "read"
        if risk_norm_str not in valid_risks:
            vin_clean = (vin or "").strip().upper()
            blockers.append(f"Invalid risk tier '{risk}' (expected one of {sorted(valid_risks)}).")
            checks.append({"name": "risk_tier_valid", "ok": False, "value": str(risk)})
            return PreflightResult(
                passed=False,
                risk=risk,
                vin=vin_clean,
                checks=checks,
                blockers=blockers,
                warnings=warnings,
                plan_hash="",
            )
        risk = cast(OperationRisk, risk_norm_str)

        if emergency_abort:
            vin_clean = (vin or "").strip().upper()
            if vin_clean and not is_valid_vin(vin_clean):
                warnings.append(f"VIN '{vin}' is not a standard 17-char VIN during emergency abort.")
            warnings.append(
                "Emergency TAL abort active: mandatory post-abort ECU state verification (SVT_ist + FS_LESEN) required before any further operation."
            )
            checks.append({"name": "emergency_abort_mode", "ok": True, "vin": vin_clean})
            plan_hash = ""
            if plan_payload is not None:
                if register_plan:
                    plan_hash = self.register_plan(plan_payload, risk=risk, vin=vin_clean)
                else:
                    plan_hash = self.compute_plan_hash(plan_payload)
            return PreflightResult(
                passed=True,
                risk=risk,
                vin=vin_clean,
                checks=checks,
                blockers=blockers,
                warnings=warnings,
                plan_hash=plan_hash,
            )

        vin_clean = (vin or "").strip().upper()
        vin_ok = is_valid_vin(vin_clean)
        if not vin_ok:
            blockers.append(f"Invalid VIN '{vin}' (must be 17 alphanumeric characters).")
        checks.append({"name": "vin_format", "ok": vin_ok, "value": vin_clean})

        # Strict SGBD identifier syntax check (fail-closed on path/drive-relative/ADS/non-ASCII smuggling)
        pre_sgbd_candidates = [
            sg for sg in (target_sgbd, fallback_sgbd, *(target_sgbds or [])) if (sg or "").strip()
        ]
        invalid_sgbds = [sg for sg in pre_sgbd_candidates if not is_valid_sgbd_name(sg)]
        if invalid_sgbds:
            blockers.append(
                f"Invalid SGBD name(s) {invalid_sgbds}: must be pure ASCII identifier [A-Za-z0-9_.-] without path/drive/ADS characters."
            )
            checks.append({"name": "sgbd_syntax", "ok": False, "invalid_sgbds": invalid_sgbds})

        # Trusted live telemetry interlock: caller-supplied MCP arguments cannot spoof live vehicle voltage/RPM
        if risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation", "clear_faults"):
            if telemetry_verified is False:
                if s.require_measured_telemetry_for_live_writes:
                    blockers.append(
                        f"Voltage/RPM were NOT freshly measured from the live vehicle via EDIABAS "
                        f"(source='{telemetry_source or 'unverified'}'). Caller-supplied arguments are not trusted "
                        f"as a hardware interlock for '{risk}'. Run vehicle_connect() or vehicle_health_report() first."
                    )
                    checks.append({
                        "name": "telemetry_trust",
                        "ok": False,
                        "source": telemetry_source or "unverified",
                        "require_measured": True,
                    })
                else:
                    warnings.append(
                        f"Using unverified/caller-supplied telemetry (source='{telemetry_source or 'caller'}') because "
                        "safety.require_measured_telemetry_for_live_writes=False."
                    )
                    checks.append({
                        "name": "telemetry_trust",
                        "ok": True,
                        "source": telemetry_source or "caller_override",
                        "require_measured": False,
                    })
            elif telemetry_verified is True:
                checks.append({
                    "name": "telemetry_trust",
                    "ok": True,
                    "source": telemetry_source or "live_ediabas",
                    "require_measured": bool(s.require_measured_telemetry_for_live_writes),
                })

        # Voltage threshold + realistic upper/lower bounds (rejects bool/NaN/Inf/mV bugs)
        if risk == "clear_faults":
            if voltage_v is None:
                blockers.append("Battery voltage unknown; required 10.5-15.8 V before clearing ECU fault memory.")
                checks.append({"name": "battery_voltage", "ok": False, "min_v": 10.5, "max_v": 15.8, "actual_v": None})
            elif not _is_finite_number(voltage_v):
                blockers.append(f"Invalid battery voltage '{voltage_v}'.")
                checks.append({"name": "battery_voltage", "ok": False, "actual_v": str(voltage_v)})
            else:
                vf = float(voltage_v)
                if vf < 10.5 or vf > 15.8:
                    blockers.append(f"Unsafe battery voltage {vf:.2f} V for clearing faults (safe window: 10.5-15.8 V).")
                    checks.append({"name": "battery_voltage", "ok": False, "min_v": 10.5, "max_v": 15.8, "actual_v": vf})
                else:
                    checks.append({"name": "battery_voltage", "ok": True, "min_v": 10.5, "max_v": 15.8, "actual_v": vf})
            if s.require_engine_off:
                if rpm is None:
                    blockers.append("Engine RPM unknown; engine MUST be OFF (RPM == 0, KL15) before clearing ECU fault memory.")
                    checks.append({"name": "engine_off", "ok": False, "actual_rpm": None})
                elif not _is_finite_number(rpm) or float(rpm) != 0.0:
                    blockers.append(f"Engine is running ({rpm} RPM); switch engine OFF (KL15) before clearing ECU fault memory.")
                    checks.append({"name": "engine_off", "ok": False, "actual_rpm": rpm})
                else:
                    checks.append({"name": "engine_off", "ok": True, "actual_rpm": rpm})
        elif risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation"):
            # Enforce immutable automotive hard floors even if SafetyConfig attributes are mutated after __post_init__
            hard_floor_v = 12.5 if risk in ("flash", "security_lifecycle") else 11.5
            cfg_min_v = s.min_voltage_flash_v if risk in ("flash", "security_lifecycle") else s.min_voltage_coding_v
            min_v = max(float(cfg_min_v), hard_floor_v) if _is_finite_number(cfg_min_v) else hard_floor_v
            if voltage_v is None:
                blockers.append(
                    f"Battery voltage unknown; required >= {min_v:.1f} V for '{risk}'."
                )
                checks.append({"name": "battery_voltage", "ok": False, "required_v": min_v, "actual_v": None})
            elif not _is_finite_number(voltage_v):
                blockers.append(f"Invalid battery voltage '{voltage_v}'.")
                checks.append({"name": "battery_voltage", "ok": False, "required_v": min_v, "actual_v": str(voltage_v)})
            else:
                vf = float(voltage_v)
                if vf > 15.8 or vf < hard_floor_v:
                    blockers.append(
                        f"Unsafe battery voltage {vf:.2f} V for '{risk}' (required >= {min_v:.1f} V, safe operating window {hard_floor_v:.1f}-15.8 V). "
                        "Connect a stabilized power supply (40-50A+ for flashing)."
                    )
                    checks.append({"name": "battery_voltage", "ok": False, "required_v": min_v, "max_v": 15.8, "actual_v": vf})
                else:
                    ok_v = vf >= min_v
                    if not ok_v:
                        blockers.append(
                            f"Battery voltage {vf:.2f} V is below required {min_v:.1f} V for '{risk}'. "
                            "Connect a stabilized power supply (40-50A+ for flashing)."
                        )
                    elif vf > 15.2:
                        warnings.append(f"Battery voltage {vf:.2f} V is elevated (> 15.2 V); verify power supply setpoint.")
                    checks.append({"name": "battery_voltage", "ok": ok_v, "required_v": min_v, "actual_v": vf})

        # Engine OFF / BEV standstill check (allow_engine_running ONLY permitted for service_actuation!)
        is_bev = (drivetrain or "").strip().lower() == "bev"
        eff_allow_running = bool(allow_engine_running) and (risk == "service_actuation")
        if eff_allow_running:
            warnings.append("Engine-running override active for service_actuation; vehicle MUST remain stationary in P/N with parking brake engaged.")
            # 1. Explicit RPM window + freshly measured engine speed inside window
            win = list(engine_running_rpm_window) if engine_running_rpm_window else []
            win_ok = (
                len(win) == 2
                and all(_is_finite_number(x) for x in win)
                and 0.0 < float(win[0]) <= float(win[1]) <= 8000.0
            )
            if not win_ok:
                blockers.append(
                    "Engine-running override is only permitted for approved service procedures with a defined RPM window "
                    "(e.g. ista_abl_session run_service_procedure); it cannot be applied to arbitrary jobs."
                )
                checks.append({"name": "engine_running_window", "ok": False, "window": win or None})
            else:
                lo, hi = float(win[0]), float(win[1])
                if rpm is None or not _is_finite_number(rpm):
                    blockers.append(
                        f"Engine-running procedure requires a fresh measured engine speed within {lo:.0f}-{hi:.0f} RPM; RPM unknown."
                    )
                    checks.append({"name": "engine_running_window", "ok": False, "window": [lo, hi], "actual_rpm": None})
                else:
                    in_win = lo <= float(rpm) <= hi
                    if not in_win:
                        blockers.append(
                            f"Measured engine speed {float(rpm):.0f} RPM is outside the required {lo:.0f}-{hi:.0f} RPM window."
                        )
                    checks.append({"name": "engine_running_window", "ok": in_win, "window": [lo, hi], "actual_rpm": rpm})

            # 2. Vehicle standstill verification (live speed == 0 & gear P/N when available + explicit P/N & parking brake confirmation)
            speed_ok = True
            speed_verified = vehicle_speed_kmh is not None
            if vehicle_speed_kmh is None:
                if telemetry_verified is True and s.require_measured_telemetry_for_live_writes:
                    speed_ok = False
                    blockers.append(
                        "Engine-running live procedure requires a fresh measured vehicle speed == 0 km/h "
                        "(from DSC via vehicle_connect); live vehicle speed is currently unknown."
                    )
                elif s.require_measured_telemetry_for_live_writes:
                    warnings.append(
                        "Live vehicle speed is currently unknown; live execution will require a fresh measured 0 km/h reading from DSC."
                    )
            else:
                if not _is_finite_number(vehicle_speed_kmh) or abs(float(vehicle_speed_kmh)) > 0.5:
                    speed_ok = False
                    blockers.append(
                        f"Vehicle is moving or speed invalid ({vehicle_speed_kmh} km/h); vehicle MUST be stationary (0 km/h) for engine-running procedure."
                    )
            checks.append({"name": "vehicle_speed_zero", "ok": speed_ok, "verified": speed_verified, "actual_speed_kmh": vehicle_speed_kmh})

            gear_clean = (gear_position or "").strip().upper()
            gear_ok = True
            gear_verified = bool(gear_clean)
            if not gear_clean:
                if telemetry_verified is True and s.require_measured_telemetry_for_live_writes:
                    if (
                        has_egs is False
                        and speed_ok
                        and speed_verified
                        and confirm_vehicle_stationary_pn_brake
                    ):
                        warnings.append(
                            "No EGS transmission ECU detected (manual transmission / Motorrad); proceeding with engine-running "
                            "procedure based on verified 0 km/h speed and explicit operator P/N + parking brake confirmation."
                        )
                    else:
                        gear_ok = False
                        blockers.append(
                            "Engine-running live procedure requires a fresh measured transmission position in Park/Neutral (P/N) "
                            "(from EGS via vehicle_connect); live gear position is currently unknown."
                        )
                elif s.require_measured_telemetry_for_live_writes:
                    warnings.append(
                        "Live gear selector position is currently unknown; live execution will require a fresh measured P/N reading from EGS."
                    )
            elif gear_clean not in {"P", "N", "PARK", "NEUTRAL"}:
                gear_ok = False
                blockers.append(
                    f"Transmission selector '{gear_position}' is NOT in Park/Neutral (P/N); shift to P/N before engine-running procedure."
                )
            checks.append({"name": "gear_park_neutral", "ok": gear_ok, "verified": gear_verified, "actual_gear": gear_clean or None})

            if not confirm_vehicle_stationary_pn_brake:
                blockers.append(
                    "Engine-running service procedure requires explicit standstill confirmation: "
                    "pass confirm_vehicle_stationary_pn_brake=True ONLY after confirming vehicle speed is 0 km/h, "
                    "transmission is in P/N, and the parking brake is firmly engaged."
                )
            checks.append({
                "name": "standstill_pn_brake_confirmed",
                "ok": bool(confirm_vehicle_stationary_pn_brake),
                "confirmed": bool(confirm_vehicle_stationary_pn_brake),
            })
        if s.require_engine_off and risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation") and not eff_allow_running:
            if rpm is None:
                if is_bev:
                    blockers.append(f"BEV motor speed/standstill unknown; vehicle MUST be stationary (0 RPM / P) for '{risk}'.")
                else:
                    blockers.append(f"Engine RPM unknown; engine MUST be OFF (RPM == 0) for '{risk}'.")
                checks.append({"name": "engine_off", "ok": False, "actual_rpm": None, "drivetrain": drivetrain or "unknown"})
            elif not _is_finite_number(rpm):
                blockers.append(f"Invalid engine RPM reading '{rpm}'.")
                checks.append({"name": "engine_off", "ok": False, "actual_rpm": str(rpm)})
            else:
                ok_rpm = float(rpm) == 0.0
                if not ok_rpm:
                    blockers.append(
                        f"{'BEV drive motor active' if is_bev else 'Engine is running'} ({rpm} RPM). "
                        f"Ensure standstill / ignition ON (KL15) before '{risk}'."
                    )
                checks.append({"name": "engine_off", "ok": ok_rpm, "actual_rpm": rpm, "drivetrain": drivetrain or "ice"})

        # Universal standstill safety interlock for ALL mutating risks (flash, coding, fsc, security_lifecycle, service_actuation, clear_faults)!
        # Blocks moving vehicles (speed > 0.5 km/h or invalid) and non-P/N gears (e.g. D/R/S/M) even when RPM == 0 (PHEV/BEV/coasting).
        if risk not in ("read", "read_only") and not eff_allow_running:
            standstill_critical = (
                risk == "service_actuation"
                and _is_standstill_critical_service(
                    target_sgbd,
                    fallback_sgbd,
                    target_job,
                    target_sgbds=target_sgbds,
                    target_jobs=target_jobs,
                )
            )
            if vehicle_speed_kmh is not None:
                if not _is_finite_number(vehicle_speed_kmh) or abs(float(vehicle_speed_kmh)) > 0.5:
                    blockers.append(
                        f"Vehicle is moving or speed invalid ({vehicle_speed_kmh} km/h); vehicle MUST be stationary (0 km/h) before '{risk}'."
                    )
                    checks.append({"name": "vehicle_speed_zero", "ok": False, "actual_speed_kmh": vehicle_speed_kmh})
                else:
                    checks.append({"name": "vehicle_speed_zero", "ok": True, "actual_speed_kmh": float(vehicle_speed_kmh)})
            elif telemetry_verified is True and s.require_measured_telemetry_for_live_writes:
                if standstill_critical:
                    blockers.append(
                        "Chassis/brake/body/airbag/drivetrain service actuation requires a fresh measured vehicle speed == 0 km/h (from DSC via vehicle_connect)."
                    )
                    checks.append({"name": "vehicle_speed_zero", "ok": False, "actual_speed_kmh": None})
                elif confirm_vehicle_stationary_pn_brake:
                    warnings.append(
                        f"Live vehicle speed is unknown; proceeding with '{risk}' only because operator explicitly confirmed physical standstill (0 km/h, P/N + brake)."
                    )
                    checks.append({"name": "vehicle_speed_zero", "ok": True, "actual_speed_kmh": None, "operator_confirmed_standstill": True})
                else:
                    blockers.append(
                        f"Live vehicle speed (km/h) was not measured via DSC/vehicle_connect; refusing '{risk}' without verified 0 km/h standstill "
                        "(re-run vehicle_connect to read live wheel speed, or pass confirm_vehicle_stationary_pn_brake=True ONLY if DSC is offline during recovery and vehicle is physically stationary in P/N)."
                    )
                    checks.append({"name": "vehicle_speed_zero", "ok": False, "actual_speed_kmh": None})
            elif risk in ("flash", "coding", "fsc", "security_lifecycle", "clear_faults"):
                warnings.append(
                    f"Live vehicle speed is unknown; ensure vehicle is physically stationary (0 km/h, P/N) before '{risk}'."
                )

            gear_clean_mut = (gear_position or "").strip().upper()
            if gear_clean_mut:
                if gear_clean_mut not in {"P", "N", "PARK", "NEUTRAL"}:
                    blockers.append(
                        f"Transmission selector '{gear_position}' is NOT in Park/Neutral (P/N); shift to P/N before '{risk}'."
                    )
                    checks.append({"name": "gear_park_neutral", "ok": False, "actual_gear": gear_clean_mut})
                else:
                    checks.append({"name": "gear_park_neutral", "ok": True, "actual_gear": gear_clean_mut})
            elif telemetry_verified is True and s.require_measured_telemetry_for_live_writes:
                speed_zero_verified = (
                    vehicle_speed_kmh is not None
                    and _is_finite_number(vehicle_speed_kmh)
                    and abs(float(vehicle_speed_kmh)) <= 0.5
                )
                if standstill_critical:
                    if has_egs is False and speed_zero_verified and confirm_vehicle_stationary_pn_brake:
                        warnings.append(
                            "No EGS transmission ECU detected (manual transmission / Motorrad); proceeding with standstill-critical "
                            "service actuation based on verified 0 km/h DSC speed and explicit operator neutral + brake confirmation."
                        )
                        checks.append({
                            "name": "gear_park_neutral",
                            "ok": True,
                            "actual_gear": None,
                            "manual_no_egs_confirmed": True,
                        })
                    else:
                        blockers.append(
                            "Chassis/brake/body/airbag/drivetrain service actuation requires a fresh measured Park/Neutral (P/N) gear position (from EGS via vehicle_connect)."
                        )
                        checks.append({"name": "gear_park_neutral", "ok": False, "actual_gear": None})
                elif has_egs is False and speed_zero_verified:
                    warnings.append(
                        f"No EGS transmission ECU detected (BEV / manual transmission / Motorrad); proceeding with '{risk}' based on verified 0 km/h DSC wheel speed."
                    )
                    checks.append({
                        "name": "gear_park_neutral",
                        "ok": True,
                        "actual_gear": None,
                        "no_egs_speed_zero_verified": True,
                    })
                elif confirm_vehicle_stationary_pn_brake:
                    warnings.append(
                        f"Live transmission gear (P/N) is unknown; proceeding with '{risk}' only because operator explicitly confirmed physical standstill (0 km/h, P/N + brake)."
                    )
                    checks.append({"name": "gear_park_neutral", "ok": True, "actual_gear": None, "operator_confirmed_standstill": True})
                else:
                    blockers.append(
                        f"Live transmission gear (P/N) was not measured via EGS/vehicle_connect; refusing '{risk}' without verified Park/Neutral "
                        "(re-run vehicle_connect to read live EGS gear, or pass confirm_vehicle_stationary_pn_brake=True ONLY for manual transmission / EGS-offline recovery when physically stationary in P/N with parking brake engaged)."
                    )
                    checks.append({"name": "gear_park_neutral", "ok": False, "actual_gear": None})
            elif risk in ("flash", "coding", "fsc", "security_lifecycle"):
                warnings.append(
                    f"Live transmission gear (P/N) is unknown; ensure selector is in Park/Neutral with parking brake engaged before '{risk}'."
                )

            if standstill_critical:
                if not confirm_vehicle_stationary_pn_brake:
                    blockers.append(
                        "DSC/EPB/brake/body/airbag/drivetrain service actuation or ECU reset requires explicit standstill confirmation: "
                        "pass confirm_vehicle_stationary_pn_brake=True ONLY after confirming vehicle is stationary (0 km/h), in P/N, and secured."
                    )
                checks.append({
                    "name": "standstill_pn_brake_confirmed",
                    "ok": bool(confirm_vehicle_stationary_pn_brake),
                    "confirmed": bool(confirm_vehicle_stationary_pn_brake),
                    "standstill_critical_target": True,
                })

        # Universal DME/DDE protection (0x12 DME + 0x13 V8/V12 DME2 + Diesel DDE d40*-d95* + EV/REx + broadcast + dynamically discovered engine PRG)
        dme_prot_enabled = bool(getattr(s, "protect_dme", True))
        if dme_prot_enabled:
            protected_dme_set = {
                normalize_ecu_hex(a)
                for a in (getattr(s, "protect_dme_addresses_hex", None) or [s.protect_dme_address_hex, "13"])
                if normalize_ecu_hex(a)
            } or {"12", "13"}
        else:
            protected_dme_set = set()
        protected_labels = [f"0x{a.upper()}" for a in sorted(protected_dme_set)]
        norm_targets: set[str] = set()
        invalid_ecu_targets: list[str] = []
        for raw_e in (target_ecus_hex or []):
            if raw_e is None:
                continue
            if isinstance(raw_e, bool):
                invalid_ecu_targets.append(str(raw_e))
                continue
            if isinstance(raw_e, int):
                ne = normalize_ecu_hex(raw_e)
                if ne:
                    norm_targets.add(ne)
                else:
                    invalid_ecu_targets.append(str(raw_e))
                continue
            s_e = str(raw_e).strip()
            if not s_e:
                continue
            ne = normalize_ecu_hex(s_e)
            if ne:
                norm_targets.add(ne)
            else:
                invalid_ecu_targets.append(s_e)
        if invalid_ecu_targets:
            blockers.append(
                f"Invalid target_ecus_hex entry/entries {invalid_ecu_targets}: expected valid 2-digit hex ECU address(es) 0x00..0xFF."
            )
            checks.append({"name": "target_ecus_syntax", "ok": False, "invalid_ecus": invalid_ecu_targets})
        hit_dme_addrs = sorted(protected_dme_set & norm_targets)
        sgbd_candidates = list(pre_sgbd_candidates)
        is_broadcast = any(is_functional_broadcast_sgbd(sg) for sg in sgbd_candidates)
        any_dme_sgbd = bool(discovered_dme_sgbd) or any(is_dme_sgbd(sg) for sg in sgbd_candidates)
        all_target_jobs = [
            str(j).strip().upper()
            for j in ([target_job] + list(target_jobs or []))
            if str(j or "").strip()
        ]
        all_jobs_safe_dme = bool(all_target_jobs) and all(j in SAFE_DME_MAINTENANCE_JOBS for j in all_target_jobs)
        is_safe_dme_maint_allowed = (
            risk == "service_actuation"
            and not is_broadcast
            and (all_jobs_safe_dme or bool(safe_dme_maintenance))
        )
        targets_dme_addr = (
            dme_prot_enabled
            and risk in ("service_actuation", "coding", "flash", "fsc", "security_lifecycle")
            and bool(hit_dme_addrs)
            and not is_safe_dme_maint_allowed
        )
        targets_dme_sgbd = (
            dme_prot_enabled
            and risk in ("service_actuation", "coding", "flash", "fsc", "security_lifecycle")
            and any_dme_sgbd
            and not is_safe_dme_maint_allowed
        )

        if risk in ("flash", "security_lifecycle", "coding", "fsc") or targets_dme_sgbd or targets_dme_addr or ((any_dme_sgbd or bool(hit_dme_addrs)) and risk == "service_actuation"):
            if (targets_dme_addr or targets_dme_sgbd) and not allow_dme_flash:
                hit_str = ", ".join(f"0x{a.upper()}" for a in hit_dme_addrs) if hit_dme_addrs else "/".join(protected_labels)
                sg_lbl = target_sgbd or fallback_sgbd
                target_label = f"SGBD '{sg_lbl}' (DME/DDE {hit_str})" if targets_dme_sgbd else f"ECU {hit_str} (DME/DDE)"
                blockers.append(
                    f"{target_label} is protected by default to preserve OBD unlock / tune / bank sync. "
                    "Pass allow_dme_flash=True explicitly to override."
                )
                checks.append({"name": "dme_protection", "ok": False, "protected_ecus": protected_labels, "matched_ecus": [f"0x{a.upper()}" for a in hit_dme_addrs]})
            else:
                mode_lbl = (
                    "safe_dme_maintenance" if ((any_dme_sgbd or bool(hit_dme_addrs)) and is_safe_dme_maint_allowed and not allow_dme_flash)
                    else ("explicit_override" if allow_dme_flash else ("excluded_via_talfilter" if risk == "flash" else "not_targeted"))
                )
                checks.append({
                    "name": "dme_protection",
                    "ok": True,
                    "protected_ecus": protected_labels,
                    "mode": mode_lbl,
                })

        # Pre-parse target_cafd_ids for coding backup matching (fail closed on unparseable non-empty IDs;
        # preserve full CAFD version when supplied so older CAFD versions cannot satisfy newer targets)
        req_cafd_specs: list[tuple[str, str]] = []
        req_cafds_norm: list[str] = []
        invalid_cafds: list[str] = []
        for raw_c in (target_cafd_ids or []):
            s_c = str(raw_c or "").strip()
            if not s_c:
                continue
            cid, cver = extract_cafd_id_and_version(s_c)
            if cid:
                spec_tok = f"{cid}.{cver}" if cver else cid
                if spec_tok not in req_cafds_norm:
                    req_cafds_norm.append(spec_tok)
                    req_cafd_specs.append((cid, cver))
            else:
                invalid_cafds.append(s_c)
        if invalid_cafds and risk == "coding":
            blockers.append(
                f"Invalid target_cafd_ids entry/entries {invalid_cafds}: expected 8-hex CAFD identifier(s)."
            )
            checks.append({"name": "target_cafds_syntax", "ok": False, "invalid_cafds": invalid_cafds})

        # Golden backup requirement (enforce BOTH FA.xml & SVT_ist.xml for coding/flash/security_lifecycle!)
        if s.require_golden_backup and risk in ("coding", "flash", "fsc", "security_lifecycle"):
            need_both = risk in ("coding", "flash", "security_lifecycle")
            # Prefer the newest backup that satisfies ALL criteria (freshness, valid created_utc, and required NCDs + CAFDs)
            # so a newer partial backup does not shadow a valid recent backup with verified NCDs for target CAFDs.
            latest = self.find_latest_backup(
                vin_clean,
                require_both_fa_svt=need_both,
                max_age_hours=s.backup_max_age_hours,
                require_valid_created_utc=True,
                require_any_ncd=(risk == "coding"),
                required_ncd_ecus=norm_targets if risk == "coding" else None,
                required_ncd_cafds=set(req_cafds_norm) if (risk == "coding" and req_cafds_norm) else None,
            )
            if latest is None:
                latest = self.find_latest_backup(vin_clean, require_both_fa_svt=need_both)
            if latest is None:
                blockers.append(
                    f"No verified Golden Backup {'(with both FA.xml & SVT_ist.xml) ' if need_both else ''}found for VIN {vin_clean} in {self.cfg.paths.backups_dir}. "
                    "Run vehicle_snapshot_backup first."
                )
                checks.append({"name": "golden_backup", "ok": False, "path": None, "require_both_fa_svt": need_both})
            else:
                binfo = self.verify_backup_dir(latest, expected_vin=vin_clean)
                age_h = float(binfo.get("age_hours", 0.0))
                backup_ok = True
                if not binfo.get("ok"):
                    err_parts = [
                        str(binfo.get("error") or "").strip(),
                        "; ".join(str(x) for x in (binfo.get("hash_errors") or [])),
                        "; ".join(str(x) for x in (binfo.get("xml_errors") or [])),
                    ]
                    reason = "; ".join(p for p in err_parts if p) or "integrity verification failed"
                    blockers.append(
                        f"Golden Backup ({latest.name}) failed re-verification: {reason}. Run vehicle_snapshot_backup again."
                    )
                    backup_ok = False
                if need_both and not binfo.get("has_both_fa_and_svt"):
                    blockers.append(
                        f"Golden Backup ({latest.name}) is missing verified FA.xml and/or SVT XML required for '{risk}'. Run vehicle_snapshot_backup again."
                    )
                    backup_ok = False
                if not binfo.get("created_utc_valid"):
                    blockers.append(
                        f"Golden Backup ({latest.name}) has a missing/invalid/future created_utc; its real age cannot be proven. "
                        "Run vehicle_snapshot_backup again."
                    )
                    backup_ok = False
                if age_h > s.backup_max_age_hours:
                    blockers.append(
                        f"Latest Golden Backup ({latest.name}) is {age_h:.1f}h old "
                        f"(max {s.backup_max_age_hours}h). Run vehicle_snapshot_backup again before '{risk}'."
                    )
                    backup_ok = False
                missing_ncd_ecus: list[str] = []
                missing_ncd_cafds: list[str] = []
                if risk == "coding":
                    has_any_ncd, missing_ncd_ecus, missing_ncd_cafds = self._evaluate_backup_ncd_coverage(
                        binfo, norm_targets, req_cafd_specs
                    )
                    if not has_any_ncd:
                        blockers.append(
                            f"Golden Backup ({latest.name}) contains no SHA-256-verified original NCD. Coding requires a restorable "
                            "NCD of the target ECU: run vehicle_snapshot_backup(include_ncds=True)."
                        )
                        backup_ok = False
                        missing_ncd_ecus = []
                    else:
                        if missing_ncd_ecus:
                            blockers.append(
                                f"Golden Backup ({latest.name}) has no verified original NCD for target ECU(s) "
                                f"{', '.join(missing_ncd_ecus)}. Run vehicle_snapshot_backup(include_ncds=True)."
                            )
                            backup_ok = False
                        if missing_ncd_cafds:
                            ecu_desc = ", ".join(f"0x{a.upper()}" for a in sorted(norm_targets)) if norm_targets else "any ECU"
                            blockers.append(
                                f"Golden Backup ({latest.name}) does NOT contain verified original NCD(s) for target CAFD(s) "
                                f"{', '.join(missing_ncd_cafds)} on ECU(s) {ecu_desc}. "
                                "Run vehicle_snapshot_backup(include_ncds=True) before coding."
                            )
                            backup_ok = False
                checks.append({
                    "name": "golden_backup",
                    "ok": backup_ok,
                    "path": str(latest),
                    "age_hours": age_h,
                    "max_age_hours": s.backup_max_age_hours,
                    "created_utc_valid": binfo.get("created_utc_valid"),
                    "has_fa": binfo.get("has_fa"),
                    "has_svt": binfo.get("has_svt"),
                    "ncd_count": binfo.get("ncd_count", 0),
                    "verified_ncd_ecus": binfo.get("verified_ncd_ecus", []),
                    **({"missing_ncd_ecus": missing_ncd_ecus} if missing_ncd_ecus else {}),
                    **({"missing_ncd_cafds": missing_ncd_cafds} if missing_ncd_cafds else {}),
                })

        canonical_payload = plan_payload or {"risk": risk, "vin": vin_clean, "target_ecus_hex": target_ecus_hex or []}
        plan_hash = (
            self.register_plan(canonical_payload, risk=risk, vin=vin_clean)
            if (register_plan and not blockers)
            else ("" if blockers else self.compute_plan_hash(canonical_payload))
        )

        return PreflightResult(
            passed=len(blockers) == 0,
            risk=risk,
            vin=vin_clean,
            checks=checks,
            blockers=blockers,
            warnings=warnings,
            plan_hash=plan_hash,
        )

    def write_audit(self, event: str, payload: dict[str, Any]) -> Path:
        self.cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        now_utc = datetime.now(timezone.utc)
        day = now_utc.strftime("%Y-%m-%d")
        log_path = self.cfg.paths.audit_dir / f"audit_{day}.jsonl"
        entry = {
            "ts": now_utc.isoformat(),
            "event": event,
            "payload": payload,
        }
        line = json.dumps(entry, ensure_ascii=False, default=str) + "\n"
        with self._audit_lock:
            last_err: OSError | None = None
            for attempt in range(5):
                try:
                    with log_path.open("a", encoding="utf-8") as f:
                        f.write(line)
                    last_err = None
                    break
                except PermissionError as exc:
                    last_err = exc
                    if attempt < 4:
                        time.sleep(0.02 * (attempt + 1))
            if last_err is not None:
                raise last_err
        return log_path

    def read_recent_audit(self, limit: int = 30) -> list[dict[str, Any]]:
        cap = max(1, min(limit, 200))
        if not self.cfg.paths.audit_dir.exists():
            return []
        files = sorted(self.cfg.paths.audit_dir.glob("audit_*.jsonl"), reverse=True)
        collected: list[tuple[float, int, dict[str, Any]]] = []
        seq = 0
        for log_path in files:
            try:
                lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for ln in lines:
                try:
                    parsed = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if not isinstance(parsed, dict):
                    continue
                ts_val = -1.0
                raw_ts = str(parsed.get("ts") or parsed.get("timestamp_utc") or "").strip()
                if raw_ts:
                    try:
                        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                        if dt.tzinfo is None:
                            dt = dt.replace(tzinfo=timezone.utc)
                        ts_val = dt.timestamp()
                    except ValueError:
                        ts_val = -1.0
                collected.append((ts_val, seq, parsed))
                seq += 1
            # Always scan at least the 2 newest daily files (handles midnight-boundary entries, #341)
            if len(collected) >= cap * 3 and files.index(log_path) >= 1:
                break
        collected.sort(key=lambda item: (item[0], item[1]))
        return [item[2] for item in collected[-cap:]]

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime
from typing import Any

WMI_MAP: dict[str, str] = {
    "WBA": "BMW AG (Passenger Car)",
    "WBS": "BMW M GmbH",
    "WBW": "BMW AG (Convertible / Roadster / Z4)",
    "WBX": "BMW AG (SAV / X-Series)",
    "WBY": "BMW i (Electric / Hybrid)",
    "WMW": "MINI",
    "WMZ": "MINI (Countryman / SAV)",
    "5UX": "BMW USA (Spartanburg SAV)",
    "5YM": "BMW M USA (Spartanburg SAV)",
    "5UM": "BMW M USA",
    "4US": "BMW USA",
    "3MW": "BMW Mexico (San Luis Potosi)",
    "3MF": "BMW M Mexico (San Luis Potosi)",
    "LBV": "BMW Brilliance (Shenyang)",
    "WB1": "BMW Motorrad",
    "WB3": "BMW Motorrad",
    "WB4": "BMW Motorrad",
    "WB6": "BMW Motorrad",
    "SCA": "Rolls-Royce Motor Cars",
    "SLA": "Rolls-Royce Motor Cars",
}

# ISO 3779 model year codes (1980-2030; note: ECE/EU BMW VINs often use '0' at pos 10)
YEAR_CODE_MAP: dict[str, int] = {
    "V": 1997, "W": 1998, "X": 1999, "Y": 2000,
    "1": 2001, "2": 2002, "3": 2003, "4": 2004, "5": 2005,
    "6": 2006, "7": 2007, "8": 2008, "9": 2009,
    "A": 2010, "B": 2011, "C": 2012, "D": 2013, "E": 2014,
    "F": 2015, "G": 2016, "H": 2017, "J": 2018, "K": 2019,
    "L": 2020, "M": 2021, "N": 2022, "P": 2023, "R": 2024,
    "S": 2025, "T": 2026,
    # 2027-2030 cycle reuse (V=2027/1997, W=2028/1998, X=2029/1999, Y=2030/2000 handled in decode_vin_offline)
}

# Full BMW Group assembly plant code map (VIN position 11, 0-indexed [10])
PLANT_CODE_MAP: dict[str, str] = {
    "A": "Munich, Germany",
    "F": "Munich, Germany",
    "K": "Munich, Germany",
    "B": "Dingolfing, Germany",
    "C": "Dingolfing, Germany",
    "D": "Dingolfing, Germany",
    "G": "Dingolfing, Germany",
    "E": "Regensburg, Germany",
    "J": "Regensburg, Germany",
    "P": "Regensburg, Germany",
    "5": "Regensburg, Germany",
    "V": "Leipzig, Germany",
    "L": "Spartanburg, SC, USA",
    "M": "Spartanburg, SC, USA",
    "3": "VDL Nedcar, Born, Netherlands",
    "W": "Magna Steyr, Graz, Austria",
    "N": "Rosslyn, South Africa",
    "T": "Oxford, United Kingdom",
    "2": "Born / Oxford (BMW Group UKL)",
    "8": "San Luis Potosi, Mexico",
    "H": "Berlin / Steyr (BMW Group)",
    "S": "Shenyang, China (Tiexi / Dadong)",
    "U": "Goodwood, United Kingdom (Rolls-Royce)",
    "Y": "Shenyang, China",
    "Z": "Berlin, Germany (Motorrad)",
}

# ISO 3779 VIN check-digit transliteration & weights
_VIN_TRANSLIT: dict[str, int] = {
    "0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8, "9": 9,
    "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
    "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
    "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
}
_VIN_WEIGHTS: tuple[int, ...] = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)

# Curated BMW F48 / F39 / F45 / F56 / UKL2 type-code table (VIN positions 4-7)
TYPE_CODE_MAP: dict[str, dict[str, str]] = {
    # F48 X1 (Pre-LCI)
    "HT3C": {"chassis": "F48", "model": "X1 xDrive28i", "market": "US", "engine": "B48A20O0", "drive": "AWD"},
    "HT31": {"chassis": "F48", "model": "X1 xDrive25i", "market": "EU", "engine": "B48A20O0", "drive": "AWD"},
    "HT32": {"chassis": "F48", "model": "X1 xDrive25i", "market": "RHD", "engine": "B48A20O0", "drive": "AWD"},
    "HT33": {"chassis": "F48", "model": "X1 xDrive28i", "market": "US", "engine": "B48A20O0", "drive": "AWD"},
    "HS3C": {"chassis": "F48", "model": "X1 sDrive28i", "market": "US", "engine": "B48A20O0", "drive": "FWD"},
    "HS31": {"chassis": "F48", "model": "X1 sDrive20i", "market": "EU", "engine": "B48A20M0", "drive": "FWD"},
    "HS32": {"chassis": "F48", "model": "X1 sDrive20i", "market": "RHD", "engine": "B48A20M0", "drive": "FWD"},
    "HS33": {"chassis": "F48", "model": "X1 sDrive28i", "market": "US", "engine": "B48A20O0", "drive": "FWD"},
    "HS11": {"chassis": "F48", "model": "X1 sDrive18i", "market": "EU", "engine": "B38A15M0", "drive": "FWD"},
    "HS12": {"chassis": "F48", "model": "X1 sDrive18i", "market": "RHD", "engine": "B38A15M0", "drive": "FWD"},
    "HS71": {"chassis": "F48", "model": "X1 sDrive18d", "market": "EU", "engine": "B47C20U0", "drive": "FWD"},
    "HS91": {"chassis": "F48", "model": "X1 sDrive20d", "market": "EU", "engine": "B47C20O0", "drive": "FWD"},
    "HT71": {"chassis": "F48", "model": "X1 sDrive18d", "market": "EU", "engine": "B47C20U0", "drive": "FWD"},
    "HT72": {"chassis": "F48", "model": "X1 sDrive18d", "market": "RHD", "engine": "B47C20U0", "drive": "FWD"},
    "HT91": {"chassis": "F48", "model": "X1 xDrive18d", "market": "EU", "engine": "B47C20U0", "drive": "AWD"},
    "HT92": {"chassis": "F48", "model": "X1 xDrive18d", "market": "RHD", "engine": "B47C20U0", "drive": "AWD"},
    "HU31": {"chassis": "F48", "model": "X1 xDrive20d", "market": "EU", "engine": "B47C20O0", "drive": "AWD"},
    "HU32": {"chassis": "F48", "model": "X1 xDrive20d", "market": "RHD", "engine": "B47C20O0", "drive": "AWD"},
    # F48 X1 (LCI)
    "JG11": {"chassis": "F48 LCI", "model": "X1 sDrive18i", "market": "EU", "engine": "B38A15M1", "drive": "FWD"},
    "JG13": {"chassis": "F48 LCI", "model": "X1 sDrive28i", "market": "US", "engine": "B46A20O1", "drive": "FWD"},
    "JG31": {"chassis": "F48 LCI", "model": "X1 sDrive20i", "market": "EU", "engine": "B48A20M1", "drive": "FWD"},
    "JG71": {"chassis": "F48 LCI", "model": "X1 xDrive20i", "market": "EU", "engine": "B48A20M1", "drive": "AWD"},
    "JG91": {"chassis": "F48 LCI", "model": "X1 xDrive25i", "market": "EU", "engine": "B48A20O1", "drive": "AWD"},
    "JG93": {"chassis": "F48 LCI", "model": "X1 xDrive28i", "market": "US", "engine": "B46A20O1", "drive": "AWD"},
    # F39 X2 (UKL2)
    "YH11": {"chassis": "F39", "model": "X2 sDrive18i", "market": "EU", "engine": "B38A15M1", "drive": "FWD"},
    "YH31": {"chassis": "F39", "model": "X2 sDrive20i", "market": "EU", "engine": "B48A20M1", "drive": "FWD"},
    "YJ13": {"chassis": "F39", "model": "X2 sDrive28i", "market": "US", "engine": "B46A20O1", "drive": "FWD"},
    "YJ53": {"chassis": "F39", "model": "X2 xDrive28i", "market": "US", "engine": "B46A20O1", "drive": "AWD"},
    "YN13": {"chassis": "F39", "model": "X2 M35i", "market": "US", "engine": "B48A20T1", "drive": "AWD"},
    # F45 / F46 2 Series Active / Gran Tourer (UKL2)
    "2A31": {"chassis": "F45", "model": "218i Active Tourer", "market": "EU", "engine": "B38A15M0", "drive": "FWD"},
    "2A51": {"chassis": "F45", "model": "220i Active Tourer", "market": "EU", "engine": "B48A20M0", "drive": "FWD"},
    "2A71": {"chassis": "F45", "model": "225i Active Tourer", "market": "EU", "engine": "B48A20O0", "drive": "FWD"},
    "2C11": {"chassis": "F45", "model": "218d Active Tourer", "market": "EU", "engine": "B47C20U0", "drive": "FWD"},
    "2C31": {"chassis": "F45", "model": "220d Active Tourer", "market": "EU", "engine": "B47C20O0", "drive": "FWD"},
    # F56 / F55 / F60 MINI (UKL1 / UKL2)
    "XM51": {"chassis": "F56", "model": "MINI Cooper", "market": "EU", "engine": "B38A15M0", "drive": "FWD"},
    "XM53": {"chassis": "F56", "model": "MINI Cooper", "market": "US", "engine": "B38A15M0", "drive": "FWD"},
    "XM71": {"chassis": "F56", "model": "MINI Cooper S", "market": "EU", "engine": "B48A20M0", "drive": "FWD"},
    "XM73": {"chassis": "F56", "model": "MINI Cooper S", "market": "US", "engine": "B48A20M0", "drive": "FWD"},
    "XM91": {"chassis": "F56", "model": "MINI John Cooper Works", "market": "EU", "engine": "B48A20O0", "drive": "FWD"},
    "XM93": {"chassis": "F56", "model": "MINI John Cooper Works", "market": "US", "engine": "B48A20O0", "drive": "FWD"},
    "YS33": {"chassis": "F60", "model": "MINI Cooper S Countryman", "market": "US", "engine": "B46A20M0", "drive": "FWD"},
    "YS53": {"chassis": "F60", "model": "MINI Cooper S Countryman ALL4", "market": "US", "engine": "B46A20M0", "drive": "AWD"},
}


def compute_vin_check_digit(vin: str) -> tuple[bool, str | None]:
    """Computes ISO 3779 North American check digit (position 9, index 8)."""
    if len(vin) != 17 or not all(ch in _VIN_TRANSLIT for ch in vin):
        return False, None
    total = sum(_VIN_TRANSLIT[ch] * w for ch, w in zip(vin, _VIN_WEIGHTS))
    rem = total % 11
    expected = "X" if rem == 10 else str(rem)
    return vin[8] == expected, expected


def _is_type_info_compatible_with_wmi(manufacturer: str, type_info: dict[str, Any]) -> bool:
    """Enforces WMI brand vs resolved type_info compatibility (#603)."""
    mfg_l = manufacturer.lower()
    ch_u = str(type_info.get("chassis") or "").strip().upper()
    mod_l = str(type_info.get("model") or "").lower()
    drv_u = str(type_info.get("drive") or "").strip().upper()
    if "motorrad" in mfg_l and ch_u and not (
        ch_u.startswith(("K", "X", "A", "R1", "R2", "H9", "V9", "VK"))
        or drv_u in ("KET", "KAR", "RIE")
    ):
        return False
    if "rolls-royce" in mfg_l and ch_u and not ch_u.startswith(("RR", "RX")):
        return False
    if "mini" in mfg_l and ch_u and (
        "mini" not in mod_l
        and not any(kw in mod_l for kw in ("cooper", "countryman", "clubman", "paceman", "aceman", "one "))
        and not ch_u.startswith(("R5", "R6", "F54", "F55", "F56", "F57", "F60", "F65", "F66", "F67", "U25", "J01", "J03", "J05"))
    ):
        return False
    if (
        "motorrad" not in mfg_l
        and "rolls-royce" not in mfg_l
        and "mini" not in mfg_l
    ) and ("mini" in mod_l or ch_u.startswith(("RR", "RX"))):
        return False
    return True


def decode_vin_offline_record(
    vin: str,
    *,
    ocm_lookup: Callable[[str], dict[str, Any] | None] | None = None,
    kb_ready: bool = False,
) -> dict[str, Any]:
    """Offline ISO 3779 + BMW Group WMI/typekey/model-year/plant VIN decoder."""
    v = (vin or "").strip().upper()
    if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", v) or len(set(v)) <= 1:
        return {
            "ok": False,
            "error": f"Invalid VIN '{vin}' (expected 17 ISO 3779 characters, excluding I/O/Q and placeholder repeats)",
        }
    wmi = v[:3]
    vds = v[3:9]
    check_char = v[8]
    year_char = v[9]
    plant_char = v[10]
    serial = v[11:]
    type_code = v[3:7]

    # ISO 3779 North American check digit validation (position 9, index 8)
    check_digit_valid, check_digit_expected = compute_vin_check_digit(v)

    manufacturer = WMI_MAP.get(wmi)
    known_bmw_wmi = manufacturer is not None
    if manufacturer is None:
        manufacturer = "Unknown / Non-BMW WMI"

    # Only resolve BMW type_code_info for recognized BMW Group WMIs (#409), enforcing WMI brand vs model family (#603),
    # OpenCAFDMap fallback (#602), explicit fallback disclosure (#604), and returning an independent copy (#605).
    type_info: dict[str, Any] | None = None
    type_code_fallback = False
    matched_type_code = ""
    if known_bmw_wmi:
        raw_ti = TYPE_CODE_MAP.get(type_code)
        if raw_ti is not None:
            type_info = dict(raw_ti)
            matched_type_code = type_code
        elif len(type_code) == 4 and type_code.endswith("C"):
            fb_code = type_code[:3] + "3"
            raw_fb = TYPE_CODE_MAP.get(fb_code)
            if raw_fb is not None:
                type_info = dict(raw_fb)
                type_info["matched_type_code"] = fb_code
                type_info["fallback_match"] = True
                type_code_fallback = True
                matched_type_code = fb_code
        if type_info is None and ocm_lookup is not None:
            # Fallback to local OpenCAFDMap typekeys.tsv.gz when installed (#602)
            try:
                ocm_row = ocm_lookup(type_code)
                ocm_matched = type_code
                ocm_is_fb = False
                if not ocm_row and len(type_code) == 4 and type_code.endswith("C"):
                    fb_code = type_code[:3] + "3"
                    ocm_row = ocm_lookup(fb_code)
                    if ocm_row:
                        ocm_matched = fb_code
                        ocm_is_fb = True
                if ocm_row:
                    type_info = {
                        "chassis": ocm_row.get("series") or ocm_row.get("chassis") or "",
                        "model": ocm_row.get("model") or ocm_row.get("sales_designation") or ocm_row.get("typekey") or "",
                        "market": ocm_row.get("market") or "",
                        "engine": ocm_row.get("engine") or "",
                        "drive": ocm_row.get("drive") or "",
                        "source": "opencafdmap",
                    }
                    if ocm_is_fb:
                        type_info["matched_type_code"] = ocm_matched
                        type_info["fallback_match"] = True
                        type_code_fallback = True
                    matched_type_code = ocm_matched
            except Exception:
                pass
        # Enforce WMI brand vs type_info compatibility (#603)
        if type_info is not None and not _is_type_info_compatible_with_wmi(manufacturer, type_info):
            type_info = None
            type_code_fallback = False
            matched_type_code = ""

    # 49 CFR § 565.15 Table VII 30-year model year cycle: pos 7 (v[6]) letter => 2010-2039, digit => 1980-2009 (#407)
    base_year = YEAR_CODE_MAP.get(year_char)
    eff_year = base_year
    year_candidates: list[int] = []
    if base_year is not None:
        # Map base_year into both 1980-2009 and 2010-2039 cycles
        y_early = base_year - 30 if base_year >= 2010 else base_year
        y_late = y_early + 30
        year_candidates = [y_early, y_late] if 1980 <= y_early <= 2009 else [base_year]
        chassis_u = str((type_info or {}).get("chassis") or "").upper()
        is_modern_wmi = wmi in ("WBY", "3MW", "3MF", "WMZ")
        is_modern_series = bool(
            is_modern_wmi
            or (chassis_u and chassis_u[0] in ("F", "G", "U", "I", "J"))
            or chassis_u.startswith(("RR04", "RR05", "RR06", "RR11", "RR12", "RR21", "RR22", "RR25", "RR31", "RX"))
            or chassis_u.startswith(("K0", "K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "KE", "KS", "X0", "XE", "XS"))
        )
        max_plausible_year = datetime.now().year + 1
        if is_modern_series:
            # Known modern BMW Group series/WMI: pick 2010-2039 cycle unless y_late is in the distant future
            eff_year = y_late if y_late <= max_plausible_year else y_early
        elif v[6].isalpha():
            # Under 49 CFR § 565, pos 7 (v[6]) is alphabetic ONLY for 2010-2039 (including V/W/X/Y = 2027-2030 when plausible)
            eff_year = y_late if y_late <= max_plausible_year else y_early
        elif v[6].isdigit():
            eff_year = y_early

    return {
        "ok": True,
        "vin": v,
        "short_vin": v[-7:],
        "wmi": wmi,
        "manufacturer": manufacturer,
        "type_code_hint": type_code,
        "type_code_info": type_info,
        **({"matched_type_code": matched_type_code, "type_code_fallback": True} if type_code_fallback else {}),
        "vds": vds,
        "check_digit": check_char,
        "check_digit_expected": check_digit_expected,
        "check_digit_valid": check_digit_valid,
        "check_digit_scope": "ISO 3779 (mandatory for North American VINs; optional for ECE/EU)",
        "model_year": eff_year,
        "model_year_candidates": year_candidates,
        "plant_code": plant_char,
        "plant_name": PLANT_CODE_MAP.get(plant_char, "Unknown BMW Group Plant") if known_bmw_wmi else "Unknown (Non-BMW WMI)",
        "serial": serial,
        "ista_kb_ready": kb_ready,
    }

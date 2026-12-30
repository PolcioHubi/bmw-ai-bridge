from __future__ import annotations

import re
from typing import Any

# =============================================================================
# Universal BMW Group Platform Registry (ALL Series: E / F / G / U / I / NA / MINI / RR / Motorrad)
# Cross-verified against C:\Data\psdzdata\mainseries\* (23 Baureihenverbunde) & mapping\brref.xml
# =============================================================================

BMW_SERIES_TO_VERBUND: dict[str, str] = {
    # F001
    "F01": "F001", "F02": "F001", "F03": "F001", "F04": "F001", "F07": "F001",
    "RR04": "F001", "RR05": "F001", "RR06": "F001",
    # F010
    "F05": "F010", "F06": "F010", "F10": "F010", "F11": "F010", "F12": "F010", "F13": "F010", "F18": "F010",
    # F020
    "F20": "F020", "F21": "F020", "F22": "F020", "F23": "F020", "F30": "F020", "F31": "F020",
    "F32": "F020", "F33": "F020", "F34": "F020", "F35": "F020", "F36": "F020",
    "F80": "F020", "F82": "F020", "F83": "F020", "F87": "F020", "F88": "F020",
    # F025
    "F15": "F025", "F16": "F025", "F25": "F025", "F26": "F025", "F85": "F025", "F86": "F025",
    # F056 (UKL1/UKL2 BMW + MINI)
    "F39": "F056", "F45": "F056", "F46": "F056", "F47": "F056", "F48": "F056", "F49": "F056", "F52": "F056",
    "F54": "F056", "F55": "F056", "F56": "F056", "F57": "F056", "F60": "F056",
    # S15A / S15C (SP15 G-series + RR)
    "F90": "S15A", "F97": "S15A", "F98": "S15A", "G01": "S15A", "G02": "S15A",
    "G11": "S15A", "G12": "S15A", "G13": "S15A", "G30": "S15A", "G31": "S15A", "G32": "S15A",
    "RR11": "S15A", "RR12": "S15A", "RR31": "S15A",
    "G08": "S15C", "G38": "S15C",
    # S18A (SP18 G-series + F40/F44 + M3/M4/M8/X5M)
    "F40": "S18A", "F42": "S18A", "F44": "S18A", "F91": "S18A", "F92": "S18A", "F93": "S18A",
    "F95": "S18A", "F96": "S18A", "G05": "S18A", "G06": "S18A", "G07": "S18A", "G09": "S18A",
    "G14": "S18A", "G15": "S18A", "G16": "S18A", "G18": "S18A", "G20": "S18A", "G21": "S18A",
    "G22": "S18A", "G23": "S18A", "G24": "S18A", "G26": "S18A", "G28": "S18A", "G29": "S18A",
    "G42": "S18A", "G80": "S18A", "G81": "S18A", "G82": "S18A", "G83": "S18A", "G87": "S18A",
    # G045 / G065 / G070 (SP21/SP25)
    "G45": "G045", "G46": "G045", "G48": "G045",
    "G65": "G065", "G66": "G065", "G67": "G065", "G69": "G065", "G78": "G065", "G95": "G065", "G96": "G065",
    "G50": "G070", "G51": "G070", "G58": "G070", "G60": "G070", "G61": "G070", "G68": "G070",
    "G70": "G070", "G71": "G070", "G72": "G070", "G73": "G070", "G84": "G070", "G88": "G070",
    "G90": "G070", "G99": "G070",
    # U006 (FAAR-WE / SP21)
    "F65": "U006", "F66": "U006", "F67": "U006", "F70": "U006", "F74": "U006", "F78": "U006",
    "U06": "U006", "U10": "U006", "U11": "U006", "U12": "U006", "U25": "U006", "U28": "U006",
    # BMW i / MINI EV / Rolls-Royce SP21 / Neue Klasse
    "I01": "I001", "I12": "I001", "I15": "I001",
    "I20": "I020",
    "J01": "J001", "J03": "J001", "J05": "J001",
    "RR21": "RR21", "RR22": "RR21", "RR25": "RR21", "RX01": "RR21",
    "RR40": "RR45", "RR45": "RR45",
    "NA0": "NA00", "NA1": "NA00", "NB0": "NA00", "NB5": "NA00", "ZA0": "NA00", "ZA1": "NA00",
    "NA2": "NA05", "NA3": "NA05", "NA5": "NA05", "NA7": "NA05", "ZA2": "NA05", "ZA3": "NA05", "ZA5": "NA05", "ZA7": "NA05",
    "NA8": "NA06",
    # BMW Motorrad (verified against PSdZData mapping/brref.xml)
    "AK01": "K024",
    "K01": "K001", "K10": "K001", "K18": "K001", "K19": "K001", "K21": "K001", "K22": "K001", "K23": "K001",
    "K32": "K001", "K33": "K001", "K34": "K001", "K35": "K001", "K45": "K001",
    "K46": "K001", "K47": "K001", "K48": "K001", "K49": "K001", "K50": "K001", "K51": "K001",
    "K52": "K001", "K53": "K001", "K54": "K001", "K61": "K001", "K63": "K001", "K66": "K001",
    "K67": "K001", "K69": "K001", "K80": "K001", "K81": "K001", "K82": "K001", "K83": "K001", "K84": "K001",
    "KM03": "K001", "KM09": "K001",
    "K07": "KE01", "K17": "KE01", "KE01": "XE01",
    "K02": "KS01", "K03": "KS01", "K08": "KS01", "K09": "KS01", "K60": "KS01",
    "K06": "XS01", "KD01": "XS01", "KD02": "XS01", "KD03": "XS01", "KD4": "XS01", "KD5": "XS01", "KD6": "XS01",
    "KA01": "X001", "KA02": "X001", "KA03": "X001", "KA04": "X001", "KA05": "X001",
    "KB01": "X001", "KB02": "X001", "KB03": "X001", "KB04": "X001", "KH01": "X001",
    "KM1": "X001", "KM4": "X001", "KM5": "X001", "KM8": "X001",
    "KR01": "X001", "KR02": "X001", "KR03": "X001", "KR4": "X001", "KS01": "X001", "KS02": "X001",
    # Legacy E-series & R-series (EDIABAS/ISTA only — not E-Sys PSdZ)
    "E46": "E046", "E60": "E060", "E61": "E060", "E63": "E060", "E64": "E060",
    "E65": "E065", "E66": "E065", "E67": "E065", "E68": "E065",
    "E70": "E070", "E71": "E070", "E72": "E070",
    "E83": "E083", "E85": "E085", "E86": "E085",
    "E81": "E89X", "E82": "E89X", "E84": "E89X", "E87": "E89X", "E88": "E89X",
    "E89": "E89X", "E90": "E89X", "E91": "E89X", "E92": "E89X", "E93": "E89X",
    "R55": "R056", "R56": "R056", "R57": "R056", "R58": "R056", "R59": "R056", "R60": "R056", "R61": "R056",
    "RR01": "RR01", "RR02": "RR01", "RR03": "RR01",
}

KNOWN_MAINSERIES: set[str] = {
    "F001", "F010", "F020", "F025", "F056", "G045", "G065", "G070",
    "I001", "I020", "J001", "K001", "K024", "KE01", "KS01", "NA00", "NA05", "NA06",
    "RR21", "RR45", "S15A", "S15C", "S18A", "U006", "X001", "XE01", "XS01",
}


def normalize_chassis_code(raw: str, *, preserve_mainseries: bool = False) -> str:
    """Normalizes BMW/MINI/RR/Motorrad chassis codes (e.g. 'F048' -> 'F48', 'RR1' -> 'RR01', preserving 'F001'/'S18A')."""
    s = (raw or "").strip().upper()
    if not s:
        return ""
    m4 = re.fullmatch(r"([EFGIJKRU])0(\d{2})", s)
    if m4:
        if preserve_mainseries and s in KNOWN_MAINSERIES:
            return s
        return f"{m4.group(1)}{m4.group(2)}"
    m_rr = re.fullmatch(r"RR([1-9])", s)
    if m_rr:
        return f"RR0{m_rr.group(1)}"
    return s


def resolve_bmw_platform(series_or_verbund: str, *, prefer_chassis: bool = False) -> dict[str, Any]:
    """Resolves any BMW/MINI/Rolls-Royce/Motorrad chassis or Baureihenverbund to architecture & E-Sys/EDIABAS routing."""
    raw = (series_or_verbund or "").strip().upper()
    if not raw:
        return {"series": "", "mainseries": "", "architecture": "UNKNOWN", "functional_prg": "f01", "supports_esys": False}
    short = normalize_chassis_code(raw, preserve_mainseries=True)

    chassis_verbund = BMW_SERIES_TO_VERBUND.get(short, BMW_SERIES_TO_VERBUND.get(raw, ""))
    ambiguous_chassis_verbund = bool(raw in KNOWN_MAINSERIES and chassis_verbund and chassis_verbund != raw)
    if prefer_chassis and chassis_verbund:
        verbund = chassis_verbund
    else:
        verbund = raw if raw in KNOWN_MAINSERIES else chassis_verbund
    is_known_r_mini = verbund == "R056" or bool(re.fullmatch(r"R5[02356789]|R6[01]", short))
    is_eseries = (
        (bool(re.fullmatch(r"E\d{2}[A-Z]?", short)) and verbund not in KNOWN_MAINSERIES)
        or is_known_r_mini
        or verbund == "RR01"
        or short in ("RR01", "RR02", "RR03")
    )
    is_motorrad = verbund in ("K001", "K024", "KE01", "KS01", "X001", "XE01", "XS01") or bool(re.fullmatch(r"K[A-Z0-9]{2,3}", short))
    if is_eseries:
        # Note: pre-CAS DS2 E-series (E36/E38/E39/E46/E52/E53/E83/E85/E86) and 1st-gen DS2 MINI (R50/R52/R53)
        # have no CAS and cannot use d_exx.grp/r56.prg functional broadcast; leave functional_prg="" so scans use direct ECU groups.
        func_prg = (
            "rr1" if (verbund == "RR01" or short in ("RR01", "RR02", "RR03"))
            else ("" if short in ("E36", "E38", "E39", "E46", "E52", "E53", "E83", "E85", "E86", "R50", "R52", "R53")
            else ("e89x" if verbund == "E89X"
            else ("e60" if verbund == "E060"
            else ("e70" if verbund == "E070"
            else ("e65" if verbund == "E065"
            else ("r56" if is_known_r_mini else "e89x"))))))
        )
        return {
            "series": short,
            "mainseries": verbund or short,
            "architecture": "BN2000_E_SERIES",
            "functional_prg": func_prg,
            "supports_esys": False,
        }
    if is_motorrad:
        moto_prg = (
            "x_x001" if verbund == "X001"
            else ("x_ks01" if verbund in ("KS01", "XS01")
            else ("mrk24" if verbund == "K024" else "x_k001"))
        )
        has_psdz_verbund = verbund in KNOWN_MAINSERIES
        out_m: dict[str, Any] = {
            "series": short,
            "mainseries": verbund if has_psdz_verbund else "",
            "architecture": "MOTORRAD",
            "functional_prg": moto_prg,
            "supports_esys": has_psdz_verbund,
        }
        if ambiguous_chassis_verbund:
            out_m["ambiguous_chassis_verbund"] = True
            out_m["chassis_mainseries"] = chassis_verbund
            out_m["project_mainseries"] = raw
        return out_m
    if not verbund:
        return {
            "series": short,
            "mainseries": "",
            "architecture": "UNKNOWN",
            "functional_prg": "f01",
            "supports_esys": False,
        }
    arch = (
        "BN2020_SP21_SP25"
        if verbund in ("G045", "G065", "G070", "U006", "I020", "J001", "RR21", "RR45", "NA00", "NA05", "NA06")
        else "BN2020_F_G_I"
    )
    return {
        "series": short,
        "mainseries": verbund,
        "architecture": arch,
        "functional_prg": "f01",
        "supports_esys": True,
    }


UNIVERSAL_ECU_ADDR_MAP: list[dict[str, Any]] = [
    {"diag_hex": "0x01", "name": "ACSM", "grp": "g_airbag", "role": "Crash Safety / Airbag Module", "protected": False},
    {"diag_hex": "0x06", "name": "TRSVC / ICAM", "grp": "g_trsvc", "role": "Surround / Rear View Camera", "protected": False},
    {"diag_hex": "0x07", "name": "SME", "grp": "g_sme", "role": "High-Voltage Battery Management (PHEV/BEV)", "protected": False},
    {"diag_hex": "0x0D", "name": "HKFM", "grp": "g_hkfm", "role": "Power Tailgate Module", "protected": False},
    {"diag_hex": "0x10", "name": "ZGW / BDC_GW / BCP", "grp": "g_zgw", "role": "Central Gateway / SP21 Basic Central Platform", "protected": False},
    {"diag_hex": "0x12", "name": "DME / DDE", "grp": "g_motor", "role": "Engine Control Unit Bank 1 [PROTECTED BY DEFAULT]", "protected": True},
    {"diag_hex": "0x13", "name": "DME2 / DDE2", "grp": "g_motor2", "role": "Engine Control Unit Bank 2 (V8/V12) [PROTECTED BY DEFAULT]", "protected": True},
    {"diag_hex": "0x15", "name": "KLE", "grp": "g_kle", "role": "Convenience Charging Electronics (PHEV/BEV)", "protected": False},
    {"diag_hex": "0x18", "name": "EGS / DKG", "grp": "g_egs", "role": "Automatic / DCT Transmission Control", "protected": False},
    {"diag_hex": "0x19", "name": "LMV / VTG", "grp": "g_lmv", "role": "xDrive Transfer Case / Haldex AWD", "protected": False},
    {"diag_hex": "0x1A", "name": "EME", "grp": "g_eme", "role": "Electrical Machine Electronics (PHEV/BEV)", "protected": False},
    {"diag_hex": "0x22", "name": "SAS", "grp": "g_sas", "role": "Optional Equipment / Driver Assistance System", "protected": False},
    {"diag_hex": "0x29", "name": "DSC", "grp": "g_dsc", "role": "Dynamic Stability Control & EPB/EMF", "protected": False},
    {"diag_hex": "0x2C", "name": "PMA", "grp": "g_pma", "role": "Parking Maneuvering Assistant", "protected": False},
    {"diag_hex": "0x30", "name": "EPS", "grp": "g_eps", "role": "Electric Power Steering", "protected": False},
    {"diag_hex": "0x3A", "name": "CCU / EME2", "grp": "g_ccu", "role": "Combined Charging Unit / Secondary EME (PHEV/BEV)", "protected": False},
    {"diag_hex": "0x40", "name": "CAS / FEM / BDC", "grp": "g_cas", "role": "Body Domain Controller / Car Access System", "protected": False},
    {"diag_hex": "0x43", "name": "FLEL / FLM_L", "grp": "g_lhm_l", "role": "Left LED/Laser Headlight Driver", "protected": False},
    {"diag_hex": "0x44", "name": "FLER / FLM_R", "grp": "g_lhm_r", "role": "Right LED/Laser Headlight Driver", "protected": False},
    {"diag_hex": "0x56", "name": "FZD", "grp": "g_fzd", "role": "Roof Function Center / Sunroof / Alarm", "protected": False},
    {"diag_hex": "0x5D", "name": "KAFAS", "grp": "g_kafas", "role": "Camera-Based Driver Assistance", "protected": False},
    {"diag_hex": "0x60", "name": "KOMBI / DKOMBI", "grp": "g_kombi", "role": "Instrument Cluster & CBS Master", "protected": False},
    {"diag_hex": "0x61", "name": "TCB / ATM", "grp": "g_ecall", "role": "Telematics / ConnectedDrive / eCall", "protected": False},
    {"diag_hex": "0x63", "name": "HU / NBT / MGU / IDC", "grp": "g_mmi", "role": "Head Unit / iDrive / Infotainment", "protected": False},
    {"diag_hex": "0x64", "name": "PDC", "grp": "g_pdc", "role": "Park Distance Control", "protected": False},
    {"diag_hex": "0x6D", "name": "SMFA / FAS", "grp": "g_fas", "role": "Driver Seat Memory Module", "protected": False},
    {"diag_hex": "0x72", "name": "FRM / REM", "grp": "g_frm", "role": "Footwell / Rear Electronics Module", "protected": False},
    {"diag_hex": "0x78", "name": "IHKA", "grp": "g_klima", "role": "Automatic Climate Control", "protected": False},
]

# Universal verified EDIABAS .grp scan lists by vehicle architecture (all verified on disk in D:\BMW\ISPI\TRIC\ISTA\Ecu & t_grtb.prg)
UNIVERSAL_SCAN_GROUPS: dict[str, list[str]] = {
    "BN2020": [
        "g_cas", "g_zgw", "g_motor", "g_motor2", "g_eme", "g_eme2", "g_sme", "g_ccu", "g_kle",
        "g_egs", "g_lmv", "g_dsc", "g_eps", "g_kombi", "g_mmi", "g_klima", "g_airbag",
        "g_lhm_l", "g_lhm_r", "g_frm", "g_hkfm", "g_pma", "g_pdc", "g_fzd", "g_kafas", "g_ecall",
        "g_fas", "g_trsvc", "g_icmql", "g_sas",
    ],
    "BN2000_E_SERIES": [
        "d_zgm", "d_cas", "d_motor", "d_motor2", "d_egs", "d_dsc", "d_kombi",
        "d_klima", "d_mmi", "d_pdc",
    ],
    "MOTORRAD": [
        "g_mrzgw", "g_mrmot", "g_mrkomb", "g_mrabs", "g_mrbco", "g_mrbca",
        "g_mresa", "g_mrdwa", "g_mrrdc", "g_mrsaf", "g_mrslz", "g_mrsme", "g_mrobc", "g_mrtpm",
    ],
}

# =============================================================================
# Verified BMW F48 / UKL2 (F056 mainseries) ECU Address, ODX, Group & SGBD Map
# Verified against C:\Data\psdzdata\mainseries\F056\...\F056.odx-v and D:\BMW\ISPI\TRIC\ISTA\Ecu\t_grtb.prg
# =============================================================================

# `cafd_ids` come from BMW's KIS database for F056 (kiswb/F056 1.22.200, CAFMAPPING per diagnostic address), all F48 engines/variants.
F48_ECU_MAP: list[dict[str, Any]] = [
    {"diag_hex": "0x01", "name": "ACSM2", "grp": "g_airbag", "prg": "acsm4i", "cafd_ids": ["000011AB", "000011AC", "000011AD"], "role": "Airbag / Crash Safety Module", "protected": False},
    {"diag_hex": "0x06", "name": "ICAM2", "grp": "g_trsvc", "prg": "icam2", "cafd_ids": ["00001D75"], "role": "Rear View Camera", "protected": False},
    {"diag_hex": "0x0D", "name": "HKFM", "grp": "g_hkfm", "prg": "hkfm11", "cafd_ids": ["000007C8", "00002098", "00005710"], "role": "Power Tailgate Module", "protected": False},
    {"diag_hex": "0x12", "name": "DME_BAC2 (MEVD17.2.3 / B48)", "grp": "g_motor", "prg": "dme_bx8", "cafd_ids": ["00000B0A", "00002742", "000001A7", "000029B7"], "role": "Engine Control Unit [PROTECTED BY DEFAULT]", "protected": True},
    {"diag_hex": "0x18", "name": "EGS (Aisin GA8F22AW)", "grp": "g_egs", "prg": "gsaw01", "cafd_ids": ["0000114B", "000031C9", "000030F5"], "role": "8-Speed Automatic Transmission", "protected": False},
    {"diag_hex": "0x19", "name": "LMV (Haldex Gen 5)", "grp": "g_lmv", "prg": "lmv_f45", "cafd_ids": ["00002ACA"], "role": "xDrive Hang-On Clutch / AWD", "protected": False},
    {"diag_hex": "0x29", "name": "DSC2 (MK100 + EMF)", "grp": "g_dsc", "prg": "dsc_i1", "cafd_ids": ["0000121C", "0000297A"], "role": "Dynamic Stability Control & Electric Parking Brake", "protected": False},
    {"diag_hex": "0x2C", "name": "PMA2", "grp": "g_pma", "prg": "pma_15", "cafd_ids": ["00001AB7", "0000146B"], "role": "Parking Maneuvering Assistant / PDC", "protected": False},
    {"diag_hex": "0x30", "name": "EPS", "grp": "g_eps", "prg": "eps_i1", "cafd_ids": ["0000123C"], "role": "Electric Power Steering", "protected": False},
    {"diag_hex": "0x40", "name": "BDC_BODY", "grp": "g_cas", "prg": "bdc", "cafd_ids": ["000017BE"], "role": "Body Domain Controller (Gateway, Lighting, Locks, Comfort)", "protected": False},
    {"diag_hex": "0x43", "name": "FLEL", "grp": "g_lhm_l", "prg": "fle_l", "cafd_ids": ["0000180B", "000024C3"], "role": "Left Full-LED Headlight Driver (SA 5A4)", "protected": False},
    {"diag_hex": "0x44", "name": "FLER", "grp": "g_lhm_r", "prg": "fle_r", "cafd_ids": ["0000180B", "000024C3"], "role": "Right Full-LED Headlight Driver (SA 5A4)", "protected": False},
    {"diag_hex": "0x56", "name": "FZD", "grp": "g_fzd", "prg": "fzd_f15", "cafd_ids": ["00001412", "00001413"], "role": "Roof Function Center / Sunroof / Alarm", "protected": False},
    {"diag_hex": "0x5D", "name": "KAFAS2", "grp": "g_kafas", "prg": "kafas20", "cafd_ids": ["00001148"], "role": "Camera-Based Driver Assistance", "protected": False},
    {"diag_hex": "0x60", "name": "BKOMBI / KOMBI", "grp": "g_kombi", "prg": "komb25", "cafd_ids": ["000009C8", "00000760", "00003C3B"], "role": "Instrument Cluster & CBS Master", "protected": False},
    {"diag_hex": "0x61", "name": "TCB / ATM", "grp": "g_ecall", "prg": "tcb1", "cafd_ids": ["00001F61", "00000DDC", "0000184A", "00004579"], "role": "Telematics / ConnectedDrive / eCall", "protected": False},
    {"diag_hex": "0x63", "name": "HU_ENTRYNAV / EVO", "grp": "g_mmi", "prg": "entrynav", "cafd_ids": ["00000DED", "00001EF6", "000014CA"], "role": "Head Unit / iDrive / Navigation", "protected": False},
    {"diag_hex": "0x6D", "name": "SM2 / FAS", "grp": "g_fas", "prg": "fas_01", "cafd_ids": ["000000B5"], "role": "Driver Seat Memory Module", "protected": False},
    {"diag_hex": "0x78", "name": "IHKA3", "grp": "g_klima", "prg": "ihx_i1", "cafd_ids": ["000016EE"], "role": "Automatic Climate Control", "protected": False},
]

F48_UKL2_GROUPS = [
    "g_cas", "g_motor", "g_egs", "g_dsc", "g_eps", "g_kombi",
    "g_lhm_l", "g_lhm_r", "g_klima", "g_mmi", "g_hkfm", "g_lmv", "g_airbag",
]

F48_UKL2_PRGS = [
    "bdc", "dme_bx8", "gsaw01", "dsc_i1", "eps_i1", "komb25",
    "fle_l", "fle_r", "ihx_i1", "entrynav", "hkfm11", "lmv_f45", "acsm4i",
]

# =============================================================================
# Verified F48 / UKL2 EDIABAS Service & Diagnostic Procedures (43 entries)
# Every job, SG_FUNKTIONEN ARG, and ARG_0x* parameter table verified in D:\BMW\ISPI\TRIC\ISTA\Ecu\*.prg
# =============================================================================

F48_SERVICE_PROCEDURES: dict[str, dict[str, Any]] = {
    # --- Battery & Energy Management ---
    "battery_register": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STEUERN_BATTERIETAUSCH_REGISTRIEREN", "args": "",
        "mutating": True, "safe_dme_maintenance": True,
        "description": "Register new 12V battery replacement in DME/IBS (safe DME maintenance)",
    },
    "battery_ibs_status": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STATUS_MESSWERTE_IBS", "args": "",
        "mutating": False,
        "description": "Read IBS battery voltage, current, SoC, SoH, and temperature",
    },
    "battery_recharge_info": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_INFO", "args": "",
        "mutating": False,
        "description": "Read DME/IBS cyclic recharge statistics and battery charge balance",
    },
    "battery_recharge_histogram": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_HISTOGRAMM", "args": "",
        "mutating": False,
        "description": "Read IBS battery SoC/voltage/temperature aging histogram (0x409E)",
    },
    "bdc_battery_predamage_history": {
        "sgbd": "bdc", "fallback_grp": "g_cas", "job": "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE", "args": "",
        "mutating": False,
        "description": "Read BDC battery deep-discharge / pre-damage event history",
    },
    "bdc_energy_mode_read": {
        "sgbd": "bdc", "fallback_grp": "g_cas", "job": "STATUS_ENERGIESPARMODE", "args": "",
        "mutating": False,
        "description": "Read BDC energy-saving mode (0=Normal, 1=Production, 2=Transport, 3=Flash)",
    },
    "bdc_energy_mode_normal": {
        "sgbd": "bdc", "fallback_grp": "g_cas", "job": "ENERGIESPARMODE", "args": "0x00",
        "mutating": True,
        "description": "Set BDC energy-saving mode back to Normal (0x00, exit Transport mode)",
    },
    "bdc_energy_mode_transport": {
        "sgbd": "bdc", "fallback_grp": "g_cas", "job": "ENERGIESPARMODE", "args": "0x02",
        "mutating": True,
        "description": "Set BDC energy-saving mode to Transport mode (0x02)",
    },
    # --- CBS Service Intervals (komb25.prg: 31=increment service counter +1, 15/63/0x8000/255=no-change switches) ---
    "cbs_info_kombi": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_INFO", "args": "",
        "mutating": False,
        "description": "Read Condition Based Service (CBS) summary from KOMBI",
    },
    "cbs_data_kombi": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_DATEN_LESEN", "args": "",
        "mutating": False,
        "description": "Read detailed Condition Based Service (CBS) counters from KOMBI",
    },
    "cbs_brake_details": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STATUS_LESEN", "args": "ARG;CBS_BREMSE_DETAILS",
        "mutating": False,
        "description": "Read DSC front/rear brake pad wear & CBS remaining distance details (0xD272)",
    },
    "cbs_reset_oil": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_RESET", "args": "Oel;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Reset Engine Oil CBS service interval in KOMBI (100%, service counter +1, preserves factory date/interval)",
    },
    "cbs_reset_brake_fluid": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_RESET", "args": "Brfl;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Reset Brake Fluid CBS service interval in KOMBI (100%, service counter +1)",
    },
    "cbs_reset_front_brakes": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_RESET", "args": "Br_v;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Reset Front Brake Pads CBS service interval in KOMBI (100%, service counter +1)",
    },
    "cbs_reset_rear_brakes": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_RESET", "args": "Br_h;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Reset Rear Brake Pads CBS service interval in KOMBI (100%, service counter +1)",
    },
    "cbs_reset_vehicle_check": {
        "sgbd": "komb25", "fallback_grp": "g_kombi", "job": "CBS_RESET", "args": "Sic;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Reset Vehicle Check (Fahrzeug-Check) CBS service interval in KOMBI (100%, service counter +1)",
    },
    # --- Rear Brake EMF / EPB Workshop Mode & DSC ---
    "emf_service_mode_open": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;EMF_VERFAHREN;STR;2",
        "mutating": True,
        "description": "Move rear EPB/EMF calipers to Montage/assembly open position for pad replacement (0xA803)",
    },
    "emf_service_mode_close": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;EMF_VERFAHREN;STR;3",
        "mutating": True,
        "description": "Close/seat rear EPB/EMF calipers (Anlegen) after brake pad replacement (0xA803)",
    },
    "emf_workshop_lock_on": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN", "args": "ARG;EMF_MONTAGE_MODE;1",
        "mutating": True,
        "description": "Enable EPB/EMF workshop lockout mode (0xD80F = 1)",
    },
    "emf_workshop_lock_off": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN", "args": "ARG;EMF_MONTAGE_MODE;0",
        "mutating": True,
        "description": "Disable EPB/EMF workshop lockout mode (0xD80F = 0)",
    },
    "dsc_brake_bleed": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN_HYDRO_SPUELEN", "args": "",
        "mutating": True,
        "description": "Activate DSC MK100 hydraulic brake bleed routine",
    },
    "dsc_bleed_routine": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;DSC_ENTLUEFTUNG;STR;0x07;1",
        "mutating": True,
        "description": "Run DSC hydraulic bleeding routine (0xA061; PHASE=0x07 VORBEREITUNG, WIEDERHOLUNG=1; phases: 0x01=VL,0x02=VR,0x03=HL,0x04=HR,0x05=KREIS1,0x06=KREIS2,0x07=VORB,0x08=NACHB)",
    },
    "dsc_sensor_calibration": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;STEUERN_AX_AY_ABGLEICH;STR",
        "mutating": True,
        "description": "Calibrate DSC longitudinal/lateral acceleration sensors (0xA052)",
    },
    "dsc_pressure_sensor_calibration": {
        "sgbd": "dsc_i1", "fallback_grp": "g_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;DSC_DRUCKSENSOREN_KALIBRIERUNG;STR",
        "mutating": True,
        "description": "Calibrate DSC brake pressure sensors (0xA070)",
    },
    # --- Aisin GA8F22AW Transmission ---
    "aisin_oil_temp": {
        "sgbd": "gsaw01", "fallback_grp": "g_egs", "job": "STATUS_LESEN", "args": "ARG;STATUS_OIL_TEMPERATURE_LESEN",
        "mutating": False,
        "description": "Read Aisin GA8F22AW transmission ATF temperature (ID 0x4092; check window 35-45 C)",
    },
    "aisin_reset_adaptations": {
        "sgbd": "gsaw01", "fallback_grp": "g_egs", "job": "STEUERN_ROUTINE", "args": "ARG;ADAPTIONSWERTE_ZURUECKSETZEN;STR",
        "mutating": True,
        "description": "Reset Aisin GA8F22AW transmission adaptation values after ATF service (ID 0xAE31)",
    },
    # --- Haldex Gen 5 / xDrive Hang-On Clutch (LMV) ---
    "haldex_calibration": {
        "sgbd": "lmv_f45", "fallback_grp": "g_lmv", "job": "STEUERN_ROUTINE", "args": "ARG;CALIBRATION;STR",
        "mutating": True,
        "description": "Run Haldex Gen 5 xDrive hang-on clutch & pump calibration (0xF000)",
    },
    "haldex_deairing": {
        "sgbd": "lmv_f45", "fallback_grp": "g_lmv", "job": "STEUERN_ROUTINE", "args": "ARG;DEAIRING;STR",
        "mutating": True,
        "description": "Run Haldex Gen 5 hydraulic bleed / deairing routine after AWD fluid change (0xF001)",
    },
    "haldex_deairing_and_reset": {
        "sgbd": "lmv_f45", "fallback_grp": "g_lmv", "job": "STEUERN_ROUTINE", "args": "ARG;DEAIRING_AND_ERASE_CALIBRATION;STR",
        "mutating": True,
        "description": "Run Haldex Gen 5 bleed + erase/reset calibration after pump/clutch service (0xF002)",
    },
    # --- B48 Engine Service & Diagnostics (DME 0x12 Protected!) ---
    "b48_injector_ima_read": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "ABGLEICHWERTE_LESEN", "args": "",
        "mutating": False,
        "description": "Read B48 fuel injector IMA adjustment codes (0x22 5F90; optional comparison COD string via ediabas_run_job if needed)",
    },
    "b48_throttle_adaptation": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "ADAP_SELEKTIV_LOESCHEN", "args": "0x20;0x00;0x00",
        "mutating": True,
        "description": "Reset B48 DME throttle body adaptation (B_lrndia) [requires allow_dme_flash=True]",
    },
    "b48_mixture_adaptation": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "ADAP_SELEKTIV_LOESCHEN", "args": "0x40;0x00;0x00",
        "mutating": True,
        "description": "Reset B48 DME fuel/mixture adaptations (B_clradlr) [requires allow_dme_flash=True]",
    },
    "b48_vvt_limit_learn": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STEUERN_ROUTINE", "args": "ARG;SYSTEMCHECK_VVT_ANSCHLAG;STR",
        "mutating": True,
        "description": "Run B48 Valvetronic end-stop limit position learn routine (0xF027) [requires allow_dme_flash=True]",
    },
    "b48_vanos_flush": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STEUERN_ROUTINE",
        "args": "ARG;VANOSSPUELEN;STR;1;10;2.0;1000;1200;0;5.0;5.6;-5.6;-5.6;5.6",
        "mutating": True, "allow_engine_running": True, "rpm_window": [1000, 1200],
        "description": "Run B48 VANOS solenoid oil flush/purge routine (0xF042, all 11 ARG_0xF042_R factory defaults; engine idling 1000-1200 RPM) [requires allow_dme_flash=True]",
    },
    "b48_oil_level_measurement": {
        "sgbd": "dme_bx8", "fallback_grp": "g_motor", "job": "STEUERN_ROUTINE", "args": "ARG;SYSTEMCHECK_ON_QNTMSSNG;STR",
        "mutating": True, "safe_dme_maintenance": True, "allow_engine_running": True, "rpm_window": [500, 1300],
        "description": "Trigger B48 detailed electronic engine oil level measurement (0xF0EC; safe DME diagnostic routine, engine warm/idle)",
    },
    # --- Lighting, Steering, HVAC & Body ---
    "fle_left_init": {
        "sgbd": "fle_l", "fallback_grp": "g_lhm_l", "job": "STEUERN_ROUTINE", "args": "ARG;LWR_REFERENZLAUF;STR",
        "mutating": True,
        "description": "Run left LED headlight (FLEL 0x43) LWR reference & teach-in routine (0xA541)",
    },
    "fle_right_init": {
        "sgbd": "fle_r", "fallback_grp": "g_lhm_r", "job": "STEUERN_ROUTINE", "args": "ARG;LWR_REFERENZLAUF;STR",
        "mutating": True,
        "description": "Run right LED headlight (FLER 0x44) LWR reference & teach-in routine (0xA541)",
    },
    "fle_lwr_status": {
        "sgbd": "fle_l", "fallback_grp": "g_lhm_l", "job": "STATUS_LESEN", "args": "ARG;POSITION_LEUCHTWEITENREGULIERUNG",
        "mutating": False,
        "description": "Read FLE LED headlight range control (LWR) stepper position",
    },
    "eps_init": {
        "sgbd": "eps_i1", "fallback_grp": "g_eps", "job": "STEUERN_ROUTINE", "args": "ARG;EPS_INITIALISIERUNG_SERVICE;STR",
        "mutating": True,
        "description": "Run EPS steering angle / end-stop initialization routine (0xAB6C)",
    },
    "ihka_flap_addressing": {
        "sgbd": "ihx_i1", "fallback_grp": "g_klima", "job": "STEUERN_IO", "args": "ARG;STEUERN_AUTOADR_KLAPPENMOTOREN;STA",
        "mutating": True,
        "description": "Run IHKA HVAC stepper flap auto-addressing & teach-in (0xD981)",
    },
    "bdc_reset_light_overvoltage": {
        "sgbd": "bdc", "fallback_grp": "g_cas", "job": "STEUERN_RESET_LICHT_UEBERSPANNUNGSCOUNTER", "args": "",
        "mutating": True,
        "description": "Reset BDC lighting overvoltage protection counter",
    },
    "bdc_ecu_reset": {
        "sgbd": "bdc", "fallback_grp": "g_cas", "job": "STEUERGERAETE_RESET", "args": "",
        "mutating": True,
        "description": "Perform UDS hard ECU reset ($11 $01) on BDC_BODY",
    },
    "hu_ecu_reset": {
        "sgbd": "entrynav", "fallback_grp": "g_mmi", "job": "STEUERGERAETE_RESET", "args": "",
        "mutating": True,
        "description": "Perform UDS hard ECU reset ($11 $01) on HU_ENTRYNAV head unit",
    },
}

# =============================================================================
# Multi-ECU Live Telemetry Presets (100% Read-Only, 45/45 Verified against F48 .prg files)
# =============================================================================

F48_TELEMETRY_PRESETS: dict[str, dict[str, Any]] = {
    "b48_health": {
        "description": "B48 engine core health: RPM, coolant/oil temps, oil pressure/level, VVT, water pump, misfire & knock",
        "items": [
            {"label": "rpm", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "coolant_temp", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;ITKUM"},
            {"label": "radiator_outlet_temp", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;ITKUA"},
            {"label": "oil_temp", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;ITOEL"},
            {"label": "oil_pressure", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;STAT_0X4436_WERT"},
            {"label": "oil_level_mm", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;STAT_0X4409_WERT"},
            {"label": "valvetronic", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;MESSWERTE_VVT"},
            {"label": "water_pump", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;MESSWERTE_EWAP"},
            {"label": "misfire_adapt", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;AUSSETZERERK_ADAP"},
            {"label": "superknock", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;SUPERKLOPFER"},
        ],
    },
    "b48_boost_fuel": {
        "description": "B48 turbo boost, wastegate, fuel rail pressure, MAF, wideband lambda & fuel trims",
        "items": [
            {"label": "rpm", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "boost_actual", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;IPLAD"},
            {"label": "boost_target", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;STAT_0X4AB0_WERT"},
            {"label": "boost_deviation", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;STAT_0X4536_WERT"},
            {"label": "wastegate_duty", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;STAT_0X4651_WERT"},
            {"label": "rail_pressure", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;STAT_0X58EF_WERT"},
            {"label": "maf", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;IMLUF"},
            {"label": "mixture_adapt", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;ADAPTION_GEMISCH"},
            {"label": "mult_fuel_trim", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;IMUL1"},
            {"label": "lambda_target", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;SINT1"},
            {"label": "wideband_o2", "sgbd": "dme_bx8", "job": "STATUS_LESEN", "args": "ARG;IUSO1"},
        ],
    },
    "aisin_trans": {
        "description": "Aisin GA8F22AW 8-speed transmission: ATF temp, gear, converter lockup, input/output RPM, solenoids",
        "items": [
            {"label": "atf_temp", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_OIL_TEMPERATURE_LESEN"},
            {"label": "current_gear", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;ISTGANG"},
            {"label": "shifter_pos", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;WAEHLHEBEL_STELLUNG"},
            {"label": "torque_converter", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;WANDLERKUPPLUNG"},
            {"label": "input_rpm", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_TM_INPUT_REVOLUTION_LESEN"},
            {"label": "output_rpm", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_TM_OUTPUT_REVOLUTION_LESEN"},
            {"label": "slt_solenoid_ma", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_LINER_SOLENOID_SLT_CURRENT"},
            {"label": "slu_solenoid_ma", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_LINER_SOLENOID_SLU_CURRENT"},
            {"label": "emergency_mode", "sgbd": "gsaw01", "job": "STATUS_LESEN", "args": "ARG;STATUS_EMERGENCY_MODE_LESEN"},
        ],
    },
    "battery_charging": {
        "description": "12V Battery, IBS SoC/SoH/temp, KL30 terminal voltage, energy mode & pre-damage history",
        "items": [
            {"label": "ibs_live", "sgbd": "dme_bx8", "job": "STATUS_MESSWERTE_IBS", "args": ""},
            {"label": "bdc_kl30_l1", "sgbd": "bdc", "job": "STATUS_LESEN", "args": "ARG;SPANNUNG_KLEMME_30L1"},
            {"label": "bdc_terminals", "sgbd": "bdc", "job": "STATUS_LESEN", "args": "ARG;SPANNUNG_KLEMMEN"},
            {"label": "bdc_energy_mode", "sgbd": "bdc", "job": "STATUS_ENERGIESPARMODE", "args": ""},
            {"label": "bdc_predamage_hist", "sgbd": "bdc", "job": "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE", "args": ""},
        ],
    },
    "chassis_dsc_haldex": {
        "description": "DSC MK100 wheel speeds, brake pressure, yaw rate, EPB actuators & Haldex Gen 5 pump/clutch telemetry",
        "items": [
            {"label": "wheel_speeds", "sgbd": "dsc_i1", "job": "STATUS_LESEN", "args": "ARG;GESCHWINDIGKEIT_RAD"},
            {"label": "brake_pressure", "sgbd": "dsc_i1", "job": "STATUS_LESEN", "args": "ARG;DSC_DRUCKSENSOREN"},
            {"label": "yaw_rate", "sgbd": "dsc_i1", "job": "STATUS_LESEN", "args": "ARG;STATUS_GIERRATE"},
            {"label": "epb_status", "sgbd": "dsc_i1", "job": "STATUS_LESEN", "args": "ARG;PBRK_FUNKTION"},
            {"label": "haldex_pump_current", "sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;PUMP_CURRENT"},
            {"label": "haldex_pressure", "sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;PUMP_PRESSURE_ESTIMATED"},
            {"label": "haldex_torque", "sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;MOMENT_ESTIMATED"},
            {"label": "haldex_clutch_stress", "sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;STRS_CLUTCH"},
            {"label": "haldex_cpu_temp", "sgbd": "lmv_f45", "job": "STATUS_LESEN", "args": "ARG;TEMP_CPU"},
        ],
    },
}

# =============================================================================
# Curated BMW F48 / UKL2 FDL Coding Presets
# Verified against real PSdZData 4.62.12 F056 CAFDs; validated live by patch_ncd before writing!
# =============================================================================

F48_CODING_PRESETS: dict[str, dict[str, Any]] = {
    "start_stop_memory": {
        "ecu": "BDC_BODY", "diag_hex": "0x40", "cafd_prefix": "000017BE", "requires_untrimmed_cafd": True,
        "description": "Remember last Auto Start-Stop (MSA) button state across ignition cycles",
        "patches": [{"function_name": "TCM_MSA_MEMORY", "option_name": "aktiv"}],
    },
    "start_stop_default_off": {
        "ecu": "BDC_BODY", "diag_hex": "0x40", "cafd_prefix": "000017BE", "requires_untrimmed_cafd": True,
        "description": "Default Auto Start-Stop (MSA) to OFF on every engine start",
        "patches": [{"function_name": "TCM_MSA_DEFAULT_OFF", "option_name": "aktiv"}],
    },
    "mirror_fold_on_lock": {
        "ecu": "BDC_BODY", "diag_hex": "0x40", "cafd_prefix": "000017BE", "requires_untrimmed_cafd": True,
        "description": "Auto-fold side mirrors on Comfort Access / key fob lock (with minimal 0s hold delay)",
        "patches": [
            {"function_name": "ASP_BEIKLAPPEN_BEI_KOMFORTSCHLIESSEN", "option_name": "aktiv"},
            {"function_name": "ASP_AUSKLAPPEN_NACH_KOMFORTSCHLIESSEN", "option_name": "aktiv"},
            {"function_name": "KOMFORT_SCHLIESSEN", "value_hex": "00"},
        ],
    },
    "window_continue_on_door_open": {
        "ecu": "BDC_BODY", "diag_hex": "0x40", "cafd_prefix": "000017BE", "requires_untrimmed_cafd": True,
        "description": "Prevent one-touch window roll-up from interrupting when front doors open",
        "patches": [{"function_name": "FH_TUERAUF_STOP_MAUT", "option_name": "nicht_aktiv"}],
    },
    "unlock_doors_on_engine_off": {
        "ecu": "BDC_BODY", "diag_hex": "0x40", "cafd_prefix": "000017BE", "requires_untrimmed_cafd": True,
        "description": "Automatically unlock doors when Start/Stop button turns ignition off",
        "patches": [{"function_name": "VAM_UNLOCK_KL15OFF_AFTER_PIA_AUTO_LOCK", "option_name": "aktiv"}],
    },
    "ambient_light_independent_dimming": {
        "ecu": "BDC_BODY", "diag_hex": "0x40", "cafd_prefix": "000017BE", "requires_untrimmed_cafd": True,
        "description": "Decouple ambient interior lighting brightness from instrument cluster dimmer",
        "patches": [{"function_name": "AMBIENTE_NACHFUEHRUNG", "option_name": "nicht_aktiv"}],
    },
    "digital_speed_kombi": {
        "ecu": "BKOMBI / KOMBI", "diag_hex": "0x60", "cafd_prefix": "000009C8", "requires_untrimmed_cafd": True,
        "description": "Enable true digital speedometer readout in the instrument cluster BC cycle",
        "patches": [{"function_name": "BC_DIGITAL_V", "option_name": "aktiv"}],
    },
    "tpms_temp_and_pressure": {
        "ecu": "HU_ENTRYNAV", "diag_hex": "0x63", "cafd_prefix": "00000DED", "requires_untrimmed_cafd": True,
        "description": "Display both tire temperature AND pressure in iDrive RDC/TPMS screen",
        "patches": [{"function_name": "RDC_SAFETY", "option_name": "aktiv"}],
    },
    "legal_disclaimers_off": {
        "ecu": "HU_ENTRYNAV", "diag_hex": "0x63", "cafd_prefix": "00000DED", "requires_untrimmed_cafd": True,
        "description": "Disable startup iDrive legal disclaimer and camera warning popups",
        "patches": [
            {"function_name": "LEGAL_DISCLAIMER_TIME", "option_name": "kein_ld"},
            {"function_name": "MACRO_CAM_LEGALDISCLAIMER", "option_name": "kein_ld"},
        ],
    },
    "acoustic_lock_confirm_menu": {
        "ecu": "HU_ENTRYNAV", "diag_hex": "0x63", "cafd_prefix": "00000DED", "requires_untrimmed_cafd": True,
        "description": "Show acoustic lock/unlock beep checkbox in iDrive Settings -> Doors/Key",
        "patches": [{"function_name": "ACOUSTICAL_LOCK_CONFIRM", "option_name": "aktiv"}],
    },
    "tailgate_close_key_and_button": {
        "ecu": "HKFM", "diag_hex": "0x0D", "cafd_prefix": "000007C8", "requires_untrimmed_cafd": True,
        "description": "Allow closing power tailgate with a single press on key fob AND driver door switch",
        "patches": [
            {"function_name": "SCH_FBD", "option_name": "aktiv"},
            {"function_name": "SCH_TOEHKI", "option_name": "aktiv"},
            {"function_name": "TASTER_FBD", "option_name": "aktiv"},
        ],
    },
    "ihka_ac_memory": {
        "ecu": "IHKA3", "diag_hex": "0x78", "cafd_prefix": "000016EE", "requires_untrimmed_cafd": True,
        "description": "Remember last A/C off state and recirculation settings across starts",
        "patches": [
            {"function_name": "MEMORY_OFF", "option_name": "aktiv"},
            {"function_name": "MEMORY_UMLUFT", "option_name": "aktiv"},
        ],
    },
}


def verify_preset_cafd_match(preset_key: str, preset_info: dict[str, Any], caf_id: str) -> str | None:
    """Enforces that a coding preset's canonical 8-hex `cafd_prefix` matches target `caf_id` (P1-07)."""
    from .cafd_norm import extract_cafd_id

    target_prefix = extract_cafd_id(caf_id)
    if not target_prefix:
        return (
            f"Cannot verify CAFD family for preset '{preset_key}': target caf_id '{caf_id}' "
            "does not contain a valid 8-character hex CAFD ID."
        )
    expected_prefix = extract_cafd_id(str(preset_info.get("cafd_prefix") or ""))
    if expected_prefix and target_prefix.upper() != expected_prefix.upper():
        return (
            f"Preset '{preset_key}' targets CAFD family {expected_prefix} ({preset_info.get('ecu', 'unknown ECU')}), "
            f"which does NOT match requested caf_id '{caf_id}' (family {target_prefix}). "
            "Refusing to apply preset to a different CAFD family."
        )
    return None

# =============================================================================
# Universal Multi-Series BMW EDIABAS Service Procedures & Telemetry Presets
# Uses official EDIABAS .grp group files so EDIABAS auto-selects the real ECU .prg
# across E-series, F-series, G-series, U-series, I-series, Diesel DDE, V8/V12 & EV/PHEV!
# =============================================================================

UNIVERSAL_SERVICE_PROCEDURES: dict[str, dict[str, Any]] = {
    "universal_battery_register": {
        "sgbd": "g_motor", "fallback_grp": "d_motor", "job": "STEUERN_BATTERIETAUSCH_REGISTRIEREN", "args": "",
        "mutating": True, "safe_dme_maintenance": True,
        "description": "Universal F/G/U/I/E-series 12V battery replacement registration in DME/DDE/IBS (auto-resolves real ECU via .grp)",
    },
    "universal_battery_ibs_status": {
        "sgbd": "g_motor", "fallback_grp": "d_motor", "job": "STATUS_MESSWERTE_IBS", "args": "",
        "mutating": False,
        "description": "Universal IBS battery voltage, current, SoC, SoH & temperature via g_motor/d_motor",
    },
    "universal_cbs_info": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_INFO", "args": "",
        "mutating": False,
        "description": "Universal Condition Based Service (CBS) summary across all F/G/U/I/E-series KOMBI clusters",
    },
    "universal_cbs_data": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_DATEN_LESEN", "args": "",
        "mutating": False,
        "description": "Universal detailed CBS interval counters across all BMW KOMBI clusters",
    },
    "universal_cbs_reset_oil": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_RESET", "args": "Oel;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Universal Engine Oil CBS reset via g_kombi (100%, service counter +1)",
    },
    "universal_cbs_reset_brake_fluid": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_RESET", "args": "Brfl;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Universal Brake Fluid CBS reset via g_kombi (100%, service counter +1)",
    },
    "universal_cbs_reset_front_brakes": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_RESET", "args": "Br_v;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Universal Front Brake Pads CBS reset via g_kombi (100%, service counter +1)",
    },
    "universal_cbs_reset_rear_brakes": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_RESET", "args": "Br_h;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Universal Rear Brake Pads CBS reset via g_kombi (100%, service counter +1)",
    },
    "universal_cbs_reset_vehicle_check": {
        "sgbd": "g_kombi", "fallback_grp": "d_kombi", "job": "CBS_RESET", "args": "Sic;100;31;15;63;0x8000;15;255;255;0",
        "mutating": True,
        "description": "Universal Vehicle Check CBS reset via g_kombi (100%, service counter +1)",
    },
    "universal_epb_service_open": {
        "sgbd": "g_dsc", "fallback_grp": "d_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;EMF_VERFAHREN;STR;2",
        "mutating": True,
        "description": "Universal F/G/U-series rear EPB/EMF brake caliper workshop open mode via g_dsc",
    },
    "universal_epb_service_close": {
        "sgbd": "g_dsc", "fallback_grp": "d_dsc", "job": "STEUERN_ROUTINE", "args": "ARG;EMF_VERFAHREN;STR;3",
        "mutating": True,
        "description": "Universal F/G/U-series rear EPB/EMF brake caliper workshop close/seat mode via g_dsc",
    },
    "universal_dsc_brake_bleed": {
        "sgbd": "g_dsc", "fallback_grp": "d_dsc", "job": "STEUERN_HYDRO_SPUELEN", "args": "",
        "mutating": True,
        "description": "Universal DSC hydraulic brake bleed activation via g_dsc",
    },
    "universal_gateway_ecu_reset": {
        "sgbd": "g_cas", "fallback_grp": "d_cas", "job": "STEUERGERAETE_RESET", "args": "",
        "mutating": True,
        "description": "Universal UDS hard reset ($11 $01) on CAS/FEM/BDC body gateway (0x40) via g_cas",
    },
    "universal_zgw_bcp_ecu_reset": {
        "sgbd": "g_zgw", "fallback_grp": "g_cas", "job": "STEUERGERAETE_RESET", "args": "",
        "mutating": True,
        "description": "Universal UDS hard reset ($11 $01) on ZGW / SP21-SP25 BCP central gateway (0x10) via g_zgw",
    },
    "universal_hu_ecu_reset": {
        "sgbd": "g_mmi", "fallback_grp": "d_mmi", "job": "STEUERGERAETE_RESET", "args": "",
        "mutating": True,
        "description": "Universal UDS hard reset ($11 $01) on Head Unit (CIC/NBT/EVO/MGU/IDC/ENTRYNAV) via g_mmi",
    },
    "universal_ev_hv_ident": {
        "sgbd": "g_sme", "fallback_grp": "g_eme", "job": "IDENT", "args": "",
        "mutating": False,
        "description": "Universal PHEV/BEV High-Voltage Battery (SME) & Electric Motor Electronics (EME) identification",
    },
    "universal_diesel_dpf_status": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "STATUS_REGENERATION_CSF", "args": "",
        "mutating": False,
        "description": "BMW B47/B57 Diesel (DDE) DPF regeneration status, soot/ash load & distance since last regen (verified in d70bx7a0.prg)",
    },
    "diesel_dpf_backpressure": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "STATUS_DIFFERENZDRUCK_CSF", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE DPF differential exhaust backpressure measurement (verified in d70bx7a0.prg)",
    },
    "diesel_dpf_exhaust_temp": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "STATUS_ABGASTEMPERATUR_CSF", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE exhaust gas temperatures upstream/downstream of DPF (verified in d70bx7a0.prg)",
    },
    "diesel_operating_hours": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "STATUS_BETRIEBSSTUNDENZAEHLER", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE engine operating hours counter — cross-check against KOMBI odometer for pre-purchase rollback detection",
    },
    "diesel_injector_status": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "STATUS_INJEKTORTAUSCH", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE piezo/solenoid injector IMA replacement & balance status (verified in d70bx7a0.prg)",
    },
    "diesel_glow_plug_status": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "STATUS_GLUEHSTEUERGERAET", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE glow plug controller & per-cylinder glow element diagnostics (verified in d70bx7a0.prg)",
    },
    "diesel_scr_stats": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "FASTA_SCR_STATISTIK_LESEN", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE SCR / AdBlue dosing & NOx catalyst efficiency statistics (verified in d70bx7a0.prg)",
    },
    "diesel_fuel_quality": {
        "sgbd": "d70bx7a0", "fallback_grp": "g_motor", "job": "ABGLEICH_KRAFTSTOFFQUALITAET_LESEN", "args": "",
        "mutating": False,
        "description": "BMW Diesel DDE fuel quality adaptation readout (verified in d70bx7a0.prg)",
    },
    "zf8hp_atf_temp": {
        "sgbd": "gsb231", "fallback_grp": "g_egs", "job": "STATUS_LESEN", "args": "ARG;GETRIEBEOELTMEPERATUR_WERT",
        "mutating": False,
        "description": "ZF 8HP (8HP45/50/70/75) transmission ATF oil temperature (verified in gsb231.prg)",
    },
    "zf8hp_clutch_adaptations": {
        "sgbd": "gsb231", "fallback_grp": "g_egs", "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_1",
        "mutating": False,
        "description": "ZF 8HP clutch A-E fill pressure & fast-fill time adaptations (verified in gsb231.prg)",
    },
    "zf8hp_odometer": {
        "sgbd": "gsb231", "fallback_grp": "g_egs", "job": "STATUS_LESEN", "args": "ARG;KILOMETERSTAND_WERT",
        "mutating": False,
        "description": "ZF 8HP EGS internal odometer readout for cross-ECU mileage audit (verified in gsb231.prg)",
    },
    "ev_hv_isolation": {
        "sgbd": "sme_10", "fallback_grp": "g_sme", "job": "STATUS_LESEN", "args": "ARG;ISOLATIONSWIDERSTAND",
        "mutating": False,
        "description": "PHEV/BEV High-Voltage Battery (SME) HV isolation resistance check (verified in sme_10.prg)",
    },
    "ev_hv_soh_capacity": {
        "sgbd": "sme_10", "fallback_grp": "g_sme", "job": "STATUS_LESEN", "args": "ARG;ALTERUNG_KAPAZITAET",
        "mutating": False,
        "description": "PHEV/BEV High-Voltage Battery (SME) capacity aging / State-of-Health (SoH) readout (verified in sme_10.prg)",
    },
    "ev_hv_gen5_soh": {
        "sgbd": "sme_i1", "fallback_grp": "g_sme", "job": "STATUS_LESEN", "args": "ARG;ALTERUNG_KAPAZITAET_TS",
        "mutating": False,
        "description": "BMW i Gen4/Gen5 SME High-Voltage Battery capacity SoH aging readout (verified in sme_i1.prg)",
    },
    "air_suspension_status": {
        "sgbd": "ehc_01", "fallback_grp": "g_ehc", "job": "STATUS_LESEN", "args": "ARG;STATUS_ANALOGWERTE",
        "mutating": False,
        "description": "Air Suspension (EHC) ride height sensors, compressor & valve analog values (verified in ehc_01.prg)",
    },
    "rdc_tpms_sensors": {
        "sgbd": "rdc_01", "fallback_grp": "g_rdc", "job": "STATUS_LESEN", "args": "ARG;STATUS_IO_RDC_LESEN",
        "mutating": False,
        "description": "TPMS / RDC tire pressure & temperature wheel electronics status (verified in rdc_01.prg)",
    },
    "acsm_edr_crash_data": {
        "sgbd": "acsm4i", "fallback_grp": "g_airbag", "job": "STATUS_EDR_READ_PUBLIC_DATA_1", "args": "",
        "mutating": False,
        "description": "ACSM Event Data Recorder (EDR) public crash record 1 readout for pre-purchase accident audit (verified in acsm4i.prg)",
    },
}

UNIVERSAL_TELEMETRY_PRESETS: dict[str, dict[str, Any]] = {
    "universal_core_health": {
        "description": "Universal F/G/U/I-series core multi-ECU health via official .grp auto-routing (Motor, Gateway/CAS, EGS, DSC, KOMBI)",
        "items": [
            {"label": "motor_ident", "sgbd": "g_motor", "job": "IDENT", "args": ""},
            {"label": "motor_rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "motor_coolant", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;ITKUM"},
            {"label": "motor_oil_temp", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;ITOEL"},
            {"label": "ibs_live", "sgbd": "g_motor", "job": "STATUS_MESSWERTE_IBS", "args": ""},
            {"label": "gateway_ident", "sgbd": "g_cas", "job": "IDENT", "args": ""},
            {"label": "kombi_cbs", "sgbd": "g_kombi", "job": "CBS_INFO", "args": ""},
            {"label": "dsc_ident", "sgbd": "g_dsc", "job": "IDENT", "args": ""},
            {"label": "egs_ident", "sgbd": "g_egs", "job": "IDENT", "args": ""},
        ],
    },
    "universal_diesel_dde": {
        "description": "BMW Diesel DDE (B47/B57, d70bx7a0.prg verified): DPF regen/backpressure/EGT, operating hours, injectors, glow plugs, SCR/AdBlue & fuel quality",
        "items": [
            {"label": "dpf_regen", "sgbd": "d70bx7a0", "job": "STATUS_REGENERATION_CSF", "args": ""},
            {"label": "dpf_backpressure", "sgbd": "d70bx7a0", "job": "STATUS_DIFFERENZDRUCK_CSF", "args": ""},
            {"label": "dpf_exhaust_temp", "sgbd": "d70bx7a0", "job": "STATUS_ABGASTEMPERATUR_CSF", "args": ""},
            {"label": "operating_hours", "sgbd": "d70bx7a0", "job": "STATUS_BETRIEBSSTUNDENZAEHLER", "args": ""},
            {"label": "injector_status", "sgbd": "d70bx7a0", "job": "STATUS_INJEKTORTAUSCH", "args": ""},
            {"label": "glow_plug_status", "sgbd": "d70bx7a0", "job": "STATUS_GLUEHSTEUERGERAET", "args": ""},
            {"label": "scr_stats", "sgbd": "d70bx7a0", "job": "FASTA_SCR_STATISTIK_LESEN", "args": ""},
            {"label": "fuel_quality", "sgbd": "d70bx7a0", "job": "ABGLEICH_KRAFTSTOFFQUALITAET_LESEN", "args": ""},
        ],
    },
    "universal_zf8hp_trans": {
        "description": "ZF 8HP (gsb231.prg verified): ATF temperature, gear, torque converter, input/output RPM, clutch A-E fill adaptations & EGS odometer",
        "items": [
            {"label": "atf_temp", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;GETRIEBEOELTMEPERATUR_WERT"},
            {"label": "current_gear", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;ISTGANG"},
            {"label": "torque_converter", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;WANDLERKUPPLUNG"},
            {"label": "input_output_rpm", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;EINAUSGANG_DREHZAHL"},
            {"label": "clutch_adapt_1", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_1"},
            {"label": "clutch_adapt_2", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_FLA_2"},
            {"label": "shift_adapt_1_2", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_GLS_KF1_1_2"},
            {"label": "shift_adapt_2_3", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;ADAPTIONSWERTE_GLS_KF1_2_3"},
            {"label": "egs_odometer", "sgbd": "gsb231", "job": "STATUS_LESEN", "args": "ARG;KILOMETERSTAND_WERT"},
        ],
    },
    "universal_v8_dual_dme": {
        "description": "Universal BMW V8/V12 dual-DME/DDE Bank 1 (0x12 g_motor) + Bank 2 (0x13 g_motor2) health & synchronization check",
        "items": [
            {"label": "bank1_ident", "sgbd": "g_motor", "job": "IDENT", "args": ""},
            {"label": "bank1_rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "bank1_coolant", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;ITKUM"},
            {"label": "bank2_ident", "sgbd": "g_motor2", "job": "IDENT", "args": ""},
            {"label": "bank2_rpm", "sgbd": "g_motor2", "job": "STATUS_LESEN", "args": "ARG;INMOT"},
            {"label": "bank2_coolant", "sgbd": "g_motor2", "job": "STATUS_LESEN", "args": "ARG;ITKUM"},
        ],
    },
    "universal_ev_hv_health": {
        "description": "Universal BMW PHEV / BEV High-Voltage Battery (SME), EME, and CCU/KLE health & fault snapshot",
        "items": [
            {"label": "sme_ident", "sgbd": "g_sme", "job": "IDENT", "args": ""},
            {"label": "sme_faults", "sgbd": "g_sme", "job": "FS_LESEN", "args": ""},
            {"label": "eme_ident", "sgbd": "g_eme", "job": "IDENT", "args": ""},
            {"label": "eme_faults", "sgbd": "g_eme", "job": "FS_LESEN", "args": ""},
            {"label": "ccu_ident", "sgbd": "g_ccu", "job": "IDENT", "args": ""},
            {"label": "kle_ident", "sgbd": "g_kle", "job": "IDENT", "args": ""},
        ],
    },
    "universal_ev_hv_deep": {
        "description": "BMW PHEV/BEV High-Voltage Battery deep diagnostics (sme_10.prg verified): pack voltage, HV isolation, cell temps, capacity/Ri SoH aging, cycles & cell modules 1-4",
        "items": [
            {"label": "hv_voltage", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;HV_SPANNUNG_BATTERIE"},
            {"label": "hv_isolation", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ISOLATIONSWIDERSTAND"},
            {"label": "temp_sensors", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;TEMP_SENSOREN"},
            {"label": "coolant_temp", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;KUEHLKREISLAUF_TEMP"},
            {"label": "soh_capacity_aging", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ALTERUNG_KAPAZITAET"},
            {"label": "soh_ri_aging", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ALTERUNG_INNENWIDERSTAND"},
            {"label": "cycle_history", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;HVB_HISTORIE_ZYKLEN"},
            {"label": "cells_mod_1", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ZELLSPANNUNG_MODUL_1"},
            {"label": "cells_mod_2", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ZELLSPANNUNG_MODUL_2"},
            {"label": "cells_mod_3", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ZELLSPANNUNG_MODUL_3"},
            {"label": "cells_mod_4", "sgbd": "sme_10", "job": "STATUS_LESEN", "args": "ARG;ZELLSPANNUNG_MODUL_4"},
        ],
    },
    "universal_ev_hv_gen5": {
        "description": "BMW i Gen4/Gen5 High-Voltage Battery deep diagnostics (sme_i1.prg verified): HV isolation, module temps, cell voltages, SoC quality, capacity & Ri SoH aging",
        "items": [
            {"label": "hv_isolation", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;ISOLATION"},
            {"label": "module_temps", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;MODULTEMPERATUREN_LESEN"},
            {"label": "cell_voltages", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;ZELLSPANNUNG_LESEN"},
            {"label": "soc_quality", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;SOC_GUETE"},
            {"label": "soh_capacity_ts", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;ALTERUNG_KAPAZITAET_TS"},
            {"label": "soh_ri_ts", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;ALTERUNG_INNENWIDERSTAND_TS"},
            {"label": "min_module_cap", "sgbd": "sme_i1", "job": "STATUS_LESEN", "args": "ARG;STATUS_MIN_KAPAZITAET_MOD"},
        ],
    },
    "universal_air_suspension_rdc": {
        "description": "Air Suspension EHC (ehc_01.prg verified) & TPMS/RDC (rdc_01.prg verified): ride height sensors, compressor, gross leak check & wheel pressure/temp blocks",
        "items": [
            {"label": "ehc_analog", "sgbd": "ehc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_ANALOGWERTE"},
            {"label": "ehc_height_rl", "sgbd": "ehc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_ADC_H_RL"},
            {"label": "ehc_height_rr", "sgbd": "ehc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_ADC_H_RR"},
            {"label": "ehc_compressor", "sgbd": "ehc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_ACTUATOR_COMPRESSOR"},
            {"label": "ehc_gross_leak", "sgbd": "ehc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_GROBLECK"},
            {"label": "rdc_io", "sgbd": "rdc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_IO_RDC_LESEN"},
            {"label": "rdc_block1", "sgbd": "rdc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_MESSDATENBLOCK1_LESEN"},
            {"label": "rdc_block2", "sgbd": "rdc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_MESSDATENBLOCK2_LESEN"},
            {"label": "rdc_warnings", "sgbd": "rdc_01", "job": "STATUS_LESEN", "args": "ARG;STATUS_HS_WARNUNGSZAEHLER_LESEN"},
        ],
    },
    "universal_eseries_core": {
        "description": "Universal BMW E-series (E46/E60/E70/E87/E90/R56) core health via legacy d_* EDIABAS groups",
        "items": [
            {"label": "motor_ident", "sgbd": "d_motor", "job": "IDENT", "args": ""},
            {"label": "motor_faults", "sgbd": "d_motor", "job": "FS_LESEN", "args": ""},
            {"label": "cas_ident", "sgbd": "d_cas", "job": "IDENT", "args": ""},
            {"label": "kombi_cbs", "sgbd": "d_kombi", "job": "CBS_INFO", "args": ""},
            {"label": "dsc_ident", "sgbd": "d_dsc", "job": "IDENT", "args": ""},
            {"label": "egs_ident", "sgbd": "d_egs", "job": "IDENT", "args": ""},
        ],
    },
}

ALL_SERVICE_PROCEDURES: dict[str, dict[str, Any]] = {**UNIVERSAL_SERVICE_PROCEDURES, **F48_SERVICE_PROCEDURES}
ALL_TELEMETRY_PRESETS: dict[str, dict[str, Any]] = {**UNIVERSAL_TELEMETRY_PRESETS, **F48_TELEMETRY_PRESETS}

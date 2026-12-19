from __future__ import annotations

import atexit
import hashlib
import html
import re
import sqlite3
import threading
import time
import weakref
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

from ..cafd_norm import parse_strict_int
from ..config import BridgeConfig
from ..file_io import atomic_write_bytes, atomic_write_text, xml_local_tag
from ..presets import normalize_chassis_code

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

# Exact FTS5 clauses verified against live xmlvalueprimitive_ENGB/OTHER.sqlite 4.62.11
INFO_TYPE_FTS_CLAUSE: dict[str, str] = {
    "REP": '("REPAIRMANUALDOCUMENT" OR "REPAIRMANUALDOCUMENT_MOD")',
    "SSP": '"svg"',
    "PIB": '"PINASSIGNMENTS"',
    "EBO": '"INSTALLATIONLOCATION"',
    "CON": '"PLUGIMAGE"',
    "AZD": '("TIGHTENINGTORQUES" OR "INCLUDE_TIGHTENING" OR "TIGHTENING_DATA")',
    "TD": '("TECHNICALDATA" OR "TECHNISCHEDATEN" OR "TD_OVERVIEW" OR "TD_GENERAL")',
    "TED": '("TECHNICALDATA" OR "TECHNISCHEDATEN" OR "TD_OVERVIEW" OR "TD_GENERAL")',
    "FUB": '("FUNCTIONALDESCRIPTION" OR "FUNKTIONSBESCHREIBUNG")',
    "FEB": '("FKB" OR "FEHLERBESCHREIBUNG")',
    "FKB": '("FKB" OR "FEHLERBESCHREIBUNG")',
    "SPE": '"TEXTCOLLECTION"',
    "SIT": '("SERVICEDOCUMENT" OR "SI-ENCLOSURE")',
    "SBT": '("SERVICEDOCUMENT" OR "SI-ENCLOSURE")',
    "SBS": '("Longlife" OR "operating fluids" OR "filling capacity" OR "coolant" OR "transmission fluid" OR "Betriebsstoffe" OR "Füllmengen" OR "Kühlmittel" OR "Getriebeöl" OR "Motorenöle" OR "SI-ENCLOSURE")',
    "TOOL": '"SPECIALTOOLDOCUMENT"',
    "HINT": '"REPAIRMANUALHINT"',
    "INTRO": '"INTRODUCTION"',
}

# Universal BMW Group ECU acronym -> standard schematic component designator(s) (E/F/G/U/I/RR/Motorrad)
_ECU_ACRONYM_TO_COMPONENT: dict[str, list[str]] = {
    "BDC": ["A258"],
    "BCP": ["A258", "A460"],
    "FEM": ["A173"],
    "REM": ["A174"],
    "CAS": ["A149", "A16"],
    "FRM": ["A4011", "A40"],
    "JBE": ["A4010"],
    "JBBFE": ["A4010"],
    "DME": ["A46", "A6000"],
    "DME2": ["A47", "A6001"],
    "DDE": ["A46", "A6000"],
    "DDE2": ["A47", "A6001"],
    "BMS": ["A9500", "A6000"],
    "EME": ["A155", "A242"],
    "SME": ["A151", "A311"],
    "KLE": ["A156"],
    "CCU": ["A391"],
    "DSC": ["A91", "A65"],
    "KOMBI": ["A71", "A2"],
    "EPS": ["A67"],
    "EGS": ["A85", "A7000"],
    "VTG": ["A70", "A7001"],
    "LMV": ["A70", "A153"],
    "ACSM": ["A11", "A12"],
    "ICM": ["A78"],
    "ZGM": ["A51"],
    "ZGW": ["A51"],
    "HU": ["A42"],
    "HEADUNIT": ["A42"],
    "NBT": ["A42"],
    "MGU": ["A42"],
    "IDC": ["A42"],
    "ENTRYNAV": ["A42"],
    "RAM": ["A356"],
    "KAFAS": ["A90"],
    "IHKA": ["A95", "A11"],
    "PMA": ["A190"],
    "TCB": ["A114"],
    "ATM": ["A114"],
    "SAS": ["A243"],
    "HKFM": ["A189"],
    "VDM": ["A16"],
    "FLE": ["E59", "E60"],
}

# Universal BMW Group chassis -> primary engine/drivetrain families (used by search_fluids_and_specs)
_CHASSIS_ENGINE_FAMILIES: dict[str, list[str]] = {
    # E-series & R-series
    "E46": ["M54", "M52", "M47", "M57", "N42", "N46", "S54"],
    "E60": ["N52", "N53", "N54", "N62", "M54", "M57", "N47", "S85"],
    "E61": ["N52", "N53", "N54", "N62", "M54", "M57", "N47", "S85"],
    "E65": ["N62", "N73", "M57", "M67"],
    "E70": ["N52", "N55", "N62", "N63", "M57", "N57", "S63"],
    "E71": ["N54", "N55", "N63", "M57", "N57", "S63"],
    "E84": ["N20", "N46", "N47", "N52", "N55"],
    "E87": ["N43", "N45", "N46", "N47", "N52"],
    "E90": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "M57", "N57", "S65"],
    "E91": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "M57", "N57"],
    "E92": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "M57", "N57", "S65"],
    "E93": ["N43", "N46", "N47", "N52", "N53", "N54", "N55", "N57", "S65"],
    "R56": ["N12", "N14", "N16", "N18", "N47"],
    # F-series
    "F01": ["N54", "N55", "N63", "N74", "N57"],
    "F06": ["N55", "N63", "N57", "S63"],
    "F07": ["N55", "N63", "N57"],
    "F10": ["N20", "N52", "N53", "N55", "N63", "N47", "B47", "N57", "S63"],
    "F11": ["N20", "N52", "N53", "N55", "N63", "N47", "B47", "N57"],
    "F15": ["N55", "N63", "N47", "B47", "N57", "S63"],
    "F16": ["N55", "N63", "N57", "S63"],
    "F20": ["N13", "N20", "N55", "B38", "B48", "B58", "N47", "B47"],
    "F22": ["N20", "N55", "B48", "B58", "N47", "B47"],
    "F25": ["N20", "N52", "N55", "N47", "B47", "N57"],
    "F26": ["N20", "N55", "B47", "N57"],
    "F30": ["B38", "B48", "B58", "N13", "N20", "N55", "N47", "B47", "N57"],
    "F31": ["B38", "B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F32": ["B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F34": ["B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F36": ["B48", "B58", "N20", "N55", "N47", "B47", "N57"],
    "F39": ["B48", "B46", "B38", "B47"],
    "F40": ["B38", "B48", "B37", "B47"],
    "F44": ["B38", "B48", "B47"],
    "F45": ["B48", "B38", "B47"],
    "F46": ["B48", "B38", "B47"],
    "F48": ["B48", "B46", "B38", "B47"],
    "F54": ["B48", "B46", "B38", "B47"],
    "F55": ["B48", "B46", "B38", "B47"],
    "F56": ["B48", "B46", "B38", "B47"],
    "F57": ["B48", "B46", "B38", "B47"],
    "F60": ["B48", "B46", "B38", "B47"],
    "F80": ["S55"],
    "F82": ["S55"],
    "F87": ["N55", "S55"],
    "F90": ["S63"],
    # G-series, U-series & I-series
    "G01": ["B48", "B46", "B58", "B47", "B57"],
    "G02": ["B48", "B46", "B58", "B47", "B57"],
    "G05": ["B58", "B57", "N63", "S68"],
    "G06": ["B58", "B57", "N63", "S68"],
    "G07": ["B58", "B57", "N63", "S68"],
    "G11": ["B48", "B58", "B57", "N63", "N74"],
    "G12": ["B48", "B58", "B57", "N63", "N74"],
    "G20": ["B48", "B58", "B47", "B57"],
    "G21": ["B48", "B58", "B47", "B57"],
    "G22": ["B48", "B58", "B47", "B57"],
    "G26": ["B48", "B58", "B47", "HA0"],
    "G29": ["B48", "B58"],
    "G30": ["B48", "B58", "B47", "B57", "N63"],
    "G31": ["B48", "B58", "B47", "B57"],
    "G42": ["B48", "B58"],
    "G45": ["B48", "B58", "B47"],
    "G60": ["B48", "B58", "B47", "HA0"],
    "G70": ["B58", "B57", "S68", "HA0"],
    "G80": ["S58"],
    "G82": ["S58"],
    "G87": ["S58"],
    "U06": ["B38", "B48", "B47"],
    "U10": ["B38", "B48", "B47"],
    "U11": ["B38", "B48", "B47", "HA0"],
    "U25": ["B38", "B48", "B47", "HA0"],
    "I01": ["IB1", "W20"],
    "I12": ["B38", "IB1"],
    "I20": ["HA0"],
    "J01": ["HA0"],
}

_GENERIC_HEADINGS = {
    "bmw service",
    "bmw service information",
    "notes on bmw diagnosis system",
    "pin assignments",
    "installation position",
    "plug connector details",
    "functional description",
}

_BUS_PATTERN = re.compile(
    r"\b(?:FLEXRAY|K[_-]?CAN\d*|PT[_-]?CAN\d*|D[_-]?CAN\d*|FA[_-]?CAN\d*|"
    r"S[_-]?CAN\d*|B[_-]?CAN\d*|BODY[_-]?CAN\d*|A[_-]?CAN\d*|F[_-]?CAN\d*|"
    r"LIN\d*|ENET|ETHERNET|MOST\d*|ETH\d*)\b",
    re.IGNORECASE,
)


_MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024  # 64 MB decompression cap against zip-bomb payloads


def _unique_doc_slug(doc_id: str, source_db: str = "") -> str:
    """Collision-free export slug preserving readable prefix + 10-hex SHA-256 of exact (doc_id, source_db) (#77, #172)."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", str(doc_id or ""))[:48].strip("_") or "doc"
    key = f"{doc_id}|{source_db}" if source_db else str(doc_id or "")
    h10 = hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]
    return f"{safe}_{h10}"


def _decompress_capped(raw: bytes, *, wbits: int) -> bytes:
    """Decompresses gzip (including multi-member gzip streams, #173) or zlib with a hard byte cap."""
    chunks: list[bytes] = []
    total = 0
    remaining = raw
    is_gzip = wbits >= 16
    members = 0
    while True:
        members += 1
        if members > 256:
            raise ValueError("Compressed payload exceeds maximum concatenated gzip member count (256)")
        dec = zlib.decompressobj(wbits)
        cap_left = _MAX_DECOMPRESSED_BYTES - total
        out = dec.decompress(remaining, cap_left + 1)
        total += len(out)
        if total > _MAX_DECOMPRESSED_BYTES or dec.unconsumed_tail:
            raise ValueError(f"Decompressed payload exceeds {_MAX_DECOMPRESSED_BYTES} byte safety cap")
        chunks.append(out)
        if not dec.eof:
            # Never pass cap_left (~64 MiB) to flush(length), which allocates `length` as initial buffer size!
            rem = dec.flush()
            total += len(rem)
            if total > _MAX_DECOMPRESSED_BYTES:
                raise ValueError(f"Decompressed payload exceeds {_MAX_DECOMPRESSED_BYTES} byte safety cap")
            chunks.append(rem)
        if not dec.eof:
            raise ValueError("Truncated or incomplete compressed stream (missing EOF trailer)")
        if is_gzip and dec.unused_data:
            # Only continue into a concatenated gzip member if remaining bytes start with gzip magic 0x1F 0x8B
            # (ignoring trailing NUL padding after the gzip trailer).
            trimmed_rem = dec.unused_data.lstrip(b"\x00")
            if trimmed_rem.startswith(b"\x1f\x8b"):
                remaining = trimmed_rem
                continue
        break
    return b"".join(chunks)


def _open_ro(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise FileNotFoundError(f"ISTA SQLite DB not found: {path}")
    uri = path.resolve().as_uri()
    # check_same_thread=False allows clean cross-thread shutdown close() while still caching per-thread
    con1: sqlite3.Connection | None = None
    try:
        con1 = sqlite3.connect(f"{uri}?mode=ro", uri=True, check_same_thread=False, timeout=5.0)
        con1.execute("PRAGMA query_only = ON")
        con1.execute("PRAGMA busy_timeout = 5000")
        return con1
    except sqlite3.OperationalError:
        if con1 is not None:
            try:
                con1.close()
            except Exception:
                pass
        con2 = sqlite3.connect(f"{uri}?mode=ro&immutable=1", uri=True, check_same_thread=False)
        try:
            con2.execute("PRAGMA query_only = ON")
            return con2
        except Exception:
            try:
                con2.close()
            except Exception:
                pass
            raise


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
    txt = re.sub(r"<[^>]+>", " ", fragment)
    return re.sub(r"\s+", " ", html.unescape(txt)).strip()


def _tag_text(xml_slice: str, tag: str) -> str:
    """Extracts text inside <tag ...>...</tag>, strictly skipping self-closing <tag .../>."""
    m = re.search(
        rf"<(?:[A-Za-z0-9_-]+:)?{tag}(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</(?:[A-Za-z0-9_-]+:)?{tag}>",
        xml_slice,
        re.IGNORECASE | re.DOTALL,
    )
    return _clean_xml_inline(m.group(1)) if m else ""


_DOC_BODY_START_RE = re.compile(
    r"<(?:[A-Za-z0-9_-]+:)?(?:TABLE|TBODY|ROW|TIGHTENING|INCLUDE_TIGHTENING|TD_GENERAL|STEP|PINS|PINTABLE)\b",
    re.IGNORECASE,
)


def _doc_header_slice(xml_text: str) -> str:
    """Returns only the document header before the first body/row container so row-level <VALIDITY> never poisons doc validity."""
    if not xml_text:
        return ""
    m = _DOC_BODY_START_RE.search(xml_text)
    if m:
        return xml_text[: m.start()]
    return xml_text[:4000]


_XML_DECL_ENC_RE = re.compile(rb'<\?xml[^>]*encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']', re.IGNORECASE)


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
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _decode_xml_payload(data: Any, compressed_data: Any) -> str:
    if isinstance(data, str) and data.strip():
        return data
    if isinstance(data, (bytes, bytearray)) and len(data) > 0:
        decoded_raw = _decode_xml_bytes(bytes(data))
        if decoded_raw.strip():
            return decoded_raw
    if isinstance(compressed_data, (bytes, bytearray)) and len(compressed_data) > 0:
        raw = bytes(compressed_data)
        if raw[:2] == b"\x1f\x8b":
            try:
                return _decode_xml_bytes(_decompress_capped(raw, wbits=16 + zlib.MAX_WBITS))
            except Exception:
                return ""
        if raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e"):
            try:
                return _decode_xml_bytes(_decompress_capped(raw, wbits=zlib.MAX_WBITS))
            except Exception:
                return ""
        for wbits in (16 + zlib.MAX_WBITS, zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return _decode_xml_bytes(_decompress_capped(raw, wbits=wbits))
            except Exception:
                pass
        return ""
    return ""


_VALIDITYINFO_ATTR_RE = re.compile(r'\b(?:VALIDITYINFO|VALIDITIES|VALIDITY)\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', re.IGNORECASE)


def _extract_validity_attr(attrs: str, *, fallback: str = "", collapse_ws: bool = False) -> str:
    """Extracts and HTML-unescapes a `VALIDITYINFO="..."` or `VALIDITYINFO='...'` XML attribute."""
    m = _VALIDITYINFO_ATTR_RE.search(attrs or "")
    if not m:
        return fallback
    val = html.unescape(m.group(1) or m.group(2) or "")
    if collapse_ws:
        val = re.sub(r"\s+", " ", val).strip()
    return val or fallback


def _extract_doc_meta(xml_text: str) -> dict[str, str]:
    root_m = re.search(r"<([A-Za-z0-9_:-]+)[\s>]", xml_text.lstrip()[:400])
    root_tag = root_m.group(1) if root_m else ""
    if root_tag.startswith("?xml"):
        m2 = re.search(r"<(?!\?)([A-Za-z0-9_:-]+)[\s>]", xml_text[:600])
        root_tag = m2.group(1) if m2 else root_tag

    root_local_u = root_tag.split(":")[-1].upper()
    head = xml_text[:1800].upper()
    head_slice = xml_text[:8000]

    # Classify doc_type in priority order by root element first (embedded <svg> or text "WIRINGDIAGRAM" inside REP must NOT turn REP into SSP, #397!)
    doc_type = "OTHER"
    if root_local_u == "SVG" or "<WIRINGDIAGRAM" in head:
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
            r"<SPLITTITLE[^>]*>.*?<SUBGROUPTITLE[^>]*>(.*?)</SUBGROUPTITLE>",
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
            m_topic = re.search(r"<TOPIC[^>]*>(.*?)</TOPIC>", head_slice, re.IGNORECASE | re.DOTALL)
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
        "validity": validity[:240],
        "aw_number": aw_number[:64],
    }


def _strip_xml_readable(xml_text: str) -> str:
    # Remove <style> / <script> blocks (especially inline CSS in SVG wiring diagrams) before stripping tags
    s = re.sub(r"<(?:[A-Za-z0-9_-]+:)?(style|script)\b[^>]*>.*?(?:</(?:[A-Za-z0-9_-]+:)?\1>|$)", " ", xml_text, flags=re.IGNORECASE | re.DOTALL)
    s = re.sub(r"<!--.*?-->", " ", s, flags=re.DOTALL)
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


_HAS_ALNUM_RE = re.compile(r"[^\W_]", flags=re.UNICODE)


def _fts_sanitize(query: str) -> str:
    """Sanitizes free-text or BMW component IDs into safe FTS5 query clauses.

    Preserves Unicode letters (German umlauts like Kühlmittel, Öl, Entlüftung) and
    starred BMW connector IDs like 'X258*1B' or 'A258*10B' as tight FTS5 phrases.
    Strips leading/trailing dashes/underscores and drops punctuation-only tokens.
    """
    parts: list[str] = []
    for raw_tok in re.findall(r"[\w-]+\*[\w-]+|[\w-]+", query or "", flags=re.UNICODE):
        if "*" in raw_tok:
            sub = [p.strip("-_") for p in raw_tok.split("*")]
            sub = [p for p in sub if p and _HAS_ALNUM_RE.search(p)]
            if sub:
                parts.append('"' + " ".join(sub) + '"')
        else:
            tok = raw_tok.strip("-_")
            if tok and _HAS_ALNUM_RE.search(tok):
                parts.append(f'"{tok}"')
    return " AND ".join(parts)


def _expand_model_filter_fts(model_filter: str) -> str:
    """Builds an FTS5 clause for model_filter with BMW chassis family alias expansion."""
    raw = (model_filter or "").strip()
    if not raw:
        return ""
    tokens = [t.strip("-_") for t in re.findall(r"[\w-]+", raw, flags=re.UNICODE)]
    tokens = [t for t in tokens if t and _HAS_ALNUM_RE.search(t)]
    if not tokens:
        return ""
    clauses: list[str] = []
    for tok in tokens:
        m_fam = re.match(r"^([EFGURIJK])(\d)X$", tok, re.IGNORECASE)
        if m_fam:
            # Expand chassis family (e.g. F4X -> F4X OR F40 OR F040 ... F49 OR F049) (#599)
            ltr = m_fam.group(1).upper()
            dec = m_fam.group(2)
            fam_terms = [f'"{ltr}{dec}X"']
            for d2 in "0123456789":
                fam_terms.append(f'"{ltr}{dec}{d2}"')
                fam_terms.append(f'"{ltr}0{dec}{d2}"')
            clauses.append("(" + " OR ".join(fam_terms) + ")")
            continue
        m4 = re.match(r"^([EFGURIJK])0(\d{2})$", tok, re.IGNORECASE)
        if m4:
            short_u = f"{m4.group(1).upper()}{m4.group(2)}"
            long_u = tok.upper()
            fam = f"{m4.group(1).upper()}{m4.group(2)[0]}x"
            clauses.append(f'("{short_u}" OR "{long_u}" OR "{fam}")')
            continue
        m = re.match(r"^([EFGURIJK])(\d)(\d)$", tok, re.IGNORECASE)
        if m:
            # Symmetrically include 4-char padded chassis code (e.g. F48 -> F48 OR F048 OR F4x, #598)
            ltr = m.group(1).upper()
            d1, d2 = m.group(2), m.group(3)
            code_u = f"{ltr}{d1}{d2}"
            long_u = f"{ltr}0{d1}{d2}"
            fam = f"{ltr}{d1}x"
            clauses.append(f'("{code_u}" OR "{long_u}" OR "{fam}")')
        elif re.match(r"^RR\d{2}$", tok, re.IGNORECASE):
            code_u = tok.upper()
            clauses.append(f'("{code_u}" OR "{code_u[:3]}x")')
        else:
            clauses.append(f'"{tok}"')
    return " AND ".join(clauses)


_CHASSIS_OR_ENGINE_RE = re.compile(
    r"^(?:[EFGURIJK]\d{2}|RR\d{2}|[BMNS]\d{2}[A-Z]?|W20|HA0|IB1)$",
    re.IGNORECASE,
)


def parse_pinout_table(xml_text: str) -> list[dict[str, Any]]:
    """Parses BMW ISTA <PINASSIGNMENTS> (<PINTABLE> and <PLUGTABLE>) into structured rows.

    Returns a list of dicts: [{pin, type, signal, description, connector}].
    """
    rows: list[dict[str, Any]] = []
    if not xml_text:
        return rows
    # Strip XML comments so commented-out example pinouts never leak as real pins (#744)
    xml_text = re.sub(r"<!--.*?-->", "", xml_text, flags=re.DOTALL)

    def _extract_conn_id(chunk_xml: str) -> str:
        heading = _tag_text(chunk_xml, "HEADING")
        if not heading:
            return ""
        m_conn = re.search(r"\b([A-Z]\d+\*[0-9A-Za-z]+)\b", heading, re.IGNORECASE)
        if m_conn:
            return m_conn.group(1).upper()
        for m_c in re.finditer(r"\b([A-Z]\d+[A-Za-z]?)\b", heading, re.IGNORECASE):
            cand = m_c.group(1).upper()
            if not _CHASSIS_OR_ENGINE_RE.fullmatch(cand):
                return cand
        return ""

    # 1. Extract connector metadata from <*:PLUGTABLE> for fallback or enrichment (#745: support XML namespace prefix)
    plug_entries: list[dict[str, Any]] = []
    for m_plug in re.finditer(
        r"<(?:[A-Za-z0-9_-]+:)?PLUGROW\b[^>]*>(.*?)</(?:[A-Za-z0-9_-]+:)?PLUGROW>",
        xml_text,
        re.IGNORECASE | re.DOTALL,
    ):
        blk = m_plug.group(1)
        pnum = _tag_text(blk, "PLUGNUMBER")
        ptype = _tag_text(blk, "PLUGTYPE")
        pdesc = _tag_text(blk, "PLUGDESCRIPTION")
        if pnum or pdesc:
            plug_entries.append(
                {
                    "pin": pnum,
                    "type": ptype,
                    "signal": "",
                    "description": pdesc,
                    "connector": pnum,
                }
            )

    # 2. Extract all <*:PINS> sections AND any standalone <*:PINTABLE> blocks outside <PINS> (#447, #448, #449, #741, #742)
    pins_re = re.compile(r"<(?:[A-Za-z0-9_-]+:)?PINS\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?PINS>", re.IGNORECASE | re.DOTALL)
    pintbl_re = re.compile(r"<(?:[A-Za-z0-9_-]+:)?PINTABLE\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?PINTABLE>", re.IGNORECASE | re.DOTALL)
    pins_sections = list(pins_re.finditer(xml_text))
    blocks: list[tuple[str, str, tuple[str, ...]]] = []
    covered_spans: list[tuple[int, int]] = []
    if pins_sections:
        for m_sec in pins_sections:
            covered_spans.append((m_sec.start(), m_sec.end()))
            sec_attrs = m_sec.group(1)
            sec_xml = m_sec.group(2)
            sec_val = _extract_validity_attr(sec_attrs)
            sub_tables = list(pintbl_re.finditer(sec_xml))
            # Section-level heading is only the part BEFORE the first <PINTABLE> when multiple tables exist (#741)
            sec_prefix_xml = sec_xml[: sub_tables[0].start()] if sub_tables else sec_xml
            sec_conn_id = _extract_conn_id(sec_prefix_xml) or (
                _extract_conn_id(sec_xml) if len(sub_tables) <= 1 else ""
            )
            if not sec_conn_id and len(plug_entries) == 1:
                sec_conn_id = plug_entries[0]["connector"]
            if sub_tables:
                for m_st in sub_tables:
                    tbl_body = m_st.group(2)
                    tbl_conn_id = _extract_conn_id(tbl_body) or sec_conn_id
                    tbl_own_val = _extract_validity_attr(m_st.group(1))
                    parent_vals = tuple(v for v in (sec_val, tbl_own_val) if v)
                    blocks.append((tbl_conn_id, tbl_body, parent_vals))
            else:
                blocks.append((sec_conn_id, sec_xml, (sec_val,) if sec_val else ()))
    # Also include any standalone <PINTABLE> outside <PINS> spans (#448)
    for m_pt in pintbl_re.finditer(xml_text):
        if any(s <= m_pt.start() and m_pt.end() <= e for s, e in covered_spans):
            continue
        tbl_body = m_pt.group(2)
        conn_id = _extract_conn_id(tbl_body) or (plug_entries[0]["connector"] if len(plug_entries) == 1 else "")
        tbl_val = _extract_validity_attr(m_pt.group(1))
        blocks.append((conn_id, tbl_body, (tbl_val,) if tbl_val else ()))

    for conn_id, sec_xml, parent_vals in blocks:
        block_val = parent_vals[-1] if parent_vals else ""
        # Pair <*:PINROW1> with optional immediately following <*:PINROW2> strictly within the same table (#275, #447, #743)
        row_matches = list(
            re.finditer(
                r"<(?:[A-Za-z0-9_-]+:)?(PINROW1|PINROW2|PINROW)\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?\1>",
                sec_xml,
                re.IGNORECASE | re.DOTALL,
            )
        )
        idx = 0
        while idx < len(row_matches):
            tag_name = row_matches[idx].group(1).upper()
            row_attrs = row_matches[idx].group(2)
            blk = row_matches[idx].group(3)
            if tag_name == "PINROW2":
                idx += 1
                continue

            pin = _tag_text(blk, "PINPIN") or _tag_text(blk, "PIN")
            ptype = _tag_text(blk, "PINTYPE") or _tag_text(blk, "TYPE")
            pdesc = _tag_text(blk, "PINDESCRIPTION") or _tag_text(blk, "DESCRIPTION")
            pport = _tag_text(blk, "PINPORT") or _tag_text(blk, "SIGNAL")
            sig_type = _tag_text(blk, "PINTESTERDISPLAY")
            hints = _tag_text(blk, "PINMEASURINGHINTS")
            row_val = (
                _extract_validity_attr(row_attrs)
                or _tag_text(blk, "VALIDITIES")
                or _tag_text(blk, "VALIDITY")
                or _tag_text(blk, "PINVALIDITY")
            )

            if tag_name == "PINROW1" and idx + 1 < len(row_matches) and row_matches[idx + 1].group(1).upper() == "PINROW2":
                row2_attrs = row_matches[idx + 1].group(2)
                blk2 = row_matches[idx + 1].group(3)
                row2_val = (
                    _extract_validity_attr(row2_attrs)
                    or _tag_text(blk2, "VALIDITIES")
                    or _tag_text(blk2, "VALIDITY")
                    or _tag_text(blk2, "PINVALIDITY")
                )
                # Do NOT merge PINROW2 hints/signal from a different model variant into PINROW1 (#743 [P1])
                row2_conflicts_variant = bool(row2_val and row_val and row2_val.strip().lower() != row_val.strip().lower())
                if not row2_conflicts_variant:
                    sig_type = _tag_text(blk2, "PINTESTERDISPLAY") or sig_type
                    hints = _tag_text(blk2, "PINMEASURINGHINTS") or hints
                    if not row_val and row2_val:
                        row_val = row2_val
                idx += 2
            else:
                idx += 1
            if not row_val:
                row_val = block_val

            if not (pin or pdesc or pport):
                continue

            signal_parts = [p for p in (pport, sig_type) if p]
            signal = " | ".join(signal_parts)
            desc = f"{pdesc} ({hints})" if (pdesc and hints) else (pdesc or hints)
            entry: dict[str, Any] = {
                "pin": pin,
                "type": ptype,
                "signal": signal,
                "description": desc,
            }
            if conn_id:
                entry["connector"] = conn_id
            if row_val:
                entry["validity"] = row_val
            if parent_vals:
                entry["_parent_validities"] = parent_vals
            rows.append(entry)

    # Do NOT return <PLUGTABLE> connector descriptions as fake pinout rows (P2-93).
    return rows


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
_NEGATED_REPLACE_RE = re.compile(
    r"\b(?:do\s+not|don'?t|never|not\s+necessary\s+to|no\s+need\s+to|nicht(?:\s+zu)?|keinesfalls)\s+"
    r"(?:replace|renew|ersetzen|erneuern)\b",
    re.IGNORECASE,
)
_POSITIVE_REPLACE_RE = re.compile(r"\b(?:replace|renew|ersetzen|erneuern|dehnschraube)\b", re.IGNORECASE)


def _norm_chassis_code(code: str) -> str:
    """Normalizes 4-char BMW chassis codes like F048 -> F48, F025 -> F25, RR01 -> RR01 (#259)."""
    return normalize_chassis_code(code)


def _detect_replace_bolt(text: str) -> bool:
    """Detects bolt/fastener replacement requirement clause-by-clause so a negation for another part
    (e.g. 'Replace bolt. Do not replace washer.' or 'Replace bolt (do not oil)') does not cancel replace_bolt=True (#266)."""
    if not text:
        return False
    clauses = re.split(
        r"[.;\n()]+|\b(?:and|und|but|aber|however|jedoch)\b|,\s*(?=(?:do\s+not|don'?t|never|nicht|keinesfalls|replace|renew|ersetzen|erneuern|not\s+reusable)\b)",
        text,
        flags=re.IGNORECASE,
    )
    for cl in clauses:
        cl_s = cl.strip()
        if not cl_s:
            continue
        if _POSITIVE_REPLACE_RE.search(cl_s) and not _NEGATED_REPLACE_RE.search(cl_s):
            return True
    return False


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


_PRE_LCI_RE = re.compile(r"\b(?:PRE[- ]?LCI|VOR[- ]?LCI)\b", re.IGNORECASE)
_POS_LCI_RE = re.compile(r"(?<!PRE-)(?<!PRE )(?<!VOR-)(?<!VOR )\bLCI\b", re.IGNORECASE)
_VARIANT_CLAUSE_SPLIT_RE = re.compile(r"\s*(?:\bor\b|\boder\b|[;|,/])\s*", re.IGNORECASE)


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
            c for c in clauses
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
            c for c in clauses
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
    has_date_restriction = bool(
        re.search(r"\b(?:only\s+)?(?:before|after|until|from|up\s+to|bis|ab|vor|nach)\s+\d{1,2}[./-]\d{2,4}\b", val_txt, re.IGNORECASE)
    )

    if m_req is None and m_req_fam is not None:
        # Chassis family filter (e.g. F4X -> matches F4X AND concrete members F40..F49, #599)
        req_fam_only = m_req_fam.group(1).upper()
        fam_prefix = req_fam_only[:-1]  # e.g. 'F4' or 'RR0'
        if req_fam_only in ex_f_val or req_fam_only in ex_f_t:
            return "mismatch"
        if req_engines and any(_engine_matches(re_eng, e) for re_eng in req_engines for e in (ex_e_val | ex_e_t)):
            return "mismatch"
        if req_engines and val_engines and not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in val_engines):
            return "mismatch"
        if req_engines and not val_engines and title_engines and not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in title_engines):
            return "mismatch"
        fam_member_excluded = any(c.startswith(fam_prefix) for c in (ex_c_val | ex_c_t))
        val_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(val_clean)}
        val_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(val_clean)}
        if val_codes or val_fams:
            fam_hit = (req_fam_only in val_fams) or any(c.startswith(fam_prefix) for c in val_codes)
            if not fam_hit:
                return "mismatch"
            if not _check_variant_clauses_match(
                val_clean, req_code="", req_fam=req_fam_only, fam_prefix=fam_prefix,
                req_engines=req_engines, req_lci=req_lci, req_pre_lci=req_pre_lci,
            ):
                return "mismatch"
            if fam_member_excluded:
                return "unverified"
            return "unverified" if (req_lci and has_date_restriction and not val_has_pos_lci) else "match"
        title_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(title_clean)}
        title_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(title_clean)}
        if title_codes or title_fams:
            fam_hit = (req_fam_only in title_fams) or any(c.startswith(fam_prefix) for c in title_codes)
            if not fam_hit:
                return "mismatch"
            if not _check_variant_clauses_match(
                title_clean, req_code="", req_fam=req_fam_only, fam_prefix=fam_prefix,
                req_engines=req_engines, req_lci=req_lci, req_pre_lci=req_pre_lci,
            ):
                return "mismatch"
            if fam_member_excluded:
                return "unverified"
            return "unverified" if (req_lci and has_date_restriction and not val_has_pos_lci) else "match"
        return "unverified"

    if m_req is None:
        # Non-chassis filter (e.g. engine code B48/B58/N55/B47): honor exclusions (#257) and row-level restrictions (#258)!
        pat = re.compile(rf"\b{re.escape(mf)}\b", re.IGNORECASE)
        eng_targets = req_engines or [mf]
        if any(_engine_matches(et, e) for et in eng_targets for e in ex_e_val):
            return "mismatch"
        if val_engines:
            return "match" if any(_engine_matches(et, e) for et in eng_targets for e in val_engines) else "mismatch"
        if pat.search(val_clean):
            return "match"
        if any(_engine_matches(et, e) for et in eng_targets for e in ex_e_t):
            return "mismatch"
        if title_engines and req_engines:
            return "match" if any(_engine_matches(et, e) for et in eng_targets for e in title_engines) else "mismatch"
        if pat.search(title_clean):
            return "match"
        return "unverified"

    req_code = _norm_chassis_code(m_req.group(1))
    req_fam = (req_code[:3] + "X") if req_code.startswith("RR") else (req_code[:2] + "X")
    req_fam_prefix = req_fam[:-1]

    # 1. Row/validity exclusion & positive restriction check — enforce BOTH chassis AND engine constraints (#257, #595, #596)
    if req_code in ex_c_val or req_fam in ex_f_val:
        return "mismatch"
    if req_engines and any(_engine_matches(re_eng, e) for re_eng in req_engines for e in ex_e_val):
        return "mismatch"
    if req_engines and val_engines and not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in val_engines):
        return "mismatch"

    val_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(val_clean)}
    val_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(val_clean)}
    val_chassis_matched = False
    if val_codes or val_fams:
        if req_code not in val_codes and req_fam not in val_fams:
            return "mismatch"
        if not _check_variant_clauses_match(
            val_clean, req_code=req_code, req_fam=req_fam, fam_prefix=req_fam_prefix,
            req_engines=req_engines, req_lci=req_lci, req_pre_lci=req_pre_lci,
        ):
            return "mismatch"
        val_chassis_matched = True

    # 2. Document title check — also enforce chassis & engine exclusions/restrictions from doc_title (#595, #596)
    if req_code in ex_c_t or req_fam in ex_f_t:
        return "mismatch"
    if req_engines and any(_engine_matches(re_eng, e) for re_eng in req_engines for e in ex_e_t):
        return "mismatch"
    if req_engines and not val_engines and title_engines:
        if not any(_engine_matches(re_eng, e) for re_eng in req_engines for e in title_engines):
            return "mismatch"

    if val_chassis_matched:
        # When filter requests LCI but row has a date-based cutoff without explicit LCI confirmation, return 'unverified' (#600)
        if req_lci and has_date_restriction and not val_has_pos_lci:
            return "unverified"
        return "match"
    row_excluded_others_only = bool(ex_c_val or ex_f_val or (req_engines and ex_e_val))

    title_codes = {_norm_chassis_code(c) for c in _CHASSIS_CODE_RE.findall(title_clean)}
    title_fams = {c.upper() for c in _CHASSIS_FAMILY_RE.findall(title_clean)}
    if title_codes or title_fams:
        if not (req_code in title_codes or req_fam in title_fams):
            return "mismatch"
        if not _check_variant_clauses_match(
            title_clean, req_code=req_code, req_fam=req_fam, fam_prefix=req_fam_prefix,
            req_engines=req_engines, req_lci=req_lci, req_pre_lci=req_pre_lci,
        ):
            return "mismatch"
        return "unverified" if (req_lci and has_date_restriction and not val_has_pos_lci) else "match"
    if row_excluded_others_only:
        return "match"
    return "unverified"


def _extract_torques_from_xml(
    xml_text: str,
    doc_id: str,
    doc_title: str,
    query_tokens: list[str],
    model_tokens: list[str],
) -> list[dict[str, Any]]:
    """Extracts structured torque entries from both <TIGHTENINGTORQUES> and <tigh:INCLUDE_TIGHTENING>."""
    entries: list[dict[str, Any]] = []
    q_low = [t.lower() for t in query_tokens if len(t) >= 2]
    m_low = [t.lower() for t in model_tokens if len(t) >= 2]

    # Format A: Modern Tightening_Mod (<*:INCLUDE_TIGHTENING> / standalone <*:TIGHTENING> blocks with any namespace prefix, #263, #264)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?(?:INCLUDE_TIGHTENING|TIGHTENING)\b", xml_text, re.IGNORECASE):
        inc_matches = list(
            re.finditer(
                r"<(?:[A-Za-z0-9_-]+:)?INCLUDE_TIGHTENING\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?INCLUDE_TIGHTENING>",
                xml_text,
                re.IGNORECASE | re.DOTALL,
            )
        )
        if not inc_matches:
            inc_matches = list(
                re.finditer(
                    r"<(?:[A-Za-z0-9_-]+:)?TIGHTENING\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENING>",
                    xml_text,
                    re.IGNORECASE | re.DOTALL,
                )
            )
        for m_inc in inc_matches:
            attrs = m_inc.group(1)
            inc_body = m_inc.group(2)
            m_lid = re.search(r'LINKID\s*=\s*(?:"([^"]+)"|\'([^\']+)\')', attrs, re.IGNORECASE)
            link_id = (m_lid.group(1) or m_lid.group(2) or "") if m_lid else ""
            inc_validity = _extract_validity_attr(attrs)

            tigh_blocks = list(
                re.finditer(
                    r"<(?:[A-Za-z0-9_-]+:)?TIGHTENING\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENING>",
                    inc_body,
                    re.IGNORECASE | re.DOTALL,
                )
            )
            if not tigh_blocks:
                tigh_blocks = [m_inc]

            for m_tb in tigh_blocks:
                tb_attrs = m_tb.group(1)
                tb_body = m_tb.group(2)
                validity = _extract_validity_attr(tb_attrs, fallback=inc_validity)

                component = _tag_text(tb_body, "CONNECTION")
                dimension = _tag_text(tb_body, "DIMENSION")
                # Collect ALL <REMARK> and <NOTE> elements instead of only the first (#267)
                extra_notes: list[str] = []
                for n_tag in ("REMARK", "NOTE"):
                    for m_n in re.finditer(
                        rf"<(?:[A-Za-z0-9_-]+:)?{n_tag}\b[^>]*>(.*?)</(?:[A-Za-z0-9_-]+:)?{n_tag}>",
                        tb_body,
                        re.IGNORECASE | re.DOTALL,
                    ):
                        nt = _clean_xml_inline(m_n.group(1))
                        if nt and nt not in extra_notes:
                            extra_notes.append(nt)

                values: list[str] = []
                notes_list: list[str] = []
                for m_td in re.finditer(
                    r"<(?:[A-Za-z0-9_-]+:)?TIGHTENING_DATA\b[^>]*>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENING_DATA>",
                    tb_body,
                    re.IGNORECASE | re.DOTALL,
                ):
                    td_xml = m_td.group(1)
                    desc = _tag_text(td_xml, "DESCRIPTION")
                    val = _tag_text(td_xml, "VALUE")
                    unit = _tag_text(td_xml, "UNIT")
                    txt_val = _tag_text(td_xml, "TEXTVALUE")
                    min_v = _tag_text(td_xml, "MINVALUE")
                    max_v = _tag_text(td_xml, "MAXVALUE")

                    if val:
                        num_str = f"{val} {unit}".strip()
                        values.append(f"{desc}: {num_str}" if desc else num_str)
                    elif min_v and max_v:
                        rng = f"{min_v}-{max_v} {unit}".strip()
                        values.append(f"{desc}: {rng}" if desc else rng)
                    elif min_v:
                        rng = f"min {min_v} {unit}".strip()
                        values.append(f"{desc}: {rng}" if desc else rng)
                    elif max_v:
                        rng = f"max {max_v} {unit}".strip()
                        values.append(f"{desc}: {rng}" if desc else rng)
                    elif txt_val:
                        values.append(f"{desc}: {txt_val}" if desc else txt_val)
                    elif desc:
                        notes_list.append(desc)

                for nt in extra_notes:
                    if nt not in notes_list:
                        notes_list.append(nt)

                joined_notes = "; ".join(notes_list)
                combined_text = "; ".join(p for p in (component, dimension, "; ".join(values), joined_notes, validity) if p).lower()
                if not (component or values):
                    continue

                replace_bolt = _detect_replace_bolt(combined_text)
                score = sum(2 for t in q_low if t in combined_text) + sum(1 for t in m_low if t in combined_text)
                if any(t in doc_title.lower() for t in q_low):
                    score += 1

                notes_trunc = len(joined_notes) > 400
                entries.append(
                    {
                        "doc_id": doc_id,
                        "doc_title": doc_title,
                        "link_id": link_id,
                        "component": component or doc_title,
                        "bolt_thread": dimension,
                        "torque_values": values,
                        "replace_bolt": replace_bolt,
                        "notes": joined_notes[:400],
                        **({"notes_truncated": True} if notes_trunc else {}),
                        "validity": validity[:200],
                        "_full_validity": validity,
                        "_score": score,
                    }
                )

    # Format B: Classic <TIGHTENINGTORQUES> (<TABLE>...<TBODY><ROW>) anywhere in document (not just first 600 chars!)
    for m_tt in re.finditer(
        r"<(?:[A-Za-z0-9_-]+:)?TIGHTENINGTORQUES\b[^>]*>(.*?)</(?:[A-Za-z0-9_-]+:)?TIGHTENINGTORQUES>",
        xml_text,
        re.IGNORECASE | re.DOTALL,
    ):
        tt_xml = m_tt.group(1)
        current_entry: dict[str, Any] | None = None
        current_full_validity = ""
        for m_row in re.finditer(r"<ROW\b[^>]*>(.*?)</ROW>", tt_xml, re.IGNORECASE | re.DOTALL):
            row_xml = m_row.group(1)
            if "<TYPEHEADER" in row_xml.upper() or "<TORQUEHEADER" in row_xml.upper():
                continue
            rel = _tag_text(row_xml, "RELATION")
            addr = _tag_text(row_xml, "ADDRESS")
            screw = _tag_text(row_xml, "SCREW")
            op_step = _tag_text(row_xml, "OPERATINGSTEP")
            validities = _tag_text(row_xml, "VALIDITIES")
            # Preserve multi-step torque lines inside <TORQUE><P>...</P><P>...</P></TORQUE> BEFORE flattening
            m_tq = re.search(
                r"<(?:[A-Za-z0-9_-]+:)?TORQUE(?:\s+(?:[^>/]|/(?!>))*)?>(.*?)</(?:[A-Za-z0-9_-]+:)?TORQUE>",
                row_xml,
                re.IGNORECASE | re.DOTALL,
            )
            t_vals: list[str] = []
            if m_tq:
                raw_tq = re.sub(r"</(?:[A-Za-z0-9_-]+:)?(?:P|PARAGRAPH|LI|DIV|ROW)>|<BR\s*/?>", "\n", m_tq.group(1), flags=re.IGNORECASE)
                for chunk in re.split(r"[\r\n]+", raw_tq):
                    cleaned = _clean_xml_inline(chunk)
                    if cleaned:
                        t_vals.append(cleaned)
            torque = " ".join(t_vals)
            if not (rel or torque or op_step):
                continue

            # Merge multi-step continuation rows (empty RELATION & empty SCREW) into the previous torque entry
            # ONLY when the row does NOT introduce a different link_id/address or a new/conflicting validity (#88, #265)!
            same_addr = (not addr) or (not current_entry.get("link_id")) or (addr == current_entry.get("link_id")) if current_entry is not None else False
            cur_full_val = current_full_validity.strip().lower() if current_entry is not None else ""
            same_val = (
                (not validities)
                or (bool(cur_full_val) and validities.strip().lower() == cur_full_val)
            ) if current_entry is not None else False
            if not rel and not screw and current_entry is not None and same_addr and same_val:
                for tv in t_vals:
                    step_str = f"{op_step}: {tv}" if (op_step and op_step.lower() not in tv.lower()) else tv
                    current_entry["torque_values"].append(step_str)
                if op_step and not t_vals:
                    prev_notes = current_entry.get("notes") or ""
                    current_entry["notes"] = (f"{prev_notes}; {op_step}" if prev_notes else op_step)[:240]
                cont_low = f"{op_step} {torque}".lower()
                if _detect_replace_bolt(cont_low):
                    current_entry["replace_bolt"] = True
                current_entry["_score"] += sum(2 for t in q_low if t in cont_low)
                continue

            if addr and rel.startswith(addr):
                rel_clean = rel[len(addr):].strip()
            else:
                rel_clean = rel

            combined_text = " ".join([rel_clean, screw, op_step, torque, validities]).lower()
            replace_bolt = _detect_replace_bolt(combined_text)
            score = sum(2 for t in q_low if t in combined_text) + sum(1 for t in m_low if t in combined_text)

            entry = {
                "doc_id": doc_id,
                "doc_title": doc_title,
                "link_id": addr,
                "component": rel_clean or doc_title,
                "bolt_thread": screw,
                "torque_values": t_vals,
                "replace_bolt": replace_bolt,
                "notes": op_step[:240],
                "validity": validities[:200],
                "_full_validity": validities,
                "_score": score,
            }
            entries.append(entry)
            current_entry = entry
            current_full_validity = validities

    return entries


def _extract_fluid_specs_from_xml(
    xml_text: str,
    doc_id: str,
    doc_type: str,
    doc_title: str,
    query_tokens: list[str],
    model_tokens: list[str],
) -> list[dict[str, Any]]:
    """Extracts structured fluid/technical data specs from TD, TD_OVERVIEW, SI-ENCLOSURE, SERVICEDOCUMENT, REP."""
    specs: list[dict[str, Any]] = []
    q_low = [t.lower() for t in query_tokens if len(t) >= 2]
    m_low = [t.lower() for t in model_tokens if len(t) >= 2]

    # 1. Modern <*:TD_GENERAL> blocks with any namespace prefix (#263, #271)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?TD_GENERAL\b", xml_text, re.IGNORECASE):
        for m_td in re.finditer(
            r"<(?:[A-Za-z0-9_-]+:)?TD_GENERAL\b([^>]*)>(.*?)</(?:[A-Za-z0-9_-]+:)?TD_GENERAL>",
            xml_text,
            re.IGNORECASE | re.DOTALL,
        ):
            attrs = m_td.group(1)
            body = m_td.group(2)
            validity = _extract_validity_attr(attrs)
            desc = _tag_text(body, "DESCRIPTION")
            defn = _tag_text(body, "DEFINITION")
            cond_spec = _tag_text(body, "SPECIFICATION")
            val_txt = _tag_text(body, "TEXTVALUE")
            val_num = _tag_text(body, "VALUE")
            unit = _tag_text(body, "UNIT")
            value_str = f"{val_num} {unit}".strip() if val_num else val_txt
            if not value_str:
                value_str = _tag_text(body, "TECHNICALDATA")
            if not (desc or value_str):
                continue
            combined = " ".join([desc, defn, cond_spec, value_str, validity, doc_title]).lower()
            score = sum(2 for t in q_low if t in combined) + sum(2 for t in m_low if t in combined)
            if score == 0 and (q_low or m_low):
                continue
            spec_rec: dict[str, Any] = {
                "doc_id": doc_id,
                "doc_type": doc_type,
                "doc_title": doc_title,
                "parameter": f"{desc} — {cond_spec}".strip(" —") if cond_spec and cond_spec.lower() != desc.lower() else desc,
                "value": value_str[:200],
                "validity": validity[:200],
                "_full_validity": validity,
                "_score": score,
            }
            if defn:
                spec_rec["definition"] = defn[:240]
            specs.append(spec_rec)
            if len(specs) >= 25:
                break

    # 2. Classic <TECHNICALDATA> table rows anywhere in document (#268, #269, #270)
    if re.search(r"<(?:[A-Za-z0-9_-]+:)?TECHNICALDATA\b", xml_text, re.IGNORECASE):
        doc_hdr = _doc_header_slice(xml_text)
        doc_val = _tag_text(doc_hdr, "VALIDITY") or _tag_text(doc_hdr, "VALIDITYINFO")
        td_rows: list[dict[str, Any]] = []
        for m_row in re.finditer(r"<ROW\b([^>]*)>(.*?)</ROW>", xml_text, re.IGNORECASE | re.DOTALL):
            rattrs = m_row.group(1)
            rxml = m_row.group(2)
            rel = _tag_text(rxml, "RELATION")
            unit = _tag_text(rxml, "UNIT")
            meas = _tag_text(rxml, "MEASURE")
            row_val = (
                _extract_validity_attr(rattrs)
                or _tag_text(rxml, "VALIDITIES")
                or _tag_text(rxml, "VALIDITY")
            )
            eff_val = row_val or doc_val
            if not (rel and (meas or unit)):
                continue
            unit_present = bool(unit and re.search(rf"(?<![A-Za-z]){re.escape(unit)}(?![A-Za-z0-9])", meas, re.IGNORECASE))
            val = f"{meas} {unit}".strip() if (unit and not unit_present) else (meas or unit)
            combined = f"{rel} {val} {eff_val} {doc_title}".lower()
            score = sum(2 for t in q_low if t in combined) + sum(1 for t in m_low if t in combined)
            if (q_low or m_low) and score == 0:
                continue
            td_rows.append(
                {
                    "doc_id": doc_id,
                    "doc_type": doc_type,
                    "doc_title": doc_title,
                    "parameter": rel[:200],
                    "value": val[:200],
                    "validity": eff_val[:200],
                    "_full_validity": eff_val,
                    "_score": score,
                }
            )
        td_rows.sort(key=lambda r: r["_score"], reverse=True)
        specs.extend(td_rows[:25])

    # 3. Operating fluid approvals / viscosity / capacities from MATCHING lines only (#272)
    if not specs:
        plain = _strip_xml_readable(xml_text[:180000])
        matched_lines: list[str] = []
        for ln in plain.splitlines():
            ln_low = ln.lower()
            if len(ln) < 12 or len(ln) > 320:
                continue
            hit_q = any(t in ln_low for t in q_low) if q_low else False
            hit_m = any(t in ln_low for t in m_low) if m_low else False
            hit_spec = bool(
                re.search(
                    r"longlife|sae[ \t]+\d+w|capacity|filling|coolant|atf|dexron|hypoid|dot[ \t]*4|r134a|r1234yf|\d+[.,]\d+[ \t]+l\b",
                    ln_low,
                )
            )
            if (hit_q and hit_spec) or (hit_m and hit_q) or (not q_low and hit_m and hit_spec):
                if ln not in matched_lines:
                    matched_lines.append(ln)
            if len(matched_lines) >= 8:
                break

        scope_text = "\n".join(matched_lines) if (matched_lines or q_low) else plain
        approvals = sorted(
            set(
                re.findall(
                    r"\b(?:BMW[ \t]+)?Longlife[- ]?\d{2}(?:[ \t]*FE\+?)?(?=$|[\s,.;:)\]/])",
                    scope_text,
                    re.IGNORECASE,
                )
            )
        )
        viscosities = sorted(set(re.findall(r"\bSAE[ \t]+\d+W-\d+\b|\b\d+W-\d{2}\b", scope_text, re.IGNORECASE)))
        capacities = sorted(
            set(re.findall(r"\b\d+(?:[.,]\d+)?[ \t]+(?:litres?|liters?|ml|qt|l)\b", scope_text, re.IGNORECASE))
        )[:10]

        if approvals or viscosities or capacities or matched_lines:
            summary_parts: list[str] = []
            if approvals:
                summary_parts.append("Approvals: " + ", ".join(approvals[:8]))
            if viscosities:
                summary_parts.append("Viscosities: " + ", ".join(viscosities[:8]))
            if capacities:
                summary_parts.append("Capacities: " + ", ".join(capacities[:6]))
            type_bonus = 6 if doc_type in ("SIT", "TD") else (2 if doc_type == "INTRO" else 0)
            score = (
                type_bonus
                + (4 if approvals else 0)
                + (2 if viscosities else 0)
                + (2 if capacities else 0)
                + sum(2 for t in m_low if t in plain.lower())
            )
            hdr_s3 = _doc_header_slice(xml_text)
            doc_val_s3 = _tag_text(hdr_s3, "VALIDITY") or _tag_text(hdr_s3, "VALIDITYINFO")
            specs.append(
                {
                    "doc_id": doc_id,
                    "doc_type": doc_type,
                    "doc_title": doc_title,
                    "parameter": doc_title or "Operating fluid specification",
                    "value": " | ".join(summary_parts) if summary_parts else matched_lines[0],
                    "validity": doc_val_s3[:200],
                    "_full_validity": doc_val_s3,
                    "approvals": approvals[:10],
                    "viscosities": viscosities[:10],
                    "capacities": capacities[:10],
                    "highlights": matched_lines[:5],
                    "_score": score,
                }
            )

    return specs


class IstaKnowledgeBase:
    """Fast read-only native FTS5 client over ISTA+ 4.62.11 SQLiteDBs."""

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._local = threading.local()
        self._conn_lock = threading.Lock()
        self._all_conns: list[tuple[int, sqlite3.Connection]] = []
        ref = weakref.ref(self)

        def _atexit_close() -> None:
            inst = ref()
            if inst is not None:
                inst.close()

        self._atexit_cb = _atexit_close
        atexit.register(self._atexit_cb)

    @property
    def _lang(self) -> str:
        raw = str(getattr(self.cfg.vehicle, "default_language", "ENGB") or "ENGB").strip().upper()
        return raw if re.fullmatch(r"[A-Z0-9_]{2,16}", raw) else "ENGB"

    @property
    def xml_engb_label(self) -> str:
        return f"xmlvalueprimitive_{self._lang}"

    @property
    def stream_engb_label(self) -> str:
        return f"streamdataprimitive_{self._lang}"

    @property
    def xml_engb_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / f"xmlvalueprimitive_{self._lang}.sqlite"

    @property
    def xml_other_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_OTHER.sqlite"

    @property
    def stream_other_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / "streamdataprimitive_OTHER.sqlite"

    @property
    def stream_engb_path(self) -> Path:
        return self.cfg.paths.ista_sqlitedbs / f"streamdataprimitive_{self._lang}.sqlite"

    def _get_conn(self, path: Path) -> sqlite3.Connection:
        """Returns a thread-local cached read-only SQLite connection for `path` (reaping dead-thread handles)."""
        conns: dict[str, sqlite3.Connection] | None = getattr(self._local, "conns", None)
        if conns is None:
            conns = {}
            self._local.conns = conns
        key = str(path.resolve()) if path.exists() else str(path)
        con = conns.get(key)
        if con is not None:
            try:
                con.execute("SELECT 1")
                return con
            except sqlite3.Error:
                conns.pop(key, None)
                try:
                    con.close()
                except Exception:
                    pass
                with self._conn_lock:
                    self._all_conns = [(tid, c) for (tid, c) in self._all_conns if c is not con]

        con = _open_ro(path)
        conns[key] = con
        cur_tid = threading.get_ident()
        with self._conn_lock:
            # Prune connections belonging to terminated threads so long-running pools never leak SQLite FDs
            if len(self._all_conns) > 16:
                alive_tids = {t.ident for t in threading.enumerate()}
                kept: list[tuple[int, sqlite3.Connection]] = []
                for tid, old_c in self._all_conns:
                    if tid in alive_tids:
                        kept.append((tid, old_c))
                    else:
                        try:
                            old_c.close()
                        except Exception:
                            pass
                self._all_conns = kept
            self._all_conns.append((cur_tid, con))
        return con

    def close(self) -> None:
        """Closes all cached read-only SQLite connections across threads."""
        try:
            atexit.unregister(self._atexit_cb)
        except Exception:
            pass
        with self._conn_lock:
            conns: dict[str, sqlite3.Connection] | None = getattr(self._local, "conns", None)
            if conns:
                for con in list(conns.values()):
                    try:
                        con.close()
                    except Exception:
                        pass
                conns.clear()
            for _, con in self._all_conns:
                try:
                    con.close()
                except Exception:
                    pass
            self._all_conns.clear()

    def health(self) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True, "databases": {}}
        for label, path, ver_table, data_table, required in (
            (self.xml_engb_label, self.xml_engb_path, "RG_VERSION_XMLVALUEPRIMITIVE", "xmlvalueprimitive", True),
            ("xmlvalueprimitive_OTHER", self.xml_other_path, "RG_VERSION_XMLVALUEPRIMITIVE", "xmlvalueprimitive", True),
            ("streamdataprimitive_OTHER", self.stream_other_path, "RG_VERSION_STREAMDATAPRIMITIVE", "streamdataprimitive", True),
            (self.stream_engb_label, self.stream_engb_path, "RG_VERSION_STREAMDATAPRIMITIVE", "streamdataprimitive", False),
        ):
            try:
                con = self._get_conn(path)
                ver = con.execute(f"SELECT * FROM {ver_table} LIMIT 1").fetchall()
                # Also verify actual data table exists and is readable (#399)
                con.execute(f"SELECT 1 FROM {data_table} LIMIT 1").fetchone()
                out["databases"][label] = {
                    "ok": True,
                    "size_gb": round(path.stat().st_size / (1024**3), 2),
                    "version": ver[0] if ver else None,
                }
            except Exception as e:
                if required:
                    out["ok"] = False
                out["databases"][label] = {"ok": False, "optional": not required, "error": str(e)}
        return out

    def _fetch_raw_document(
        self,
        doc_id: str,
        source_db: str = "",
    ) -> tuple[str, str]:
        """Fetches raw decoded XML text and source DB label by exact `doc_id`."""
        fetch_errs: list[str] = []
        self._local.last_fetch_errors = fetch_errs
        doc_id_clean = str(doc_id or "").replace("\x00", "").strip()
        if not doc_id_clean:
            return "", ""

        src_pref = (source_db or "").strip().lower()
        if src_pref in ("other", "xmlvalueprimitive_other"):
            db_order = (
                ("xmlvalueprimitive_OTHER", self.xml_other_path),
                (self.xml_engb_label, self.xml_engb_path),
            )
        else:
            db_order = (
                (self.xml_engb_label, self.xml_engb_path),
                ("xmlvalueprimitive_OTHER", self.xml_other_path),
            )

        # Evaluate newest revision across ALL candidate DBs FIRST so a newer tombstone (deleted=1) in DB #2
        # can NEVER be resurrected by an older live row in DB #1!
        max_tombstone_mod: int | None = None
        live_candidates: list[tuple[int, str, sqlite3.Connection, int, int]] = []
        for idx, (db_label, db_path) in enumerate(db_order):
            if not db_path.exists():
                continue
            try:
                con = self._get_conn(db_path)
                # Fetch lightweight metadata (NO data/compressed_data blobs!) across ALL matching revisions so 51+ versions
                # always select the true newest active revision without reading multi-MB blobs (#80).
                latest_state = self._find_latest_revision_state(con, doc_id_clean)
                if latest_state is None:
                    continue
                win_rowid, win_mod, is_live = latest_state
                if not is_live:
                    if max_tombstone_mod is None or win_mod > max_tombstone_mod:
                        max_tombstone_mod = win_mod
                    continue
                live_candidates.append((idx, db_label, con, win_rowid, win_mod))
            except sqlite3.DatabaseError as exc:
                fetch_errs.append(f"{db_label}: {exc}")
                continue
        if not src_pref and len(live_candidates) > 1:
            live_candidates.sort(key=lambda item: (-item[4], item[0]))
        for _idx, db_label, con, win_rowid, win_mod in live_candidates:
            if max_tombstone_mod is not None and win_mod <= max_tombstone_mod:
                continue
            try:
                best = con.execute(
                    "SELECT data, compressed_data FROM xmlvalueprimitive WHERE rowid = ?",
                    (win_rowid,),
                ).fetchone()
                if best is not None:
                    xml_text = _decode_xml_payload(best[0], best[1])
                    if xml_text:
                        return xml_text, db_label
            except sqlite3.DatabaseError as exc:
                fetch_errs.append(f"{db_label}: {exc}")
                continue
        return "", ""

    @staticmethod
    def _find_latest_revision_state(con: sqlite3.Connection, doc_id: str) -> tuple[int, int, bool] | None:
        """Returns `(rowid, modified, is_live)` for the newest revision of `doc_id` by `(modified, rowid)`, or `None` if absent."""
        esc_id = doc_id.replace('"', '""')
        meta_rows = con.execute(
            "SELECT rowid, id, modified, deleted FROM xmlvalueprimitive WHERE id MATCH ?",
            (f'"{esc_id}"',),
        ).fetchall()
        all_revs = [
            (int(r[0]), _safe_int(r[2], 0), str(r[3]))
            for r in meta_rows
            if str(r[1]) == doc_id
        ]
        if not all_revs:
            return None
        all_revs.sort(key=lambda item: (item[1], item[0]), reverse=True)
        newest_rid, newest_mod, newest_del = all_revs[0]
        return (newest_rid, newest_mod, newest_del in ("0", "", "None"))

    @staticmethod
    def _find_latest_live_revision(con: sqlite3.Connection, doc_id: str) -> tuple[int, int] | None:
        """Returns `(rowid, modified)` for the newest revision of `doc_id` by `(modified, rowid)`, or `None` if tombstoned (`deleted != 0`)."""
        st = IstaKnowledgeBase._find_latest_revision_state(con, doc_id)
        if st is None or not st[2]:
            return None
        return (st[0], st[1])

    def _missing_xml_dbs_error(self, **extra: Any) -> dict[str, Any] | None:
        """Returns a standardized error payload when neither language nor OTHER ISTA XML SQLite DB exists."""
        if self.xml_engb_path.exists() or self.xml_other_path.exists():
            return None
        return {
            "ok": False,
            "error": (
                f"No ISTA XML SQLite databases found under {self.cfg.paths.ista_sqlitedbs} "
                f"({self.xml_engb_path.name} / {self.xml_other_path.name})."
            ),
            **extra,
        }

    def _search_ebo_con_dbs(
        self,
        fts_q: str,
        *,
        want_type: str,
        model_filter: str,
        limit: int,
        db_errors: list[str],
    ) -> list[dict[str, Any]]:
        """Runs fallback EBO/CON search across OTHER then primary language DB, filtering explicit model mismatches (#396)."""
        out: list[dict[str, Any]] = []
        for db_p, lbl in (
            (self.xml_other_path, "xmlvalueprimitive_OTHER"),
            (self.xml_engb_path, self.xml_engb_label),
        ):
            try:
                hits = self._search_db(db_p, fts_q, want_type=want_type, limit=limit, source_label=lbl)
            except sqlite3.DatabaseError as exc:
                db_errors.append(f"{lbl}: {exc}")
                continue
            if model_filter:
                hits = [
                    h for h in hits
                    if _assess_model_validity(str(h.get("validity") or ""), h.get("title") or "", model_filter) != "mismatch"
                ]
            if hits:
                out.extend(hits)
            if len(out) >= limit:
                break
        return out

    def _search_db(
        self,
        db_path: Path,
        fts_q: str,
        *,
        want_type: str = "",
        limit: int = 20,
        source_label: str = "",
    ) -> list[dict[str, Any]]:
        if not db_path.exists() or not fts_q:
            return []
        label = source_label or self.xml_engb_label
        con = self._get_conn(db_path)
        lim = max(1, min(limit, 50))
        if want_type in ("TOOL", "INTRO", "HINT"):
            fetch_lim = min(max(lim * 10, 40), 120)
        elif want_type:
            fetch_lim = min(lim * 3, 60)
        else:
            fetch_lim = min(lim * 2, 50)

        # Two-phase BM25 query with progressive batch expansion (#22, #388, #389):
        # Expands candidate window if deleted rows, duplicate revisions, or want_type filtering leave < lim matches.
        by_rowid: dict[int, Any] = {}
        processed_rids: set[int] = set()
        results: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        batch_lim = fetch_lim
        query_deadline = time.monotonic() + 15.0
        con.set_progress_handler(lambda: 1 if time.monotonic() >= query_deadline else 0, 50000)
        try:
            for _pass in range(3):
                rowid_rows = con.execute(
                    "SELECT rowid FROM xmlvalueprimitive "
                    "WHERE xmlvalueprimitive MATCH ? "
                    "ORDER BY bm25(xmlvalueprimitive) "
                    "LIMIT ?",
                    (fts_q, batch_lim),
                ).fetchall()
                if not rowid_rows:
                    return []
                rids = [r[0] for r in rowid_rows]
                new_rids = [rid for rid in rids if rid not in by_rowid]
                if new_rids:
                    placeholders = ",".join("?" for _ in new_rids)
                    raw_rows = con.execute(
                        f"SELECT rowid, id, deleted, substr(data, 1, 8000), "
                        f"CASE WHEN data IS NULL OR length(data) = 0 OR trim(substr(data, 1, 256)) = '' THEN compressed_data ELSE NULL END, modified "
                        f"FROM xmlvalueprimitive WHERE rowid IN ({placeholders})",
                        new_rids,
                    ).fetchall()
                    for r in raw_rows:
                        by_rowid[r[0]] = r

                for rid in rids:
                    if rid in processed_rids:
                        continue
                    processed_rids.add(rid)
                    row = by_rowid.get(rid)
                    if row is None:
                        continue
                    _, doc_id, deleted, data_head, cdata, mod_val = row
                    if str(deleted) not in ("0", "", "None"):
                        continue
                    sid = str(doc_id)
                    if sid in seen_ids:
                        continue
                    # Lightweight metadata check for newer revision or tombstone of this doc_id (#58)
                    latest_rev = self._find_latest_live_revision(con, sid)
                    if latest_rev is None:
                        seen_ids.add(sid)
                        continue
                    win_rid, win_mod = latest_rev
                    if (win_mod, win_rid) > (_safe_int(mod_val, 0), int(rid)):
                        # Verify the newer active revision still matches the search query (#58)
                        still_matches = con.execute(
                            "SELECT 1 FROM xmlvalueprimitive WHERE rowid = ? AND xmlvalueprimitive MATCH ?",
                            (win_rid, fts_q),
                        ).fetchone()
                        if still_matches is None:
                            seen_ids.add(sid)
                            continue
                        nr = con.execute(
                            "SELECT substr(data, 1, 8000), "
                            "CASE WHEN data IS NULL OR length(data) = 0 OR trim(substr(data, 1, 256)) = '' THEN compressed_data ELSE NULL END "
                            "FROM xmlvalueprimitive WHERE rowid = ?",
                            (win_rid,),
                        ).fetchone()
                        if nr is not None:
                            data_head, cdata = nr[0], nr[1]
                    xml_text = _decode_xml_payload(data_head, cdata)
                    if not xml_text:
                        continue
                    meta = _extract_doc_meta(xml_text)

                    # Enforce accurate doc_type filtering (while allowing multi-container types like AZD/SBS/TD)
                    if want_type:
                        full_up = xml_text.upper()
                        head_up = full_up[:1800]
                        if want_type == "AZD":
                            has_tigh_in_head = (
                                meta["doc_type"] in ("AZD", "REP")
                                or "INCLUDE_TIGHTENING" in full_up
                                or "TIGHTENING_DATA" in full_up
                                or "TIGHTENINGTORQUE" in full_up
                                or "<TIGH:" in full_up
                            )
                            if not has_tigh_in_head and cdata is None and data_head is not None and len(data_head) >= 8000:
                                # Long uncompressed doc (including UTF-16 BLOBs) may carry tightening markers past the 8000-byte preview
                                full_row = con.execute(
                                    "SELECT data FROM xmlvalueprimitive WHERE rowid = ?",
                                    (win_rid,),
                                ).fetchone()
                                if full_row is not None and full_row[0] is not None:
                                    full_doc_up = _decode_xml_payload(full_row[0], None).upper()
                                    has_tigh_in_head = (
                                        "<TIGH:" in full_doc_up
                                        or "INCLUDE_TIGHTENING" in full_doc_up
                                        or "TIGHTENING_DATA" in full_doc_up
                                        or "TIGHTENINGTORQUE" in full_doc_up
                                    )
                            if not has_tigh_in_head:
                                continue
                        elif want_type == "TD":
                            if meta["doc_type"] != "TD" and "TD_GENERAL" not in head_up and "TD_OVERVIEW" not in head_up and "TECHNICALDATA" not in head_up:
                                continue
                        elif want_type == "SBS":
                            pass  # Operating fluids span SIT (SI-ENCLOSURE/SERVICEDOCUMENT), TD, REP, INTRO
                        elif meta["doc_type"] != want_type:
                            continue

                    seen_ids.add(sid)
                    snippet = _strip_xml_readable(xml_text[:4000])[:280]
                    item: dict[str, Any] = {
                        "doc_id": sid,
                        "source_db": label,
                        "doc_type": meta["doc_type"],
                        "root_tag": meta["root_tag"],
                        "title": meta["title"],
                        "snippet": snippet,
                    }
                    if meta["validity"]:
                        item["validity"] = meta["validity"]
                    if meta["aw_number"]:
                        item["aw_number"] = meta["aw_number"]
                    results.append(item)
                    if len(results) >= lim:
                        break

                if len(results) >= lim or len(rowid_rows) < batch_lim:
                    break
                batch_lim = min(batch_lim * 4, 800)
        finally:
            con.set_progress_handler(None, 0)
        return results

    def _resolve_component_ids_for_query(self, query: str, model_filter: str = "") -> list[str]:
        """Resolves BMW ECU acronyms (e.g. 'BDC') to schematic component IDs (e.g. 'A258')."""
        tokens = [t.upper() for t in re.findall(r"[A-Za-z0-9_-]+", query)]
        found: list[str] = []
        for tok in tokens:
            for cid in _ECU_ACRONYM_TO_COMPONENT.get(tok, []):
                if cid not in found:
                    found.append(cid)
        if found:
            return found

        # Dynamic discovery: check matching SSP/PIB docs for component IDs in titles/links
        q_fts = _fts_sanitize(query)
        m_fts = _expand_model_filter_fts(model_filter)
        if not q_fts:
            return []
        full_q = f"({q_fts} AND {m_fts})" if m_fts else f"({q_fts})"
        for tag in ('"PINASSIGNMENTS"', '"svg"'):
            try:
                hits = self._search_db(self.xml_engb_path, f"{full_q} AND {tag}", limit=3, source_label=self.xml_engb_label)
            except sqlite3.DatabaseError:
                continue
            for h in hits:
                m_cid = re.search(r"\b([A-Z]\d+(?:\*[0-9A-Za-z]+)?)\b", h.get("title") or "")
                if m_cid and m_cid.group(1) not in found:
                    found.append(m_cid.group(1))
            if found:
                break
        return found[:5]

    def search_documents(
        self,
        query: str,
        *,
        info_type: str = "",
        model_filter: str = "",
        limit: int = 20,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 50))
        q_fts = _fts_sanitize(query)
        m_fts = _expand_model_filter_fts(model_filter)
        base_q = f"({q_fts}) AND ({m_fts})" if (q_fts and m_fts) else (q_fts or m_fts)
        if not base_q:
            return {"ok": False, "error": "Empty search query"}
        missing_err = self._missing_xml_dbs_error(query=query, count=0, results=[])
        if missing_err is not None:
            return missing_err

        raw_type = info_type.strip().upper()
        want_type = "" if raw_type == "ALL" else raw_type
        if want_type == "FKB":
            want_type = "FEB"
        elif want_type == "TED":
            want_type = "TD"
        elif want_type == "SBT":
            want_type = "SIT"
        valid_info_types = set(INFO_TYPE_FTS_CLAUSE.keys()) | {
            "", "ALL", "SSP", "PIB", "EBO", "CON", "FUB", "FEB", "FKB", "AZD", "TD", "TED", "SBS", "SIT", "SBT", "REP", "TOOL", "INTRO", "HINT",
        }
        if raw_type not in valid_info_types:
            hint_abl = " For ISTA ABL testmodules, use ista_abl_session(action='catalog')." if raw_type == "ABL" else ""
            return {
                "ok": False,
                "error": f"Unsupported ISTA info_type '{info_type}'. Valid: {sorted(t for t in valid_info_types if t)}.{hint_abl}",
                "query": query,
                "count": 0,
                "results": [],
            }

        tag_clause = INFO_TYPE_FTS_CLAUSE.get(raw_type) or INFO_TYPE_FTS_CLAUSE.get(want_type, "")
        fts_q = f"({base_q}) AND {tag_clause}" if tag_clause else base_q

        db_errors: list[str] = []
        results: list[dict[str, Any]] = []
        if self.xml_engb_path.exists():
            try:
                results = self._search_db(
                    self.xml_engb_path,
                    fts_q,
                    want_type=want_type,
                    limit=limit,
                    source_label=self.xml_engb_label,
                )
            except sqlite3.DatabaseError as exc:
                db_errors.append(f"{self.xml_engb_label}: {exc}")

        # Fallback/supplement from xmlvalueprimitive_OTHER when primary language DB is missing/corrupt, yielded 0 hits, or for diagram types (#133, #175)
        if self.xml_other_path.exists() and (
            not self.xml_engb_path.exists()
            or bool(db_errors)
            or not results
            or (want_type in ("EBO", "CON", "SSP") and len(results) < limit)
        ):
            try:
                seen = {r["doc_id"] for r in results}
                other_hits = self._search_db(
                    self.xml_other_path,
                    fts_q,
                    want_type=want_type,
                    limit=limit,
                    source_label="xmlvalueprimitive_OTHER",
                )
                for item in other_hits:
                    if len(results) >= limit:
                        break
                    if item["doc_id"] not in seen:
                        seen.add(item["doc_id"])
                        results.append(item)
            except sqlite3.DatabaseError as exc:
                db_errors.append(f"xmlvalueprimitive_OTHER: {exc}")

        if not results and db_errors and len(db_errors) >= (int(self.xml_engb_path.exists()) + int(self.xml_other_path.exists())):
            return {
                "ok": False,
                "error": f"ISTA SQLite database read failed: {'; '.join(db_errors)}",
                "query": query,
                "count": 0,
                "results": [],
            }

        # For EBO/CON: modern ISTA XML in OTHER rarely embeds chassis codes or English ECU names (only component IDs like A258)
        model_filter_relaxed = False
        if not results and want_type in ("EBO", "CON") and tag_clause:
            if m_fts and q_fts:
                no_model_q = f"({q_fts}) AND {tag_clause}"
                hits = self._search_ebo_con_dbs(
                    no_model_q, want_type=want_type, model_filter=model_filter, limit=limit, db_errors=db_errors
                )
                if hits:
                    model_filter_relaxed = True
                    results.extend(hits)
            if not results and q_fts:
                resolved_ids = self._resolve_component_ids_for_query(query, model_filter=model_filter)
                if resolved_ids:
                    id_clause = " OR ".join(_fts_sanitize(cid) for cid in resolved_ids if _fts_sanitize(cid))
                    if id_clause:
                        res_q = f"({id_clause}) AND {tag_clause}"
                        hits = self._search_ebo_con_dbs(
                            res_q, want_type=want_type, model_filter=model_filter, limit=limit, db_errors=db_errors
                        )
                        if hits:
                            if model_filter:
                                model_filter_relaxed = True
                            results.extend(hits)
                            fts_q = res_q

        # Fallback without strict tag clause ONLY for thematic/non-root info types (like SBS)
        if not results and tag_clause and want_type == "SBS":
            try:
                results = self._search_db(
                    self.xml_engb_path,
                    base_q,
                    want_type=want_type,
                    limit=limit,
                    source_label=self.xml_engb_label,
                )
            except sqlite3.DatabaseError as exc:
                db_errors.append(f"{self.xml_engb_label}: {exc}")

        # Deduplicate while preserving BM25 order
        deduped: list[dict[str, Any]] = []
        seen_final: set[str] = set()
        for item in results:
            if item["doc_id"] not in seen_final:
                seen_final.add(item["doc_id"])
                deduped.append(item)
                if len(deduped) >= limit:
                    break

        if not deduped and db_errors:
            return {
                "ok": False,
                "error": f"ISTA SQLite database read failed: {'; '.join(db_errors)}",
                "db_errors": db_errors,
                "query": query,
                "count": 0,
                "results": [],
            }

        out_res: dict[str, Any] = {
            "ok": True,
            "query": query,
            "fts_query": fts_q,
            "info_type": info_type,
            "model_filter": model_filter,
            "count": len(deduped),
            "results": deduped,
        }
        if db_errors:
            out_res["partial"] = True
            out_res["db_errors"] = db_errors
        if model_filter_relaxed:
            out_res["model_filter_relaxed"] = True
        return out_res

    def get_document(
        self,
        doc_id: str,
        *,
        source_db: str = "",
        export_raw: bool = True,
        export_streams: bool = False,
        export_media: bool = False,
        max_media: int = 12,
        max_chars: int = 12000,
    ) -> dict[str, Any]:
        doc_id_clean = str(doc_id or "").strip()
        if not doc_id_clean:
            return {"ok": False, "error": "doc_id is required"}
        missing_err = self._missing_xml_dbs_error(doc_id=doc_id_clean)
        if missing_err is not None:
            return missing_err

        self._local.last_fetch_errors = []
        xml_text, resolved_source_db = self._fetch_raw_document(doc_id_clean, source_db=source_db)
        fetch_errs = list(getattr(self._local, "last_fetch_errors", None) or [])
        if not xml_text:
            if fetch_errs:
                return {"ok": False, "error": f"ISTA SQLite database read failed while loading '{doc_id}': {'; '.join(fetch_errs)}", "db_errors": fetch_errs}
            return {"ok": False, "error": f"Document ID '{doc_id}' not found in ISTA XML databases."}
        source_db = resolved_source_db

        meta = _extract_doc_meta(xml_text)
        plain = _strip_xml_readable(xml_text)
        stream_refs, graphic_refs = _extract_assets(xml_text)
        safe_id = _unique_doc_slug(doc_id_clean, source_db=source_db)

        max_chars = max(200, min(int(max_chars), 200_000))
        root_local = (meta["root_tag"] or "").split(":")[-1].lower()
        is_svg_doc = root_local == "svg"
        exported_path = ""
        if export_raw:
            ext = ".svg" if is_svg_doc else ".xml"
            out_p = self.cfg.paths.exports_dir / f"ista_{meta['doc_type'].lower()}_{safe_id}{ext}"
            atomic_write_text(out_p, xml_text, encoding="utf-8")
            exported_path = str(out_p)

        do_media = bool(export_streams or export_media)
        media_cap = max(1, min(int(max_media), 40))
        max_total_media_bytes = 128 * 1024 * 1024  # 128 MiB aggregate cap per call across all exported streams/assets
        total_exported_bytes = 0
        media_budget_exceeded = False
        exported_streams: list[dict[str, Any]] = []
        exported_media: list[dict[str, Any]] = []
        media_errors: list[dict[str, Any]] = []

        if do_media:
            media_dir = self.cfg.paths.exports_dir / f"doc_media_{safe_id}"
            # 1. Referenced numeric stream IDs: count media_cap against SUCCESSFUL exports (not missing/failed streams, #81, #406)
            for sid in stream_refs[: max(media_cap * 3, 20)]:
                if len(exported_media) >= media_cap:
                    break
                rem_budget = max_total_media_bytes - total_exported_bytes
                if rem_budget <= 0:
                    media_budget_exceeded = True
                    break
                sres = self.export_stream_asset(sid, out_dir=media_dir, max_bytes=rem_budget)
                if sres.get("ok"):
                    sz = int(sres.get("size_bytes") or 0)
                    total_exported_bytes += sz
                    exported_streams.append(sres)
                    exported_media.append({
                        "kind": "stream",
                        "ref": str(sid),
                        "extension": sres["extension"],
                        "size_bytes": sz,
                        "path": sres["path"],
                    })
                elif sres.get("budget_exceeded"):
                    media_budget_exceeded = True
                    break
                else:
                    media_errors.append({"ref": str(sid), "error": str(sres.get("error") or "export failed")})

            # 2. Inline embedded <svg>...</svg> technical illustrations inside non-SVG XML documents
            if (not media_budget_exceeded) and len(exported_media) < media_cap and (not is_svg_doc) and "<svg" in xml_text.lower():
                for idx, m_svg in enumerate(re.finditer(r"<svg\b[^>]*>.*?</svg>", xml_text, re.IGNORECASE | re.DOTALL), start=1):
                    if len(exported_media) >= media_cap:
                        break
                    svg_body = m_svg.group(0)
                    sz = len(svg_body.encode("utf-8"))
                    if total_exported_bytes + sz > max_total_media_bytes:
                        media_budget_exceeded = True
                        break
                    svg_p = media_dir / f"inline_{idx}.svg"
                    atomic_write_text(svg_p, svg_body, encoding="utf-8")
                    total_exported_bytes += sz
                    exported_media.append({
                        "kind": "inline_svg",
                        "ref": f"inline_svg_{idx}",
                        "extension": ".svg",
                        "size_bytes": sz,
                        "path": str(svg_p),
                    })

            # 3. Embedded data:image/*;base64,... URIs (if present in REP/FUB/SIT HTML fragments)
            if (not media_budget_exceeded) and len(exported_media) < media_cap and "data:image/" in xml_text.lower():
                import base64
                for idx, m_b64 in enumerate(
                    re.finditer(r"data:image/(png|jpeg|jpg|gif|webp|svg\+xml);base64,([A-Za-z0-9+/=\r\n]{32,})(?=[\"'<> \t)]|$)", xml_text, re.IGNORECASE),
                    start=1,
                ):
                    if len(exported_media) >= media_cap:
                        break
                    fmt = m_b64.group(1).lower()
                    ext_b = ".svg" if "svg" in fmt else (".jpg" if fmt == "jpeg" else f".{fmt}")
                    try:
                        raw_img = base64.b64decode(re.sub(r"\s+", "", m_b64.group(2)), validate=True)
                        if not raw_img:
                            continue
                        if total_exported_bytes + len(raw_img) > max_total_media_bytes:
                            media_budget_exceeded = True
                            break
                        img_p = media_dir / f"embedded_{idx}{ext_b}"
                        atomic_write_bytes(img_p, raw_img)
                        total_exported_bytes += len(raw_img)
                        exported_media.append({
                            "kind": "embedded_base64",
                            "ref": f"embedded_{idx}",
                            "extension": ext_b,
                            "size_bytes": len(raw_img),
                            "path": str(img_p),
                        })
                    except Exception:
                        continue

            # 4. If the document itself is an SVG wiring/component diagram and export_raw was False, export it once as media
            if (not media_budget_exceeded) and len(exported_media) < media_cap and is_svg_doc and not exported_path:
                sz = len(xml_text.encode("utf-8"))
                if total_exported_bytes + sz <= max_total_media_bytes:
                    svg_p = media_dir / f"diagram_{safe_id}.svg"
                    atomic_write_text(svg_p, xml_text, encoding="utf-8")
                    total_exported_bytes += sz
                    exported_media.append({
                        "kind": "document_svg",
                        "ref": doc_id_clean,
                        "extension": ".svg",
                        "size_bytes": sz,
                        "path": str(svg_p),
                    })
                else:
                    media_budget_exceeded = True

        out: dict[str, Any] = {
            "ok": True,
            "doc_id": str(doc_id_clean),
            "source_db": source_db,
            "doc_type": meta["doc_type"],
            "root_tag": meta["root_tag"],
            "title": meta["title"],
            **({"media_total_bytes": total_exported_bytes, "media_budget_exceeded": media_budget_exceeded} if do_media else {}),
            "validity": meta["validity"],
            "aw_number": meta["aw_number"],
            "raw_length": len(xml_text),
            "exported_path": exported_path,
            "stream_refs": stream_refs,
            "graphic_refs": graphic_refs,
            "exported_streams": exported_streams,
            "exported_media": exported_media,
            **({"media_errors": media_errors} if media_errors else {}),
            "text": plain[:max_chars] + ("\n... [truncated]" if len(plain) > max_chars else ""),
        }
        if meta["doc_type"] == "PIB":
            out["parsed_pinout"] = parse_pinout_table(xml_text)
        return out

    def export_stream_asset(
        self,
        stream_id: int,
        *,
        out_dir: Path | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        try:
            sid_int = parse_strict_int(
                stream_id,
                field_name="stream_id",
                min_value=1,
                max_value=9_223_372_036_854_775_807,
            )
        except ValueError:
            return {"ok": False, "error": f"Invalid stream_id '{stream_id}' (must be a positive 64-bit integer)"}

        # Pick the newest revision WITHIN each SQLite DB by (modified, rowid), then compare DB winners
        # strictly by modified (never comparing unrelated rowids across two separate SQLite files!).
        # On equal modified across DBs, a tombstone wins over live; otherwise DB priority (OTHER then LANG) breaks ties.
        db_winners: list[tuple[int, int, str, bytes | None, bool]] = []  # (r_mod, db_prio, label, r_blob, r_live)
        stream_db_errors: list[str] = []
        for db_idx, (label, db_path) in enumerate((
            ("streamdataprimitive_OTHER", self.stream_other_path),
            (self.stream_engb_label, self.stream_engb_path),
        )):
            if not db_path.exists():
                continue
            try:
                con = self._get_conn(db_path)
                rows = con.execute(
                    "SELECT rowid, stream, modified, deleted FROM streamdataprimitive WHERE id = ?",
                    (sid_int,),
                ).fetchall()
            except (OverflowError, sqlite3.DatabaseError) as exc:
                stream_db_errors.append(f"{label}: {exc}")
                continue
            local_best: tuple[int, int, bytes | None, bool] | None = None
            for r in rows:
                r_rid = int(r[0])
                r_mod = _safe_int(r[2], 0)
                r_live = str(r[3]) in ("0", "", "None")
                r_blob = bytes(r[1]) if (r_live and r[1]) else None
                if local_best is None or (r_mod, r_rid) > (local_best[0], local_best[1]):
                    local_best = (r_mod, r_rid, r_blob, r_live)
            if local_best is not None:
                db_winners.append((local_best[0], -db_idx, label, local_best[2], local_best[3]))

        best_entry: tuple[int, int, str, bytes | None, bool] | None = None
        if db_winners:
            # Sort key: highest modified first; on tie, tombstone (not r_live) beats live; then earlier DB priority
            best_entry = max(db_winners, key=lambda e: (e[0], 0 if e[4] else 1, e[1]))

        blob: bytes | None = best_entry[3] if (best_entry is not None and best_entry[4]) else None
        source_db = best_entry[2] if best_entry is not None else ""

        if blob is None:
            if stream_db_errors:
                return {"ok": False, "stream_id": sid_int, "error": f"Stream DB query failed for {sid_int}: {'; '.join(stream_db_errors)}"}
            return {"ok": False, "error": f"Stream ID {sid_int} not found in streamdataprimitive OTHER/{self._lang}"}

        raw = blob
        is_common_zlib = len(blob) >= 2 and blob[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e")
        is_valid_zlib = (
            len(blob) >= 2
            and (blob[0] & 0x0F) == 8
            and (blob[0] >> 4) <= 7
            and (((blob[0] << 8) | blob[1]) % 31) == 0
        )
        if blob[:2] == b"\x1f\x8b":
            try:
                raw = _decompress_capped(blob, wbits=16 + zlib.MAX_WBITS)
            except Exception as exc:
                return {"ok": False, "stream_id": sid_int, "error": f"Corrupt/truncated gzip stream {sid_int}: {exc}"}
        elif is_valid_zlib:
            try:
                raw = _decompress_capped(blob, wbits=zlib.MAX_WBITS)
            except ValueError as exc:
                # Safety cap overflow or truncated stream on genuine 0x78 zlib header must fail closed
                if is_common_zlib or "exceeds" in str(exc).lower():
                    return {"ok": False, "stream_id": sid_int, "error": f"Corrupt/truncated zlib stream {sid_int}: {exc}"}
                raw = blob
            except zlib.error as exc:
                # Non-0x78 2-byte pairs (e.g. ASCII b"(S...") can match RFC 1950 mod-31 by coincidence: treat as raw uncompressed bytes
                if is_common_zlib:
                    return {"ok": False, "stream_id": sid_int, "error": f"Corrupt/truncated zlib stream {sid_int}: {exc}"}
                raw = blob

        if max_bytes is not None and len(raw) > max_bytes:
            return {
                "ok": False,
                "stream_id": sid_int,
                "budget_exceeded": True,
                "size_bytes": len(raw),
                "error": f"Stream ID {sid_int} ({len(raw)} bytes) exceeds remaining media budget ({max_bytes} bytes).",
            }

        ext = ".bin"
        head = raw[:512]
        head_low = head.lower()
        if b"<svg" in head_low:
            ext = ".svg"
        elif b"<?xml" in head_low:
            ext = ".xml"
        elif head.startswith(b"\x89PNG"):
            ext = ".png"
        elif head.startswith(b"\xff\xd8\xff"):
            ext = ".jpg"
        elif head.startswith(b"GIF8"):
            ext = ".gif"
        elif head.startswith(b"RIFF") and b"WEBP" in head[:16]:
            ext = ".webp"
        elif head.startswith(b"BM"):
            ext = ".bmp"
        elif head.startswith(b"%PDF"):
            ext = ".pdf"
        elif head.startswith(b"PK\x03\x04"):
            ext = ".zip"
        elif b"begmf" in head_low:
            ext = ".cgm"

        target_dir = out_dir or self.cfg.paths.exports_dir
        out_p = target_dir / f"ista_stream_{sid_int}{ext}"
        atomic_write_bytes(out_p, raw)
        return {
            "ok": True,
            "stream_id": sid_int,
            "source_db": source_db,
            "size_bytes": len(raw),
            "extension": ext,
            "path": str(out_p),
        }

    def search_wiring_and_pinouts(self, query: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
        """Searches real BMW SVG wiring diagrams (SSP in ENGB + OTHER), connector pinouts (PIB), and plug images (CON)."""
        if not _fts_sanitize(query) and not _expand_model_filter_fts(model_filter):
            return {"ok": False, "error": "Empty wiring search query", "query": query, "count": 0, "results": []}
        limit = max(1, min(int(limit), 50))
        ssp = self.search_documents(query, info_type="SSP", model_filter=model_filter, limit=limit)
        pib = self.search_documents(query, info_type="PIB", model_filter=model_filter, limit=limit)
        con_docs = self.search_documents(query, info_type="CON", model_filter=model_filter, limit=min(limit, 5))

        sub_results = (ssp, pib, con_docs)
        if all(not r.get("ok") for r in sub_results):
            return {
                "ok": False,
                "error": str(ssp.get("error") or pib.get("error") or con_docs.get("error") or "All wiring searches failed"),
                "query": query,
                "model_filter": model_filter,
                "count": 0,
                "results": [],
            }

        seen: set[str] = set()
        merged: list[dict[str, Any]] = []
        for item in (ssp.get("results") or []) + (pib.get("results") or []) + (con_docs.get("results") or []):
            if item["doc_id"] not in seen:
                seen.add(item["doc_id"])
                merged.append(item)
        sliced = merged[:limit]
        return {
            "ok": True,
            "query": query,
            "model_filter": model_filter,
            "count": len(sliced),
            "results": sliced,
        }

    def lookup_fault_in_kb(self, fault_hex: str, model_filter: str = "", limit: int = 15) -> dict[str, Any]:
        """Searches ISTA XML KB by BOTH hex code (e.g. 8041B6, 002B15/2B15, 00002AAF) AND decimal (8405430), prioritizing hex & FEB/FKB first (#528-#530)."""
        limit = max(1, min(int(limit), 50))
        norm = (fault_hex or "").strip().upper().removeprefix("0X")
        if not norm:
            return {"ok": False, "error": "fault_hex is required"}
        if not re.fullmatch(r"[0-9A-F]{1,8}", norm):
            return {
                "ok": False,
                "error": f"Invalid fault_hex '{fault_hex}': expected 1 to 8 hexadecimal digits (16-bit or 24-bit BMW DTC).",
                "fault_hex": norm,
            }
        stripped = norm.lstrip("0") or "0"
        if stripped == "0" or len(stripped) > 6:
            return {
                "ok": False,
                "error": f"Invalid fault_hex '{fault_hex}': must be a non-zero 16-bit or 24-bit BMW DTC.",
                "fault_hex": norm,
            }
        val = int(stripped, 16)
        dec_str = str(val)
        hex_variants: list[str] = []
        if len(norm) <= 6:
            hex_variants.append(norm)
        if stripped not in hex_variants:
            hex_variants.append(stripped)
        if len(stripped) <= 4:
            h4 = stripped.zfill(4)
            if h4 not in hex_variants:
                hex_variants.append(h4)
        if len(stripped) <= 6:
            h6 = stripped.zfill(6)
            if h6 not in hex_variants:
                hex_variants.append(h6)
        if norm not in hex_variants:
            hex_variants.append(norm)

        # Prioritize exact hex variants BEFORE decimal mentions so incidental numbers never displace exact hex DTC cards (#528)
        terms = [t for t in dict.fromkeys(hex_variants + [dec_str]) if t]
        seen_idx: dict[str, int] = {}
        merged: list[dict[str, Any]] = []
        any_query_ok = False
        first_query_error = ""
        partial_errors: list[str] = []

        def _accept_doc(item: dict[str, Any]) -> bool:
            m_st = "unverified"
            if model_filter:
                m_st = _assess_model_validity(
                    str(item.get("validity") or ""),
                    str(item.get("title") or ""),
                    model_filter,
                )
                if m_st == "mismatch":
                    return False
                item = dict(item, model_match=m_st)
            doc_k = item["doc_id"]
            if doc_k in seen_idx:
                prev_i = seen_idx[doc_k]
                # Prefer a 'match' variant from a secondary source_db over an earlier 'unverified' variant (#738)
                if m_st == "match" and merged[prev_i].get("model_match") != "match":
                    merged[prev_i] = item
                    return True
                return False
            seen_idx[doc_k] = len(merged)
            merged.append(item)
            return True

        def _run_search(term: str, *, info_type: str = "", mf: str = "") -> None:
            nonlocal any_query_ok, first_query_error
            res = self.search_documents(term, info_type=info_type, model_filter=mf, limit=limit)
            if res.get("ok"):
                any_query_ok = True
                for item in res.get("results") or []:
                    _accept_doc(item)
            else:
                err_s = str(res.get("error") or "ISTA KB search failed")
                if not first_query_error:
                    first_query_error = err_s
                if err_s not in partial_errors:
                    partial_errors.append(err_s)

        # 1. Prioritize FEB / FKB fault description documents first
        missing_err = self._missing_xml_dbs_error(
            fault_hex=stripped if len(norm) > 6 else norm,
            fault_decimal=dec_str or None,
            model_filter=model_filter,
            count=0,
            results=[],
        )
        if missing_err is not None:
            return missing_err
        for term in terms:
            if len(merged) >= limit:
                break
            _run_search(term, info_type="FEB", mf=model_filter)
        if not merged and model_filter:
            # FKB documents rarely embed chassis names in XML; retry FEB without model_filter (still excluding other-model docs!)
            for term in terms:
                if len(merged) >= limit:
                    break
                _run_search(term, info_type="FEB")

        # 2. Fill remaining slots with general documents
        if len(merged) < limit:
            for term in terms:
                if len(merged) >= limit:
                    break
                _run_search(term, mf=model_filter)
        if not merged and model_filter:
            for term in terms:
                if len(merged) >= limit:
                    break
                _run_search(term)

        # Never report ok=True with empty results when every underlying SQLite query errored (e.g. corrupt DB) (#529)
        if not any_query_ok and first_query_error:
            return {
                "ok": False,
                "error": first_query_error,
                "fault_hex": stripped if len(norm) > 6 else norm,
                "fault_decimal": dec_str or None,
                "model_filter": model_filter,
                "count": 0,
                "results": [],
            }

        out_fault: dict[str, Any] = {
            "ok": True,
            "fault_hex": stripped if len(norm) > 6 else norm,
            "fault_decimal": dec_str or None,
            "model_filter": model_filter,
            "count": len(merged[:limit]),
            "results": merged[:limit],
        }
        if partial_errors:
            out_fault["partial"] = True
            out_fault["partial_errors"] = partial_errors
        return out_fault

    def decode_vin_offline(self, vin: str) -> dict[str, Any]:
        v = (vin or "").strip().upper()
        if not re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", v) or len(set(v)) <= 1:
            return {"ok": False, "error": f"Invalid VIN '{vin}' (expected 17 ISO 3779 characters, excluding I/O/Q and placeholder repeats)"}
        wmi = v[:3]
        vds = v[3:9]
        check_char = v[8]
        year_char = v[9]
        plant_char = v[10]
        serial = v[11:]
        type_code = v[3:7]

        # ISO 3779 North American check digit validation (position 9, index 8)
        check_digit_valid = False
        check_digit_expected: str | None = None
        if all(ch in _VIN_TRANSLIT for ch in v):
            total = sum(_VIN_TRANSLIT[ch] * w for ch, w in zip(v, _VIN_WEIGHTS))
            rem = total % 11
            check_digit_expected = "X" if rem == 10 else str(rem)
            check_digit_valid = check_char == check_digit_expected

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
            if type_info is None:
                # Fallback to local OpenCAFDMap typekeys.tsv.gz when installed (#602)
                try:
                    ocm = getattr(self, "_ocm_store", None)
                    if ocm is None:
                        from ..opencafdmap import OpenCafdMapStore

                        ocm = OpenCafdMapStore(self.cfg.paths.opencafdmap_dir)
                        self._ocm_store = ocm
                    ocm_row = ocm.lookup_typekey(type_code)
                    ocm_matched = type_code
                    ocm_is_fb = False
                    if not ocm_row and len(type_code) == 4 and type_code.endswith("C"):
                        fb_code = type_code[:3] + "3"
                        ocm_row = ocm.lookup_typekey(fb_code)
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
            if type_info is not None:
                mfg_l = manufacturer.lower()
                ch_u = str(type_info.get("chassis") or "").strip().upper()
                mod_l = str(type_info.get("model") or "").lower()
                drv_u = str(type_info.get("drive") or "").strip().upper()
                if "motorrad" in mfg_l and ch_u and not (
                    ch_u.startswith(("K", "X", "A", "R1", "R2", "H9", "V9", "VK"))
                    or drv_u in ("KET", "KAR", "RIE")
                ):
                    type_info = None
                elif "rolls-royce" in mfg_l and ch_u and not ch_u.startswith(("RR", "RX")):
                    type_info = None
                elif "mini" in mfg_l and ch_u and (
                    "mini" not in mod_l
                    and not any(kw in mod_l for kw in ("cooper", "countryman", "clubman", "paceman", "aceman", "one "))
                    and not ch_u.startswith(("R5", "R6", "F54", "F55", "F56", "F57", "F60", "F65", "F66", "F67", "U25", "J01", "J03", "J05"))
                ):
                    type_info = None
                elif ("motorrad" not in mfg_l and "rolls-royce" not in mfg_l and "mini" not in mfg_l) and ("mini" in mod_l or ch_u.startswith(("RR", "RX"))):
                    type_info = None
                if type_info is None:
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

        kb_ready = self.xml_engb_path.is_file() or self.xml_other_path.is_file()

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

    # ------------------------------------------------------------------
    # Part 2: 5 High-Impact Workshop / Engineering Methods
    # ------------------------------------------------------------------

    @staticmethod
    def parse_pinout_table(xml_text: str) -> list[dict[str, Any]]:
        """Parses <PLUGTABLE> / <PINTABLE> XML rows into structured JSON."""
        return parse_pinout_table(xml_text)

    def lookup_component(
        self,
        component_id: str,
        model_filter: str = "",
        limit: int = 5,
        include_full_snippets: bool = False,
        max_pinout_rows: int = 60,
    ) -> dict[str, Any]:
        """Cross-references a BMW component/connector/fuse/splice ID across SSP, PIB, EBO, CON, and FUB."""
        comp = (component_id or "").strip().upper()
        if not comp:
            return {"ok": False, "error": "component_id is required"}
        missing_err = self._missing_xml_dbs_error(component_id=comp)
        if missing_err is not None:
            return missing_err

        lim = max(1, min(limit, 30))
        base_comp = comp.split("*")[0]

        def _compact_hits(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if include_full_snippets:
                return hits
            out: list[dict[str, Any]] = []
            for h in hits:
                item = dict(h)
                snip = item.get("snippet")
                if isinstance(snip, str) and len(snip) > 280:
                    item["snippet"] = snip[:277].rstrip() + "..."
                out.append(item)
            return out

        def _filter_relaxed_model(hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if not model_filter:
                return hits
            return [
                h for h in hits
                if _assess_model_validity(str(h.get("validity") or ""), str(h.get("title") or ""), model_filter) != "mismatch"
            ]

        comp_any_ok = False
        comp_first_err = ""

        def _comp_search(q_txt: str, *, info_type: str, mf: str = "") -> list[dict[str, Any]]:
            nonlocal comp_any_ok, comp_first_err
            r = self.search_documents(q_txt, info_type=info_type, model_filter=mf, limit=lim)
            if r.get("ok") is False:
                if not comp_first_err:
                    comp_first_err = str(r.get("error") or "ISTA DB query failed")
                return []
            comp_any_ok = True
            return list(r.get("results") or [])

        # 1. Wiring diagrams (SSP across ENGB + OTHER)
        wiring_diagrams = _comp_search(comp, info_type="SSP", mf=model_filter)
        if not wiring_diagrams and model_filter:
            wiring_diagrams = _filter_relaxed_model(_comp_search(comp, info_type="SSP"))

        # 2. Pinouts (PIB in ENGB) — prefer the component's OWN pinout sheet first
        pib_candidates: list[dict[str, Any]] = []
        pib_seen: set[str] = set()

        def _add_pibs(hits: list[dict[str, Any]]) -> None:
            for h in hits:
                if h["doc_id"] not in pib_seen:
                    pib_seen.add(h["doc_id"])
                    pib_candidates.append(h)

        # For a control unit base ID like 'A258', searching 'A258*1B' finds A258's own master PIB directly!
        m_fts = _expand_model_filter_fts(model_filter)
        if "*" not in comp and re.match(r"^[A-Z]\d+[A-Za-z]?$", comp) and self.xml_engb_path.exists():
            pib_1b_q = f'("{comp} 1B" AND ({m_fts})) AND "PINASSIGNMENTS"' if m_fts else f'"{comp} 1B" AND "PINASSIGNMENTS"'
            hits_1b: list[dict[str, Any]] = []
            try:
                hits_1b = self._search_db(
                    self.xml_engb_path,
                    pib_1b_q,
                    want_type="PIB",
                    limit=lim,
                    source_label=self.xml_engb_label,
                )
                comp_any_ok = True
                if not hits_1b and m_fts:
                    hits_1b = self._search_db(
                        self.xml_engb_path,
                        f'"{comp} 1B" AND "PINASSIGNMENTS"',
                        want_type="PIB",
                        limit=lim,
                        source_label=self.xml_engb_label,
                    )
            except sqlite3.DatabaseError as db_exc:
                hits_1b = []
                if not comp_first_err:
                    comp_first_err = f"xml_engb_db: {db_exc}"
            _add_pibs(hits_1b)
        _add_pibs(_comp_search(comp, info_type="PIB", mf=model_filter))
        if len(pib_candidates) < lim and model_filter:
            _add_pibs(_comp_search(comp, info_type="PIB"))
        if not pib_candidates and base_comp != comp:
            if model_filter:
                _add_pibs(_comp_search(base_comp, info_type="PIB", mf=model_filter))
            if not pib_candidates:
                _add_pibs(_comp_search(base_comp, info_type="PIB"))

        # Rank own component PIB (title starts with comp/base_comp + model match) above cross-referencing PIBs
        mf_up = (model_filter or "").strip().upper()

        def _pib_rank(item: dict[str, Any]) -> tuple[int, int, int]:
            t_up = (item.get("title") or "").upper()
            v_up = (item.get("validity") or "").upper()
            s_up = (item.get("snippet") or "").upper()
            starts_exact = 0 if (t_up.startswith(comp + " ") or t_up == comp or t_up.startswith(base_comp + " ")) else 1
            model_hit = 0 if (not mf_up or mf_up in t_up or mf_up in v_up or mf_up in s_up) else 1
            in_title = 0 if (comp in t_up or base_comp in t_up) else 1
            return (starts_exact, model_hit, in_title)

        pib_candidates.sort(key=_pib_rank)
        excluded_pib_other_models = 0
        if model_filter:
            compatible_pibs: list[dict[str, Any]] = []
            for h in pib_candidates:
                m_st = _assess_model_validity(str(h.get("validity") or ""), str(h.get("title") or ""), model_filter)
                if m_st == "mismatch":
                    excluded_pib_other_models += 1
                    continue
                compatible_pibs.append(h)
            pinouts = compatible_pibs[:lim]
        else:
            pinouts = pib_candidates[:lim]

        # Parse pinout table across matching PIB cards (not just the first card, #273; respecting source_db, #260; excluding mismatched models, #262)
        parsed_pinout: list[dict[str, Any]] = []
        parsed_pinout_total = 0
        parsed_pinout_truncated = False
        suggested_connectors: list[str] = []
        exact_connector_found: bool | None = None
        pin_cap = max(1, min(int(max_pinout_rows), 200))
        def _pin_matches_model(pin_row: dict[str, Any], card_title: str) -> bool:
            if not model_filter:
                return True
            if _assess_model_validity(str(pin_row.get("validity") or ""), card_title, model_filter) == "mismatch":
                return False
            for pv in pin_row.get("_parent_validities") or ():
                if _assess_model_validity(str(pv), card_title, model_filter) == "mismatch":
                    return False
            return True

        def _strip_pin_internal(pin_row: dict[str, Any]) -> dict[str, Any]:
            return {k: v for k, v in pin_row.items() if not k.startswith("_")}

        if pinouts:
            if "*" in comp:
                all_suggested: set[str] = set()
                matched_pins: list[dict[str, Any]] = []
                scan_limit = max(6, lim)

                def _scan_pib_cards_for_exact(cards: list[dict[str, Any]]) -> bool:
                    nonlocal matched_pins, exact_connector_found
                    for card in cards[: min(len(cards), scan_limit)]:
                        c_xml, _ = self._fetch_raw_document(card["doc_id"], source_db=str(card.get("source_db") or ""))
                        if not c_xml:
                            continue
                        c_pins = [p for p in parse_pinout_table(c_xml) if _pin_matches_model(p, str(card.get("title") or ""))]
                        filtered = [_strip_pin_internal(p) for p in c_pins if (p.get("connector") or "").upper() == comp]
                        if filtered:
                            matched_pins = filtered
                            exact_connector_found = True
                            return True
                        for p in c_pins:
                            if p.get("connector"):
                                all_suggested.add(str(p.get("connector") or "").upper())
                    return False

                found_exact = _scan_pib_cards_for_exact(pinouts)
                # #746: If exact connector cards yielded 0 matching pins, fall back to base component ID cards
                if not found_exact and base_comp != comp:
                    seen_pib_ids = {str(c.get("doc_id") or "") for c in pinouts}
                    fb_pibs = [
                        c for c in _filter_relaxed_model(_comp_search(base_comp, info_type="PIB", mf=model_filter) or _comp_search(base_comp, info_type="PIB"))
                        if str(c.get("doc_id") or "") not in seen_pib_ids
                    ]
                    if fb_pibs:
                        found_exact = _scan_pib_cards_for_exact(fb_pibs)
                if not matched_pins:
                    exact_connector_found = False
                    eff_pins = []
                    suggested_connectors = sorted(all_suggested)
                else:
                    eff_pins = matched_pins
                parsed_pinout_total = len(eff_pins)
                parsed_pinout = eff_pins[:pin_cap]
                parsed_pinout_truncated = (parsed_pinout_total > len(parsed_pinout)) or (not found_exact and len(pinouts) > scan_limit)
            else:
                # #747: Iterate across candidate PIB cards until one yields readable XML/pins (not just pinouts[0])
                parsed_pinout_doc_id = ""
                for card in pinouts[: min(len(pinouts), max(6, lim))]:
                    top_xml, _ = self._fetch_raw_document(card["doc_id"], source_db=str(card.get("source_db") or ""))
                    if not top_xml:
                        continue
                    eff_pins = [
                        _strip_pin_internal(p)
                        for p in parse_pinout_table(top_xml)
                        if _pin_matches_model(p, str(card.get("title") or ""))
                    ]
                    if eff_pins:
                        parsed_pinout_total = len(eff_pins)
                        parsed_pinout = eff_pins[:pin_cap]
                        parsed_pinout_truncated = parsed_pinout_total > len(parsed_pinout)
                        parsed_pinout_doc_id = str(card.get("doc_id") or "")
                        break

        # 3. Installation locations (EBO across ENGB + OTHER)
        locations = _comp_search(comp, info_type="EBO", mf=model_filter)
        if not locations and base_comp != comp:
            if model_filter:
                locations = _comp_search(base_comp, info_type="EBO", mf=model_filter)
            if not locations:
                locations = _filter_relaxed_model(_comp_search(base_comp, info_type="EBO"))

        # 4. Connector views (CON / PLUGIMAGE across ENGB + OTHER)
        connector_views = _comp_search(comp, info_type="CON", mf=model_filter)
        if not connector_views and base_comp != comp:
            if model_filter:
                connector_views = _comp_search(base_comp, info_type="CON", mf=model_filter)
            if not connector_views:
                connector_views = _filter_relaxed_model(_comp_search(base_comp, info_type="CON"))

        # 5. Functional descriptions (FUB in ENGB)
        functional_descriptions = _comp_search(comp, info_type="FUB", mf=model_filter)
        if not functional_descriptions and model_filter:
            functional_descriptions = _filter_relaxed_model(_comp_search(comp, info_type="FUB"))
        if not functional_descriptions and pinouts:
            # Discover English component name from top PIB title (e.g. 'A258 Body Domain Controller' -> 'Body Domain Controller')
            top_title = pinouts[0].get("title") or ""
            eng_name = re.sub(rf"^{re.escape(base_comp)}\b\s*", "", top_title, flags=re.IGNORECASE).strip()
            if len(eng_name) >= 4:
                functional_descriptions = (
                    _comp_search(eng_name, info_type="FUB", mf=model_filter)
                    or _filter_relaxed_model(_comp_search(eng_name, info_type="FUB"))
                )

        if not comp_any_ok and comp_first_err:
            return {
                "ok": False,
                "error": comp_first_err,
                "component_id": comp,
                "model_filter": model_filter,
            }

        out_comp: dict[str, Any] = {
            "ok": True,
            "component_id": comp,
            "model_filter": model_filter,
            "wiring_diagrams": _compact_hits(wiring_diagrams),
            "pinouts": _compact_hits(pinouts),
            "locations": _compact_hits(locations),
            "connector_views": _compact_hits(connector_views),
            "functional_descriptions": _compact_hits(functional_descriptions),
            "parsed_pinout": parsed_pinout,
            "parsed_pinout_total": parsed_pinout_total,
            "parsed_pinout_truncated": parsed_pinout_truncated,
        }
        if exact_connector_found is not None:
            out_comp["exact_connector_found"] = exact_connector_found
        if excluded_pib_other_models:
            out_comp["excluded_other_models_count"] = excluded_pib_other_models
        if suggested_connectors:
            out_comp["suggested_connectors"] = suggested_connectors
        if parsed_pinout_truncated and "*" not in comp:
            connectors = sorted({str(p.get("connector") or "") for p in parsed_pinout if p.get("connector")})
            hint_doc_id = locals().get("parsed_pinout_doc_id") or (pinouts[0]["doc_id"] if pinouts else "")
            out_comp["pinout_hint"] = (
                f"Showing {len(parsed_pinout)} of {parsed_pinout_total} pins. "
                f"Pass an exact connector ID (e.g. '{comp}*1B') or call ista_get_document(doc_id='{hint_doc_id}') for full details."
            )
            if connectors:
                out_comp["connectors_preview"] = connectors[:12]
        return out_comp

    def inspect_svg_diagram(
        self,
        doc_id: str,
        highlight_ids: list[str] | None = None,
        export_highlighted: bool = True,
        source_db: str = "",
    ) -> dict[str, Any]:
        """Inspects a BMW SVG wiring diagram and optionally exports a highlighted SVG."""
        doc_id_clean = str(doc_id or "").strip()
        if not doc_id_clean:
            return {"ok": False, "error": "doc_id is required"}
        missing_err = self._missing_xml_dbs_error(doc_id=doc_id_clean)
        if missing_err is not None:
            return missing_err

        self._local.last_fetch_errors = []
        xml_text, resolved_source_db = self._fetch_raw_document(doc_id_clean, source_db=source_db)
        fetch_errs = list(getattr(self._local, "last_fetch_errors", None) or [])
        if not xml_text:
            if fetch_errs:
                return {"ok": False, "error": f"ISTA SQLite database read failed while loading SVG '{doc_id_clean}': {'; '.join(fetch_errs)}", "db_errors": fetch_errs}
            return {"ok": False, "error": f"SVG document '{doc_id_clean}' not found in ISTA XML databases."}
        source_db = resolved_source_db
        try:
            parsed_root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            return {"ok": False, "error": f"Document '{doc_id_clean}' is truncated or malformed SVG XML: {exc}"}
        root_ns_svg = parsed_root.tag[1:].split("}", 1)[0] if parsed_root.tag.startswith("{") and "}" in parsed_root.tag else ""
        root_local_svg = parsed_root.tag.rsplit("}", 1)[-1].lower() if "}" in parsed_root.tag else parsed_root.tag.lower()
        if root_local_svg != "svg" or (root_ns_svg and root_ns_svg != "http://www.w3.org/2000/svg"):
            return {"ok": False, "error": f"Document '{doc_id_clean}' root element is <{parsed_root.tag}>, not an SVG wiring diagram."}

        title = _tag_text(xml_text[:4000], "title")

        def _svg_local_tag(tag: str) -> str:
            return tag.rsplit("}", 1)[-1].lower() if "}" in tag else tag.lower()

        def _svg_is_hidden(el: ET.Element) -> bool:
            if _svg_local_tag(el.tag) == "defs":
                return True
            disp = (el.attrib.get("display") or "").strip().lower()
            if disp == "none":
                return True
            vis = (el.attrib.get("visibility") or "").strip().lower()
            if vis in ("hidden", "collapse"):
                return True
            st = re.sub(r"\s+", "", (el.attrib.get("style") or "").lower())
            return ("display:none" in st) or ("visibility:hidden" in st) or ("visibility:collapse" in st)

        # Collect visible <text> class buckets and hrefs directly from parsed DOM so display:none layers (#278),
        # spaces around '=' (#279), and data-class / hyphenated class names like 'fuse-disabled' (#280) are handled accurately!
        class_buckets: dict[str, list[str]] = {
            "spnumber": [],
            "spcode": [],
            "sptitle": [],
            "cunit": [],
            "fuse": [],
            "connect": [],
            "splice": [],
        }
        class_seen: dict[str, set[str]] = {k: set() for k in class_buckets}
        links: list[str] = []
        seen_links: set[str] = set()
        all_text_nodes: list[str] = []

        def _collect_visible(el: ET.Element) -> None:
            if _svg_is_hidden(el):
                return
            for ak, av in el.attrib.items():
                ak_l = ak.rsplit("}", 1)[-1].lower()
                if ak_l == "href" and av and av.strip():
                    hv = av.strip()
                    if hv not in seen_links:
                        seen_links.add(hv)
                        links.append(hv)
            if _svg_local_tag(el.tag) == "text":
                txt = re.sub(r"\s+", " ", "".join(el.itertext())).strip()
                if txt:
                    all_text_nodes.append(txt)
                    cls_tokens = {tok.lower() for tok in (el.attrib.get("class") or "").split() if tok}
                    for bk in class_buckets:
                        if bk in cls_tokens and txt not in class_seen[bk]:
                            class_seen[bk].add(txt)
                            class_buckets[bk].append(txt)
            for child in el:
                _collect_visible(child)

        _collect_visible(parsed_root)

        spnumber_vals = class_buckets["spnumber"]
        spcode_vals = class_buckets["spcode"]
        sptitle_vals = class_buckets["sptitle"]
        spnumber = spnumber_vals[0] if spnumber_vals else ""
        spcode = spcode_vals[0] if spcode_vals else ""
        sptitle = sptitle_vals[0] if sptitle_vals else ""

        cunit_raw = class_buckets["cunit"]
        fuse_raw = class_buckets["fuse"]
        connect_raw = class_buckets["connect"]
        splice_raw = class_buckets["splice"]

        # Classify BMW designators cleanly across both explicit CSS classes and <a xlink:href> labels
        # Deduplicate case-insensitively (#454), keep X*V splices out of connectors (#452), and reject non-BMW '#detail*1' (#453)
        control_units_set: set[str] = set()
        fuses_set: set[str] = {t.strip().upper() for t in fuse_raw if t.strip()}
        connectors_set: set[str] = set()
        splices_set: set[str] = {t.strip().upper() for t in splice_raw if t.strip()}
        for t_raw in connect_raw:
            tu = t_raw.strip().upper()
            if not tu:
                continue
            if re.match(r"^X\d+\*?\d*V$", tu):
                splices_set.add(tu)
            else:
                connectors_set.add(tu)

        for tok in cunit_raw + links:
            t = tok.strip().upper()
            if not t or t.startswith("#"):
                continue
            if re.match(r"^F\d+[A-Z0-9]*$", t):
                fuses_set.add(t)
            elif re.match(r"^[A-Z]\d+\*[0-9A-Z]+$", t) or re.match(r"^X\d+[A-Z0-9]*$", t):
                if re.match(r"^X\d+\*?\d*V$", t):
                    splices_set.add(t)
                else:
                    connectors_set.add(t)
            elif re.match(r"^Z\d+[A-Z0-9]*$", t):
                control_units_set.add(t)
            elif re.match(r"^[A-Z]\d+[A-Z]?$", t):
                control_units_set.add(t)
            elif tok in cunit_raw and not t.isdigit():
                control_units_set.add(t)

        # Also scan visible plain text nodes for connector designators like A258*1B / X258*1B and bus names
        # (keeping splices X*V strictly in splices_set, never duplicating into connectors_set, #87)
        all_text_joined = " ".join(all_text_nodes)
        for m_conn in re.finditer(r"\b([A-Z]\d+\*[0-9A-Za-z]+)\b", all_text_joined):
            c_tok = m_conn.group(1).upper()
            if re.match(r"^X\d+\*?\d*V$", c_tok, re.IGNORECASE) or c_tok in splices_set:
                splices_set.add(c_tok)
            else:
                connectors_set.add(c_tok)

        buses = sorted({m.group(0).upper().replace("-", "_") for m in _BUS_PATTERN.finditer(all_text_joined)})

        matched_highlights: list[str] = []
        highlighted_svg_path = ""
        exported_svg_path = ""
        highlight_warning = ""

        raw_hl = [highlight_ids] if isinstance(highlight_ids, str) else list(highlight_ids or [])
        req_ids = [str(h).strip() for h in raw_hl if str(h or "").strip()]

        if not req_ids and export_highlighted:
            safe_id = _unique_doc_slug(doc_id_clean, source_db=source_db)
            out_p = self.cfg.paths.exports_dir / f"ista_svg_raw_{safe_id}.svg"
            atomic_write_text(out_p, xml_text, encoding="utf-8")
            exported_svg_path = str(out_p)

        if req_ids:
            req_upper = [h.upper() for h in req_ids]

            def _matches_target(candidate: str) -> str | None:
                cand_u = candidate.strip().upper()
                if not cand_u:
                    return None
                for raw_h, h_u in zip(req_ids, req_upper):
                    if cand_u == h_u or cand_u.startswith(h_u + "*"):
                        return raw_h
                    # Token-boundary match so "F54" matches "F54 15A" but NEVER "F540"
                    if len(h_u) >= 3 and re.search(rf"(?<![A-Z0-9]){re.escape(h_u)}(?![A-Z0-9])", cand_u):
                        return raw_h
                return None

            def _is_hidden(el: ET.Element) -> bool:
                return _svg_is_hidden(el)

            def _parse_svg_coord(raw_c: str) -> float:
                tok_c = raw_c.strip().split()[0]
                m_num = re.match(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))(?:px|pt|em|rem|%)?$", tok_c, re.IGNORECASE)
                if not m_num:
                    raise ValueError(f"Invalid SVG coordinate: {raw_c!r}")
                return float(m_num.group(1))

            matched_set: set[str] = set()
            if req_ids:
                try:
                    ET.register_namespace("", "http://www.w3.org/2000/svg")
                    ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")
                    root_el = ET.fromstring(xml_text)
                    svg_ns = root_el.tag.split("}")[0][1:] if root_el.tag.startswith("{") else ""
                    rect_tag = f"{{{svg_ns}}}rect" if svg_ns else "rect"
                    style_tag = f"{{{svg_ns}}}style" if svg_ns else "style"

                    insertions: list[tuple[ET.Element, int, ET.Element]] = []

                    def _extract_elem_href(el: ET.Element) -> str:
                        for ak, av in el.attrib.items():
                            ak_l = ak.rsplit("}", 1)[-1].lower()
                            if ak_l == "href" and av and av.strip():
                                return av.strip()
                        return ""

                    def _walk(parent_el: ET.Element, inherited_href: str = "") -> None:
                        if _is_hidden(parent_el):
                            return
                        cur_href = _extract_elem_href(parent_el) or inherited_href
                        for idx_c, child in enumerate(list(parent_el)):
                            if _is_hidden(child):
                                continue
                            if xml_local_tag(child.tag) == "text":
                                inner_plain = re.sub(r"\s+", " ", "".join(child.itertext())).strip()
                                hit = _matches_target(inner_plain)
                                matched_via_href = False
                                if not hit and cur_href:
                                    hit = _matches_target(cur_href)
                                    matched_via_href = bool(hit)
                                if not hit:
                                    for desc in child.iter():
                                        for ak, av in desc.attrib.items():
                                            ak_l = ak.rsplit("}", 1)[-1].lower()
                                            if ak_l == "href":
                                                hit = _matches_target(av)
                                                if hit:
                                                    matched_via_href = True
                                                    break
                                        if hit:
                                            break
                                if hit:
                                    matched_set.add(hit if matched_via_href else (inner_plain or hit))
                                    prev_cls = (child.attrib.get("class") or "").strip()
                                    child.attrib["class"] = f"{prev_cls} bmw-ai-hl".strip()
                                    x_raw = child.attrib.get("x")
                                    y_raw = child.attrib.get("y")
                                    if x_raw is not None and y_raw is not None:
                                        try:
                                            x_val = _parse_svg_coord(x_raw)
                                            y_val = _parse_svg_coord(y_raw)
                                            w_est = max(24.0, len(inner_plain) * 5.2 + 8.0)
                                            rect_attrs: dict[str, str] = {
                                                "class": "bmw-ai-hl-box",
                                                "x": f"{x_val - 4:.1f}",
                                                "y": f"{y_val - 10:.1f}",
                                                "width": f"{w_est:.1f}",
                                                "height": "14",
                                                "rx": "2",
                                                "ry": "2",
                                            }
                                            if child.attrib.get("transform"):
                                                rect_attrs["transform"] = child.attrib["transform"]
                                            rect_el = ET.Element(rect_tag, rect_attrs)
                                            insertions.append((parent_el, idx_c, rect_el))
                                        except (ValueError, IndexError):
                                            pass
                            else:
                                _walk(child, cur_href)

                    _walk(root_el)
                    # Insert highlight <rect> right before its <text> in the same parent <g> (preserving parent transforms!)
                    for parent_el, idx_c, rect_el in reversed(insertions):
                        parent_el.insert(idx_c, rect_el)

                    matched_highlights = sorted(matched_set)

                    if export_highlighted:
                        style_el = ET.Element(style_tag, {"type": "text/css", "id": "bmw-ai-hl-style"})
                        style_el.text = (
                            ".bmw-ai-hl, .bmw-ai-hl a, .bmw-ai-hl tspan "
                            "{ fill: #d90429 !important; font-weight: bold !important; stroke: #ffd60a; stroke-width: 0.35px; paint-order: stroke; } "
                            ".bmw-ai-hl-box "
                            "{ fill: #fff3b0; fill-opacity: 0.28; stroke: #d90429; stroke-width: 1.8px; pointer-events: none; }"
                        )
                        root_el.insert(0, style_el)
                        hl_svg = ET.tostring(root_el, encoding="unicode")
                        safe_id = _unique_doc_slug(doc_id_clean, source_db=source_db)
                        hl_hash = hashlib.sha256(",".join(sorted(req_upper)).encode("utf-8")).hexdigest()[:8]
                        out_p = self.cfg.paths.exports_dir / f"ista_svg_hl_{safe_id}_{hl_hash}.svg"
                        atomic_write_text(out_p, hl_svg, encoding="utf-8")
                        highlighted_svg_path = str(out_p)
                except ET.ParseError as exc:
                    highlight_warning = f"SVG XML could not be parsed for DOM highlighting: {exc}"

        out_svg: dict[str, Any] = {
            "ok": True,
            "doc_id": doc_id_clean,
            "source_db": source_db,
            "title": title or sptitle,
            "spcode": spcode,
            "spnumber": spnumber,
            "sptitle": sptitle,
            "control_units": sorted(control_units_set),
            "fuses": sorted(fuses_set),
            "connectors": sorted(connectors_set),
            "splices": sorted(splices_set),
            "buses": buses,
            "links": links,
            "matched_highlights": matched_highlights,
            "highlighted_svg_path": highlighted_svg_path,
            "exported_svg_path": exported_svg_path or highlighted_svg_path,
        }
        if highlight_warning:
            out_svg["highlight_warning"] = highlight_warning
        return out_svg

    def search_torques(
        self,
        query: str,
        model_filter: str = "",
        limit: int = 15,
    ) -> dict[str, Any]:
        """Searches <TIGHTENINGTORQUES> and Tightening_Mod repair docs and parses structured torque specs."""
        q_fts = _fts_sanitize(query)
        if not q_fts:
            return {"ok": False, "error": "Empty torque search query"}

        lim = max(1, min(int(limit), 30))
        missing_err = self._missing_xml_dbs_error(
            query=query,
            model_filter=model_filter,
            count=0,
            torques=[],
        )
        if missing_err is not None:
            return missing_err
        model_filter_relaxed = False
        tq_db_errors: list[str] = []
        tq_any_ok = False
        search_res = self.search_documents(query, info_type="AZD", model_filter=model_filter, limit=lim)
        if search_res.get("ok") is False:
            tq_db_errors.append(str(search_res.get("error") or "ISTA DB query failed"))
        else:
            tq_any_ok = True
        docs = list(search_res.get("results") or [])
        if not docs and model_filter:
            model_filter_relaxed = True
            search_res = self.search_documents(query, info_type="AZD", limit=lim)
            if search_res.get("ok") is False:
                tq_db_errors.append(str(search_res.get("error") or "ISTA DB query failed"))
            else:
                tq_any_ok = True
            docs = list(search_res.get("results") or [])

        # Also check standalone <TIGHTENINGTORQUES> tables (fast ~0.01s) if not already at top
        m_fts = _expand_model_filter_fts(model_filter)
        if self.xml_engb_path.exists() and q_fts and not any(d.get("doc_type") == "AZD" for d in docs[:3]):
            tt_q = f'(({q_fts}) AND ({m_fts})) AND "TIGHTENINGTORQUES"' if m_fts else f'({q_fts}) AND "TIGHTENINGTORQUES"'
            try:
                tt_hits = self._search_db(self.xml_engb_path, tt_q, want_type="AZD", limit=4, source_label=self.xml_engb_label)
                tq_any_ok = True
            except sqlite3.DatabaseError as db_exc:
                tt_hits = []
                tq_db_errors.append(f"xml_engb_db: {db_exc}")
            if tt_hits:
                seen_ids = {d["doc_id"] for d in docs}
                docs = [h for h in tt_hits if h["doc_id"] not in seen_ids] + docs
                docs = docs[:lim]
        if not tq_any_ok and tq_db_errors:
            return {
                "ok": False,
                "error": "; ".join(dict.fromkeys(tq_db_errors)),
                "query": query,
                "model_filter": model_filter,
                "count": 0,
                "torques": [],
            }

        q_tokens = re.findall(r"[\w-]+", query, flags=re.UNICODE)
        m_tokens = re.findall(r"[\w-]+", model_filter, flags=re.UNICODE)
        for mt in list(m_tokens):
            for fam in _CHASSIS_ENGINE_FAMILIES.get(mt.upper(), []):
                if fam not in m_tokens:
                    m_tokens.append(fam)

        all_torques: list[dict[str, Any]] = []
        excluded_other_models: list[dict[str, Any]] = []
        seen_keys: set[tuple[str, str, str, str, str, bool]] = set()

        # Parse top matching documents (cap at 6 docs to guarantee < 2s latency), preserving source_db (#260)
        for doc in docs[: min(lim, 6)]:
            xml_text, _ = self._fetch_raw_document(doc["doc_id"], source_db=str(doc.get("source_db") or ""))
            if not xml_text:
                continue
            doc_hdr = _doc_header_slice(xml_text)
            full_doc_val = (
                _tag_text(doc_hdr, "VALIDITY")
                or _tag_text(doc_hdr, "VALIDITYINFO")
                or str(doc.get("validity") or "")
            )
            doc_m_status = (
                _assess_model_validity(full_doc_val, str(doc.get("title") or ""), model_filter)
                if model_filter and full_doc_val
                else "unverified"
            )
            parsed = _extract_torques_from_xml(
                xml_text,
                doc["doc_id"],
                doc.get("title") or "",
                q_tokens,
                m_tokens,
            )
            for t in parsed:
                if doc.get("source_db"):
                    t["source_db"] = doc["source_db"]
                # Check BOTH document-level and row-level untruncated validity BEFORE deduplication (#261)
                if model_filter:
                    row_val = str(t.get("_full_validity") or t.get("validity") or "")
                    row_m_status = (
                        _assess_model_validity(row_val, str(t.get("doc_title") or ""), model_filter)
                        if row_val
                        else "unverified"
                    )
                    if row_m_status == "mismatch" or doc_m_status == "mismatch":
                        m_status = "mismatch"
                    elif row_m_status == "match" or doc_m_status == "match":
                        m_status = "match"
                    else:
                        comb_val = "; ".join(v for v in (full_doc_val, row_val) if v)
                        m_status = _assess_model_validity(comb_val, str(t.get("doc_title") or ""), model_filter)
                    t["model_match"] = m_status
                    if m_status == "mismatch":
                        excluded_other_models.append({k: v for k, v in t.items() if not k.startswith("_")})
                        continue
                key = (
                    t["component"].lower(),
                    t["bolt_thread"].lower(),
                    "|".join(t["torque_values"]).lower(),
                    str(t.get("validity") or "").lower(),
                    str(t.get("notes") or "").lower(),
                    bool(t.get("replace_bolt")),
                )
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                all_torques.append(t)

        # Rank best-matching torque rows first, then strip internal keys
        all_torques.sort(key=lambda x: (1 if x.get("model_match") == "match" else 0, x.get("_score", 0)), reverse=True)
        final_torques: list[dict[str, Any]] = []
        for t in all_torques[: lim * 2]:
            row = {k: v for k, v in t.items() if not k.startswith("_")}
            final_torques.append(row)

        out_tq: dict[str, Any] = {
            "ok": True,
            "query": query,
            "model_filter": model_filter,
            "count": len(final_torques),
            "torques": final_torques,
            "documents": docs,
        }
        if model_filter_relaxed:
            out_tq["model_filter_relaxed"] = True
        if excluded_other_models:
            out_tq["excluded_other_models_count"] = len(excluded_other_models)
        return out_tq

    def search_fluids_and_specs(
        self,
        query: str,
        model_filter: str = "",
        limit: int = 15,
    ) -> dict[str, Any]:
        """Searches BMW operating fluids (SBS/SI-ENCLOSURE/SERVICEDOCUMENT) and technical data (TD/TD_OVERVIEW)."""
        q_fts = _fts_sanitize(query)
        if not q_fts:
            return {"ok": False, "error": "Empty fluids/specs search query"}

        lim = max(1, min(int(limit), 30))
        q_tokens = re.findall(r"[\w-]+", query, flags=re.UNICODE)
        missing_err = self._missing_xml_dbs_error(
            query=query,
            model_filter=model_filter,
            count=0,
            specs=[],
        )
        if missing_err is not None:
            return missing_err
        m_tokens = re.findall(r"[\w-]+", model_filter, flags=re.UNICODE)
        explicit_engines = [e.upper() for e in _ENGINE_CODE_RE.findall(model_filter or "")]
        engine_fams: list[str] = []
        if explicit_engines:
            engine_fams = list(dict.fromkeys(explicit_engines))
        else:
            for mt in list(m_tokens):
                mt_norm = _norm_chassis_code(mt.upper())
                for fam in _CHASSIS_ENGINE_FAMILIES.get(mt_norm, []):
                    if fam not in engine_fams:
                        engine_fams.append(fam)
        m_tokens.extend(engine_fams)

        merged_docs: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        def _add_docs(items: list[dict[str, Any]]) -> None:
            for it in items:
                if it["doc_id"] not in seen_ids:
                    seen_ids.add(it["doc_id"])
                    merged_docs.append(it)

        m_fts = _expand_model_filter_fts(model_filter)

        fl_db_errors: list[str] = []
        fl_any_ok = False

        def _safe_search_engb(fts_query: str, *, q_lim: int) -> list[dict[str, Any]]:
            nonlocal fl_any_ok
            out_rows: list[dict[str, Any]] = []
            for lbl, dbp in ((self.xml_engb_label, self.xml_engb_path), ("xmlvalueprimitive_OTHER", self.xml_other_path)):
                if not dbp.exists():
                    continue
                try:
                    rows = self._search_db(dbp, fts_query, limit=q_lim, source_label=lbl)
                    fl_any_ok = True
                    out_rows.extend(rows)
                    if len(out_rows) >= q_lim:
                        break
                except sqlite3.DatabaseError as db_exc:
                    fl_db_errors.append(f"{lbl}: {db_exc}")
            return out_rows[:q_lim]

        # 1. Engine-indexed BMW master fluid bulletins (only rewrite to engine oil Longlife when NOT asking for drivetrain/brake/coolant fluids!)
        q_low = query.lower()
        non_engine_oil_kw = (
            "transmission", "atf", "gear", "diff", "axle", "transfer", "haldex", "brake", "steering", "hydraulic", "coolant", "refrigerant",
            "getriebe", "kühlmittel", "bremsflüssigkeit", "achsgetriebe", "verteilergetriebe",
            "skrzyn", "przekładn", "przekladn", "dyfer", "mostu", "hamulc", "chłodnic", "chlodnic", "wspomagan",
            "boîte", "boite", "pont", "différentiel", "differentiel", "transfert", "frein", "refroidissement",
        )
        is_engine_oil_query = bool(
            re.search(r"\b(?:oil|öl|olej|huile|motorenöl|motoröl|motorenoel|motoroel)\b", q_low)
        ) and not any(k in q_low for k in non_engine_oil_kw)
        if engine_fams:
            eng_clause = " OR ".join(f'"{e}"' for e in engine_fams)
            q_enc = '("Longlife" OR "engine oils" OR "engine oil" OR "Motorenöle" OR "Motoröl")' if is_engine_oil_query else f"({q_fts})"
            enc_fts = f'({q_enc} AND ({eng_clause})) AND "SI-ENCLOSURE"'
            _add_docs(_safe_search_engb(enc_fts, q_lim=min(lim, 4)))
            si_fts = f'(({q_fts}) AND ({eng_clause})) AND ("SERVICEDOCUMENT" OR "TECHNICALDATA")'
            _add_docs(_safe_search_engb(si_fts, q_lim=min(lim, 4)))

        # 2. Operating fluids / SBS with model filter
        sbs_res = self.search_documents(query, info_type="SBS", model_filter=model_filter, limit=min(lim, 8))
        if sbs_res.get("ok") is False:
            fl_db_errors.append(str(sbs_res.get("error") or "ISTA DB query failed"))
        else:
            fl_any_ok = True
        _add_docs(sbs_res.get("results") or [])

        # 3. Technical data (TD / TD_OVERVIEW / TD_GENERAL) with model filter
        td_clause = '("TECHNICALDATA" OR "TECHNISCHEDATEN" OR "TD_OVERVIEW" OR "TD_GENERAL")'
        td_fts = f"(({q_fts}) AND ({m_fts})) AND {td_clause}" if m_fts else f"({q_fts}) AND {td_clause}"
        _add_docs(_safe_search_engb(td_fts, q_lim=min(lim, 8)))

        if not engine_fams and len(merged_docs) < lim:
            si_fts = (
                f'(({q_fts}) AND ({m_fts})) AND ("SI-ENCLOSURE" OR "SERVICEDOCUMENT")'
                if m_fts
                else f'({q_fts}) AND ("SI-ENCLOSURE" OR "SERVICEDOCUMENT")'
            )
            _add_docs(_safe_search_engb(si_fts, q_lim=min(lim, 6)))
        if not fl_any_ok and fl_db_errors:
            return {
                "ok": False,
                "error": "; ".join(dict.fromkeys(fl_db_errors)),
                "query": query,
                "model_filter": model_filter,
                "count": 0,
                "specs": [],
            }

        # Prioritize SI-ENCLOSURE / SIT and TD docs ahead of generic REP docs
        def _doc_priority(d: dict[str, Any]) -> int:
            dt = d.get("doc_type") or ""
            title_l = (d.get("title") or "").lower()
            if dt == "SIT" and ("enclosure" in title_l or "oil" in title_l or "fluid" in title_l or "longlife" in title_l):
                return 0
            if dt == "TD":
                return 1
            if dt == "SIT":
                return 2
            if dt == "INTRO":
                return 3
            return 4

        merged_docs.sort(key=_doc_priority)

        all_specs: list[dict[str, Any]] = []
        excluded_other_models: list[dict[str, Any]] = []
        # Parse top 6 highest-priority docs to keep total latency < 1.5s, preserving source_db (#260)
        for doc in merged_docs[: min(lim, 6)]:
            xml_text, _ = self._fetch_raw_document(doc["doc_id"], source_db=str(doc.get("source_db") or ""))
            if not xml_text:
                continue
            doc_hdr = _doc_header_slice(xml_text)
            full_doc_val = (
                _tag_text(doc_hdr, "VALIDITY")
                or _tag_text(doc_hdr, "VALIDITYINFO")
                or str(doc.get("validity") or "")
            )
            doc_m_status = (
                _assess_model_validity(full_doc_val, str(doc.get("title") or ""), model_filter)
                if model_filter and full_doc_val
                else "unverified"
            )
            parsed = _extract_fluid_specs_from_xml(
                xml_text,
                doc["doc_id"],
                doc.get("doc_type") or "",
                doc.get("title") or "",
                q_tokens,
                m_tokens,
            )
            for sp in parsed:
                if model_filter:
                    row_val = str(sp.get("_full_validity") or sp.get("validity") or "")
                    row_m_status = (
                        _assess_model_validity(row_val, str(sp.get("doc_title") or ""), model_filter)
                        if row_val
                        else "unverified"
                    )
                    if row_m_status == "mismatch" or doc_m_status == "mismatch":
                        m_status = "mismatch"
                    elif row_m_status == "match" or doc_m_status == "match":
                        m_status = "match"
                    else:
                        comb_val = "; ".join(v for v in (full_doc_val, row_val) if v)
                        m_status = _assess_model_validity(comb_val, str(sp.get("doc_title") or ""), model_filter)
                    sp["model_match"] = m_status
                    if m_status == "mismatch":
                        excluded_other_models.append({k: v for k, v in sp.items() if not k.startswith("_")})
                        continue
                all_specs.append(sp)

        all_specs.sort(key=lambda x: (1 if x.get("model_match") == "match" else 0, x.get("_score", 0)), reverse=True)
        final_specs = [{k: v for k, v in s.items() if not k.startswith("_")} for s in all_specs[: lim * 2]]

        out_fl: dict[str, Any] = {
            "ok": True,
            "query": query,
            "model_filter": model_filter,
            "engine_hints": engine_fams,
            "count": len(final_specs),
            "specs": final_specs,
            "documents": merged_docs[:lim],
        }
        if excluded_other_models:
            out_fl["excluded_other_models_count"] = len(excluded_other_models)
        return out_fl

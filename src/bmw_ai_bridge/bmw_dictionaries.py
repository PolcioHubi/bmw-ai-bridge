from __future__ import annotations

import io
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from .file_io import atomic_write_bytes, xml_local_tag
from .safety import extract_svt_xml_vins, is_valid_vin, normalize_ecu_hex
from .safety.validators import master_ecu_hex, normalize_diag_address
from .xml_namespaces import is_generated_prefix, redefined_prefixes, scan_xml_ns_and_qnames, scoped_namespace_prefixes

# =============================================================================
# 1. Offline BMW FSC / SWT Application ID Descriptions (4-hex AppID)
# =============================================================================
FSC_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "0017": {"name": "Voice Control (SVS)", "category": "infotainment", "ecu": "CIC/CHAMP/HU"},
    "0019": {"name": "CIC Navigation Application", "category": "navigation", "ecu": "CIC"},
    "001B": {"name": "CIC Navigation Enabler", "category": "navigation", "ecu": "CIC"},
    "001C": {"name": "CIC Navigation Map (North America)", "category": "map", "ecu": "CIC"},
    "0028": {"name": "CIC Navigation Map (Europe)", "category": "map", "ecu": "CIC"},
    "006F": {"name": "Satellite Radio Tuner (SDARS)", "category": "infotainment", "ecu": "HU/SDARS"},
    "007E": {"name": "KAFAS High Beam / Traffic Sign Enabler", "category": "adas", "ecu": "KAFAS"},
    "009B": {"name": "Arabian / Middle East Navigation Enabler", "category": "navigation", "ecu": "CIC/NBT"},
    "009C": {"name": "BMW Apps (ConnectedDrive)", "category": "infotainment", "ecu": "CIC/NBT"},
    "009E": {"name": "iSpeech Voice Recognition", "category": "infotainment", "ecu": "NBT"},
    "009F": {"name": "Text-to-Speech (TTS)", "category": "infotainment", "ecu": "NBT"},
    "00A0": {"name": "NBT Navigation System Professional", "category": "navigation", "ecu": "HU_NBT"},
    "00A1": {"name": "NBT Navigation System (Asia)", "category": "navigation", "ecu": "HU_NBT"},
    "00A4": {"name": "NBT Navigation System (China)", "category": "navigation", "ecu": "HU_NBT"},
    "00A8": {"name": "NBT Road Map North America NEXT", "category": "map", "ecu": "HU_NBT"},
    "00A9": {"name": "NBT Road Map Europe NEXT", "category": "map", "ecu": "HU_NBT"},
    "00AA": {"name": "NBT Road Map Japan NEXT", "category": "map", "ecu": "HU_NBT"},
    "00AB": {"name": "NBT Road Map Korea NEXT", "category": "map", "ecu": "HU_NBT"},
    "00AC": {"name": "NBT Road Map Australia/NZ NEXT", "category": "map", "ecu": "HU_NBT"},
    "00AD": {"name": "NBT Road Map Middle East NEXT", "category": "map", "ecu": "HU_NBT"},
    "00AE": {"name": "NBT Road Map South America NEXT", "category": "map", "ecu": "HU_NBT"},
    "00AF": {"name": "NBT Road Map Southern Africa NEXT", "category": "map", "ecu": "HU_NBT"},
    "00BE": {"name": "KAFAS / Speed Limit Info Enabler", "category": "adas", "ecu": "KAFAS2"},
    "00DE": {"name": "NBT Evo / EntryNav Navigation Application", "category": "navigation", "ecu": "HU_NBT2/ENTRYNAV"},
    "00DF": {"name": "KAFAS Active Safety Feature Enabler", "category": "adas", "ecu": "KAFAS"},
    "00E5": {"name": "BMW M Laptimer App", "category": "infotainment", "ecu": "HU_NBT/NBT2"},
    "00F0": {"name": "ID4/ID5/ID6 Navigation Enabler (EVO/WAY)", "category": "navigation", "ecu": "HU_NBT2/ENTRYNAV2"},
    "00F1": {"name": "Road Map Europe EVO / WAY", "category": "map", "ecu": "HU_NBT2/ENTRYNAV2"},
    "00F2": {"name": "Road Map North America EVO / WAY", "category": "map", "ecu": "HU_NBT2/ENTRYNAV2"},
    "00F3": {"name": "Road Map Japan EVO", "category": "map", "ecu": "HU_NBT2"},
    "00F4": {"name": "Road Map Korea EVO", "category": "map", "ecu": "HU_NBT2"},
    "00F5": {"name": "Road Map China / HK / Macao EVO", "category": "map", "ecu": "HU_NBT2"},
    "00F6": {"name": "Road Map Taiwan EVO", "category": "map", "ecu": "HU_NBT2"},
    "00F7": {"name": "Road Map Southeast Asia EVO", "category": "map", "ecu": "HU_NBT2"},
    "00F8": {"name": "Road Map Australia/NZ EVO", "category": "map", "ecu": "HU_NBT2"},
    "00F9": {"name": "Road Map Middle East EVO", "category": "map", "ecu": "HU_NBT2"},
    "00FA": {"name": "Road Map Northern Africa EVO", "category": "map", "ecu": "HU_NBT2"},
    "00FB": {"name": "Road Map Southern Africa EVO", "category": "map", "ecu": "HU_NBT2"},
    "00FC": {"name": "Road Map South America EVO", "category": "map", "ecu": "HU_NBT2"},
    "00FD": {"name": "Road Map India EVO", "category": "map", "ecu": "HU_NBT2"},
    "00FE": {"name": "Road Map Turkey EVO", "category": "map", "ecu": "HU_NBT2"},
    "011F": {"name": "KAFAS Speed Limit Info (SLI / 8TH)", "category": "adas", "ecu": "KAFAS2/KAFAS4"},
    "0120": {"name": "KAFAS Pedestrian Warning (5AS)", "category": "adas", "ecu": "KAFAS2/KAFAS4"},
    "0121": {"name": "KAFAS Lane Departure Warning", "category": "adas", "ecu": "KAFAS2/KAFAS4"},
    "0122": {"name": "KAFAS Front Collision Warning (FCW)", "category": "adas", "ecu": "KAFAS2/KAFAS4"},
    "0123": {"name": "KAFAS Wrong-Way Warning", "category": "adas", "ecu": "KAFAS4"},
    "0128": {"name": "Road Map Europe ROUTE", "category": "map", "ecu": "HU_ENTRYNAV"},
    "0129": {"name": "Road Map North America ROUTE", "category": "map", "ecu": "HU_ENTRYNAV"},
    "0143": {"name": "Apple CarPlay Preparation (6CP)", "category": "infotainment", "ecu": "HU_NBT2/ENTRYNAV2/MGU"},
    "0144": {"name": "Baidu CarLife", "category": "infotainment", "ecu": "HU_NBT2/MGU"},
    "016E": {"name": "Speech Processing / Natural Language Understanding", "category": "infotainment", "ecu": "HU_NBT2/MGU"},
    "016F": {"name": "Speech / Intelligent Personal Assistant (IPA)", "category": "infotainment", "ecu": "HU_MGU"},
    "0170": {"name": "Component Protection / Anti-Theft Lock", "category": "security", "ecu": "HU_NBT2/ENTRYNAV2/MGU"},
    "0171": {"name": "MGU Navigation Application (ID7/ID8)", "category": "navigation", "ecu": "HU_MGU"},
    "0172": {"name": "Road Map Europe LIVE (ID7/ID8)", "category": "map", "ecu": "HU_MGU"},
    "0173": {"name": "Road Map North America LIVE (ID7/ID8)", "category": "map", "ecu": "HU_MGU"},
    "0174": {"name": "Road Map Asia / Japan LIVE", "category": "map", "ecu": "HU_MGU"},
    "0175": {"name": "Road Map China LIVE", "category": "map", "ecu": "HU_MGU"},
    "0176": {"name": "Road Map Australia / NZ LIVE", "category": "map", "ecu": "HU_MGU"},
    "019B": {"name": "M Track Mode / M Driver Package", "category": "performance", "ecu": "DME/MGU/DKOMBI"},
    "01A0": {"name": "Android Auto / Smartphone Integration", "category": "infotainment", "ecu": "HU_MGU"},
    "01B5": {"name": "BMW Drive Recorder", "category": "adas", "ecu": "HU_MGU/PMA"},
    "01C0": {"name": "ConnectedDrive Digital Services Enabler", "category": "infotainment", "ecu": "HU_MGU/ATM"},
}

# =============================================================================
# 2. Offline BMW SFA (Secure Feature Activation) Token Descriptions
# =============================================================================
SFA_UNVERIFIED_NOTE = (
    "Name comes from an unsourced offline list, not from BMW data. Do not base token or activation decisions on it."
)
SFA_TOKEN_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "001001": {"name": "High Beam Assistant (5AC)", "category": "lighting"},
    "001002": {"name": "Active Cruise Control with Stop&Go (5DF)", "category": "adas"},
    "001003": {"name": "Driving Assistant (5AS)", "category": "adas"},
    "001004": {"name": "Driving Assistant Plus (5AT)", "category": "adas"},
    "001005": {"name": "Driving Assistant Professional (5AU)", "category": "adas"},
    "001006": {"name": "Parking Assistant Plus (5DN)", "category": "parking"},
    "001007": {"name": "Parking Assistant Professional / Remote Parking (5DW)", "category": "parking"},
    "001008": {"name": "BMW Drive Recorder (6DR)", "category": "adas"},
    "001009": {"name": "Traffic Camera Information", "category": "adas"},
    "00100A": {"name": "Remote Engine Start (1CR)", "category": "comfort"},
    "00100B": {"name": "BMW IconicSounds Sport", "category": "audio"},
    "00100C": {"name": "BMW IconicSounds Electric (4V1)", "category": "audio"},
    "00100D": {"name": "Adaptive M Suspension (2VF)", "category": "chassis"},
    "00100E": {"name": "M Drift Analyzer & M Laptimer", "category": "performance"},
    "00100F": {"name": "M Driver's Package (Vmax Raised / 7ME)", "category": "performance"},
    "001010": {"name": "Heated Front Seats (494)", "category": "comfort"},
    "001011": {"name": "Heated Steering Wheel (248)", "category": "comfort"},
    "001012": {"name": "Heated Rear Seats (4HA)", "category": "comfort"},
    "001013": {"name": "BMW Digital Key Plus (322)", "category": "access"},
    "001014": {"name": "Highway Assistant (Hands-Free Driving)", "category": "adas"},
    "001015": {"name": "Automated Lane Change Assistant", "category": "adas"},
    "001016": {"name": "Active Sound Design (ASD)", "category": "audio"},
    "001017": {"name": "Trailer Assistant / Maneuvering Assistant", "category": "parking"},
    "001018": {"name": "Adaptive LED / Matrix High Beam (552)", "category": "lighting"},
    "001019": {"name": "Interior Camera / Anti-Theft Recorder", "category": "security"},
    "001020": {"name": "Apple CarPlay / Android Auto (SFA)", "category": "infotainment"},
    "001021": {"name": "BMW Maps / Live Cockpit Navigation", "category": "navigation"},
    "001022": {"name": "Personal eSIM 5G Activation (6PA)", "category": "connectivity"},
    "001023": {"name": "M xDrive / Rear-Axle Steering Feature", "category": "chassis"},
    "001024": {"name": "Sport Boost / Launch Control Enabler", "category": "performance"},
    "001030": {"name": "SFA Secure Feature Unlock (Generic Coding/Diagnostics)", "category": "security"},
    "0010FF": {"name": "SFA Engineering / Diagnostic Unlock Token", "category": "security"},
}

# =============================================================================
# 3. Offline BMW SVT ECU Diagnostic Address & SWE Process Class Descriptions
# =============================================================================
SVT_PROCESS_CLASS_DESCRIPTIONS: dict[str, str] = {
    "HWEL": "Hardware Element (physical ECU hardware ID)",
    "HWAP": "Hardware Application (hardware variant / PCB layout)",
    "BTLD": "Bootloader (ECU flash bootloader firmware)",
    "SWFL": "Software Flash (main ECU application / calibration flash)",
    "SWFK": "Software Flash Calibration (engine/transmission calibration data)",
    "CAFD": "Coding Application File Data (FDL/VO coding parameters)",
    "IBAD": "Interactive Board Operating Manual (owner manual / media)",
    "FLSL": "Flash Loader Slave (secondary/co-processor bootloader)",
    "ENTD": "Entertainment Data (Gracenote / audio media database)",
    "NAVD": "Navigation Map Data",
    "FCFA": "Function Control File (factory feature activation data)",
    "FAFP": "Fahrzeugauftrag / Vehicle Profile Data",
    "TLRT": "TAL Runtime / Routing Table",
    "GWTB": "Gateway Routing Table (ZGW/BDC Ethernet/CAN routing)",
    "SWIP": "Software IP / Secure Diagnostic Package",
}

SVT_ECU_DESCRIPTIONS: dict[str, dict[str, str]] = {
    "00": {"short": "JBBF", "name": "Junction Box Electronics"},
    "01": {"short": "ACSM", "name": "Advanced Crash Safety Module (Airbag)"},
    "02": {"short": "SZL / FZD", "name": "Steering Column Switch Cluster / Roof Function Center"},
    "05": {"short": "EPS", "name": "Electric Power Steering"},
    "06": {"short": "ICAM / TRSVC / RVC", "name": "Surround View / Reversing Camera"},
    "07": {"short": "SME / HVS", "name": "Battery Management Electronics (HV Battery)"},
    "09": {"short": "DWA / SINE", "name": "Anti-Theft Alarm / Siren & Tilt Sensor"},
    "0A": {"short": "KBM / JBBF", "name": "Body Basic Module / Junction Box"},
    "0D": {"short": "HKFM", "name": "Tailgate Function Module (Power Trunk)"},
    "10": {"short": "ZGW / BDC_GW / BCP", "name": "Central Gateway / Ethernet Switch (ZGW / BDC_GW / BCP)"},
    "11": {"short": "EME2 / DDE2", "name": "Secondary Electric Drive / Secondary Engine Control"},
    "12": {"short": "DME / DDE", "name": "Digital Motor Electronics / Digital Diesel Electronics (Engine ECU - Protected)"},
    "13": {"short": "DME2 / DDE2", "name": "Engine ECU Bank 2 (V8/V12 - Protected)"},
    "14": {"short": "SCR", "name": "Selective Catalytic Reduction (AdBlue Metering)"},
    "17": {"short": "EKP / EKPS", "name": "Electronic Fuel Pump Control"},
    "18": {"short": "EGS / DKG", "name": "Electronic Transmission Control"},
    "19": {"short": "VTG", "name": "Transfer Case (xDrive)"},
    "1A": {"short": "EME", "name": "Electrical Machine Electronics (EV/PHEV Traction Inverter)"},
    "1B": {"short": "SME", "name": "Battery Management Electronics (HV Battery)"},
    "1C": {"short": "ICM / ICM_QL", "name": "Integrated Chassis Management / Longitudinal & Lateral Dynamics"},
    "1D": {"short": "EDME / REME", "name": "Electric Drive Motor Electronics / Range Extender"},
    "20": {"short": "RDC", "name": "Tire Pressure Control (TPMS)"},
    "22": {"short": "SAS", "name": "Optional Equipment / Driver Assistance System"},
    "24": {"short": "ARS / EARSV", "name": "Active Roll Stabilization"},
    "26": {"short": "RSE", "name": "Rear Seat Entertainment"},
    "27": {"short": "VDM / EDC", "name": "Vertical Dynamics Management / Adaptive Damper Control"},
    "29": {"short": "DSC", "name": "Dynamic Stability Control (ABS/ESP/Brakes)"},
    "2B": {"short": "HSR", "name": "Integral Active Steering (Rear Axle Steering)"},
    "2C": {"short": "PMA / USS", "name": "Parking Maneuvering Assistant / Ultrasonic Sensors"},
    "30": {"short": "EPS", "name": "Electromechanical Power Steering"},
    "32": {"short": "AL / AFS", "name": "Active Front Steering"},
    "35": {"short": "TBX", "name": "Touchbox / iDrive Touch Controller"},
    "36": {"short": "TEL / TCB", "name": "Telematic Communication Box"},
    "37": {"short": "RAM / AMP", "name": "Receiver Audio Module / HiFi / Harman Kardon / B&W Amplifier"},
    "3A": {"short": "EME / CCU", "name": "Electrical Machine Electronics / Combined Charging Unit"},
    "3B": {"short": "ASD", "name": "Active Sound Design"},
    "3C": {"short": "RSE", "name": "Rear Seat Entertainment"},
    "3D": {"short": "HUD", "name": "Head-Up Display"},
    "3E": {"short": "BDC_BODY / CAS", "name": "Body Domain Controller (Auxiliary)"},
    "40": {"short": "BDC / FEM / CAS", "name": "Body Domain Controller / Front Electronic Module / Car Access System"},
    "41": {"short": "TMS_L", "name": "Headlight Driver Module Left"},
    "42": {"short": "TMS_R", "name": "Headlight Driver Module Right"},
    "43": {"short": "FLM_L / FLEL", "name": "Front Light Electronics / LED Headlight Module Left"},
    "44": {"short": "FLM_R / FLER", "name": "Front Light Electronics / LED Headlight Module Right"},
    "45": {"short": "TMS_L", "name": "Headlight Driver Module Left (Legacy)"},
    "46": {"short": "WCM / NFC", "name": "Wireless Charging Module / NFC Digital Key"},
    "50": {"short": "DWA", "name": "Anti-Theft Alarm System"},
    "51": {"short": "FRR / ACC", "name": "Front Radar Sensor (Active Cruise Control)"},
    "52": {"short": "SRF / SWW", "name": "Side Radar / Lane Change Warning"},
    "56": {"short": "FZD", "name": "Roof Function Center (Sunroof/Alarm/Interior Lights)"},
    "5D": {"short": "KAFAS", "name": "Camera-Based Driver Assistance Systems"},
    "5E": {"short": "GWS", "name": "Gear Selector Switch"},
    "60": {"short": "KOMBI / DKOMBI", "name": "Instrument Cluster / Live Cockpit"},
    "61": {"short": "ATM / TCB / CMB", "name": "Advanced Telematic Module / ConnectedDrive"},
    "62": {"short": "MOSTGW / CID", "name": "Central Information Display / Gateway"},
    "63": {"short": "HU / MGU / NBT / CIC", "name": "Head Unit (Infotainment / Navigation)"},
    "64": {"short": "PDC / PMA", "name": "Park Distance Control / Parking Assistant"},
    "65": {"short": "ELV", "name": "Electronic Steering Column Lock"},
    "67": {"short": "ZBE", "name": "Central Operating Element (iDrive Controller)"},
    "68": {"short": "ZBE", "name": "Central Operating Element (iDrive Controller / Rear)"},
    "6C": {"short": "AHM / AAG", "name": "Trailer Hitch Module"},
    "6D": {"short": "SMFA", "name": "Driver Seat Module"},
    "6E": {"short": "SMBF", "name": "Front Passenger Seat Module"},
    "6F": {"short": "FKA / SMHA", "name": "Rear Climate / Rear Seat Module"},
    "70": {"short": "LMV / REM", "name": "Rear Electronic Module"},
    "72": {"short": "FRM / REM", "name": "Footwell Module / Rear Electronic Module"},
    "73": {"short": "CID", "name": "Central Information Display"},
    "78": {"short": "IHKA", "name": "Integrated Automatic Heating & Air Conditioning"},
    "7A": {"short": "NFC / WCA", "name": "Wireless Charging / NFC Digital Key"},
    "7B": {"short": "HKA", "name": "Rear Automatic Climate Control"},
    "80": {"short": "GWS / CON", "name": "Gear Selector / Controller"},
    "90": {"short": "EHC", "name": "Electronic Ride-Height Control (Air Suspension)"},
    "A0": {"short": "BCP / MGU", "name": "Basic Central Platform (SP21/Neue Klasse)"},
}


def _norm_hex_id(raw: Any, width: int) -> str:
    """Strictly normalizes a typed int or hex string to uppercase `width`-char hex, rejecting invalid/overlong inputs."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        if raw < 0 or raw >= (1 << (width * 4)):
            return ""
        return f"{raw:0{width}X}"
    s = str(raw).strip().upper()
    if not s:
        return ""
    if s.startswith("0X"):
        s = s[2:]
    if not s or not re.fullmatch(r"[0-9A-F]+", s):
        return ""
    if len(s) > width:
        return ""
    return s.zfill(width)


def lookup_fsc_description(app_id: Any, upgrade_index: Any = "") -> dict[str, Any]:
    """Looks up human-readable BMW FSC AppID description (4-hex AppID, e.g. '0x0143' -> Apple CarPlay)."""
    code = _norm_hex_id(app_id, 4)
    up_idx = _norm_hex_id(upgrade_index, 4) if (upgrade_index is not None and str(upgrade_index).strip() != "") else ""
    info = FSC_DESCRIPTIONS.get(code)
    if info:
        out: dict[str, Any] = {
            "app_id": f"0x{code}",
            "known": True,
            "name": info["name"],
            "category": info["category"],
            "ecu": info["ecu"],
        }
    else:
        out = {
            "app_id": f"0x{code}" if code else "",
            "known": False,
            "name": f"Unknown BMW FSC AppID 0x{code}" if code else "Unknown FSC AppID",
            "category": "unknown",
            "ecu": "",
        }
    if up_idx:
        out["upgrade_index"] = f"0x{up_idx}"
    return out


def enrich_fsc_output(res: dict[str, Any], *, app_id_hint: str = "", upgrade_index_hint: str = "") -> dict[str, Any]:
    """Annotates `esys_fsc_swt` / `-swtstatus` responses with offline human-readable FSC AppID descriptions."""
    if not isinstance(res, dict):
        return res
    found: dict[str, dict[str, Any]] = {}

    if app_id_hint:
        d = lookup_fsc_description(app_id_hint, upgrade_index_hint)
        if d.get("app_id"):
            k_hint = f"{d['app_id']}_{d['upgrade_index'].removeprefix('0x')}" if d.get("upgrade_index") else d["app_id"]
            found[k_hint] = d

    # Scan structured swt lists OR raw CLI stdout for AppID patterns (e.g. AppID 256(0x0143), 00A0_0001, appNr=0x0143)
    def _scan_text(txt: str) -> None:
        if not txt:
            return
        for m in re.finditer(
            r"\b(AppID|AppNr|ApplicationNumber|FSC)\s*(?:[:=#]\s*)?(?:\d+\s*\(\s*|\(\s*)?(0x[0-9A-Fa-f]{1,4}|[0-9A-Fa-f]{1,4})(?![0-9A-Za-z])",
            txt,
            re.I,
        ):
            kw = m.group(1).upper()
            raw_tok = m.group(2)
            # Avoid misparsing plain English words or prose numbers (e.g. "FSC 2026 bytes", "FSC: BAD") unless prefixed with 0x or a known 4-hex AppID (#364)
            if not raw_tok.lower().startswith("0x"):
                if kw == "FSC" and raw_tok.upper().zfill(4) not in FSC_DESCRIPTIONS:
                    continue
                if not any(ch.isdigit() for ch in raw_tok) and raw_tok.upper().zfill(4) not in FSC_DESCRIPTIONS:
                    continue
            d = lookup_fsc_description(raw_tok)
            if d.get("app_id") and d["app_id"] not in found:
                found[d["app_id"]] = d
        for m in re.finditer(r"(?<![0-9A-Fa-f])(?:0x)?([0-9A-Fa-f]{4})_([0-9A-Fa-f]{4})(?![0-9A-Fa-f])", txt, re.I):
            c4 = m.group(1).upper()
            if c4 in FSC_DESCRIPTIONS:
                d = lookup_fsc_description(c4, m.group(2))
                found[f"{d['app_id']}_{m.group(2).upper()}"] = d

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 6:
            return
        if isinstance(node, dict):
            app_v = node.get("app_id") if node.get("app_id") is not None else (
                node.get("application_number") if node.get("application_number") is not None else (
                    node.get("appNr") if node.get("appNr") is not None else node.get("app_nr")
                )
            )
            up_v = node.get("upgrade_index") if node.get("upgrade_index") is not None else (
                node.get("upgradeIndex") if node.get("upgradeIndex") is not None else ""
            )
            if app_v is not None and str(app_v).strip():
                d = lookup_fsc_description(app_v, up_v)
                if d.get("app_id"):
                    node.setdefault("fsc_description", d["name"])
                    node.setdefault("fsc_category", d["category"])
                    k_fsc = f"{d['app_id']}_{d['upgrade_index'].removeprefix('0x')}" if d.get("upgrade_index") else d["app_id"]
                    found[k_fsc] = d
            for k, v in node.items():
                if k in ("stdout", "stderr", "stdout_tail", "stderr_tail", "output", "raw_output") and isinstance(v, str):
                    _scan_text(v)
                elif isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _walk(item, depth + 1)

    _walk(res)
    if found:
        res["fsc_descriptions"] = found
    return res


def lookup_sfa_description(feature_id: Any) -> dict[str, Any]:
    """Looks up human-readable BMW SFA token / feature ID description (6-hex Feature ID, e.g. '0x001005')."""
    code = _norm_hex_id(feature_id, 6)
    info = SFA_TOKEN_DESCRIPTIONS.get(code)
    if info:
        return {
            "feature_id": f"0x{code}",
            "known": True,
            "verified": False,
            "note": SFA_UNVERIFIED_NOTE,
            "name": info["name"],
            "category": info["category"],
        }
    return {
        "feature_id": f"0x{code}" if code else "",
        "known": False,
        "verified": False,
        "name": f"Unknown BMW SFA Feature 0x{code}" if code else "Unknown SFA Feature",
        "category": "unknown",
    }


def enrich_sfa_output(res: dict[str, Any]) -> dict[str, Any]:
    """Annotates `esys_secure_diagnostics` SFA payloads with offline human-readable SFA feature descriptions."""
    if not isinstance(res, dict):
        return res
    found: dict[str, dict[str, Any]] = {}

    def _walk(node: Any, depth: int = 0) -> None:
        if depth > 8:
            return
        if isinstance(node, dict):
            fid = (
                node.get("feature_id")
                or node.get("featureId")
                or node.get("feature_id_hex")
                or node.get("sfa_feature_id")
                or node.get("token_feature_id")
            )
            if fid is not None and str(fid).strip():
                d = lookup_sfa_description(fid)
                if d.get("feature_id"):
                    node.setdefault("sfa_description", d["name"])
                    node.setdefault("sfa_category", d["category"])
                    found[d["feature_id"]] = d
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    _walk(v, depth + 1)
                elif isinstance(v, str) and "feature" in k.lower():
                    for m in re.finditer(r"(?<![0-9A-Fa-f])(?:0x)?(0010[0-9A-Fa-f]{2})(?![0-9A-Fa-f])", v):
                        d = lookup_sfa_description(m.group(1))
                        if d.get("feature_id"):
                            found[d["feature_id"]] = d
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    _walk(item, depth + 1)

    _walk(res)
    if found:
        res["sfa_descriptions"] = found
    return res


def lookup_ecu_description(diag_addr_hex: Any, base_variant: str = "") -> dict[str, Any]:
    """Returns human-readable BMW ECU description from 1-byte diagnostic hex address (or int) + optional baseVariant."""
    raw_addr = diag_addr_hex.strip() if isinstance(diag_addr_hex, str) else diag_addr_hex
    norm = normalize_ecu_hex(raw_addr)
    actuator = "" if norm else normalize_diag_address(raw_addr)
    if actuator:
        master = f"0x{master_ecu_hex(actuator).upper()}"
        return {
            "diag_hex": f"0x{actuator.upper()}",
            "short": base_variant or f"SMAC_{actuator.upper()}",
            "name": f"Smart actuator behind ECU {master}",
            "base_variant": base_variant,
            "protected_dme": master in ("0x12", "0x13"),
            "smart_actuator_master_hex": master,
        }
    info = SVT_ECU_DESCRIPTIONS.get(norm.upper()) if norm else None
    if info:
        return {
            "diag_hex": f"0x{norm.upper()}",
            "short": info["short"],
            "name": info["name"],
            "base_variant": base_variant or info["short"],
            "protected_dme": norm.lower() in ("12", "13"),
        }
    return {
        "diag_hex": f"0x{norm.upper()}" if norm else str(diag_addr_hex or ""),
        "short": base_variant or (f"ECU_0x{norm.upper()}" if norm else "UNKNOWN"),
        "name": f"BMW ECU {base_variant}" if base_variant else (f"BMW ECU 0x{norm.upper()}" if norm else "Unknown ECU"),
        "base_variant": base_variant,
        "protected_dme": norm.lower() in ("12", "13"),
    }


def _parse_ascii_dec_address(raw: str) -> str:
    """Parses an ASCII decimal ECU or smart actuator address into lowercase hex (rejects superscript digits like '²', #570)."""
    s = (raw or "").strip()
    if s and s.isascii() and s.isdigit():
        return normalize_diag_address(int(s, 10))
    return ""


def _extract_ecu_diag_from_element(ecu_el: ET.Element) -> str:
    """Extracts the canonical lowercase address from a BMW SVT <ecu> XML node per svt.xsd: 2 hex digits, or 6 for a smart actuator.

    Detects conflicts between attribute and child <diagnosticAddress> forms (#569) and handles non-ASCII digits safely (#570).
    """
    candidates: set[str] = set()
    _diag_attr_names = {"diagaddress", "diagaddr", "diagnosticaddress"}
    for attr_key, attr_val in ecu_el.attrib.items():
        local_attr = attr_key.split("}")[-1].lower()
        if local_attr not in _diag_attr_names:
            continue
        raw_attr = (attr_val or "").strip()
        if raw_attr:
            n = normalize_diag_address(raw_attr)
            if not n:
                return ""
            candidates.add(n)
    for child in ecu_el.iter():
        tag = child.tag.split("}")[-1].lower()
        if tag == "diagnosticaddress":
            for attr_k, attr_v in child.attrib.items():
                ak_l = attr_k.split("}")[-1].lower()
                raw_v = (attr_v or "").strip()
                if not raw_v:
                    continue
                if ak_l in ("physicaloffsetashex", "offsetashex"):
                    n = normalize_diag_address(raw_v)
                    if not n:
                        return ""
                    candidates.add(n)
                elif ak_l in ("physicaloffset", "offset"):
                    dec_cand = _parse_ascii_dec_address(raw_v)
                    if not dec_cand:
                        return ""
                    candidates.add(dec_cand)
            txt = (child.text or "").strip()
            if txt:
                if txt.lower().startswith("0x"):
                    n = normalize_diag_address(txt)
                    if not n:
                        return ""
                    candidates.add(n)
                else:
                    # Per BMW svt.xsd, bare <diagnosticAddress> text is xsd:unsignedByte (decimal) — parse decimal FIRST
                    # so <ecu diagAddress="0x18"><diagnosticAddress>18</diagnosticAddress></ecu> detects 0x18 vs 0x12 conflict!
                    dec_txt = _parse_ascii_dec_address(txt)
                    n_hex = normalize_diag_address(txt)
                    if dec_txt:
                        candidates.add(dec_txt)
                    elif n_hex:
                        candidates.add(n_hex)
                    else:
                        return ""
        elif tag in ("diagaddress", "diagaddr"):
            txt = (child.text or "").strip()
            if txt:
                n = normalize_diag_address(txt)
                if not n:
                    return ""
                candidates.add(n)
    if len(candidates) == 1:
        return next(iter(candidates))
    return ""


def _extract_ecu_basevariant(ecu_el: ET.Element) -> str:
    for ak, av in ecu_el.attrib.items():
        if ak.split("}")[-1].lower() == "basevariant" and (av or "").strip():
            return av.strip()
    for child in ecu_el.iter():
        tag = child.tag.split("}")[-1].lower()
        if tag == "basevariant" and (child.text or "").strip():
            return child.text.strip()  # type: ignore[union-attr]
    return ""


def _extract_ecu_swes(ecu_el: ET.Element) -> list[dict[str, str]]:
    swes: list[dict[str, str]] = []
    for child in ecu_el.iter():
        tag = child.tag.split("}")[-1].lower()
        if tag in ("partidentification", "id", "sgbmid"):
            pclass = ""
            ident = ""
            v_main = ""
            v_sub = ""
            v_patch = ""
            for sub in list(child):
                st = sub.tag.split("}")[-1].lower()
                txt = (sub.text or "").strip()
                if st == "processclass":
                    pclass = txt.upper()
                elif st == "id":
                    ident = txt.upper()
                elif st == "mainversion":
                    v_main = txt
                elif st == "subversion":
                    v_sub = txt
                elif st == "patchversion":
                    v_patch = txt
            if pclass and ident:
                has_any_ver = bool(v_main or v_sub or v_patch)
                ver_valid = bool(
                    v_main.isascii() and v_main.isdigit()
                    and v_sub.isascii() and v_sub.isdigit()
                    and v_patch.isascii() and v_patch.isdigit()
                )
                ver = f"{v_main.zfill(3)}_{v_sub.zfill(3)}_{v_patch.zfill(3)}" if ver_valid else ""
                swe_rec: dict[str, Any] = {
                    "process_class": pclass,
                    "process_class_desc": SVT_PROCESS_CLASS_DESCRIPTIONS.get(pclass, pclass),
                    "id": ident,
                    "version": ver,
                    "sgbmid": f"{pclass.lower()}_{ident.lower()}.{ver}" if ver else f"{pclass.lower()}_{ident.lower()}",
                }
                if has_any_ver and not ver_valid:
                    swe_rec["version_invalid"] = True
                    swe_rec["raw_version"] = f"{v_main}_{v_sub}_{v_patch}"
                swes.append(swe_rec)
    return swes


def describe_svt_xml(svt_xml_path: Path | str, *, include_swes: bool = True) -> dict[str, Any]:
    """Parses any BMW SVT_ist / SVT_soll XML into human-readable ECU + SWE descriptions (offline)."""
    p = Path(svt_xml_path)
    if not p.is_file():
        raise FileNotFoundError(f"SVT XML file not found: {p}")
    root = ET.parse(p).getroot()
    root_local = root.tag.split("}")[-1].lower()
    if root_local not in ("svt", "standardsvt"):
        raise ValueError(f"Not an SVT XML document: unexpected root element <{root_local}> in {p.name}")
    vins = extract_svt_xml_vins(root)
    ecus: list[dict[str, Any]] = []
    pclass_totals: dict[str, int] = {}
    skipped_ecus: list[dict[str, Any]] = []

    for el in root.iter():
        if el.tag.split("}")[-1].lower() != "ecu":
            continue
        norm_addr = _extract_ecu_diag_from_element(el)
        bv = _extract_ecu_basevariant(el)
        if not norm_addr and not bv:
            swes_skipped = _extract_ecu_swes(el)
            skipped_ecus.append({
                "reason": "missing_or_conflicting_address_and_basevariant",
                "swe_count": len(swes_skipped),
                "cafd_ids": [s["id"] for s in swes_skipped if s["process_class"] == "CAFD"],
            })
            continue
        desc = lookup_ecu_description(norm_addr, bv)
        swes = _extract_ecu_swes(el)
        cafds = [s["id"] for s in swes if s["process_class"] == "CAFD"]
        for s in swes:
            pc = s["process_class"]
            pclass_totals[pc] = pclass_totals.get(pc, 0) + 1
        rec: dict[str, Any] = {
            "diag_hex": desc["diag_hex"],
            "base_variant": desc["base_variant"],
            "short_name": desc["short"],
            "description": desc["name"],
            "protected_dme": desc["protected_dme"],
            "swe_count": len(swes),
            "cafd_ids": cafds,
        }
        if "smart_actuator_master_hex" in desc:
            rec["smart_actuator_master_hex"] = desc["smart_actuator_master_hex"]
        if include_swes:
            rec["swes"] = swes
        ecus.append(rec)

    out_desc: dict[str, Any] = {
        "ok": True,
        "svt_file": str(p),
        "embedded_vins": vins,
        "ecu_count": len(ecus),
        "process_class_counts": pclass_totals,
        "ecus": ecus,
    }
    if skipped_ecus:
        out_desc["skipped_ecu_count"] = len(skipped_ecus)
        out_desc["skipped_ecus"] = skipped_ecus
        out_desc["warnings"] = [
            f"Skipped {len(skipped_ecus)} <ecu> element(s) with missing or conflicting address/baseVariant "
            f"(containing {sum(s['swe_count'] for s in skipped_ecus)} SWE(s))."
        ]
    return out_desc


# Elements that describe one software part of an ECU.
_SVT_PART_TAGS = frozenset({"partidentification", "id", "sgbmid", "standardsgbmid", "cafd"})


def _process_class_of(el: ET.Element) -> str:
    """Process class stated by one element: a part with a processClass child, or a separate `<cafd>` entry."""
    tag = xml_local_tag(el.tag)
    if tag == "cafd":
        return "CAFD"
    if tag == "processclass":
        return ""
    stated = next((c.text for c in el if xml_local_tag(c.tag) == "processclass"), None)
    if stated is None:
        stated = next((v for k, v in el.attrib.items() if xml_local_tag(k) == "processclass"), None)
    return (stated or "").strip().upper()


def _strip_process_classes(ecu_el: ET.Element, classes: set[str]) -> int:
    """Removes the software parts of the given process classes below one ECU and returns their number."""
    removed = 0
    for child in list(ecu_el):
        if xml_local_tag(child.tag) in _SVT_PART_TAGS and _process_class_of(child) in classes:
            ecu_el.remove(child)
            removed += 1
        else:
            removed += _strip_process_classes(child, classes)
    return removed


def _find_process_classes(root: ET.Element, classes: set[str]) -> list[str]:
    """Lists what still states one of the classes inside an ECU, in any form."""
    return [
        f"<{xml_local_tag(el.tag)}> {_process_class_of(el)}"
        for ecu_el in root.iter()
        if xml_local_tag(ecu_el.tag) == "ecu"
        for el in ecu_el.iter()
        if _process_class_of(el) in classes
    ] if classes else []


def _serialize_svt(
    tree: ET.ElementTree[Any],
    prefix_uris: dict[str, set[str]],
    uri_prefixes: dict[str, list[str]],
    src_type_bindings: list[tuple[str, str, str, str]],
    src_name: str,
) -> bytes:
    """Serializes an edited SVT with the prefixes of its source and proves that every xsi:type still names the same type."""
    root = tree.getroot()
    ns_map = {p: next(iter(uris)) for p, uris in prefix_uris.items() if p}
    registered: dict[str, str] = {}
    for uri, prefixes in uri_prefixes.items():
        own = [p for p in prefixes if not is_generated_prefix(p)]
        if own:
            registered[uri] = own[0]

    with scoped_namespace_prefixes(registered):
        global_ns_map: dict[str, str] = dict(getattr(ET, "_namespace_map", {}))
        # Explicitly re-attach xmlns:<prefix> declarations for prefixes referenced in xsi:type values
        # when either the URI is unused in tags/attrs OR a different alias prefix will be emitted for that URI (#573).
        # Mirror ElementTree._namespaces() in document order so auto-assigned `ns0`, `ns1`, ... prefixes
        # never collide with manual `root.set("xmlns:nsN", ...)` (which causes ET.ParseError: duplicate attribute).
        et_uri_to_prefix: dict[str, str] = {}
        xsi_prefixes: set[str] = set()

        def _track_qname_uri(qname: str) -> None:
            if qname.startswith("{") and "}" in qname:
                u = qname[1 : qname.rindex("}")]
                if u not in et_uri_to_prefix:
                    pfx_et = global_ns_map.get(u)
                    if pfx_et is None:
                        pfx_et = f"ns{len(et_uri_to_prefix)}"
                    if pfx_et != "xml":
                        et_uri_to_prefix[u] = pfx_et

        for el_ns in root.iter():
            if isinstance(el_ns.tag, str):
                _track_qname_uri(el_ns.tag)
            for ak, av in el_ns.items():
                if isinstance(ak, str):
                    _track_qname_uri(ak)
                    if ak.endswith("}type") or ak.lower() == "xsi:type":
                        if isinstance(av, str) and ":" in av:
                            xsi_prefixes.add(av.split(":", 1)[0].strip())
        et_emitted_prefixes: set[str] = set(et_uri_to_prefix.values())
        used_prefixes: set[str] = set(et_emitted_prefixes) | set(xsi_prefixes) | set(ns_map.keys())
        allocated_uri_to_prefix: dict[str, str] = {}
        prefix_remap: dict[str, str] = {}
        for xp in sorted(xsi_prefixes):
            if xp and xp in ns_map and f"xmlns:{xp}" not in root.attrib:
                uri = ns_map[xp]
                mapped_pfx = et_uri_to_prefix.get(uri)
                if mapped_pfx == xp:
                    continue
                if xp in et_emitted_prefixes:
                    reused_pfx = mapped_pfx or allocated_uri_to_prefix.get(uri)
                    if reused_pfx:
                        prefix_remap[xp] = reused_pfx
                    else:
                        new_pfx = f"xsi_{xp}"
                        suffix = 1
                        while new_pfx in used_prefixes or f"xmlns:{new_pfx}" in root.attrib:
                            new_pfx = f"xsi_{xp}_{suffix}"
                            suffix += 1
                        root.set(f"xmlns:{new_pfx}", uri)
                        used_prefixes.add(new_pfx)
                        allocated_uri_to_prefix[uri] = new_pfx
                        prefix_remap[xp] = new_pfx
                    continue
                root.set(f"xmlns:{xp}", uri)
                used_prefixes.add(xp)

        if prefix_remap:
            for el_ns in root.iter():
                for ak, av in list(el_ns.items()):
                    if isinstance(ak, str) and (ak.endswith("}type") or ak.lower() == "xsi:type"):
                        if isinstance(av, str) and ":" in av:
                            raw_pfx, local_t = av.split(":", 1)
                            remapped_pfx = prefix_remap.get(raw_pfx.strip())
                            if remapped_pfx:
                                el_ns.set(ak, f"{remapped_pfx}:{local_t}")

        buf = io.BytesIO()
        tree.write(buf, encoding="utf-8", xml_declaration=True)

    data = buf.getvalue()
    known = {(tag, local, uri) for tag, _prefix, local, uri in src_type_bindings}
    for tag, prefix, local, uri in scan_xml_ns_and_qnames(io.BytesIO(data))[2]:
        if (tag, local, uri) not in known:
            raise ValueError(f"Saving '{src_name}' would change the meaning of xsi:type='{prefix}:{local}'; nothing was written.")
    return data


def edit_svt_xml(
    svt_xml_path: Path | str,
    out_svt_path: Path | str,
    *,
    remove_ecus_hex: list[str] | None = None,
    keep_ecus_hex: list[str] | None = None,
    remove_process_classes: list[str] | None = None,
    set_vin: str = "",
) -> dict[str, Any]:
    """Offline SVT-Editor: multi-delete / keep-filter ECUs, strip SWE process classes, or normalize VIN in SVT XML.

    Preserves XML namespaces and writes atomically to `out_svt_path` (never mutates original Golden Backup files).
    """
    src = Path(svt_xml_path)
    dst = Path(out_svt_path)
    if not src.is_file():
        raise FileNotFoundError(f"Source SVT XML not found: {src}")
    same_target = False
    try:
        if dst.exists() and os.path.samefile(src, dst):
            same_target = True
    except OSError:
        pass
    if not same_target:
        try:
            src_r = str(src.resolve())
            dst_r = str(dst.resolve())
            if (src_r.lower() == dst_r.lower()) if os.name == "nt" else (src_r == dst_r):
                same_target = True
        except OSError:
            pass
    if same_target:
        raise ValueError(
            f"Refusing to overwrite input SVT XML in-place ({src}); specify a distinct out_svt_path."
        )

    def _parse_ecu_addr_item(raw_a: Any, list_name: str) -> str | None:
        if raw_a is None:
            return None
        if isinstance(raw_a, bool):
            raise ValueError(f"Invalid boolean ECU address in {list_name}: {raw_a!r} (expected hex string 0x00..0xFF).")
        if isinstance(raw_a, int):
            norm_a = normalize_ecu_hex(raw_a)
            if not norm_a:
                raise ValueError(f"Invalid integer ECU address in {list_name}: {raw_a!r} (expected 0x00..0xFF).")
            return norm_a
        s_a = str(raw_a).strip()
        if not s_a:
            return None
        norm_a = normalize_ecu_hex(s_a)
        if not norm_a:
            raise ValueError(f"Invalid ECU hex address in {list_name}: {raw_a!r} (expected 0x00..0xFF).")
        return norm_a

    rem_set: set[str] = set()
    for a in (remove_ecus_hex or []):
        parsed_a = _parse_ecu_addr_item(a, "remove_ecus_hex")
        if parsed_a is not None:
            rem_set.add(parsed_a)
    keep_set: set[str] = set()
    if keep_ecus_hex is not None:
        for a in keep_ecus_hex:
            parsed_a = _parse_ecu_addr_item(a, "keep_ecus_hex")
            if parsed_a is not None:
                keep_set.add(parsed_a)
        if not keep_set:
            raise ValueError("keep_ecus_hex contained no valid ECU addresses (refusing to disable filter silently).")
    rem_pclasses = {str(pc).strip().upper() for pc in (remove_process_classes or []) if str(pc).strip()}
    vin_clean = (set_vin or "").strip().upper()
    if vin_clean and not is_valid_vin(vin_clean):
        raise ValueError(f"Invalid set_vin '{set_vin}' (must be 17 alphanumeric characters).")

    prefix_uris, uri_prefixes, src_type_bindings = scan_xml_ns_and_qnames(src)
    redefined = redefined_prefixes(prefix_uris)
    if redefined:
        # ElementTree forgets where a prefix was declared, so text such as xsi:type="a:X" could name another type after saving.
        raise ValueError(f"Unsupported local XML namespace prefix redefinition in '{src.name}': {redefined}; nothing was written.")

    tree = ET.parse(src)
    root = tree.getroot()
    root_local = root.tag.split("}")[-1].lower()
    if root_local not in ("svt", "standardsvt"):
        raise ValueError(f"Not an SVT XML document: unexpected root element <{root_local}> in {src.name}")
    parent_map = {child: parent for parent in root.iter() for child in parent}

    ecus_before: list[str] = []
    ecus_removed: list[dict[str, Any]] = []
    ecus_kept: list[str] = []
    swes_removed_count = 0

    for ecu_el in list(root.iter()):
        if ecu_el.tag.split("}")[-1].lower() != "ecu":
            continue
        norm_addr = _extract_ecu_diag_from_element(ecu_el)
        bv = _extract_ecu_basevariant(ecu_el)
        if not norm_addr and not bv:
            ecus_before.append("<unnamed>")
            if keep_set:
                par = parent_map.get(ecu_el)
                if par is not None:
                    par.remove(ecu_el)
                    ecus_removed.append({
                        "diag_hex": "",
                        "base_variant": "",
                        "description": "Unnamed/unaddressed ECU",
                    })
            else:
                ecus_kept.append("<unnamed>")
                swes_removed_count += _strip_process_classes(ecu_el, rem_pclasses)
            continue
        hex_lbl = f"0x{norm_addr.upper()}" if norm_addr else bv
        ecus_before.append(hex_lbl)

        # PSdZ cannot load an SVT that keeps a smart actuator without its master, so actuators follow the master's fate.
        deciding_addr = master_ecu_hex(norm_addr)
        should_remove = False
        if rem_set and deciding_addr in rem_set:
            should_remove = True
        if keep_set and deciding_addr not in keep_set:
            should_remove = True

        if should_remove:
            par = parent_map.get(ecu_el)
            if par is not None:
                par.remove(ecu_el)
                desc = lookup_ecu_description(norm_addr, bv)
                ecus_removed.append({
                    "diag_hex": desc["diag_hex"],
                    "base_variant": desc["base_variant"],
                    "description": desc["name"],
                })
            continue

        ecus_kept.append(hex_lbl)
        swes_removed_count += _strip_process_classes(ecu_el, rem_pclasses)

    leftover = _find_process_classes(root, rem_pclasses)
    if leftover:
        raise ValueError(
            f"Cannot remove process class(es) {sorted(rem_pclasses)} completely: '{src.name}' also stores them as {leftover[:5]}, "
            "a form this editor does not support; nothing was written."
        )

    if vin_clean:
        # Update ALL supported VIN attributes/elements (root attributes, <header>, <vin>) so old and new VINs never coexist.
        updated_any = False
        for el in root.iter():
            ltag = el.tag.split("}")[-1].lower()
            for ak in list(el.attrib.keys()):
                al = ak.split("}")[-1].lower()
                if al in ("vinlong", "vin", "vin17"):
                    el.set(ak, vin_clean)
                    updated_any = True
            if ltag == "header":
                has_vin_child = any(ch.tag.split("}")[-1].lower() in ("vin", "vinlong", "vin17") for ch in list(el))
                if not has_vin_child and not any(ak.split("}")[-1].lower() in ("vinlong", "vin", "vin17") for ak in el.attrib):
                    el.set("vinLong", vin_clean)
                updated_any = True
            elif ltag in ("vin", "vinlong", "vin17"):
                el.text = vin_clean
                updated_any = True
        if not updated_any:
            root_ns = root.tag.split("}")[0][1:] if root.tag.startswith("{") and "}" in root.tag else ""
            hdr_tag = f"{{{root_ns}}}header" if root_ns else "header"
            hdr_el = ET.Element(hdr_tag, {"vinLong": vin_clean})
            root.insert(0, hdr_el)

    svt_bytes = _serialize_svt(tree, prefix_uris, uri_prefixes, src_type_bindings, src.name)
    atomic_write_bytes(dst, svt_bytes)

    return {
        "ok": True,
        "source_svt": str(src),
        "out_svt_path": str(dst),
        "ecus_before_count": len(ecus_before),
        "ecus_after_count": len(ecus_kept),
        "ecus_kept": ecus_kept,
        "ecus_removed": ecus_removed,
        "swes_removed_count": swes_removed_count,
        "vin_updated": vin_clean or None,
    }

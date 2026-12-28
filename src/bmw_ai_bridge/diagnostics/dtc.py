from __future__ import annotations

import re
from typing import Any

_FS_LESEN_META_KEYS: frozenset[str] = frozenset({
    "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SAETZE", "SET", "F_VERSION", "_REQUEST", "_RESPONSE",
})


def is_zero_fault_placeholder(val: Any) -> bool:
    """True when an FS_LESEN field value is a pure zero placeholder (0, 0x00, '00 00 00')."""
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        return float(val) == 0.0
    sv = re.sub(r"\s+", "", str(val).strip().lower())
    if sv.startswith("0x"):
        sv = sv[2:]
    return bool(sv) and set(sv) == {"0"}


def extract_unparsed_fault_fields(row: dict[str, Any]) -> dict[str, Any]:
    """Returns non-metadata, non-zero fault-like keys on an FS_LESEN row where parse_dtc_hex returned empty."""
    row_u = {str(k).upper(): v for k, v in row.items()}
    return {
        k: v
        for k, v in row_u.items()
        if k not in _FS_LESEN_META_KEYS
        and v not in (None, "")
        and (k.startswith("F_") or "ORT" in k or "DTC" in k or "FAULT" in k or "FEHLER" in k)
        and not is_zero_fault_placeholder(v)
    }


def is_ecu_transport_error(res: Any) -> bool:
    """True when an EDIABAS response indicates a transport/timeout/bus error rather than a clean not-fitted ECU (#684, #686)."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    if res.get("timed_out") is True or res.get("process_left_running") is True:
        return True
    err = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    return any(
        tok in err
        for tok in ("TIMEOUT", "TIMED OUT", "IFH-0003", "IFH-0006", "IFH-0010", "IFH-0018", "SYS-", "NET-", "BIP-", "APIBUSY", "DETACHED")
    )


def is_ecu_not_fitted_response(res: Any) -> bool:
    """True when EDIABAS reports a clean IFH-0009 / ECU_NOT_RESPONDING / ECU-not-fitted response without transport/timeout failure (#686, #687, #39)."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    if is_ecu_transport_error(res):
        return False
    err = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    return (
        bool(re.search(r"\bIFH-0009\b", err))
        or ("NO RESPONSE FROM CONTROLUNIT" in err)
        or ("ECU_NOT_RESPONDING" in err)
    )


def is_unresolved_response(res: Any) -> bool:
    """Single source of truth for detecting UNKNOWN / detached / left-running live execution outcomes."""
    if not isinstance(res, dict):
        return False
    ec = str(res.get("error_code") or "").strip().upper()
    return (
        res.get("unresolved") is True
        or res.get("process_left_running") is True
        or res.get("detach_worker") is True
        or res.get("bus_latched_unresolved") is True
        or (res.get("timed_out") is True and (res.get("process_left_running") is not False or res.get("tree_terminated") is False))
        or str(res.get("execution_state") or "").strip().upper() == "UNKNOWN"
        or str(res.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
        or ec in ("ERR_EXECUTION_STATE_UNKNOWN", "ERR_EDIABAS_RESULT_UNKNOWN")
        or (ec == "ERR_WORKER_TIMEOUT" and (res.get("process_left_running") is not False or res.get("tree_terminated") is False))
    )

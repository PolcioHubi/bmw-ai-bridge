from __future__ import annotations

import math
from typing import Any

COMPLETE_COVERAGE_THRESHOLD: float = 0.85

# Mutually-exclusive drivetrain / optional equipment groups that legitimately return clean IFH-0009
# on healthy BMWs (e.g., 4-cyl ICE has no g_motor2/g_sme/g_eme/g_eme2; 6MT has no g_egs/d_egs).
OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS: frozenset[str] = frozenset({
    "g_motor2", "d_motor2", "g_sme", "g_eme", "g_eme2", "g_mrsme", "g_ccu", "g_kle",
    "g_egs", "d_egs", "g_lmv", "g_frm", "g_pdc", "g_pma", "g_icmql", "g_sas",
    "g_hkfm", "g_fas", "g_kafas", "g_trsvc", "g_iccam", "g_amp", "g_asd",
    "g_tcb", "g_atm", "g_ecall", "g_lhm_l", "g_lhm_r",
    "g_fzd", "g_smfa", "g_smbf", "g_vdp", "g_edc", "g_hkl",
    "d_zgm", "d_mmi", "d_lmv", "d_pdc", "d_frm", "d_amp", "d_tcb", "d_fzd", "d_smfa", "d_smbf",
    "g_mrzgw", "g_mrobc", "g_mresa", "g_mrdwa", "g_mrrdc", "g_mrtpm", "g_mrsaf", "g_mrslz", "g_mrbca", "g_mrbco",
})


def expand_powertrain_groups(
    groups: list[str],
    *,
    is_eseries: bool = False,
    is_motorrad: bool = False,
) -> list[str]:
    """Ensures dual-DME (g_motor2/d_motor2) and EV/PHEV (g_sme/g_eme/g_eme2) groups are canonically present."""
    out: list[str] = []
    seen: set[str] = set()
    for g in groups:
        gl = str(g or "").strip().lower()
        if gl and gl not in seen:
            out.append(gl)
            seen.add(gl)
    if is_motorrad:
        extras = ["g_mrmot", "g_mrsme"]
    elif is_eseries:
        extras = ["d_motor", "d_motor2"]
    else:
        extras = ["g_motor", "g_motor2", "g_sme", "g_eme", "g_eme2"]
    for ex in extras:
        if ex not in seen:
            out.append(ex)
            seen.add(ex)
    return out


def compute_scan_completeness(
    *,
    probed: int,
    responding: int,
    dtc_reads_ok: int,
    dtc_reads_failed: int,
    dtc_failed_ecus: list[str],
    coverage_threshold: float = COMPLETE_COVERAGE_THRESHOLD,
    read_dtcs: bool = True,
) -> dict[str, Any]:
    """Single canonical formula for scan completeness (85% threshold for 'complete', fail-closed on FS_LESEN failures)."""
    coverage_ratio = round(responding / probed, 3) if probed > 0 else 0.0
    min_ok_ecus = min(2, probed) if probed > 0 else 1
    min_complete_ecus = max(2, math.ceil(probed * coverage_threshold)) if probed >= 4 else probed
    warnings: list[str] = []

    if responding >= min_ok_ecus:
        if read_dtcs and dtc_reads_ok == 0:
            scan_status = "dtc_read_failed"
            ok = False
            warnings.append(
                f"FS_LESEN failed on ALL {responding} responding ECU(s) ({dtc_failed_ecus}); fault memory could NOT be verified."
            )
        elif read_dtcs and dtc_reads_failed > 0:
            scan_status = "partial_dtc_errors"
            ok = True
            attempted = max(responding, dtc_reads_ok + dtc_reads_failed)
            warnings.append(
                f"FS_LESEN failed on {dtc_reads_failed}/{attempted} ECU(s) ({dtc_failed_ecus}); fault summary is INCOMPLETE."
            )
        else:
            is_complete_cov = (probed == 0) or (responding >= min_complete_ecus)
            scan_status = "complete" if is_complete_cov else "partial"
            ok = True
            if not is_complete_cov:
                warnings.append(
                    f"Partial vehicle health scan: {responding}/{probed} probed ECU(s) responded "
                    f"(coverage {coverage_ratio:.0%}, <{int(round(coverage_threshold * 100))}% threshold for 'complete')."
                )
    elif responding > 0:
        scan_status = "dtc_read_failed" if (read_dtcs and dtc_reads_ok == 0) else "incomplete"
        ok = False
        warnings.append(
            f"Incomplete vehicle health scan: only {responding}/{probed} ECU(s) responded (minimum {min_ok_ecus} required for ok=True)."
        )
        if dtc_reads_failed > 0:
            attempted_inc = max(responding, dtc_reads_ok + dtc_reads_failed)
            warnings.append(
                f"FS_LESEN failed on {dtc_reads_failed}/{attempted_inc} ECU(s) ({dtc_failed_ecus})."
            )
    else:
        scan_status = "failed"
        ok = False

    return {
        "ok": ok,
        "probed_ecus": probed,
        "responding_ecus": responding,
        "dtc_reads_ok": dtc_reads_ok,
        "dtc_reads_failed": dtc_reads_failed,
        "dtc_failed_ecus": list(dtc_failed_ecus),
        "dtc_scan_complete": bool(read_dtcs and ok and scan_status == "complete" and dtc_reads_ok > 0 and dtc_reads_failed == 0),
        "coverage_ratio": coverage_ratio,
        "scan_status": scan_status,
        "partial_scan": (responding > 0) and (scan_status != "complete"),
        "warnings": warnings,
    }

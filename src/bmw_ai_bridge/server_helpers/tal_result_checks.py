"""Checks and warnings for SVT_soll and TAL results of PSdZ that several tools share."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ..safety import normalize_ecu_hex
from .tal_lines import check_tal_file_scope


def add_svt_tal_warnings(res: dict[str, Any]) -> None:
    """Says which I-Steps were only assumed, and that KIS did not recognise the car."""
    assumed = [k for k in ("istep_shipment", "istep_target") if str(res.get(f"{k}_source") or "").startswith("assumed_")]
    if assumed:
        res["istep_warning"] = (
            f"{' and '.join(f'{k}={res.get(k)}' for k in assumed)} was assumed from the FA and was not read from the car. "
            "A wrong shipment I-Step can select wrong software. Read the I-Steps with esys_read_vcm and pass them explicitly before flashing."
        )
    if res.get("svb_matcher_ok") is False:
        res["svb_matcher_warning"] = (
            "KIS found no factory configuration that matches this SVT_ist and FA. Check that both files come from the same car "
            "and that no ECU was retrofitted or replaced before you use the SVT_soll or TAL."
        )


def check_generated_idr_tal(res: dict[str, Any], tal_path: Path, targets: Sequence[str], emitted_ecus: Sequence[str], *, restore: bool) -> bool:
    """Compares the ECUs of a generated individual-data TAL with the requested ones. False: `res` is now a refusal.

    PSdZ also returns a TAL without any step, for example for an empty backup folder. That is not a usable result.
    """
    scope_err = check_tal_file_scope(tal_path)
    if scope_err is not None:
        res.update(scope_err)
        return False
    emitted = {normalize_ecu_hex(e) for e in emitted_ecus}
    wanted = {normalize_ecu_hex(e) for e in targets}
    extra_ecus = sorted(f"0x{e.upper()}" for e in emitted - wanted)
    if extra_ecus or not emitted:
        res.update(
            ok=False, error_code="ERR_INVALID_TAL",
            error=(f"Generated IDR TAL contains ECUs that were not confirmed: {extra_ecus}."
                   if extra_ecus else "Generated IDR TAL contains no ECU from the confirmed targets."),
        )
        return False
    # PSdZ leaves out ECUs without individual data, which is normal on most cars.
    omitted = sorted(f"0x{e.upper()}" for e in wanted - emitted)
    if omitted:
        res["omitted_ecus_hex"] = omitted
        res["omitted_ecus_note"] = (
            f"PSdZ created no individual-data step for {omitted}; nothing will be {'restored' if restore else 'saved'} for them."
        )
    return True

"""Pure Layer-0 EDIABAS telemetry read-completeness assessment (no upward layer imports)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal


@dataclass(frozen=True)
class TelemetryReadAssessment:
    """Completeness assessment of an EDIABAS job response before trusting telemetry."""

    status: Literal["complete", "data_loss", "optional_ecu_missing", "sensor_absent", "job_failed"]
    trusted: bool
    has_data_loss: bool
    reason: str = ""


_JOB_UNSUPPORTED_TOKENS = (
    "SYS-0010",
    "BIP-0009",
    "JOB NOT FOUND",
    "JOB_NOT_FOUND",
    "UNKNOWN JOB",
    "UNKNOWN_JOB",
    "NO SUCH JOB",
    "ERROR_ECU_SERVICE_NOT_SUPPORTED",
    "ERROR_ECU_SUBFUNCTION_NOT_SUPPORTED",
    "SERVICE_NOT_SUPPORTED",
    "SUBFUNCTION_NOT_SUPPORTED",
    "NOT_SUPPORTED",
    "NOT SUPPORTED",
    "NOT AVAILABLE",
    "UNSUPPORTED",
)


def assess_ediabas_telemetry_completeness(
    res: Any,
    *,
    allow_broadcast_partial: bool = False,
) -> TelemetryReadAssessment:
    """Evaluates EDIABAS job completeness before recording trusted `live_ediabas` telemetry.

    Distinguishes:
      (a) read/data loss (`partial_ecu_errors`, `unread_sets_count > 0`, `unread_fields_count > 0`,
          `binary_truncated`, `result_sets_read_failed`, `data_loss`, `read_incomplete`, `api_ok=false`),
      (b) missing optional ECU in a multi-ECU functional broadcast scan (`allow_broadcast_partial=True`
          with zero unread sets/fields) or single-ECU `IFH-0009` not-fitted response,
      (c) sensor/job genuinely absent (`SYS-0010` / `NOT_SUPPORTED`), vs generic job failure.
    """
    if not isinstance(res, dict):
        return TelemetryReadAssessment("job_failed", trusted=False, has_data_loss=False, reason="non_dict_response")

    unread_sets = int(res.get("unread_sets_count") or 0)
    unread_fields = int(res.get("unread_fields_count") or 0)
    is_broadcast = res.get("is_broadcast")
    broadcast_missing_status_sets = int(res.get("broadcast_missing_job_status_sets") or 0)
    legacy_missing_status_sets = int(res.get("missing_ecu_job_status_sets") or 0)
    # #35: On single-ECU jobs (is_broadcast=False), Set 0 carries JOB_STATUS and data sets 1..N
    # legitimately omit JOB_STATUS. Only broadcast jobs (or legacy payloads without is_broadcast)
    # treat missing_ecu_job_status_sets as per-ECU status loss.
    missing_status_sets = (
        broadcast_missing_status_sets
        if is_broadcast is False
        else max(broadcast_missing_status_sets, legacy_missing_status_sets)
    )
    binary_truncated = bool(res.get("binary_truncated"))
    result_sets_failed = bool(res.get("result_sets_read_failed"))
    data_loss_flag = bool(res.get("data_loss"))
    read_incomplete_flag = bool(res.get("read_incomplete"))
    api_failed = res.get("api_ok") is False
    partial_ecu = bool(res.get("partial_ecu_errors"))
    job_status_str = str(res.get("job_status") or "").strip().upper()
    single_ecu_job_status_missing = (
        is_broadcast is False
        and (
            bool(res.get("missing_job_status"))
            or bool(res.get("job_status_missing"))
            or job_status_str == "MISSING_JOB_STATUS"
        )
    )

    is_pure_broadcast_optional = (
        allow_broadcast_partial
        and partial_ecu
        and not data_loss_flag
        and not read_incomplete_flag
        and not result_sets_failed
        and not binary_truncated
        and not api_failed
        and not single_ecu_job_status_missing
        and unread_sets <= 0
        and unread_fields <= 0
        and missing_status_sets <= 0
    )

    loss_reasons: list[str] = []
    if api_failed:
        loss_reasons.append("api_ok=false")
    if result_sets_failed:
        loss_reasons.append("result_sets_read_failed")
    if unread_sets > 0:
        loss_reasons.append(f"unread_sets_count={unread_sets}")
    if unread_fields > 0:
        loss_reasons.append(f"unread_fields_count={unread_fields}")
    if missing_status_sets > 0:
        loss_reasons.append(f"missing_ecu_job_status_sets={missing_status_sets}")
    if single_ecu_job_status_missing:
        loss_reasons.append("missing_job_status")
    if binary_truncated:
        loss_reasons.append("binary_truncated")
    if data_loss_flag:
        loss_reasons.append("data_loss")
    if read_incomplete_flag:
        loss_reasons.append("read_incomplete")
    if partial_ecu and not is_pure_broadcast_optional:
        loss_reasons.append("partial_ecu_errors")

    if loss_reasons:
        return TelemetryReadAssessment(
            "data_loss",
            trusted=False,
            has_data_loss=True,
            reason=", ".join(loss_reasons),
        )

    if res.get("ok") is not True:
        combined = " ".join(
            str(res.get(k) or "") for k in ("job_status", "error_code", "error_text", "error")
        ).upper()
        if re.search(r"\bIFH-0009\b", combined) or "NO RESPONSE FROM CONTROLUNIT" in combined:
            return TelemetryReadAssessment("optional_ecu_missing", trusted=False, has_data_loss=False, reason="ecu_not_fitted")
        if any(tok in combined for tok in _JOB_UNSUPPORTED_TOKENS):
            return TelemetryReadAssessment("sensor_absent", trusted=False, has_data_loss=False, reason="job_unsupported")
        return TelemetryReadAssessment(
            "job_failed",
            trusted=False,
            has_data_loss=False,
            reason=str(res.get("error_code") or res.get("job_status") or "ok=false"),
        )

    if is_pure_broadcast_optional:
        return TelemetryReadAssessment(
            "optional_ecu_missing",
            trusted=True,
            has_data_loss=False,
            reason="broadcast_optional_ecu_errors",
        )

    return TelemetryReadAssessment("complete", trusted=True, has_data_loss=False, reason="")


def has_ediabas_read_loss(res: Any, *, allow_broadcast_partial: bool = False) -> bool:
    """True when an EDIABAS response indicates partial/corrupted read or data loss."""
    return assess_ediabas_telemetry_completeness(res, allow_broadcast_partial=allow_broadcast_partial).has_data_loss


__all__ = [
    "TelemetryReadAssessment",
    "_JOB_UNSUPPORTED_TOKENS",
    "assess_ediabas_telemetry_completeness",
    "has_ediabas_read_loss",
]

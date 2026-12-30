"""Decides whether an E-Sys TAL run really succeeded, from its printed status instead of its exit code."""

from __future__ import annotations

import re
from typing import Any

TAL_EXECUTING_FLAGS = frozenset({"-talexecution", "-anflash", "-executefv"})
_TAL_OK_STATUSES = frozenset({"finished", "finishedwithwarnings"})
_TAL_STATUS_RE = re.compile(r"Tal execution finished with status:[ \t]*([A-Za-z]*)", re.IGNORECASE)
# C440 in its German and English wording: E-Sys consumed a pending abort and never started the TAL.
_TAL_PREVENTED_RE = re.compile(
    r"TAL execution was prevented with -aborttalexecution|TAL-Ausf\S{1,4}hrung wurde mit dem Befehl -aborttalexecution verhindert",
    re.IGNORECASE,
)


def apply_tal_status(result: dict[str, Any], cmd_flags: list[str], stdout: str) -> dict[str, Any]:
    """Withdraws `ok` from a TAL command whose output does not prove success.

    E-Sys exits with 4 before it looks at the TAL status when the SVT holds default entries, and with 0 when a
    pending abort made it skip the TAL, so codes 0 and 4 alone prove nothing.
    """
    if result.get("ok") is not True or not any(f.lower() in TAL_EXECUTING_FLAGS for f in cmd_flags):
        return result
    statuses = _TAL_STATUS_RE.findall(stdout or "")
    result["tal_execution_statuses"] = statuses
    if _TAL_PREVENTED_RE.search(stdout or "") and not statuses:
        result.update(
            ok=False,
            warning=False,
            execution_outcome="NOT_SENT",
            error_code="ERR_TAL_ABORT_PENDING",
            error=(
                "E-Sys did not start the TAL: a pending -aborttalexecution request was consumed instead (C440). "
                "Nothing was sent to the ECU. Repeat the dry run and execute again if the operation is still wanted."
            ),
        )
        return result
    if statuses and all(s.lower() in _TAL_OK_STATUSES for s in statuses):
        return result
    seen = ", ".join(s or "<empty>" for s in statuses) or "no status line"
    result.update(
        ok=False,
        warning=False,
        execution_state="UNKNOWN",
        execution_outcome="UNKNOWN",
        error_code="ERR_EXECUTION_STATE_UNKNOWN",
        requires_ecu_state_verification=True,
        error=(
            f"E-Sys exited with code {result.get('exit_code')}, but its output does not confirm that the TAL finished "
            f"({seen}). ECU state may be partially updated (execution_state=UNKNOWN): read the SVT again and compare it "
            "with the target SVT before any further vehicle operation."
        ),
    )
    return result

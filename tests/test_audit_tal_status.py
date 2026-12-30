"""E-Sys TAL runs are judged by their printed status, never by the exit code alone."""

from __future__ import annotations

import pytest

from bmw_ai_bridge.clients.esys.tal_status import apply_tal_status

_LINE = "2026-01-01 10:00:00 INFO Tal execution finished with status: {}\n"


def _run(code: int, stdout: str, flag: str = "-talexecution") -> dict:
    return apply_tal_status({"ok": code in (0, 4), "warning": code == 4, "exit_code": code}, [flag], stdout)


@pytest.mark.parametrize("code", [0, 4])
@pytest.mark.parametrize("status", ["Finished", "FinishedWithWarnings"])
def test_confirmed_tal_stays_ok(code: int, status: str) -> None:
    res = _run(code, _LINE.format(status))
    assert res["ok"] is True and "execution_state" not in res


@pytest.mark.parametrize("flag", ["-talexecution", "-anflash", "-executeFv"])
@pytest.mark.parametrize("code", [0, 4])
@pytest.mark.parametrize(
    "stdout",
    [
        "",
        "some unrelated output\n",
        _LINE.format("FinishedWithError"),
        _LINE.format("AbortedByError"),
        _LINE.format("AbortedByUser"),
        _LINE.format("Running"),
        _LINE.format("Executable"),
        _LINE.format("FinishedForHWTransactions"),
        _LINE.format("FinishedForHWTransactionsWithError"),
        _LINE.format(""),
        _LINE.format("Finished") + _LINE.format("FinishedWithError"),
        _LINE.format("FinishedWithError") + _LINE.format("Finished"),
    ],
)
def test_unproven_tal_is_unknown_despite_good_exit_code(flag: str, code: int, stdout: str) -> None:
    res = _run(code, stdout, flag)
    assert res["ok"] is False
    assert res["execution_state"] == "UNKNOWN"
    assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
    assert res["requires_ecu_state_verification"] is True


@pytest.mark.parametrize(
    "line",
    [
        "C440: TAL execution was prevented with -aborttalexecution command",
        "C440: Die TAL-Ausfuehrung wurde mit dem Befehl -aborttalexecution verhindert",
        "C440: Die TAL-Ausf\u00fchrung wurde mit dem Befehl -aborttalexecution verhindert",
    ],
)
def test_pending_abort_means_nothing_was_sent(line: str) -> None:
    res = _run(0, line + "\n")
    assert res["ok"] is False
    assert res["execution_outcome"] == "NOT_SENT"
    assert res["error_code"] == "ERR_TAL_ABORT_PENDING"
    assert "execution_state" not in res


def test_other_commands_and_failures_are_untouched() -> None:
    assert _run(0, "", "-readsvt")["ok"] is True
    failed = {"ok": False, "exit_code": 1, "execution_state": "UNKNOWN"}
    assert apply_tal_status(dict(failed), ["-talexecution"], "") == failed

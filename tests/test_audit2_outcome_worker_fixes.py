"""Built .NET worker: contradictory JOB_STATUS values (D02) and what may confirm a TestAutomation run (D05-D08)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest

from bmw_ai_bridge.orchestrator.post_exec import detect_unresolved_mutating_result
from bmw_ai_bridge.server_helpers.ista_live_helpers import (
    _TA_REPORT_EXTENSIONS,
    _enforce_new_ta_report_artifact,
    _snapshot_result_dir_detailed,
)
from tests.test_audit3_f2c_ediabas_com_status import _EDIABAS_HARNESS_CS
from tests.test_audit_not_sent import _prg
from tests.test_wave3_dotnet_worker import (
    SYNTH_VIN_A,
    _compile_cs,
    _find_csc,
    _require_worker_exe,
    _setup_fake_ista,
    _WorkerSession,
)

ROOT = Path(__file__).resolve().parents[1]

# --- D02: JOB_STATUS answers that contradict each other ---------------------------------------------------------------


def _status_harness() -> str:
    src = _EDIABAS_HARNESS_CS
    for old, new in (
        ("        public bool FailSet1FieldRead;\n", "        public bool FailSet1FieldRead;\n        public string[] Statuses = new string[0];\n"),
        ("sets = 1; // Set 0 + Set 1", "sets = (ushort)(Statuses.Length - 1);"),
        (
            'if (set == 0 && idx == 1) { WriteAsciiZ(buf, "JOB_STATUS"); return 1; }',
            'if (Statuses[set] != "") { WriteAsciiZ(buf, "JOB_STATUS"); return 1; }',
        ),
        ('if (set == 1 && idx == 1) { WriteAsciiZ(buf, "STAT_KLEMME_30_WERT"); return 1; }', 'WriteAsciiZ(buf, "VARIANTE"); return 1;'),
        ("            return 0;\n        }\n\n        public int ApiResultFormat", "        }\n\n        public int ApiResultFormat"),
        ('            if (set == 0)\n            {\n                WriteAsciiZ(buf, "OKAY");', "            if (true)\n            {\n                WriteAsciiZ(buf, Statuses[set]);"),
        (
            'FailSet1FieldRead = GetBool(cfg, "fail_set1_field_read", false),',
            'Statuses = GetStr(cfg, "statuses").Split(\'|\'),',
        ),
    ):
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    return src


@pytest.fixture(scope="module")
def run_statuses(tmp_path_factory: pytest.TempPathFactory) -> Callable[..., dict[str, Any]]:
    worker = _require_worker_exe()
    root = tmp_path_factory.mktemp("d02")
    (root / "Ecu").mkdir()
    (root / "Ecu" / "bdc_g11.prg").write_bytes(_prg("IDENT", "STEUERGERAETE_RESET", "FS_LOESCHEN"))
    (root / "H.cs").write_text(_status_harness(), encoding="utf-8")
    _compile_cs(_find_csc(), root / "H.cs", root / "H.exe", extra_refs=[worker])
    (root / "BmwIstaBridge.exe").write_bytes(worker.read_bytes())

    def run(sgbd: str, job: str, *statuses: str) -> dict[str, Any]:
        cfg = {"bin_dir": str(root), "ecu_dir": str(root / "Ecu"), "run_job": True, "sgbd": sgbd, "job": job, "statuses": "|".join(statuses)}
        (root / "c.json").write_text(json.dumps(cfg), encoding="utf-8")
        proc = subprocess.run([str(root / "H.exe"), str(root / "c.json")], capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return json.loads(proc.stdout)["job"]

    return run


@pytest.mark.parametrize("statuses", [("OKAY", "ERROR_ECU_CONDITIONS_NOT_CORRECT"), ("ERROR_ECU_CONDITIONS_NOT_CORRECT", "OKAY")])
def test_d02_mixed_statuses_of_a_write_are_unknown(run_statuses: Any, statuses: tuple[str, ...]) -> None:
    r = run_statuses("bdc_g11", "STEUERGERAETE_RESET", *statuses)
    assert (r["ok"], r["is_broadcast"], r["execution_outcome"], r["unresolved"]) == (False, False, "UNKNOWN", True)
    assert r["job_statuses"] == list(statuses) and r["partial_ecu_errors"] is True
    assert "ERROR_ECU_CONDITIONS_NOT_CORRECT" in r["error"] and "OKAY" in r["error"]


@pytest.mark.parametrize(
    ("statuses", "outcome"),
    [
        (("ERROR_ECU_CONDITIONS_NOT_CORRECT",), "CONFIRMED_REJECTED"),
        (("", "ERROR_ECU_CONDITIONS_NOT_CORRECT"), "CONFIRMED_REJECTED"),
        (("OKAY",), "CONFIRMED_OK"),
        (("OKAY", ""), "CONFIRMED_OK"),
    ],
)
def test_d02_unanimous_statuses_keep_their_verdict(run_statuses: Any, statuses: tuple[str, ...], outcome: str) -> None:
    r = run_statuses("bdc_g11", "STEUERGERAETE_RESET", *statuses)
    assert r["execution_outcome"] == outcome and "unresolved" not in r


def test_d02_reads_keep_their_tolerance(run_statuses: Any) -> None:
    probe = run_statuses("f01", "IDENT_FUNKTIONAL", "OKAY", "OKAY", "ERROR_ECU_NOT_FITTED")
    assert (probe["ok"], probe["execution_outcome"], probe["broadcast_optional_ecu_errors"]) == (True, "CONFIRMED_OK", True)
    single = run_statuses("bdc_g11", "IDENT", "OKAY", "ERROR_ECU_BUSY_REPEAT_REQUEST")
    assert (single["ok"], single["execution_outcome"]) == (False, "CONFIRMED_REJECTED")


def test_d02_python_applies_the_same_rule() -> None:
    reply = {"ok": False, "job": "STEUERGERAETE_RESET", "sgbd": "bdc_g11", "execution_outcome": "CONFIRMED_REJECTED",
             "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT", "job_statuses": ["OKAY", "ERROR_ECU_CONDITIONS_NOT_CORRECT"]}
    assert detect_unresolved_mutating_result(reply, bus_owner="ediabas") is reply
    assert detect_unresolved_mutating_result({**reply, "job_statuses": ["ERROR_ECU_CONDITIONS_NOT_CORRECT"]}, bus_owner="ediabas") is None
    assert detect_unresolved_mutating_result({**reply, "job": "IDENT"}, bus_owner="ediabas") is None


# --- D05-D08: reports -------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def ta(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[_WorkerSession, Path, Path]]:
    root = tmp_path_factory.mktemp("d05")
    home, release, exports = _setup_fake_ista(root, _find_csc())
    session = _WorkerSession(_require_worker_exe(), home, exports)
    yield session, release, exports
    session.close()


def _parse(ta: Any, files: dict[str, str]) -> dict[str, Any]:
    """Parses report files; the first one is the newest."""
    session, _release, exports = ta
    folder = exports / f"r{time.time_ns()}"
    folder.mkdir()
    for age, (name, text) in enumerate(files.items()):
        (folder / name).write_text(text, encoding="utf-8")
        ts = time.time() - 10 * age
        os.utime(folder / name, (ts, ts))
    return session.call("ista_parse_ta_result", {"result_dir": str(folder)})


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("r.xml", "<TestReport><Metadata><Status>completed</Status></Metadata></TestReport>"),
        ("r.xml", "<TestReport><Info state='completed'/><Export><Success>true</Success></Export></TestReport>"),
        ("r.xml", "<TestReport><GenerateReportAction status='completed'/></TestReport>"),
        ("r.json", '{"ecus": [], "metadata": {"status": "completed"}}'),
        ("r.json", '{"ecus": [], "export": {"status": "completed"}}'),
        ("r.json", '{"ecus": [], "generateReportAction": {"success": true}}'),
        ("r.html", "<h1>VehicleTestResult</h1><p>GenerateReportAction status: completed</p>"),
        ("r.html", "<h1>VehicleTestResult</h1><h2>Metadata</h2><table><tr><td>Status</td><td>completed</td></tr></table>"),
        ("r.html", "<h1>VehicleTestResult</h1><p>Export finished, status: completed</p>"),
    ],
)
def test_d05_the_status_of_metadata_or_export_confirms_nothing(ta: Any, name: str, text: str) -> None:
    r = _parse(ta, {name: text})
    assert (r["positive_completion"], r["execution_confirmed"], r["final_report_file"]) == (False, False, None), r


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("r.xml", "<TestReport><Metadata><Status>completed</Status></Metadata><Status>completed</Status></TestReport>"),
        ("r.xml", "<TestReport><Result><Status>completed</Status></Result><Step status='passed'/></TestReport>"),
        ("r.json", '{"ecus": [], "metadata": {"status": "x"}, "report": {"status": "completed"}}'),
        ("r.html", "<h1>VehicleTestResult Report</h1><h2>Metadata</h2><p>Status: created</p><h2>Result</h2><p>Status: completed</p>"),
    ],
)
def test_d05_the_final_status_of_the_run_still_confirms(ta: Any, name: str, text: str) -> None:
    r = _parse(ta, {name: text})
    assert (r["status"], r["execution_confirmed"]) == ("ok", True), r


@pytest.mark.parametrize(
    ("name", "text"),
    [
        *[("r.xml", f"<TestReport status='completed'>{step}</TestReport>") for step in (
            "<Step status='FAIL'/>", "<TestStep><Status>failure</Status></TestStep>", "<Step><Success value='false'/></Step>",
            "<Step><Success>false</Success></Step>", "<Step><Success>failed</Success></Step>", "<Step success='failed'/>",
        )],
        ("r.json", '{"ecus": [], "status": "completed", "steps": [{"status": "FAIL"}]}'),
        ("r.json", '{"ecus": [], "status": "completed", "steps": [{"success": "failure"}]}'),
        ("r.json", '{"ecus": [], "status": "completed", "steps": [{"result": false}]}'),
        ("r.html", "<h1>VehicleTestResult</h1><p>Status: completed</p><p>Step 2 result: FAIL</p>"),
        ("r.html", "<h1>VehicleTestResult</h1><p>Status: completed</p><p>Step 2 status: not ok</p>"),
    ],
)
def test_d06_a_failed_step_is_heard_in_every_wording(ta: Any, name: str, text: str) -> None:
    r = _parse(ta, {name: text})
    assert (r["status"], r["execution_confirmed"]) == ("error", False), r


def test_d06_good_steps_and_fault_texts_do_not_block(ta: Any) -> None:
    r = _parse(ta, {"r.xml": "<TestReport status='completed'><Step status='passed'><Success value='true'/></Step><Step status='skipped'/>"
                             "<TestStep><Result>12.4 V</Result></TestStep>"
                             "<DTC code='8041B6' text='sensor failure'><Status>failure</Status><Success value='false'/></DTC></TestReport>"})
    assert (r["status"], r["execution_confirmed"]) == ("completed_with_faults", True), r


def test_d06_an_unknown_step_status_is_no_confirmation(ta: Any) -> None:
    r = _parse(ta, {"r.xml": "<TestReport status='completed'><Step status='wobbly'/></TestReport>"})
    assert (r["execution_confirmed"], r["unrecognized_step_statuses"]) == (False, ["wobbly"]), r


GOOD_XML = "<TestReport status='completed'/>"


@pytest.mark.parametrize("newest_first", [True, False])
@pytest.mark.parametrize(
    ("name", "text", "status"),
    [
        ("second.xml", "<Run status='cancelled'/>", "cancelled"),
        ("second.xml", "<Run><Status>incomplete</Status></Run>", "incomplete"),
        ("second.json", '{"run": {"status": "cancelled"}}', "cancelled"),
        ("second.html", "<p>Run status: cancelled</p>", "cancelled"),
        ("second.log", "Status=cancelled\n", "cancelled"),
    ],
)
def test_d07_a_cancelled_second_report_is_not_lost(ta: Any, name: str, text: str, status: str, newest_first: bool) -> None:
    pair = [("good.xml", GOOD_XML), (name, text)]
    r = _parse(ta, dict(pair if newest_first else pair[::-1]))
    assert (r["status"], r["execution_confirmed"]) == (status, False), r


def test_d07_an_unknown_file_without_a_verdict_changes_nothing(ta: Any) -> None:
    r = _parse(ta, {"good.xml": GOOD_XML, "helper.xml": "<Layout><Panel name='a'/></Layout>"})
    assert (r["execution_confirmed"], r["parsed_report_count"]) == (True, 1), r


def _run_ta(ta: Any, new_file: str, text: str, *, mutating: bool, before: dict[str, str] | None = None) -> tuple[dict[str, Any], Path]:
    """Runs the stub TestAutomation.exe through the worker and then through the Python check of the same run."""
    session, release, exports = ta
    folder = exports / f"run{time.time_ns()}"
    folder.mkdir()
    for name, body in (before or {}).items():
        (folder / name).write_text(body, encoding="utf-8")
    actions = [{"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}}] + ([{"Name": "CodingAction"}] if mutating else [])
    cfg = exports / f"{folder.name}.json"
    cfg.write_text(json.dumps({"TestAutomationResult": str(folder), "VehiclesActions": [{"Actions": actions}]}), encoding="utf-8")
    (release / "ta_stub_behavior.json").write_text(
        json.dumps({"write_file": str(folder / new_file), "content": text, "exit_code": 0}), encoding="utf-8"
    )
    snap = _snapshot_result_dir_detailed(folder)
    if mutating:
        r = session.call_mutating_ta(cfg, expected_vin=SYNTH_VIN_A)
    else:
        r = session.call("ista_test_automation", {"config_json_path": str(cfg), "dry_run": False, "timeout_sec": 30})
    return r, _enforce_new_ta_report_artifact(r, folder, snap, is_mutating=mutating)


def test_d07_a_cancelled_report_of_another_run_does_not_count(ta: Any) -> None:
    r, _checked = _run_ta(ta, "good.xml", GOOD_XML, mutating=True, before={"old.xml": "<Run status='cancelled'/>"})
    assert (r["ok"], r["execution_outcome"]) == (True, "CONFIRMED_OK"), r


@pytest.mark.parametrize("log_first", [True, False])
def test_d08_the_report_and_not_the_log_is_the_evidence(ta: Any, log_first: bool) -> None:
    pair = [("run.log", "VehicleTestResult\nStatus=completed\n"), ("report.html", "<h1>VehicleTestResult</h1><p>Status: completed</p>")]
    r = _parse(ta, dict(pair if log_first else pair[::-1]))
    assert r["execution_confirmed"] is True and Path(r["final_report_file"]).name == "report.html", r


@pytest.mark.parametrize(
    "files",
    [
        {"run.log": "VehicleTestResult\nStatus=completed\n"},
        {"run.txt": "VehicleTestResult\nStatus=completed\n", "other.html": "<h1>VehicleTestResult</h1><p>VIN: X</p>"},
        {"report.html": "<h1>VehicleTestResult</h1><p>Status: completed</p>", "run.log": "VehicleTestResult\nStatus=failed\n"},
    ],
)
def test_d08_a_log_may_object_but_never_confirm(ta: Any, files: dict[str, str]) -> None:
    r = _parse(ta, files)
    assert (r["positive_completion"], r["execution_confirmed"]) == (False, False), r
    assert ("completion_only_in_logs" in r) is ("report.html" not in files)


@pytest.mark.parametrize("mutating", [True, False])
def test_d08_worker_and_python_agree(ta: Any, mutating: bool) -> None:
    for name, text, ok in (("run.log", "VehicleTestResult\nStatus=completed\n", False), ("report.xml", GOOD_XML, True)):
        worker, checked = _run_ta(ta, name, text, mutating=mutating)
        expected = "CONFIRMED_OK" if ok else ("UNKNOWN" if mutating else "INCOMPLETE")
        for r in (worker, checked):
            assert (r["ok"], r["execution_confirmed"], r["execution_outcome"]) == (ok, ok, expected), (name, r)


def test_d08_python_withdraws_a_confirmation_it_refuses(tmp_path: Path) -> None:
    snap = _snapshot_result_dir_detailed(tmp_path)
    reply = {"ok": True, "execution_confirmed": True, "execution_outcome": "CONFIRMED_OK", "pre_snapshot_complete": True, "post_snapshot_complete": True}
    refused = _enforce_new_ta_report_artifact(reply, tmp_path, snap)
    assert (refused["ok"], refused["execution_outcome"]) == (False, "INCOMPLETE")


def test_d08_both_sides_name_the_same_report_types() -> None:
    src = (ROOT / "workers/ista-dotnet/Ista/IstaOperationBridge.ReportStatus.cs").read_text(encoding="utf-8")
    block = src[src.index("ConfirmingReportExtensions = "):]
    assert set(re.findall(r'"(\.\w+)"', block[: block.index("};")])) == _TA_REPORT_EXTENSIONS

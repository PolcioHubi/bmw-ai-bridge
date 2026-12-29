"""Offline .NET report parsing contracts, using an isolated worker and a fake ISTA directory."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.test_wave3_dotnet_worker import WORKER_DIR, WORKER_EXE, _WorkerSession


@pytest.fixture
def report_session(tmp_path):
    exe = WORKER_EXE
    if not exe.exists():
        exe = WORKER_DIR / "bin" / "x64" / "Release" / "net48" / "BmwIstaBridge.exe"
    if not exe.exists():
        pytest.skip("Compile the .NET worker to exercise the report parser")
    home = tmp_path / "fake"
    (home / "TesterGUI" / "bin" / "Release").mkdir(parents=True)
    exports = tmp_path / "exports"
    exports.mkdir()
    session = _WorkerSession(exe, home, exports)
    try:
        yield session, exports
    finally:
        session.close()


@pytest.mark.parametrize("xml", [
    "<ECU status='completed'/>",
    "<TestReport status='completed'><ECU status='failed'/></TestReport>",
    "<TestReport status='completed'><ECU><status>failed</status></ECU></TestReport>",
])
def test_ecu_status_never_substitutes_for_complete_run(report_session, xml):
    worker, exports = report_session
    (exports / "report.xml").write_text(xml, encoding="utf-8")
    result = worker.call("ista_parse_ta_result", {"result_dir": str(exports)})
    assert result["positive_completion"] is False, result
    assert result["execution_confirmed"] is False
    if "failed" in xml:
        assert result["status"] == "error", result


@pytest.mark.parametrize("helper_first", [False, True])
def test_auxiliary_json_must_not_steal_final_report_evidence(report_session, helper_first):
    worker, exports = report_session
    files = [("helper", {"ok": True}), ("report", {"ecus": [], "status": "completed"})]
    if not helper_first:
        files.reverse()
    for idx, (name, data) in enumerate(files):
        path = exports / f"{idx:02d}-{name}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
    result = worker.call("ista_parse_ta_result", {"result_dir": str(exports)})
    assert result["positive_completion"] is True, result
    assert result["execution_confirmed"] is True
    assert Path(result["final_report_file"]).name.endswith("-report.json")



def test_offline_java_vin_fdl_svt_and_ncd_contracts(cfg, tmp_path):
    import os
    import shutil
    import subprocess

    javac, java = shutil.which("javac"), shutil.which("java")
    classes = cfg.workers.esys_java_classes
    jars = sorted((cfg.paths.esys_home / "lib").rglob("*.jar"))
    if not javac or not java or not jars or not (classes / "PsdzCafdInspector.class").is_file():
        pytest.skip("Compile the Java worker and configure the local E-Sys classpath for offline probes")
    cp = os.pathsep.join(p.resolve().as_posix() for p in (tmp_path, classes, *jars))
    classpath = tmp_path / "classpath.args"
    classpath.write_text(f'-classpath "{cp}"\n', encoding="utf-8")
    probe = Path(__file__).with_name("OfflineProbe.java")
    subprocess.run(
        [javac, "--release", "11", "-proc:none", "-encoding", "UTF-8", f"@{classpath}", "-d", str(tmp_path), str(probe)],
        check=True, timeout=60, cwd=tmp_path,
    )
    subprocess.run([java, "-ea", f"@{classpath}", "OfflineProbe"], check=True, timeout=60, cwd=tmp_path)


"""A gateway unlock or Service 0x29 login with an unknown outcome must block the bus; a proven refusal must not."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.test_wave1_idr_backup import IP_A, VIN_A, _make_idr_env


def test_java_reports_only_proven_refusals_as_not_sent(cfg, tmp_path):
    javac, java = shutil.which("javac"), shutil.which("java")
    classes = cfg.workers.esys_java_classes
    jars = sorted((cfg.paths.esys_home / "lib").rglob("*.jar"))
    if not javac or not java or not jars or not (classes / "PsdzSecurityService.class").is_file():
        pytest.skip("Compile the Java worker and configure the local E-Sys classpath")
    cp = os.pathsep.join(p.resolve().as_posix() for p in (tmp_path, classes, *jars))
    args = tmp_path / "classpath.args"
    args.write_text(f'-classpath "{cp}"\n', encoding="utf-8")
    probe = Path(__file__).with_name("SecurityStepProbe.java")
    subprocess.run(
        [javac, "--release", "11", "-proc:none", "-encoding", "UTF-8", f"@{args}", "-d", str(tmp_path), str(probe)],
        check=True, timeout=60, cwd=tmp_path,
    )
    subprocess.run([java, "-ea", f"@{args}", "SecurityStepProbe"], check=True, timeout=60, cwd=tmp_path)


def _reply(**extra: Any) -> dict[str, Any]:
    return {"ok": False, "auth_ok": True, "unlock_ok": False, "error": "Secure diagnostics authentication/unlock failed: x",
            "errors": {"secure_diagnostics_unlock": "x"}, "connection_close_ok": True, "connection_close_state": "closed", **extra}


@pytest.mark.parametrize(("reply", "latched"), [
    (_reply(unresolved=True, execution_state="UNKNOWN", error_code="ERR_EXECUTION_STATE_UNKNOWN", unresolved_step="unlock_gateway"), True),
    (_reply(), False),
])
def test_unlock_outcome_decides_about_the_bus(cfg, tmp_path, monkeypatch, reply, latched):
    orch, tools, files = _make_idr_env(cfg, tmp_path, monkeypatch, tal_xml_body="<tal/>")
    calls: list[str] = []

    def fake_java(cmd: str, _params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        calls.append(cmd)
        return dict(reply)

    monkeypatch.setattr(orch.esys_java, "_call_unlocked", fake_java)
    args = dict(
        action="lifecycle", operation="unlock_gateway", vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A",
        vehicle_info="S15A", fa_xml_path=str(files["fa"]), voltage_v=13.8, rpm=0.0, confirm_vehicle_stationary_pn_brake=True,
    )
    plan = json.loads(tools["esys_secure_diagnostics"].fn(**args, dry_run=True))
    assert plan.get("plan_hash"), plan
    res = json.loads(tools["esys_secure_diagnostics"].fn(**args, dry_run=False, confirm_plan_hash=plan["plan_hash"]))
    assert "live_secure_diagnostics" in calls, res
    assert res["ok"] is False
    latch = orch.arbiter.get_unresolved_operation() or {}
    assert bool(latch.get("active")) is latched, res

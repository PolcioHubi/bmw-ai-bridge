"""Offline regression tests for Wave 3D .NET 4.8 worker audit remediations (B10, C08-C13).

Exercises the compiled ``BmwIstaBridge.exe`` directly (both via live NDJSON stdio IPC against a
synthetic local ``TestAutomation.exe`` stub and via a minimal .NET 4.8 reflection harness against
``EdiabasBridge`` / ``Program``) without any vehicle, network, or real ISTA installation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from tests._helpers import with_protocol_version

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_DIR = REPO_ROOT / "workers" / "ista-dotnet"
WORKER_EXE = WORKER_DIR / "bin" / "Release" / "net48" / "BmwIstaBridge.exe"
CSC_CANDIDATES = (
    Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
    Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe"),
)
MAX_CONFIG_BYTES = 16 * 1024 * 1024
SYNTH_VIN_A = "WBXHT3C30G5E00001"
SYNTH_VIN_B = "WBA5R1C07LFH12345"


def _find_csc() -> Path:
    for cand in CSC_CANDIDATES:
        if cand.is_file():
            return cand
    pytest.skip("Microsoft .NET 4.x csc.exe not found on this machine")


def _require_worker_exe() -> Path:
    if not WORKER_EXE.is_file():
        pytest.skip(f"Compiled BmwIstaBridge.exe not found at {WORKER_EXE}")
    return WORKER_EXE


def _compile_cs(csc: Path, src_path: Path, out_exe: Path, extra_refs: list[Path] | None = None) -> None:
    cmd = [
        str(csc),
        "/nologo",
        "/target:exe",
        "/platform:x64",
        f"/out:{out_exe}",
        "/r:System.dll",
        "/r:System.Core.dll",
        "/r:System.Web.Extensions.dll",
    ]
    for ref in extra_refs or []:
        cmd.append(f"/r:{ref}")
    cmd.append(str(src_path))
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=30)
    assert proc.returncode == 0, f"csc.exe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


_TA_STUB_CS = r"""
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

internal static class StubTa
{
    private static int Main(string[] args)
    {
        string exeDir = AppDomain.CurrentDomain.BaseDirectory;
        string behaviorPath = Path.Combine(exeDir, "ta_stub_behavior.json");
        string markerPath = Path.Combine(exeDir, "ta_stub_launched.txt");
        File.WriteAllText(markerPath, string.Join(" ", args ?? new string[0]), Encoding.UTF8);

        if (!File.Exists(behaviorPath))
            return 0;

        var ser = new JavaScriptSerializer();
        var cfg = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(behaviorPath, Encoding.UTF8));
        if (cfg == null) return 0;

        string targetFile = cfg.ContainsKey("write_file") && cfg["write_file"] != null ? cfg["write_file"].ToString() : "";
        string content = cfg.ContainsKey("content") && cfg["content"] != null ? cfg["content"].ToString() : "";
        int backdateSec = 0;
        if (cfg.ContainsKey("backdate_seconds") && cfg["backdate_seconds"] != null)
            int.TryParse(cfg["backdate_seconds"].ToString(), out backdateSec);
        int extraLargeMb = 0;
        if (cfg.ContainsKey("extra_oversized_mb") && cfg["extra_oversized_mb"] != null)
            int.TryParse(cfg["extra_oversized_mb"].ToString(), out extraLargeMb);
        string extraOversizedFile = cfg.ContainsKey("extra_oversized_file") && cfg["extra_oversized_file"] != null
            ? cfg["extra_oversized_file"].ToString()
            : "";

        if (!string.IsNullOrEmpty(targetFile))
        {
            string dir = Path.GetDirectoryName(targetFile);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(targetFile, content, Encoding.UTF8);
            if (backdateSec != 0)
                File.SetLastWriteTimeUtc(targetFile, DateTime.UtcNow.AddSeconds(-backdateSec));
        }

        if (!string.IsNullOrEmpty(extraOversizedFile) && extraLargeMb > 0)
        {
            string dir = Path.GetDirectoryName(extraOversizedFile);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            using (var fs = new FileStream(extraOversizedFile, FileMode.Create, FileAccess.Write))
            {
                byte[] header = Encoding.UTF8.GetBytes("VehicleTestResult\nStatus=failed\n");
                fs.Write(header, 0, header.Length);
                fs.SetLength((long)extraLargeMb * 1024L * 1024L + 1024L);
            }
        }

        int exitCode = 0;
        if (cfg.ContainsKey("exit_code") && cfg["exit_code"] != null)
            int.TryParse(cfg["exit_code"].ToString(), out exitCode);
        return exitCode;
    }
}
"""


class _WorkerSession:
    """Minimal NDJSON stdio harness for BmwIstaBridge.exe with HMAC write-auth signing."""

    def __init__(self, worker_exe: Path, ista_home: Path, exports_dir: Path, token: str = "wave3d-test-secret") -> None:
        self.token = token
        env = os.environ.copy()
        env["BMW_BRIDGE_WORKER_TOKEN"] = token
        self.proc = subprocess.Popen(
            [
                str(worker_exe),
                "--ista-home",
                str(ista_home),
                "--exports-dir",
                str(exports_dir),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        assert self.proc.stdout is not None
        ready_line = self.proc.stdout.readline()
        assert ready_line, "BmwIstaBridge.exe failed to emit ready event"
        ready = json.loads(ready_line)
        assert ready.get("event") == "ready", ready

    def call(self, cmd: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        req_id = uuid.uuid4().hex[:12]
        assert self.proc.stdin is not None and self.proc.stdout is not None
        request = with_protocol_version("ista-dotnet", {"id": req_id, "cmd": cmd, "params": params or {}})
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        assert line, f"BmwIstaBridge.exe closed stdout before answering {cmd}"
        msg = json.loads(line)
        assert msg.get("id") == req_id, msg
        return msg

    def call_mutating_ta(
        self,
        cfg_path: Path,
        *,
        expected_vin: str | None = None,
        timeout_sec: int = 30,
    ) -> dict[str, Any]:
        req_id = uuid.uuid4().hex[:12]
        plan_hash = hashlib.sha256(f"plan-{req_id}".encode("utf-8")).hexdigest()[:32]
        cfg_sha = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
        scope = f"ista_test_automation|{cfg_sha}|1"
        sig = hmac.new(
            self.token.encode("utf-8"),
            f"{req_id}|{scope}|{plan_hash}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        params: dict[str, Any] = {
            "config_json_path": str(cfg_path),
            "dry_run": False,
            "timeout_sec": timeout_sec,
            "allow_mutating_ta": True,
            "_worker_auth_sig": sig,
            "_worker_plan_hash": plan_hash,
            "_expected_config_sha256": cfg_sha,
        }
        if expected_vin is not None:
            params["expected_vin"] = expected_vin
        assert self.proc.stdin is not None and self.proc.stdout is not None
        request = with_protocol_version("ista-dotnet", {"id": req_id, "cmd": "ista_test_automation", "params": params})
        self.proc.stdin.write(json.dumps(request) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        assert line, "BmwIstaBridge.exe closed stdout before answering ista_test_automation"
        msg = json.loads(line)
        assert msg.get("id") == req_id, msg
        return msg

    def close(self) -> None:
        try:
            self.call("shutdown")
        except Exception:
            pass
        try:
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()
            self.proc.wait(timeout=5)


def _setup_fake_ista(tmp_path: Path, csc: Path) -> tuple[Path, Path, Path]:
    ista_home = tmp_path / "fake_ista"
    release_dir = ista_home / "TesterGUI" / "bin" / "Release"
    release_dir.mkdir(parents=True, exist_ok=True)
    exports_dir = tmp_path / "exports"
    exports_dir.mkdir(parents=True, exist_ok=True)
    stub_src = tmp_path / "StubTa.cs"
    stub_src.write_text(_TA_STUB_CS, encoding="utf-8")
    _compile_cs(csc, stub_src, release_dir / "TestAutomation.exe")
    return ista_home, release_dir, exports_dir


# =============================================================================
# B10: Post-start EDIABAS result loss emits explicit UNKNOWN & never calls __apiEnd on APIBUSY
# =============================================================================

_B10_HARNESS_CS = r"""
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Web.Script.Serialization;
using BmwIstaBridge;

internal static class B10Harness
{
    private static void SetField(object target, string name, object value)
    {
        var f = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
        if (f == null) throw new InvalidOperationException("Missing field: " + name);
        f.SetValue(target, value);
    }

    private static Delegate MakeDelegate(Type targetType, string fieldName, MethodInfo mi)
    {
        var f = targetType.GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic);
        if (f == null) throw new InvalidOperationException("Missing delegate field: " + fieldName);
        return Delegate.CreateDelegate(f.FieldType, mi);
    }

    private static int _apiEndCalls = 0;
    private static int _apiJobCalls = 0;
    private static int _stateMode = 0; // 0=throw busy, 1=idle then throw on resultSets, 2=throw busy on RO
    private static bool _busyAfterThrow = true;

    private static void FakeApiJob(uint handle, string sgbd, string job, string args, string filter)
    {
        _apiJobCalls++;
    }

    private static int FakeApiState(uint handle)
    {
        if (_stateMode == 0 || _stateMode == 2)
        {
            if (_busyAfterThrow)
            {
                _busyAfterThrow = false;
                throw new InvalidOperationException("Simulated native monitoring failure while APIBUSY");
            }
            return 0; // APIBUSY!
        }
        return 1; // APIREADY
    }

    private static int FakeApiErrorCode(uint handle)
    {
        return 0;
    }

    private static void FakeApiErrorText(uint handle, byte[] buf, int bufsize)
    {
    }

    private static int FakeApiResultSets(uint handle, out ushort sets)
    {
        sets = 0;
        if (_stateMode == 1)
            throw new InvalidOperationException("Simulated post-dispatch result extraction loss");
        return 1;
    }

    private static void FakeApiEnd(uint handle)
    {
        _apiEndCalls++;
    }

    private static EdiabasBridge CreateSeededBridge()
    {
        var b = new EdiabasBridge(@"C:\nonexistent\bin", @"C:\nonexistent\ecu");
        var t = typeof(EdiabasBridge);
        SetField(b, "_initialized", true);
        SetField(b, "_handle", (uint)42);
        SetField(b, "_activeInterface", "ENET");
        SetField(b, "_activeRemoteHost", "169.254.1.10");
        SetField(b, "_activeExplicitPort", 6801);
        SetField(b, "_apiJob", MakeDelegate(t, "_apiJob", typeof(B10Harness).GetMethod("FakeApiJob", BindingFlags.Static | BindingFlags.NonPublic)));
        SetField(b, "_apiState", MakeDelegate(t, "_apiState", typeof(B10Harness).GetMethod("FakeApiState", BindingFlags.Static | BindingFlags.NonPublic)));
        SetField(b, "_apiEnd", MakeDelegate(t, "_apiEnd", typeof(B10Harness).GetMethod("FakeApiEnd", BindingFlags.Static | BindingFlags.NonPublic)));
        SetField(b, "_apiErrorCode", MakeDelegate(t, "_apiErrorCode", typeof(B10Harness).GetMethod("FakeApiErrorCode", BindingFlags.Static | BindingFlags.NonPublic)));
        SetField(b, "_apiErrorText", MakeDelegate(t, "_apiErrorText", typeof(B10Harness).GetMethod("FakeApiErrorText", BindingFlags.Static | BindingFlags.NonPublic)));
        SetField(b, "_apiResultSets", MakeDelegate(t, "_apiResultSets", typeof(B10Harness).GetMethod("FakeApiResultSets", BindingFlags.Static | BindingFlags.NonPublic)));
        return b;
    }

    private static int Main()
    {
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);
        var results = new Dictionary<string, object>();

        // 1. Pre-start rejections remain resolved ok=false (not UNKNOWN, no apiJob dispatch)
        {
            _apiJobCalls = 0;
            _apiEndCalls = 0;
            var b = CreateSeededBridge();
            var badSgbd = b.RunJob("../evil", "FS_LOESCHEN", "", "", "ENET", "169.254.1.10", 5000);
            var nulArgs = b.RunJob("bdc_body", "FS_LOESCHEN", "a\0b", "", "ENET", "169.254.1.10", 5000);
            var bigArgs = b.RunJob("bdc_body", "FS_LOESCHEN", new string('A', 1024), "", "ENET", "169.254.1.10", 5000);
            results["prestart_bad_sgbd_ok"] = badSgbd["ok"];
            results["prestart_bad_sgbd_unknown"] = badSgbd.ContainsKey("execution_state");
            results["prestart_nul_ok"] = nulArgs["ok"];
            results["prestart_nul_unknown"] = nulArgs.ContainsKey("execution_state");
            results["prestart_big_ok"] = bigArgs["ok"];
            results["prestart_big_unknown"] = bigArgs.ContainsKey("execution_state");
            results["prestart_job_calls"] = _apiJobCalls;
        }

        // 2. Monitoring exception while mutating handle is APIBUSY -> UnresolvedEdiabasOperationException, NEVER calls __apiEnd!
        {
            _apiJobCalls = 0;
            _apiEndCalls = 0;
            _stateMode = 0;
            _busyAfterThrow = true;
            var b = CreateSeededBridge();
            string caughtType = "";
            bool caughtBusy = false;
            bool caughtMutating = false;
            string caughtOp = "";
            int caughtPid = 0;
            try
            {
                b.RunJob("bdc_body", "FS_LOESCHEN", "", "", "ENET", "169.254.1.10", 5000);
            }
            catch (UnresolvedEdiabasOperationException uex)
            {
                caughtType = uex.GetType().Name;
                caughtBusy = uex.HandleDetachedBusy;
                caughtMutating = uex.IsMutating;
                caughtOp = uex.Operation;
                caughtPid = uex.Pid;
            }
            var endRes = b.EndSession();
            b.Dispose();
            results["mut_busy_exc_type"] = caughtType;
            results["mut_busy_detached"] = caughtBusy;
            results["mut_busy_is_mutating"] = caughtMutating;
            results["mut_busy_op"] = caughtOp;
            results["mut_busy_pid_gt0"] = caughtPid > 0;
            results["mut_busy_has_detached_prop"] = b.HasDetachedBusyHandle;
            results["mut_busy_api_end_calls"] = _apiEndCalls;
            results["mut_busy_end_state"] = endRes.ContainsKey("execution_state") ? endRes["execution_state"] : "";
            results["mut_busy_end_unresolved"] = endRes.ContainsKey("unresolved") ? endRes["unresolved"] : false;
        }

        // 3. Post-dispatch exception during result extraction on mutating job (handle finished idle) -> UnresolvedEdiabasOperationException!
        {
            _apiJobCalls = 0;
            _apiEndCalls = 0;
            _stateMode = 1;
            var b = CreateSeededBridge();
            string caughtType = "";
            bool caughtBusy = true;
            bool caughtMutating = false;
            try
            {
                b.RunJob("bdc_body", "FS_LOESCHEN", "", "", "ENET", "169.254.1.10", 5000);
            }
            catch (UnresolvedEdiabasOperationException uex)
            {
                caughtType = uex.GetType().Name;
                caughtBusy = uex.HandleDetachedBusy;
                caughtMutating = uex.IsMutating;
            }
            results["mut_post_result_exc_type"] = caughtType;
            results["mut_post_result_busy"] = caughtBusy;
            results["mut_post_result_is_mutating"] = caughtMutating;
        }

        // 4. Monitoring exception while read-only handle stays APIBUSY -> detaches without __apiEnd & throws UnresolvedEdiabasOperationException
        {
            _apiJobCalls = 0;
            _apiEndCalls = 0;
            _stateMode = 2;
            _busyAfterThrow = true;
            var b = CreateSeededBridge();
            string caughtType = "";
            bool caughtBusy = false;
            try
            {
                b.RunJob("bdc_body", "IDENT", "", "", "ENET", "169.254.1.10", 5000);
            }
            catch (UnresolvedEdiabasOperationException uex)
            {
                caughtType = uex.GetType().Name;
                caughtBusy = uex.HandleDetachedBusy;
            }
            b.Dispose();
            results["ro_busy_exc_type"] = caughtType;
            results["ro_busy_detached"] = caughtBusy;
            results["ro_busy_api_end_calls"] = _apiEndCalls;
        }

        // 5. Program.TrySerializeAndWriteResponse on JSON serialization failure after mutating vs read-only execution
        {
            var progType = typeof(EdiabasBridge).Assembly.GetType("BmwIstaBridge.Program", true);
            var tryWrite = progType.GetMethod("TrySerializeAndWriteResponse", BindingFlags.Static | BindingFlags.NonPublic);
            var ser = new JavaScriptSerializer();

            var cyclic = new Dictionary<string, object>();
            cyclic["self"] = cyclic;

            var swMut = new StringWriter();
            bool mutOk = (bool)tryWrite.Invoke(null, new object[] { swMut, ser, cyclic, "req-mut-1", "ediabas_job:bdc_body.FS_LOESCHEN", true, false, false });
            results["ser_mut_write_ok"] = mutOk;
            results["ser_mut_json"] = swMut.ToString().Trim();

            var swRo = new StringWriter();
            bool roOk = (bool)tryWrite.Invoke(null, new object[] { swRo, ser, cyclic, "req-ro-1", "ediabas_job:bdc_body.IDENT", false, false, false });
            results["ser_ro_write_ok"] = roOk;
            results["ser_ro_json"] = swRo.ToString().Trim();
        }

        Console.WriteLine(new JavaScriptSerializer().Serialize(results));
        return 0;
    }
}
"""


def test_b10_ediabas_post_start_result_loss_emits_unknown_and_never_calls_api_end(tmp_path: Path) -> None:
    worker_exe = _require_worker_exe()
    csc = _find_csc()

    harness_src = tmp_path / "B10Harness.cs"
    harness_exe = tmp_path / "B10Harness.exe"
    harness_src.write_text(_B10_HARNESS_CS, encoding="utf-8")
    _compile_cs(csc, harness_src, harness_exe, extra_refs=[worker_exe])

    # Copy BmwIstaBridge.exe alongside harness so .NET assembly probing resolves it immediately
    (tmp_path / "BmwIstaBridge.exe").write_bytes(worker_exe.read_bytes())

    proc = subprocess.run([str(harness_exe)], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert proc.returncode == 0, f"B10Harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    data = json.loads(proc.stdout.strip())

    # 1. Pre-start rejections remain resolved ok=false (never UNKNOWN)
    assert data["prestart_bad_sgbd_ok"] is False and data["prestart_bad_sgbd_unknown"] is False
    assert data["prestart_nul_ok"] is False and data["prestart_nul_unknown"] is False
    assert data["prestart_big_ok"] is False and data["prestart_big_unknown"] is False
    assert data["prestart_job_calls"] == 0

    # 2. Mutating job monitoring exception with APIBUSY handle -> UnresolvedEdiabasOperationException, __apiEnd NEVER called!
    assert data["mut_busy_exc_type"] == "UnresolvedEdiabasOperationException"
    assert data["mut_busy_detached"] is True
    assert data["mut_busy_is_mutating"] is True
    assert data["mut_busy_op"] == "ediabas_job:bdc_body.FS_LOESCHEN"
    assert data["mut_busy_pid_gt0"] is True
    assert data["mut_busy_has_detached_prop"] is True
    assert data["mut_busy_api_end_calls"] == 0
    assert data["mut_busy_end_state"] == "UNKNOWN"
    assert data["mut_busy_end_unresolved"] is True

    # 3. Post-dispatch result extraction exception on mutating job -> UnresolvedEdiabasOperationException!
    assert data["mut_post_result_exc_type"] == "UnresolvedEdiabasOperationException"
    assert data["mut_post_result_busy"] is False
    assert data["mut_post_result_is_mutating"] is True

    # 4. Read-only monitoring exception with APIBUSY handle -> detached without __apiEnd & throws UnresolvedEdiabasOperationException
    assert data["ro_busy_exc_type"] == "UnresolvedEdiabasOperationException"
    assert data["ro_busy_detached"] is True
    assert data["ro_busy_api_end_calls"] == 0

    # 5. Serialization failure after mutating execution emits minimal guaranteed-valid UNKNOWN JSON
    assert data["ser_mut_write_ok"] is True
    mut_payload = json.loads(data["ser_mut_json"])
    assert mut_payload["id"] == "req-mut-1"
    assert mut_payload["ok"] is False
    assert mut_payload["execution_state"] == "UNKNOWN"
    assert mut_payload["unresolved"] is True
    assert mut_payload["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
    assert isinstance(mut_payload["pid"], int) and mut_payload["pid"] > 0
    assert mut_payload["operation"] == "ediabas_job:bdc_body.FS_LOESCHEN"
    assert "serialization failed" in mut_payload["error"].lower()

    # 6. Serialization failure on non-mutating non-busy command remains resolved ok=false
    assert data["ser_ro_write_ok"] is True
    ro_payload = json.loads(data["ser_ro_json"])
    assert ro_payload["id"] == "req-ro-1"
    assert ro_payload["ok"] is False
    assert "execution_state" not in ro_payload
    assert "unresolved" not in ro_payload


# =============================================================================
# C08 & C09: Mutating TA pre-flight requires explicit 17-char matching VIN & non-empty TestAutomationResult
# =============================================================================


def test_c08_c09_mutating_ta_preflight_blocks_before_launch(tmp_path: Path) -> None:
    worker_exe = _require_worker_exe()
    csc = _find_csc()
    ista_home, release_dir, exports_dir = _setup_fake_ista(tmp_path, csc)
    marker = release_dir / "ta_stub_launched.txt"

    res_dir = exports_dir / "ta_res_c08_c09"
    res_dir.mkdir(parents=True, exist_ok=True)
    behavior_path = release_dir / "ta_stub_behavior.json"
    behavior_path.write_text(
        json.dumps({
            "write_file": str(res_dir / "report.html"),
            "content": "VehicleTestResult\nStatus=completed\n",
            "exit_code": 0,
        }),
        encoding="utf-8",
    )

    def _write_cfg(name: str, payload: dict[str, Any]) -> Path:
        p = exports_dir / name
        p.write_text(json.dumps(payload), encoding="utf-8")
        return p

    session = _WorkerSession(worker_exe, ista_home, exports_dir)
    try:
        # C09: missing TestAutomationResult
        cfg_no_res = _write_cfg(
            "c09_missing_res.json",
            {
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                        {"Name": "CodingAction"},
                    ]
                }],
            },
        )
        r = session.call_mutating_ta(cfg_no_res, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists(), "TestAutomation.exe must NOT launch without TestAutomationResult"

        # C09: empty TestAutomationResult
        cfg_empty_res = _write_cfg(
            "c09_empty_res.json",
            {
                "TestAutomationResult": "   ",
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                        {"Name": "CodingAction"},
                    ]
                }],
            },
        )
        r = session.call_mutating_ta(cfg_empty_res, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08: missing VIN
        cfg_no_vin = _write_cfg(
            "c08_no_vin.json",
            {
                "TestAutomationResult": str(res_dir),
                "VehiclesActions": [{"Actions": [{"Name": "CodingAction"}]}],
            },
        )
        r = session.call_mutating_ta(cfg_no_vin, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08: 7-char suffix VIN rejected
        cfg_vin7 = _write_cfg(
            "c08_vin7.json",
            {
                "TestAutomationResult": str(res_dir),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A[-7:]}},
                        {"Name": "CodingAction"},
                    ]
                }],
            },
        )
        r = session.call_mutating_ta(cfg_vin7, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08: wildcard VIN rejected
        cfg_wild = _write_cfg(
            "c08_wild.json",
            {
                "TestAutomationResult": str(res_dir),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": "AUTODETECT"}},
                        {"Name": "CodingAction"},
                    ]
                }],
            },
        )
        r = session.call_mutating_ta(cfg_wild, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08: conflicting VINs across actions rejected
        cfg_conflict = _write_cfg(
            "c08_conflict.json",
            {
                "TestAutomationResult": str(res_dir),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                        {"Name": "CodingAction", "Parameters": {"Vin": SYNTH_VIN_B}},
                    ]
                }],
            },
        )
        r = session.call_mutating_ta(cfg_conflict, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08: valid 17-char config VIN mismatching authorized expected_vin rejected
        cfg_valid_a = _write_cfg(
            "c08_valid_a.json",
            {
                "TestAutomationResult": str(res_dir),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                        {"Name": "CodingAction"},
                    ]
                }],
            },
        )
        r = session.call_mutating_ta(cfg_valid_a, expected_vin=SYNTH_VIN_B)
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08: 7-char expected_vin rejected
        r = session.call_mutating_ta(cfg_valid_a, expected_vin=SYNTH_VIN_A[-7:])
        assert r["ok"] is False and r.get("error_code") == "ERR_SAFETY_BLOCKED", r
        assert not marker.exists()

        # C08 + C09: full 17-char matching VIN + non-empty TestAutomationResult succeeds and launches stub
        r = session.call_mutating_ta(cfg_valid_a, expected_vin=SYNTH_VIN_A)
        assert r["ok"] is True, r
        assert r.get("execution_confirmed") is True, r
        assert marker.exists(), "TestAutomation.exe stub should have launched for valid config"
    finally:
        session.close()


# =============================================================================
# C10: Strict post-start report freshness (pre-launch snapshot; no -2s fudge window)
# =============================================================================


def test_c10_strict_post_start_report_freshness_snapshot(tmp_path: Path) -> None:
    worker_exe = _require_worker_exe()
    csc = _find_csc()
    ista_home, release_dir, exports_dir = _setup_fake_ista(tmp_path, csc)
    behavior_path = release_dir / "ta_stub_behavior.json"

    res_dir = exports_dir / "ta_res_c10"
    res_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = exports_dir / "c10_mut.json"
    cfg_path.write_text(
        json.dumps({
            "TestAutomationResult": str(res_dir),
            "VehiclesActions": [{
                "Actions": [
                    {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                    {"Name": "CodingAction"},
                ]
            }],
        }),
        encoding="utf-8",
    )

    # Pre-existing valid report written 1 second BEFORE launch (would have fooled old startUtc.AddSeconds(-2)!)
    stale_report = res_dir / "prior_attempt.html"
    stale_report.write_text("VehicleTestResult\nStatus=completed\n", encoding="utf-8")
    stale_ts = time.time() - 1.0
    os.utime(stale_report, (stale_ts, stale_ts))

    session = _WorkerSession(worker_exe, ista_home, exports_dir)
    try:
        # 1. Stub exits 0 WITHOUT writing any new file -> stale 1s-old report MUST be ignored -> ok=False, status=empty!
        behavior_path.write_text(json.dumps({"exit_code": 0}), encoding="utf-8")
        r_stale = session.call_mutating_ta(cfg_path, expected_vin=SYNTH_VIN_A)
        assert r_stale["ok"] is False, r_stale
        assert r_stale.get("execution_confirmed") is False, r_stale
        assert (r_stale.get("parsed_results") or {}).get("status") == "empty", r_stale

        # 2. Stub creates a NEW report file whose mtime is backdated 1s (simulating coarse FS clock granularity) -> ACCEPTED!
        new_report = res_dir / "new_attempt.html"
        behavior_path.write_text(
            json.dumps({
                "write_file": str(new_report),
                "content": "VehicleTestResult\nStatus=completed\n",
                "backdate_seconds": 1,
                "exit_code": 0,
            }),
            encoding="utf-8",
        )
        r_new = session.call_mutating_ta(cfg_path, expected_vin=SYNTH_VIN_A)
        assert r_new["ok"] is True, r_new
        assert r_new.get("execution_confirmed") is True, r_new
        assert (r_new.get("parsed_results") or {}).get("status") == "ok", r_new

        # 3. Stub overwrites an existing pre-launch report with updated content -> ACCEPTED!
        behavior_path.write_text(
            json.dumps({
                "write_file": str(stale_report),
                "content": "VehicleTestResult\nStatus=completed\nVIN: WBXHT3C30G5E00001\n",
                "exit_code": 0,
            }),
            encoding="utf-8",
        )
        r_mod = session.call_mutating_ta(cfg_path, expected_vin=SYNTH_VIN_A)
        assert r_mod["ok"] is True, r_mod
        assert r_mod.get("execution_confirmed") is True, r_mod
    finally:
        session.close()


# =============================================================================
# C11: Unified explicit status detection across TXT, HTML, XML, JSON + positive completion for mutating TA
# =============================================================================


def _render_report(fmt: str, status_val: str, *, include_dtc_prose: bool = False) -> tuple[str, str]:
    dtc_prose = "Sensor timeout failed circuit aborted while running; status: failed"
    if fmt == "txt":
        lines = ["VehicleTestResult", f"Status={status_val}"]
        if include_dtc_prose:
            lines.append(f"DTC: 8041B6 - {dtc_prose}")
        return "report.txt", "\n".join(lines) + "\n"
    if fmt == "html":
        dtc_row = f"<tr><td>DTC</td><td>8041B6</td><td>{dtc_prose}</td></tr>" if include_dtc_prose else ""
        return (
            "report.html",
            f"<html><body><h1>VehicleTestResult</h1><table><tr><td>Status</td><td>{status_val}</td></tr>{dtc_row}</table></body></html>",
        )
    if fmt == "xml":
        dtc_el = (
            f'<DTC code="8041B6" text="{dtc_prose}"><Status>failed</Status></DTC>'
            if include_dtc_prose
            else ""
        )
        return "report.xml", f'<VehicleTestResult status="{status_val}">{dtc_el}</VehicleTestResult>'
    if fmt == "json":
        obj: dict[str, Any] = {"vehicletest": {"status": status_val}}
        if include_dtc_prose:
            obj["dtcs"] = [{"code": "8041B6", "text": dtc_prose, "status": "failed"}]
        return "report.json", json.dumps(obj)
    raise ValueError(fmt)


def test_c11_unified_status_detection_across_txt_html_xml_json_and_mutating_proof(tmp_path: Path) -> None:
    worker_exe = _require_worker_exe()
    csc = _find_csc()
    ista_home, release_dir, exports_dir = _setup_fake_ista(tmp_path, csc)
    behavior_path = release_dir / "ta_stub_behavior.json"

    session = _WorkerSession(worker_exe, ista_home, exports_dir)
    try:
        # 1. Same status matrix across TXT, HTML, XML, JSON
        for fmt in ("txt", "html", "xml", "json"):
            for status_val, exp_status, exp_pos in (
                ("completed", "ok", True),
                ("failed", "error", False),
                ("aborted", "error", False),
                ("timeout", "error", False),
                ("running", "incomplete", False),
            ):
                d = exports_dir / f"c11_{fmt}_{status_val}"
                d.mkdir(parents=True, exist_ok=True)
                fname, body = _render_report(fmt, status_val)
                (d / fname).write_text(body, encoding="utf-8")
                exp_pos = exp_pos and fmt != "txt"  # D08: Python accepts no .txt/.log as proof, so the worker must not either
                r = session.call("ista_parse_ta_result", {"result_dir": str(d)})
                assert r.get("status") == exp_status, (fmt, status_val, r)
                assert r.get("positive_completion") is exp_pos, (fmt, status_val, r)
                assert r.get("execution_confirmed") is exp_pos, (fmt, status_val, r)

            # DTC prose containing "timeout", "failed", "aborted", "running", "status: failed" MUST NOT false-trigger error!
            d_dtc = exports_dir / f"c11_{fmt}_dtc_prose"
            d_dtc.mkdir(parents=True, exist_ok=True)
            fname, body = _render_report(fmt, "completed", include_dtc_prose=True)
            (d_dtc / fname).write_text(body, encoding="utf-8")
            r_dtc = session.call("ista_parse_ta_result", {"result_dir": str(d_dtc)})
            assert r_dtc.get("ok") is True, (fmt, r_dtc)
            assert r_dtc.get("status") == "completed_with_faults", (fmt, r_dtc)
            assert r_dtc.get("positive_completion") is (fmt != "txt"), (fmt, r_dtc)
            assert r_dtc.get("execution_confirmed") is (fmt != "txt"), (fmt, r_dtc)
            assert any(x.get("code") == "8041B6" for x in (r_dtc.get("dtcs") or [])), (fmt, r_dtc)

        # 2. Inline structured TXT failure forms ("VehicleTestResult ... Status=failed", "Status: aborted", "Result=timeout", "State=running")
        for idx, text_line in enumerate((
            "VehicleTestResult summary Status=failed",
            "VehicleTestResult\nStatus: aborted\n",
            "VehicleTestResult\nResult=timeout\n",
            "VehicleTestResult\nState=running\n",
        )):
            d_in = exports_dir / f"c11_inline_{idx}"
            d_in.mkdir(parents=True, exist_ok=True)
            (d_in / "run.txt").write_text(text_line, encoding="utf-8")
            r_in = session.call("ista_parse_ta_result", {"result_dir": str(d_in)})
            assert r_in.get("status") in ("error", "incomplete"), (text_line, r_in)
            assert r_in.get("execution_confirmed") is False, (text_line, r_in)

        # 3. Live mutating TA with exit code 0:
        #    (a) TXT Status=failed -> ok=False
        #    (b) TXT without positive completion proof (no crash keywords, no Status=completed) -> ok=False
        #    (c) HTML with Status=completed -> ok=True, execution_confirmed=True (a .txt alone never confirms, D08)
        res_mut = exports_dir / "c11_mut_run"
        cfg_mut = exports_dir / "c11_mut.json"
        cfg_mut.write_text(
            json.dumps({
                "TestAutomationResult": str(res_mut),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                        {"Name": "CodingAction"},
                    ]
                }],
            }),
            encoding="utf-8",
        )

        # (a) Explicit Status=failed with exit code 0
        behavior_path.write_text(
            json.dumps({
                "write_file": str(res_mut / "a_fail.txt"),
                "content": "VehicleTestResult\nStatus=failed\n",
                "exit_code": 0,
            }),
            encoding="utf-8",
        )
        r_fail = session.call_mutating_ta(cfg_mut, expected_vin=SYNTH_VIN_A)
        assert r_fail["ok"] is False and r_fail.get("execution_confirmed") is False, r_fail

        # (b) Header only, no positive completion proof with exit code 0
        behavior_path.write_text(
            json.dumps({
                "write_file": str(res_mut / "b_no_proof.txt"),
                "content": f"VehicleTestResult\nVIN: {SYNTH_VIN_A}\n",
                "exit_code": 0,
            }),
            encoding="utf-8",
        )
        r_noproof = session.call_mutating_ta(cfg_mut, expected_vin=SYNTH_VIN_A)
        assert r_noproof["ok"] is False and r_noproof.get("execution_confirmed") is False, r_noproof
        assert "positive completion" in str(r_noproof.get("error", "")).lower(), r_noproof

        # (c) Positive completion proof with exit code 0
        behavior_path.write_text(
            json.dumps({
                "write_file": str(res_mut / "c_ok.html"),
                "content": f"VehicleTestResult\nVIN: {SYNTH_VIN_A}\nStatus=completed\n",
                "exit_code": 0,
            }),
            encoding="utf-8",
        )
        r_ok = session.call_mutating_ta(cfg_mut, expected_vin=SYNTH_VIN_A)
        assert r_ok["ok"] is True and r_ok.get("execution_confirmed") is True, r_ok
    finally:
        session.close()


# =============================================================================
# C12: Skipped/oversized/depth-capped source files prevent false success (distinct from display-list truncation)
# =============================================================================


def test_c12_skipped_source_files_prevent_false_success_vs_display_list_truncation(tmp_path: Path) -> None:
    worker_exe = _require_worker_exe()
    csc = _find_csc()
    ista_home, release_dir, exports_dir = _setup_fake_ista(tmp_path, csc)
    behavior_path = release_dir / "ta_stub_behavior.json"

    session = _WorkerSession(worker_exe, ista_home, exports_dir)
    try:
        # 1. 1 valid report + 1 oversized (>15 MiB) error report -> partial=True, skipped_source_files=1, ok=False, execution_confirmed=False
        d_over = exports_dir / "c12_oversized"
        d_over.mkdir(parents=True, exist_ok=True)
        (d_over / "good.html").write_text("VehicleTestResult\nStatus=completed\n", encoding="utf-8")
        big_file = d_over / "huge_error.txt"
        with big_file.open("wb") as fh:
            fh.write(b"VehicleTestResult\nStatus=failed\n")
            fh.truncate(16 * 1024 * 1024)
        r_over = session.call("ista_parse_ta_result", {"result_dir": str(d_over)})
        assert r_over["ok"] is False, r_over
        assert r_over.get("partial") is True, r_over
        assert r_over.get("skipped_source_files") == 1, r_over
        assert r_over.get("execution_confirmed") is False, r_over
        assert r_over.get("status") == "partial", r_over

        # 2. >100 parseable files cap (100 valid newer + 101st older with Status=failed) -> partial=True, skipped_source_files=1, ok=False
        d_cap = exports_dir / "c12_file_cap"
        d_cap.mkdir(parents=True, exist_ok=True)
        evicted_err = d_cap / "000_evicted_error.txt"
        evicted_err.write_text("VehicleTestResult\nStatus=failed\n", encoding="utf-8")
        old_ts = time.time() - 3600
        os.utime(evicted_err, (old_ts, old_ts))
        for idx in range(100):
            (d_cap / f"ok_{idx:03d}.html").write_text("VehicleTestResult\nStatus=completed\n", encoding="utf-8")
        r_cap = session.call("ista_parse_ta_result", {"result_dir": str(d_cap)})
        assert r_cap["ok"] is False, r_cap
        assert r_cap.get("partial") is True, r_cap
        assert r_cap.get("skipped_source_files") == 1, r_cap
        assert r_cap.get("execution_confirmed") is False, r_cap
        assert r_cap.get("status") == "partial", r_cap

        # 3. Directory depth > 16 cap (1 valid report at root + 1 error report at depth 18) -> partial=True, skipped_source_files>=1, ok=False
        d_depth = exports_dir / "c12_depth"
        d_depth.mkdir(parents=True, exist_ok=True)
        (d_depth / "good.html").write_text("VehicleTestResult\nStatus=completed\n", encoding="utf-8")
        cur = d_depth
        for lv in range(18):
            cur = cur / f"d{lv}"
        cur.mkdir(parents=True, exist_ok=True)
        (cur / "deep_fail.txt").write_text("VehicleTestResult\nStatus=failed\n", encoding="utf-8")
        r_depth = session.call("ista_parse_ta_result", {"result_dir": str(d_depth)})
        assert r_depth["ok"] is False, r_depth
        assert r_depth.get("depth_truncated") is True, r_depth
        assert r_depth.get("partial") is True, r_depth
        assert (r_depth.get("skipped_source_files") or 0) >= 1, r_depth
        assert r_depth.get("execution_confirmed") is False, r_depth

        # 4. Display-list truncation ONLY (550 DTCs in a single fully-inspected report) MUST NOT be treated as skipped source!
        d_disp = exports_dir / "c12_display_trunc"
        d_disp.mkdir(parents=True, exist_ok=True)
        dtc_lines = ["VehicleTestResult", "Status=completed"]
        dtc_lines.extend(f"DTC: {0x100000 + i:06X} - Synthetic fault item {i}" for i in range(550))
        (d_disp / "many_dtcs.html").write_text("".join(f"<p>{ln}</p>" for ln in dtc_lines), encoding="utf-8")
        r_disp = session.call("ista_parse_ta_result", {"result_dir": str(d_disp)})
        assert r_disp["ok"] is True, r_disp
        assert r_disp.get("dtcs_truncated") is True, r_disp
        assert r_disp.get("display_list_truncated") is True, r_disp
        assert r_disp.get("skipped_source_files") == 0, r_disp
        assert r_disp.get("partial") is False, r_disp
        assert r_disp.get("status") == "completed_with_faults", r_disp
        assert r_disp.get("execution_confirmed") is True, r_disp

        # 5. Mutating TA run producing 1 valid report + 1 skipped oversized (>15 MiB) file MUST NOT confirm execution!
        res_mut = exports_dir / "c12_mut_partial"
        cfg_mut = exports_dir / "c12_mut.json"
        cfg_mut.write_text(
            json.dumps({
                "TestAutomationResult": str(res_mut),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": SYNTH_VIN_A}},
                        {"Name": "CodingAction"},
                    ]
                }],
            }),
            encoding="utf-8",
        )
        behavior_path.write_text(
            json.dumps({
                "write_file": str(res_mut / "good.html"),
                "content": "VehicleTestResult\nStatus=completed\n",
                "extra_oversized_file": str(res_mut / "skipped_huge.txt"),
                "extra_oversized_mb": 16,
                "exit_code": 0,
            }),
            encoding="utf-8",
        )
        r_mut = session.call_mutating_ta(cfg_mut, expected_vin=SYNTH_VIN_A)
        assert r_mut["ok"] is False, r_mut
        assert r_mut.get("partial") is True, r_mut
        assert r_mut.get("skipped_source_files") == 1, r_mut
        assert r_mut.get("execution_confirmed") is False, r_mut
    finally:
        session.close()


# =============================================================================
# C13: Bounded 16 MiB + 1 byte config read before UTF-8 decoding (exact limit, limit+1, BOM)
# =============================================================================


def test_c13_bounded_16mib_plus_1_config_read_and_bom(tmp_path: Path) -> None:
    worker_exe = _require_worker_exe()
    csc = _find_csc()
    ista_home, _, exports_dir = _setup_fake_ista(tmp_path, csc)

    res_dir = exports_dir / "c13_res"
    base_json = json.dumps({
        "TestAutomationResult": str(res_dir),
        "GlobalActions": [{"Name": "WaitAction"}],
    }).encode("utf-8")

    # 1. Exact 16 MiB (no BOM) -> accepted
    exact_no_bom = exports_dir / "c13_exact_nobom.json"
    exact_no_bom.write_bytes(base_json + b" " * (MAX_CONFIG_BYTES - len(base_json)))
    assert exact_no_bom.stat().st_size == MAX_CONFIG_BYTES

    # 2. Exact 16 MiB WITH UTF-8 BOM (EF BB BF counted inside the 16 MiB byte budget) -> accepted
    exact_bom = exports_dir / "c13_exact_bom.json"
    bom_prefix = b"\xef\xbb\xbf"
    exact_bom.write_bytes(bom_prefix + base_json + b" " * (MAX_CONFIG_BYTES - len(bom_prefix) - len(base_json)))
    assert exact_bom.stat().st_size == MAX_CONFIG_BYTES

    # 3. 16 MiB + 1 byte -> rejected BEFORE decoding (both dry_run=True and dry_run=False!)
    over_by_one = exports_dir / "c13_over_by_one.json"
    over_by_one.write_bytes(base_json + b" " * (MAX_CONFIG_BYTES + 1 - len(base_json)))
    assert over_by_one.stat().st_size == MAX_CONFIG_BYTES + 1

    # 4. Invalid UTF-8 bytes -> rejected fail-closed
    bad_utf8 = exports_dir / "c13_bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe{\"TestAutomationResult\": \"bad\"}")

    session = _WorkerSession(worker_exe, ista_home, exports_dir)
    try:
        r_exact = session.call("ista_test_automation", {"config_json_path": str(exact_no_bom), "dry_run": True})
        assert r_exact["ok"] is True and r_exact.get("result_dir") == str(res_dir), r_exact

        r_bom = session.call("ista_test_automation", {"config_json_path": str(exact_bom), "dry_run": True})
        assert r_bom["ok"] is True and r_bom.get("result_dir") == str(res_dir), r_bom

        r_over_dry = session.call("ista_test_automation", {"config_json_path": str(over_by_one), "dry_run": True})
        assert r_over_dry["ok"] is False and r_over_dry.get("blocked_by_safety") is True, r_over_dry

        r_over_live = session.call("ista_test_automation", {"config_json_path": str(over_by_one), "dry_run": False})
        assert r_over_live["ok"] is False and r_over_live.get("blocked_by_worker_guard") is True, r_over_live

        r_bad = session.call("ista_test_automation", {"config_json_path": str(bad_utf8), "dry_run": True})
        assert r_bad["ok"] is False and r_bad.get("blocked_by_safety") is True, r_bad
    finally:
        session.close()

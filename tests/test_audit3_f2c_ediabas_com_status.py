"""Offline regression tests for Wave 2C audit remediations (#33, #34, #35).

Covers:
  - #33 [P1]: EDIABAS session config verification (EcuPath & Simulation readback,
    normalized Windows path comparison, fail-closed handle close & dispatch block,
    unverified_settings reporting when __apiGetConfig is unavailable).
  - #34 [P1]: STD:OBD requested_com_port vs effective_com_port separation across
    both native OBD32 (OBD.INI read-only) and EdiabasLib (ObdComPort), plus Python
    dcan_info() and transport.py binding helpers.
  - #35 [P1]: Single-ECU (is_broadcast=False) vs functional broadcast (is_broadcast=True)
    missing JOB_STATUS counting across C# EdiabasBridge.Jobs.cs,
    telemetry_completeness.py, and diagnostics/scanner.py using full worker payloads.
"""

from __future__ import annotations

import json
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.clients.ista import client as _ista_client_mod
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.config import BridgeConfig, PathsConfig, WorkersConfig
from bmw_ai_bridge.diagnostics.scanner import EdiabasScanner, evaluate_ediabas_result_completeness
from bmw_ai_bridge.server_helpers.transport import (
    _resolve_transport_target,
    resolve_dcan_com_binding,
)
from bmw_ai_bridge.telemetry_completeness import assess_ediabas_telemetry_completeness

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKER_DIR = REPO_ROOT / "workers" / "ista-dotnet"
WORKER_X64_EXE = WORKER_DIR / "bin" / "Release" / "net48" / "BmwIstaBridge.exe"
WORKER_X86_EXE = WORKER_DIR / "bin" / "Release" / "x86" / "BmwIstaBridge.exe"
CSC_X64 = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
CSC_X86 = Path(r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe")


def _find_csc(arch: str = "x64") -> Path:
    cand = CSC_X86 if arch == "x86" else CSC_X64
    if cand.is_file():
        return cand
    pytest.skip(f"Microsoft .NET 4.x csc.exe ({arch}) not found at {cand}")


def _require_worker(arch: str = "x64") -> Path:
    exe = WORKER_X86_EXE if arch == "x86" else WORKER_X64_EXE
    if not exe.is_file():
        pytest.skip(f"Compiled {arch} BmwIstaBridge.exe not found at {exe}")
    return exe


def _compile_harness(csc: Path, src_path: Path, out_exe: Path, worker_exe: Path, arch: str) -> None:
    cmd = [
        str(csc),
        "/nologo",
        "/target:exe",
        f"/platform:{arch}",
        f"/out:{out_exe}",
        "/r:System.dll",
        "/r:System.Core.dll",
        "/r:System.Web.Extensions.dll",
        f"/r:{worker_exe}",
        str(src_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, f"csc.exe ({arch}) failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def _write_pe_stub(path: Path, machine: int) -> None:
    """Writes a minimal valid PE header so _read_pe_arch recognizes x86 (0x014C) vs x64 (0x8664)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    pe_offset = 0x80
    buf = bytearray(pe_offset + 6)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, pe_offset)
    buf[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, pe_offset + 4, machine)
    path.write_bytes(bytes(buf))


_EDIABAS_HARNESS_CS = r"""
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Web.Script.Serialization;
using BmwIstaBridge;

internal static class EdiabasHarness
{
    private static void WriteAsciiZ(byte[] buf, string val)
    {
        if (buf == null || buf.Length == 0) return;
        Array.Clear(buf, 0, buf.Length);
        if (string.IsNullOrEmpty(val)) return;
        byte[] bytes = Encoding.Default.GetBytes(val);
        int n = Math.Min(bytes.Length, buf.Length - 1);
        Array.Copy(bytes, 0, buf, 0, n);
        buf[n] = 0;
    }

    private static void SetField(object target, string name, object val)
    {
        var f = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
        if (f == null) throw new InvalidOperationException("Missing field: " + name);
        f.SetValue(target, val);
    }

    private static object GetField(object target, string name)
    {
        var f = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
        if (f == null) throw new InvalidOperationException("Missing field: " + name);
        return f.GetValue(target);
    }

    private static Delegate CreateDel(Type bridgeType, string nestedDelName, Delegate impl)
    {
        var delType = bridgeType.GetNestedType(nestedDelName, BindingFlags.NonPublic | BindingFlags.Public);
        if (delType == null) throw new InvalidOperationException("Missing delegate type: " + nestedDelName);
        return Delegate.CreateDelegate(delType, impl.Target, impl.Method);
    }

    private sealed class MockState
    {
        public int InitCalls;
        public int EndCalls;
        public int JobCalls;
        public int SetEcuRet = 1;
        public int SetSimRet = 1;
        public int SetComRet = 1;
        public bool HasGetConfig = true;
        public bool GetEcuOk = true;
        public bool GetSimOk = true;
        public bool GetComOk = true;
        public string EffEcuPath = "";
        public string EffSim = "0";
        public string EffCom = "";
        public bool FailSet1FieldRead;

        public int ApiInitExt(ref uint handle, string ifh, string unit, string app, string reserved)
        {
            InitCalls++;
            handle = 42u;
            return 1;
        }
        public void ApiEnd(uint handle) { EndCalls++; }
        public int ApiState(uint handle) { return 1; }
        public int ApiErrorCode(uint handle) { return 0; }
        public void ApiErrorText(uint handle, byte[] buf, int bufSize) { WriteAsciiZ(buf, ""); }

        public int ApiSetConfig(uint handle, string name, string val)
        {
            if (name == "EcuPath") return SetEcuRet;
            if (name == "Simulation") return SetSimRet;
            if (name == "ObdComPort") return SetComRet;
            return 1;
        }

        public int ApiGetConfig(uint handle, string name, byte[] buf)
        {
            if (name == "EcuPath")
            {
                if (!GetEcuOk) return 0;
                WriteAsciiZ(buf, EffEcuPath);
                return 1;
            }
            if (name == "Simulation")
            {
                if (!GetSimOk) return 0;
                WriteAsciiZ(buf, EffSim);
                return 1;
            }
            if (name == "ObdComPort")
            {
                if (!GetComOk) return 0;
                WriteAsciiZ(buf, EffCom);
                return 1;
            }
            return 0;
        }

        public void ApiJob(uint handle, string ecu, string job, string para, string resFilter)
        {
            JobCalls++;
        }

        public int ApiResultSets(uint handle, out ushort sets)
        {
            sets = 1; // Set 0 + Set 1
            return 1;
        }

        public int ApiResultNumber(uint handle, out ushort count, ushort set)
        {
            count = 1;
            return 1;
        }

        public int ApiResultName(uint handle, byte[] buf, ushort idx, ushort set)
        {
            if (set == 0 && idx == 1) { WriteAsciiZ(buf, "JOB_STATUS"); return 1; }
            if (set == 1 && idx == 1) { WriteAsciiZ(buf, "STAT_KLEMME_30_WERT"); return 1; }
            return 0;
        }

        public int ApiResultFormat(uint handle, out int fmt, byte[] nameBuf, ushort set)
        {
            // Force TEXT fallback path (fmt = 6) so FailSet1FieldRead exercises unread_fields_count deterministically
            fmt = 6;
            return 1;
        }

        public int ApiResultText(uint handle, byte[] buf, byte[] nameBuf, ushort set, string format)
        {
            if (set == 0)
            {
                WriteAsciiZ(buf, "OKAY");
                return 1;
            }
            if (set == 1)
            {
                if (FailSet1FieldRead) return 0;
                WriteAsciiZ(buf, "13.8");
                return 1;
            }
            return 0;
        }
    }

    private static string GetStr(Dictionary<string, object> d, string k, string def = "")
    {
        return (d.ContainsKey(k) && d[k] != null) ? d[k].ToString() : def;
    }
    private static bool GetBool(Dictionary<string, object> d, string k, bool def = false)
    {
        return (d.ContainsKey(k) && d[k] != null) ? Convert.ToBoolean(d[k]) : def;
    }
    private static int GetInt(Dictionary<string, object> d, string k, int def = 0)
    {
        return (d.ContainsKey(k) && d[k] != null) ? Convert.ToInt32(d[k]) : def;
    }

    private static int Main(string[] args)
    {
        var ser = new JavaScriptSerializer();
        var cfg = ser.Deserialize<Dictionary<string, object>>(File.ReadAllText(args[0], Encoding.UTF8));

        string binDir = GetStr(cfg, "bin_dir");
        string ecuDir = GetStr(cfg, "ecu_dir");
        bool isDcanWorker = GetBool(cfg, "is_dcan_worker", false);
        string iface = GetStr(cfg, "interface", "ENET");
        string host = GetStr(cfg, "remote_host", "");
        bool runJob = GetBool(cfg, "run_job", false);
        string sgbd = GetStr(cfg, "sgbd", "d_motor");
        string job = GetStr(cfg, "job", "STATUS_MESSWERTBLOCK_LESEN");

        var st = new MockState
        {
            SetEcuRet = GetInt(cfg, "set_ecu_ret", 1),
            SetSimRet = GetInt(cfg, "set_sim_ret", 1),
            SetComRet = GetInt(cfg, "set_com_ret", 1),
            HasGetConfig = GetBool(cfg, "has_get_config", true),
            GetEcuOk = GetBool(cfg, "get_ecu_ok", true),
            GetSimOk = GetBool(cfg, "get_sim_ok", true),
            GetComOk = GetBool(cfg, "get_com_ok", true),
            EffEcuPath = GetStr(cfg, "eff_ecu_path", ecuDir),
            EffSim = GetStr(cfg, "eff_sim", "0"),
            EffCom = GetStr(cfg, "eff_com", ""),
            FailSet1FieldRead = GetBool(cfg, "fail_set1_field_read", false),
        };

        var bridge = new EdiabasBridge(binDir, ecuDir, "", isDcanWorker);
        var bt = typeof(EdiabasBridge);
        // Bypass LoadLibrary in EnsureLoaded by setting _hMod to a non-zero sentinel and injecting delegates
        SetField(bridge, "_hMod", new IntPtr(1));
        SetField(bridge, "_loadedDllName", IntPtr.Size == 4 ? "api32.dll" : "api64.dll");
        SetField(bridge, "_apiInitExt", CreateDel(bt, "ApiInitExtDelegate", (ApiInitExtFn)st.ApiInitExt));
        SetField(bridge, "_apiEnd", CreateDel(bt, "ApiEndDelegate", (Action<uint>)st.ApiEnd));
        SetField(bridge, "_apiState", CreateDel(bt, "ApiStateDelegate", (Func<uint, int>)st.ApiState));
        SetField(bridge, "_apiErrorCode", CreateDel(bt, "ApiErrorCodeDelegate", (Func<uint, int>)st.ApiErrorCode));
        SetField(bridge, "_apiErrorText", CreateDel(bt, "ApiErrorTextDelegate", (Action<uint, byte[], int>)st.ApiErrorText));
        SetField(bridge, "_apiSetConfig", CreateDel(bt, "ApiSetConfigDelegate", (Func<uint, string, string, int>)st.ApiSetConfig));
        if (st.HasGetConfig)
            SetField(bridge, "_apiGetConfig", CreateDel(bt, "ApiGetConfigDelegate", (Func<uint, string, byte[], int>)st.ApiGetConfig));
        SetField(bridge, "_apiJob", CreateDel(bt, "ApiJobDelegate", (Action<uint, string, string, string, string>)st.ApiJob));
        SetField(bridge, "_apiResultSets", CreateDel(bt, "ApiResultSetsDelegate", (ApiResultSetsFn)st.ApiResultSets));
        SetField(bridge, "_apiResultNumber", CreateDel(bt, "ApiResultNumberDelegate", (ApiResultNumberFn)st.ApiResultNumber));
        SetField(bridge, "_apiResultName", CreateDel(bt, "ApiResultNameDelegate", (Func<uint, byte[], ushort, ushort, int>)st.ApiResultName));
        SetField(bridge, "_apiResultFormat", CreateDel(bt, "ApiResultFormatDelegate", (ApiResultFormatFn)st.ApiResultFormat));
        SetField(bridge, "_apiResultText", CreateDel(bt, "ApiResultTextDelegate", (Func<uint, byte[], byte[], ushort, string, int>)st.ApiResultText));

        var initRes = bridge.Init(iface, host);
        Dictionary<string, object> jobRes = null;
        if (runJob)
        {
            jobRes = bridge.RunJob(sgbd, job, "", "", iface, host, 5000);
        }

        var output = new Dictionary<string, object>
        {
            { "init", initRes },
            { "job", jobRes },
            { "initialized_field", GetField(bridge, "_initialized") },
            { "handle_field", GetField(bridge, "_handle") },
            { "init_calls", st.InitCalls },
            { "end_calls", st.EndCalls },
            { "job_calls", st.JobCalls },
        };
        Console.WriteLine(ser.Serialize(output));
        return 0;
    }

    private delegate int ApiInitExtFn(ref uint handle, string ifh, string unit, string app, string reserved);
    private delegate int ApiResultSetsFn(uint handle, out ushort sets);
    private delegate int ApiResultNumberFn(uint handle, out ushort count, ushort set);
    private delegate int ApiResultFormatFn(uint handle, out int fmt, byte[] nameBuf, ushort set);
}
"""


def _build_harness_exe(tmp_path: Path, arch: str) -> Path:
    worker_exe = _require_worker(arch)
    csc = _find_csc(arch)
    src = tmp_path / f"ediabas_harness_{arch}.cs"
    out_exe = tmp_path / f"ediabas_harness_{arch}.exe"
    src.write_text(_EDIABAS_HARNESS_CS, encoding="utf-8")
    _compile_harness(csc, src, out_exe, worker_exe, arch)
    # Copy BmwIstaBridge.exe alongside harness so .NET resolves the referenced assembly
    worker_copy = tmp_path / "BmwIstaBridge.exe"
    if arch == "x86":
        sub = tmp_path / f"run_{arch}"
        sub.mkdir(parents=True, exist_ok=True)
        out_exe = sub / f"ediabas_harness_{arch}.exe"
        _compile_harness(csc, src, out_exe, worker_exe, arch)
        (sub / "BmwIstaBridge.exe").write_bytes(worker_exe.read_bytes())
    else:
        worker_copy.write_bytes(worker_exe.read_bytes())
    return out_exe


def _run_harness(harness_exe: Path, tmp_path: Path, case_name: str, cfg: dict[str, Any]) -> dict[str, Any]:
    cfg_path = tmp_path / f"case_{case_name}.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    proc = subprocess.run([str(harness_exe), str(cfg_path)], capture_output=True, text=True, timeout=20)
    assert proc.returncode == 0, f"Harness failed ({case_name}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return json.loads(proc.stdout.strip())


# =============================================================================
# #33 [P1]: EDIABAS session config verification (EcuPath & Simulation)
# =============================================================================


class TestAudit33EdiabasConfigVerification:
    def test_ecu_path_and_simulation_verification_matrix(self, tmp_path: Path) -> None:
        harness = _build_harness_exe(tmp_path, "x64")
        bin_dir = tmp_path / "ediabas_bin"
        ecu_dir = tmp_path / "Ecu"
        other_ecu = tmp_path / "OtherEcu"
        bin_dir.mkdir(parents=True, exist_ok=True)
        ecu_dir.mkdir(parents=True, exist_ok=True)
        other_ecu.mkdir(parents=True, exist_ok=True)

        # 1. Setter returns SUCCESS (1) but effective EcuPath differs -> MUST fail closed, close handle, block RunJob!
        r1 = _run_harness(
            harness,
            tmp_path,
            "33_ecu_mismatch_setter_ok",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "set_ecu_ret": 1,
                "eff_ecu_path": str(other_ecu),
                "eff_sim": "0",
                "run_job": True,
            },
        )
        assert r1["init"]["ok"] is False
        assert r1["init"]["ecu_path_mismatch"] is True
        assert r1["init"]["error_code"] == "ERR_EDIABAS_CONFIG_MISMATCH"
        assert r1["init"]["config_verified"] is False
        assert r1["initialized_field"] is False
        assert r1["handle_field"] == 0
        assert r1["end_calls"] >= 1
        assert r1["job"]["ok"] is False
        assert r1["job"]["execution_outcome"] == "NOT_SENT"
        assert r1["job_calls"] == 0

        # 2. Setter returns FAILURE (0) and effective EcuPath differs -> fail closed & close handle
        r2 = _run_harness(
            harness,
            tmp_path,
            "33_ecu_mismatch_setter_fail",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "set_ecu_ret": 0,
                "eff_ecu_path": str(other_ecu),
                "eff_sim": "0",
            },
        )
        assert r2["init"]["ok"] is False
        assert r2["init"]["ecu_path_mismatch"] is True
        assert r2["initialized_field"] is False
        assert r2["end_calls"] == 1

        # 3. Equivalent Windows paths with different casing, slashes, trailing slash, and '..' -> VERIFIED OK!
        alt_ecu_str = str(ecu_dir).lower().replace("\\", "/") + "/../ecu/"
        r3 = _run_harness(
            harness,
            tmp_path,
            "33_ecu_normalized_equiv",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir) + "\\",
                "set_ecu_ret": 1,
                "eff_ecu_path": alt_ecu_str,
                "eff_sim": "0",
            },
        )
        assert r3["init"]["ok"] is True
        assert r3["init"]["ecu_path_mismatch"] is False
        assert r3["init"]["simulation_mismatch"] is False
        assert r3["init"]["config_verified"] is True
        assert r3["init"]["unverified_settings"] == []
        assert r3["initialized_field"] is True

        # 4. Simulation conflict: effective Simulation='1' even though setter returned 1 -> fail closed!
        r4 = _run_harness(
            harness,
            tmp_path,
            "33_sim_conflict",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "set_sim_ret": 1,
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "1",
                "run_job": True,
            },
        )
        assert r4["init"]["ok"] is False
        assert r4["init"]["simulation_mismatch"] is True
        assert r4["init"]["error_code"] == "ERR_EDIABAS_CONFIG_MISMATCH"
        assert r4["initialized_field"] is False
        assert r4["end_calls"] >= 1
        assert r4["job_calls"] == 0

        # 5. Simulation setter fails (0) and cannot read back Simulation -> fail closed!
        r5 = _run_harness(
            harness,
            tmp_path,
            "33_sim_setter_fail_no_readback",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "set_sim_ret": 0,
                "get_sim_ok": False,
                "eff_ecu_path": str(ecu_dir),
            },
        )
        assert r5["init"]["ok"] is False
        assert r5["init"]["simulation_mismatch"] is True
        assert r5["initialized_field"] is False
        assert r5["end_calls"] == 1

        # 6. Backend without __apiGetConfig: setters succeed -> ok=True but config_verified=False + unverified_settings!
        r6 = _run_harness(
            harness,
            tmp_path,
            "33_no_get_config",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "has_get_config": False,
                "set_ecu_ret": 1,
                "set_sim_ret": 1,
            },
        )
        assert r6["init"]["ok"] is True
        assert r6["init"]["config_verified"] is False
        assert set(r6["init"]["unverified_settings"]) == {"EcuPath", "Simulation"}


# =============================================================================
# #34 [P1]: STD:OBD requested_com_port vs effective_com_port (EdiabasLib & Native OBD32)
# =============================================================================


class TestAudit34StdObdComPortSeparation:
    def test_ediabaslib_com_port_mismatch_unconfirmed_and_match(self, tmp_path: Path) -> None:
        harness = _build_harness_exe(tmp_path, "x64")
        elib_dir = tmp_path / "EdiabasLib"
        ecu_dir = tmp_path / "Ecu"
        elib_dir.mkdir(parents=True, exist_ok=True)
        ecu_dir.mkdir(parents=True, exist_ok=True)

        # 1. Mismatch: requested COM4, effective COM7 -> fail closed, handle closed
        r_mis = _run_harness(
            harness,
            tmp_path,
            "34_elib_mismatch",
            {
                "bin_dir": str(elib_dir),
                "ecu_dir": str(ecu_dir),
                "is_dcan_worker": True,
                "interface": "STD:OBD",
                "remote_host": "COM4",
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
                "eff_com": "COM7",
            },
        )
        assert r_mis["init"]["ok"] is False
        assert r_mis["init"]["error_code"] == "ERR_COM_PORT_MISMATCH"
        assert r_mis["init"]["requested_com_port"] == "COM4"
        assert r_mis["init"]["effective_com_port"] == "COM7"
        assert r_mis["init"]["com_port_verified"] is False
        assert r_mis["init"]["com_port_mismatch"] is True
        assert r_mis["initialized_field"] is False
        assert r_mis["end_calls"] == 1

        # 2. Unconfirmed readback (GetConfig returns 0, setter returns 1) -> com_port_verified=False, effective=""
        r_unconf = _run_harness(
            harness,
            tmp_path,
            "34_elib_unconfirmed",
            {
                "bin_dir": str(elib_dir),
                "ecu_dir": str(ecu_dir),
                "is_dcan_worker": True,
                "interface": "STD:OBD",
                "remote_host": "COM4",
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
                "get_com_ok": False,
            },
        )
        assert r_unconf["init"]["ok"] is True
        assert r_unconf["init"]["requested_com_port"] == "COM4"
        assert r_unconf["init"]["effective_com_port"] == ""
        assert r_unconf["init"]["com_port_verified"] is False
        assert r_unconf["init"]["config_verified"] is False
        assert "ObdComPort" in r_unconf["init"]["unverified_settings"]

        # 3. Matching readback (case-insensitive com4 == COM4) -> verified!
        r_ok = _run_harness(
            harness,
            tmp_path,
            "34_elib_match",
            {
                "bin_dir": str(elib_dir),
                "ecu_dir": str(ecu_dir),
                "is_dcan_worker": True,
                "interface": "STD:OBD",
                "remote_host": "COM4",
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
                "eff_com": "com4",
            },
        )
        assert r_ok["init"]["ok"] is True
        assert r_ok["init"]["requested_com_port"] == "COM4"
        assert r_ok["init"]["effective_com_port"] == "COM4"
        assert r_ok["init"]["com_port_verified"] is True
        assert r_ok["init"]["config_verified"] is True

    def test_native_obd32_com_port_mismatch_unconfirmed_and_match(self, tmp_path: Path) -> None:
        harness_x86 = _build_harness_exe(tmp_path, "x86")
        bin_dir = tmp_path / "native_bin"
        ecu_dir = tmp_path / "native_ecu"
        bin_dir.mkdir(parents=True, exist_ok=True)
        ecu_dir.mkdir(parents=True, exist_ok=True)
        # Presence of OBD32.dll activates native OBD32 path on x86
        (bin_dir / "OBD32.dll").write_bytes(b"MZ")
        obd_ini = bin_dir / "OBD.INI"
        ini_content = "[OBD]\nPort=Com3\nHardware=OBD\n"
        obd_ini.write_text(ini_content, encoding="cp1252")

        # 1. Mismatch: requested COM7 vs active OBD.INI Com3 -> rejected BEFORE __apiInitExt, OBD.INI untouched!
        r_mis = _run_harness(
            harness_x86,
            tmp_path,
            "34_native_mismatch",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "is_dcan_worker": False,
                "interface": "STD:OBD",
                "remote_host": "COM7",
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
            },
        )
        assert r_mis["init"]["ok"] is False
        assert r_mis["init"]["error_code"] == "ERR_COM_PORT_MISMATCH"
        assert r_mis["init"]["requested_com_port"] == "COM7"
        assert r_mis["init"]["effective_com_port"] == "COM3"
        assert r_mis["init"]["com_port_verified"] is False
        assert r_mis["init_calls"] == 0, "Must reject before calling __apiInitExt on wrong COM port"
        assert obd_ini.read_text(encoding="cp1252") == ini_content, "OBD.INI must never be rewritten"

        # 2. Match: requested COM3 matches active OBD.INI Com3 -> ok=True, com_port_verified=True!
        r_ok = _run_harness(
            harness_x86,
            tmp_path,
            "34_native_match",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "is_dcan_worker": False,
                "interface": "STD:OBD",
                "remote_host": "COM3",
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
            },
        )
        assert r_ok["init"]["ok"] is True
        assert r_ok["init"]["requested_com_port"] == "COM3"
        assert r_ok["init"]["effective_com_port"] == "COM3"
        assert r_ok["init"]["com_port_verified"] is True
        assert r_ok["init"]["com_port_source"] == "obd_ini"
        assert r_ok["init"]["config_verified"] is True

        # 3. Unconfirmed: OBD.INI present without valid Port= and explicit COM4 requested -> rejected fail-closed!
        obd_ini.write_text("[OBD]\nHardware=OBD\n", encoding="cp1252")
        r_unconf = _run_harness(
            harness_x86,
            tmp_path,
            "34_native_unconfirmed",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "is_dcan_worker": False,
                "interface": "STD:OBD",
                "remote_host": "COM4",
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
            },
        )
        assert r_unconf["init"]["ok"] is False
        assert r_unconf["init"]["error_code"] == "ERR_COM_PORT_UNCONFIRMED"
        assert r_unconf["init"]["requested_com_port"] == "COM4"
        assert r_unconf["init"]["effective_com_port"] == ""
        assert r_unconf["init"]["com_port_verified"] is False
        assert r_unconf["init_calls"] == 0

    def test_python_dcan_info_and_transport_binding_separation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_ista_client_mod, "list_com_ports", lambda probe_open=False: [])

        ista_home = tmp_path / "ISTA"
        bin_dir = ista_home / "Ediabas" / "BIN"
        bin_dir.mkdir(parents=True, exist_ok=True)
        _write_pe_stub(bin_dir / "OBD32.dll", 0x014C)
        worker_exe = tmp_path / "worker_x86" / "BmwIstaBridge.exe"
        _write_pe_stub(worker_exe, 0x014C)

        obd_ini = bin_dir / "OBD.INI"
        obd_ini.write_text("[OBD]\nPort=Com5 ; active port\n", encoding="cp1252")

        cfg = BridgeConfig(
            paths=PathsConfig(
                esys_home=tmp_path / "ESys",
                psdz_home=tmp_path / "PSdZ",
                ista_home=ista_home,
                ediabas_bin=bin_dir,
                ediabas_ecu=ista_home / "Ecu",
                ista_sqlitedbs=ista_home / "SQLiteDBs",
                ista_testmodules=ista_home / "TestModules",
                java_home=tmp_path / "Java",
                data_dir=tmp_path / "data",
            ),
            workers=WorkersConfig(
                ista_dotnet_exe=worker_exe,
                esys_java_classes=tmp_path / "esys_classes",
            ),
        )
        client = IstaDotNetClient(cfg)
        info = client.dcan_info()
        assert info["dcan_backend"] == "native_obd32"
        assert info["obd_ini_exists"] is True
        assert info["obd_ini_com_port"] == "COM5"
        assert info["effective_com_port"] == "COM5"
        assert info["com_port_verified"] is True

        # Mismatch: requested COM9 vs effective COM5
        b_mis = resolve_dcan_com_binding(requested_com_port="COM9", dcan_info=info)
        assert b_mis["requested_com_port"] == "COM9"
        assert b_mis["effective_com_port"] == "COM5"
        assert b_mis["com_port_mismatch"] is True
        assert b_mis["com_port_verified"] is False
        assert "COM9" in b_mis["error"] and "COM5" in b_mis["error"]

        tgt, eff, notes = _resolve_transport_target("STD:OBD", com_port="COM9", dcan_info=info)
        assert tgt == "COM9"
        assert eff == "", "Conflicting requested COM port must NOT be returned as effective"
        assert any("COM5" in n for n in notes)

        # Match: requested COM5 vs effective COM5
        b_ok = resolve_dcan_com_binding(requested_com_port="COM5", dcan_info=info)
        assert b_ok["requested_com_port"] == "COM5"
        assert b_ok["effective_com_port"] == "COM5"
        assert b_ok["com_port_mismatch"] is False
        assert b_ok["com_port_verified"] is True
        tgt_ok, eff_ok, _ = _resolve_transport_target("STD:OBD", com_port="COM5", dcan_info=info)
        assert tgt_ok == "COM5" and eff_ok == "COM5"

        # Unconfirmed: OBD.INI missing Port=
        obd_ini.write_text("[OBD]\nHardware=OBD\n", encoding="cp1252")
        info_unconf = client.dcan_info()
        assert info_unconf["effective_com_port"] == ""
        assert info_unconf["com_port_verified"] is False
        b_unconf = resolve_dcan_com_binding(requested_com_port="COM4", dcan_info=info_unconf)
        assert b_unconf["com_port_mismatch"] is True
        assert b_unconf["com_port_verified"] is False
        assert b_unconf["effective_com_port"] == ""


# =============================================================================
# #35 [P1]: Single-ECU vs broadcast missing JOB_STATUS counting (full worker payload)
# =============================================================================


class TestAudit35SingleEcuVsBroadcastJobStatus:
    def test_same_result_sets_single_ecu_vs_broadcast_and_real_field_error(self, tmp_path: Path) -> None:
        harness = _build_harness_exe(tmp_path, "x64")
        bin_dir = tmp_path / "bin35"
        ecu_dir = tmp_path / "ecu35"
        bin_dir.mkdir(parents=True, exist_ok=True)
        ecu_dir.mkdir(parents=True, exist_ok=True)
        (ecu_dir / "d_motor.grp").touch()  # the worker refuses a job of an SGBD that is not installed

        # 1. Single-ECU SGBD (d_motor): Set 0 has JOB_STATUS=OKAY, Set 1 has data WITHOUT JOB_STATUS
        r_single = _run_harness(
            harness,
            tmp_path,
            "35_single_ecu",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
                "run_job": True,
                "sgbd": "d_motor",
                "job": "STATUS_MESSWERTBLOCK_LESEN",
            },
        )
        single_job = r_single["job"]
        assert single_job["ok"] is True
        assert single_job["is_broadcast"] is False
        assert single_job["missing_ecu_job_status_sets"] == 0
        assert single_job["broadcast_missing_job_status_sets"] == 0
        assert single_job["read_incomplete"] is False
        assert single_job["partial_ecu_errors"] is False
        assert single_job["unread_sets_count"] == 0
        assert single_job["unread_fields_count"] == 0

        # Full C# payload -> telemetry_completeness.py treats as COMPLETE & TRUSTED!
        a_single = assess_ediabas_telemetry_completeness(single_job)
        assert a_single.status == "complete"
        assert a_single.trusted is True
        assert a_single.has_data_loss is False

        # Full C# payload -> diagnostics/scanner.py treats as COMPLETE!
        assert evaluate_ediabas_result_completeness(single_job) == []

        # 2. Functional broadcast SGBD (f01) with the EXACT SAME sets -> MUST flag missing_ecu_job_status_sets=1!
        r_bcast = _run_harness(
            harness,
            tmp_path,
            "35_broadcast_ecu",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
                "run_job": True,
                "sgbd": "f01",
                "job": "IDENT_FUNKTIONAL",
            },
        )
        bcast_job = r_bcast["job"]
        assert bcast_job["is_broadcast"] is True
        assert bcast_job["missing_ecu_job_status_sets"] == 1
        assert bcast_job["broadcast_missing_job_status_sets"] == 1
        assert bcast_job["read_incomplete"] is True
        assert bcast_job["partial_ecu_errors"] is True

        # Full C# broadcast payload -> telemetry_completeness.py STILL fails closed (even with allow_broadcast_partial=True)!
        a_bcast = assess_ediabas_telemetry_completeness(bcast_job, allow_broadcast_partial=True)
        assert a_bcast.status == "data_loss"
        assert a_bcast.trusted is False
        assert a_bcast.has_data_loss is True

        # Full C# broadcast payload -> scanner completeness STILL catches missing_ecu_job_status_sets=1!
        bcast_reasons = evaluate_ediabas_result_completeness(bcast_job)
        assert "missing_ecu_job_status_sets=1" in bcast_reasons

        # 3. Single-ECU SGBD with an ACTUAL unread field in Set 1 -> MUST still fail closed everywhere!
        r_err = _run_harness(
            harness,
            tmp_path,
            "35_single_ecu_unread_field",
            {
                "bin_dir": str(bin_dir),
                "ecu_dir": str(ecu_dir),
                "eff_ecu_path": str(ecu_dir),
                "eff_sim": "0",
                "run_job": True,
                "sgbd": "d_motor",
                "job": "STATUS_MESSWERTBLOCK_LESEN",
                "fail_set1_field_read": True,
            },
        )
        err_job = r_err["job"]
        assert err_job["is_broadcast"] is False
        assert err_job["missing_ecu_job_status_sets"] == 0
        assert err_job["unread_fields_count"] == 1
        assert err_job["data_loss"] is True
        assert err_job["read_incomplete"] is True

        a_err = assess_ediabas_telemetry_completeness(err_job)
        assert a_err.status == "data_loss"
        assert a_err.trusted is False
        assert a_err.has_data_loss is True
        err_reasons = evaluate_ediabas_result_completeness(err_job)
        assert "unread_fields_count=1" in err_reasons

    def test_scanner_accepts_clean_single_ecu_set1_and_rejects_unread_field(self) -> None:
        class _FakeNetClean:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                job = str(params.get("job") or "").upper()
                if cmd == "ediabas_init":
                    return {"ok": True}
                if job == "IDENT":
                    return {
                        "ok": True,
                        "is_broadcast": False,
                        "missing_ecu_job_status_sets": 0,
                        "broadcast_missing_job_status_sets": 0,
                        "unread_sets_count": 0,
                        "unread_fields_count": 0,
                        "data_loss": False,
                        "read_incomplete": False,
                        "sets": [{"JOB_STATUS": "OKAY"}, {"VARIANTE": "DME_BAC2", "ID_SG_ADR": "0x12"}],
                    }
                if job == "FS_LESEN":
                    return {
                        "ok": True,
                        "is_broadcast": False,
                        "missing_ecu_job_status_sets": 0,
                        "broadcast_missing_job_status_sets": 0,
                        "unread_sets_count": 0,
                        "unread_fields_count": 0,
                        "data_loss": False,
                        "read_incomplete": False,
                        "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x1234", "F_ORT_TEXT": "Test DTC"}],
                    }
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

        summary = EdiabasScanner(_FakeNetClean()).scan_ecus(
            ["g_motor"],
            interface="ENET",
            remote_host="169.254.1.1",
            read_dtcs=True,
            include_freeze_frames=False,
        )
        assert summary.ok is True
        assert summary.dtc_reads_ok == 1
        assert summary.dtc_reads_failed == 0
        assert summary.partial_scan is False

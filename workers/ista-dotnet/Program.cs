using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace BmwIstaBridge
{
    /// <summary>
    /// NDJSON stdio worker bridging Python MCP server to native ISTA+ 4.39+ .NET 4.8
    /// assemblies (SQLiteDBs, IstaOperation, TestAutomation, Testmodules) and native EDIABAS api64.dll / api32.dll.
    /// </summary>
    internal static class Program
    {
        private static string _istaHome = @"D:\BMW\ISPI\TRIC\ISTA";
        private static string _istaBinDir = @"D:\BMW\ISPI\TRIC\ISTA\TesterGUI\bin\Release";
        private static string _language = "ENGB";
        private static string _ediabasBinDir = "";
        private static string _ecuDir = "";
        private static string _sqliteDbsDir = "";
        private static string _testModulesDir = "";
        private static string _exportsDir = "";

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetStdHandle(int nStdHandle, IntPtr hHandle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DuplicateHandle(
            IntPtr hSourceProcessHandle,
            IntPtr hSourceHandle,
            IntPtr hTargetProcessHandle,
            out IntPtr lpTargetHandle,
            uint dwDesiredAccess,
            bool bInheritHandle,
            uint dwOptions);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("ucrtbase.dll", CallingConvention = CallingConvention.Cdecl, EntryPoint = "_dup2")]
        private static extern int UcrtDup2(int fd1, int fd2);

        [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl, EntryPoint = "_dup2")]
        private static extern int MsvcrtDup2(int fd1, int fd2);

        [DllImport("ucrtbase.dll", CallingConvention = CallingConvention.Cdecl, EntryPoint = "_get_osfhandle")]
        private static extern IntPtr UcrtGetOsfHandle(int fd);

        [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl, EntryPoint = "_get_osfhandle")]
        private static extern IntPtr MsvcrtGetOsfHandle(int fd);

        private static bool PathContainsDir(string pathEnv, string dir)
        {
            if (string.IsNullOrWhiteSpace(pathEnv) || string.IsNullOrWhiteSpace(dir)) return false;
            string normDir = dir.Trim().TrimEnd('\\', '/');
            foreach (var raw in pathEnv.Split(';'))
            {
                string item = raw.Trim().TrimEnd('\\', '/');
                if (string.Equals(item, normDir, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            return false;
        }

        private static TextWriter CreateIsolatedProtoOut()
        {
            const int STD_OUTPUT_HANDLE = -11;
            const int STD_ERROR_HANDLE = -12;
            const uint DUPLICATE_SAME_ACCESS = 0x00000002u;
            IntPtr dupOut = IntPtr.Zero;
            SafeFileHandle sfh = null;
            FileStream fs = null;
            try
            {
                IntPtr curOut = GetStdHandle(STD_OUTPUT_HANDLE);
                IntPtr curErr = GetStdHandle(STD_ERROR_HANDLE);
                IntPtr invalid = new IntPtr(-1);
                if (curOut != IntPtr.Zero && curOut != invalid &&
                    DuplicateHandle(GetCurrentProcess(), curOut, GetCurrentProcess(), out dupOut, 0u, false, DUPLICATE_SAME_ACCESS) &&
                    dupOut != IntPtr.Zero && dupOut != invalid)
                {
                    // Construct SafeFileHandle/FileStream/StreamWriter BEFORE mutating stdout handles or Console.Out,
                    // so any failure leaves Console.Out intact for the fallback path.
                    sfh = new SafeFileHandle(dupOut, ownsHandle: true);
                    dupOut = IntPtr.Zero;
                    fs = new FileStream(sfh, FileAccess.Write);
                    var writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
                    {
                        AutoFlush = true
                    };
                    if (curErr != IntPtr.Zero && curErr != invalid && curOut != curErr)
                    {
                        SetStdHandle(STD_OUTPUT_HANDLE, curErr);
                        IntPtr ucrtOut = IntPtr.Zero;
                        IntPtr msvcrtOut = IntPtr.Zero;
                        try { ucrtOut = UcrtGetOsfHandle(1); } catch { }
                        try { msvcrtOut = MsvcrtGetOsfHandle(1); } catch { }
                        bool ucrtDuped = false;
                        if (ucrtOut != IntPtr.Zero && ucrtOut != invalid && ucrtOut != curErr)
                        {
                            try { ucrtDuped = UcrtDup2(2, 1) == 0; } catch { }
                        }
                        // Avoid double-closing the same OS handle when both ucrtbase and msvcrt initially wrapped curOut.
                        bool sameSharedHandle = ucrtDuped && msvcrtOut == ucrtOut && msvcrtOut != IntPtr.Zero && msvcrtOut != invalid;
                        if (!sameSharedHandle && msvcrtOut != IntPtr.Zero && msvcrtOut != invalid && msvcrtOut != curErr)
                        {
                            try { MsvcrtDup2(2, 1); } catch { }
                        }
                    }
                    Console.SetOut(Console.Error);
                    DisableStdHandleInheritance();
                    return writer;
                }
            }
            catch
            {
                try { fs?.Dispose(); } catch { }
                if (fs == null)
                {
                    try { sfh?.Dispose(); } catch { }
                }
                if (dupOut != IntPtr.Zero && dupOut != new IntPtr(-1))
                {
                    try { CloseHandle(dupOut); } catch { }
                }
            }
            TextWriter fallback = Console.Out;
            Console.SetOut(Console.Error);
            DisableStdHandleInheritance();
            return fallback;
        }

        private static void DisableStdHandleInheritance()
        {
            const uint HANDLE_FLAG_INHERIT = 0x00000001u;
            IntPtr invalid = new IntPtr(-1);
            foreach (int stdId in new[] { -10, -11, -12 }) // STD_INPUT, STD_OUTPUT, STD_ERROR
            {
                try
                {
                    IntPtr h = GetStdHandle(stdId);
                    if (h != IntPtr.Zero && h != invalid)
                        SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0u);
                }
                catch { }
            }
            try
            {
                IntPtr h = UcrtGetOsfHandle(1);
                if (h != IntPtr.Zero && h != invalid)
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0u);
            }
            catch { }
            try
            {
                IntPtr h = MsvcrtGetOsfHandle(1);
                if (h != IntPtr.Zero && h != invalid)
                    SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0u);
            }
            catch { }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            // Prevent detached child processes (e.g. TestAutomation.exe launched with bInheritHandles=true)
            // from inheriting NDJSON stdin/stdout/stderr pipe handles and blocking EOF on worker shutdown.
            DisableStdHandleInheritance();
            try { Console.InputEncoding = Encoding.UTF8; } catch (IOException) { } catch (ArgumentException) { }
            try { Console.OutputEncoding = Encoding.UTF8; } catch (IOException) { } catch (ArgumentException) { }

            // Isolate NDJSON protocol stdout from both managed Console.WriteLine AND native DLL writes to STD_OUTPUT_HANDLE
            TextWriter protoOut = CreateIsolatedProtoOut();
            // Always read NDJSON stdin as UTF-8 from the raw OS stream so DETACHED_PROCESS (no console) never falls back to OEM codepage
            var protoIn = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            bool allowDirectWrites = false;
            bool isDcanWorker = false;
            for (int i = 0; i < args.Length; i++)
            {
                string flag = args[i];
                if (flag == "--allow-direct-writes")
                {
#if DEBUG
                    allowDirectWrites = true;
#else
                    Console.Error.WriteLine("[WorkerSafetyGuard] --allow-direct-writes is a DEBUG-only developer flag and is ignored in Release builds.");
#endif
                    continue;
                }
                if (flag == "--dcan-worker")
                {
                    isDcanWorker = true;
                    continue;
                }
                if (i + 1 >= args.Length) break;
                if (flag == "--ista-home")
                {
                    _istaHome = args[++i];
                }
                else if (flag == "--language")
                {
                    _language = args[++i];
                }
                else if (flag == "--ediabas-bin")
                {
                    _ediabasBinDir = args[++i];
                }
                else if (flag == "--ecu-dir")
                {
                    _ecuDir = args[++i];
                }
                else if (flag == "--sqlitedbs-dir")
                {
                    _sqliteDbsDir = args[++i];
                }
                else if (flag == "--testmodules-dir")
                {
                    _testModulesDir = args[++i];
                }
                else if (flag == "--exports-dir")
                {
                    _exportsDir = args[++i];
                }
            }

            // Read per-session worker write-authorization token and clear it from environment so child processes never inherit it
            string workerAuthToken = Environment.GetEnvironmentVariable("BMW_BRIDGE_WORKER_TOKEN") ?? "";
            if (!string.IsNullOrEmpty(workerAuthToken))
                Environment.SetEnvironmentVariable("BMW_BRIDGE_WORKER_TOKEN", null);
            var safetyGuard = new WorkerSafetyGuard(workerAuthToken, allowDirectWrites);

            _istaBinDir = Path.Combine(_istaHome, "TesterGUI", "bin", "Release");
            if (string.IsNullOrWhiteSpace(_language)) _language = "ENGB";
            if (string.IsNullOrWhiteSpace(_ediabasBinDir))
                _ediabasBinDir = Path.Combine(_istaHome, "Ediabas", "BIN");
            if (string.IsNullOrWhiteSpace(_ecuDir))
                _ecuDir = Path.Combine(_istaHome, "Ecu");

            AppDomain.CurrentDomain.AssemblyResolve += (sender, ev) =>
            {
                try
                {
                    var asmName = new AssemblyName(ev.Name).Name + ".dll";
                    var p = Path.Combine(_istaBinDir, asmName);
                    if (File.Exists(p)) return Assembly.LoadFrom(p);
                }
                catch { }
                return null;
            };

            var path = Environment.GetEnvironmentVariable("PATH") ?? "";
            var nativeArchDir = Path.Combine(_istaBinDir, IntPtr.Size == 4 ? "x86" : "x64");
            var pathAdditions = new List<string>();
            if (!PathContainsDir(path, _istaBinDir))
                pathAdditions.Add(_istaBinDir);
            if (!PathContainsDir(path, nativeArchDir))
                pathAdditions.Add(nativeArchDir);
            if (pathAdditions.Count > 0)
                Environment.SetEnvironmentVariable("PATH", string.Join(";", pathAdditions) + ";" + path);

            var ser = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };

            using (var db = new ConWoyDbBridge(_istaHome, _language, _sqliteDbsDir))
            using (var ediabas = new EdiabasBridge(_ediabasBinDir, _ecuDir, _istaHome, isDcanWorker))
            {
                var opBridge = new IstaOperationBridge(_istaHome, _exportsDir, _testModulesDir, _ecuDir);

                if (!TryWriteProto(protoOut, ser, new Dictionary<string, object>
                {
                    ["event"] = "ready",
                    ["ista_home"] = _istaHome,
                    ["language"] = _language,
                    ["ediabas_bin"] = _ediabasBinDir,
                    ["ecu_dir"] = _ecuDir,
                    ["arch"] = IntPtr.Size == 4 ? "x86" : "x64",
                    ["pid"] = System.Diagnostics.Process.GetCurrentProcess().Id
                }))
                {
                    return 0;
                }

                string line;
                while (true)
                {
                    try
                    {
                        line = protoIn.ReadLine();
                    }
                    catch (IOException)
                    {
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    if (line == null) break;
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    string reqId = "";
                    string operationLabel = "";
                    bool mutatingEdiabasCmd = false;
                    bool mutatingTaCmd = false;
                    // Best-effort pre-extract request id so JSON deserialization errors still echo the matching id (prevents client hang)
                    var idMatch = System.Text.RegularExpressions.Regex.Match(line, @"""id""\s*:\s*""([A-Za-z0-9_-]{1,64})""");
                    if (idMatch.Success)
                        reqId = idMatch.Groups[1].Value;
                    try
                    {
                        Dictionary<string, object> req = null;
                        string parseError = "null or non-object";
                        try { req = ser.Deserialize<Dictionary<string, object>>(line); }
                        catch (Exception parseEx) { parseError = parseEx.Message; }
                        // Checked before anything else looks at the request, so that a refused one has no effect at all.
                        var refusal = req == null
                            ? WorkerContract.Refusal("ERR_WORKER_REQUEST_INVALID", $"Invalid JSON request ({parseError})")
                            : WorkerContract.Refuse(req);
                        if (refusal != null)
                        {
                            refusal["id"] = req != null ? GetStr(req, "id") : reqId;
                            if (!TryWriteProto(protoOut, ser, refusal))
                                break;
                            continue;
                        }

                        reqId = GetStr(req, "id");
                        string cmd = GetStr(req, "cmd");
                        operationLabel = cmd;
                        var p = req.ContainsKey("params") && req["params"] is Dictionary<string, object> pd
                            ? pd
                            : new Dictionary<string, object>();

                        Dictionary<string, object> res;
                        switch (cmd)
                        {
                            case "hello":
                                res = WorkerContract.Hello(isDcanWorker);
                                break;
                            case "ping":
                                res = new Dictionary<string, object> { ["ok"] = true, ["pong"] = true };
                                break;
                            case "db_health":
                                res = db.HealthAndSchema();
                                break;
                            case "db_query":
                                res = db.QuerySql(
                                    GetStr(p, "database", "xml"),
                                    GetStr(p, "sql"),
                                    GetInt(p, "max_rows", 100));
                                break;
                            case "sgbd_catalog":
                                res = ediabas.SearchSgbdCatalog(
                                    GetStr(p, "query"),
                                    GetStr(p, "inspect_sgbd"),
                                    GetInt(p, "limit", 50),
                                    GetBool(p, "include_groups", true),
                                    GetStr(p, "job_query"),
                                    GetInt(p, "job_limit", 200));
                                break;
                            case "sgbd_inspect_job":
                                res = ediabas.InspectSgbdJob(
                                    GetStr(p, "sgbd"),
                                    GetStr(p, "job_filter"),
                                    GetInt(p, "limit", 50));
                                break;
                            case "sgbd_inspect_table":
                                res = ediabas.InspectSgbdTable(
                                    GetStr(p, "sgbd"),
                                    GetStr(p, "table_name"),
                                    GetStr(p, "query"),
                                    GetInt(p, "limit", 100));
                                break;
                            case "enet_discover":
                                res = ediabas.DiscoverEnetVehicles(
                                    GetInt(p, "timeout_ms", 1500));
                                break;
                            case "ediabas_lookup_dtc":
                                res = ediabas.LookupDtcInPrgs(
                                    GetStr(p, "fault_hex"),
                                    GetStr(p, "sgbd_hint"),
                                    GetInt(p, "limit", 20),
                                    GetBool(p, "search_all", false));
                                break;
                            case "ediabas_init":
                                res = ediabas.Init(
                                    GetStr(p, "interface"),
                                    GetStr(p, "remote_host"));
                                break;
                            case "ediabas_end":
                                res = ediabas.EndSession();
                                break;
                            case "ediabas_job":
                                {
                                    string sgbdArg = GetStr(p, "sgbd");
                                    string jobArg = GetStr(p, "job");
                                    string argsArg = GetStr(p, "args");
                                    operationLabel = $"ediabas_job:{sgbdArg}.{jobArg}";
                                    var guardErr = safetyGuard.ValidateEdiabasJob(
                                        reqId,
                                        sgbdArg,
                                        jobArg,
                                        argsArg,
                                        GetStr(p, "interface"),
                                        GetStr(p, "remote_host"),
                                        GetStr(p, "_worker_auth_sig"),
                                        GetStr(p, "_worker_auth"),
                                        GetStr(p, "_worker_plan_hash"),
                                        GetBool(p, "allow_dme_write", false),
                                        ediabas.ActiveInterface,
                                        ediabas.ActiveRemoteHost);
                                    if (guardErr == null)
                                    {
                                        mutatingEdiabasCmd = WorkerSafetyGuard.IsJobMutating(jobArg, sgbdArg, argsArg);
                                        res = ediabas.RunJob(
                                            sgbdArg,
                                            jobArg,
                                            argsArg,
                                            GetStr(p, "result_filter"),
                                            GetStr(p, "interface", ""),
                                            GetStr(p, "remote_host", ""),
                                            GetInt(p, "timeout_ms", 30000));
                                    }
                                    else
                                    {
                                        res = guardErr;
                                    }
                                }
                                break;
                            case "abl_catalog":
                                res = opBridge.SearchAblModules(
                                    GetStr(p, "query"),
                                    GetInt(p, "limit", 50),
                                    GetStr(p, "model_filter"));
                                break;
                            case "abl_inspect":
                                res = opBridge.InspectAblModule(
                                    GetStr(p, "abl_name"));
                                break;
                            case "ista_op_inspect":
                                res = opBridge.InspectIstaOperationContract();
                                break;
                            case "ista_read_sessions":
                                res = opBridge.ReadRecentSessions(
                                    GetInt(p, "limit", 15),
                                    GetInt(p, "tail_lines", 40));
                                break;
                            case "ista_test_automation":
                                {
                                    string cfgPathArg = GetStr(p, "config_json_path");
                                    bool dryRunArg = GetBool(p, "dry_run", true);
                                    bool hasExpectedVinParam = p.ContainsKey("expected_vin") || p.ContainsKey("vin");
                                    string expectedVinArg = p.ContainsKey("expected_vin")
                                        ? GetStr(p, "expected_vin")
                                        : GetStr(p, "vin");
                                    byte[] verifiedTaBytes;
                                    bool isReadOnlyTa;
                                    var guardErr = safetyGuard.ValidateTestAutomation(
                                        reqId,
                                        cfgPathArg,
                                        dryRunArg,
                                        GetStr(p, "_worker_auth_sig"),
                                        GetStr(p, "_worker_auth"),
                                        GetStr(p, "_worker_plan_hash"),
                                        GetBool(p, "allow_mutating_ta", false),
                                        out verifiedTaBytes,
                                        out isReadOnlyTa,
                                        GetStr(p, "_expected_config_sha256"),
                                        opBridge.IsPathUnderAllowedWriteRoots,
                                        opBridge.HasUnsafeConfigReparsePoint);
                                    if (guardErr == null)
                                    {
                                        mutatingTaCmd = !dryRunArg && !isReadOnlyTa;
                                        bool callerPreSnapComplete = !p.ContainsKey("pre_launch_snapshot_complete")
                                            || GetBool(p, "pre_launch_snapshot_complete", true);
                                        res = opBridge.RunTestAutomation(
                                            cfgPathArg,
                                            dryRunArg,
                                            GetInt(p, "timeout_sec", 300),
                                            verifiedTaBytes,
                                            isReadOnlyTa,
                                            expectedVinArg,
                                            hasExpectedVinParam,
                                            callerPreSnapComplete);
                                    }
                                    else
                                    {
                                        res = guardErr;
                                    }
                                }
                                break;
                            case "ista_build_ta_config":
                                res = opBridge.BuildTestAutomationConfig(
                                    GetStr(p, "workflow"),
                                    GetStr(p, "vin"),
                                    GetStr(p, "enet_ip"),
                                    GetStr(p, "interface", "ENET"),
                                    GetStr(p, "out_config_path"),
                                    GetStr(p, "result_dir"),
                                    GetObjList(p, "extra_actions"),
                                    GetStr(p, "abl_name"),
                                    GetDictList(p, "interaction_responses"),
                                    GetBool(p, "default_response", false));
                                break;
                            case "ista_parse_ta_result":
                                res = opBridge.ParseTestAutomationResult(
                                    GetStr(p, "result_dir"));
                                break;
                            case "shutdown":
                                TryWriteProto(protoOut, ser, new Dictionary<string, object>
                                {
                                    ["id"] = reqId,
                                    ["ok"] = true,
                                    ["bye"] = true
                                });
                                try { protoOut.Flush(); } catch { }
                                if (!ReferenceEquals(protoOut, Console.Out))
                                {
                                    try { protoOut.Dispose(); } catch { }
                                }
                                if (!WaitForDetachedEdiabasOnExit(ediabas, "Shutdown requested"))
                                    return 2;
                                return 0;
                            default:
                                res = new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Unknown cmd: {cmd}" };
                                break;
                        }

                        res["id"] = reqId;
                        WorkerContract.Stamp(res, req);
                        bool mutatingResultExecuted =
                            (mutatingEdiabasCmd && (res.ContainsKey("api_ok") || res.ContainsKey("elapsed_ms"))) ||
                            (mutatingTaCmd && (res.ContainsKey("exit_code") || (res.TryGetValue("ta_process_launched", out object tpl) && tpl is bool tplb && tplb)));
                        if (IsUnresolvedPayload(res))
                        {
                            bool busyHandle = ediabas.HasDetachedBusyHandle
                                || (res.TryGetValue("busy_dispatch_thread", out object bd) && bd is bool bdb && bdb)
                                || (res.TryGetValue("detach_worker", out object dw) && dw is bool dwb && dwb)
                                || (res.TryGetValue("process_left_running", out object plr) && plr is bool plrb && plrb);
                            if (!res.ContainsKey("busy_dispatch_thread"))
                                res["busy_dispatch_thread"] = busyHandle;
                            if (!res.ContainsKey("process_left_running"))
                                res["process_left_running"] = busyHandle;
                            if (!res.ContainsKey("worker_idle_after_unknown"))
                                res["worker_idle_after_unknown"] = !busyHandle;
                        }
                        if (!TrySerializeAndWriteResponse(
                            protoOut,
                            ser,
                            res,
                            reqId,
                            operationLabel,
                            forceUnknownOnSerializationError: mutatingResultExecuted || ediabas.HasDetachedBusyHandle,
                            detachWorker: ediabas.HasDetachedBusyHandle,
                            processLeftRunning: ediabas.HasDetachedBusyHandle))
                            break;
                    }
                    catch (UnresolvedEdiabasOperationException uex)
                    {
                        Console.Error.WriteLine($"[BmwIstaBridge] Unresolved EDIABAS operation for reqId={reqId} op={uex.Operation}: {uex}");
                        bool busy = uex.HandleDetachedBusy || ediabas.HasDetachedBusyHandle;
                        if (!TryWriteRawLine(protoOut, BuildMinimalUnknownJson(
                            reqId,
                            string.IsNullOrEmpty(uex.Operation) ? operationLabel : uex.Operation,
                            uex.Message,
                            busy,
                            busy)))
                            break;
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"[BmwIstaBridge] Unhandled exception for reqId={reqId}: {ex}");
                        // A handler exception after admission cannot certify that dispatch never happened.
                        if (ediabas.HasDetachedBusyHandle || mutatingTaCmd || mutatingEdiabasCmd)
                        {
                            bool busy = ediabas.HasDetachedBusyHandle || mutatingTaCmd;
                            if (!TryWriteRawLine(protoOut, BuildMinimalUnknownJson(
                                reqId,
                                operationLabel,
                                $"Unconfirmed worker result after admission ({ex.GetType().Name}: {ex.Message})",
                                detachWorker: busy,
                                processLeftRunning: busy)))
                                break;
                        }
                        else if (!TryWriteRawLine(protoOut, BuildMinimalResolvedErrorJson(reqId, ex.Message, ex.GetType().Name)))
                        {
                            break;
                        }
                    }
                }
                try { protoOut.Flush(); } catch { }
                if (!ReferenceEquals(protoOut, Console.Out))
                {
                    try { protoOut.Dispose(); } catch { }
                }
                if (!WaitForDetachedEdiabasOnExit(ediabas, "Client disconnected"))
                    return 2;
            }
            return 0;
        }

        private static bool WaitForDetachedEdiabasOnExit(EdiabasBridge ediabas, string contextLabel)
        {
            if (!ediabas.HasDetachedBusyHandle)
                return true;

            Console.Error.WriteLine($"[BmwIstaBridge] {contextLabel} while native EDIABAS handle is still APIBUSY; waiting without timeout until native completion (#006 [P1]).");
            int unreadableFailures = 0;
            const int maxUnreadableFailures = 20;
            while (ediabas.HasDetachedBusyHandle)
            {
                if (ediabas.WaitForDetachedBusyHandle(-1))
                    return true;
                if (ediabas.HasDetachedBusyHandle)
                {
                    unreadableFailures++;
                    if (unreadableFailures == 1)
                    {
                        Console.Error.WriteLine($"[BmwIstaBridge] Native EDIABAS handle state unreadable ({contextLabel}) while detached busy handle is still active; retrying before bounded exit.");
                    }
                    if (unreadableFailures >= maxUnreadableFailures)
                    {
                        Console.Error.WriteLine($"[BmwIstaBridge] Native EDIABAS handle remained unreadable after {maxUnreadableFailures} attempts ({contextLabel}); exiting with code 2.");
                        return false;
                    }
                    Thread.Sleep(500);
                }
            }
            return true;
        }

        internal static string EscapeJsonString(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var sb = new StringBuilder(s.Length + 16);
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || char.IsSurrogate(c))
                            sb.AppendFormat(CultureInfo.InvariantCulture, "\\u{0:x4}", (int)c);
                        else
                            sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        internal static string BuildMinimalUnknownJson(
            string reqId,
            string operation,
            string error,
            bool detachWorker,
            bool processLeftRunning)
        {
            int pid = System.Diagnostics.Process.GetCurrentProcess().Id;
            string safeErr = string.IsNullOrWhiteSpace(error)
                ? "Post-start result loss; execution state is UNKNOWN."
                : error;
            if (safeErr.Length > 1000) safeErr = safeErr.Substring(0, 1000) + "...";
            bool busyDispatch = detachWorker || processLeftRunning;
            bool idleAfterUnknown = !busyDispatch;
            return string.Format(
                CultureInfo.InvariantCulture,
                "{{\"id\":\"{0}\",\"ok\":false,\"execution_state\":\"UNKNOWN\",\"execution_outcome\":\"UNKNOWN\",\"unresolved\":true,\"error_code\":\"ERR_EXECUTION_STATE_UNKNOWN\",\"error_code_str\":\"ERR_EXECUTION_STATE_UNKNOWN\",\"pid\":{1},\"process_name\":\"BmwIstaBridge.exe\",\"operation\":\"{2}\",\"detach_worker\":{3},\"process_left_running\":{4},\"busy_dispatch_thread\":{5},\"worker_idle_after_unknown\":{6},\"error\":\"{7}\"}}",
                EscapeJsonString(reqId),
                pid,
                EscapeJsonString(operation),
                detachWorker ? "true" : "false",
                processLeftRunning ? "true" : "false",
                busyDispatch ? "true" : "false",
                idleAfterUnknown ? "true" : "false",
                EscapeJsonString(safeErr));
        }

        private static string BuildMinimalResolvedErrorJson(string reqId, string error, string errorType)
        {
            string safeErr = string.IsNullOrWhiteSpace(error) ? "Unhandled worker error." : error;
            if (safeErr.Length > 1000) safeErr = safeErr.Substring(0, 1000) + "...";
            return string.Format(
                CultureInfo.InvariantCulture,
                "{{\"id\":\"{0}\",\"ok\":false,\"error\":\"{1}\",\"error_type\":\"{2}\"}}",
                EscapeJsonString(reqId),
                EscapeJsonString(safeErr),
                EscapeJsonString(errorType));
        }

        private static bool IsUnresolvedPayload(Dictionary<string, object> res)
        {
            if (res == null) return false;
            if (res.TryGetValue("unresolved", out object u) && u is bool ub && ub) return true;
            if (res.TryGetValue("detach_worker", out object d) && d is bool db && db) return true;
            if (res.TryGetValue("process_left_running", out object p) && p is bool pb && pb) return true;
            if (res.TryGetValue("execution_state", out object es) && es != null &&
                string.Equals(es.ToString().Trim(), "UNKNOWN", StringComparison.OrdinalIgnoreCase))
                return true;
            if (res.TryGetValue("execution_outcome", out object eo) && eo != null &&
                string.Equals(eo.ToString().Trim(), "UNKNOWN", StringComparison.OrdinalIgnoreCase))
                return true;
            if (res.TryGetValue("error_code", out object ec) && ec != null &&
                string.Equals(ec.ToString().Trim(), "ERR_EXECUTION_STATE_UNKNOWN", StringComparison.OrdinalIgnoreCase))
                return true;
            return false;
        }

        private static bool TryWriteRawLine(TextWriter protoOut, string line)
        {
            try
            {
                protoOut.WriteLine(line);
                protoOut.Flush();
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        internal static bool TrySerializeAndWriteResponse(
            TextWriter protoOut,
            JavaScriptSerializer ser,
            Dictionary<string, object> payload,
            string reqId,
            string operation,
            bool forceUnknownOnSerializationError,
            bool detachWorker,
            bool processLeftRunning)
        {
            string serialized;
            try
            {
                serialized = ser.Serialize(payload);
            }
            catch (Exception serEx)
            {
                Console.Error.WriteLine($"[BmwIstaBridge] JSON serialization failed for reqId={reqId} op={operation}: {serEx}");
                bool isUnresolved = forceUnknownOnSerializationError || IsUnresolvedPayload(payload);
                if (isUnresolved)
                {
                    bool effDetach = detachWorker || (payload != null && payload.TryGetValue("detach_worker", out object dv) && dv is bool db && db);
                    bool effLeft = processLeftRunning || effDetach || (payload != null && payload.TryGetValue("process_left_running", out object pv) && pv is bool pb && pb);
                    return TryWriteRawLine(protoOut, BuildMinimalUnknownJson(
                        reqId,
                        operation,
                        $"JSON serialization failed after execution ({serEx.GetType().Name}: {serEx.Message})",
                        effDetach,
                        effLeft));
                }
                return TryWriteRawLine(protoOut, BuildMinimalResolvedErrorJson(
                    reqId,
                    $"JSON serialization failed ({serEx.GetType().Name}: {serEx.Message})",
                    serEx.GetType().Name));
            }
            return TryWriteRawLine(protoOut, serialized);
        }

        private static bool TryWriteProto(TextWriter protoOut, JavaScriptSerializer ser, Dictionary<string, object> payload)
        {
            try
            {
                protoOut.WriteLine(ser.Serialize(payload));
                protoOut.Flush();
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        private static string GetStr(Dictionary<string, object> d, string key, string def = "")
        {
            if (d == null || !d.TryGetValue(key, out object v) || v == null) return def;
            return Convert.ToString(v, CultureInfo.InvariantCulture) ?? def;
        }

        private static int GetInt(Dictionary<string, object> d, string key, int def = 0)
        {
            if (d == null || !d.TryGetValue(key, out object v) || v == null) return def;
            if (v is int iv) return iv;
            if (v is long lv && lv >= int.MinValue && lv <= int.MaxValue) return (int)lv;
            if (v is double dv && !double.IsNaN(dv) && !double.IsInfinity(dv) && dv >= int.MinValue && dv <= int.MaxValue)
                return (int)Math.Round(dv);
            if (v is decimal decv && decv >= int.MinValue && decv <= int.MaxValue)
                return (int)Math.Round(decv);
            string s = Convert.ToString(v, CultureInfo.InvariantCulture);
            if (int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n))
                return n;
            if (double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out double d2)
                && !double.IsNaN(d2) && !double.IsInfinity(d2) && d2 >= int.MinValue && d2 <= int.MaxValue)
                return (int)Math.Round(d2);
            return def;
        }

        private static bool GetBool(Dictionary<string, object> d, string key, bool def = false)
        {
            if (d == null || !d.TryGetValue(key, out object v) || v == null) return def;
            if (v is bool b) return b;
            if (v is int iv) return iv != 0;
            if (v is long lv) return lv != 0;
            if (v is decimal decv) return decv != 0m;
            if (v is double dv && !double.IsNaN(dv) && !double.IsInfinity(dv)) return dv != 0.0;
            string s = Convert.ToString(v, CultureInfo.InvariantCulture).Trim();
            if (bool.TryParse(s, out bool parsed)) return parsed;
            if (s == "1") return true;
            if (s == "0") return false;
            return def;
        }

        private static List<object> GetObjList(Dictionary<string, object> d, string key)
        {
            var result = new List<object>();
            if (d == null || !d.TryGetValue(key, out object v) || v == null) return result;
            if (v is string s)
            {
                if (!string.IsNullOrWhiteSpace(s))
                {
                    foreach (var part in s.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string t = part.Trim();
                        if (t.Length > 0) result.Add(t);
                    }
                }
                return result;
            }
            if (v is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (item == null) continue;
                    if (item is Dictionary<string, object> dict)
                        result.Add(dict);
                    else
                    {
                        string t = item.ToString().Trim();
                        if (t.Length > 0) result.Add(t);
                    }
                }
            }
            return result;
        }

        private static List<Dictionary<string, object>> GetDictList(Dictionary<string, object> d, string key)
        {
            var result = new List<Dictionary<string, object>>();
            if (d == null || !d.TryGetValue(key, out object v) || v == null) return result;
            if (v is IEnumerable seq && !(v is string))
            {
                foreach (var item in seq)
                {
                    if (item is Dictionary<string, object> dict)
                        result.Add(dict);
                }
            }
            return result;
        }
    }
}

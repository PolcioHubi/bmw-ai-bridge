using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace BmwIstaBridge
{
    public sealed partial class IstaOperationBridge
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public uint dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public uint dwProcessId;
            public uint dwThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(SafeHandle hObject, uint dwMask, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        private static readonly HashSet<string> TargetVinLeafKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "vin", "vinlong", "vin_long", "fgnr", "fg_nr", "vehiclevin", "vehicle_vin"
        };

        public Dictionary<string, object> RunTestAutomation(
            string configJsonPath,
            bool dryRun = true,
            int timeoutSec = 300,
            byte[] verifiedConfigBytes = null,
            bool isReadOnlyConfig = false,
            string expectedVin = "",
            bool hasExpectedVinParam = false,
            bool preLaunchSnapshotComplete = true)
        {
            var taExe = Path.Combine(_releaseDir, "TestAutomation.exe");
            if (!File.Exists(taExe))
                return new Dictionary<string, object> { ["ok"] = false, ["ta_process_launched"] = false, ["execution_outcome"] = "NOT_SENT", ["error"] = $"TestAutomation.exe not found at {taExe}" };
            if (string.IsNullOrWhiteSpace(configJsonPath) ||
                configJsonPath.IndexOfAny(new[] { '"', '\n', '\r', '\0' }) >= 0 ||
                HasUnsafePathSyntax(configJsonPath) ||
                HasUnsafeConfigReparsePoint(configJsonPath))
                return new Dictionary<string, object> { ["ok"] = false, ["ta_process_launched"] = false, ["execution_outcome"] = "NOT_SENT", ["error"] = "Invalid characters, reparse-point, or unsafe syntax in config_json_path" };
            if (!File.Exists(configJsonPath))
                return new Dictionary<string, object> { ["ok"] = false, ["ta_process_launched"] = false, ["execution_outcome"] = "NOT_SENT", ["error"] = $"Config JSON not found: {configJsonPath}" };

            // Bounded 16 MiB + 1 byte read via FileStream before UTF-8 decoding if WorkerSafetyGuard didn't supply verifiedConfigBytes
            byte[] effCfgBytes = verifiedConfigBytes;
            if (effCfgBytes == null || effCfgBytes.Length == 0)
            {
                if (!WorkerSafetyGuard.TryReadBoundedFileBytes(
                    configJsonPath,
                    WorkerSafetyGuard.MaxConfigBytes,
                    out effCfgBytes,
                    out bool exceededCap,
                    out long observedLen,
                    out string readErr))
                {
                    if (exceededCap)
                    {
                        return new Dictionary<string, object>
                        {
                            ["ok"] = false,
                            ["blocked_by_safety"] = true,
                            ["error_code"] = "ERR_SAFETY_BLOCKED",
                            ["error"] = $"SimulationConfig JSON exceeds 16 MiB limit ({observedLen} bytes)."
                        };
                    }
                    return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Failed to read config JSON: {readErr}" };
                }
            }

            // Eliminate TOCTOU: decode and parse effCfgBytes ONCE (BOM-stripped, strict UTF-8, fail-closed on parse/nesting errors!)
            string cfgTextUtf8;
            try
            {
                cfgTextUtf8 = WorkerSafetyGuard.DecodeUtf8StripBom(effCfgBytes);
            }
            catch (Exception ex)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["blocked_by_safety"] = true,
                    ["error_code"] = "ERR_SAFETY_BLOCKED",
                    ["error"] = $"Failed to decode SimulationConfig JSON as UTF-8 (fail-closed): {ex.Message}"
                };
            }

            if (!TryParseAndExtractConfigOutputDirs(cfgTextUtf8, out object parsedConfigObj, out string configuredResultDir, out List<string> extraOutputDirs, out string dirParseErr))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["blocked_by_safety"] = true,
                    ["error_code"] = "ERR_SAFETY_BLOCKED",
                    ["error"] = $"Failed to inspect output directories in SimulationConfig JSON (fail-closed): {dirParseErr}"
                };
            }
            if (!string.IsNullOrWhiteSpace(configuredResultDir))
                extraOutputDirs.Add(configuredResultDir);
            foreach (var outDirCand in extraOutputDirs)
            {
                if (HasUnsafePathSyntax(outDirCand) || !IsPathUnderAllowedWriteRoots(outDirCand))
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["blocked_by_safety"] = true,
                        ["error_code"] = "ERR_SAFETY_BLOCKED",
                        ["error"] = $"Output directory '{outDirCand}' in SimulationConfig JSON must reside under the bridge exports directory, %TEMP%, or ISTA protocols directory."
                    };
                }
            }

            if (dryRun)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = true,
                    ["dry_run"] = true,
                    ["command"] = new[] { taExe, "-simulationconfig", configJsonPath },
                    ["working_dir"] = _releaseDir,
                    ["result_dir"] = configuredResultDir
                };
            }

            // [P0] C08 & [P1] C09: Mutating TA pre-flight BEFORE launching TestAutomation.exe!
            bool isMutating = !isReadOnlyConfig;
            if (isMutating)
            {
                if (string.IsNullOrWhiteSpace(configuredResultDir))
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["blocked_by_safety"] = true,
                        ["ta_process_launched"] = false,
                        ["execution_outcome"] = "NOT_SENT",
                        ["error_code"] = "ERR_SAFETY_BLOCKED",
                        ["error"] = "Mutating TestAutomation config must specify a non-empty TestAutomationResult directory before execution."
                    };
                }
                if (!ValidateMutatingTargetVin(parsedConfigObj, expectedVin, hasExpectedVinParam, out string vinErr))
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["blocked_by_safety"] = true,
                        ["ta_process_launched"] = false,
                        ["execution_outcome"] = "NOT_SENT",
                        ["error_code"] = "ERR_SAFETY_BLOCKED",
                        ["error"] = vinErr
                    };
                }
            }

            // Eliminate TOCTOU: when WorkerSafetyGuard validated the bytes in memory, execute an immutable temp snapshot
            // of those exact bytes instead of re-passing a mutable caller path!
            string execConfigPath = configJsonPath;
            string tempSnapshotPath = null;
            string mutLogPath = null;
            bool leftRunning = false;
            bool launched = false;
            bool processExited = false;
            int launchedPid = -1;
            bool sawStreamedConsoleError = false;
            bool sawSkippedAction = false;
            try
            {
                if (verifiedConfigBytes != null && verifiedConfigBytes.Length > 0)
                {
                    string snapDir = Path.Combine(Path.GetTempPath(), "bmw-ai-bridge-ta-verified");
                    Directory.CreateDirectory(snapDir);
                    tempSnapshotPath = Path.Combine(snapDir, $"ta_verified_{Guid.NewGuid():N}.json");
                    File.WriteAllBytes(tempSnapshotPath, verifiedConfigBytes);
                    execConfigPath = tempSnapshotPath;
                }

                // [P1] C10, #20, #28: Snapshot pre-existing files in result directory BEFORE launching TestAutomation.exe
                // with full completeness tracking (never subtract 2 seconds from startUtc, never ignore directory/stat errors!).
                DirectorySnapshotResult preRunSnap = null;
                if (!string.IsNullOrWhiteSpace(configuredResultDir))
                {
                    preRunSnap = SnapshotDirectoryFiles(configuredResultDir);
                }
                bool workerPreSnapshotComplete = preRunSnap == null || preRunSnap.Complete;
                bool preSnapshotComplete = preLaunchSnapshotComplete && workerPreSnapshotComplete;
                if (isMutating && !preSnapshotComplete)
                {
                    var preOmissions = new List<string>();
                    if (!preLaunchSnapshotComplete)
                        preOmissions.Add("caller_pre_launch_snapshot_incomplete");
                    if (preRunSnap != null)
                        preOmissions.AddRange(preRunSnap.Omissions);
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error_code"] = "ERR_TA_SNAPSHOT_INCOMPLETE",
                        ["error"] = $"Pre-launch result directory snapshot is incomplete (caller_complete={preLaunchSnapshotComplete}, worker_complete={workerPreSnapshotComplete}); refusing to launch mutating TestAutomation.",
                        ["ta_process_launched"] = false,
                        ["execution_outcome"] = "NOT_SENT",
                        ["execution_confirmed"] = false,
                        ["result_dir"] = configuredResultDir,
                        ["pre_snapshot_complete"] = false,
                        ["snapshot_errors"] = preRunSnap != null ? preRunSnap.Errors : new List<string>(),
                        ["snapshot_omissions"] = preOmissions
                    };
                }
                bool dedicatedRunDir = preRunSnap != null && (!preRunSnap.DirExisted || (preRunSnap.Complete && preRunSnap.Entries.Count == 0));
                DateTime runStartedUtc = DateTime.UtcNow;
                int clampedSec = Math.Max(10, Math.Min(timeoutSec, 7200));
                int waitMs = clampedSec * 1000;
                int exitCode = -1;
                string stdoutTail = "";
                string stderrTail = "";
                string logScanStatus = "clean";
                string logScanError = null;
                bool logScanIncomplete = false;

                if (isReadOnlyConfig)
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = taExe,
                        Arguments = $"-simulationconfig \"{execConfigPath}\"",
                        WorkingDirectory = _releaseDir,
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true
                    };

                    var stdoutRing = new Queue<string>();
                    var stderrRing = new Queue<string>();
                    var outLock = new object();
                    bool streamedStdoutError = false;
                    bool streamedStderrError = false;
                    string stdoutReaderErr = null;
                    string stderrReaderErr = null;
                    var streamScanReasons = new List<string>();

                    using (var outDone = new ManualResetEventSlim(false))
                    using (var errDone = new ManualResetEventSlim(false))
                    using (var proc = new Process { StartInfo = psi })
                    {
                        proc.OutputDataReceived += (s, e) =>
                        {
                            try
                            {
                                if (e.Data == null)
                                {
                                    try { outDone.Set(); } catch { }
                                    return;
                                }
                                lock (outLock)
                                {
                                    if (LineIndicatesConsoleError(e.Data, false))
                                        streamedStdoutError = true;
                                    if (LineIndicatesSkippedAction(e.Data))
                                        sawSkippedAction = true;
                                    stdoutRing.Enqueue(e.Data);
                                    while (stdoutRing.Count > 200) stdoutRing.Dequeue();
                                }
                            }
                            catch (Exception ex)
                            {
                                lock (outLock)
                                {
                                    if (stdoutReaderErr == null)
                                        stdoutReaderErr = $"{ex.GetType().Name}: {ex.Message}";
                                }
                            }
                        };
                        proc.ErrorDataReceived += (s, e) =>
                        {
                            try
                            {
                                if (e.Data == null)
                                {
                                    try { errDone.Set(); } catch { }
                                    return;
                                }
                                lock (outLock)
                                {
                                    if (LineIndicatesConsoleError(e.Data, true))
                                        streamedStderrError = true;
                                    stderrRing.Enqueue(e.Data);
                                    while (stderrRing.Count > 200) stderrRing.Dequeue();
                                }
                            }
                            catch (Exception ex)
                            {
                                lock (outLock)
                                {
                                    if (stderrReaderErr == null)
                                        stderrReaderErr = $"{ex.GetType().Name}: {ex.Message}";
                                }
                            }
                        };

                        if (!proc.Start())
                            return new Dictionary<string, object> { ["ok"] = false, ["ta_process_launched"] = false, ["execution_outcome"] = "NOT_SENT", ["error"] = "Failed to start TestAutomation.exe process." };
                        launched = true;
                        launchedPid = proc.Id;
                        try { proc.BeginOutputReadLine(); }
                        catch (Exception ex) { streamScanReasons.Add($"stdout_begin_read_exception:{ex.GetType().Name}:{ex.Message}"); }
                        try { proc.BeginErrorReadLine(); }
                        catch (Exception ex) { streamScanReasons.Add($"stderr_begin_read_exception:{ex.GetType().Name}:{ex.Message}"); }

                        bool exited = proc.WaitForExit(waitMs);
                        if (!exited)
                        {
                            int pid = -1;
                            try { pid = proc.Id; } catch { }
                            // Read-only workflow timed out: terminate process tree and VERIFY both parent & child tree exit (#30)!
                            bool killedOk = KillProcessTree(proc, out bool parentExited, out bool treeTerminated);
                            try { proc.CancelOutputRead(); } catch { }
                            try { proc.CancelErrorRead(); } catch { }
                            if (!killedOk || !treeTerminated)
                            {
                                leftRunning = true;
                                return new Dictionary<string, object>
                                {
                                    ["ok"] = false,
                                    ["timed_out"] = true,
                                    ["ta_process_launched"] = true,
                                    ["execution_state"] = "UNKNOWN",
                                    ["execution_outcome"] = "UNKNOWN",
                                    ["unresolved"] = true,
                                    ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                                    ["process_left_running"] = true,
                                    ["parent_exited"] = parentExited,
                                    ["tree_terminated"] = false,
                                    ["killed_read_only_timeout"] = false,
                                    ["pid"] = pid,
                                    ["process_name"] = "TestAutomation.exe",
                                    ["error"] = $"Read-only TestAutomation.exe timed out after {clampedSec}s and its process tree could NOT be confirmed terminated (parent_exited={parentExited}, tree_terminated=false)."
                                };
                            }
                            return new Dictionary<string, object>
                            {
                                ["ok"] = false,
                                ["timed_out"] = true,
                                ["ta_process_launched"] = true,
                                ["process_left_running"] = false,
                                ["parent_exited"] = true,
                                ["tree_terminated"] = true,
                                ["killed_read_only_timeout"] = true,
                                ["pid"] = pid,
                                ["error"] = $"Read-only TestAutomation.exe timed out after {clampedSec}s and was terminated."
                            };
                        }

                        // Wait up to 1000ms for async stdout/stderr EOF callbacks to flush final buffered lines (#21: check BOTH booleans & exceptions!)
                        bool stdoutEof = false;
                        bool stderrEof = false;
                        try
                        {
                            stdoutEof = outDone.Wait(1000);
                            if (!stdoutEof)
                                streamScanReasons.Add("stdout_eof_timeout");
                        }
                        catch (Exception ex)
                        {
                            streamScanReasons.Add($"stdout_wait_exception:{ex.GetType().Name}:{ex.Message}");
                        }
                        try
                        {
                            stderrEof = errDone.Wait(1000);
                            if (!stderrEof)
                                streamScanReasons.Add("stderr_eof_timeout");
                        }
                        catch (Exception ex)
                        {
                            streamScanReasons.Add($"stderr_wait_exception:{ex.GetType().Name}:{ex.Message}");
                        }
                        if (!stdoutEof) { try { proc.CancelOutputRead(); } catch { } }
                        if (!stderrEof) { try { proc.CancelErrorRead(); } catch { } }

                        string[] outSnap;
                        string[] errSnap;
                        string capturedOutErr;
                        string capturedErrErr;
                        lock (outLock)
                        {
                            outSnap = stdoutRing.ToArray();
                            errSnap = stderrRing.ToArray();
                            if (streamedStdoutError || streamedStderrError)
                                sawStreamedConsoleError = true;
                            capturedOutErr = stdoutReaderErr;
                            capturedErrErr = stderrReaderErr;
                        }
                        if (capturedOutErr != null)
                            streamScanReasons.Add($"stdout_reader_exception:{capturedOutErr}");
                        if (capturedErrErr != null)
                            streamScanReasons.Add($"stderr_reader_exception:{capturedErrErr}");
                        if (streamScanReasons.Count > 0)
                        {
                            logScanIncomplete = true;
                            logScanError = string.Join("; ", streamScanReasons);
                            logScanStatus = "incomplete";
                        }
                        stdoutTail = outSnap.Length <= 50 ? string.Join("\n", outSnap) : string.Join("\n", outSnap.Skip(outSnap.Length - 50));
                        stderrTail = errSnap.Length <= 30 ? string.Join("\n", errSnap) : string.Join("\n", errSnap.Skip(errSnap.Length - 30));
                        processExited = true;
                        exitCode = proc.ExitCode;
                    }
                }
                else
                {
                    // For live MUTATING TestAutomation runs, redirect stdout+stderr to a temp log file via inherited
                    // Win32 file handle (NOT an anonymous pipe owned by BmwIstaBridge.exe) so ERROR_BROKEN_PIPE never
                    // occurs if the worker detaches on timeout, while preserving console ActionException / ERROR: detection!
                    const uint HANDLE_FLAG_INHERIT = 0x00000001u;
                    const uint STARTF_USESTDHANDLES = 0x00000100u;
                    const uint CREATE_NO_WINDOW = 0x08000000u;
                    const uint WAIT_OBJECT_0 = 0x00000000u;

                    string logDir = Path.Combine(Path.GetTempPath(), "bmw-ai-bridge-ta-logs");
                    Directory.CreateDirectory(logDir);
                    mutLogPath = Path.Combine(logDir, $"ta_mut_{Guid.NewGuid():N}.log");

                    PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
                    bool started = false;
                    try
                    {
                        using (var fs = new FileStream(mutLogPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                        {
                            if (!SetHandleInformation(fs.SafeFileHandle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
                            {
                                int err = Marshal.GetLastWin32Error();
                                return new Dictionary<string, object> { ["ok"] = false, ["ta_process_launched"] = false, ["execution_outcome"] = "NOT_SENT", ["error"] = $"SetHandleInformation failed for TestAutomation log (Win32={err})." };
                            }
                            IntPtr logHandle = fs.SafeFileHandle.DangerousGetHandle();
                            var si = new STARTUPINFO
                            {
                                cb = Marshal.SizeOf(typeof(STARTUPINFO)),
                                dwFlags = STARTF_USESTDHANDLES,
                                hStdInput = IntPtr.Zero,
                                hStdOutput = logHandle,
                                hStdError = logHandle
                            };
                            var cmdLine = new StringBuilder($"\"{taExe}\" -simulationconfig \"{execConfigPath}\"");
                            started = CreateProcessW(
                                taExe,
                                cmdLine,
                                IntPtr.Zero,
                                IntPtr.Zero,
                                true,
                                CREATE_NO_WINDOW,
                                IntPtr.Zero,
                                _releaseDir,
                                ref si,
                                out pi);
                            if (!started)
                            {
                                int err = Marshal.GetLastWin32Error();
                                return new Dictionary<string, object> { ["ok"] = false, ["ta_process_launched"] = false, ["execution_outcome"] = "NOT_SENT", ["error"] = $"Failed to start TestAutomation.exe process (Win32={err})." };
                            }
                            launched = true;
                            launchedPid = unchecked((int)pi.dwProcessId);
                        }
                        uint waitRes = WaitForSingleObject(pi.hProcess, (uint)waitMs);
                        if (waitRes != WAIT_OBJECT_0)
                        {
                            // NEVER hard-kill a live mutating TestAutomation run: it may be mid-way through an ECU routine,
                            // coding or programming step. Signal client to detach worker handle WITHOUT taskkill /T /F!
                            leftRunning = true;
                            int pid = (int)pi.dwProcessId;
                            return new Dictionary<string, object>
                            {
                                ["ok"] = false,
                                ["timed_out"] = true,
                                ["ta_process_launched"] = true,
                                ["execution_state"] = "UNKNOWN",
                                ["execution_outcome"] = "UNKNOWN",
                                ["unresolved"] = true,
                                ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                                ["process_left_running"] = true,
                                ["detach_worker"] = true,
                                ["pid"] = pid,
                                ["process_name"] = "TestAutomation.exe",
                                ["console_log_path"] = mutLogPath,
                                ["error"] = $"TestAutomation.exe did not finish within {clampedSec}s. The process was NOT terminated to avoid " +
                                            "interrupting a possibly active ECU procedure. Execution state is UNKNOWN: wait for it to finish, then " +
                                            "verify the ECU state (fault memory / ISTA) before any retry. Do not auto-retry."
                            };
                        }
                        processExited = true;
                        if (GetExitCodeProcess(pi.hProcess, out uint rawExit))
                        {
                            exitCode = unchecked((int)rawExit);
                        }
                    }
                    finally
                    {
                        if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
                        if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
                    }

                    var logScan = ScanConsoleLogFile(mutLogPath, 50, LogTailMaxBytes);
                    stdoutTail = logScan.Tail ?? "";
                    logScanStatus = logScan.StatusString;
                    logScanError = logScan.Error;
                    if (logScan.State == ConsoleLogScanState.ErrorDetected)
                        sawStreamedConsoleError = true;
                    else if (logScan.State == ConsoleLogScanState.Incomplete)
                        logScanIncomplete = true;
                }

                bool runOk = exitCode == 0;
                // TestAutomation.Program.Main returns void (exit code 0) even on ActionException / unhandled Exception,
                // printing "[yyyy-MM-dd HH:mm:ss] ERROR: ..." to stdout — detect across FULL stream, not only tail (#101)!
                bool hasConsoleError = sawStreamedConsoleError ||
                    (!string.IsNullOrEmpty(stdoutTail) && LineIndicatesConsoleError(stdoutTail, false)) ||
                    (!string.IsNullOrEmpty(stderrTail) && LineIndicatesConsoleError(stderrTail, true));
                if (hasConsoleError)
                {
                    runOk = false;
                    logScanStatus = "error_detected";
                }
                else if (logScanIncomplete)
                {
                    runOk = false;
                    logScanStatus = "incomplete";
                }

                var result = new Dictionary<string, object>
                {
                    ["ok"] = runOk,
                    ["ta_process_launched"] = true,
                    ["exit_code"] = exitCode,
                    ["stdout_tail"] = stdoutTail,
                    ["stderr_tail"] = stderrTail,
                    ["log_scan_status"] = logScanStatus
                };
                if (!string.IsNullOrEmpty(logScanError))
                {
                    result["log_scan_error"] = logScanError;
                }
                if (hasConsoleError)
                {
                    result["error"] = "TestAutomation.exe reported an error/exception on stdout/stderr despite exit code " + exitCode + ".";
                }
                else if (logScanIncomplete)
                {
                    result["execution_confirmed"] = false;
                    result["error"] = $"Required TestAutomation console log scan was incomplete ({logScanError}); execution cannot be confirmed. Do not auto-retry.";
                }

                if (!string.IsNullOrWhiteSpace(configuredResultDir))
                {
                    result["result_dir"] = configuredResultDir;
                    result["dedicated_run_dir"] = dedicatedRunDir;
                    result["pre_snapshot_complete"] = preSnapshotComplete;
                    if (Directory.Exists(LongPath(configuredResultDir)))
                    {
                        var parsed = ParseTestAutomationResult(
                            configuredResultDir,
                            minModifiedUtc: !preSnapshotComplete ? (DateTime?)runStartedUtc : null,
                            preRunSnapshot: preRunSnap?.Entries,
                            requirePositiveCompletion: true,
                            preRunSnapshotComplete: preSnapshotComplete,
                            preRunSnapshotErrors: preRunSnap?.Errors,
                            preRunSnapshotOmissions: preRunSnap?.Omissions,
                            dedicatedRunDir: dedicatedRunDir,
                            vehicleReportProof: isReadOnlyConfig
                                ? BuildVehicleReportProof(parsedConfigObj, cfgTextUtf8, expectedVin, sawSkippedAction)
                                : null);
                        result["parsed_results"] = parsed;
                        bool postSnapshotComplete = parsed.TryGetValue("post_snapshot_complete", out object post) && post is bool psc && psc;
                        result["post_snapshot_complete"] = postSnapshotComplete;
                        if (parsed.ContainsKey("snapshot_errors"))
                            result["snapshot_errors"] = parsed["snapshot_errors"];
                        if (parsed.ContainsKey("snapshot_omissions"))
                            result["snapshot_omissions"] = parsed["snapshot_omissions"];
                        if (parsed.ContainsKey("final_report_file"))
                            result["final_report_file"] = parsed["final_report_file"];
                        if (parsed.ContainsKey("correlated_report_files"))
                            result["correlated_report_files"] = parsed["correlated_report_files"];

                        string pStatus = parsed.ContainsKey("status") && parsed["status"] != null ? parsed["status"].ToString() : "";
                        bool parsedNotOk = parsed.ContainsKey("ok") && parsed["ok"] is bool pok && !pok;
                        bool parsedPartial = parsed.ContainsKey("partial") && parsed["partial"] is bool pp && pp;
                        int skippedSources = parsed.ContainsKey("skipped_source_files") && parsed["skipped_source_files"] is int sf ? sf : 0;
                        bool positiveCompletion = parsed.ContainsKey("positive_completion") && parsed["positive_completion"] is bool pc && pc;
                        bool execConfirmed = parsed.ContainsKey("execution_confirmed") && parsed["execution_confirmed"] is bool ec && ec;
                        bool snapshotUncertain = !preSnapshotComplete || !postSnapshotComplete;

                        if (skippedSources > 0 || parsedPartial || snapshotUncertain)
                        {
                            result["partial"] = true;
                            result["skipped_source_files"] = skippedSources;
                        }

                        bool missingPositiveProof = !positiveCompletion;
                        if (parsedNotOk || parsedPartial || skippedSources > 0 || !execConfirmed || missingPositiveProof ||
                            snapshotUncertain || logScanIncomplete || hasConsoleError ||
                            pStatus == "error" || pStatus == "parse_error" || pStatus == "empty" ||
                            pStatus == "unparsed_files_only" || pStatus == "cancelled" || pStatus == "incomplete" ||
                            pStatus == "not_found" || pStatus == "partial")
                        {
                            result["ok"] = false;
                            result["execution_confirmed"] = false;
                            if (!result.ContainsKey("error"))
                            {
                                if (snapshotUncertain)
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but result directory snapshot was incomplete (pre_complete={preSnapshotComplete}, post_complete={postSnapshotComplete}); report correlation cannot be confirmed.";
                                else if (skippedSources > 0 || parsedPartial || pStatus == "partial")
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but {skippedSources} report source file(s) were skipped/uninspected (partial result; execution NOT confirmed).";
                                else if (pStatus == "empty")
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but generated no fresh post-start report files in result_dir.";
                                else if (parsed.ContainsKey("unrecognized_step_statuses"))
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but the report holds step status(es) with an unknown meaning ({string.Join(", ", (List<string>)parsed["unrecognized_step_statuses"])}); execution NOT confirmed.";
                                else if (parsed.ContainsKey("vehicle_report_objections"))
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but the ISTA vehicle report does not confirm this run: {string.Join("; ", (List<string>)parsed["vehicle_report_objections"])}.";
                                else if (isMutating && !positiveCompletion && (pStatus == "ok" || pStatus == "completed_with_faults")
                                         && parsed.TryGetValue("vehicle_report_found", out object vr) && vr is bool vrb && vrb)
                                {
                                    result["error"] = NoStepProofNote;
                                    result["no_step_proof_in_report"] = true;
                                }
                                else if (parsed.ContainsKey("completion_only_in_logs") && !positiveCompletion && (pStatus == "ok" || pStatus == "completed_with_faults"))
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but only a log or text file claims positive completion; an XML, JSON or HTML report is required.";
                                else if (missingPositiveProof && (pStatus == "ok" || pStatus == "completed_with_faults"))
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but post-start report lacked run-level positive completion proof (step/ECU status alone is insufficient).";
                                else
                                    result["error"] = $"TestAutomation exited with code {exitCode}, but parsed report status is '{pStatus}'.";
                            }
                        }
                        else if (result["ok"] is bool curOk && curOk)
                        {
                            result["execution_confirmed"] = true;
                        }
                        else
                        {
                            result["execution_confirmed"] = false;
                        }
                    }
                    else
                    {
                        result["post_snapshot_complete"] = false;
                        result["snapshot_errors"] = preRunSnap != null ? preRunSnap.Errors : new List<string>();
                        var omissions = new List<string>();
                        if (preRunSnap != null) omissions.AddRange(preRunSnap.Omissions);
                        omissions.Add("result_dir_not_created");
                        result["snapshot_omissions"] = omissions;
                        result["final_report_file"] = null;
                        result["correlated_report_files"] = new List<string>();
                        result["ok"] = false;
                        result["execution_confirmed"] = false;
                        if (!result.ContainsKey("error"))
                            result["error"] = $"TestAutomation exited with code {exitCode}, but configured result_dir was not created: {configuredResultDir}";
                    }
                }
                else if (isMutating)
                {
                    result["ok"] = false;
                    result["execution_confirmed"] = false;
                    if (!result.ContainsKey("error"))
                        result["error"] = $"Mutating TestAutomation exited with code {exitCode}, but no TestAutomationResult directory was configured to verify completion.";
                }

                // #27: Classify 4-state execution_outcome after process launch.
                bool finalOk = result.TryGetValue("ok", out object fOkObj) && fOkObj is bool fOk && fOk;
                bool finalConfirmed = result.TryGetValue("execution_confirmed", out object fEcObj) && fEcObj is bool fEc && fEc;
                if (finalOk && (!isMutating || finalConfirmed))
                {
                    result["execution_outcome"] = "CONFIRMED_OK";
                    result["unresolved"] = false;
                }
                // A failed step or cancellation cannot prove that no ECU changes occurred.
                else if (isMutating)
                {
                    result["ok"] = false;
                    result["execution_confirmed"] = false;
                    result["execution_state"] = "UNKNOWN";
                    result["execution_outcome"] = "UNKNOWN";
                    result["unresolved"] = true;
                    result["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN";
                    result["process_left_running"] = false;
                }
                else
                {
                    // The process ended and could not change anything, but nothing proves that the read-only run did its job.
                    result["execution_outcome"] = "INCOMPLETE";
                    result["unresolved"] = false;
                }

                return result;
            }
            catch (Exception ex) when (launched)
            {
                leftRunning = !processExited;
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["ta_process_launched"] = true,
                    ["execution_confirmed"] = false,
                    ["execution_state"] = "UNKNOWN",
                    ["execution_outcome"] = "UNKNOWN",
                    ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                    ["unresolved"] = true,
                    ["process_left_running"] = leftRunning,
                    ["detach_worker"] = leftRunning,
                    ["pid"] = launchedPid,
                    ["process_name"] = "TestAutomation.exe",
                    ["console_log_path"] = mutLogPath,
                    ["error"] = $"TestAutomation failed after launch ({ex.GetType().Name}). Do not retry until verified."
                };
            }
            finally
            {
                if (!leftRunning && !string.IsNullOrEmpty(tempSnapshotPath))
                {
                    try { File.Delete(tempSnapshotPath); } catch { }
                }
                if (!leftRunning && !string.IsNullOrEmpty(mutLogPath))
                {
                    try { File.Delete(mutLogPath); } catch { }
                }
            }
        }

        private static DirectorySnapshotResult SnapshotDirectoryFiles(string rootDir)
        {
            var res = new DirectorySnapshotResult();
            if (string.IsNullOrWhiteSpace(rootDir))
            {
                res.DirExisted = false;
                res.Complete = true;
                return res;
            }
            if (File.Exists(LongPath(rootDir)))
            {
                res.DirExisted = false;
                res.Complete = false;
                res.ErrorCount = 1;
                res.Errors.Add($"not_a_directory({rootDir})");
                res.Omissions.Add("pre_result_dir_not_a_directory");
                return res;
            }
            if (!Directory.Exists(LongPath(rootDir)))
            {
                res.DirExisted = false;
                res.Complete = true;
                return res;
            }
            res.DirExisted = true;
            var existing = SafeWalkFilesWithDepthFlag(
                rootDir,
                "*.*",
                true,
                out res.DepthTruncated,
                out res.MaxFilesReached,
                out res.ErrorCount,
                res.Errors);
            foreach (var p in existing)
            {
                try
                {
                    string full = Path.GetFullPath(p);
                    var fi = new FileInfo(LongPath(full));
                    if (!fi.Exists) continue;
                    res.Entries[full] = new FileSnapshotEntry
                    {
                        LastWriteUtcTicks = fi.LastWriteTimeUtc.Ticks,
                        Length = fi.Length
                    };
                }
                catch (Exception ex)
                {
                    res.ErrorCount++;
                    if (res.Errors.Count < 50)
                        res.Errors.Add($"pre_stat({p}): {ex.GetType().Name}: {ex.Message}");
                }
            }
            if (res.DepthTruncated)
                res.Omissions.Add("pre_directory_depth_cap");
            if (res.MaxFilesReached)
                res.Omissions.Add("pre_walk_max_files_cap");
            if (res.ErrorCount > 0)
                res.Omissions.Add($"pre_snapshot_read_errors({res.ErrorCount})");
            res.Complete = !res.DepthTruncated && !res.MaxFilesReached && res.ErrorCount == 0;
            return res;
        }

        private static bool IsValidFullVin17(string raw, out string normalized)
        {
            normalized = (raw ?? "").Trim().ToUpperInvariant();
            if (normalized.Length != 17) return false;
            for (int i = 0; i < 17; i++)
            {
                char c = normalized[i];
                bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z' && c != 'I' && c != 'O' && c != 'Q');
                if (!ok) return false;
            }
            char first = normalized[0];
            for (int i = 1; i < 17; i++)
            {
                if (normalized[i] != first) return true;
            }
            return false;
        }

        private static bool IsTargetVinKey(string rawKey)
        {
            string kl = (rawKey ?? "").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(kl)) return false;
            int dot = kl.LastIndexOf('.');
            string leaf = dot >= 0 ? kl.Substring(dot + 1) : kl;
            return TargetVinLeafKeys.Contains(leaf);
        }

        private static bool CollectConfigVins(object node, HashSet<string> foundVins, List<string> violations, int depth)
        {
            if (depth > 16)
            {
                violations.Add("SimulationConfig JSON nesting depth exceeds limit (16) during target VIN verification.");
                return false;
            }
            if (node == null || node is string) return true;
            if (node is IDictionary dict)
            {
                string kvKey = null;
                object kvVal = null;
                bool hasKey = false;
                bool hasVal = false;
                foreach (DictionaryEntry kv in dict)
                {
                    string k = (kv.Key?.ToString() ?? "").Trim();
                    if (k.Equals("key", StringComparison.OrdinalIgnoreCase) && kv.Value is string ks)
                    {
                        hasKey = true;
                        kvKey = ks.Trim();
                    }
                    else if (k.Equals("value", StringComparison.OrdinalIgnoreCase))
                    {
                        hasVal = true;
                        kvVal = kv.Value;
                    }
                }
                bool isVinKvPair = hasKey && hasVal && IsTargetVinKey(kvKey);
                if (isVinKvPair)
                {
                    ValidateVinFieldValue(kvKey, kvVal, foundVins, violations);
                }

                foreach (DictionaryEntry kv in dict)
                {
                    string k = (kv.Key?.ToString() ?? "").Trim();
                    if (isVinKvPair && k.Equals("value", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (IsTargetVinKey(k))
                    {
                        ValidateVinFieldValue(k, kv.Value, foundVins, violations);
                    }
                    else if (kv.Value != null && !(kv.Value is string))
                    {
                        if (!CollectConfigVins(kv.Value, foundVins, violations, depth + 1))
                            return false;
                    }
                }
            }
            else if (node is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (!CollectConfigVins(item, foundVins, violations, depth + 1))
                        return false;
                }
            }
            return true;
        }

        private static void ValidateVinFieldValue(string fieldName, object rawVal, HashSet<string> foundVins, List<string> violations)
        {
            if (!(rawVal is string sv) || string.IsNullOrWhiteSpace(sv))
            {
                violations.Add($"Mutating TestAutomation config VIN field '{fieldName}' is empty or non-string; an explicit full 17-character VIN is required.");
                return;
            }
            if (!IsValidFullVin17(sv, out string normVin))
            {
                violations.Add($"Mutating TestAutomation config VIN field '{fieldName}' value '{sv.Trim()}' is not a valid full 17-character VIN (7-character suffixes and wildcards are rejected).");
                return;
            }
            foundVins.Add(normVin);
        }

        private static bool ValidateMutatingTargetVin(object parsedConfigObj, string expectedVin, bool hasExpectedVinParam, out string error)
        {
            error = "";
            var foundVins = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var violations = new List<string>();
            CollectConfigVins(parsedConfigObj, foundVins, violations, 0);
            if (violations.Count > 0)
            {
                error = violations[0];
                return false;
            }
            if (foundVins.Count == 0)
            {
                error = "Mutating TestAutomation config must contain an explicit, unambiguous full 17-character target VIN (no VIN found).";
                return false;
            }
            if (foundVins.Count > 1)
            {
                error = $"Mutating TestAutomation config contains conflicting VINs ({string.Join(", ", foundVins)}); an unambiguous single 17-character VIN is required.";
                return false;
            }
            string configVin = foundVins.First();
            if (hasExpectedVinParam || !string.IsNullOrWhiteSpace(expectedVin))
            {
                if (!IsValidFullVin17(expectedVin, out string normExpected))
                {
                    error = $"Authorized target VIN '{expectedVin}' is missing or invalid; mutating TestAutomation requires an explicit full 17-character VIN (no 7-character suffix).";
                    return false;
                }
                if (!string.Equals(configVin, normExpected, StringComparison.OrdinalIgnoreCase))
                {
                    error = $"Mutating TestAutomation config VIN '{configVin}' does not match authorized target VIN '{normExpected}'.";
                    return false;
                }
            }
            return true;
        }

        private static bool TryParseAndExtractConfigOutputDirs(
            string jsonText,
            out object parsedObj,
            out string configuredResultDir,
            out List<string> outDirs,
            out string error)
        {
            parsedObj = null;
            configuredResultDir = "";
            outDirs = new List<string>();
            error = "";
            if (string.IsNullOrWhiteSpace(jsonText))
            {
                error = "empty JSON";
                return false;
            }
            try
            {
                string clean = jsonText.Length > 0 && jsonText[0] == '\uFEFF' ? jsonText.Substring(1) : jsonText;
                if (!WorkerSafetyGuard.ValidateStrictNoDupJson(clean, out string strictErr))
                {
                    error = "strict JSON validation failed: " + strictErr;
                    return false;
                }
                var ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                object parsed = ser.DeserializeObject(clean);
                parsedObj = parsed;
                if (parsed is Dictionary<string, object> rootDict)
                {
                    foreach (var kv in rootDict)
                    {
                        if (kv.Key.Equals("TestAutomationResult", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                        {
                            if (!(kv.Value is string rs))
                            {
                                error = "TestAutomationResult must be a string";
                                return false;
                            }
                            configuredResultDir = rs.Trim();
                        }
                    }
                }
                if (!CollectConfigOutputDirs(parsed, outDirs, 0))
                {
                    error = "invalid output directory declaration or JSON nesting depth exceeds limit (16)";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static bool CollectConfigOutputDirs(object node, List<string> outDirs, int depth)
        {
            if (depth > 16) return false;
            if (node == null || node is string) return true;
            if (node is IDictionary dict)
            {
                var keyFields = new List<string>();
                var valFields = new List<string>();
                bool hasNonStringValField = false;
                foreach (DictionaryEntry kv in dict)
                {
                    string k = (kv.Key?.ToString() ?? "").Trim();
                    string kl = k.ToLowerInvariant();
                    if (kl == "key" && kv.Value is string ks)
                        keyFields.Add(ks.Trim().ToLowerInvariant());
                    if (kl == "value")
                    {
                        if (kv.Value is string vs)
                            valFields.Add(vs);
                        else if (kv.Value != null)
                            hasNonStringValField = true;
                    }
                    bool isDirKey = kl == "testautomationresult" ||
                         kl == "destinationdirectory" || kl == "defaultdirectoryforsavingfiles" ||
                         kl == "vehiclesavepath" ||
                         kl.EndsWith(".destinationdirectory", StringComparison.Ordinal) ||
                         kl.EndsWith(".defaultdirectoryforsavingfiles", StringComparison.Ordinal) ||
                         kl.EndsWith(".vehiclesavepath", StringComparison.Ordinal);
                    if (isDirKey)
                    {
                        if (kv.Value is string dirVal)
                        {
                            if (!string.IsNullOrWhiteSpace(dirVal))
                                outDirs.Add(dirVal);
                        }
                        else if (kv.Value != null)
                        {
                            return false; // fail-closed on non-string output directory value
                        }
                    }
                    else if (kv.Value != null && !(kv.Value is string))
                    {
                        if (!CollectConfigOutputDirs(kv.Value, outDirs, depth + 1)) return false;
                    }
                }
                bool anyDirKeyField = false;
                foreach (var kf in keyFields)
                {
                    if (kf.Contains("defaultdirectoryforsavingfiles") || kf.Contains("destinationdirectory") || kf.Contains("vehiclesavepath"))
                    {
                        anyDirKeyField = true;
                        break;
                    }
                }
                if (anyDirKeyField)
                {
                    if (hasNonStringValField) return false;
                    foreach (var vf in valFields)
                    {
                        if (!string.IsNullOrWhiteSpace(vf))
                            outDirs.Add(vf);
                    }
                }
            }
            else if (node is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (!CollectConfigOutputDirs(item, outDirs, depth + 1)) return false;
                }
            }
            return true;
        }

        private static bool KillProcessTree(Process proc, out bool parentExited, out bool treeTerminated)
        {
            parentExited = false;
            treeTerminated = false;
            try
            {
                if (proc.HasExited)
                {
                    parentExited = true;
                    // An absent parent provides no evidence about descendants.
                    return false;
                }
            }
            catch
            {
                return false;
            }

            bool treeKilled = false;
            string taskkillExe = Path.Combine(Environment.SystemDirectory, "taskkill.exe");
            try
            {
                var killPsi = new ProcessStartInfo
                {
                    FileName = taskkillExe,
                    Arguments = $"/T /F /PID {proc.Id}",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var killer = Process.Start(killPsi))
                {
                    if (killer != null)
                    {
                        var outDrain = killer.StandardOutput.ReadToEndAsync();
                        var errDrain = killer.StandardError.ReadToEndAsync();
                        bool killerExited = killer.WaitForExit(5000);
                        if (!killerExited)
                        {
                            try { killer.Kill(); } catch { }
                            try { killer.WaitForExit(1000); } catch { }
                            treeKilled = false;
                        }
                        else
                        {
                            treeKilled = killer.ExitCode == 0;
                        }
                        try { outDrain.Wait(500); errDrain.Wait(500); } catch { }
                    }
                }
            }
            catch
            {
                treeKilled = false;
            }

            try
            {
                if (!proc.HasExited) proc.Kill();
            }
            catch { }

            try
            {
                parentExited = proc.HasExited || proc.WaitForExit(3000);
            }
            catch
            {
                parentExited = false;
            }

            treeTerminated = treeKilled && parentExited;
            return treeTerminated;
        }
    }
}

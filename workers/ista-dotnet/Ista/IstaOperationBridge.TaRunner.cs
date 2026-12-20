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

        public Dictionary<string, object> RunTestAutomation(
            string configJsonPath,
            bool dryRun = true,
            int timeoutSec = 300,
            byte[] verifiedConfigBytes = null,
            bool isReadOnlyConfig = false)
        {
            var taExe = Path.Combine(_releaseDir, "TestAutomation.exe");
            if (!File.Exists(taExe))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"TestAutomation.exe not found at {taExe}" };
            if (string.IsNullOrWhiteSpace(configJsonPath) ||
                configJsonPath.IndexOfAny(new[] { '"', '\n', '\r', '\0' }) >= 0 ||
                HasUnsafePathSyntax(configJsonPath) ||
                HasUnsafeConfigReparsePoint(configJsonPath))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Invalid characters, reparse-point, or unsafe syntax in config_json_path" };
            if (!File.Exists(configJsonPath))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Config JSON not found: {configJsonPath}" };

            // Read config bytes once (with 16 MiB cap) if WorkerSafetyGuard didn't already supply verifiedConfigBytes
            byte[] effCfgBytes = verifiedConfigBytes;
            if (effCfgBytes == null || effCfgBytes.Length == 0)
            {
                try
                {
                    var fi = new FileInfo(configJsonPath);
                    if (fi.Length > 16 * 1024 * 1024)
                    {
                        return new Dictionary<string, object>
                        {
                            ["ok"] = false,
                            ["blocked_by_safety"] = true,
                            ["error_code"] = "ERR_SAFETY_BLOCKED",
                            ["error"] = $"SimulationConfig JSON exceeds 16 MiB limit ({fi.Length} bytes)."
                        };
                    }
                    effCfgBytes = File.ReadAllBytes(configJsonPath);
                }
                catch (Exception ex)
                {
                    return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Failed to read config JSON: {ex.Message}" };
                }
            }

            // Eliminate TOCTOU: extract TestAutomationResult AND any other output dirs (DestinationDirectory / DefaultDirectoryForSavingFiles)
            // strictly from effCfgBytes in memory (BOM-stripped and fail-closed on parse/nesting errors!)
            string configuredResultDir = TryExtractResultDirFromBytes(effCfgBytes);
            string cfgTextUtf8 = Encoding.UTF8.GetString(effCfgBytes);
            if (!TryExtractConfigOutputDirs(cfgTextUtf8, out List<string> extraOutputDirs, out string dirParseErr))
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

            // Eliminate TOCTOU: when WorkerSafetyGuard validated the bytes in memory, execute an immutable temp snapshot
            // of those exact bytes instead of re-passing a mutable caller path!
            string execConfigPath = configJsonPath;
            string tempSnapshotPath = null;
            string mutLogPath = null;
            bool leftRunning = false;
            bool sawStreamedConsoleError = false;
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

                DateTime runStartedUtc = DateTime.UtcNow.AddSeconds(-2);
                int clampedSec = Math.Max(10, Math.Min(timeoutSec, 7200));
                int waitMs = clampedSec * 1000;
                int exitCode = -1;
                string stdoutTail = "";
                string stderrTail = "";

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

                    using (var outDone = new ManualResetEventSlim(false))
                    using (var errDone = new ManualResetEventSlim(false))
                    using (var proc = new Process { StartInfo = psi })
                    {
                        proc.OutputDataReceived += (s, e) =>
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
                                stdoutRing.Enqueue(e.Data);
                                while (stdoutRing.Count > 200) stdoutRing.Dequeue();
                            }
                        };
                        proc.ErrorDataReceived += (s, e) =>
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
                        };

                        if (!proc.Start())
                            return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Failed to start TestAutomation.exe process." };

                        proc.BeginOutputReadLine();
                        proc.BeginErrorReadLine();

                        bool exited = proc.WaitForExit(waitMs);
                        if (!exited)
                        {
                            int pid = -1;
                            try { pid = proc.Id; } catch { }
                            // Read-only workflow timed out: terminate process tree and VERIFY exit!
                            bool killedOk = KillProcessTree(proc);
                            try { proc.CancelOutputRead(); } catch { }
                            try { proc.CancelErrorRead(); } catch { }
                            if (!killedOk)
                            {
                                leftRunning = true;
                                return new Dictionary<string, object>
                                {
                                    ["ok"] = false,
                                    ["timed_out"] = true,
                                    ["execution_state"] = "UNKNOWN",
                                    ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                                    ["process_left_running"] = true,
                                    ["killed_read_only_timeout"] = false,
                                    ["pid"] = pid,
                                    ["process_name"] = "TestAutomation.exe",
                                    ["error"] = $"Read-only TestAutomation.exe timed out after {clampedSec}s and its process tree could NOT be confirmed terminated."
                                };
                            }
                            return new Dictionary<string, object>
                            {
                                ["ok"] = false,
                                ["timed_out"] = true,
                                ["process_left_running"] = false,
                                ["killed_read_only_timeout"] = true,
                                ["pid"] = pid,
                                ["error"] = $"Read-only TestAutomation.exe timed out after {clampedSec}s and was terminated."
                            };
                        }

                        // Wait up to 1000ms for async stdout/stderr EOF callbacks to flush final buffered lines
                        try { outDone.Wait(1000); } catch { }
                        try { errDone.Wait(1000); } catch { }
                        string[] outSnap;
                        string[] errSnap;
                        lock (outLock)
                        {
                            outSnap = stdoutRing.ToArray();
                            errSnap = stderrRing.ToArray();
                            if (streamedStdoutError || streamedStderrError)
                                sawStreamedConsoleError = true;
                        }
                        stdoutTail = outSnap.Length <= 50 ? string.Join("\n", outSnap) : string.Join("\n", outSnap.Skip(outSnap.Length - 50));
                        stderrTail = errSnap.Length <= 30 ? string.Join("\n", errSnap) : string.Join("\n", errSnap.Skip(errSnap.Length - 30));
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
                    using (var fs = new FileStream(mutLogPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                    {
                        if (!SetHandleInformation(fs.SafeFileHandle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
                        {
                            int err = Marshal.GetLastWin32Error();
                            return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"SetHandleInformation failed for TestAutomation log (Win32={err})." };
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
                            return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Failed to start TestAutomation.exe process (Win32={err})." };
                        }
                    }

                    try
                    {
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
                                ["execution_state"] = "UNKNOWN",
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

                    try
                    {
                        stdoutTail = File.Exists(mutLogPath) ? ReadFileTailLines(mutLogPath, 50, LogTailMaxBytes) : "";
                    }
                    catch
                    {
                        stdoutTail = "";
                    }
                    if (FileContainsConsoleError(mutLogPath))
                        sawStreamedConsoleError = true;
                }

                bool runOk = exitCode == 0;
                // TestAutomation.Program.Main returns void (exit code 0) even on ActionException / unhandled Exception,
                // printing "[yyyy-MM-dd HH:mm:ss] ERROR: ..." to stdout — detect across FULL stream, not only tail (#101)!
                bool hasConsoleError = sawStreamedConsoleError ||
                    (!string.IsNullOrEmpty(stdoutTail) && LineIndicatesConsoleError(stdoutTail, false)) ||
                    (!string.IsNullOrEmpty(stderrTail) && LineIndicatesConsoleError(stderrTail, true));
                if (hasConsoleError)
                    runOk = false;

                var result = new Dictionary<string, object>
                {
                    ["ok"] = runOk,
                    ["exit_code"] = exitCode,
                    ["stdout_tail"] = stdoutTail,
                    ["stderr_tail"] = stderrTail
                };
                if (hasConsoleError)
                {
                    result["error"] = "TestAutomation.exe reported an error/exception on stdout/stderr despite exit code " + exitCode + ".";
                }

                if (!string.IsNullOrWhiteSpace(configuredResultDir))
                {
                    result["result_dir"] = configuredResultDir;
                    if (Directory.Exists(configuredResultDir))
                    {
                        var parsed = ParseTestAutomationResult(configuredResultDir, runStartedUtc);
                        result["parsed_results"] = parsed;
                        string pStatus = parsed.ContainsKey("status") && parsed["status"] != null ? parsed["status"].ToString() : "";
                        bool parsedNotOk = parsed.ContainsKey("ok") && parsed["ok"] is bool pok && !pok;
                        if (parsedNotOk || pStatus == "error" || pStatus == "parse_error" || pStatus == "empty" || pStatus == "unparsed_files_only" || pStatus == "cancelled" || pStatus == "incomplete" || pStatus == "not_found")
                        {
                            result["ok"] = false;
                            if (!result.ContainsKey("error"))
                                result["error"] = pStatus == "empty"
                                    ? $"TestAutomation exited with code {exitCode}, but generated no report files in result_dir."
                                    : $"TestAutomation exited with code {exitCode}, but parsed report status is '{pStatus}'.";
                        }
                    }
                    else
                    {
                        result["ok"] = false;
                        if (!result.ContainsKey("error"))
                            result["error"] = $"TestAutomation exited with code {exitCode}, but configured result_dir was not created: {configuredResultDir}";
                    }
                }
                else if (!isReadOnlyConfig)
                {
                    result["ok"] = false;
                    if (!result.ContainsKey("error"))
                        result["error"] = $"Mutating TestAutomation exited with code {exitCode}, but no TestAutomationResult directory was configured to verify completion.";
                }

                return result;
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

        private static string TryExtractResultDirFromBytes(byte[] bytes)
        {
            try
            {
                string json = Encoding.UTF8.GetString(bytes);
                if (json.Length > 0 && json[0] == '\uFEFF') json = json.Substring(1);
                var ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                var dict = ser.Deserialize<Dictionary<string, object>>(json);
                if (dict != null)
                {
                    string lastFound = "";
                    foreach (var kv in dict)
                    {
                        if (kv.Key.Equals("TestAutomationResult", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                            lastFound = kv.Value.ToString().Trim();
                    }
                    if (!string.IsNullOrEmpty(lastFound))
                        return lastFound;
                }
            }
            catch { }
            return "";
        }

        private static string TryExtractResultDirFromConfig(string configJsonPath)
        {
            try
            {
                return TryExtractResultDirFromBytes(File.ReadAllBytes(configJsonPath));
            }
            catch { }
            return "";
        }

        private static bool TryExtractConfigOutputDirs(string jsonText, out List<string> outDirs, out string error)
        {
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

        private static bool KillProcessTree(Process proc)
        {
            try
            {
                if (proc.HasExited)
                    return true;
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
                            treeKilled = killer.ExitCode == 0 || killer.ExitCode == 128;
                        }
                        try { outDrain.Wait(500); errDrain.Wait(500); } catch { }
                    }
                }
            }
            catch
            {
                treeKilled = false;
            }

            bool parentExited = false;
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

            return treeKilled && parentExited;
        }
    }
}

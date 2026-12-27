using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace BmwIstaBridge
{
    /// <summary>
    /// Thrown when an EDIABAS job result is lost after native __apiJob dispatch on a mutating
    /// operation or while a native handle remains APIBUSY and must be detached without __apiEnd.
    /// </summary>
    public sealed class UnresolvedEdiabasOperationException : Exception
    {
        public string Operation { get; }
        public string Sgbd { get; }
        public string Job { get; }
        public int Pid { get; }
        public bool HandleDetachedBusy { get; }
        public bool IsMutating { get; }

        public UnresolvedEdiabasOperationException(
            string message,
            string operation,
            string sgbd,
            string job,
            bool handleDetachedBusy,
            bool isMutating,
            Exception innerException = null)
            : base(message, innerException)
        {
            Operation = operation ?? "";
            Sgbd = sgbd ?? "";
            Job = job ?? "";
            Pid = Process.GetCurrentProcess().Id;
            HandleDetachedBusy = handleDetachedBusy;
            IsMutating = isMutating;
        }
    }

    /// <summary>
    /// Native EDIABAS bridge wrapping EDIABAS api64.dll (x64) / api32.dll (x86)
    /// using the exact multi-handle `__api*` ABI (CallingConvention.Winapi / __stdcall on x86),
    /// plus offline BEST/2 (.prg / .grp) job info, table directory/row introspector,
    /// hex DTC dictionary lookup, and ENET HSFZ + DoIP UDP auto-discovery.
    /// </summary>
    public sealed partial class EdiabasBridge : IDisposable
    {
        private const int ApiMaxBinary = 65536;
        private const int ApiMaxText = 4096;
        private const uint LoadWithAlteredSearchPath = 0x00000008;
        private const uint Best2XorMask = 0xF7F7F7F7u;
        private const long MaxPrgDecodeCacheBytes = 128L * 1024L * 1024L;

        private static readonly Regex ValidComPortRegex = new Regex(@"^COM([1-9]\d{0,2})$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex ValidRemoteHostRegex = new Regex(@"^[A-Za-z0-9._-]+$", RegexOptions.Compiled);

        private static readonly HashSet<string> SupportedInterfaces = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ENET", "STD:OBD", "ICOM", "ICOM_ENET", "ICOM_DIRECT", "ICOM_P", "ICOM_DCAN", "ICOM_D", "ICOM_VCPI", "ICOM_DOIP", "OMITEC"
        };
        private static readonly Encoding Cp1252 = Encoding.GetEncoding(1252);

        private readonly string _ediabasBinDir;
        private readonly string _ecuDir;
        private readonly string _istaHome;
        private readonly bool _isDcanWorker;
        private readonly object _apiLock = new object();
        private bool _initialized;
        private bool _hasDetachedBusyHandle;
        private uint _detachedBusyHandle;
        private uint _handle;
        private string _activeInterface = "";
        private string _activeRemoteHost = "";
        private int _activeExplicitPort = 0;
        private string _loadedDllName = "";
        private IntPtr _hMod = IntPtr.Zero;

        public string ActiveInterface { get { lock (_apiLock) { return _activeInterface; } } }
        public string ActiveRemoteHost { get { lock (_apiLock) { return _activeRemoteHost; } } }
        public bool HasDetachedBusyHandle { get { lock (_apiLock) { return _hasDetachedBusyHandle; } } }

        private static string DecodeCp1252Z(byte[] buf)
        {
            if (buf == null || buf.Length == 0) return "";
            int len = Array.IndexOf(buf, (byte)0);
            if (len < 0) len = buf.Length;
            return len == 0 ? "" : Cp1252.GetString(buf, 0, len);
        }

        public EdiabasBridge(string ediabasBinDir, string ecuDir, string istaHome = "", bool isDcanWorker = false)
        {
            _ediabasBinDir = ediabasBinDir ?? "";
            _ecuDir = ecuDir ?? "";
            _isDcanWorker = isDcanWorker;
            if (!string.IsNullOrWhiteSpace(istaHome))
            {
                _istaHome = istaHome;
            }
            else
            {
                try
                {
                    var parent = Directory.GetParent(_ecuDir);
                    _istaHome = parent != null ? parent.FullName : "";
                }
                catch
                {
                    _istaHome = "";
                }
            }
        }

        private T LoadFn<T>(string name, bool required = true) where T : Delegate
        {
            var ptr = GetProcAddress(_hMod, name);
            if (ptr == IntPtr.Zero)
            {
                string dllName = string.IsNullOrEmpty(_loadedDllName) ? (IntPtr.Size == 4 ? "api32.dll" : "api64.dll") : _loadedDllName;
                if (required) throw new EntryPointNotFoundException($"Missing export '{name}' in {dllName}");
                return null;
            }
            return Marshal.GetDelegateForFunctionPointer<T>(ptr);
        }

        private bool IsEdiabasLibDirectory(string binDir)
        {
            if (_isDcanWorker) return true;
            if (string.IsNullOrWhiteSpace(binDir)) return false;
            if (binDir.IndexOf("EdiabasLib", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            try
            {
                return File.Exists(Path.Combine(binDir, "EdiabasLib.config"))
                    || File.Exists(Path.Combine(binDir, "EdiabasLib.dll"));
            }
            catch
            {
                return false;
            }
        }

        private bool HasNativeObd32(string binDir)
        {
            if (IntPtr.Size != 4 || string.IsNullOrWhiteSpace(binDir) || IsEdiabasLibDirectory(binDir))
                return false;
            try
            {
                return File.Exists(Path.Combine(binDir, "OBD32.dll"));
            }
            catch
            {
                return false;
            }
        }

        private bool IsBrokenX64Ediabas730Thunk(string binDir, out string errorMsg)
        {
            errorMsg = "";
            if (IntPtr.Size != 8 || string.IsNullOrWhiteSpace(binDir) || IsEdiabasLibDirectory(binDir))
                return false;
            try
            {
                string fullBinDir = Path.GetFullPath(binDir);
                bool hasApi64 = File.Exists(Path.Combine(fullBinDir, "api64.dll"))
                    || File.Exists(Path.Combine(fullBinDir, "Api64.dll"));
                if (!hasApi64) return false;
                bool hasEbas64 = File.Exists(Path.Combine(fullBinDir, "ebas64.dll"));
                bool hasApi64Exe = File.Exists(Path.Combine(fullBinDir, "API64.EXE"));
                if (!hasEbas64 && !hasApi64Exe)
                {
                    errorMsg =
                        $"EDIABAS at '{fullBinDir}' ships 32-bit EDIABAS 7.3.0 (api64.dll is a 24 KB thunk without ebas64.dll or API64.EXE, e.g. ISTA+ 4.39.20 Standalone) and cannot be loaded by the 64-bit x64 worker. " +
                        "Use the 32-bit x86 worker build ('workers\\ista-dotnet\\bin\\Release\\x86\\BmwIstaBridge.exe', built with: dotnet build -c Release -p:PlatformTarget=x86 -p:OutputPath=bin\\Release\\x86\\) or install 64-bit EDIABAS (7.7.3+).";
                    return true;
                }
            }
            catch { }
            return false;
        }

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

        private void ClearDelegatesLocked()
        {
            _apiInit = null;
            _apiInitExt = null;
            _apiEnd = null;
            _apiSetConfig = null;
            _apiGetConfig = null;
            _apiJob = null;
            _apiState = null;
            _apiStateExt = null;
            _apiBreak = null;
            _apiErrorCode = null;
            _apiErrorText = null;
            _apiResultSets = null;
            _apiResultNumber = null;
            _apiResultName = null;
            _apiResultFormat = null;
            _apiResultChar = null;
            _apiResultByte = null;
            _apiResultInt = null;
            _apiResultWord = null;
            _apiResultLong = null;
            _apiResultDWord = null;
            _apiResultText = null;
            _apiResultBinary = null;
            _apiResultBinaryExt = null;
            _apiResultReal = null;
        }

        private bool TryDetachIfBusyLocked()
        {
            if (_handle == 0) return false;
            int st;
            if (_apiState == null)
            {
                // Fail-closed: cannot prove handle is idle, NEVER call __apiEnd
                st = 0;
            }
            else
            {
                try { st = _apiState(_handle); }
                catch { st = 0; }
            }
            if (st != 0) return false;
            _detachedBusyHandle = _handle;
            _hasDetachedBusyHandle = true;
            _initialized = false;
            _handle = 0;
            _activeInterface = "";
            _activeRemoteHost = "";
            _activeExplicitPort = 0;
            return true;
        }

        private void EnsureLoaded()
        {
            if (_hMod != IntPtr.Zero) return;
            bool isX86 = IntPtr.Size == 4;
            string fullBinDir = Path.GetFullPath(_ediabasBinDir);
            string fullEcuDir = string.IsNullOrWhiteSpace(_ecuDir) ? _ecuDir : Path.GetFullPath(_ecuDir);

            if (IsBrokenX64Ediabas730Thunk(fullBinDir, out string brokenStubErr))
                throw new InvalidOperationException(brokenStubErr);

            string primaryDll = isX86 ? "api32.dll" : "api64.dll";
            string altDll = isX86 ? "Api32.dll" : "Api64.dll";
            var dllPath = Path.Combine(fullBinDir, primaryDll);
            if (!File.Exists(dllPath))
            {
                var altPath = Path.Combine(fullBinDir, altDll);
                if (File.Exists(altPath)) dllPath = altPath;
                else throw new FileNotFoundException($"EDIABAS {primaryDll} not found", dllPath);
            }
            dllPath = Path.GetFullPath(dllPath);
            _loadedDllName = Path.GetFileName(dllPath);

            Environment.SetEnvironmentVariable("EDIABAS_CONFIG_DIR", fullBinDir);
            Environment.SetEnvironmentVariable("SGCLIB_EDIABAS_ECU_PATH", fullEcuDir);
            var curPath = Environment.GetEnvironmentVariable("PATH") ?? "";
            if (!PathContainsDir(curPath, fullBinDir))
                Environment.SetEnvironmentVariable("PATH", fullBinDir + ";" + curPath);

            IntPtr mod = LoadLibraryEx(dllPath, IntPtr.Zero, LoadWithAlteredSearchPath);
            if (mod == IntPtr.Zero)
                mod = LoadLibrary(dllPath);
            if (mod == IntPtr.Zero)
                throw new InvalidOperationException($"Failed to load {dllPath}, Win32 error={Marshal.GetLastWin32Error()}");

            _hMod = mod;
            try
            {
                _apiInit = LoadFn<ApiInitDelegate>("__apiInit", false);
                _apiInitExt = LoadFn<ApiInitExtDelegate>("__apiInitExt", true);
                _apiEnd = LoadFn<ApiEndDelegate>("__apiEnd", true);
                _apiSetConfig = LoadFn<ApiSetConfigDelegate>("__apiSetConfig", true);
                _apiGetConfig = LoadFn<ApiGetConfigDelegate>("__apiGetConfig", false);
                _apiJob = LoadFn<ApiJobDelegate>("__apiJob", true);
                _apiState = LoadFn<ApiStateDelegate>("__apiState", true);
                _apiStateExt = LoadFn<ApiStateExtDelegate>("__apiStateExt", false);
                _apiBreak = LoadFn<ApiBreakDelegate>("__apiBreak", false);
                _apiErrorCode = LoadFn<ApiErrorCodeDelegate>("__apiErrorCode", true);
                _apiErrorText = LoadFn<ApiErrorTextDelegate>("__apiErrorText", true);
                _apiResultSets = LoadFn<ApiResultSetsDelegate>("__apiResultSets", true);
                _apiResultNumber = LoadFn<ApiResultNumberDelegate>("__apiResultNumber", true);
                _apiResultName = LoadFn<ApiResultNameDelegate>("__apiResultName", true);
                _apiResultFormat = LoadFn<ApiResultFormatDelegate>("__apiResultFormat", true);
                _apiResultChar = LoadFn<ApiResultCharDelegate>("__apiResultChar", false);
                _apiResultByte = LoadFn<ApiResultByteDelegate>("__apiResultByte", false);
                _apiResultInt = LoadFn<ApiResultIntDelegate>("__apiResultInt", false);
                _apiResultWord = LoadFn<ApiResultWordDelegate>("__apiResultWord", false);
                _apiResultLong = LoadFn<ApiResultLongDelegate>("__apiResultLong", false);
                _apiResultDWord = LoadFn<ApiResultDWordDelegate>("__apiResultDWord", false);
                _apiResultText = LoadFn<ApiResultTextDelegate>("__apiResultText", true);
                _apiResultBinary = LoadFn<ApiResultBinaryDelegate>("__apiResultBinary", false);
                _apiResultBinaryExt = LoadFn<ApiResultBinaryExtDelegate>("__apiResultBinaryExt", false);
                _apiResultReal = LoadFn<ApiResultRealDelegate>("__apiResultReal", false);
            }
            catch
            {
                ClearDelegatesLocked();
                _hMod = IntPtr.Zero;
                try { FreeLibrary(mod); } catch { }
                throw;
            }
        }

        private static void ParseHostAndPort(string rawHost, out string cleanHost, out int explicitPort)
        {
            cleanHost = (rawHost ?? "").Trim();
            explicitPort = 0;
            if (string.IsNullOrEmpty(cleanHost)) return;
            int schemeIdx = cleanHost.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0)
                cleanHost = cleanHost.Substring(schemeIdx + 3);
            int slashIdx = cleanHost.IndexOf('/');
            if (slashIdx >= 0)
                cleanHost = cleanHost.Substring(0, slashIdx);
            int colonIdx = cleanHost.LastIndexOf(':');
            if (colonIdx > 0 && colonIdx == cleanHost.IndexOf(':'))
            {
                string portPart = cleanHost.Substring(colonIdx + 1);
                if (int.TryParse(portPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed) && parsed > 0 && parsed <= 65535)
                {
                    explicitPort = parsed;
                    cleanHost = cleanHost.Substring(0, colonIdx);
                }
            }
            cleanHost = cleanHost.Trim();
        }

        private string DefaultInterface => _isDcanWorker ? "STD:OBD" : "ENET";

        private string NormalizeInterface(string interfaceType)
        {
            string iface = string.IsNullOrWhiteSpace(interfaceType) ? DefaultInterface : interfaceType.Trim().ToUpperInvariant();
            if (iface == "KDCAN" || iface == "K+DCAN" || iface == "KCAN" || iface == "DCAN" || iface == "OBD" || iface == "SERIAL")
                return "STD:OBD";
            if (iface == "ETHERNET" || iface == "DOIP" || iface == "ENET_LOCAL" || iface == "ENET_DIRECT")
                return "ENET";
            if (iface == "ICOM_ENET" || iface == "ICOM_DIRECT" || iface == "ICOM_P")
                return "ICOM";
            if (iface == "ICOM_D")
                return "ICOM_DCAN";
            return iface;
        }

        public Dictionary<string, object> Init(string interfaceType = "", string remoteHost = "")
        {
            string iface = NormalizeInterface(interfaceType);
            ParseHostAndPort(remoteHost, out string host, out int explicitPort);

            // Check D-CAN / STD:OBD handling BEFORE loading/re-initializing genuine EDIABAS
            bool isX86 = IntPtr.Size == 4;
            bool isEdiabasLibMode = IsEdiabasLibDirectory(_ediabasBinDir);
            bool hasNativeObd32 = HasNativeObd32(_ediabasBinDir);
            if (iface == "STD:OBD" && !isEdiabasLibMode && !hasNativeObd32)
            {
                string libDllName = isX86 ? "Api32.dll" : "Api64.dll";
                string ediabasLibPath = string.IsNullOrWhiteSpace(_istaHome)
                    ? ""
                    : Path.Combine(_istaHome, "EdiabasLib", libDllName);
                bool ediabasLibExists = !string.IsNullOrWhiteSpace(ediabasLibPath) && File.Exists(ediabasLibPath);
                string nativeObd32Path = string.IsNullOrWhiteSpace(_ediabasBinDir)
                    ? ""
                    : Path.Combine(_ediabasBinDir, "OBD32.dll");
                bool obd32OnDisk = !string.IsNullOrWhiteSpace(nativeObd32Path) && File.Exists(nativeObd32Path);
                string msg;
                if (ediabasLibExists)
                {
                    msg = $"STD:OBD (D-CAN) is not included in genuine EDIABAS 7.7.3 {(isX86 ? "api32.dll" : "api64.dll")}. Shipped EdiabasLib was detected at '{ediabasLibPath}'; launch a dedicated D-CAN worker with --ediabas-bin \"{Path.GetDirectoryName(ediabasLibPath)}\" --dcan-worker (in-process DLL swap is disabled to keep ENET/ICOM stable).";
                }
                else if (!isX86 && obd32OnDisk)
                {
                    msg = $"STD:OBD (D-CAN) native OBD32.dll was detected at '{nativeObd32Path}', which requires the 32-bit x86 worker build ('workers\\ista-dotnet\\bin\\Release\\x86\\BmwIstaBridge.exe') instead of the 64-bit x64 worker.";
                }
                else
                {
                    msg = "STD:OBD (D-CAN) is not included in genuine EDIABAS 7.7.3. Use ENET/ICOM, an x86 worker with EDIABAS 7.3.0 native OBD32.dll, or a dedicated EdiabasLib worker for D-CAN.";
                }
                var errRes = new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["interface"] = iface,
                    ["error_code"] = 37,
                    ["ediabas_lib_available"] = ediabasLibExists,
                    ["ediabas_lib_path"] = ediabasLibExists ? ediabasLibPath : "",
                    ["native_obd32_available"] = obd32OnDisk,
                    ["error_text"] = msg,
                    ["error"] = msg
                };
                if (!isX86 && obd32OnDisk && !ediabasLibExists)
                {
                    errRes["bitness_mismatch"] = true;
                    errRes["worker_arch"] = "x64";
                    errRes["required_worker_arch"] = "x86";
                }
                return errRes;
            }

            lock (_apiLock)
            {
                return InitLocked(iface, host, explicitPort);
            }
        }

        private Dictionary<string, object> InitLocked(string iface, string host, int explicitPort)
        {
            if (_hasDetachedBusyHandle)
            {
                const string busyMsg = "Previous EDIABAS handle timed out while still APIBUSY; worker process must be recycled before opening a new EDIABAS session.";
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["interface"] = iface,
                    ["ediabas_error_code"] = -1,
                    ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                    ["execution_state"] = "UNKNOWN",
                    ["unresolved"] = true,
                    ["operation"] = "ediabas_init",
                    ["error_code_str"] = "ERR_EXECUTION_STATE_UNKNOWN",
                    ["detach_worker"] = true,
                    ["process_left_running"] = true,
                    ["pid"] = Process.GetCurrentProcess().Id,
                    ["process_name"] = "BmwIstaBridge.exe",
                    ["error_text"] = busyMsg,
                    ["error"] = busyMsg
                };
            }
            if (!SupportedInterfaces.Contains(iface))
            {
                string unsupMsg = $"Unsupported EDIABAS interface '{iface}'. Allowed: ENET, DOIP, STD:OBD, ICOM, ICOM_ENET, ICOM_DIRECT, ICOM_P, ICOM_DCAN, ICOM_D, ICOM_VCPI, ICOM_DOIP, OMITEC.";
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["interface"] = iface,
                    ["error_code"] = -1,
                    ["error_text"] = unsupMsg,
                    ["error"] = unsupMsg
                };
            }

            // Strictly validate host/COM port BEFORE loading api64.dll or tearing down any active session!
            if (!string.IsNullOrWhiteSpace(host))
            {
                if (iface == "STD:OBD")
                {
                    var cm = ValidComPortRegex.Match(host);
                    if (!cm.Success || !int.TryParse(cm.Groups[1].Value, out int comNum) || comNum < 1 || comNum > 256)
                    {
                        string comMsg = $"Invalid COM port for STD:OBD: '{host}' (expected COM1..COM256).";
                        return new Dictionary<string, object>
                        {
                            ["ok"] = false,
                            ["interface"] = iface,
                            ["error_code"] = -1,
                            ["error_text"] = comMsg,
                            ["error"] = comMsg
                        };
                    }
                    host = $"COM{comNum}";
                }
                else if (!ValidRemoteHostRegex.IsMatch(host))
                {
                    string hostMsg = $"Invalid remote_host '{host}' (illegal characters; must match [A-Za-z0-9._-]).";
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["interface"] = iface,
                        ["error_code"] = -1,
                        ["error_text"] = hostMsg,
                        ["error"] = hostMsg
                    };
                }
            }

            if (IsBrokenX64Ediabas730Thunk(_ediabasBinDir, out string brokenStubErr))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["interface"] = iface,
                    ["error_code"] = -1,
                    ["bitness_mismatch"] = true,
                    ["worker_arch"] = "x64",
                    ["required_worker_arch"] = "x86",
                    ["error_text"] = brokenStubErr,
                    ["error"] = brokenStubErr
                };
            }

            EnsureLoaded();
            if (_initialized || _handle != 0)
            {
                if (TryDetachIfBusyLocked())
                {
                    const string busyMsg = "Active EDIABAS handle is still APIBUSY; refusing __apiEnd and recycling worker process.";
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["interface"] = iface,
                        ["ediabas_error_code"] = -1,
                        ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                        ["execution_state"] = "UNKNOWN",
                        ["unresolved"] = true,
                        ["operation"] = "ediabas_init",
                        ["error_code_str"] = "ERR_EXECUTION_STATE_UNKNOWN",
                        ["detach_worker"] = true,
                        ["process_left_running"] = true,
                        ["pid"] = Process.GetCurrentProcess().Id,
                        ["process_name"] = "BmwIstaBridge.exe",
                        ["error_text"] = busyMsg,
                        ["error"] = busyMsg
                    };
                }
                if (_handle != 0 && _apiEnd != null)
                {
                    try { _apiEnd(_handle); } catch { }
                }
                _initialized = false;
                _handle = 0;
                _activeInterface = "";
                _activeRemoteHost = "";
                _activeExplicitPort = 0;
            }

            // Per BMW RheingoldVehicleCommunication.dll!ECUKom & EdiabasLib.config:
            //  - ENET / ETHERNET: __apiInitExt(ref handle, "ENET", "_", "BMW-AI-BRIDGE", "RemoteHost=...;DiagnosticPort=6801;...")
            //  - ICOM / ICOM_ENET / ICOM_DIRECT / ICOM_P: RPLUS:ICOM_P[:Remotehost=<ip>;Port=<50160|explicit>]
            //  - ICOM_DCAN / ICOM_D: RPLUS:ICOM_D[:Remotehost=<ip>;Port=<52410|explicit>]
            //  - DCAN / STD:OBD (dedicated EdiabasLib worker mode): key is `ObdComPort` (verified in EdiabasLib\Api64.dll & EdiabasLib.config!)
            //  - DCAN / STD:OBD (x86 native EDIABAS 7.3.0 OBD32.dll): do NOT pass EdiabasLib-only `ObdComPort=`; COM port is configured in OBD.INI ([OBD] Port=ComX)
            bool isEdiabasLibMode = IsEdiabasLibDirectory(_ediabasBinDir);
            bool usingNativeObd32 = iface == "STD:OBD" && HasNativeObd32(_ediabasBinDir);
            string obdIniNote = "";
            string ifh;
            string unit = "_";
            string app = "BMW-AI-BRIDGE";
            string reserved;
            if (iface == "STD:OBD")
            {
                ifh = "STD:OBD";
                if (usingNativeObd32)
                {
                    reserved = "";
                    string obdIniPath = Path.Combine(Path.GetFullPath(_ediabasBinDir), "OBD.INI");
                    bool obdIniExists = File.Exists(obdIniPath);
                    if (!string.IsNullOrWhiteSpace(host) || !obdIniExists)
                    {
                        string portHint = string.IsNullOrWhiteSpace(host) ? "Com1" : host;
                        obdIniNote = $"Native 32-bit OBD32.dll configures its COM port via OBD.INI ([OBD] Port={portHint} in '{obdIniPath}' or C:\\Windows\\OBD.INI) rather than EdiabasLib's ObdComPort= parameter.";
                    }
                }
                else
                {
                    reserved = !string.IsNullOrWhiteSpace(host) ? $"ObdComPort={host}" : "";
                }
            }
            else if (iface == "ICOM_DCAN" || iface == "ICOM_D")
            {
                int icomPort = explicitPort > 0 ? explicitPort : 52410;
                // BMW shipped Rplus.ini defines [ICOM_P] and [LAN] (no [ICOM_D] section); ICOM-D uses RPLUS:ICOM_P on port 52410.
                ifh = string.IsNullOrWhiteSpace(host) ? "RPLUS:ICOM_P" : $"RPLUS:ICOM_P:Remotehost={host};Port={icomPort}";
                unit = "";
                app = "";
                reserved = "";
            }
            else if (iface == "ICOM" || iface == "ICOM_ENET" || iface == "ICOM_DIRECT" || iface == "ICOM_P" || iface == "ICOM_VCPI" || iface == "ICOM_DOIP")
            {
                int icomPort = explicitPort > 0
                    ? explicitPort
                    : (iface == "ICOM_VCPI" ? 6801 : (iface == "ICOM_DOIP" ? 50162 : 50160));
                ifh = string.IsNullOrWhiteSpace(host) ? "RPLUS:ICOM_P" : $"RPLUS:ICOM_P:Remotehost={host};Port={icomPort}";
                unit = "";
                app = "";
                reserved = "";
            }
            else if (iface == "OMITEC")
            {
                ifh = "STD:OMITEC";
                reserved = "";
            }
            else if (iface == "ENET")
            {
                ifh = "ENET";
                int diagPort = explicitPort > 0 ? explicitPort : 6801;
                // EDIABAS 7.3.0 (x86-only, e.g. ISTA 4.39.20) XEnet32.dll rejects unknown `PortDoIP=13400` with API-0013 (133)
                bool isLegacy730 = IntPtr.Size == 4
                    && !string.IsNullOrWhiteSpace(_ediabasBinDir)
                    && !File.Exists(Path.Combine(_ediabasBinDir, "ebas64.dll"));
                reserved = string.IsNullOrWhiteSpace(host)
                    ? ""
                    : (isLegacy730
                        ? $"RemoteHost={host};DiagnosticPort={diagPort};ControlPort=6811"
                        : $"RemoteHost={host};DiagnosticPort={diagPort};ControlPort=6811;PortDoIP=13400");
            }
            else
            {
                string unsup2 = $"Unsupported EDIABAS interface '{iface}'.";
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["interface"] = iface,
                    ["error_code"] = -1,
                    ["error_text"] = unsup2,
                    ["error"] = unsup2
                };
            }

            uint handle = 0;
            int ok = _apiInitExt(ref handle, ifh, unit, app, reserved);
            if ((ok == 0 || handle == 0) && iface == "ENET" && reserved.IndexOf(";PortDoIP=13400", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                int firstErr = handle != 0 ? _apiErrorCode(handle) : -1;
                if (firstErr == 133)
                {
                    try { _apiEnd(handle); } catch { }
                    handle = 0;
                    reserved = reserved.Replace(";PortDoIP=13400", "");
                    ok = _apiInitExt(ref handle, ifh, unit, app, reserved);
                }
            }
            _handle = handle;
            _initialized = ok != 0 && _handle != 0;

            string actualEcuPath = "";
            int setEcuOk = 0;
            bool ecuPathMismatch = false;
            if (_initialized)
            {
                setEcuOk = _apiSetConfig(_handle, "EcuPath", _ecuDir);
                _apiSetConfig(_handle, "Simulation", "0");
                if (iface == "STD:OBD" && isEdiabasLibMode && !string.IsNullOrWhiteSpace(host))
                {
                    try { _apiSetConfig(_handle, "ObdComPort", host); } catch { }
                }
                if (_apiGetConfig != null)
                {
                    var cfgBuf = new byte[512];
                    if (_apiGetConfig(_handle, "EcuPath", cfgBuf) != 0)
                        actualEcuPath = DecodeSystemAcpZ(cfgBuf);
                }
                if (setEcuOk == 0 && !string.IsNullOrWhiteSpace(_ecuDir) && Directory.Exists(_ecuDir) &&
                    !string.IsNullOrWhiteSpace(actualEcuPath) &&
                    !actualEcuPath.TrimEnd('\\', '/').Equals(_ecuDir.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
                {
                    ecuPathMismatch = true;
                }
                _activeInterface = iface;
                _activeRemoteHost = host;
                _activeExplicitPort = ResolveEffectivePort(iface, explicitPort);
            }
            else
            {
                _activeInterface = "";
                _activeRemoteHost = "";
                _activeExplicitPort = 0;
            }

            int errCode = 0;
            string errText = "";
            if (!_initialized)
            {
                if (_handle != 0)
                {
                    errCode = _apiErrorCode(_handle);
                    errText = GetErrorText();
                    // Prevent native EDIABAS handle/port leak when __apiInitExt fails but returns a non-zero diagnostic handle
                    try { _apiEnd(_handle); } catch { }
                    _handle = 0;
                }
                else
                {
                    errCode = -1;
                    errText = $"__apiInitExt failed for interface '{ifh}' (handle=0)";
                }
            }

            if (!_initialized && !string.IsNullOrEmpty(obdIniNote))
            {
                errText = string.IsNullOrEmpty(errText) ? obdIniNote : (errText + " " + obdIniNote);
            }

            var initRes = new Dictionary<string, object>
            {
                ["ok"] = _initialized,
                ["handle"] = _handle,
                ["interface"] = iface,
                ["ifh"] = ifh,
                ["remote_host"] = host,
                ["ecu_dir"] = _ecuDir,
                ["worker_arch"] = IntPtr.Size == 4 ? "x86" : "x64",
                ["ediabas_dll"] = _loadedDllName,
                ["set_ecu_path_ok"] = setEcuOk != 0,
                ["ecu_path_mismatch"] = ecuPathMismatch,
                ["verified_ecu_path"] = actualEcuPath,
                ["error_code"] = errCode,
                ["error_text"] = errText,
                ["error"] = _initialized ? "" : errText
            };
            if (!string.IsNullOrEmpty(obdIniNote))
                initRes["obd_ini_note"] = obdIniNote;
            return initRes;
        }

        private static int ResolveEffectivePort(string iface, int explicitPort)
        {
            if (explicitPort > 0) return explicitPort;
            if (iface == "ICOM_DCAN" || iface == "ICOM_D") return 52410;
            if (iface == "ICOM_DOIP") return 50162;
            if (iface == "ICOM_VCPI" || iface == "ENET") return 6801;
            if (iface == "ICOM" || iface == "ICOM_ENET" || iface == "ICOM_DIRECT" || iface == "ICOM_P") return 50160;
            return 0;
        }

        private static string DecodeSystemAcpZ(byte[] buf)
        {
            if (buf == null || buf.Length == 0) return "";
            int len = Array.IndexOf(buf, (byte)0);
            if (len < 0) len = buf.Length;
            return Encoding.Default.GetString(buf, 0, len).Trim();
        }

        private string GetErrorText()
        {
            if (_apiErrorText == null || _handle == 0) return "";
            var buf = new byte[512];
            _apiErrorText(_handle, buf, buf.Length);
            return DecodeCp1252Z(buf);
        }

        public bool WaitForDetachedBusyHandle(int maxWaitMs = 120000)
        {
            uint busyH;
            ApiStateDelegate apiState;
            ApiEndDelegate apiEnd;
            lock (_apiLock)
            {
                if (!_hasDetachedBusyHandle || _detachedBusyHandle == 0)
                    return true;
                busyH = _detachedBusyHandle;
                apiState = _apiState;
                apiEnd = _apiEnd;
            }
            if (apiState == null)
                return false;
            var sw = Stopwatch.StartNew();
            while (maxWaitMs < 0 || sw.ElapsedMilliseconds < maxWaitMs)
            {
                int st;
                try { st = apiState(busyH); }
                catch { return false; }
                if (st != 0)
                {
                    lock (_apiLock)
                    {
                        if (_hasDetachedBusyHandle && _detachedBusyHandle == busyH)
                        {
                            if (apiEnd != null)
                            {
                                try { apiEnd(busyH); } catch { }
                            }
                            _hasDetachedBusyHandle = false;
                            _detachedBusyHandle = 0;
                        }
                    }
                    return true;
                }
                Thread.Sleep(50);
            }
            return false;
        }

        public Dictionary<string, object> EndSession()
        {
            lock (_apiLock)
            {
                string channelName = !string.IsNullOrEmpty(_activeInterface)
                    ? _activeInterface
                    : (Environment.Is64BitProcess ? "x64" : "x86");
                if (_hasDetachedBusyHandle || TryDetachIfBusyLocked())
                {
                    string busyErr = "Cannot call __apiEnd while an APIBUSY handle exists; recycle worker process.";
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["released"] = false,
                        ["close_state"] = "unresolved",
                        ["failed_channels"] = new List<string> { channelName },
                        ["channel_errors"] = new Dictionary<string, object> { [channelName] = busyErr },
                        ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                        ["execution_state"] = "UNKNOWN",
                        ["unresolved"] = true,
                        ["operation"] = "ediabas_end",
                        ["error_code_str"] = "ERR_EXECUTION_STATE_UNKNOWN",
                        ["detach_worker"] = true,
                        ["process_left_running"] = true,
                        ["pid"] = Process.GetCurrentProcess().Id,
                        ["process_name"] = "BmwIstaBridge.exe",
                        ["error"] = busyErr
                    };
                }
                bool wasActive = _initialized || _handle != 0;
                string endErr = null;
                if (wasActive && _apiEnd != null)
                {
                    try { _apiEnd(_handle); }
                    catch (Exception ex) { endErr = ex.Message; }
                }
                _initialized = false;
                _handle = 0;
                _activeInterface = "";
                _activeRemoteHost = "";
                _activeExplicitPort = 0;
                if (!string.IsNullOrEmpty(endErr))
                {
                    string errText = $"__apiEnd failed: {endErr}";
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["released"] = false,
                        ["close_state"] = "partial_error",
                        ["failed_channels"] = new List<string> { channelName },
                        ["channel_errors"] = new Dictionary<string, object> { [channelName] = errText },
                        ["error"] = errText
                    };
                }
                return new Dictionary<string, object>
                {
                    ["ok"] = true,
                    ["released"] = wasActive,
                    ["close_state"] = wasActive ? "closed" : "not_running",
                    ["failed_channels"] = new List<string>(),
                    ["channel_errors"] = new Dictionary<string, object>()
                };
            }
        }

        public void Dispose()
        {
            lock (_apiLock)
            {
                // NEVER call _apiEnd(_handle) when a detached or active APIBUSY native worker thread is still running on that handle!
                if (!_hasDetachedBusyHandle && !TryDetachIfBusyLocked() && (_initialized || _handle != 0) && _apiEnd != null)
                {
                    try { _apiEnd(_handle); } catch { }
                }
                _initialized = false;
                _handle = 0;
                _activeInterface = "";
                _activeRemoteHost = "";
                _activeExplicitPort = 0;

                if (_hMod != IntPtr.Zero)
                {
                    // Never FreeLibrary api64.dll while a detached APIBUSY native worker thread may still be executing inside it!
                    if (!_hasDetachedBusyHandle)
                    {
                        ClearDelegatesLocked();
                        try { FreeLibrary(_hMod); } catch { }
                    }
                    _hMod = IntPtr.Zero;
                }
            }
        }
    }
}

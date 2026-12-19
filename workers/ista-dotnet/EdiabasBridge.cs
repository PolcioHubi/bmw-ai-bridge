using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace BmwIstaBridge
{
    /// <summary>
    /// Native 64-bit EDIABAS bridge wrapping D:\BMW\ISPI\TRIC\ISTA\Ediabas\BIN\api64.dll
    /// using the exact multi-handle `__api*` ABI (verified against apiNET464.dll &amp; api64.dll),
    /// plus offline BEST/2 (.prg / .grp) job info, table directory/row introspector,
    /// hex DTC dictionary lookup, and ENET HSFZ + DoIP UDP auto-discovery.
    /// </summary>
    public sealed class EdiabasBridge : IDisposable
    {
        private const int ApiMaxBinary = 65536;
        private const int ApiMaxText = 4096;
        private const uint LoadWithAlteredSearchPath = 0x00000008;
        private const uint Best2XorMask = 0xF7F7F7F7u;
        private const long MaxPrgDecodeCacheBytes = 128L * 1024L * 1024L;

        // Universal multi-platform core SGBDs (E/F/G/U/I/R series, petrol DME + diesel DDE + V8 dual-DME + EV/PHEV)
        private static readonly string[] CoreDtcSgbds =
        {
            // Body / Gateway / FEM / CAS / BDC / BCP
            "bdc", "bdc_g11", "bdc_g05", "bcp_sp21", "fem_20", "zgw_01", "cas", "cas4_2", "frm3", "jbbfe3r",
            // Petrol DME (I3/I4/I6/V8/V12 across E/F/G/U)
            "dme_bx8", "dme8ff_r", "dme8ff_l", "dme98_r", "dme98_l", "mevd172", "mevd172g", "msd80", "msd85",
            // Diesel DDE (B37/B47/B57/N47/N57 across E/F/G/U)
            "d70bx7a0", "d73n57a0", "d83bx7c0", "d94bx7a0", "dde701", "dde731", "dde626",
            // EV / PHEV HV powertrain
            "eme_01", "eme_i20", "sme_01", "sme_i20", "ccu_01",
            // Transmission / AWD / Chassis / Brakes / Steering
            "gsaw01", "gsaw02fh", "gsb231", "gszfb1", "gs8600", "dsc_i1", "dsc_g20", "dsc_87", "dsc_e60",
            "eps_i1", "eps_g20", "lmv_f45", "vtg_g20",
            // Cluster / Infotainment / Lighting / Climate / Safety / ADAS
            "komb25", "kombsp18", "kombsp21", "kombi87",
            "entrynav", "enavevo", "nbtevo", "hu_mgu", "hu_mgu2", "cic",
            "fle_l", "fle_r", "fle02_l", "fle02_r", "flm_01",
            "ihx_i1", "ihka_g20", "ihka87", "hkfm11", "acsm4i", "acsm5", "pma_15", "fzd_f15", "kafas20", "kafas04"
        };

        private static readonly Regex HsfzVinRegex = new Regex(@"VIN([A-HJ-NPR-Z0-9]{17})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex HsfzMacRegex = new Regex(@"MAC([0-9A-Fa-f]{12})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex HsfzDiagAddrRegex = new Regex(@"DIAGADR([0-9A-Fa-f]{2})", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex ValidComPortRegex = new Regex(@"^COM([1-9]\d{0,2})$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex ValidRemoteHostRegex = new Regex(@"^[A-Za-z0-9._-]+$", RegexOptions.Compiled);
        private static readonly Regex ValidDoipVinRegex = new Regex(@"^[A-HJ-NPR-Z0-9]{17}$", RegexOptions.Compiled);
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
        private IntPtr _hMod = IntPtr.Zero;

        public string ActiveInterface { get { lock (_apiLock) { return _activeInterface; } } }
        public string ActiveRemoteHost { get { lock (_apiLock) { return _activeRemoteHost; } } }
        public bool HasDetachedBusyHandle { get { lock (_apiLock) { return _hasDetachedBusyHandle; } } }

        // Thread-safe caches
        private readonly object _catalogLock = new object();
        private List<SgbdCatalogEntry> _sgbdCatalogCache;
        private readonly object _prgCacheLock = new object();
        private long _prgDecodeCacheBytes;
        private readonly ConcurrentDictionary<string, PrgDecodedEntry> _prgDecodeCache =
            new ConcurrentDictionary<string, PrgDecodedEntry>(StringComparer.OrdinalIgnoreCase);

        private sealed class SgbdCatalogEntry
        {
            public string Sgbd;
            public string FileName;
            public string Kind;
            public double SizeKb;
        }

        private sealed class PrgDecodedEntry
        {
            public byte[] DecodedBytes;
            public string DecodedText;
            public DateTime LastWriteTimeUtc;
            public long FileLength;
        }

        private sealed class Best2TableEntry
        {
            public string Name;
            public uint Offset;
            public uint Cols;
            public uint Rows;
        }

        // Exact multi-handle EDIABAS 64-bit C API delegates (first arg is always `ref uint handle` or `uint handle`)
        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiInitDelegate(ref uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiInitExtDelegate(ref uint handle, string ifh, string unit, string app, string reserved);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiEndDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiSetConfigDelegate(uint handle, string cfgName, string cfgValue);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiGetConfigDelegate(uint handle, string cfgName, byte[] buf);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiJobDelegate(uint handle, string ecu, string job, string para, string result);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiStateDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiStateExtDelegate(uint handle, int suspendTime);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiBreakDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiErrorCodeDelegate(uint handle);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate void ApiErrorTextDelegate(uint handle, byte[] buf, int bufSize);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultSetsDelegate(uint handle, out ushort sets);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultNumberDelegate(uint handle, out ushort count, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultNameDelegate(uint handle, byte[] buf, ushort index, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultFormatDelegate(uint handle, out int fmt, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultCharDelegate(uint handle, out sbyte val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultByteDelegate(uint handle, out byte val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultIntDelegate(uint handle, out short val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultWordDelegate(uint handle, out ushort val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultLongDelegate(uint handle, out int val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultDWordDelegate(uint handle, out uint val, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultTextDelegate(uint handle, byte[] buf, byte[] name, ushort set, string format);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultBinaryDelegate(uint handle, byte[] buf, out ushort len, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultBinaryExtDelegate(uint handle, byte[] buf, out uint len, uint bufSize, byte[] name, ushort set);

        [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Ansi)]
        private delegate int ApiResultRealDelegate(uint handle, out double val, byte[] name, ushort set);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibraryEx(string lpFileName, IntPtr hFile, uint dwFlags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr LoadLibrary(string lpFileName);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
        private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeLibrary(IntPtr hModule);

        private ApiInitDelegate _apiInit;
        private ApiInitExtDelegate _apiInitExt;
        private ApiEndDelegate _apiEnd;
        private ApiSetConfigDelegate _apiSetConfig;
        private ApiGetConfigDelegate _apiGetConfig;
        private ApiJobDelegate _apiJob;
        private ApiStateDelegate _apiState;
        private ApiStateExtDelegate _apiStateExt;
        private ApiBreakDelegate _apiBreak;
        private ApiErrorCodeDelegate _apiErrorCode;
        private ApiErrorTextDelegate _apiErrorText;
        private ApiResultSetsDelegate _apiResultSets;
        private ApiResultNumberDelegate _apiResultNumber;
        private ApiResultNameDelegate _apiResultName;
        private ApiResultFormatDelegate _apiResultFormat;
        private ApiResultCharDelegate _apiResultChar;
        private ApiResultByteDelegate _apiResultByte;
        private ApiResultIntDelegate _apiResultInt;
        private ApiResultWordDelegate _apiResultWord;
        private ApiResultLongDelegate _apiResultLong;
        private ApiResultDWordDelegate _apiResultDWord;
        private ApiResultTextDelegate _apiResultText;
        private ApiResultBinaryDelegate _apiResultBinary;
        private ApiResultBinaryExtDelegate _apiResultBinaryExt;
        private ApiResultRealDelegate _apiResultReal;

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
                if (required) throw new EntryPointNotFoundException($"Missing export '{name}' in api64.dll");
                return null;
            }
            return Marshal.GetDelegateForFunctionPointer<T>(ptr);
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
            if (_handle == 0 || _apiState == null) return false;
            int st;
            try { st = _apiState(_handle); }
            catch { st = 0; }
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
            string fullBinDir = Path.GetFullPath(_ediabasBinDir);
            string fullEcuDir = string.IsNullOrWhiteSpace(_ecuDir) ? _ecuDir : Path.GetFullPath(_ecuDir);
            var dllPath = Path.Combine(fullBinDir, "api64.dll");
            if (!File.Exists(dllPath))
            {
                var altPath = Path.Combine(fullBinDir, "Api64.dll");
                if (File.Exists(altPath)) dllPath = altPath;
                else throw new FileNotFoundException("EDIABAS api64.dll not found", dllPath);
            }
            dllPath = Path.GetFullPath(dllPath);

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

            // Check D-CAN / STD:OBD handling BEFORE loading/re-initializing genuine EDIABAS 7.7.3 api64.dll
            bool isEdiabasLibMode = _isDcanWorker || _ediabasBinDir.IndexOf("EdiabasLib", StringComparison.OrdinalIgnoreCase) >= 0;
            if (iface == "STD:OBD" && !isEdiabasLibMode)
            {
                string ediabasLibPath = string.IsNullOrWhiteSpace(_istaHome)
                    ? ""
                    : Path.Combine(_istaHome, "EdiabasLib", "Api64.dll");
                bool ediabasLibExists = !string.IsNullOrWhiteSpace(ediabasLibPath) && File.Exists(ediabasLibPath);
                string msg = ediabasLibExists
                    ? $"STD:OBD (D-CAN) is not included in genuine EDIABAS 7.7.3 api64.dll. Shipped EdiabasLib was detected at '{ediabasLibPath}'; launch a dedicated D-CAN worker with --ediabas-bin \"{Path.GetDirectoryName(ediabasLibPath)}\" --dcan-worker (in-process DLL swap is disabled to keep ENET/ICOM stable)."
                    : "STD:OBD (D-CAN) is not included in genuine EDIABAS 7.7.3. Use ENET/ICOM or configure a dedicated EdiabasLib worker for D-CAN.";
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["interface"] = iface,
                    ["error_code"] = 37,
                    ["ediabas_lib_available"] = ediabasLibExists,
                    ["ediabas_lib_path"] = ediabasLibExists ? ediabasLibPath : "",
                    ["error_text"] = msg,
                    ["error"] = msg
                };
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
            string ifh;
            string unit = "_";
            string app = "BMW-AI-BRIDGE";
            string reserved;
            if (iface == "STD:OBD")
            {
                ifh = "STD:OBD";
                reserved = !string.IsNullOrWhiteSpace(host) ? $"ObdComPort={host}" : "";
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
                reserved = string.IsNullOrWhiteSpace(host)
                    ? ""
                    : $"RemoteHost={host};DiagnosticPort={diagPort};ControlPort=6811;PortDoIP=13400";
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
            _handle = handle;
            _initialized = ok != 0 && _handle != 0;

            string actualEcuPath = "";
            int setEcuOk = 0;
            bool ecuPathMismatch = false;
            if (_initialized)
            {
                setEcuOk = _apiSetConfig(_handle, "EcuPath", _ecuDir);
                _apiSetConfig(_handle, "Simulation", "0");
                if (iface == "STD:OBD" && !string.IsNullOrWhiteSpace(host))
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

            return new Dictionary<string, object>
            {
                ["ok"] = _initialized,
                ["handle"] = _handle,
                ["interface"] = iface,
                ["ifh"] = ifh,
                ["remote_host"] = host,
                ["ecu_dir"] = _ecuDir,
                ["set_ecu_path_ok"] = setEcuOk != 0,
                ["ecu_path_mismatch"] = ecuPathMismatch,
                ["verified_ecu_path"] = actualEcuPath,
                ["error_code"] = errCode,
                ["error_text"] = errText,
                ["error"] = _initialized ? "" : errText
            };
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

        private static string EnsureJobStatusInResultFilter(string resultFilter)
        {
            string rf = (resultFilter ?? "").Trim();
            if (string.IsNullOrEmpty(rf)) return "";
            if (rf.IndexOf('\0') >= 0) return "";
            bool hasJobStatus = false;
            foreach (var part in rf.Split(';'))
            {
                if (part.Trim().Equals("JOB_STATUS", StringComparison.OrdinalIgnoreCase))
                {
                    hasJobStatus = true;
                    break;
                }
            }
            // Prepend JOB_STATUS so EDIABAS APIMAXRESULT (256 bytes) can NEVER truncate it off the tail!
            string eff = hasJobStatus ? rf : (rf.StartsWith(";", StringComparison.Ordinal) ? ("JOB_STATUS" + rf) : ("JOB_STATUS;" + rf));
            if (Encoding.Default.GetByteCount(eff) > 255)
            {
                // Fall back to unfiltered result sets rather than letting EDIABAS silently truncate resultFilter at 256 bytes
                return "";
            }
            return eff;
        }

        public Dictionary<string, object> RunJob(
            string sgbd,
            string job,
            string args = "",
            string resultFilter = "",
            string interfaceType = "",
            string remoteHost = "",
            int timeoutMs = 30000)
        {
            lock (_apiLock)
            {
                return RunJobLocked(sgbd, job, args, resultFilter, interfaceType, remoteHost, timeoutMs);
            }
        }

        private Dictionary<string, object> RunJobLocked(
            string sgbd,
            string job,
            string args,
            string resultFilter,
            string interfaceType,
            string remoteHost,
            int timeoutMs)
        {
            string cleanSgbd = (sgbd ?? "").Trim();
            string cleanJob = (job ?? "").Trim();
            if (!WorkerSafetyGuard.IsValidSgbdIdentifier(cleanSgbd))
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Invalid sgbd name: {sgbd}" };
            }
            if (string.IsNullOrWhiteSpace(cleanJob))
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "job is required" };
            }

            bool hasActive = _initialized && _handle != 0 && !string.IsNullOrEmpty(_activeInterface);
            string wantIface = string.IsNullOrWhiteSpace(interfaceType)
                ? (hasActive ? _activeInterface : DefaultInterface)
                : NormalizeInterface(interfaceType);

            string wantHost;
            int wantPort;
            if (string.IsNullOrWhiteSpace(remoteHost) && hasActive && wantIface.Equals(_activeInterface, StringComparison.OrdinalIgnoreCase))
            {
                wantHost = _activeRemoteHost;
                wantPort = _activeExplicitPort;
            }
            else
            {
                ParseHostAndPort(remoteHost, out wantHost, out wantPort);
                wantPort = ResolveEffectivePort(wantIface, wantPort);
            }

            int effectiveTimeout = Math.Max(1000, Math.Min(timeoutMs, 300000));

            if (!_initialized || _handle == 0 ||
                !wantIface.Equals(_activeInterface, StringComparison.OrdinalIgnoreCase) ||
                !wantHost.Equals(_activeRemoteHost, StringComparison.OrdinalIgnoreCase) ||
                wantPort != _activeExplicitPort)
            {
                string initHostArg = string.IsNullOrWhiteSpace(wantHost)
                    ? ""
                    : (wantPort > 0 ? $"{wantHost}:{wantPort}" : wantHost);
                var initRes = Init(wantIface, initHostArg);
                if (!(bool)initRes["ok"]) return initRes;
            }

            string cleanArgs = args ?? "";
            if (cleanArgs.IndexOf('\0') >= 0)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error_code"] = "ERR_INVALID_INPUT",
                    ["error_text"] = "EDIABAS job args must not contain NUL (\\0) characters.",
                    ["error"] = "EDIABAS job args must not contain NUL (\\0) characters."
                };
            }
            if (Encoding.Default.GetByteCount(cleanArgs) > 1023)
            {
                string lenErr = $"EDIABAS job args exceed APIMAXPARA limit (1023 bytes; got {Encoding.Default.GetByteCount(cleanArgs)} bytes).";
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error_code"] = "ERR_INVALID_INPUT",
                    ["error_text"] = lenErr,
                    ["error"] = lenErr
                };
            }
            string effectiveFilter = EnsureJobStatusInResultFilter(resultFilter);
            bool isMutatingJob = WorkerSafetyGuard.IsJobMutating(cleanJob);

            _apiJob(_handle, cleanSgbd, cleanJob, cleanArgs, effectiveFilter);
            var sw = Stopwatch.StartNew();
            int state = 0;
            bool timedOut = false;
            bool completedAfterTimeout = false;
            bool handleDetachedBusy = false;
            try
            {
                while (sw.ElapsedMilliseconds < effectiveTimeout)
                {
                    state = _apiStateExt != null ? _apiStateExt(_handle, 10) : _apiState(_handle);
                    if (state != 0) break;
                    if (_apiStateExt == null) Thread.Sleep(5);
                }
                timedOut = state == 0;
                if (timedOut)
                {
                    // NEVER call __apiBreak on a MUTATING ECU job (could abort EEPROM/routine/flash state mid-transaction).
                    if (!isMutatingJob && _apiBreak != null)
                    {
                        try { _apiBreak(_handle); } catch { }
                    }
                    // Poll up to 1500ms for job cancellation (RO) or natural completion (mutating/RO)
                    var breakSw = Stopwatch.StartNew();
                    int postState = 0;
                    while (breakSw.ElapsedMilliseconds < 1500)
                    {
                        postState = _apiState(_handle);
                        if (postState != 0) break;
                        Thread.Sleep(20);
                    }
                    if (postState == 1 && _apiErrorCode(_handle) == 0)
                    {
                        // Job actually completed cleanly right after timeout — recover results instead of hiding an executed mutation!
                        state = 1;
                        timedOut = false;
                        completedAfterTimeout = true;
                    }
                    else if (postState == 0)
                    {
                        // NEVER call __apiEnd while state == APIBUSY (violates EDIABAS ABI & risks deadlock/crash).
                        // Detach state fail-closed, refuse future re-init in this worker, and report UNKNOWN execution state!
                        handleDetachedBusy = true;
                        _detachedBusyHandle = _handle;
                        _hasDetachedBusyHandle = true;
                        _initialized = false;
                        _handle = 0;
                        _activeInterface = "";
                        _activeRemoteHost = "";
                        _activeExplicitPort = 0;
                    }
                    else
                    {
                        state = postState;
                    }
                }
            }
            catch
            {
                TryDetachIfBusyLocked();
                throw;
            }

            int errCode = _handle != 0 ? _apiErrorCode(_handle) : -1;
            if (state != 1 || errCode != 0)
            {
                string errText = GetErrorText();
                if (string.IsNullOrWhiteSpace(errText) && timedOut)
                    errText = $"EDIABAS job timed out after {effectiveTimeout}ms";
                var errResp = new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["sgbd"] = sgbd,
                    ["job"] = job,
                    ["state"] = state,
                    ["timed_out"] = timedOut,
                    ["timeout_ms"] = effectiveTimeout,
                    ["error_code"] = errCode,
                    ["error_text"] = errText,
                    ["error"] = errText,
                    ["elapsed_ms"] = sw.ElapsedMilliseconds
                };
                if ((timedOut && isMutatingJob) || handleDetachedBusy)
                {
                    errResp["execution_state"] = "UNKNOWN";
                    errResp["ediabas_error_code"] = errCode;
                    errResp["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN";
                    errResp["error_code_str"] = "ERR_EXECUTION_STATE_UNKNOWN";
                    errResp["process_left_running"] = handleDetachedBusy;
                    if (handleDetachedBusy)
                        errResp["detach_worker"] = true;
                    errResp["pid"] = Process.GetCurrentProcess().Id;
                    errResp["process_name"] = "BmwIstaBridge.exe";
                }
                else if (timedOut)
                {
                    // apiBreak() cancelled this strictly read-only job cleanly (postState != APIBUSY)
                    errResp["process_left_running"] = false;
                }
                return errResp;
            }

            ushort sets = 0;
            bool hasSets = _apiResultSets(_handle, out sets) != 0;
            var resultSets = new List<Dictionary<string, object>>();
            int unreadSetsCount = 0;
            int unreadFieldsCount = 0;
            bool binaryTruncated = false;

            if (hasSets)
            {
                for (int s = 0; s <= sets; s++)
                {
                    ushort count = 0;
                    bool gotCount = _apiResultNumber(_handle, out count, (ushort)s) != 0;
                    var row = new Dictionary<string, object>();
                    if (!gotCount)
                    {
                        unreadSetsCount++;
                    }
                    else
                    {
                        for (int idx = 1; idx <= count; idx++)
                        {
                            var nameBuf = new byte[256];
                            if (_apiResultName(_handle, nameBuf, (ushort)idx, (ushort)s) == 0)
                            {
                                unreadFieldsCount++;
                                continue;
                            }
                            nameBuf[nameBuf.Length - 1] = 0;
                            string rName = DecodeCp1252Z(nameBuf);
                            if (string.IsNullOrEmpty(rName))
                            {
                                unreadFieldsCount++;
                                continue;
                            }
                            int fmt = -1;
                            if (_apiResultFormat(_handle, out fmt, nameBuf, (ushort)s) == 0)
                                fmt = -1;

                            // EDIABAS formats: 0=CHAR, 1=BYTE, 2=INT, 3=WORD, 4=LONG, 5=DWORD, 6=TEXT, 7=BINARY, 8=REAL
                            bool readOk = false;
                            switch (fmt)
                            {
                                case 0:
                                    if (_apiResultChar != null && _apiResultChar(_handle, out sbyte cval, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = (int)cval;
                                        readOk = true;
                                    }
                                    break;
                                case 1:
                                    if (_apiResultByte != null && _apiResultByte(_handle, out byte bval, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = (int)bval;
                                        readOk = true;
                                    }
                                    break;
                                case 2:
                                    if (_apiResultInt != null && _apiResultInt(_handle, out short ival, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = (int)ival;
                                        readOk = true;
                                    }
                                    break;
                                case 3:
                                    if (_apiResultWord != null && _apiResultWord(_handle, out ushort wval, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = (int)wval;
                                        readOk = true;
                                    }
                                    break;
                                case 4:
                                    if (_apiResultLong != null && _apiResultLong(_handle, out int lval, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = lval;
                                        readOk = true;
                                    }
                                    break;
                                case 5:
                                    if (_apiResultDWord != null && _apiResultDWord(_handle, out uint dwval, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = (long)dwval;
                                        readOk = true;
                                    }
                                    break;
                                case 7:
                                    if (_apiResultBinaryExt != null)
                                    {
                                        var bin = new byte[ApiMaxBinary];
                                        if (_apiResultBinaryExt(_handle, bin, out uint blenExt, (uint)bin.Length, nameBuf, (ushort)s) != 0)
                                        {
                                            if (blenExt > (uint)bin.Length)
                                                binaryTruncated = true;
                                            row[rName] = BitConverter.ToString(bin, 0, (int)Math.Min(blenExt, (uint)bin.Length)).Replace("-", " ");
                                            readOk = true;
                                        }
                                    }
                                    // Fallback to basic apiResultBinary if extended binary API failed (#471)
                                    if (!readOk && _apiResultBinary != null)
                                    {
                                        var bin = new byte[ApiMaxBinary];
                                        if (_apiResultBinary(_handle, bin, out ushort blen, nameBuf, (ushort)s) != 0)
                                        {
                                            if (blen > bin.Length)
                                                binaryTruncated = true;
                                            row[rName] = BitConverter.ToString(bin, 0, Math.Min((int)blen, bin.Length)).Replace("-", " ");
                                            readOk = true;
                                        }
                                    }
                                    break;
                                case 8:
                                    if (_apiResultReal != null && _apiResultReal(_handle, out double dval, nameBuf, (ushort)s) != 0)
                                    {
                                        row[rName] = (double.IsNaN(dval) || double.IsInfinity(dval))
                                            ? (object)dval.ToString(CultureInfo.InvariantCulture)
                                            : dval;
                                        readOk = true;
                                    }
                                    break;
                            }

                            if (!readOk)
                            {
                                var txtBuf = new byte[ApiMaxText];
                                if (_apiResultText(_handle, txtBuf, nameBuf, (ushort)s, "") != 0)
                                    row[rName] = DecodeCp1252Z(txtBuf);
                                else
                                    unreadFieldsCount++;
                            }
                        }
                    }
                    // Preserve Set 0 slot even when empty (when ECU sets >= 1 exist) so Set 1 is NEVER shifted into index 0!
                    if (row.Count > 0 || (s == 0 && sets > 0))
                        resultSets.Add(row);
                }
            }

            // Collect JOB_STATUS across ALL result sets (functional broadcast jobs return one set per ECU: sets 1..N)
            var jobStatuses = new List<string>();
            bool anyOkay = false;
            bool anyErrorStatus = false;
            string firstErrorStatus = "";
            int ecuSetsWithoutJobStatus = 0;
            for (int rsIdx = 0; rsIdx < resultSets.Count; rsIdx++)
            {
                var rs = resultSets[rsIdx];
                bool foundStatusInSet = false;
                foreach (var kv in rs)
                {
                    if (kv.Key.Equals("JOB_STATUS", StringComparison.OrdinalIgnoreCase))
                    {
                        string st = kv.Value != null ? kv.Value.ToString().Trim() : "";
                        if (!string.IsNullOrEmpty(st))
                        {
                            foundStatusInSet = true;
                            jobStatuses.Add(st);
                            if (st.Equals("OKAY", StringComparison.OrdinalIgnoreCase))
                                anyOkay = true;
                            else
                            {
                                anyErrorStatus = true;
                                if (string.IsNullOrEmpty(firstErrorStatus)) firstErrorStatus = st;
                            }
                        }
                        break;
                    }
                }
                // In functional broadcast responses, Set 0 is global metadata and each ECU gets a non-empty set >= 1.
                // Track any non-empty ECU set >= 1 that omitted JOB_STATUS so mutating broadcasts cannot mask partial failure!
                if (rsIdx >= 1 && rs.Count > 0 && !foundStatusInSet)
                {
                    ecuSetsWithoutJobStatus++;
                }
            }

            // Read-only functional broadcast probes (e.g. f01 IDENT_FUNKTIONAL) succeed if at least one ECU returned OKAY
            // (non-fitted optional ECUs may return negative responses; partial_ecu_errors=true is always reported).
            // ANY mutating job (including functional broadcasts!) and ANY direct single-ECU job MUST fail if ANY set
            // returned a non-OKAY JOB_STATUS, OR if a mutating functional broadcast had any non-empty ECU set without JOB_STATUS!
            // Missing JOB_STATUS is ALWAYS a failure except for EDIABAS built-in metadata job INFO.
            bool isBroadcast = WorkerSafetyGuard.IsFunctionalBroadcastSgbd(cleanSgbd);
            bool isBuiltInInfoJob = cleanJob.Equals("INFO", StringComparison.OrdinalIgnoreCase);
            bool hasPartialReadLoss = unreadSetsCount > 0 || unreadFieldsCount > 0;
            bool broadcastMutatingMissingStatus = isBroadcast && isMutatingJob && ecuSetsWithoutJobStatus > 0;
            bool mutatingReadLoss = isMutatingJob && hasPartialReadLoss;
            bool ecuOk = jobStatuses.Count == 0
                ? (isBuiltInInfoJob && !isMutatingJob && resultSets.Count > 0)
                : ((isBroadcast && !isMutatingJob)
                    ? anyOkay
                    : (anyOkay && !anyErrorStatus && !broadcastMutatingMissingStatus && !mutatingReadLoss));
            string jobStatus = ecuOk
                ? (anyErrorStatus ? $"OKAY (partial; also {firstErrorStatus})" : (anyOkay ? "OKAY" : ""))
                : (!string.IsNullOrEmpty(firstErrorStatus)
                    ? firstErrorStatus
                    : (mutatingReadLoss
                        ? $"PARTIAL_READ_LOSS (unread_sets={unreadSetsCount}, unread_fields={unreadFieldsCount})"
                        : (broadcastMutatingMissingStatus
                            ? $"MISSING_JOB_STATUS ({ecuSetsWithoutJobStatus} ECU set(s) without JOB_STATUS)"
                            : (jobStatuses.Count == 0 ? "MISSING_JOB_STATUS" : "ERROR"))));

            var response = new Dictionary<string, object>
            {
                ["ok"] = ecuOk,
                ["api_ok"] = true,
                ["sgbd"] = sgbd,
                ["job"] = job,
                ["job_status"] = jobStatus,
                ["job_statuses"] = jobStatuses,
                ["ecu_ok"] = ecuOk,
                ["partial_ecu_errors"] = (anyOkay && anyErrorStatus) || (isBroadcast && ecuSetsWithoutJobStatus > 0) || hasPartialReadLoss,
                ["missing_ecu_job_status_sets"] = ecuSetsWithoutJobStatus,
                ["sets_count"] = resultSets.Count,
                ["elapsed_ms"] = sw.ElapsedMilliseconds,
                ["sets"] = resultSets
            };
            if (unreadSetsCount > 0)
                response["unread_sets_count"] = unreadSetsCount;
            if (unreadFieldsCount > 0)
                response["unread_fields_count"] = unreadFieldsCount;
            if (binaryTruncated)
                response["binary_truncated"] = true;
            if (completedAfterTimeout)
                response["completed_after_timeout"] = true;
            if (!ecuOk)
            {
                string ecuErr = $"ECU JOB_STATUS error: {jobStatus}";
                response["error_text"] = ecuErr;
                response["error"] = ecuErr;
            }
            return response;
        }

        private DateTime _sgbdCacheStampUtc = DateTime.MinValue;
        private int _sgbdCacheEntryCount = -1;
        private ulong _sgbdCacheFingerprint = 0;

        private static ulong ComputeSgbdCatalogFingerprint(List<FileInfo> files)
        {
            files.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));
            unchecked
            {
                const ulong fnvOffset = 14695981039346656037UL;
                const ulong fnvPrime = 1099511628211UL;
                ulong h = fnvOffset;
                foreach (var fi in files)
                {
                    string lowerName = fi.Name.ToLowerInvariant();
                    for (int i = 0; i < lowerName.Length; i++)
                    {
                        h ^= lowerName[i];
                        h *= fnvPrime;
                    }
                    h ^= 0xFFUL;
                    h *= fnvPrime;
                    ulong len = (ulong)fi.Length;
                    for (int b = 0; b < 8; b++)
                    {
                        h ^= (len >> (b * 8)) & 0xFFUL;
                        h *= fnvPrime;
                    }
                    ulong ticks = (ulong)fi.LastWriteTimeUtc.Ticks;
                    for (int b = 0; b < 8; b++)
                    {
                        h ^= (ticks >> (b * 8)) & 0xFFUL;
                        h *= fnvPrime;
                    }
                }
                return h;
            }
        }

        private List<SgbdCatalogEntry> GetCachedSgbdCatalog()
        {
            lock (_catalogLock)
            {
                if (_sgbdCatalogCache != null && Directory.Exists(_ecuDir))
                {
                    try
                    {
                        var dirStamp = Directory.GetLastWriteTimeUtc(_ecuDir);
                        var curFiles = new List<FileInfo>();
                        foreach (var p in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly)
                            .Concat(Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly)))
                        {
                            curFiles.Add(new FileInfo(p));
                        }
                        ulong curFp = ComputeSgbdCatalogFingerprint(curFiles);
                        if (dirStamp == _sgbdCacheStampUtc
                            && curFiles.Count == _sgbdCacheEntryCount
                            && curFp == _sgbdCacheFingerprint)
                            return _sgbdCatalogCache;
                    }
                    catch { }
                }
                var list = new List<SgbdCatalogEntry>();
                var allFiles = new List<FileInfo>();
                if (Directory.Exists(_ecuDir))
                {
                    try { _sgbdCacheStampUtc = Directory.GetLastWriteTimeUtc(_ecuDir); } catch { }
                    foreach (var p in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly))
                    {
                        var fi = new FileInfo(p);
                        allFiles.Add(fi);
                        list.Add(new SgbdCatalogEntry
                        {
                            Sgbd = Path.GetFileNameWithoutExtension(fi.Name),
                            FileName = fi.Name,
                            Kind = "prg",
                            SizeKb = Math.Round(fi.Length / 1024.0, 1)
                        });
                    }
                    foreach (var p in Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly))
                    {
                        var fi = new FileInfo(p);
                        allFiles.Add(fi);
                        list.Add(new SgbdCatalogEntry
                        {
                            Sgbd = Path.GetFileNameWithoutExtension(fi.Name),
                            FileName = fi.Name,
                            Kind = "grp",
                            SizeKb = Math.Round(fi.Length / 1024.0, 1)
                        });
                    }
                    list.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.FileName, b.FileName));
                }
                _sgbdCacheEntryCount = list.Count;
                _sgbdCacheFingerprint = ComputeSgbdCatalogFingerprint(allFiles);
                _sgbdCatalogCache = list;
                return _sgbdCatalogCache;
            }
        }

        /// <summary>
        /// Searches all .prg and .grp SGBD files in ISTA\Ecu offline (cached) and optionally extracts BEST/2 job names.
        /// </summary>
        public Dictionary<string, object> SearchSgbdCatalog(
            string query = "",
            string inspectSgbd = "",
            int limit = 50,
            bool includeGroups = true,
            string jobQuery = "",
            int jobLimit = 200)
        {
            if (!Directory.Exists(_ecuDir))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Ecu dir not found: {_ecuDir}" };

            var all = GetCachedSgbdCatalog();
            int prgCount = 0;
            int grpCount = 0;
            foreach (var item in all)
            {
                if (item.Kind == "prg") prgCount++;
                else grpCount++;
            }

            int maxMatches = Math.Max(1, Math.Min(limit, 500));
            var matches = all
                .Where(f => (includeGroups || f.Kind == "prg") &&
                            (string.IsNullOrWhiteSpace(query) ||
                             f.FileName.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0))
                .Take(maxMatches)
                .Select(f => new Dictionary<string, object>
                {
                    ["sgbd"] = f.Sgbd,
                    ["file"] = f.FileName,
                    ["kind"] = f.Kind,
                    ["size_kb"] = f.SizeKb
                })
                .ToList();

            var res = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["total_prg_count"] = prgCount,
                ["total_grp_count"] = includeGroups ? grpCount : 0,
                ["query"] = query,
                ["matches"] = matches
            };

            if (!string.IsNullOrWhiteSpace(inspectSgbd))
            {
                bool inspectOnly = string.IsNullOrWhiteSpace(query);
                string prgPath = ResolveEcuFile(inspectSgbd);
                if (prgPath == null)
                {
                    string errMsg = $"SGBD not found in {_ecuDir}: {inspectSgbd}";
                    res["inspected_error"] = errMsg;
                    res["inspected_ok"] = false;
                    if (inspectOnly)
                    {
                        res["ok"] = false;
                        res["error"] = errMsg;
                    }
                }
                else
                {
                    var fi = new FileInfo(prgPath);
                    bool validBest2 = fi.Length >= 0x94;
                    if (validBest2)
                    {
                        try
                        {
                            byte[] hdr = new byte[(int)Math.Min(128L, fi.Length)];
                            using (var fs = new FileStream(prgPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                            {
                                fs.Read(hdr, 0, hdr.Length);
                            }
                            string hdrAscii = Encoding.ASCII.GetString(hdr);
                            if (hdrAscii.IndexOf("BEST", StringComparison.OrdinalIgnoreCase) < 0 &&
                                hdrAscii.IndexOf("EDIABAS", StringComparison.OrdinalIgnoreCase) < 0 &&
                                hdrAscii.IndexOf("@(#)", StringComparison.Ordinal) < 0)
                            {
                                validBest2 = false;
                            }
                        }
                        catch
                        {
                            validBest2 = false;
                        }
                    }
                    bool hasValidJobDir = false;
                    var allJobs = validBest2 ? ExtractBest2Jobs(prgPath, out hasValidJobDir) : new List<string>();
                    if (!validBest2 || !hasValidJobDir || allJobs.Count == 0)
                    {
                        string errMsg = $"Invalid or corrupt BEST/2 SGBD file: {Path.GetFileName(prgPath)} ({fi.Length} bytes)";
                        res["inspected_sgbd"] = Path.GetFileNameWithoutExtension(prgPath);
                        res["inspected_file"] = Path.GetFileName(prgPath);
                        res["inspected_ok"] = false;
                        res["inspected_error"] = errMsg;
                        res["total_jobs_count"] = 0;
                        res["jobs"] = new List<string>();
                        if (inspectOnly)
                        {
                            res["ok"] = false;
                            res["error"] = errMsg;
                        }
                    }
                    else
                    {
                        int maxJobs = Math.Max(1, Math.Min(jobLimit <= 0 ? 200 : jobLimit, 2000));
                        var filteredJobs = string.IsNullOrWhiteSpace(jobQuery)
                            ? allJobs.Take(maxJobs).ToList()
                            : allJobs.Where(j => j.IndexOf(jobQuery, StringComparison.OrdinalIgnoreCase) >= 0)
                                     .Take(maxJobs)
                                     .ToList();
                        res["inspected_sgbd"] = Path.GetFileNameWithoutExtension(prgPath);
                        res["inspected_file"] = Path.GetFileName(prgPath);
                        res["inspected_ok"] = true;
                        res["total_jobs_count"] = allJobs.Count;
                        res["jobs"] = filteredJobs;
                    }
                }
            }

            return res;
        }

        private bool TryLoadBest2File(
            string sgbd,
            int minBytes,
            out string prgPath,
            out byte[] data,
            out Dictionary<string, object> error)
        {
            prgPath = null;
            data = null;
            error = null;
            if (string.IsNullOrWhiteSpace(sgbd))
            {
                error = new Dictionary<string, object> { ["ok"] = false, ["error"] = "sgbd is required" };
                return false;
            }
            prgPath = ResolveEcuFile(sgbd);
            if (prgPath == null)
            {
                error = new Dictionary<string, object> { ["ok"] = false, ["error"] = $"SGBD not found in {_ecuDir}: {sgbd}" };
                return false;
            }
            data = File.ReadAllBytes(prgPath);
            if (data.Length < minBytes)
            {
                error = new Dictionary<string, object> { ["ok"] = false, ["error"] = $"File too small to be valid BEST/2 SGBD: {prgPath}" };
                return false;
            }
            return true;
        }

        /// <summary>
        /// Deep BEST/2 Job Info parser (header offset 0x90 -> length-prefixed XOR-0xF7 cp1252 text section).
        /// Extracts ECU header metadata plus full per-job comments, arguments (name/type/comment), and results (name/type/comment).
        /// </summary>
        public Dictionary<string, object> InspectSgbdJob(string sgbd, string jobFilter = "", int limit = 50)
        {
            if (!TryLoadBest2File(sgbd, 0x94, out string prgPath, out byte[] data, out var loadErr))
                return loadErr;

            uint infoOff = BitConverter.ToUInt32(data, 0x90);
            if (infoOff == 0 || (long)infoOff + 4L > data.Length || infoOff > (uint)int.MaxValue)
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"No BEST/2 Job Info section at 0x90 in {Path.GetFileName(prgPath)}" };

            uint declaredLen = BitConverter.ToUInt32(data, (int)infoOff);
            long avail = data.Length - ((long)infoOff + 4L);
            if (declaredLen == 0 || declaredLen > avail || declaredLen > (uint)int.MaxValue)
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Invalid or truncated BEST/2 Job Info section length ({declaredLen} bytes declared, {avail} available) in {Path.GetFileName(prgPath)}"
                };
            int actualLen = (int)declaredLen;

            var decoded = new byte[actualLen];
            int srcBase = (int)(infoOff + 4);
            for (int i = 0; i < actualLen; i++)
                decoded[i] = (byte)(data[srcBase + i] ^ 0xF7);

            string infoText = Encoding.GetEncoding(1252).GetString(decoded);

            string ecu = "";
            string origin = "";
            string revision = "";
            string author = "";
            string ecuComment = "";

            var allJobs = new List<Dictionary<string, object>>();
            Dictionary<string, object> currentJob = null;
            List<Dictionary<string, object>> currentArgs = null;
            List<Dictionary<string, object>> currentResults = null;
            Dictionary<string, object> lastParam = null;
            string lastCommentField = "";

            using (var sr = new StringReader(infoText))
            {
                string rawLine;
                while ((rawLine = sr.ReadLine()) != null)
                {
                    if (rawLine.Length == 0) continue;

                    if (TryExtractTag(rawLine, "ECU:", out string v))
                    {
                        ecu = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ORIGIN:", out v))
                    {
                        origin = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "REVISION:", out v))
                    {
                        revision = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "AUTHOR:", out v))
                    {
                        author = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ECUCOMMENT:", out v))
                    {
                        ecuComment = AppendLine(ecuComment, v);
                        lastCommentField = "ecu_comment";
                    }
                    else if (TryExtractTag(rawLine, "JOBNAME:", out v))
                    {
                        currentArgs = new List<Dictionary<string, object>>();
                        currentResults = new List<Dictionary<string, object>>();
                        currentJob = new Dictionary<string, object>
                        {
                            ["name"] = v,
                            ["comment"] = "",
                            ["args"] = currentArgs,
                            ["results"] = currentResults
                        };
                        allJobs.Add(currentJob);
                        lastParam = null;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "JOBCOMMENT:", out v))
                    {
                        if (currentJob != null)
                            currentJob["comment"] = AppendLine((string)currentJob["comment"], v);
                        lastParam = null;
                        lastCommentField = "job_comment";
                    }
                    else if (TryExtractTag(rawLine, "ARG:", out v))
                    {
                        if (currentArgs != null)
                        {
                            lastParam = new Dictionary<string, object>
                            {
                                ["name"] = v,
                                ["type"] = "",
                                ["comment"] = ""
                            };
                            currentArgs.Add(lastParam);
                        }
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ARGTYPE:", out v))
                    {
                        if (lastParam != null) lastParam["type"] = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ARGCOMMENT:", out v))
                    {
                        if (lastParam != null)
                            lastParam["comment"] = AppendLine((string)lastParam["comment"], v);
                        lastCommentField = "param_comment";
                    }
                    else if (TryExtractTag(rawLine, "RESULT:", out v))
                    {
                        if (currentResults != null)
                        {
                            lastParam = new Dictionary<string, object>
                            {
                                ["name"] = v,
                                ["type"] = "",
                                ["comment"] = ""
                            };
                            currentResults.Add(lastParam);
                        }
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "RESULTTYPE:", out v))
                    {
                        if (lastParam != null) lastParam["type"] = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "RESULTCOMMENT:", out v))
                    {
                        if (lastParam != null)
                            lastParam["comment"] = AppendLine((string)lastParam["comment"], v);
                        lastCommentField = "param_comment";
                    }
                    else
                    {
                        string trimmed = rawLine.TrimEnd();
                        if (trimmed.Length > 0)
                        {
                            if (lastCommentField == "param_comment" && lastParam != null)
                                lastParam["comment"] = AppendLine((string)lastParam["comment"], trimmed);
                            else if (lastCommentField == "job_comment" && currentJob != null)
                                currentJob["comment"] = AppendLine((string)currentJob["comment"], trimmed);
                            else if (lastCommentField == "ecu_comment")
                                ecuComment = AppendLine(ecuComment, trimmed);
                        }
                    }
                }
            }

            int cap = Math.Max(1, Math.Min(limit <= 0 ? 50 : limit, 500));
            var filtered = new List<Dictionary<string, object>>();
            int totalMatched = 0;
            bool hasFilter = !string.IsNullOrWhiteSpace(jobFilter);
            foreach (var jobObj in allJobs)
            {
                string jName = (string)jobObj["name"];
                if (!hasFilter || jName.IndexOf(jobFilter, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    totalMatched++;
                    if (filtered.Count < cap)
                        filtered.Add(jobObj);
                }
            }

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["sgbd"] = Path.GetFileNameWithoutExtension(prgPath),
                ["file"] = Path.GetFileName(prgPath),
                ["ecu"] = ecu,
                ["origin"] = origin,
                ["revision"] = revision,
                ["author"] = author,
                ["ecu_comment"] = ecuComment,
                ["total_jobs"] = allJobs.Count,
                ["matched_jobs"] = totalMatched,
                ["jobs"] = filtered
            };
        }

        /// <summary>
        /// Deep BEST/2 Table Directory &amp; Row parser (header offset 0x84 -> count^0xF7F7F7F7 + 80-byte records).
        /// When tableName is empty, returns all table definitions ({name, cols, rows}).
        /// When tableName is provided, decodes all columns and matching rows (filtered by optional query, capped by limit).
        /// </summary>
        public Dictionary<string, object> InspectSgbdTable(string sgbd, string tableName = "", string query = "", int limit = 100)
        {
            if (!TryLoadBest2File(sgbd, 0x88, out string prgPath, out byte[] data, out var loadErr))
                return loadErr;

            var enc = Encoding.GetEncoding(1252);
            var tables = ParseBest2TableDirectory(data, enc);
            if (tables == null)
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"No valid BEST/2 Table Directory at 0x84 in {Path.GetFileName(prgPath)}" };

            string sgbdName = Path.GetFileNameWithoutExtension(prgPath);
            int maxItems = Math.Max(1, Math.Min(limit <= 0 ? 100 : limit, 2000));

            if (string.IsNullOrWhiteSpace(tableName))
            {
                bool hasQ = !string.IsNullOrWhiteSpace(query);
                var tableList = tables
                    .Where(t => !hasQ || t.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                    .Take(maxItems)
                    .Select(t => new Dictionary<string, object>
                    {
                        ["name"] = t.Name,
                        ["cols"] = (int)t.Cols,
                        ["rows"] = (int)t.Rows
                    })
                    .ToList();

                return new Dictionary<string, object>
                {
                    ["ok"] = true,
                    ["sgbd"] = sgbdName,
                    ["file"] = Path.GetFileName(prgPath),
                    ["total_tables"] = tables.Count,
                    ["returned_tables"] = tableList.Count,
                    ["tables"] = tableList
                };
            }

            var target = tables.FirstOrDefault(t => t.Name.Equals(tableName.Trim(), StringComparison.OrdinalIgnoreCase));
            if (target == null)
            {
                var suggestions = tables
                    .Where(t => t.Name.IndexOf(tableName.Trim(), StringComparison.OrdinalIgnoreCase) >= 0)
                    .Take(15)
                    .Select(t => t.Name)
                    .ToList();
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["sgbd"] = sgbdName,
                    ["error"] = $"Table '{tableName}' not found in {sgbdName}",
                    ["total_tables"] = tables.Count,
                    ["similar_tables"] = suggestions
                };
            }

            if (target.Offset == 0 || target.Offset >= (uint)data.Length || target.Offset > (uint)int.MaxValue || target.Cols == 0 || target.Cols > 500 || target.Rows > 1000000)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["sgbd"] = sgbdName,
                    ["table_name"] = target.Name,
                    ["error"] = $"Invalid table geometry (offset=0x{target.Offset:X}, cols={target.Cols}, rows={target.Rows})"
                };
            }

            int pos = (int)target.Offset;
            int colCount = (int)target.Cols;
            int totalRows = (int)target.Rows;

            // Read header row (column names) with guaranteed collision-free deduplication
            var rawColumns = new List<string>(colCount);
            var uniqueColumns = new List<string>(colCount);
            bool tableTruncated = false;
            var usedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int c = 0; c < colCount; c++)
            {
                string col = ReadBest2XorString(data, ref pos, enc, out bool colTrunc);
                if (colTrunc) tableTruncated = true;
                if (string.IsNullOrEmpty(col)) col = "COL_" + c;
                rawColumns.Add(col);
                string candidate = col;
                int suffix = 1;
                while (!usedCols.Add(candidate))
                {
                    candidate = col + "_" + suffix;
                    suffix++;
                }
                uniqueColumns.Add(candidate);
            }

            bool hasQuery = !string.IsNullOrWhiteSpace(query);
            var outRows = new List<Dictionary<string, object>>();
            int matchedRows = 0;

            int rowsRead = 0;
            for (int r = 0; r < totalRows; r++)
            {
                if (pos >= data.Length)
                {
                    tableTruncated = true;
                    break;
                }
                var cellVals = new string[colCount];
                bool matches = !hasQuery;
                for (int c = 0; c < colCount; c++)
                {
                    string val = ReadBest2XorString(data, ref pos, enc, out bool cellTrunc);
                    if (cellTrunc) tableTruncated = true;
                    cellVals[c] = val;
                    if (!matches && val.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                        matches = true;
                }
                rowsRead++;
                if (!matches) continue;
                matchedRows++;
                if (outRows.Count < maxItems)
                {
                    var rowDict = new Dictionary<string, object>(colCount);
                    for (int c = 0; c < colCount; c++)
                        rowDict[uniqueColumns[c]] = cellVals[c];
                    outRows.Add(rowDict);
                }
            }
            if (rowsRead < totalRows)
                tableTruncated = true;

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["sgbd"] = sgbdName,
                ["table_name"] = target.Name,
                ["columns"] = uniqueColumns,
                ["total_rows"] = totalRows,
                ["rows_read"] = rowsRead,
                ["matched_rows"] = matchedRows,
                ["returned_rows"] = outRows.Count,
                ["truncated"] = tableTruncated,
                ["incomplete"] = tableTruncated,
                ["rows"] = outRows
            };
        }

        private static List<Best2TableEntry> ParseBest2TableDirectory(byte[] data, Encoding enc)
        {
            uint tblDirOff = BitConverter.ToUInt32(data, 0x84);
            if (tblDirOff == 0 || (long)tblDirOff + 4L > data.Length || tblDirOff > (uint)int.MaxValue) return null;

            uint rawCount = BitConverter.ToUInt32(data, (int)tblDirOff);
            uint count = rawCount ^ Best2XorMask;
            if (count > 50000 || (long)tblDirOff + 4L + (long)count * 80L > data.Length)
                return null;

            var list = new List<Best2TableEntry>((int)count);
            var nameBuf = new byte[64];
            for (uint i = 0; i < count; i++)
            {
                int recOff = (int)(tblDirOff + 4 + i * 80);
                int len = 0;
                for (int j = 0; j < 64; j++)
                {
                    byte b = (byte)(data[recOff + j] ^ 0xF7);
                    if (b == 0) break;
                    nameBuf[len++] = b;
                }
                string name = len > 0 ? enc.GetString(nameBuf, 0, len).Trim() : "";
                uint off = BitConverter.ToUInt32(data, recOff + 64) ^ Best2XorMask;
                uint cols = BitConverter.ToUInt32(data, recOff + 72) ^ Best2XorMask;
                uint rows = BitConverter.ToUInt32(data, recOff + 76) ^ Best2XorMask;
                if (!string.IsNullOrEmpty(name))
                {
                    list.Add(new Best2TableEntry
                    {
                        Name = name,
                        Offset = off,
                        Cols = cols,
                        Rows = rows
                    });
                }
            }
            return list;
        }

        private static string ReadBest2XorString(byte[] data, ref int pos, Encoding enc, out bool eofTruncated)
        {
            if (pos >= data.Length)
            {
                eofTruncated = true;
                return "";
            }
            int start = pos;
            while (pos < data.Length && (byte)(data[pos] ^ 0xF7) != 0)
                pos++;
            int len = pos - start;
            if (pos < data.Length)
            {
                pos++; // skip null terminator
                eofTruncated = false;
            }
            else
            {
                // Hit EOF before finding null terminator (#117)
                eofTruncated = true;
            }
            if (len <= 0) return "";
            var tmp = new byte[len];
            for (int i = 0; i < len; i++)
                tmp[i] = (byte)(data[start + i] ^ 0xF7);
            return enc.GetString(tmp);
        }

        private static bool TryExtractTag(string line, string tag, out string value)
        {
            if (line.StartsWith(tag, StringComparison.Ordinal))
            {
                value = line.Substring(tag.Length).TrimEnd();
                return true;
            }
            value = null;
            return false;
        }

        private static string AppendLine(string existing, string addition)
        {
            if (string.IsNullOrEmpty(addition)) return existing ?? "";
            if (string.IsNullOrEmpty(existing)) return addition;
            return existing + "\n" + addition;
        }

        /// <summary>
        /// ENET HSFZ (UDP 6811) + DoIP (UDP 13400) vehicle auto-discovery.
        /// Sends broadcast probes to 255.255.255.255, 169.254.255.255, and active IPv4 subnet broadcasts,
        /// collects replies for timeoutMs (300..5000ms), and returns deduplicated vehicles by IP.
        /// </summary>
        public Dictionary<string, object> DiscoverEnetVehicles(int timeoutMs = 1500)
        {
            int effectiveTimeout = Math.Max(300, Math.Min(timeoutMs, 5000));
            var hsfzPayload = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x11 };
            // ISO 13400-2 DoIP Vehicle Identification Requests: v2 (0x02 0xFD), v3 (0x03 0xFC), universal (0xFF 0x00)
            var doipPayloads = new[]
            {
                new byte[] { 0x02, 0xFD, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 },
                new byte[] { 0x03, 0xFC, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 },
                new byte[] { 0xFF, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 }
            };

            var broadcastAddrs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "255.255.255.255",
                "169.254.255.255"
            };

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var ipProps = ni.GetIPProperties();
                    foreach (var ua in ipProps.UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (ua.IPv4Mask == null) continue;
                        var ipBytes = ua.Address.GetAddressBytes();
                        var maskBytes = ua.IPv4Mask.GetAddressBytes();
                        if (ipBytes.Length == 4 && maskBytes.Length == 4)
                        {
                            // Skip /32 masks (255.255.255.255 on VPN/PPP adapters) whose computed broadcast is their own unicast IP
                            if (maskBytes[0] == 255 && maskBytes[1] == 255 && maskBytes[2] == 255 && maskBytes[3] == 255)
                                continue;
                            var bcast = new byte[4];
                            for (int i = 0; i < 4; i++)
                                bcast[i] = (byte)(ipBytes[i] | (~maskBytes[i] & 0xFF));
                            broadcastAddrs.Add(new IPAddress(bcast).ToString());
                        }
                    }
                }
            }
            catch { }

            var vehiclesByIp = new Dictionary<string, Dictionary<string, object>>(StringComparer.OrdinalIgnoreCase);

            // Bind per-NIC sockets on all active IPv4 interfaces + IPAddress.Any (deduplicated)
            var bindAddrs = new HashSet<IPAddress> { IPAddress.Any };
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                            bindAddrs.Add(ua.Address);
                    }
                }
            }
            catch { }

            var hsfzSocks = new List<UdpClient>();
            var doipSocks = new List<UdpClient>();
            try
            {
                foreach (var bAddr in bindAddrs)
                {
                    var hs = CreateBroadcastUdpClient(bAddr);
                    if (hs != null) hsfzSocks.Add(hs);
                    var ds = CreateBroadcastUdpClient(bAddr);
                    if (ds != null) doipSocks.Add(ds);
                }

                foreach (var addrStr in broadcastAddrs)
                {
                    if (!IPAddress.TryParse(addrStr, out IPAddress ipAddr)) continue;
                    foreach (var hs in hsfzSocks)
                    {
                        try { hs.Send(hsfzPayload, hsfzPayload.Length, new IPEndPoint(ipAddr, 6811)); }
                        catch { }
                    }
                    foreach (var ds in doipSocks)
                    {
                        foreach (var dp in doipPayloads)
                        {
                            try { ds.Send(dp, dp.Length, new IPEndPoint(ipAddr, 13400)); }
                            catch { }
                        }
                    }
                }

                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < effectiveTimeout)
                {
                    bool gotAny = false;
                    foreach (var hs in hsfzSocks)
                    {
                        try
                        {
                            if (hs.Available > 0)
                            {
                                gotAny = true;
                                var ep = new IPEndPoint(IPAddress.Any, 0);
                                byte[] pkt = hs.Receive(ref ep);
                                if (pkt != null && pkt.Length > 0 && ep != null)
                                    MergeVehicleRecord(vehiclesByIp, ParseHsfzReply(ep.Address.ToString(), pkt));
                            }
                        }
                        catch { }
                    }
                    foreach (var ds in doipSocks)
                    {
                        try
                        {
                            if (ds.Available > 0)
                            {
                                gotAny = true;
                                var ep = new IPEndPoint(IPAddress.Any, 0);
                                byte[] pkt = ds.Receive(ref ep);
                                if (pkt != null && pkt.Length > 0 && ep != null)
                                    MergeVehicleRecord(vehiclesByIp, ParseDoipReply(ep.Address.ToString(), pkt));
                            }
                        }
                        catch { }
                    }
                    if (!gotAny)
                        Thread.Sleep(20);
                }
            }
            finally
            {
                foreach (var hs in hsfzSocks) { try { hs.Close(); } catch { } }
                foreach (var ds in doipSocks) { try { ds.Close(); } catch { } }
            }

            var vehicles = vehiclesByIp.Values
                .OrderBy(v => v["ip"].ToString(), StringComparer.OrdinalIgnoreCase)
                .ToList();

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["timeout_ms"] = effectiveTimeout,
                ["count"] = vehicles.Count,
                ["vehicles"] = vehicles
            };
        }

        private static UdpClient CreateBroadcastUdpClient(IPAddress bindAddr)
        {
            UdpClient client = null;
            try
            {
                client = new UdpClient(new IPEndPoint(bindAddr, 0));
                client.EnableBroadcast = true;
                client.Client.ReceiveTimeout = 200;
                // Disable Windows SIO_UDP_CONNRESET so ICMP Port Unreachable from unrelated LAN devices never aborts discovery
                try { client.Client.IOControl((IOControlCode)(-1744830452), new byte[] { 0, 0, 0, 0 }, null); } catch { }
                return client;
            }
            catch
            {
                if (client != null) { try { client.Close(); } catch { } }
                return null;
            }
        }

        private static Dictionary<string, object> ParseHsfzReply(string ip, byte[] pkt)
        {
            bool validHdr = pkt.Length >= 6 && pkt[4] == 0x00 && pkt[5] == 0x12;
            int payloadOff = pkt.Length >= 6 ? 6 : 0;
            int payloadCount = pkt.Length - payloadOff;
            if (validHdr)
            {
                uint declLen = ((uint)pkt[0] << 24) | ((uint)pkt[1] << 16) | ((uint)pkt[2] << 8) | pkt[3];
                if (declLen > 0 && declLen < (uint)payloadCount)
                    payloadCount = (int)declLen;
            }
            string rawText = ExtractPrintableAscii(pkt, payloadOff, payloadCount);
            string vin = "";
            string mac = "";
            string diagAddr = "";

            var mVin = HsfzVinRegex.Match(rawText);
            if (mVin.Success) vin = mVin.Groups[1].Value.ToUpperInvariant();

            var mMac = HsfzMacRegex.Match(rawText);
            if (mMac.Success) mac = FormatMacHex(mMac.Groups[1].Value);

            var mDiag = HsfzDiagAddrRegex.Match(rawText);
            if (mDiag.Success) diagAddr = "0x" + mDiag.Groups[1].Value.ToUpperInvariant();

            // Require at least one valid BMW identifier (vin/diagAddr/mac); reject empty/stray packets even with matching header bytes
            if (string.IsNullOrEmpty(vin) && string.IsNullOrEmpty(diagAddr) && string.IsNullOrEmpty(mac))
                return null;

            return new Dictionary<string, object>
            {
                ["ip"] = ip,
                ["protocol"] = "HSFZ",
                ["vin"] = vin,
                ["mac"] = mac,
                ["diag_addr"] = diagAddr,
                ["raw_text"] = rawText
            };
        }

        private static Dictionary<string, object> ParseDoipReply(string ip, byte[] pkt)
        {
            // ISO 13400-2 DoIP Vehicle Announcement / Identification Response (v1: 0x01 0xFE, v2: 0x02 0xFD, v3: 0x03 0xFC; min 8+32=40 bytes)
            if (pkt.Length < 40 || pkt[2] != 0x00 || pkt[3] != 0x04)
                return null;
            bool validVer = (pkt[0] == 0x01 && pkt[1] == 0xFE)
                         || (pkt[0] == 0x02 && pkt[1] == 0xFD)
                         || (pkt[0] == 0x03 && pkt[1] == 0xFC);
            if (!validVer)
                return null;
            uint payloadLen = ((uint)pkt[4] << 24) | ((uint)pkt[5] << 16) | ((uint)pkt[6] << 8) | pkt[7];
            if ((payloadLen != 32 && payloadLen != 33) || 8L + payloadLen > pkt.Length)
                return null;

            string vin = "";
            string rawVin = Encoding.ASCII.GetString(pkt, 8, 17).Trim('\0', ' ').ToUpperInvariant();
            if (ValidDoipVinRegex.IsMatch(rawVin)) vin = rawVin;

            ushort logicalAddr = (ushort)((pkt[25] << 8) | pkt[26]);
            // Treat unset 0x0000 logical address as empty so HSFZ DIAGADR is not blocked during MergeVehicleRecord
            string diagAddr = logicalAddr == 0 ? "" : $"0x{logicalAddr:X4}";

            string mac = string.Format(CultureInfo.InvariantCulture,
                "{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                pkt[27], pkt[28], pkt[29], pkt[30], pkt[31], pkt[32]);
            // ISO 13400-2 unset EID placeholders must not overwrite a real HSFZ MAC during MergeVehicleRecord
            if (mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF")
                mac = "";

            string rawText = $"DoIP VIN={vin} LOGADDR={diagAddr} EID={mac}";

            return new Dictionary<string, object>
            {
                ["ip"] = ip,
                ["protocol"] = "DoIP",
                ["vin"] = vin,
                ["mac"] = mac,
                ["diag_addr"] = diagAddr,
                ["raw_text"] = rawText
            };
        }

        private static void MergeVehicleRecord(
            Dictionary<string, Dictionary<string, object>> map,
            Dictionary<string, object> rec)
        {
            if (rec == null) return;
            string ip = (string)rec["ip"];
            if (!map.TryGetValue(ip, out var existing))
            {
                map[ip] = rec;
                return;
            }
            string existingProto = (string)existing["protocol"];
            string newProto = (string)rec["protocol"];
            if (!existingProto.Contains(newProto))
                existing["protocol"] = existingProto + "+" + newProto;
            if (string.IsNullOrEmpty((string)existing["vin"]) && !string.IsNullOrEmpty((string)rec["vin"]))
                existing["vin"] = rec["vin"];
            if (string.IsNullOrEmpty((string)existing["mac"]) && !string.IsNullOrEmpty((string)rec["mac"]))
                existing["mac"] = rec["mac"];
            if (string.IsNullOrEmpty((string)existing["diag_addr"]) && !string.IsNullOrEmpty((string)rec["diag_addr"]))
                existing["diag_addr"] = rec["diag_addr"];
            if (string.IsNullOrEmpty((string)existing["raw_text"]) && !string.IsNullOrEmpty((string)rec["raw_text"]))
                existing["raw_text"] = rec["raw_text"];
        }

        private static string ExtractPrintableAscii(byte[] data, int offset, int count)
        {
            var sb = new StringBuilder(Math.Max(0, count));
            int end = Math.Min(data.Length, offset + count);
            for (int i = offset; i < end; i++)
            {
                byte b = data[i];
                if (b >= 0x20 && b <= 0x7E) sb.Append((char)b);
            }
            return sb.ToString().Trim();
        }

        private static string FormatMacHex(string hex12)
        {
            if (string.IsNullOrEmpty(hex12) || hex12.Length != 12) return hex12 ?? "";
            string u = hex12.ToUpperInvariant();
            return $"{u.Substring(0, 2)}:{u.Substring(2, 2)}:{u.Substring(4, 2)}:{u.Substring(6, 2)}:{u.Substring(8, 2)}:{u.Substring(10, 2)}";
        }

        private PrgDecodedEntry GetDecodedPrg(string prgPath, bool allowCache)
        {
            DateTime mtimeUtc = DateTime.MinValue;
            long fileLen = -1;
            try
            {
                var fi = new FileInfo(prgPath);
                mtimeUtc = fi.LastWriteTimeUtc;
                fileLen = fi.Length;
            }
            catch { }

            if (_prgDecodeCache.TryGetValue(prgPath, out var cached)
                && cached.LastWriteTimeUtc == mtimeUtc
                && cached.FileLength == fileLen)
            {
                return cached;
            }

            var data = File.ReadAllBytes(prgPath);
            var decoded = new byte[data.Length];
            for (int i = 0; i < data.Length; i++) decoded[i] = (byte)(data[i] ^ 0xF7);
            string text = Encoding.GetEncoding(1252).GetString(decoded);

            var entry = new PrgDecodedEntry
            {
                DecodedBytes = decoded,
                DecodedText = text,
                LastWriteTimeUtc = mtimeUtc,
                FileLength = fileLen >= 0 ? fileLen : data.Length
            };

            if (allowCache)
            {
                long entryBytes = (long)decoded.Length + (long)text.Length * 2L;
                if (entryBytes <= MaxPrgDecodeCacheBytes / 2)
                {
                    lock (_prgCacheLock)
                    {
                        long oldBytes = 0;
                        if (_prgDecodeCache.TryGetValue(prgPath, out var oldEntry) && oldEntry != null)
                        {
                            oldBytes = (long)(oldEntry.DecodedBytes != null ? oldEntry.DecodedBytes.Length : 0)
                                + (long)(oldEntry.DecodedText != null ? oldEntry.DecodedText.Length : 0) * 2L;
                        }
                        if (_prgDecodeCacheBytes - oldBytes + entryBytes > MaxPrgDecodeCacheBytes)
                        {
                            _prgDecodeCache.Clear();
                            _prgDecodeCacheBytes = 0;
                        }
                        else
                        {
                            _prgDecodeCacheBytes = Math.Max(0, _prgDecodeCacheBytes - oldBytes);
                        }
                        _prgDecodeCache[prgPath] = entry;
                        _prgDecodeCacheBytes += entryBytes;
                    }
                }
            }

            return entry;
        }

        /// <summary>
        /// Offline XOR-0xF7 DTC dictionary lookup directly across BMW .prg fault tables (cached).
        /// Supports BOTH 6-hex-digit F/G/U/I-series DTCs (e.g. 8041B6, 140010) and 4-hex-digit E-series/Motorrad DTCs (e.g. 2AAF, 4530).
        /// When searchAll=true and hinted/core SGBDs yield 0 hits, scans remaining .prg files in _ecuDir.
        /// </summary>
        public Dictionary<string, object> LookupDtcInPrgs(string faultHex, string sgbdHint = "", int limit = 20, bool searchAll = false)
        {
            string norm = (faultHex ?? "").Trim().ToUpperInvariant();
            if (norm.StartsWith("0X", StringComparison.Ordinal))
                norm = norm.Substring(2);
            if (string.IsNullOrWhiteSpace(norm))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "fault_hex is required" };
            if (!Regex.IsMatch(norm, "^[0-9A-F]{2,8}$"))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Invalid hex DTC code: '{faultHex}' (expected 2-8 hex chars)" };

            // Build candidate needles so 4-digit E-series codes ("2AAF" / "002AAF"), 6-digit BN2020 codes,
            // and 8-digit zero-padded inputs ("008041B6") all match cleanly.
            var needles = new List<string> { "0x" + norm };
            if (norm.Length == 8 && norm.StartsWith("00", StringComparison.Ordinal))
            {
                string hex6 = norm.Substring(2);
                needles.Add("0x" + hex6);
                if (hex6.StartsWith("00", StringComparison.Ordinal))
                    needles.Add("0x" + hex6.Substring(2));
            }
            else if (norm.Length == 6)
            {
                needles.Add("0x00" + norm);
                if (norm.StartsWith("00", StringComparison.Ordinal))
                    needles.Add("0x" + norm.Substring(2));
            }
            else if (norm.Length == 4)
            {
                needles.Add("0x00" + norm);
                needles.Add("0x0000" + norm);
            }

            int cap = Math.Max(1, Math.Min(limit, 200));
            var targets = new List<string>();
            var searchedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            bool usedPrgHint = false;
            if (!string.IsNullOrWhiteSpace(sgbdHint))
            {
                var p = ResolveEcuFile(sgbdHint);
                // .grp files do NOT contain DTC fault tables; fall back to CoreDtcSgbds if hint resolved to .grp or null!
                if (p != null && p.EndsWith(".prg", StringComparison.OrdinalIgnoreCase))
                {
                    targets.Add(p);
                    usedPrgHint = true;
                }
            }
            if (!usedPrgHint)
            {
                foreach (var name in CoreDtcSgbds)
                {
                    var p = Path.Combine(_ecuDir, name + ".prg");
                    if (File.Exists(p)) targets.Add(p);
                }
            }

            var hits = new List<Dictionary<string, object>>();
            int searchedCount = 0;

            foreach (var prgPath in targets)
            {
                if (hits.Count >= cap) break;
                searchedSet.Add(prgPath);
                try
                {
                    ScanPrgForDtc(prgPath, needles, norm, cap, hits, allowCache: true);
                    searchedCount++;
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }

            bool didSearchAll = false;
            if (hits.Count < cap && searchAll && Directory.Exists(_ecuDir))
            {
                bool stoppedEarly = false;
                // If a single PRG hint yielded fewer than cap hits, check universal CoreDtcSgbds first before scanning all 1,400+ PRGs (#122)
                if (usedPrgHint)
                {
                    foreach (var name in CoreDtcSgbds)
                    {
                        if (hits.Count >= cap) { stoppedEarly = true; break; }
                        var p = Path.Combine(_ecuDir, name + ".prg");
                        if (!File.Exists(p) || !searchedSet.Add(p)) continue;
                        try
                        {
                            ScanPrgForDtc(p, needles, norm, cap, hits, allowCache: true);
                            searchedCount++;
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                    }
                }
                if (!stoppedEarly && hits.Count < cap)
                {
                    foreach (var prgPath in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly))
                    {
                        if (hits.Count >= cap) { stoppedEarly = true; break; }
                        if (searchedSet.Contains(prgPath)) continue;
                        try
                        {
                            ScanPrgForDtc(prgPath, needles, norm, cap, hits, allowCache: false);
                            searchedCount++;
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                    }
                }
                else
                {
                    stoppedEarly = true;
                }
                didSearchAll = !stoppedEarly && searchedCount > 0;
            }

            if (searchedCount == 0)
            {
                string reason = !Directory.Exists(_ecuDir)
                    ? $"EDIABAS ECU directory not found: '{_ecuDir}'."
                    : $"No readable .prg files found to search in '{_ecuDir}'.";
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = reason,
                    ["fault_hex"] = norm,
                    ["searched_sgbds"] = 0,
                    ["searched_all"] = false,
                    ["count"] = 0,
                    ["hits"] = hits
                };
            }

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["fault_hex"] = norm,
                ["searched_sgbds"] = searchedCount,
                ["searched_all"] = didSearchAll,
                ["count"] = hits.Count,
                ["hits"] = hits
            };
        }

        private void ScanPrgForDtc(
            string prgPath,
            List<string> needles,
            string normHex,
            int limit,
            List<Dictionary<string, object>> hits,
            bool allowCache)
        {
            var entry = GetDecodedPrg(prgPath, allowCache);
            string text = entry.DecodedText;
            byte[] decoded = entry.DecodedBytes;
            var seenPositions = new HashSet<int>();
            foreach (var needle in needles)
            {
                int idx = 0;
                while (idx < text.Length && hits.Count < limit)
                {
                    int pos = text.IndexOf(needle, idx, StringComparison.OrdinalIgnoreCase);
                    if (pos < 0) break;
                    int endHex = pos + needle.Length;
                    // Require standalone NUL/control-delimited DTC table field (reject prose mentions like "code 0x8041B6 in text")
                    bool startBoundaryOk = pos == 0 || decoded[pos - 1] < 0x20;
                    bool endBoundaryOk = endHex >= decoded.Length || decoded[endHex] < 0x20;
                    if (startBoundaryOk && endBoundaryOk && seenPositions.Add(pos))
                    {
                        var fields = ExtractNearbyStrings(decoded, pos, 260);
                        if (fields.Count >= 2 && string.Equals(fields[0], needle, StringComparison.OrdinalIgnoreCase))
                        {
                            hits.Add(new Dictionary<string, object>
                            {
                                ["sgbd"] = Path.GetFileNameWithoutExtension(prgPath),
                                ["fault_hex"] = normHex,
                                ["fields"] = fields
                            });
                        }
                    }
                    idx = endHex;
                }
            }
        }

        private static readonly Regex DtcCodeTokenRx = new Regex(@"^0x[0-9A-Fa-f]{4,8}\b", RegexOptions.Compiled);

        private static List<string> ExtractNearbyStrings(byte[] decoded, int startPos, int maxWindow)
        {
            var outList = new List<string>();
            int i = startPos;
            int end = Math.Min(decoded.Length, startPos + maxWindow);
            var enc = Encoding.GetEncoding(1252);
            while (i < end && outList.Count < 4)
            {
                while (i < end && decoded[i] == 0) i++;
                int s0 = i;
                while (i < end && decoded[i] >= 0x20 && decoded[i] != 0x7F) i++;
                int len = i - s0;
                if (len >= 3)
                {
                    string val = enc.GetString(decoded, s0, len).Trim();
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        // Stop at the start of the next DTC record (after code + description) so adjacent records never bleed into this hit,
                        // while still allowing 2-hex-column E-series tables (e.g. msd80.prg: 0x2AAF + secondary hex + description).
                        if (outList.Count >= 2 && DtcCodeTokenRx.IsMatch(val))
                            break;
                        outList.Add(val);
                    }
                }
                else
                {
                    i++;
                }
            }
            return outList;
        }

        private static bool IsHexChar(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        private string ResolveEcuFile(string name)
        {
            if (!WorkerSafetyGuard.IsValidSgbdIdentifier(name)) return null;
            string trimmed = name.Trim();
            if (trimmed.EndsWith(".prg", StringComparison.OrdinalIgnoreCase) ||
                trimmed.EndsWith(".grp", StringComparison.OrdinalIgnoreCase))
            {
                var p = Path.Combine(_ecuDir, trimmed);
                return File.Exists(p) ? p : null;
            }
            var prg = Path.Combine(_ecuDir, trimmed + ".prg");
            if (File.Exists(prg)) return prg;
            var grp = Path.Combine(_ecuDir, trimmed + ".grp");
            if (File.Exists(grp)) return grp;
            return null;
        }

        /// <summary>
        /// Parses the exact BEST/2 job directory table (pointer at header offset 0x88 -> count + 68-byte records,
        /// bytes [0..63] XOR 0xF7) so ONLY real top-level EDIABAS jobs are returned (zero SG_FUNKTIONEN false positives).
        /// </summary>
        private static List<string> ExtractBest2Jobs(string prgPath, out bool validJobDir)
        {
            validJobDir = false;
            var data = File.ReadAllBytes(prgPath);
            var jobs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

            if (data.Length >= 0x94)
            {
                uint jobDirOff = BitConverter.ToUInt32(data, 0x88);
                if (jobDirOff >= 0x94 && (long)jobDirOff + 4L <= data.Length && jobDirOff <= (uint)int.MaxValue)
                {
                    uint count = BitConverter.ToUInt32(data, (int)jobDirOff);
                    if (count > 0 && count < 10000 && (long)jobDirOff + 4L + (long)count * 68L <= data.Length)
                    {
                        validJobDir = true;
                        var nameBytes = new byte[64];
                        for (uint i = 0; i < count; i++)
                        {
                            int recOff = (int)(jobDirOff + 4 + i * 68);
                            int len = 0;
                            for (int j = 0; j < 64; j++)
                            {
                                byte b = (byte)(data[recOff + j] ^ 0xF7);
                                if (b == 0) break;
                                nameBytes[len++] = b;
                            }
                            if (len > 0)
                            {
                                string jname = Encoding.ASCII.GetString(nameBytes, 0, len).Trim();
                                if (!string.IsNullOrWhiteSpace(jname))
                                    jobs.Add(jname);
                            }
                        }
                    }
                }
            }

            return jobs.ToList();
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
                    bool claimed = false;
                    lock (_apiLock)
                    {
                        if (_hasDetachedBusyHandle && _detachedBusyHandle == busyH)
                        {
                            _hasDetachedBusyHandle = false;
                            _detachedBusyHandle = 0;
                            claimed = true;
                        }
                    }
                    if (claimed && apiEnd != null)
                    {
                        try { apiEnd(busyH); } catch { }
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
                if (_hasDetachedBusyHandle || TryDetachIfBusyLocked())
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["released"] = false,
                        ["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN",
                        ["execution_state"] = "UNKNOWN",
                        ["error_code_str"] = "ERR_EXECUTION_STATE_UNKNOWN",
                        ["detach_worker"] = true,
                        ["process_left_running"] = true,
                        ["pid"] = Process.GetCurrentProcess().Id,
                        ["process_name"] = "BmwIstaBridge.exe",
                        ["error"] = "Cannot call __apiEnd while an APIBUSY handle exists; recycle worker process."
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
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["released"] = false,
                        ["error"] = $"__apiEnd failed: {endErr}"
                    };
                }
                return new Dictionary<string, object>
                {
                    ["ok"] = true,
                    ["released"] = wasActive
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

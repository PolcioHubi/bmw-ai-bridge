using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Xml;
using System.Xml.Linq;

namespace BmwIstaBridge
{
    /// <summary>
    /// Host wrapper for ISTA+ 4.62.11:
    ///  - 23,437 official ABL Testmodule DLLs catalog (thread-safe lazy cache)
    ///  - IstaOperationController contract reflection
    ///  - Official BMW TestAutomation.exe headless config builder, runner (with process-tree kill &amp; auto result parsing), and report parser
    ///  - Live ISTA+ session logs &amp; diagnostic protocol reader (C:\ProgramData\BMW\ISPI\...)
    /// </summary>
    public sealed class IstaOperationBridge
    {
        private const int LogTailMaxBytes = 131072; // 128 KB EOF tail window

        private static readonly TimeSpan ReportRegexTimeout = TimeSpan.FromMilliseconds(500);
        private static readonly Regex DtcHexRegex = new Regex(
            @"(?:(?:DTC|Fault|Fehler(?:code|ort)?|Code)(?:\s{0,8}[:=#-]\s{0,8}|\s{1,8})(?:0x)?([0-9A-Fa-f]{4,6})\b|(?<!(?:status|addr|address|ecu|adr|id|offset|len|size|flags|mask)\s{0,4}[:=]?\s{0,4})(?<!#)\b0x([0-9A-Fa-f]{4,6})\b)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            ReportRegexTimeout);
        // Only "ServiceFailure(s): 0" / "ServiceFailures = 0" is benign; "ServiceFailure match" is BMW TestAutomation's actual error row marker!
        private static readonly Regex BenignServiceFailureLabelRegex = new Regex(
            @"\bServiceFailures?\s{0,8}[:=]?\s{0,8}0(?![.\d-])\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            ReportRegexTimeout);
        private static readonly HashSet<string> PostFinalizeActions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CompareAction", "ComparePsdzServicesAction", "SearchAction", "GenerateReportAction", "ZipResultAction"
        };

        private readonly string _istaHome;
        private readonly string _releaseDir;
        private readonly string _testModuleDir;
        private readonly string _ecuDir;
        private readonly string _exportsDir;

        private readonly object _ablLock = new object();
        private List<string> _ablCache;
        private ulong _ablCacheFingerprint;
        private int _ablCacheCount = -1;
        private HashSet<string> _knownSgbdNames;
        private DateTime _sgbdCacheStampUtc = DateTime.MinValue;
        private int _sgbdCacheCount = -1;

        public IstaOperationBridge(string istaHome, string exportsDir = "", string testModuleDir = "", string ecuDir = "")
        {
            _istaHome = istaHome;
            _releaseDir = Path.Combine(istaHome, "TesterGUI", "bin", "Release");
            _testModuleDir = string.IsNullOrWhiteSpace(testModuleDir) ? Path.Combine(istaHome, "Testmodule") : testModuleDir.Trim();
            _ecuDir = string.IsNullOrWhiteSpace(ecuDir) ? Path.Combine(istaHome, "Ecu") : ecuDir.Trim();
            _exportsDir = string.IsNullOrWhiteSpace(exportsDir) ? "" : Path.GetFullPath(exportsDir.Trim());
        }

        private static ulong ComputeDirFilesFingerprint(string dir, string pattern, out List<string> namesWithoutExt)
        {
            var entries = new List<string>();
            namesWithoutExt = new List<string>();
            foreach (var f in Directory.EnumerateFiles(dir, pattern, SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var fi = new FileInfo(f);
                    string baseName = Path.GetFileNameWithoutExtension(f) ?? "";
                    namesWithoutExt.Add(baseName);
                    entries.Add($"{baseName.ToLowerInvariant()}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}");
                }
                catch { }
            }
            entries.Sort(StringComparer.Ordinal);
            namesWithoutExt.Sort(StringComparer.OrdinalIgnoreCase);
            ulong hash = 14695981039346656037UL;
            foreach (var e in entries)
            {
                for (int i = 0; i < e.Length; i++)
                {
                    hash ^= (byte)(e[i] & 0xFF);
                    hash *= 1099511628211UL;
                    hash ^= (byte)((e[i] >> 8) & 0xFF);
                    hash *= 1099511628211UL;
                }
                hash ^= 0xFF;
                hash *= 1099511628211UL;
            }
            return hash;
        }

        private List<string> GetCachedAblModules()
        {
            lock (_ablLock)
            {
                if (!Directory.Exists(_testModuleDir))
                    return new List<string>();
                List<string> freshList;
                ulong fp = ComputeDirFilesFingerprint(_testModuleDir, "*.dll", out freshList);
                if (_ablCache != null && fp == _ablCacheFingerprint && freshList.Count == _ablCacheCount)
                    return _ablCache;
                _ablCacheFingerprint = fp;
                _ablCacheCount = freshList.Count;
                _ablCache = freshList;
                return _ablCache;
            }
        }

        public Dictionary<string, object> SearchAblModules(string query = "", int limit = 50)
        {
            if (!Directory.Exists(_testModuleDir))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Testmodule dir not found: {_testModuleDir}" };

            string cleanQuery = (query ?? "").Trim();
            var all = GetCachedAblModules();
            int cap = Math.Max(1, Math.Min(limit, 200));

            var allMatched = all
                .Where(n => string.IsNullOrWhiteSpace(cleanQuery) ||
                            n.IndexOf(cleanQuery, StringComparison.OrdinalIgnoreCase) >= 0)
                .ToList();
            var matches = allMatched.Take(cap).ToList();

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["total_testmodules"] = all.Count,
                ["matched_count"] = allMatched.Count,
                ["truncated"] = allMatched.Count > matches.Count,
                ["query"] = cleanQuery,
                ["matches"] = matches
            };
        }

        private HashSet<string> GetKnownSgbdNames()
        {
            lock (_ablLock)
            {
                if (_knownSgbdNames != null && Directory.Exists(_ecuDir))
                {
                    try
                    {
                        var stamp = Directory.GetLastWriteTimeUtc(_ecuDir);
                        int curCount = Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly).Count()
                                     + Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly).Count();
                        if (stamp == _sgbdCacheStampUtc && curCount == _sgbdCacheCount)
                            return _knownSgbdNames;
                    }
                    catch { }
                }
                var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (Directory.Exists(_ecuDir))
                {
                    try
                    {
                        _sgbdCacheStampUtc = Directory.GetLastWriteTimeUtc(_ecuDir);
                        foreach (var f in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly))
                            set.Add(Path.GetFileNameWithoutExtension(f));
                        foreach (var f in Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly))
                            set.Add(Path.GetFileNameWithoutExtension(f));
                    }
                    catch { }
                }
                _sgbdCacheCount = set.Count;
                _knownSgbdNames = set;
                return _knownSgbdNames;
            }
        }

        /// <summary>
        /// Offline deep inspection of any official BMW ISTA+ ABL Testmodule DLL (23,437 modules).
        /// Extracts CLR types/methods inside a short-lived isolated child AppDomain (unloaded immediately
        /// so the long-running worker never leaks assemblies) + embedded UTF-16LE user strings (referenced
        /// EDIABAS SGBDs/groups, EDIABAS jobs, ARG;... parameters, and diagnostic prompts).
        /// </summary>
        public Dictionary<string, object> InspectAblModule(string ablName)
        {
            string raw = (ablName ?? "").Trim();
            if (string.IsNullOrWhiteSpace(raw))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "abl_name is required" };
            if (!Directory.Exists(_testModuleDir))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Testmodule directory not found: {_testModuleDir}" };
            if (raw.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                raw.Contains("..") || raw.Contains("\\") || raw.Contains("/") || raw.Contains(":") ||
                raw.EndsWith(".", StringComparison.Ordinal) || Path.IsPathRooted(raw))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Invalid abl_name (path traversal / invalid chars blocked)" };

            string cleanName = raw.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                ? raw.Substring(0, raw.Length - 4)
                : raw;
            string dllPath = Path.Combine(_testModuleDir, cleanName + ".dll");
            if (!File.Exists(dllPath))
            {
                // Case-insensitive search fallback in cached catalog
                var match = GetCachedAblModules().FirstOrDefault(n => n.Equals(cleanName, StringComparison.OrdinalIgnoreCase));
                if (match != null)
                {
                    cleanName = match;
                    dllPath = Path.Combine(_testModuleDir, cleanName + ".dll");
                }
            }
            string fullRoot = Path.GetFullPath(_testModuleDir).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
            string fullDll = Path.GetFullPath(dllPath);
            if (!fullDll.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase) || !File.Exists(fullDll))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"ABL Testmodule DLL not found: {cleanName}.dll" };

            var fi = new FileInfo(fullDll);
            var reflectInfo = ReflectAblTypesInIsolatedDomain(fullDll, _releaseDir);
            var typesOut = reflectInfo.ContainsKey("types") && reflectInfo["types"] is IEnumerable rawTypes
                ? rawTypes.Cast<object>().OfType<Dictionary<string, object>>().ToList()
                : new List<Dictionary<string, object>>();
            var loaderErrors = reflectInfo.ContainsKey("loader_errors") && reflectInfo["loader_errors"] is IEnumerable rawErrs
                ? rawErrs.Cast<object>().Select(x => x?.ToString() ?? "").Where(x => !string.IsNullOrEmpty(x)).ToList()
                : new List<string>();
            int unloadedTypesCount = reflectInfo.ContainsKey("unloaded_types_count") ? Convert.ToInt32(reflectInfo["unloaded_types_count"]) : 0;
            int totalTypesCount = reflectInfo.ContainsKey("total_types") ? Convert.ToInt32(reflectInfo["total_types"]) : typesOut.Count;
            bool typesTruncated = reflectInfo.ContainsKey("types_truncated") && Convert.ToBoolean(reflectInfo["types_truncated"]);

            // Extract embedded UTF-16LE CLR user strings (#US heap) safely from raw DLL bytes (both even & odd offsets)
            var knownSgbds = GetKnownSgbdNames();
            var referencedSgbds = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var referencedJobs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var referencedArgs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var interactionHints = new List<string>();
            var seenHints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            byte[] bytes = File.ReadAllBytes(fullDll);
            foreach (var s in ExtractUtf16Strings(bytes, 3, 240))
            {
                string trimmed = s.Trim();
                if (trimmed.Length < 3) continue;

                // Exact match against real EDIABAS .prg/.grp files in ISTA\Ecu
                if (trimmed.Length <= 32 && !trimmed.Contains(" ") && knownSgbds.Contains(trimmed))
                {
                    referencedSgbds.Add(trimmed.ToLowerInvariant());
                }
                // EDIABAS job names (case-insensitive to catch lowercase/mixed-case job references, #542)
                if (trimmed.Length >= 4 && trimmed.Length <= 64 &&
                    Regex.IsMatch(trimmed, @"^(?:IDENT|STATUS|STEUERN|FS_|IS_|CBS_|ENERGIESPARMODE|ABGLEICH|ANLERN|INITIALISIER|AIF_|SVK_|LESEN|SCHREIBEN|RESET)[A-Z0-9_]*$", RegexOptions.IgnoreCase))
                {
                    referencedJobs.Add(trimmed);
                }
                // EDIABAS ARG;... parameters
                if (trimmed.StartsWith("ARG;", StringComparison.OrdinalIgnoreCase) && trimmed.Length <= 120)
                {
                    referencedArgs.Add(trimmed);
                }
                // Dialog / user interaction prompt clues
                if (interactionHints.Count < 25 &&
                    (trimmed.StartsWith("ABL_", StringComparison.OrdinalIgnoreCase) ||
                     trimmed.IndexOf("Dialog", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     trimmed.IndexOf("MessageBox", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     trimmed.IndexOf("Question", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     trimmed.IndexOf("Instruction", StringComparison.OrdinalIgnoreCase) >= 0) &&
                    seenHints.Add(trimmed))
                {
                    interactionHints.Add(trimmed);
                }
            }

            bool reflectionFailed = (typesOut.Count > 0 && typesOut.All(t => t.ContainsKey("reflection_note")))
                || (typesOut.Count == 0 && (loaderErrors.Count > 0 || unloadedTypesCount > 0));
            bool reflectionPartial = !reflectionFailed && (loaderErrors.Count > 0 || unloadedTypesCount > 0);
            // Compute engine/DME SGBD references BEFORE .Take(60) truncation using authoritative WorkerSafetyGuard.IsDmeSgbd (RT-7, ISTA-4)
            var dmeReferencedSgbds = referencedSgbds
                .Where(s => WorkerSafetyGuard.IsDmeSgbd(s))
                .ToList();
            var ablRes = new Dictionary<string, object>
            {
                ["ok"] = !reflectionFailed,
                ["partial"] = reflectionPartial,
                ["abl_name"] = cleanName,
                ["dll_path"] = fullDll,
                ["size_kb"] = Math.Round(fi.Length / 1024.0, 1),
                ["types"] = typesOut,
                ["total_types"] = totalTypesCount,
                ["types_truncated"] = typesTruncated,
                ["unloaded_types_count"] = unloadedTypesCount,
                ["loader_errors"] = loaderErrors,
                ["referenced_sgbds"] = referencedSgbds.Take(60).ToList(),
                ["referenced_sgbds_total"] = referencedSgbds.Count,
                ["referenced_sgbds_truncated"] = referencedSgbds.Count > 60,
                ["dme_referenced_sgbds"] = dmeReferencedSgbds,
                ["referenced_ediabas_jobs"] = referencedJobs.Take(80).ToList(),
                ["referenced_ediabas_jobs_total"] = referencedJobs.Count,
                ["referenced_ediabas_jobs_truncated"] = referencedJobs.Count > 80,
                ["referenced_ediabas_args"] = referencedArgs.Take(80).ToList(),
                ["referenced_ediabas_args_total"] = referencedArgs.Count,
                ["referenced_ediabas_args_truncated"] = referencedArgs.Count > 80,
                ["interaction_hints"] = interactionHints
            };
            if (reflectionFailed)
            {
                ablRes["error"] = (typesOut.Count > 0 && typesOut[0].ContainsKey("reflection_note"))
                    ? typesOut[0]["reflection_note"]
                    : (loaderErrors.Count > 0 ? loaderErrors[0] : "Reflection failed to load ABL types");
            }
            return ablRes;
        }

        private sealed class AblReflectionProxy : MarshalByRefObject
        {
            public string InspectJson(string dllPath, string istaReleaseDir)
            {
                var typesOut = new List<Dictionary<string, object>>();
                var loaderErrors = new List<string>();
                int unloadedTypesCount = 0;
                int totalTypesCount = 0;
                ResolveEventHandler resolver = (sender, ev) =>
                {
                    try
                    {
                        string shortName = new AssemblyName(ev.Name).Name;
                        foreach (string ext in new[] { ".dll", ".exe" })
                        {
                            var p = Path.Combine(istaReleaseDir, shortName + ext);
                            if (File.Exists(p)) return Assembly.ReflectionOnlyLoadFrom(p);
                        }
                    }
                    catch { }
                    try { return Assembly.ReflectionOnlyLoad(ev.Name); } catch { }
                    return null;
                };
                AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve += resolver;
                try
                {
                    var asm = Assembly.ReflectionOnlyLoadFrom(dllPath);
                    List<Type> loadedTypes;
                    try
                    {
                        loadedTypes = asm.GetTypes().ToList();
                    }
                    catch (ReflectionTypeLoadException rtle)
                    {
                        loadedTypes = (rtle.Types ?? new Type[0]).Where(t => t != null).ToList();
                        unloadedTypesCount = (rtle.Types ?? new Type[0]).Count(t => t == null);
                        if (rtle.LoaderExceptions != null)
                        {
                            foreach (var lex in rtle.LoaderExceptions.Where(e => e != null))
                            {
                                string msg = lex.Message ?? lex.GetType().Name;
                                if (!loaderErrors.Contains(msg))
                                    loaderErrors.Add(msg);
                            }
                        }
                    }
                    totalTypesCount = loadedTypes.Count;
                    foreach (var t in loadedTypes.Take(12))
                    {
                        var allMethods = new List<string>();
                        try
                        {
                            allMethods = t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                                .Where(m => !m.IsSpecialName && !m.Name.StartsWith("<", StringComparison.Ordinal))
                                .Select(m => m.Name)
                                .Distinct()
                                .ToList();
                        }
                        catch { }
                        var methods = allMethods.Take(40).ToList();
                        string baseName = "";
                        try { baseName = t.BaseType != null ? t.BaseType.FullName : ""; } catch { }
                        typesOut.Add(new Dictionary<string, object>
                        {
                            ["full_name"] = t.FullName,
                            ["base_type"] = baseName,
                            ["methods"] = methods,
                            ["total_methods"] = allMethods.Count,
                            ["methods_truncated"] = allMethods.Count > methods.Count
                        });
                    }
                }
                catch (Exception ex)
                {
                    typesOut.Add(new Dictionary<string, object> { ["reflection_note"] = ex.Message });
                }
                finally
                {
                    AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve -= resolver;
                }
                var ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                return ser.Serialize(new Dictionary<string, object>
                {
                    ["types"] = typesOut,
                    ["total_types"] = totalTypesCount,
                    ["types_truncated"] = totalTypesCount > typesOut.Count,
                    ["unloaded_types_count"] = unloadedTypesCount,
                    ["loader_errors"] = loaderErrors
                });
            }
            public string InspectContractJson(string ctrlDll, string taExe, string istaReleaseDir)
            {
                var methods = new List<string>();
                var taActions = new List<string>();
                var errors = new List<string>();
                ResolveEventHandler resolver = (sender, ev) =>
                {
                    try
                    {
                        string shortName = new AssemblyName(ev.Name).Name;
                        foreach (string ext in new[] { ".dll", ".exe" })
                        {
                            var p = Path.Combine(istaReleaseDir, shortName + ext);
                            if (File.Exists(p)) return Assembly.ReflectionOnlyLoadFrom(p);
                        }
                    }
                    catch { }
                    try { return Assembly.ReflectionOnlyLoad(ev.Name); } catch { }
                    return null;
                };
                AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve += resolver;
                try
                {
                    if (File.Exists(ctrlDll))
                    {
                        try
                        {
                            var asm = Assembly.ReflectionOnlyLoadFrom(ctrlDll);
                            var t = asm.GetType("BMW.ISPI.IstaOperation.Controller.IstaOperationController");
                            if (t != null)
                            {
                                foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
                                {
                                    try
                                    {
                                        var ps = string.Join(", ", m.GetParameters().Select(p => $"{p.ParameterType.Name} {p.Name}"));
                                        methods.Add($"{m.ReturnType.Name} {m.Name}({ps})");
                                    }
                                    catch (Exception mex)
                                    {
                                        methods.Add($"{m.Name}(<unresolved: {mex.Message}>)");
                                    }
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            errors.Add("IstaOperationController: " + ex.Message);
                        }
                    }

                    if (File.Exists(taExe))
                    {
                        try
                        {
                            var taAsm = Assembly.ReflectionOnlyLoadFrom(taExe);
                            IEnumerable<Type> loadedTypes;
                            try { loadedTypes = taAsm.GetTypes(); }
                            catch (ReflectionTypeLoadException rtle) { loadedTypes = rtle.Types.Where(t => t != null); }
                            foreach (var t in loadedTypes.Where(x => x.Name.EndsWith("Action", StringComparison.Ordinal) && !x.IsAbstract).OrderBy(x => x.Name))
                            {
                                taActions.Add(t.Name);
                            }
                        }
                        catch (Exception ex)
                        {
                            errors.Add("TestAutomation: " + ex.Message);
                        }
                    }
                }
                finally
                {
                    AppDomain.CurrentDomain.ReflectionOnlyAssemblyResolve -= resolver;
                }
                var ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                return ser.Serialize(new Dictionary<string, object>
                {
                    ["methods"] = methods,
                    ["ta_actions"] = taActions,
                    ["errors"] = errors
                });
            }
        }

        private static Dictionary<string, object> ReflectAblTypesInIsolatedDomain(string dllPath, string istaReleaseDir)
        {
            AppDomain child = null;
            try
            {
                var setup = new AppDomainSetup
                {
                    ApplicationBase = AppDomain.CurrentDomain.BaseDirectory,
                    ConfigurationFile = AppDomain.CurrentDomain.SetupInformation.ConfigurationFile
                };
                child = AppDomain.CreateDomain("AblInspect_" + Guid.NewGuid().ToString("N"), null, setup);
                var proxy = (AblReflectionProxy)child.CreateInstanceFromAndUnwrap(
                    typeof(AblReflectionProxy).Assembly.Location,
                    typeof(AblReflectionProxy).FullName);
                string json = proxy.InspectJson(dllPath, istaReleaseDir);
                var ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                var parsed = ser.Deserialize<Dictionary<string, object>>(json);
                return parsed ?? new Dictionary<string, object>();
            }
            catch (Exception ex)
            {
                return new Dictionary<string, object>
                {
                    ["types"] = new List<Dictionary<string, object>>
                    {
                        new Dictionary<string, object> { ["reflection_note"] = ex.Message }
                    }
                };
            }
            finally
            {
                if (child != null)
                {
                    try { AppDomain.Unload(child); } catch { }
                }
            }
        }

        private static bool IsPrintableAblUtf16Char(char ch)
        {
            if (ch >= 0x20 && ch <= 0x7E)
                return true;
            // Support Latin-1 Supplement & Latin Extended-A/B (Polish, German, French, etc.) + common punctuation (#541)
            if ((ch >= 0x00A0 && ch <= 0x024F) || (ch >= 0x2010 && ch <= 0x2026))
                return char.IsLetterOrDigit(ch) || char.IsPunctuation(ch) || char.IsSymbol(ch) || ch == ' ';
            return false;
        }

        private static IEnumerable<string> ExtractUtf16Strings(byte[] data, int minChars, int maxChars)
        {
            if (data == null || data.Length < minChars * 2) yield break;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var sb = new StringBuilder(64);
            // Scan both even (0) and odd (1) byte offsets because CLR #US heap entries can be odd-aligned
            for (int startOffset = 0; startOffset <= 1; startOffset++)
            {
                sb.Clear();
                bool skippingLong = false;
                for (int i = startOffset; i + 1 < data.Length; i += 2)
                {
                    char ch = (char)(data[i] | (data[i + 1] << 8));
                    if (IsPrintableAblUtf16Char(ch))
                    {
                        if (skippingLong) continue;
                        sb.Append(ch);
                        if (sb.Length > maxChars)
                        {
                            sb.Clear();
                            skippingLong = true;
                        }
                    }
                    else
                    {
                        if (!skippingLong && sb.Length >= minChars && sb.Length <= maxChars)
                        {
                            string s = sb.ToString();
                            if (seen.Add(s)) yield return s;
                        }
                        sb.Clear();
                        skippingLong = false;
                    }
                }
                if (!skippingLong && sb.Length >= minChars && sb.Length <= maxChars)
                {
                    string s = sb.ToString();
                    if (seen.Add(s)) yield return s;
                }
            }
        }

        public Dictionary<string, object> InspectIstaOperationContract()
        {
            var opExe = Path.Combine(_releaseDir, "IstaOperation.exe");
            var taExe = Path.Combine(_releaseDir, "TestAutomation.exe");
            var ctrlDll = Path.Combine(_releaseDir, "IstaOperationController.dll");
            var methods = new List<string>();
            var taActions = new List<string>();
            var reflectionErrors = new List<string>();

            AppDomain child = null;
            try
            {
                var setup = new AppDomainSetup
                {
                    ApplicationBase = AppDomain.CurrentDomain.BaseDirectory,
                    ConfigurationFile = AppDomain.CurrentDomain.SetupInformation.ConfigurationFile
                };
                child = AppDomain.CreateDomain("IstaContractInspect_" + Guid.NewGuid().ToString("N"), null, setup);
                var proxy = (AblReflectionProxy)child.CreateInstanceFromAndUnwrap(
                    typeof(AblReflectionProxy).Assembly.Location,
                    typeof(AblReflectionProxy).FullName);
                string json = proxy.InspectContractJson(ctrlDll, taExe, _releaseDir);
                var ser = new JavaScriptSerializer { MaxJsonLength = 8 * 1024 * 1024 };
                var parsed = ser.Deserialize<Dictionary<string, object>>(json);
                if (parsed != null)
                {
                    if (TryAsJsonSequence(parsed.ContainsKey("methods") ? parsed["methods"] : null, out var mSeq))
                    {
                        foreach (var item in mSeq) if (item != null) methods.Add(item.ToString());
                    }
                    if (TryAsJsonSequence(parsed.ContainsKey("ta_actions") ? parsed["ta_actions"] : null, out var aSeq))
                    {
                        foreach (var item in aSeq) if (item != null) taActions.Add(item.ToString());
                    }
                    if (TryAsJsonSequence(parsed.ContainsKey("errors") ? parsed["errors"] : null, out var eSeq))
                    {
                        foreach (var item in eSeq) if (item != null) reflectionErrors.Add(item.ToString());
                    }
                }
            }
            catch (Exception ex)
            {
                reflectionErrors.Add(ex.Message);
            }
            finally
            {
                if (child != null)
                {
                    try { AppDomain.Unload(child); } catch { }
                }
            }

            bool opExists = File.Exists(opExe);
            bool contractOk = opExists && (methods.Count > 0 || taActions.Count > 0 || reflectionErrors.Count == 0);
            var res = new Dictionary<string, object>
            {
                ["ok"] = contractOk,
                ["ista_operation_exe"] = opExe,
                ["ista_operation_exists"] = opExists,
                ["test_automation_exe"] = taExe,
                ["test_automation_exists"] = File.Exists(taExe),
                ["test_automation_actions"] = taActions,
                ["controller_methods"] = methods
            };
            if (reflectionErrors.Count > 0)
                res["reflection_errors"] = reflectionErrors;
            if (!opExists)
                res["error"] = $"IstaOperation.exe not found at {opExe}";
            else if (!contractOk)
                res["error"] = "Failed to reflect ISTA contract metadata: " + string.Join("; ", reflectionErrors);
            return res;
        }

        /// <summary>
        /// Builds a schema-exact ISTA TestAutomation SimulationConfig JSON matching TestAutomation.Core.dll /
        /// TestAutomation.Config.dll (verified against JsonReaderService.GetJson).
        /// Supported workflows: vin_ident_and_test, calculate_test_plan, calculate_measure_plan, vin_lookup_offline, zip_results.
        /// Auto-injects ENET VCI ConfigurationChangeAction when interface="ENET".
        /// </summary>
        public Dictionary<string, object> BuildTestAutomationConfig(
            string workflow,
            string vin = "",
            string enetIp = "",
            string interfaceType = "ENET",
            string outConfigPath = "",
            string resultDir = "",
            List<object> extraActions = null,
            string ablName = "",
            List<Dictionary<string, object>> interactionResponses = null,
            bool defaultResponse = false)
        {
            string wf = string.IsNullOrWhiteSpace(workflow) ? "vin_ident_and_test" : workflow.Trim().ToLowerInvariant();
            string cleanVin = (vin ?? "").Trim().ToUpperInvariant();
            if (!string.IsNullOrEmpty(cleanVin) && (!Regex.IsMatch(cleanVin, "^[A-HJ-NPR-Z0-9]{17}$") || cleanVin.Distinct().Count() <= 1))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Invalid VIN '{vin}': expected 17-character alphanumeric BMW VIN (excluding I, O, Q and placeholder repeats)."
                };
            }
            string cleanEnetIp = NormalizeHostOnlyForTaConfig(enetIp);
            if (!string.IsNullOrWhiteSpace(enetIp) && string.IsNullOrEmpty(cleanEnetIp))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Invalid enet_ip / gateway host '{enetIp}': expected valid IPv4/IPv6 address or hostname."
                };
            }
            string iface = string.IsNullOrWhiteSpace(interfaceType) ? "ENET" : interfaceType.Trim().ToUpperInvariant();

            string resolvedResultDir = string.IsNullOrWhiteSpace(resultDir)
                ? Path.Combine(Path.GetTempPath(), "bmw-ai-bridge-ta", wf + "_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss_fff") + "_" + Guid.NewGuid().ToString("N").Substring(0, 6))
                : resultDir.Trim();

            string resolvedConfigPath = string.IsNullOrWhiteSpace(outConfigPath)
                ? Path.Combine(resolvedResultDir, "simulation_config.json")
                : outConfigPath.Trim();

            if ((outConfigPath ?? "").IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                (resultDir ?? "").IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                resolvedConfigPath.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                resolvedResultDir.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0)
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Invalid control characters or quotes in output paths." };
            }
            if (HasUnsafePathSyntax(resolvedConfigPath) || HasUnsafePathSyntax(resolvedResultDir))
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "Unsafe path syntax (UNC, device path, reserved Windows device name, drive-relative, '..', or NTFS ADS ':') is not allowed in output paths." };
            }
            if (!resolvedConfigPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "out_config_path must end with .json" };
            }
            if (!IsPathUnderAllowedWriteRoots(resolvedConfigPath) || !IsPathUnderAllowedWriteRoots(resolvedResultDir))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = "out_config_path and result_dir must be drive-rooted absolute paths under the bridge exports directory, %TEMP%, or ISTA protocols directory."
                };
            }
            resolvedResultDir = Path.GetFullPath(resolvedResultDir);
            resolvedConfigPath = Path.GetFullPath(resolvedConfigPath);

            var globalActions = new List<Dictionary<string, object>>();
            var vehicleActions = new List<Dictionary<string, object>>();

            bool needsVci = wf != "vin_lookup_offline" && wf != "zip_results";
            if (needsVci)
            {
                string mappedIface;
                bool isEnetIface = false;
                bool isIcomIface = false;
                if (iface == "ENET" || iface == "ETHERNET" || iface == "DOIP" || iface == "ENET_LOCAL" || iface == "ENET_DIRECT")
                {
                    mappedIface = "enet";
                    isEnetIface = true;
                }
                else if (iface == "ICOM" || iface == "ICOM_ENET" || iface == "ICOM_DIRECT" || iface == "ICOM_P" || iface == "ICOM_DCAN" || iface == "ICOM_D" || iface == "ICOM_VCPI" || iface == "ICOM_DOIP")
                {
                    mappedIface = "icom";
                    isIcomIface = true;
                }
                else if (iface == "EDIABAS" || iface == "DCAN" || iface == "KDCAN" || iface == "K+DCAN" || iface == "KCAN" || iface == "OBD" || iface == "STD:OBD" || iface == "OMITEC" || iface == "SERIAL")
                {
                    mappedIface = "ediabas";
                }
                else
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error"] = $"Unsupported interface '{iface}' for TestAutomation. Supported: ENET, ETHERNET, DOIP, ICOM, ICOM_DOIP, ICOM_VCPI, ICOM_DCAN, DCAN, KDCAN, KCAN, STD:OBD, OMITEC, SERIAL, EDIABAS"
                    };
                }

                var cfgPairs = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object> { ["Key"] = "TesterGUI.xVM_VCI_DefaultInterfaceType", ["Value"] = mappedIface },
                    new Dictionary<string, object> { ["Key"] = "BMW.Rheingold.ApiMode", ["Value"] = "true" },
                    new Dictionary<string, object> { ["Key"] = "BMW.Rheingold.ApiMode.DefaultDirectoryForSavingFiles", ["Value"] = resolvedResultDir }
                };
                if (isEnetIface)
                {
                    cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "OPAPI.UseNetworkVehicleConnections", ["Value"] = "true" });
                    if (!string.IsNullOrEmpty(cleanEnetIp))
                        cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "TesterGUI.xVM_VCI_EnetIp", ["Value"] = cleanEnetIp });
                }
                else if (isIcomIface)
                {
                    cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "OPAPI.UseNetworkVehicleConnections", ["Value"] = "true" });
                    if (!string.IsNullOrEmpty(cleanEnetIp))
                        cfgPairs.Add(new Dictionary<string, object> { ["Key"] = "TesterGUI.xVM_VCI_IcomIp", ["Value"] = cleanEnetIp });
                }

                vehicleActions.Add(new Dictionary<string, object>
                {
                    ["Name"] = "ConfigurationChangeAction",
                    ["Parameters"] = new Dictionary<string, object>
                    {
                        ["RestartFzgSimulation"] = false,
                        ["Configuration"] = cfgPairs
                    }
                });
            }

            string description;
            try
            {
            switch (wf)
            {
                case "vin_ident_and_test":
                    description = "Vehicle identification and full ECU/DTC vehicle test";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir);
                    break;

                case "calculate_test_plan":
                    description = "Vehicle identification, test, and diagnostic test plan calculation";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    vehicleActions.Add(MakeAction("CalculateTestPlanAction", null));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir);
                    break;

                case "calculate_measure_plan":
                    description = "Vehicle identification, test, and PSdZ measure plan calculation";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    globalActions.Add(MakeAction("PsdzGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    vehicleActions.Add(MakeAction("CalculateMeasurePlanAction", null));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir);
                    break;

                case "vin_lookup_offline":
                    if (string.IsNullOrEmpty(cleanVin))
                        return new Dictionary<string, object> { ["ok"] = false, ["error"] = "vin is required for workflow 'vin_lookup_offline'" };
                    description = "Offline vehicle identification by 17-char VIN";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    vehicleActions.Add(MakeAction("VehicleIdentificationByVinAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin
                    }));
                    AppendExtraActionsWithFinalize(vehicleActions, extraActions, resolvedResultDir);
                    break;

                case "execute_abl":
                    if (string.IsNullOrWhiteSpace(ablName))
                        return new Dictionary<string, object> { ["ok"] = false, ["error"] = "abl_name is required for workflow 'execute_abl'" };
                    description = $"Automated ISTA ABL Testmodule execution ({ablName.Trim()}) with InteractionDataAction dialog responder";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    {
                        var interactionItems = new List<Dictionary<string, object>>();
                        if (interactionResponses != null)
                        {
                            foreach (var resp in interactionResponses)
                            {
                                if (resp == null) continue;
                                interactionItems.Add(new Dictionary<string, object>
                                {
                                    ["Id"] = Guid.NewGuid().ToString(),
                                    ["ContainsText"] = resp.ContainsKey("contains_text") && resp["contains_text"] != null ? resp["contains_text"].ToString() : "",
                                    ["Question"] = resp.ContainsKey("question") && resp["question"] != null ? resp["question"].ToString() : "",
                                    ["Answer"] = resp.ContainsKey("answer") && resp["answer"] != null ? resp["answer"].ToString() : ""
                                });
                            }
                        }
                        vehicleActions.Add(MakeAction("InteractionDataAction", new Dictionary<string, object>
                        {
                            ["DefaultResponse"] = defaultResponse,
                            ["InteractionData"] = interactionItems
                        }));
                    }
                    vehicleActions.Add(MakeAction("VehicleIdentificationAndTestAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin,
                        ["SpecialMeasurementPlan"] = false
                    }));
                    vehicleActions.Add(MakeAction("CalculateTestPlanAction", null));
                    // Per BMW TestAutomation.exe IsPreconditionPreserved, FinalizeTestAction must precede
                    // SearchAction, GenerateReportAction, CompareAction, ComparePsdzServicesAction, and ZipResultAction!
                    SplitExtraActions(extraActions, out var ablPreExtras, out var ablPostExtras);
                    AppendExtraActions(vehicleActions, ablPreExtras, resolvedResultDir);
                    vehicleActions.Add(MakeAction("FinalizeTestAction", null));
                    vehicleActions.Add(MakeAction("SearchAction", new Dictionary<string, object>
                    {
                        ["SearchData"] = new List<Dictionary<string, object>>
                        {
                            new Dictionary<string, object>
                            {
                                ["Id"] = Guid.NewGuid().ToString(),
                                ["Match"] = true,
                                // Real BMW TestAutomation.exe SearchAction only handles "therapyplan" and "vehicle"
                                // (logging "Search type: 'abl' is not handled." for Type="ABL").
                                ["Type"] = "therapyplan",
                                ["Pattern"] = ablName.Trim()
                            }
                        }
                    }));
                    vehicleActions.Add(MakeAction("GenerateReportAction", null));
                    AppendExtraActions(vehicleActions, ablPostExtras, resolvedResultDir);
                    break;

                case "zip_results":
                    if (string.IsNullOrEmpty(cleanVin))
                        return new Dictionary<string, object>
                        {
                            ["ok"] = false,
                            ["error"] = "vin is required for workflow 'zip_results' (TestAutomation.exe FinalizeTestAction precondition requires VehicleIdentificationByVinAction)."
                        };
                    description = "Archive TestAutomation result directory";
                    globalActions.Add(MakeAction("ServiceHostGlobalAction", null));
                    // Real BMW TestAutomation.exe FinalizeTestAction.IsPreconditionPreserved() requires a preceding vehicle identification action (102/103/104)!
                    vehicleActions.Add(MakeAction("VehicleIdentificationByVinAction", new Dictionary<string, object>
                    {
                        ["Vin"] = cleanVin
                    }));
                    // ZipResultAction.IsPreconditionPreserved() requires FinalizeTestAction or GenerateReportAction before ZipResultAction!
                    vehicleActions.Add(MakeAction("FinalizeTestAction", null));
                    vehicleActions.Add(MakeAction("GenerateReportAction", null));
                    vehicleActions.Add(MakeAction("ZipResultAction", new Dictionary<string, object>
                    {
                        ["DestinationDirectory"] = resolvedResultDir
                    }));
                    AppendExtraActions(vehicleActions, extraActions, resolvedResultDir);
                    break;

                default:
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error"] = $"Unsupported workflow '{wf}'. Supported: vin_ident_and_test, calculate_test_plan, calculate_measure_plan, execute_abl, vin_lookup_offline, zip_results"
                    };
            }
            }
            catch (ArgumentException ex)
            {
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = ex.Message };
            }

            var simConfig = new Dictionary<string, object>
            {
                ["Name"] = $"BMW-AI-Bridge-{wf}",
                ["Description"] = description,
                ["TestAutomationResult"] = resolvedResultDir,
                ["Configuration"] = null,
                ["MaxParallerOperations"] = 1,
                ["MultipleActionProvider"] = false,
                ["IgnoreRegKeys"] = false,
                ["OnlyCurrentMachineSimulations"] = false,
                // MUST be true for headless invocation: TestAutomation.Program.Main calls Console.ReadKey()
                // when HideStartCommand/HideStopCommand are false, crashing or hanging without a TTY!
                ["HideStartCommand"] = true,
                ["HideStopCommand"] = true,
                ["GlobalActions"] = globalActions,
                ["VehiclesActions"] = new List<Dictionary<string, object>>
                {
                    new Dictionary<string, object>
                    {
                        ["Actions"] = vehicleActions
                    }
                }
            };

            if (string.Equals(
                    Path.GetFullPath(resolvedConfigPath).TrimEnd('\\', '/'),
                    Path.GetFullPath(resolvedResultDir).TrimEnd('\\', '/'),
                    StringComparison.OrdinalIgnoreCase))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"config_path ('{resolvedConfigPath}') and result_dir ('{resolvedResultDir}') cannot point to the same path."
                };
            }
            string parentDir = Path.GetDirectoryName(resolvedConfigPath);
            if (!string.IsNullOrEmpty(parentDir))
                Directory.CreateDirectory(parentDir);
            Directory.CreateDirectory(resolvedResultDir);

            var ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            string rawJson = ser.Serialize(simConfig);
            string prettyJson = FormatJson(rawJson);
            File.WriteAllText(resolvedConfigPath, prettyJson, new UTF8Encoding(false));

            var buildOut = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["config_path"] = resolvedConfigPath,
                ["result_dir"] = resolvedResultDir,
                ["workflow"] = wf,
                ["config"] = simConfig
            };
            var buildWarnings = new List<string>();
            if (wf == "execute_abl")
            {
                buildWarnings.Add(
                    "BMW TestAutomation.exe SearchAction only searches generated therapyplan/vehicle XML reports and does NOT directly launch arbitrary ABL Testmodule DLLs; use ista_abl_session(action='run_service_procedure' or 'start_session') for direct live ECU service execution."
                );
            }
            if (!string.IsNullOrEmpty(cleanEnetIp) && (iface == "ENET" || iface == "ETHERNET"))
            {
                buildWarnings.Add(
                    "ISTA 4.62 ignores TesterGUI.xVM_VCI_EnetIp at runtime (retained for bridge target-binding audit); ENET target selection relies on OPAPI.UseNetworkVehicleConnections and VIN."
                );
            }
            else if (!string.IsNullOrEmpty(cleanEnetIp) && iface.StartsWith("ICOM", StringComparison.OrdinalIgnoreCase))
            {
                buildWarnings.Add(
                    "ICOM IP was recorded in TesterGUI.xVM_VCI_IcomIp for target-binding audit; ISTA 4.62 runtime ICOM selection also depends on OPAPI network discovery and VIN."
                );
            }
            if (buildWarnings.Count > 0)
                buildOut["warnings"] = buildWarnings;
            return buildOut;
        }

        private static Dictionary<string, object> MakeAction(string name, Dictionary<string, object> parameters)
        {
            return new Dictionary<string, object>
            {
                ["Name"] = name,
                ["Parameters"] = parameters
            };
        }

        private static bool IsPostFinalizeExtraAction(object rawObj)
        {
            if (rawObj == null) return false;
            if (rawObj is Dictionary<string, object> d)
            {
                foreach (var kv in d)
                {
                    if (kv.Key.Equals("Name", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                        return PostFinalizeActions.Contains(kv.Value.ToString().Trim());
                }
                return false;
            }
            return PostFinalizeActions.Contains(rawObj.ToString().Trim());
        }

        private static void SplitExtraActions(List<object> extraActions, out List<object> preFinalize, out List<object> postFinalize)
        {
            preFinalize = new List<object>();
            postFinalize = new List<object>();
            if (extraActions == null || extraActions.Count == 0) return;
            foreach (var rawObj in extraActions)
            {
                if (rawObj == null) continue;
                if (IsPostFinalizeExtraAction(rawObj)) postFinalize.Add(rawObj);
                else preFinalize.Add(rawObj);
            }
        }

        private static void AppendExtraActionsWithFinalize(
            List<Dictionary<string, object>> actions,
            List<object> extraActions,
            string resultDir)
        {
            SplitExtraActions(extraActions, out var pre, out var post);
            AppendExtraActions(actions, pre, resultDir);
            actions.Add(MakeAction("FinalizeTestAction", null));
            AppendExtraActions(actions, post, resultDir);
        }

        private static void AppendExtraActions(
            List<Dictionary<string, object>> actions,
            List<object> extraActions,
            string resultDir)
        {
            if (extraActions == null || extraActions.Count == 0) return;
            foreach (var rawObj in extraActions)
            {
                if (rawObj == null) continue;
                if (rawObj is Dictionary<string, object> actionDict)
                {
                    string dictName = "";
                    foreach (var kv in actionDict)
                    {
                        if (kv.Key.Equals("Name", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                        {
                            dictName = kv.Value.ToString().Trim();
                            break;
                        }
                    }
                    if (string.IsNullOrWhiteSpace(dictName))
                        throw new ArgumentException("Each extra_actions object must specify a non-empty 'Name' field.");
                    if (dictName.Equals("ZipResultAction", StringComparison.OrdinalIgnoreCase))
                    {
                        if (actions.Any(a => a.ContainsKey("Name") && string.Equals(a["Name"]?.ToString(), "ZipResultAction", StringComparison.OrdinalIgnoreCase)))
                            throw new ArgumentException("Duplicate ZipResultAction in extra_actions is not allowed when workflow already includes ZipResultAction (#626).");
                        bool hasDest = false;
                        foreach (var kv in actionDict)
                        {
                            if (kv.Key.Equals("Parameters", StringComparison.OrdinalIgnoreCase) && kv.Value is Dictionary<string, object> pDict)
                            {
                                hasDest = pDict.Any(pkv => pkv.Key.Equals("DestinationDirectory", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(pkv.Value?.ToString()));
                            }
                        }
                        if (!hasDest)
                            throw new ArgumentException("ZipResultAction in extra_actions requires Parameters.DestinationDirectory (#626).");
                    }
                    actions.Add(actionDict);
                    continue;
                }
                string name = rawObj.ToString().Trim();
                if (string.IsNullOrWhiteSpace(name)) continue;
                if (name.Equals("ZipResultAction", StringComparison.OrdinalIgnoreCase))
                {
                    if (actions.Any(a => a.ContainsKey("Name") && string.Equals(a["Name"]?.ToString(), "ZipResultAction", StringComparison.OrdinalIgnoreCase)))
                        throw new ArgumentException("Duplicate ZipResultAction in extra_actions is not allowed when workflow already includes ZipResultAction (#626).");
                    actions.Add(MakeAction("ZipResultAction", new Dictionary<string, object>
                    {
                        ["DestinationDirectory"] = resultDir
                    }));
                }
                else
                {
                    actions.Add(MakeAction(name, null));
                }
            }
        }

        internal static bool IsDriveRootedPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string p = path.Trim();
            return p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/');
        }

        private static bool IsReservedWindowsDeviceStem(string seg)
        {
            if (string.IsNullOrEmpty(seg)) return false;
            string cleanSeg = seg.TrimEnd(' ', '.').ToUpperInvariant();
            if (cleanSeg.Length == 0) return false;
            int dot = cleanSeg.IndexOf('.');
            string stem = dot >= 0 ? cleanSeg.Substring(0, dot) : cleanSeg;
            if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL")
                return true;
            if (stem.Length == 4 &&
                (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                stem[3] >= '1' && stem[3] <= '9')
                return true;
            return false;
        }

        internal static bool HasUnsafePathSyntax(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;
            // Reject control characters and invalid path chars BEFORE Trim() so leading/trailing \r, \n, \t, \0 are never silently stripped
            if (path.IndexOfAny(Path.GetInvalidPathChars()) >= 0 ||
                path.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0)
                return true;
            string p = path.Trim();
            // Normalize slashes FIRST so mixed-slash UNC/device paths like `/\host\share` or `/\.\NUL` cannot bypass checks!
            string norm = p.Replace('/', '\\');
            // Reject UNC (\\server\share) and Win32 device prefixes (\\?\, \\.\) to prevent NTLMv2 SMB leaks
            if (norm.StartsWith(@"\\", StringComparison.Ordinal))
                return true;
            // Reject drive-relative paths like `C:foo.json` (must have \ immediately after `C:`)
            if (norm.Length >= 2 && char.IsLetter(norm[0]) && norm[1] == ':')
            {
                if (norm.Length < 3 || norm[2] != '\\')
                    return true;
            }
            // Reject NTFS ADS colons anywhere after the optional drive-letter prefix (index 1, e.g. C:\...)
            int searchStart = (norm.Length >= 2 && char.IsLetter(norm[0]) && norm[1] == ':') ? 2 : 0;
            if (norm.IndexOf(':', searchStart) >= 0) return true;
            // Reject explicit '..' traversal segments AND Windows reserved device names (CON/PRN/AUX/NUL/COM1-9/LPT1-9)
            string tail = searchStart > 0 ? norm.Substring(searchStart) : norm;
            foreach (var seg in tail.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (seg == ".." || IsReservedWindowsDeviceStem(seg)) return true;
            }
            return false;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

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

        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr hFindFile);

        private static bool IsBenignCloudReparseTag(uint tag)
        {
            // Windows Cloud Files / OneDrive placeholders (IO_REPARSE_TAG_CLOUD = 0x9000001A..0x9000F01A,
            // IO_REPARSE_TAG_ONEDRIVE = 0x80000021) do NOT redirect filesystem targets like symlinks/junctions.
            return (tag & 0xFFFF0FFFu) == 0x9000001Au || tag == 0x80000021u;
        }

        private static bool IsUnsafeReparsePointEntry(string path, FileAttributes attrs)
        {
            if ((attrs & FileAttributes.ReparsePoint) == 0)
                return false;
            string query = (path ?? "").TrimEnd('\\', '/');
            if (string.IsNullOrEmpty(query) || (query.Length == 2 && query[1] == ':'))
                return true; // fail-closed on unexpected root reparse point
            IntPtr h = FindFirstFileW(query, out WIN32_FIND_DATAW data);
            if (h == InvalidHandleValue)
                return true; // fail-closed if tag cannot be inspected
            try
            {
                return !IsBenignCloudReparseTag(data.dwReserved0);
            }
            finally
            {
                FindClose(h);
            }
        }

        private static bool HasReparsePointUnderRoot(string root, string fullPath)
        {
            try
            {
                // Trust the configured root itself (supports OneDrive Known Folder Move / user-junctioned ISTA protocol dirs);
                // strictly reject any redirecting reparse point (junction/symlink) in descendant segments beneath root!
                if (fullPath.Equals(root, StringComparison.OrdinalIgnoreCase))
                    return false;
                string rel = fullPath.Substring(root.Length).TrimStart('\\', '/');
                string cur = (root.Length == 2 && root[1] == ':') ? (root + "\\") : root;
                foreach (var seg in rel.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    cur = Path.Combine(cur, seg);
                    FileAttributes attrs;
                    try
                    {
                        // Call File.GetAttributes directly instead of Directory.Exists/File.Exists so
                        // UnauthorizedAccessException is NOT silently swallowed as "non-existent" (fail-closed!)
                        attrs = File.GetAttributes(cur);
                    }
                    catch (FileNotFoundException)
                    {
                        break;
                    }
                    catch (DirectoryNotFoundException)
                    {
                        break;
                    }
                    if (IsUnsafeReparsePointEntry(cur, attrs))
                        return true;
                }
                return false;
            }
            catch
            {
                return true; // fail-closed
            }
        }

        internal static bool HasReparsePointOnPath(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return false;
            try
            {
                string cur = Path.GetFullPath(rawPath.Trim());
                while (!string.IsNullOrEmpty(cur))
                {
                    try
                    {
                        var attrs = File.GetAttributes(cur);
                        if (IsUnsafeReparsePointEntry(cur, attrs))
                            return true;
                    }
                    catch (FileNotFoundException)
                    {
                        // Leaf may not exist yet; continue inspecting ancestor directories
                    }
                    catch (DirectoryNotFoundException)
                    {
                        // Intermediate directory may not exist yet; continue inspecting ancestor directories
                    }
                    string parent = Path.GetDirectoryName(cur);
                    if (string.IsNullOrEmpty(parent) || string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase))
                        break;
                    cur = parent;
                }
            }
            catch
            {
                return true; // fail-closed on UnauthorizedAccessException / IOException / dangling reparse error
            }
            return false;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

        private static string ExpandLongPathPreserveReparse(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return "";
            string norm = Path.GetFullPath(rawPath.Trim()).TrimEnd('\\', '/');
            if (norm.Length == 2 && norm[1] == ':') return norm;
            var tailSegments = new Stack<string>();
            string cur = norm;
            while (!string.IsNullOrEmpty(cur))
            {
                bool exists = false;
                try { exists = File.Exists(cur) || Directory.Exists(cur); } catch { break; }
                if (exists)
                {
                    try
                    {
                        var sb = new StringBuilder(Math.Max(260, cur.Length + 64));
                        uint req = GetLongPathNameW(cur, sb, (uint)sb.Capacity);
                        if (req > sb.Capacity)
                        {
                            sb = new StringBuilder((int)req + 1);
                            req = GetLongPathNameW(cur, sb, (uint)sb.Capacity);
                        }
                        if (req > 0 && req < sb.Capacity)
                            cur = sb.ToString().TrimEnd('\\', '/');
                    }
                    catch { }
                    break;
                }
                string parent = Path.GetDirectoryName(cur);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase))
                    break;
                tailSegments.Push(Path.GetFileName(cur));
                cur = parent.TrimEnd('\\', '/');
            }
            while (tailSegments.Count > 0)
            {
                string baseCur = (cur.Length == 2 && cur[1] == ':') ? (cur + "\\") : cur;
                cur = Path.Combine(baseCur, tailSegments.Pop());
            }
            return cur.TrimEnd('\\', '/');
        }

        private List<string> GetAllowedWriteRoots()
        {
            var roots = new List<string>
            {
                ExpandLongPathPreserveReparse(Path.GetTempPath()),
                ExpandLongPathPreserveReparse(Path.Combine(GetIspiDataDir(), "BMW", "ISPI", "data", "protocols", "ISTA")),
                ExpandLongPathPreserveReparse(Path.Combine(_releaseDir, "TestAutomationResult"))
            };
            if (!string.IsNullOrWhiteSpace(_istaHome))
            {
                roots.Add(ExpandLongPathPreserveReparse(Path.Combine(_istaHome, "Temp")));
                roots.Add(ExpandLongPathPreserveReparse(Path.Combine(_istaHome, "Logs")));
            }
            if (!string.IsNullOrWhiteSpace(_exportsDir))
            {
                string trimmedExports = ExpandLongPathPreserveReparse(_exportsDir);
                roots.Add(trimmedExports);
                string dataParent = Path.GetDirectoryName(trimmedExports);
                if (!string.IsNullOrWhiteSpace(dataParent))
                    roots.Add(ExpandLongPathPreserveReparse(Path.Combine(dataParent, "ista_results")));
            }
            return roots;
        }

        internal bool HasUnsafeConfigReparsePoint(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return false;
            try
            {
                string full = ExpandLongPathPreserveReparse(rawPath);
                foreach (var root in GetAllowedWriteRoots())
                {
                    if (string.IsNullOrWhiteSpace(root)) continue;
                    if (full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                        full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    {
                        return HasReparsePointUnderRoot(root, full);
                    }
                }
                return HasReparsePointOnPath(full);
            }
            catch
            {
                return true; // fail-closed
            }
        }

        internal bool IsPathUnderAllowedWriteRoots(string rawPath)
        {
            try
            {
                if (!IsDriveRootedPath(rawPath) || HasUnsafePathSyntax(rawPath))
                    return false;
                string full = ExpandLongPathPreserveReparse(rawPath);
                foreach (var root in GetAllowedWriteRoots())
                {
                    if (string.IsNullOrWhiteSpace(root)) continue;
                    if (full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                        full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    {
                        return !HasReparsePointUnderRoot(root, full);
                    }
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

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
                                    ["error"] = $"Read-only TestAutomation.exe timed out after {clampedSec}s and could NOT be confirmed terminated."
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
                        killer.WaitForExit(5000);
                        try { outDrain.Wait(500); errDrain.Wait(500); } catch { }
                    }
                }
            }
            catch { }

            try
            {
                if (!proc.HasExited) proc.Kill();
            }
            catch { }

            try
            {
                return proc.HasExited || proc.WaitForExit(3000);
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Scans a TestAutomation result directory (and recent protocol files) for XML/HTML/JSON/LOG reports
        /// and extracts a structured summary of files, ECUs, DTCs, test plan items, measure plan items, and status.
        /// </summary>
        private sealed class ReportAccumulator
        {
            public readonly List<Dictionary<string, object>> Ecus = new List<Dictionary<string, object>>();
            public readonly List<Dictionary<string, object>> Dtcs = new List<Dictionary<string, object>>();
            public readonly List<Dictionary<string, object>> TestPlanItems = new List<Dictionary<string, object>>();
            public readonly List<Dictionary<string, object>> MeasurePlanItems = new List<Dictionary<string, object>>();
            public readonly HashSet<string> SeenEcus = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenDtcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenTestItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenMeasureItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public bool HasErrors;
            public bool HasCancelled;
            public bool HasIncomplete;
            public bool EcusTruncated;
            public bool DtcsTruncated;
            public bool TestPlanTruncated;
            public bool MeasurePlanTruncated;
            public bool DepthTruncated;

            public int TotalItems => Ecus.Count + Dtcs.Count + TestPlanItems.Count + MeasurePlanItems.Count;

            public void AddEcu(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenEcus, Ecus, 300, ref EcusTruncated);
            public void AddDtc(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenDtcs, Dtcs, 500, ref DtcsTruncated);
            public void AddTestPlanItem(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenTestItems, TestPlanItems, 300, ref TestPlanTruncated);
            public void AddMeasurePlanItem(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenMeasureItems, MeasurePlanItems, 300, ref MeasurePlanTruncated);

            private static void TryAdd(
                string key,
                Dictionary<string, object> item,
                HashSet<string> seen,
                List<Dictionary<string, object>> list,
                int cap,
                ref bool truncated)
            {
                if (!seen.Add(key)) return;
                if (list.Count < cap) list.Add(item);
                else truncated = true;
            }

            public static bool IsFailureStatus(string raw)
            {
                string s = (raw ?? "").Trim().ToLowerInvariant();
                return s == "failed" || s == "error" || s == "aborted" || s == "crashed" || s == "timeout";
            }

            public static bool IsCancelledStatus(string raw)
            {
                string s = (raw ?? "").Trim().ToLowerInvariant();
                return s == "cancelled" || s == "canceled" || s == "interrupted";
            }

            public static bool IsIncompleteStatus(string raw)
            {
                string s = (raw ?? "").Trim().ToLowerInvariant();
                return s == "incomplete" || s == "partial" || s == "unfinished"
                    || s == "in_progress" || s == "in progress" || s == "running"
                    || s == "pending" || s == "executing";
            }

            public void RecordStatusString(string raw)
            {
                if (IsFailureStatus(raw)) HasErrors = true;
                else if (IsCancelledStatus(raw)) HasCancelled = true;
                else if (IsIncompleteStatus(raw)) HasIncomplete = true;
            }

            public static bool IsFalseFlag(object val)
            {
                if (val is bool b) return !b;
                if (val is int i) return i == 0;
                if (val is string s)
                {
                    string t = s.Trim();
                    return t.Equals("false", StringComparison.OrdinalIgnoreCase) || t == "0";
                }
                return false;
            }
        }

        private static bool IsConfigJsonFile(string path, FileInfo fi)
        {
            // Check JSON content before rejecting by filename so diagnostic reports ending in .config.json are not hidden (#614)
            if (IsSimulationConfigJson(path, fi))
                return true;
            return fi.Name.Equals("simulation_config.json", StringComparison.OrdinalIgnoreCase);
        }

        public Dictionary<string, object> ParseTestAutomationResult(string resultDir, DateTime? minModifiedUtc = null)
        {
            string targetDir = (resultDir ?? "").Trim();
            bool explicitDir = !string.IsNullOrWhiteSpace(targetDir);
            if (explicitDir && HasUnsafePathSyntax(resultDir))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["blocked_by_safety"] = true,
                    ["error_code"] = "ERR_SAFETY_BLOCKED",
                    ["error"] = "Unsafe path syntax in result_dir (UNC/ADS/traversal/control chars rejected).",
                    ["result_dir"] = targetDir,
                    ["exists"] = false,
                    ["status"] = "error"
                };
            }
            if (explicitDir && !IsPathUnderAllowedWriteRoots(targetDir))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["blocked_by_safety"] = true,
                    ["error_code"] = "ERR_SAFETY_BLOCKED",
                    ["error"] = "result_dir must reside under allowed exports/%TEMP%/ISTA result roots.",
                    ["result_dir"] = targetDir,
                    ["exists"] = false,
                    ["status"] = "error"
                };
            }
            if (!explicitDir)
                targetDir = Path.Combine(_releaseDir, "TestAutomationResult");
            if (Directory.Exists(targetDir))
            {
                try
                {
                    var attrs = File.GetAttributes(targetDir);
                    if (IsUnsafeReparsePointEntry(targetDir, attrs))
                    {
                        return new Dictionary<string, object>
                        {
                            ["ok"] = false,
                            ["blocked_by_safety"] = true,
                            ["error_code"] = "ERR_SAFETY_BLOCKED",
                            ["error"] = "Refusing symlink/junction reparse-point result_dir.",
                            ["result_dir"] = targetDir,
                            ["exists"] = true,
                            ["status"] = "error"
                        };
                    }
                }
                catch (Exception ex)
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["blocked_by_safety"] = true,
                        ["error_code"] = "ERR_SAFETY_BLOCKED",
                        ["error"] = $"Unable to verify result_dir attributes (fail-closed): {ex.Message}",
                        ["result_dir"] = targetDir,
                        ["exists"] = true,
                        ["status"] = "error"
                    };
                }
            }

            var scannedFiles = new List<Dictionary<string, object>>();
            var acc = new ReportAccumulator();
            var parseErrors = new List<string>();

            bool targetExists = Directory.Exists(targetDir);
            if (explicitDir && !targetExists)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Result directory not found: {targetDir}",
                    ["result_dir"] = targetDir,
                    ["exists"] = false,
                    ["status"] = "not_found",
                    ["file_count"] = 0,
                    ["files"] = scannedFiles,
                    ["ecus"] = acc.Ecus,
                    ["dtcs"] = acc.Dtcs,
                    ["test_plan_items"] = acc.TestPlanItems,
                    ["measure_plan_items"] = acc.MeasurePlanItems
                };
            }

            int parsedReportCount = 0;
            bool filesTruncated = false;
            var skippedOversizedFiles = new List<string>();
            var candidatePaths = new List<string>();

            if (targetExists)
            {
                bool walkDepthTruncated = false;
                bool walkMaxFilesTruncated = false;
                IEnumerable<string> walked = SafeWalkFilesWithDepthFlag(
                    targetDir, "*.*", true, out walkDepthTruncated, out walkMaxFilesTruncated, minModifiedUtc: minModifiedUtc
                );
                if (walkDepthTruncated)
                    acc.DepthTruncated = true;
                if (walkMaxFilesTruncated)
                    filesTruncated = true;
                // Filter out TestAutomation input config JSONs BEFORE applying the 100-file cap (#114),
                // and prioritize parseable report extensions over auxiliary/binary files so 100 helper files never evict a real report (#624).
                var filtered = walked
                    .Where(p =>
                    {
                        try { return !IsConfigJsonFile(p, new FileInfo(p)); }
                        catch { return false; }
                    })
                    .OrderByDescending(p =>
                    {
                        try
                        {
                            string e = Path.GetExtension(p).ToLowerInvariant();
                            // Prioritize structured JSON/XML reports over HTML/TXT/LOG so 100 log files never evict a real JSON/XML report (#732)
                            if (e == ".xml" || e == ".json") return 2;
                            if (e == ".html" || e == ".htm" || e == ".log" || e == ".txt") return 1;
                            return 0;
                        }
                        catch { return 0; }
                    })
                    .ThenByDescending(p => { try { return File.GetLastWriteTimeUtc(p); } catch { return DateTime.MinValue; } })
                    .ToList();
                if (filtered.Count > 100)
                {
                    filesTruncated = true;
                    candidatePaths.AddRange(filtered.Take(100));
                }
                else
                {
                    candidatePaths.AddRange(filtered);
                }
            }

            // Only fall back to global ISTA protocols directory when caller omitted resultDir
            string protoDir = Path.Combine(GetIspiDataDir(), "BMW", "ISPI", "data", "protocols", "ISTA");
            if (!explicitDir && candidatePaths.Count == 0 && Directory.Exists(protoDir))
            {
                candidatePaths.AddRange(SafeWalkFiles(protoDir, "*.*", true)
                    .OrderByDescending(p => { try { return File.GetLastWriteTimeUtc(p); } catch { return DateTime.MinValue; } })
                    .Take(5));
            }

            foreach (var filePath in candidatePaths)
            {
                FileInfo fi;
                try { fi = new FileInfo(filePath); }
                catch { continue; }

                // Skip TestAutomation input config JSONs so a config-only folder reports "empty" instead of "ok"
                if (IsConfigJsonFile(filePath, fi))
                {
                    continue;
                }

                string ext = fi.Extension.ToLowerInvariant();
                scannedFiles.Add(new Dictionary<string, object>
                {
                    ["name"] = fi.Name,
                    ["path"] = fi.FullName,
                    ["ext"] = ext.TrimStart('.'),
                    ["size_kb"] = Math.Round(fi.Length / 1024.0, 1),
                    ["modified_utc"] = fi.LastWriteTimeUtc.ToString("o")
                });

                // Skip empty files and huge (>15 MB) parseable report files (ignore non-report binaries like .zip)
                if (fi.Length == 0) continue;
                bool isParseableReportExt = ext == ".xml" || ext == ".json" || ext == ".html" || ext == ".htm" || ext == ".log" || ext == ".txt";
                if (!isParseableReportExt) continue;
                if (fi.Length > 15 * 1024 * 1024)
                {
                    filesTruncated = true;
                    skippedOversizedFiles.Add(fi.FullName);
                    continue;
                }

                try
                {
                    if (ext == ".xml")
                    {
                        if (ParseXmlReport(filePath, acc))
                            parsedReportCount++;
                    }
                    else if (ext == ".json")
                    {
                        if (ParseJsonReport(filePath, acc))
                            parsedReportCount++;
                    }
                    else if (ext == ".html" || ext == ".htm" || ext == ".log" || ext == ".txt")
                    {
                        if (ParseTextOrHtmlReport(filePath, acc.Dtcs, acc.SeenDtcs, ref acc.HasErrors, ref acc.HasCancelled, ref acc.HasIncomplete, ref acc.DtcsTruncated))
                            parsedReportCount++;
                    }
                }
                catch (Exception ex)
                {
                    parseErrors.Add($"{fi.Name}: {ex.Message}");
                }
            }

            string status;
            if (!Directory.Exists(targetDir) && scannedFiles.Count == 0)
                status = "not_found";
            else if (scannedFiles.Count == 0)
                status = "empty";
            else if (acc.HasErrors)
                status = "error";
            else if (parseErrors.Count > 0)
                status = "parse_error";
            else if (acc.HasCancelled)
                status = "cancelled";
            else if (acc.HasIncomplete)
                status = "incomplete";
            else if (acc.Dtcs.Count > 0)
                status = "completed_with_faults";
            else if (parsedReportCount == 0)
                status = "unparsed_files_only";
            else
                status = "ok";

            // Any parse error or missing default directory must surface ok=false (#429, #431)
            bool parseOk = parseErrors.Count == 0 && status != "parse_error" && status != "not_found";
            bool anyTruncated = filesTruncated || acc.EcusTruncated || acc.DtcsTruncated || acc.TestPlanTruncated || acc.MeasurePlanTruncated || acc.DepthTruncated;
            var outDict = new Dictionary<string, object>
            {
                ["ok"] = parseOk,
                ["result_dir"] = targetDir,
                ["exists"] = Directory.Exists(targetDir),
                ["status"] = status,
                ["file_count"] = scannedFiles.Count,
                ["parsed_report_count"] = parsedReportCount,
                ["truncated"] = anyTruncated,
                ["files_truncated"] = filesTruncated,
                ["ecus_truncated"] = acc.EcusTruncated,
                ["dtcs_truncated"] = acc.DtcsTruncated,
                ["test_plan_truncated"] = acc.TestPlanTruncated,
                ["measure_plan_truncated"] = acc.MeasurePlanTruncated,
                ["depth_truncated"] = acc.DepthTruncated,
                ["files"] = scannedFiles,
                ["ecus"] = acc.Ecus,
                ["dtcs"] = acc.Dtcs,
                ["test_plan_items"] = acc.TestPlanItems,
                ["measure_plan_items"] = acc.MeasurePlanItems
            };
            if (skippedOversizedFiles.Count > 0)
                outDict["skipped_oversized_files"] = skippedOversizedFiles;
            if (parseErrors.Count > 0)
                outDict["parse_errors"] = parseErrors;
            if (!parseOk)
                outDict["error"] = parseErrors.Count > 0
                    ? $"TestAutomation result encountered {parseErrors.Count} parse error(s) (status='{status}')."
                    : $"TestAutomation result status is '{status}'.";
            return outDict;
        }

        private static bool ParseXmlReport(string path, ReportAccumulator acc)
        {
            bool beforeErr = acc.HasErrors;
            XDocument doc;
            var xmlSettings = new XmlReaderSettings
            {
                // Ignore DTD safely without external resolution (immune to XXE/Billion Laughs while accepting legal <!DOCTYPE>)
                DtdProcessing = DtdProcessing.Ignore,
                XmlResolver = null
            };
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var xr = XmlReader.Create(fs, xmlSettings))
            {
                doc = XDocument.Load(xr);
            }
            if (doc.Root == null) return false;

            // Strict diagnostic root name check — do not match unrelated words like <contest> (#427, #612)
            string rootLower = doc.Root.Name.LocalName.ToLowerInvariant();
            bool rootNameHint = rootLower.Contains("ista") || rootLower.Contains("report") || rootLower.Contains("protocol")
                || rootLower.Contains("vehicle") || rootLower == "test" || rootLower.StartsWith("test_")
                || rootLower.StartsWith("testautomation") || rootLower.StartsWith("testresult")
                || rootLower.EndsWith("_test") || rootLower.EndsWith("-test")
                || rootLower.Contains("measureplan") || rootLower.Contains("diagnos") || rootLower.Contains("operation")
                || rootLower.Contains("faultmemory") || rootLower.Contains("fehlerspeicher");
            // An empty root element like <TestReport/> without any child elements or attributes is NOT a valid report (#189)
            bool recognized = rootNameHint && (doc.Root.HasElements || doc.Root.HasAttributes || !string.IsNullOrWhiteSpace(doc.Root.Value));

            // Check root-level explicit failure/cancelled/incomplete status/result/success attributes (#425, #609)
            foreach (var attr in doc.Root.Attributes())
            {
                string an = attr.Name.LocalName.ToLowerInvariant();
                if (an == "status" || an == "result" || an == "state")
                {
                    acc.RecordStatusString(attr.Value);
                }
                else if ((an == "success" || an == "ok") && ReportAccumulator.IsFalseFlag(attr.Value))
                {
                    acc.HasErrors = true;
                }
            }

            foreach (var el in doc.Descendants())
            {
                string local = el.Name.LocalName;
                string lower = local.ToLowerInvariant();

                if (lower == "ecu" || lower == "controlunit" || lower == "busecu" || lower == "ecuvariant")
                {
                    recognized = true;
                    string name = GetXmlField(el, "TITLE", "NAME", "ECU_SGBD", "SGBD", "VARIANTE", "IDENT_ECU", "BaseVariant");
                    string addr = GetXmlField(el, "ID_SG_ADR", "ADDRESS", "DIAG_ADDR", "BUS_ADDR");
                    string sgbd = GetXmlField(el, "ECU_SGBD", "SGBD", "VARIANTE");
                    string state = GetXmlField(el, "COMMUNICATION_SUCCESSFUL", "STATUS", "STATE");
                    if (!string.IsNullOrEmpty(name) || !string.IsNullOrEmpty(sgbd) || !string.IsNullOrEmpty(addr))
                    {
                        acc.AddEcu($"{name}|{addr}|{sgbd}", new Dictionary<string, object>
                        {
                            ["name"] = name,
                            ["address"] = addr,
                            ["sgbd"] = sgbd,
                            ["status"] = state,
                            ["source"] = Path.GetFileName(path)
                        });
                    }
                }
                else if (lower == "dtc" || lower == "fault" || lower == "faultentry" || lower == "fehler")
                {
                    recognized = true;
                    string code = GetXmlField(el, "CODE", "ID", "HEX", "DTC_CODE", "FEHLER_ORT", "F_ORT_NR");
                    string text = GetXmlField(el, "TEXT", "DESCRIPTION", "MESSAGE", "F_ORT_TEXT", "TITLE");
                    // Honor direct element text like <DTC>2AAF</DTC> when no CODE attribute/child exists (#433)
                    if (string.IsNullOrEmpty(code) && !el.HasElements && !string.IsNullOrWhiteSpace(el.Value))
                    {
                        code = el.Value.Trim();
                    }
                    string ecu = GetXmlField(el, "ECU", "SGBD", "CONTROLUNIT", "ECU_NAME");
                    string ecuAddr = GetXmlField(el, "ID_SG_ADR", "ADDRESS", "DIAG_ADDR", "BUS_ADDR");
                    if (string.IsNullOrEmpty(ecu) || string.IsNullOrEmpty(ecuAddr))
                    {
                        // Walk ancestor elements to inherit BOTH enclosing <ECU> name/SGBD AND diagnostic address (#39, #616)
                        for (var anc = el.Parent; anc != null; anc = anc.Parent)
                        {
                            string ancL = anc.Name.LocalName.ToLowerInvariant();
                            if (ancL == "ecu" || ancL == "controlunit" || ancL == "busecu" || ancL == "ecuvariant")
                            {
                                if (string.IsNullOrEmpty(ecu))
                                    ecu = GetXmlField(anc, "ECU_SGBD", "SGBD", "VARIANTE", "NAME", "TITLE", "IDENT_ECU", "BaseVariant", "ID_SG_ADR", "ADDRESS", "DIAG_ADDR", "BUS_ADDR");
                                if (string.IsNullOrEmpty(ecuAddr))
                                    ecuAddr = GetXmlField(anc, "ID_SG_ADR", "ADDRESS", "DIAG_ADDR", "BUS_ADDR");
                                if (!string.IsNullOrEmpty(ecu) && !string.IsNullOrEmpty(ecuAddr)) break;
                            }
                        }
                    }
                    string mileage = GetXmlField(el, "MILEAGE", "KM", "ODOMETER");
                    if (!string.IsNullOrEmpty(code) || !string.IsNullOrEmpty(text))
                    {
                        var dtcObj = new Dictionary<string, object>
                        {
                            ["code"] = code,
                            ["text"] = text,
                            ["ecu"] = ecu,
                            ["mileage"] = mileage,
                            ["source"] = Path.GetFileName(path)
                        };
                        if (!string.IsNullOrEmpty(ecuAddr))
                            dtcObj["ecu_address"] = ecuAddr;
                        acc.AddDtc($"{code}|{ecu}|{ecuAddr}|{text}|{mileage}|{path}", dtcObj);
                    }
                }
                else if (lower == "testplanitem" || lower == "testmodule" || lower == "diagnosisobject" || lower == "abl" || lower == "teststep")
                {
                    recognized = true;
                    string id = GetXmlField(el, "ID", "NAME", "MODULE", "ABL_NAME");
                    string title = GetXmlField(el, "TITLE", "DESCRIPTION", "TEXT");
                    string prio = GetXmlField(el, "PRIORITY", "RANK");
                    string stepStatus = GetXmlField(el, "STATUS", "STATE", "RESULT");
                    if (!string.IsNullOrEmpty(stepStatus))
                        acc.RecordStatusString(stepStatus);
                    if (!string.IsNullOrEmpty(id) || !string.IsNullOrEmpty(title))
                    {
                        var tpItem = new Dictionary<string, object>
                        {
                            ["id"] = id,
                            ["title"] = title,
                            ["priority"] = prio,
                            ["status"] = stepStatus,
                            ["source"] = Path.GetFileName(path)
                        };
                        // Preserve distinct priority/status entries for the same step ID (#610, #621)
                        acc.AddTestPlanItem($"{id}|{title}|{prio}|{stepStatus}", tpItem);
                    }
                }
                else if (lower == "measureplanitem" || lower == "measure" || lower == "actionplanitem" || lower == "programmingaction")
                {
                    recognized = true;
                    string id = GetXmlField(el, "ID", "NAME", "ACTION", "ECU");
                    string title = GetXmlField(el, "TITLE", "DESCRIPTION", "TYPE", "TEXT");
                    string state = GetXmlField(el, "STATUS", "STATE");
                    if (!string.IsNullOrEmpty(state))
                        acc.RecordStatusString(state);
                    if (!string.IsNullOrEmpty(id) || !string.IsNullOrEmpty(title))
                    {
                        acc.AddMeasurePlanItem($"{id}|{title}|{state}", new Dictionary<string, object>
                        {
                            ["id"] = id,
                            ["title"] = title,
                            ["status"] = state,
                            ["source"] = Path.GetFileName(path)
                        });
                    }
                }
                else if (lower == "status" || lower == "result" || lower == "state" || lower == "success" || lower == "ok")
                {
                    // Check BOTH element text AND attributes like <Status code="failed"/> (#610)
                    foreach (var a in el.Attributes())
                    {
                        string an = a.Name.LocalName.ToLowerInvariant();
                        if (an == "code" || an == "value" || an == "status" || an == "result" || an == "state")
                            acc.RecordStatusString(a.Value);
                        else if ((an == "success" || an == "ok") && ReportAccumulator.IsFalseFlag(a.Value))
                            acc.HasErrors = true;
                    }
                    if (!el.HasElements)
                    {
                        if (lower == "status" || lower == "result" || lower == "state")
                        {
                            acc.RecordStatusString(el.Value);
                        }
                        else if ((lower == "success" || lower == "ok") && ReportAccumulator.IsFalseFlag(el.Value))
                        {
                            acc.HasErrors = true;
                        }
                    }
                }
                else if (lower == "error" || lower == "exception" || lower == "servicefailure")
                {
                    var xsiNs = XNamespace.Get("http://www.w3.org/2001/XMLSchema-instance");
                    var xsiNil = el.Attribute(xsiNs + "nil");
                    if (xsiNil != null)
                    {
                        string nilV = (xsiNil.Value ?? "").Trim();
                        if (nilV.Equals("true", StringComparison.OrdinalIgnoreCase) || nilV == "1")
                            continue;
                    }
                    bool IsNonBenignVal(string s) =>
                        !string.IsNullOrEmpty(s) && s != "0" && !s.Equals("false", StringComparison.OrdinalIgnoreCase);

                    bool attrErr = el.Attributes().Any(a =>
                    {
                        if (a.IsNamespaceDeclaration || a.Name.Namespace == xsiNs) return false;
                        return IsNonBenignVal((a.Value ?? "").Trim());
                    });
                    bool valErr;
                    if (!el.HasElements)
                    {
                        valErr = IsNonBenignVal((el.Value ?? "").Trim());
                    }
                    else
                    {
                        valErr = el.Descendants().Any(d =>
                        {
                            var dNil = d.Attribute(xsiNs + "nil");
                            if (dNil != null)
                            {
                                string dnv = (dNil.Value ?? "").Trim();
                                if (dnv.Equals("true", StringComparison.OrdinalIgnoreCase) || dnv == "1")
                                    return false;
                            }
                            if (d.Attributes().Any(a => !a.IsNamespaceDeclaration && a.Name.Namespace != xsiNs && IsNonBenignVal((a.Value ?? "").Trim())))
                                return true;
                            return !d.HasElements && IsNonBenignVal((d.Value ?? "").Trim());
                        });
                    }
                    if (valErr || attrErr)
                        acc.HasErrors = true;
                }
            }
            return recognized || (acc.HasErrors && !beforeErr);
        }

        private static string GetXmlField(XElement el, params string[] names)
        {
            foreach (var n in names)
            {
                var attr = el.Attributes().FirstOrDefault(a => a.Name.LocalName.Equals(n, StringComparison.OrdinalIgnoreCase));
                if (attr != null && !string.IsNullOrWhiteSpace(attr.Value))
                    return attr.Value.Trim();

                var child = el.Elements().FirstOrDefault(c => c.Name.LocalName.Equals(n, StringComparison.OrdinalIgnoreCase));
                if (child != null && !child.HasElements && !string.IsNullOrWhiteSpace(child.Value))
                    return child.Value.Trim();
            }
            return "";
        }

        private static bool ParseJsonReport(string path, ReportAccumulator acc)
        {
            string raw;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs, Encoding.UTF8))
            {
                raw = sr.ReadToEnd();
            }
            var ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
            object obj = ser.DeserializeObject(raw);
            if (obj == null) return false;
            int beforeCount = acc.TotalItems;
            bool beforeErr = acc.HasErrors;
            bool beforeNonOk = acc.HasCancelled || acc.HasIncomplete;
            bool hasDiagKeys = false;
            if (obj is Dictionary<string, object> root)
            {
                // Skip simulation_config.json itself so config definitions aren't confused with results
                if (IsSimulationConfigDict(root))
                    return false;
                foreach (var k in root.Keys)
                {
                    string kl = (k ?? "").ToLowerInvariant();
                    // Require actual diagnostic/report keys — a bare {"status": "active"} JSON is NOT a diagnostic report (#611)
                    if (kl == "ecus" || kl == "dtcs" || kl == "faults" || kl == "testplan" || kl == "test_plan" || kl == "test_plan_items"
                        || kl == "measureplan" || kl == "measure_plan" || kl == "measure_plan_items" || kl == "vin"
                        || kl == "vehicletest" || kl == "errors" || kl == "error" || kl == "actions")
                    {
                        hasDiagKeys = true;
                        break;
                    }
                }
            }

            WalkJsonReportNode(obj, ser, acc, 0, "", "", Path.GetFileName(path), path);
            return hasDiagKeys || acc.TotalItems > beforeCount || (acc.HasErrors && !beforeErr) || ((acc.HasCancelled || acc.HasIncomplete) && !beforeNonOk);
        }

        private static bool TryAsJsonSequence(object val, out IEnumerable seq)
        {
            if (val != null && !(val is string) && !(val is IDictionary) && val is IEnumerable e)
            {
                seq = e;
                return true;
            }
            seq = null;
            return false;
        }

        private static bool SequenceHasRealError(IEnumerable seq)
        {
            // Ignore null, empty strings, 0, and false placeholders in an errors[] array (#622)
            foreach (var item in seq)
            {
                if (item == null) continue;
                if (item is bool b) { if (b) return true; continue; }
                if (item is int iv) { if (iv != 0) return true; continue; }
                if (item is long lv) { if (lv != 0) return true; continue; }
                if (item is double dv) { if (dv != 0.0) return true; continue; }
                if (item is decimal mv) { if (mv != 0m) return true; continue; }
                if (item is string s)
                {
                    string t = s.Trim();
                    if (!string.IsNullOrEmpty(t) && t != "0" && !t.Equals("false", StringComparison.OrdinalIgnoreCase))
                        return true;
                    continue;
                }
                if (item is IDictionary d) { if (d.Count > 0) return true; continue; }
                if (TryAsJsonSequence(item, out var nested)) { if (SequenceHasRealError(nested)) return true; continue; }
                return true;
            }
            return false;
        }

        private static void WalkJsonReportNode(
            object node,
            JavaScriptSerializer ser,
            ReportAccumulator acc,
            int depth,
            string parentEcu = "",
            string parentEcuAddr = "",
            string sourceFileName = "",
            string sourcePath = "")
        {
            if (node == null) return;
            if (depth > 12)
            {
                acc.DepthTruncated = true;
                return;
            }
            if (TryAsJsonSequence(node, out var arr))
            {
                foreach (var item in arr)
                {
                    WalkJsonReportNode(item, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath);
                }
                return;
            }
            if (!(node is Dictionary<string, object> dict)) return;

            foreach (var kv in dict)
            {
                string k = kv.Key.ToLowerInvariant();
                if ((k == "errors" || k == "error" || k == "exception" || k == "servicefailures" || k == "servicefailure") && kv.Value != null)
                {
                    if (kv.Value is bool eb)
                    {
                        if (eb) acc.HasErrors = true;
                    }
                    else if (kv.Value is int ei)
                    {
                        if (ei != 0) acc.HasErrors = true;
                    }
                    else if (kv.Value is long el)
                    {
                        if (el != 0L) acc.HasErrors = true;
                    }
                    else if (kv.Value is decimal em)
                    {
                        if (em != 0m) acc.HasErrors = true;
                    }
                    else if (kv.Value is double ed)
                    {
                        if (double.IsNaN(ed) || double.IsInfinity(ed) || ed != 0.0) acc.HasErrors = true;
                    }
                    else if (kv.Value is float ef)
                    {
                        if (float.IsNaN(ef) || float.IsInfinity(ef) || ef != 0.0f) acc.HasErrors = true;
                    }
                    else if (TryAsJsonSequence(kv.Value, out var errSeq))
                    {
                        if (SequenceHasRealError(errSeq)) acc.HasErrors = true;
                    }
                    else if (kv.Value is IDictionary errDict)
                    {
                        if (errDict.Count > 0) acc.HasErrors = true;
                    }
                    else if (kv.Value is string es)
                    {
                        string est = es.Trim();
                        if (est.Length == 0 || est.Equals("false", StringComparison.OrdinalIgnoreCase))
                        {
                            // empty / explicit false -> no error
                        }
                        else if (decimal.TryParse(est, NumberStyles.Float, CultureInfo.InvariantCulture, out decimal errNum))
                        {
                            if (errNum != 0m) acc.HasErrors = true;
                        }
                        else if (double.TryParse(est, NumberStyles.Float, CultureInfo.InvariantCulture, out double errDbl))
                        {
                            if (double.IsNaN(errDbl) || double.IsInfinity(errDbl) || errDbl != 0.0) acc.HasErrors = true;
                        }
                        else
                        {
                            acc.HasErrors = true;
                        }
                    }
                }
                else if ((k == "ok" || k == "success") && kv.Value != null)
                {
                    if (ReportAccumulator.IsFalseFlag(kv.Value))
                        acc.HasErrors = true;
                }
                else if ((k == "status" || k == "result" || k == "state") && kv.Value is string stStr)
                {
                    acc.RecordStatusString(stStr);
                }
                else if (k == "ecus" && TryAsJsonSequence(kv.Value, out var ecuSeq))
                {
                    foreach (var item in ecuSeq)
                    {
                        if (item is Dictionary<string, object> d)
                        {
                            acc.AddEcu(ser.Serialize(d), d);
                            string ecuIdent = "";
                            string ecuAddr = "";
                            foreach (var ek in new[] { "sgbd", "name", "ecu", "title", "address", "diag_addr" })
                            {
                                foreach (var dkv in d)
                                {
                                    if (string.Equals(dkv.Key, ek, StringComparison.OrdinalIgnoreCase) && dkv.Value != null && !string.IsNullOrWhiteSpace(dkv.Value.ToString()))
                                    {
                                        ecuIdent = dkv.Value.ToString();
                                        break;
                                    }
                                }
                                if (!string.IsNullOrEmpty(ecuIdent)) break;
                            }
                            foreach (var ak in new[] { "address", "diag_addr", "id_sg_adr", "bus_addr", "ecu_address" })
                            {
                                foreach (var dkv in d)
                                {
                                    if (string.Equals(dkv.Key, ak, StringComparison.OrdinalIgnoreCase) && dkv.Value != null && !string.IsNullOrWhiteSpace(dkv.Value.ToString()))
                                    {
                                        ecuAddr = dkv.Value.ToString();
                                        break;
                                    }
                                }
                                if (!string.IsNullOrEmpty(ecuAddr)) break;
                            }
                            // Propagate BOTH parent ECU name/SGBD AND address into nested dtcs/faults (#39, #616)
                            WalkJsonReportNode(d, ser, acc, depth + 1, ecuIdent, ecuAddr, sourceFileName, sourcePath);
                        }
                    }
                }
                else if (k == "ecus" && kv.Value is Dictionary<string, object> ecuMap)
                {
                    // Support address-keyed ECU map objects such as {"0x12": {"sgbd": "dme", "dtcs": [...]}} (#618)
                    foreach (var ekv in ecuMap)
                    {
                        string mapAddr = (ekv.Key ?? "").Trim();
                        if (ekv.Value is Dictionary<string, object> ed)
                        {
                            // Resolve effective ECU address from object fields first, falling back to map key, and pass consistently (#726)
                            string resolvedAddr = "";
                            foreach (var ak in new[] { "address", "diag_addr", "id_sg_adr", "bus_addr", "ecu_address" })
                            {
                                foreach (var dkv in ed)
                                {
                                    if (string.Equals(dkv.Key, ak, StringComparison.OrdinalIgnoreCase) && dkv.Value != null && !string.IsNullOrWhiteSpace(dkv.Value.ToString()))
                                    {
                                        resolvedAddr = dkv.Value.ToString().Trim();
                                        break;
                                    }
                                }
                                if (!string.IsNullOrEmpty(resolvedAddr)) break;
                            }
                            if (string.IsNullOrEmpty(resolvedAddr))
                                resolvedAddr = mapAddr;

                            var ecuCopy = new Dictionary<string, object>(ed);
                            if (!string.IsNullOrEmpty(resolvedAddr) && !ecuCopy.Keys.Any(ck => ck.Equals("address", StringComparison.OrdinalIgnoreCase) || ck.Equals("diag_addr", StringComparison.OrdinalIgnoreCase)))
                                ecuCopy["address"] = resolvedAddr;
                            acc.AddEcu(ser.Serialize(ecuCopy), ecuCopy);
                            string ecuIdent = "";
                            foreach (var ek in new[] { "sgbd", "name", "ecu", "title" })
                            {
                                foreach (var dkv in ed)
                                {
                                    if (string.Equals(dkv.Key, ek, StringComparison.OrdinalIgnoreCase) && dkv.Value != null && !string.IsNullOrWhiteSpace(dkv.Value.ToString()))
                                    {
                                        ecuIdent = dkv.Value.ToString();
                                        break;
                                    }
                                }
                                if (!string.IsNullOrEmpty(ecuIdent)) break;
                            }
                            WalkJsonReportNode(ed, ser, acc, depth + 1, string.IsNullOrEmpty(ecuIdent) ? resolvedAddr : ecuIdent, resolvedAddr, sourceFileName, sourcePath);
                        }
                    }
                }
                else if (k == "dtcs" || k == "faults")
                {
                    if (kv.Value == null) continue;
                    if (!TryAsJsonSequence(kv.Value, out var dtcSeq))
                    {
                        throw new FormatException($"Malformed JSON report: '{kv.Key}' must be an array, got {kv.Value.GetType().Name}.");
                    }
                    foreach (var item in dtcSeq)
                    {
                        if (item is Dictionary<string, object> d)
                        {
                            // Ignore empty placeholder objects {} inside dtcs/faults array (#725)
                            if (d.Count == 0) continue;
                            var copy = new Dictionary<string, object>(d);
                            bool hasEcuField = copy.Any(ckv => string.Equals(ckv.Key, "ecu", StringComparison.OrdinalIgnoreCase) && ckv.Value != null && !string.IsNullOrWhiteSpace(ckv.Value.ToString()));
                            if (!string.IsNullOrEmpty(parentEcu) && !hasEcuField)
                                copy["ecu"] = parentEcu;
                            bool hasAddrField = copy.Any(ckv => (string.Equals(ckv.Key, "ecu_address", StringComparison.OrdinalIgnoreCase) || string.Equals(ckv.Key, "address", StringComparison.OrdinalIgnoreCase) || string.Equals(ckv.Key, "diag_addr", StringComparison.OrdinalIgnoreCase)) && ckv.Value != null && !string.IsNullOrWhiteSpace(ckv.Value.ToString()));
                            if (!string.IsNullOrEmpty(parentEcuAddr) && !hasAddrField)
                                copy["ecu_address"] = parentEcuAddr;
                            if (!string.IsNullOrEmpty(sourceFileName) && !copy.ContainsKey("source"))
                                copy["source"] = sourceFileName;
                            if (!string.IsNullOrEmpty(sourcePath) && !copy.ContainsKey("source_path"))
                                copy["source_path"] = sourcePath;
                            acc.AddDtc(ser.Serialize(copy) + "|" + sourcePath, copy);
                        }
                        else if (item is string ds && !string.IsNullOrWhiteSpace(ds))
                        {
                            // Preserve string DTC codes in JSON arrays (#432, #620)
                            var strDtc = new Dictionary<string, object> { ["code"] = ds.Trim() };
                            if (!string.IsNullOrEmpty(parentEcu))
                                strDtc["ecu"] = parentEcu;
                            if (!string.IsNullOrEmpty(parentEcuAddr))
                                strDtc["ecu_address"] = parentEcuAddr;
                            if (!string.IsNullOrEmpty(sourceFileName))
                                strDtc["source"] = sourceFileName;
                            if (!string.IsNullOrEmpty(sourcePath))
                                strDtc["source_path"] = sourcePath;
                            acc.AddDtc(ser.Serialize(strDtc) + "|" + sourcePath, strDtc);
                        }
                        else if (item is int || item is long || item is decimal || item is double)
                        {
                            // Accept only positive integer numeric DTC codes; reject negative or fractional numbers (#617, #725)
                            long intVal = 0;
                            bool validNum = false;
                            if (item is int iv && iv > 0) { intVal = iv; validNum = true; }
                            else if (item is long lv && lv > 0) { intVal = lv; validNum = true; }
                            else if (item is decimal mv && mv > 0m && mv == Math.Truncate(mv) && mv <= long.MaxValue) { intVal = (long)mv; validNum = true; }
                            else if (item is double dv && dv > 0 && !double.IsNaN(dv) && !double.IsInfinity(dv) && dv == Math.Truncate(dv) && dv <= long.MaxValue) { intVal = (long)dv; validNum = true; }

                            if (validNum)
                            {
                                string numCode = intVal.ToString(System.Globalization.CultureInfo.InvariantCulture);
                                var numDtc = new Dictionary<string, object> { ["code"] = numCode };
                                if (!string.IsNullOrEmpty(parentEcu))
                                    numDtc["ecu"] = parentEcu;
                                if (!string.IsNullOrEmpty(parentEcuAddr))
                                    numDtc["ecu_address"] = parentEcuAddr;
                                if (!string.IsNullOrEmpty(sourceFileName))
                                    numDtc["source"] = sourceFileName;
                                if (!string.IsNullOrEmpty(sourcePath))
                                    numDtc["source_path"] = sourcePath;
                                acc.AddDtc(ser.Serialize(numDtc) + "|" + sourcePath, numDtc);
                            }
                        }
                    }
                }
                else if ((k == "testplan" || k == "test_plan" || k == "test_plan_items") && TryAsJsonSequence(kv.Value, out var tpSeq))
                {
                    foreach (var item in tpSeq)
                    {
                        if (item is Dictionary<string, object> d)
                        {
                            acc.AddTestPlanItem(ser.Serialize(d), d);
                            WalkJsonReportNode(d, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath);
                        }
                        else if (item is string ts && !string.IsNullOrWhiteSpace(ts))
                        {
                            var strTp = new Dictionary<string, object> { ["title"] = ts.Trim() };
                            acc.AddTestPlanItem(ser.Serialize(strTp), strTp);
                        }
                    }
                }
                else if ((k == "measureplan" || k == "measure_plan" || k == "measure_plan_items") && TryAsJsonSequence(kv.Value, out var mpSeq))
                {
                    foreach (var item in mpSeq)
                    {
                        if (item is Dictionary<string, object> d)
                        {
                            acc.AddMeasurePlanItem(ser.Serialize(d), d);
                            WalkJsonReportNode(d, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath);
                        }
                        else if (item is string ms && !string.IsNullOrWhiteSpace(ms))
                        {
                            var strMp = new Dictionary<string, object> { ["title"] = ms.Trim() };
                            acc.AddMeasurePlanItem(ser.Serialize(strMp), strMp);
                        }
                    }
                }
                else if (kv.Value is Dictionary<string, object> || TryAsJsonSequence(kv.Value, out _))
                {
                    // Do not recurse into generic metadata/comment containers for status/error extraction (#727)
                    if (k == "notes" || k == "metadata" || k == "meta" || k == "info" || k == "comment" || k == "comments")
                        continue;
                    WalkJsonReportNode(kv.Value, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath);
                }
            }
        }

        private static readonly HashSet<string> HtmlBlockBreakTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "tr", "/tr", "div", "/div", "p", "/p", "li", "/li",
            "h1", "/h1", "h2", "/h2", "h3", "/h3", "h4", "/h4", "h5", "/h5", "h6", "/h6",
            "table", "/table", "thead", "/thead", "tbody", "/tbody", "tfoot", "/tfoot",
            "br", "br/"
        };

        private static readonly Regex TextStatusCancelledRegex = new Regex(
            @"\b(?:status|result|state)\s*[:=]\s*(?:cancelled|canceled|interrupted)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex TextStatusIncompleteRegex = new Regex(
            @"\b(?:status|result|state)\s*[:=]\s*(?:incomplete|partial|unfinished|in_progress|in progress|running|pending|executing)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static void ProcessReportSegment(
            string seg,
            string fileName,
            string sourcePathKey,
            List<Dictionary<string, object>> dtcs,
            HashSet<string> seenDtcs,
            ref bool hasErrors,
            ref bool hasCancelled,
            ref bool hasIncomplete,
            ref bool dtcsTruncated)
        {
            string trimmed = seg.Trim();
            if (trimmed.Length == 0) return;

            string sfScrubbed;
            try
            {
                sfScrubbed = BenignServiceFailureLabelRegex.Replace(trimmed, "");
            }
            catch (RegexMatchTimeoutException)
            {
                sfScrubbed = trimmed;
            }
            if (trimmed.IndexOf("ActionException", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmed.IndexOf("Unhandled Exception", StringComparison.OrdinalIgnoreCase) >= 0 ||
                sfScrubbed.IndexOf("ServiceFailure", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                hasErrors = true;
            }
            try
            {
                if (TextStatusCancelledRegex.IsMatch(trimmed))
                    hasCancelled = true;
                else if (TextStatusIncompleteRegex.IsMatch(trimmed))
                    hasIncomplete = true;
            }
            catch (RegexMatchTimeoutException) { }

            if (trimmed.IndexOf("DTC", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmed.IndexOf("Fault", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmed.IndexOf("Fehler", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                try
                {
                    foreach (Match m in DtcHexRegex.Matches(trimmed))
                    {
                        string rawHex = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                        string hex = rawHex.ToUpperInvariant();
                        bool hasDigit = hex.Any(char.IsDigit);
                        if (hasDigit && hex != "0000" && hex != "FFFF" && hex != "000000" && hex != "FFFFFF")
                        {
                            // Use full trimmed line in dedup key so long lines differing after 200 chars never collapse (#436, #619, #731)
                            string key = $"{hex}|{sourcePathKey}|{trimmed}";
                            if (seenDtcs.Add(key))
                            {
                                if (dtcs.Count < 500)
                                {
                                    dtcs.Add(new Dictionary<string, object>
                                    {
                                        ["code"] = hex,
                                        ["text"] = trimmed.Length > 200 ? trimmed.Substring(0, 200) : trimmed,
                                        ["source"] = fileName,
                                        ["source_path"] = sourcePathKey
                                    });
                                }
                                else
                                {
                                    dtcsTruncated = true;
                                }
                            }
                        }
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    // Guard against pathological lines without hanging worker
                }
            }
        }

        private static bool LineIndicatesConsoleError(string text, bool isStderr)
        {
            if (string.IsNullOrEmpty(text)) return false;
            if (isStderr)
            {
                return text.IndexOf("Unhandled Exception", StringComparison.OrdinalIgnoreCase) >= 0 ||
                       text.IndexOf("Exception:", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            return text.IndexOf("] ERROR:", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   text.IndexOf("ActionException", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   text.IndexOf("InvalidOperationException", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   text.IndexOf("Unhandled Exception", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool FileContainsConsoleError(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return false;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                {
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        if (LineIndicatesConsoleError(line, false) || LineIndicatesConsoleError(line, true))
                            return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool LooksLikeDiagnosticReportLine(string line)
        {
            if (string.IsNullOrWhiteSpace(line)) return false;
            // Require a real diagnostic report marker rather than bare program names in prose documentation (#613, #730)
            return line.IndexOf("ServiceFailures", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("VehicleTestResult", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("VehicleIdentificationAndTestAction", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   Regex.IsMatch(line, @"\bVehicleTest\s*[:=\-]", RegexOptions.IgnoreCase) ||
                   line.IndexOf("FaultMemory", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("Fehlerspeicher", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("FinalizeTestAction", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("GenerateReportAction", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("ActionException", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   line.IndexOf("VIN:", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   Regex.IsMatch(line, @"\b(?:DTC|Fault|Fehler)\s*[:=#-]", RegexOptions.IgnoreCase);
        }

        private static bool ParseTextOrHtmlReport(
            string path,
            List<Dictionary<string, object>> dtcs,
            HashSet<string> seenDtcs,
            ref bool hasErrors,
            ref bool hasCancelled,
            ref bool hasIncomplete,
            ref bool dtcsTruncated)
        {
            bool isHtml = path.EndsWith(".html", StringComparison.OrdinalIgnoreCase) ||
                          path.EndsWith(".htm", StringComparison.OrdinalIgnoreCase);
            string fileName = Path.GetFileName(path);

            // Stream across the full report (capped at 16 MB of scanned chars) — propagate IOException/UnauthorizedAccessException
            // to ParseTestAutomationResult so unreadable reports fail closed with status="parse_error"!
            const int MaxCharsToScan = 16 * 1024 * 1024;
            const int MaxSegmentChars = 65536;
            int scannedChars = 0;
            int dtcsBefore = dtcs.Count;
            bool errorsBefore = hasErrors;
            bool cancelledBefore = hasCancelled;
            bool incompleteBefore = hasIncomplete;
            // Do NOT auto-recognize arbitrary HTML without diagnostic content (#426)
            bool sawReportMarker = false;

            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
            {
                if (!isHtml)
                {
                    string rawLine;
                    while (scannedChars < MaxCharsToScan && (rawLine = sr.ReadLine()) != null)
                    {
                        scannedChars += rawLine.Length + 1;
                        if (!sawReportMarker && LooksLikeDiagnosticReportLine(rawLine))
                            sawReportMarker = true;
                        ProcessReportSegment(rawLine, fileName, path, dtcs, seenDtcs, ref hasErrors, ref hasCancelled, ref hasIncomplete, ref dtcsTruncated);
                    }
                    return sawReportMarker || dtcs.Count > dtcsBefore || (hasErrors && !errorsBefore) || (hasCancelled && !cancelledBefore) || (hasIncomplete && !incompleteBefore);
                }

                // Linear O(N) streaming HTML state machine:
                //  - skips HTML comments (<!-- ... -->) and <script>/<style> raw-text blocks
                //  - respects quoted attribute values containing '>'
                //  - collapses inter-tag whitespace (keeping <tr><td>ServiceFailures</td><td>0</td></tr> as ONE row)
                //  - flushes on opening & closing block tags and decodes HTML entities (&nbsp;, &amp;, etc.)
                var segBuf = new StringBuilder(1024);
                var tagBuf = new StringBuilder(64);
                bool inTag = false;
                bool inComment = false;
                char commentPrev2 = '\0';
                char commentPrev1 = '\0';
                char quoteChar = '\0';
                bool tagSelfClosing = false;
                string rawSkipTag = null;
                var rawCloseBuf = new StringBuilder(16);
                bool inRawCloseTag = false;
                bool lastWasSpace = true;

                bool localHasErrors = hasErrors;
                bool localHasCancelled = hasCancelled;
                bool localHasIncomplete = hasIncomplete;
                bool localDtcsTruncated = dtcsTruncated;
                Action flushSeg = () =>
                {
                    if (segBuf.Length == 0) return;
                    string decoded = System.Net.WebUtility.HtmlDecode(segBuf.ToString()).Replace('\u00A0', ' ');
                    segBuf.Clear();
                    lastWasSpace = true;
                    if (!sawReportMarker && LooksLikeDiagnosticReportLine(decoded))
                        sawReportMarker = true;
                    ProcessReportSegment(decoded, fileName, path, dtcs, seenDtcs, ref localHasErrors, ref localHasCancelled, ref localHasIncomplete, ref localDtcsTruncated);
                };

                var chunk = new char[8192];
                int nRead;
                while (scannedChars < MaxCharsToScan && (nRead = sr.Read(chunk, 0, chunk.Length)) > 0)
                {
                    int limit = Math.Min(nRead, MaxCharsToScan - scannedChars);
                    scannedChars += limit;
                    for (int i = 0; i < limit; i++)
                    {
                        char c = chunk[i];
                        if (inComment)
                        {
                            if (commentPrev2 == '-' && commentPrev1 == '-' && c == '>')
                            {
                                inComment = false;
                                commentPrev2 = '\0';
                                commentPrev1 = '\0';
                            }
                            else
                            {
                                commentPrev2 = commentPrev1;
                                commentPrev1 = c;
                            }
                            continue;
                        }
                        if (rawSkipTag != null)
                        {
                            if (inRawCloseTag)
                            {
                                if (c == '>')
                                {
                                    string closing = rawCloseBuf.ToString().Trim();
                                    rawCloseBuf.Clear();
                                    inRawCloseTag = false;
                                    int sp = closing.IndexOfAny(new[] { ' ', '\t', '\r', '\n' });
                                    string closeName = sp >= 0 ? closing.Substring(0, sp) : closing;
                                    if (closeName.Equals("/" + rawSkipTag, StringComparison.OrdinalIgnoreCase))
                                    {
                                        rawSkipTag = null;
                                    }
                                }
                                else if (c == '<')
                                {
                                    rawCloseBuf.Clear();
                                }
                                else if (rawCloseBuf.Length < 16)
                                {
                                    rawCloseBuf.Append(c);
                                }
                            }
                            else if (c == '<')
                            {
                                inRawCloseTag = true;
                                rawCloseBuf.Clear();
                            }
                            continue;
                        }
                        if (inTag)
                        {
                            if (quoteChar != '\0')
                            {
                                if (c == quoteChar) quoteChar = '\0';
                                continue;
                            }
                            if (c == '"' || c == '\'')
                            {
                                quoteChar = c;
                                tagSelfClosing = false;
                                continue;
                            }
                            if (c == '>')
                            {
                                inTag = false;
                                bool wasSelfClosing = tagSelfClosing;
                                tagSelfClosing = false;
                                string tagName = tagBuf.ToString().Trim();
                                tagBuf.Clear();
                                int spIdx = tagName.IndexOfAny(new[] { ' ', '\t', '\r', '\n' });
                                string head = (spIdx >= 0 ? tagName.Substring(0, spIdx) : tagName).TrimEnd('/');
                                if (!wasSelfClosing && (head.Equals("script", StringComparison.OrdinalIgnoreCase) ||
                                                        head.Equals("style", StringComparison.OrdinalIgnoreCase)))
                                {
                                    rawSkipTag = head.ToLowerInvariant();
                                    inRawCloseTag = false;
                                    rawCloseBuf.Clear();
                                    continue;
                                }
                                if (HtmlBlockBreakTags.Contains(head))
                                {
                                    flushSeg();
                                }
                                else if (!lastWasSpace && segBuf.Length > 0)
                                {
                                    segBuf.Append(' ');
                                    lastWasSpace = true;
                                }
                            }
                            else
                            {
                                if (c == '/')
                                    tagSelfClosing = true;
                                else if (!char.IsWhiteSpace(c))
                                    tagSelfClosing = false;
                                if (tagBuf.Length < 48)
                                {
                                    tagBuf.Append(c);
                                    if (tagBuf.Length == 3 && tagBuf[0] == '!' && tagBuf[1] == '-' && tagBuf[2] == '-')
                                    {
                                        inTag = false;
                                        inComment = true;
                                        commentPrev2 = '\0';
                                        commentPrev1 = '\0';
                                        tagSelfClosing = false;
                                        tagBuf.Clear();
                                    }
                                }
                            }
                        }
                        else if (c == '<')
                        {
                            inTag = true;
                            quoteChar = '\0';
                            tagSelfClosing = false;
                            tagBuf.Clear();
                        }
                        else
                        {
                            if (char.IsWhiteSpace(c))
                            {
                                if (!lastWasSpace && segBuf.Length > 0)
                                {
                                    segBuf.Append(' ');
                                    lastWasSpace = true;
                                }
                            }
                            else
                            {
                                segBuf.Append(c);
                                lastWasSpace = false;
                            }
                            if (segBuf.Length >= MaxSegmentChars)
                            {
                                flushSeg();
                            }
                        }
                    }
                }
                flushSeg();
                hasErrors = localHasErrors;
                hasCancelled = localHasCancelled;
                hasIncomplete = localHasIncomplete;
                dtcsTruncated = localDtcsTruncated;
            }
            return sawReportMarker || dtcs.Count > dtcsBefore || (hasErrors && !errorsBefore) || (hasCancelled && !cancelledBefore) || (hasIncomplete && !incompleteBefore);
        }

        private static string GetIspiDataDir()
        {
            string env = Environment.GetEnvironmentVariable("ISPIDATA");
            return string.IsNullOrWhiteSpace(env) ? @"C:\ProgramData" : env.Trim();
        }

        private static bool IsSimulationConfigDict(Dictionary<string, object> root)
        {
            if (root == null) return false;
            bool hasConfigKey = false;
            bool hasResultKey = false;
            foreach (var kv in root)
            {
                string kl = (kv.Key ?? "").ToLowerInvariant();
                if (kl == "vehiclesactions" || kl == "globalactions")
                    hasConfigKey = true;
                else if (kl == "ecus" || kl == "dtcs" || kl == "faults" || kl == "status"
                         || kl == "vehicletest" || kl == "test_plan" || kl == "testplan" || kl == "test_plan_items"
                         || kl == "measure_plan" || kl == "measureplan" || kl == "measure_plan_items")
                    hasResultKey = true;
            }
            // Do not reject a diagnostic result report just because it also carries GlobalActions (#430)
            return hasConfigKey && !hasResultKey;
        }

        private static bool IsSimulationConfigJson(string path, FileInfo fi)
        {
            if (fi == null || !fi.Extension.Equals(".json", StringComparison.OrdinalIgnoreCase)) return false;
            if (fi.Length <= 0 || fi.Length > 2 * 1024 * 1024) return false;
            try
            {
                string raw;
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8))
                {
                    raw = sr.ReadToEnd();
                }
                var ser = new JavaScriptSerializer { MaxJsonLength = 4 * 1024 * 1024 };
                if (ser.DeserializeObject(raw) is Dictionary<string, object> root)
                    return IsSimulationConfigDict(root);
            }
            catch { }
            return false;
        }

        private static string NormalizeHostOnlyForTaConfig(string rawHost)
        {
            string s = (rawHost ?? "").Trim();
            if (string.IsNullOrEmpty(s)) return "";
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx >= 0) s = s.Substring(schemeIdx + 3);
            int slashIdx = s.IndexOfAny(new[] { '/', '?', '#' });
            if (slashIdx >= 0) s = s.Substring(0, slashIdx);
            s = s.Trim();
            if (s.IndexOf('@') >= 0) return "";
            if (s.StartsWith("[", StringComparison.Ordinal))
            {
                int endBr = s.IndexOf(']');
                if (endBr <= 1) return "";
                string rest = s.Substring(endBr + 1);
                if (!string.IsNullOrEmpty(rest))
                {
                    if (!rest.StartsWith(":", StringComparison.Ordinal)) return "";
                    string portPart = rest.Substring(1);
                    if (!int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p < 1 || p > 65535)
                        return "";
                }
                s = s.Substring(1, endBr - 1).Trim();
                if (!System.Net.IPAddress.TryParse(s, out var v6) || v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
                    return "";
                return s;
            }
            else
            {
                int firstColon = s.IndexOf(':');
                int lastColon = s.LastIndexOf(':');
                if (firstColon == 0) return "";
                if (firstColon > 0 && firstColon == lastColon)
                {
                    string portPart = s.Substring(firstColon + 1);
                    if (int.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out int p) && p > 0 && p <= 65535)
                        s = s.Substring(0, firstColon).Trim();
                    else
                        return "";
                }
            }
            if (string.IsNullOrEmpty(s)) return "";
            if (System.Net.IPAddress.TryParse(s, out _)) return s;
            if (Regex.IsMatch(s, @"^[A-Za-z0-9._-]{1,128}$")) return s;
            return "";
        }

        private static List<string> SafeWalkFilesWithDepthFlag(
            string rootDir,
            string pattern,
            bool recursive,
            out bool depthTruncated,
            int maxDepth = 16,
            int maxFiles = 5000)
        {
            return SafeWalkFilesWithDepthFlag(rootDir, pattern, recursive, out depthTruncated, out _, maxDepth, maxFiles, null);
        }

        private static List<string> SafeWalkFilesWithDepthFlag(
            string rootDir,
            string pattern,
            bool recursive,
            out bool depthTruncated,
            out bool maxFilesReached,
            int maxDepth = 16,
            int maxFiles = 5000,
            DateTime? minModifiedUtc = null)
        {
            depthTruncated = false;
            maxFilesReached = false;
            var results = new List<string>();
            if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir)) return results;
            var stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(rootDir, 0));
            while (stack.Count > 0 && results.Count < maxFiles)
            {
                var cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                IEnumerable<string> files = null;
                try { files = Directory.EnumerateFiles(dir, pattern, SearchOption.TopDirectoryOnly); }
                catch { }
                if (files != null)
                {
                    foreach (var f in files)
                    {
                        try
                        {
                            if (IsUnsafeReparsePointEntry(f, File.GetAttributes(f)))
                                continue;
                            if (minModifiedUtc.HasValue && File.GetLastWriteTimeUtc(f) < minModifiedUtc.Value)
                                continue;
                        }
                        catch { continue; }
                        results.Add(f);
                        if (results.Count >= maxFiles)
                        {
                            maxFilesReached = true;
                            return results;
                        }
                    }
                }
                if (recursive)
                {
                    IEnumerable<string> subDirs = null;
                    try { subDirs = Directory.EnumerateDirectories(dir); }
                    catch { }
                    if (subDirs != null)
                    {
                        foreach (var sd in subDirs)
                        {
                            try
                            {
                                if (IsUnsafeReparsePointEntry(sd, File.GetAttributes(sd)))
                                    continue;
                            }
                            catch { continue; }
                            if (depth < maxDepth)
                                stack.Push(Tuple.Create(sd, depth + 1));
                            else
                                depthTruncated = true;
                        }
                    }
                }
            }
            return results;
        }

        private static IEnumerable<string> SafeWalkFiles(string rootDir, string pattern, bool recursive, int maxDepth = 16, int maxFiles = 5000)
        {
            bool ignored;
            return SafeWalkFilesWithDepthFlag(rootDir, pattern, recursive, out ignored, maxDepth, maxFiles);
        }

        private static List<Dictionary<string, object>> SafeEnumerateRecentFiles(string dir, string pattern, SearchOption opt, int cap)
        {
            var items = new List<Tuple<DateTime, Dictionary<string, object>>>();
            if (!Directory.Exists(dir)) return new List<Dictionary<string, object>>();
            foreach (var p in SafeWalkFiles(dir, pattern, opt == SearchOption.AllDirectories))
            {
                try
                {
                    var f = new FileInfo(p);
                    if (!f.Exists) continue;
                    DateTime mtime = f.LastWriteTimeUtc;
                    long len = f.Length;
                    items.Add(Tuple.Create(mtime, new Dictionary<string, object>
                    {
                        ["file"] = f.FullName,
                        ["name"] = f.Name,
                        ["size_kb"] = Math.Round(len / 1024.0, 1),
                        ["modified_utc"] = mtime.ToString("o")
                    }));
                }
                catch { }
            }
            return items.OrderByDescending(x => x.Item1).Take(cap).Select(x => x.Item2).ToList();
        }

        public Dictionary<string, object> ReadRecentSessions(int limit = 15, int tailLines = 40)
        {
            string ispiData = GetIspiDataDir();
            string logsDir = Path.Combine(ispiData, "BMW", "ISPI", "logs", "TRIC", "ISTA");
            string protoDir = Path.Combine(ispiData, "BMW", "ISPI", "data", "protocols", "ISTA");
            int cap = Math.Max(1, Math.Min(limit, 50));

            var logs = SafeEnumerateRecentFiles(logsDir, "*.log", SearchOption.TopDirectoryOnly, cap);
            var protocols = SafeEnumerateRecentFiles(protoDir, "*.*", SearchOption.AllDirectories, cap);

            // Find the newest *_ISTA.log independently of `cap` so newer non-ISTA logs never evict it (#98)
            string latestIstaLogTail = "";
            string latestIstaLogFile = "";
            var istaLogs = SafeEnumerateRecentFiles(logsDir, "*_ISTA.log", SearchOption.TopDirectoryOnly, 1);
            var newestIstaLog = istaLogs.FirstOrDefault();
            if (newestIstaLog != null && tailLines > 0)
            {
                latestIstaLogFile = newestIstaLog["file"].ToString();
                try
                {
                    latestIstaLogTail = ReadFileTailLines(latestIstaLogFile, tailLines, LogTailMaxBytes);
                }
                catch { }
            }

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["logs_dir"] = logsDir,
                ["logs_dir_exists"] = Directory.Exists(logsDir),
                ["protocols_dir"] = protoDir,
                ["protocols_dir_exists"] = Directory.Exists(protoDir),
                ["recent_logs"] = logs,
                ["recent_protocols"] = protocols,
                ["latest_ista_log_file"] = latestIstaLogFile,
                ["latest_ista_log_tail"] = latestIstaLogTail
            };
        }

        private static string ReadFileTailText(string path, int maxBytes)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long len = fs.Length;
                if (len <= 0) return "";

                // Detect UTF-16 BOM at file start so UTF-16 logs decode cleanly instead of NUL garbage (#445)
                Encoding enc = Encoding.UTF8;
                int bomLen = 0;
                int charStep = 1;
                var bom = new byte[(int)Math.Min(3L, len)];
                int bomRead = fs.Read(bom, 0, bom.Length);
                if (bomRead >= 2 && bom[0] == 0xFF && bom[1] == 0xFE)
                {
                    enc = Encoding.Unicode; // UTF-16 LE
                    bomLen = 2;
                    charStep = 2;
                }
                else if (bomRead >= 2 && bom[0] == 0xFE && bom[1] == 0xFF)
                {
                    enc = Encoding.BigEndianUnicode; // UTF-16 BE
                    bomLen = 2;
                    charStep = 2;
                }
                else if (bomRead >= 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF)
                {
                    bomLen = 3;
                }

                long start = Math.Max(bomLen, len - maxBytes);
                if (charStep == 2 && ((start - bomLen) % 2) != 0)
                    start++;
                if (start >= len) return "";

                fs.Seek(start, SeekOrigin.Begin);
                int toRead = (int)(len - start);
                var buf = new byte[toRead];
                int totalRead = 0;
                while (totalRead < toRead)
                {
                    int r = fs.Read(buf, totalRead, toRead - totalRead);
                    if (r <= 0) break;
                    totalRead += r;
                }
                if (charStep == 2 && (totalRead % 2) != 0)
                    totalRead--;
                string text = enc.GetString(buf, 0, totalRead);
                if (start > bomLen)
                {
                    int firstNl = text.IndexOf('\n');
                    // If a single line exceeds the 128 KB window (no newline found), return the tail window instead of empty string (#444)
                    if (firstNl >= 0 && firstNl + 1 < text.Length)
                        text = text.Substring(firstNl + 1);
                }
                return text;
            }
        }

        private static string ReadFileTailLines(string path, int maxLines, int maxBytes)
        {
            string text = ReadFileTailText(path, maxBytes);
            return Tail(text, maxLines);
        }

        private static string Tail(string s, int maxLines)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var lines = s.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
            int effectiveLen = lines.Length;
            // Strip single trailing empty segment caused by a final newline so tail_lines=1 returns the last record (#99)
            if (effectiveLen > 0 && lines[effectiveLen - 1].Length == 0)
                effectiveLen--;
            if (effectiveLen <= 0) return "";
            int start = Math.Max(0, effectiveLen - maxLines);
            return string.Join("\n", lines.Skip(start).Take(effectiveLen - start));
        }

        private static string FormatJson(string json)
        {
            if (string.IsNullOrEmpty(json)) return json;
            var sb = new StringBuilder(json.Length * 2);
            bool inString = false;
            bool escaped = false;
            int indent = 0;
            for (int i = 0; i < json.Length; i++)
            {
                char ch = json[i];
                if (inString)
                {
                    sb.Append(ch);
                    if (escaped)
                    {
                        escaped = false;
                    }
                    else if (ch == '\\')
                    {
                        escaped = true;
                    }
                    else if (ch == '"')
                    {
                        inString = false;
                    }
                    continue;
                }

                switch (ch)
                {
                    case '"':
                        inString = true;
                        sb.Append(ch);
                        break;
                    case '{':
                    case '[':
                        sb.Append(ch);
                        if (i + 1 < json.Length && json[i + 1] != '}' && json[i + 1] != ']')
                        {
                            sb.AppendLine();
                            indent++;
                            sb.Append(' ', indent * 2);
                        }
                        break;
                    case '}':
                    case ']':
                        if (i > 0 && json[i - 1] != '{' && json[i - 1] != '[')
                        {
                            sb.AppendLine();
                            indent = Math.Max(0, indent - 1);
                            sb.Append(' ', indent * 2);
                        }
                        sb.Append(ch);
                        break;
                    case ',':
                        sb.Append(ch);
                        sb.AppendLine();
                        sb.Append(' ', indent * 2);
                        break;
                    case ':':
                        sb.Append(": ");
                        break;
                    default:
                        if (!char.IsWhiteSpace(ch))
                            sb.Append(ch);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}

using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace BmwIstaBridge
{
    public sealed partial class IstaOperationBridge
    {
        private readonly object _ablLock = new object();
        private List<string> _ablCache;
        private ulong _ablCacheFingerprint;
        private int _ablCacheCount = -1;
        private HashSet<string> _knownSgbdNames;
        private DateTime _sgbdCacheStampUtc = DateTime.MinValue;
        private int _sgbdCacheCount = -1;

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

        private static bool TryBuildDtcAblVariants(string cleanQuery, out List<string> variants, out string exactNorm)
        {
            variants = null;
            exactNorm = "";
            if (string.IsNullOrWhiteSpace(cleanQuery)) return false;

            string raw = cleanQuery.Trim().ToUpperInvariant();
            bool hadPrefix = raw.StartsWith("0X", StringComparison.Ordinal);
            string norm = hadPrefix ? raw.Substring(2) : raw;
            if (!Regex.IsMatch(norm, "^[0-9A-F]{1,8}$"))
                return false;

            // Distinguish hex DTC codes from pure-alpha ECU/system names like "BDC", "DDE", "CAF", "ACC"
            bool hasDigit = norm.Any(char.IsDigit);
            if (!hadPrefix && !hasDigit && norm.Length != 1)
                return false;

            string stripped = norm.TrimStart('0');
            if (string.IsNullOrEmpty(stripped) || stripped.Length > 6)
                return false;

            exactNorm = norm;
            var ordered = new List<string>();
            void AddUnique(string v)
            {
                if (!string.IsNullOrEmpty(v) && !ordered.Contains(v, StringComparer.OrdinalIgnoreCase))
                    ordered.Add(v);
            }

            AddUnique(norm);
            AddUnique(stripped);
            if (stripped.Length <= 4)
                AddUnique(stripped.PadLeft(4, '0'));
            if (stripped.Length <= 6)
                AddUnique(stripped.PadLeft(6, '0'));
            if (norm.Length == 8)
                AddUnique(stripped.PadLeft(8, '0'));

            variants = ordered;
            return ordered.Count > 0;
        }

        private static readonly Regex WritingJobNameRegex = new Regex(
            @"^(?!(?:STAT|JOB|ARG|ABL)_)(?=.*(?:SCHREIBEN|LOESCHEN|AENDERN|WRITE|ERASE|CODIER|CAFD|PROGRAMMIER|FLASH|EEPROM|DOWNLOAD|TRANSFER_DATA|C_PROG|PROG_START|PROG_ENDE|SEED_KEY|AUTHENTISIERUNG|FAHRGESTELLNUMMER|RESET|REGENERATION|REGISTRIEREN|FSC|SWT))[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$",
            RegexOptions.Compiled);
        private static readonly Regex AblTokenSplitRegex = new Regex(@"[^A-Za-z0-9]+", RegexOptions.Compiled);
        private static readonly Regex AblChassisCodeRegex = new Regex(@"^([EFGIUKRJ])0?(\d{2})$|^(RR)0?(\d{2})$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex AblChassisFamilyRegex = new Regex(@"^((?:[EFGIUKRJ]\d|RR\d))X$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
        private static readonly Regex AblEngineCodeRegex = new Regex(
            @"^(?!S1[58][AC]$)((?:B[3456]\d|N[1-7]\d|M(?:20|21|30|40|42|43|44|47|50|51|52|54|57|60|62|67|70|73|88)|S[1-8]\d)(?:[A-Z]\d{2}[A-Z]\d?|[A-Z]\d{0,2})?|W\d{2}|P\d{2})$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static string NormalizeChassisToken(Match m)
        {
            if (m.Groups[1].Success)
                return m.Groups[1].Value.ToUpperInvariant() + m.Groups[2].Value;
            return m.Groups[3].Value.ToUpperInvariant() + m.Groups[4].Value;
        }

        private static void ExtractModelTokens(
            string text,
            HashSet<string> excludedDtcTokens,
            HashSet<string> chassisOut,
            HashSet<string> familyPrefixesOut,
            HashSet<string> enginesOut)
        {
            if (string.IsNullOrWhiteSpace(text)) return;
            foreach (var rawTok in AblTokenSplitRegex.Split(text.ToUpperInvariant()))
            {
                if (string.IsNullOrEmpty(rawTok)) continue;
                // Never treat a 0x-prefixed hex literal or an active bare DTC query token as a vehicle model/engine code (#35)
                if (rawTok.StartsWith("0X", StringComparison.Ordinal))
                    continue;
                if (excludedDtcTokens != null && excludedDtcTokens.Contains(rawTok))
                    continue;

                var mc = AblChassisCodeRegex.Match(rawTok);
                if (mc.Success)
                {
                    chassisOut.Add(NormalizeChassisToken(mc));
                    continue;
                }
                var mf = AblChassisFamilyRegex.Match(rawTok);
                if (mf.Success)
                {
                    familyPrefixesOut.Add(mf.Groups[1].Value.ToUpperInvariant());
                    continue;
                }
                if (AblEngineCodeRegex.IsMatch(rawTok))
                {
                    enginesOut.Add(rawTok);
                }
            }
        }

        private static bool IsAblModuleModelMismatch(
            string ablName,
            HashSet<string> reqChassis,
            HashSet<string> reqFamilies,
            HashSet<string> reqEngines,
            HashSet<string> dtcTokens)
        {
            if (reqChassis.Count == 0 && reqFamilies.Count == 0 && reqEngines.Count == 0)
                return false;

            var ablChassis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ablFamilies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var ablEngines = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            ExtractModelTokens(ablName, dtcTokens, ablChassis, ablFamilies, ablEngines);

            if ((reqChassis.Count > 0 || reqFamilies.Count > 0) && (ablChassis.Count > 0 || ablFamilies.Count > 0))
            {
                bool chassisMatch = false;
                foreach (var ac in ablChassis)
                {
                    if (reqChassis.Contains(ac)) { chassisMatch = true; break; }
                    foreach (var rf in reqFamilies)
                    {
                        if (ac.StartsWith(rf, StringComparison.OrdinalIgnoreCase)) { chassisMatch = true; break; }
                    }
                    if (chassisMatch) break;
                }
                if (!chassisMatch)
                {
                    foreach (var af in ablFamilies)
                    {
                        if (reqFamilies.Contains(af)) { chassisMatch = true; break; }
                        foreach (var rc in reqChassis)
                        {
                            if (rc.StartsWith(af, StringComparison.OrdinalIgnoreCase)) { chassisMatch = true; break; }
                        }
                        if (chassisMatch) break;
                    }
                }
                if (!chassisMatch)
                    return true;
            }

            if (reqEngines.Count > 0 && ablEngines.Count > 0)
            {
                bool engineMatch = false;
                foreach (var ae in ablEngines)
                {
                    foreach (var re in reqEngines)
                    {
                        if (ae.Equals(re, StringComparison.OrdinalIgnoreCase) ||
                            ae.StartsWith(re, StringComparison.OrdinalIgnoreCase) ||
                            re.StartsWith(ae, StringComparison.OrdinalIgnoreCase))
                        {
                            engineMatch = true;
                            break;
                        }
                    }
                    if (engineMatch) break;
                }
                if (!engineMatch)
                    return true;
            }

            return false;
        }

        public Dictionary<string, object> SearchAblModules(string query = "", int limit = 50, string modelFilter = "")
        {
            if (!Directory.Exists(_testModuleDir))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Testmodule dir not found: {_testModuleDir}" };

            string cleanQuery = (query ?? "").Trim();
            string cleanModelFilter = (modelFilter ?? "").Trim();
            var all = GetCachedAblModules();
            int cap = Math.Max(1, Math.Min(limit, 200));

            List<string> allMatched;
            List<string> matchedVariants = null;
            HashSet<string> dtcTokens = null;
            if (string.IsNullOrWhiteSpace(cleanQuery))
            {
                allMatched = all;
            }
            else if (TryBuildDtcAblVariants(cleanQuery, out var variants, out string exactNorm))
            {
                matchedVariants = variants;
                dtcTokens = new HashSet<string>(variants, StringComparer.OrdinalIgnoreCase);
                string exactPat = $@"(?<![A-Za-z0-9])(?:0x)?{Regex.Escape(exactNorm)}(?![A-Za-z0-9])";
                string anyPat = $@"(?<![A-Za-z0-9])(?:0x)?(?:{string.Join("|", variants.Select(Regex.Escape))})(?![A-Za-z0-9])";
                var exactRx = new Regex(exactPat, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                var anyRx = new Regex(anyPat, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

                var exactHits = new List<string>();
                var variantHits = new List<string>();
                foreach (var n in all)
                {
                    if (!anyRx.IsMatch(n)) continue;
                    if (exactRx.IsMatch(n)) exactHits.Add(n);
                    else variantHits.Add(n);
                }
                exactHits.AddRange(variantHits);
                allMatched = exactHits;
            }
            else
            {
                allMatched = all
                    .Where(n => n.IndexOf(cleanQuery, StringComparison.OrdinalIgnoreCase) >= 0)
                    .ToList();
            }

            if (!string.IsNullOrWhiteSpace(cleanModelFilter))
            {
                var reqChassis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var reqFamilies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var reqEngines = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                ExtractModelTokens(cleanModelFilter, null, reqChassis, reqFamilies, reqEngines);
                if (reqChassis.Count > 0 || reqFamilies.Count > 0 || reqEngines.Count > 0)
                {
                    allMatched = allMatched
                        .Where(n => !IsAblModuleModelMismatch(n, reqChassis, reqFamilies, reqEngines, dtcTokens))
                        .ToList();
                }
            }

            var matches = allMatched.Take(cap).ToList();

            var res = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["total_testmodules"] = all.Count,
                ["matched_count"] = allMatched.Count,
                ["total_matched"] = allMatched.Count,
                ["truncated"] = allMatched.Count > matches.Count,
                ["query"] = cleanQuery,
                ["matches"] = matches
            };
            if (!string.IsNullOrWhiteSpace(cleanModelFilter))
                res["model_filter"] = cleanModelFilter;
            if (matchedVariants != null)
            {
                res["matched_variants"] = matchedVariants;
                res["variants_searched"] = true;
            }
            return res;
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
                int fileCount = 0;
                if (Directory.Exists(_ecuDir))
                {
                    try
                    {
                        _sgbdCacheStampUtc = Directory.GetLastWriteTimeUtc(_ecuDir);
                        foreach (var f in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly))
                        {
                            fileCount++;
                            set.Add(Path.GetFileNameWithoutExtension(f));
                        }
                        foreach (var f in Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly))
                        {
                            fileCount++;
                            set.Add(Path.GetFileNameWithoutExtension(f));
                        }
                    }
                    catch { }
                }
                _sgbdCacheCount = fileCount;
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
                // Jobs that write or flash rarely start with one of the prefixes above (C_FG_SCHREIBEN, SFA_WRITE_TOKEN, FLASH_...).
                // Result names (STAT_, JOB_) and other identifiers are left out.
                else if (trimmed.Length <= 64 && WritingJobNameRegex.IsMatch(trimmed))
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

                    var taActionSet = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string fileName in new[] { "TestAutomation.exe", "TestAutomationCore.dll", "TestAutomation.Core.dll" })
                    {
                        string candidatePath = string.Equals(fileName, "TestAutomation.exe", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(taExe)
                            ? taExe
                            : Path.Combine(istaReleaseDir, fileName);
                        if (!File.Exists(candidatePath)) continue;
                        try
                        {
                            var taAsm = Assembly.ReflectionOnlyLoadFrom(candidatePath);
                            IEnumerable<Type> loadedTypes;
                            try { loadedTypes = taAsm.GetTypes(); }
                            catch (ReflectionTypeLoadException rtle) { loadedTypes = (rtle.Types ?? new Type[0]).Where(t => t != null); }
                            foreach (var t in loadedTypes.Where(x => x != null && x.Name.EndsWith("Action", StringComparison.Ordinal) && !x.IsAbstract))
                            {
                                taActionSet.Add(t.Name);
                            }
                        }
                        catch (Exception ex)
                        {
                            errors.Add($"{fileName}: {ex.Message}");
                        }
                    }
                    taActions.AddRange(taActionSet);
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
    }
}

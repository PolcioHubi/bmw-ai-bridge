using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Xml;
using System.Xml.Linq;

namespace BmwIstaBridge
{
    public sealed partial class IstaOperationBridge
    {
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

        /// <summary>
        /// Scans a TestAutomation result directory (and recent protocol files) for XML/HTML/JSON/LOG reports
        /// and extracts a structured summary of files, ECUs, DTCs, test plan items, measure plan items, and status.
        /// </summary>
        internal struct FileSnapshotEntry
        {
            public long LastWriteUtcTicks;
            public long Length;
        }

        internal sealed class DirectorySnapshotResult
        {
            public readonly Dictionary<string, FileSnapshotEntry> Entries = new Dictionary<string, FileSnapshotEntry>(StringComparer.OrdinalIgnoreCase);
            public bool Complete = true;
            public bool DepthTruncated;
            public bool MaxFilesReached;
            public int ErrorCount;
            public readonly List<string> Errors = new List<string>();
            public readonly List<string> Omissions = new List<string>();
            public bool DirExisted;
        }

        internal enum StatusScope
        {
            Run = 0,
            Module = 1,
            Step = 2,
            Ecu = 3
        }

        internal enum ConsoleLogScanState
        {
            Clean = 0,
            ErrorDetected = 1,
            Incomplete = 2
        }

        internal struct ConsoleLogScanResult
        {
            public ConsoleLogScanState State;
            public string Error;
            public string Tail;

            public string StatusString =>
                State == ConsoleLogScanState.Clean ? "clean"
                : (State == ConsoleLogScanState.ErrorDetected ? "error_detected" : "incomplete");
        }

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
            public bool HasRunPositiveCompletion;
            public bool HasModulePositiveCompletion;
            public bool HasStepPositiveCompletion;
            public bool HasEcuPositiveCompletion;
            public bool HasPositiveCompletion => HasRunPositiveCompletion;
            public bool EcusTruncated;
            public bool DtcsTruncated;
            public bool TestPlanTruncated;
            public bool MeasurePlanTruncated;
            public bool DepthTruncated;
            public bool JsonDepthTruncated;
            public bool TextScanTruncated;

            public int TotalItems => Ecus.Count + Dtcs.Count + TestPlanItems.Count + MeasurePlanItems.Count;

            public void AddEcu(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenEcus, Ecus, 300, ref EcusTruncated);
            public void AddDtc(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenDtcs, Dtcs, 500, ref DtcsTruncated);
            public void AddTestPlanItem(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenTestItems, TestPlanItems, 300, ref TestPlanTruncated);
            public void AddMeasurePlanItem(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenMeasureItems, MeasurePlanItems, 300, ref MeasurePlanTruncated);

            private readonly Dictionary<Dictionary<string, object>, string> keys = new Dictionary<Dictionary<string, object>, string>();

            public void Merge(ReportAccumulator file)
            {
                foreach (var row in file.Ecus) AddEcu(file.keys[row], row);
                foreach (var row in file.Dtcs) AddDtc(file.keys[row], row);
                foreach (var row in file.TestPlanItems) AddTestPlanItem(file.keys[row], row);
                foreach (var row in file.MeasurePlanItems) AddMeasurePlanItem(file.keys[row], row);
                HasErrors |= file.HasErrors;
                HasCancelled |= file.HasCancelled;
                HasIncomplete |= file.HasIncomplete;
                HasRunPositiveCompletion |= file.HasRunPositiveCompletion;
                HasModulePositiveCompletion |= file.HasModulePositiveCompletion;
                HasStepPositiveCompletion |= file.HasStepPositiveCompletion;
                HasEcuPositiveCompletion |= file.HasEcuPositiveCompletion;
                EcusTruncated |= file.EcusTruncated;
                DtcsTruncated |= file.DtcsTruncated;
                TestPlanTruncated |= file.TestPlanTruncated;
                MeasurePlanTruncated |= file.MeasurePlanTruncated;
            }

            private void TryAdd(
                string key,
                Dictionary<string, object> item,
                HashSet<string> seen,
                List<Dictionary<string, object>> list,
                int cap,
                ref bool truncated)
            {
                if (!seen.Add(key)) return;
                if (list.Count < cap)
                {
                    list.Add(item);
                    keys[item] = key;
                }
                else truncated = true;
            }

            public static bool IsFailureStatus(string raw)
            {
                string s = (raw ?? "").Trim().ToLowerInvariant();
                return s == "failed" || s == "error" || s == "aborted" || s == "crashed"
                    || s == "timeout" || s == "timed_out" || s == "timed out"
                    || s == "faulted" || s == "unsuccessful";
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
                    || s == "pending" || s == "executing" || s == "started" || s == "queued";
            }

            public static bool IsSuccessStatus(string raw)
            {
                string s = (raw ?? "").Trim().ToLowerInvariant();
                return s == "completed" || s == "complete" || s == "ok" || s == "okay"
                    || s == "passed" || s == "pass" || s == "success" || s == "succeeded"
                    || s == "finished" || s == "done" || s == "completed_with_faults";
            }

            public void RecordStatusString(string raw, StatusScope scope = StatusScope.Run)
            {
                // Error/cancelled/incomplete signals propagate from ALL nesting levels (run, module, step, ECU).
                if (IsFailureStatus(raw)) HasErrors = true;
                else if (IsCancelledStatus(raw)) HasCancelled = true;
                else if (IsIncompleteStatus(raw)) HasIncomplete = true;
                else if (IsSuccessStatus(raw)) RecordPositiveScope(scope);
            }

            private void RecordPositiveScope(StatusScope scope)
            {
                switch (scope)
                {
                    case StatusScope.Run:
                        HasRunPositiveCompletion = true;
                        break;
                    case StatusScope.Module:
                        HasModulePositiveCompletion = true;
                        break;
                    case StatusScope.Step:
                        HasStepPositiveCompletion = true;
                        break;
                    case StatusScope.Ecu:
                        HasEcuPositiveCompletion = true;
                        break;
                }
            }

            public static bool IsFalseFlag(object val)
            {
                if (val is bool b) return !b;
                if (val is int i) return i == 0;
                if (val is long l) return l == 0L;
                if (val is string s)
                {
                    string t = s.Trim();
                    return t.Equals("false", StringComparison.OrdinalIgnoreCase) || t == "0";
                }
                return false;
            }

            public static bool IsTrueFlag(object val)
            {
                if (val is bool b) return b;
                if (val is int i) return i == 1;
                if (val is long l) return l == 1L;
                if (val is string s)
                {
                    string t = s.Trim();
                    return t.Equals("true", StringComparison.OrdinalIgnoreCase) || t == "1";
                }
                return false;
            }

            public void RecordSuccessFlag(object val, StatusScope scope = StatusScope.Run)
            {
                if (IsFalseFlag(val)) HasErrors = true;
                else if (IsTrueFlag(val)) RecordPositiveScope(scope);
            }
        }

        private static bool IsParseableReportExtension(string ext)
        {
            string e = (ext ?? "").ToLowerInvariant();
            return e == ".xml" || e == ".json" || e == ".html" || e == ".htm" || e == ".log" || e == ".txt";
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
            return ParseTestAutomationResult(resultDir, minModifiedUtc, preRunSnapshot: null, requirePositiveCompletion: false);
        }

        internal Dictionary<string, object> ParseTestAutomationResult(
            string resultDir,
            DateTime? minModifiedUtc,
            Dictionary<string, FileSnapshotEntry> preRunSnapshot,
            bool requirePositiveCompletion,
            bool preRunSnapshotComplete = true,
            List<string> preRunSnapshotErrors = null,
            List<string> preRunSnapshotOmissions = null,
            bool dedicatedRunDir = false)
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
            if (explicitDir && !IsPathUnderAllowedReadResultRoots(targetDir))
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
            int skippedSourceFiles = 0;
            var skippedSourceReasons = new List<string>();
            var skippedOversizedFiles = new List<string>();
            var candidatePaths = new List<string>();
            var postWalkErrors = new List<string>();
            var postSnapshotOmissions = new List<string>();
            int postWalkErrorCount = 0;
            bool postSnapshotComplete = true;
            var correlatedReportFiles = new List<string>();
            string finalReportFile = null;

            if (targetExists)
            {
                bool walkDepthTruncated = false;
                bool walkMaxFilesTruncated = false;
                // When preRunSnapshot is supplied, do NOT filter by minModifiedUtc inside walk so newly created files
                // on coarse FS clocks are never dropped before snapshot comparison (minModifiedUtc is applied only when snapshot incomplete).
                IEnumerable<string> walked = SafeWalkFilesWithDepthFlag(
                    targetDir,
                    "*.*",
                    true,
                    out walkDepthTruncated,
                    out walkMaxFilesTruncated,
                    out postWalkErrorCount,
                    postWalkErrors,
                    minModifiedUtc: preRunSnapshot == null ? minModifiedUtc : null);
                if (walkDepthTruncated)
                {
                    acc.DepthTruncated = true;
                    skippedSourceFiles++;
                    skippedSourceReasons.Add("directory_depth_cap");
                    postSnapshotOmissions.Add("post_directory_depth_cap");
                }
                if (walkMaxFilesTruncated)
                {
                    filesTruncated = true;
                    skippedSourceFiles++;
                    skippedSourceReasons.Add("walk_max_files_cap");
                    postSnapshotOmissions.Add("post_walk_max_files_cap");
                }
                // Filter out TestAutomation input config JSONs AND unchanged pre-launch files BEFORE applying the 100-file cap (#114, C10),
                // and prioritize parseable report extensions over auxiliary/binary files so 100 helper files never evict a real report (#624).
                var filtered = walked
                    .Where(p =>
                    {
                        try
                        {
                            string fullP = Path.GetFullPath(p);
                            var fi = new FileInfo(fullP);
                            if (!fi.Exists) return false;
                            if (preRunSnapshot != null)
                            {
                                if (preRunSnapshot.TryGetValue(fullP, out var prev))
                                {
                                    if (fi.LastWriteTimeUtc.Ticks == prev.LastWriteUtcTicks && fi.Length == prev.Length)
                                        return false;
                                }
                                else if (minModifiedUtc.HasValue && fi.LastWriteTimeUtc < minModifiedUtc.Value)
                                {
                                    return false;
                                }
                            }
                            return !IsConfigJsonFile(fullP, fi);
                        }
                        catch (Exception ex)
                        {
                            postWalkErrorCount++;
                            if (postWalkErrors.Count < 50)
                                postWalkErrors.Add($"post_stat({p}): {ex.GetType().Name}: {ex.Message}");
                            return false;
                        }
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
                    int skippedParseableByCap = filtered.Skip(100).Count(p =>
                    {
                        try { return IsParseableReportExtension(Path.GetExtension(p)); }
                        catch { return true; }
                    });
                    if (skippedParseableByCap > 0)
                    {
                        skippedSourceFiles += skippedParseableByCap;
                        skippedSourceReasons.Add($"file_cap_100({skippedParseableByCap})");
                    }
                    candidatePaths.AddRange(filtered.Take(100));
                }
                else
                {
                    candidatePaths.AddRange(filtered);
                }
                if (postWalkErrorCount > 0)
                {
                    skippedSourceFiles += postWalkErrorCount;
                    skippedSourceReasons.Add($"post_snapshot_read_errors({postWalkErrorCount})");
                    postSnapshotOmissions.Add($"post_snapshot_read_errors({postWalkErrorCount})");
                }
                postSnapshotComplete = !walkDepthTruncated && !walkMaxFilesTruncated && postWalkErrorCount == 0;
            }

            // Only fall back to global ISTA protocols directory and standalone <ista_home>\Print when caller omitted resultDir
            if (!explicitDir && candidatePaths.Count == 0)
            {
                var fallbackDirs = new List<string>
                {
                    Path.Combine(GetIspiDataDir(), "BMW", "ISPI", "data", "protocols", "ISTA")
                };
                if (!string.IsNullOrWhiteSpace(_istaHome))
                {
                    string standalonePrintDir = Path.Combine(_istaHome, "Print");
                    if (!string.Equals(standalonePrintDir, fallbackDirs[0], StringComparison.OrdinalIgnoreCase))
                        fallbackDirs.Add(standalonePrintDir);
                }
                var fallbackFiles = new List<string>();
                var seenFallback = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var dir in fallbackDirs)
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (var p in SafeWalkFiles(dir, "*.*", true))
                    {
                        if (seenFallback.Add(p))
                            fallbackFiles.Add(p);
                    }
                }
                candidatePaths.AddRange(fallbackFiles
                    .OrderByDescending(p => { try { return File.GetLastWriteTimeUtc(p); } catch { return DateTime.MinValue; } })
                    .Take(5));
            }

            foreach (var filePath in candidatePaths)
            {
                FileInfo fi;
                try { fi = new FileInfo(filePath); }
                catch (Exception ex)
                {
                    postWalkErrorCount++;
                    postSnapshotComplete = false;
                    skippedSourceFiles++;
                    if (postWalkErrors.Count < 50)
                        postWalkErrors.Add($"candidate_stat({filePath}): {ex.GetType().Name}: {ex.Message}");
                    if (!skippedSourceReasons.Contains("candidate_stat_error"))
                        skippedSourceReasons.Add("candidate_stat_error");
                    if (!postSnapshotOmissions.Contains("post_candidate_stat_error"))
                        postSnapshotOmissions.Add("post_candidate_stat_error");
                    continue;
                }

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
                bool isParseableReportExt = IsParseableReportExtension(ext);
                if (!isParseableReportExt) continue;
                if (fi.Length > 15 * 1024 * 1024)
                {
                    filesTruncated = true;
                    skippedOversizedFiles.Add(fi.FullName);
                    skippedSourceFiles++;
                    skippedSourceReasons.Add($"oversized_file({fi.Name})");
                    continue;
                }

                var candidate = new ReportAccumulator();
                try
                {
                    bool parsedThisFile = false;
                    if (ext == ".xml")
                    {
                        parsedThisFile = ParseXmlReport(filePath, candidate);
                    }
                    else if (ext == ".json")
                    {
                        parsedThisFile = ParseJsonReport(filePath, candidate);
                    }
                    else if (ext == ".html" || ext == ".htm" || ext == ".log" || ext == ".txt")
                    {
                        parsedThisFile = ParseTextOrHtmlReport(filePath, candidate);
                    }
                    // Incomplete input still blocks confirmation, even when it could not be classified.
                    acc.DepthTruncated |= candidate.DepthTruncated;
                    acc.JsonDepthTruncated |= candidate.JsonDepthTruncated;
                    acc.TextScanTruncated |= candidate.TextScanTruncated;
                    if (parsedThisFile)
                    {
                        parsedReportCount++;
                        correlatedReportFiles.Add(fi.FullName);
                        acc.Merge(candidate);
                        if (candidate.HasRunPositiveCompletion && finalReportFile == null)
                            finalReportFile = fi.FullName;
                    }
                }
                catch (Exception ex)
                {
                    parseErrors.Add($"{fi.Name}: {ex.Message}");
                }
            }

            if (acc.JsonDepthTruncated)
            {
                skippedSourceFiles++;
                skippedSourceReasons.Add("json_depth_cap");
            }
            if (acc.TextScanTruncated)
            {
                skippedSourceFiles++;
                skippedSourceReasons.Add("text_scan_char_cap");
            }

            var allSnapshotErrors = new List<string>();
            if (preRunSnapshotErrors != null)
            {
                foreach (var e in preRunSnapshotErrors)
                    if (allSnapshotErrors.Count < 50) allSnapshotErrors.Add(e);
            }
            foreach (var e in postWalkErrors)
                if (allSnapshotErrors.Count < 50) allSnapshotErrors.Add(e);

            var allSnapshotOmissions = new List<string>();
            if (preRunSnapshotOmissions != null)
                allSnapshotOmissions.AddRange(preRunSnapshotOmissions);
            allSnapshotOmissions.AddRange(postSnapshotOmissions);

            bool snapshotUncertain = !preRunSnapshotComplete || !postSnapshotComplete;
            bool reportCorrelated = !string.IsNullOrEmpty(finalReportFile) && correlatedReportFiles.Count > 0;
            bool isPartial = skippedSourceFiles > 0;
            bool displayListTruncated = acc.EcusTruncated || acc.DtcsTruncated || acc.TestPlanTruncated || acc.MeasurePlanTruncated;
            bool positiveCompletion = acc.HasRunPositiveCompletion && !acc.HasErrors && !acc.HasCancelled && !acc.HasIncomplete && parseErrors.Count == 0 && !isPartial && !snapshotUncertain && reportCorrelated;

            string status;
            if (!Directory.Exists(targetDir) && scannedFiles.Count == 0)
                status = "not_found";
            else if (scannedFiles.Count == 0 && !isPartial)
                status = "empty";
            else if (acc.HasErrors)
                status = "error";
            else if (parseErrors.Count > 0)
                status = "parse_error";
            else if (acc.HasCancelled)
                status = "cancelled";
            else if (acc.HasIncomplete)
                status = "incomplete";
            else if (isPartial)
                status = "partial";
            else if (acc.Dtcs.Count > 0)
                status = "completed_with_faults";
            else if (parsedReportCount == 0)
                status = "unparsed_files_only";
            else
                status = "ok";

            // Any parse error, missing default directory, uninspected source file (C12), incomplete pre/post snapshot (#20),
            // or missing run-level final completion (P1-21) must keep execution_confirmed=false.
            bool parseOk = parseErrors.Count == 0 && status != "parse_error" && status != "not_found" && !isPartial && !snapshotUncertain;
            bool executionConfirmed = parseOk && !isPartial && !snapshotUncertain && reportCorrelated && (status == "ok" || status == "completed_with_faults") && positiveCompletion;
            bool anyTruncated = filesTruncated || displayListTruncated || acc.DepthTruncated || isPartial || snapshotUncertain;
            var outDict = new Dictionary<string, object>
            {
                ["ok"] = parseOk,
                ["result_dir"] = targetDir,
                ["exists"] = Directory.Exists(targetDir),
                ["status"] = status,
                ["partial"] = isPartial || snapshotUncertain,
                ["skipped_source_files"] = skippedSourceFiles,
                ["display_list_truncated"] = displayListTruncated,
                ["positive_completion"] = positiveCompletion,
                ["run_positive_completion"] = positiveCompletion,
                ["module_positive_completion"] = acc.HasModulePositiveCompletion,
                ["step_positive_completion"] = acc.HasStepPositiveCompletion,
                ["ecu_positive_completion"] = acc.HasEcuPositiveCompletion,
                ["execution_confirmed"] = executionConfirmed,
                ["pre_snapshot_complete"] = preRunSnapshotComplete,
                ["post_snapshot_complete"] = postSnapshotComplete,
                ["dedicated_run_dir"] = dedicatedRunDir,
                ["snapshot_errors"] = allSnapshotErrors,
                ["snapshot_omissions"] = allSnapshotOmissions,
                ["final_report_file"] = finalReportFile,
                ["correlated_report_files"] = correlatedReportFiles,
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
            if (skippedSourceReasons.Count > 0)
                outDict["skipped_source_reasons"] = skippedSourceReasons;
            if (parseErrors.Count > 0)
                outDict["parse_errors"] = parseErrors;
            if (!parseOk)
            {
                if (parseErrors.Count > 0)
                    outDict["error"] = $"TestAutomation result encountered {parseErrors.Count} parse error(s) (status='{status}').";
                else if (snapshotUncertain)
                    outDict["error"] = $"TestAutomation result directory snapshot was incomplete (pre_complete={preRunSnapshotComplete}, post_complete={postSnapshotComplete}; omissions={string.Join(", ", allSnapshotOmissions)}); report correlation cannot be confirmed.";
                else if (isPartial)
                    outDict["error"] = $"TestAutomation result is partial: {skippedSourceFiles} source file(s)/region(s) were skipped ({string.Join(", ", skippedSourceReasons)}); execution cannot be confirmed.";
                else
                    outDict["error"] = $"TestAutomation result status is '{status}'.";
            }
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

            foreach (var el in doc.Descendants())
            {
                string local = el.Name.LocalName;
                string lower = local.ToLowerInvariant();
                if (el.HasAttributes && !IsInsideDtcXmlElement(el) &&
                    lower != "dtc" && lower != "fault" && lower != "faultentry" && lower != "fehler")
                {
                    StatusScope scope = ClassifyXmlStatusScope(el);
                    if (el == doc.Root || scope != StatusScope.Run)
                    {
                        foreach (var attr in el.Attributes())
                        {
                            string an = attr.Name.LocalName.ToLowerInvariant();
                            if (an == "status" || an == "result" || an == "state")
                                acc.RecordStatusString(attr.Value, scope);
                            else if (an == "success" || an == "ok")
                                acc.RecordSuccessFlag(attr.Value, scope);
                        }
                    }
                }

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
                    StatusScope itemScope = (lower == "testmodule" || lower == "abl" || lower == "diagnosisobject")
                        ? StatusScope.Module
                        : StatusScope.Step;
                    if (!string.IsNullOrEmpty(stepStatus))
                        acc.RecordStatusString(stepStatus, itemScope);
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
                        acc.RecordStatusString(state, StatusScope.Step);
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
                    if (IsInsideDtcXmlElement(el))
                        continue;
                    StatusScope elScope = ClassifyXmlStatusScope(el);
                    // Check BOTH element text AND attributes like <Status code="failed"/> (#610, C11)
                    foreach (var a in el.Attributes())
                    {
                        string an = a.Name.LocalName.ToLowerInvariant();
                        if (an == "code" || an == "value" || an == "status" || an == "result" || an == "state")
                            acc.RecordStatusString(a.Value, elScope);
                        else if (an == "success" || an == "ok")
                            acc.RecordSuccessFlag(a.Value, elScope);
                    }
                    if (!el.HasElements)
                    {
                        if (lower == "status" || lower == "result" || lower == "state")
                        {
                            acc.RecordStatusString(el.Value, elScope);
                        }
                        else if (lower == "success" || lower == "ok")
                        {
                            acc.RecordSuccessFlag(el.Value, elScope);
                        }
                    }
                }
                else if (lower == "error" || lower == "errors" || lower == "exception" || lower == "exceptions" || lower == "servicefailure" || lower == "servicefailures")
                {
                    if (IsInsideDtcXmlElement(el))
                        continue;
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

        private static bool IsInsideDtcXmlElement(XElement el)
        {
            for (var anc = el.Parent; anc != null; anc = anc.Parent)
            {
                string ancL = anc.Name.LocalName.ToLowerInvariant();
                if (ancL == "dtc" || ancL == "fault" || ancL == "faultentry" || ancL == "fehler")
                    return true;
            }
            return false;
        }

        private static StatusScope ClassifyXmlStatusScope(XElement el)
        {
            for (var anc = el; anc != null; anc = anc.Parent)
            {
                string ancL = anc.Name.LocalName.ToLowerInvariant();
                if (ancL == "ecu" || ancL == "controlunit" || ancL == "busecu" || ancL == "ecuvariant" || ancL == "ecus")
                    return StatusScope.Ecu;
                if (ancL == "testmodule" || ancL == "module" || ancL == "abl" || ancL == "diagnosisobject" || ancL == "modules")
                    return StatusScope.Module;
                if (ancL == "testplanitem" || ancL == "testplan" || ancL == "teststep" || ancL == "step" || ancL == "steps"
                    || ancL == "measureplanitem" || ancL == "measureplan" || ancL == "measure"
                    || ancL == "actionplanitem" || ancL == "programmingaction" || ancL == "action" || ancL == "actions")
                    return StatusScope.Step;
            }
            return StatusScope.Run;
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
            string sourcePath = "",
            StatusScope scope = StatusScope.Run)
        {
            if (node == null) return;
            if (depth > 12)
            {
                acc.DepthTruncated = true;
                acc.JsonDepthTruncated = true;
                return;
            }
            if (TryAsJsonSequence(node, out var arr))
            {
                foreach (var item in arr)
                {
                    WalkJsonReportNode(item, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath, scope);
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
                    acc.RecordSuccessFlag(kv.Value, scope);
                }
                else if ((k == "status" || k == "result" || k == "state") && kv.Value is string stStr)
                {
                    acc.RecordStatusString(stStr, scope);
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
                            WalkJsonReportNode(d, ser, acc, depth + 1, ecuIdent, ecuAddr, sourceFileName, sourcePath, StatusScope.Ecu);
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
                            WalkJsonReportNode(ed, ser, acc, depth + 1, string.IsNullOrEmpty(ecuIdent) ? resolvedAddr : ecuIdent, resolvedAddr, sourceFileName, sourcePath, StatusScope.Ecu);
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
                            WalkJsonReportNode(d, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath, StatusScope.Step);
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
                            WalkJsonReportNode(d, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath, StatusScope.Step);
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
                    StatusScope childScope = scope;
                    if (scope == StatusScope.Run)
                    {
                        if (k == "ecu" || k == "controlunit" || k == "control_unit")
                            childScope = StatusScope.Ecu;
                        else if (k == "module" || k == "modules" || k == "testmodule" || k == "test_module" || k == "test_modules" || k == "abl" || k == "abls")
                            childScope = StatusScope.Module;
                        else if (k == "step" || k == "steps" || k == "teststep" || k == "test_step" || k == "test_steps"
                            || k == "action" || k == "actions" || k == "substeps" || k == "items")
                            childScope = StatusScope.Step;
                    }
                    WalkJsonReportNode(kv.Value, ser, acc, depth + 1, parentEcu, parentEcuAddr, sourceFileName, sourcePath, childScope);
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

        private static readonly Regex StructuredStatusKeyValueRegex = new Regex(
            @"(?:^|[\s|,;(\[])(?:status|result|state)\s*[:=]\s*[""']?(?<val>in[_\s]progress|timed[_\s]out|completed_with_faults|[A-Za-z_]+)[""']?(?=$|[\s|,;)\].])",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex HtmlTableStatusRowRegex = new Regex(
            @"^(?:status|result|state)\s+(?<val>in[_\s]progress|timed[_\s]out|completed_with_faults|[A-Za-z_]+)$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex StructuredBoolStatusRegex = new Regex(
            @"(?:^|[\s|,;(\[])(?:success|ok)\s*[:=]\s*[""']?(?<val>true|false|1|0)[""']?(?=$|[\s|,;)\].])",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex HtmlTableBoolRowRegex = new Regex(
            @"^(?:success|ok)\s+(?<val>true|false|1|0)$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        // Matches individual DTC/Fault entry rows (NOT section headers like FaultMemory / Fehlerspeicher)
        // so free-text DTC descriptions ("sensor timeout", "failed circuit", "status: failed") never false-trigger execution status.
        private static readonly Regex DtcEntrySegmentRegex = new Regex(
            @"^(?:DTC|Fault(?!Memory\b)|FaultEntry|Fehler(?:code|ort)?(?!speicher\b))\s*(?:[:=#-]|\s+(?:0x)?[0-9A-Fa-f]{4,6}\b)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex EcuScopeSegmentRegex = new Regex(
            @"^(?:ECU|ControlUnit|BusEcu|EcuVariant)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex ModuleScopeSegmentRegex = new Regex(
            @"^(?:TestModule|Module|ABL)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex StepScopeSegmentRegex = new Regex(
            @"^(?:Step|TestStep|TestPlan(?:Item)?|MeasurePlan(?:Item)?|Action)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static void ProcessReportSegment(
            string seg,
            string fileName,
            string sourcePathKey,
            bool isHtml,
            ReportAccumulator acc)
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
                acc.HasErrors = true;
            }

            bool isDtcEntrySegment = false;
            try { isDtcEntrySegment = DtcEntrySegmentRegex.IsMatch(trimmed); }
            catch (RegexMatchTimeoutException) { }

            if (!isDtcEntrySegment)
            {
                StatusScope segScope = StatusScope.Run;
                try
                {
                    if (EcuScopeSegmentRegex.IsMatch(trimmed)) segScope = StatusScope.Ecu;
                    else if (ModuleScopeSegmentRegex.IsMatch(trimmed)) segScope = StatusScope.Module;
                    else if (StepScopeSegmentRegex.IsMatch(trimmed)) segScope = StatusScope.Step;
                }
                catch (RegexMatchTimeoutException) { }

                try
                {
                    foreach (Match sm in StructuredStatusKeyValueRegex.Matches(trimmed))
                    {
                        acc.RecordStatusString(sm.Groups["val"].Value, segScope);
                    }
                    foreach (Match bm in StructuredBoolStatusRegex.Matches(trimmed))
                    {
                        acc.RecordSuccessFlag(bm.Groups["val"].Value, segScope);
                    }
                    if (isHtml)
                    {
                        Match hm = HtmlTableStatusRowRegex.Match(trimmed);
                        if (hm.Success)
                            acc.RecordStatusString(hm.Groups["val"].Value, segScope);
                        Match hbm = HtmlTableBoolRowRegex.Match(trimmed);
                        if (hbm.Success)
                            acc.RecordSuccessFlag(hbm.Groups["val"].Value, segScope);
                    }
                }
                catch (RegexMatchTimeoutException) { }
            }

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
                            acc.AddDtc(key, new Dictionary<string, object>
                            {
                                ["code"] = hex,
                                ["text"] = trimmed.Length > 200 ? trimmed.Substring(0, 200) : trimmed,
                                ["source"] = fileName,
                                ["source_path"] = sourcePathKey
                            });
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

        private static ConsoleLogScanResult ScanConsoleLogFile(string path, int tailLines = 50, int maxTailBytes = 128 * 1024)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return new ConsoleLogScanResult
                {
                    State = ConsoleLogScanState.Incomplete,
                    Error = "Required console log path is empty.",
                    Tail = ""
                };
            }
            if (!File.Exists(path))
            {
                return new ConsoleLogScanResult
                {
                    State = ConsoleLogScanState.Incomplete,
                    Error = $"Required console log file not found: {path}",
                    Tail = ""
                };
            }

            var ring = new Queue<string>(Math.Max(1, tailLines) + 1);
            int ringBytes = 0;
            bool errorDetected = false;
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                using (var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                {
                    string line;
                    while ((line = sr.ReadLine()) != null)
                    {
                        if (!errorDetected && (LineIndicatesConsoleError(line, false) || LineIndicatesConsoleError(line, true)))
                            errorDetected = true;
                        ring.Enqueue(line);
                        ringBytes += (line.Length * 2) + 2;
                        while (ring.Count > tailLines || (ring.Count > 1 && ringBytes > maxTailBytes))
                        {
                            string dropped = ring.Dequeue();
                            ringBytes -= (dropped.Length * 2) + 2;
                        }
                    }
                }
                return new ConsoleLogScanResult
                {
                    State = errorDetected ? ConsoleLogScanState.ErrorDetected : ConsoleLogScanState.Clean,
                    Error = null,
                    Tail = string.Join("\n", ring)
                };
            }
            catch (Exception ex)
            {
                return new ConsoleLogScanResult
                {
                    State = errorDetected ? ConsoleLogScanState.ErrorDetected : ConsoleLogScanState.Incomplete,
                    Error = $"Failed to scan console log '{path}': {ex.GetType().Name}: {ex.Message}",
                    Tail = string.Join("\n", ring)
                };
            }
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

        private static bool ParseTextOrHtmlReport(string path, ReportAccumulator acc)
        {
            bool isHtml = path.EndsWith(".html", StringComparison.OrdinalIgnoreCase) ||
                          path.EndsWith(".htm", StringComparison.OrdinalIgnoreCase);
            string fileName = Path.GetFileName(path);

            // Stream across the full report (capped at 16 MB of scanned chars) — propagate IOException/UnauthorizedAccessException
            // to ParseTestAutomationResult so unreadable reports fail closed with status="parse_error"!
            const int MaxCharsToScan = 16 * 1024 * 1024;
            const int MaxSegmentChars = 65536;
            int scannedChars = 0;
            int dtcsBefore = acc.Dtcs.Count;
            bool errorsBefore = acc.HasErrors;
            bool cancelledBefore = acc.HasCancelled;
            bool incompleteBefore = acc.HasIncomplete;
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
                        ProcessReportSegment(rawLine, fileName, path, false, acc);
                    }
                    if (scannedChars >= MaxCharsToScan && !sr.EndOfStream)
                        acc.TextScanTruncated = true;
                    return sawReportMarker || acc.Dtcs.Count > dtcsBefore || (acc.HasErrors && !errorsBefore) || (acc.HasCancelled && !cancelledBefore) || (acc.HasIncomplete && !incompleteBefore);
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

                Action flushSeg = () =>
                {
                    if (segBuf.Length == 0) return;
                    string decoded = System.Net.WebUtility.HtmlDecode(segBuf.ToString()).Replace('\u00A0', ' ');
                    segBuf.Clear();
                    lastWasSpace = true;
                    if (!sawReportMarker && LooksLikeDiagnosticReportLine(decoded))
                        sawReportMarker = true;
                    ProcessReportSegment(decoded, fileName, path, true, acc);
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
                if (scannedChars >= MaxCharsToScan && !sr.EndOfStream)
                    acc.TextScanTruncated = true;
                flushSeg();
            }
            return sawReportMarker || acc.Dtcs.Count > dtcsBefore || (acc.HasErrors && !errorsBefore) || (acc.HasCancelled && !cancelledBefore) || (acc.HasIncomplete && !incompleteBefore);
        }
    }
}

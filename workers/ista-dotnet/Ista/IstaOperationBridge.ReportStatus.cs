using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace BmwIstaBridge
{
    // What a status in a TestAutomation report means: its vocabulary, the part of the run it belongs to, and the sums per report.
    public sealed partial class IstaOperationBridge
    {
        internal enum StatusScope
        {
            Run = 0,
            Module = 1,
            Step = 2,
            Ecu = 3,
            // Metadata, notes, exports, report generation and every container that is not known to describe the run itself
            Other = 4
        }

        private sealed class ReportAccumulator
        {
            public readonly List<Dictionary<string, object>> Ecus = new List<Dictionary<string, object>>();
            public readonly List<Dictionary<string, object>> Dtcs = new List<Dictionary<string, object>>();
            // Entries of the info memory; they are no faults and must not make a run "completed_with_faults".
            public readonly List<Dictionary<string, object>> InfoEntries = new List<Dictionary<string, object>>();
            public readonly List<Dictionary<string, object>> TestPlanItems = new List<Dictionary<string, object>>();
            public readonly List<Dictionary<string, object>> MeasurePlanItems = new List<Dictionary<string, object>>();
            public readonly HashSet<string> SeenEcus = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenDtcs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenInfoEntries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenTestItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public readonly HashSet<string> SeenMeasureItems = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            public bool HasErrors;
            public bool HasCancelled;
            public bool HasIncomplete;
            public bool HasRunPositiveCompletion;
            public bool HasModulePositiveCompletion;
            public bool HasStepPositiveCompletion;
            public bool HasEcuPositiveCompletion;
            // Scope of the HTML/text section that the next status line belongs to
            public StatusScope SectionScope = StatusScope.Run;
            public readonly List<string> UnrecognizedStepStatuses = new List<string>();
            public bool HasPositiveCompletion => HasRunPositiveCompletion;
            public bool EcusTruncated;
            public bool DtcsTruncated;
            public bool InfoEntriesTruncated;
            // Set by the vehicle report of ISTA only (see IstaOperationBridge.VehicleReport.cs)
            public bool HasVehicleReport;
            public string VehicleReportVin = "";
            public bool AnyEcuAnswered;
            public bool TestPlanTruncated;
            public bool MeasurePlanTruncated;
            public bool DepthTruncated;
            public bool JsonDepthTruncated;
            public bool TextScanTruncated;

            public int TotalItems => Ecus.Count + Dtcs.Count + InfoEntries.Count + TestPlanItems.Count + MeasurePlanItems.Count;

            public void AddEcu(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenEcus, Ecus, 300, ref EcusTruncated);
            public void AddDtc(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenDtcs, Dtcs, 500, ref DtcsTruncated);
            public void AddInfoEntry(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenInfoEntries, InfoEntries, 500, ref InfoEntriesTruncated);
            public void AddTestPlanItem(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenTestItems, TestPlanItems, 300, ref TestPlanTruncated);
            public void AddMeasurePlanItem(string key, Dictionary<string, object> item) => TryAdd(key, item, SeenMeasureItems, MeasurePlanItems, 300, ref MeasurePlanTruncated);

            private readonly Dictionary<Dictionary<string, object>, string> keys = new Dictionary<Dictionary<string, object>, string>();

            public void Merge(ReportAccumulator file)
            {
                foreach (var row in file.Ecus) AddEcu(file.keys[row], row);
                foreach (var row in file.Dtcs) AddDtc(file.keys[row], row);
                foreach (var row in file.InfoEntries) AddInfoEntry(file.keys[row], row);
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
                InfoEntriesTruncated |= file.InfoEntriesTruncated;
                HasVehicleReport |= file.HasVehicleReport;
                TestPlanTruncated |= file.TestPlanTruncated;
                MeasurePlanTruncated |= file.MeasurePlanTruncated;
                foreach (string s in file.UnrecognizedStepStatuses) AddUnrecognizedStepStatus(s);
            }

            private void AddUnrecognizedStepStatus(string raw)
            {
                string s = raw.Trim();
                if (s.Length > 64) s = s.Substring(0, 64);
                if (UnrecognizedStepStatuses.Count < 20 && !UnrecognizedStepStatuses.Contains(s)) UnrecognizedStepStatuses.Add(s);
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
                return s == "failed" || s == "fail" || s == "failure" || s == "nok" || s == "not_ok" || s == "not ok" || s == "rejected"
                    || s == "abort" || s == "exception" || s == "error" || s == "aborted" || s == "crashed"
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

            // A module or step that was planned or left out. That alone neither confirms the run nor speaks against it; whether a
            // requested ABL is among them is decided in ista_live_helpers.py (_ABL_NON_EXECUTION_STATUSES).
            public static bool IsNotExecutedStatus(string raw)
            {
                string s = (raw ?? "").Trim().ToLowerInvariant();
                return s == "skipped" || s == "not_run" || s == "not_executed" || s == "planned" || s == "calculated";
            }

            /// <param name="isStatusField">True for a field that is named "status"; result/state fields may hold measured values.</param>
            public void RecordStatusString(string raw, StatusScope scope = StatusScope.Run, bool isStatusField = false)
            {
                // Error/cancelled/incomplete signals propagate from ALL nesting levels (run, module, step, ECU).
                if (IsFailureStatus(raw)) HasErrors = true;
                else if (IsCancelledStatus(raw)) HasCancelled = true;
                else if (IsIncompleteStatus(raw)) HasIncomplete = true;
                else if (IsSuccessStatus(raw)) RecordPositiveScope(scope);
                else if (isStatusField && !string.IsNullOrWhiteSpace(raw) && !IsNotExecutedStatus(raw)
                         && (scope == StatusScope.Step || scope == StatusScope.Module))
                    AddUnrecognizedStepStatus(raw);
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
                    return t.Equals("false", StringComparison.OrdinalIgnoreCase) || t.Equals("no", StringComparison.OrdinalIgnoreCase) || t == "0";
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
                    return t.Equals("true", StringComparison.OrdinalIgnoreCase) || t.Equals("yes", StringComparison.OrdinalIgnoreCase) || t == "1";
                }
                return false;
            }

            public void RecordSuccessFlag(object val, StatusScope scope = StatusScope.Run)
            {
                if (IsFalseFlag(val)) HasErrors = true;
                else if (IsTrueFlag(val)) RecordPositiveScope(scope);
                else if (val is string s) RecordStatusString(s, scope); // e.g. <Success>failed</Success>
            }
        }

        // Containers whose status is the status of the whole run. Every other unknown container (metadata, info, export, ...)
        // may report trouble but never confirms the run. The same list serves XML, JSON and HTML/text.
        private static readonly HashSet<string> RunStatusContainers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "run", "testrun", "execution", "session", "operation", "istaoperation", "summary", "overall", "overallresult", "finalresult",
            "result", "results", "test", "testresult", "testresults", "testreport", "report", "testautomation", "testautomationresult",
            "vehicletest", "vehicletests", "vehicletestresult", "vehicletestresults"
        };

        private static StatusScope ClassifyContainerName(string name)
        {
            string n = (name ?? "").Replace("_", "").Replace("-", "").ToLowerInvariant();
            switch (n)
            {
                case "ecu": case "ecus": case "controlunit": case "controlunits": case "busecu": case "ecuvariant":
                    return StatusScope.Ecu;
                case "module": case "modules": case "testmodule": case "testmodules": case "abl": case "abls": case "diagnosisobject":
                    return StatusScope.Module;
                case "step": case "steps": case "substeps": case "teststep": case "teststeps": case "items":
                case "testplan": case "testplanitem": case "testplanitems":
                case "measureplan": case "measureplanitem": case "measureplanitems": case "measure":
                case "action": case "actions": case "actionplanitem": case "programmingaction":
                    return StatusScope.Step;
            }
            // TestAutomation runs a list of actions (GenerateReportAction, ZipResultAction, ...); none of them stands for the whole run.
            if (n.EndsWith("action", StringComparison.Ordinal)) return StatusScope.Step;
            return RunStatusContainers.Contains(n) ? StatusScope.Run : StatusScope.Other;
        }

        private static StatusScope ClassifyXmlStatusScope(XElement el)
        {
            bool outsideRun = false;
            for (var anc = el; anc != null; anc = anc.Parent)
            {
                string ancL = anc.Name.LocalName.ToLowerInvariant();
                // The status field itself is no container; a root element describes the run unless it is a known narrower one.
                if (anc == el && anc.Parent != null
                    && (ancL == "status" || ancL == "state" || ancL == "success" || ancL == "ok" || ancL == "result"))
                    continue;
                StatusScope scope = ClassifyContainerName(ancL);
                if (scope == StatusScope.Other && anc.Parent == null && !IsMetadataContainerName(ancL)) scope = StatusScope.Run;
                if (scope == StatusScope.Other) outsideRun = true;
                else if (scope != StatusScope.Run) return scope;
            }
            return outsideRun ? StatusScope.Other : StatusScope.Run;
        }

        // Only needed for a root element: there an unknown name still means the report itself.
        private static bool IsMetadataContainerName(string lower)
        {
            return lower == "metadata" || lower == "meta" || lower == "info" || lower == "notes" || lower == "comment" || lower == "comments"
                || lower.StartsWith("export", StringComparison.Ordinal);
        }

        /// <summary>Files that may confirm a run. Keep identical to _TA_REPORT_EXTENSIONS in ista_live_helpers.py.</summary>
        private static readonly HashSet<string> ConfirmingReportExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            ".xml", ".json", ".html", ".htm"
        };

        private static readonly Regex EcuScopeSegmentRegex = new Regex(
            @"^(?:ECU|ControlUnit|BusEcu|EcuVariant)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex ModuleScopeSegmentRegex = new Regex(
            @"^(?:TestModule|Module|ABL)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static readonly Regex StepScopeSegmentRegex = new Regex(
            @"^(?:Step|TestStep|TestPlan(?:Item)?|MeasurePlan(?:Item)?|\w*Action)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        // Text in front of a status that makes it the status of metadata or of producing the report, not of the run
        private static readonly Regex OtherScopeSegmentRegex = new Regex(
            @"\b(?:Metadata|Meta|Info|Notes?|Comments?|Export\w*|Report\s+(?:file|creation)|Generat\w*|Zip\w*|Archiv\w*|Upload\w*|\w+Action)\b",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(250));

        private static StatusScope ClassifyTextScope(string text)
        {
            if (EcuScopeSegmentRegex.IsMatch(text)) return StatusScope.Ecu;
            if (ModuleScopeSegmentRegex.IsMatch(text)) return StatusScope.Module;
            if (StepScopeSegmentRegex.IsMatch(text)) return StatusScope.Step;
            return OtherScopeSegmentRegex.IsMatch(text) ? StatusScope.Other : StatusScope.Run;
        }
    }
}

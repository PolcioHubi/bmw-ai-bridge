using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace BmwIstaBridge
{
    public sealed partial class EdiabasBridge
    {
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

        private const int EdiabasErrObjectFileNotFound = 92; // SYS-0002
        private const int EdiabasErrJobNotFound = 98;        // SYS-0008

        /// <summary>True only for EDIABAS errors raised while loading the SGBD or looking the job up, before any job code runs.</summary>
        private static bool IsJobNeverLoadedError(int errCode, string errText)
        {
            string text = errText ?? "";
            return (errCode == EdiabasErrObjectFileNotFound && text.IndexOf("SYS-0002", StringComparison.OrdinalIgnoreCase) >= 0) ||
                   (errCode == EdiabasErrJobNotFound && text.IndexOf("SYS-0008", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        /// <summary>
        /// Returns a NOT_SENT response when the local SGBD files prove that a write job cannot run, or null when they prove nothing.
        /// A group file only names its variants, so its jobs are left for EDIABAS to look up.
        /// </summary>
        private Dictionary<string, object> DescribeUnloadableMutatingJob(string sgbd, string job)
        {
            if (!Directory.Exists(_ecuDir)) return null;
            int code;
            string text;
            string file = ResolveEcuFile(sgbd);
            if (file == null)
            {
                code = EdiabasErrObjectFileNotFound;
                text = $"SYS-0002: ECU OBJECT FILE NOT FOUND ('{sgbd}' in {_ecuDir}). The job was not sent.";
            }
            else
            {
                if (!file.EndsWith(".prg", StringComparison.OrdinalIgnoreCase)) return null;
                List<string> jobs;
                bool validJobDir;
                try { jobs = ExtractBest2Jobs(file, out validJobDir); }
                catch (IOException) { return null; }
                catch (UnauthorizedAccessException) { return null; }
                if (!validJobDir || jobs.Count == 0 || jobs.Contains(job, StringComparer.OrdinalIgnoreCase)) return null;
                code = EdiabasErrJobNotFound;
                text = $"SYS-0008: JOB NOT FOUND ('{job}' in {Path.GetFileName(file)}). The job was not sent.";
            }
            return new Dictionary<string, object>
            {
                ["ok"] = false,
                ["execution_outcome"] = "NOT_SENT",
                ["sgbd"] = sgbd,
                ["job"] = job,
                ["error_code"] = code,
                ["ediabas_error_code"] = code,
                ["error_text"] = text,
                ["error"] = text
            };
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
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["execution_outcome"] = "NOT_SENT",
                    ["error"] = $"Invalid sgbd name: {sgbd}"
                };
            }
            if (string.IsNullOrWhiteSpace(cleanJob))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["execution_outcome"] = "NOT_SENT",
                    ["error"] = "job is required"
                };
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
                if (!(bool)initRes["ok"])
                {
                    initRes["execution_outcome"] = "NOT_SENT";
                    return initRes;
                }
            }

            string cleanArgs = args ?? "";
            if (cleanArgs.IndexOf('\0') >= 0)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["execution_outcome"] = "NOT_SENT",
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
                    ["execution_outcome"] = "NOT_SENT",
                    ["error_code"] = "ERR_INVALID_INPUT",
                    ["error_text"] = lenErr,
                    ["error"] = lenErr
                };
            }
            string effectiveFilter = EnsureJobStatusInResultFilter(resultFilter);
            bool isMutatingJob = WorkerSafetyGuard.IsJobMutating(cleanJob, cleanSgbd, cleanArgs);
            string opLabel = $"ediabas_job:{cleanSgbd}.{cleanJob}";

            if (!_initialized || _handle == 0 || _apiJob == null)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["execution_outcome"] = "NOT_SENT",
                    ["error_code"] = "ERR_NOT_INITIALIZED",
                    ["error_text"] = "EDIABAS session is not initialized.",
                    ["error"] = "EDIABAS session is not initialized."
                };
            }

            if (isMutatingJob)
            {
                var notLoadable = DescribeUnloadableMutatingJob(cleanSgbd, cleanJob);
                if (notLoadable != null) return notLoadable;
            }

            bool jobDispatched = false;
            bool mutatingDispatched = false;
            Stopwatch sw = null;
            int state = 0;
            bool timedOut = false;
            bool completedAfterTimeout = false;
            bool handleDetachedBusy = false;
            try
            {
                jobDispatched = true;
                mutatingDispatched = isMutatingJob;
                _apiJob(_handle, cleanSgbd, cleanJob, cleanArgs, effectiveFilter);
                sw = Stopwatch.StartNew();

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

                int errCode = _handle != 0 ? _apiErrorCode(_handle) : -1;
                if (state != 1 || errCode != 0)
                {
                    string errText = GetErrorText();
                    if (string.IsNullOrWhiteSpace(errText))
                    {
                        errText = timedOut
                            ? $"EDIABAS job timed out after {effectiveTimeout}ms"
                            : $"EDIABAS API error after job dispatch (state={state}, ediabas_error_code={errCode})";
                    }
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
                    // After _apiJob has been dispatched on a mutating job, ANY API error before JOB_STATUS is read
                    // (timeout, non-timeout state != 1 || errCode != 0, or detached busy handle) has NO proof that
                    // the ECU rejected the mutation -> ALWAYS classify as UNKNOWN, never CONFIRMED_REJECTED (#01).
                    // The one exception: EDIABAS itself reports that it never found the SGBD variant or the job to run.
                    if (!timedOut && !handleDetachedBusy && IsJobNeverLoadedError(errCode, errText))
                    {
                        errResp["execution_outcome"] = "NOT_SENT";
                        errResp["ediabas_error_code"] = errCode;
                        errResp["process_left_running"] = false;
                    }
                    else if ((jobDispatched && isMutatingJob) || handleDetachedBusy)
                    {
                        errResp["execution_state"] = "UNKNOWN";
                        errResp["execution_outcome"] = "UNKNOWN";
                        errResp["unresolved"] = true;
                        errResp["operation"] = opLabel;
                        errResp["ediabas_error_code"] = errCode;
                        errResp["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN";
                        errResp["error_code_str"] = "ERR_EXECUTION_STATE_UNKNOWN";
                        errResp["process_left_running"] = handleDetachedBusy;
                        errResp["busy_dispatch_thread"] = handleDetachedBusy;
                        errResp["worker_idle_after_unknown"] = !handleDetachedBusy;
                        if (handleDetachedBusy)
                            errResp["detach_worker"] = true;
                        errResp["pid"] = Process.GetCurrentProcess().Id;
                        errResp["process_name"] = "BmwIstaBridge.exe";
                    }
                    else if (timedOut)
                    {
                        // apiBreak() cancelled this strictly read-only job cleanly (postState != APIBUSY)
                        errResp["execution_outcome"] = "CANCELLED";
                        errResp["process_left_running"] = false;
                    }
                    else
                    {
                        // Strictly read-only job failed with an EDIABAS API error before JOB_STATUS could be read
                        errResp["execution_outcome"] = "API_ERROR";
                        errResp["ediabas_error_code"] = errCode;
                        errResp["process_left_running"] = false;
                    }
                    return errResp;
                }

                bool isBroadcast = WorkerSafetyGuard.IsFunctionalBroadcastSgbd(cleanSgbd);
                ushort sets = 0;
                bool hasSets = _apiResultSets(_handle, out sets) != 0;
                bool resultSetsReadFailed = !hasSets;
                var resultSets = new List<Dictionary<string, object>>();
                int unreadSetsCount = 0;
                int unreadFieldsCount = 0;
                bool binaryTruncated = false;
                bool jobStatusFieldReadError = false;
                int auxiliaryFieldErrorsCount = 0;
                var auxiliaryErrorFields = new List<string>();
                int unnamedUnreadFieldsInStatuslessSets = 0;

                if (hasSets)
                {
                    for (int s = 0; s <= sets; s++)
                    {
                        ushort count = 0;
                        bool gotCount = _apiResultNumber(_handle, out count, (ushort)s) != 0;
                        var row = new Dictionary<string, object>();
                        int setUnnamedUnreadFields = 0;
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
                                    setUnnamedUnreadFields++;
                                    continue;
                                }
                                nameBuf[nameBuf.Length - 1] = 0;
                                string rName = DecodeCp1252Z(nameBuf);
                                if (string.IsNullOrEmpty(rName))
                                {
                                    unreadFieldsCount++;
                                    setUnnamedUnreadFields++;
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
                                    {
                                        unreadFieldsCount++;
                                        if (rName.Equals("JOB_STATUS", StringComparison.OrdinalIgnoreCase))
                                        {
                                            jobStatusFieldReadError = true;
                                        }
                                        else
                                        {
                                            auxiliaryFieldErrorsCount++;
                                            if (auxiliaryErrorFields.Count < 32)
                                                auxiliaryErrorFields.Add(rName);
                                        }
                                    }
                                }
                            }
                        }
                        if (setUnnamedUnreadFields > 0)
                        {
                            bool rowHasStatus = false;
                            foreach (var kv in row)
                            {
                                if (kv.Key.Equals("JOB_STATUS", StringComparison.OrdinalIgnoreCase)
                                    && kv.Value != null
                                    && !string.IsNullOrWhiteSpace(kv.Value.ToString()))
                                {
                                    rowHasStatus = true;
                                    break;
                                }
                            }
                            if (rowHasStatus)
                                auxiliaryFieldErrorsCount += setUnnamedUnreadFields;
                            else
                                unnamedUnreadFieldsInStatuslessSets += setUnnamedUnreadFields;
                        }
                        // Preserve Set 0 slot even when empty (when ECU sets >= 1 exist) so Set 1 is NEVER shifted into index 0!
                        if (isBroadcast || row.Count > 0 || (s == 0 && sets > 0))
                            resultSets.Add(row);
                    }
                }

                // Collect JOB_STATUS across ALL result sets (functional broadcast jobs return one set per ECU: sets 1..N).
                // On single-ECU jobs (is_broadcast=false), Set 0 carries JOB_STATUS=OKAY and data sets 1..N legitimately
                // omit JOB_STATUS — do NOT count single-ECU data sets as missing_ecu_job_status_sets (#35).
                string broadcastTransportStatus = "";
                var jobStatuses = new List<string>();
                bool anyOkay = false;
                bool anyErrorStatus = false;
                string firstErrorStatus = "";
                int dataSetsWithoutJobStatus = 0;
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
                                if (isBroadcast && rsIdx == 0)
                                {
                                    broadcastTransportStatus = st;
                                    break;
                                }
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
                    // An empty broadcast slot is also missing status evidence.
                    if (rsIdx >= 1 && (rs.Count > 0 || isBroadcast) && !foundStatusInSet)
                    {
                        dataSetsWithoutJobStatus++;
                    }
                }
                bool transportError = broadcastTransportStatus.Length > 0 &&
                    !broadcastTransportStatus.Equals("OKAY", StringComparison.OrdinalIgnoreCase);
                int broadcastMissingJobStatusSets = isBroadcast ? dataSetsWithoutJobStatus : 0;

                // Read-only functional broadcast probes (e.g. f01 IDENT_FUNKTIONAL) succeed if at least one ECU returned OKAY
                // (non-fitted optional ECUs may return negative responses; broadcast_optional_ecu_errors is reported separately).
                // For mutating jobs, distinguish 4 outcomes:
                //   (1) NOT_SENT (handled above),
                //   (2) CONFIRMED_REJECTED (JOB_STATUS definitively read with non-OKAY error status),
                //   (3) CONFIRMED_OK (JOB_STATUS definitively read as OKAY across all expected sets),
                //   (4) UNKNOWN (result/status lost after dispatch: !hasSets, unreadSetsCount > 0, jobStatusFieldReadError,
                //       jobStatuses.Count == 0, broadcastMutatingMissingStatus, or unnamed unread field in statusless broadcast set;
                //       also a status that says the reply was missing, late or malformed, and any error in a functional broadcast,
                //       where ECUs that stayed silent leave no trace; and OKAY next to an error, which proves that a part ran).
                // Auxiliary field errors when JOB_STATUS itself is definitively confirmed are reported separately.
                bool isBuiltInInfoJob = cleanJob.Equals("INFO", StringComparison.OrdinalIgnoreCase);
                bool hasDataLoss = resultSetsReadFailed || unreadSetsCount > 0 || unreadFieldsCount > 0 || binaryTruncated;
                bool broadcastMutatingMissingStatus = isBroadcast && isMutatingJob && broadcastMissingJobStatusSets > 0;
                bool mixedStatuses = anyOkay && anyErrorStatus;
                bool ambiguousStatus = mixedStatuses || jobStatuses.Any(WorkerSafetyGuard.IsAmbiguousMutatingJobStatus);
                bool mutatingResultUnknown = isMutatingJob && (
                    resultSetsReadFailed
                    || unreadSetsCount > 0
                    || jobStatusFieldReadError
                    || jobStatuses.Count == 0
                    || broadcastMutatingMissingStatus
                    || ambiguousStatus
                    || (isBroadcast && (transportError || anyErrorStatus))
                    || (isBroadcast && unnamedUnreadFieldsInStatuslessSets > 0));
                bool ecuOk = mutatingResultUnknown
                    ? false
                    : (jobStatuses.Count == 0
                        ? (isBuiltInInfoJob && !isMutatingJob && !isBroadcast && resultSets.Count > 0)
                        : ((isBroadcast && !isMutatingJob)
                            ? anyOkay && !transportError
                            : (anyOkay && !anyErrorStatus && !broadcastMutatingMissingStatus)));
                string executionOutcome = mutatingResultUnknown
                    ? "UNKNOWN"
                    : (ecuOk
                        ? "CONFIRMED_OK"
                        : (anyErrorStatus ? "CONFIRMED_REJECTED" : "INCOMPLETE"));
                string jobStatus = mutatingResultUnknown
                    ? (resultSetsReadFailed
                        ? "RESULT_SETS_READ_FAILED"
                        : (unreadSetsCount > 0
                            ? $"PARTIAL_READ_LOSS (unread_sets={unreadSetsCount}, unread_fields={unreadFieldsCount})"
                            : (jobStatusFieldReadError
                                ? "JOB_STATUS_READ_ERROR"
                                : (broadcastMutatingMissingStatus
                                    ? $"MISSING_JOB_STATUS ({broadcastMissingJobStatusSets} ECU set(s) without JOB_STATUS)"
                                    : (!string.IsNullOrEmpty(firstErrorStatus) ? firstErrorStatus : "MISSING_JOB_STATUS")))))
                    : (ecuOk
                        ? (anyErrorStatus ? $"OKAY (partial; also {firstErrorStatus})" : (anyOkay ? "OKAY" : ""))
                        : (!string.IsNullOrEmpty(firstErrorStatus)
                            ? firstErrorStatus
                            : (jobStatuses.Count == 0 ? "MISSING_JOB_STATUS" : "ERROR")));

                bool readIncomplete = hasDataLoss || broadcastMissingJobStatusSets > 0
                    || (isBroadcast && (jobStatuses.Count == 0 || transportError));
                var response = new Dictionary<string, object>
                {
                    ["ok"] = ecuOk,
                    ["api_ok"] = !resultSetsReadFailed,
                    ["sgbd"] = sgbd,
                    ["job"] = job,
                    ["job_status"] = jobStatus,
                    ["job_statuses"] = jobStatuses,
                    ["ecu_ok"] = ecuOk,
                    ["execution_outcome"] = executionOutcome,
                    ["is_broadcast"] = isBroadcast,
                    ["broadcast_optional_ecu_errors"] = isBroadcast && anyOkay && anyErrorStatus,
                    ["broadcast_transport_status"] = broadcastTransportStatus,
                    ["broadcast_ecu_status_count"] = isBroadcast ? jobStatuses.Count : 0,
                    ["data_loss"] = hasDataLoss,
                    ["read_incomplete"] = readIncomplete,
                    ["partial_ecu_errors"] = mixedStatuses || broadcastMissingJobStatusSets > 0 || hasDataLoss,
                    ["missing_ecu_job_status_sets"] = broadcastMissingJobStatusSets,
                    ["broadcast_missing_job_status_sets"] = broadcastMissingJobStatusSets,
                    ["unread_sets_count"] = unreadSetsCount,
                    ["unread_fields_count"] = unreadFieldsCount,
                    ["sets_count"] = resultSets.Count,
                    ["elapsed_ms"] = sw.ElapsedMilliseconds,
                    ["sets"] = resultSets
                };
                if (resultSetsReadFailed)
                    response["result_sets_read_failed"] = true;
                if (binaryTruncated)
                    response["binary_truncated"] = true;
                if (auxiliaryFieldErrorsCount > 0)
                {
                    response["auxiliary_field_errors"] = true;
                    response["auxiliary_unread_fields_count"] = auxiliaryFieldErrorsCount;
                    if (auxiliaryErrorFields.Count > 0)
                        response["auxiliary_error_fields"] = auxiliaryErrorFields;
                }
                if (completedAfterTimeout)
                    response["completed_after_timeout"] = true;
                if (mutatingResultUnknown)
                {
                    string unkErr = mixedStatuses
                        ? $"Contradictory JOB_STATUS values on mutating EDIABAS job '{cleanSgbd}.{cleanJob}' ({string.Join(", ", jobStatuses)}); execution outcome is UNKNOWN."
                        : $"Post-dispatch result loss on mutating EDIABAS job '{cleanSgbd}.{cleanJob}' ({jobStatus}); execution outcome is UNKNOWN.";
                    response["unresolved"] = true;
                    response["execution_state"] = "UNKNOWN";
                    response["error_code"] = "ERR_EDIABAS_RESULT_UNKNOWN";
                    response["error_code_str"] = "ERR_EDIABAS_RESULT_UNKNOWN";
                    response["operation"] = opLabel;
                    response["pid"] = Process.GetCurrentProcess().Id;
                    response["process_name"] = "BmwIstaBridge.exe";
                    response["process_left_running"] = false;
                    response["busy_dispatch_thread"] = false;
                    response["worker_idle_after_unknown"] = true;
                    response["error_text"] = unkErr;
                    response["error"] = unkErr;
                }
                else if (!ecuOk)
                {
                    string ecuErr = $"ECU JOB_STATUS error: {jobStatus}";
                    response["error_text"] = ecuErr;
                    response["error"] = ecuErr;
                }
                return response;
            }
            catch (UnresolvedEdiabasOperationException)
            {
                throw;
            }
            catch (Exception ex)
            {
                // NEVER call __apiEnd on an active APIBUSY handle: detach fail-closed if busy/unreadable.
                bool detachedNow = TryDetachIfBusyLocked() || handleDetachedBusy || _hasDetachedBusyHandle;
                if (detachedNow || (jobDispatched && mutatingDispatched))
                {
                    string reason = detachedNow
                        ? $"Post-start result loss on EDIABAS job '{cleanSgbd}.{cleanJob}' while handle remained APIBUSY (detached without __apiEnd): {ex.Message}"
                        : $"Post-start result loss after dispatching mutating EDIABAS job '{cleanSgbd}.{cleanJob}': {ex.Message}";
                    throw new UnresolvedEdiabasOperationException(
                        reason,
                        opLabel,
                        cleanSgbd,
                        cleanJob,
                        detachedNow,
                        mutatingDispatched,
                        ex);
                }
                throw;
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace BmwIstaBridge
{
    /// <summary>
    /// Defense-in-depth safety policy enforced directly inside the native C# worker process.
    /// Ensures that even direct invocation of BmwIstaBridge.exe (bypassing Python SafetyGate)
    /// cannot execute unauthorized mutating EDIABAS jobs, DME/DDE/broadcast writes, or
    /// mutating/flashing ISTA TestAutomation configs.
    /// </summary>
    internal sealed class WorkerSafetyGuard
    {
        internal const int MaxConfigBytes = 16 * 1024 * 1024;
        private static readonly Regex DieselDdeSgbdRegex = new Regex(@"^d[4-9]\d", RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>
        /// Reads at most <paramref name="maxBytes"/> + 1 bytes via FileStream before any UTF-8 decoding.
        /// Prevents unbounded memory reads and FileInfo.Length TOCTOU races on growing files.
        /// </summary>
        internal static bool TryReadBoundedFileBytes(
            string path,
            int maxBytes,
            out byte[] bytes,
            out bool exceededLimit,
            out long observedLength,
            out string error)
        {
            bytes = null;
            exceededLimit = false;
            observedLength = 0;
            error = "";
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (fs.CanSeek && fs.Length > maxBytes)
                    {
                        exceededLimit = true;
                        observedLength = fs.Length;
                        error = $"exceeds {maxBytes} byte cap ({fs.Length} bytes)";
                        return false;
                    }
                    int limitPlusOne = maxBytes + 1;
                    int initialCap = (fs.CanSeek && fs.Length > 0 && fs.Length <= maxBytes) ? (int)fs.Length : 4096;
                    using (var ms = new MemoryStream(initialCap))
                    {
                        var buf = new byte[81920];
                        int total = 0;
                        while (total < limitPlusOne)
                        {
                            int toRead = Math.Min(buf.Length, limitPlusOne - total);
                            int n = fs.Read(buf, 0, toRead);
                            if (n <= 0) break;
                            total += n;
                            if (total > maxBytes)
                            {
                                exceededLimit = true;
                                observedLength = total;
                                error = $"exceeds {maxBytes} byte cap (read >{maxBytes} bytes)";
                                return false;
                            }
                            ms.Write(buf, 0, n);
                        }
                        bytes = ms.ToArray();
                        observedLength = bytes.Length;
                        return true;
                    }
                }
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        internal static string DecodeUtf8StripBom(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return "";
            int offset = (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) ? 3 : 0;
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(bytes, offset, bytes.Length - offset);
        }

        // Strict exact allowlist of verified read-only BMW EDIABAS jobs (100% synchronized with Python mcp_helpers._READ_ONLY_EXACT_JOBS).
        // NO prefix/suffix heuristics: ANY job not explicitly listed here is classified as MUTATING (fail-closed).
        private static readonly HashSet<string> ReadOnlyExactJobs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "IDENT", "INFO", "IDENT_FUNKTIONAL", "IDENT_IBS",
            "DIAGNOSE_AUFRECHT", "DIAGNOSE_AUFRECHT_FUNKTIONAL",
            "FS_LESEN", "FS_LESEN_DETAIL", "FS_LESEN_FUNKTIONAL",
            "IS_LESEN", "IS_LESEN_DETAIL", "IS_LESEN_FUNKTIONAL",
            "SVK_LESEN", "SVK_LESEN_FUNKTIONAL", "SVK_AKTUELL",
            "AIF_LESEN", "C_FG_LESEN", "CPS_LESEN", "CALID_CVN_LESEN",
            "SERIENNUMMER_LESEN", "PRUEFSTEMPEL_LESEN",
            "CBS_INFO", "CBS_DATEN_LESEN",
            "ABGLEICHWERTE_LESEN", "ABGLEICH_KRAFTSTOFFQUALITAET_LESEN",
            "FASTA_SCR_STATISTIK_LESEN", "LESEN_ABGLEICHDATEN",
            "STATUS_LESEN", "STATUS_BLOCK_LESEN", "STATUS_CODIERDATEN_TMS_BLOCK_LESEN",
            "STATUS_UBATT", "STATUS_MOTORDREHZAHL", "STATUS_FAHRGESTELLNUMMER",
            "STATUS_MESSWERTE_IBS", "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_INFO",
            "STATUS_AEP_I12_ZYKLISCHES_NACHLADEN_HISTOGRAMM",
            "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE", "STATUS_ENERGIESPARMODE",
            "STATUS_REGENERATION_CSF", "STATUS_DIFFERENZDRUCK_CSF", "STATUS_ABGASTEMPERATUR_CSF",
            "STATUS_BETRIEBSSTUNDENZAEHLER", "STATUS_INJEKTORTAUSCH", "STATUS_GLUEHSTEUERGERAET",
            "STATUS_EDR_READ_PUBLIC_DATA_1", "STATUS_EDR_READ_PUBLIC_DATA_2",
            // Verified E-series (BN2000) & universal KOMBI/CAS PRG read-only measurement jobs
            "STATUS_KLEMMENSPANNUNG", "STATUS_BATTERIESPANNUNG",
            "STATUS_RADGESCHWINDIGKEIT", "STATUS_WH_POSITION", "STATUS_GETRIEBEPOSITION",
            "STATUS_DREHZAHL", "STATUS_KUEHLMITTELTEMPERATUR", "STATUS_OELTEMPERATUR",
            "STATUS_GWSZ_ANZEIGE", "STATUS_ABSOLUTER_GWSZ", "STATUS_KILOMETERSTAND"
        };

        // Jobs that only read in the SGBDs named here; everywhere else the same name counts as mutating. Keep identical to
        // _READ_ONLY_JOBS_BY_SGBD in mcp_helpers/ediabas_classifier.py, which explains how the list was found.
        private static readonly Dictionary<string, HashSet<string>> ReadOnlyJobsBySgbd =
            new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase)
        {
            ["STATUS_MESSWERTE"] = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "me9e65_6", "me9k42", "me9k_ng4", "me9n45", "me9n62", "me9n62_2", "mev9n46", "mev9n46l",
                "mevd172", "mevd1724", "mevd1725", "mevd172y", "mevd174k", "mevd176k", "mevd17kw", "ms450ds0",
                "msd80", "msd80n43", "msd85", "msd85l6", "msd85y", "msd85yl6", "msd87", "msd87_l0",
                "msd87_r0", "msv80", "msv90", "mvd1722", "n55_alp", "n62_tue", "n62_tue2", "n63tu_l0",
                "n63tu_r0", "n73_l0", "n73_r0", "n73tu_l0", "n73tu_r0", "s55", "s63tu_l0", "s63tu_r0"
            }
        };

        private static readonly Regex JobNameRegex = new Regex(@"^[A-Z0-9_]+$", RegexOptions.Compiled);
        private static readonly Regex SgbdNameRegex = new Regex(@"^[A-Za-z0-9_.-]{1,63}$", RegexOptions.Compiled);

        internal static bool IsValidSgbdIdentifier(string sgbd)
        {
            if (string.IsNullOrWhiteSpace(sgbd)) return false;
            string t = sgbd.Trim();
            if (t.Contains("..") || t.EndsWith(".", StringComparison.Ordinal)) return false;
            return SgbdNameRegex.IsMatch(t);
        }

        // JOB_STATUS texts that do not prove the ECU refused a write: the reply was missing, still pending or malformed, or the
        // ECU failed while already writing. Keep identical to _AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS in orchestrator/post_exec.py.
        private static readonly string[] AmbiguousMutatingJobStatusTokens =
        {
            "NO_RESPONSE", "RESPONSE_PENDING", "INCORRECT_LEN", "INCORRECT_RESPONSE_ID",
            "RESPONSE_NOT_", "ERROR_ECU_RESPONSE_", "PROGRAMMING_FAILURE", "ERROR_VERIFY",
            "INCORRECT_LIN_", "ROUTINE_NOT_COMPLETE"
        };

        public static bool IsAmbiguousMutatingJobStatus(string status)
        {
            string s = (status ?? "").Trim().ToUpperInvariant();
            foreach (var token in AmbiguousMutatingJobStatusTokens)
            {
                if (s.Contains(token)) return true;
            }
            return false;
        }

        // 100% synchronized with Python safety.py
        private static readonly string[] DmeSgbdPrefixes =
        {
            "dme", "dde", "mevd", "mev", "med", "me7", "me9", "me17",
            "msv", "msd", "mss", "ms4", "ms_", "md1", "mg1", "bms", "x_bms",
            "edme", "x_edme", "rdme", "mrbms", "ems2",
            "s55", "s63", "n63", "n55", "n62", "n73", "mv17", "mvd17",
            "dm1", "dm3", "dm5", "mrkm", "mrma", "fccu", "h2cu"
        };

        private static readonly HashSet<string> DmeSgbdExact = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "g_motor", "g_motor2", "g_re_dme", "d_motor", "d_motor2", "d_0012", "d_0013",
            "d_0010", "d_0014", "g_tee4", "tee4_60",
            "g_mrmot", "d_mrmot", "d_mrma22", "d_mrma24", "x_ae", "x_zes",
            "dme_bx8", "dme8ff_r", "dme8ff_l", "dme861h", "dme840h", "dme841h"
        };

        private static readonly HashSet<string> FunctionalBroadcastSgbds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "f01", "f01bn2k", "g_fxx", "d_exx", "e60", "e65", "e70", "e81", "e87", "e89x", "e90", "r56",
            "rr1", "rr1_2020", "x_k001", "x_ks01", "x_x001", "mrk24", "mrkh2", "messemod",
            "g_obd", "obd", "obdoneds", "obdonuds",
            "security", "01swt", "00swtkwp"
        };

        private static readonly HashSet<string> SafeDmeMaintenanceJobs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "STEUERN_BATTERIETAUSCH_REGISTRIEREN"
        };

        private readonly WorkerAuthHmac _auth;

        public WorkerSafetyGuard(string authToken, bool allowDirectWrites = false)
        {
            _auth = new WorkerAuthHmac(authToken, allowDirectWrites);
        }

        internal static bool ValidateStrictNoDupJson(string json, out string error)
        {
            return TestAutomationClassifier.ValidateStrictNoDupJson(json, out error);
        }

        public static bool IsJobMutating(string job)
        {
            string j = (job ?? "").Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(j) || !JobNameRegex.IsMatch(j)) return true; // fail-closed
            return !ReadOnlyExactJobs.Contains(j);
        }

        // For a concrete call: a job that only reads in some SGBDs is no write when it runs in one of them without arguments.
        public static bool IsJobMutating(string job, string sgbd, string args)
        {
            if (!IsJobMutating(job)) return false;
            return !(string.IsNullOrEmpty(args)
                && ReadOnlyJobsBySgbd.TryGetValue((job ?? "").Trim(), out HashSet<string> sgbds)
                && sgbds.Contains((sgbd ?? "").Trim()));
        }

        public static bool IsFunctionalBroadcastSgbd(string sgbd)
        {
            string stem = ExtractSgbdStem(sgbd);
            return !string.IsNullOrEmpty(stem) && FunctionalBroadcastSgbds.Contains(stem);
        }

        public static bool IsDmeSgbd(string sgbd)
        {
            string stem = ExtractSgbdStem(sgbd);
            if (string.IsNullOrEmpty(stem)) return false;
            if (DmeSgbdExact.Contains(stem) || FunctionalBroadcastSgbds.Contains(stem)) return true;
            foreach (var pref in DmeSgbdPrefixes)
            {
                if (stem.StartsWith(pref, StringComparison.OrdinalIgnoreCase)) return true;
            }
            if (DieselDdeSgbdRegex.IsMatch(stem)) return true;
            return false;
        }

        public static bool HasNonAscii(string value)
        {
            if (string.IsNullOrEmpty(value)) return false;
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] > 0x7F) return true;
            }
            return false;
        }

        public static string ExtractSgbdStem(string sgbd)
        {
            // NFKC-normalize BEFORE stripping/matching so fullwidth Unicode (e.g. U+FF44 U+FF4D U+FF45 = "dme")
            // cannot bypass DME guards prior to ANSI P/Invoke marshalling!
            string raw = (sgbd ?? "").Normalize(NormalizationForm.FormKC).Trim().TrimEnd('\\', '/', ' ');
            if (string.IsNullOrEmpty(raw)) return "";
            raw = raw.Replace('\\', '/');
            int slash = raw.LastIndexOf('/');
            if (slash >= 0) raw = raw.Substring(slash + 1);
            // Strip drive-relative prefix (e.g. `C:g_motor.prg` -> `g_motor.prg`) BEFORE stripping ADS ':'
            if (raw.Length >= 2 && char.IsLetter(raw[0]) && raw[1] == ':')
                raw = raw.Substring(2);
            int colon = raw.IndexOf(':');
            if (colon >= 0) raw = raw.Substring(0, colon);
            raw = raw.Trim().TrimEnd('.', ' ').ToLowerInvariant();
            bool stripped = true;
            while (stripped)
            {
                stripped = false;
                foreach (var ext in new[] { ".prg", ".grp", ".ipo" })
                {
                    if (raw.EndsWith(ext, StringComparison.Ordinal))
                    {
                        raw = raw.Substring(0, raw.Length - ext.Length).TrimEnd('.', ' ');
                        stripped = true;
                    }
                }
            }
            return raw;
        }

        public Dictionary<string, object> ValidateEdiabasJob(
            string reqId,
            string sgbd,
            string job,
            string args,
            string iface,
            string remoteHost,
            string suppliedSig,
            string legacyToken,
            string planHash,
            bool allowDmeWrite,
            string activeIface = "",
            string activeRemoteHost = "")
        {
            // Reject non-ASCII SGBD/job names and enforce strict ASCII [A-Za-z0-9_.-]{1,63} on SGBD (blocks 8.3 '~' bypass & APIMAXNAME overflow)
            if (HasNonAscii(sgbd) || HasNonAscii(job))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked EDIABAS job with non-ASCII SGBD or job name ('{sgbd}.{job}').");
            }
            if ((sgbd ?? "").IndexOf('|') >= 0 || (job ?? "").IndexOf('|') >= 0)
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked EDIABAS job with illegal delimiter '|' in SGBD or job ('{sgbd}.{job}').");
            }
            if (!IsValidSgbdIdentifier(sgbd))
            {
                if (IsJobMutating(job) && IsDmeSgbd(sgbd) && !allowDmeWrite)
                {
                    return Blocked(
                        "ERR_WORKER_DME_BLOCKED",
                        $"WorkerSafetyGuard blocked mutating EDIABAS job '{sgbd}.{job}' targeting protected DME/DDE SGBD with invalid syntax.");
                }
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked EDIABAS job with invalid SGBD identifier '{sgbd}' (must match ^[A-Za-z0-9_.-]{{1,63}}$ without '..' or trailing '.').");
            }
            if (!IsJobMutating(job, sgbd, args))
                return null; // Read-only job allowed

            // Prevent unauthenticated ediabas_init from silently redirecting a signed mutating job with empty transport
            // Only enforce when iface is empty or matches the active interface (EdiabasBridge only inherits _activeRemoteHost on same iface)
            string normReqIface = NormalizeGuardIface(iface);
            string normActIface = NormalizeGuardIface(activeIface);
            bool sameOrEmptyIface = string.IsNullOrEmpty(normReqIface) ||
                string.Equals(normReqIface, normActIface, StringComparison.OrdinalIgnoreCase);
            if (sameOrEmptyIface && string.IsNullOrWhiteSpace(remoteHost) && !string.IsNullOrWhiteSpace(activeRemoteHost))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked mutating EDIABAS job '{sgbd}.{job}' with empty remote_host while an active session targets '{activeRemoteHost}'. " +
                    "Mutating jobs must explicitly bind interface/remote_host in their HMAC grant.");
            }
            if (string.IsNullOrWhiteSpace(iface) && !string.IsNullOrWhiteSpace(activeIface))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked mutating EDIABAS job '{sgbd}.{job}' with empty interface while an active session uses '{activeIface}'.");
            }

            if (args != null && args.IndexOf('\0') >= 0)
            {
                return Blocked(
                    "ERR_INVALID_INPUT",
                    $"WorkerSafetyGuard rejected EDIABAS job '{sgbd}.{job}' with embedded NUL (\\0) byte in args.");
            }
            string argsSha = WorkerAuthHmac.ComputeSha256Hex(args ?? "");
            string transportSha = WorkerAuthHmac.ComputeSha256Hex($"{(iface ?? "").Trim().ToUpperInvariant()}|{(remoteHost ?? "").Trim().ToLowerInvariant()}");
            string scope = $"ediabas_job|{(sgbd ?? "").Trim().ToLowerInvariant()}|{(job ?? "").Trim().ToUpperInvariant()}|{argsSha}|{transportSha}|{(allowDmeWrite ? "1" : "0")}";
            if (!_auth.IsWriteAuthorized(reqId, scope, planHash, suppliedSig, legacyToken))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked unauthorized mutating EDIABAS job '{sgbd}.{job}'. " +
                    "Mutating jobs require a unique, operation-scoped HMAC grant from ExecutionOrchestrator.");
            }

            string jobUp = (job ?? "").Trim().ToUpperInvariant();
            bool isBroadcast = IsFunctionalBroadcastSgbd(sgbd);
            bool isDme = IsDmeSgbd(sgbd);
            bool isSafeDmeMaint = !isBroadcast && SafeDmeMaintenanceJobs.Contains(jobUp);

            if (isDme && !isSafeDmeMaint && !allowDmeWrite)
            {
                return Blocked(
                    "ERR_WORKER_DME_BLOCKED",
                    $"WorkerSafetyGuard blocked mutating EDIABAS job '{sgbd}.{job}' targeting protected DME/DDE or functional broadcast SGBD. " +
                    "Explicit allow_dme_write=true authorization required.");
            }

            return null;
        }

        private static string NormalizeGuardIface(string raw)
        {
            string s = (raw ?? "").Trim().ToUpperInvariant();
            if (s == "ETHERNET" || s == "DOIP" || s == "ENET_LOCAL" || s == "ENET_DIRECT") return "ENET";
            if (s == "ICOM_ENET" || s == "ICOM_DIRECT" || s == "ICOM_P") return "ICOM";
            if (s == "ICOM_D") return "ICOM_DCAN";
            if (s == "KDCAN" || s == "K+DCAN" || s == "KCAN" || s == "STD:OBD" || s == "OBD" || s == "SERIAL") return "DCAN";
            return s;
        }

        public Dictionary<string, object> ValidateTestAutomation(
            string reqId,
            string configJsonPath,
            bool dryRun,
            string suppliedSig,
            string legacyToken,
            string planHash,
            bool allowMutatingTa,
            out byte[] verifiedConfigBytes,
            out bool isReadOnlyConfig,
            string expectedConfigSha256 = "",
            Func<string, bool> isAllowedWriteRoot = null,
            Func<string, bool> isUnsafeReparsePath = null)
        {
            verifiedConfigBytes = null;
            isReadOnlyConfig = false;
            if (dryRun) return null; // Dry-run never spawns TestAutomation.exe

            if (string.IsNullOrWhiteSpace(configJsonPath) ||
                configJsonPath.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                IstaOperationBridge.HasUnsafePathSyntax(configJsonPath) ||
                (isUnsafeReparsePath != null
                    ? isUnsafeReparsePath(configJsonPath)
                    : IstaOperationBridge.HasReparsePointOnPath(configJsonPath)))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    "WorkerSafetyGuard blocked live TestAutomation execution (unsafe, reparse-point, or invalid config path).");
            }
            if (!File.Exists(configJsonPath))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    "WorkerSafetyGuard blocked live TestAutomation execution (config file not found).");
            }

            if (!TryReadBoundedFileBytes(configJsonPath, MaxConfigBytes, out byte[] cfgBytes, out bool exceededCap, out long observedLen, out string readErr))
            {
                string detail = exceededCap
                    ? $"config file exceeds 16 MiB cap: {observedLen} bytes"
                    : $"unreadable config: {readErr}";
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked live TestAutomation execution ({detail}).");
            }

            string cfgSha = WorkerAuthHmac.ComputeSha256Hex(cfgBytes);
            string expShaClean = (expectedConfigSha256 ?? "").Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(expShaClean) && !string.Equals(cfgSha, expShaClean, StringComparison.OrdinalIgnoreCase))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    "WorkerSafetyGuard blocked live TestAutomation execution (config SHA-256 changed on disk after approval — TOCTOU guard).");
            }

            bool isReadOnly = TestAutomationClassifier.ClassifyTestAutomationReadOnly(cfgBytes, out List<string> nonReadActions, out string parseError, isAllowedWriteRoot);
            if (isReadOnly)
            {
                verifiedConfigBytes = cfgBytes;
                isReadOnlyConfig = true;
                return null;
            }

            string scope = $"ista_test_automation|{cfgSha}|{(allowMutatingTa ? "1" : "0")}";
            if (!_auth.IsWriteAuthorized(reqId, scope, planHash, suppliedSig, legacyToken) || !allowMutatingTa)
            {
                string detail = !string.IsNullOrEmpty(parseError)
                    ? $"unparseable config ({parseError})"
                    : $"non-read actions: [{string.Join(", ", nonReadActions)}]";
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked live mutating/flashing TestAutomation execution ({detail}). " +
                    "Requires unique, content-hashed HMAC grant from ExecutionOrchestrator and allow_mutating_ta=true.");
            }

            verifiedConfigBytes = cfgBytes;
            isReadOnlyConfig = false;
            return null;
        }

        private static Dictionary<string, object> Blocked(string code, string message)
        {
            return new Dictionary<string, object>
            {
                ["ok"] = false,
                ["blocked_by_safety"] = true,
                ["blocked_by_worker_guard"] = true,
                ["error_code"] = code,
                ["error"] = message
            };
        }
    }
}

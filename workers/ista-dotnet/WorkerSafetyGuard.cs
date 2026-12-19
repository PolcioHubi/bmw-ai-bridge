using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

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
        // Hard upper bound on non-evicting single-use HMAC reqId replay cache (fail-closed if ever exceeded)
        private const int MaxReplayCacheEntries = 250000;

        private readonly string _authToken;
        private readonly bool _allowDirectWrites;
        private readonly object _replayLock = new object();
        private readonly HashSet<string> _usedReqIds = new HashSet<string>(StringComparer.Ordinal);

        private static readonly Regex DieselDdeSgbdRegex = new Regex(@"^d[4-9]\d", RegexOptions.IgnoreCase | RegexOptions.Compiled);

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

        private static readonly Regex JobNameRegex = new Regex(@"^[A-Z0-9_]+$", RegexOptions.Compiled);
        private static readonly Regex SgbdNameRegex = new Regex(@"^[A-Za-z0-9_.-]{1,63}$", RegexOptions.Compiled);
        private static readonly Regex EnetHostRegex = new Regex(@"^[A-Za-z0-9._-]{1,128}$", RegexOptions.Compiled);
        private static readonly Regex ActionIdentRegex = new Regex(@"^[A-Za-z][A-Za-z0-9_]*$", RegexOptions.Compiled);
        private static readonly Regex DotNetTypeRegex = new Regex(@"^[A-Za-z_][A-Za-z0-9_.]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*)?$", RegexOptions.Compiled);

        internal static bool IsValidSgbdIdentifier(string sgbd)
        {
            if (string.IsNullOrWhiteSpace(sgbd)) return false;
            string t = sgbd.Trim();
            if (t.Contains("..") || t.EndsWith(".", StringComparison.Ordinal)) return false;
            return SgbdNameRegex.IsMatch(t);
        }

        private static readonly string[] AllowedRoConfigPrefixes =
        {
            "opapi.",
            "testergui.",
            "bmw.rheingold.apimode",
            "bmw.rheingold.coreframework.istaoperation.",
            "bmw.rheingold.vehiclecommunication.",
            "bmw.rheingold.xvm."
        };

        private static readonly string[] ForbiddenRoConfigTokens =
        {
            "restart", "programming", "flash", "coding", "security", "fsc", "sfa", "exec", "command", "script",
            "remotehost", "ipaddress"
        };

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

        // 100% synchronized with Python mcp_helpers._TA_READ_ONLY_ACTIONS (SearchAction is NOT read-only!)
        private static readonly HashSet<string> ReadOnlyTestAutomationActions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ServiceHostGlobalAction", "PsdzGlobalAction", "ConfigurationChangeAction",
            "VehicleIdentificationAction", "VehicleIdentificationAndTestAction", "VehicleIdentificationByVinAction",
            "CalculateTestPlanAction", "CalculateMeasurePlanAction",
            "GenerateReportAction", "FinalizeTestAction", "CompareAction", "ZipResultAction", "WaitAction"
        };

        public WorkerSafetyGuard(string authToken, bool allowDirectWrites = false)
        {
            _authToken = (authToken ?? "").Trim();
            _allowDirectWrites = allowDirectWrites;
        }

        public static bool IsJobMutating(string job)
        {
            string j = (job ?? "").Trim().ToUpperInvariant();
            if (string.IsNullOrEmpty(j) || !JobNameRegex.IsMatch(j)) return true; // fail-closed
            return !ReadOnlyExactJobs.Contains(j);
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

        private bool IsWriteAuthorized(string reqId, string scope, string planHash, string suppliedSig, string legacyToken)
        {
            if (string.IsNullOrEmpty(_authToken))
            {
                // Standalone launch without bridge session token: strict read-only unless explicitly opted in
                return _allowDirectWrites;
            }
            string rid = (reqId ?? "").Trim();
            string ph = (planHash ?? "").Trim().ToLowerInvariant();
            string sig = (suppliedSig ?? "").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(rid) || string.IsNullOrEmpty(sig))
                return false;
            // Reject delimiter smuggling in HMAC canonical fields
            if (rid.IndexOf('|') >= 0 || ph.IndexOf('|') >= 0)
                return false;

            string expectedSig = ComputeHmacSha256Hex(_authToken, $"{rid}|{scope ?? ""}|{ph}");
            if (!FixedTimeEquals(expectedSig, sig))
                return false;

            // Reject replayed reqIds permanently (non-evicting cache; fail-closed if hard cap is ever reached)
            lock (_replayLock)
            {
                if (_usedReqIds.Count >= MaxReplayCacheEntries)
                    return false;
                if (!_usedReqIds.Add(rid))
                    return false;
            }
            return true;
        }

        private static string ComputeHmacSha256Hex(string secret, string message)
        {
            using (var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret)))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(message));
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                    sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static string ComputeSha256Hex(byte[] bytes)
        {
            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(bytes ?? new byte[0]);
                var sb = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                    sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        private static string ComputeSha256Hex(string text)
        {
            return ComputeSha256Hex(Encoding.UTF8.GetBytes(text ?? ""));
        }

        private static bool FixedTimeEquals(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++)
                diff |= a[i] ^ b[i];
            return diff == 0;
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
            if (!IsJobMutating(job))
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
            string argsSha = ComputeSha256Hex(args ?? "");
            string transportSha = ComputeSha256Hex($"{(iface ?? "").Trim().ToUpperInvariant()}|{(remoteHost ?? "").Trim().ToLowerInvariant()}");
            string scope = $"ediabas_job|{(sgbd ?? "").Trim().ToLowerInvariant()}|{(job ?? "").Trim().ToUpperInvariant()}|{argsSha}|{transportSha}|{(allowDmeWrite ? "1" : "0")}";
            if (!IsWriteAuthorized(reqId, scope, planHash, suppliedSig, legacyToken))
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

            bool hasUnsafeReparse = isUnsafeReparsePath != null
                ? isUnsafeReparsePath(configJsonPath)
                : IstaOperationBridge.HasReparsePointOnPath(configJsonPath);
            if (string.IsNullOrWhiteSpace(configJsonPath) ||
                configJsonPath.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0 ||
                IstaOperationBridge.HasUnsafePathSyntax(configJsonPath) ||
                hasUnsafeReparse)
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

            byte[] cfgBytes;
            try
            {
                var fi = new FileInfo(configJsonPath);
                if (fi.Length > 16 * 1024 * 1024)
                {
                    return Blocked(
                        "ERR_WORKER_SAFETY_BLOCKED",
                        $"WorkerSafetyGuard blocked live TestAutomation execution (config file exceeds 16 MiB cap: {fi.Length} bytes).");
                }
                cfgBytes = File.ReadAllBytes(configJsonPath);
            }
            catch (Exception ex)
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    $"WorkerSafetyGuard blocked live TestAutomation execution (unreadable config: {ex.Message}).");
            }

            string cfgSha = ComputeSha256Hex(cfgBytes);
            string expShaClean = (expectedConfigSha256 ?? "").Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(expShaClean) && !string.Equals(cfgSha, expShaClean, StringComparison.OrdinalIgnoreCase))
            {
                return Blocked(
                    "ERR_WORKER_SAFETY_BLOCKED",
                    "WorkerSafetyGuard blocked live TestAutomation execution (config SHA-256 changed on disk after approval — TOCTOU guard).");
            }

            bool isReadOnly = ClassifyTestAutomationReadOnly(cfgBytes, out List<string> nonReadActions, out string parseError, isAllowedWriteRoot);
            if (isReadOnly)
            {
                verifiedConfigBytes = cfgBytes;
                isReadOnlyConfig = true;
                return null;
            }

            string scope = $"ista_test_automation|{cfgSha}|{(allowMutatingTa ? "1" : "0")}";
            if (!IsWriteAuthorized(reqId, scope, planHash, suppliedSig, legacyToken) || !allowMutatingTa)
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

        private static readonly HashSet<string> BenignMetadataKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "description", "name", "comment", "notes", "timestamp", "created", "createdutc", "date", "time", "interface", "vciinterface", "vcitype"
        };

        private static bool HasUnsafeRoParameterValue(object val, string currentKey = "")
        {
            if (val == null) return false;
            if (val is string sv)
            {
                string s = sv.Trim();
                if (s.Length == 0) return false;
                if (s.IndexOf('\0') >= 0) return true;
                string norm = s.Replace('/', '\\');
                if (norm.StartsWith("\\\\", StringComparison.Ordinal)) return true; // Block UNC / SMB / device paths (NTLMv2 leak!)
                if (norm.Contains("..\\") || norm.Contains("\\..") || norm == "..") return true;
                bool isBenignMeta = !string.IsNullOrEmpty(currentKey) && BenignMetadataKeys.Contains(currentKey);
                if (norm.Length >= 2 && char.IsLetter(norm[0]) && norm[1] == ':')
                {
                    if (norm.Length < 3 || norm[2] != '\\') return true; // Reject drive-relative "C:foo"
                    if (norm.IndexOf(':', 2) >= 0) return true; // Reject NTFS ADS
                }
                else if (!isBenignMeta && norm.IndexOf(':') >= 0 &&
                         !s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                         !s.StartsWith("https://", StringComparison.OrdinalIgnoreCase) &&
                         !s.StartsWith("tcp://", StringComparison.OrdinalIgnoreCase) &&
                         !s.StartsWith("STD:", StringComparison.OrdinalIgnoreCase) &&
                         !(System.Net.IPAddress.TryParse(s, out var ipV6) && ipV6.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6))
                {
                    return true;
                }
                return false;
            }
            if (val is IDictionary d)
            {
                foreach (DictionaryEntry kv in d)
                {
                    string ck = (kv.Key?.ToString() ?? "").Trim();
                    if (HasUnsafeRoParameterValue(kv.Value, ck)) return true;
                }
                return false;
            }
            if (val is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (HasUnsafeRoParameterValue(item, currentKey)) return true;
                }
            }
            return false;
        }

        private static readonly HashSet<string> ConfigActionMetaKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "name", "actionname", "actiontype", "type", "$type",
            "parameters", "actionparameters",
            "id", "description", "comment", "enabled",
            "timeout", "timeoutms", "timeoutsec", "continueonerror", "order",
            "globalactions", "actions", "subactions",
            "preactions", "postactions", "steps", "tasks", "children"
        };

        private static bool IsSafeRoConfigChangeAction(IDictionary dict, Func<string, bool> isAllowedWriteRoot = null)
        {
            if (HasUnsafeRoParameterValue(dict)) return false;

            var paramDicts = new List<IDictionary>();
            var siblingDict = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            foreach (DictionaryEntry kv in dict)
            {
                string rk = kv.Key?.ToString() ?? "";
                string rkTrim = rk.Trim();
                if (!string.Equals(rk, rkTrim, StringComparison.Ordinal)) return false;
                string kl = rkTrim.ToLowerInvariant();
                if (kl == "parameters" || kl == "actionparameters")
                {
                    if (kv.Value == null) continue;
                    if (!(kv.Value is IDictionary pd)) return false;
                    if (pd.Count > 0) paramDicts.Add(pd);
                }
                else if (!ConfigActionMetaKeys.Contains(kl))
                {
                    siblingDict[rk] = kv.Value;
                }
            }
            if (siblingDict.Count > 0)
                paramDicts.Add(siblingDict);
            if (paramDicts.Count == 0) return true;

            var keyValuePairs = new List<KeyValuePair<string, object>>();
            foreach (var pDict in paramDicts)
            {
                if (HasUnsafeRoParameterValue(pDict)) return false;
                string singleKey = null;
                object singleVal = null;
                bool hasKeyField = false;
                bool hasValField = false;
                foreach (DictionaryEntry kv in pDict)
                {
                    string rawPk = kv.Key?.ToString() ?? "";
                    string trimPk = rawPk.Trim();
                    if (!string.Equals(rawPk, trimPk, StringComparison.Ordinal)) return false;
                    string pk = trimPk.ToLowerInvariant();
                    if (pk == "key")
                    {
                        if (hasKeyField) return false;
                        hasKeyField = true;
                        singleKey = kv.Value?.ToString() ?? "";
                    }
                    else if (pk == "value")
                    {
                        if (hasValField) return false;
                        hasValField = true;
                        singleVal = kv.Value;
                    }
                }
                foreach (DictionaryEntry kv in pDict)
                {
                    string pk = (kv.Key?.ToString() ?? "").Trim().ToLowerInvariant();
                    if (pk == "restartfzgsimulation")
                    {
                        if (kv.Value == null) continue;
                        if (kv.Value is bool rb)
                        {
                            if (rb) return false;
                            continue;
                        }
                        if (kv.Value is string rs)
                        {
                            string rsl = rs.Trim().ToLowerInvariant();
                            if (rsl == "" || rsl == "false" || rsl == "0") continue;
                        }
                        return false;
                    }
                    if (pk == "key")
                    {
                        continue;
                    }
                    if (pk == "value" && hasKeyField)
                    {
                        continue;
                    }
                    if (pk == "configuration")
                    {
                        if (kv.Value is IDictionary cfgDict)
                        {
                            foreach (DictionaryEntry ckv in cfgDict)
                            {
                                string rawCk = ckv.Key?.ToString() ?? "";
                                if (!string.Equals(rawCk, rawCk.Trim(), StringComparison.Ordinal)) return false;
                                keyValuePairs.Add(new KeyValuePair<string, object>(rawCk, ckv.Value));
                            }
                        }
                        else if (!(kv.Value is string) && kv.Value is IEnumerable seq)
                        {
                            foreach (var item in seq)
                            {
                                if (!(item is IDictionary entry)) return false;
                                string entryKey = null;
                                object entryVal = null;
                                bool foundEntryKey = false;
                                bool foundEntryVal = false;
                                foreach (DictionaryEntry ekv in entry)
                                {
                                    string rawEk = ekv.Key?.ToString() ?? "";
                                    string ek = rawEk.Trim();
                                    if (!string.Equals(rawEk, ek, StringComparison.Ordinal)) return false;
                                    if (string.Equals(ek, "key", StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (foundEntryKey) return false;
                                        entryKey = ekv.Value?.ToString() ?? "";
                                        foundEntryKey = true;
                                    }
                                    else if (string.Equals(ek, "value", StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (foundEntryVal) return false;
                                        entryVal = ekv.Value;
                                        foundEntryVal = true;
                                    }
                                    else
                                    {
                                        // Fail closed on unexpected sibling keys inside Configuration list entries
                                        return false;
                                    }
                                }
                                if (!foundEntryKey) return false;
                                keyValuePairs.Add(new KeyValuePair<string, object>(entryKey ?? "", entryVal));
                            }
                        }
                        else
                        {
                            return false;
                        }
                    }
                    else
                    {
                        keyValuePairs.Add(new KeyValuePair<string, object>(pk, kv.Value));
                    }
                }
                if (hasKeyField)
                {
                    keyValuePairs.Add(new KeyValuePair<string, object>(singleKey ?? "", singleVal));
                }
            }

            foreach (var pair in keyValuePairs)
            {
                if (pair.Value is IDictionary || (!(pair.Value is string) && pair.Value is IEnumerable))
                    return false;
                string kl = (pair.Key ?? "").Trim().ToLowerInvariant();
                if (string.IsNullOrEmpty(kl)) return false;
                foreach (var bad in ForbiddenRoConfigTokens)
                {
                    if (kl.IndexOf(bad, StringComparison.Ordinal) >= 0) return false;
                }
                bool allowed = false;
                foreach (var pref in AllowedRoConfigPrefixes)
                {
                    if (kl.StartsWith(pref, StringComparison.Ordinal))
                    {
                        allowed = true;
                        break;
                    }
                }
                if (!allowed) return false;

                // Explicitly validate values for DefaultDirectoryForSavingFiles and EnetIp instead of blacklisting BuildTestAutomationConfig!
                if (kl == "bmw.rheingold.apimode.defaultdirectoryforsavingfiles" ||
                    kl.EndsWith(".defaultdirectoryforsavingfiles", StringComparison.Ordinal))
                {
                    if (!(pair.Value is string dirStr) || string.IsNullOrWhiteSpace(dirStr)) return false;
                    if (IstaOperationBridge.HasUnsafePathSyntax(dirStr)) return false;
                    string cleanDir = dirStr.Trim();
                    if (!IstaOperationBridge.IsDriveRootedPath(cleanDir)) return false;
                    if (isAllowedWriteRoot != null && !isAllowedWriteRoot(cleanDir)) return false;
                }
                else if (kl == "testergui.xvm_vci_enetip" || kl.EndsWith("enetip", StringComparison.Ordinal) ||
                         kl == "testergui.xvm_vci_icomip" || kl.EndsWith("icomip", StringComparison.Ordinal))
                {
                    if (!(pair.Value is string ipStr) || string.IsNullOrWhiteSpace(ipStr)) return false;
                    string cleanIp = ipStr.Trim();
                    if (!IPAddress.TryParse(cleanIp, out _) && !EnetHostRegex.IsMatch(cleanIp)) return false;
                }
            }
            return true;
        }

        private static bool HasCaseCollidingDuplicateKeys(object node, int depth)
        {
            if (depth > 16) return true; // fail-closed
            if (node == null || node is string) return false;
            if (node is IDictionary dict)
            {
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var seenTrimmed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (DictionaryEntry kv in dict)
                {
                    string k = kv.Key?.ToString() ?? "";
                    if (!seen.Add(k) || !seenTrimmed.Add(k.Trim())) return true;
                    if (HasCaseCollidingDuplicateKeys(kv.Value, depth + 1)) return true;
                }
                return false;
            }
            if (node is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (HasCaseCollidingDuplicateKeys(item, depth + 1)) return true;
                }
            }
            return false;
        }

        private static bool ScanDollarTypes(object node, List<string> outNames, int depth, ref bool unsafeConfigChange, Func<string, bool> isAllowedWriteRoot = null)
        {
            if (depth > 16) return false;
            if (node == null) return true;
            if (!(node is string) && !(node is IDictionary) && node is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (!ScanDollarTypes(item, outNames, depth + 1, ref unsafeConfigChange, isAllowedWriteRoot)) return false;
                }
                return true;
            }
            if (!(node is IDictionary dict)) return true;
            bool isConfigChangeHere = false;
            foreach (DictionaryEntry kv in dict)
            {
                string k = (kv.Key?.ToString() ?? "").ToLowerInvariant();
                if (k == "$type")
                {
                    if (!(kv.Value is string sv) || string.IsNullOrWhiteSpace(sv) || !DotNetTypeRegex.IsMatch(sv.Trim()))
                        return false;
                    string trimmed = sv.Trim();
                    outNames.Add("$type:" + trimmed);
                    string leaf = trimmed.Split(',')[0].Split('.').Last().Trim();
                    if (leaf.Equals("ConfigurationChangeAction", StringComparison.OrdinalIgnoreCase))
                        isConfigChangeHere = true;
                }
                else if (kv.Value != null && !(kv.Value is string))
                {
                    if (!ScanDollarTypes(kv.Value, outNames, depth + 1, ref unsafeConfigChange, isAllowedWriteRoot)) return false;
                }
            }
            if (isConfigChangeHere && !IsSafeRoConfigChangeAction(dict, isAllowedWriteRoot))
                unsafeConfigChange = true;
            return true;
        }

        /// <summary>
        /// Strict RFC-8259 JSON validator rejecting duplicate object keys (both exact-case AND case-insensitive,
        /// after \uXXXX unescaping), comments, single-quoted strings, unquoted keys, trailing commas, and nesting &gt; 16.
        /// Eliminates JavaScriptSerializer vs Newtonsoft.Json ObservableCollection append-on-duplicate-key mismatch!
        /// </summary>
        internal static bool ValidateStrictNoDupJson(string json, out string error)
        {
            error = "";
            if (string.IsNullOrEmpty(json)) { error = "empty JSON"; return false; }
            int pos = 0;
            int len = json.Length;

            void SkipWs()
            {
                while (pos < len)
                {
                    char c = json[pos];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
                    else break;
                }
            }

            bool ReadString(out string value, out string err)
            {
                value = "";
                err = "";
                if (pos >= len || json[pos] != '"') { err = "expected '\"'"; return false; }
                pos++;
                var sb = new StringBuilder();
                while (pos < len)
                {
                    char c = json[pos++];
                    if (c == '"') { value = sb.ToString(); return true; }
                    if (c < 0x20) { err = "unescaped control character in JSON string"; return false; }
                    if (c == '\\')
                    {
                        if (pos >= len) { err = "unterminated JSON escape"; return false; }
                        char esc = json[pos++];
                        switch (esc)
                        {
                            case '"': sb.Append('"'); break;
                            case '\\': sb.Append('\\'); break;
                            case '/': sb.Append('/'); break;
                            case 'b': sb.Append('\b'); break;
                            case 'f': sb.Append('\f'); break;
                            case 'n': sb.Append('\n'); break;
                            case 'r': sb.Append('\r'); break;
                            case 't': sb.Append('\t'); break;
                            case 'u':
                                if (pos + 4 > len) { err = "truncated \\uXXXX escape"; return false; }
                                int cp = 0;
                                for (int k = 0; k < 4; k++)
                                {
                                    char hc = json[pos++];
                                    int d = (hc >= '0' && hc <= '9') ? (hc - '0')
                                        : (hc >= 'a' && hc <= 'f') ? (hc - 'a' + 10)
                                        : (hc >= 'A' && hc <= 'F') ? (hc - 'A' + 10) : -1;
                                    if (d < 0) { err = "invalid hex in \\uXXXX escape"; return false; }
                                    cp = (cp << 4) | d;
                                }
                                sb.Append((char)cp);
                                break;
                            default:
                                err = $"invalid JSON escape '\\{esc}'";
                                return false;
                        }
                    }
                    else
                    {
                        sb.Append(c);
                    }
                }
                err = "unterminated JSON string";
                return false;
            }

            bool ParseValue(int depth, out string err)
            {
                err = "";
                if (depth > 16) { err = "JSON nesting depth exceeded (>16)"; return false; }
                SkipWs();
                if (pos >= len) { err = "unexpected end of JSON"; return false; }
                char c = json[pos];
                if (c == '{')
                {
                    pos++;
                    SkipWs();
                    if (pos < len && json[pos] == '}') { pos++; return true; }
                    var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var seenTrimmedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    while (true)
                    {
                        SkipWs();
                        if (!ReadString(out string key, out err)) return false;
                        if (!seenKeys.Add(key) || !seenTrimmedKeys.Add(key.Trim()))
                        {
                            err = $"duplicate, case-colliding, or whitespace-colliding JSON key '{key}'";
                            return false;
                        }
                        SkipWs();
                        if (pos >= len || json[pos] != ':') { err = "expected ':' after JSON object key"; return false; }
                        pos++;
                        if (!ParseValue(depth + 1, out err)) return false;
                        SkipWs();
                        if (pos >= len) { err = "unterminated JSON object"; return false; }
                        if (json[pos] == ',') { pos++; continue; }
                        if (json[pos] == '}') { pos++; return true; }
                        err = "expected ',' or '}' in JSON object";
                        return false;
                    }
                }
                if (c == '[')
                {
                    pos++;
                    SkipWs();
                    if (pos < len && json[pos] == ']') { pos++; return true; }
                    while (true)
                    {
                        if (!ParseValue(depth + 1, out err)) return false;
                        SkipWs();
                        if (pos >= len) { err = "unterminated JSON array"; return false; }
                        if (json[pos] == ',') { pos++; continue; }
                        if (json[pos] == ']') { pos++; return true; }
                        err = "expected ',' or ']' in JSON array";
                        return false;
                    }
                }
                if (c == '"')
                {
                    return ReadString(out _, out err);
                }
                if (c == 't' && pos + 4 <= len && string.CompareOrdinal(json, pos, "true", 0, 4) == 0) { pos += 4; return true; }
                if (c == 'f' && pos + 5 <= len && string.CompareOrdinal(json, pos, "false", 0, 5) == 0) { pos += 5; return true; }
                if (c == 'n' && pos + 4 <= len && string.CompareOrdinal(json, pos, "null", 0, 4) == 0) { pos += 4; return true; }
                if (c == '-' || (c >= '0' && c <= '9'))
                {
                    if (c == '-') pos++;
                    if (pos >= len || json[pos] < '0' || json[pos] > '9') { err = "invalid JSON number"; return false; }
                    if (json[pos] == '0') pos++;
                    else while (pos < len && json[pos] >= '0' && json[pos] <= '9') pos++;
                    if (pos < len && json[pos] == '.')
                    {
                        pos++;
                        if (pos >= len || json[pos] < '0' || json[pos] > '9') { err = "invalid JSON fraction"; return false; }
                        while (pos < len && json[pos] >= '0' && json[pos] <= '9') pos++;
                    }
                    if (pos < len && (json[pos] == 'e' || json[pos] == 'E'))
                    {
                        pos++;
                        if (pos < len && (json[pos] == '+' || json[pos] == '-')) pos++;
                        if (pos >= len || json[pos] < '0' || json[pos] > '9') { err = "invalid JSON exponent"; return false; }
                        while (pos < len && json[pos] >= '0' && json[pos] <= '9') pos++;
                    }
                    return true;
                }
                err = $"unexpected JSON token '{c}'";
                return false;
            }

            if (!ParseValue(0, out error)) return false;
            SkipWs();
            if (pos != len) { error = "trailing data after JSON root"; return false; }
            return true;
        }

        private static bool ClassifyTestAutomationReadOnly(
            byte[] cfgBytes,
            out List<string> nonReadActions,
            out string parseError,
            Func<string, bool> isAllowedWriteRoot = null)
        {
            nonReadActions = new List<string>();
            parseError = "";
            if (cfgBytes == null || cfgBytes.Length == 0)
            {
                parseError = "empty config file";
                return false;
            }
            try
            {
                string raw = Encoding.UTF8.GetString(cfgBytes);
                if (raw.Length > 0 && raw[0] == '\uFEFF')
                    raw = raw.Substring(1);
                if (!ValidateStrictNoDupJson(raw, out string strictErr))
                {
                    parseError = "strict JSON validation failed: " + strictErr;
                    return false;
                }
                var ser = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
                object root = ser.DeserializeObject(raw);
                if (!(root is Dictionary<string, object> dict))
                {
                    parseError = "JSON root is not an object";
                    return false;
                }
                if (HasCaseCollidingDuplicateKeys(dict, 0))
                {
                    parseError = "case-colliding duplicate JSON keys or excessive nesting detected";
                    return false;
                }
                // Reject external Configuration file reference in root
                foreach (var kv in dict)
                {
                    if (string.Equals(kv.Key, "configuration", StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                    {
                        if (kv.Value is string cs && string.IsNullOrWhiteSpace(cs)) continue;
                        if (kv.Value is IDictionary cd && cd.Count == 0) continue;
                        parseError = "external Configuration reference is not allowed in read-only mode";
                        return false;
                    }
                }
                var actionNames = new List<string>();
                bool unsafeConfigChange = false;
                if (!ScanDollarTypes(dict, actionNames, 0, ref unsafeConfigChange, isAllowedWriteRoot))
                {
                    parseError = "invalid or deeply nested $type annotation";
                    return false;
                }
                if (!CollectActionNames(dict, actionNames, false, 0, ref unsafeConfigChange, isAllowedWriteRoot))
                {
                    parseError = "invalid action declaration (e.g. numeric/non-string ActionType) or nesting limit exceeded";
                    return false;
                }
                if (actionNames.Count == 0)
                {
                    parseError = "no actions declared in config";
                    return false;
                }
                if (unsafeConfigChange)
                {
                    nonReadActions.Add("ConfigurationChangeAction(unsafe_parameters)");
                }
                foreach (var rawName in actionNames)
                {
                    string baseName;
                    if (rawName.StartsWith("$type:", StringComparison.Ordinal))
                    {
                        string tSpec = rawName.Substring(6);
                        baseName = tSpec.Split(',')[0].Split('.').Last().Trim();
                    }
                    else
                    {
                        // Strict exact ASCII identifier — NEVER Split(',') (defeats .NET Enum.Parse bitwise-OR bypass!)
                        if (!ActionIdentRegex.IsMatch(rawName))
                        {
                            nonReadActions.Add(rawName);
                            continue;
                        }
                        baseName = rawName;
                    }
                    if (!ReadOnlyTestAutomationActions.Contains(baseName))
                        nonReadActions.Add(rawName);
                }
                return nonReadActions.Count == 0;
            }
            catch (Exception ex)
            {
                parseError = ex.Message;
                return false;
            }
        }

        private static bool CollectActionNames(
            object node,
            List<string> outNames,
            bool inActionList,
            int depth,
            ref bool unsafeConfigChange,
            Func<string, bool> isAllowedWriteRoot = null)
        {
            if (depth > 16) return false; // fail-closed on excessive nesting
            if (node == null) return !inActionList;
            // JavaScriptSerializer deserializes JSON arrays as ArrayList (or object[]): walk ANY non-string, non-dict IEnumerable!
            if (!(node is string) && !(node is IDictionary) && node is IEnumerable seq)
            {
                foreach (var item in seq)
                {
                    if (inActionList && !(item is IDictionary)) return false;
                    if (!CollectActionNames(item, outNames, inActionList, depth + 1, ref unsafeConfigChange, isAllowedWriteRoot))
                        return false;
                }
                return true;
            }
            if (!(node is IDictionary dict)) return !inActionList;

            bool foundActionHere = false;
            bool isConfigChangeHere = false;
            foreach (DictionaryEntry kv in dict)
            {
                string k = (kv.Key?.ToString() ?? "").ToLowerInvariant();
                if (k == "actiontype" || k == "$type" || (inActionList && k == "type"))
                {
                    if (!(kv.Value is string sv) || string.IsNullOrWhiteSpace(sv))
                        return false; // Fail-closed on numeric enum (e.g. ActionType: 108) or null!
                    string t = sv.Trim();
                    if (k == "$type")
                    {
                        if (!DotNetTypeRegex.IsMatch(t)) return false;
                        outNames.Add("$type:" + t);
                        string leaf = t.Split(',')[0].Split('.').Last().Trim();
                        if (leaf.Equals("ConfigurationChangeAction", StringComparison.OrdinalIgnoreCase))
                            isConfigChangeHere = true;
                    }
                    else
                    {
                        if (!ActionIdentRegex.IsMatch(t)) return false;
                        outNames.Add(t);
                        if (t.Equals("ConfigurationChangeAction", StringComparison.OrdinalIgnoreCase))
                            isConfigChangeHere = true;
                    }
                    foundActionHere = true;
                }
                if (k == "actionname" || (inActionList && k == "name"))
                {
                    if (!(kv.Value is string nv) || string.IsNullOrWhiteSpace(nv))
                        return false; // Fail-closed on numeric enum (e.g. Name: 108) or null!
                    string t = nv.Trim();
                    if (!ActionIdentRegex.IsMatch(t)) return false;
                    outNames.Add(t);
                    if (t.Equals("ConfigurationChangeAction", StringComparison.OrdinalIgnoreCase))
                        isConfigChangeHere = true;
                    foundActionHere = true;
                }
            }

            if (inActionList && !foundActionHere)
                return false;
            if (isConfigChangeHere && !IsSafeRoConfigChangeAction(dict, isAllowedWriteRoot))
                unsafeConfigChange = true;
            if (!isConfigChangeHere && HasUnsafeRoParameterValue(dict))
                unsafeConfigChange = true;

            foreach (DictionaryEntry kv in dict)
            {
                string k = (kv.Key?.ToString() ?? "").ToLowerInvariant();
                if (k == "globalactions" || k == "actions" || k == "subactions" ||
                    k == "preactions" || k == "postactions" || k == "steps" || k == "tasks" || k == "children")
                {
                    if (!CollectActionNames(kv.Value, outNames, true, depth + 1, ref unsafeConfigChange, isAllowedWriteRoot))
                        return false;
                }
                else if (kv.Value is IDictionary || (!(kv.Value is string) && kv.Value is IEnumerable))
                {
                    if (!CollectActionNames(kv.Value, outNames, false, depth + 1, ref unsafeConfigChange, isAllowedWriteRoot))
                        return false;
                }
            }
            return true;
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

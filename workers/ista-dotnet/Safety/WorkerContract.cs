using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace BmwIstaBridge
{
    /// <summary>
    /// The message contract with the Python client: protocol version, command classes, the `hello` reply and the check of every
    /// request before its command runs. Keep identical to worker_contract.py and contracts/worker/ (a test compares them).
    /// The HMAC checks of WorkerSafetyGuard follow after this one and are independent of it.
    /// </summary>
    internal static class WorkerContract
    {
        internal const int ProtocolVersion = 1;
        internal const int MinProtocolVersion = 1;
        // Doctor looks for this text in the executable to recognise an outdated build.
        private const string ContractMarker = "bmw-ai-bridge-worker-contract/1";
        private const string VersionField = "protocol_version";

        private static readonly Regex RequestIdRegex = new Regex(@"^[A-Za-z0-9_-]{1,64}\z", RegexOptions.Compiled);

        internal static readonly Dictionary<string, string> Commands = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["hello"] = "lifecycle",
            ["shutdown"] = "lifecycle",
            ["ediabas_end"] = "lifecycle",
            ["ping"] = "offline_read",
            ["db_health"] = "offline_read",
            ["db_query"] = "offline_read",
            ["sgbd_catalog"] = "offline_read",
            ["sgbd_inspect_job"] = "offline_read",
            ["sgbd_inspect_table"] = "offline_read",
            ["ediabas_lookup_dtc"] = "offline_read",
            ["abl_catalog"] = "offline_read",
            ["abl_inspect"] = "offline_read",
            ["ista_op_inspect"] = "offline_read",
            ["ista_read_sessions"] = "offline_read",
            ["ista_parse_ta_result"] = "offline_read",
            ["ista_build_ta_config"] = "offline_write",
            ["enet_discover"] = "live_read",
            ["ediabas_init"] = "live_read",
            ["ediabas_job"] = "mutating",
            ["ista_test_automation"] = "mutating"
        };

        internal static Dictionary<string, object> Hello(bool dcanWorker)
        {
            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["contract"] = ContractMarker,
                ["worker"] = "ista-dotnet",
                ["build"] = typeof(WorkerContract).Module.ModuleVersionId.ToString("N").Substring(0, 12),
                ["arch"] = IntPtr.Size == 4 ? "x86" : "x64",
                ["dcan"] = dcanWorker,
                ["protocol_min"] = MinProtocolVersion,
                ["protocol_max"] = ProtocolVersion,
                ["commands"] = Commands
            };
        }

        /// <summary>
        /// Returns null when the request may run, otherwise the refusal. A session or process may always end, so lifecycle
        /// commands need neither id nor version. Without a version only offline_read commands run, because an old client cannot
        /// know what a newer worker does with anything stronger.
        /// </summary>
        internal static Dictionary<string, object> Refuse(Dictionary<string, object> req)
        {
            string cmd = req.TryGetValue("cmd", out object rawCmd) ? rawCmd as string : null;
            if (string.IsNullOrEmpty(cmd))
                return Refusal("ERR_WORKER_REQUEST_INVALID", "The request has no command.");
            Commands.TryGetValue(cmd, out string commandClass);
            if (commandClass == "lifecycle")
                return null;
            if (!req.TryGetValue("id", out object rawId) || !(rawId is string id) || !RequestIdRegex.IsMatch(id))
                return Refusal("ERR_WORKER_REQUEST_INVALID", $"The request for '{cmd}' has no valid id, so its reply could not be matched.");
            if (req.TryGetValue("params", out object rawParams) && !(rawParams is Dictionary<string, object>))
                return Refusal("ERR_WORKER_REQUEST_INVALID", $"The parameters of the request for '{cmd}' are not an object.");
            bool hasVersion = req.TryGetValue(VersionField, out object rawVersion);
            if (hasVersion && !(rawVersion is int) && !(rawVersion is long))
                return Refusal("ERR_WORKER_REQUEST_INVALID", $"The protocol version of the request for '{cmd}' is not an integer.");
            if (hasVersion)
            {
                long version = Convert.ToInt64(rawVersion);
                if (version < MinProtocolVersion || version > ProtocolVersion)
                    return Refusal("ERR_WORKER_PROTOCOL_INCOMPATIBLE",
                        $"The request for '{cmd}' uses protocol version {version}; this worker supports {MinProtocolVersion} to {ProtocolVersion}.");
            }
            if (commandClass == null)
                return Refusal("ERR_WORKER_COMMAND_UNKNOWN", $"Unknown cmd: {cmd}");
            if (!hasVersion && commandClass != "offline_read")
                return Refusal("ERR_WORKER_PROTOCOL_INCOMPATIBLE", $"The request for '{cmd}' states no protocol version.");
            return null;
        }

        /// <summary>Copies the envelope of the request into its reply.</summary>
        internal static void Stamp(Dictionary<string, object> res, Dictionary<string, object> req)
        {
            if (req.TryGetValue(VersionField, out object version) && (version is int || version is long))
            {
                res[VersionField] = version;
                res["cmd"] = req.TryGetValue("cmd", out object cmd) ? cmd as string : null;
            }
        }

        internal static Dictionary<string, object> Refusal(string errorCode, string error)
        {
            return new Dictionary<string, object>
            {
                ["ok"] = false,
                ["blocked_by_worker_guard"] = true,
                ["error_code"] = errorCode,
                ["execution_outcome"] = "NOT_SENT",
                ["error"] = error
            };
        }
    }
}

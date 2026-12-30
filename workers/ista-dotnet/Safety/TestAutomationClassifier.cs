using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace BmwIstaBridge
{
    /// <summary>
    /// Strict RFC-8259 duplicate/shadow-key JSON validator and read-only action classifier
    /// for ISTA+ TestAutomation SimulationConfig payloads.
    /// </summary>
    internal static class TestAutomationClassifier
    {
        private static readonly Regex EnetHostRegex = new Regex(@"^[A-Za-z0-9._-]{1,128}$", RegexOptions.Compiled);
        private static readonly Regex ActionIdentRegex = new Regex(@"^[A-Za-z][A-Za-z0-9_]*$", RegexOptions.Compiled);
        private static readonly Regex DotNetTypeRegex = new Regex(@"^[A-Za-z_][A-Za-z0-9_.]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*)?$", RegexOptions.Compiled);

        // Exact keys, never prefixes: neighbours such as VehicleCommunication.ECUKom.EcuPath or Ediabas.IFHServerPath make
        // ISTA load other ECU files or start another server, so a job named like a read could write.
        // Keep identical to _TA_ALLOWED_RO_CONFIG_KEYS in mcp_helpers/ta_classifier.py.
        private static readonly HashSet<string> AllowedRoConfigKeys = new HashSet<string>(StringComparer.Ordinal)
        {
            "opapi.usenetworkvehicleconnections",
            "testergui.xvm_vci_defaultinterfacetype",
            "testergui.xvm_vci_enetip",
            "testergui.xvm_vci_icomip",
            "bmw.rheingold.apimode",
            "bmw.rheingold.apimode.defaultdirectoryforsavingfiles",
            "bmw.rheingold.apimode.vehiclesavepath"
        };

        private static readonly string[] ForbiddenRoConfigTokens =
        {
            "restart", "programming", "flash", "coding", "security", "fsc", "sfa", "exec", "command", "script",
            "remotehost", "ipaddress"
        };

        // 100% synchronized with Python mcp_helpers._TA_READ_ONLY_ACTIONS (SearchAction is NOT read-only!)
        private static readonly HashSet<string> ReadOnlyTestAutomationActions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ServiceHostGlobalAction", "PsdzGlobalAction", "ConfigurationChangeAction",
            "VehicleIdentificationAction", "VehicleIdentificationAndTestAction", "VehicleIdentificationByVinAction",
            "CalculateTestPlanAction", "CalculateMeasurePlanAction",
            "GenerateReportAction", "GenerateVehicleReportAction", "FinalizeTestAction", "CompareAction", "ZipResultAction", "WaitAction"
        };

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
                if (!AllowedRoConfigKeys.Contains(kl)) return false;
                // ISTA expands %VAR% after this check, so the value seen here would not be the value used.
                if (pair.Value is string rawVal && rawVal.IndexOf('%') >= 0) return false;

                // Explicitly validate values for directory-path keys and EnetIp/IcomIp instead of blacklisting BuildTestAutomationConfig!
                if (kl == "bmw.rheingold.apimode.defaultdirectoryforsavingfiles" ||
                    kl.EndsWith(".defaultdirectoryforsavingfiles", StringComparison.Ordinal) ||
                    kl == "bmw.rheingold.apimode.vehiclesavepath" ||
                    kl.EndsWith(".vehiclesavepath", StringComparison.Ordinal) ||
                    kl == "destinationdirectory" ||
                    kl.EndsWith(".destinationdirectory", StringComparison.Ordinal))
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

        internal static bool ClassifyTestAutomationReadOnly(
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
    }
}

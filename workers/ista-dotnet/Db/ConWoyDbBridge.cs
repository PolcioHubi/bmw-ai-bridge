using System;
using System.Collections.Generic;
using System.Data.SQLite;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace BmwIstaBridge
{
    /// <summary>
    /// Clean read-only ISTA+ 4.39+ SQLiteDBs health &amp; query bridge with strict `using` disposal,
    /// active sqlite3_interrupt query timeout enforcement, and zero-allocation BLOB inspection.
    /// </summary>
    public sealed class ConWoyDbBridge : IDisposable
    {
        private const int DefaultCommandTimeoutSeconds = 15;
        private const int MaxTextCellChars = 65536;
        private static readonly Regex SafeLangRegex = new Regex(@"^[A-Z0-9_]{2,16}$", RegexOptions.Compiled);

        // Note: SQLite's read-only scalar REPLACE(str, a, b) is allowed; only write statements
        // (`REPLACE INTO ...`, `OR REPLACE`, or statement-start `REPLACE`) are blocked!
        private static readonly Regex ForbiddenWriteKeywords = new Regex(
            @"(?:\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|VACUUM|REINDEX|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE|LOAD_EXTENSION)\b|\bOR\s+REPLACE\b|\bREPLACE\s+INTO\b|^\s*REPLACE\b)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex PragmaQueryRegex = new Regex(
            @"^PRAGMA\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*(\([^)]*\)))?\s*;?$",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly HashSet<string> AllowedArgPragmas = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo", "foreign_key_list"
        };

        private static readonly HashSet<string> AllowedReadOnlyPragmas = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo", "foreign_key_list",
            "database_list", "compile_options", "encoding", "page_size", "user_version", "schema_version",
            "query_only", "collation_list", "function_list", "module_list", "pragma_list",
            "freelist_count", "page_count", "journal_mode", "synchronous", "foreign_keys"
        };

        private readonly string _sqliteDir;
        private readonly string _language;

        public ConWoyDbBridge(string istaHome, string language = "ENGB", string sqliteDir = "")
        {
            _sqliteDir = string.IsNullOrWhiteSpace(sqliteDir)
                ? Path.Combine(istaHome, "SQLiteDBs")
                : sqliteDir.Trim();
            string cleanLang = string.IsNullOrWhiteSpace(language) ? "ENGB" : language.Trim().ToUpperInvariant();
            if (!SafeLangRegex.IsMatch(cleanLang))
                throw new ArgumentException($"Invalid ISTA language code: '{language}'");
            _language = cleanLang;
        }

        private SQLiteConnection OpenUnencrypted(string fileName)
        {
            string p = Path.Combine(_sqliteDir, fileName);
            if (!File.Exists(p))
                throw new FileNotFoundException($"ISTA SQLite DB not found: {p}");
            var csb = new SQLiteConnectionStringBuilder
            {
                DataSource = p,
                ReadOnly = true,
                Pooling = false
            };
            var conn = new SQLiteConnection(csb.ConnectionString);
            try
            {
                conn.Open();
                conn.EnableExtensions(false);
                using (var pragmaCmd = conn.CreateCommand())
                {
                    pragmaCmd.CommandTimeout = DefaultCommandTimeoutSeconds;
                    pragmaCmd.CommandText = "PRAGMA query_only = ON;";
                    pragmaCmd.ExecuteNonQuery();
                }
                return conn;
            }
            catch
            {
                conn.Dispose();
                throw;
            }
        }

        private static int SkipWhitespaceAndComments(string sql, int idx)
        {
            int n = sql.Length;
            while (idx < n)
            {
                if (char.IsWhiteSpace(sql[idx]))
                {
                    idx++;
                    continue;
                }
                if (sql[idx] == '-' && idx + 1 < n && sql[idx + 1] == '-')
                {
                    idx += 2;
                    while (idx < n && sql[idx] != '\n' && sql[idx] != '\r') idx++;
                    continue;
                }
                if (sql[idx] == '/' && idx + 1 < n && sql[idx + 1] == '*')
                {
                    idx += 2;
                    while (idx + 1 < n && !(sql[idx] == '*' && sql[idx + 1] == '/')) idx++;
                    if (idx + 1 < n) idx += 2;
                    else idx = n;
                    continue;
                }
                break;
            }
            return idx;
        }

        /// <summary>
        /// Strips SQL single-quoted string literals and SQL comments (-- and /* */)
        /// so keyword and stacked-statement validation cannot be bypassed or falsely tripped by string contents.
        /// </summary>
        private static string StripSqlLiteralsAndComments(string sql)
        {
            if (string.IsNullOrEmpty(sql)) return "";
            var sb = new StringBuilder(sql.Length);
            int i = 0;
            int n = sql.Length;
            while (i < n)
            {
                char c = sql[i];
                // Single-quoted string literal
                if (c == '\'')
                {
                    sb.Append(' ');
                    i++;
                    while (i < n)
                    {
                        if (sql[i] == '\'')
                        {
                            if (i + 1 < n && sql[i + 1] == '\'')
                            {
                                i += 2;
                                continue;
                            }
                            i++;
                            break;
                        }
                        i++;
                    }
                    continue;
                }
                // Double-quoted identifier / string literal
                if (c == '"')
                {
                    i++;
                    var ident = new StringBuilder();
                    while (i < n)
                    {
                        if (sql[i] == '"')
                        {
                            if (i + 1 < n && sql[i + 1] == '"')
                            {
                                ident.Append('"');
                                i += 2;
                                continue;
                            }
                            i++;
                            break;
                        }
                        ident.Append(sql[i]);
                        i++;
                    }
                    // If followed by '(' (even after comments), preserve function name so "load_extension"/*x*/('y') is inspected!
                    int look = SkipWhitespaceAndComments(sql, i);
                    if (look < n && sql[look] == '(')
                        sb.Append(' ').Append(ident).Append(' ');
                    else
                        sb.Append(' ');
                    continue;
                }
                // Bracket-quoted identifier [col]
                if (c == '[')
                {
                    i++;
                    var ident = new StringBuilder();
                    while (i < n && sql[i] != ']')
                    {
                        ident.Append(sql[i]);
                        i++;
                    }
                    if (i < n) i++;
                    int look = SkipWhitespaceAndComments(sql, i);
                    if (look < n && sql[look] == '(')
                        sb.Append(' ').Append(ident).Append(' ');
                    else
                        sb.Append(' ');
                    continue;
                }
                // Backtick-quoted identifier `col`
                if (c == '`')
                {
                    i++;
                    var ident = new StringBuilder();
                    while (i < n)
                    {
                        if (sql[i] == '`')
                        {
                            if (i + 1 < n && sql[i + 1] == '`')
                            {
                                ident.Append('`');
                                i += 2;
                                continue;
                            }
                            i++;
                            break;
                        }
                        ident.Append(sql[i]);
                        i++;
                    }
                    int look = SkipWhitespaceAndComments(sql, i);
                    if (look < n && sql[look] == '(')
                        sb.Append(' ').Append(ident).Append(' ');
                    else
                        sb.Append(' ');
                    continue;
                }
                // Line comment --
                if (c == '-' && i + 1 < n && sql[i + 1] == '-')
                {
                    sb.Append(' ');
                    i += 2;
                    while (i < n && sql[i] != '\n' && sql[i] != '\r') i++;
                    continue;
                }
                // Block comment /* ... */
                if (c == '/' && i + 1 < n && sql[i + 1] == '*')
                {
                    sb.Append(' ');
                    i += 2;
                    while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) i++;
                    if (i + 1 < n) i += 2;
                    else break;
                    continue;
                }
                sb.Append(c);
                i++;
            }
            return sb.ToString();
        }

        private static string ValidateReadOnlySql(string sql)
        {
            if (string.IsNullOrWhiteSpace(sql))
                return "SQL query is empty.";

            string stripped = StripSqlLiteralsAndComments(sql).Trim();
            if (string.IsNullOrWhiteSpace(stripped))
                return "SQL query is empty.";

            if (!stripped.StartsWith("SELECT", StringComparison.OrdinalIgnoreCase) &&
                !stripped.StartsWith("PRAGMA", StringComparison.OrdinalIgnoreCase) &&
                !stripped.StartsWith("WITH", StringComparison.OrdinalIgnoreCase))
            {
                return "Only read-only SELECT/WITH/PRAGMA queries are allowed.";
            }

            // Reject stacked statements (any semicolon followed by non-whitespace)
            int semiIdx = stripped.IndexOf(';');
            if (semiIdx >= 0)
            {
                string afterSemi = stripped.Substring(semiIdx + 1);
                if (!string.IsNullOrWhiteSpace(afterSemi))
                    return "Stacked SQL statements are not allowed.";
            }

            // Reject write/DDL/transaction keywords
            var m = ForbiddenWriteKeywords.Match(stripped);
            if (m.Success)
                return $"Write or restricted SQL keyword not allowed: {m.Value.ToUpperInvariant()}";

            // Strict read-only PRAGMA allowlist (blocks both PRAGMA x = y AND PRAGMA x(y) write syntax)
            if (stripped.StartsWith("PRAGMA", StringComparison.OrdinalIgnoreCase))
            {
                if (stripped.IndexOf('=') >= 0)
                    return "PRAGMA write assignments are not allowed.";
                var pm = PragmaQueryRegex.Match(stripped);
                if (!pm.Success)
                    return "Only simple read-only PRAGMA introspection queries are allowed.";
                string pragmaName = pm.Groups[1].Value;
                bool hasParenArgs = pm.Groups[2].Success;
                if (hasParenArgs)
                {
                    if (!AllowedArgPragmas.Contains(pragmaName))
                        return $"PRAGMA with arguments not allowed: {pragmaName}";
                }
                else
                {
                    if (!AllowedReadOnlyPragmas.Contains(pragmaName))
                        return $"PRAGMA not in read-only allowlist: {pragmaName}";
                }
            }

            return null;
        }

        private static bool IsSqliteBitnessMismatch(Exception ex)
        {
            for (var cur = ex; cur != null; cur = cur.InnerException)
            {
                if (cur is BadImageFormatException) return true;
                if ((cur.Message ?? "").IndexOf("0x8007000B", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        private static string FormatSqliteBitnessDiagnostic(Exception ex)
        {
            string workerArch = IntPtr.Size == 4 ? "x86 (32-bit)" : "x64 (64-bit)";
            string recommendedArch = IntPtr.Size == 4 ? "x64" : "x86";
            string recommendedExe = IntPtr.Size == 4
                ? @"workers\ista-dotnet\bin\Release\net48\BmwIstaBridge.exe"
                : @"workers\ista-dotnet\bin\Release\x86\BmwIstaBridge.exe";
            string baseMsg = ex?.GetBaseException()?.Message ?? ex?.Message ?? "BadImageFormatException";
            return $"SQLite.Interop.dll bitness mismatch (BadImageFormatException 0x8007000B): current worker is {workerArch}, " +
                   $"but the ISTA installation ships an incompatible native SQLite.Interop.dll (e.g. ISTA+ 4.39.20 Standalone ships 32-bit x86 SQLite.Interop.dll only). " +
                   $"Use the {recommendedArch} worker build ('{recommendedExe}'). Original error: {baseMsg}";
        }

        public Dictionary<string, object> HealthAndSchema()
        {
            var dbs = new Dictionary<string, object>();
            int queryableOkCount = 0;
            bool sqliteRuntimeFailed = false;
            bool bitnessMismatch = false;
            string firstRuntimeError = "";

            foreach (var entry in new[]
            {
                new { Name = $"XmlValuePrimitive_{_language}", File = $"xmlvalueprimitive_{_language}.sqlite" },
                new { Name = "XmlValuePrimitive_OTHER", File = "xmlvalueprimitive_OTHER.sqlite" },
                new { Name = "StreamDataPrimitive_OTHER", File = "streamdataprimitive_OTHER.sqlite" },
                new { Name = $"StreamDataPrimitive_{_language}", File = $"streamdataprimitive_{_language}.sqlite" }
            })
            {
                try
                {
                    using (var conn = OpenUnencrypted(entry.File))
                    using (var cmd = conn.CreateCommand())
                    {
                        cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
                        cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name";
                        var tables = new List<string>();
                        using (var rdr = cmd.ExecuteReader())
                        {
                            while (rdr.Read()) tables.Add(rdr.GetString(0));
                        }
                        queryableOkCount++;
                        dbs[entry.Name] = new Dictionary<string, object>
                        {
                            ["ok"] = true,
                            ["table_count"] = tables.Count,
                            ["tables"] = tables.Take(20).ToList()
                        };
                    }
                }
                catch (FileNotFoundException ex)
                {
                    dbs[entry.Name] = new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["missing"] = true,
                        ["error"] = ex.Message
                    };
                }
                catch (Exception ex)
                {
                    sqliteRuntimeFailed = true;
                    bool isBitness = IsSqliteBitnessMismatch(ex);
                    if (isBitness) bitnessMismatch = true;
                    string errMsg = isBitness ? FormatSqliteBitnessDiagnostic(ex) : ex.Message;
                    if (string.IsNullOrEmpty(firstRuntimeError)) firstRuntimeError = errMsg;
                    var entryDict = new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error"] = errMsg
                    };
                    if (isBitness) entryDict["bitness_mismatch"] = true;
                    dbs[entry.Name] = entryDict;
                }
            }

            dbs["DiagDocDb"] = new Dictionary<string, object>
            {
                ["ok"] = File.Exists(Path.Combine(_sqliteDir, "DiagDocDb.sqlite")),
                ["mode"] = "managed_by_signed_ISTA_TestAutomation_and_IstaOperation"
            };
            dbs["ConWoyDb"] = new Dictionary<string, object>
            {
                ["ok"] = File.Exists(Path.Combine(_sqliteDir, "ConWoyDb.sqlite")),
                ["mode"] = "managed_by_signed_ISTA_TestAutomation_and_IstaOperation"
            };

            int okCount = 0;
            foreach (var kv in dbs)
            {
                if (kv.Value is Dictionary<string, object> d && d.ContainsKey("ok") && d["ok"] is bool b && b)
                    okCount++;
            }
            // NEVER report ok=true when SQLite queries/opens fail (e.g. BadImageFormatException 0x8007000B)
            // or when zero queryable SQLite DBs can be opened, even if DiagDocDb/ConWoyDb exist on disk!
            bool healthOk = queryableOkCount > 0 && !sqliteRuntimeFailed && !bitnessMismatch;
            var res = new Dictionary<string, object>
            {
                ["ok"] = healthOk,
                ["available_count"] = okCount,
                ["queryable_ok_count"] = queryableOkCount,
                ["total_count"] = dbs.Count,
                ["worker_arch"] = IntPtr.Size == 4 ? "x86" : "x64",
                ["bitness_mismatch"] = bitnessMismatch,
                ["sqlite_dir"] = _sqliteDir,
                ["language"] = _language,
                ["databases"] = dbs
            };
            if (!healthOk)
            {
                res["error"] = !string.IsNullOrEmpty(firstRuntimeError)
                    ? firstRuntimeError
                    : $"No queryable ISTA SQLite databases are available in '{_sqliteDir}'.";
            }
            return res;
        }

        public Dictionary<string, object> QuerySql(string database, string sql, int maxRows = 100)
        {
            string validationError = ValidateReadOnlySql(sql);
            if (validationError != null)
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = validationError };

            string dbKey = (database ?? "").Trim();
            string fileName;
            switch (dbKey.ToLowerInvariant())
            {
                case "xml":
                case "xmlvalueprimitive":
                case "xml_lang":
                    fileName = $"xmlvalueprimitive_{_language}.sqlite";
                    break;
                case "xml_engb":
                    fileName = "xmlvalueprimitive_ENGB.sqlite";
                    break;
                case "xml_other":
                    fileName = "xmlvalueprimitive_OTHER.sqlite";
                    break;
                case "stream":
                case "streamdataprimitive":
                case "stream_other":
                    fileName = "streamdataprimitive_OTHER.sqlite";
                    break;
                case "stream_engb":
                    fileName = "streamdataprimitive_ENGB.sqlite";
                    break;
                case "stream_lang":
                    fileName = $"streamdataprimitive_{_language}.sqlite";
                    break;
                case "diagdoc":
                case "diagdocdb":
                case "conwoy":
                case "conwoydb":
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["error"] = "DiagDocDb/ConWoyDb are encrypted and managed natively by BMW's signed TestAutomation.exe / IstaOperation.exe. Use ista_abl_session(action='test_automation') or xml/stream DBs."
                    };
                default:
                    return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Unknown database: {database}" };
            }

            var rows = new List<Dictionary<string, object>>();
            var columns = new List<string>();
            int limit = Math.Max(1, Math.Min(maxRows, 500));
            bool truncated = false;

            try
            {
            using (var conn = OpenUnencrypted(fileName))
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandTimeout = DefaultCommandTimeoutSeconds;
                cmd.CommandText = sql;
                var cancelLock = new object();
                bool queryFinished = false;
                int timedOutFlag = 0;
                // System.Data.SQLite ignores CommandTimeout during long sqlite3_step(): enforce real sqlite3_interrupt via Timer
                // synchronized with Dispose(WaitHandle) so conn.Cancel() can NEVER race with conn.Dispose()!
                var interruptTimer = new Timer(_ =>
                {
                    lock (cancelLock)
                    {
                        if (queryFinished) return;
                        Interlocked.Exchange(ref timedOutFlag, 1);
                        try { conn.Cancel(); } catch { }
                    }
                }, null, DefaultCommandTimeoutSeconds * 1000, Timeout.Infinite);
                try
                {
                    var charBuf = new char[MaxTextCellChars];
                    using (var rdr = cmd.ExecuteReader())
                    {
                        var usedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        for (int i = 0; i < rdr.FieldCount; i++)
                        {
                            string rawCol = rdr.GetName(i);
                            if (string.IsNullOrEmpty(rawCol)) rawCol = $"col_{i}";
                            string candidate = rawCol;
                            int suffix = 2;
                            while (!usedCols.Add(candidate))
                            {
                                candidate = $"{rawCol}_{suffix}";
                                suffix++;
                            }
                            columns.Add(candidate);
                        }
                        bool cellTruncated = false;
                        while (rdr.Read())
                        {
                            if (rows.Count >= limit)
                            {
                                truncated = true;
                                break;
                            }
                            var row = new Dictionary<string, object>();
                            for (int i = 0; i < rdr.FieldCount; i++)
                            {
                                if (rdr.IsDBNull(i))
                                {
                                    row[columns[i]] = null;
                                    continue;
                                }
                                TypeAffinity aff = rdr.GetFieldAffinity(i);
                                if (aff == TypeAffinity.Null)
                                {
                                    row[columns[i]] = null;
                                    continue;
                                }
                                // Zero-allocation BLOB size inspection based on actual per-row SQLite storage class! (#401: structured object distinguishes BLOB from plain text)
                                if (aff == TypeAffinity.Blob)
                                {
                                    long blen = rdr.GetBytes(i, 0, null, 0, 0);
                                    row[columns[i]] = new Dictionary<string, object>
                                    {
                                        ["__type"] = "blob",
                                        ["bytes"] = blen,
                                        ["preview"] = $"<BLOB {blen} bytes>"
                                    };
                                    continue;
                                }
                                // Bounded string reading based on actual per-row SQLite storage class (avoids InvalidCastException & LOH pressure)
                                if (aff == TypeAffinity.Text)
                                {
                                    long totalChars = rdr.GetChars(i, 0, null, 0, 0);
                                    int toRead = (int)Math.Min(totalChars, MaxTextCellChars);
                                    long read = toRead > 0 ? rdr.GetChars(i, 0, charBuf, 0, toRead) : 0;
                                    int len = (int)read;
                                    if (totalChars > MaxTextCellChars && len > 0 && char.IsHighSurrogate(charBuf[len - 1]))
                                        len--;
                                    string strVal = len > 0 ? new string(charBuf, 0, len) : "";
                                    if (totalChars > MaxTextCellChars)
                                    {
                                        cellTruncated = true;
                                        truncated = true;
                                        row[columns[i]] = strVal + $"... [truncated from {totalChars} chars]";
                                    }
                                    else
                                    {
                                        row[columns[i]] = strVal;
                                    }
                                    continue;
                                }
                                if (aff == TypeAffinity.Int64)
                                {
                                    row[columns[i]] = rdr.GetInt64(i);
                                    continue;
                                }
                                if (aff == TypeAffinity.Double)
                                {
                                    double d = rdr.GetDouble(i);
                                    row[columns[i]] = (double.IsNaN(d) || double.IsInfinity(d))
                                        ? d.ToString(System.Globalization.CultureInfo.InvariantCulture)
                                        : (object)d;
                                    continue;
                                }
                                object v = rdr.GetValue(i);
                                if (v is byte[] bytes)
                                {
                                    row[columns[i]] = new Dictionary<string, object>
                                    {
                                        ["__type"] = "blob",
                                        ["bytes"] = bytes.Length,
                                        ["preview"] = $"<BLOB {bytes.Length} bytes>"
                                    };
                                }
                                else if (v is string strVal && strVal.Length > MaxTextCellChars)
                                {
                                    cellTruncated = true;
                                    truncated = true;
                                    row[columns[i]] = strVal.Substring(0, MaxTextCellChars) + $"... [truncated from {strVal.Length} chars]";
                                }
                                else if (v is double d && (double.IsNaN(d) || double.IsInfinity(d)))
                                {
                                    row[columns[i]] = d.ToString(System.Globalization.CultureInfo.InvariantCulture);
                                }
                                else if (v is float f && (float.IsNaN(f) || float.IsInfinity(f)))
                                {
                                    row[columns[i]] = f.ToString(System.Globalization.CultureInfo.InvariantCulture);
                                }
                                else
                                {
                                    row[columns[i]] = v;
                                }
                            }
                            rows.Add(row);
                        }
                        if (cellTruncated)
                            truncated = true;
                    }
                }
                catch (SQLiteException ex) when (Volatile.Read(ref timedOutFlag) != 0)
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["timed_out"] = true,
                        ["error"] = $"SQLite query exceeded {DefaultCommandTimeoutSeconds}s timeout and was interrupted ({ex.Message})."
                    };
                }
                catch (SQLiteException ex)
                {
                    return new Dictionary<string, object>
                    {
                        ["ok"] = false,
                        ["database"] = dbKey,
                        ["error"] = $"SQLite query failed: {ex.Message}"
                    };
                }
                finally
                {
                    lock (cancelLock)
                    {
                        queryFinished = true;
                    }
                    using (var timerDone = new ManualResetEvent(false))
                    {
                        try
                        {
                            if (interruptTimer.Dispose(timerDone))
                                timerDone.WaitOne(2000);
                        }
                        catch { }
                    }
                }
            }
            }
            catch (FileNotFoundException ex)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["database"] = dbKey,
                    ["error"] = ex.Message
                };
            }
            catch (SQLiteException ex)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["database"] = dbKey,
                    ["error"] = $"Failed to open SQLite database '{dbKey}': {ex.Message}"
                };
            }
            catch (Exception ex) when (IsSqliteBitnessMismatch(ex))
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["database"] = dbKey,
                    ["bitness_mismatch"] = true,
                    ["worker_arch"] = IntPtr.Size == 4 ? "x86" : "x64",
                    ["error"] = FormatSqliteBitnessDiagnostic(ex)
                };
            }

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["database"] = dbKey,
                ["columns"] = columns,
                ["row_count"] = rows.Count,
                ["truncated"] = truncated,
                ["rows"] = rows
            };
        }

        public void Dispose() { }
    }
}

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace BmwIstaBridge
{
    public sealed partial class EdiabasBridge
    {
        // Universal multi-platform core SGBDs (E/F/G/U/I/R series, petrol DME + diesel DDE + V8 dual-DME + EV/PHEV)
        private static readonly string[] CoreDtcSgbds =
        {
            // Body / Gateway / FEM / CAS / BDC / BCP
            "bdc", "bdc_g11", "bdc_g05", "bcp_sp21", "fem_20", "zgw_01", "cas", "cas4_2", "frm3", "jbbfe3r",
            // Petrol DME (I3/I4/I6/V8/V12 across E/F/G/U)
            "dme_bx8", "dme8ff_r", "dme8ff_l", "dme98_r", "dme98_l", "mevd172", "mevd172g", "msd80", "msd85",
            // Diesel DDE (B37/B47/B57/N47/N57 across E/F/G/U)
            "d70bx7a0", "d73n57a0", "d83bx7c0", "d94bx7a0", "dde701", "dde731", "dde626",
            // EV / PHEV HV powertrain
            "eme_01", "eme_i20", "sme_01", "sme_i20", "ccu_01",
            // Transmission / AWD / Chassis / Brakes / Steering
            "gsaw01", "gsaw02fh", "gsb231", "gszfb1", "gs8600", "dsc_i1", "dsc_g20", "dsc_87", "dsc_e60",
            "eps_i1", "eps_g20", "lmv_f45", "vtg_g20",
            // Cluster / Infotainment / Lighting / Climate / Safety / ADAS
            "komb25", "kombsp18", "kombsp21", "kombi87",
            "entrynav", "enavevo", "nbtevo", "hu_mgu", "hu_mgu2", "cic",
            "fle_l", "fle_r", "fle02_l", "fle02_r", "flm_01",
            "ihx_i1", "ihka_g20", "ihka87", "hkfm11", "acsm4i", "acsm5", "pma_15", "fzd_f15", "kafas20", "kafas04"
        };

        // Thread-safe caches
        private readonly object _catalogLock = new object();
        private List<SgbdCatalogEntry> _sgbdCatalogCache;
        private readonly object _prgCacheLock = new object();
        private long _prgDecodeCacheBytes;
        private readonly ConcurrentDictionary<string, PrgDecodedEntry> _prgDecodeCache =
            new ConcurrentDictionary<string, PrgDecodedEntry>(StringComparer.OrdinalIgnoreCase);

        private sealed class SgbdCatalogEntry
        {
            public string Sgbd;
            public string FileName;
            public string Kind;
            public double SizeKb;
        }

        private sealed class PrgDecodedEntry
        {
            public byte[] DecodedBytes;
            public string DecodedText;
            public DateTime LastWriteTimeUtc;
            public long FileLength;
        }

        private sealed class Best2TableEntry
        {
            public string Name;
            public uint Offset;
            public uint Cols;
            public uint Rows;
        }

        private DateTime _sgbdCacheStampUtc = DateTime.MinValue;
        private int _sgbdCacheEntryCount = -1;
        private ulong _sgbdCacheFingerprint = 0;

        private static ulong ComputeSgbdCatalogFingerprint(List<FileInfo> files)
        {
            files.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));
            unchecked
            {
                const ulong fnvOffset = 14695981039346656037UL;
                const ulong fnvPrime = 1099511628211UL;
                ulong h = fnvOffset;
                foreach (var fi in files)
                {
                    string lowerName = fi.Name.ToLowerInvariant();
                    for (int i = 0; i < lowerName.Length; i++)
                    {
                        h ^= lowerName[i];
                        h *= fnvPrime;
                    }
                    h ^= 0xFFUL;
                    h *= fnvPrime;
                    ulong len = (ulong)fi.Length;
                    for (int b = 0; b < 8; b++)
                    {
                        h ^= (len >> (b * 8)) & 0xFFUL;
                        h *= fnvPrime;
                    }
                    ulong ticks = (ulong)fi.LastWriteTimeUtc.Ticks;
                    for (int b = 0; b < 8; b++)
                    {
                        h ^= (ticks >> (b * 8)) & 0xFFUL;
                        h *= fnvPrime;
                    }
                }
                return h;
            }
        }

        private List<SgbdCatalogEntry> GetCachedSgbdCatalog()
        {
            lock (_catalogLock)
            {
                if (_sgbdCatalogCache != null && Directory.Exists(_ecuDir))
                {
                    try
                    {
                        var dirStamp = Directory.GetLastWriteTimeUtc(_ecuDir);
                        var curFiles = new List<FileInfo>();
                        foreach (var p in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly)
                            .Concat(Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly)))
                        {
                            curFiles.Add(new FileInfo(p));
                        }
                        ulong curFp = ComputeSgbdCatalogFingerprint(curFiles);
                        if (dirStamp == _sgbdCacheStampUtc
                            && curFiles.Count == _sgbdCacheEntryCount
                            && curFp == _sgbdCacheFingerprint)
                            return _sgbdCatalogCache;
                    }
                    catch { }
                }
                var list = new List<SgbdCatalogEntry>();
                var allFiles = new List<FileInfo>();
                if (Directory.Exists(_ecuDir))
                {
                    try { _sgbdCacheStampUtc = Directory.GetLastWriteTimeUtc(_ecuDir); } catch { }
                    foreach (var p in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly))
                    {
                        var fi = new FileInfo(p);
                        allFiles.Add(fi);
                        list.Add(new SgbdCatalogEntry
                        {
                            Sgbd = Path.GetFileNameWithoutExtension(fi.Name),
                            FileName = fi.Name,
                            Kind = "prg",
                            SizeKb = Math.Round(fi.Length / 1024.0, 1)
                        });
                    }
                    foreach (var p in Directory.EnumerateFiles(_ecuDir, "*.grp", SearchOption.TopDirectoryOnly))
                    {
                        var fi = new FileInfo(p);
                        allFiles.Add(fi);
                        list.Add(new SgbdCatalogEntry
                        {
                            Sgbd = Path.GetFileNameWithoutExtension(fi.Name),
                            FileName = fi.Name,
                            Kind = "grp",
                            SizeKb = Math.Round(fi.Length / 1024.0, 1)
                        });
                    }
                    list.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.FileName, b.FileName));
                }
                _sgbdCacheEntryCount = list.Count;
                _sgbdCacheFingerprint = ComputeSgbdCatalogFingerprint(allFiles);
                _sgbdCatalogCache = list;
                return _sgbdCatalogCache;
            }
        }

        /// <summary>
        /// Searches all .prg and .grp SGBD files in ISTA\Ecu offline (cached) and optionally extracts BEST/2 job names.
        /// </summary>
        public Dictionary<string, object> SearchSgbdCatalog(
            string query = "",
            string inspectSgbd = "",
            int limit = 50,
            bool includeGroups = true,
            string jobQuery = "",
            int jobLimit = 200)
        {
            if (!Directory.Exists(_ecuDir))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Ecu dir not found: {_ecuDir}" };

            var all = GetCachedSgbdCatalog();
            int prgCount = 0;
            int grpCount = 0;
            foreach (var item in all)
            {
                if (item.Kind == "prg") prgCount++;
                else grpCount++;
            }

            int maxMatches = Math.Max(1, Math.Min(limit, 500));
            var allMatches = all
                .Where(f => (includeGroups || f.Kind == "prg") &&
                            (string.IsNullOrWhiteSpace(query) ||
                             f.FileName.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0))
                .ToList();
            var matches = allMatches
                .Take(maxMatches)
                .Select(f => new Dictionary<string, object>
                {
                    ["sgbd"] = f.Sgbd,
                    ["file"] = f.FileName,
                    ["kind"] = f.Kind,
                    ["size_kb"] = f.SizeKb
                })
                .ToList();

            var res = new Dictionary<string, object>
            {
                ["ok"] = true,
                ["total_prg_count"] = prgCount,
                ["total_grp_count"] = includeGroups ? grpCount : 0,
                ["query"] = query,
                ["matched_count"] = allMatches.Count,
                ["truncated"] = allMatches.Count > matches.Count,
                ["matches"] = matches
            };

            if (!string.IsNullOrWhiteSpace(inspectSgbd))
            {
                bool inspectOnly = string.IsNullOrWhiteSpace(query);
                string prgPath = ResolveEcuFile(inspectSgbd);
                if (prgPath == null)
                {
                    string errMsg = $"SGBD not found in {_ecuDir}: {inspectSgbd}";
                    res["inspected_error"] = errMsg;
                    res["inspected_ok"] = false;
                    if (inspectOnly)
                    {
                        res["ok"] = false;
                        res["error"] = errMsg;
                    }
                }
                else
                {
                    var fi = new FileInfo(prgPath);
                    bool validBest2 = fi.Length >= 0x94;
                    if (validBest2)
                    {
                        try
                        {
                            byte[] hdr = new byte[(int)Math.Min(128L, fi.Length)];
                            using (var fs = new FileStream(prgPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                            {
                                fs.Read(hdr, 0, hdr.Length);
                            }
                            string hdrAscii = Encoding.ASCII.GetString(hdr);
                            if (hdrAscii.IndexOf("BEST", StringComparison.OrdinalIgnoreCase) < 0 &&
                                hdrAscii.IndexOf("EDIABAS", StringComparison.OrdinalIgnoreCase) < 0 &&
                                hdrAscii.IndexOf("@(#)", StringComparison.Ordinal) < 0)
                            {
                                validBest2 = false;
                            }
                        }
                        catch
                        {
                            validBest2 = false;
                        }
                    }
                    bool hasValidJobDir = false;
                    var allJobs = validBest2 ? ExtractBest2Jobs(prgPath, out hasValidJobDir) : new List<string>();
                    if (!validBest2 || !hasValidJobDir || allJobs.Count == 0)
                    {
                        string errMsg = $"Invalid or corrupt BEST/2 SGBD file: {Path.GetFileName(prgPath)} ({fi.Length} bytes)";
                        res["inspected_sgbd"] = Path.GetFileNameWithoutExtension(prgPath);
                        res["inspected_file"] = Path.GetFileName(prgPath);
                        res["inspected_ok"] = false;
                        res["inspected_error"] = errMsg;
                        res["total_jobs_count"] = 0;
                        res["jobs"] = new List<string>();
                        if (inspectOnly)
                        {
                            res["ok"] = false;
                            res["error"] = errMsg;
                        }
                    }
                    else
                    {
                        int maxJobs = Math.Max(1, Math.Min(jobLimit <= 0 ? 200 : jobLimit, 2000));
                        var matchedJobs = string.IsNullOrWhiteSpace(jobQuery)
                            ? allJobs
                            : allJobs.Where(j => j.IndexOf(jobQuery, StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                        res["inspected_sgbd"] = Path.GetFileNameWithoutExtension(prgPath);
                        res["inspected_file"] = Path.GetFileName(prgPath);
                        res["inspected_ok"] = true;
                        res["total_jobs_count"] = allJobs.Count;
                        res["matched_jobs_count"] = matchedJobs.Count;
                        res["jobs_truncated"] = matchedJobs.Count > maxJobs;
                        res["jobs"] = matchedJobs.Take(maxJobs).ToList();
                    }
                }
            }

            return res;
        }

        private bool TryLoadBest2File(
            string sgbd,
            int minBytes,
            out string prgPath,
            out byte[] data,
            out Dictionary<string, object> error)
        {
            prgPath = null;
            data = null;
            error = null;
            if (string.IsNullOrWhiteSpace(sgbd))
            {
                error = new Dictionary<string, object> { ["ok"] = false, ["error"] = "sgbd is required" };
                return false;
            }
            prgPath = ResolveEcuFile(sgbd);
            if (prgPath == null)
            {
                error = new Dictionary<string, object> { ["ok"] = false, ["error"] = $"SGBD not found in {_ecuDir}: {sgbd}" };
                return false;
            }
            data = File.ReadAllBytes(prgPath);
            if (data.Length < minBytes)
            {
                error = new Dictionary<string, object> { ["ok"] = false, ["error"] = $"File too small to be valid BEST/2 SGBD: {prgPath}" };
                return false;
            }
            return true;
        }

        /// <summary>
        /// Deep BEST/2 Job Info parser (header offset 0x90 -> length-prefixed XOR-0xF7 cp1252 text section).
        /// Extracts ECU header metadata plus full per-job comments, arguments (name/type/comment), and results (name/type/comment).
        /// </summary>
        public Dictionary<string, object> InspectSgbdJob(string sgbd, string jobFilter = "", int limit = 50)
        {
            if (!TryLoadBest2File(sgbd, 0x94, out string prgPath, out byte[] data, out var loadErr))
                return loadErr;

            uint infoOff = BitConverter.ToUInt32(data, 0x90);
            if (infoOff == 0 || (long)infoOff + 4L > data.Length || infoOff > (uint)int.MaxValue)
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"No BEST/2 Job Info section at 0x90 in {Path.GetFileName(prgPath)}" };

            uint declaredLen = BitConverter.ToUInt32(data, (int)infoOff);
            long avail = data.Length - ((long)infoOff + 4L);
            if (declaredLen == 0 || declaredLen > avail || declaredLen > (uint)int.MaxValue)
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = $"Invalid or truncated BEST/2 Job Info section length ({declaredLen} bytes declared, {avail} available) in {Path.GetFileName(prgPath)}"
                };
            int actualLen = (int)declaredLen;

            var decoded = new byte[actualLen];
            int srcBase = (int)(infoOff + 4);
            for (int i = 0; i < actualLen; i++)
                decoded[i] = (byte)(data[srcBase + i] ^ 0xF7);

            string infoText = Encoding.GetEncoding(1252).GetString(decoded);

            string ecu = "";
            string origin = "";
            string revision = "";
            string author = "";
            string ecuComment = "";

            var allJobs = new List<Dictionary<string, object>>();
            Dictionary<string, object> currentJob = null;
            List<Dictionary<string, object>> currentArgs = null;
            List<Dictionary<string, object>> currentResults = null;
            Dictionary<string, object> lastParam = null;
            string lastCommentField = "";

            using (var sr = new StringReader(infoText))
            {
                string rawLine;
                while ((rawLine = sr.ReadLine()) != null)
                {
                    if (rawLine.Length == 0) continue;

                    if (TryExtractTag(rawLine, "ECU:", out string v))
                    {
                        ecu = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ORIGIN:", out v))
                    {
                        origin = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "REVISION:", out v))
                    {
                        revision = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "AUTHOR:", out v))
                    {
                        author = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ECUCOMMENT:", out v))
                    {
                        ecuComment = AppendLine(ecuComment, v);
                        lastCommentField = "ecu_comment";
                    }
                    else if (TryExtractTag(rawLine, "JOBNAME:", out v))
                    {
                        currentArgs = new List<Dictionary<string, object>>();
                        currentResults = new List<Dictionary<string, object>>();
                        currentJob = new Dictionary<string, object>
                        {
                            ["name"] = v,
                            ["comment"] = "",
                            ["args"] = currentArgs,
                            ["results"] = currentResults
                        };
                        allJobs.Add(currentJob);
                        lastParam = null;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "JOBCOMMENT:", out v))
                    {
                        if (currentJob != null)
                            currentJob["comment"] = AppendLine((string)currentJob["comment"], v);
                        lastParam = null;
                        lastCommentField = "job_comment";
                    }
                    else if (TryExtractTag(rawLine, "ARG:", out v))
                    {
                        if (currentArgs != null)
                        {
                            lastParam = new Dictionary<string, object>
                            {
                                ["name"] = v,
                                ["type"] = "",
                                ["comment"] = ""
                            };
                            currentArgs.Add(lastParam);
                        }
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ARGTYPE:", out v))
                    {
                        if (lastParam != null) lastParam["type"] = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "ARGCOMMENT:", out v))
                    {
                        if (lastParam != null)
                            lastParam["comment"] = AppendLine((string)lastParam["comment"], v);
                        lastCommentField = "param_comment";
                    }
                    else if (TryExtractTag(rawLine, "RESULT:", out v))
                    {
                        if (currentResults != null)
                        {
                            lastParam = new Dictionary<string, object>
                            {
                                ["name"] = v,
                                ["type"] = "",
                                ["comment"] = ""
                            };
                            currentResults.Add(lastParam);
                        }
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "RESULTTYPE:", out v))
                    {
                        if (lastParam != null) lastParam["type"] = v;
                        lastCommentField = "";
                    }
                    else if (TryExtractTag(rawLine, "RESULTCOMMENT:", out v))
                    {
                        if (lastParam != null)
                            lastParam["comment"] = AppendLine((string)lastParam["comment"], v);
                        lastCommentField = "param_comment";
                    }
                    else
                    {
                        string trimmed = rawLine.TrimEnd();
                        if (trimmed.Length > 0)
                        {
                            if (lastCommentField == "param_comment" && lastParam != null)
                                lastParam["comment"] = AppendLine((string)lastParam["comment"], trimmed);
                            else if (lastCommentField == "job_comment" && currentJob != null)
                                currentJob["comment"] = AppendLine((string)currentJob["comment"], trimmed);
                            else if (lastCommentField == "ecu_comment")
                                ecuComment = AppendLine(ecuComment, trimmed);
                        }
                    }
                }
            }

            int cap = Math.Max(1, Math.Min(limit <= 0 ? 50 : limit, 500));
            var filtered = new List<Dictionary<string, object>>();
            int totalMatched = 0;
            bool hasFilter = !string.IsNullOrWhiteSpace(jobFilter);
            foreach (var jobObj in allJobs)
            {
                string jName = (string)jobObj["name"];
                if (!hasFilter || jName.IndexOf(jobFilter, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    totalMatched++;
                    if (filtered.Count < cap)
                        filtered.Add(jobObj);
                }
            }

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["sgbd"] = Path.GetFileNameWithoutExtension(prgPath),
                ["file"] = Path.GetFileName(prgPath),
                ["ecu"] = ecu,
                ["origin"] = origin,
                ["revision"] = revision,
                ["author"] = author,
                ["ecu_comment"] = ecuComment,
                ["total_jobs"] = allJobs.Count,
                ["matched_jobs"] = totalMatched,
                ["jobs_truncated"] = totalMatched > filtered.Count,
                ["jobs"] = filtered
            };
        }

        /// <summary>
        /// Deep BEST/2 Table Directory &amp; Row parser (header offset 0x84 -> count^0xF7F7F7F7 + 80-byte records).
        /// When tableName is empty, returns all table definitions ({name, cols, rows}).
        /// When tableName is provided, decodes all columns and matching rows (filtered by optional query, capped by limit).
        /// </summary>
        public Dictionary<string, object> InspectSgbdTable(string sgbd, string tableName = "", string query = "", int limit = 100)
        {
            if (!TryLoadBest2File(sgbd, 0x88, out string prgPath, out byte[] data, out var loadErr))
                return loadErr;

            var enc = Encoding.GetEncoding(1252);
            var tables = ParseBest2TableDirectory(data, enc);
            if (tables == null)
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"No valid BEST/2 Table Directory at 0x84 in {Path.GetFileName(prgPath)}" };

            string sgbdName = Path.GetFileNameWithoutExtension(prgPath);
            int maxItems = Math.Max(1, Math.Min(limit <= 0 ? 100 : limit, 2000));

            if (string.IsNullOrWhiteSpace(tableName))
            {
                bool hasQ = !string.IsNullOrWhiteSpace(query);
                var matchedTables = tables
                    .Where(t => !hasQ || t.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                    .ToList();
                var tableList = matchedTables
                    .Take(maxItems)
                    .Select(t => new Dictionary<string, object>
                    {
                        ["name"] = t.Name,
                        ["cols"] = (int)t.Cols,
                        ["rows"] = (int)t.Rows
                    })
                    .ToList();

                return new Dictionary<string, object>
                {
                    ["ok"] = true,
                    ["sgbd"] = sgbdName,
                    ["file"] = Path.GetFileName(prgPath),
                    ["total_tables"] = tables.Count,
                    ["matched_tables"] = matchedTables.Count,
                    ["returned_tables"] = tableList.Count,
                    ["tables_truncated"] = matchedTables.Count > tableList.Count,
                    ["tables"] = tableList
                };
            }

            var target = tables.FirstOrDefault(t => t.Name.Equals(tableName.Trim(), StringComparison.OrdinalIgnoreCase));
            if (target == null)
            {
                var suggestions = tables
                    .Where(t => t.Name.IndexOf(tableName.Trim(), StringComparison.OrdinalIgnoreCase) >= 0)
                    .Take(15)
                    .Select(t => t.Name)
                    .ToList();
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["sgbd"] = sgbdName,
                    ["error"] = $"Table '{tableName}' not found in {sgbdName}",
                    ["total_tables"] = tables.Count,
                    ["similar_tables"] = suggestions
                };
            }

            if (target.Offset == 0 || target.Offset >= (uint)data.Length || target.Offset > (uint)int.MaxValue || target.Cols == 0 || target.Cols > 500 || target.Rows > 1000000)
            {
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["sgbd"] = sgbdName,
                    ["table_name"] = target.Name,
                    ["error"] = $"Invalid table geometry (offset=0x{target.Offset:X}, cols={target.Cols}, rows={target.Rows})"
                };
            }

            int pos = (int)target.Offset;
            int colCount = (int)target.Cols;
            int totalRows = (int)target.Rows;

            // Read header row (column names) with guaranteed collision-free deduplication
            var rawColumns = new List<string>(colCount);
            var uniqueColumns = new List<string>(colCount);
            bool tableTruncated = false;
            var usedCols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int c = 0; c < colCount; c++)
            {
                string col = ReadBest2XorString(data, ref pos, enc, out bool colTrunc);
                if (colTrunc) tableTruncated = true;
                if (string.IsNullOrEmpty(col)) col = "COL_" + c;
                rawColumns.Add(col);
                string candidate = col;
                int suffix = 1;
                while (!usedCols.Add(candidate))
                {
                    candidate = col + "_" + suffix;
                    suffix++;
                }
                uniqueColumns.Add(candidate);
            }

            bool hasQuery = !string.IsNullOrWhiteSpace(query);
            var outRows = new List<Dictionary<string, object>>();
            int matchedRows = 0;

            int rowsRead = 0;
            for (int r = 0; r < totalRows; r++)
            {
                if (pos >= data.Length)
                {
                    tableTruncated = true;
                    break;
                }
                var cellVals = new string[colCount];
                bool matches = !hasQuery;
                for (int c = 0; c < colCount; c++)
                {
                    string val = ReadBest2XorString(data, ref pos, enc, out bool cellTrunc);
                    if (cellTrunc) tableTruncated = true;
                    cellVals[c] = val;
                    if (!matches && val.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)
                        matches = true;
                }
                rowsRead++;
                if (!matches) continue;
                matchedRows++;
                if (outRows.Count < maxItems)
                {
                    var rowDict = new Dictionary<string, object>(colCount);
                    for (int c = 0; c < colCount; c++)
                        rowDict[uniqueColumns[c]] = cellVals[c];
                    outRows.Add(rowDict);
                }
            }
            if (rowsRead < totalRows)
                tableTruncated = true;

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["sgbd"] = sgbdName,
                ["table_name"] = target.Name,
                ["columns"] = uniqueColumns,
                ["total_rows"] = totalRows,
                ["rows_read"] = rowsRead,
                ["matched_rows"] = matchedRows,
                ["returned_rows"] = outRows.Count,
                ["rows_truncated"] = matchedRows > outRows.Count,
                ["truncated"] = tableTruncated,
                ["incomplete"] = tableTruncated,
                ["rows"] = outRows
            };
        }

        private static List<Best2TableEntry> ParseBest2TableDirectory(byte[] data, Encoding enc)
        {
            uint tblDirOff = BitConverter.ToUInt32(data, 0x84);
            if (tblDirOff == 0 || (long)tblDirOff + 4L > data.Length || tblDirOff > (uint)int.MaxValue) return null;

            uint rawCount = BitConverter.ToUInt32(data, (int)tblDirOff);
            uint count = rawCount ^ Best2XorMask;
            if (count > 50000 || (long)tblDirOff + 4L + (long)count * 80L > data.Length)
                return null;

            var list = new List<Best2TableEntry>((int)count);
            var nameBuf = new byte[64];
            for (uint i = 0; i < count; i++)
            {
                int recOff = (int)(tblDirOff + 4 + i * 80);
                int len = 0;
                for (int j = 0; j < 64; j++)
                {
                    byte b = (byte)(data[recOff + j] ^ 0xF7);
                    if (b == 0) break;
                    nameBuf[len++] = b;
                }
                string name = len > 0 ? enc.GetString(nameBuf, 0, len).Trim() : "";
                uint off = BitConverter.ToUInt32(data, recOff + 64) ^ Best2XorMask;
                uint cols = BitConverter.ToUInt32(data, recOff + 72) ^ Best2XorMask;
                uint rows = BitConverter.ToUInt32(data, recOff + 76) ^ Best2XorMask;
                if (!string.IsNullOrEmpty(name))
                {
                    list.Add(new Best2TableEntry
                    {
                        Name = name,
                        Offset = off,
                        Cols = cols,
                        Rows = rows
                    });
                }
            }
            return list;
        }

        private static string ReadBest2XorString(byte[] data, ref int pos, Encoding enc, out bool eofTruncated)
        {
            if (pos >= data.Length)
            {
                eofTruncated = true;
                return "";
            }
            int start = pos;
            while (pos < data.Length && (byte)(data[pos] ^ 0xF7) != 0)
                pos++;
            int len = pos - start;
            if (pos < data.Length)
            {
                pos++; // skip null terminator
                eofTruncated = false;
            }
            else
            {
                // Hit EOF before finding null terminator (#117)
                eofTruncated = true;
            }
            if (len <= 0) return "";
            var tmp = new byte[len];
            for (int i = 0; i < len; i++)
                tmp[i] = (byte)(data[start + i] ^ 0xF7);
            return enc.GetString(tmp);
        }

        private static bool TryExtractTag(string line, string tag, out string value)
        {
            if (line.StartsWith(tag, StringComparison.Ordinal))
            {
                value = line.Substring(tag.Length).TrimEnd();
                return true;
            }
            value = null;
            return false;
        }

        private static string AppendLine(string existing, string addition)
        {
            if (string.IsNullOrEmpty(addition)) return existing ?? "";
            if (string.IsNullOrEmpty(existing)) return addition;
            return existing + "\n" + addition;
        }

        private PrgDecodedEntry GetDecodedPrg(string prgPath, bool allowCache)
        {
            DateTime mtimeUtc = DateTime.MinValue;
            long fileLen = -1;
            try
            {
                var fi = new FileInfo(prgPath);
                mtimeUtc = fi.LastWriteTimeUtc;
                fileLen = fi.Length;
            }
            catch { }

            if (_prgDecodeCache.TryGetValue(prgPath, out var cached)
                && cached.LastWriteTimeUtc == mtimeUtc
                && cached.FileLength == fileLen)
            {
                return cached;
            }

            var data = File.ReadAllBytes(prgPath);
            var decoded = new byte[data.Length];
            for (int i = 0; i < data.Length; i++) decoded[i] = (byte)(data[i] ^ 0xF7);
            string text = Encoding.GetEncoding(1252).GetString(decoded);

            var entry = new PrgDecodedEntry
            {
                DecodedBytes = decoded,
                DecodedText = text,
                LastWriteTimeUtc = mtimeUtc,
                FileLength = fileLen >= 0 ? fileLen : data.Length
            };

            if (allowCache)
            {
                long entryBytes = (long)decoded.Length + (long)text.Length * 2L;
                if (entryBytes <= MaxPrgDecodeCacheBytes / 2)
                {
                    lock (_prgCacheLock)
                    {
                        long oldBytes = 0;
                        if (_prgDecodeCache.TryGetValue(prgPath, out var oldEntry) && oldEntry != null)
                        {
                            oldBytes = (long)(oldEntry.DecodedBytes != null ? oldEntry.DecodedBytes.Length : 0)
                                + (long)(oldEntry.DecodedText != null ? oldEntry.DecodedText.Length : 0) * 2L;
                        }
                        if (_prgDecodeCacheBytes - oldBytes + entryBytes > MaxPrgDecodeCacheBytes)
                        {
                            _prgDecodeCache.Clear();
                            _prgDecodeCacheBytes = 0;
                        }
                        else
                        {
                            _prgDecodeCacheBytes = Math.Max(0, _prgDecodeCacheBytes - oldBytes);
                        }
                        _prgDecodeCache[prgPath] = entry;
                        _prgDecodeCacheBytes += entryBytes;
                    }
                }
            }

            return entry;
        }

        /// <summary>
        /// Offline XOR-0xF7 DTC dictionary lookup directly across BMW .prg fault tables (cached).
        /// Supports BOTH 6-hex-digit F/G/U/I-series DTCs (e.g. 8041B6, 140010) and 4-hex-digit E-series/Motorrad DTCs (e.g. 2AAF, 4530).
        /// When searchAll=true and hinted/core SGBDs yield 0 hits, scans remaining .prg files in _ecuDir.
        /// </summary>
        public Dictionary<string, object> LookupDtcInPrgs(string faultHex, string sgbdHint = "", int limit = 20, bool searchAll = false)
        {
            string norm = (faultHex ?? "").Trim().ToUpperInvariant();
            if (norm.StartsWith("0X", StringComparison.Ordinal))
                norm = norm.Substring(2);
            if (string.IsNullOrWhiteSpace(norm))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = "fault_hex is required" };
            if (!Regex.IsMatch(norm, "^[0-9A-F]{1,8}$"))
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Invalid hex DTC code: '{faultHex}' (expected 1-8 hex chars)" };

            string stripped = norm.TrimStart('0');
            if (string.IsNullOrEmpty(stripped) || stripped.Length > 6)
                return new Dictionary<string, object> { ["ok"] = false, ["error"] = $"Invalid hex DTC code: '{faultHex}' (must be a non-zero 1-6 significant hex digit BMW DTC)" };

            // Build candidate needles aligned with Python parse_fault_hex_query:
            // supports 1-digit, 4-digit, 5-digit leading-zero (e.g. 02AAF), 6-digit, and 8-digit zero-padded inputs,
            // preserving original width as exact needle first.
            var needles = new List<string>();
            void AddNeedle(string hexVal)
            {
                string n = "0x" + hexVal;
                if (!needles.Contains(n, StringComparer.OrdinalIgnoreCase))
                    needles.Add(n);
            }
            string exactNeedle = "0x" + norm;
            AddNeedle(norm);
            AddNeedle(stripped);
            if (stripped.Length <= 4)
                AddNeedle(stripped.PadLeft(4, '0'));
            if (stripped.Length <= 6)
                AddNeedle(stripped.PadLeft(6, '0'));
            AddNeedle(stripped.PadLeft(8, '0'));

            int cap = Math.Max(1, Math.Min(limit, 200));
            var targets = new List<string>();
            var searchedSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            bool usedPrgHint = false;
            if (!string.IsNullOrWhiteSpace(sgbdHint))
            {
                var p = ResolveEcuFile(sgbdHint);
                // .grp files do NOT contain DTC fault tables; fall back to CoreDtcSgbds if hint resolved to .grp or null!
                if (p != null && p.EndsWith(".prg", StringComparison.OrdinalIgnoreCase))
                {
                    targets.Add(p);
                    usedPrgHint = true;
                }
            }
            if (!usedPrgHint)
            {
                foreach (var name in CoreDtcSgbds)
                {
                    var p = Path.Combine(_ecuDir, name + ".prg");
                    if (File.Exists(p)) targets.Add(p);
                }
            }

            var hits = new List<Dictionary<string, object>>();
            int attemptedFiles = 0;
            int succeededFiles = 0;
            int failedFiles = 0;
            var readErrors = new List<string>();
            bool truncated = false;

            void TryScanPrg(string prgPath, bool allowCache)
            {
                attemptedFiles++;
                try
                {
                    bool hitCapInFile;
                    ScanPrgForDtc(prgPath, needles, exactNeedle, norm, cap, hits, allowCache, out hitCapInFile);
                    if (hitCapInFile) truncated = true;
                    succeededFiles++;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)
                {
                    failedFiles++;
                    if (readErrors.Count < 50)
                        readErrors.Add($"{Path.GetFileName(prgPath)}: {ex.Message}");
                }
            }

            for (int ti = 0; ti < targets.Count; ti++)
            {
                if (hits.Count >= cap)
                {
                    truncated = true;
                    break;
                }
                string prgPath = targets[ti];
                searchedSet.Add(prgPath);
                TryScanPrg(prgPath, allowCache: true);
            }

            bool didSearchAll = false;
            if (searchAll && Directory.Exists(_ecuDir))
            {
                bool stoppedEarly = hits.Count >= cap;
                if (stoppedEarly) truncated = true;

                // If a single PRG hint yielded fewer than cap hits, check universal CoreDtcSgbds first before scanning all 1,400+ PRGs (#122)
                if (!stoppedEarly && usedPrgHint)
                {
                    foreach (var name in CoreDtcSgbds)
                    {
                        var p = Path.Combine(_ecuDir, name + ".prg");
                        if (!File.Exists(p) || !searchedSet.Add(p)) continue;
                        if (hits.Count >= cap) { stoppedEarly = true; truncated = true; break; }
                        TryScanPrg(p, allowCache: true);
                    }
                }
                if (!stoppedEarly)
                {
                    try
                    {
                        foreach (var prgPath in Directory.EnumerateFiles(_ecuDir, "*.prg", SearchOption.TopDirectoryOnly))
                        {
                            if (searchedSet.Contains(prgPath)) continue;
                            if (hits.Count >= cap) { stoppedEarly = true; truncated = true; break; }
                            searchedSet.Add(prgPath);
                            TryScanPrg(prgPath, allowCache: false);
                        }
                    }
                    catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)
                    {
                        failedFiles++;
                        if (readErrors.Count < 50)
                            readErrors.Add($"{_ecuDir}: {ex.Message}");
                    }
                }
                didSearchAll = !stoppedEarly && !truncated && failedFiles == 0 && succeededFiles > 0;
            }

            // Rank exact matches first while preserving discovery order within each tier (P1-46)
            if (hits.Count > 1)
            {
                hits = hits
                    .OrderByDescending(h => h.ContainsKey("exact_match") && h["exact_match"] is bool em && em)
                    .Take(cap)
                    .ToList();
            }

            if (succeededFiles == 0)
            {
                string reason = !Directory.Exists(_ecuDir)
                    ? $"EDIABAS ECU directory not found: '{_ecuDir}'."
                    : (failedFiles > 0
                        ? $"All {failedFiles} attempted .prg file(s) failed to read in '{_ecuDir}'."
                        : $"No readable .prg files found to search in '{_ecuDir}'.");
                return new Dictionary<string, object>
                {
                    ["ok"] = false,
                    ["error"] = reason,
                    ["fault_hex"] = norm,
                    ["searched_sgbds"] = 0,
                    ["attempted_files"] = attemptedFiles,
                    ["succeeded_files"] = 0,
                    ["failed_files"] = failedFiles,
                    ["read_errors"] = readErrors,
                    ["truncated"] = false,
                    ["partial"] = failedFiles > 0,
                    ["searched_all"] = false,
                    ["count"] = 0,
                    ["hits"] = hits
                };
            }

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["fault_hex"] = norm,
                ["searched_sgbds"] = succeededFiles,
                ["attempted_files"] = attemptedFiles,
                ["succeeded_files"] = succeededFiles,
                ["failed_files"] = failedFiles,
                ["read_errors"] = readErrors,
                ["truncated"] = truncated,
                ["partial"] = failedFiles > 0 || truncated,
                ["searched_all"] = didSearchAll,
                ["count"] = hits.Count,
                ["hits"] = hits
            };
        }

        private void ScanPrgForDtc(
            string prgPath,
            List<string> needles,
            string exactNeedle,
            string normHex,
            int limit,
            List<Dictionary<string, object>> hits,
            bool allowCache,
            out bool hitCapInFile)
        {
            hitCapInFile = false;
            var entry = GetDecodedPrg(prgPath, allowCache);
            string text = entry.DecodedText;
            byte[] decoded = entry.DecodedBytes;
            var seenPositions = new HashSet<int>();
            foreach (var needle in needles)
            {
                bool isExact = string.Equals(needle, exactNeedle, StringComparison.OrdinalIgnoreCase);
                int idx = 0;
                while (idx < text.Length)
                {
                    int pos = text.IndexOf(needle, idx, StringComparison.OrdinalIgnoreCase);
                    if (pos < 0) break;
                    int endHex = pos + needle.Length;
                    // Require standalone NUL/control-delimited DTC table field (reject prose mentions like "code 0x8041B6 in text" and partial prefix/suffix inside longer codes)
                    bool startBoundaryOk = pos == 0 || decoded[pos - 1] < 0x20;
                    bool endBoundaryOk = endHex >= decoded.Length || decoded[endHex] < 0x20;
                    if (startBoundaryOk && endBoundaryOk && seenPositions.Add(pos))
                    {
                        var fields = ExtractNearbyStrings(decoded, pos, 260);
                        if (fields.Count >= 2 && string.Equals(fields[0], needle, StringComparison.OrdinalIgnoreCase))
                        {
                            if (hits.Count >= limit)
                            {
                                hitCapInFile = true;
                                return;
                            }
                            hits.Add(new Dictionary<string, object>
                            {
                                ["sgbd"] = Path.GetFileNameWithoutExtension(prgPath),
                                ["fault_hex"] = normHex,
                                ["matched_hex"] = needle,
                                ["exact_match"] = isExact,
                                ["fields"] = fields
                            });
                        }
                    }
                    idx = endHex;
                }
            }
        }

        private static readonly Regex DtcCodeTokenRx = new Regex(@"^0x[0-9A-Fa-f]{1,8}\b", RegexOptions.Compiled);

        private static List<string> ExtractNearbyStrings(byte[] decoded, int startPos, int maxWindow)
        {
            var outList = new List<string>();
            int i = startPos;
            int end = Math.Min(decoded.Length, startPos + maxWindow);
            var enc = Encoding.GetEncoding(1252);
            while (i < end && outList.Count < 4)
            {
                while (i < end && decoded[i] == 0) i++;
                int s0 = i;
                while (i < end && decoded[i] >= 0x20 && decoded[i] != 0x7F) i++;
                int len = i - s0;
                if (len >= 3)
                {
                    string val = enc.GetString(decoded, s0, len).Trim();
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        // Stop at the start of the next DTC record (after code + description) so adjacent records never bleed into this hit,
                        // while still allowing 2-hex-column E-series tables (e.g. msd80.prg: 0x2AAF + secondary hex + description).
                        if (outList.Count >= 2 && DtcCodeTokenRx.IsMatch(val))
                            break;
                        outList.Add(val);
                    }
                }
                else
                {
                    i++;
                }
            }
            return outList;
        }

        private static bool IsHexChar(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        private string ResolveEcuFile(string name)
        {
            if (!WorkerSafetyGuard.IsValidSgbdIdentifier(name)) return null;
            string trimmed = name.Trim();
            if (trimmed.EndsWith(".prg", StringComparison.OrdinalIgnoreCase) ||
                trimmed.EndsWith(".grp", StringComparison.OrdinalIgnoreCase))
            {
                var p = Path.Combine(_ecuDir, trimmed);
                return File.Exists(p) ? p : null;
            }
            var prg = Path.Combine(_ecuDir, trimmed + ".prg");
            if (File.Exists(prg)) return prg;
            var grp = Path.Combine(_ecuDir, trimmed + ".grp");
            if (File.Exists(grp)) return grp;
            return null;
        }

        /// <summary>
        /// Parses the exact BEST/2 job directory table (pointer at header offset 0x88 -> count + 68-byte records,
        /// bytes [0..63] XOR 0xF7) so ONLY real top-level EDIABAS jobs are returned (zero SG_FUNKTIONEN false positives).
        /// </summary>
        private static List<string> ExtractBest2Jobs(string prgPath, out bool validJobDir)
        {
            validJobDir = false;
            var data = File.ReadAllBytes(prgPath);
            var jobs = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);

            if (data.Length >= 0x94)
            {
                uint jobDirOff = BitConverter.ToUInt32(data, 0x88);
                if (jobDirOff >= 0x94 && (long)jobDirOff + 4L <= data.Length && jobDirOff <= (uint)int.MaxValue)
                {
                    uint count = BitConverter.ToUInt32(data, (int)jobDirOff);
                    if (count > 0 && count < 10000 && (long)jobDirOff + 4L + (long)count * 68L <= data.Length)
                    {
                        validJobDir = true;
                        var nameBytes = new byte[64];
                        for (uint i = 0; i < count; i++)
                        {
                            int recOff = (int)(jobDirOff + 4 + i * 68);
                            int len = 0;
                            for (int j = 0; j < 64; j++)
                            {
                                byte b = (byte)(data[recOff + j] ^ 0xF7);
                                if (b == 0) break;
                                nameBytes[len++] = b;
                            }
                            if (len > 0)
                            {
                                string jname = Encoding.ASCII.GetString(nameBytes, 0, len).Trim();
                                if (!string.IsNullOrWhiteSpace(jname))
                                    jobs.Add(jname);
                            }
                        }
                    }
                }
            }

            return jobs.ToList();
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace BmwIstaBridge
{
    /// <summary>
    /// Host wrapper for ISTA+ 4.39+:
    ///  - Official ABL Testmodule DLLs catalog (thread-safe lazy cache)
    ///  - IstaOperationController contract reflection
    ///  - Official BMW TestAutomation.exe headless config builder, runner (with process-tree kill &amp; auto result parsing), and report parser
    ///  - Live ISTA+ session logs &amp; diagnostic protocol reader (%ISPIDATA%\BMW\ISPI\... and standalone &lt;ista_home&gt;\Logs, &lt;ista_home&gt;\Print)
    /// </summary>
    public sealed partial class IstaOperationBridge
    {
        private const int LogTailMaxBytes = 131072; // 128 KB EOF tail window

        private readonly string _istaHome;
        private readonly string _releaseDir;
        private readonly string _testModuleDir;
        private readonly string _ecuDir;
        private readonly string _exportsDir;

        public IstaOperationBridge(string istaHome, string exportsDir = "", string testModuleDir = "", string ecuDir = "")
        {
            _istaHome = istaHome;
            _releaseDir = Path.Combine(istaHome, "TesterGUI", "bin", "Release");
            _testModuleDir = string.IsNullOrWhiteSpace(testModuleDir) ? Path.Combine(istaHome, "Testmodule") : testModuleDir.Trim();
            _ecuDir = string.IsNullOrWhiteSpace(ecuDir) ? Path.Combine(istaHome, "Ecu") : ecuDir.Trim();
            _exportsDir = string.IsNullOrWhiteSpace(exportsDir) ? "" : Path.GetFullPath(exportsDir.Trim());
        }

        internal static bool IsDriveRootedPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            string p = path.Trim();
            return p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/');
        }

        private static bool IsReservedWindowsDeviceStem(string seg)
        {
            if (string.IsNullOrEmpty(seg)) return false;
            string cleanSeg = seg.TrimEnd(' ', '.').ToUpperInvariant();
            if (cleanSeg.Length == 0) return false;
            int dot = cleanSeg.IndexOf('.');
            string stem = dot >= 0 ? cleanSeg.Substring(0, dot) : cleanSeg;
            if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL")
                return true;
            if (stem.Length == 4 &&
                (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
                stem[3] >= '1' && stem[3] <= '9')
                return true;
            return false;
        }

        internal static bool HasUnsafePathSyntax(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return true;
            // Reject control characters and invalid path chars BEFORE Trim() so leading/trailing \r, \n, \t, \0 are never silently stripped
            if (path.IndexOfAny(Path.GetInvalidPathChars()) >= 0 ||
                path.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0)
                return true;
            string p = path.Trim();
            // Normalize slashes FIRST so mixed-slash UNC/device paths like `/\host\share` or `/\.\NUL` cannot bypass checks!
            string norm = p.Replace('/', '\\');
            // Reject UNC (\\server\share) and Win32 device prefixes (\\?\, \\.\) to prevent NTLMv2 SMB leaks
            if (norm.StartsWith(@"\\", StringComparison.Ordinal))
                return true;
            // Reject drive-relative paths like `C:foo.json` (must have \ immediately after `C:`)
            if (norm.Length >= 2 && char.IsLetter(norm[0]) && norm[1] == ':')
            {
                if (norm.Length < 3 || norm[2] != '\\')
                    return true;
            }
            // Reject NTFS ADS colons anywhere after the optional drive-letter prefix (index 1, e.g. C:\...)
            int searchStart = (norm.Length >= 2 && char.IsLetter(norm[0]) && norm[1] == ':') ? 2 : 0;
            if (norm.IndexOf(':', searchStart) >= 0) return true;
            // Reject explicit '..' traversal segments AND Windows reserved device names (CON/PRN/AUX/NUL/COM1-9/LPT1-9)
            string tail = searchStart > 0 ? norm.Substring(searchStart) : norm;
            foreach (var seg in tail.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (seg == ".." || IsReservedWindowsDeviceStem(seg)) return true;
            }
            return false;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WIN32_FIND_DATAW
        {
            public uint dwFileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr hFindFile);

        // Windows refuses a plain path from 260 characters on (248 for a folder), whatever the system setting says, because this program
        // has no longPathAware manifest. ISTA adds two folders with GUIDs to the result directory and gets past that easily.
        private const int MaxPlainPathLength = 240;
        private const string ExtendedPathPrefix = @"\\?\";

        /// <summary>The path in the form that Windows opens at any length. Only for calls into the file system, never for output.</summary>
        private static string LongPath(string path)
        {
            return path != null && path.Length >= MaxPlainPathLength && IsDriveRootedPath(path)
                ? ExtendedPathPrefix + path.Replace('/', '\\')
                : path;
        }

        private static string PlainPath(string path)
        {
            return path != null && path.StartsWith(ExtendedPathPrefix, StringComparison.Ordinal) ? path.Substring(ExtendedPathPrefix.Length) : path;
        }

        private static bool IsBenignCloudReparseTag(uint tag)
        {
            // Windows Cloud Files / OneDrive placeholders (IO_REPARSE_TAG_CLOUD = 0x9000001A..0x9000F01A,
            // IO_REPARSE_TAG_ONEDRIVE = 0x80000021) do NOT redirect filesystem targets like symlinks/junctions.
            return (tag & 0xFFFF0FFFu) == 0x9000001Au || tag == 0x80000021u;
        }

        private static bool IsUnsafeReparsePointEntry(string path, FileAttributes attrs)
        {
            if ((attrs & FileAttributes.ReparsePoint) == 0)
                return false;
            string query = (path ?? "").TrimEnd('\\', '/');
            if (string.IsNullOrEmpty(query) || (query.Length == 2 && query[1] == ':'))
                return true; // fail-closed on unexpected root reparse point
            IntPtr h = FindFirstFileW(LongPath(query), out WIN32_FIND_DATAW data);
            if (h == InvalidHandleValue)
                return true; // fail-closed if tag cannot be inspected
            try
            {
                return !IsBenignCloudReparseTag(data.dwReserved0);
            }
            finally
            {
                FindClose(h);
            }
        }

        private static bool HasReparsePointUnderRoot(string root, string fullPath)
        {
            try
            {
                // Trust the configured root itself (supports OneDrive Known Folder Move / user-junctioned ISTA protocol dirs);
                // strictly reject any redirecting reparse point (junction/symlink) in descendant segments beneath root!
                if (fullPath.Equals(root, StringComparison.OrdinalIgnoreCase))
                    return false;
                string rel = fullPath.Substring(root.Length).TrimStart('\\', '/');
                string cur = (root.Length == 2 && root[1] == ':') ? (root + "\\") : root;
                foreach (var seg in rel.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    cur = Path.Combine(cur, seg);
                    FileAttributes attrs;
                    try
                    {
                        // Call File.GetAttributes directly instead of Directory.Exists/File.Exists so
                        // UnauthorizedAccessException is NOT silently swallowed as "non-existent" (fail-closed!)
                        attrs = File.GetAttributes(LongPath(cur));
                    }
                    catch (FileNotFoundException)
                    {
                        break;
                    }
                    catch (DirectoryNotFoundException)
                    {
                        break;
                    }
                    if (IsUnsafeReparsePointEntry(cur, attrs))
                        return true;
                }
                return false;
            }
            catch
            {
                return true; // fail-closed
            }
        }

        internal static bool HasReparsePointOnPath(string rawPath)
        {
            if (HasUnsafePathSyntax(rawPath)) return true;
            try
            {
                string cur = Path.GetFullPath(rawPath.Trim());
                while (!string.IsNullOrEmpty(cur))
                {
                    try
                    {
                        var attrs = File.GetAttributes(LongPath(cur));
                        if (IsUnsafeReparsePointEntry(cur, attrs))
                            return true;
                    }
                    catch (FileNotFoundException)
                    {
                        // Leaf may not exist yet; continue inspecting ancestor directories
                    }
                    catch (DirectoryNotFoundException)
                    {
                        // Intermediate directory may not exist yet; continue inspecting ancestor directories
                    }
                    string parent = Path.GetDirectoryName(cur);
                    if (string.IsNullOrEmpty(parent) || string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase))
                        break;
                    cur = parent;
                }
            }
            catch
            {
                return true; // fail-closed on UnauthorizedAccessException / IOException / dangling reparse error
            }
            return false;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);

        private static string ExpandLongPathPreserveReparse(string rawPath)
        {
            if (string.IsNullOrWhiteSpace(rawPath)) return "";
            string norm = Path.GetFullPath(rawPath.Trim()).TrimEnd('\\', '/');
            if (norm.Length == 2 && norm[1] == ':') return norm;
            var tailSegments = new Stack<string>();
            string cur = norm;
            while (!string.IsNullOrEmpty(cur))
            {
                bool exists = false;
                try { exists = File.Exists(cur) || Directory.Exists(cur); } catch { break; }
                if (exists)
                {
                    try
                    {
                        var sb = new StringBuilder(Math.Max(260, cur.Length + 64));
                        uint req = GetLongPathNameW(cur, sb, (uint)sb.Capacity);
                        if (req > sb.Capacity)
                        {
                            sb = new StringBuilder((int)req + 1);
                            req = GetLongPathNameW(cur, sb, (uint)sb.Capacity);
                        }
                        if (req > 0 && req < sb.Capacity)
                            cur = sb.ToString().TrimEnd('\\', '/');
                    }
                    catch { }
                    break;
                }
                string parent = Path.GetDirectoryName(cur);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase))
                    break;
                tailSegments.Push(Path.GetFileName(cur));
                cur = parent.TrimEnd('\\', '/');
            }
            while (tailSegments.Count > 0)
            {
                string baseCur = (cur.Length == 2 && cur[1] == ':') ? (cur + "\\") : cur;
                cur = Path.Combine(baseCur, tailSegments.Pop());
            }
            return cur.TrimEnd('\\', '/');
        }

        private List<string> GetAllowedWriteRoots()
        {
            var roots = new List<string>
            {
                ExpandLongPathPreserveReparse(Path.GetTempPath()),
                ExpandLongPathPreserveReparse(Path.Combine(GetIspiDataDir(), "BMW", "ISPI", "data", "protocols", "ISTA")),
                ExpandLongPathPreserveReparse(Path.Combine(_releaseDir, "TestAutomationResult"))
            };
            if (!string.IsNullOrWhiteSpace(_istaHome))
            {
                roots.Add(ExpandLongPathPreserveReparse(Path.Combine(_istaHome, "Temp")));
                roots.Add(ExpandLongPathPreserveReparse(Path.Combine(_istaHome, "Logs")));
            }
            if (!string.IsNullOrWhiteSpace(_exportsDir))
            {
                string trimmedExports = ExpandLongPathPreserveReparse(_exportsDir);
                roots.Add(trimmedExports);
                string dataParent = Path.GetDirectoryName(trimmedExports);
                if (!string.IsNullOrWhiteSpace(dataParent))
                    roots.Add(ExpandLongPathPreserveReparse(Path.Combine(dataParent, "ista_results")));
            }
            return roots;
        }

        internal bool HasUnsafeConfigReparsePoint(string rawPath)
        {
            if (HasUnsafePathSyntax(rawPath)) return true;
            try
            {
                string full = ExpandLongPathPreserveReparse(rawPath);
                foreach (var root in GetAllowedWriteRoots())
                {
                    if (string.IsNullOrWhiteSpace(root)) continue;
                    if (full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                        full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    {
                        return HasReparsePointUnderRoot(root, full);
                    }
                }
                return HasReparsePointOnPath(full);
            }
            catch
            {
                return true; // fail-closed
            }
        }

        private List<string> GetAllowedReadResultRoots()
        {
            var roots = GetAllowedWriteRoots();
            if (!string.IsNullOrWhiteSpace(_istaHome))
            {
                roots.Add(ExpandLongPathPreserveReparse(Path.Combine(_istaHome, "Print")));
            }
            return roots;
        }

        private static bool IsPathUnderAllowedRoots(string rawPath, IEnumerable<string> allowedRoots)
        {
            try
            {
                if (!IsDriveRootedPath(rawPath) || HasUnsafePathSyntax(rawPath))
                    return false;
                string full = ExpandLongPathPreserveReparse(rawPath);
                foreach (var root in allowedRoots)
                {
                    if (string.IsNullOrWhiteSpace(root)) continue;
                    if (full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
                        full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    {
                        return !HasReparsePointUnderRoot(root, full);
                    }
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

        internal bool IsPathUnderAllowedWriteRoots(string rawPath)
        {
            return IsPathUnderAllowedRoots(rawPath, GetAllowedWriteRoots());
        }

        internal bool IsPathUnderAllowedReadResultRoots(string rawPath)
        {
            return IsPathUnderAllowedRoots(rawPath, GetAllowedReadResultRoots());
        }

        private static string GetIspiDataDir()
        {
            string env = Environment.GetEnvironmentVariable("ISPIDATA");
            return string.IsNullOrWhiteSpace(env) ? @"C:\ProgramData" : env.Trim();
        }

        private static List<string> SafeWalkFilesWithDepthFlag(
            string rootDir,
            string pattern,
            bool recursive,
            out bool depthTruncated,
            int maxDepth = 16,
            int maxFiles = 5000)
        {
            return SafeWalkFilesWithDepthFlag(rootDir, pattern, recursive, out depthTruncated, out _, maxDepth, maxFiles, null);
        }

        private static List<string> SafeWalkFilesWithDepthFlag(
            string rootDir,
            string pattern,
            bool recursive,
            out bool depthTruncated,
            out bool maxFilesReached,
            int maxDepth = 16,
            int maxFiles = 5000,
            DateTime? minModifiedUtc = null)
        {
            return SafeWalkFilesWithDepthFlag(
                rootDir,
                pattern,
                recursive,
                out depthTruncated,
                out maxFilesReached,
                out _,
                null,
                maxDepth,
                maxFiles,
                minModifiedUtc);
        }

        private static List<string> SafeWalkFilesWithDepthFlag(
            string rootDir,
            string pattern,
            bool recursive,
            out bool depthTruncated,
            out bool maxFilesReached,
            out int errorCount,
            List<string> errorSamples,
            int maxDepth = 16,
            int maxFiles = 5000,
            DateTime? minModifiedUtc = null)
        {
            depthTruncated = false;
            maxFilesReached = false;
            errorCount = 0;
            int localErrorCount = 0;
            const int maxErrorSamples = 50;
            var results = new List<string>();
            if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(LongPath(rootDir))) return results;

            void RecordWalkError(string scope, string path, Exception ex)
            {
                localErrorCount++;
                if (errorSamples != null && errorSamples.Count < maxErrorSamples)
                    errorSamples.Add($"{scope}({path}): {ex.GetType().Name}: {ex.Message}");
            }

            var stack = new Stack<Tuple<string, int>>();
            stack.Push(Tuple.Create(rootDir, 0));
            while (stack.Count > 0 && results.Count < maxFiles)
            {
                var cur = stack.Pop();
                string dir = cur.Item1;
                int depth = cur.Item2;
                IEnumerator<string> fileEnum = null;
                try
                {
                    fileEnum = Directory.EnumerateFiles(LongPath(dir), pattern, SearchOption.TopDirectoryOnly).GetEnumerator();
                }
                catch (Exception ex)
                {
                    RecordWalkError("enum_files", dir, ex);
                }
                if (fileEnum != null)
                {
                    using (fileEnum)
                    {
                        while (true)
                        {
                            string f;
                            try
                            {
                                if (!fileEnum.MoveNext()) break;
                                f = PlainPath(fileEnum.Current);
                            }
                            catch (Exception ex)
                            {
                                RecordWalkError("enum_files_next", dir, ex);
                                break;
                            }
                            try
                            {
                                if (IsUnsafeReparsePointEntry(f, File.GetAttributes(LongPath(f))))
                                    continue;
                                if (minModifiedUtc.HasValue && File.GetLastWriteTimeUtc(LongPath(f)) < minModifiedUtc.Value)
                                    continue;
                            }
                            catch (Exception ex)
                            {
                                RecordWalkError("file_stat", f, ex);
                                continue;
                            }
                            results.Add(f);
                            if (results.Count >= maxFiles)
                            {
                                maxFilesReached = true;
                                errorCount = localErrorCount;
                                return results;
                            }
                        }
                    }
                }
                if (recursive)
                {
                    IEnumerator<string> dirEnum = null;
                    try
                    {
                        dirEnum = Directory.EnumerateDirectories(LongPath(dir)).GetEnumerator();
                    }
                    catch (Exception ex)
                    {
                        RecordWalkError("enum_dirs", dir, ex);
                    }
                    if (dirEnum != null)
                    {
                        using (dirEnum)
                        {
                            while (true)
                            {
                                string sd;
                                try
                                {
                                    if (!dirEnum.MoveNext()) break;
                                    sd = PlainPath(dirEnum.Current);
                                }
                                catch (Exception ex)
                                {
                                    RecordWalkError("enum_dirs_next", dir, ex);
                                    break;
                                }
                                try
                                {
                                    if (IsUnsafeReparsePointEntry(sd, File.GetAttributes(LongPath(sd))))
                                        continue;
                                }
                                catch (Exception ex)
                                {
                                    RecordWalkError("dir_stat", sd, ex);
                                    continue;
                                }
                                if (depth < maxDepth)
                                    stack.Push(Tuple.Create(sd, depth + 1));
                                else
                                    depthTruncated = true;
                            }
                        }
                    }
                }
            }
            errorCount = localErrorCount;
            return results;
        }

        private static IEnumerable<string> SafeWalkFiles(string rootDir, string pattern, bool recursive, int maxDepth = 16, int maxFiles = 5000)
        {
            bool ignored;
            return SafeWalkFilesWithDepthFlag(rootDir, pattern, recursive, out ignored, maxDepth, maxFiles);
        }

        private static List<Dictionary<string, object>> SafeEnumerateRecentFilesMulti(IEnumerable<string> dirs, string pattern, SearchOption opt, int cap)
        {
            var items = new List<Tuple<DateTime, Dictionary<string, object>>>();
            var seenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var dir in dirs)
            {
                if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
                foreach (var p in SafeWalkFiles(dir, pattern, opt == SearchOption.AllDirectories))
                {
                    try
                    {
                        var f = new FileInfo(LongPath(p));
                        if (!f.Exists || !seenFiles.Add(PlainPath(f.FullName))) continue;
                        DateTime mtime = f.LastWriteTimeUtc;
                        long len = f.Length;
                        items.Add(Tuple.Create(mtime, new Dictionary<string, object>
                        {
                            ["file"] = PlainPath(f.FullName),
                            ["name"] = f.Name,
                            ["size_kb"] = Math.Round(len / 1024.0, 1),
                            ["modified_utc"] = mtime.ToString("o")
                        }));
                    }
                    catch { }
                }
            }
            return items.OrderByDescending(x => x.Item1).Take(cap).Select(x => x.Item2).ToList();
        }

        public Dictionary<string, object> ReadRecentSessions(int limit = 15, int tailLines = 40)
        {
            string ispiData = GetIspiDataDir();
            string logsDir = Path.Combine(ispiData, "BMW", "ISPI", "logs", "TRIC", "ISTA");
            string protoDir = Path.Combine(ispiData, "BMW", "ISPI", "data", "protocols", "ISTA");
            string standaloneLogsDir = string.IsNullOrWhiteSpace(_istaHome) ? "" : Path.Combine(_istaHome, "Logs");
            string standalonePrintDir = string.IsNullOrWhiteSpace(_istaHome) ? "" : Path.Combine(_istaHome, "Print");
            int cap = Math.Max(1, Math.Min(limit, 50));

            var logDirs = new List<string> { logsDir };
            if (!string.IsNullOrWhiteSpace(standaloneLogsDir) &&
                !string.Equals(standaloneLogsDir, logsDir, StringComparison.OrdinalIgnoreCase))
            {
                logDirs.Add(standaloneLogsDir);
            }

            var protoDirs = new List<string> { protoDir };
            if (!string.IsNullOrWhiteSpace(standalonePrintDir) &&
                !string.Equals(standalonePrintDir, protoDir, StringComparison.OrdinalIgnoreCase))
            {
                protoDirs.Add(standalonePrintDir);
            }

            var logs = SafeEnumerateRecentFilesMulti(logDirs, "*.log", SearchOption.TopDirectoryOnly, cap);
            var protocols = SafeEnumerateRecentFilesMulti(protoDirs, "*.*", SearchOption.AllDirectories, cap);

            // Find the newest *_ISTA.log independently of `cap` so newer non-ISTA logs never evict it (#98);
            // fall back to newest standalone <ista_home>\Logs\*.log when no *_ISTA.log exists (e.g. ISTA 4.39.20 Standalone)
            string latestIstaLogTail = "";
            string latestIstaLogFile = "";
            var istaLogs = SafeEnumerateRecentFilesMulti(logDirs, "*_ISTA.log", SearchOption.TopDirectoryOnly, 1);
            var newestIstaLog = istaLogs.FirstOrDefault();
            if (newestIstaLog == null && !string.IsNullOrWhiteSpace(standaloneLogsDir))
            {
                newestIstaLog = SafeEnumerateRecentFilesMulti(new[] { standaloneLogsDir }, "*.log", SearchOption.TopDirectoryOnly, 1).FirstOrDefault();
            }
            if (newestIstaLog != null && tailLines > 0)
            {
                latestIstaLogFile = newestIstaLog["file"].ToString();
                try
                {
                    latestIstaLogTail = ReadFileTailLines(latestIstaLogFile, tailLines, LogTailMaxBytes);
                }
                catch { }
            }

            bool standaloneLogsExists = !string.IsNullOrWhiteSpace(standaloneLogsDir) && Directory.Exists(standaloneLogsDir);
            bool standalonePrintExists = !string.IsNullOrWhiteSpace(standalonePrintDir) && Directory.Exists(standalonePrintDir);

            return new Dictionary<string, object>
            {
                ["ok"] = true,
                ["logs_dir"] = logsDir,
                ["logs_dir_exists"] = Directory.Exists(logsDir),
                ["standalone_logs_dir"] = standaloneLogsDir,
                ["standalone_logs_dir_exists"] = standaloneLogsExists,
                ["scanned_logs_dirs"] = logDirs,
                ["protocols_dir"] = protoDir,
                ["protocols_dir_exists"] = Directory.Exists(protoDir),
                ["standalone_print_dir"] = standalonePrintDir,
                ["standalone_print_dir_exists"] = standalonePrintExists,
                ["scanned_protocols_dirs"] = protoDirs,
                ["recent_logs"] = logs,
                ["recent_protocols"] = protocols,
                ["latest_ista_log_file"] = latestIstaLogFile,
                ["latest_ista_log_tail"] = latestIstaLogTail
            };
        }

        private static string ReadFileTailText(string path, int maxBytes)
        {
            using (var fs = new FileStream(LongPath(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                long len = fs.Length;
                if (len <= 0) return "";

                // Detect UTF-16 BOM at file start so UTF-16 logs decode cleanly instead of NUL garbage (#445)
                Encoding enc = Encoding.UTF8;
                int bomLen = 0;
                int charStep = 1;
                var bom = new byte[(int)Math.Min(3L, len)];
                int bomRead = fs.Read(bom, 0, bom.Length);
                if (bomRead >= 2 && bom[0] == 0xFF && bom[1] == 0xFE)
                {
                    enc = Encoding.Unicode; // UTF-16 LE
                    bomLen = 2;
                    charStep = 2;
                }
                else if (bomRead >= 2 && bom[0] == 0xFE && bom[1] == 0xFF)
                {
                    enc = Encoding.BigEndianUnicode; // UTF-16 BE
                    bomLen = 2;
                    charStep = 2;
                }
                else if (bomRead >= 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF)
                {
                    bomLen = 3;
                }

                long start = Math.Max(bomLen, len - maxBytes);
                if (charStep == 2 && ((start - bomLen) % 2) != 0)
                    start++;
                if (start >= len) return "";

                fs.Seek(start, SeekOrigin.Begin);
                int toRead = (int)(len - start);
                var buf = new byte[toRead];
                int totalRead = 0;
                while (totalRead < toRead)
                {
                    int r = fs.Read(buf, totalRead, toRead - totalRead);
                    if (r <= 0) break;
                    totalRead += r;
                }
                if (charStep == 2 && (totalRead % 2) != 0)
                    totalRead--;
                string text = enc.GetString(buf, 0, totalRead);
                if (start > bomLen)
                {
                    int firstNl = text.IndexOf('\n');
                    // If a single line exceeds the 128 KB window (no newline found), return the tail window instead of empty string (#444)
                    if (firstNl >= 0 && firstNl + 1 < text.Length)
                        text = text.Substring(firstNl + 1);
                }
                return text;
            }
        }

        private static string ReadFileTailLines(string path, int maxLines, int maxBytes)
        {
            string text = ReadFileTailText(path, maxBytes);
            return Tail(text, maxLines);
        }

        private static string Tail(string s, int maxLines)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var lines = s.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
            int effectiveLen = lines.Length;
            // Strip single trailing empty segment caused by a final newline so tail_lines=1 returns the last record (#99)
            if (effectiveLen > 0 && lines[effectiveLen - 1].Length == 0)
                effectiveLen--;
            if (effectiveLen <= 0) return "";
            int start = Math.Max(0, effectiveLen - maxLines);
            return string.Join("\n", lines.Skip(start).Take(effectiveLen - start));
        }

        private static string FormatJson(string json)
        {
            if (string.IsNullOrEmpty(json)) return json;
            var sb = new StringBuilder(json.Length * 2);
            bool inString = false;
            bool escaped = false;
            int indent = 0;
            for (int i = 0; i < json.Length; i++)
            {
                char ch = json[i];
                if (inString)
                {
                    sb.Append(ch);
                    if (escaped)
                    {
                        escaped = false;
                    }
                    else if (ch == '\\')
                    {
                        escaped = true;
                    }
                    else if (ch == '"')
                    {
                        inString = false;
                    }
                    continue;
                }

                switch (ch)
                {
                    case '"':
                        inString = true;
                        sb.Append(ch);
                        break;
                    case '{':
                    case '[':
                        sb.Append(ch);
                        if (i + 1 < json.Length && json[i + 1] != '}' && json[i + 1] != ']')
                        {
                            sb.AppendLine();
                            indent++;
                            sb.Append(' ', indent * 2);
                        }
                        break;
                    case '}':
                    case ']':
                        if (i > 0 && json[i - 1] != '{' && json[i - 1] != '[')
                        {
                            sb.AppendLine();
                            indent = Math.Max(0, indent - 1);
                            sb.Append(' ', indent * 2);
                        }
                        sb.Append(ch);
                        break;
                    case ',':
                        sb.Append(ch);
                        sb.AppendLine();
                        sb.Append(' ', indent * 2);
                        break;
                    case ':':
                        sb.Append(": ");
                        break;
                    default:
                        if (!char.IsWhiteSpace(ch))
                            sb.Append(ch);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}

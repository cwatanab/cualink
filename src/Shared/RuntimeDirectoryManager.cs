using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace CuaLink.Shared
{
    /// <summary>
    /// Manages isolated .cualink-runtime-* directories with an exclusive lock file so
    /// orphaned directories left after forced termination or power loss are cleaned up on next startup
    /// without disturbing concurrently running client instances.
    /// </summary>
    public static class RuntimeDirectoryManager
    {
        public const string DirectoryPrefix = ".cualink-runtime-";
        public const string LockFileName = ".lock";

        public static string CreateAndLock(string baseDir, string runId, out FileStream lockStream)
        {
            var folderName = DirectoryPrefix + runId;
            var localCandidate = Path.Combine(baseDir, folderName);
            try
            {
                return CreateAndLockAt(localCandidate, setHidden: true, restrictAcl: false, out lockStream);
            }
            catch
            {
                var tempCandidate = Path.Combine(Path.GetTempPath(), folderName);
                return CreateAndLockAt(tempCandidate, setHidden: false, restrictAcl: true, out lockStream);
            }
        }

        private static string CreateAndLockAt(string dirPath, bool setHidden, bool restrictAcl, out FileStream lockStream)
        {
            bool existedBefore = Directory.Exists(dirPath);
            Directory.CreateDirectory(dirPath);
            try
            {
                var existingAttr = File.GetAttributes(dirPath);
                if ((existingAttr & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Runtime directory cannot be a reparse point: " + dirPath);

                if (restrictAcl)
                {
                    CuaLinkUtil.RestrictOwnerOnlyAcl(dirPath, isDirectory: true);
                }

                if (setHidden)
                {
                    try
                    {
                        File.SetAttributes(dirPath, existingAttr | FileAttributes.Hidden);
                    }
                    catch { }
                }

                var lockPath = Path.Combine(dirPath, LockFileName);
                if (File.Exists(lockPath) && IsReparsePoint(lockPath))
                    throw new IOException("Runtime lock file cannot be a reparse point: " + lockPath);

                var mode = existedBefore ? FileMode.OpenOrCreate : FileMode.CreateNew;
                lockStream = new FileStream(lockPath, mode, FileAccess.ReadWrite, FileShare.None);
                return dirPath;
            }
            catch
            {
                if (!existedBefore)
                {
                    try { Directory.Delete(dirPath, false); } catch { }
                }
                throw;
            }
        }

        public static int CleanupStaleDirectories(IEnumerable<string> searchRoots, Action<string> log = null)
        {
            if (searchRoots == null) return 0;

            var visitedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int removedCount = 0;

            foreach (var rawRoot in searchRoots)
            {
                if (string.IsNullOrWhiteSpace(rawRoot)) continue;

                string root;
                try
                {
                    root = Path.GetFullPath(rawRoot);
                }
                catch
                {
                    continue;
                }

                if (!visitedRoots.Add(root)) continue;
                if (!Directory.Exists(root)) continue;

                string[] candidates;
                try
                {
                    candidates = Directory.GetDirectories(root, DirectoryPrefix + "*", SearchOption.TopDirectoryOnly);
                }
                catch
                {
                    continue;
                }

                foreach (var dir in candidates)
                {
                    if (IsReparsePoint(dir) || !TryProbeUnlocked(dir))
                        continue;

                    if (CuaLinkUtil.TryDeleteDirectoryForcefully(dir, out _, retries: 2, retryDelayMs: 50))
                    {
                        removedCount++;
                    }
                    else
                    {
                        log?.Invoke("[WARN] Could not clean stale runtime directory: " + dir);
                    }
                }
            }

            return removedCount;
        }

        private static bool IsReparsePoint(string path)
        {
            try
            {
                return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return true;
            }
        }

        private static bool TryProbeUnlocked(string dir)
        {
            var lockPath = Path.Combine(dir, LockFileName);
            if (!File.Exists(lockPath) || IsReparsePoint(lockPath))
                return false;
            try
            {
                using (new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Guards, locking, stale cleanup and self-delete for bootstrap-extracted
    /// %TEMP%\cualink-boot-&lt;16hex&gt; folders (docs/bootstrap-spec.md §6).
    /// </summary>
    public static class BootDirectoryManager
    {
        public const string DirectoryPrefix = "cualink-boot-";
        public const string MarkerFileName = ".cualink-boot";
        public const string LockFileName = ".bootlock";
        public const int SelfDeleteRetries = 15;
        public static readonly TimeSpan StaleAgeWithoutLock = TimeSpan.FromMinutes(10);

        private static readonly Regex FolderNameRegex = new Regex("^cualink-boot-([0-9A-Fa-f]{16})$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
        private static readonly char[] ShellMetaChars = { '"', '&', '|', '<', '>', '^', '%', '!', '\r', '\n', '\0' };
        private static readonly HashSet<string> AllowedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CuaLinkClient.exe", "cua-driver.exe", "cua-driver-uia.exe", "bundle.zip", MarkerFileName, LockFileName
        };

        /// <summary>Replaceable for tests: starts the detached delete helper. Returns false if it could not start.</summary>
        public static Func<string, bool> SelfDeleteLauncher = StartDetachedDeleteHelper;

        /// <summary>Replaceable for tests: registers delete-on-reboot. Returns true on success.</summary>
        public static Func<string, bool> RebootDeleteRegistrar = RegisterDeleteOnReboot;

        public static string NormalizeLongPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            string full;
            try
            {
                full = Path.GetFullPath(path);
            }
            catch
            {
                return path;
            }
            try
            {
                var sb = new StringBuilder(1024);
                uint n = GetLongPathName(full, sb, (uint)sb.Capacity);
                if (n > sb.Capacity)
                {
                    sb = new StringBuilder((int)n + 1);
                    n = GetLongPathName(full, sb, (uint)sb.Capacity);
                }
                if (n > 0 && n <= sb.Capacity)
                    return sb.ToString();
            }
            catch { }
            return full;
        }

        /// <summary>Evaluates all §6.4 guard conditions. On success, returns the normalized path.</summary>
        public static bool IsDeletableBootDirectory(string path, out string normalizedPath, out string reason)
        {
            normalizedPath = null;
            reason = null;
            if (string.IsNullOrEmpty(path)) { reason = "empty path"; return false; }
            if (path.IndexOfAny(ShellMetaChars) >= 0) { reason = "path contains shell metacharacters"; return false; }

            var norm = NormalizeLongPath(path.TrimEnd('\\', '/'));
            if (string.IsNullOrEmpty(norm) || norm.EndsWith("\\", StringComparison.Ordinal) || norm.EndsWith("/", StringComparison.Ordinal))
            {
                reason = "invalid path";
                return false;
            }
            if (norm.IndexOfAny(ShellMetaChars) >= 0) { reason = "path contains shell metacharacters"; return false; }

            var m = FolderNameRegex.Match(Path.GetFileName(norm));
            if (!m.Success) { reason = "folder name is not cualink-boot-<16hex>"; return false; }
            if (!Directory.Exists(norm)) { reason = "folder does not exist"; return false; }
            if (IsReparsePointOrUnknown(norm)) { reason = "folder is a reparse point"; return false; }

            var marker = Path.Combine(norm, MarkerFileName);
            try
            {
                if (!File.Exists(marker) || IsReparsePointOrUnknown(marker)) { reason = "marker missing"; return false; }
                var info = new FileInfo(marker);
                if (info.Length > 64) { reason = "marker mismatch"; return false; }
                var content = File.ReadAllText(marker, Encoding.ASCII).Trim();
                if (!string.Equals(content, m.Groups[1].Value, StringComparison.OrdinalIgnoreCase)) { reason = "marker mismatch"; return false; }
            }
            catch
            {
                reason = "marker unreadable";
                return false;
            }

            try
            {
                foreach (var entry in Directory.EnumerateFileSystemEntries(norm))
                {
                    var name = Path.GetFileName(entry);
                    bool isDir = Directory.Exists(entry);
                    if (IsReparsePointOrUnknown(entry)) { reason = "entry is a reparse point: " + name; return false; }
                    if (isDir)
                    {
                        if (!name.StartsWith(RuntimeDirectoryManager.DirectoryPrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            reason = "unexpected directory: " + name;
                            return false;
                        }
                        if (ContainsReparsePoint(entry)) { reason = "runtime directory contains a reparse point"; return false; }
                    }
                    else if (!AllowedFiles.Contains(name))
                    {
                        reason = "unexpected file: " + name;
                        return false;
                    }
                }
            }
            catch
            {
                reason = "folder unreadable";
                return false;
            }

            normalizedPath = norm;
            return true;
        }

        private static bool ContainsReparsePoint(string dir)
        {
            foreach (var entry in Directory.EnumerateFileSystemEntries(dir))
            {
                if (IsReparsePointOrUnknown(entry)) return true;
                if (Directory.Exists(entry) && ContainsReparsePoint(entry)) return true;
            }
            return false;
        }

        private static bool IsReparsePointOrUnknown(string path)
        {
            try
            {
                return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
            }
            catch
            {
                return true;
            }
        }

        public static FileStream AcquireLock(string bootDir)
        {
            var lockPath = Path.Combine(bootDir, LockFileName);
            if (File.Exists(lockPath) && IsReparsePointOrUnknown(lockPath))
                throw new IOException("Boot lock file cannot be a reparse point.");
            return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }

        public static int CleanupStaleDirectories(IEnumerable<string> searchRoots, string selfDir, Action<string> log = null)
        {
            return CleanupStaleDirectories(searchRoots, selfDir, DateTime.UtcNow, log);
        }

        internal static int CleanupStaleDirectories(IEnumerable<string> searchRoots, string selfDir, DateTime nowUtc, Action<string> log)
        {
            if (searchRoots == null) return 0;
            var self = string.IsNullOrEmpty(selfDir) ? null : NormalizeLongPath(selfDir.TrimEnd('\\', '/'));
            var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int removed = 0;

            foreach (var rawRoot in searchRoots)
            {
                if (string.IsNullOrWhiteSpace(rawRoot)) continue;
                var root = NormalizeLongPath(rawRoot.TrimEnd('\\', '/'));
                if (string.IsNullOrEmpty(root) || !visited.Add(root) || !Directory.Exists(root)) continue;

                string[] candidates;
                try
                {
                    candidates = Directory.GetDirectories(root, DirectoryPrefix + "*", SearchOption.TopDirectoryOnly);
                }
                catch
                {
                    continue;
                }

                foreach (var candidate in candidates)
                {
                    if (!IsDeletableBootDirectory(candidate, out string dir, out _)) continue;
                    if (self != null && string.Equals(dir, self, StringComparison.OrdinalIgnoreCase)) continue;
                    if (!IsStale(dir, nowUtc)) continue;

                    if (CuaLinkUtil.TryDeleteDirectoryForcefully(dir, out _, retries: 2, retryDelayMs: 50))
                        removed++;
                    else
                        log?.Invoke("[WARN] Could not clean stale bootstrap directory: " + dir);
                }
            }
            return removed;
        }

        private static bool IsStale(string dir, DateTime nowUtc)
        {
            var lockPath = Path.Combine(dir, LockFileName);
            if (File.Exists(lockPath))
            {
                if (IsReparsePointOrUnknown(lockPath)) return false;
                try
                {
                    using (new FileStream(lockPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                    {
                        return true;
                    }
                }
                catch
                {
                    return false;
                }
            }
            try
            {
                return nowUtc - Directory.GetCreationTimeUtc(dir) >= StaleAgeWithoutLock;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Schedules deletion of <paramref name="bootDir"/> after this process exits.
        /// Uses delete-on-reboot only for logoff/shutdown or when the helper cannot start.
        /// </summary>
        public static bool ScheduleSelfDelete(string bootDir, bool sessionEnding, Action<string> log)
        {
            if (!IsDeletableBootDirectory(bootDir, out string dir, out string reason))
            {
                log?.Invoke("[WARN] Skipped self-delete of bootstrap folder (" + reason + ")");
                return false;
            }

            bool started = false;
            if (!sessionEnding)
            {
                try { started = SelfDeleteLauncher(dir); } catch { started = false; }
                if (started) return true;
                log?.Invoke("[WARN] Could not start self-delete helper; registering delete-on-reboot.");
            }

            bool registered = false;
            try { registered = RebootDeleteRegistrar(dir); } catch { registered = false; }
            if (!registered)
                log?.Invoke("[WARN] Could not register bootstrap folder for deletion: " + dir);
            return registered;
        }

        internal static string BuildDeleteCommandLine(string dir)
        {
            var sb = new StringBuilder();
            sb.Append("/d /c \"for /l %i in (1,1,").Append(SelfDeleteRetries.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append(") do ");
            sb.Append("@(if exist \"").Append(dir).Append("\\\" (rmdir /s /q \"").Append(dir).Append("\" 2>nul & ping -n 2 127.0.0.1 >nul))\"");
            return sb.ToString();
        }

        private static bool StartDetachedDeleteHelper(string dir)
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                Arguments = BuildDeleteCommandLine(dir),
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            using (var p = Process.Start(psi))
            {
                return p != null;
            }
        }

        private static bool RegisterDeleteOnReboot(string dir)
        {
            bool ok = true;
            try
            {
                var files = Directory.GetFiles(dir, "*", SearchOption.AllDirectories);
                var dirs = Directory.GetDirectories(dir, "*", SearchOption.AllDirectories);
                foreach (var f in files)
                    ok &= MoveFileEx(f, null, MOVEFILE_DELAY_UNTIL_REBOOT);
                Array.Sort(dirs, (a, b) => b.Length.CompareTo(a.Length));
                foreach (var d in dirs)
                    ok &= MoveFileEx(d, null, MOVEFILE_DELAY_UNTIL_REBOOT);
            }
            catch
            {
                ok = false;
            }
            ok &= MoveFileEx(dir, null, MOVEFILE_DELAY_UNTIL_REBOOT);
            return ok;
        }

        private const int MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetLongPathName(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);
    }
}

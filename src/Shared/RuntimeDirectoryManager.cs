using System;
using System.Collections.Generic;
using System.IO;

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
}

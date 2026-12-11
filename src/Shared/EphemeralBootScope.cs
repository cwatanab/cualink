using System;
using System.Globalization;
using System.IO;
using System.Threading;

namespace CuaLink.Shared
{
    /// <summary>
    /// Lifetime of a bootstrap-extracted client folder:
    /// holds .bootlock, cleans stale cualink-boot-* folders, and schedules self-delete exactly once.
    /// </summary>
    public sealed class EphemeralBootScope
    {
        private readonly string _baseDir;
        private readonly Action<string> _log;
        private FileStream _lock;
        private int _completed;

        public bool IsEligible { get; }
        public string IneligibleReason { get; }
        public string BootDirectory => _baseDir;

        private EphemeralBootScope(string baseDir, bool eligible, string reason, Action<string> log)
        {
            _baseDir = baseDir;
            IsEligible = eligible;
            IneligibleReason = reason;
            _log = log ?? (_ => { });
        }

        public static EphemeralBootScope Begin(string baseDir, Action<string> log)
        {
            var dir = (baseDir ?? "").TrimEnd('\\', '/');
            bool ok = BootDirectoryManager.IsDeletableBootDirectory(dir, out string norm, out string reason);
            var scope = new EphemeralBootScope(ok ? norm : dir, ok, reason, log);
            if (!ok)
            {
                scope._log("[WARN] Bootstrap folder self-delete disabled (" + reason + "): " + dir);
                return scope;
            }

            try
            {
                scope._lock = BootDirectoryManager.AcquireLock(norm);
            }
            catch (Exception ex)
            {
                scope._log("[WARN] Could not acquire bootstrap lock: " + ex.Message);
            }

            try
            {
                string parent = null;
                try { parent = Path.GetDirectoryName(norm); } catch { }
                var roots = CuaLinkUtil.IsAdministrator()
                    ? new[] { parent, SafeFileOps.GetAdminBootRoot(), SafeFileOps.GetAdminFallbackBootRoot() }
                    : new[] { parent, Path.GetTempPath() };
                int removed = BootDirectoryManager.CleanupStaleDirectories(roots, norm, scope._log);
                if (removed > 0)
                    scope._log("Cleaned " + removed.ToString(CultureInfo.InvariantCulture) + " stale bootstrap director" + (removed == 1 ? "y" : "ies"));
            }
            catch (Exception ex)
            {
                scope._log("[WARN] Stale bootstrap cleanup failed: " + ex.Message);
            }
            return scope;
        }

        /// <summary>Releases the lock and schedules deletion of the folder. Idempotent.</summary>
        public void Complete(bool sessionEnding)
        {
            if (Interlocked.Exchange(ref _completed, 1) != 0) return;
            var l = _lock;
            _lock = null;
            if (l != null)
            {
                try { l.Dispose(); } catch { }
            }
            if (!IsEligible) return;
            try
            {
                if (BootDirectoryManager.ScheduleSelfDelete(_baseDir, sessionEnding, _log))
                    _log("Scheduled removal of bootstrap folder");
            }
            catch (Exception ex)
            {
                _log("[WARN] Self-delete failed: " + ex.Message);
            }
        }
    }
}

using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace CuaLink.Shared
{
    /// <summary>
    /// Ensures child processes (cua-driver.exe) are automatically terminated
    /// even if the parent process is killed or crashes.
    /// </summary>
    public sealed class ProcessJobTracker : IDisposable
    {
        private sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private SafeJobHandle() : base(true) { }

            public SafeJobHandle(IntPtr preexistingHandle) : base(true)
            {
                SetHandle(preexistingHandle);
            }

            protected override bool ReleaseHandle()
            {
                return CloseHandle(handle);
            }
        }

        private SafeJobHandle _jobHandle;

        public bool IsActive => _jobHandle != null && !_jobHandle.IsInvalid && !_jobHandle.IsClosed;

        public ProcessJobTracker()
        {
            IntPtr rawHandle = CreateJobObject(IntPtr.Zero, null);
            if (rawHandle == IntPtr.Zero) return;

            var safeHandle = new SafeJobHandle(rawHandle);
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

            uint length = (uint)Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
            try
            {
                if (!SetInformationJobObject(safeHandle, 9, ref info, length))
                {
                    safeHandle.Dispose();
                    return;
                }
                _jobHandle = safeHandle;
            }
            catch
            {
                safeHandle.Dispose();
            }
        }

        public bool AddProcess(Process process)
        {
            var handle = _jobHandle;
            if (handle == null || handle.IsInvalid || handle.IsClosed || process == null)
                return false;
            try
            {
                if (process.HasExited) return false;
                return AssignProcessToJobObject(handle, process.Handle);
            }
            catch
            {
                // Ignore if already in an incompatible job or already exited
                return false;
            }
        }

        public void Dispose()
        {
            var handle = Interlocked.Exchange(ref _jobHandle, null);
            handle?.Dispose();
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(SafeJobHandle hJob, int infoType, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo, uint cbJobObjectInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(SafeJobHandle hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }
    }

    /// <summary>
    /// Hooks Windows console control events (Ctrl+C, Ctrl+Break, console close, logoff, shutdown)
    /// so CLI apps can run graceful cleanup before process termination.
    /// </summary>
    public sealed class ConsoleShutdownGuard : IDisposable
    {
        private delegate bool ConsoleCtrlDelegate(uint ctrlType);

        private readonly ConsoleCtrlDelegate _handler;
        private readonly Action _onShutdown;
        private readonly ManualResetEventSlim _cleanupDone = new ManualResetEventSlim(false);
        private readonly bool _registered;
        private int _triggered;
        private int _disposed;

        public ConsoleShutdownGuard(Action onShutdown)
        {
            _onShutdown = onShutdown ?? throw new ArgumentNullException(nameof(onShutdown));
            _handler = HandleCtrl;
            _registered = SetConsoleCtrlHandler(_handler, true);
        }

        public void MarkCleanupDone()
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            try { _cleanupDone.Set(); } catch (ObjectDisposedException) { }
        }

        private int _lastCtrlType = -1;

        /// <summary>Last console control event received (-1 if none). 5 = logoff, 6 = shutdown.</summary>
        public int LastCtrlType => Volatile.Read(ref _lastCtrlType);

        public bool IsSessionEnding { get { int t = LastCtrlType; return t == 5 || t == 6; } }

        private bool HandleCtrl(uint ctrlType)
        {
            Volatile.Write(ref _lastCtrlType, (int)ctrlType);
            if (Interlocked.Exchange(ref _triggered, 1) == 0)
            {
                try { _onShutdown(); } catch { }
            }

            // CTRL_CLOSE_EVENT(2), CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6):
            // Windows terminates the process as soon as this handler returns, so wait briefly for cleanup.
            if (ctrlType >= 2)
            {
                try { _cleanupDone.Wait(4500); } catch { }
                return false;
            }

            return true;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try { _cleanupDone.Set(); } catch (ObjectDisposedException) { }
                if (_registered)
                {
                    try { SetConsoleCtrlHandler(_handler, false); } catch { }
                }
                try { _cleanupDone.Dispose(); } catch { }
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handler, bool add);
    }
}

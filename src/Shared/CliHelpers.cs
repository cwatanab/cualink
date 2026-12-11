using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Threading;

namespace CuaLink.Shared
{
    public static class CliLogger
    {
        private const int MaxQueuedDebugLines = 512;
        private static readonly object LockObj = new object();
        private static readonly object DebugQueueLock = new object();
        private static readonly Queue<string> DebugQueue = new Queue<string>();
        private static readonly AutoResetEvent DebugQueueSignal = new AutoResetEvent(false);
        private static bool _debugWorkerStarted;
        private static int _droppedDebugLines;
        private static volatile bool _useMillisecondTimestamps;

        public static bool UseMillisecondTimestamps
        {
            get => _useMillisecondTimestamps;
            set => _useMillisecondTimestamps = value;
        }

        internal static string FormatLine(string message, bool isDebug, bool useMilliseconds, DateTime? timestamp = null)
        {
            var dt = timestamp ?? DateTime.Now;
            var timeFormat = (isDebug || useMilliseconds) ? "HH:mm:ss.fff" : "HH:mm:ss";
            var prefix = "[" + dt.ToString(timeFormat, CultureInfo.InvariantCulture) + "] ";
            return isDebug ? prefix + "[DEBUG] " + message : prefix + message;
        }

        public static void Info(string message)
        {
            lock (LockObj)
            {
                Console.WriteLine(FormatLine(message, false, UseMillisecondTimestamps));
            }
        }

        public static void Debug(string message)
        {
            var formatted = FormatLine(message, true, true);
            lock (DebugQueueLock)
            {
                if (!_debugWorkerStarted)
                {
                    _debugWorkerStarted = true;
                    var worker = new Thread(DebugWriterLoop)
                    {
                        IsBackground = true,
                        Name = "CuaLink-DebugLog"
                    };
                    worker.Start();
                }

                if (DebugQueue.Count >= MaxQueuedDebugLines)
                {
                    _droppedDebugLines++;
                    return;
                }
                DebugQueue.Enqueue(formatted);
            }
            DebugQueueSignal.Set();
        }

        private static void DebugWriterLoop()
        {
            var batch = new List<string>(64);
            while (true)
            {
                DebugQueueSignal.WaitOne();
                while (true)
                {
                    batch.Clear();
                    int dropped = 0;
                    lock (DebugQueueLock)
                    {
                        while (DebugQueue.Count > 0 && batch.Count < 64)
                            batch.Add(DebugQueue.Dequeue());
                        if (_droppedDebugLines > 0)
                        {
                            dropped = _droppedDebugLines;
                            _droppedDebugLines = 0;
                        }
                    }

                    if (batch.Count == 0 && dropped == 0)
                        break;

                    try
                    {
                        lock (LockObj)
                        {
                            for (int i = 0; i < batch.Count; i++)
                                Console.WriteLine(batch[i]);
                            if (dropped > 0)
                                Console.WriteLine(FormatLine("suppressed " + dropped.ToString(CultureInfo.InvariantCulture) + " debug log line" + (dropped == 1 ? "" : "s") + " (queue full)", true, true));
                        }
                    }
                    catch
                    {
                        // Never let a broken stdout pipe crash the host/client process from the debug logger thread.
                    }
                }
            }
        }

        public static void Error(string message)
        {
            lock (LockObj)
            {
                Console.Error.WriteLine(FormatLine(message, false, UseMillisecondTimestamps));
            }
        }

        public static void ErrorRaw(string message)
        {
            lock (LockObj)
            {
                Console.Error.WriteLine(message);
            }
        }
    }

    public static class CliArgReader
    {
        public static bool TryReadValue(string[] args, ref int index, string option, out string value, out string error)
        {
            if (args == null || index + 1 >= args.Length)
            {
                value = null;
                error = "Option " + option + " requires a value.";
                return false;
            }
            index++;
            value = args[index];
            error = null;
            return true;
        }

        public static bool TryReadNonEmptyValue(string[] args, ref int index, string option, out string value, out string error)
        {
            if (!TryReadValue(args, ref index, option, out value, out error))
                return false;
            if (string.IsNullOrWhiteSpace(value))
            {
                error = "Option " + option + " must not be empty.";
                value = null;
                return false;
            }
            value = value.Trim();
            return true;
        }

        public static bool TryReadPort(string[] args, ref int index, string option, out int port, out string error)
        {
            port = 0;
            if (!TryReadValue(args, ref index, option, out string raw, out error))
                return false;
            if (!CuaLinkConfig.TryParsePort(raw, out port))
            {
                error = "Invalid port for " + option + " (1-65535): " + raw;
                return false;
            }
            return true;
        }

        public static bool TryReadFullPath(string[] args, ref int index, string option, out string fullPath, out string error)
        {
            fullPath = null;
            if (!TryReadNonEmptyValue(args, ref index, option, out string raw, out error))
                return false;
            try
            {
                fullPath = Path.GetFullPath(raw);
                return true;
            }
            catch (Exception ex)
            {
                error = "Invalid path for " + option + ": " + ex.Message;
                return false;
            }
        }
    }
}

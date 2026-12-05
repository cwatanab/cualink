using System;
using System.Globalization;
using System.IO;

namespace CuaLink.Shared
{
    public static class CliLogger
    {
        private static readonly object LockObj = new object();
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
            lock (LockObj)
            {
                Console.WriteLine(FormatLine(message, true, true));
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

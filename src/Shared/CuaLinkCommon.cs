using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace CuaLink.Shared
{
    public class CuaLinkConfig
    {
        public const string ConfigFileName = "cualink.ini";
        public const string HostCertFileName = "cualink-host.pfx";
        public const string McpConfigDirName = ".agents";
        public const string McpConfigFileName = "mcp_config.json";
        public const string SectionName = "CuaLink";
        public const string DefaultHostAddress = "cualink-host.local";
        public const int DefaultTunnelPort = 9000;
        public const int DefaultMcpForwardPort = 18080;
        public const int DefaultLocalDriverPort = 8080;
        public const int MinTokenLength = 32;

        public string HostAddress { get; set; } = DefaultHostAddress;
        public int TunnelPort { get; set; } = DefaultTunnelPort;
        public int McpForwardPort { get; set; } = DefaultMcpForwardPort;
        public int LocalDriverPort { get; set; } = DefaultLocalDriverPort;
        public string Token { get; set; } = "";
        public string TunnelToken { get; set; } = "";
        public string HostCertSha256 { get; set; } = "";

        public static string GetMcpConfigPath(string configDir)
        {
            return Path.Combine(configDir ?? "", McpConfigDirName, McpConfigFileName);
        }

        public static string GetHostCertPath(string configDir)
        {
            return Path.Combine(configDir ?? "", HostCertFileName);
        }

        public static bool IsValidPort(int port)
        {
            return port >= 1 && port <= 65535;
        }

        public static bool TryParsePort(string text, out int port)
        {
            return int.TryParse((text ?? "").Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out port) && IsValidPort(port);
        }

        public const int MaxConfigFileBytes = 1024 * 1024;
        public const int MaxAuthTokenBytes = 256;

        public static bool IsValidToken(string token)
        {
            if (string.IsNullOrWhiteSpace(token)) return false;
            var trimmed = token.Trim();
            if (trimmed.IndexOf('\r') >= 0 || trimmed.IndexOf('\n') >= 0 || trimmed.IndexOf('\0') >= 0)
                return false;
            return trimmed.Length >= MinTokenLength && Encoding.UTF8.GetByteCount(trimmed) <= MaxAuthTokenBytes;
        }

        internal static string SanitizeSingleLine(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            return value.Replace("\r", "").Replace("\n", "").Replace("\0", "").Trim();
        }

        public void Normalize()
        {
            var host = SanitizeSingleLine(HostAddress);
            HostAddress = string.IsNullOrWhiteSpace(host) ? DefaultHostAddress : host;

            if (!IsValidPort(TunnelPort))
                TunnelPort = DefaultTunnelPort;
            if (!IsValidPort(McpForwardPort))
                McpForwardPort = DefaultMcpForwardPort;
            if (!IsValidPort(LocalDriverPort))
                LocalDriverPort = DefaultLocalDriverPort;

            Token = SanitizeSingleLine(Token);
            TunnelToken = SanitizeSingleLine(TunnelToken);
            HostCertSha256 = TunnelTls.NormalizeFingerprint(SanitizeSingleLine(HostCertSha256));
        }

        public static bool TryLoad(string path, out CuaLinkConfig config, out string error)
        {
            return TryLoad(path, out config, out error, out _, out _);
        }

        public static bool TryLoad(string path, out CuaLinkConfig config, out string error, out List<string> warnings)
        {
            return TryLoad(path, out config, out error, out warnings, out _);
        }

        public static bool TryLoad(string path, out CuaLinkConfig config, out string error, out List<string> warnings, out bool hasRecognizedContent)
        {
            return TryLoad(path, out config, out error, out warnings, out hasRecognizedContent, out _);
        }

        internal static bool TryLoad(string path, out CuaLinkConfig config, out string error, out List<string> warnings, out bool hasRecognizedContent, out long fileLength)
        {
            config = new CuaLinkConfig();
            error = null;
            warnings = new List<string>();
            hasRecognizedContent = false;
            fileLength = 0;

            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return true;

            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    fileLength = fs.Length;
                    if (fileLength > MaxConfigFileBytes)
                    {
                        error = "Config file exceeds maximum allowed size (" + MaxConfigFileBytes.ToString(CultureInfo.InvariantCulture) + " bytes).";
                        return false;
                    }

                    using (var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                    {
                        config = ParseFrom(reader, warnings, out hasRecognizedContent);
                    }
                }
                return true;
            }
            catch (FileNotFoundException)
            {
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        public static bool TryParseText(string text, out CuaLinkConfig config, out string error)
        {
            return TryParseText(text, out config, out error, out _, out _);
        }

        public static bool TryParseText(string text, out CuaLinkConfig config, out string error, out List<string> warnings, out bool hasRecognizedContent)
        {
            config = new CuaLinkConfig();
            error = null;
            warnings = new List<string>();
            hasRecognizedContent = false;
            if (text == null)
            {
                error = "Config text is empty.";
                return false;
            }
            if (text.Length > MaxConfigFileBytes)
            {
                error = "Config text exceeds maximum allowed size (" + MaxConfigFileBytes.ToString(CultureInfo.InvariantCulture) + " bytes).";
                return false;
            }
            if (text.Length > 0 && text[0] == '\uFEFF')
                text = text.Substring(1);

            using (var reader = new StringReader(text))
            {
                config = ParseFrom(reader, warnings, out hasRecognizedContent);
            }
            return true;
        }

        private static CuaLinkConfig ParseFrom(TextReader reader, List<string> warnings, out bool hasRecognizedContent)
        {
            var cfg = new CuaLinkConfig();
            bool inTargetSection = true;
            bool sawTargetSection = false;
            bool sawKnownKey = false;

            string rawLine;
            while ((rawLine = reader.ReadLine()) != null)
            {
                if (string.IsNullOrWhiteSpace(rawLine)) continue;
                var trimmed = rawLine.Trim();
                if (trimmed.Length == 0 || trimmed[0] == ';' || trimmed[0] == '#')
                    continue;

                if (trimmed[0] == '[' && trimmed[trimmed.Length - 1] == ']')
                {
                    var section = trimmed.Substring(1, trimmed.Length - 2).Trim();
                    inTargetSection = string.Equals(section, SectionName, StringComparison.OrdinalIgnoreCase);
                    if (inTargetSection)
                        sawTargetSection = true;
                    continue;
                }

                if (!inTargetSection) continue;

                var eq = trimmed.IndexOf('=');
                if (eq <= 0) continue;

                var key = trimmed.Substring(0, eq).Trim();
                if (key.Length == 0) continue;
                var val = trimmed.Substring(eq + 1).Trim();

                if (string.Equals(key, "HostAddress", StringComparison.OrdinalIgnoreCase))
                {
                    cfg.HostAddress = val;
                    sawKnownKey = true;
                }
                else if (string.Equals(key, "TunnelPort", StringComparison.OrdinalIgnoreCase))
                {
                    sawKnownKey = true;
                    cfg.TunnelPort = ParsePortSetting("TunnelPort", val, DefaultTunnelPort, warnings);
                }
                else if (string.Equals(key, "McpForwardPort", StringComparison.OrdinalIgnoreCase))
                {
                    sawKnownKey = true;
                    cfg.McpForwardPort = ParsePortSetting("McpForwardPort", val, DefaultMcpForwardPort, warnings);
                }
                else if (string.Equals(key, "LocalDriverPort", StringComparison.OrdinalIgnoreCase))
                {
                    sawKnownKey = true;
                    cfg.LocalDriverPort = ParsePortSetting("LocalDriverPort", val, DefaultLocalDriverPort, warnings);
                }
                else if (string.Equals(key, "Token", StringComparison.OrdinalIgnoreCase))
                {
                    cfg.Token = val;
                    sawKnownKey = true;
                }
                else if (string.Equals(key, "TunnelToken", StringComparison.OrdinalIgnoreCase))
                {
                    cfg.TunnelToken = val;
                    sawKnownKey = true;
                }
                else if (string.Equals(key, "HostCertSha256", StringComparison.OrdinalIgnoreCase))
                {
                    cfg.HostCertSha256 = val;
                    sawKnownKey = true;
                }
            }

            hasRecognizedContent = sawTargetSection || sawKnownKey;
            cfg.Normalize();
            return cfg;
        }

        private static int ParsePortSetting(string keyName, string val, int defaultPort, List<string> warnings)
        {
            if (int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int p) && IsValidPort(p))
                return p;

            warnings.Add(keyName + " \"" + val + "\" is invalid; using " + defaultPort.ToString(CultureInfo.InvariantCulture) + ".");
            return defaultPort;
        }

        public static CuaLinkConfig Load(string path)
        {
            TryLoad(path, out CuaLinkConfig cfg, out _);
            return cfg;
        }

        public void Save(string path)
        {
            CuaLinkUtil.WriteAllTextAtomic(path, Serialize(), p => CuaLinkUtil.RestrictOwnerOnlyAcl(p, isDirectory: false));
            CuaLinkUtil.RestrictOwnerOnlyAcl(path, isDirectory: false);
        }

        public string Serialize()
        {
            Normalize();
            var sb = new StringBuilder();
            sb.AppendLine("[" + SectionName + "]");
            sb.AppendLine("HostAddress=" + HostAddress);
            sb.AppendLine("TunnelPort=" + TunnelPort.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("McpForwardPort=" + McpForwardPort.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("LocalDriverPort=" + LocalDriverPort.ToString(CultureInfo.InvariantCulture));
            sb.AppendLine("Token=" + Token);
            sb.AppendLine("TunnelToken=" + TunnelToken);
            sb.AppendLine("HostCertSha256=" + HostCertSha256);
            return sb.ToString();
        }

        public static string EscapeJson(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            int firstEscape = -1;
            for (int i = 0; i < s.Length; i++)
            {
                char ch = s[i];
                if (ch == '\\' || ch == '"' || ch < 0x20)
                {
                    firstEscape = i;
                    break;
                }
            }
            if (firstEscape < 0) return s;

            var sb = new StringBuilder(s.Length + 8);
            if (firstEscape > 0)
                sb.Append(s, 0, firstEscape);

            for (int i = firstEscape; i < s.Length; i++)
            {
                char ch = s[i];
                switch (ch)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    default:
                        if (ch < 0x20)
                            sb.AppendFormat(CultureInfo.InvariantCulture, "\\u{0:x4}", (int)ch);
                        else
                            sb.Append(ch);
                        break;
                }
            }
            return sb.ToString();
        }
    }

    public static class CuaLinkUtil
    {
        private static readonly UTF8Encoding Utf8NoBom = new UTF8Encoding(false);

        public static string GetAppVersion()
        {
            var asm = Assembly.GetEntryAssembly() ?? Assembly.GetExecutingAssembly();
            var infoAttr = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>();
            if (infoAttr != null && !string.IsNullOrWhiteSpace(infoAttr.InformationalVersion))
            {
                var info = infoAttr.InformationalVersion.Trim();
                var plus = info.IndexOf('+');
                return plus > 0 ? info.Substring(0, plus) : info;
            }
            var ver = asm.GetName().Version;
            return ver != null ? ver.ToString(3) : "0.0.0";
        }

        public static bool IsAdministrator()
        {
            using (var identity = WindowsIdentity.GetCurrent())
            {
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        private const string HexDigits = "0123456789abcdef";

        public static string ToLowerHex(byte[] bytes)
        {
            if (bytes == null || bytes.Length == 0) return "";
            var chars = new char[bytes.Length * 2];
            for (int i = 0; i < bytes.Length; i++)
            {
                byte b = bytes[i];
                chars[i * 2] = HexDigits[b >> 4];
                chars[i * 2 + 1] = HexDigits[b & 0x0F];
            }
            return new string(chars);
        }

        internal static bool TryParseHex4(string text, int offset, out int value)
        {
            value = 0;
            if (text == null || offset < 0 || offset + 4 > text.Length)
                return false;
            int result = 0;
            for (int k = 0; k < 4; k++)
            {
                char c = text[offset + k];
                int digit;
                if (c >= '0' && c <= '9') digit = c - '0';
                else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
                else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
                else return false;
                result = (result << 4) | digit;
            }
            value = result;
            return true;
        }

        internal static string GenerateRandomHex(int byteCount)
        {
            if (byteCount <= 0) return "";
            var bytes = new byte[byteCount];
            try
            {
                using (var rng = RandomNumberGenerator.Create())
                {
                    rng.GetBytes(bytes);
                }
                return ToLowerHex(bytes);
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        public static string GenerateToken()
        {
            return "cualink-" + GenerateRandomHex(32);
        }

        internal static void RestrictOwnerOnlyAcl(string path, bool isDirectory)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            try
            {
                FileSystemSecurity security = isDirectory ? (FileSystemSecurity)new DirectorySecurity() : new FileSecurity();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                InheritanceFlags inherit = isDirectory
                    ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit
                    : InheritanceFlags.None;

                using (var identity = WindowsIdentity.GetCurrent())
                {
                    if (identity?.User != null)
                    {
                        security.AddAccessRule(new FileSystemAccessRule(
                            identity.User, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                    }
                }
                security.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                security.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

                if (isDirectory)
                    Directory.SetAccessControl(path, (DirectorySecurity)security);
                else
                    File.SetAccessControl(path, (FileSecurity)security);
            }
            catch
            {
                // Best effort on non-NTFS filesystems or restricted environments.
            }
        }

        public static string BuildMcpConfigJson(int mcpForwardPort, string token)
        {
            var sb = new StringBuilder();
            sb.AppendLine("{");
            sb.AppendLine("  \"mcpServers\": {");
            sb.AppendLine("    \"cualink-client\": {");
            sb.AppendLine("      \"url\": \"http://127.0.0.1:" + mcpForwardPort.ToString(CultureInfo.InvariantCulture) + "/mcp\",");
            sb.AppendLine("      \"headers\": {");
            sb.AppendLine("        \"Authorization\": \"Bearer " + CuaLinkConfig.EscapeJson(token ?? "") + "\"");
            sb.AppendLine("      }");
            sb.AppendLine("    }");
            sb.AppendLine("  }");
            sb.AppendLine("}");
            return sb.ToString();
        }

        /// <summary>
        /// Writes UTF-8 (no BOM) text atomically via a flushed temp file in the same directory
        /// so abrupt power loss or USB removal cannot leave a truncated config file.
        /// </summary>
        public static void WriteAllTextAtomic(string path, string content)
        {
            WriteAllBytesAtomic(path, Utf8NoBom.GetBytes(content ?? ""));
        }

        internal static void WriteAllTextAtomic(string path, string content, Action<string> prepareTempFile)
        {
            WriteAllBytesAtomic(path, Utf8NoBom.GetBytes(content ?? ""), prepareTempFile);
        }

        /// <summary>
        /// Writes raw bytes atomically via a WriteThrough flushed temp file in the same directory.
        /// </summary>
        public static void WriteAllBytesAtomic(string path, byte[] bytes)
        {
            WriteAllBytesAtomic(path, bytes, null);
        }

        internal static void WriteAllBytesAtomic(string path, byte[] bytes, Action<string> prepareTempFile)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("File path must not be empty.", nameof(path));

            var payload = bytes ?? Array.Empty<byte>();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            var tempPath = path + "." + GenerateRandomHex(6) + ".tmp";
            try
            {
                using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    if (payload.Length > 0)
                        fs.Write(payload, 0, payload.Length);
                    fs.Flush(true);
                }

                prepareTempFile?.Invoke(tempPath);

                if (File.Exists(path))
                {
                    try
                    {
                        File.Replace(tempPath, path, null, ignoreMetadataErrors: true);
                        return;
                    }
                    catch (FileNotFoundException)
                    {
                        // Destination was deleted concurrently; fall through to File.Move.
                    }
                }

                try
                {
                    File.Move(tempPath, path);
                }
                catch (IOException) when (File.Exists(path))
                {
                    File.Replace(tempPath, path, null, ignoreMetadataErrors: true);
                }
            }
            catch
            {
                TryDeleteFile(tempPath);
                throw;
            }
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                if (File.Exists(path)) File.Delete(path);
            }
            catch
            {
            }
        }

        public static async Task<bool> IsLocalPortOpenAsync(int port, int timeoutMs = 400, CancellationToken ct = default(CancellationToken))
        {
            if (!CuaLinkConfig.IsValidPort(port) || ct.IsCancellationRequested)
                return false;

            int effectiveTimeoutMs = timeoutMs > 0 ? timeoutMs : 1;

            using (var client = new TcpClient(AddressFamily.InterNetwork))
            {
                try
                {
                    await TunnelProtocol.ConnectWithTimeoutAsync(client, IPAddress.Loopback, port, effectiveTimeoutMs, ct).ConfigureAwait(false);
                    return client.Connected;
                }
                catch
                {
                    return false;
                }
            }
        }

        public static void KillProcessSafely(Process proc)
        {
            if (proc == null) return;
            try
            {
                if (!proc.HasExited)
                {
                    try { proc.Kill(); } catch { }
                    // Wait even if Kill() threw (e.g. Access Denied while OS Job Object is terminating it)
                    // so file handles in isolated runtime folders are released before directory cleanup.
                    try { proc.WaitForExit(2000); } catch { }
                }
            }
            catch
            {
                // ignore already exited or inaccessible process
            }
            finally
            {
                try { proc.Dispose(); } catch { }
            }
        }

        public static void DeleteDirectoryForcefully(string dir, int retries = 5, int retryDelayMs = 120)
        {
            TryDeleteDirectoryForcefully(dir, out _, retries, retryDelayMs);
        }

        public static bool TryDeleteDirectoryForcefully(string dir, out string error, int retries = 5, int retryDelayMs = 120)
        {
            error = null;
            if (string.IsNullOrEmpty(dir)) return true;

            int attempts = retries > 0 ? retries : 1;
            Exception lastEx = null;
            for (int i = 0; i < attempts; i++)
            {
                try
                {
                    if (!Directory.Exists(dir)) return true;
                    ClearReadOnlyAttributes(dir);
                    Directory.Delete(dir, true);
                    return !Directory.Exists(dir);
                }
                catch (Exception ex)
                {
                    lastEx = ex;
                    if (i + 1 < attempts && retryDelayMs > 0)
                        Thread.Sleep(retryDelayMs);
                }
            }

            if (!Directory.Exists(dir))
                return true;

            error = lastEx != null ? lastEx.Message : "Directory still exists after deletion attempts.";
            return false;
        }

        private static void ClearReadOnlyAttributes(string rootDir)
        {
            var stack = new Stack<DirectoryInfo>();
            try
            {
                var root = new DirectoryInfo(rootDir);
                if (!root.Exists) return;
                stack.Push(root);
            }
            catch
            {
                return;
            }

            while (stack.Count > 0)
            {
                var current = stack.Pop();
                FileAttributes attrs;
                try
                {
                    attrs = current.Attributes;
                    if ((attrs & FileAttributes.ReadOnly) != 0)
                        current.Attributes = attrs & ~FileAttributes.ReadOnly;
                }
                catch
                {
                    continue;
                }

                // Never traverse into junctions or symlinks to avoid touching files outside the runtime folder.
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                    continue;

                try
                {
                    foreach (var file in current.EnumerateFiles())
                    {
                        try
                        {
                            var fileAttrs = file.Attributes;
                            if ((fileAttrs & FileAttributes.ReparsePoint) != 0)
                                continue;
                            if ((fileAttrs & FileAttributes.ReadOnly) != 0)
                                file.Attributes = fileAttrs & ~FileAttributes.ReadOnly;
                        }
                        catch { }
                    }
                }
                catch { }

                try
                {
                    foreach (var subDir in current.EnumerateDirectories())
                    {
                        stack.Push(subDir);
                    }
                }
                catch { }
            }
        }
    }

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

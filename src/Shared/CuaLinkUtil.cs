using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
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
}

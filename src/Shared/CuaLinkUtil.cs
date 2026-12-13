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

        internal static bool RestrictOwnerOnlyAcl(string path, bool isDirectory, out string error)
        {
            return SafeFileOps.RestrictOwnerOnlyAcl(path, isDirectory, out error);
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
            WriteAllBytesAtomic(path, Utf8NoBom.GetBytes(content ?? ""), restrictOwnerOnly: false, onAclWarning: null);
        }

        internal static void WriteAllTextAtomic(string path, string content, bool restrictOwnerOnly, Action<string> onAclWarning = null)
        {
            WriteAllBytesAtomic(path, Utf8NoBom.GetBytes(content ?? ""), restrictOwnerOnly, onAclWarning);
        }

        /// <summary>
        /// Writes raw bytes atomically via a WriteThrough flushed temp file in the same directory.
        /// </summary>
        public static void WriteAllBytesAtomic(string path, byte[] bytes)
        {
            WriteAllBytesAtomic(path, bytes, restrictOwnerOnly: false, onAclWarning: null);
        }

        internal static void WriteAllBytesAtomic(string path, byte[] bytes, bool restrictOwnerOnly, Action<string> onAclWarning = null)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("File path must not be empty.", nameof(path));

            var payload = bytes ?? Array.Empty<byte>();
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
            {
                if (Directory.Exists(dir))
                {
                    if (SafeFileOps.IsReparsePoint(dir))
                        throw new IOException("Refusing atomic write into a reparse point directory: " + dir);
                }
                else
                {
                    Directory.CreateDirectory(dir);
                }
            }
            if (File.Exists(path) && SafeFileOps.IsReparsePoint(path))
                throw new IOException("Refusing atomic write to a reparse point file: " + path);

            var tempPath = path + "." + GenerateRandomHex(6) + ".tmp";
            bool tempAclAppliedAtCreate = false;
            try
            {
                using (var fs = CreateTempFileStream(tempPath, restrictOwnerOnly, out tempAclAppliedAtCreate, out string createAclErr))
                {
                    if (payload.Length > 0)
                        fs.Write(payload, 0, payload.Length);
                    fs.Flush(true);
                    if (restrictOwnerOnly && !tempAclAppliedAtCreate && !string.IsNullOrEmpty(createAclErr))
                        onAclWarning?.Invoke("Could not apply owner-only ACL at creation on " + path + ": " + createAclErr);
                }

                if (restrictOwnerOnly && !tempAclAppliedAtCreate)
                {
                    if (!RestrictOwnerOnlyAcl(tempPath, isDirectory: false, out string tempErr))
                        onAclWarning?.Invoke("Could not restrict ACL on temp file for " + path + ": " + tempErr);
                }

                bool replaced = false;
                if (File.Exists(path))
                {
                    if (restrictOwnerOnly)
                    {
                        // Tighten destination DACL BEFORE File.Replace because File.Replace preserves the
                        // destination file's DACL; otherwise secrets could briefly inherit a loose DACL.
                        if (!RestrictOwnerOnlyAcl(path, isDirectory: false, out string preErr))
                            onAclWarning?.Invoke("Could not restrict ACL before replacing " + path + ": " + preErr);
                    }
                    try
                    {
                        File.Replace(tempPath, path, null, ignoreMetadataErrors: true);
                        replaced = true;
                    }
                    catch (FileNotFoundException)
                    {
                        // Destination was deleted concurrently; fall through to File.Move.
                    }
                }

                if (!replaced)
                {
                    try
                    {
                        File.Move(tempPath, path);
                    }
                    catch (IOException) when (File.Exists(path))
                    {
                        if (restrictOwnerOnly)
                        {
                            if (!RestrictOwnerOnlyAcl(path, isDirectory: false, out string preErr))
                                onAclWarning?.Invoke("Could not restrict ACL before replacing " + path + ": " + preErr);
                        }
                        File.Replace(tempPath, path, null, ignoreMetadataErrors: true);
                        replaced = true;
                    }
                }

                if (restrictOwnerOnly && (replaced || !tempAclAppliedAtCreate))
                {
                    if (!RestrictOwnerOnlyAcl(path, isDirectory: false, out string dstErr))
                        onAclWarning?.Invoke("Could not restrict ACL on " + path + ": " + dstErr);
                }
            }
            catch
            {
                TryDeleteFile(tempPath);
                throw;
            }
        }

        private static FileStream CreateTempFileStream(string tempPath, bool restrictOwnerOnly, out bool aclAppliedAtCreate, out string aclError)
        {
            aclAppliedAtCreate = false;
            aclError = null;
            if (restrictOwnerOnly)
            {
                try
                {
                    var security = SafeFileOps.BuildOwnerOnlyFileSecurity();
                    var fs = new FileStream(
                        tempPath,
                        FileMode.CreateNew,
                        FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes | FileSystemRights.ReadPermissions | FileSystemRights.ChangePermissions,
                        FileShare.None,
                        4096,
                        FileOptions.WriteThrough,
                        security);
                    aclAppliedAtCreate = true;
                    return fs;
                }
                catch (Exception ex) when (!File.Exists(tempPath))
                {
                    // Non-NTFS or restricted environment: fall back to standard creation and report warning.
                    aclError = ex.Message;
                }
            }
            return new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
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
                    SafeFileOps.DeleteDirectoryReparseSafe(dir);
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
    }
}

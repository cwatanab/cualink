using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CuaLink.Shared;

namespace CuaLink.Tests
{
    internal static class ConfigAndUtilTests
    {
        public static IEnumerable<TestCase> GetTests()
        {
            yield return TestCase.Sync("Config_Defaults_AreValid", Config_Defaults_AreValid);
            yield return TestCase.Sync("Config_SaveAndLoad_RoundTrip", Config_SaveAndLoad_RoundTrip);
            yield return TestCase.Sync("Config_Load_CorruptedIni_FallsBackToDefaults", Config_Load_CorruptedIni_FallsBackToDefaults);
            yield return TestCase.Sync("Config_Load_CommentsSectionsAndCaseInsensitive", Config_Load_CommentsSectionsAndCaseInsensitive);
            yield return TestCase.Sync("Config_Load_OutOfRangePorts_Normalized", Config_Load_OutOfRangePorts_Normalized);
            yield return TestCase.Sync("Config_Save_AtomicOverwrite_LeavesNoTempFiles", Config_Save_AtomicOverwrite_LeavesNoTempFiles);
            yield return TestCase.Sync("Config_ValidationHelpers", Config_ValidationHelpers);
            yield return TestCase.Sync("Config_TryLoad_LockedFile_ReturnsError", Config_TryLoad_LockedFile_ReturnsError);
            yield return TestCase.Sync("Config_TryLoad_MissingFile_ReturnsDefaults", Config_TryLoad_MissingFile_ReturnsDefaults);
            yield return TestCase.Sync("Util_GetAppVersion_ReturnsExpected", Util_GetAppVersion_ReturnsExpected);
            yield return TestCase.Sync("Util_GenerateToken_FormatAndUniqueness", Util_GenerateToken_FormatAndUniqueness);
            yield return TestCase.Sync("Util_BuildMcpConfigJson_EscapesToken", Util_BuildMcpConfigJson_EscapesToken);
            yield return TestCase.Sync("Util_WriteAllTextAtomic_RejectsEmptyPath", Util_WriteAllTextAtomic_RejectsEmptyPath);
            yield return TestCase.Async("Util_IsLocalPortOpenAsync_OpenAndClosed", Util_IsLocalPortOpenAsync_OpenAndClosed);
            yield return TestCase.Async("Util_IsLocalPortOpenAsync_CancelledAndZeroTimeout", Util_IsLocalPortOpenAsync_CancelledAndZeroTimeout);
            yield return TestCase.Sync("Util_DeleteDirectoryForcefully_RemovesReadOnlyFiles", Util_DeleteDirectoryForcefully_RemovesReadOnlyFiles);
            yield return TestCase.Sync("Util_RuntimeDirectoryManager_CleansStaleAndProtectsActive", Util_RuntimeDirectoryManager_CleansStaleAndProtectsActive);
            yield return TestCase.Sync("Config_TryLoad_InvalidPortsEmitWarnings", Config_TryLoad_InvalidPortsEmitWarnings);
            yield return TestCase.Sync("Util_ConsoleShutdownGuard_PostDisposeIsSafe", Util_ConsoleShutdownGuard_PostDisposeIsSafe);
            yield return TestCase.Async("Util_ProcessJobTracker_TerminatesChildOnDispose", Util_ProcessJobTracker_TerminatesChildOnDispose);
            yield return TestCase.Sync("Util_HexAndFixedTimeAndBufferScrubbing", Util_HexAndFixedTimeAndBufferScrubbing);
            yield return TestCase.Sync("Config_OversizedFilesRejected_AndEscapeJsonFastPath", Config_OversizedFilesRejected_AndEscapeJsonFastPath);
            yield return TestCase.Sync("Config_IsValidToken_RejectsCrlfAndNull_AndEmptyPfxRejected", Config_IsValidToken_RejectsCrlfAndNull_AndEmptyPfxRejected);
            yield return TestCase.Sync("Security_PfxDpapiProtected_AndLegacyMigrated", Security_PfxDpapiProtected_AndLegacyMigrated);
            yield return TestCase.Sync("Security_SafeFileOps_ReparseSafeDelete_AndPortPidCheck", Security_SafeFileOps_ReparseSafeDelete_AndPortPidCheck);
            yield return TestCase.Sync("Security_AdminOnlyAclCheck_RejectsUserWritableTemp", Security_AdminOnlyAclCheck_RejectsUserWritableTemp);
            yield return TestCase.Sync("Security_McpConfigJson_TightensAclOnUnchanged", Security_McpConfigJson_TightensAclOnUnchanged);
            yield return TestCase.Sync("Security_SafeFileOps_GenericInheritOnlyAce_AndDriverHashVerification", Security_SafeFileOps_GenericInheritOnlyAce_AndDriverHashVerification);
            yield return TestCase.Sync("Security_DriverHashFailClosed_AndWriteAllBytesAtomicRejectsReparse", Security_DriverHashFailClosed_AndWriteAllBytesAtomicRejectsReparse);
        }

        private static void Config_Defaults_AreValid()
        {
            var cfg = new CuaLinkConfig();
            TestUtil.Assert(cfg.HostAddress == CuaLinkConfig.DefaultHostAddress, "DefaultHostAddress");
            TestUtil.Assert(cfg.TunnelPort == 9000, "DefaultTunnelPort");
            TestUtil.Assert(cfg.McpForwardPort == 18080, "DefaultMcpForwardPort");
            TestUtil.Assert(cfg.LocalDriverPort == 8080, "DefaultLocalDriverPort");
            TestUtil.Assert(cfg.Token == "", "DefaultToken");
        }

        private static void Config_SaveAndLoad_RoundTrip()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                var src = new CuaLinkConfig
                {
                    HostAddress = "PC-日本語.local",
                    TunnelPort = 19000,
                    McpForwardPort = 28080,
                    LocalDriverPort = 18081,
                    Token = "cualink-eq=val\"quote\"\\slash\t12345678901234567890"
                };
                src.Save(path);
                var raw = File.ReadAllText(path, Encoding.UTF8);
                TestUtil.Assert(raw.Contains("[CuaLink]"), "INI section header missing");
                var loaded = CuaLinkConfig.Load(path);
                TestUtil.Assert(loaded.HostAddress == src.HostAddress, "HostAddress mismatch");
                TestUtil.Assert(loaded.TunnelPort == src.TunnelPort, "TunnelPort mismatch");
                TestUtil.Assert(loaded.McpForwardPort == src.McpForwardPort, "McpForwardPort mismatch");
                TestUtil.Assert(loaded.LocalDriverPort == src.LocalDriverPort, "LocalDriverPort mismatch");
                TestUtil.Assert(loaded.Token == src.Token, "Token mismatch");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_Load_CorruptedIni_FallsBackToDefaults()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                File.WriteAllText(path, "not an ini line\n=missingkey\n   =spacedkey\nTunnelPort=abc\nMcpForwardPort=xyz\n", Encoding.UTF8);
                var cfg = CuaLinkConfig.Load(path);
                TestUtil.Assert(cfg.TunnelPort == CuaLinkConfig.DefaultTunnelPort, "Fallback TunnelPort");
                TestUtil.Assert(cfg.McpForwardPort == CuaLinkConfig.DefaultMcpForwardPort, "Fallback McpForwardPort");
                TestUtil.Assert(cfg.HostAddress == CuaLinkConfig.DefaultHostAddress, "Fallback HostAddress");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_Load_CommentsSectionsAndCaseInsensitive()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                var ini = string.Join("\r\n", new[]
                {
                    "; top comment",
                    "# hash comment",
                    "[Other]",
                    "HostAddress=ignored.local",
                    "TunnelPort=11111",
                    "",
                    "[cualink]",
                    "  hostaddress = 192.168.10.5 ",
                    "tunnelport = 19001",
                    "token = cualink-#keep;inline=12345678901234567890",
                    "[Another]",
                    "TunnelPort=22222"
                });
                File.WriteAllText(path, ini, Encoding.UTF8);
                var cfg = CuaLinkConfig.Load(path);
                TestUtil.Assert(cfg.HostAddress == "192.168.10.5", "Case-insensitive HostAddress");
                TestUtil.Assert(cfg.TunnelPort == 19001, "Section-filtered TunnelPort");
                TestUtil.Assert(cfg.Token == "cualink-#keep;inline=12345678901234567890", "Inline #/; preserved in Token");

                // Sectionless INI should also load
                var path2 = Path.Combine(dir, "sectionless.ini");
                File.WriteAllText(path2, "HostAddress=direct.local\nTunnelPort=9100\n", Encoding.UTF8);
                var cfg2 = CuaLinkConfig.Load(path2);
                TestUtil.Assert(cfg2.HostAddress == "direct.local", "Sectionless HostAddress");
                TestUtil.Assert(cfg2.TunnelPort == 9100, "Sectionless TunnelPort");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_Load_OutOfRangePorts_Normalized()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                File.WriteAllText(path, "[CuaLink]\nHostAddress=   \nTunnelPort=0\nMcpForwardPort=-5\nLocalDriverPort=70000\nToken=  \n", Encoding.UTF8);
                var cfg = CuaLinkConfig.Load(path);
                TestUtil.Assert(cfg.HostAddress == CuaLinkConfig.DefaultHostAddress, "Normalized HostAddress");
                TestUtil.Assert(cfg.TunnelPort == CuaLinkConfig.DefaultTunnelPort, "Normalized TunnelPort");
                TestUtil.Assert(cfg.McpForwardPort == CuaLinkConfig.DefaultMcpForwardPort, "Normalized McpForwardPort");
                TestUtil.Assert(cfg.LocalDriverPort == CuaLinkConfig.DefaultLocalDriverPort, "Normalized LocalDriverPort");
                TestUtil.Assert(cfg.Token == "", "Normalized Token");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_Save_AtomicOverwrite_LeavesNoTempFiles()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                var cfg = new CuaLinkConfig { TunnelPort = 9001, Token = CuaLinkUtil.GenerateToken() };
                cfg.Save(path);
                cfg.TunnelPort = 9002;
                cfg.Save(path);

                var loaded = CuaLinkConfig.Load(path);
                TestUtil.Assert(loaded.TunnelPort == 9002, "Updated TunnelPort");
                var leftovers = Directory.GetFiles(dir, "*.tmp");
                TestUtil.Assert(leftovers.Length == 0, "Expected no .tmp files, found " + leftovers.Length);
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_ValidationHelpers()
        {
            TestUtil.Assert(!CuaLinkConfig.IsValidPort(0), "Port 0 invalid");
            TestUtil.Assert(CuaLinkConfig.IsValidPort(1), "Port 1 valid");
            TestUtil.Assert(CuaLinkConfig.IsValidPort(65535), "Port 65535 valid");
            TestUtil.Assert(!CuaLinkConfig.IsValidPort(65536), "Port 65536 invalid");
            TestUtil.Assert(CuaLinkConfig.TryParsePort(" 9000 ", out int p) && p == 9000, "TryParsePort trimmed");
            TestUtil.Assert(!CuaLinkConfig.TryParsePort("abc", out _), "TryParsePort alpha");
            TestUtil.Assert(!CuaLinkConfig.IsValidToken(new string('a', 31)), "31-char token invalid");
            TestUtil.Assert(CuaLinkConfig.IsValidToken(new string('a', 32)), "32-char token valid");
            TestUtil.Assert(!CuaLinkConfig.IsValidToken("   "), "Whitespace token invalid");
        }

        private static void Config_TryLoad_LockedFile_ReturnsError()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                File.WriteAllText(path, "[CuaLink]\nTunnelPort=9001\n", Encoding.UTF8);

                using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    bool ok = CuaLinkConfig.TryLoad(path, out CuaLinkConfig cfg, out string err);
                    TestUtil.Assert(!ok, "TryLoad must fail when file is locked exclusively");
                    TestUtil.Assert(!string.IsNullOrWhiteSpace(err), "Error message expected");
                    TestUtil.Assert(cfg != null, "Fallback config object expected");
                }
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_TryLoad_MissingFile_ReturnsDefaults()
        {
            var missing = Path.Combine(Path.GetTempPath(), "nonexistent-" + Guid.NewGuid().ToString("N") + ".ini");
            bool ok = CuaLinkConfig.TryLoad(missing, out CuaLinkConfig cfg, out string err);
            TestUtil.Assert(ok && err == null, "Missing file should return true with defaults");
            TestUtil.Assert(cfg.TunnelPort == CuaLinkConfig.DefaultTunnelPort, "Default tunnel port");
        }

        private static void Util_GetAppVersion_ReturnsExpected()
        {
            var version = CuaLinkUtil.GetAppVersion();
            TestUtil.Assert(version == "0.2.0", "Expected version 0.2.0, got: " + version);
        }

        private static void Util_GenerateToken_FormatAndUniqueness()
        {
            var t1 = CuaLinkUtil.GenerateToken();
            var t2 = CuaLinkUtil.GenerateToken();
            TestUtil.Assert(t1.StartsWith("cualink-"), "Prefix");
            TestUtil.Assert(t1.Length == 72, "Length 72, got " + t1.Length);
            TestUtil.Assert(t1 != t2, "Uniqueness");
            TestUtil.Assert(CuaLinkConfig.IsValidToken(t1), "Valid token");
        }

        private static void Util_BuildMcpConfigJson_EscapesToken()
        {
            var json = CuaLinkUtil.BuildMcpConfigJson(18080, "tok\"en\\1");
            TestUtil.Assert(json.Contains("\"cualink-client\""), "Server key");
            TestUtil.Assert(json.Contains("http://127.0.0.1:18080/mcp"), "URL");
            TestUtil.Assert(json.Contains("Bearer tok\\\"en\\\\1"), "Escaped token");
        }

        private static void Util_WriteAllTextAtomic_RejectsEmptyPath()
        {
            TestUtil.AssertThrows<ArgumentException>(() => CuaLinkUtil.WriteAllTextAtomic("", "x"), "Empty path");
            TestUtil.AssertThrows<ArgumentException>(() => CuaLinkUtil.WriteAllTextAtomic("   ", "x"), "Whitespace path");
        }

        private static async Task Util_IsLocalPortOpenAsync_OpenAndClosed()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            try
            {
                TestUtil.Assert(await CuaLinkUtil.IsLocalPortOpenAsync(port, 1000), "Open port should return true");
            }
            finally
            {
                listener.Stop();
            }

            TestUtil.Assert(!await CuaLinkUtil.IsLocalPortOpenAsync(port, 300), "Closed port should return false");
            TestUtil.Assert(!await CuaLinkUtil.IsLocalPortOpenAsync(0, 100), "Invalid port 0 should return false");
        }

        private static async Task Util_IsLocalPortOpenAsync_CancelledAndZeroTimeout()
        {
            using (var cts = new CancellationTokenSource())
            {
                cts.Cancel();
                TestUtil.Assert(!await CuaLinkUtil.IsLocalPortOpenAsync(80, 500, cts.Token), "Cancelled token returns false");
            }

            // Should not throw on non-positive timeoutMs
            bool res = await CuaLinkUtil.IsLocalPortOpenAsync(65534, 0, CancellationToken.None);
            TestUtil.Assert(!res || res, "Zero timeout must not throw");
        }

        private static void Util_DeleteDirectoryForcefully_RemovesReadOnlyFiles()
        {
            var dir = TestUtil.CreateTempDir();
            var sub = Path.Combine(dir, "nested");
            Directory.CreateDirectory(sub);
            var file = Path.Combine(sub, "ro.txt");
            File.WriteAllText(file, "readonly");
            File.SetAttributes(file, FileAttributes.ReadOnly);
            File.SetAttributes(sub, File.GetAttributes(sub) | FileAttributes.ReadOnly);

            CuaLinkUtil.DeleteDirectoryForcefully(dir);
            TestUtil.Assert(!Directory.Exists(dir), "Directory with readonly file and dir must be deleted");
        }

        private static void Util_RuntimeDirectoryManager_CleansStaleAndProtectsActive()
        {
            var root = TestUtil.CreateTempDir();
            try
            {
                // Stale unlocked CuaLink runtime directory (has .lock) must be removed
                var staleDir = Path.Combine(root, RuntimeDirectoryManager.DirectoryPrefix + "stale001");
                Directory.CreateDirectory(staleDir);
                File.WriteAllText(Path.Combine(staleDir, RuntimeDirectoryManager.LockFileName), "");
                File.WriteAllText(Path.Combine(staleDir, "cache.dat"), "stale");

                // Unrelated directory with matching prefix but no .lock must be preserved
                var userBackupDir = Path.Combine(root, RuntimeDirectoryManager.DirectoryPrefix + "backup");
                Directory.CreateDirectory(userBackupDir);
                File.WriteAllText(Path.Combine(userBackupDir, "keep.txt"), "important");

                // Active locked directory must be preserved
                var activeDir = RuntimeDirectoryManager.CreateAndLock(root, "live0001", out var lockStream);
                try
                {
                    // Locked directory deletion fails cleanly and reports error
                    TestUtil.Assert(!CuaLinkUtil.TryDeleteDirectoryForcefully(activeDir, out var delErr, retries: 1, retryDelayMs: 0), "Locked dir delete must fail");
                    TestUtil.Assert(!string.IsNullOrWhiteSpace(delErr), "Failed delete must return error message");

                    int cleaned = RuntimeDirectoryManager.CleanupStaleDirectories(new[] { root });
                    TestUtil.Assert(cleaned == 1, "Expected 1 stale dir cleaned, got " + cleaned);
                    TestUtil.Assert(!Directory.Exists(staleDir), "Stale dir must be deleted");
                    TestUtil.Assert(Directory.Exists(userBackupDir), "Unrelated dir without .lock must be preserved");
                    TestUtil.Assert(Directory.Exists(activeDir), "Active locked dir must remain");
                }
                finally
                {
                    lockStream.Dispose();
                }

                // Once unlocked, it can be cleaned cleanly
                TestUtil.Assert(CuaLinkUtil.TryDeleteDirectoryForcefully(activeDir, out var err2) && err2 == null, "Unlocked dir delete must succeed");
                TestUtil.Assert(!Directory.Exists(activeDir), "Unlocked dir removed");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(root);
            }
        }

        private static void Config_TryLoad_InvalidPortsEmitWarnings()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var ini = Path.Combine(dir, "warn.ini");
                File.WriteAllText(ini, "[CuaLink]\nTunnelPort=abc\nMcpForwardPort=99999\nLocalDriverPort=8080\n", Encoding.UTF8);
                TestUtil.Assert(CuaLinkConfig.TryLoad(ini, out var cfg, out var err, out var warnings) && err == null, "TryLoad succeeds with defaults");
                TestUtil.Assert(cfg.TunnelPort == CuaLinkConfig.DefaultTunnelPort && cfg.McpForwardPort == CuaLinkConfig.DefaultMcpForwardPort, "Fallback to defaults");
                TestUtil.Assert(warnings.Count == 2, "Expected 2 warnings, got " + warnings.Count);
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Util_ConsoleShutdownGuard_PostDisposeIsSafe()
        {
            var guard = new ConsoleShutdownGuard(() => { });
            guard.MarkCleanupDone();
            guard.Dispose();
            guard.Dispose();
            guard.MarkCleanupDone();
        }

        private static async Task Util_ProcessJobTracker_TerminatesChildOnDispose()
        {
            var exePath = Assembly.GetExecutingAssembly().Location;
            Process child = null;
            using (var tracker = new ProcessJobTracker())
            {
                TestUtil.Assert(tracker.IsActive, "ProcessJobTracker must create an active Windows Job Object");

                var psi = new ProcessStartInfo(exePath, "--sleep-child")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                child = Process.Start(psi);
                TestUtil.Assert(child != null, "Child process started");

                bool assigned = tracker.AddProcess(child);
                TestUtil.Assert(assigned, "Child process must attach to Job Object");
                TestUtil.Assert(!child.HasExited, "Child must still be running before Dispose");

                // Dispose closes job handle -> OS terminates child process automatically.
                tracker.Dispose();
                TestUtil.Assert(!tracker.IsActive, "Tracker must be inactive after Dispose");

                await TestUtil.WaitUntilAsync(() => child.HasExited, 3000, "job object child termination");
                CuaLinkUtil.KillProcessSafely(child);
                child = null;
            }
            if (child != null) CuaLinkUtil.KillProcessSafely(child);
        }

        private static void Util_HexAndFixedTimeAndBufferScrubbing()
        {
            TestUtil.Assert(CuaLinkUtil.ToLowerHex(new byte[] { 0x00, 0x0a, 0xff }) == "000aff", "ToLowerHex");
            TestUtil.Assert(CuaLinkUtil.ToLowerHex(Array.Empty<byte>()) == "", "ToLowerHex empty");
            TestUtil.Assert(CuaLinkUtil.TryParseHex4("0041", 0, out int hexOk) && hexOk == 0x41, "TryParseHex4 valid");
            TestUtil.Assert(CuaLinkUtil.TryParseHex4("xAbCd", 1, out int hexMixed) && hexMixed == 0xABCD, "TryParseHex4 offset mixed");
            TestUtil.Assert(!CuaLinkUtil.TryParseHex4(" 041", 0, out _), "TryParseHex4 rejects leading space");
            TestUtil.Assert(!CuaLinkUtil.TryParseHex4("041 ", 0, out _), "TryParseHex4 rejects trailing space");
            TestUtil.Assert(!CuaLinkUtil.TryParseHex4("041", 0, out _), "TryParseHex4 rejects short string");

            TestUtil.Assert(TunnelProtocol.FixedTimeEquals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 }), "FixedTimeEquals equal");
            TestUtil.Assert(!TunnelProtocol.FixedTimeEquals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 4 }), "FixedTimeEquals diff byte");
            TestUtil.Assert(!TunnelProtocol.FixedTimeEquals(new byte[] { 1, 2 }, new byte[] { 1, 2, 3 }), "FixedTimeEquals diff length shorter");
            TestUtil.Assert(!TunnelProtocol.FixedTimeEquals(new byte[] { 1, 2, 3, 4 }, new byte[] { 1, 2, 3 }), "FixedTimeEquals diff length longer");
            TestUtil.Assert(!TunnelProtocol.FixedTimeEquals(Array.Empty<byte>(), new byte[] { 1 }), "FixedTimeEquals empty vs non-empty");
            TestUtil.Assert(TunnelProtocol.FixedTimeEquals(Array.Empty<byte>(), Array.Empty<byte>()), "FixedTimeEquals both empty");
            TestUtil.Assert(!TunnelProtocol.FixedTimeEquals(null, new byte[] { 1 }), "FixedTimeEquals null");

            var buf = TunnelProtocol.RentReadBuffer();
            for (int i = 0; i < 64; i++) buf[i] = 0x5A;
            TunnelProtocol.ReturnReadBuffer(buf);
            for (int i = 0; i < 64; i++)
                TestUtil.Assert(buf[i] == 0, "ReturnReadBuffer must scrub sensitive bytes");
        }

        private static void Config_OversizedFilesRejected_AndEscapeJsonFastPath()
        {
            const string plain = "Bearer cualink-0123456789abcdef";
            TestUtil.Assert(ReferenceEquals(plain, CuaLinkConfig.EscapeJson(plain)), "EscapeJson fast path should avoid allocation");
            TestUtil.Assert(CuaLinkConfig.EscapeJson("a\"b\\c\n\u0001") == "a\\\"b\\\\c\\n\\u0001", "EscapeJson escapes special and control chars");

            var dir = TestUtil.CreateTempDir();
            try
            {
                var hugeIni = Path.Combine(dir, "huge.ini");
                using (var fs = new FileStream(hugeIni, FileMode.Create, FileAccess.Write))
                    fs.SetLength(CuaLinkConfig.MaxConfigFileBytes + 1);
                TestUtil.Assert(!CuaLinkConfig.TryLoad(hugeIni, out _, out string iniErr) && iniErr.Contains("maximum allowed size"), "Oversized INI must fail: " + iniErr);

                var hugeJson = Path.Combine(dir, "huge.json");
                using (var fs = new FileStream(hugeJson, FileMode.Create, FileAccess.Write))
                    fs.SetLength(CuaLinkConfig.MaxConfigFileBytes + 1);
                TestUtil.Assert(!McpConfigJson.TryUpdateFile(hugeJson, 18080, CuaLinkUtil.GenerateToken(), out _, out string jsonErr) && jsonErr.Contains("maximum allowed size"), "Oversized MCP JSON must fail: " + jsonErr);

                var hugePfx = Path.Combine(dir, "huge.pfx");
                using (var fs = new FileStream(hugePfx, FileMode.Create, FileAccess.Write))
                    fs.SetLength(CuaLinkConfig.MaxConfigFileBytes + 1);
                TestUtil.AssertThrows<System.Security.Cryptography.CryptographicException>(() => TunnelTls.LoadPfxCertificate(hugePfx), "Oversized PFX must be rejected");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Config_IsValidToken_RejectsCrlfAndNull_AndEmptyPfxRejected()
        {
            TestUtil.Assert(!CuaLinkConfig.IsValidToken(new string('a', 16) + "\r\n" + new string('b', 16)), "Embedded CRLF token must be rejected");
            TestUtil.Assert(!CuaLinkConfig.IsValidToken(new string('a', 16) + "\n" + new string('b', 16)), "Embedded LF token must be rejected");
            TestUtil.Assert(!CuaLinkConfig.IsValidToken(new string('a', 16) + "\0" + new string('b', 16)), "Embedded NUL token must be rejected");

            string hex = CuaLinkUtil.GenerateRandomHex(8);
            TestUtil.Assert(hex.Length == 16 && hex != CuaLinkUtil.GenerateRandomHex(8), "GenerateRandomHex produces unique lowercase hex");

            var dir = TestUtil.CreateTempDir();
            try
            {
                var emptyPfx = Path.Combine(dir, "empty.pfx");
                File.WriteAllBytes(emptyPfx, Array.Empty<byte>());
                TestUtil.AssertThrows<System.Security.Cryptography.CryptographicException>(() => TunnelTls.LoadPfxCertificate(emptyPfx), "Empty PFX must throw CryptographicException");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_PfxDpapiProtected_AndLegacyMigrated()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var pfxPath = Path.Combine(dir, CuaLinkConfig.HostCertFileName);
                string fp1;
                using (var cert = TunnelTls.LoadOrCreateHostCertificate(pfxPath, regenerate: false, out bool created, out fp1))
                {
                    TestUtil.Assert(created, "Should create new host PFX");
                    TestUtil.Assert(cert.HasPrivateKey, "Loaded cert must have private key");
                }

                var raw = File.ReadAllBytes(pfxPath);
                TestUtil.Assert(raw.Length > 8 && Encoding.ASCII.GetString(raw, 0, 8) == "CLDPAPI1", "Host PFX must be DPAPI-wrapped with CLDPAPI1 header");
                TestUtil.AssertThrows<System.Security.Cryptography.CryptographicException>(
                    () => new System.Security.Cryptography.X509Certificates.X509Certificate2(raw, ""),
                    "DPAPI-protected PFX must not parse as raw empty-password PKCS#12");

                // Write a legacy raw empty-password PFX and verify LoadOrCreateHostCertificate transparently migrates it.
                var legacyPath = Path.Combine(dir, "legacy.pfx");
                string legacyFp;
                using (var tmp = TunnelTls.CreateEphemeralTestCertificate(out legacyFp))
                {
                    File.WriteAllBytes(legacyPath, tmp.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pfx, ""));
                }

                var logs = new List<string>();
                using (var migrated = TunnelTls.LoadOrCreateHostCertificate(legacyPath, regenerate: false, out bool created2, out string fp2, logs.Add))
                {
                    TestUtil.Assert(!created2, "Legacy PFX should be loaded, not regenerated");
                    TestUtil.Assert(fp2 == legacyFp, "Fingerprint must remain identical across DPAPI migration");
                    TestUtil.Assert(migrated.HasPrivateKey, "Migrated cert must have private key");
                }

                var migratedRaw = File.ReadAllBytes(legacyPath);
                TestUtil.Assert(migratedRaw.Length > 8 && Encoding.ASCII.GetString(migratedRaw, 0, 8) == "CLDPAPI1", "Legacy PFX must be migrated to DPAPI header");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_SafeFileOps_ReparseSafeDelete_AndPortPidCheck()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                // Verify handle-based deletion removes nested read-only files cleanly.
                var nested = Path.Combine(dir, "sub", "deep");
                Directory.CreateDirectory(nested);
                var roFile = Path.Combine(nested, "readonly.txt");
                File.WriteAllText(roFile, "secret");
                File.SetAttributes(roFile, FileAttributes.ReadOnly);
                TestUtil.Assert(CuaLinkUtil.TryDeleteDirectoryForcefully(Path.Combine(dir, "sub"), out string err), "Reparse-safe delete must succeed: " + err);
                TestUtil.Assert(!Directory.Exists(Path.Combine(dir, "sub")), "Directory must be removed");

                // Verify directory junction removal deletes only the junction and preserves target files.
                var targetDir = Path.Combine(dir, "target");
                Directory.CreateDirectory(targetDir);
                var sentinel = Path.Combine(targetDir, "keep.txt");
                File.WriteAllText(sentinel, "do-not-delete");

                var victimParent = Path.Combine(dir, "victim");
                Directory.CreateDirectory(victimParent);
                var junctionPath = Path.Combine(victimParent, "link");
                var mk = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                    "/d /c mklink /J \"" + junctionPath + "\" \"" + targetDir + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                mk.WaitForExit(5000);
                if (mk.ExitCode == 0 && Directory.Exists(junctionPath))
                {
                    TestUtil.Assert(CuaLinkUtil.TryDeleteDirectoryForcefully(victimParent, out string jErr), "Junction parent delete must succeed: " + jErr);
                    TestUtil.Assert(!Directory.Exists(victimParent), "Junction parent must be removed");
                    TestUtil.Assert(File.Exists(sentinel), "Reparse-safe delete must NEVER delete files inside a junction target");
                }

                // Verify GetExtendedTcpTable listener PID verification.
                var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                try
                {
                    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                    int myPid = Process.GetCurrentProcess().Id;
                    TestUtil.Assert(SafeFileOps.IsLocalPortOwnedByProcess(port, myPid, out int? ownerPid) && ownerPid == myPid,
                        "Bound loopback port must be reported as owned by current process PID");
                    TestUtil.Assert(!SafeFileOps.IsLocalPortOwnedByProcess(port, myPid + 999999, out int? otherPid) && otherPid == myPid,
                        "Wrong expected PID must be rejected");
                }
                finally
                {
                    listener.Stop();
                }
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_AdminOnlyAclCheck_RejectsUserWritableTemp()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                // %TEMP% is owned by / writable by the current user, never Administrators/SYSTEM-only.
                TestUtil.Assert(!SafeFileOps.ArePathAndAncestorsAdminOnlyWritable(dir, out string reason),
                    "User-writable temp directory must fail admin-only ACL verification");
                TestUtil.Assert(!string.IsNullOrEmpty(reason), "Rejection reason must be populated");

                // Real RegisterDeleteOnReboot must refuse to queue a user-writable temp bootstrap directory.
                var bootId = "0123456789abcdef";
                var bootDir = Path.Combine(dir, BootDirectoryManager.DirectoryPrefix + bootId);
                Directory.CreateDirectory(bootDir);
                File.WriteAllText(Path.Combine(bootDir, BootDirectoryManager.MarkerFileName), bootId, Encoding.ASCII);

                var origLauncher = BootDirectoryManager.SelfDeleteLauncher;
                try
                {
                    BootDirectoryManager.SelfDeleteLauncher = _ => false;
                    bool scheduled = BootDirectoryManager.ScheduleSelfDelete(bootDir, sessionEnding: true, log: null);
                    TestUtil.Assert(!scheduled, "RegisterDeleteOnReboot must refuse user-writable temp directory");
                }
                finally
                {
                    BootDirectoryManager.SelfDeleteLauncher = origLauncher;
                }
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_McpConfigJson_TightensAclOnUnchanged()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var path = Path.Combine(dir, "mcp_config.json");
                var token = CuaLinkUtil.GenerateToken();
                TestUtil.Assert(McpConfigJson.TryUpdateFile(path, 18080, token, out bool updated1, out string err1) && updated1, "Initial write: " + err1);

                // Loosen ACL by adding BuiltinUsers Read, then re-run TryUpdateFile with identical values (!changed path).
                var acl = File.GetAccessControl(path);
                acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
                    System.Security.AccessControl.FileSystemRights.Read,
                    System.Security.AccessControl.AccessControlType.Allow));
                File.SetAccessControl(path, acl);

                TestUtil.Assert(SafeFileOps.CheckConfigFilePermissions(path, out bool readBefore, out _, out _) && readBefore, "Precondition: Users read should be detected");

                TestUtil.Assert(McpConfigJson.TryUpdateFile(path, 18080, token, out bool updated2, out string err2) && !updated2, "Unchanged update: " + err2);
                TestUtil.Assert(SafeFileOps.CheckConfigFilePermissions(path, out bool readAfter, out _, out _) && !readAfter, "Unchanged TryUpdateFile must still tighten owner-only ACL");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_SafeFileOps_GenericInheritOnlyAce_AndDriverHashVerification()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                // 1) Real NTFS InheritOnly GENERIC_WRITE (GW = 0x40000000) ACE for BuiltinUsers must be flagged by HasNonAdminDisallowedRule.
                var aclDir = Path.Combine(dir, "generic-ace");
                Directory.CreateDirectory(aclDir);
                var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                string currentUserSid;
                using (var identity = WindowsIdentity.GetCurrent())
                    currentUserSid = identity.User.Value;
                var sec = new DirectorySecurity();
                sec.SetSecurityDescriptorSddlForm(
                    "D:P(A;OICIIO;GW;;;BU)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;" + currentUserSid + ")",
                    AccessControlSections.Access);
                Directory.SetAccessControl(aclDir, sec);

                var rules = Directory.GetAccessControl(aclDir, AccessControlSections.Access)
                    .GetAccessRules(includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier));
                TestUtil.Assert(
                    SafeFileOps.HasNonAdminDisallowedRule(rules, requireNoWriteForNonAdmin: true, out string offending) &&
                    string.Equals(offending, usersSid.Value, StringComparison.OrdinalIgnoreCase),
                    "InheritOnly GENERIC_WRITE ACE for BuiltinUsers must be detected (offending=" + offending + ")");

                // 2) VerifyEphemeralDriverHashes must accept matching hashes and reject tampered or missing binaries.
                var drvPath = Path.Combine(dir, "cua-driver.exe");
                var uiaPath = Path.Combine(dir, "cua-driver-uia.exe");
                File.WriteAllBytes(drvPath, Encoding.ASCII.GetBytes("driver-bin-v1"));
                File.WriteAllBytes(uiaPath, Encoding.ASCII.GetBytes("uia-bin-v1"));
                var cfg = new CuaLinkConfig
                {
                    ExpectedDriverSha256 = SafeFileOps.ComputeFileSha256Hex(drvPath),
                    ExpectedDriverUiaSha256 = SafeFileOps.ComputeFileSha256Hex(uiaPath)
                };
                SafeFileOps.VerifyEphemeralDriverHashes(dir, drvPath, cfg);

                File.WriteAllBytes(drvPath, Encoding.ASCII.GetBytes("driver-tampered"));
                TestUtil.AssertThrows<InvalidOperationException>(
                    () => SafeFileOps.VerifyEphemeralDriverHashes(dir, drvPath, cfg),
                    "Tampered cua-driver.exe must fail hash verification");

                File.WriteAllBytes(drvPath, Encoding.ASCII.GetBytes("driver-bin-v1"));
                File.WriteAllBytes(uiaPath, Encoding.ASCII.GetBytes("uia-tampered"));
                TestUtil.AssertThrows<InvalidOperationException>(
                    () => SafeFileOps.VerifyEphemeralDriverHashes(dir, drvPath, cfg),
                    "Tampered cua-driver-uia.exe must fail hash verification");

                File.Delete(uiaPath);
                TestUtil.AssertThrows<FileNotFoundException>(
                    () => SafeFileOps.VerifyEphemeralDriverHashes(dir, drvPath, cfg),
                    "Missing cua-driver-uia.exe must fail hash verification when expected hash is set");

                var fallbackRoot = SafeFileOps.GetAdminFallbackDataRoot();
                TestUtil.Assert(fallbackRoot.IndexOf(@"System32\config\systemprofile\AppData\Local\CuaLink", StringComparison.OrdinalIgnoreCase) >= 0,
                    "Fallback admin root must reside under systemprofile AppData\\Local\\CuaLink: " + fallbackRoot);
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_DriverHashFailClosed_AndWriteAllBytesAtomicRejectsReparse()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var drvPath = Path.Combine(dir, "cua-driver.exe");
                var uiaPath = Path.Combine(dir, "cua-driver-uia.exe");
                File.WriteAllBytes(drvPath, Encoding.ASCII.GetBytes("drv-content"));
                File.WriteAllBytes(uiaPath, Encoding.ASCII.GetBytes("uia-content"));

                // Ephemeral fail-closed: missing ExpectedDriverSha256 must fail.
                var emptyCfg = new CuaLinkConfig();
                TestUtil.AssertThrows<InvalidOperationException>(
                    () => SafeFileOps.VerifyDriverHashes(dir, drvPath, emptyCfg, requireHashes: true),
                    "Missing DriverSha256 must fail closed when requireHashes is true");

                // Ephemeral fail-closed: cua-driver-uia.exe present without ExpectedDriverUiaSha256 must fail.
                var partialCfg = new CuaLinkConfig { ExpectedDriverSha256 = SafeFileOps.ComputeFileSha256Hex(drvPath) };
                TestUtil.AssertThrows<InvalidOperationException>(
                    () => SafeFileOps.VerifyDriverHashes(dir, drvPath, partialCfg, requireHashes: true),
                    "Missing DriverUiaSha256 when cua-driver-uia.exe exists must fail closed");

                // Non-ephemeral optional verification passes when hashes are absent.
                SafeFileOps.VerifyDriverHashes(dir, drvPath, emptyCfg, requireHashes: false);

                // IsFileAndAncestorsAdminOnlyAccessible must fail closed on user-owned temp files (SEC-01).
                TestUtil.Assert(!SafeFileOps.IsFileAndAncestorsAdminOnlyAccessible(drvPath, out string fileAclReason) && !string.IsNullOrEmpty(fileAclReason),
                    "User-owned file in %TEMP% must fail admin-only file verification");

                // StageDriverBinariesToAdminDir must fail closed on a non-admin runtime directory (SEC-02).
                TestUtil.AssertThrows<UnauthorizedAccessException>(
                    () => SafeFileOps.StageDriverBinariesToAdminDir(dir, dir, emptyCfg, requireHashes: true, out _),
                    "StageDriverBinariesToAdminDir must refuse non-admin-only runtime directory");

                // WriteAllBytesAtomic(restrictOwnerOnly: true) must tighten pre-existing loose ACLs (SEC-06).
                var secretFile = Path.Combine(dir, "preexisting.ini");
                File.WriteAllText(secretFile, "old", Encoding.UTF8);
                var looseAcl = File.GetAccessControl(secretFile);
                looseAcl.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.Read,
                    AccessControlType.Allow));
                File.SetAccessControl(secretFile, looseAcl);
                TestUtil.Assert(SafeFileOps.CheckConfigFilePermissions(secretFile, out bool looseBefore, out _, out _) && looseBefore,
                    "Precondition: loose ACL detected before replace");
                CuaLinkUtil.WriteAllTextAtomic(secretFile, "new-secret", restrictOwnerOnly: true);
                TestUtil.Assert(SafeFileOps.CheckConfigFilePermissions(secretFile, out bool looseAfter, out bool writeAfter, out _) && !looseAfter && !writeAfter,
                    "WriteAllTextAtomic(restrictOwnerOnly: true) must eliminate loose ACLs on existing file");

                // WriteAllBytesAtomic must refuse a junction (reparse point) parent directory.
                var targetDir = Path.Combine(dir, "target");
                Directory.CreateDirectory(targetDir);
                var junctionDir = Path.Combine(dir, "linkdir");
                var mk = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                    "/d /c mklink /J \"" + junctionDir + "\" \"" + targetDir + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                mk.WaitForExit(5000);
                if (mk.ExitCode == 0 && Directory.Exists(junctionDir))
                {
                    TestUtil.AssertThrows<IOException>(
                        () => CuaLinkUtil.WriteAllBytesAtomic(Path.Combine(junctionDir, "secret.ini"), Encoding.UTF8.GetBytes("x")),
                        "WriteAllBytesAtomic must reject writing into a reparse point directory");
                    TestUtil.Assert(!File.Exists(Path.Combine(targetDir, "secret.ini")), "Target directory must remain untouched");
                }
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }
    }
}

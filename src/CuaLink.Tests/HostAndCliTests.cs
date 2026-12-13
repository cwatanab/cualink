using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using CuaLink.Shared;
using CuaLinkClient;
using CuaLinkHost;

namespace CuaLink.Tests
{
    internal static class HostAndCliTests
    {
        public static IEnumerable<TestCase> GetTests()
        {
            yield return TestCase.Sync("HostService_MatchesPort_AllPatterns", HostService_MatchesPort_AllPatterns);
            yield return TestCase.Sync("HostService_FirewallCommandAndAppMatching", HostService_FirewallCommandAndAppMatching);
            yield return TestCase.Async("HostService_RegisterFirewallRule_InvalidPort_ReturnsFalse", HostService_RegisterFirewallRule_InvalidPort_ReturnsFalse);
            yield return TestCase.Sync("HostCliOptions_Parse_AllCommandsAndFlags", HostCliOptions_Parse_AllCommandsAndFlags);
            yield return TestCase.Sync("HostCliOptions_Parse_InvalidInputs_FailCleanly", HostCliOptions_Parse_InvalidInputs_FailCleanly);
            yield return TestCase.Sync("HostConfigManager_InitAndUpdate_CreatesIniAndMcpJson", HostConfigManager_InitAndUpdate_CreatesIniAndMcpJson);
            yield return TestCase.Sync("HostConfigManager_PreservesOtherMcpServersAndInvalidJson", HostConfigManager_PreservesOtherMcpServersAndInvalidJson);
            yield return TestCase.Sync("HostConfigManager_RunExplicitMissingConfigFails_AndOverridesAreTransient", HostConfigManager_RunExplicitMissingConfigFails_AndOverridesAreTransient);
            yield return TestCase.Sync("HostConfigManager_RejectsPortCollisionAndInvalidToken", HostConfigManager_RejectsPortCollisionAndInvalidToken);
            yield return TestCase.Sync("HostConfigManager_LockedConfig_FailsWithoutClobbering", HostConfigManager_LockedConfig_FailsWithoutClobbering);
            yield return TestCase.Sync("ClientCliOptions_ParseAndLoadEffectiveConfig", ClientCliOptions_ParseAndLoadEffectiveConfig);
            yield return TestCase.Sync("CliLogger_FormatLine_NormalAndDebugFormats", CliLogger_FormatLine_NormalAndDebugFormats);
            yield return TestCase.Sync("HostConfigManager_RunWithMissingCert_DoesNotPersistOverrides", HostConfigManager_RunWithMissingCert_DoesNotPersistOverrides);
            yield return TestCase.Sync("HostConfigManager_RejectsNonCuaLinkIni_AndKeepsPfxOnValidationError", HostConfigManager_RejectsNonCuaLinkIni_AndKeepsPfxOnValidationError);
            yield return TestCase.Sync("HostCliOptions_Parse_RejectsRegenOnRun_AndLongToken", HostCliOptions_Parse_RejectsRegenOnRun_AndLongToken);
            yield return TestCase.Sync("HostConfigManager_RunTokenCollidingWithTunnelToken_DoesNotMutateIni", HostConfigManager_RunTokenCollidingWithTunnelToken_DoesNotMutateIni);
            yield return TestCase.Sync("McpConfigJson_StrictUnicodeEscapeHandling", McpConfigJson_StrictUnicodeEscapeHandling);
            yield return TestCase.Sync("McpConfigJson_BomWhitespaceAndLargeObjectOrder", McpConfigJson_BomWhitespaceAndLargeObjectOrder);
            yield return TestCase.Sync("HostService_ExtraShellGuards_AndDeleteCommandValidation", HostService_ExtraShellGuards_AndDeleteCommandValidation);
            yield return TestCase.Sync("Security_ClientCliOptions_RefusesElevatedWritableConfig_AndTightensReadable", Security_ClientCliOptions_RefusesElevatedWritableConfig_AndTightensReadable);
            yield return TestCase.Sync("Security_HostCli_BindAllowPublicEnvVars_AndBootstrapEphemeralSession", Security_HostCli_BindAllowPublicEnvVars_AndBootstrapEphemeralSession);
        }

        private static void HostService_MatchesPort_AllPatterns()
        {
            TestUtil.Assert(HostService.MatchesPort("9000", 9000), "Exact match");
            TestUtil.Assert(!HostService.MatchesPort("9000", 9001), "Exact mismatch");
            TestUtil.Assert(HostService.MatchesPort("8080, 9000, 9001", 9000), "CSV match");
            TestUtil.Assert(HostService.MatchesPort("8990-9010", 9000), "Range match");
            TestUtil.Assert(!HostService.MatchesPort("8990-9010", 9011), "Range out");
            TestUtil.Assert(!HostService.MatchesPort("9010-8990", 9000), "Inverted range invalid");
            TestUtil.Assert(!HostService.MatchesPort("0-9010", 9000), "Range starting at 0 invalid");
            TestUtil.Assert(!HostService.MatchesPort("8990-70000", 9000), "Range exceeding 65535 invalid");
            TestUtil.Assert(!HostService.MatchesPort("RPC", 9000), "Non-numeric token");
            TestUtil.Assert(HostService.MatchesPort("*", 9000), "Wildcard");
            TestUtil.Assert(HostService.MatchesPort("Any", 9000), "Any");
            TestUtil.Assert(HostService.MatchesPort("", 9000), "Empty means any");
            TestUtil.Assert(!HostService.MatchesPort("9000", 0), "Port 0 invalid");
            TestUtil.Assert(!HostService.MatchesPort("9000", 65536), "Port 65536 invalid");
        }

        private static void HostService_FirewallCommandAndAppMatching()
        {
            TestUtil.Assert(HostService.GetFirewallRuleName(9000) == "cualink-host-9000", "Port-scoped rule name");
            TestUtil.Assert(HostService.GetFirewallRuleName(9001) == "cualink-host-9001", "Distinct port rule name");

            string addCmd = HostService.BuildAddRuleCmdArguments(9000, @"D:\Tools\CuaLinkHost.exe", @"C:\Windows\System32");
            TestUtil.Assert(addCmd.StartsWith("/s /c \""), "Uses /s /c quoting");
            TestUtil.Assert(addCmd.Contains("\"C:\\Windows\\System32\\netsh.exe\""), "Full path to netsh.exe");
            TestUtil.Assert(addCmd.Contains("name=\"cualink-host-9000\""), "Port-scoped rule name in add");
            TestUtil.Assert(addCmd.Contains("remoteip=localsubnet"), "Restricts remoteip to localsubnet");
            TestUtil.Assert(addCmd.Contains("program=\"D:\\Tools\\CuaLinkHost.exe\""), "Restricts program path");
            TestUtil.Assert(addCmd.Contains("profile=private,domain"), "Defaults to profile=private,domain");

            string addPublicCmd = HostService.BuildAddRuleCmdArguments(9000, @"D:\Tools\CuaLinkHost.exe", @"C:\Windows\System32", allowPublic: true);
            TestUtil.Assert(addPublicCmd.Contains("profile=any"), "Uses profile=any when allowPublic is true");

            string delCmd = HostService.BuildDeleteRuleCmdArguments(9001, true, true, @"C:\Windows\System32");
            TestUtil.Assert(delCmd.Contains("name=\"cualink-host-9001\""), "Deletes port-scoped rule");
            TestUtil.Assert(delCmd.Contains("name=\"cualink-host\" protocol=TCP localport=9001"), "Deletes legacy rule only for matching port");

            TestUtil.Assert(HostService.MatchesApplicationName(@"D:\Tools\CuaLinkHost.exe", @"d:\tools\cualinkhost.exe"), "Case-insensitive path match");
            TestUtil.Assert(!HostService.MatchesApplicationName(@"D:\Old\CuaLinkHost.exe", @"D:\New\CuaLinkHost.exe"), "Moved exe detected as mismatch");
            TestUtil.Assert(!HostService.MatchesApplicationName("", @"D:\Tools\CuaLinkHost.exe"), "Empty app name mismatches when program check enabled");

            bool rejectedShellMeta = false;
            try { HostService.BuildAddRuleCmdArguments(9000, @"D:\Tools\bad&calc.exe", @"C:\Windows\System32"); }
            catch (ArgumentException) { rejectedShellMeta = true; }
            TestUtil.Assert(rejectedShellMeta, "Must reject shell metacharacters in firewall program path");

            bool rejectedControlChar = false;
            try { HostService.BuildAddRuleCmdArguments(9000, "D:\\Tools\\bad\tpath.exe", @"C:\Windows\System32"); }
            catch (ArgumentException) { rejectedControlChar = true; }
            TestUtil.Assert(rejectedControlChar, "Must reject control characters in firewall program path");
        }

        private static async Task HostService_RegisterFirewallRule_InvalidPort_ReturnsFalse()
        {
            TestUtil.Assert(!await HostService.RegisterFirewallRuleAsync(0), "Port 0 must fail without UAC");
            TestUtil.Assert(!await HostService.RegisterFirewallRuleAsync(70000), "Port 70000 must fail without UAC");
        }

        private static void HostCliOptions_Parse_AllCommandsAndFlags()
        {
            var baseDir = TestUtil.CreateTempDir();
            try
            {
                TestUtil.Assert(HostCliOptions.TryParse(new string[0], baseDir, out var def, out _), "Default args");
                TestUtil.Assert(def.Command == "run", "Default command is run");
                TestUtil.Assert(!def.Debug, "Default debug is false");
                TestUtil.Assert(def.ConfigPath == Path.Combine(baseDir, CuaLinkConfig.ConfigFileName), "Default config path");

                TestUtil.Assert(HostCliOptions.TryParse(new[] { "-d" }, baseDir, out var dbgShort, out _) && dbgShort.Debug, "Host -d");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "--debug" }, baseDir, out var dbgLong, out _) && dbgLong.Debug, "Host --debug");

                TestUtil.Assert(HostCliOptions.TryParse(new[]
                {
                    "init", "--host", "192.168.1.5", "--tunnel-port", "9100", "--mcp-port", "18100",
                    "--regen-token", "-c", Path.Combine(baseDir, "custom.ini")
                }, baseDir, out var initOpts, out _), "Init args");
                TestUtil.Assert(initOpts.Command == "init", "init command");
                TestUtil.Assert(initOpts.HostOverride == "192.168.1.5", "host override");
                TestUtil.Assert(initOpts.TunnelPortOverride == 9100, "tunnel port override");
                TestUtil.Assert(initOpts.McpPortOverride == 18100, "mcp port override");
                TestUtil.Assert(initOpts.RegenToken, "regen token");
                TestUtil.Assert(initOpts.ConfigPath.EndsWith("custom.ini"), "custom config path");

                TestUtil.Assert(HostCliOptions.TryParse(new[] { "fw", "status", "--port", "9200" }, baseDir, out var fwOpts, out _), "fw args");
                TestUtil.Assert(fwOpts.Command == "fw" && fwOpts.FwAction == "status" && fwOpts.FwPortOverride == 9200, "fw parsed");

                TestUtil.Assert(HostCliOptions.TryParse(new[] { "--version" }, baseDir, out var verOpts, out _) && verOpts.ShowVersion, "version");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "help" }, baseDir, out var helpOpts, out _) && helpOpts.ShowHelp, "help");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "/?" }, baseDir, out var slashHelpOpts, out _) && slashHelpOpts.ShowHelp, "/? help");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "fw", "/?" }, baseDir, out var fwSlashHelpOpts, out _) && fwSlashHelpOpts.ShowHelp, "fw /? help");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(baseDir);
            }
        }

        private static void HostCliOptions_Parse_InvalidInputs_FailCleanly()
        {
            var baseDir = Path.GetTempPath();
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "bogus" }, baseDir, out _, out var err1) && err1.Contains("Unknown command"), "Unknown command");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "--nope" }, baseDir, out _, out var err2) && err2.Contains("Unknown option"), "Unknown option");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "--tunnel-port", "99999" }, baseDir, out _, out var err3) && err3.Contains("Invalid port"), "Invalid port");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "--host", "   " }, baseDir, out _, out var err4) && err4.Contains("must not be empty"), "Blank host");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "--config", "bad|path?.ini" }, baseDir, out _, out var err5) && err5.Contains("Invalid path"), "Invalid config path");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "--token" }, baseDir, out _, out var err6) && err6.Contains("requires a value"), "Missing value");
        }

        private static void HostConfigManager_InitAndUpdate_CreatesIniAndMcpJson()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath, "--host", "10.0.0.2", "--tunnel-port", "9500", "--mcp-port", "18500" }, dir, out var opts, out _), "parse");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(opts, true, null, out var cfg, out var mcpPath, out var err), "TryLoadOrInit failed: " + err);
                var expectedMcpPath = Path.Combine(dir, ".agents", "mcp_config.json");
                TestUtil.Assert(File.Exists(iniPath), "ini created");
                TestUtil.Assert(string.Equals(mcpPath, expectedMcpPath, StringComparison.OrdinalIgnoreCase), "mcp path should be .agents/mcp_config.json");
                TestUtil.Assert(File.Exists(mcpPath), ".agents/mcp_config.json created");
                TestUtil.Assert(cfg.HostAddress == "10.0.0.2" && cfg.TunnelPort == 9500 && cfg.McpForwardPort == 18500, "config values");
                TestUtil.Assert(CuaLinkConfig.IsValidToken(cfg.Token), "generated valid MCP token");
                TestUtil.Assert(CuaLinkConfig.IsValidToken(cfg.TunnelToken), "generated valid tunnel token");
                TestUtil.Assert(cfg.Token != cfg.TunnelToken, "MCP token and tunnel token must be separate");
                TestUtil.Assert(TunnelTls.IsValidFingerprint(cfg.HostCertSha256), "generated pinned host cert sha256");
                TestUtil.Assert(File.Exists(CuaLinkConfig.GetHostCertPath(dir)), "host PFX created");

                // Verify init persisted CLI overrides to cualink.ini on disk (not just returned config)
                var onDisk = CuaLinkConfig.Load(iniPath);
                TestUtil.Assert(onDisk.HostAddress == "10.0.0.2" && onDisk.TunnelPort == 9500 && onDisk.McpForwardPort == 18500, "init must persist CLI overrides to cualink.ini");
                TestUtil.Assert(onDisk.Token == cfg.Token && onDisk.TunnelToken == cfg.TunnelToken && onDisk.HostCertSha256 == cfg.HostCertSha256, "init persisted tokens and fingerprint");

                var mcpText = File.ReadAllText(mcpPath, Encoding.UTF8);
                TestUtil.Assert(mcpText.Contains("http://127.0.0.1:18500/mcp") && mcpText.Contains(cfg.Token), ".agents/mcp_config.json contents");
                TestUtil.Assert(!mcpText.Contains(cfg.TunnelToken), ".agents/mcp_config.json must not contain tunnel token");

                // Re-running with --regen-token changes both tokens
                string oldToken = cfg.Token;
                string oldTunnelToken = cfg.TunnelToken;
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath, "--regen-token" }, dir, out var regenOpts, out _), "parse regen");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(regenOpts, true, null, out var cfg2, out _, out _), "regen init");
                TestUtil.Assert(cfg2.Token != oldToken && CuaLinkConfig.IsValidToken(cfg2.Token), "MCP token regenerated");
                TestUtil.Assert(cfg2.TunnelToken != oldTunnelToken && CuaLinkConfig.IsValidToken(cfg2.TunnelToken), "Tunnel token regenerated");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void HostConfigManager_PreservesOtherMcpServersAndInvalidJson()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                var mcpDir = Path.Combine(dir, ".agents");
                Directory.CreateDirectory(mcpDir);
                var mcpPath = Path.Combine(mcpDir, "mcp_config.json");

                var token1 = CuaLinkUtil.GenerateToken();
                new CuaLinkConfig { HostAddress = "host.local", TunnelPort = 9000, McpForwardPort = 18080, Token = token1 }.Save(iniPath);

                string initialMcp = "{\n  \"otherTopLevel\": true,\n  \"mcpServers\": {\n    \"my-other-server\": {\n      \"command\": \"node\",\n      \"args\": [\"server.js\", 42]\n    }\n  }\n}\n";
                File.WriteAllText(mcpPath, initialMcp, Encoding.UTF8);

                // Normal run merges cualink-client while preserving otherTopLevel and my-other-server
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", iniPath }, dir, out var runOpts, out _), "parse run");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(runOpts, false, null, out _, out _, out var err1), "run merge failed: " + err1);
                string mergedText = File.ReadAllText(mcpPath, Encoding.UTF8);
                TestUtil.Assert(mergedText.Contains("\"otherTopLevel\": true"), "Preserves top-level keys");
                TestUtil.Assert(mergedText.Contains("\"my-other-server\""), "Preserves other MCP servers");
                TestUtil.Assert(mergedText.Contains("\"cualink-client\""), "Adds cualink-client");
                TestUtil.Assert(mergedText.Contains("Bearer " + token1), "Sets auth token");

                // Re-running with no changes does not rewrite file
                TestUtil.Assert(McpConfigJson.TryUpdateFile(mcpPath, 18080, token1, out bool updated, out var err2) && err2 == null, "second update check");
                TestUtil.Assert(!updated, "Should not rewrite unchanged mcp_config.json");

                // Corrupted JSON is preserved and reported as error
                string brokenJson = "{ \"mcpServers\": [ broken }";
                File.WriteAllText(mcpPath, brokenJson, Encoding.UTF8);
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(runOpts, false, null, out _, out _, out var err3), "Invalid JSON must fail");
                TestUtil.Assert(err3 != null && err3.Contains("Invalid MCP config"), "Reports invalid MCP config: " + err3);
                TestUtil.Assert(File.ReadAllText(mcpPath, Encoding.UTF8) == brokenJson, "Corrupted file must not be overwritten");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void HostConfigManager_RunExplicitMissingConfigFails_AndOverridesAreTransient()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var missingIni = Path.Combine(dir, "typo.ini");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", missingIni }, dir, out var missingOpts, out _), "parse missing");
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(missingOpts, false, null, out _, out _, out var err1), "Explicit missing -c on run must fail");
                TestUtil.Assert(err1.Contains("Config file not found") && !File.Exists(missingIni), "Must not create typo.ini: " + err1);

                var iniPath = Path.Combine(dir, "cualink.ini");
                var origTok = CuaLinkUtil.GenerateToken();
                var origTunnelTok = CuaLinkUtil.GenerateToken();
                var overrideTok = CuaLinkUtil.GenerateToken();
                // Pre-create host cert so HostConfigManager does not need to persist HostCertSha256 on run
                using (var cert = TunnelTls.LoadOrCreateHostCertificate(CuaLinkConfig.GetHostCertPath(dir), false, out _, out var fp))
                {
                    new CuaLinkConfig { HostAddress = "orig.local", TunnelPort = 9000, McpForwardPort = 18080, Token = origTok, TunnelToken = origTunnelTok, HostCertSha256 = fp }.Save(iniPath);
                }

                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", iniPath, "--tunnel-port", "9111", "--token", overrideTok }, dir, out var runOverrideOpts, out _), "parse run override");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(runOverrideOpts, false, null, out var effCfg, out _, out var err2), "run override failed: " + err2);
                TestUtil.Assert(effCfg.TunnelPort == 9111 && effCfg.Token == overrideTok, "Effective runtime config uses overrides");

                var onDisk = CuaLinkConfig.Load(iniPath);
                TestUtil.Assert(onDisk.TunnelPort == 9000 && onDisk.Token == origTok && onDisk.TunnelToken == origTunnelTok, "run overrides must not modify cualink.ini on disk");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void HostConfigManager_RejectsPortCollisionAndInvalidToken()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath, "--tunnel-port", "9000", "--mcp-port", "9000" }, dir, out var samePort, out _), "parse samePort");
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(samePort, true, null, out _, out _, out var err1) && err1.Contains("must be different"), "Rejects same port");

                // 31 visible chars + 2 newline chars = 33 raw chars, must fail AFTER Normalize strips newlines!
                var trickyToken = new string('a', 31) + "\r\n";
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath, "--token", trickyToken }, dir, out var shortTok, out _), "parse tricky token");
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(shortTok, true, null, out _, out _, out var err2) && err2.Contains("at least 32"), "Rejects post-normalize short token");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void HostConfigManager_LockedConfig_FailsWithoutClobbering()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                var originalToken = CuaLinkUtil.GenerateToken();
                new CuaLinkConfig { HostAddress = "keep.local", Token = originalToken }.Save(iniPath);

                using (new FileStream(iniPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", iniPath }, dir, out var opts, out _), "parse");
                    bool ok = HostConfigManager.TryLoadOrInit(opts, false, null, out _, out _, out var err);
                    TestUtil.Assert(!ok && err.Contains("Failed to read config"), "Must fail when existing config is locked");
                }

                // Original file must remain intact
                var reloaded = CuaLinkConfig.Load(iniPath);
                TestUtil.Assert(reloaded.Token == originalToken && reloaded.HostAddress == "keep.local", "Original config preserved");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void ClientCliOptions_ParseAndLoadEffectiveConfig()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                var token = CuaLinkUtil.GenerateToken();
                var tunnelToken = CuaLinkUtil.GenerateToken();
                new CuaLinkConfig
                {
                    HostAddress = "orig.local",
                    TunnelPort = 9000,
                    LocalDriverPort = 8080,
                    Token = token,
                    TunnelToken = tunnelToken,
                    HostCertSha256 = TestUtil.TestCertSha256
                }.Save(iniPath);

                TestUtil.Assert(ClientCliOptions.TryParse(new[]
                {
                    "-c", iniPath, "--host", "192.168.0.10", "--tunnel-port", "9123", "--driver-port", "8123"
                }, dir, out var opts, out _), "client parse");
                TestUtil.Assert(!opts.Debug, "client default debug is false");
                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "-d" }, dir, out var cDbgShort, out _) && cDbgShort.Debug, "client -d");
                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "--debug" }, dir, out var cDbgLong, out _) && cDbgLong.Debug, "client --debug");
                TestUtil.Assert(opts.TryLoadEffectiveConfig(out var cfg, out var err), "load effective: " + err);
                TestUtil.Assert(cfg.HostAddress == "192.168.0.10" && cfg.TunnelPort == 9123 && cfg.LocalDriverPort == 8123 && cfg.Token == token && cfg.TunnelToken == tunnelToken && cfg.HostCertSha256 == TestUtil.TestCertSha256, "effective overrides");

                // Missing token fails
                var emptyIni = Path.Combine(dir, "empty.ini");
                File.WriteAllText(emptyIni, "[CuaLink]\nHostAddress=a.local\n", Encoding.UTF8);
                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "-c", emptyIni }, dir, out var emptyOpts, out _), "parse empty");
                TestUtil.Assert(!emptyOpts.TryLoadEffectiveConfig(out _, out var tokErr) && tokErr.Contains("Valid token"), "missing token error");

                // Explicit missing -c config file fails cleanly
                var missingClientIni = Path.Combine(dir, "does-not-exist.ini");
                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "-c", missingClientIni }, dir, out var missingClientOpts, out _), "parse missing client -c");
                TestUtil.Assert(!missingClientOpts.TryLoadEffectiveConfig(out _, out var missingErr) && missingErr.Contains("Config file not found"), "Explicit missing -c on client must fail: " + missingErr);

                // Invalid CLI flags fail cleanly
                TestUtil.Assert(!ClientCliOptions.TryParse(new[] { "--host", "" }, dir, out _, out _), "empty host rejected");
                TestUtil.Assert(!ClientCliOptions.TryParse(new[] { "--driver-port", "0" }, dir, out _, out _), "port 0 rejected");
                TestUtil.Assert(!ClientCliOptions.TryParse(new[] { "-c", "bad|path" }, dir, out _, out _), "bad path rejected");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void CliLogger_FormatLine_NormalAndDebugFormats()
        {
            var dt = new DateTime(2026, 12, 4, 12, 5, 1, 45);
            TestUtil.Assert(CliLogger.FormatLine("hello", false, false, dt) == "[12:05:01] hello", "Normal format");
            TestUtil.Assert(CliLogger.FormatLine("hello", false, true, dt) == "[12:05:01.045] hello", "Normal ms format");
            TestUtil.Assert(CliLogger.FormatLine("stream#1 OPEN", true, true, dt) == "[12:05:01.045] [DEBUG] stream#1 OPEN", "Debug ms format");
            TestUtil.Assert(CliLogger.FormatLine("stream#1 OPEN", true, false, dt) == "[12:05:01.045] [DEBUG] stream#1 OPEN", "Debug always uses ms");
        }

        private static void HostConfigManager_RunWithMissingCert_DoesNotPersistOverrides()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                var origTok = CuaLinkUtil.GenerateToken();
                var origTunnelTok = CuaLinkUtil.GenerateToken();
                new CuaLinkConfig
                {
                    HostAddress = "orig.local",
                    TunnelPort = 9000,
                    McpForwardPort = 18080,
                    Token = origTok,
                    TunnelToken = origTunnelTok,
                    HostCertSha256 = ""
                }.Save(iniPath);

                var overrideTok = CuaLinkUtil.GenerateToken();
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", iniPath, "--tunnel-port", "9111", "--token", overrideTok }, dir, out var opts, out _), "parse run");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(opts, false, null, out var effCfg, out _, out var err), "TryLoadOrInit failed: " + err);
                TestUtil.Assert(effCfg.TunnelPort == 9111 && effCfg.Token == overrideTok, "Effective config uses overrides");

                var onDisk = CuaLinkConfig.Load(iniPath);
                TestUtil.Assert(onDisk.TunnelPort == 9000 && onDisk.Token == origTok && onDisk.TunnelToken == origTunnelTok, "Auto-repair save must not persist transient CLI overrides");
                TestUtil.Assert(TunnelTls.IsValidFingerprint(onDisk.HostCertSha256), "Auto-repair must persist HostCertSha256");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void HostConfigManager_RejectsNonCuaLinkIni_AndKeepsPfxOnValidationError()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var foreignIni = Path.Combine(dir, "other.ini");
                const string foreignContent = "[OtherApp]\nPort=1234\n";
                File.WriteAllText(foreignIni, foreignContent, Encoding.UTF8);

                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", foreignIni }, dir, out var runForeign, out _), "parse foreign");
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(runForeign, false, null, out _, out _, out var errForeign) && errForeign.Contains("refusing to overwrite"), "Must reject non-CuaLink INI: " + errForeign);
                TestUtil.Assert(File.ReadAllText(foreignIni, Encoding.UTF8) == foreignContent, "Foreign INI must remain untouched");

                var iniPath = Path.Combine(dir, "cualink.ini");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath }, dir, out var initOpts, out _), "parse init");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(initOpts, true, null, out var cfg1, out _, out var err1), "initial init: " + err1);
                string initialFp = cfg1.HostCertSha256;

                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath, "--regen-cert", "--tunnel-port", "9000", "--mcp-port", "9000" }, dir, out var badInitOpts, out _), "parse bad init");
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(badInitOpts, true, null, out _, out _, out var err2) && err2.Contains("must be different"), "Must fail on port collision");

                using (var certAfter = TunnelTls.LoadPfxCertificate(CuaLinkConfig.GetHostCertPath(dir)))
                {
                    TestUtil.Assert(string.Equals(TunnelTls.ComputeSha256Fingerprint(certAfter), initialFp, StringComparison.OrdinalIgnoreCase), "Failed init --regen-cert must not replace PFX");
                }
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void HostCliOptions_Parse_RejectsRegenOnRun_AndLongToken()
        {
            var dir = Path.GetTempPath();
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "run", "--regen-token" }, dir, out _, out var err1) && err1.Contains("init"), "run --regen-token rejected");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "run", "--regen-cert" }, dir, out _, out var err2) && err2.Contains("init"), "run --regen-cert rejected");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "run", "--port", "9000" }, dir, out _, out var err3) && err3.Contains("fw"), "run --port rejected");
            TestUtil.Assert(!HostCliOptions.TryParse(new[] { "init", "--port", "9000" }, dir, out _, out var err4) && err4.Contains("fw"), "init --port rejected");

            string tooLongToken = new string('x', CuaLinkConfig.MaxAuthTokenBytes + 1);
            TestUtil.Assert(!CuaLinkConfig.IsValidToken(tooLongToken), "257-byte token must be rejected");
        }

        private static void HostConfigManager_RunTokenCollidingWithTunnelToken_DoesNotMutateIni()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, "cualink.ini");
                var origTok = CuaLinkUtil.GenerateToken();
                var origTunnelTok = CuaLinkUtil.GenerateToken();
                using (var cert = TunnelTls.LoadOrCreateHostCertificate(CuaLinkConfig.GetHostCertPath(dir), false, out _, out var fp))
                {
                    new CuaLinkConfig
                    {
                        HostAddress = "keep.local",
                        TunnelPort = 9000,
                        McpForwardPort = 18080,
                        Token = origTok,
                        TunnelToken = origTunnelTok,
                        HostCertSha256 = fp
                    }.Save(iniPath);
                }

                // Transient run --token matching existing TunnelToken must fail without mutating cualink.ini
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "-c", iniPath, "--token", origTunnelTok }, dir, out var opts, out _), "parse run colliding token");
                TestUtil.Assert(!HostConfigManager.TryLoadOrInit(opts, false, null, out _, out _, out var err) && err.Contains("must be different"), "Expected collision error: " + err);

                var onDisk = CuaLinkConfig.Load(iniPath);
                TestUtil.Assert(onDisk.Token == origTok && onDisk.TunnelToken == origTunnelTok, "Failed run must not overwrite TunnelToken on disk");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void McpConfigJson_StrictUnicodeEscapeHandling()
        {
            var token = CuaLinkUtil.GenerateToken();
            TestUtil.Assert(
                McpConfigJson.TryMergeCuaLinkEntry("{\"note\":\"\\u0041B\",\"mcpServers\":{}}", 18080, token, out string merged, out bool changed, out string err) && changed && err == null,
                "Valid \\u0041 escape must succeed: " + err);
            TestUtil.Assert(merged.Contains("\"note\": \"AB\""), "Decoded unicode escape preserved");

            TestUtil.Assert(
                !McpConfigJson.TryMergeCuaLinkEntry("{\"note\":\"\\u 041\",\"mcpServers\":{}}", 18080, token, out _, out _, out string badErr) && badErr != null && badErr.Contains("\\u"),
                "Malformed \\u escape with space must fail: " + badErr);
        }

        private static void McpConfigJson_BomWhitespaceAndLargeObjectOrder()
        {
            var token = CuaLinkUtil.GenerateToken();
            TestUtil.Assert(
                McpConfigJson.TryMergeCuaLinkEntry("\uFEFF   \r\n", 18080, token, out string bomMerged, out bool bomChanged, out string bomErr) && bomChanged && bomErr == null,
                "BOM-only whitespace JSON should initialize cleanly: " + bomErr);
            TestUtil.Assert(bomMerged.Contains("Bearer " + token), "BOM-only result contains token");

            var sb = new StringBuilder(64 * 1024);
            sb.Append("{\"mcpServers\":{");
            for (int i = 0; i < 1500; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append("\"srv_").Append(i).Append("\":{\"command\":\"x\"}");
            }
            sb.Append("}}");

            TestUtil.Assert(
                McpConfigJson.TryMergeCuaLinkEntry(sb.ToString(), 18080, token, out string bigMerged, out bool bigChanged, out string bigErr) && bigChanged && bigErr == null,
                "Large JSON object merge failed: " + bigErr);
            int idxFirst = bigMerged.IndexOf("\"srv_0\"", StringComparison.Ordinal);
            int idxLast = bigMerged.IndexOf("\"srv_1499\"", StringComparison.Ordinal);
            int idxCua = bigMerged.IndexOf("\"cualink-client\"", StringComparison.Ordinal);
            TestUtil.Assert(idxFirst > 0 && idxLast > idxFirst && idxCua > idxLast, "Insertion order must be preserved in large JSON merge");
        }

        private static void HostService_ExtraShellGuards_AndDeleteCommandValidation()
        {
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.BuildAddRuleCmdArguments(9000, null, @"C:\Windows\System32"),
                "Null program path must fail closed");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.BuildAddRuleCmdArguments(9000, "   ", @"C:\Windows\System32"),
                "Blank program path must fail closed");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.BuildAddRuleCmdArguments(9000, @"D:\Tools\CuaLinkHost.exe", @"relative\System32"),
                "Non-rooted system directory must be rejected");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.BuildAddRuleCmdArguments(9000, @"D:\Tools\trailing\", @"C:\Windows\System32"),
                "Trailing backslash in program path must be rejected");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.BuildAddRuleCmdArguments(9000, "D:\\Tools\\del\u007f.exe", @"C:\Windows\System32"),
                "DEL char in program path must be rejected");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.BuildDeleteRuleCmdArguments(9000, false, false, @"C:\Windows\System32"),
                "Delete with both targets false must throw");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.ValidateFirewallRuleName("cualink-host-9000&calc"),
                "Rule name with shell metacharacter must be rejected");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.ValidateFirewallRuleName("cualink-host-9000\"evil"),
                "Rule name with quote must be rejected");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.ValidateFirewallRuleName("cualink-host-9000\\"),
                "Rule name with trailing backslash must be rejected");
            TestUtil.AssertThrows<ArgumentException>(
                () => HostService.ValidateFirewallRuleName(" "),
                "Whitespace rule name must be rejected");

            string delBoth = HostService.BuildDeleteRuleCmdArguments(9000, true, true, @"C:\Windows\System32");
            TestUtil.Assert(delBoth.Contains(" && "), "Delete of multiple rules must chain with && so partial failures fail");
        }

        private static void Security_ClientCliOptions_RefusesElevatedWritableConfig_AndTightensReadable()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                var iniPath = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                var src = new CuaLinkConfig
                {
                    HostAddress = "127.0.0.1",
                    TunnelPort = 9000,
                    LocalDriverPort = 8080,
                    Token = CuaLinkUtil.GenerateToken(),
                    TunnelToken = CuaLinkUtil.GenerateToken(),
                    HostCertSha256 = TestUtil.TestCertSha256
                };
                src.Save(iniPath);

                var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

                // 0) Elevated load WITHOUT --allow-insecure-config must fail closed on a user-owned/Medium-IL accessible file (SEC-01).
                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "-c", iniPath }, dir, out var strictOpts, out _), "Parse strict -c");
                TestUtil.Assert(!strictOpts.TryLoadEffectiveConfig(out _, out string strictErr, null, isAdmin: true),
                    "Elevated load must fail closed on non-admin-only config without --allow-insecure-config");
                TestUtil.Assert(strictErr != null && strictErr.Contains("Administrators/SYSTEM-only"),
                    "Expected admin-only ACL rejection message: " + strictErr);

                // 1) Even with --allow-insecure-config, elevated load must refuse a file writable by other users BEFORE modifying its ACL.
                var writableAcl = File.GetAccessControl(iniPath);
                writableAcl.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.WriteData, AccessControlType.Allow));
                File.SetAccessControl(iniPath, writableAcl);

                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "-c", iniPath, "--allow-insecure-config" }, dir, out var opts, out _), "Parse -c --allow-insecure-config");
                var logs = new List<string>();
                TestUtil.Assert(!opts.TryLoadEffectiveConfig(out _, out string err, logs.Add, isAdmin: true),
                    "Elevated load must reject config file writable by other users even with --allow-insecure-config");
                TestUtil.Assert(err != null && err.Contains("writable by other users"), "Unexpected error: " + err);
                TestUtil.Assert(SafeFileOps.CheckConfigFilePermissions(iniPath, out _, out bool stillWritable, out _) && stillWritable,
                    "Elevated rejection must not silently overwrite the file DACL before failing");

                // 2) With --allow-insecure-config, readable-only by BuiltinUsers should tighten and load with warnings.
                var readableOnlyAcl = SafeFileOps.BuildOwnerOnlyFileSecurity();
                readableOnlyAcl.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadData, AccessControlType.Allow));
                File.SetAccessControl(iniPath, readableOnlyAcl);

                logs.Clear();
                TestUtil.Assert(opts.TryLoadEffectiveConfig(out var loaded, out string readErr, logs.Add, isAdmin: true),
                    "Readable-only config with --allow-insecure-config should auto-tighten and load: " + readErr);
                TestUtil.Assert(loaded.Token == src.Token, "Loaded token mismatch");
                TestUtil.Assert(SafeFileOps.CheckConfigFilePermissions(iniPath, out bool readAfter, out bool writeAfter, out _) && !readAfter && !writeAfter,
                    "Auto-tighten must remove BuiltinUsers read access");
                TestUtil.Assert(logs.Exists(l => l.Contains("--allow-insecure-config")),
                    "Must warn when --allow-insecure-config is active");
                TestUtil.Assert(logs.Exists(l => l.Contains("Config directory is writable by non-admin/Medium-IL")),
                    "Elevated load from user-writable temp directory must warn about Medium-IL directory risk");

                // 3) Client must reject identical Token and TunnelToken (SEC-08).
                var sameTok = CuaLinkUtil.GenerateToken();
                TestUtil.Assert(ClientCliOptions.TryParse(new[] { "-c", iniPath, "--token", sameTok, "--tunnel-token", sameTok }, dir, out var sameOpts, out _), "Parse same tokens");
                TestUtil.Assert(sameOpts.TokenFromCli && sameOpts.TunnelTokenFromCli, "CLI token flags must be tracked");
                TestUtil.Assert(!sameOpts.TryLoadEffectiveConfig(out _, out string sameErr, null, isAdmin: false) && sameErr.Contains("must be different"),
                    "Client must reject identical Token and TunnelToken: " + sameErr);
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }

        private static void Security_HostCli_BindAllowPublicEnvVars_AndBootstrapEphemeralSession()
        {
            var dir = TestUtil.CreateTempDir();
            try
            {
                // --bind valid on run, rejected on init/fw and invalid IP
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "--bind", "127.0.0.1" }, dir, out var bindOpts, out var bindErr) &&
                    bindOpts.BindAddress != null && bindOpts.BindAddress.ToString() == "127.0.0.1", "run --bind 127.0.0.1: " + bindErr);
                TestUtil.Assert(!HostCliOptions.TryParse(new[] { "run", "--bind", "not-an-ip" }, dir, out _, out _), "invalid --bind rejected");
                TestUtil.Assert(!HostCliOptions.TryParse(new[] { "init", "--bind", "127.0.0.1" }, dir, out _, out _), "init --bind rejected");

                // --allow-public valid only on fw add
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "fw", "add", "--allow-public" }, dir, out var fwPub, out _) && fwPub.AllowPublic, "fw add --allow-public");
                TestUtil.Assert(!HostCliOptions.TryParse(new[] { "fw", "remove", "--allow-public" }, dir, out _, out _), "fw remove --allow-public rejected");
                TestUtil.Assert(!HostCliOptions.TryParse(new[] { "run", "--allow-public" }, dir, out _, out _), "run --allow-public rejected");

                // Env var fallback and CLI precedence
                var envTok = CuaLinkUtil.GenerateToken();
                var envTunTok = CuaLinkUtil.GenerateToken();
                var cliTok = CuaLinkUtil.GenerateToken();
                Func<string, string> env = k => k == "CUALINK_TOKEN" ? envTok : (k == "CUALINK_TUNNEL_TOKEN" ? envTunTok : null);
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run" }, dir, env, out var envHostOpts, out _), "host env parse");
                TestUtil.Assert(envHostOpts.TokenOverride == envTok && envHostOpts.TunnelTokenOverride == envTunTok && !envHostOpts.TokenFromCli && !envHostOpts.TunnelTokenFromCli, "host env tokens loaded without CLI flag");
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "run", "--token", cliTok }, dir, env, out var cliOverrideOpts, out _), "host cli override parse");
                TestUtil.Assert(cliOverrideOpts.TokenOverride == cliTok && cliOverrideOpts.TunnelTokenOverride == envTunTok && cliOverrideOpts.TokenFromCli && !cliOverrideOpts.TunnelTokenFromCli, "CLI --token overrides env and sets CLI flag");

                // init records cua-driver.exe / cua-driver-uia.exe SHA-256 hashes when present
                var drvPath = Path.Combine(dir, "cua-driver.exe");
                var uiaPath = Path.Combine(dir, "cua-driver-uia.exe");
                File.WriteAllBytes(drvPath, Encoding.ASCII.GetBytes("host-driver-binary"));
                File.WriteAllBytes(uiaPath, Encoding.ASCII.GetBytes("host-uia-binary"));
                var iniPath = Path.Combine(dir, CuaLinkConfig.ConfigFileName);
                TestUtil.Assert(HostCliOptions.TryParse(new[] { "init", "-c", iniPath }, dir, out var initOpts, out _), "init parse");
                TestUtil.Assert(HostConfigManager.TryLoadOrInit(initOpts, forceSave: true, null, out var initCfg, out _, out var initErr), "init failed: " + initErr);
                var expectedDrvHash = SafeFileOps.ComputeFileSha256Hex(drvPath);
                var expectedUiaHash = SafeFileOps.ComputeFileSha256Hex(uiaPath);
                TestUtil.Assert(initCfg.ExpectedDriverSha256 == expectedDrvHash && initCfg.ExpectedDriverUiaSha256 == expectedUiaHash, "init must populate driver hashes");

                var reloaded = CuaLinkConfig.Load(iniPath);
                TestUtil.Assert(reloaded.ExpectedDriverSha256 == expectedDrvHash && reloaded.ExpectedDriverUiaSha256 == expectedUiaHash, "driver hashes persisted in cualink.ini");

                // Bootstrap session config rotates ephemeral tokens without mutating baseConfig (including partial override cases: SEC-05)
                var sessionCfg = HostConfigManager.CreateBootstrapSessionConfig(initCfg);
                TestUtil.Assert(CuaLinkConfig.IsValidToken(sessionCfg.Token) && CuaLinkConfig.IsValidToken(sessionCfg.TunnelToken), "ephemeral tokens valid");
                TestUtil.Assert(sessionCfg.Token != initCfg.Token && sessionCfg.TunnelToken != initCfg.TunnelToken && sessionCfg.Token != sessionCfg.TunnelToken,
                    "ephemeral tokens must be distinct from persistent tokens and each other");
                TestUtil.Assert(sessionCfg.HostCertSha256 == initCfg.HostCertSha256 && sessionCfg.TunnelPort == initCfg.TunnelPort, "non-secret fields preserved");

                var keepMcpOnly = HostConfigManager.CreateBootstrapSessionConfig(initCfg, keepToken: true, keepTunnelToken: false);
                TestUtil.Assert(keepMcpOnly.Token == initCfg.Token && keepMcpOnly.TunnelToken != initCfg.TunnelToken && keepMcpOnly.TunnelToken != initCfg.Token,
                    "Partial override (keepToken) must still rotate TunnelToken to an ephemeral value");

                var keepTunnelOnly = HostConfigManager.CreateBootstrapSessionConfig(initCfg, keepToken: false, keepTunnelToken: true);
                TestUtil.Assert(keepTunnelOnly.TunnelToken == initCfg.TunnelToken && keepTunnelOnly.Token != initCfg.Token && keepTunnelOnly.Token != initCfg.TunnelToken,
                    "Partial override (keepTunnelToken) must still rotate Token to an ephemeral value");
            }
            finally
            {
                CuaLinkUtil.DeleteDirectoryForcefully(dir);
            }
        }
    }
}

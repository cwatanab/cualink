using System;
using System.IO;
using System.Threading;
using CuaLink.Shared;

namespace CuaLinkHost
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            var baseDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!HostCliOptions.TryParse(args, baseDir, out HostCliOptions options, out string parseError))
            {
                CliLogger.ErrorRaw(parseError);
                PrintUsage();
                return 1;
            }

            if (options.ShowHelp)
            {
                PrintUsage();
                return 0;
            }

            if (options.ShowVersion)
            {
                Console.WriteLine("CuaLink Host " + CuaLinkUtil.GetAppVersion());
                return 0;
            }

            if (options.Debug)
            {
                CliLogger.UseMillisecondTimestamps = true;
            }

            if (options.Command == "fw")
            {
                CliLogger.Info("CuaLink Host v" + CuaLinkUtil.GetAppVersion());
                return RunFirewallCommand(options.FwAction, options.ConfigPath, options.ConfigPathExplicit, options.FwPortOverride ?? options.TunnelPortOverride);
            }

            if (options.Command == "init")
                CliLogger.Info("CuaLink Host v" + CuaLinkUtil.GetAppVersion());
            else
                CliLogger.Info("CuaLink Host v" + CuaLinkUtil.GetAppVersion() + " started (" + options.ConfigPath + ")");

            if (!HostConfigManager.TryLoadOrInit(
                options,
                forceSave: options.Command == "init",
                CliLogger.Info,
                out CuaLinkConfig config,
                out string mcpConfigPath,
                out string configError))
            {
                CliLogger.ErrorRaw(configError);
                return 1;
            }

            if (options.Command == "init")
            {
                CliLogger.Info("Saved config: " + options.ConfigPath);
                CliLogger.Info("Saved MCP config: " + mcpConfigPath);
                CliLogger.Info("HostAddress=" + config.HostAddress + ", TunnelPort=" + config.TunnelPort + ", McpForwardPort=" + config.McpForwardPort);
                CliLogger.Info("HostCertSha256=" + config.HostCertSha256);
                return 0;
            }

            var configDir = Path.GetDirectoryName(options.ConfigPath);
            if (string.IsNullOrEmpty(configDir))
                configDir = baseDir;
            var hostCertPath = CuaLinkConfig.GetHostCertPath(configDir);

            return RunServer(config, mcpConfigPath, hostCertPath, options.Debug, options.Bootstrap, baseDir);
        }

        private static int RunFirewallCommand(string action, string configPath, bool configPathExplicit, int? portOverride)
        {
            if (string.IsNullOrEmpty(action))
            {
                CliLogger.ErrorRaw("Specify a fw subcommand: add | remove | status");
                return 1;
            }

            if (configPathExplicit && !File.Exists(configPath))
            {
                CliLogger.ErrorRaw("Config file not found: " + configPath);
                return 1;
            }

            if (!CuaLinkConfig.TryLoad(configPath, out CuaLinkConfig cfg, out string loadErr, out var loadWarnings))
            {
                CliLogger.ErrorRaw("Failed to read config file (" + configPath + "): " + loadErr);
                return 1;
            }
            foreach (var warn in loadWarnings)
            {
                CliLogger.Info("[WARN] " + warn);
            }

            int port = portOverride ?? cfg.TunnelPort;
            string ruleName = HostService.GetFirewallRuleName(port);

            switch (action)
            {
                case "status":
                {
                    bool present = HostService.IsFirewallRulePresent(port);
                    CliLogger.Info("Firewall rule (" + ruleName + " / TCP " + port + "): " + (present ? "present" : "absent"));
                    return present ? 0 : 1;
                }
                case "add":
                {
                    CliLogger.Info("Adding firewall rule (" + ruleName + " / TCP " + port + ") (UAC approval required)...");
                    bool added = HostService.RegisterFirewallRuleAsync(port).GetAwaiter().GetResult();
                    if (!added)
                    {
                        CliLogger.ErrorRaw("Failed or canceled adding firewall rule.");
                        return 1;
                    }
                    CliLogger.Info("Added firewall rule (" + ruleName + " / TCP " + port + ").");
                    return 0;
                }
                case "remove":
                {
                    CliLogger.Info("Checking firewall rule (" + ruleName + " / TCP " + port + ")...");
                    var deleteResult = HostService.DeleteFirewallRuleAsync(port).GetAwaiter().GetResult();
                    if (deleteResult == FirewallDeleteResult.NotFound)
                    {
                        CliLogger.Info("Firewall rule not found (nothing to remove).");
                        return 0;
                    }
                    if (deleteResult != FirewallDeleteResult.Deleted)
                    {
                        CliLogger.ErrorRaw("Failed or canceled removing firewall rule.");
                        return 1;
                    }
                    CliLogger.Info("Removed firewall rule (" + ruleName + ").");
                    return 0;
                }
                default:
                    CliLogger.ErrorRaw("Unknown fw subcommand: " + action + " (expected: add | remove | status)");
                    return 1;
            }
        }

        private static int RunServer(CuaLinkConfig cfg, string mcpConfigPath, string hostCertPath, bool debug, bool bootstrap, string baseDir)
        {
            if (bootstrap)
            {
                var missing = BootstrapService.FindMissingBundleFiles(baseDir);
                if (missing.Count > 0)
                {
                    CliLogger.ErrorRaw("Error: --bootstrap requires these files next to CuaLinkHost.exe: " + string.Join(", ", missing));
                    return 1;
                }
            }

            CliLogger.Info("Endpoint: " + cfg.HostAddress + ":" + cfg.TunnelPort + " -> 127.0.0.1:" + cfg.McpForwardPort + "/mcp (TLS 1.2)");
            CliLogger.Info("MCP config: " + mcpConfigPath);
            if (debug)
                CliLogger.Info("Debug mode enabled");

            using (var stopEvent = new ManualResetEventSlim(false))
            using (var shutdownGuard = new ConsoleShutdownGuard(() => { try { stopEvent.Set(); } catch (ObjectDisposedException) { } }))
            {
                ReverseTunnelServer server = null;
                System.Security.Cryptography.X509Certificates.X509Certificate2 serverCert = null;
                try
                {
                    serverCert = TunnelTls.LoadPfxCertificate(hostCertPath);
                    BootstrapService bootstrapService = null;
                    if (bootstrap)
                        bootstrapService = CreateBootstrap(cfg, serverCert, baseDir);
                    server = new ReverseTunnelServer(
                        cfg.TunnelPort,
                        cfg.McpForwardPort,
                        cfg.TunnelToken,
                        serverCert,
                        CliLogger.Info,
                        (connected, ep) =>
                        {
                            if (connected)
                                CliLogger.Info("Status: Connected (" + ep + ")");
                            else
                                CliLogger.Info("Status: Listening :" + cfg.TunnelPort);
                        },
                        debugLog: debug ? (Action<string>)CliLogger.Debug : null,
                        bootstrap: bootstrapService);

                    server.Start();
                    if (bootstrapService != null)
                        PrintBootstrapInfo(cfg, bootstrapService);
                    CliLogger.Info("Press Ctrl+C to stop");

                    stopEvent.Wait();
                    return 0;
                }
                catch (Exception ex)
                {
                    CliLogger.ErrorRaw("Startup error: " + ex.Message);
                    return 1;
                }
                finally
                {
                    if (server != null)
                    {
                        try { server.Dispose(); } catch { }
                        CliLogger.Info("Server stopped");
                    }
                    if (serverCert != null)
                    {
                        try { serverCert.Dispose(); } catch { }
                    }
                    shutdownGuard.MarkCleanupDone();
                }
            }
        }

        private static BootstrapService CreateBootstrap(CuaLinkConfig cfg, System.Security.Cryptography.X509Certificates.X509Certificate2 serverCert, string baseDir)
        {
            var fingerprint = TunnelTls.ComputeSha256Fingerprint(serverCert);
            if (!string.Equals(TunnelTls.NormalizeFingerprint(cfg.HostCertSha256), fingerprint, StringComparison.Ordinal))
                throw new InvalidOperationException("HostCertSha256 in config does not match the host certificate. Re-run 'CuaLinkHost.exe init'.");
            var service = BootstrapService.Create(baseDir, cfg, fingerprint, CliLogger.Info);
            CliLogger.Info("Bootstrap bundle: " + service.BundleLength.ToString(System.Globalization.CultureInfo.InvariantCulture) + " bytes, SHA-256 " + service.BundleSha256);
            return service;
        }

        private static void PrintBootstrapInfo(CuaLinkConfig cfg, BootstrapService service)
        {
            if (!HostService.IsFirewallRulePresent(cfg.TunnelPort))
                CliLogger.Info("[WARN] Firewall rule for TCP " + cfg.TunnelPort + " not found. Run 'CuaLinkHost.exe fw add' if the target PC cannot connect.");
            CliLogger.Info("[WARN] Bootstrap requires a trusted direct/closed network. Do not use on shared LANs.");
            CliLogger.Info("Bootstrap enabled (PIN " + service.Pin + "). Run on the target PC in PowerShell:");
            if (BootstrapService.IsSafeHostName(cfg.HostAddress))
                Console.WriteLine("  " + BootstrapService.BuildOneLiner(cfg.HostAddress, cfg.TunnelPort, service.Pin));
            var addrs = BootstrapService.GetLocalIPv4Addresses();
            if (addrs.Count > 0)
            {
                CliLogger.Info("Fallback (by local interface):");
                foreach (var kv in addrs)
                {
                    if (string.Equals(kv.Value, cfg.HostAddress, StringComparison.OrdinalIgnoreCase)) continue;
                    Console.WriteLine("  # " + kv.Key);
                    Console.WriteLine("  " + BootstrapService.BuildOneLiner(kv.Value, cfg.TunnelPort, service.Pin));
                }
            }
        }

        private static void PrintUsage()
        {
            Console.WriteLine("CuaLink Host v" + CuaLinkUtil.GetAppVersion() + " (CLI)");
            Console.WriteLine("Usage:");
            Console.WriteLine("  CuaLinkHost.exe [run] [options]          Start reverse tunnel server (default)");
            Console.WriteLine("  CuaLinkHost.exe init [--regen-token]     Generate or update cualink.ini and .agents/mcp_config.json");
            Console.WriteLine("  CuaLinkHost.exe fw add|remove|status     Manage Windows Firewall inbound rule");
            Console.WriteLine();
            Console.WriteLine("Options:");
            Console.WriteLine("  -c, --config <path>       Config file path (default: cualink.ini)");
            Console.WriteLine("  --host <address>          Set or override HostAddress");
            Console.WriteLine("  --tunnel-port <port>      Set or override TunnelPort (1-65535)");
            Console.WriteLine("  --mcp-port <port>         Set or override McpForwardPort (1-65535)");
            Console.WriteLine("  --token <token>           Set or override Bearer token (32-256 bytes)");
            Console.WriteLine("  --tunnel-token <token>    Set or override tunnel token (32-256 bytes)");
            Console.WriteLine("  --port <port>             Target port for fw add / fw remove / fw status");
            Console.WriteLine("  --regen-token             Regenerate tokens during init");
            Console.WriteLine("  --regen-cert              Regenerate host TLS certificate during init");
            Console.WriteLine("  -b, --bootstrap           Serve a one-time client bootstrap (PowerShell one-liner) on TunnelPort");
            Console.WriteLine("  -d, --debug               Enable debug logs (tunnel events and MCP summaries)");
            Console.WriteLine("  -v, --version             Show version");
            Console.WriteLine("  -h, --help                Show this help");
        }
    }
}

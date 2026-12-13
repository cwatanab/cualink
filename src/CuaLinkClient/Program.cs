using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CuaLink.Shared;

namespace CuaLinkClient
{
    internal static class Program
    {
        private const int DriverReadyPollAttempts = 25;
        private const int DriverReadyPollDelayMs = 400;
        private const int DriverPortProbeTimeoutMs = 300;

        private const int BootstrapConfigTimeoutMs = 10000;

        private static EphemeralBootScope _bootScope;
        private static bool _sessionEnding;

        private static int Main(string[] args)
        {
            var baseDir = AppDomain.CurrentDomain.BaseDirectory;
            bool ephemeralRequested = args != null && Array.IndexOf(args, "--ephemeral") >= 0;
            try
            {
                if (ephemeralRequested)
                    _bootScope = EphemeralBootScope.Begin(baseDir, CliLogger.Info);
                return MainCore(args, baseDir);
            }
            finally
            {
                // Outermost: every exit path (argument errors, missing driver, config fetch failure...) removes the extracted folder.
                CompleteBootScope();
            }
        }

        private static void CompleteBootScope()
        {
            var scope = Interlocked.Exchange(ref _bootScope, null);
            if (scope != null)
                scope.Complete(Volatile.Read(ref _sessionEnding));
        }

        private static int MainCore(string[] args, string baseDir)
        {
            bool parsed = ClientCliOptions.TryParse(args, baseDir, out ClientCliOptions options, out string parseError);
            // Scrub sensitive bootstrap/override env vars immediately so child processes never inherit them.
            try
            {
                Environment.SetEnvironmentVariable("CUALINK_BOOTSTRAP_PIN", null);
                Environment.SetEnvironmentVariable("CUALINK_TOKEN", null);
                Environment.SetEnvironmentVariable("CUALINK_TUNNEL_TOKEN", null);
            }
            catch { }

            if (!parsed)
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
                Console.WriteLine("CuaLink Client " + CuaLinkUtil.GetAppVersion());
                return 0;
            }

            if (options.Debug)
            {
                CliLogger.UseMillisecondTimestamps = true;
            }

            CliLogger.Info("CuaLink Client v" + CuaLinkUtil.GetAppVersion() + " started (" +
                (options.Ephemeral ? "ephemeral" : options.ConfigPath) + ")");

            if (options.TokenFromCli || options.TunnelTokenFromCli || options.BootstrapPinFromCli)
            {
                CliLogger.Info("[WARN] Passing secrets via CLI arguments exposes them to process listings; prefer CUALINK_TOKEN / CUALINK_TUNNEL_TOKEN / CUALINK_BOOTSTRAP_PIN environment variables.");
            }

            if (!CuaLinkUtil.IsAdministrator())
            {
                CliLogger.Info("[WARN] Running without administrator privileges (UAC-elevated apps may not be controllable)");
            }

            CuaLinkConfig config;
            if (options.Ephemeral)
            {
                if (!TryFetchEphemeralConfig(options, out config))
                    return 1;
            }
            else if (!options.TryLoadEffectiveConfig(out config, out string configError, CliLogger.Info))
            {
                CliLogger.ErrorRaw("Error: " + configError);
                CliLogger.ErrorRaw("Place " + CuaLinkConfig.ConfigFileName + " generated on the host PC at:");
                CliLogger.ErrorRaw("  " + options.ConfigPath);
                return 1;
            }

            var driverPath = Path.Combine(baseDir, "cua-driver.exe");
            if (!File.Exists(driverPath))
            {
                CliLogger.ErrorRaw("Error: cua-driver.exe not found: " + driverPath);
                CliLogger.ErrorRaw("Place cua-driver.exe in the same directory as CuaLinkClient.exe.");
                return 1;
            }

            if (options.Ephemeral && CuaLinkUtil.IsAdministrator() &&
                !SafeFileOps.ArePathAndAncestorsAdminOnlyWritable(baseDir, out string bootAclReason))
            {
                CliLogger.ErrorRaw("Error: Refusing to launch elevated driver from non-admin-only bootstrap directory (" + bootAclReason + "): " + baseDir);
                return 1;
            }

            return RunClientAsync(baseDir, driverPath, config, options.Debug, options.Ephemeral, options.AllowInsecureConfig).GetAwaiter().GetResult();
        }

        private static bool TryFetchEphemeralConfig(ClientCliOptions options, out CuaLinkConfig config)
        {
            config = null;
            CliLogger.Info("Fetching connection settings from " + options.HostOverride + ":" + options.TunnelPortOverride.Value);
            CuaLinkConfig fetched;
            try
            {
                fetched = BootstrapService.FetchConfigAsync(
                    options.HostOverride.Trim(),
                    options.TunnelPortOverride.Value,
                    options.HostCertSha256Override,
                    options.BootstrapPin,
                    BootstrapConfigTimeoutMs,
                    CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                CliLogger.ErrorRaw("Error: " + ex.Message);
                return false;
            }

            if (!options.TryBuildEphemeralConfig(fetched, out config, out string err))
            {
                CliLogger.ErrorRaw("Error: " + err);
                return false;
            }
            return true;
        }

        private static async Task<int> RunClientAsync(string baseDir, string driverPath, CuaLinkConfig config, bool debug, bool ephemeral, bool allowInsecureConfig)
        {
            CliLogger.Info("Target: " + config.HostAddress + ":" + config.TunnelPort + " <-> 127.0.0.1:" + config.LocalDriverPort);
            if (debug)
                CliLogger.Info("Debug mode enabled");

            int exitCode = 0;
            int stopInitiated = 0;
            Process driverProc = null;
            ReverseTunnelClient tunnelClient = null;
            string runtimeDir = null;
            FileStream runtimeLock = null;

            using (var jobTracker = new ProcessJobTracker())
            using (var cts = new CancellationTokenSource())
            using (var shutdownGuard = new ConsoleShutdownGuard(() =>
            {
                if (Interlocked.Exchange(ref stopInitiated, 1) == 0)
                {
                    try { cts.Cancel(); } catch { }
                }
            }))
            {
                Action<int, string> triggerFatalStop = (code, reason) =>
                {
                    if (Interlocked.Exchange(ref stopInitiated, 1) == 0)
                    {
                        Interlocked.Exchange(ref exitCode, code);
                        if (!string.IsNullOrEmpty(reason))
                            CliLogger.Error(reason);
                        try { cts.Cancel(); } catch { }
                    }
                };

                try
                {
                    var ct = cts.Token;

                    // Verify LocalDriverPort is not already occupied so we never falsely treat
                    // an unrelated local listener as a ready cua-driver instance.
                    if (await CuaLinkUtil.IsLocalPortOpenAsync(config.LocalDriverPort, DriverPortProbeTimeoutMs, ct).ConfigureAwait(false))
                    {
                        throw new InvalidOperationException(
                            "Local driver port 127.0.0.1:" + config.LocalDriverPort + " is already in use.");
                    }

                    var runId = CuaLinkUtil.GenerateRandomHex(8);
                    runtimeDir = RuntimeDirectoryManager.CreateAndLock(baseDir, runId, out runtimeLock, CliLogger.Info);

                    string effectiveDriverDir = baseDir;
                    string effectiveDriverPath = driverPath;
                    if (ephemeral)
                    {
                        SafeFileOps.VerifyDriverHashes(baseDir, driverPath, config, requireHashes: true);
                    }
                    else
                    {
                        bool isAdmin = CuaLinkUtil.IsAdministrator();
                        if (isAdmin && !SafeFileOps.ArePathAndAncestorsAdminOnlyWritable(baseDir, out _))
                        {
                            effectiveDriverDir = SafeFileOps.StageDriverBinariesToAdminDir(
                                baseDir,
                                runtimeDir,
                                config,
                                requireHashes: !allowInsecureConfig,
                                out effectiveDriverPath,
                                CliLogger.Info);
                            if (!TunnelTls.IsValidFingerprint(config.ExpectedDriverSha256))
                            {
                                CliLogger.Info("[WARN] Running elevated with --allow-insecure-config and without DriverSha256 in cualink.ini; cua-driver.exe was staged into an admin-only runtime directory without hash verification.");
                            }
                        }
                        else
                        {
                            SafeFileOps.VerifyDriverHashes(effectiveDriverDir, effectiveDriverPath, config, requireHashes: false);
                        }
                    }

                    var cleanupRoots = CuaLinkUtil.IsAdministrator()
                        ? new[] { baseDir, SafeFileOps.GetAdminRuntimeRoot(), SafeFileOps.GetAdminFallbackRuntimeRoot() }
                        : new[] { baseDir, Path.GetTempPath() };
                    int cleanedStale = RuntimeDirectoryManager.CleanupStaleDirectories(
                        cleanupRoots,
                        CliLogger.Info);
                    if (cleanedStale > 0)
                    {
                        CliLogger.Info("Cleaned " + cleanedStale.ToString(CultureInfo.InvariantCulture) + " stale runtime director" + (cleanedStale == 1 ? "y" : "ies"));
                    }
                    // Use an independent secret CSPRNG suffix for the named pipe so observing runtimeDir does not leak the pipe name.
                    var pipeName = @"\\.\pipe\cualink-" + CuaLinkUtil.GenerateRandomHex(16);
                    var pidFile = Path.Combine(runtimeDir, "driver.pid");

                    CliLogger.Info("Starting driver: 127.0.0.1:" + config.LocalDriverPort);
                    var drvPsi = BuildDriverStartInfo(effectiveDriverDir, effectiveDriverPath, runtimeDir, pipeName, pidFile, config);

                    driverProc = new Process { StartInfo = drvPsi, EnableRaisingEvents = true };
                    driverProc.OutputDataReceived += (s, ev) =>
                    {
                        if (!string.IsNullOrEmpty(ev.Data))
                        {
                            var safe = McpStreamInspector.SanitizeInline(ev.Data, 1024);
                            if (!string.IsNullOrEmpty(safe)) CliLogger.Info("[driver] " + safe);
                        }
                    };
                    driverProc.ErrorDataReceived += (s, ev) =>
                    {
                        if (!string.IsNullOrEmpty(ev.Data))
                        {
                            var safe = McpStreamInspector.SanitizeInline(ev.Data, 1024);
                            if (!string.IsNullOrEmpty(safe)) CliLogger.Info("[driver] " + safe);
                        }
                    };
                    driverProc.Exited += (s, ev) =>
                    {
                        int driverExitCode = 0;
                        try { if (s is Process proc) driverExitCode = proc.ExitCode; } catch { }
                        triggerFatalStop(1, "Driver exited unexpectedly (ExitCode: " + driverExitCode + ")");
                    };
                    driverProc.Start();
                    if (!jobTracker.AddProcess(driverProc))
                    {
                        CliLogger.Info("[WARN] Could not assign cua-driver to Windows Job Object");
                    }
                    driverProc.BeginOutputReadLine();
                    driverProc.BeginErrorReadLine();

                    bool ready = false;
                    for (int i = 0; i < DriverReadyPollAttempts; i++)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (driverProc.HasExited)
                        {
                            int code = 0;
                            try { code = driverProc.ExitCode; } catch { }
                            triggerFatalStop(1, "cua-driver exited immediately after startup (ExitCode: " + code + ").");
                            ct.ThrowIfCancellationRequested();
                        }
                        if (await CuaLinkUtil.IsLocalPortOpenAsync(config.LocalDriverPort, DriverPortProbeTimeoutMs, ct).ConfigureAwait(false))
                        {
                            if (!SafeFileOps.IsLocalPortOwnedByProcess(config.LocalDriverPort, driverProc.Id, out int? ownerPid))
                            {
                                throw new InvalidOperationException(
                                    "Local driver port 127.0.0.1:" + config.LocalDriverPort +
                                    " is owned by an unexpected process (PID " +
                                    (ownerPid.HasValue ? ownerPid.Value.ToString(CultureInfo.InvariantCulture) : "unknown") +
                                    ", expected cua-driver PID " + driverProc.Id.ToString(CultureInfo.InvariantCulture) + ").");
                            }
                            ready = true;
                            break;
                        }
                        if (i + 1 < DriverReadyPollAttempts)
                            await Task.Delay(DriverReadyPollDelayMs, ct).ConfigureAwait(false);
                    }
                    ct.ThrowIfCancellationRequested();
                    if (!ready)
                        throw new TimeoutException("cua-driver did not start listening on 127.0.0.1:" + config.LocalDriverPort + ".");

                    CliLogger.Info("Driver ready :" + config.LocalDriverPort);

                    tunnelClient = new ReverseTunnelClient(
                        config.HostAddress,
                        config.TunnelPort,
                        config.LocalDriverPort,
                        config.TunnelToken,
                        config.HostCertSha256,
                        CliLogger.Info,
                        connected =>
                        {
                            CliLogger.Info(connected ? "Status: Connected" : "Status: Reconnecting");
                        },
                        authErr => triggerFatalStop(1, "Authentication error: " + authErr),
                        debugLog: debug ? (Action<string>)CliLogger.Debug : null);

                    tunnelClient.Start();
                    CliLogger.Info("Press Ctrl+C to stop");

                    await WaitForCancellationAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // Normal shutdown or fatal stop triggered via cts
                }
                catch (Exception ex)
                {
                    if (Interlocked.Exchange(ref stopInitiated, 1) == 0)
                    {
                        Interlocked.Exchange(ref exitCode, 1);
                        CliLogger.ErrorRaw("Startup error: " + ex.Message);
                    }
                }
                finally
                {
                    Volatile.Write(ref stopInitiated, 1);

                    if (tunnelClient != null)
                    {
                        try { tunnelClient.Dispose(); } catch { }
                    }

                    // Job object kills child process at OS level on dispose;
                    // KillProcessSafely then waits for OS teardown before directory removal.
                    jobTracker.Dispose();
                    CuaLinkUtil.KillProcessSafely(driverProc);

                    if (runtimeLock != null)
                    {
                        try { runtimeLock.Dispose(); } catch { }
                        runtimeLock = null;
                    }

                    if (!string.IsNullOrEmpty(runtimeDir))
                    {
                        if (CuaLinkUtil.IsAdministrator() &&
                            !SafeFileOps.ArePathAndAncestorsAdminOnlyWritable(runtimeDir, out string runtimeAclReason))
                        {
                            CliLogger.Info("[WARN] Skipped elevated removal of non-admin-only runtime directory (" + runtimeAclReason + "): " + runtimeDir);
                        }
                        else if (!CuaLinkUtil.TryDeleteDirectoryForcefully(runtimeDir, out string deleteErr))
                        {
                            CliLogger.Info("[WARN] Failed to remove runtime directory (" + runtimeDir + "): " + deleteErr);
                        }
                    }

                    CliLogger.Info("Stopped");
                    if (shutdownGuard.IsSessionEnding)
                        Volatile.Write(ref _sessionEnding, true);
                    // Self-delete must be scheduled before MarkCleanupDone lets the console close handler return.
                    CompleteBootScope();
                    shutdownGuard.MarkCleanupDone();
                }
            }

            return Volatile.Read(ref exitCode);
        }

        private static ProcessStartInfo BuildDriverStartInfo(
            string baseDir,
            string driverPath,
            string runtimeDir,
            string pipeName,
            string pidFile,
            CuaLinkConfig config)
        {
            var drvPsi = new ProcessStartInfo(driverPath, "serve --socket \"" + pipeName + "\" --pid-file \"" + pidFile + "\"")
            {
                WorkingDirectory = baseDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };
            drvPsi.EnvironmentVariables["CUA_DRIVER_RS_MCP_HTTP_PORT"] = config.LocalDriverPort.ToString(CultureInfo.InvariantCulture);
            drvPsi.EnvironmentVariables["CUA_DRIVER_RS_MCP_HTTP_TOKEN"] = config.Token;
            // Keep target PC clean: redirect all cua-driver state away from $HOME/.cua-driver
            drvPsi.EnvironmentVariables["CUA_DRIVER_HOME"] = runtimeDir;
            drvPsi.EnvironmentVariables["CUA_DRIVER_RS_HOME"] = runtimeDir;
            drvPsi.EnvironmentVariables["CUA_DRIVER_LOCAL_HOME"] = runtimeDir;
            drvPsi.EnvironmentVariables["CUA_DRIVER_TELEMETRY_HOME"] = runtimeDir;
            drvPsi.EnvironmentVariables["CUA_DRIVER_CURSOR_THEME_DIR"] = Path.Combine(runtimeDir, "themes");
            drvPsi.EnvironmentVariables["CUA_DRIVER_BROWSER_PROFILE_ROOT"] = Path.Combine(runtimeDir, "browser-profiles");
            drvPsi.EnvironmentVariables["CUA_DRIVER_RS_TELEMETRY_ENABLED"] = "0";
            drvPsi.EnvironmentVariables["CUA_TELEMETRY_ENABLED"] = "0";
            drvPsi.EnvironmentVariables["CUA_DRIVER_RS_UPDATE_CHECK"] = "0";
            return drvPsi;
        }

        private static async Task WaitForCancellationAsync(CancellationToken ct)
        {
            if (ct.IsCancellationRequested) return;
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (TunnelProtocol.SafeRegister(ct, () => tcs.TrySetResult(true)))
            {
                await tcs.Task.ConfigureAwait(false);
            }
        }

        private static void PrintUsage()
        {
            Console.WriteLine("CuaLink Client v" + CuaLinkUtil.GetAppVersion() + " (CLI)");
            Console.WriteLine("Usage:");
            Console.WriteLine("  CuaLinkClient.exe [options]    Start isolated cua-driver and connect to host");
            Console.WriteLine();
            Console.WriteLine("Options:");
            Console.WriteLine("  -c, --config <path>       Config file path (default: cualink.ini)");
            Console.WriteLine("  --host <address>          Override HostAddress for this run");
            Console.WriteLine("  --tunnel-port <port>      Override TunnelPort for this run (1-65535)");
            Console.WriteLine("  --driver-port <port>      Override LocalDriverPort for this run (1-65535)");
            Console.WriteLine("  --token <token>           Override Bearer token (prefer env CUALINK_TOKEN)");
            Console.WriteLine("  --tunnel-token <token>    Override tunnel token (prefer env CUALINK_TUNNEL_TOKEN)");
            Console.WriteLine("  --cert-sha256 <hex>       Override expected HostCertSha256 fingerprint");
            Console.WriteLine("  --allow-insecure-config   Allow elevated run from a non-admin-only folder/USB (not recommended)");
            Console.WriteLine("  --ephemeral               Bootstrap mode: fetch settings from host in memory, self-delete on exit");
            Console.WriteLine("                            (requires --host, --tunnel-port, --cert-sha256, and bootstrap token)");
            Console.WriteLine("  --bootstrap-pin <hex>     32-hex bootstrap token (prefer env CUALINK_BOOTSTRAP_PIN; with --ephemeral)");
            Console.WriteLine("  -d, --debug               Enable debug logs (tunnel events and MCP summaries)");
            Console.WriteLine("  -v, --version             Show version");
            Console.WriteLine("  -h, --help                Show this help");
        }
    }
}

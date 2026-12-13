using System;
using System.IO;
using System.Net;
using CuaLink.Shared;

namespace CuaLinkHost
{
    public sealed class HostCliOptions
    {
        public string Command { get; private set; } = "run";
        public string FwAction { get; private set; }
        public string ConfigPath { get; private set; }
        public bool ConfigPathExplicit { get; private set; }
        public string HostOverride { get; private set; }
        public int? TunnelPortOverride { get; private set; }
        public int? McpPortOverride { get; private set; }
        public int? FwPortOverride { get; private set; }
        public string TokenOverride { get; private set; }
        public string TunnelTokenOverride { get; private set; }
        public bool TokenFromCli { get; private set; }
        public bool TunnelTokenFromCli { get; private set; }
        public bool RegenToken { get; private set; }
        public bool RegenCert { get; private set; }
        public bool Debug { get; private set; }
        public bool Bootstrap { get; private set; }
        public bool AllowPublic { get; private set; }
        public IPAddress BindAddress { get; private set; }
        public bool ShowHelp { get; private set; }
        public bool ShowVersion { get; private set; }

        public static bool TryParse(string[] args, string baseDir, out HostCliOptions options, out string error)
        {
            return TryParse(args, baseDir, Environment.GetEnvironmentVariable, out options, out error);
        }

        internal static bool TryParse(string[] args, string baseDir, Func<string, string> envReader, out HostCliOptions options, out string error)
        {
            options = new HostCliOptions
            {
                ConfigPath = Path.Combine(baseDir ?? "", CuaLinkConfig.ConfigFileName)
            };
            error = null;
            if (args == null) return true;

            int index = 0;
            if (args.Length > 0 && !args[0].StartsWith("-", StringComparison.Ordinal) && args[0] != "/?")
            {
                var first = args[0].ToLowerInvariant();
                if (first == "run" || first == "init")
                {
                    options.Command = first;
                    index = 1;
                }
                else if (first == "fw")
                {
                    options.Command = "fw";
                    index = 1;
                    if (index < args.Length && !args[index].StartsWith("-", StringComparison.Ordinal) && args[index] != "/?")
                    {
                        options.FwAction = args[index].ToLowerInvariant();
                        index++;
                    }
                }
                else if (first == "help")
                {
                    options.ShowHelp = true;
                    return true;
                }
                else
                {
                    error = "Unknown command: " + args[0];
                    return false;
                }
            }

            for (int i = index; i < args.Length; i++)
            {
                var arg = args[i];
                switch (arg)
                {
                    case "-h":
                    case "--help":
                    case "/?":
                        options.ShowHelp = true;
                        return true;
                    case "-v":
                    case "--version":
                        options.ShowVersion = true;
                        return true;
                    case "-c":
                    case "--config":
                        if (!CliArgReader.TryReadFullPath(args, ref i, arg, out string cfgPath, out error)) return false;
                        options.ConfigPath = cfgPath;
                        options.ConfigPathExplicit = true;
                        break;
                    case "--host":
                        if (!CliArgReader.TryReadNonEmptyValue(args, ref i, arg, out string host, out error)) return false;
                        options.HostOverride = host;
                        break;
                    case "--tunnel-port":
                        if (!CliArgReader.TryReadPort(args, ref i, arg, out int tp, out error)) return false;
                        options.TunnelPortOverride = tp;
                        break;
                    case "--mcp-port":
                        if (!CliArgReader.TryReadPort(args, ref i, arg, out int mp, out error)) return false;
                        options.McpPortOverride = mp;
                        break;
                    case "--port":
                        if (!CliArgReader.TryReadPort(args, ref i, arg, out int fp, out error)) return false;
                        options.FwPortOverride = fp;
                        break;
                    case "--token":
                        if (!CliArgReader.TryReadValue(args, ref i, arg, out string tok, out error)) return false;
                        options.TokenOverride = tok;
                        options.TokenFromCli = true;
                        break;
                    case "--tunnel-token":
                        if (!CliArgReader.TryReadValue(args, ref i, arg, out string ttok, out error)) return false;
                        options.TunnelTokenOverride = ttok;
                        options.TunnelTokenFromCli = true;
                        break;
                    case "--regen-token":
                        options.RegenToken = true;
                        break;
                    case "--regen-cert":
                        options.RegenCert = true;
                        break;
                    case "-b":
                    case "--bootstrap":
                        options.Bootstrap = true;
                        break;
                    case "--allow-public":
                        options.AllowPublic = true;
                        break;
                    case "--bind":
                        if (!CliArgReader.TryReadNonEmptyValue(args, ref i, arg, out string bindRaw, out error)) return false;
                        if (!IPAddress.TryParse(bindRaw, out IPAddress bindIp))
                        {
                            error = "Invalid IP address for --bind: " + bindRaw;
                            return false;
                        }
                        options.BindAddress = bindIp;
                        break;
                    case "-d":
                    case "--debug":
                        options.Debug = true;
                        break;
                    default:
                        error = "Unknown option: " + arg;
                        return false;
                }
            }

            if ((options.RegenToken || options.RegenCert) && options.Command != "init")
            {
                error = "--regen-token and --regen-cert can only be used with the 'init' command.";
                return false;
            }

            if (options.Bootstrap && options.Command != "run")
            {
                error = "--bootstrap can only be used with the 'run' command.";
                return false;
            }

            if (options.FwPortOverride.HasValue && options.Command != "fw")
            {
                error = "--port can only be used with the 'fw' command (use --tunnel-port or --mcp-port instead).";
                return false;
            }

            if (options.AllowPublic && (options.Command != "fw" || options.FwAction != "add"))
            {
                error = "--allow-public can only be used with the 'fw add' command.";
                return false;
            }

            if (options.BindAddress != null && options.Command != "run")
            {
                error = "--bind can only be used with the 'run' command.";
                return false;
            }

            if (envReader != null && (options.Command == "run" || options.Command == "init"))
            {
                if (options.TokenOverride == null)
                {
                    var envToken = envReader("CUALINK_TOKEN");
                    if (!string.IsNullOrEmpty(envToken))
                        options.TokenOverride = envToken;
                }
                if (options.TunnelTokenOverride == null)
                {
                    var envTunnelToken = envReader("CUALINK_TUNNEL_TOKEN");
                    if (!string.IsNullOrEmpty(envTunnelToken))
                        options.TunnelTokenOverride = envTunnelToken;
                }
            }

            return true;
        }
    }

    public static class HostConfigManager
    {
        public static bool TryLoadOrInit(
            HostCliOptions options,
            bool forceSave,
            Action<string> log,
            out CuaLinkConfig config,
            out string mcpConfigPath,
            out string error)
        {
            log = log ?? (_ => { });
            error = null;

            var configPath = options.ConfigPath;
            var configDir = Path.GetDirectoryName(configPath);
            if (string.IsNullOrEmpty(configDir))
                configDir = AppDomain.CurrentDomain.BaseDirectory;
            mcpConfigPath = CuaLinkConfig.GetMcpConfigPath(configDir);

            bool isNew = !File.Exists(configPath);
            if (!forceSave && options.ConfigPathExplicit && isNew)
            {
                config = new CuaLinkConfig();
                error = "Config file not found: " + configPath + ". Run 'CuaLinkHost.exe init -c \"" + configPath + "\"' to create it.";
                return false;
            }

            if (!CuaLinkConfig.TryLoad(configPath, out CuaLinkConfig cfg, out string loadErr, out var loadWarnings, out bool hasRecognizedContent, out long fileLength))
            {
                config = cfg;
                error = "Failed to read config file (" + configPath + "): " + loadErr;
                return false;
            }
            if (!isNew && !hasRecognizedContent && fileLength > 0)
            {
                config = cfg;
                error = "Config file does not contain [CuaLink] settings (refusing to overwrite): " + configPath;
                return false;
            }
            foreach (var warn in loadWarnings)
            {
                log("[WARN] " + warn);
            }

            bool persistedFieldsChanged = false;

            if (string.IsNullOrWhiteSpace(cfg.HostAddress) || cfg.HostAddress == CuaLinkConfig.DefaultHostAddress)
            {
                cfg.HostAddress = Environment.MachineName + ".local";
                persistedFieldsChanged = true;
            }

            if (options.RegenToken || !CuaLinkConfig.IsValidToken(cfg.Token))
            {
                if (options.TokenOverride == null)
                {
                    cfg.Token = CuaLinkUtil.GenerateToken();
                    persistedFieldsChanged = true;
                    log("Generated new MCP token");
                }
            }

            string tokenForAutoRepair = (forceSave && options.TokenOverride != null)
                ? CuaLinkConfig.SanitizeSingleLine(options.TokenOverride)
                : cfg.Token;
            if (options.RegenToken || !CuaLinkConfig.IsValidToken(cfg.TunnelToken) ||
                string.Equals(cfg.TunnelToken, tokenForAutoRepair, StringComparison.Ordinal))
            {
                if (options.TunnelTokenOverride == null)
                {
                    do
                    {
                        cfg.TunnelToken = CuaLinkUtil.GenerateToken();
                    }
                    while (string.Equals(cfg.TunnelToken, tokenForAutoRepair, StringComparison.Ordinal));
                    persistedFieldsChanged = true;
                    log("Generated new tunnel token");
                }
            }

            var effectiveCfg = new CuaLinkConfig
            {
                HostAddress = !string.IsNullOrWhiteSpace(options.HostOverride) ? options.HostOverride.Trim() : cfg.HostAddress,
                TunnelPort = options.TunnelPortOverride ?? cfg.TunnelPort,
                McpForwardPort = options.McpPortOverride ?? cfg.McpForwardPort,
                LocalDriverPort = cfg.LocalDriverPort,
                Token = options.TokenOverride != null ? options.TokenOverride.Trim() : cfg.Token,
                TunnelToken = options.TunnelTokenOverride != null ? options.TunnelTokenOverride.Trim() : cfg.TunnelToken,
                HostCertSha256 = cfg.HostCertSha256,
                ExpectedDriverSha256 = cfg.ExpectedDriverSha256,
                ExpectedDriverUiaSha256 = cfg.ExpectedDriverUiaSha256
            };

            if (TryPopulateDriverHashesFromDir(configDir, cfg, effectiveCfg, forceUpdate: forceSave))
                persistedFieldsChanged = true;

            // Normalize before validation so stripped line breaks/whitespace cannot bypass token length check.
            effectiveCfg.Normalize();

            if (effectiveCfg.TunnelPort == effectiveCfg.McpForwardPort)
            {
                config = effectiveCfg;
                error = "Config error: TunnelPort and McpForwardPort must be different (" + effectiveCfg.TunnelPort + ").";
                return false;
            }

            if (!CuaLinkConfig.IsValidToken(effectiveCfg.Token))
            {
                config = effectiveCfg;
                error = "Config error: Token must be at least " + CuaLinkConfig.MinTokenLength + " characters (max " + CuaLinkConfig.MaxAuthTokenBytes + " UTF-8 bytes).";
                return false;
            }

            if (!CuaLinkConfig.IsValidToken(effectiveCfg.TunnelToken))
            {
                config = effectiveCfg;
                error = "Config error: TunnelToken must be at least " + CuaLinkConfig.MinTokenLength + " characters (max " + CuaLinkConfig.MaxAuthTokenBytes + " UTF-8 bytes).";
                return false;
            }

            if (string.Equals(effectiveCfg.Token, effectiveCfg.TunnelToken, StringComparison.Ordinal))
            {
                config = effectiveCfg;
                error = "Config error: Token and TunnelToken must be different.";
                return false;
            }

            // Ensure Host TLS certificate exists and its SHA-256 fingerprint is pinned in cualink.ini
            string hostCertPath = CuaLinkConfig.GetHostCertPath(configDir);
            try
            {
                using (var cert = TunnelTls.LoadOrCreateHostCertificate(hostCertPath, options.RegenCert, out bool certCreated, out string certFp, log))
                {
                    if (certCreated)
                        log("Generated host TLS certificate: " + hostCertPath);
                    if (!string.Equals(cfg.HostCertSha256, certFp, StringComparison.OrdinalIgnoreCase))
                    {
                        cfg.HostCertSha256 = certFp;
                        persistedFieldsChanged = true;
                    }
                    effectiveCfg.HostCertSha256 = certFp;
                }
            }
            catch (Exception ex)
            {
                config = effectiveCfg;
                error = "Failed to load or generate host TLS certificate (" + hostCertPath + "): " + ex.Message;
                return false;
            }

            if (!TunnelTls.IsValidFingerprint(effectiveCfg.HostCertSha256))
            {
                config = effectiveCfg;
                error = "Config error: HostCertSha256 is invalid.";
                return false;
            }

            bool shouldSaveIni = forceSave || isNew || persistedFieldsChanged;
            if (shouldSaveIni)
            {
                try
                {
                    // On 'init' (forceSave), persist CLI overrides to cualink.ini.
                    // On 'run', CLI overrides remain transient and only auto-repaired fields on cfg are persisted.
                    (forceSave ? effectiveCfg : cfg).Save(configPath, log);
                }
                catch (Exception ex)
                {
                    config = effectiveCfg;
                    error = "Failed to save config file: " + ex.Message;
                    return false;
                }
            }
            else if (File.Exists(configPath))
            {
                if (!CuaLinkUtil.RestrictOwnerOnlyAcl(configPath, isDirectory: false, out string aclErr))
                    log("[WARN] Could not restrict ACL on config file (" + configPath + "): " + aclErr);
            }

            if (!McpConfigJson.TryUpdateFile(mcpConfigPath, effectiveCfg.McpForwardPort, effectiveCfg.Token, out _, out string mcpErr, log))
            {
                config = effectiveCfg;
                error = mcpErr;
                return false;
            }

            config = effectiveCfg;
            return true;
        }

        private static bool TryPopulateDriverHashesFromDir(string dir, CuaLinkConfig persistedCfg, CuaLinkConfig effectiveCfg, bool forceUpdate)
        {
            if (string.IsNullOrWhiteSpace(dir)) return false;
            bool changed = false;

            var driverPath = Path.Combine(dir, "cua-driver.exe");
            if (File.Exists(driverPath) && !SafeFileOps.IsReparsePoint(driverPath))
            {
                if (forceUpdate || !TunnelTls.IsValidFingerprint(persistedCfg.ExpectedDriverSha256))
                {
                    try
                    {
                        var hash = SafeFileOps.ComputeFileSha256Hex(driverPath);
                        if (!string.Equals(persistedCfg.ExpectedDriverSha256, hash, StringComparison.OrdinalIgnoreCase))
                        {
                            persistedCfg.ExpectedDriverSha256 = hash;
                            changed = true;
                        }
                        effectiveCfg.ExpectedDriverSha256 = hash;
                    }
                    catch { }
                }
            }

            var uiaPath = Path.Combine(dir, "cua-driver-uia.exe");
            if (File.Exists(uiaPath) && !SafeFileOps.IsReparsePoint(uiaPath))
            {
                if (forceUpdate || !TunnelTls.IsValidFingerprint(persistedCfg.ExpectedDriverUiaSha256))
                {
                    try
                    {
                        var hash = SafeFileOps.ComputeFileSha256Hex(uiaPath);
                        if (!string.Equals(persistedCfg.ExpectedDriverUiaSha256, hash, StringComparison.OrdinalIgnoreCase))
                        {
                            persistedCfg.ExpectedDriverUiaSha256 = hash;
                            changed = true;
                        }
                        effectiveCfg.ExpectedDriverUiaSha256 = hash;
                    }
                    catch { }
                }
            }

            return changed;
        }

        /// <summary>
        /// Creates a copy of <paramref name="baseConfig"/> with fresh ephemeral session Token and/or TunnelToken
        /// so bootstrap delivery never exposes persistent cualink.ini tokens unless explicitly overridden.
        /// </summary>
        internal static CuaLinkConfig CreateBootstrapSessionConfig(
            CuaLinkConfig baseConfig,
            bool keepToken = false,
            bool keepTunnelToken = false)
        {
            if (baseConfig == null) throw new ArgumentNullException(nameof(baseConfig));

            string sessionToken = keepToken ? baseConfig.Token : null;
            if (!keepToken)
            {
                do
                {
                    sessionToken = CuaLinkUtil.GenerateToken();
                }
                while (string.Equals(sessionToken, baseConfig.Token, StringComparison.Ordinal) ||
                       string.Equals(sessionToken, baseConfig.TunnelToken, StringComparison.Ordinal));
            }

            string sessionTunnelToken = keepTunnelToken ? baseConfig.TunnelToken : null;
            if (!keepTunnelToken)
            {
                do
                {
                    sessionTunnelToken = CuaLinkUtil.GenerateToken();
                }
                while (string.Equals(sessionTunnelToken, sessionToken, StringComparison.Ordinal) ||
                       string.Equals(sessionTunnelToken, baseConfig.Token, StringComparison.Ordinal) ||
                       string.Equals(sessionTunnelToken, baseConfig.TunnelToken, StringComparison.Ordinal));
            }

            return new CuaLinkConfig
            {
                HostAddress = baseConfig.HostAddress,
                TunnelPort = baseConfig.TunnelPort,
                McpForwardPort = baseConfig.McpForwardPort,
                LocalDriverPort = baseConfig.LocalDriverPort,
                Token = sessionToken,
                TunnelToken = sessionTunnelToken,
                HostCertSha256 = baseConfig.HostCertSha256,
                ExpectedDriverSha256 = baseConfig.ExpectedDriverSha256,
                ExpectedDriverUiaSha256 = baseConfig.ExpectedDriverUiaSha256
            };
        }
    }
}

using System;
using System.IO;
using CuaLink.Shared;

namespace CuaLinkClient
{
    public sealed class ClientCliOptions
    {
        public string ConfigPath { get; private set; }
        public bool ConfigPathExplicit { get; private set; }
        public string HostOverride { get; private set; }
        public int? TunnelPortOverride { get; private set; }
        public int? DriverPortOverride { get; private set; }
        public string TokenOverride { get; private set; }
        public string TunnelTokenOverride { get; private set; }
        public bool TokenFromCli { get; private set; }
        public bool TunnelTokenFromCli { get; private set; }
        public string HostCertSha256Override { get; private set; }
        public bool Debug { get; private set; }
        public bool Ephemeral { get; private set; }
        public bool AllowInsecureConfig { get; private set; }
        public string BootstrapPin { get; private set; }
        public bool BootstrapPinFromCli { get; private set; }
        public bool ShowHelp { get; private set; }
        public bool ShowVersion { get; private set; }

        public static bool TryParse(string[] args, string baseDir, out ClientCliOptions options, out string error)
        {
            return TryParse(args, baseDir, Environment.GetEnvironmentVariable, out options, out error);
        }

        internal static bool TryParse(string[] args, string baseDir, Func<string, string> envReader, out ClientCliOptions options, out string error)
        {
            options = new ClientCliOptions
            {
                ConfigPath = Path.Combine(baseDir ?? "", CuaLinkConfig.ConfigFileName)
            };
            error = null;
            if (args == null) return true;

            for (int i = 0; i < args.Length; i++)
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
                    case "--driver-port":
                        if (!CliArgReader.TryReadPort(args, ref i, arg, out int dp, out error)) return false;
                        options.DriverPortOverride = dp;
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
                    case "--cert-sha256":
                        if (!CliArgReader.TryReadNonEmptyValue(args, ref i, arg, out string fp, out error)) return false;
                        options.HostCertSha256Override = fp;
                        break;
                    case "--ephemeral":
                        options.Ephemeral = true;
                        break;
                    case "--allow-insecure-config":
                        options.AllowInsecureConfig = true;
                        break;
                    case "--bootstrap-pin":
                        if (!CliArgReader.TryReadNonEmptyValue(args, ref i, arg, out string pin, out error)) return false;
                        options.BootstrapPin = BootstrapService.NormalizePin(pin);
                        options.BootstrapPinFromCli = true;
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

            if (envReader != null)
            {
                if (options.Ephemeral)
                {
                    if (options.BootstrapPin == null)
                    {
                        var envPin = envReader("CUALINK_BOOTSTRAP_PIN");
                        if (!string.IsNullOrWhiteSpace(envPin))
                            options.BootstrapPin = BootstrapService.NormalizePin(envPin);
                    }
                }
                else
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
            }

            return ValidateEphemeral(options, out error);
        }

        private static bool ValidateEphemeral(ClientCliOptions o, out string error)
        {
            error = null;
            if (!o.Ephemeral)
            {
                if (o.BootstrapPin != null)
                {
                    error = "--bootstrap-pin requires --ephemeral.";
                    return false;
                }
                return true;
            }
            if (o.ConfigPathExplicit) { error = "--ephemeral cannot be combined with -c/--config."; return false; }
            if (o.AllowInsecureConfig) { error = "--ephemeral cannot be combined with --allow-insecure-config."; return false; }
            if (o.TokenOverride != null) { error = "--ephemeral cannot be combined with --token."; return false; }
            if (o.TunnelTokenOverride != null) { error = "--ephemeral cannot be combined with --tunnel-token."; return false; }
            if (string.IsNullOrWhiteSpace(o.HostOverride)) { error = "--ephemeral requires --host."; return false; }
            if (!BootstrapService.IsSafeHostName(o.HostOverride.Trim())) { error = "--ephemeral requires a safe --host (alphanumeric, '.', '-')."; return false; }
            if (!o.TunnelPortOverride.HasValue) { error = "--ephemeral requires --tunnel-port."; return false; }
            if (o.HostCertSha256Override == null || !TunnelTls.IsValidFingerprint(o.HostCertSha256Override)) { error = "--ephemeral requires a valid --cert-sha256."; return false; }
            if (!BootstrapService.IsValidPin(o.BootstrapPin)) { error = "--ephemeral requires --bootstrap-pin <32 hex chars> (or CUALINK_BOOTSTRAP_PIN)."; return false; }
            return true;
        }

        public bool TryLoadEffectiveConfig(out CuaLinkConfig config, out string error, Action<string> log = null)
        {
            return TryLoadEffectiveConfig(out config, out error, log, CuaLinkUtil.IsAdministrator());
        }

        internal bool TryLoadEffectiveConfig(out CuaLinkConfig config, out string error, Action<string> log, bool isAdmin)
        {
            error = null;
            if (ConfigPathExplicit && !File.Exists(ConfigPath))
            {
                config = new CuaLinkConfig();
                error = "Config file not found: " + ConfigPath;
                return false;
            }

            if (File.Exists(ConfigPath))
            {
                if (isAdmin && !AllowInsecureConfig)
                {
                    if (!SafeFileOps.IsFileAndAncestorsAdminOnlyAccessible(ConfigPath, out string adminAclReason))
                    {
                        config = new CuaLinkConfig();
                        error = "Refusing to load config file while running elevated without Administrators/SYSTEM-only ACL (" + ConfigPath + "): " + adminAclReason + ". Store cualink.ini in an Administrators/SYSTEM-only directory, use --ephemeral, or pass --allow-insecure-config to override.";
                        return false;
                    }
                }
                else
                {
                    if (isAdmin && AllowInsecureConfig)
                        log?.Invoke("[WARN] --allow-insecure-config is enabled while running elevated; Medium-IL processes on this PC may read or tamper with non-admin-only config/driver files.");

                    if (!SafeFileOps.CheckConfigFilePermissions(ConfigPath, out bool readableByOthers, out bool writableByOthers, out string aclDetail))
                    {
                        log?.Invoke("[WARN] Could not verify permissions on config file (" + ConfigPath + "): " + aclDetail);
                    }
                    else if (readableByOthers || writableByOthers)
                    {
                        if (writableByOthers && isAdmin)
                        {
                            config = new CuaLinkConfig();
                            error = "Refusing to load config file writable by other users while running elevated (" + ConfigPath + "): " + aclDetail + ".";
                            return false;
                        }

                        // Try to tighten ACLs on writable NTFS volumes; re-check afterward.
                        CuaLinkUtil.RestrictOwnerOnlyAcl(ConfigPath, isDirectory: false, out _);
                        if (!SafeFileOps.CheckConfigFilePermissions(ConfigPath, out readableByOthers, out writableByOthers, out aclDetail))
                        {
                            log?.Invoke("[WARN] Could not re-verify permissions on config file (" + ConfigPath + "): " + aclDetail);
                        }
                        else if (readableByOthers || writableByOthers)
                        {
                            log?.Invoke("[WARN] Config file has permissive permissions (" + ConfigPath + "): " + aclDetail + ". Restrict NTFS ACLs to the current user/Administrators.");
                        }
                    }

                    if (isAdmin)
                    {
                        var cfgDir = Path.GetDirectoryName(ConfigPath);
                        if (!string.IsNullOrEmpty(cfgDir) && !SafeFileOps.ArePathAndAncestorsAdminOnlyWritable(cfgDir, out _))
                        {
                            log?.Invoke("[WARN] Config directory is writable by non-admin/Medium-IL processes (" + cfgDir + "). Store cualink.ini in an Administrators/SYSTEM-only directory (or use --ephemeral) when running elevated.");
                        }
                    }
                }
            }

            if (!CuaLinkConfig.TryLoad(ConfigPath, out CuaLinkConfig cfg, out string loadErr, out var loadWarnings))
            {
                config = cfg;
                error = "Failed to read config file (" + ConfigPath + "): " + loadErr;
                return false;
            }
            if (log != null)
            {
                foreach (var warn in loadWarnings)
                    log("[WARN] " + warn);
            }

            return ApplyOverridesAndValidate(cfg, out config, out error);
        }

        /// <summary>Ephemeral mode: applies CLI values to a config fetched from the host and validates it.</summary>
        public bool TryBuildEphemeralConfig(CuaLinkConfig fetched, out CuaLinkConfig config, out string error)
        {
            config = fetched;
            if (fetched == null) { error = "No config received."; return false; }
            var expected = TunnelTls.NormalizeFingerprint(HostCertSha256Override);
            if (!string.Equals(TunnelTls.NormalizeFingerprint(fetched.HostCertSha256), expected, StringComparison.Ordinal))
            {
                error = "HostCertSha256 in the received config does not match --cert-sha256.";
                return false;
            }
            return ApplyOverridesAndValidate(fetched, out config, out error);
        }

        private bool ApplyOverridesAndValidate(CuaLinkConfig cfg, out CuaLinkConfig config, out string error)
        {
            error = null;
            if (!string.IsNullOrWhiteSpace(HostOverride)) cfg.HostAddress = HostOverride.Trim();
            if (TunnelPortOverride.HasValue) cfg.TunnelPort = TunnelPortOverride.Value;
            if (DriverPortOverride.HasValue) cfg.LocalDriverPort = DriverPortOverride.Value;
            if (TokenOverride != null) cfg.Token = TokenOverride.Trim();
            if (TunnelTokenOverride != null) cfg.TunnelToken = TunnelTokenOverride.Trim();
            if (HostCertSha256Override != null) cfg.HostCertSha256 = HostCertSha256Override.Trim();
            cfg.Normalize();

            if (!CuaLinkConfig.IsValidToken(cfg.Token))
            {
                config = cfg;
                error = "Valid token (at least " + CuaLinkConfig.MinTokenLength + " characters, max " + CuaLinkConfig.MaxAuthTokenBytes + " UTF-8 bytes) is not configured.";
                return false;
            }

            if (!CuaLinkConfig.IsValidToken(cfg.TunnelToken))
            {
                config = cfg;
                error = "Valid TunnelToken (at least " + CuaLinkConfig.MinTokenLength + " characters, max " + CuaLinkConfig.MaxAuthTokenBytes + " UTF-8 bytes) is not configured. Re-run 'CuaLinkHost.exe init' and copy cualink.ini.";
                return false;
            }

            if (string.Equals(cfg.Token, cfg.TunnelToken, StringComparison.Ordinal))
            {
                config = cfg;
                error = "Token and TunnelToken must be different.";
                return false;
            }

            if (!TunnelTls.IsValidFingerprint(cfg.HostCertSha256))
            {
                config = cfg;
                error = "Valid HostCertSha256 (64 hex chars) is not configured. Re-run 'CuaLinkHost.exe init' and copy cualink.ini.";
                return false;
            }

            config = cfg;
            return true;
        }
    }
}

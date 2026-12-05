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
        public string HostCertSha256Override { get; private set; }
        public bool Debug { get; private set; }
        public bool ShowHelp { get; private set; }
        public bool ShowVersion { get; private set; }

        public static bool TryParse(string[] args, string baseDir, out ClientCliOptions options, out string error)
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
                        break;
                    case "--tunnel-token":
                        if (!CliArgReader.TryReadValue(args, ref i, arg, out string ttok, out error)) return false;
                        options.TunnelTokenOverride = ttok;
                        break;
                    case "--cert-sha256":
                        if (!CliArgReader.TryReadNonEmptyValue(args, ref i, arg, out string fp, out error)) return false;
                        options.HostCertSha256Override = fp;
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

            return true;
        }

        public bool TryLoadEffectiveConfig(out CuaLinkConfig config, out string error, Action<string> log = null)
        {
            error = null;
            if (ConfigPathExplicit && !File.Exists(ConfigPath))
            {
                config = new CuaLinkConfig();
                error = "Config file not found: " + ConfigPath;
                return false;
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

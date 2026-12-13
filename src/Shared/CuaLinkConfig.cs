using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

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
        internal string ExpectedDriverSha256 { get; set; } = "";
        internal string ExpectedDriverUiaSha256 { get; set; } = "";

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
            ExpectedDriverSha256 = TunnelTls.NormalizeFingerprint(SanitizeSingleLine(ExpectedDriverSha256));
            ExpectedDriverUiaSha256 = TunnelTls.NormalizeFingerprint(SanitizeSingleLine(ExpectedDriverUiaSha256));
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
                else if (string.Equals(key, "DriverSha256", StringComparison.OrdinalIgnoreCase))
                {
                    cfg.ExpectedDriverSha256 = val;
                }
                else if (string.Equals(key, "DriverUiaSha256", StringComparison.OrdinalIgnoreCase))
                {
                    cfg.ExpectedDriverUiaSha256 = val;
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
            Save(path, null);
        }

        internal void Save(string path, Action<string> log)
        {
            Action<string> warn = log != null ? (Action<string>)(msg => log("[WARN] " + msg)) : null;
            CuaLinkUtil.WriteAllTextAtomic(path, Serialize(), restrictOwnerOnly: true, onAclWarning: warn);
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
            if (TunnelTls.IsValidFingerprint(ExpectedDriverSha256))
                sb.AppendLine("DriverSha256=" + ExpectedDriverSha256);
            if (TunnelTls.IsValidFingerprint(ExpectedDriverUiaSha256))
                sb.AppendLine("DriverUiaSha256=" + ExpectedDriverUiaSha256);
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
}

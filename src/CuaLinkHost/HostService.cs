using System;
using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using CuaLink.Shared;

namespace CuaLinkHost
{
    public enum FirewallDeleteResult
    {
        Deleted,
        NotFound,
        FailedOrCanceled
    }

    public static class HostService
    {
        public const string LegacyFirewallRuleName = "cualink-host";
        private const int FirewallDirIn = 1;     // NET_FW_RULE_DIR_IN
        private const int FirewallActionAllow = 1; // NET_FW_ACTION_ALLOW
        private const int ProtocolTcp = 6;
        private const int ProtocolAny = 256;
        private static readonly char[] PortSeparators = { ',', ' ' };
        private static readonly char[] InvalidShellChars = { '"', '&', '|', '<', '>', '^', '%', '\r', '\n', '\0' };

        public static string GetFirewallRuleName(int port)
        {
            return LegacyFirewallRuleName + "-" + port.ToString(CultureInfo.InvariantCulture);
        }

        public static string GetCurrentExecutablePath()
        {
            try
            {
                var asm = Assembly.GetEntryAssembly();
                var loc = asm?.Location;
                if (!string.IsNullOrWhiteSpace(loc))
                    return Path.GetFullPath(loc);
            }
            catch { }
            return null;
        }

        public static bool IsFirewallRulePresent(int port, string expectedProgramPath = null)
        {
            if (!CuaLinkConfig.IsValidPort(port)) return false;

            string programToCheck = expectedProgramPath ?? GetCurrentExecutablePath();
            string portRuleName = GetFirewallRuleName(port);

            return EnumerateFirewallRules(ruleObj =>
            {
                return IsMatchingFirewallRule(ruleObj, port, portRuleName, programToCheck);
            });
        }

        private static bool TryFindRulesToDelete(string portRuleName, int port, out bool hasPortRule, out bool hasLegacyRuleForPort)
        {
            bool foundPort = false;
            bool foundLegacy = false;
            bool enumerated = TryEnumerateFirewallRules(ruleObj =>
            {
                if (ruleObj == null) return false;
                dynamic rule = ruleObj;
                string name = (string)rule.Name;
                if (!foundPort && string.Equals(name, portRuleName, StringComparison.OrdinalIgnoreCase))
                    foundPort = true;
                else if (!foundLegacy &&
                    string.Equals(name, LegacyFirewallRuleName, StringComparison.OrdinalIgnoreCase) &&
                    MatchesPort((string)rule.LocalPorts, port))
                    foundLegacy = true;

                return foundPort && foundLegacy;
            }, out _);

            hasPortRule = foundPort;
            hasLegacyRuleForPort = foundLegacy;
            return enumerated;
        }

        private static bool EnumerateFirewallRules(Func<object, bool> predicate)
        {
            return TryEnumerateFirewallRules(predicate, out bool matched) && matched;
        }

        private static bool TryEnumerateFirewallRules(Func<object, bool> predicate, out bool matched)
        {
            matched = false;
            object policyObj = null;
            object rulesObj = null;
            IEnumerator enumerator = null;
            try
            {
                var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType == null) return false;

                policyObj = Activator.CreateInstance(policyType);
                dynamic policy = policyObj;
                rulesObj = policy.Rules;

                if (rulesObj is IEnumerable enumerable)
                {
                    enumerator = enumerable.GetEnumerator();
                    while (enumerator.MoveNext())
                    {
                        object ruleObj = enumerator.Current;
                        try
                        {
                            if (predicate(ruleObj))
                            {
                                matched = true;
                                return true;
                            }
                        }
                        catch
                        {
                            // Skip malformed/unreadable individual rules
                        }
                        finally
                        {
                            ReleaseComObjectSafely(ruleObj);
                        }
                    }
                    return true;
                }

                return false;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (enumerator is IDisposable disp)
                {
                    try { disp.Dispose(); } catch { }
                }
                ReleaseComObjectSafely(enumerator);
                ReleaseComObjectSafely(rulesObj);
                ReleaseComObjectSafely(policyObj);
            }
        }

        private static bool IsMatchingFirewallRule(object ruleObj, int port, string portRuleName, string expectedProgramPath)
        {
            if (ruleObj == null) return false;
            dynamic rule = ruleObj;
            string name = (string)rule.Name;
            if (!string.Equals(name, portRuleName, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(name, LegacyFirewallRuleName, StringComparison.OrdinalIgnoreCase))
                return false;
            if (!(bool)rule.Enabled) return false;
            if ((int)rule.Direction != FirewallDirIn) return false;
            if ((int)rule.Action != FirewallActionAllow) return false;
            int proto = (int)rule.Protocol;
            if (proto != ProtocolTcp && proto != ProtocolAny) return false;

            if (!MatchesPort((string)rule.LocalPorts, port))
                return false;

            if (!string.IsNullOrWhiteSpace(expectedProgramPath))
            {
                string appName = (string)rule.ApplicationName;
                if (!MatchesApplicationName(appName, expectedProgramPath))
                    return false;
            }

            return true;
        }

        internal static bool MatchesApplicationName(string ruleAppName, string expectedProgramPath)
        {
            if (string.IsNullOrWhiteSpace(expectedProgramPath))
                return true;
            // Legacy rules without program= have null/empty ApplicationName; treat as mismatch when program check is active
            // unless both are normalized to the same full path.
            if (string.IsNullOrWhiteSpace(ruleAppName))
                return false;

            try
            {
                string expandedRule = Path.GetFullPath(Environment.ExpandEnvironmentVariables(ruleAppName.Trim()));
                string expandedExpected = Path.GetFullPath(Environment.ExpandEnvironmentVariables(expectedProgramPath.Trim()));
                return string.Equals(expandedRule, expandedExpected, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return string.Equals(ruleAppName.Trim(), expectedProgramPath.Trim(), StringComparison.OrdinalIgnoreCase);
            }
        }

        internal static bool MatchesPort(string localPorts, int port)
        {
            if (!CuaLinkConfig.IsValidPort(port)) return false;
            if (string.IsNullOrWhiteSpace(localPorts)) return true;
            var trimmed = localPorts.Trim();
            if (trimmed == "*" || string.Equals(trimmed, "Any", StringComparison.OrdinalIgnoreCase))
                return true;

            var target = port.ToString(CultureInfo.InvariantCulture);
            foreach (var raw in trimmed.Split(PortSeparators, StringSplitOptions.RemoveEmptyEntries))
            {
                var token = raw.Trim();
                if (token == target) return true;
                var dash = token.IndexOf('-');
                if (dash > 0 &&
                    int.TryParse(token.Substring(0, dash), NumberStyles.Integer, CultureInfo.InvariantCulture, out int start) &&
                    int.TryParse(token.Substring(dash + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out int end) &&
                    CuaLinkConfig.IsValidPort(start) &&
                    CuaLinkConfig.IsValidPort(end) &&
                    start <= end &&
                    port >= start && port <= end)
                {
                    return true;
                }
            }
            return false;
        }

        private static void ReleaseComObjectSafely(object obj)
        {
            if (obj != null && Marshal.IsComObject(obj))
            {
                try { Marshal.FinalReleaseComObject(obj); } catch { }
            }
        }

        public static Task<bool> RegisterFirewallRuleAsync(int port, string programPath = null, bool allowPublic = false)
        {
            if (!CuaLinkConfig.IsValidPort(port))
                return Task.FromResult(false);

            try
            {
                string effectiveProgram = programPath ?? GetCurrentExecutablePath();
                string cmdArgs = BuildAddRuleCmdArguments(port, effectiveProgram, Environment.SystemDirectory, allowPublic);
                return RunElevatedCmdAsync(cmdArgs);
            }
            catch
            {
                return Task.FromResult(false);
            }
        }

        public static async Task<FirewallDeleteResult> DeleteFirewallRuleAsync(int port)
        {
            if (!CuaLinkConfig.IsValidPort(port))
                return FirewallDeleteResult.FailedOrCanceled;

            string portRuleName = GetFirewallRuleName(port);
            bool hasPortRule = false;
            bool hasLegacyRuleForPort = false;
            bool ok = await Task.Run(() => TryFindRulesToDelete(portRuleName, port, out hasPortRule, out hasLegacyRuleForPort)).ConfigureAwait(false);
            if (!ok)
                return FirewallDeleteResult.FailedOrCanceled;

            if (!hasPortRule && !hasLegacyRuleForPort)
                return FirewallDeleteResult.NotFound;

            string cmdArgs = BuildDeleteRuleCmdArguments(port, deletePortRule: hasPortRule, deleteLegacyRule: hasLegacyRuleForPort, Environment.SystemDirectory);
            bool deleted = await RunElevatedCmdAsync(cmdArgs).ConfigureAwait(false);
            return deleted ? FirewallDeleteResult.Deleted : FirewallDeleteResult.FailedOrCanceled;
        }

        internal static string BuildAddRuleCmdArguments(int port, string programPath, string systemDirectory, bool allowPublic = false)
        {
            if (string.IsNullOrWhiteSpace(programPath))
                throw new ArgumentException("Executable path is required for firewall rule registration.", nameof(programPath));
            if (HasUnsupportedShellChar(programPath))
                throw new ArgumentException("Program path contains unsupported shell characters.", nameof(programPath));
            ValidateSystemDirectory(systemDirectory);

            string portText = port.ToString(CultureInfo.InvariantCulture);
            string ruleName = GetFirewallRuleName(port);
            ValidateFirewallRuleName(ruleName);
            string netshExe = "\"" + Path.Combine(systemDirectory, "netsh.exe") + "\"";
            string programClause = " program=\"" + programPath + "\"";
            string profileValue = allowPublic ? "any" : "private,domain";

            // Use /s /c "..." so cmd.exe preserves inner quotes around netsh.exe and program="..."
            return "/s /c \"" +
                netshExe + " advfirewall firewall delete rule name=\"" + ruleName + "\" >nul 2>&1 & " +
                netshExe + " advfirewall firewall add rule name=\"" + ruleName +
                "\" dir=in action=allow protocol=TCP localport=" + portText +
                " profile=" + profileValue + " remoteip=localsubnet" + programClause + "\"";
        }

        private static void ValidateSystemDirectory(string systemDirectory)
        {
            if (string.IsNullOrWhiteSpace(systemDirectory) || !Path.IsPathRooted(systemDirectory) || HasUnsupportedShellChar(systemDirectory))
                throw new ArgumentException("Invalid system directory path.", nameof(systemDirectory));
        }

        internal static void ValidateFirewallRuleName(string ruleName)
        {
            if (string.IsNullOrWhiteSpace(ruleName) || HasUnsupportedShellChar(ruleName))
                throw new ArgumentException("Firewall rule name contains unsupported shell characters.", nameof(ruleName));
        }

        private static bool HasUnsupportedShellChar(string value)
        {
            if (value.EndsWith("\\", StringComparison.Ordinal))
                return true;
            if (value.IndexOfAny(InvalidShellChars) >= 0)
                return true;
            for (int i = 0; i < value.Length; i++)
            {
                if (value[i] < 0x20 || value[i] == 0x7F)
                    return true;
            }
            return false;
        }

        internal static string BuildDeleteRuleCmdArguments(int port, bool deletePortRule, bool deleteLegacyRule, string systemDirectory)
        {
            if (!deletePortRule && !deleteLegacyRule)
                throw new ArgumentException("At least one firewall rule target must be specified.");
            ValidateSystemDirectory(systemDirectory);

            string portText = port.ToString(CultureInfo.InvariantCulture);
            string ruleName = GetFirewallRuleName(port);
            if (deletePortRule)
                ValidateFirewallRuleName(ruleName);
            if (deleteLegacyRule)
                ValidateFirewallRuleName(LegacyFirewallRuleName);
            string netshExe = "\"" + Path.Combine(systemDirectory, "netsh.exe") + "\"";

            var parts = new System.Collections.Generic.List<string>(2);
            if (deletePortRule)
                parts.Add(netshExe + " advfirewall firewall delete rule name=\"" + ruleName + "\"");
            if (deleteLegacyRule)
                parts.Add(netshExe + " advfirewall firewall delete rule name=\"" + LegacyFirewallRuleName + "\" protocol=TCP localport=" + portText);

            return "/s /c \"" + string.Join(" && ", parts) + "\"";
        }

        private static Task<bool> RunElevatedCmdAsync(string cmdArgs)
        {
            return Task.Run(() =>
            {
                try
                {
                    string sysDir = Environment.SystemDirectory;
                    string cmdExe = Path.Combine(sysDir, "cmd.exe");
                    // Prepend /d /v:off to disable cmd.exe AutoRun and delayed !VAR! expansion under UAC elevation.
                    var psi = new ProcessStartInfo(cmdExe, "/d /v:off " + cmdArgs)
                    {
                        UseShellExecute = true,
                        Verb = "runas",
                        WorkingDirectory = sysDir,
                        WindowStyle = ProcessWindowStyle.Hidden
                    };
                    using (var p = Process.Start(psi))
                    {
                        if (p == null) return false;
                        if (!p.WaitForExit(15000)) return false;
                        return p.ExitCode == 0;
                    }
                }
                catch (Win32Exception)
                {
                    return false;
                }
                catch (InvalidOperationException)
                {
                    return false;
                }
            });
        }
    }
}

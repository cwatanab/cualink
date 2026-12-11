using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;

namespace CuaLink.Shared
{
    /// <summary>
    /// Minimal strict JSON parser/writer for merging CuaLink's entry into .agents/mcp_config.json
    /// without clobbering other MCP server definitions or unrelated settings.
    /// </summary>
    public static partial class McpConfigJson
    {
        public const string ServerKey = "cualink-client";

        public static bool TryUpdateFile(string mcpConfigPath, int mcpForwardPort, string token, out bool updated, out string error)
        {
            return TryUpdateFile(mcpConfigPath, mcpForwardPort, token, out updated, out error, null);
        }

        internal static bool TryUpdateFile(string mcpConfigPath, int mcpForwardPort, string token, out bool updated, out string error, Action<string> log)
        {
            updated = false;
            error = null;

            if (string.IsNullOrWhiteSpace(mcpConfigPath))
            {
                error = "MCP config path must not be empty.";
                return false;
            }

            string existing = null;
            try
            {
                using (var fs = new FileStream(mcpConfigPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (fs.Length > CuaLinkConfig.MaxConfigFileBytes)
                    {
                        error = "Existing MCP config exceeds maximum allowed size (" + CuaLinkConfig.MaxConfigFileBytes.ToString(CultureInfo.InvariantCulture) + " bytes): " + mcpConfigPath;
                        return false;
                    }
                    using (var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true))
                    {
                        existing = reader.ReadToEnd();
                    }
                }
            }
            catch (FileNotFoundException)
            {
                existing = null;
            }
            catch (DirectoryNotFoundException)
            {
                existing = null;
            }
            catch (Exception ex)
            {
                error = "Failed to read existing MCP config (" + mcpConfigPath + "): " + ex.Message;
                return false;
            }

            if (!TryMergeCuaLinkEntry(existing, mcpForwardPort, token, out string merged, out bool changed, out string mergeError))
            {
                error = "Invalid MCP config (" + mcpConfigPath + "): " + mergeError;
                return false;
            }

            Action<string> warn = log != null ? (Action<string>)(msg => log("[WARN] " + msg)) : null;

            if (!changed)
            {
                if (!CuaLinkUtil.RestrictOwnerOnlyAcl(mcpConfigPath, isDirectory: false, out string aclErr))
                    warn?.Invoke("Could not restrict ACL on MCP config (" + mcpConfigPath + "): " + aclErr);
                return true;
            }

            try
            {
                CuaLinkUtil.WriteAllTextAtomic(mcpConfigPath, merged, restrictOwnerOnly: true, onAclWarning: warn);
                updated = true;
                return true;
            }
            catch (Exception ex)
            {
                error = "Failed to write MCP config (" + mcpConfigPath + "): " + ex.Message;
                return false;
            }
        }

        public static bool TryMergeCuaLinkEntry(
            string existingJson,
            int mcpForwardPort,
            string token,
            out string mergedJson,
            out bool changed,
            out string error)
        {
            mergedJson = existingJson;
            changed = false;
            error = null;

            string expectedUrl = "http://127.0.0.1:" + mcpForwardPort.ToString(CultureInfo.InvariantCulture) + "/mcp";
            string expectedAuth = "Bearer " + (token ?? "");

            if (string.IsNullOrWhiteSpace(existingJson) || string.IsNullOrWhiteSpace(existingJson.TrimStart('\uFEFF')))
            {
                mergedJson = CuaLinkUtil.BuildMcpConfigJson(mcpForwardPort, token);
                changed = true;
                return true;
            }

            var parser = new JsonParser(existingJson);
            if (!parser.TryParseRoot(out JsonNode root, out string parseError))
            {
                error = parseError;
                return false;
            }

            if (!(root is JsonObject rootObj))
            {
                error = "Root JSON value must be an object.";
                return false;
            }

            if (!TryGetOrCreateObject(rootObj, "mcpServers", "mcpServers", ref changed, out JsonObject serversObj, out error) ||
                !TryGetOrCreateObject(serversObj, ServerKey, "mcpServers." + ServerKey, ref changed, out JsonObject entryObj, out error))
                return false;

            if (!entryObj.TryGetValue("url", out JsonNode urlNode) ||
                !(urlNode is JsonString urlStr) ||
                !string.Equals(urlStr.Value, expectedUrl, StringComparison.Ordinal))
            {
                entryObj.Set("url", new JsonString(expectedUrl));
                changed = true;
            }

            if (!TryGetOrCreateObject(entryObj, "headers", "mcpServers." + ServerKey + ".headers", ref changed, out JsonObject headersObj, out error))
                return false;

            if (!headersObj.TryGetValue("Authorization", out JsonNode authNode) ||
                !(authNode is JsonString authStr) ||
                !string.Equals(authStr.Value, expectedAuth, StringComparison.Ordinal))
            {
                headersObj.Set("Authorization", new JsonString(expectedAuth));
                changed = true;
            }

            if (!changed)
                return true;

            var sb = new StringBuilder();
            rootObj.WriteTo(sb, 0);
            sb.AppendLine();
            mergedJson = sb.ToString();
            return true;
        }

        private static bool TryGetOrCreateObject(
            JsonObject parent,
            string key,
            string displayPath,
            ref bool changed,
            out JsonObject child,
            out string error)
        {
            error = null;
            if (parent.TryGetValue(key, out JsonNode existing))
            {
                child = existing as JsonObject;
                if (child == null)
                {
                    error = "\"" + displayPath + "\" must be a JSON object.";
                    return false;
                }
                return true;
            }

            child = new JsonObject();
            parent.Set(key, child);
            changed = true;
            return true;
        }
    }
}

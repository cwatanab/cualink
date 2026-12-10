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
    public static class McpConfigJson
    {
        public const string ServerKey = "cualink-client";

        public static bool TryUpdateFile(string mcpConfigPath, int mcpForwardPort, string token, out bool updated, out string error)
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

            if (!changed)
                return true;

            try
            {
                CuaLinkUtil.WriteAllTextAtomic(mcpConfigPath, merged, p => CuaLinkUtil.RestrictOwnerOnlyAcl(p, isDirectory: false));
                CuaLinkUtil.RestrictOwnerOnlyAcl(mcpConfigPath, isDirectory: false);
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

        private abstract class JsonNode
        {
            public abstract void WriteTo(StringBuilder sb, int indent);

            protected static void AppendIndent(StringBuilder sb, int indent)
            {
                for (int i = 0; i < indent; i++)
                    sb.Append("  ");
            }
        }

        private sealed class JsonObject : JsonNode
        {
            private readonly List<KeyValuePair<string, JsonNode>> _entries = new List<KeyValuePair<string, JsonNode>>();
            private readonly Dictionary<string, int> _index = new Dictionary<string, int>(StringComparer.Ordinal);

            public bool TryGetValue(string key, out JsonNode value)
            {
                if (_index.TryGetValue(key, out int idx))
                {
                    value = _entries[idx].Value;
                    return true;
                }
                value = null;
                return false;
            }

            public void Set(string key, JsonNode value)
            {
                if (_index.TryGetValue(key, out int idx))
                {
                    _entries[idx] = new KeyValuePair<string, JsonNode>(key, value);
                    return;
                }
                _index[key] = _entries.Count;
                _entries.Add(new KeyValuePair<string, JsonNode>(key, value));
            }

            public override void WriteTo(StringBuilder sb, int indent)
            {
                if (_entries.Count == 0)
                {
                    sb.Append("{}");
                    return;
                }

                sb.AppendLine("{");
                for (int i = 0; i < _entries.Count; i++)
                {
                    AppendIndent(sb, indent + 1);
                    sb.Append('"').Append(CuaLinkConfig.EscapeJson(_entries[i].Key)).Append("\": ");
                    _entries[i].Value.WriteTo(sb, indent + 1);
                    if (i + 1 < _entries.Count)
                        sb.Append(',');
                    sb.AppendLine();
                }
                AppendIndent(sb, indent);
                sb.Append('}');
            }
        }

        private sealed class JsonArray : JsonNode
        {
            private readonly List<JsonNode> _items = new List<JsonNode>();

            public void Add(JsonNode node) => _items.Add(node);

            public override void WriteTo(StringBuilder sb, int indent)
            {
                if (_items.Count == 0)
                {
                    sb.Append("[]");
                    return;
                }

                sb.AppendLine("[");
                for (int i = 0; i < _items.Count; i++)
                {
                    AppendIndent(sb, indent + 1);
                    _items[i].WriteTo(sb, indent + 1);
                    if (i + 1 < _items.Count)
                        sb.Append(',');
                    sb.AppendLine();
                }
                AppendIndent(sb, indent);
                sb.Append(']');
            }
        }

        private sealed class JsonString : JsonNode
        {
            public string Value { get; }
            public JsonString(string value) { Value = value ?? ""; }
            public override void WriteTo(StringBuilder sb, int indent)
            {
                sb.Append('"').Append(CuaLinkConfig.EscapeJson(Value)).Append('"');
            }
        }

        private sealed class JsonRaw : JsonNode
        {
            public static readonly JsonRaw True = new JsonRaw("true");
            public static readonly JsonRaw False = new JsonRaw("false");
            public static readonly JsonRaw Null = new JsonRaw("null");

            public string Raw { get; }
            public JsonRaw(string raw) { Raw = raw; }
            public override void WriteTo(StringBuilder sb, int indent)
            {
                sb.Append(Raw);
            }
        }

        private sealed class JsonParser
        {
            private readonly string _text;
            private int _pos;

            public JsonParser(string text)
            {
                _text = text ?? "";
                _pos = 0;
                if (_text.Length > 0 && _text[0] == '\uFEFF')
                    _pos = 1;
            }

            public bool TryParseRoot(out JsonNode node, out string error)
            {
                node = null;
                error = null;

                SkipWs();
                if (!TryParseValue(out node, out error, 0))
                    return false;

                SkipWs();
                if (_pos != _text.Length)
                {
                    error = "Unexpected trailing characters at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                    node = null;
                    return false;
                }
                return true;
            }

            private bool TryParseValue(out JsonNode node, out string error, int depth)
            {
                node = null;
                error = null;
                if (depth > 64)
                {
                    error = "JSON nesting exceeds maximum depth.";
                    return false;
                }

                SkipWs();
                if (_pos >= _text.Length)
                {
                    error = "Unexpected end of JSON input.";
                    return false;
                }

                char c = _text[_pos];
                if (c == '{') return TryParseObject(out node, out error, depth + 1);
                if (c == '[') return TryParseArray(out node, out error, depth + 1);
                if (c == '"')
                {
                    if (!TryParseString(out string s, out error)) return false;
                    node = new JsonString(s);
                    return true;
                }
                if (c == 't' && MatchLiteral("true")) { node = JsonRaw.True; return true; }
                if (c == 'f' && MatchLiteral("false")) { node = JsonRaw.False; return true; }
                if (c == 'n' && MatchLiteral("null")) { node = JsonRaw.Null; return true; }
                if (c == '-' || (c >= '0' && c <= '9')) return TryParseNumber(out node, out error);

                error = "Unexpected character '" + c + "' at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                return false;
            }

            private bool TryParseObject(out JsonNode node, out string error, int depth)
            {
                node = null;
                error = null;
                _pos++; // '{'
                var obj = new JsonObject();

                SkipWs();
                if (_pos < _text.Length && _text[_pos] == '}')
                {
                    _pos++;
                    node = obj;
                    return true;
                }

                while (true)
                {
                    SkipWs();
                    if (_pos >= _text.Length || _text[_pos] != '"')
                    {
                        error = "Expected property name string at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                    if (!TryParseString(out string key, out error))
                        return false;

                    SkipWs();
                    if (_pos >= _text.Length || _text[_pos] != ':')
                    {
                        error = "Expected ':' after property name at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                    _pos++;

                    if (!TryParseValue(out JsonNode val, out error, depth))
                        return false;

                    obj.Set(key, val);

                    SkipWs();
                    if (_pos >= _text.Length)
                    {
                        error = "Unterminated JSON object.";
                        return false;
                    }
                    if (_text[_pos] == ',')
                    {
                        _pos++;
                        continue;
                    }
                    if (_text[_pos] == '}')
                    {
                        _pos++;
                        node = obj;
                        return true;
                    }
                    error = "Expected ',' or '}' in object at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                    return false;
                }
            }

            private bool TryParseArray(out JsonNode node, out string error, int depth)
            {
                node = null;
                error = null;
                _pos++; // '['
                var arr = new JsonArray();

                SkipWs();
                if (_pos < _text.Length && _text[_pos] == ']')
                {
                    _pos++;
                    node = arr;
                    return true;
                }

                while (true)
                {
                    if (!TryParseValue(out JsonNode item, out error, depth))
                        return false;
                    arr.Add(item);

                    SkipWs();
                    if (_pos >= _text.Length)
                    {
                        error = "Unterminated JSON array.";
                        return false;
                    }
                    if (_text[_pos] == ',')
                    {
                        _pos++;
                        continue;
                    }
                    if (_text[_pos] == ']')
                    {
                        _pos++;
                        node = arr;
                        return true;
                    }
                    error = "Expected ',' or ']' in array at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                    return false;
                }
            }

            private bool TryParseString(out string value, out string error)
            {
                value = null;
                error = null;
                _pos++; // '"'
                int start = _pos;

                while (_pos < _text.Length)
                {
                    char c = _text[_pos];
                    if (c == '"')
                    {
                        value = _text.Substring(start, _pos - start);
                        _pos++;
                        return true;
                    }
                    if (c < 0x20)
                    {
                        error = "Unescaped control character in string at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                    if (c == '\\')
                        break;
                    _pos++;
                }

                if (_pos >= _text.Length)
                {
                    error = "Unterminated JSON string.";
                    return false;
                }

                var sb = new StringBuilder(_pos - start + 16);
                if (_pos > start)
                    sb.Append(_text, start, _pos - start);

                while (_pos < _text.Length)
                {
                    char c = _text[_pos++];
                    if (c == '"')
                    {
                        value = sb.ToString();
                        return true;
                    }
                    if (c < 0x20)
                    {
                        error = "Unescaped control character in string at position " + (_pos - 1).ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                    if (c != '\\')
                    {
                        sb.Append(c);
                        continue;
                    }

                    if (_pos >= _text.Length)
                    {
                        error = "Unterminated escape sequence in string.";
                        return false;
                    }
                    char esc = _text[_pos++];
                    switch (esc)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (!CuaLinkUtil.TryParseHex4(_text, _pos, out int code))
                            {
                                error = "Invalid \\u escape sequence at position " + _pos.ToString(CultureInfo.InvariantCulture) + ".";
                                return false;
                            }
                            sb.Append((char)code);
                            _pos += 4;
                            break;
                        default:
                            error = "Invalid escape character '\\" + esc + "'.";
                            return false;
                    }
                }

                error = "Unterminated JSON string.";
                return false;
            }

            private bool TryParseNumber(out JsonNode node, out string error)
            {
                node = null;
                error = null;
                int start = _pos;

                if (_pos < _text.Length && _text[_pos] == '-') _pos++;
                if (_pos >= _text.Length || _text[_pos] < '0' || _text[_pos] > '9')
                {
                    error = "Invalid number at position " + start.ToString(CultureInfo.InvariantCulture) + ".";
                    return false;
                }
                if (_text[_pos] == '0')
                {
                    _pos++;
                }
                else
                {
                    while (_pos < _text.Length && _text[_pos] >= '0' && _text[_pos] <= '9') _pos++;
                }

                if (_pos < _text.Length && _text[_pos] == '.')
                {
                    _pos++;
                    if (_pos >= _text.Length || _text[_pos] < '0' || _text[_pos] > '9')
                    {
                        error = "Invalid fractional number at position " + start.ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                    while (_pos < _text.Length && _text[_pos] >= '0' && _text[_pos] <= '9') _pos++;
                }

                if (_pos < _text.Length && (_text[_pos] == 'e' || _text[_pos] == 'E'))
                {
                    _pos++;
                    if (_pos < _text.Length && (_text[_pos] == '+' || _text[_pos] == '-')) _pos++;
                    if (_pos >= _text.Length || _text[_pos] < '0' || _text[_pos] > '9')
                    {
                        error = "Invalid exponent in number at position " + start.ToString(CultureInfo.InvariantCulture) + ".";
                        return false;
                    }
                    while (_pos < _text.Length && _text[_pos] >= '0' && _text[_pos] <= '9') _pos++;
                }

                node = new JsonRaw(_text.Substring(start, _pos - start));
                return true;
            }

            private bool MatchLiteral(string literal)
            {
                if (_pos + literal.Length > _text.Length) return false;
                for (int i = 0; i < literal.Length; i++)
                {
                    if (_text[_pos + i] != literal[i]) return false;
                }
                _pos += literal.Length;
                return true;
            }

            private void SkipWs()
            {
                while (_pos < _text.Length)
                {
                    char c = _text[_pos];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                        _pos++;
                    else
                        break;
                }
            }
        }
    }
}

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace CuaLink.Shared
{
    internal sealed partial class McpStreamInspector
    {
        private struct RpcRequestSummary
        {
            public string Id;
            public string Method;
            public string ToolName;
            public string ArgsSummary;
        }

        private struct RpcResponseSummary
        {
            public string Id;
            public bool HasRpcError;
            public string ErrorCode;
            public bool IsToolError;
        }

        private static class MiniJsonInspector
        {
            private static readonly string[] SensitiveKeyFragments =
            {
                "token", "secret", "password", "passwd", "passphrase", "passcode", "authorization",
                "bearer", "jwt", "apikey", "api_key", "access_key", "private_key", "privatekey",
                "credential", "cookie", "totp"
            };

            private static readonly string[] SensitiveExactOrDelimitedTerms =
            {
                "pin", "otp"
            };

            public static RpcRequestSummary InspectRequest(string json)
            {
                var summary = new RpcRequestSummary();
                if (string.IsNullOrEmpty(json)) return summary;

                int i = json[0] == '\uFEFF' ? 1 : 0;
                SkipWs(json, ref i);
                if (i >= json.Length || json[i] != '{') return summary;
                i++;

                while (TryReadNextProperty(json, ref i, out string key))
                {
                    if (key == "id")
                    {
                        summary.Id = ReadScalarToken(json, ref i);
                    }
                    else if (key == "method")
                    {
                        summary.Method = ReadScalarToken(json, ref i);
                    }
                    else if (key == "params")
                    {
                        InspectParamsObject(json, ref i, ref summary);
                    }
                    else
                    {
                        SkipValue(json, ref i);
                    }
                }

                return summary;
            }

            public static RpcResponseSummary InspectResponse(string json)
            {
                var summary = new RpcResponseSummary();
                if (string.IsNullOrEmpty(json)) return summary;

                int i = json[0] == '\uFEFF' ? 1 : 0;
                SkipWs(json, ref i);
                if (i >= json.Length || json[i] != '{') return summary;
                i++;

                while (TryReadNextProperty(json, ref i, out string key))
                {
                    if (key == "id")
                    {
                        summary.Id = ReadScalarToken(json, ref i);
                    }
                    else if (key == "error")
                    {
                        InspectErrorObject(json, ref i, ref summary);
                    }
                    else if (key == "result")
                    {
                        InspectResultObject(json, ref i, ref summary);
                    }
                    else
                    {
                        SkipValue(json, ref i);
                    }
                }

                return summary;
            }

            private static void InspectParamsObject(string json, ref int i, ref RpcRequestSummary summary)
            {
                SkipWs(json, ref i);
                if (i >= json.Length || json[i] != '{')
                {
                    SkipValue(json, ref i);
                    return;
                }
                i++;

                while (TryReadNextProperty(json, ref i, out string key))
                {
                    if (key == "name")
                    {
                        summary.ToolName = ReadScalarToken(json, ref i);
                    }
                    else if (key == "arguments")
                    {
                        summary.ArgsSummary = SummarizeArgumentsObject(json, ref i);
                    }
                    else
                    {
                        SkipValue(json, ref i);
                    }
                }
            }

            private static string SummarizeArgumentsObject(string json, ref int i)
            {
                SkipWs(json, ref i);
                if (i >= json.Length || json[i] != '{')
                {
                    SkipValue(json, ref i);
                    return null;
                }
                i++;

                var parts = new List<string>(MaxArgSummaryFields + 1);
                int extraCount = 0;

                while (TryReadNextProperty(json, ref i, out string key))
                {
                    if (parts.Count >= MaxArgSummaryFields)
                    {
                        extraCount++;
                        SkipValue(json, ref i);
                        continue;
                    }

                    string safeKey = SanitizeInline(key, 32);
                    if (IsSensitiveKey(key))
                    {
                        SkipValue(json, ref i);
                        parts.Add(safeKey + "=[redacted]");
                        continue;
                    }

                    var valText = SummarizeSingleValue(key, json, ref i);
                    parts.Add(safeKey + "=" + valText);
                }

                if (extraCount > 0)
                    parts.Add("+" + extraCount.ToString(CultureInfo.InvariantCulture));

                return parts.Count > 0 ? string.Join(",", parts) : null;
            }

            private static readonly string[] SafeDisplayStringKeys =
            {
                "session",
                "delivery_mode",
                "tree_format",
                "action",
                "button",
                "direction",
                "mode",
                "format",
                "method",
                "control_type",
                "role"
            };

            private static bool IsSafeDisplayStringKey(string key)
            {
                if (string.IsNullOrEmpty(key)) return false;
                for (int k = 0; k < SafeDisplayStringKeys.Length; k++)
                {
                    if (string.Equals(key, SafeDisplayStringKeys[k], StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                return false;
            }

            private static string SummarizeSingleValue(string key, string json, ref int i)
            {
                SkipWs(json, ref i);
                if (i >= json.Length) return "?";

                char c = json[i];
                if (c == '"')
                {
                    if (!IsSafeDisplayStringKey(key))
                    {
                        int strLen = CountJsonStringLength(json, ref i);
                        return "<str:" + strLen.ToString(CultureInfo.InvariantCulture) + ">";
                    }
                    var s = ReadJsonString(json, ref i);
                    if (s.Length > 80 && s.IndexOf(' ') < 0)
                        return "<data:" + s.Length.ToString(CultureInfo.InvariantCulture) + "B>";
                    return SanitizeInline(s, MaxScalarDisplayChars);
                }
                if (c == '[')
                {
                    int count = CountArrayItemsAndSkip(json, ref i);
                    return "[" + count.ToString(CultureInfo.InvariantCulture) + "]";
                }
                if (c == '{')
                {
                    SkipValue(json, ref i);
                    return "{...}";
                }
                return SanitizeInline(ReadPrimitiveToken(json, ref i), MaxScalarDisplayChars);
            }

            private static void InspectErrorObject(string json, ref int i, ref RpcResponseSummary summary)
            {
                SkipWs(json, ref i);
                if (i >= json.Length || json[i] != '{')
                {
                    SkipValue(json, ref i);
                    return;
                }
                summary.HasRpcError = true;
                i++;

                while (TryReadNextProperty(json, ref i, out string key))
                {
                    if (key == "code")
                        summary.ErrorCode = ReadScalarToken(json, ref i);
                    else
                        SkipValue(json, ref i);
                }
            }

            private static void InspectResultObject(string json, ref int i, ref RpcResponseSummary summary)
            {
                SkipWs(json, ref i);
                if (i >= json.Length || json[i] != '{')
                {
                    SkipValue(json, ref i);
                    return;
                }
                i++;

                while (TryReadNextProperty(json, ref i, out string key))
                {
                    if (key == "isError")
                    {
                        var val = ReadPrimitiveToken(json, ref i);
                        if (string.Equals(val, "true", StringComparison.OrdinalIgnoreCase))
                            summary.IsToolError = true;
                    }
                    else
                    {
                        SkipValue(json, ref i);
                    }
                }
            }

            private static bool IsSensitiveKey(string key)
            {
                if (string.IsNullOrEmpty(key)) return false;
                for (int k = 0; k < SensitiveKeyFragments.Length; k++)
                {
                    if (key.IndexOf(SensitiveKeyFragments[k], StringComparison.OrdinalIgnoreCase) >= 0)
                        return true;
                }
                for (int k = 0; k < SensitiveExactOrDelimitedTerms.Length; k++)
                {
                    if (ContainsDelimitedWord(key, SensitiveExactOrDelimitedTerms[k]))
                        return true;
                }
                return false;
            }

            private static bool ContainsDelimitedWord(string key, string word)
            {
                int idx = 0;
                while (idx <= key.Length - word.Length)
                {
                    int found = key.IndexOf(word, idx, StringComparison.OrdinalIgnoreCase);
                    if (found < 0) return false;
                    bool leftOk = found == 0 || !char.IsLetterOrDigit(key[found - 1]);
                    int after = found + word.Length;
                    bool rightOk = after == key.Length || !char.IsLetterOrDigit(key[after]);
                    if (leftOk && rightOk) return true;
                    idx = found + 1;
                }
                return false;
            }

            private static bool TryReadNextProperty(string json, ref int i, out string key)
            {
                key = null;
                while (i < json.Length)
                {
                    SkipWs(json, ref i);
                    if (i >= json.Length) return false;
                    if (json[i] == '}') { i++; return false; }
                    if (json[i] == ',') { i++; continue; }
                    if (json[i] != '"') return false;

                    key = ReadJsonString(json, ref i);
                    SkipWs(json, ref i);
                    if (i >= json.Length || json[i] != ':') return false;
                    i++;
                    SkipWs(json, ref i);
                    return true;
                }
                return false;
            }

            private static string ReadScalarToken(string json, ref int i)
            {
                SkipWs(json, ref i);
                if (i >= json.Length) return null;
                if (json[i] == '"') return ReadJsonString(json, ref i);
                if (json[i] == '{' || json[i] == '[')
                {
                    SkipValue(json, ref i);
                    return null;
                }
                return ReadPrimitiveToken(json, ref i);
            }

            private static string ReadPrimitiveToken(string json, ref int i)
            {
                SkipWs(json, ref i);
                int start = i;
                while (i < json.Length)
                {
                    char c = json[i];
                    if (c == ',' || c == '}' || c == ']' || char.IsWhiteSpace(c)) break;
                    i++;
                }
                return i > start ? json.Substring(start, i - start) : null;
            }

            private static int CountJsonStringLength(string json, ref int i)
            {
                if (i >= json.Length || json[i] != '"') return 0;
                i++;
                int count = 0;
                while (i < json.Length)
                {
                    char c = json[i++];
                    if (c == '"') break;
                    if (c == '\\' && i < json.Length)
                    {
                        char esc = json[i++];
                        if (esc == 'u')
                        {
                            if (CuaLinkUtil.TryParseHex4(json, i, out _))
                            {
                                count++;
                                i += 4;
                            }
                        }
                        else
                        {
                            count++;
                        }
                    }
                    else
                    {
                        count++;
                    }
                }
                return count;
            }

            private static string ReadJsonString(string json, ref int i)
            {
                if (i >= json.Length || json[i] != '"') return "";
                i++;
                int start = i;
                while (i < json.Length)
                {
                    char c = json[i];
                    if (c == '"')
                    {
                        string plain = json.Substring(start, i - start);
                        i++;
                        return plain;
                    }
                    if (c == '\\')
                        break;
                    i++;
                }
                if (i >= json.Length)
                    return json.Substring(start);

                var sb = new StringBuilder(i - start + 16);
                if (i > start)
                    sb.Append(json, start, i - start);

                while (i < json.Length)
                {
                    char c = json[i++];
                    if (c == '"') break;
                    if (c == '\\' && i < json.Length)
                    {
                        char esc = json[i++];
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
                                if (CuaLinkUtil.TryParseHex4(json, i, out int code))
                                {
                                    sb.Append((char)code);
                                    i += 4;
                                }
                                break;
                            default:
                                sb.Append(esc);
                                break;
                        }
                    }
                    else
                    {
                        sb.Append(c);
                    }
                }
                return sb.ToString();
            }

            private static int CountArrayItemsAndSkip(string json, ref int i)
            {
                if (i >= json.Length || json[i] != '[') return 0;
                i++;
                int count = 0;
                while (i < json.Length)
                {
                    int prev = i;
                    SkipWs(json, ref i);
                    if (i >= json.Length) break;
                    if (json[i] == ']') { i++; break; }
                    if (json[i] == ',') { i++; continue; }
                    count++;
                    SkipValue(json, ref i);
                    if (i <= prev) break;
                }
                return count;
            }

            private static void SkipValue(string json, ref int i)
            {
                SkipWs(json, ref i);
                if (i >= json.Length) return;

                char c = json[i];
                if (c == '"')
                {
                    SkipString(json, ref i);
                    return;
                }

                if (c == '{' || c == '[')
                {
                    int depth = 0;
                    while (i < json.Length)
                    {
                        char ch = json[i];
                        if (ch == '"')
                        {
                            SkipString(json, ref i);
                            continue;
                        }
                        if (ch == '{' || ch == '[') depth++;
                        else if (ch == '}' || ch == ']')
                        {
                            depth--;
                            i++;
                            if (depth <= 0) return;
                            continue;
                        }
                        i++;
                    }
                    return;
                }

                SkipPrimitiveToken(json, ref i);
            }

            private static void SkipPrimitiveToken(string json, ref int i)
            {
                SkipWs(json, ref i);
                while (i < json.Length)
                {
                    char c = json[i];
                    if (c == ',' || c == '}' || c == ']' || char.IsWhiteSpace(c)) break;
                    i++;
                }
            }

            private static void SkipString(string json, ref int i)
            {
                if (i >= json.Length || json[i] != '"') return;
                i++;
                while (i < json.Length)
                {
                    char c = json[i++];
                    if (c == '\\')
                    {
                        if (i < json.Length) i++;
                    }
                    else if (c == '"')
                    {
                        return;
                    }
                }
            }

            private static void SkipWs(string json, ref int i)
            {
                while (i < json.Length && char.IsWhiteSpace(json[i])) i++;
            }
        }
    }
}

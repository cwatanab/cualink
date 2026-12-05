using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Threading;

namespace CuaLink.Shared
{
    internal sealed class DebugActivityTracker
    {
        private readonly Action<string> _debugLog;
        private long _lastActivityTicks;

        public bool IsEnabled => _debugLog != null;

        public DebugActivityTracker(Action<string> debugLog)
        {
            _debugLog = debugLog;
        }

        public McpStreamInspector CreateInspector(uint streamId)
        {
            return _debugLog != null
                ? new McpStreamInspector(streamId, _debugLog, GetIdleSinceLastActivityMs, MarkActivityCompleted)
                : null;
        }

        public long GetIdleSinceLastActivityMs()
        {
            long last = Interlocked.Read(ref _lastActivityTicks);
            if (last == 0) return -1;
            long delta = Stopwatch.GetTimestamp() - last;
            return (long)Math.Max(0, delta * 1000.0 / Stopwatch.Frequency);
        }

        public void MarkActivityCompleted()
        {
            Interlocked.Exchange(ref _lastActivityTicks, Stopwatch.GetTimestamp());
        }

        public void Emit(string message)
        {
            if (_debugLog == null) return;
            try { _debugLog(message); } catch { }
        }
    }

    /// <summary>
    /// Non-destructive per-stream HTTP/1.1 + MCP JSON-RPC inspector for debug logging.
    /// Never modifies relayed bytes and never throws into the tunnel relay path.
    /// </summary>
    internal sealed class McpStreamInspector
    {
        private const int MaxHeaderBytes = 8 * 1024;
        private const int MaxCapturedBodyBytes = 64 * 1024;
        private const int MaxLogLineChars = 420;
        private const int MaxArgSummaryFields = 4;
        private const int MaxScalarDisplayChars = 40;
        private const int MaxPendingRequests = 128;

        private struct PendingRequest
        {
            public long StartTicks;
            public bool IsHead;
        }

        private readonly uint _streamId;
        private readonly Action<string> _debugLog;
        private readonly Func<long> _getIdleSinceLastActivityMs;
        private readonly Action _markActivityCompleted;
        private readonly object _sync = new object();
        private readonly Queue<PendingRequest> _pendingRequests = new Queue<PendingRequest>();

        private readonly HttpMessageStreamParser _requestParser;
        private readonly HttpMessageStreamParser _responseParser;

        private long _txBytes;
        private long _rxBytes;
        private bool _closed;

        public long TxBytes
        {
            get { lock (_sync) { return _txBytes; } }
        }

        public long RxBytes
        {
            get { lock (_sync) { return _rxBytes; } }
        }

        public McpStreamInspector(
            uint streamId,
            Action<string> debugLog,
            Func<long> getIdleSinceLastActivityMs = null,
            Action markActivityCompleted = null)
        {
            _streamId = streamId;
            _debugLog = debugLog ?? (_ => { });
            _getIdleSinceLastActivityMs = getIdleSinceLastActivityMs;
            _markActivityCompleted = markActivityCompleted;
            _requestParser = new HttpMessageStreamParser(isRequest: true, OnHttpRequestParsed, null);
            _responseParser = new HttpMessageStreamParser(isRequest: false, OnHttpResponseParsed, IsNextPendingRequestHead);
        }

        private bool IsNextPendingRequestHead()
        {
            return _pendingRequests.Count > 0 && _pendingRequests.Peek().IsHead;
        }

        public void OnRequestBytes(byte[] buffer, int offset, int count)
        {
            if (buffer == null || count <= 0) return;
            try
            {
                List<string> pendingLogs = null;
                lock (_sync)
                {
                    if (_closed) return;
                    _txBytes += count;
                    _requestParser.Feed(buffer, offset, count, ref pendingLogs);
                }
                FlushLogs(pendingLogs);
            }
            catch
            {
                // Inspection must never affect tunnel relay.
            }
        }

        public void OnResponseBytes(byte[] buffer, int offset, int count)
        {
            if (buffer == null || count <= 0) return;
            try
            {
                List<string> pendingLogs = null;
                lock (_sync)
                {
                    if (_closed) return;
                    _rxBytes += count;
                    _responseParser.Feed(buffer, offset, count, ref pendingLogs);
                }
                FlushLogs(pendingLogs);
            }
            catch
            {
                // Inspection must never affect tunnel relay.
            }
        }

        public void OnClosed(string reason, long durationMs)
        {
            try
            {
                List<string> pendingLogs = null;
                string closeLine = null;
                lock (_sync)
                {
                    if (_closed) return;
                    _closed = true;
                    _responseParser.CompleteOnClose(ref pendingLogs);
                    _requestParser.ResetAndScrub();
                    _responseParser.ResetAndScrub();
                    _pendingRequests.Clear();
                    var safeReason = string.IsNullOrEmpty(reason) ? "closed" : SanitizeInline(reason, 64);
                    if (string.IsNullOrEmpty(safeReason)) safeReason = "closed";
                    closeLine = "[stream#" + _streamId.ToString(CultureInfo.InvariantCulture) +
                                "] CLOSE tx=" + _txBytes.ToString(CultureInfo.InvariantCulture) + "B" +
                                " rx=" + _rxBytes.ToString(CultureInfo.InvariantCulture) + "B" +
                                " duration=" + Math.Max(0, durationMs).ToString(CultureInfo.InvariantCulture) + "ms" +
                                " reason=" + safeReason;
                }
                FlushLogs(pendingLogs);
                if (closeLine != null)
                    Emit(closeLine);
            }
            catch
            {
                // Inspection must never affect tunnel relay.
            }
        }

        private void FlushLogs(List<string> logs)
        {
            if (logs == null) return;
            for (int i = 0; i < logs.Count; i++)
                Emit(logs[i]);
        }

        private void Emit(string line)
        {
            if (string.IsNullOrEmpty(line)) return;
            if (line.Length > MaxLogLineChars)
                line = line.Substring(0, MaxLogLineChars - 3) + "...";
            try { _debugLog(line); } catch { }
        }

        private void OnHttpRequestParsed(ParsedHttpMessage msg, ref List<string> logs)
        {
            long idleMs = -1;
            if (_getIdleSinceLastActivityMs != null)
            {
                try { idleMs = _getIdleSinceLastActivityMs(); } catch { idleMs = -1; }
            }

            if (!_responseParser.IsAbandoned)
            {
                if (_pendingRequests.Count >= MaxPendingRequests)
                    _pendingRequests.Dequeue();
                _pendingRequests.Enqueue(new PendingRequest
                {
                    StartTicks = Stopwatch.GetTimestamp(),
                    IsHead = string.Equals(msg.Method, "HEAD", StringComparison.OrdinalIgnoreCase)
                });
            }

            var sb = new StringBuilder();
            sb.Append("[stream#").Append(_streamId.ToString(CultureInfo.InvariantCulture)).Append("] MCP -> ");
            sb.Append(SanitizeInline(msg.Method, 16)).Append(' ').Append(SanitizePath(msg.Path));

            var jsonText = msg.GetBodyText();
            if (!string.IsNullOrWhiteSpace(jsonText))
            {
                var rpc = MiniJsonInspector.InspectRequest(jsonText);
                if (!string.IsNullOrEmpty(rpc.Id))
                    sb.Append(" id=").Append(SanitizeInline(rpc.Id, 40));
                if (!string.IsNullOrEmpty(rpc.Method))
                    sb.Append(" method=").Append(SanitizeInline(rpc.Method, 64));
                if (!string.IsNullOrEmpty(rpc.ToolName))
                    sb.Append(" tool=").Append(SanitizeInline(rpc.ToolName, 64));
                if (!string.IsNullOrEmpty(rpc.ArgsSummary))
                    sb.Append(" args={").Append(rpc.ArgsSummary).Append('}');
            }

            if (idleMs >= 0)
                sb.Append(" idle=").Append(idleMs.ToString(CultureInfo.InvariantCulture)).Append("ms");

            if (logs == null) logs = new List<string>();
            logs.Add(sb.ToString());
        }

        private static string SanitizePath(string path)
        {
            if (string.IsNullOrEmpty(path)) return "/";
            int q = path.IndexOf('?');
            string clean = q >= 0 ? path.Substring(0, q) + "?redacted" : path;
            return SanitizeInline(clean, 80);
        }

        private void OnHttpResponseParsed(ParsedHttpMessage msg, ref List<string> logs)
        {
            // Interim 1xx responses (e.g. 100 Continue) do not complete the pending request.
            if (msg.StatusCode >= 100 && msg.StatusCode < 200)
                return;

            long durationMs = -1;
            if (_pendingRequests.Count > 0)
            {
                var pending = _pendingRequests.Dequeue();
                long elapsedTicks = Stopwatch.GetTimestamp() - pending.StartTicks;
                durationMs = (long)Math.Max(0, elapsedTicks * 1000.0 / Stopwatch.Frequency);
            }

            if (_markActivityCompleted != null)
            {
                try { _markActivityCompleted(); } catch { }
            }

            var sb = new StringBuilder();
            sb.Append("[stream#").Append(_streamId.ToString(CultureInfo.InvariantCulture)).Append("] MCP <- ");
            sb.Append(msg.StatusCode.ToString(CultureInfo.InvariantCulture));

            var jsonText = msg.IsEventStream ? msg.LastSseJson : msg.GetBodyText();
            var rpc = MiniJsonInspector.InspectResponse(jsonText);

            if (!string.IsNullOrEmpty(rpc.Id))
                sb.Append(" id=").Append(SanitizeInline(rpc.Id, 40));

            if (rpc.HasRpcError)
            {
                sb.Append(" rpc_error(").Append(SanitizeInline(rpc.ErrorCode ?? "?", 24)).Append(')');
            }
            else if (rpc.IsToolError)
            {
                sb.Append(" tool_error");
            }
            else if (msg.StatusCode >= 200 && msg.StatusCode < 300)
            {
                bool bodyTruncated = msg.IsEventStream
                    ? msg.LastSseJsonTruncated
                    : msg.TotalBodyBytes > msg.BodyLength;
                sb.Append(bodyTruncated ? " truncated" : " ok");
            }
            else
            {
                sb.Append(" http_error");
            }

            if (durationMs >= 0)
                sb.Append(" duration=").Append(durationMs.ToString(CultureInfo.InvariantCulture)).Append("ms");

            sb.Append(" rx=").Append(msg.TotalBodyBytes.ToString(CultureInfo.InvariantCulture)).Append('B');

            if (logs == null) logs = new List<string>();
            logs.Add(sb.ToString());
        }

        internal static string SanitizeInline(string value, int maxLength)
        {
            if (string.IsNullOrEmpty(value) || maxLength <= 0) return "";
            var sb = new StringBuilder(Math.Min(value.Length, maxLength + 1));
            bool prevSpace = false;
            bool truncated = false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                char outChar;
                if (c == ' ' || c == '\r' || c == '\n' || c == '\t')
                {
                    if (prevSpace || sb.Length == 0) continue;
                    outChar = ' ';
                    prevSpace = true;
                }
                else if (c > 0x20 && c != 0x7F && (c < 0x80 || c > 0x9F))
                {
                    outChar = c;
                    prevSpace = false;
                }
                else
                {
                    continue;
                }

                if (sb.Length == maxLength)
                {
                    if (outChar == ' ') continue;
                    truncated = true;
                    break;
                }
                sb.Append(outChar);
            }

            while (sb.Length > 0 && sb[sb.Length - 1] == ' ')
                sb.Length--;

            if (truncated)
            {
                if (maxLength > 3)
                {
                    sb.Length = Math.Min(sb.Length, maxLength - 3);
                    sb.Append("...");
                }
                else
                {
                    sb.Length = Math.Min(sb.Length, maxLength);
                }
            }
            return sb.ToString();
        }

        private sealed class ParsedHttpMessage
        {
            public string Method;
            public string Path;
            public int StatusCode;
            public bool IsEventStream;
            public long TotalBodyBytes;
            public byte[] BodyBytes;
            public int BodyLength;
            public string LastSseJson;
            public bool LastSseJsonTruncated;

            public string GetBodyText()
            {
                if (BodyBytes == null || BodyLength <= 0) return "";
                return Encoding.UTF8.GetString(BodyBytes, 0, BodyLength);
            }
        }

        private delegate void HttpMessageCallback(ParsedHttpMessage msg, ref List<string> logs);

        private sealed class HttpMessageStreamParser
        {
            private enum ParseState
            {
                ReadHeaders,
                ReadFixedBody,
                ReadChunkSize,
                ReadChunkData,
                ReadChunkDataCrLf,
                ReadChunkTrailer,
                ReadUntilClose,
                SkipNonHttp
            }

            private static readonly string[] RequestPrefixes =
            {
                "POST ", "GET ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "
            };

            private readonly bool _isRequest;
            private readonly HttpMessageCallback _onMessage;
            private readonly Func<bool> _isHeadResponse;

            private ParseState _state = ParseState.ReadHeaders;
            private byte[] _headerBuf = new byte[512];
            private int _headerBufLen;
            private readonly byte[] _lineBuf = new byte[64];
            private int _lineBufLen;
            private byte[] _bodyBuf;
            private int _bodyBufLen;
            private bool _sseLineOverflow;

            private ParsedHttpMessage _current;
            private long _remainingFixedBytes;
            private long _remainingChunkBytes;
            private int _crlfSkipRemaining;
            private int _trailerBytesRead;
            private bool _trailerLineHasChars;

            public bool IsAbandoned => _state == ParseState.SkipNonHttp;

            public HttpMessageStreamParser(bool isRequest, HttpMessageCallback onMessage, Func<bool> isHeadResponse)
            {
                _isRequest = isRequest;
                _onMessage = onMessage;
                _isHeadResponse = isHeadResponse;
            }

            public void Feed(byte[] buffer, int offset, int count, ref List<string> logs)
            {
                if (_state == ParseState.SkipNonHttp) return;

                int i = offset;
                int end = offset + count;

                while (i < end && _state != ParseState.SkipNonHttp)
                {
                    switch (_state)
                    {
                        case ParseState.ReadHeaders:
                            i = ProcessHeaderByte(buffer, i, end, ref logs);
                            break;

                        case ParseState.ReadFixedBody:
                            i = ProcessFixedBody(buffer, i, end, ref logs);
                            break;

                        case ParseState.ReadChunkSize:
                            i = ProcessChunkSizeByte(buffer, i, end);
                            break;

                        case ParseState.ReadChunkData:
                            i = ProcessChunkData(buffer, i, end);
                            break;

                        case ParseState.ReadChunkDataCrLf:
                            i = ProcessChunkDataCrLf(buffer, i, end);
                            break;

                        case ParseState.ReadChunkTrailer:
                            i = ProcessChunkTrailer(buffer, i, end, ref logs);
                            break;

                        case ParseState.ReadUntilClose:
                            i = ProcessUntilClose(buffer, i, end);
                            break;
                    }
                }
            }

            public void CompleteOnClose(ref List<string> logs)
            {
                if (_state == ParseState.ReadUntilClose && _current != null)
                {
                    FinishCurrentMessage(ref logs);
                }
            }

            private int ProcessHeaderByte(byte[] buffer, int i, int end, ref List<string> logs)
            {
                while (i < end)
                {
                    if (_headerBufLen >= MaxHeaderBytes)
                    {
                        AbandonToNonHttp();
                        return end;
                    }
                    if (_headerBufLen == _headerBuf.Length)
                        Array.Resize(ref _headerBuf, Math.Min(MaxHeaderBytes, _headerBuf.Length * 2));
                    _headerBuf[_headerBufLen++] = buffer[i++];

                    if (_headerBufLen <= 8 && !CouldBeHttpStart(_headerBuf, _headerBufLen, _isRequest))
                    {
                        AbandonToNonHttp();
                        return end;
                    }

                    int n = _headerBufLen;
                    if (n >= 4 &&
                        _headerBuf[n - 4] == (byte)'\r' &&
                        _headerBuf[n - 3] == (byte)'\n' &&
                        _headerBuf[n - 2] == (byte)'\r' &&
                        _headerBuf[n - 1] == (byte)'\n')
                    {
                        ParseHeadersAndTransition(ref logs);
                        return i;
                    }
                }
                return i;
            }

            private static bool CouldBeHttpStart(byte[] buf, int count, bool isRequest)
            {
                if (!isRequest)
                {
                    const string prefix = "HTTP/";
                    int checkLen = Math.Min(count, prefix.Length);
                    for (int k = 0; k < checkLen; k++)
                    {
                        if (buf[k] != (byte)prefix[k]) return false;
                    }
                    return true;
                }

                for (int p = 0; p < RequestPrefixes.Length; p++)
                {
                    var pref = RequestPrefixes[p];
                    int checkLen = Math.Min(count, pref.Length);
                    bool match = true;
                    for (int k = 0; k < checkLen; k++)
                    {
                        if (buf[k] != (byte)pref[k])
                        {
                            match = false;
                            break;
                        }
                    }
                    if (match) return true;
                }
                return false;
            }

            private void ParseHeadersAndTransition(ref List<string> logs)
            {
                int rawLen = _headerBufLen;
                int contentEnd = rawLen - 4;
                _headerBufLen = 0;

                try
                {
                    if (contentEnd <= 0)
                    {
                        AbandonToNonHttp();
                        return;
                    }

                    int lineStart = 0;
                    int firstLineEnd = FindCrLf(_headerBuf, lineStart, contentEnd);
                    int line0End = firstLineEnd >= 0 ? firstLineEnd : contentEnd;
                    string startLine = Encoding.ASCII.GetString(_headerBuf, 0, line0End);

                    var msg = new ParsedHttpMessage();
                    if (_isRequest)
                    {
                        var parts = startLine.Split(' ');
                        if (parts.Length < 3 || !parts[2].StartsWith("HTTP/", StringComparison.Ordinal))
                        {
                            AbandonToNonHttp();
                            return;
                        }
                        msg.Method = parts[0];
                        msg.Path = parts[1];
                    }
                    else
                    {
                        var parts = startLine.Split(' ');
                        if (parts.Length < 2 ||
                            !parts[0].StartsWith("HTTP/", StringComparison.Ordinal) ||
                            !int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int status))
                        {
                            AbandonToNonHttp();
                            return;
                        }
                        msg.StatusCode = status;
                    }

                    long contentLength = -1;
                    bool isChunked = false;

                    // Scan remaining header lines directly in byte[] so sensitive headers
                    // (Authorization, Cookie) are never allocated as managed strings on the GC heap.
                    lineStart = firstLineEnd >= 0 ? firstLineEnd + 2 : contentEnd;
                    while (lineStart < contentEnd)
                    {
                        int nextCrLf = FindCrLf(_headerBuf, lineStart, contentEnd);
                        int lineEnd = nextCrLf >= 0 ? nextCrLf : contentEnd;

                        int colon = Array.IndexOf(_headerBuf, (byte)':', lineStart, lineEnd - lineStart);
                        if (colon > lineStart)
                        {
                            int nameStart = lineStart;
                            int nameEnd = colon;
                            TrimAsciiWhitespace(_headerBuf, ref nameStart, ref nameEnd);
                            int nameLen = nameEnd - nameStart;

                            if (EqualsAsciiIgnoreCase(_headerBuf, nameStart, nameLen, "Content-Length"))
                            {
                                string val = DecodeTrimmedAscii(_headerBuf, colon + 1, lineEnd);
                                if (!long.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out long cl) || cl < 0)
                                {
                                    AbandonToNonHttp();
                                    return;
                                }
                                contentLength = cl;
                            }
                            else if (EqualsAsciiIgnoreCase(_headerBuf, nameStart, nameLen, "Transfer-Encoding"))
                            {
                                string val = DecodeTrimmedAscii(_headerBuf, colon + 1, lineEnd);
                                if (val.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0)
                                    isChunked = true;
                            }
                            else if (EqualsAsciiIgnoreCase(_headerBuf, nameStart, nameLen, "Content-Type"))
                            {
                                string val = DecodeTrimmedAscii(_headerBuf, colon + 1, lineEnd);
                                if (val.IndexOf("text/event-stream", StringComparison.OrdinalIgnoreCase) >= 0)
                                    msg.IsEventStream = true;
                            }
                        }

                        lineStart = nextCrLf >= 0 ? nextCrLf + 2 : contentEnd;
                    }

                    _current = msg;
                    _bodyBufLen = 0;
                    _sseLineOverflow = false;

                    bool isInterim = !_isRequest && msg.StatusCode >= 100 && msg.StatusCode < 200;
                    bool isNoBodyResponse = !_isRequest &&
                        (isInterim || msg.StatusCode == 204 || msg.StatusCode == 304 ||
                         (_isHeadResponse != null && _isHeadResponse()));

                    if (isNoBodyResponse)
                    {
                        FinishCurrentMessage(ref logs);
                    }
                    else if (isChunked)
                    {
                        _lineBufLen = 0;
                        _state = ParseState.ReadChunkSize;
                    }
                    else if (contentLength == 0)
                    {
                        FinishCurrentMessage(ref logs);
                    }
                    else if (contentLength > 0)
                    {
                        _remainingFixedBytes = contentLength;
                        _state = ParseState.ReadFixedBody;
                    }
                    else if (_isRequest)
                    {
                        FinishCurrentMessage(ref logs);
                    }
                    else
                    {
                        _state = ParseState.ReadUntilClose;
                    }
                }
                finally
                {
                    if (rawLen > 0)
                        Array.Clear(_headerBuf, 0, rawLen);
                }
            }

            private static int FindCrLf(byte[] buf, int start, int end)
            {
                int limit = end - 1;
                for (int k = start; k < limit; k++)
                {
                    if (buf[k] == (byte)'\r' && buf[k + 1] == (byte)'\n')
                        return k;
                }
                return -1;
            }

            private static void TrimAsciiWhitespace(byte[] buf, ref int start, ref int end)
            {
                while (start < end && (buf[start] == (byte)' ' || buf[start] == (byte)'\t')) start++;
                while (end > start && (buf[end - 1] == (byte)' ' || buf[end - 1] == (byte)'\t')) end--;
            }

            private static string DecodeTrimmedAscii(byte[] buf, int start, int end)
            {
                TrimAsciiWhitespace(buf, ref start, ref end);
                return end > start ? Encoding.ASCII.GetString(buf, start, end - start) : "";
            }

            private static bool EqualsAsciiIgnoreCase(byte[] buf, int offset, int length, string asciiLiteral)
            {
                if (length != asciiLiteral.Length) return false;
                for (int k = 0; k < length; k++)
                {
                    byte b = buf[offset + k];
                    char expected = asciiLiteral[k];
                    if (b == (byte)expected) continue;
                    if ((b | 0x20) == (expected | 0x20) &&
                        ((expected >= 'A' && expected <= 'Z') || (expected >= 'a' && expected <= 'z')))
                        continue;
                    return false;
                }
                return true;
            }

            private int ProcessFixedBody(byte[] buffer, int i, int end, ref List<string> logs)
            {
                int avail = end - i;
                int take = (int)Math.Min(_remainingFixedBytes, avail);
                AppendBodyBytes(buffer, i, take);
                _remainingFixedBytes -= take;
                i += take;

                if (_remainingFixedBytes <= 0)
                    FinishCurrentMessage(ref logs);
                return i;
            }

            private int ProcessChunkSizeByte(byte[] buffer, int i, int end)
            {
                while (i < end)
                {
                    if (_lineBufLen >= _lineBuf.Length)
                    {
                        AbandonToNonHttp();
                        return end;
                    }
                    _lineBuf[_lineBufLen++] = buffer[i++];

                    int n = _lineBufLen;
                    if (n >= 2 && _lineBuf[n - 2] == (byte)'\r' && _lineBuf[n - 1] == (byte)'\n')
                    {
                        var sizeText = Encoding.ASCII.GetString(_lineBuf, 0, n - 2).Trim();
                        _lineBufLen = 0;
                        int semi = sizeText.IndexOf(';');
                        if (semi >= 0) sizeText = sizeText.Substring(0, semi).Trim();

                        if (!long.TryParse(sizeText, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long chunkSize) || chunkSize < 0)
                        {
                            AbandonToNonHttp();
                            return end;
                        }

                        if (chunkSize == 0)
                        {
                            _trailerLineHasChars = false;
                            _trailerBytesRead = 0;
                            _state = ParseState.ReadChunkTrailer;
                        }
                        else
                        {
                            _remainingChunkBytes = chunkSize;
                            _state = ParseState.ReadChunkData;
                        }
                        return i;
                    }
                }
                return i;
            }

            private int ProcessChunkData(byte[] buffer, int i, int end)
            {
                int avail = end - i;
                int take = (int)Math.Min(_remainingChunkBytes, avail);
                AppendBodyBytes(buffer, i, take);
                _remainingChunkBytes -= take;
                i += take;

                if (_remainingChunkBytes <= 0)
                {
                    _crlfSkipRemaining = 2;
                    _state = ParseState.ReadChunkDataCrLf;
                }
                return i;
            }

            private int ProcessChunkDataCrLf(byte[] buffer, int i, int end)
            {
                while (i < end && _crlfSkipRemaining > 0)
                {
                    byte expected = _crlfSkipRemaining == 2 ? (byte)'\r' : (byte)'\n';
                    if (buffer[i++] != expected)
                    {
                        AbandonToNonHttp();
                        return end;
                    }
                    _crlfSkipRemaining--;
                }
                if (_crlfSkipRemaining <= 0)
                {
                    _lineBufLen = 0;
                    _state = ParseState.ReadChunkSize;
                }
                return i;
            }

            private int ProcessChunkTrailer(byte[] buffer, int i, int end, ref List<string> logs)
            {
                while (i < end)
                {
                    if (++_trailerBytesRead > MaxHeaderBytes)
                    {
                        AbandonToNonHttp();
                        return end;
                    }
                    byte b = buffer[i++];
                    if (b == (byte)'\n')
                    {
                        if (!_trailerLineHasChars)
                        {
                            FinishCurrentMessage(ref logs);
                            return i;
                        }
                        _trailerLineHasChars = false;
                    }
                    else if (b != (byte)'\r')
                    {
                        _trailerLineHasChars = true;
                    }
                }
                return i;
            }

            private int ProcessUntilClose(byte[] buffer, int i, int end)
            {
                int count = end - i;
                AppendBodyBytes(buffer, i, count);
                return end;
            }

            private void AppendBodyBytes(byte[] buffer, int offset, int count)
            {
                if (_current == null || count <= 0) return;
                _current.TotalBodyBytes += count;

                if (_current.IsEventStream)
                {
                    FeedSseLineTracker(buffer, offset, count);
                    return;
                }

                int remainingCap = MaxCapturedBodyBytes - _bodyBufLen;
                if (remainingCap <= 0) return;

                int toCopy = Math.Min(count, remainingCap);
                EnsureBodyCapacity(_bodyBufLen + toCopy);
                Buffer.BlockCopy(buffer, offset, _bodyBuf, _bodyBufLen, toCopy);
                _bodyBufLen += toCopy;
            }

            private void FeedSseLineTracker(byte[] buffer, int offset, int count)
            {
                int i = offset;
                int end = offset + count;
                while (i < end)
                {
                    int nl = Array.IndexOf(buffer, (byte)'\n', i, end - i);
                    int segEnd = nl >= 0 ? nl : end;
                    int segLen = segEnd - i;

                    if (segLen > 0 && !_sseLineOverflow)
                    {
                        int remaining = MaxCapturedBodyBytes - _bodyBufLen;
                        if (segLen > remaining)
                        {
                            if (remaining > 0)
                            {
                                EnsureBodyCapacity(_bodyBufLen + remaining);
                                Buffer.BlockCopy(buffer, i, _bodyBuf, _bodyBufLen, remaining);
                                _bodyBufLen += remaining;
                            }
                            _sseLineOverflow = true;
                        }
                        else
                        {
                            EnsureBodyCapacity(_bodyBufLen + segLen);
                            Buffer.BlockCopy(buffer, i, _bodyBuf, _bodyBufLen, segLen);
                            _bodyBufLen += segLen;
                        }
                    }

                    if (nl >= 0)
                    {
                        CommitSseLineIfJson();
                        _bodyBufLen = 0;
                        _sseLineOverflow = false;
                        i = nl + 1;
                    }
                    else
                    {
                        break;
                    }
                }
            }

            private void CommitSseLineIfJson()
            {
                if (_current == null || _bodyBuf == null || _bodyBufLen <= 0) return;
                var line = Encoding.UTF8.GetString(_bodyBuf, 0, _bodyBufLen).Trim();
                if (line.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                {
                    var payload = line.Substring(5).Trim();
                    if (payload.Length > 0 && payload[0] == '{')
                    {
                        _current.LastSseJson = payload;
                        _current.LastSseJsonTruncated = _sseLineOverflow;
                    }
                }
            }

            private void EnsureBodyCapacity(int required)
            {
                int capped = Math.Min(MaxCapturedBodyBytes, required);
                if (_bodyBuf == null)
                {
                    _bodyBuf = new byte[Math.Min(MaxCapturedBodyBytes, Math.Max(1024, capped))];
                }
                else if (_bodyBuf.Length < capped)
                {
                    int newLen = Math.Min(MaxCapturedBodyBytes, Math.Max(_bodyBuf.Length * 2, capped));
                    Array.Resize(ref _bodyBuf, newLen);
                }
            }

            private void FinishCurrentMessage(ref List<string> logs)
            {
                var finished = _current;
                if (finished != null && finished.IsEventStream && _bodyBufLen > 0)
                    CommitSseLineIfJson();
                _current = null;
                try
                {
                    if (finished != null)
                    {
                        finished.BodyBytes = _bodyBuf;
                        finished.BodyLength = _bodyBufLen;
                        _onMessage(finished, ref logs);
                    }
                }
                finally
                {
                    if (_bodyBuf != null)
                    {
                        if (_bodyBufLen > 0)
                            Array.Clear(_bodyBuf, 0, _bodyBufLen);
                        if (_bodyBuf.Length > 8192)
                            _bodyBuf = null;
                    }
                    _bodyBufLen = 0;
                    _sseLineOverflow = false;
                    _headerBufLen = 0;
                    _lineBufLen = 0;
                    _state = ParseState.ReadHeaders;
                }
            }

            public void ResetAndScrub()
            {
                if (_headerBufLen > 0)
                    Array.Clear(_headerBuf, 0, _headerBufLen);
                _headerBufLen = 0;
                if (_lineBufLen > 0)
                    Array.Clear(_lineBuf, 0, _lineBufLen);
                _lineBufLen = 0;
                if (_bodyBuf != null)
                {
                    if (_bodyBufLen > 0)
                        Array.Clear(_bodyBuf, 0, _bodyBufLen);
                    _bodyBuf = null;
                }
                _bodyBufLen = 0;
                _current = null;
            }

            private void AbandonToNonHttp()
            {
                _state = ParseState.SkipNonHttp;
                ResetAndScrub();
            }
        }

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
                "token", "secret", "password", "passwd", "passphrase", "authorization",
                "bearer", "jwt", "apikey", "api_key", "access_key", "private_key", "privatekey",
                "credential", "cookie"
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

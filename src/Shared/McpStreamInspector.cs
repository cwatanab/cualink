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
    internal sealed partial class McpStreamInspector
    {
        private const int MaxHeaderBytes = 8 * 1024;
        private const int MaxCapturedBodyBytes = 64 * 1024;
        private const int MaxLogLineChars = 420;
        private const int MaxArgSummaryFields = 4;
        private const int MaxScalarDisplayChars = 40;
        private const int MaxPendingRequests = 128;
        internal const int MaxLogsPerFeed = 16;
        internal const int MaxLogsPerSecond = 64;
        internal const int MaxMessagesPerFeed = 64;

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
        private long _rateWindowStartTicks;
        private int _rateWindowCount;
        private int _suppressedLogs;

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
                    AppendSuppressedNoticeIfNeeded(ref pendingLogs, force: false);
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
                    AppendSuppressedNoticeIfNeeded(ref pendingLogs, force: false);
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
                    AppendSuppressedNoticeIfNeeded(ref pendingLogs, force: true);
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

        private void AppendRateLimitedLog(ref List<string> logs, string line)
        {
            if (logs != null && logs.Count >= MaxLogsPerFeed)
            {
                _suppressedLogs++;
                return;
            }

            long now = Stopwatch.GetTimestamp();
            if (_rateWindowStartTicks == 0 || (now - _rateWindowStartTicks) >= Stopwatch.Frequency)
            {
                if (_suppressedLogs > 0)
                {
                    if (logs == null) logs = new List<string>();
                    logs.Add(BuildSuppressedLine(_suppressedLogs));
                    _suppressedLogs = 0;
                }
                _rateWindowStartTicks = now;
                _rateWindowCount = 0;
            }

            if (_rateWindowCount >= MaxLogsPerSecond)
            {
                _suppressedLogs++;
                return;
            }

            _rateWindowCount++;
            if (logs == null) logs = new List<string>();
            logs.Add(line);
        }

        private void AppendSuppressedNoticeIfNeeded(ref List<string> logs, bool force)
        {
            if (_suppressedLogs <= 0) return;
            if (!force && logs != null && logs.Count > 0)
            {
                // Emit summary once per throttled feed burst so operators see suppression immediately.
                logs.Add(BuildSuppressedLine(_suppressedLogs));
                _suppressedLogs = 0;
                return;
            }
            if (force)
            {
                if (logs == null) logs = new List<string>();
                logs.Add(BuildSuppressedLine(_suppressedLogs));
                _suppressedLogs = 0;
            }
        }

        private string BuildSuppressedLine(int count)
        {
            return "[stream#" + _streamId.ToString(CultureInfo.InvariantCulture) +
                   "] suppressed " + count.ToString(CultureInfo.InvariantCulture) + " debug log line" + (count == 1 ? "" : "s");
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

            AppendRateLimitedLog(ref logs, sb.ToString());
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

            AppendRateLimitedLog(ref logs, sb.ToString());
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
    }
}

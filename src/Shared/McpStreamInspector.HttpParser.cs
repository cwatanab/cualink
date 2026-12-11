using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace CuaLink.Shared
{
    internal sealed partial class McpStreamInspector
    {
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
                int messagesInFeed = 0;

                while (i < end && _state != ParseState.SkipNonHttp)
                {
                    var prevState = _state;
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

                    if (_state == ParseState.ReadHeaders && _headerBufLen == 0 && prevState != ParseState.SkipNonHttp && _current == null)
                    {
                        messagesInFeed++;
                        if (messagesInFeed >= MaxMessagesPerFeed)
                        {
                            AbandonToNonHttp();
                            break;
                        }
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
    }
}

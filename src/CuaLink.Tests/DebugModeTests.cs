using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CuaLink.Shared;

namespace CuaLink.Tests
{
    internal static class DebugModeTests
    {
        public static IEnumerable<TestCase> GetTests()
        {
            yield return TestCase.Sync("McpInspector_KeepAliveAndFragmentedChunks_LogsRequestsResponsesAndTiming", McpInspector_KeepAliveAndFragmentedChunks_LogsRequestsResponsesAndTiming);
            yield return TestCase.Sync("McpInspector_ChunkedAndSseResponse_ExtractsStatusErrorAndToolError", McpInspector_ChunkedAndSseResponse_ExtractsStatusErrorAndToolError);
            yield return TestCase.Sync("McpInspector_RedactsSecretsAndTruncatesLargeBase64", McpInspector_RedactsSecretsAndTruncatesLargeBase64);
            yield return TestCase.Sync("McpInspector_NonHttpBinaryTraffic_SkipsSilently", McpInspector_NonHttpBinaryTraffic_SkipsSilently);
            yield return TestCase.Sync("McpInspector_Interim100AndHeadResponse_PreservesKeepAliveFramingAndDuration", McpInspector_Interim100AndHeadResponse_PreservesKeepAliveFramingAndDuration);
            yield return TestCase.Sync("McpInspector_SseOver64KB_RetainsFinalDataEvent", McpInspector_SseOver64KB_RetainsFinalDataEvent);
            yield return TestCase.Sync("McpInspector_SanitizesControlCharsQueryStringsAndPostCloseBytes", McpInspector_SanitizesControlCharsQueryStringsAndPostCloseBytes);
            yield return TestCase.Async("DebugMode_EndToEnd_LogsTunnelAndMcpSummary_WithoutLeakingToken", DebugMode_EndToEnd_LogsTunnelAndMcpSummary_WithoutLeakingToken);
            yield return TestCase.Async("DebugMode_Disabled_EmitsNoDebugLogs", DebugMode_Disabled_EmitsNoDebugLogs);
            yield return TestCase.Async("DebugMode_RejectedAndLocalConnectFail_LogsReason", DebugMode_RejectedAndLocalConnectFail_LogsReason);
            yield return TestCase.Async("DebugMode_Keepalive_LogsPingPongRtt", DebugMode_Keepalive_LogsPingPongRtt);
            yield return TestCase.Async("DebugMode_RemoteClose_LogsRemoteCloseNotRelayError", DebugMode_RemoteClose_LogsRemoteCloseNotRelayError);
            yield return TestCase.Sync("McpInspector_MalformedJsonDoesNotHang_AndLargeBodyLogsTruncated", McpInspector_MalformedJsonDoesNotHang_AndLargeBodyLogsTruncated);
            yield return TestCase.Sync("McpInspector_FiltersC1ControlsAndArgKeyInjection", McpInspector_FiltersC1ControlsAndArgKeyInjection);
            yield return TestCase.Sync("McpInspector_InvalidHeadersChunkCrLfAndSanitizeEdgeCases", McpInspector_InvalidHeadersChunkCrLfAndSanitizeEdgeCases);
            yield return TestCase.Sync("Security_McpInspector_RateLimitsPipelinedFlood", Security_McpInspector_RateLimitsPipelinedFlood);
            yield return TestCase.Async("Security_CliLogger_Debug_HandlesBrokenStdoutAndQueueOverflow", Security_CliLogger_Debug_HandlesBrokenStdoutAndQueueOverflow);
            yield return TestCase.Sync("Security_McpInspector_RedactsPinOtpPasscode_WithoutFalsePositives", Security_McpInspector_RedactsPinOtpPasscode_WithoutFalsePositives);
        }

        private static void FeedInChunks(Action<byte[], int, int> feed, byte[] data, int chunkSize)
        {
            for (int offset = 0; offset < data.Length; offset += chunkSize)
            {
                int count = Math.Min(chunkSize, data.Length - offset);
                feed(data, offset, count);
            }
        }

        private static string BuildHttpRequest(string body, string authHeader = null)
        {
            var bodyBytes = Encoding.UTF8.GetBytes(body);
            var sb = new StringBuilder();
            sb.Append("POST /mcp HTTP/1.1\r\n");
            sb.Append("Host: 127.0.0.1:18080\r\n");
            sb.Append("Content-Type: application/json\r\n");
            if (!string.IsNullOrEmpty(authHeader))
                sb.Append("Authorization: ").Append(authHeader).Append("\r\n");
            sb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
            sb.Append("\r\n");
            sb.Append(body);
            return sb.ToString();
        }

        private static string BuildHttpResponse(int statusCode, string reason, string contentType, string body)
        {
            var bodyBytes = Encoding.UTF8.GetBytes(body);
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(statusCode).Append(' ').Append(reason).Append("\r\n");
            sb.Append("Content-Type: ").Append(contentType).Append("\r\n");
            sb.Append("Content-Length: ").Append(bodyBytes.Length).Append("\r\n");
            sb.Append("\r\n");
            sb.Append(body);
            return sb.ToString();
        }

        private static void McpInspector_KeepAliveAndFragmentedChunks_LogsRequestsResponsesAndTiming()
        {
            var logs = new List<string>();
            long simulatedIdle = -1;
            int markCount = 0;

            var inspector = new McpStreamInspector(
                7,
                msg => logs.Add(msg),
                () => simulatedIdle,
                () =>
                {
                    markCount++;
                    simulatedIdle = 345;
                });

            var req1 = Encoding.UTF8.GetBytes(BuildHttpRequest(
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}"));
            var resp1 = Encoding.UTF8.GetBytes(BuildHttpResponse(
                200, "OK", "application/json",
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\"}}"));

            var req2 = Encoding.UTF8.GetBytes(BuildHttpRequest(
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"run_steps\",\"arguments\":{\"pid\":13300,\"steps\":[{\"tool\":\"click\"},{\"tool\":\"click\"},{\"tool\":\"click\"}]}}}"));
            var resp2 = Encoding.UTF8.GetBytes(BuildHttpResponse(
                200, "OK", "application/json",
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}"));

            FeedInChunks(inspector.OnRequestBytes, req1, 5);
            FeedInChunks(inspector.OnResponseBytes, resp1, 7);
            FeedInChunks(inspector.OnRequestBytes, req2, 3);
            FeedInChunks(inspector.OnResponseBytes, resp2, 6);
            inspector.OnClosed("local_eof", 88);

            TestUtil.Assert(inspector.TxBytes == req1.Length + req2.Length, "TxBytes exact");
            TestUtil.Assert(inspector.RxBytes == resp1.Length + resp2.Length, "RxBytes exact");
            TestUtil.Assert(markCount == 2, "Activity completion marked twice");

            TestUtil.Assert(logs.Any(l => l.Contains("[stream#7] MCP -> POST /mcp") && l.Contains("id=1") && l.Contains("method=initialize")), "Req1 logged: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("[stream#7] MCP <- 200") && l.Contains("id=1") && l.Contains("ok") && l.Contains("duration=")), "Resp1 logged: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("[stream#7] MCP -> POST /mcp") && l.Contains("id=2") && l.Contains("method=tools/call") && l.Contains("tool=run_steps") && l.Contains("pid=13300") && l.Contains("steps=[3]") && l.Contains("idle=345ms")), "Req2 logged with args and idle: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("[stream#7] MCP <- 200") && l.Contains("id=2") && l.Contains("ok") && l.Contains("duration=")), "Resp2 logged: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("[stream#7] CLOSE") && l.Contains("tx=" + inspector.TxBytes + "B") && l.Contains("rx=" + inspector.RxBytes + "B") && l.Contains("duration=88ms") && l.Contains("reason=local_eof")), "Close logged: " + string.Join(" | ", logs));
        }

        private static void McpInspector_ChunkedAndSseResponse_ExtractsStatusErrorAndToolError()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(9, msg => logs.Add(msg));

            // 1) Transfer-Encoding: chunked with JSON-RPC error
            var req1 = Encoding.UTF8.GetBytes(BuildHttpRequest(
                "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"click\",\"arguments\":{\"element_token\":\"s1:1\"}}}"));
            var errJson = "{\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-32602,\"message\":\"invalid params\"}}";
            var errChunk1 = errJson.Substring(0, 25);
            var errChunk2 = errJson.Substring(25);
            var chunkedResp =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/json\r\n" +
                "Transfer-Encoding: chunked\r\n\r\n" +
                Encoding.UTF8.GetByteCount(errChunk1).ToString("x") + "\r\n" + errChunk1 + "\r\n" +
                Encoding.UTF8.GetByteCount(errChunk2).ToString("x") + "\r\n" + errChunk2 + "\r\n" +
                "0\r\n\r\n";

            FeedInChunks(inspector.OnRequestBytes, req1, 11);
            FeedInChunks(inspector.OnResponseBytes, Encoding.UTF8.GetBytes(chunkedResp), 9);

            // 2) SSE chunked response with tool isError:true
            var req2 = Encoding.UTF8.GetBytes(BuildHttpRequest(
                "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"get_window_state\",\"arguments\":{\"pid\":999}}}"));
            var ssePayload = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"window not found\"}]}}\n\n";
            var sseResp =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: text/event-stream\r\n" +
                "Transfer-Encoding: chunked\r\n\r\n" +
                Encoding.UTF8.GetByteCount(ssePayload).ToString("x") + "\r\n" + ssePayload + "\r\n" +
                "0\r\n\r\n";

            FeedInChunks(inspector.OnRequestBytes, req2, 13);
            FeedInChunks(inspector.OnResponseBytes, Encoding.UTF8.GetBytes(sseResp), 10);

            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=5") && l.Contains("rpc_error(-32602)") && !l.Contains("invalid params")), "Chunked rpc_error logged without free-form text: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=6") && l.Contains("tool_error") && !l.Contains("window not found")), "SSE tool_error logged without free-form text: " + string.Join(" | ", logs));
        }

        private static void McpInspector_RedactsSecretsAndTruncatesLargeBase64()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(11, msg => logs.Add(msg));

            var bearerSecret = "cualink-super-secret-token-1234567890abcdef";
            var argSecret = "secret-xyz-987654321";
            var typedPassword = "MyTopSecretGuiPassword!99";
            var req = Encoding.UTF8.GetBytes(BuildHttpRequest(
                "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"type_text\",\"arguments\":{\"token\":\"" + argSecret + "\",\"text\":\"" + typedPassword + "\",\"session\":\"s1\",\"window_id\":42}}}",
                "Bearer " + bearerSecret));

            var bigBase64 = new string('A', 120 * 1024);
            var respBody = "{\"jsonrpc\":\"2.0\",\"id\":10,\"result\":{\"content\":[{\"type\":\"image\",\"mimeType\":\"image/png\",\"data\":\"" + bigBase64 + "\"}]}}";
            var resp = Encoding.UTF8.GetBytes(BuildHttpResponse(200, "OK", "application/json", respBody));

            inspector.OnRequestBytes(req, 0, req.Length);
            inspector.OnResponseBytes(resp, 0, resp.Length);

            foreach (var line in logs)
            {
                TestUtil.Assert(!line.Contains(bearerSecret), "Bearer token leaked: " + line);
                TestUtil.Assert(!line.Contains(argSecret), "Argument secret leaked: " + line);
                TestUtil.Assert(!line.Contains(typedPassword), "GUI input text leaked: " + line);
                TestUtil.Assert(line.Length < 500, "Log line too long (" + line.Length + "): " + line.Substring(0, Math.Min(120, line.Length)));
            }

            TestUtil.Assert(logs.Any(l => l.Contains("token=[redacted]") && l.Contains("text=<str:" + typedPassword.Length + ">") && l.Contains("session=s1") && l.Contains("window_id=42")), "Sensitive/text masked while safe args kept: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=10") && l.Contains("truncated") && l.Contains("rx=")), "Large base64 response summarized cleanly: " + string.Join(" | ", logs));
        }

        private static void McpInspector_NonHttpBinaryTraffic_SkipsSilently()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(12, msg => logs.Add(msg));

            var rawReq = new byte[] { 0x00, 0xFF, 0x10, 0x20, 0x80, 0x99 };
            var rawResp = Encoding.UTF8.GetBytes("HELLO RAW ECHO\n");

            inspector.OnRequestBytes(rawReq, 0, rawReq.Length);
            inspector.OnResponseBytes(rawResp, 0, rawResp.Length);
            inspector.OnClosed("remote_close", 15);

            TestUtil.Assert(inspector.TxBytes == rawReq.Length, "TxBytes counted for raw");
            TestUtil.Assert(inspector.RxBytes == rawResp.Length, "RxBytes counted for raw");
            TestUtil.Assert(!logs.Any(l => l.Contains("MCP ->") || l.Contains("MCP <-")), "No MCP logs for non-HTTP");
            TestUtil.Assert(logs.Count == 1 && logs[0].Contains("[stream#12] CLOSE") && logs[0].Contains("reason=remote_close"), "Only close log emitted: " + string.Join(" | ", logs));
        }

        private static void McpInspector_Interim100AndHeadResponse_PreservesKeepAliveFramingAndDuration()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(21, msg => logs.Add(msg));

            // 1) POST with 100 Continue followed by 200 OK
            var req1 = Encoding.UTF8.GetBytes(BuildHttpRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"));
            var resp100 = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
            var resp1 = Encoding.UTF8.GetBytes(BuildHttpResponse(200, "OK", "application/json", "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"));

            // 2) HEAD with Content-Length: 999 (no wire body per RFC 9112)
            var reqHead = Encoding.ASCII.GetBytes("HEAD /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
            var respHead = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n");

            // 3) Subsequent POST on same Keep-Alive connection
            var req3 = Encoding.UTF8.GetBytes(BuildHttpRequest("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}"));
            var resp3 = Encoding.UTF8.GetBytes(BuildHttpResponse(200, "OK", "application/json", "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"tools\":[]}}"));

            inspector.OnRequestBytes(req1, 0, req1.Length);
            inspector.OnResponseBytes(resp100, 0, resp100.Length);
            inspector.OnResponseBytes(resp1, 0, resp1.Length);
            inspector.OnRequestBytes(reqHead, 0, reqHead.Length);
            inspector.OnResponseBytes(respHead, 0, respHead.Length);
            inspector.OnRequestBytes(req3, 0, req3.Length);
            inspector.OnResponseBytes(resp3, 0, resp3.Length);

            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=1") && l.Contains("duration=")), "100 Continue must not strip duration from id=1: " + string.Join(" | ", logs));
            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=3") && l.Contains("ok") && l.Contains("duration=")), "HEAD Content-Length must not desync subsequent response id=3: " + string.Join(" | ", logs));
        }

        private static void McpInspector_SseOver64KB_RetainsFinalDataEvent()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(22, msg => logs.Add(msg));

            var req = Encoding.UTF8.GetBytes(BuildHttpRequest("{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"get_window_state\"}}"));
            inspector.OnRequestBytes(req, 0, req.Length);

            var header = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n");
            inspector.OnResponseBytes(header, 0, header.Length);

            // Push >80KB of earlier SSE notifications before the final error event
            var bigChunkPayload = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"blob\":\"" + new string('X', 20 * 1024) + "\"}}\n\n";
            var bigChunkFrame = Encoding.UTF8.GetBytes(Encoding.UTF8.GetByteCount(bigChunkPayload).ToString("x") + "\r\n" + bigChunkPayload + "\r\n");
            for (int c = 0; c < 4; c++)
                inspector.OnResponseBytes(bigChunkFrame, 0, bigChunkFrame.Length);

            var finalPayload = "data: {\"jsonrpc\":\"2.0\",\"id\":42,\"error\":{\"code\":-32001,\"message\":\"late failure\"}}\n\n";
            var finalFrame = Encoding.UTF8.GetBytes(Encoding.UTF8.GetByteCount(finalPayload).ToString("x") + "\r\n" + finalPayload + "\r\n0\r\n\r\n");
            FeedInChunks(inspector.OnResponseBytes, finalFrame, 17);

            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=42") && l.Contains("rpc_error(-32001)") && !l.Contains("late failure")), "Final SSE event past 64KB must be retained without free-form text: " + string.Join(" | ", logs));
        }

        private static void McpInspector_SanitizesControlCharsQueryStringsAndPostCloseBytes()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(23, msg => logs.Add(msg));

            var body = "{\"jsonrpc\":\"2.0\",\"id\":\"id\\nforged\",\"method\":\"tools/call\\r\\nFAKE\",\"params\":{\"name\":\"tool\\nname\",\"arguments\":{}}}";
            var reqStr = "POST /mcp?token=topsecret123&x=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: " + Encoding.UTF8.GetByteCount(body) + "\r\n\r\n" + body;
            var reqBytes = Encoding.UTF8.GetBytes(reqStr);
            inspector.OnRequestBytes(reqBytes, 0, reqBytes.Length);

            inspector.OnClosed("local_eof", 10);
            int countAfterClose = logs.Count;
            long rxAfterClose = inspector.RxBytes;

            // Late in-flight bytes after OnClosed must be ignored
            var lateResp = Encoding.UTF8.GetBytes(BuildHttpResponse(200, "OK", "application/json", "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"));
            inspector.OnResponseBytes(lateResp, 0, lateResp.Length);

            TestUtil.Assert(logs.Count == countAfterClose, "No logs emitted after OnClosed");
            TestUtil.Assert(inspector.RxBytes == rxAfterClose, "RxBytes unchanged after OnClosed");
            foreach (var line in logs)
            {
                TestUtil.Assert(!line.Contains("topsecret123"), "Query string secret leaked: " + line);
                TestUtil.Assert(!line.Contains("\r") && !line.Contains("\n"), "Control newline broke single-line log: " + line);
            }
            TestUtil.Assert(logs.Any(l => l.Contains("POST /mcp?redacted")), "Query string redacted: " + string.Join(" | ", logs));
        }

        private static async Task DebugMode_EndToEnd_LogsTunnelAndMcpSummary_WithoutLeakingToken()
        {
            var token = CuaLinkUtil.GenerateToken();
            var hostDebug = new ConcurrentQueue<string>();
            var clientDebug = new ConcurrentQueue<string>();

            using (var mcpServer = new MockMcpHttpServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, debugLog: m => hostDebug.Enqueue(m)))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, mcpServer.Port, token, TestUtil.TestCertSha256, null, null, debugLog: m => clientDebug.Enqueue(m)))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "debug e2e tunnel connect");

                    using (var tcp = new TcpClient())
                    {
                        await tcp.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                        tcp.NoDelay = true;
                        var stream = tcp.GetStream();

                        var req1 = Encoding.UTF8.GetBytes(BuildHttpRequest(
                            "{\"jsonrpc\":\"2.0\",\"id\":101,\"method\":\"tools/call\",\"params\":{\"name\":\"click\",\"arguments\":{\"element_token\":\"s1:29\"}}}",
                            "Bearer " + token));
                        await stream.WriteAsync(req1, 0, req1.Length);
                        var resp1 = await ReadSingleHttpResponseAsync(stream);
                        TestUtil.Assert(resp1.Contains("\"id\":101"), "Resp1 received");

                        await Task.Delay(30);

                        var req2 = Encoding.UTF8.GetBytes(BuildHttpRequest(
                            "{\"jsonrpc\":\"2.0\",\"id\":102,\"method\":\"tools/call\",\"params\":{\"name\":\"bad_tool\",\"arguments\":{\"pid\":123}}}",
                            "Bearer " + token));
                        await stream.WriteAsync(req2, 0, req2.Length);
                        var resp2 = await ReadSingleHttpResponseAsync(stream);
                        TestUtil.Assert(resp2.Contains("-32000"), "Resp2 error received");
                    }

                    await TestUtil.WaitUntilAsync(() => hostDebug.Any(l => l.Contains("CLOSE ")) && clientDebug.Any(l => l.Contains("CLOSE ")), 5000, "stream close debug logs");

                    var hostLogs = hostDebug.ToArray();
                    var clientLogs = clientDebug.ToArray();

                    TestUtil.Assert(hostLogs.Any(l => l.Contains("OPEN")), "Host OPEN: " + string.Join(" | ", hostLogs));
                    TestUtil.Assert(hostLogs.Any(l => l.Contains("MCP -> POST /mcp") && l.Contains("id=101") && l.Contains("tool=click")), "Host req1: " + string.Join(" | ", hostLogs));
                    TestUtil.Assert(hostLogs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=101") && l.Contains("ok") && l.Contains("duration=")), "Host resp1: " + string.Join(" | ", hostLogs));
                    TestUtil.Assert(hostLogs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=102") && l.Contains("rpc_error(-32000)")), "Host resp2 error: " + string.Join(" | ", hostLogs));
                    TestUtil.Assert(hostLogs.Any(l => l.Contains("CLOSE tx=") && l.Contains("rx=")), "Host CLOSE: " + string.Join(" | ", hostLogs));

                    TestUtil.Assert(clientLogs.Any(l => l.Contains("OPEN")), "Client OPEN: " + string.Join(" | ", clientLogs));
                    TestUtil.Assert(clientLogs.Any(l => l.Contains("MCP -> POST /mcp") && l.Contains("id=101") && l.Contains("tool=click")), "Client req1: " + string.Join(" | ", clientLogs));
                    TestUtil.Assert(clientLogs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=102") && l.Contains("rpc_error(-32000)")), "Client resp2 error: " + string.Join(" | ", clientLogs));

                    foreach (var line in hostLogs.Concat(clientLogs))
                    {
                        TestUtil.Assert(!line.Contains(token), "Token must never appear in debug logs: " + line);
                    }
                }
            }
        }

        private static async Task DebugMode_Disabled_EmitsNoDebugLogs()
        {
            var token = CuaLinkUtil.GenerateToken();
            var hostInfo = new ConcurrentQueue<string>();
            var clientInfo = new ConcurrentQueue<string>();

            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, m => hostInfo.Enqueue(m), null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, m => clientInfo.Enqueue(m), null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    var payload = Encoding.UTF8.GetBytes("no-debug-echo");
                    var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, payload);
                    TestUtil.Assert(payload.SequenceEqual(echoed), "Echo ok with debug disabled");
                    await Task.Delay(50);

                    var all = hostInfo.Concat(clientInfo).ToArray();
                    TestUtil.Assert(!all.Any(l => l.Contains("[stream#") || l.Contains("MCP ->") || l.Contains("[keepalive]")), "No debug entries in normal logs: " + string.Join(" | ", all));
                }
            }
        }

        private static async Task DebugMode_RejectedAndLocalConnectFail_LogsReason()
        {
            var token = CuaLinkUtil.GenerateToken();
            var hostDebug = new ConcurrentQueue<string>();
            var clientDebug = new ConcurrentQueue<string>();
            int unusedPort = GetUnusedLocalPort();

            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, debugLog: m => hostDebug.Enqueue(m)))
            {
                server.Start();

                // 1) No client connected -> host logs REJECTED reason=no_client
                using (var c = new TcpClient())
                {
                    await c.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                    var buf = new byte[512];
                    try { await c.GetStream().ReadAsync(buf, 0, buf.Length); } catch { }
                }
                await TestUtil.WaitUntilAsync(() => hostDebug.Any(l => l.Contains("REJECTED") && l.Contains("reason=no_client")), 3000, "no_client debug log");

                // 2) Client connected, but target local driver port is closed -> client logs LOCAL_CONNECT_FAIL
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, unusedPort, token, TestUtil.TestCertSha256, null, null, connectTimeoutMs: 500, debugLog: m => clientDebug.Enqueue(m)))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "client connected");

                    using (var c = new TcpClient())
                    {
                        await c.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                        var buf = new byte[16];
                        try { await c.GetStream().ReadAsync(buf, 0, buf.Length); } catch { }
                    }
                    await TestUtil.WaitUntilAsync(() => clientDebug.Any(l => l.Contains("LOCAL_CONNECT_FAIL")), 5000, "local connect fail debug log");
                }
            }
        }

        private static async Task DebugMode_Keepalive_LogsPingPongRtt()
        {
            var token = CuaLinkUtil.GenerateToken();
            var hostDebug = new ConcurrentQueue<string>();
            var clientDebug = new ConcurrentQueue<string>();

            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, debugLog: m => hostDebug.Enqueue(m)))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null, keepaliveIntervalMs: 80, debugLog: m => clientDebug.Enqueue(m)))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "connect for keepalive");
                    await TestUtil.WaitUntilAsync(() => hostDebug.Any(l => l.Contains("[keepalive] PING")) && clientDebug.Any(l => l.Contains("[keepalive] PONG rtt=")), 3000, "keepalive ping/pong debug logs");
                }
            }
        }

        private static async Task DebugMode_RemoteClose_LogsRemoteCloseNotRelayError()
        {
            var token = CuaLinkUtil.GenerateToken();
            var hostDebug = new ConcurrentQueue<string>();

            var oneShotListener = new TcpListener(IPAddress.Loopback, 0);
            oneShotListener.Start();
            int oneShotPort = ((IPEndPoint)oneShotListener.LocalEndpoint).Port;
            var serverTask = Task.Run(async () =>
            {
                using (var srvClient = await oneShotListener.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    var s = srvClient.GetStream();
                    var buf = new byte[1024];
                    await s.ReadAsync(buf, 0, buf.Length).ConfigureAwait(false);
                    var resp = Encoding.UTF8.GetBytes(BuildHttpResponse(200, "OK", "application/json", "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"));
                    await s.WriteAsync(resp, 0, resp.Length).ConfigureAwait(false);
                    await s.FlushAsync().ConfigureAwait(false);
                    await Task.Delay(20).ConfigureAwait(false);
                    // Server closes while client socket is still open -> remote_close on Host
                }
            });

            try
            {
                using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, debugLog: m => hostDebug.Enqueue(m)))
                {
                    server.Start();
                    using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, oneShotPort, token, TestUtil.TestCertSha256, null, null))
                    {
                        client.Start();
                        await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "remote close tunnel connect");

                        using (var tcp = new TcpClient())
                        {
                            await tcp.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                            var s = tcp.GetStream();
                            var req = Encoding.UTF8.GetBytes(BuildHttpRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}"));
                            await s.WriteAsync(req, 0, req.Length);
                            await ReadSingleHttpResponseAsync(s);
                            // Keep local socket open briefly so remote Close arrives first and triggers GracefulCloseLocalStream
                            await TestUtil.WaitUntilAsync(() => hostDebug.Any(l => l.Contains("CLOSE ")), 3000, "host close log (got: " + string.Join(" | ", hostDebug) + ")");
                        }

                        var closeLine = hostDebug.First(l => l.Contains("CLOSE "));
                        TestUtil.Assert(closeLine.Contains("reason=remote_close"), "Expected reason=remote_close, got: " + closeLine);
                    }
                }
                await serverTask;
            }
            finally
            {
                try { oneShotListener.Stop(); } catch { }
            }
        }

        private static int GetUnusedLocalPort()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        private static async Task<string> ReadSingleHttpResponseAsync(NetworkStream stream)
        {
            var ms = new MemoryStream();
            var buf = new byte[1024];
            int headerEnd = -1;
            int contentLength = -1;

            while (true)
            {
                int read = await stream.ReadAsync(buf, 0, buf.Length);
                if (read == 0) break;
                ms.Write(buf, 0, read);

                var data = ms.ToArray();
                if (headerEnd < 0)
                {
                    var text = Encoding.ASCII.GetString(data);
                    int idx = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (idx >= 0)
                    {
                        headerEnd = idx + 4;
                        foreach (var line in text.Substring(0, idx).Split(new[] { "\r\n" }, StringSplitOptions.None))
                        {
                            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                            {
                                int.TryParse(line.Substring("Content-Length:".Length).Trim(), out contentLength);
                            }
                        }
                    }
                }

                if (headerEnd >= 0 && contentLength >= 0 && data.Length >= headerEnd + contentLength)
                    return Encoding.UTF8.GetString(data, 0, headerEnd + contentLength);
            }

            return Encoding.UTF8.GetString(ms.ToArray());
        }

        private sealed class MockMcpHttpServer : IDisposable
        {
            private readonly TcpListener _listener;
            private readonly CancellationTokenSource _cts = new CancellationTokenSource();

            public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

            public MockMcpHttpServer()
            {
                _listener = new TcpListener(IPAddress.Loopback, 0);
                _listener.Start();
                _ = Task.Run(AcceptLoopAsync);
            }

            private async Task AcceptLoopAsync()
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client = null;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                        _ = Task.Run(() => HandleClientAsync(client));
                    }
                    catch
                    {
                        TunnelProtocol.CloseQuietly(client);
                        break;
                    }
                }
            }

            private async Task HandleClientAsync(TcpClient client)
            {
                using (client)
                {
                    try
                    {
                        var stream = client.GetStream();
                        var buf = new byte[4096];
                        var accum = new MemoryStream();

                        while (!_cts.IsCancellationRequested)
                        {
                            int read = await stream.ReadAsync(buf, 0, buf.Length, _cts.Token).ConfigureAwait(false);
                            if (read == 0) break;
                            accum.Write(buf, 0, read);

                            while (TryConsumeHttpRequest(accum, out string body))
                            {
                                string respBody = body.Contains("\"id\":101")
                                    ? "{\"jsonrpc\":\"2.0\",\"id\":101,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"clicked\"}]}}"
                                    : "{\"jsonrpc\":\"2.0\",\"id\":102,\"error\":{\"code\":-32000,\"message\":\"unknown tool\"}}";
                                var respBytes = Encoding.UTF8.GetBytes(BuildHttpResponse(200, "OK", "application/json", respBody));
                                await stream.WriteAsync(respBytes, 0, respBytes.Length, _cts.Token).ConfigureAwait(false);
                            }
                        }
                    }
                    catch { }
                }
            }

            private static bool TryConsumeHttpRequest(MemoryStream accum, out string body)
            {
                body = null;
                var data = accum.ToArray();
                var text = Encoding.ASCII.GetString(data);
                int idx = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (idx < 0) return false;

                int contentLength = 0;
                foreach (var line in text.Substring(0, idx).Split(new[] { "\r\n" }, StringSplitOptions.None))
                {
                    if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                        int.TryParse(line.Substring("Content-Length:".Length).Trim(), out contentLength);
                }

                int totalNeeded = idx + 4 + contentLength;
                if (data.Length < totalNeeded) return false;

                body = Encoding.UTF8.GetString(data, idx + 4, contentLength);
                int remaining = data.Length - totalNeeded;
                accum.SetLength(0);
                if (remaining > 0) accum.Write(data, totalNeeded, remaining);
                return true;
            }

            public void Dispose()
            {
                try { _cts.Cancel(); } catch { }
                try { _listener.Stop(); } catch { }
                try { _cts.Dispose(); } catch { }
            }
        }

        private static void McpInspector_MalformedJsonDoesNotHang_AndLargeBodyLogsTruncated()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(77, msg => logs.Add(msg));

            var malformedJson = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"isError\":true,\"content\":[ } ]}}";
            var req1 = Encoding.UTF8.GetBytes("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}");
            var resp1 = Encoding.UTF8.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(malformedJson) + "\r\n\r\n" + malformedJson);
            inspector.OnRequestBytes(req1, 0, req1.Length);
            inspector.OnResponseBytes(resp1, 0, resp1.Length);
            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("tool_error")), "Malformed JSON array must terminate without hanging");

            logs.Clear();
            var bigText = new string('A', 70 * 1024);
            var largeErrorJson = "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"" + bigText + "\"}],\"isError\":true}}";
            var req2 = Encoding.UTF8.GetBytes("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}");
            var resp2 = Encoding.UTF8.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(largeErrorJson) + "\r\n\r\n" + largeErrorJson);
            inspector.OnRequestBytes(req2, 0, req2.Length);
            inspector.OnResponseBytes(resp2, 0, resp2.Length);
            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=2") && l.Contains("truncated") && !l.Contains(" ok")), "Oversized 200 body must log truncated instead of ok: " + string.Join(" | ", logs));
        }

        private static void McpInspector_FiltersC1ControlsAndArgKeyInjection()
        {
            TestUtil.Assert(McpStreamInspector.SanitizeInline("abc\u009b31mred\u007f", 40) == "abc31mred", "C1 CSI and DEL must be stripped");
            TestUtil.Assert(McpStreamInspector.SanitizeInline("abcdef", 3) == "abc", "maxLength<=3 must not exceed limit");

            var logs = new List<string>();
            var inspector = new McpStreamInspector(88, msg => logs.Add(msg));
            var reqBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"click\",\"arguments\":{\"bad\\nkey\\u009b31m\":123}}}";
            var reqBytes = Encoding.UTF8.GetBytes(BuildHttpRequest(reqBody));
            inspector.OnRequestBytes(reqBytes, 0, reqBytes.Length);

            TestUtil.Assert(logs.Count == 1, "Expected 1 request log");
            TestUtil.Assert(!logs[0].Contains("\n") && !logs[0].Contains("\r") && !logs[0].Contains("\u009b"), "Argument key must be sanitized: " + logs[0]);
            TestUtil.Assert(logs[0].Contains("bad key31m=123"), "Sanitized key preserved safely: " + logs[0]);

            // Zero-alloc CountJsonStringLength handles escapes accurately and OnClosed sanitizes reason
            logs.Clear();
            var escReq = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"type_text\",\"arguments\":{\"text\":\"a\\nb\\\"\\u0041\"}}}";
            var escBytes = Encoding.UTF8.GetBytes(BuildHttpRequest(escReq));
            inspector.OnRequestBytes(escBytes, 0, escBytes.Length);
            TestUtil.Assert(logs.Any(l => l.Contains("text=<str:5>")), "Escaped string length must equal decoded length 5: " + string.Join(" | ", logs));

            // Single SSE data line > 64KB must log truncated instead of ok
            logs.Clear();
            var bigSseLine = "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"blob\":\"" + new string('Z', 70 * 1024) + "\"}}\n\n";
            var bigSseResp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: " + Encoding.UTF8.GetByteCount(bigSseLine) + "\r\n\r\n" + bigSseLine;
            var bigSseBytes = Encoding.UTF8.GetBytes(bigSseResp);
            inspector.OnResponseBytes(bigSseBytes, 0, bigSseBytes.Length);
            TestUtil.Assert(logs.Any(l => l.Contains("MCP <- 200") && l.Contains("id=2") && l.Contains("truncated") && !l.Contains(" ok")), "Oversized single SSE event must log truncated: " + string.Join(" | ", logs));

            // UTF-8 BOM prefixed JSON-RPC body must still parse cleanly
            logs.Clear();
            var bomReq = "\uFEFF{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}";
            var bomBytes = Encoding.UTF8.GetBytes(BuildHttpRequest(bomReq));
            inspector.OnRequestBytes(bomBytes, 0, bomBytes.Length);
            TestUtil.Assert(logs.Any(l => l.Contains("id=9") && l.Contains("method=ping")), "UTF-8 BOM prefixed JSON must parse: " + string.Join(" | ", logs));

            logs.Clear();
            inspector.OnClosed("bad\r\nreason\u009b31m", 12);
            TestUtil.Assert(logs.Count == 1 && !logs[0].Contains("\n") && !logs[0].Contains("\u009b") && logs[0].Contains("reason=bad reason31m"), "OnClosed reason must be sanitized: " + string.Join(" | ", logs));
        }

        private static void McpInspector_InvalidHeadersChunkCrLfAndSanitizeEdgeCases()
        {
            TestUtil.Assert(McpStreamInspector.SanitizeInline("abcd\u0001", 4) == "abcd", "Trailing control char must not falsely trigger ellipsis");
            TestUtil.Assert(McpStreamInspector.SanitizeInline("   abc   ", 4) == "abc", "Leading spaces must not consume maxLength");
            TestUtil.Assert(McpStreamInspector.SanitizeInline("abcde", 4) == "a...", "Overflowing printable char must truncate with ellipsis");

            var logs = new List<string>();
            var inspector = new McpStreamInspector(91, msg => logs.Add(msg));
            var secretReq = BuildHttpRequest("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"login\",\"arguments\":{\"bearer\":\"b1\",\"jwt\":\"j2\",\"private_key\":\"pk3\",\"passphrase\":\"pp4\"}}}");
            var secretBytes = Encoding.UTF8.GetBytes(secretReq);
            inspector.OnRequestBytes(secretBytes, 0, secretBytes.Length);
            TestUtil.Assert(logs.Count == 1 && logs[0].Contains("bearer=[redacted]") && logs[0].Contains("jwt=[redacted]") && logs[0].Contains("private_key=[redacted]") && logs[0].Contains("passphrase=[redacted]"), "Expanded sensitive keys must be redacted: " + string.Join(" | ", logs));

            // Invalid Content-Length abandons stream cleanly without throwing or desyncing.
            var badClLogs = new List<string>();
            var badClInspector = new McpStreamInspector(92, msg => badClLogs.Add(msg));
            var badClReq = Encoding.ASCII.GetBytes("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: -5\r\n\r\n{}");
            badClInspector.OnRequestBytes(badClReq, 0, badClReq.Length);
            TestUtil.Assert(badClLogs.Count == 0, "Invalid Content-Length must abandon without emitting false MCP log");

            // Invalid chunk CRLF terminator abandons cleanly.
            var badChunkLogs = new List<string>();
            var badChunkInspector = new McpStreamInspector(93, msg => badChunkLogs.Add(msg));
            var badChunkResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n");
            badChunkInspector.OnResponseBytes(badChunkResp, 0, badChunkResp.Length);
            TestUtil.Assert(badChunkLogs.Count == 0, "Invalid chunk CRLF must abandon without emitting false MCP log");
        }

        private static void Security_McpInspector_RateLimitsPipelinedFlood()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(99, msg => logs.Add(msg));
            var sb = new StringBuilder();
            for (int i = 0; i < 200; i++)
                sb.Append("GET / HTTP/1.1\r\n\r\n");
            var flood = Encoding.ASCII.GetBytes(sb.ToString());
            inspector.OnRequestBytes(flood, 0, flood.Length);

            TestUtil.Assert(logs.Count <= McpStreamInspector.MaxLogsPerFeed + 1,
                "Pipelined HTTP flood must be capped to <= " + (McpStreamInspector.MaxLogsPerFeed + 1) + " lines, got " + logs.Count);
            TestUtil.Assert(logs.Any(l => l.Contains("suppressed")),
                "Rate-limited inspector must emit a suppression summary line");
        }

        private sealed class ThrowingTextWriter : TextWriter
        {
            public override Encoding Encoding => Encoding.UTF8;
            public override void WriteLine(string value) => throw new IOException("Broken stdout pipe");
        }

        private sealed class CapturingTextWriter : TextWriter
        {
            private readonly ConcurrentQueue<string> _lines = new ConcurrentQueue<string>();
            public override Encoding Encoding => Encoding.UTF8;
            public override void WriteLine(string value) { if (value != null) _lines.Enqueue(value); }
            public bool Contains(string needle) => _lines.Any(l => l.Contains(needle));
        }

        private static async Task Security_CliLogger_Debug_HandlesBrokenStdoutAndQueueOverflow()
        {
            var originalOut = Console.Out;
            try
            {
                // Simulate broken stdout pipe during a burst exceeding the 512-line queue cap.
                Console.SetOut(new ThrowingTextWriter());
                for (int i = 0; i < 600; i++)
                    CliLogger.Debug("burst-line-" + i);
                await Task.Delay(150);

                // Restore a healthy writer and verify the background thread survived and still flushes new lines.
                var capture = new CapturingTextWriter();
                Console.SetOut(capture);
                var marker = "debug-worker-alive-" + CuaLinkUtil.GenerateRandomHex(6);
                CliLogger.Debug(marker);
                await TestUtil.WaitUntilAsync(() => capture.Contains(marker), 2000, "CliLogger.Debug worker must survive IOException");
            }
            finally
            {
                Console.SetOut(originalOut);
            }
        }

        private static void Security_McpInspector_RedactsPinOtpPasscode_WithoutFalsePositives()
        {
            var logs = new List<string>();
            var inspector = new McpStreamInspector(101, msg => logs.Add(msg));

            var reqBody1 = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"auth_step\",\"arguments\":{\"pin\":123456,\"bootstrap_pin\":654321,\"otp\":998877,\"passcode\":4455}}}";
            var reqBytes1 = Encoding.UTF8.GetBytes(BuildHttpRequest(reqBody1));
            inspector.OnRequestBytes(reqBytes1, 0, reqBytes1.Length);

            var reqBody2 = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"ui_step\",\"arguments\":{\"spine\":10,\"laptop\":20}}}";
            var reqBytes2 = Encoding.UTF8.GetBytes(BuildHttpRequest(reqBody2));
            inspector.OnRequestBytes(reqBytes2, 0, reqBytes2.Length);

            TestUtil.Assert(logs.Count == 2, "Expected 2 log lines, got " + logs.Count);
            var line1 = logs[0];
            TestUtil.Assert(line1.Contains("pin=[redacted]") && line1.Contains("bootstrap_pin=[redacted]") && line1.Contains("otp=[redacted]") && line1.Contains("passcode=[redacted]"),
                "PIN/OTP/passcode numeric values must be redacted: " + line1);
            TestUtil.Assert(!line1.Contains("123456") && !line1.Contains("654321") && !line1.Contains("998877") && !line1.Contains("4455"),
                "Sensitive numeric values must not leak: " + line1);

            var line2 = logs[1];
            TestUtil.Assert(line2.Contains("spine=10") && line2.Contains("laptop=20"),
                "Non-sensitive words containing pin/otp substrings must not be over-redacted: " + line2);
        }
    }
}

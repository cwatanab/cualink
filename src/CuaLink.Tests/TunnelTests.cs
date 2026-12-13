using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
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
    internal static class TunnelTests
    {
        public static IEnumerable<TestCase> GetTests()
        {
            yield return TestCase.Async("Tunnel_EndToEnd_SingleStreamEcho", Tunnel_EndToEnd_SingleStreamEcho);
            yield return TestCase.Async("Tunnel_EndToEnd_MultiplexedConcurrentStreams", Tunnel_EndToEnd_MultiplexedConcurrentStreams);
            yield return TestCase.Async("Tunnel_EndToEnd_LargePayloadMultiFrame", Tunnel_EndToEnd_LargePayloadMultiFrame);
            yield return TestCase.Async("Tunnel_AuthFailure_TriggersCallbackAndRejects", Tunnel_AuthFailure_TriggersCallbackAndRejects);
            yield return TestCase.Async("Tunnel_TlsWrongFingerprint_RejectsWithoutSendingToken", Tunnel_TlsWrongFingerprint_RejectsWithoutSendingToken);
            yield return TestCase.Async("Tunnel_TlsPlaintextClient_RejectedByServer", Tunnel_TlsPlaintextClient_RejectedByServer);
            yield return TestCase.Async("Tunnel_SameIpDuplicateClient_RejectedUntilPreviousDisconnects", Tunnel_SameIpDuplicateClient_RejectedUntilPreviousDisconnects);
            yield return TestCase.Async("Tunnel_IdleTimeout_DetectsHalfOpenDeadPeer", Tunnel_IdleTimeout_DetectsHalfOpenDeadPeer);
            yield return TestCase.Async("Tunnel_AuthTimeout_DetectsSilentServer", Tunnel_AuthTimeout_DetectsSilentServer);
            yield return TestCase.Sync("Tunnel_StartFailure_ReleasesControlPort_AndDisposeIdempotent", Tunnel_StartFailure_ReleasesControlPort_AndDisposeIdempotent);
            yield return TestCase.Async("Tunnel_TargetDriverDown_ClosesForwardedClientWithoutHang", Tunnel_TargetDriverDown_ClosesForwardedClientWithoutHang);
            yield return TestCase.Async("Tunnel_Keepalive_KeepsSessionAlivePastIdleTimeout", Tunnel_Keepalive_KeepsSessionAlivePastIdleTimeout);
            yield return TestCase.Async("Tunnel_NoClientConnected_ClosesForwardedClientPromptly", Tunnel_NoClientConnected_ClosesForwardedClientPromptly);
            yield return TestCase.Async("Tunnel_WriteFrame_InvalidArgs_Throws", Tunnel_WriteFrame_InvalidArgs_Throws);
            yield return TestCase.Async("Tunnel_ReadFrame_RejectsInvalidTypeAndOversizedLength", Tunnel_ReadFrame_RejectsInvalidTypeAndOversizedLength);
            yield return TestCase.Async("Tunnel_DuplicateOpen_DoesNotKillNewStream", Tunnel_DuplicateOpen_DoesNotKillNewStream);
            yield return TestCase.Async("Tunnel_CloseDuringPendingOpen_DoesNotLeakOrCorrupt", Tunnel_CloseDuringPendingOpen_DoesNotLeakOrCorrupt);
            yield return TestCase.Async("Tunnel_SlowStream_DoesNotBlockOtherStreams", Tunnel_SlowStream_DoesNotBlockOtherStreams);
            yield return TestCase.Async("Tunnel_HalfCloseAfterWrite_FlushesAllQueuedData", Tunnel_HalfCloseAfterWrite_FlushesAllQueuedData);
            yield return TestCase.Async("Tunnel_HalfClose_ClientShutdownSendStillReceivesDelayedResponse", Tunnel_HalfClose_ClientShutdownSendStillReceivesDelayedResponse);
            yield return TestCase.Async("Tunnel_IsClientConnected_SafeAfterClose", Tunnel_IsClientConnected_SafeAfterClose);
            yield return TestCase.Async("Tunnel_MidFrameStallTimeout_ClientReconnectsCleanly", Tunnel_MidFrameStallTimeout_ClientReconnectsCleanly);
            yield return TestCase.Async("Tunnel_OpenDataCloseBeforeFailedConnect_DoesNotLeakOrHang", Tunnel_OpenDataCloseBeforeFailedConnect_DoesNotLeakOrHang);
            yield return TestCase.Async("Tunnel_LocalWriteFailure_SendsCloseToRemotePeer", Tunnel_LocalWriteFailure_SendsCloseToRemotePeer);
            yield return TestCase.Async("Tunnel_ControlWriteFailure_AbortsSessionPromptly", Tunnel_ControlWriteFailure_AbortsSessionPromptly);
            yield return TestCase.Async("Tunnel_MaxConcurrentStreams_RejectsExcessAndKeepsExistingHealthy", Tunnel_MaxConcurrentStreams_RejectsExcessAndKeepsExistingHealthy);
            yield return TestCase.Sync("Tunnel_ConstructorValidation_RejectsInvalidArguments", Tunnel_ConstructorValidation_RejectsInvalidArguments);
            yield return TestCase.Async("Tunnel_DisposeDuringActiveTraffic_CleanlyStopsWithoutHanging", Tunnel_DisposeDuringActiveTraffic_CleanlyStopsWithoutHanging);
            yield return TestCase.Async("Tunnel_HighConcurrencyBurstStress", Tunnel_HighConcurrencyBurstStress);
            yield return TestCase.Async("Tunnel_HalfClose_ClientReceivesDelayedResponsePast500ms", Tunnel_HalfClose_ClientReceivesDelayedResponsePast500ms);
            yield return TestCase.Async("Tunnel_BusyFrame_RoundTripsThroughProtocol", Tunnel_BusyFrame_RoundTripsThroughProtocol);
            yield return TestCase.Async("Tunnel_TlsHandshakeTimeout_RetriesWithoutAuthFailure", Tunnel_TlsHandshakeTimeout_RetriesWithoutAuthFailure);
            yield return TestCase.Sync("Tunnel_BoundedStreamWriter_RejectsDoubleAttach", Tunnel_BoundedStreamWriter_RejectsDoubleAttach);
            yield return TestCase.Sync("Tunnel_SessionRejectsDuplicateRegister_AndAbortDisposesControlStream", Tunnel_SessionRejectsDuplicateRegister_AndAbortDisposesControlStream);
            yield return TestCase.Async("Tunnel_ReadFrame_RejectsOversizedControlFrame", Tunnel_ReadFrame_RejectsOversizedControlFrame);
            yield return TestCase.Async("Tunnel_DifferentIpClient_ReceivesBusyAndKeepsExistingHealthy", Tunnel_DifferentIpClient_ReceivesBusyAndKeepsExistingHealthy);
            yield return TestCase.Async("Tunnel_HalfOpenDeadSession_ReplacedPromptlyOnReconnect", Tunnel_HalfOpenDeadSession_ReplacedPromptlyOnReconnect);
            yield return TestCase.Async("Tunnel_OversizedTokenRejected_AndAbortBarrierPreventsOrphanStreams", Tunnel_OversizedTokenRejected_AndAbortBarrierPreventsOrphanStreams);
            yield return TestCase.Async("Security_Tunnel_PendingAuthPerIpCap_AndHttp503RejectCap", Security_Tunnel_PendingAuthPerIpCap_AndHttp503RejectCap);
            yield return TestCase.Sync("Security_Tunnel_ReplaceExistingAtMaxSlots_DoesNotOrphanStream", Security_Tunnel_ReplaceExistingAtMaxSlots_DoesNotOrphanStream);
            yield return TestCase.Async("Security_Tunnel_AuthBackoff_BindAddress_AndExpiredCertRejected", Security_Tunnel_AuthBackoff_BindAddress_AndExpiredCertRejected);
        }

        private static async Task Tunnel_EndToEnd_SingleStreamEcho()
        {
            var token = CuaLinkUtil.GenerateToken();
            var connectedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, (c, _) => { if (c) connectedTcs.TrySetResult(true); }))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => connectedTcs.Task.IsCompleted && server.IsClientConnected, 5000, "tunnel connect");

                    var payload = Encoding.UTF8.GetBytes("Hello CuaLink ReverseTunnel!");
                    var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, payload);
                    TestUtil.Assert(payload.SequenceEqual(echoed), "Echo payload mismatch");
                }
            }
        }

        private static async Task Tunnel_EndToEnd_MultiplexedConcurrentStreams()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    var tasks = Enumerable.Range(0, 12).Select(async idx =>
                    {
                        var data = new byte[4096];
                        new Random(idx * 97 + 13).NextBytes(data);
                        var res = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, data);
                        TestUtil.Assert(data.SequenceEqual(res), "Stream " + idx + " mismatch");
                    }).ToArray();
                    await Task.WhenAll(tasks);
                }
            }
        }

        private static async Task Tunnel_EndToEnd_LargePayloadMultiFrame()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    var data = new byte[256 * 1024];
                    new Random(42).NextBytes(data);
                    var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, data);
                    TestUtil.Assert(data.SequenceEqual(echoed), "256KB payload mismatch");
                }
            }
        }

        private static async Task Tunnel_AuthFailure_TriggersCallbackAndRejects()
        {
            var serverToken = CuaLinkUtil.GenerateToken();
            var wrongToken = CuaLinkUtil.GenerateToken();
            var authFailedTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

            using (var server = new ReverseTunnelServer(0, 0, serverToken, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, 8080, wrongToken, TestUtil.TestCertSha256, null, null, err => authFailedTcs.TrySetResult(err)))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => authFailedTcs.Task.IsCompleted, 5000, "auth failure callback");
                    TestUtil.Assert(!server.IsClientConnected, "Server must not accept invalid token");
                }
            }
        }

        private static async Task Tunnel_TlsWrongFingerprint_RejectsWithoutSendingToken()
        {
            var token = CuaLinkUtil.GenerateToken();
            var wrongFp = new string('0', 64);
            var authFailedTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);

            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, 8080, token, wrongFp, null, null, err => authFailedTcs.TrySetResult(err)))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => authFailedTcs.Task.IsCompleted, 5000, "TLS mismatch callback");
                    TestUtil.Assert(authFailedTcs.Task.Result.Contains("fingerprint mismatch") || authFailedTcs.Task.Result.Contains("TLS"), "Expected TLS error: " + authFailedTcs.Task.Result);
                    TestUtil.Assert(!server.IsClientConnected, "Server must not accept client with wrong pinned cert");
                }
            }
        }

        private static async Task Tunnel_TlsPlaintextClient_RejectedByServer()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, authTimeoutMs: 1000))
            {
                server.Start();
                using (var rawClient = new TcpClient())
                using (var wl = new SemaphoreSlim(1, 1))
                {
                    await rawClient.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                    var stream = rawClient.GetStream();
                    var tokenBytes = Encoding.UTF8.GetBytes(token);
                    await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Auth, 0, tokenBytes, 0, tokenBytes.Length, CancellationToken.None);
                    await TestUtil.AssertSocketClosesPromptlyAsync(stream, 2000, "Plaintext client must be rejected by TLS server");
                    TestUtil.Assert(!server.IsClientConnected, "Plaintext client must never become connected");
                }
            }
        }

        private static async Task Tunnel_SameIpDuplicateClient_RejectedUntilPreviousDisconnects()
        {
            var token = CuaLinkUtil.GenerateToken();
            var tokenBytes = Encoding.UTF8.GetBytes(token);
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client1 = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null, reconnectDelayMs: 5000))
                {
                    client1.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "client1 connect");

                    var p1 = Encoding.UTF8.GetBytes("from-client-1");
                    TestUtil.Assert(p1.SequenceEqual(await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, p1)), "client1 echo");

                    // Same-IP second client must receive Busy and must NOT hijack the connected session.
                    using (var duplicate = new TcpClient())
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        await duplicate.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                        using (var ssl = await TunnelTls.AuthenticateClientAsync(duplicate, "127.0.0.1", TestUtil.TestCertSha256, 2000, CancellationToken.None))
                        {
                            await TunnelProtocol.WriteFrameAsync(ssl, wl, TunnelFrameType.Auth, 0, tokenBytes, 0, tokenBytes.Length, CancellationToken.None);
                            var resp = await TunnelProtocol.ReadFrameWithTimeoutAsync(duplicate, ssl, 2000, CancellationToken.None);
                            TestUtil.Assert(resp.HasValue && resp.Value.Type == TunnelFrameType.Busy, "Expected Busy frame for same-IP duplicate client, got: " + (resp.HasValue ? resp.Value.Type.ToString() : "EOF"));
                        }
                    }

                    // Existing client1 session must remain healthy after same-IP duplicate rejection.
                    var p1After = Encoding.UTF8.GetBytes("client1-still-connected");
                    TestUtil.Assert(p1After.SequenceEqual(await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, p1After)), "client1 echo after duplicate rejection");
                }

                // Once client1 disconnects, a new client from the same IP can connect cleanly.
                await TestUtil.WaitUntilAsync(() => !server.IsClientConnected, 5000, "client1 disconnect");

                int c2Connected = 0;
                using (var client2 = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, c => { if (c) Volatile.Write(ref c2Connected, 1); }))
                {
                    client2.Start();
                    await TestUtil.WaitUntilAsync(() => Volatile.Read(ref c2Connected) == 1 && server.IsClientConnected, 5000, "client2 reconnect");

                    var p2 = Encoding.UTF8.GetBytes("from-client-2");
                    TestUtil.Assert(p2.SequenceEqual(await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, p2)), "client2 echo");
                }
            }
        }

        private static async Task Tunnel_IdleTimeout_DetectsHalfOpenDeadPeer()
        {
            var token = CuaLinkUtil.GenerateToken();
            var disconnectedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            int connected = 0;

            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, (c, _) =>
            {
                if (c) Volatile.Write(ref connected, 1);
                else if (Volatile.Read(ref connected) == 1) disconnectedTcs.TrySetResult(true);
            }, authTimeoutMs: 2000, readIdleTimeoutMs: 400))
            {
                server.Start();
                using (var rawClient = new TcpClient())
                using (var wl = new SemaphoreSlim(1, 1))
                {
                    await rawClient.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                    using (var stream = await TunnelTls.AuthenticateClientAsync(rawClient, "127.0.0.1", TestUtil.TestCertSha256, 2000, CancellationToken.None))
                    {
                        var tokenBytes = Encoding.UTF8.GetBytes(token);
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Auth, 0, tokenBytes, 0, tokenBytes.Length, CancellationToken.None);
                        var resp = await TunnelProtocol.ReadFrameWithTimeoutAsync(rawClient, stream, 2000, CancellationToken.None);
                        TestUtil.Assert(resp.HasValue && resp.Value.Type == TunnelFrameType.AuthOk, "Expected AuthOk");

                        await TestUtil.WaitUntilAsync(() => disconnectedTcs.Task.IsCompleted && !server.IsClientConnected, 3000, "server idle timeout disconnect");
                    }
                }
            }
        }

        private static async Task Tunnel_AuthTimeout_DetectsSilentServer()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var acceptedSockets = new List<TcpClient>();
            var logs = new List<string>();
            var lockObj = new object();

            using (var acceptCts = new CancellationTokenSource())
            {
                _ = Task.Run(async () =>
                {
                    while (!acceptCts.IsCancellationRequested)
                    {
                        try
                        {
                            var cli = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                            lock (lockObj) acceptedSockets.Add(cli);
                        }
                        catch { break; }
                    }
                });

                try
                {
                    using (var client = new ReverseTunnelClient(
                        "127.0.0.1", port, 8080, CuaLinkUtil.GenerateToken(), TestUtil.TestCertSha256,
                        msg => { lock (lockObj) logs.Add(msg); },
                        null, null,
                        connectTimeoutMs: 1000, authTimeoutMs: 350, keepaliveIntervalMs: 5000, readIdleTimeoutMs: 5000, reconnectDelayMs: 100))
                    {
                        client.Start();
                        await TestUtil.WaitUntilAsync(() =>
                        {
                            lock (lockObj) return logs.Any(l => l.IndexOf("timed out", StringComparison.OrdinalIgnoreCase) >= 0);
                        }, 3000, "client auth timeout log");
                    }
                }
                finally
                {
                    acceptCts.Cancel();
                    listener.Stop();
                    lock (lockObj)
                    {
                        foreach (var s in acceptedSockets) TunnelProtocol.CloseQuietly(s);
                    }
                }
            }
        }

        private static void Tunnel_StartFailure_ReleasesControlPort_AndDisposeIdempotent()
        {
            var blocker = new TcpListener(IPAddress.Loopback, 0);
            blocker.Start();
            int busyPort = ((IPEndPoint)blocker.LocalEndpoint).Port;

            var controlProbe = new TcpListener(IPAddress.Any, 0);
            controlProbe.Start();
            int freeControlPort = ((IPEndPoint)controlProbe.LocalEndpoint).Port;
            controlProbe.Stop();

            try
            {
                var server = new ReverseTunnelServer(freeControlPort, busyPort, CuaLinkUtil.GenerateToken(), TestUtil.TestCert, null, null);
                bool threw = false;
                try { server.Start(); }
                catch (SocketException) { threw = true; }
                TestUtil.Assert(threw, "Expected SocketException on busy forward port");

                server.Dispose();
                server.Dispose();

                var rebind = new TcpListener(IPAddress.Any, freeControlPort);
                rebind.Start();
                rebind.Stop();
            }
            finally
            {
                blocker.Stop();
            }
        }

        private static async Task Tunnel_TargetDriverDown_ClosesForwardedClientWithoutHang()
        {
            var tmp = new TcpListener(IPAddress.Loopback, 0);
            tmp.Start();
            int deadDriverPort = ((IPEndPoint)tmp.LocalEndpoint).Port;
            tmp.Stop();

            var token = CuaLinkUtil.GenerateToken();
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, deadDriverPort, token, TestUtil.TestCertSha256, null, null, null, connectTimeoutMs: 500))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    using (var fwdCli = new TcpClient())
                    {
                        await fwdCli.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                        await TestUtil.AssertSocketClosesPromptlyAsync(fwdCli.GetStream(), 3000, "Forwarded socket must close promptly when driver is down");
                    }
                }
            }
        }

        private static async Task Tunnel_Keepalive_KeepsSessionAlivePastIdleTimeout()
        {
            var token = CuaLinkUtil.GenerateToken();
            int disconnected = 0;
            int connected = 0;

            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(
                0, 0, token, TestUtil.TestCert, null,
                (c, _) =>
                {
                    if (c) Volatile.Write(ref connected, 1);
                    else if (Volatile.Read(ref connected) == 1) Volatile.Write(ref disconnected, 1);
                },
                authTimeoutMs: 2000, readIdleTimeoutMs: 450))
            {
                server.Start();
                using (var client = new ReverseTunnelClient(
                    "127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null, null,
                    connectTimeoutMs: 2000, authTimeoutMs: 2000, keepaliveIntervalMs: 120, readIdleTimeoutMs: 450, reconnectDelayMs: 200))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    await Task.Delay(950);
                    TestUtil.Assert(Volatile.Read(ref disconnected) == 0 && server.IsClientConnected, "Keepalive must prevent idle disconnect");

                    var payload = Encoding.UTF8.GetBytes("alive-after-keepalive");
                    var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, payload);
                    TestUtil.Assert(payload.SequenceEqual(echoed), "Echo after keepalive mismatch");
                }
            }
        }

        private static async Task Tunnel_NoClientConnected_ClosesForwardedClientPromptly()
        {
            using (var server = new ReverseTunnelServer(0, 0, CuaLinkUtil.GenerateToken(), TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var fwdCli = new TcpClient())
                {
                    await fwdCli.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                    var stream = fwdCli.GetStream();
                    var ms = new MemoryStream();
                    var buf = new byte[512];
                    try
                    {
                        while (true)
                        {
                            var readTask = stream.ReadAsync(buf, 0, buf.Length);
                            var done = await Task.WhenAny(readTask, Task.Delay(2000));
                            TestUtil.Assert(done == readTask, "Forwarded socket must send 503 and close promptly (received " + ms.Length + "B)");
                            int n = await readTask;
                            if (n == 0) break;
                            ms.Write(buf, 0, n);
                        }
                    }
                    catch (IOException) when (ms.Length > 0)
                    {
                        // Winsock may emit TCP RST after 503 body is already delivered on immediate server close
                    }
                    var resp = Encoding.UTF8.GetString(ms.ToArray());
                    TestUtil.Assert(resp.StartsWith("HTTP/1.1 503 Service Unavailable"), "Expected HTTP 503: " + resp);
                    TestUtil.Assert(resp.Contains("target PC is not connected"), "Expected clear 503 body: " + resp);
                }
            }
        }

        private static async Task Tunnel_WriteFrame_InvalidArgs_Throws()
        {
            using (var ms = new MemoryStream())
            using (var wl = new SemaphoreSlim(1, 1))
            {
                bool threwNull = false;
                try { await TunnelProtocol.WriteFrameAsync(ms, wl, TunnelFrameType.Data, 1, null, 0, 5, CancellationToken.None); }
                catch (ArgumentException) { threwNull = true; }
                TestUtil.Assert(threwNull, "count > 0 with null payload must throw");
                TestUtil.Assert(ms.Length == 0, "No header bytes may be written on invalid args");

                bool threwBounds = false;
                try { await TunnelProtocol.WriteFrameAsync(ms, wl, TunnelFrameType.Data, 1, new byte[4], 2, 3, CancellationToken.None); }
                catch (ArgumentException) { threwBounds = true; }
                TestUtil.Assert(threwBounds, "Out-of-bounds slice must throw");

                bool threwOversize = false;
                try { await TunnelProtocol.WriteFrameAsync(ms, wl, TunnelFrameType.Data, 1, new byte[TunnelProtocol.MaxPayloadBytes + 1], 0, TunnelProtocol.MaxPayloadBytes + 1, CancellationToken.None); }
                catch (ArgumentOutOfRangeException) { threwOversize = true; }
                TestUtil.Assert(threwOversize, "Oversized payload must throw");
            }
        }

        private static async Task Tunnel_ReadFrame_RejectsInvalidTypeAndOversizedLength()
        {
            // Invalid frame type 99
            var badType = new byte[9];
            badType[0] = 99;
            using (var ms = new MemoryStream(badType))
            {
                bool threw = false;
                try { await TunnelProtocol.ReadFrameAsync(ms, CancellationToken.None); }
                catch (InvalidDataException) { threw = true; }
                TestUtil.Assert(threw, "Invalid frame type must throw InvalidDataException");
            }

            // Oversized length (MaxPayloadBytes + 1)
            var badLen = new byte[9];
            TunnelProtocol.EncodeHeader(badLen, TunnelFrameType.Data, 1, TunnelProtocol.MaxPayloadBytes + 1);
            using (var ms = new MemoryStream(badLen))
            {
                bool threw = false;
                try { await TunnelProtocol.ReadFrameAsync(ms, CancellationToken.None); }
                catch (InvalidDataException) { threw = true; }
                TestUtil.Assert(threw, "Oversized frame length must throw InvalidDataException");
            }
        }

        private static async Task Tunnel_DuplicateOpen_DoesNotKillNewStream()
        {
            var token = CuaLinkUtil.GenerateToken();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int ctrlPort = ((IPEndPoint)listener.LocalEndpoint).Port;

            try
            {
                using (var echo = new MockEchoServer())
                using (var client = new ReverseTunnelClient("127.0.0.1", ctrlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    using (var srvSocket = await listener.AcceptTcpClientAsync())
                    using (var stream = await TunnelTls.AuthenticateServerAsync(srvSocket, TestUtil.TestCert, 2000, CancellationToken.None))
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        var auth = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, stream, 2000, CancellationToken.None);
                        TestUtil.Assert(auth.HasValue && auth.Value.Type == TunnelFrameType.Auth, "Auth expected");
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);

                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Open, 7, null, 0, 0, CancellationToken.None);
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Open, 7, null, 0, 0, CancellationToken.None);
                        var payload = Encoding.UTF8.GetBytes("survives-duplicate-open");
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Data, 7, payload, 0, payload.Length, CancellationToken.None);

                        var got = new MemoryStream();
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        while (got.Length < payload.Length && DateTime.UtcNow < deadline)
                        {
                            var f = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, stream, 2000, CancellationToken.None);
                            if (!f.HasValue) break;
                            if (f.Value.Type == TunnelFrameType.Data && f.Value.StreamId == 7)
                                got.Write(f.Value.Payload, 0, f.Value.Payload.Length);
                        }
                        TestUtil.Assert(payload.SequenceEqual(got.ToArray()), "Duplicate open must leave new stream usable");
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static async Task Tunnel_CloseDuringPendingOpen_DoesNotLeakOrCorrupt()
        {
            var token = CuaLinkUtil.GenerateToken();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int ctrlPort = ((IPEndPoint)listener.LocalEndpoint).Port;

            try
            {
                using (var echo = new MockEchoServer())
                using (var client = new ReverseTunnelClient("127.0.0.1", ctrlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    using (var srvSocket = await listener.AcceptTcpClientAsync())
                    using (var stream = await TunnelTls.AuthenticateServerAsync(srvSocket, TestUtil.TestCert, 2000, CancellationToken.None))
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        var auth = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, stream, 2000, CancellationToken.None);
                        TestUtil.Assert(auth.HasValue && auth.Value.Type == TunnelFrameType.Auth, "Auth expected");
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);

                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Open, 1, null, 0, 0, CancellationToken.None);
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Close, 1, null, 0, 0, CancellationToken.None);

                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Open, 2, null, 0, 0, CancellationToken.None);
                        var payload = Encoding.UTF8.GetBytes("stream-2-ok");
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Data, 2, payload, 0, payload.Length, CancellationToken.None);

                        var got = new MemoryStream();
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        while (got.Length < payload.Length && DateTime.UtcNow < deadline)
                        {
                            var f = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, stream, 2000, CancellationToken.None);
                            if (!f.HasValue) break;
                            if (f.Value.Type == TunnelFrameType.Data && f.Value.StreamId == 2)
                                got.Write(f.Value.Payload, 0, f.Value.Payload.Length);
                        }
                        TestUtil.Assert(payload.SequenceEqual(got.ToArray()), "Stream 2 must succeed after cancelled Stream 1");
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static async Task Tunnel_SlowStream_DoesNotBlockOtherStreams()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    using (var stalledCli = new TcpClient { NoDelay = true })
                    {
                        await stalledCli.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                        var stalledStream = stalledCli.GetStream();
                        var burst = new byte[64 * 1024];
                        new Random(7).NextBytes(burst);
                        await stalledStream.WriteAsync(burst, 0, burst.Length);
                        await stalledStream.FlushAsync();

                        var fastPayload = Encoding.UTF8.GetBytes("fast-stream-unblocked");
                        var fastTask = TestUtil.EchoRoundTripAsync(server.BoundForwardPort, fastPayload);
                        var done = await Task.WhenAny(fastTask, Task.Delay(3000));
                        TestUtil.Assert(done == fastTask, "Fast stream must not be blocked by stalled stream");
                        TestUtil.Assert(fastPayload.SequenceEqual(await fastTask), "Fast stream payload mismatch");
                    }
                }
            }
        }

        private static async Task Tunnel_HalfCloseAfterWrite_FlushesAllQueuedData()
        {
            var token = CuaLinkUtil.GenerateToken();
            var tokenBytes = Encoding.UTF8.GetBytes(token);

            var serverLogs = new ConcurrentQueue<string>();
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, m => serverLogs.Enqueue(m), null))
            {
                server.Start();
                using (var rawClient = new TcpClient { NoDelay = true })
                using (var wl = new SemaphoreSlim(1, 1))
                {
                    await rawClient.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                    using (var ctrlStream = await TunnelTls.AuthenticateClientAsync(rawClient, "127.0.0.1", TestUtil.TestCertSha256, 2000, CancellationToken.None))
                    {
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Auth, 0, tokenBytes, 0, tokenBytes.Length, CancellationToken.None);
                    var authResp = await TunnelProtocol.ReadFrameWithTimeoutAsync(rawClient, ctrlStream, 2000, CancellationToken.None);
                    TestUtil.Assert(authResp.HasValue && authResp.Value.Type == TunnelFrameType.AuthOk, "AuthOk expected");

                    for (int iter = 0; iter < 10; iter++)
                    {
                        var expected = new byte[64 * 1024];
                        new Random(99 + iter).NextBytes(expected);

                        using (var fwdCli = new TcpClient { NoDelay = true })
                        {
                            await fwdCli.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);

                            TunnelFrame? openFrame = null;
                            while (true)
                            {
                                var f = await TunnelProtocol.ReadFrameWithTimeoutAsync(rawClient, ctrlStream, 2000, CancellationToken.None);
                                TestUtil.Assert(f.HasValue, "iter " + iter + " unexpected EOF waiting for Open | " + string.Join(" ; ", serverLogs));
                                if (f.Value.Type == TunnelFrameType.Open) { openFrame = f; break; }
                            }

                            uint sid = openFrame.Value.StreamId;
                            var s = fwdCli.GetStream();

                            var readAllTask = Task.Run(async () =>
                            {
                                var ms = new MemoryStream(expected.Length);
                                var buf = new byte[8192];
                                while (ms.Length < expected.Length)
                                {
                                    var readTask = s.ReadAsync(buf, 0, buf.Length);
                                    var done = await Task.WhenAny(readTask, Task.Delay(3000)).ConfigureAwait(false);
                                    TestUtil.Assert(done == readTask, "iter " + iter + " fwd read hung after " + ms.Length + " bytes | " + string.Join(" ; ", serverLogs));
                                    int n = await readTask.ConfigureAwait(false);
                                    TestUtil.Assert(n > 0, "iter " + iter + " premature EOF after " + ms.Length + " bytes | " + string.Join(" ; ", serverLogs));
                                    ms.Write(buf, 0, n);
                                }
                                return ms.ToArray();
                            });

                            for (int off = 0; off < expected.Length; off += 16384)
                            {
                                await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Data, sid, expected, off, 16384, CancellationToken.None);
                            }
                            await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Close, sid, null, 0, 0, CancellationToken.None);

                            var gotBytes = await readAllTask;
                            TestUtil.Assert(expected.SequenceEqual(gotBytes), "iter " + iter + " payload mismatch");
                            await TestUtil.AssertSocketClosesPromptlyAsync(s, 2000, "iter " + iter + " socket must close after flushing queued data (srvConn=" + server.IsClientConnected + ", avail=" + fwdCli.Available + ", logs=" + string.Join(";", serverLogs) + ")");
                        }
                    }
                    }
                }
            }
        }

        private static async Task Tunnel_HalfClose_ClientShutdownSendStillReceivesDelayedResponse()
        {
            var token = CuaLinkUtil.GenerateToken();
            var tokenBytes = Encoding.UTF8.GetBytes(token);
            var delayedServer = new TcpListener(IPAddress.Loopback, 0);
            delayedServer.Start();
            int backendPort = ((IPEndPoint)delayedServer.LocalEndpoint).Port;

            var expectedReq = Encoding.UTF8.GetBytes("REQUEST-BEFORE-HALF-CLOSE");
            var expectedResp = Encoding.UTF8.GetBytes("DELAYED-RESPONSE-AFTER-REMOTE-HALF-CLOSE");

            var backendTask = Task.Run(async () =>
            {
                using (var cli = await delayedServer.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    var s = cli.GetStream();
                    var gotReq = new byte[expectedReq.Length];
                    int offset = 0;
                    while (offset < gotReq.Length)
                    {
                        int n = await s.ReadAsync(gotReq, offset, gotReq.Length - offset).ConfigureAwait(false);
                        if (n == 0) break;
                        offset += n;
                    }
                    TestUtil.Assert(offset == expectedReq.Length && expectedReq.SequenceEqual(gotReq), "Backend must receive full request");
                    // Delay response even after tunnel peer already sent HalfClose
                    await Task.Delay(120).ConfigureAwait(false);
                    await s.WriteAsync(expectedResp, 0, expectedResp.Length).ConfigureAwait(false);
                    await s.FlushAsync().ConfigureAwait(false);
                    await Task.Delay(20).ConfigureAwait(false);
                }
            });

            var ctrlListener = new TcpListener(IPAddress.Loopback, 0);
            ctrlListener.Start();
            int ctrlPort = ((IPEndPoint)ctrlListener.LocalEndpoint).Port;

            try
            {
                using (var client = new ReverseTunnelClient("127.0.0.1", ctrlPort, backendPort, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    using (var srvSocket = await ctrlListener.AcceptTcpClientAsync())
                    using (var ctrlStream = await TunnelTls.AuthenticateServerAsync(srvSocket, TestUtil.TestCert, 2000, CancellationToken.None))
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        var auth = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, ctrlStream, 2000, CancellationToken.None);
                        TestUtil.Assert(auth.HasValue && auth.Value.Type == TunnelFrameType.Auth && TunnelProtocol.FixedTimeEquals(auth.Value.Payload, tokenBytes), "Auth expected");
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);

                        // Simulate host forwarding Open + Data + HalfClose (client shut down its send half)
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Open, 1, null, 0, 0, CancellationToken.None);
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Data, 1, expectedReq, 0, expectedReq.Length, CancellationToken.None);
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.HalfClose, 1, null, 0, 0, CancellationToken.None);

                        // Delayed response from backend must still arrive completely before stream terminates
                        var respMs = new MemoryStream();
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        bool sawHalfOrClose = false;
                        var seenFrames = new List<string>();
                        while (DateTime.UtcNow < deadline)
                        {
                            var f = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, ctrlStream, 2000, CancellationToken.None);
                            if (!f.HasValue) { seenFrames.Add("EOF"); break; }
                            seenFrames.Add(f.Value.Type + "(" + f.Value.StreamId + "," + f.Value.Payload.Length + ")");
                            if (f.Value.StreamId != 1) continue;
                            if (f.Value.Type == TunnelFrameType.Data)
                                respMs.Write(f.Value.Payload, 0, f.Value.Payload.Length);
                            else if (f.Value.Type == TunnelFrameType.HalfClose || f.Value.Type == TunnelFrameType.Close)
                            {
                                sawHalfOrClose = true;
                                break;
                            }
                        }

                        var got = respMs.ToArray();
                        var backendErr = backendTask.IsFaulted ? backendTask.Exception?.InnerException?.Message : backendTask.Status.ToString();
                        TestUtil.Assert(expectedResp.SequenceEqual(got), "Must receive full delayed response after HalfClose (got " + got.Length + " bytes, frames: " + string.Join(",", seenFrames) + ", backend: " + backendErr + ")");
                        TestUtil.Assert(sawHalfOrClose, "Expected trailing HalfClose or Close after backend finishes");
                    }
                }
                await backendTask;
            }
            finally
            {
                try { ctrlListener.Stop(); } catch { }
                try { delayedServer.Stop(); } catch { }
            }
        }

        private static async Task Tunnel_IsClientConnected_SafeAfterClose()
        {
            var token = CuaLinkUtil.GenerateToken();
            var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null);
            server.Start();
            using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, 8080, token, TestUtil.TestCertSha256, null, null))
            {
                client.Start();
                await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");
                server.Dispose();
                TestUtil.Assert(!server.IsClientConnected, "IsClientConnected must safely return false after Dispose");
            }
        }

        private static async Task Tunnel_MidFrameStallTimeout_ClientReconnectsCleanly()
        {
            var token = CuaLinkUtil.GenerateToken();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int ctrlPort = ((IPEndPoint)listener.LocalEndpoint).Port;

            try
            {
                int connectCount = 0;
                int disconnectCount = 0;
                using (var client = new ReverseTunnelClient(
                    "127.0.0.1", ctrlPort, 8080, token, TestUtil.TestCertSha256, null,
                    c => { if (c) Interlocked.Increment(ref connectCount); else Interlocked.Increment(ref disconnectCount); },
                    null,
                    keepaliveIntervalMs: 5000, readIdleTimeoutMs: 300, reconnectDelayMs: 100, connectTimeoutMs: 2000))
                {
                    client.Start();

                    using (var srv1 = await listener.AcceptTcpClientAsync())
                    using (var s1 = await TunnelTls.AuthenticateServerAsync(srv1, TestUtil.TestCert, 2000, CancellationToken.None))
                    using (var wl1 = new SemaphoreSlim(1, 1))
                    {
                        var auth1 = await TunnelProtocol.ReadFrameWithTimeoutAsync(srv1, s1, 2000, CancellationToken.None);
                        TestUtil.Assert(auth1.HasValue && auth1.Value.Type == TunnelFrameType.Auth, "Session 1 Auth expected");
                        await TunnelProtocol.WriteFrameAsync(s1, wl1, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);

                        var partial = new byte[19];
                        partial[0] = (byte)TunnelFrameType.Data;
                        partial[4] = 1;
                        partial[8] = 100;
                        await s1.WriteAsync(partial, 0, partial.Length);
                        await s1.FlushAsync();

                        var accept2Task = listener.AcceptTcpClientAsync();
                        var done = await Task.WhenAny(accept2Task, Task.Delay(3000));
                        TestUtil.Assert(done == accept2Task, "Client must reconnect after mid-frame stall timeout");

                        using (var srv2 = await accept2Task)
                        using (var s2 = await TunnelTls.AuthenticateServerAsync(srv2, TestUtil.TestCert, 2000, CancellationToken.None))
                        using (var wl2 = new SemaphoreSlim(1, 1))
                        {
                            var auth2 = await TunnelProtocol.ReadFrameWithTimeoutAsync(srv2, s2, 2000, CancellationToken.None);
                            TestUtil.Assert(auth2.HasValue && auth2.Value.Type == TunnelFrameType.Auth, "Session 2 Auth expected");
                            await TunnelProtocol.WriteFrameAsync(s2, wl2, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);
                            await TestUtil.WaitUntilAsync(() => Volatile.Read(ref connectCount) >= 2, 3000, "second connect callback");
                            TestUtil.Assert(Volatile.Read(ref disconnectCount) >= 1, "disconnect callback expected after stall");
                        }
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static async Task Tunnel_OpenDataCloseBeforeFailedConnect_DoesNotLeakOrHang()
        {
            using (var cts = new CancellationTokenSource())
            {
                int failCallbacks = 0;
                var writer = new BoundedStreamWriter(null, () => Interlocked.Increment(ref failCallbacks), cts.Token);
                TestUtil.Assert(writer.TryEnqueue(new byte[1024]), "TryEnqueue must accept data before attach");
                writer.CompleteAndClose();
                writer.Close();
                using (var dummy = new TcpClient())
                    TestUtil.Assert(!writer.TryAttachClient(dummy), "Closed writer must reject late attach");
                TestUtil.Assert(Volatile.Read(ref failCallbacks) == 0, "Normal close must not trigger write failure callback");
            }

            using (var cts = new CancellationTokenSource())
            {
                var writer = new BoundedStreamWriter(null, null, cts.Token);
                TestUtil.Assert(writer.TryEnqueue(new byte[64]), "TryEnqueue must accept data before attach");
                writer.CompleteAndClose();
                cts.Cancel();
                await TestUtil.WaitUntilAsync(() => writer.IsClosed, 2000, "writer closed by ct");
            }

            int deadPort;
            using (var probe = new MockEchoServer())
                deadPort = probe.Port;

            var token = CuaLinkUtil.GenerateToken();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int ctrlPort = ((IPEndPoint)listener.LocalEndpoint).Port;

            try
            {
                using (var client = new ReverseTunnelClient(
                    "127.0.0.1", ctrlPort, deadPort, token, TestUtil.TestCertSha256, null, null, null,
                    keepaliveIntervalMs: 5000, readIdleTimeoutMs: 5000, reconnectDelayMs: 200, connectTimeoutMs: 300))
                {
                    client.Start();
                    using (var srvSocket = await listener.AcceptTcpClientAsync())
                    using (var stream = await TunnelTls.AuthenticateServerAsync(srvSocket, TestUtil.TestCert, 2000, CancellationToken.None))
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        var auth = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, stream, 2000, CancellationToken.None);
                        TestUtil.Assert(auth.HasValue && auth.Value.Type == TunnelFrameType.Auth, "Auth expected");
                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);

                        var payload = new byte[4096];
                        for (uint sid = 1; sid <= 5; sid++)
                        {
                            await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Open, sid, null, 0, 0, CancellationToken.None);
                            await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Data, sid, payload, 0, payload.Length, CancellationToken.None);
                            await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Close, sid, null, 0, 0, CancellationToken.None);
                        }

                        await TunnelProtocol.WriteFrameAsync(stream, wl, TunnelFrameType.Ping, 0, null, 0, 0, CancellationToken.None);
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        bool gotPong = false;
                        while (DateTime.UtcNow < deadline)
                        {
                            var f = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, stream, 2000, CancellationToken.None);
                            if (!f.HasValue) break;
                            if (f.Value.Type == TunnelFrameType.Pong) { gotPong = true; break; }
                        }
                        TestUtil.Assert(gotPong, "Control channel must remain responsive after Open+Data+Close on dead target");
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static async Task Tunnel_LocalWriteFailure_SendsCloseToRemotePeer()
        {
            // Regression test: when BoundedStreamWriter encounters a local socket write failure,
            // TunnelSession.HandleWriterFailure must remove the stream and send Close to the remote peer.
            var ctrlListener = new TcpListener(IPAddress.Loopback, 0);
            ctrlListener.Start();
            var localListener = new TcpListener(IPAddress.Loopback, 0);
            localListener.Start();

            try
            {
                int ctrlPort = ((IPEndPoint)ctrlListener.LocalEndpoint).Port;
                int localPort = ((IPEndPoint)localListener.LocalEndpoint).Port;

                using (var ctrlClient = new TcpClient { NoDelay = true })
                {
                    var ctrlAcceptTask = ctrlListener.AcceptTcpClientAsync();
                    await ctrlClient.ConnectAsync(IPAddress.Loopback, ctrlPort);
                    using (var ctrlPeer = await ctrlAcceptTask)
                    using (var sessionCts = new CancellationTokenSource())
                    using (var localClient = new TcpClient { NoDelay = true })
                    {
                        var localAcceptTask = localListener.AcceptTcpClientAsync();
                        await localClient.ConnectAsync(IPAddress.Loopback, localPort);
                        using (var localPeer = await localAcceptTask)
                        {
                            var session = new TunnelSession(ctrlClient, ctrlClient.GetStream(), sessionCts);
                            TestUtil.Assert(session.TryRegisterStream(42, localClient, out var writer), "Register stream 42");

                            // Force localClient write failure by disposing localClient directly behind the writer's back
                            localClient.Close();
                            writer.TryEnqueue(new byte[256]);

                            // Remote control peer must promptly receive a Close frame for streamId 42
                            var frame = await TunnelProtocol.ReadFrameWithTimeoutAsync(ctrlPeer, ctrlPeer.GetStream(), 3000, CancellationToken.None);
                            TestUtil.Assert(frame.HasValue, "Expected Close frame on remote control peer");
                            TestUtil.Assert(frame.Value.Type == TunnelFrameType.Close && frame.Value.StreamId == 42,
                                "Expected Close(42), got " + frame.Value.Type + "(" + frame.Value.StreamId + ")");
                            TestUtil.Assert(session.ActiveStreamCount == 0, "Stream must be removed from ActiveStreamCount");
                        }
                    }
                }
            }
            finally
            {
                ctrlListener.Stop();
                localListener.Stop();
            }
        }

        private static async Task Tunnel_ControlWriteFailure_AbortsSessionPromptly()
        {
            // Regression test: a failed control write must immediately abort the session so framing never desyncs.
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                using (var cli = new TcpClient { NoDelay = true })
                {
                    var acceptTask = listener.AcceptTcpClientAsync();
                    await cli.ConnectAsync(IPAddress.Loopback, port);
                    using (var peer = await acceptTask)
                    using (var cts = new CancellationTokenSource())
                    {
                        var session = new TunnelSession(cli, cli.GetStream(), cts);
                        // Force local control socket close so WriteFrameAsync fails
                        cli.Close();

                        bool threw = false;
                        try
                        {
                            await session.WriteFrameAsync(TunnelFrameType.Ping, 0, null, 0, 0);
                        }
                        catch
                        {
                            threw = true;
                        }
                        TestUtil.Assert(threw, "WriteFrameAsync on broken control socket must throw");
                        TestUtil.Assert(session.Token.IsCancellationRequested, "Session must be aborted immediately on control write failure");
                    }
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static async Task Tunnel_MaxConcurrentStreams_RejectsExcessAndKeepsExistingHealthy()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, maxConcurrentStreams: 2))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    using (var c1 = new TcpClient { NoDelay = true })
                    using (var c2 = new TcpClient { NoDelay = true })
                    {
                        await c1.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                        await c2.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);

                        // Exchange 1 byte on c1 and c2 so both streams are definitely registered
                        var ping1 = Encoding.UTF8.GetBytes("A");
                        await c1.GetStream().WriteAsync(ping1, 0, 1);
                        var buf1 = new byte[1];
                        TestUtil.Assert(await c1.GetStream().ReadAsync(buf1, 0, 1) == 1 && buf1[0] == (byte)'A', "c1 alive");

                        var ping2 = Encoding.UTF8.GetBytes("B");
                        await c2.GetStream().WriteAsync(ping2, 0, 1);
                        var buf2 = new byte[1];
                        TestUtil.Assert(await c2.GetStream().ReadAsync(buf2, 0, 1) == 1 && buf2[0] == (byte)'B', "c2 alive");

                        // 3rd concurrent stream exceeds maxConcurrentStreams=2 and must return 503 then close promptly
                        using (var c3 = new TcpClient { NoDelay = true })
                        {
                            await c3.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                            var s3 = c3.GetStream();
                            var ms = new MemoryStream();
                            var buf3 = new byte[512];
                            try
                            {
                                while (true)
                                {
                                    var rt = s3.ReadAsync(buf3, 0, buf3.Length);
                                    var done = await Task.WhenAny(rt, Task.Delay(2000));
                                    TestUtil.Assert(done == rt, "3rd stream exceeding cap must close promptly");
                                    int n = await rt;
                                    if (n == 0) break;
                                    ms.Write(buf3, 0, n);
                                }
                            }
                            catch (IOException) when (ms.Length > 0)
                            {
                                // Winsock may emit TCP RST after 503 body is already delivered
                            }
                            var resp3 = Encoding.UTF8.GetString(ms.ToArray());
                            TestUtil.Assert(resp3.StartsWith("HTTP/1.1 503 Service Unavailable"), "Expected HTTP 503 on cap exceeded: " + resp3);
                        }

                        // Existing streams c1 and c2 must still work cleanly
                        var ping1b = Encoding.UTF8.GetBytes("Z");
                        await c1.GetStream().WriteAsync(ping1b, 0, 1);
                        TestUtil.Assert(await c1.GetStream().ReadAsync(buf1, 0, 1) == 1 && buf1[0] == (byte)'Z', "c1 remains healthy");
                    }
                }
            }
        }

        private static void Tunnel_ConstructorValidation_RejectsInvalidArguments()
        {
            var tok = CuaLinkUtil.GenerateToken();
            var fp = TestUtil.TestCertSha256;
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelServer(-1, 0, tok, TestUtil.TestCert, null, null), "Server negative control port");
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelServer(0, 70000, tok, TestUtil.TestCert, null, null), "Server >65535 forward port");
            TestUtil.AssertThrows<ArgumentException>(() => new ReverseTunnelServer(0, 0, "", TestUtil.TestCert, null, null), "Server empty token");
            TestUtil.AssertThrows<ArgumentNullException>(() => new ReverseTunnelServer(0, 0, tok, null, null, null), "Server null cert");
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelServer(0, 0, tok, TestUtil.TestCert, null, null, authTimeoutMs: 0), "Server 0 authTimeout");
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelServer(0, 0, tok, TestUtil.TestCert, null, null, maxConcurrentStreams: 0), "Server 0 maxStreams");

            TestUtil.AssertThrows<ArgumentException>(() => new ReverseTunnelClient(" ", 9000, 8080, tok, fp, null, null), "Client empty host");
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelClient("127.0.0.1", 0, 8080, tok, fp, null, null), "Client port 0");
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelClient("127.0.0.1", 9000, 0, tok, fp, null, null), "Client driver port 0");
            TestUtil.AssertThrows<ArgumentException>(() => new ReverseTunnelClient("127.0.0.1", 9000, 8080, "", fp, null, null), "Client empty token");
            TestUtil.AssertThrows<ArgumentException>(() => new ReverseTunnelClient("127.0.0.1", 9000, 8080, tok, "not-a-sha256", null, null), "Client invalid fingerprint");
            TestUtil.AssertThrows<ArgumentOutOfRangeException>(() => new ReverseTunnelClient("127.0.0.1", 9000, 8080, tok, fp, null, null, reconnectDelayMs: -1), "Client negative reconnectDelay");
        }

        private static async Task Tunnel_DisposeDuringActiveTraffic_CleanlyStopsWithoutHanging()
        {
            var token = CuaLinkUtil.GenerateToken();
            int connectedAfterDispose = 0;
            int disposedFlag = 0;

            using (var echo = new MockEchoServer())
            {
                var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, (c, _) =>
                {
                    if (c && Volatile.Read(ref disposedFlag) != 0)
                        Interlocked.Increment(ref connectedAfterDispose);
                });
                server.Start();

                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null, reconnectDelayMs: 50))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    // Kick off concurrent streams then abruptly dispose server mid-flight
                    var workers = Enumerable.Range(0, 6).Select(_ => Task.Run(async () =>
                    {
                        try
                        {
                            var data = new byte[32 * 1024];
                            await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, data);
                        }
                        catch { }
                    })).ToArray();

                    await Task.Delay(20);
                    Volatile.Write(ref disposedFlag, 1);
                    server.Dispose();

                    var allDone = Task.WhenAll(workers);
                    var done = await Task.WhenAny(allDone, Task.Delay(4000));
                    TestUtil.Assert(done == allDone, "All active forward clients must unwind promptly on server Dispose");
                    TestUtil.Assert(!server.IsClientConnected, "Server must report disconnected after Dispose");
                    TestUtil.Assert(Volatile.Read(ref connectedAfterDispose) == 0, "Must never fire connected=true after Dispose");
                }
            }
        }

        private static async Task Tunnel_HighConcurrencyBurstStress()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");

                    var tasks = Enumerable.Range(0, 24).Select(async idx =>
                    {
                        var data = new byte[32 * 1024];
                        new Random(idx * 131 + 7).NextBytes(data);
                        var res = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, data);
                        TestUtil.Assert(data.SequenceEqual(res), "Burst stream " + idx + " mismatch");
                    }).ToArray();
                    await Task.WhenAll(tasks);
                }
            }
        }

        private static async Task Tunnel_HalfClose_ClientReceivesDelayedResponsePast500ms()
        {
            var token = CuaLinkUtil.GenerateToken();
            var tokenBytes = Encoding.UTF8.GetBytes(token);
            var delayedServer = new TcpListener(IPAddress.Loopback, 0);
            delayedServer.Start();
            int backendPort = ((IPEndPoint)delayedServer.LocalEndpoint).Port;

            var expectedReq = Encoding.UTF8.GetBytes("REQ-550MS");
            var expectedResp = Encoding.UTF8.GetBytes("RESP-AFTER-550MS");

            var backendTask = Task.Run(async () =>
            {
                using (var cli = await delayedServer.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    var s = cli.GetStream();
                    var gotReq = new byte[expectedReq.Length];
                    int offset = 0;
                    while (offset < gotReq.Length)
                    {
                        int n = await s.ReadAsync(gotReq, offset, gotReq.Length - offset).ConfigureAwait(false);
                        if (n == 0) break;
                        offset += n;
                    }
                    TestUtil.Assert(offset == expectedReq.Length && expectedReq.SequenceEqual(gotReq), "Backend must receive full request");
                    await Task.Delay(550).ConfigureAwait(false);
                    await s.WriteAsync(expectedResp, 0, expectedResp.Length).ConfigureAwait(false);
                    await s.FlushAsync().ConfigureAwait(false);
                    await Task.Delay(20).ConfigureAwait(false);
                }
            });

            var ctrlListener = new TcpListener(IPAddress.Loopback, 0);
            ctrlListener.Start();
            int ctrlPort = ((IPEndPoint)ctrlListener.LocalEndpoint).Port;

            try
            {
                using (var client = new ReverseTunnelClient("127.0.0.1", ctrlPort, backendPort, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    using (var srvSocket = await ctrlListener.AcceptTcpClientAsync())
                    using (var ctrlStream = await TunnelTls.AuthenticateServerAsync(srvSocket, TestUtil.TestCert, 2000, CancellationToken.None))
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        var auth = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, ctrlStream, 2000, CancellationToken.None);
                        TestUtil.Assert(auth.HasValue && auth.Value.Type == TunnelFrameType.Auth && TunnelProtocol.FixedTimeEquals(auth.Value.Payload, tokenBytes), "Auth expected");
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.AuthOk, 0, null, 0, 0, CancellationToken.None);

                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Open, 1, null, 0, 0, CancellationToken.None);
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.Data, 1, expectedReq, 0, expectedReq.Length, CancellationToken.None);
                        await TunnelProtocol.WriteFrameAsync(ctrlStream, wl, TunnelFrameType.HalfClose, 1, null, 0, 0, CancellationToken.None);

                        var respMs = new MemoryStream();
                        var deadline = DateTime.UtcNow.AddSeconds(3);
                        while (DateTime.UtcNow < deadline)
                        {
                            var f = await TunnelProtocol.ReadFrameWithTimeoutAsync(srvSocket, ctrlStream, 2500, CancellationToken.None);
                            if (!f.HasValue) break;
                            if (f.Value.StreamId != 1) continue;
                            if (f.Value.Type == TunnelFrameType.Data)
                                respMs.Write(f.Value.Payload, 0, f.Value.Payload.Length);
                            else if (f.Value.Type == TunnelFrameType.HalfClose || f.Value.Type == TunnelFrameType.Close)
                                break;
                        }

                        var got = respMs.ToArray();
                        TestUtil.Assert(expectedResp.SequenceEqual(got), "Must receive full 550ms-delayed response after HalfClose (got " + got.Length + " bytes)");
                    }
                }
                await backendTask;
            }
            finally
            {
                try { delayedServer.Stop(); } catch { }
                try { ctrlListener.Stop(); } catch { }
            }
        }

        private static async Task Tunnel_BusyFrame_RoundTripsThroughProtocol()
        {
            using (var ms = new MemoryStream())
            using (var wl = new SemaphoreSlim(1, 1))
            {
                await TunnelProtocol.WriteFrameAsync(ms, wl, TunnelFrameType.Busy, 0, null, 0, 0, CancellationToken.None);
                ms.Position = 0;
                var frame = await TunnelProtocol.ReadFrameAsync(ms, CancellationToken.None);
                TestUtil.Assert(frame.HasValue && frame.Value.Type == TunnelFrameType.Busy, "Busy frame must round-trip");
            }
        }

        private static async Task Tunnel_TlsHandshakeTimeout_RetriesWithoutAuthFailure()
        {
            // A silent server that accepts TCP but never responds to TLS ClientHello must trigger
            // a retryable TimeoutException, NOT permanent _onAuthFailed.
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var accepted = new List<TcpClient>();
            var sync = new object();
            int authFailures = 0;
            int retryLogs = 0;

            using (var acceptCts = new CancellationTokenSource())
            {
                _ = Task.Run(async () =>
                {
                    while (!acceptCts.IsCancellationRequested)
                    {
                        try
                        {
                            var cli = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                            lock (sync) accepted.Add(cli);
                        }
                        catch { break; }
                    }
                });

                try
                {
                    using (var client = new ReverseTunnelClient(
                        "127.0.0.1", port, 8080, CuaLinkUtil.GenerateToken(), TestUtil.TestCertSha256,
                        msg => { if (msg.Contains("Connect/retry")) Interlocked.Increment(ref retryLogs); },
                        null,
                        _ => Interlocked.Increment(ref authFailures),
                        connectTimeoutMs: 1000, authTimeoutMs: 250, keepaliveIntervalMs: 5000, readIdleTimeoutMs: 5000, reconnectDelayMs: 50))
                    {
                        client.Start();
                        await TestUtil.WaitUntilAsync(() =>
                        {
                            lock (sync) return accepted.Count >= 2;
                        }, 3000, "client retry after TLS handshake timeout");
                        TestUtil.Assert(Volatile.Read(ref authFailures) == 0, "TLS handshake timeout must not trigger permanent auth failure");
                        TestUtil.Assert(Volatile.Read(ref retryLogs) >= 1, "Expected retry log on TLS handshake timeout");
                    }
                }
                finally
                {
                    acceptCts.Cancel();
                    listener.Stop();
                    lock (sync)
                    {
                        foreach (var s in accepted) TunnelProtocol.CloseQuietly(s);
                    }
                }
            }
        }

        private static void Tunnel_BoundedStreamWriter_RejectsDoubleAttach()
        {
            using (var cts = new CancellationTokenSource())
            using (var c1 = new TcpClient())
            using (var c2 = new TcpClient())
            {
                var writer = new BoundedStreamWriter(null, null, cts.Token);
                TestUtil.Assert(writer.TryAttachClient(c1), "First attach must succeed");
                TestUtil.Assert(!writer.TryAttachClient(c2), "Second attach must be rejected");
                TestUtil.Assert(writer.CompleteAndClose(), "First CompleteAndClose must return true");
                TestUtil.Assert(!writer.CompleteAndClose(), "Second CompleteAndClose must return false");
                writer.Close();
            }
        }

        private sealed class TrackingMemoryStream : MemoryStream
        {
            public bool IsDisposed { get; private set; }
            protected override void Dispose(bool disposing)
            {
                IsDisposed = true;
                base.Dispose(disposing);
            }
        }

        private static void Tunnel_SessionRejectsDuplicateRegister_AndAbortDisposesControlStream()
        {
            using (var cts = new CancellationTokenSource())
            using (var tcp = new TcpClient())
            {
                var trackingStream = new TrackingMemoryStream();
                var session = new TunnelSession(tcp, trackingStream, cts);

                TestUtil.Assert(session.TryRegisterStream(10, null, out var w1, replaceExisting: false), "First register stream 10 must succeed");
                TestUtil.Assert(!session.TryRegisterStream(10, null, out var w2, replaceExisting: false) && w2 == null, "Duplicate register without replaceExisting must fail");
                TestUtil.Assert(!w1.IsClosed, "Existing writer must remain untouched when duplicate register fails");
                TestUtil.Assert(session.ActiveStreamCount == 1, "ActiveStreamCount must stay 1");

                session.Abort();
                TestUtil.Assert(trackingStream.IsDisposed, "TunnelSession.Abort must dispose ControlStream");
                TestUtil.Assert(w1.IsClosed, "TunnelSession.Abort must close active streams");
            }
        }

        private static async Task Tunnel_ReadFrame_RejectsOversizedControlFrame()
        {
            var badPing = new byte[TunnelProtocol.FrameHeaderBytes];
            TunnelProtocol.EncodeHeader(badPing, TunnelFrameType.Ping, 0, TunnelProtocol.MaxAuthPayloadBytes + 1);
            using (var ms = new MemoryStream(badPing))
            {
                bool threw = false;
                try { await TunnelProtocol.ReadFrameAsync(ms, CancellationToken.None); }
                catch (InvalidDataException) { threw = true; }
                TestUtil.Assert(threw, "Oversized control frame must throw InvalidDataException");
            }
        }

        private static async Task Tunnel_DifferentIpClient_ReceivesBusyAndKeepsExistingHealthy()
        {
            var token = CuaLinkUtil.GenerateToken();
            var tokenBytes = Encoding.UTF8.GetBytes(token);

            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var client1 = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client1.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "client1 connect");

                    // Connect second client from a distinct loopback IP (127.0.0.2) -> server must reject with Busy.
                    using (var intruder = new TcpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0)))
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        await intruder.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                        using (var ssl = await TunnelTls.AuthenticateClientAsync(intruder, "127.0.0.1", TestUtil.TestCertSha256, 2000, CancellationToken.None))
                        {
                            await TunnelProtocol.WriteFrameAsync(ssl, wl, TunnelFrameType.Auth, 0, tokenBytes, 0, tokenBytes.Length, CancellationToken.None);
                            var resp = await TunnelProtocol.ReadFrameWithTimeoutAsync(intruder, ssl, 2000, CancellationToken.None);
                            TestUtil.Assert(resp.HasValue && resp.Value.Type == TunnelFrameType.Busy, "Expected Busy frame for different-IP client, got: " + (resp.HasValue ? resp.Value.Type.ToString() : "EOF"));
                        }
                    }

                    // Existing session must remain completely unaffected.
                    var payload = Encoding.UTF8.GetBytes("client1-still-healthy");
                    var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, payload);
                    TestUtil.Assert(payload.SequenceEqual(echoed), "Existing client1 session must stay healthy after Busy rejection");
                }
            }
        }

        private static async Task Tunnel_HalfOpenDeadSession_ReplacedPromptlyOnReconnect()
        {
            var token = CuaLinkUtil.GenerateToken();
            var tokenBytes = Encoding.UTF8.GetBytes(token);

            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(
                0,
                0,
                token,
                TestUtil.TestCert,
                null,
                null,
                authTimeoutMs: 2500,
                readIdleTimeoutMs: 15000,
                sessionProbeTimeoutMs: 300))
            {
                server.Start();

                // Simulate a half-open zombie peer: authenticates, then never replies to Ping frames.
                using (var zombie = new TcpClient())
                using (var wl = new SemaphoreSlim(1, 1))
                {
                    await zombie.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                    using (var ssl = await TunnelTls.AuthenticateClientAsync(zombie, "127.0.0.1", TestUtil.TestCertSha256, 2000, CancellationToken.None))
                    {
                        await TunnelProtocol.WriteFrameAsync(ssl, wl, TunnelFrameType.Auth, 0, tokenBytes, 0, tokenBytes.Length, CancellationToken.None);
                        var authResp = await TunnelProtocol.ReadFrameWithTimeoutAsync(zombie, ssl, 2000, CancellationToken.None);
                        TestUtil.Assert(authResp.HasValue && authResp.Value.Type == TunnelFrameType.AuthOk, "Zombie session should authenticate");
                        await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 2000, "zombie connected");

                        // Reconnecting real client must replace the unresponsive zombie in ~sessionProbeTimeoutMs (not 15s readIdleTimeoutMs).
                        var sw = System.Diagnostics.Stopwatch.StartNew();
                        int reconnected = 0;
                        using (var realClient = new ReverseTunnelClient(
                            "127.0.0.1",
                            server.BoundControlPort,
                            echo.Port,
                            token,
                            TestUtil.TestCertSha256,
                            null,
                            c => { if (c) Volatile.Write(ref reconnected, 1); },
                            reconnectDelayMs: 5000))
                        {
                            realClient.Start();
                            await TestUtil.WaitUntilAsync(() => Volatile.Read(ref reconnected) == 1 && server.IsClientConnected, 4000, "real client replaces zombie");
                            sw.Stop();
                            TestUtil.Assert(sw.ElapsedMilliseconds < 4000, "Replacement should happen promptly via liveness probe, took " + sw.ElapsedMilliseconds + "ms");

                            var payload = Encoding.UTF8.GetBytes("replaced-zombie-ok");
                            var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, payload);
                            TestUtil.Assert(payload.SequenceEqual(echoed), "Echo after zombie replacement mismatch");
                        }
                    }
                }
            }
        }

        private static async Task Tunnel_OversizedTokenRejected_AndAbortBarrierPreventsOrphanStreams()
        {
            string oversized = new string('t', TunnelProtocol.MaxAuthPayloadBytes + 1);
            TestUtil.AssertThrows<ArgumentException>(
                () => new ReverseTunnelServer(0, 0, oversized, TestUtil.TestCert, null, null),
                "Server must reject token > MaxAuthPayloadBytes");
            TestUtil.AssertThrows<ArgumentException>(
                () => new ReverseTunnelClient("127.0.0.1", 9000, 8080, oversized, TestUtil.TestCertSha256, null, null),
                "Client must reject token > MaxAuthPayloadBytes");

            // Dispose without Start must be safe and idempotent.
            var unstarted = new ReverseTunnelClient("127.0.0.1", 9000, 8080, CuaLinkUtil.GenerateToken(), TestUtil.TestCertSha256, null, null);
            unstarted.Dispose();
            unstarted.Dispose();

            // Concurrent TryRegisterStream vs Abort must never leave orphan streams in ActiveStreamCount.
            for (int iter = 0; iter < 20; iter++)
            {
                using (var cts = new CancellationTokenSource())
                using (var tcp = new TcpClient())
                using (var ms = new MemoryStream())
                {
                    var session = new TunnelSession(tcp, ms, cts);
                    var startGate = new ManualResetEventSlim(false);
                    var regTask = Task.Run(() =>
                    {
                        startGate.Wait();
                        for (uint sid = 1; sid <= 64; sid++)
                            session.TryRegisterStream(sid, null, out _);
                    });
                    var abortTask = Task.Run(() =>
                    {
                        startGate.Wait();
                        session.Abort();
                    });
                    startGate.Set();
                    await Task.WhenAll(regTask, abortTask).ConfigureAwait(false);
                    TestUtil.Assert(session.ActiveStreamCount == 0, "Iter " + iter + ": Abort barrier must leave 0 active streams, got " + session.ActiveStreamCount);
                }
            }
        }

        private static async Task Security_Tunnel_PendingAuthPerIpCap_AndHttp503RejectCap()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null, authTimeoutMs: 4000))
            {
                server.Start();

                // Hold MaxPendingAuthConnectionsPerIp idle sockets from 127.0.0.1; the next one must be rejected immediately.
                var holders = new List<TcpClient>();
                try
                {
                    for (int i = 0; i < TunnelProtocol.MaxPendingAuthConnectionsPerIp; i++)
                    {
                        var c = new TcpClient();
                        await c.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                        holders.Add(c);
                    }
                    await Task.Delay(150);

                    using (var extra = new TcpClient())
                    {
                        await extra.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                        await TestUtil.AssertSocketClosesPromptlyAsync(extra.GetStream(), 1500, "Pending-auth connection exceeding per-IP cap must close promptly");
                    }
                }
                finally
                {
                    foreach (var h in holders) { try { h.Close(); } catch { } }
                }

                // Burst 20 forward connections with no client connected; excess 503 handlers must close promptly without hang.
                var forwardTasks = Enumerable.Range(0, 20).Select(async _ =>
                {
                    using (var c = new TcpClient())
                    {
                        await c.ConnectAsync(IPAddress.Loopback, server.BoundForwardPort);
                        var buf = new byte[256];
                        try
                        {
                            var readTask = c.GetStream().ReadAsync(buf, 0, buf.Length);
                            var done = await Task.WhenAny(readTask, Task.Delay(1500));
                            TestUtil.Assert(done == readTask, "503 or excess rejected forward socket must respond/close promptly");
                        }
                        catch (IOException)
                        {
                            // Prompt close/reset for excess connections past _http503RejectSlots cap.
                        }
                    }
                }).ToArray();
                await Task.WhenAll(forwardTasks);
            }
        }

        private static void Security_Tunnel_ReplaceExistingAtMaxSlots_DoesNotOrphanStream()
        {
            using (var cts = new CancellationTokenSource())
            using (var ms = new MemoryStream())
            using (var tcp = new TcpClient())
            {
                var session = new TunnelSession(tcp, ms, cts, maxConcurrentStreams: 2);
                try
                {
                    TestUtil.Assert(session.TryRegisterStream(1, null, out var w1, replaceExisting: true, trackRelayLifetime: true), "Register stream 1");
                    TestUtil.Assert(session.TryRegisterStream(2, null, out var w2, replaceExisting: true, trackRelayLifetime: true), "Register stream 2");
                    TestUtil.Assert(session.ActiveStreamCount == 2, "ActiveStreamCount should be 2");

                    // At maxConcurrentStreams, duplicate Open with replaceExisting:true must fail WITHOUT removing or orphaning stream 1.
                    TestUtil.Assert(!session.TryRegisterStream(1, null, out var wDup, replaceExisting: true, trackRelayLifetime: true),
                        "Duplicate replaceExisting at max slots must be rejected");
                    TestUtil.Assert(wDup == null, "Rejected writer must be null");
                    TestUtil.Assert(!w1.IsClosed, "Existing stream 1 must remain open when rejected");
                    TestUtil.Assert(session.ActiveStreamCount == 2, "ActiveStreamCount must remain 2");

                    // Stream 1 must still be tracked in _localStreams so CloseLocalStream can close it cleanly.
                    TestUtil.Assert(session.CloseLocalStream(1), "Stream 1 must still be closable via CloseLocalStream");
                    TestUtil.Assert(w1.IsClosed, "Stream 1 must be closed after CloseLocalStream");
                    session.FinalizeLocalStreamAsync(1, w1, null, null, null).GetAwaiter().GetResult();
                    TestUtil.Assert(session.CloseLocalStream(2), "Stream 2 must be closable");
                    session.FinalizeLocalStreamAsync(2, w2, null, null, null).GetAwaiter().GetResult();
                    TestUtil.Assert(session.ActiveStreamCount == 0, "All streams should be released");
                }
                finally
                {
                    session.Abort();
                }
            }
        }

        private static async Task Security_Tunnel_AuthBackoff_BindAddress_AndExpiredCertRejected()
        {
            var token = CuaLinkUtil.GenerateToken();
            var wrongTokenBytes = Encoding.UTF8.GetBytes(CuaLinkUtil.GenerateToken());
            var logs = new ConcurrentQueue<string>();

            // 1) Explicit loopback bind + auth failure backoff after 3 failures
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(
                0, 0, token, TestUtil.TestCert,
                msg => logs.Enqueue(msg),
                null,
                bindAddress: IPAddress.Loopback,
                authFailureThreshold: 3,
                authBackoffBaseMs: 300,
                authBackoffMaxMs: 600))
            {
                server.Start();
                for (int i = 0; i < 3; i++)
                {
                    using (var bad = new TcpClient())
                    using (var wl = new SemaphoreSlim(1, 1))
                    {
                        await bad.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                        using (var ssl = await TunnelTls.AuthenticateClientAsync(bad, "127.0.0.1", TestUtil.TestCertSha256, 2000, CancellationToken.None))
                        {
                            await TunnelProtocol.WriteFrameAsync(ssl, wl, TunnelFrameType.Auth, 0, wrongTokenBytes, 0, wrongTokenBytes.Length, CancellationToken.None);
                            var resp = await TunnelProtocol.ReadFrameWithTimeoutAsync(bad, ssl, 2000, CancellationToken.None);
                            TestUtil.Assert(resp.HasValue && resp.Value.Type == TunnelFrameType.AuthFailed, "Expected AuthFailed #" + i);
                        }
                    }
                }

                // 4th attempt immediately after threshold must be dropped before TLS handshake due to IP backoff
                using (var blocked = new TcpClient())
                {
                    await blocked.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                    await TestUtil.AssertSocketClosesPromptlyAsync(blocked.GetStream(), 1500, "Backed-off IP must be dropped promptly");
                }
                TestUtil.Assert(logs.Any(l => l.Contains("auth failure backoff")), "Backoff log must be emitted");

                // After backoff window expires, valid token succeeds cleanly
                await Task.Delay(400);
                using (var goodClient = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    goodClient.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 4000, "Valid client connects after backoff");
                }
            }

            // 2) Expired certificate must be rejected even when SHA-256 fingerprint matches
            var now = DateTimeOffset.UtcNow;
            using (var expiredCert = TunnelTls.CreateEphemeralTestCertificate(now.AddDays(-10), now.AddDays(-1), out string expiredFp))
            using (var expiredServer = new ReverseTunnelServer(0, 0, token, expiredCert, null, null))
            {
                expiredServer.Start();
                using (var c = new TcpClient())
                {
                    await c.ConnectAsync(IPAddress.Loopback, expiredServer.BoundControlPort);
                    string authErr = null;
                    try
                    {
                        using (await TunnelTls.AuthenticateClientAsync(c, "127.0.0.1", expiredFp, 2000, CancellationToken.None)) { }
                    }
                    catch (System.Security.Authentication.AuthenticationException ex)
                    {
                        authErr = ex.Message;
                    }
                    TestUtil.Assert(authErr != null && authErr.Contains("expired"), "Expired pinned cert must be rejected: " + authErr);
                }
            }

            // 3) Not-yet-valid certificate must also be rejected
            using (var futureCert = TunnelTls.CreateEphemeralTestCertificate(now.AddDays(1), now.AddDays(10), out string futureFp))
            using (var futureServer = new ReverseTunnelServer(0, 0, token, futureCert, null, null))
            {
                futureServer.Start();
                using (var c = new TcpClient())
                {
                    await c.ConnectAsync(IPAddress.Loopback, futureServer.BoundControlPort);
                    string authErr = null;
                    try
                    {
                        using (await TunnelTls.AuthenticateClientAsync(c, "127.0.0.1", futureFp, 2000, CancellationToken.None)) { }
                    }
                    catch (System.Security.Authentication.AuthenticationException ex)
                    {
                        authErr = ex.Message;
                    }
                    TestUtil.Assert(authErr != null && authErr.Contains("not yet valid"), "Future pinned cert must be rejected: " + authErr);
                }
            }
        }
    }
}

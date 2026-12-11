using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    public sealed class ReverseTunnelClient : IDisposable
    {
        private readonly string _hostAddress;
        private readonly IPAddress _parsedHostIp;
        private readonly int _controlPort;
        private readonly int _localDriverPort;
        private readonly byte[] _tokenBytes;
        private readonly string _expectedServerCertSha256;
        private readonly Action<string> _log;
        private readonly Action<bool> _onConnectedChanged;
        private readonly Action<string> _onAuthFailed;
        private readonly DebugActivityTracker _debug;
        private readonly int _connectTimeoutMs;
        private readonly int _authTimeoutMs;
        private readonly int _keepaliveIntervalMs;
        private readonly int _readIdleTimeoutMs;
        private readonly int _reconnectDelayMs;
        private readonly int _maxConcurrentStreams;

        private volatile CancellationTokenSource _cts;
        private volatile TunnelSession _activeSession;
        private int _started;
        private int _disposed;

        public ReverseTunnelClient(
            string hostAddress,
            int controlPort,
            int localDriverPort,
            string token,
            string expectedServerCertSha256,
            Action<string> log,
            Action<bool> onConnectedChanged,
            Action<string> onAuthFailed = null,
            int connectTimeoutMs = TunnelProtocol.DefaultConnectTimeoutMs,
            int authTimeoutMs = TunnelProtocol.DefaultAuthTimeoutMs,
            int keepaliveIntervalMs = TunnelProtocol.DefaultKeepaliveIntervalMs,
            int readIdleTimeoutMs = TunnelProtocol.DefaultReadIdleTimeoutMs,
            int reconnectDelayMs = TunnelProtocol.DefaultReconnectDelayMs,
            int maxConcurrentStreams = TunnelProtocol.MaxConcurrentStreams,
            Action<string> debugLog = null)
        {
            if (string.IsNullOrWhiteSpace(hostAddress))
                throw new ArgumentException("Host address must not be empty.", nameof(hostAddress));
            if (!CuaLinkConfig.IsValidPort(controlPort))
                throw new ArgumentOutOfRangeException(nameof(controlPort), "Control port must be between 1 and 65535.");
            if (!CuaLinkConfig.IsValidPort(localDriverPort))
                throw new ArgumentOutOfRangeException(nameof(localDriverPort), "Local driver port must be between 1 and 65535.");
            if (string.IsNullOrEmpty(token))
                throw new ArgumentException("Token must not be empty.", nameof(token));
            var tokenBytes = Encoding.UTF8.GetBytes(token);
            if (tokenBytes.Length > TunnelProtocol.MaxAuthPayloadBytes)
            {
                Array.Clear(tokenBytes, 0, tokenBytes.Length);
                throw new ArgumentException("Token exceeds maximum length (" + TunnelProtocol.MaxAuthPayloadBytes + " UTF-8 bytes).", nameof(token));
            }
            if (!TunnelTls.IsValidFingerprint(expectedServerCertSha256))
            {
                Array.Clear(tokenBytes, 0, tokenBytes.Length);
                throw new ArgumentException("Expected host certificate SHA-256 fingerprint (64 hex chars) is required.", nameof(expectedServerCertSha256));
            }
            if (connectTimeoutMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(connectTimeoutMs), "Connect timeout must be positive.");
            if (authTimeoutMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(authTimeoutMs), "Auth timeout must be positive.");
            if (keepaliveIntervalMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(keepaliveIntervalMs), "Keepalive interval must be positive.");
            if (readIdleTimeoutMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(readIdleTimeoutMs), "Read idle timeout must be positive.");
            if (reconnectDelayMs < 0)
                throw new ArgumentOutOfRangeException(nameof(reconnectDelayMs), "Reconnect delay must be non-negative.");
            if (maxConcurrentStreams <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxConcurrentStreams), "Max concurrent streams must be positive.");

            _hostAddress = hostAddress.Trim();
            IPAddress.TryParse(_hostAddress, out _parsedHostIp);
            _controlPort = controlPort;
            _localDriverPort = localDriverPort;
            _tokenBytes = tokenBytes;
            _expectedServerCertSha256 = TunnelTls.NormalizeFingerprint(expectedServerCertSha256);
            _log = log ?? (_ => { });
            _onConnectedChanged = onConnectedChanged ?? (_ => { });
            _onAuthFailed = onAuthFailed;
            _debug = new DebugActivityTracker(debugLog);
            _connectTimeoutMs = connectTimeoutMs;
            _authTimeoutMs = authTimeoutMs;
            _keepaliveIntervalMs = keepaliveIntervalMs;
            _readIdleTimeoutMs = readIdleTimeoutMs;
            _reconnectDelayMs = reconnectDelayMs;
            _maxConcurrentStreams = maxConcurrentStreams;
        }

        public void Start()
        {
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(ReverseTunnelClient));
            if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
                throw new InvalidOperationException("ReverseTunnelClient is already started.");

            _cts = new CancellationTokenSource();
            var ct = _cts.Token;
            if (Volatile.Read(ref _disposed) != 0)
            {
                try { _cts.Cancel(); } catch { }
                try { _cts.Dispose(); } catch { }
                Array.Clear(_tokenBytes, 0, _tokenBytes.Length);
                throw new ObjectDisposedException(nameof(ReverseTunnelClient));
            }
            _ = Task.Run(() => RunLoopAsync(ct));
        }

        private async Task RunLoopAsync(CancellationToken ct)
        {
            try
            {
                await RunLoopCoreAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                Array.Clear(_tokenBytes, 0, _tokenBytes.Length);
            }
        }

        private async Task RunLoopCoreAsync(CancellationToken ct)
        {
            string lastRetryError = null;
            int suppressedRetries = 0;
            long lastRetryLogTicks = 0;
            bool loggedInitialConnecting = false;
            long retryLogIntervalTicks = Stopwatch.Frequency * 30L;

            while (!ct.IsCancellationRequested)
            {
                TcpClient tunnelClient = null;
                CancellationTokenSource sessionCts = null;
                TunnelSession session = null;
                bool connected = false;

                try
                {
                    if (!loggedInitialConnecting)
                    {
                        _log("Connecting to " + _hostAddress + ":" + _controlPort);
                        loggedInitialConnecting = true;
                    }
                    tunnelClient = _parsedHostIp != null ? new TcpClient(_parsedHostIp.AddressFamily) : new TcpClient();
                    if (_parsedHostIp != null)
                        await TunnelProtocol.ConnectWithTimeoutAsync(tunnelClient, _parsedHostIp, _controlPort, _connectTimeoutMs, ct).ConfigureAwait(false);
                    else
                        await TunnelProtocol.ConnectWithTimeoutAsync(tunnelClient, _hostAddress, _controlPort, _connectTimeoutMs, ct).ConfigureAwait(false);
                    TunnelProtocol.ConfigureSocket(tunnelClient);

                    sessionCts = TunnelProtocol.CreateLinkedCtsSafe(ct);
                    var sslStream = await TunnelTls.AuthenticateClientAsync(tunnelClient, _hostAddress, _expectedServerCertSha256, _authTimeoutMs, sessionCts.Token).ConfigureAwait(false);
                    session = new TunnelSession(tunnelClient, sslStream, sessionCts, maxConcurrentStreams: _maxConcurrentStreams, halfCloseIdleTimeoutMs: 2500);
                    _activeSession = session;

                    await session.WriteFrameAsync(TunnelFrameType.Auth, 0, _tokenBytes, 0, _tokenBytes.Length, _authTimeoutMs).ConfigureAwait(false);

                    var authResp = await session.ReadFrameAsync(_authTimeoutMs, TunnelProtocol.MaxAuthPayloadBytes).ConfigureAwait(false);
                    if (!authResp.HasValue)
                        throw new IOException("Host closed connection before authentication response.");
                    if (authResp.Value.Type == TunnelFrameType.AuthFailed)
                        throw new UnauthorizedAccessException("Tunnel authentication with host failed. Check TunnelToken in cualink.ini.");
                    if (authResp.Value.Type == TunnelFrameType.Busy)
                        throw new IOException("Host rejected connection: another client is already connected.");
                    if (authResp.Value.Type != TunnelFrameType.AuthOk)
                        throw new InvalidDataException("Unexpected authentication response frame: " + authResp.Value.Type);

                    connected = true;
                    lastRetryError = null;
                    suppressedRetries = 0;
                    lastRetryLogTicks = 0;
                    _log("Connected: " + _hostAddress + ":" + _controlPort + " -> 127.0.0.1:" + _localDriverPort);
                    NotifyConnectedSafe(true);

                    _ = Task.Run(() => KeepaliveLoopAsync(session));

                    while (!session.Token.IsCancellationRequested)
                    {
                        var frame = await session.ReadFrameAsync(_readIdleTimeoutMs).ConfigureAwait(false);
                        if (!frame.HasValue) break;

                        if (session.TryHandleStreamFrame(frame.Value))
                            continue;

                        switch (frame.Value.Type)
                        {
                            case TunnelFrameType.Open:
                                HandleOpenFrame(session, frame.Value.StreamId);
                                break;

                            case TunnelFrameType.Ping:
                                session.SendPongCoalesced();
                                break;

                            case TunnelFrameType.Pong:
                                if (_debug.IsEnabled)
                                {
                                    long rttMs = session.ConsumePingRttMs();
                                    _debug.Emit(rttMs >= 0
                                        ? "[keepalive] PONG rtt=" + rttMs.ToString(CultureInfo.InvariantCulture) + "ms"
                                        : "[keepalive] PONG");
                                }
                                break;
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (UnauthorizedAccessException ex)
                {
                    _log("Authentication error: " + ex.Message);
                    try { _onAuthFailed?.Invoke(ex.Message); } catch { }
                    break;
                }
                catch (AuthenticationException ex)
                {
                    _log("TLS verification error: " + ex.Message);
                    try { _onAuthFailed?.Invoke(ex.Message); } catch { }
                    break;
                }
                catch (Exception ex)
                {
                    long now = Stopwatch.GetTimestamp();
                    if (!string.Equals(ex.Message, lastRetryError, StringComparison.Ordinal))
                    {
                        lastRetryError = ex.Message;
                        suppressedRetries = 0;
                        lastRetryLogTicks = now;
                        _log("Connect/retry: " + ex.Message);
                    }
                    else
                    {
                        suppressedRetries++;
                        if (now - lastRetryLogTicks >= retryLogIntervalTicks)
                        {
                            lastRetryLogTicks = now;
                            _log("Connect/retry (" + (suppressedRetries + 1).ToString(CultureInfo.InvariantCulture) + " attempts): " + ex.Message);
                        }
                    }
                }
                finally
                {
                    if (connected && !ct.IsCancellationRequested)
                    {
                        loggedInitialConnecting = false;
                        NotifyConnectedSafe(false);
                        _log("Tunnel disconnected (waiting for reconnect)");
                    }

                    if (session != null)
                    {
                        if (ReferenceEquals(_activeSession, session))
                            _activeSession = null;
                        session.Abort();
                    }
                    else
                    {
                        try { sessionCts?.Cancel(); } catch { }
                        TunnelProtocol.CloseQuietly(tunnelClient);
                    }
                    try { sessionCts?.Dispose(); } catch { }
                }

                if (!ct.IsCancellationRequested && _reconnectDelayMs > 0)
                {
                    try { await Task.Delay(_reconnectDelayMs, ct).ConfigureAwait(false); } catch { break; }
                }
            }
        }

        private void NotifyConnectedSafe(bool connected)
        {
            try { _onConnectedChanged(connected); } catch { }
        }

        private void HandleOpenFrame(TunnelSession session, uint streamId)
        {
            if (streamId == 0) return;

            McpStreamInspector inspector = null;
            Stopwatch sw = null;
            Action<byte[], int, int> onTunnelData = null;

            if (_debug.IsEnabled)
            {
                sw = Stopwatch.StartNew();
                inspector = _debug.CreateInspector(streamId);
                onTunnelData = inspector.OnRequestBytes;
            }

            if (!session.TryRegisterStream(streamId, null, out BoundedStreamWriter writer, replaceExisting: true, onTunnelData: onTunnelData, trackRelayLifetime: true))
            {
                _debug.Emit("[stream#" + streamId.ToString(CultureInfo.InvariantCulture) + "] REJECTED reason=max_streams");
                session.SendCloseBestEffort(streamId);
                return;
            }

            _debug.Emit("[stream#" + streamId.ToString(CultureInfo.InvariantCulture) + "] OPEN");
            _ = Task.Run(() => OpenLocalDriverStreamAsync(session, streamId, writer, inspector, sw));
        }

        private async Task KeepaliveLoopAsync(TunnelSession session)
        {
            try
            {
                while (!session.Token.IsCancellationRequested)
                {
                    await Task.Delay(_keepaliveIntervalMs, session.Token).ConfigureAwait(false);
                    if (_debug.IsEnabled)
                    {
                        session.MarkPingSent();
                        _debug.Emit("[keepalive] PING");
                    }
                    await session.WriteFrameAsync(TunnelFrameType.Ping, 0, null, 0, 0).ConfigureAwait(false);
                }
            }
            catch
            {
                // WriteFrameAsync already aborts the session on I/O failure; Task.Delay throws on cancel.
            }
        }

        private async Task OpenLocalDriverStreamAsync(
            TunnelSession session,
            uint streamId,
            BoundedStreamWriter writer,
            McpStreamInspector inspector,
            Stopwatch sw)
        {
            TcpClient localClient = null;
            bool attached = false;
            string closeReason = null;
            try
            {
                localClient = new TcpClient { NoDelay = true };
                try
                {
                    using (var connectCts = TunnelProtocol.CreateLinkedCtsSafe(session.Token))
                    {
                        writer.SetCloseRequestedCallback(() => { try { connectCts.Cancel(); } catch { } });
                        try
                        {
                            await TunnelProtocol.ConnectWithTimeoutAsync(localClient, IPAddress.Loopback, _localDriverPort, _connectTimeoutMs, connectCts.Token).ConfigureAwait(false);
                        }
                        finally
                        {
                            writer.SetCloseRequestedCallback(null);
                        }
                    }
                }
                catch (Exception ex)
                {
                    closeReason = writer.IsClosed ? "closed_before_attach" : "local_connect_fail";
                    _debug.Emit("[stream#" + streamId.ToString(CultureInfo.InvariantCulture) + "] LOCAL_CONNECT_FAIL 127.0.0.1:" + _localDriverPort.ToString(CultureInfo.InvariantCulture) + " " + McpStreamInspector.SanitizeInline(ex.Message, 120));
                    return;
                }

                var localStream = localClient.GetStream();

                // If Close arrived while connecting, discard socket immediately without entering read loop.
                if (!writer.TryAttachClient(localClient))
                {
                    closeReason = "closed_before_attach";
                    TunnelProtocol.CloseQuietly(localClient);
                    return;
                }
                attached = true;

                Action<byte[], int, int> onLocalRead = inspector != null ? (Action<byte[], int, int>)inspector.OnResponseBytes : null;
                await session.RelayLocalToTunnelAsync(streamId, localClient, writer, onLocalRead, localStream).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                closeReason = "relay_error(" + ex.GetType().Name + ")";
            }
            finally
            {
                bool preserveReason = closeReason == "local_connect_fail" || closeReason == "closed_before_attach";
                Action cleanupUnattached = !attached
                    ? (Action)(() =>
                    {
                        writer.Close();
                        TunnelProtocol.CloseQuietly(localClient);
                    })
                    : null;
                await session.FinalizeLocalStreamAsync(streamId, writer, inspector, sw, closeReason, preserveReason, cleanupUnattached).ConfigureAwait(false);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            var cts = _cts;
            try { cts?.Cancel(); } catch { }
            _activeSession?.Abort();
            try { cts?.Dispose(); } catch { }
            if (Volatile.Read(ref _started) == 0)
                Array.Clear(_tokenBytes, 0, _tokenBytes.Length);
        }
    }
}

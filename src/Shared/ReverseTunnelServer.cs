using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    public sealed class ReverseTunnelServer : IDisposable
    {
        private static readonly byte[] Http503NoClientBytes = BuildHttp503Bytes("CuaLink: target PC is not connected.\r\n");
        private static readonly byte[] Http503MaxStreamsBytes = BuildHttp503Bytes("CuaLink: maximum concurrent streams reached.\r\n");

        public const int DefaultAuthFailureThreshold = 5;
        public const int DefaultAuthBackoffBaseMs = 2000;
        public const int DefaultAuthBackoffMaxMs = 60000;
        private const int MaxTrackedAuthFailureIps = 1024;
        private const long AuthFailureResetWindowMs = 5 * 60 * 1000;

        private struct AuthFailureRecord
        {
            public int Failures;
            public long LastFailureMs;
            public long BlockedUntilMs;
        }

        private readonly int _controlPort;
        private readonly int _forwardPort;
        private readonly IPAddress _bindAddress;
        private readonly byte[] _expectedTokenBytes;
        private readonly X509Certificate2 _serverCertificate;
        private readonly Action<string> _log;
        private readonly Action<bool, string> _onConnectionChanged;
        private readonly DebugActivityTracker _debug;
        private readonly int _authTimeoutMs;
        private readonly int _readIdleTimeoutMs;
        private readonly int _sessionProbeTimeoutMs;
        private readonly int _maxConcurrentStreams;
        private readonly int _authFailureThreshold;
        private readonly int _authBackoffBaseMs;
        private readonly int _authBackoffMaxMs;
        private readonly BootstrapService _bootstrap;

        private volatile TcpListener _controlListener;
        private volatile TcpListener _forwardListener;
        private volatile CancellationTokenSource _cts;
        private int _started;
        private int _disposed;

        private readonly object _sessionLock = new object();
        private readonly object _notifyLock = new object();
        private readonly object _pendingAuthLock = new object();
        private readonly object _authFailureLock = new object();
        private readonly Dictionary<IPAddress, int> _pendingAuthByIp = new Dictionary<IPAddress, int>();
        private readonly Dictionary<IPAddress, AuthFailureRecord> _authFailuresByIp = new Dictionary<IPAddress, AuthFailureRecord>();
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private readonly SemaphoreSlim _http503RejectSlots = new SemaphoreSlim(8, 8);
        private TunnelSession _activeSession;
        private string _activeSessionRemoteEp;
        private int _pendingAuthCount;
        private int _nextStreamId;

        public int BoundControlPort => (_controlListener?.LocalEndpoint as IPEndPoint)?.Port ?? _controlPort;
        public int BoundForwardPort => (_forwardListener?.LocalEndpoint as IPEndPoint)?.Port ?? _forwardPort;

        public bool IsClientConnected
        {
            get
            {
                TunnelSession session;
                lock (_sessionLock)
                {
                    session = _activeSession;
                }
                return session != null && session.IsReady && session.IsConnected;
            }
        }

        public ReverseTunnelServer(
            int controlPort,
            int forwardPort,
            string token,
            X509Certificate2 serverCertificate,
            Action<string> log,
            Action<bool, string> onConnectionChanged,
            int authTimeoutMs = TunnelProtocol.DefaultAuthTimeoutMs,
            int readIdleTimeoutMs = TunnelProtocol.DefaultReadIdleTimeoutMs,
            int maxConcurrentStreams = TunnelProtocol.MaxConcurrentStreams,
            Action<string> debugLog = null,
            BootstrapService bootstrap = null,
            int sessionProbeTimeoutMs = TunnelProtocol.DefaultSessionProbeTimeoutMs,
            IPAddress bindAddress = null,
            int authFailureThreshold = DefaultAuthFailureThreshold,
            int authBackoffBaseMs = DefaultAuthBackoffBaseMs,
            int authBackoffMaxMs = DefaultAuthBackoffMaxMs)
        {
            if (controlPort < 0 || controlPort > 65535)
                throw new ArgumentOutOfRangeException(nameof(controlPort), "Control port must be between 0 and 65535.");
            if (forwardPort < 0 || forwardPort > 65535)
                throw new ArgumentOutOfRangeException(nameof(forwardPort), "Forward port must be between 0 and 65535.");
            if (string.IsNullOrEmpty(token))
                throw new ArgumentException("Token must not be empty.", nameof(token));
            var expectedTokenBytes = Encoding.UTF8.GetBytes(token);
            if (expectedTokenBytes.Length > TunnelProtocol.MaxAuthPayloadBytes)
            {
                Array.Clear(expectedTokenBytes, 0, expectedTokenBytes.Length);
                throw new ArgumentException("Token exceeds maximum length (" + TunnelProtocol.MaxAuthPayloadBytes + " UTF-8 bytes).", nameof(token));
            }
            if (serverCertificate == null)
                throw new ArgumentNullException(nameof(serverCertificate), "TLS server certificate is required.");
            if (authTimeoutMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(authTimeoutMs), "Auth timeout must be positive.");
            if (readIdleTimeoutMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(readIdleTimeoutMs), "Read idle timeout must be positive.");
            if (maxConcurrentStreams <= 0)
                throw new ArgumentOutOfRangeException(nameof(maxConcurrentStreams), "Max concurrent streams must be positive.");
            if (sessionProbeTimeoutMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(sessionProbeTimeoutMs), "Session probe timeout must be positive.");
            if (authFailureThreshold <= 0)
                throw new ArgumentOutOfRangeException(nameof(authFailureThreshold), "Auth failure threshold must be positive.");
            if (authBackoffBaseMs <= 0)
                throw new ArgumentOutOfRangeException(nameof(authBackoffBaseMs), "Auth backoff base must be positive.");
            if (authBackoffMaxMs < authBackoffBaseMs)
                throw new ArgumentOutOfRangeException(nameof(authBackoffMaxMs), "Auth backoff max must be >= base.");

            _controlPort = controlPort;
            _forwardPort = forwardPort;
            _bindAddress = bindAddress ?? IPAddress.Any;
            _expectedTokenBytes = expectedTokenBytes;
            _serverCertificate = serverCertificate;
            _log = log ?? (_ => { });
            _onConnectionChanged = onConnectionChanged ?? ((_, __) => { });
            _debug = new DebugActivityTracker(debugLog);
            _authTimeoutMs = authTimeoutMs;
            _readIdleTimeoutMs = readIdleTimeoutMs;
            _sessionProbeTimeoutMs = sessionProbeTimeoutMs;
            _maxConcurrentStreams = maxConcurrentStreams;
            _authFailureThreshold = authFailureThreshold;
            _authBackoffBaseMs = authBackoffBaseMs;
            _authBackoffMaxMs = authBackoffMaxMs;
            _bootstrap = bootstrap;
        }

        public void Start()
        {
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(ReverseTunnelServer));
            if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
                throw new InvalidOperationException("ReverseTunnelServer is already started.");

            try
            {
                _cts = new CancellationTokenSource();

                _controlListener = new TcpListener(_bindAddress, _controlPort);
                _controlListener.ExclusiveAddressUse = true;
                _controlListener.Start();

                _forwardListener = new TcpListener(IPAddress.Loopback, _forwardPort);
                _forwardListener.ExclusiveAddressUse = true;
                _forwardListener.Start();

                string bindPrefix = _bindAddress.Equals(IPAddress.Any) ? "" : _bindAddress.ToString();
                _log("Listening " + bindPrefix + ":" + BoundControlPort + " -> 127.0.0.1:" + BoundForwardPort);

                var ct = _cts.Token;
                if (Volatile.Read(ref _disposed) != 0)
                {
                    Dispose();
                    throw new ObjectDisposedException(nameof(ReverseTunnelServer));
                }
                _ = Task.Run(() => AcceptControlLoopAsync(ct));
                _ = Task.Run(() => AcceptForwardLoopAsync(ct));
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        private async Task AcceptControlLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client = null;
                try
                {
                    client = await _controlListener.AcceptTcpClientAsync().ConfigureAwait(false);
                    TunnelProtocol.ConfigureSocket(client);
                    var remoteIpEndPoint = client.Client.RemoteEndPoint as IPEndPoint;
                    var remoteEp = remoteIpEndPoint?.ToString() ?? client.Client.RemoteEndPoint?.ToString() ?? "unknown";
                    var remoteIp = NormalizeIpAddress(remoteIpEndPoint?.Address);
                    if (IsIpAuthBlocked(remoteIp, out long remainingMs))
                    {
                        _log("[WARN] Rejected control connection (auth failure backoff " + remainingMs.ToString(CultureInfo.InvariantCulture) + "ms remaining): " + remoteEp);
                        TunnelProtocol.CloseQuietly(client);
                        continue;
                    }
                    if (!TryAcquirePendingAuthSlot(remoteIp))
                    {
                        _log("[WARN] Rejected control connection (too many pending auth connections): " + remoteEp);
                        TunnelProtocol.CloseQuietly(client);
                        continue;
                    }
                    _ = Task.Run(() => HandleControlSessionAsync(client, remoteEp, remoteIp, ct));
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception) when (ct.IsCancellationRequested)
                {
                    TunnelProtocol.CloseQuietly(client);
                    break;
                }
                catch (Exception ex)
                {
                    TunnelProtocol.CloseQuietly(client);
                    _log("Control accept error: " + ex.Message);
                }
            }
        }

        private async Task HandleControlSessionAsync(TcpClient client, string remoteEp, IPAddress remoteIp, CancellationToken serverCt)
        {
            CancellationTokenSource sessionCts = null;
            TunnelSession session = null;
            bool pendingAuthHeld = true;
            bool replacedConnectedSession = false;
            Action releasePendingAuthOnce = () =>
            {
                if (pendingAuthHeld)
                {
                    pendingAuthHeld = false;
                    ReleasePendingAuthSlot(remoteIp);
                }
            };

            try
            {
                sessionCts = TunnelProtocol.CreateLinkedCtsSafe(serverCt);
                var bootstrap = _bootstrap;
                System.IO.Stream controlStream;
                int preAuthDeadlineMs = bootstrap == null
                    ? _authTimeoutMs
                    : Math.Max(_authTimeoutMs, BootstrapService.PeekTimeoutMs);

                using (var preAuthCts = TunnelProtocol.CreateLinkedCtsSafe(sessionCts.Token))
                {
                    preAuthCts.CancelAfter(preAuthDeadlineMs);
                    var preAuthCt = preAuthCts.Token;

                    if (bootstrap == null)
                    {
                        controlStream = await TunnelTls.AuthenticateServerAsync(client, _serverCertificate, preAuthDeadlineMs, preAuthCt).ConfigureAwait(false);
                    }
                    else
                    {
                        var rawStream = client.GetStream();
                        int first = await ReadFirstByteAsync(client, rawStream, BootstrapService.PeekTimeoutMs, preAuthCt).ConfigureAwait(false);
                        if (first < 0)
                            return;
                        var initialWrapped = new PrependByteStream(rawStream, new[] { (byte)first });
                        if (first == 'G')
                        {
                            // Reject plaintext HTTP immediately while remaining bounded by _pendingAuthCount (no bootstrap slot, no 2s drain).
                            await bootstrap.WriteImmediateRejectAsync(client, initialWrapped, preAuthCt, releasePendingAuthOnce).ConfigureAwait(false);
                            return;
                        }
                        if (first != 0x16)
                        {
                            try { initialWrapped.Dispose(); } catch { }
                            return;
                        }

                        var ssl = await TunnelTls.AuthenticateServerAsync(client, initialWrapped, _serverCertificate, preAuthDeadlineMs, preAuthCt).ConfigureAwait(false);
                        var firstApp = new byte[1];
                        int got;
                        try
                        {
                            got = await TunnelProtocol.RunSocketIoWithTimeoutAsync(
                                client, preAuthDeadlineMs, "TLS first byte read timed out", preAuthCt,
                                token => ssl.ReadAsync(firstApp, 0, 1, token)).ConfigureAwait(false);
                        }
                        catch
                        {
                            try { ssl.Dispose(); } catch { }
                            throw;
                        }
                        if (got != 1)
                        {
                            try { ssl.Dispose(); } catch { }
                            return;
                        }
                        var wrapped = new PrependByteStream(ssl, firstApp);
                        if (firstApp[0] == 'G')
                        {
                            if (bootstrap.State != BootstrapState.Active)
                            {
                                await bootstrap.WriteImmediateRejectAsync(client, wrapped, preAuthCt, releasePendingAuthOnce).ConfigureAwait(false);
                                return;
                            }
                            releasePendingAuthOnce();
                            await RunBootstrapAsync(bootstrap, client, wrapped, true, remoteEp, remoteIp, sessionCts.Token).ConfigureAwait(false);
                            return;
                        }
                        if (firstApp[0] != (byte)TunnelFrameType.Auth)
                        {
                            try { wrapped.Dispose(); } catch { }
                            return;
                        }
                        controlStream = wrapped;
                    }
                    session = new TunnelSession(client, controlStream, sessionCts, maxConcurrentStreams: _maxConcurrentStreams, halfCloseIdleTimeoutMs: 350, requireActivation: true);

                    TunnelFrame? authFrame;
                    using (TunnelProtocol.SafeRegister(preAuthCt, () => session.Abort()))
                    {
                        authFrame = await session.ReadFrameAsync(preAuthDeadlineMs, TunnelProtocol.MaxAuthPayloadBytes).ConfigureAwait(false);
                    }
                    bool authMatched = false;
                    if (authFrame.HasValue)
                    {
                        try
                        {
                            authMatched = authFrame.Value.Type == TunnelFrameType.Auth &&
                                TunnelProtocol.FixedTimeEquals(authFrame.Value.Payload, _expectedTokenBytes);
                        }
                        finally
                        {
                            if (authFrame.Value.Payload.Length > 0)
                                Array.Clear(authFrame.Value.Payload, 0, authFrame.Value.Payload.Length);
                        }
                    }
                    if (!authMatched)
                    {
                        RecordAuthFailure(remoteIp);
                        _log("Rejected connection due to authentication failure: " + remoteEp);
                        if (authFrame.HasValue)
                        {
                            try
                            {
                                await session.WriteFrameAsync(TunnelFrameType.AuthFailed, 0, null, 0, 0, _authTimeoutMs).ConfigureAwait(false);
                                await DrainRejectFrameAsync(client, session.ControlStream, sessionCts.Token).ConfigureAwait(false);
                            }
                            catch { }
                        }
                        return;
                    }
                    ClearAuthFailures(remoteIp);
                }

                bootstrap?.DisableAfterTunnelAuth();

                // Keep pending-auth slot held through TryReserveSessionAsync and Busy reject-drain
                // so a peer with TunnelToken cannot accumulate unbounded concurrent Busy sessions.
                var reserveResult = await TryReserveSessionAsync(session, remoteEp, sessionCts.Token).ConfigureAwait(false);
                replacedConnectedSession = reserveResult.ReplacedConnectedSession;
                if (!reserveResult.Reserved)
                {
                    if (!string.IsNullOrEmpty(reserveResult.RejectReason))
                    {
                        _log(reserveResult.RejectReason);
                        try
                        {
                            await session.WriteFrameAsync(TunnelFrameType.Busy, 0, null, 0, 0, _authTimeoutMs).ConfigureAwait(false);
                            await DrainRejectFrameAsync(client, session.ControlStream, sessionCts.Token).ConfigureAwait(false);
                        }
                        catch { }
                    }
                    return;
                }

                releasePendingAuthOnce();

                // Send AuthOk before exposing session to forward streams so Open frames can never overtake AuthOk.
                await session.WriteFrameAsync(TunnelFrameType.AuthOk, 0, null, 0, 0, _authTimeoutMs).ConfigureAwait(false);
                if (!TryMarkSessionReady(session))
                    return;
                _log("Client connected: " + remoteEp + " -> 127.0.0.1:" + BoundForwardPort);
                NotifyConnectionStateIfCurrent(session, true, remoteEp);

                while (!session.Token.IsCancellationRequested)
                {
                    var frame = await session.ReadFrameAsync(_readIdleTimeoutMs).ConfigureAwait(false);
                    if (!frame.HasValue) break;

                    if (session.TryHandleStreamFrame(frame.Value))
                        continue;

                    if (frame.Value.Type == TunnelFrameType.Ping)
                    {
                        _debug.Emit("[keepalive] PING");
                        session.SendPongCoalesced();
                    }
                    else if (frame.Value.Type == TunnelFrameType.Pong)
                    {
                        _debug.Emit("[keepalive] PONG");
                        session.NotifyPongReceived();
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (TimeoutException)
            {
                if (session == null || !session.Token.IsCancellationRequested)
                    _log("Client read timeout (" + remoteEp + ")");
            }
            catch (Exception ex)
            {
                if (session == null || !session.Token.IsCancellationRequested)
                    _log("Client disconnected (" + remoteEp + "): " + ex.Message);
            }
            finally
            {
                if (session != null)
                {
                    bool shouldNotifyDisconnect = session.IsReady || replacedConnectedSession;
                    session.Abort();
                    ClearActiveSessionIfMatches(session, shouldNotifyDisconnect);
                }
                else
                {
                    if (sessionCts != null) { try { sessionCts.Cancel(); } catch { } }
                    TunnelProtocol.CloseQuietly(client);
                }
                releasePendingAuthOnce();
                if (sessionCts != null) { try { sessionCts.Dispose(); } catch { } }
            }
        }

        /// <summary>Asynchronously reads the first byte to multiplex HTTP vs TLS without blocking a thread-pool thread.</summary>
        private static async Task<int> ReadFirstByteAsync(TcpClient client, System.IO.Stream stream, int timeoutMs, CancellationToken ct)
        {
            var buf = new byte[1];
            try
            {
                int n = await TunnelProtocol.RunSocketIoWithTimeoutAsync(
                    client,
                    timeoutMs,
                    "Initial protocol byte read timed out",
                    ct,
                    token => stream.ReadAsync(buf, 0, 1, token)).ConfigureAwait(false);
                return n == 1 ? buf[0] : -1;
            }
            catch
            {
                return -1;
            }
        }

        private bool IsIpAuthBlocked(IPAddress remoteIp, out long remainingMs)
        {
            remainingMs = 0;
            if (remoteIp == null) return false;
            long now = _clock.ElapsedMilliseconds;
            lock (_authFailureLock)
            {
                if (_authFailuresByIp.TryGetValue(remoteIp, out AuthFailureRecord rec))
                {
                    if (rec.BlockedUntilMs > now)
                    {
                        remainingMs = rec.BlockedUntilMs - now;
                        return true;
                    }
                    if (now - rec.LastFailureMs >= AuthFailureResetWindowMs)
                        _authFailuresByIp.Remove(remoteIp);
                }
            }
            return false;
        }

        private void RecordAuthFailure(IPAddress remoteIp)
        {
            if (remoteIp == null) return;
            long now = _clock.ElapsedMilliseconds;
            lock (_authFailureLock)
            {
                if (_authFailuresByIp.Count >= MaxTrackedAuthFailureIps && !_authFailuresByIp.ContainsKey(remoteIp))
                {
                    var expired = new List<IPAddress>();
                    foreach (var kv in _authFailuresByIp)
                    {
                        if (kv.Value.BlockedUntilMs <= now && now - kv.Value.LastFailureMs >= AuthFailureResetWindowMs)
                            expired.Add(kv.Key);
                    }
                    for (int i = 0; i < expired.Count; i++)
                        _authFailuresByIp.Remove(expired[i]);

                    if (_authFailuresByIp.Count >= MaxTrackedAuthFailureIps)
                    {
                        EvictOldestAuthFailureEntry(now);
                    }
                }

                _authFailuresByIp.TryGetValue(remoteIp, out AuthFailureRecord rec);
                if (rec.LastFailureMs > 0 && now - rec.LastFailureMs >= AuthFailureResetWindowMs)
                    rec.Failures = 0;

                rec.Failures++;
                rec.LastFailureMs = now;
                if (rec.Failures >= _authFailureThreshold)
                {
                    int shift = Math.Min(rec.Failures - _authFailureThreshold, 10);
                    long delay = (long)_authBackoffBaseMs << shift;
                    if (delay > _authBackoffMaxMs || delay <= 0)
                        delay = _authBackoffMaxMs;
                    rec.BlockedUntilMs = now + delay;
                }
                _authFailuresByIp[remoteIp] = rec;
            }
        }

        private void EvictOldestAuthFailureEntry(long now)
        {
            IPAddress victimUnblocked = null;
            long victimUnblockedTime = long.MaxValue;
            IPAddress victimAny = null;
            long victimAnyTime = long.MaxValue;
            foreach (var kv in _authFailuresByIp)
            {
                if (kv.Value.LastFailureMs < victimAnyTime)
                {
                    victimAnyTime = kv.Value.LastFailureMs;
                    victimAny = kv.Key;
                }
                if (kv.Value.BlockedUntilMs <= now && kv.Value.LastFailureMs < victimUnblockedTime)
                {
                    victimUnblockedTime = kv.Value.LastFailureMs;
                    victimUnblocked = kv.Key;
                }
            }
            var victim = victimUnblocked ?? victimAny;
            if (victim != null)
                _authFailuresByIp.Remove(victim);
        }

        private void ClearAuthFailures(IPAddress remoteIp)
        {
            if (remoteIp == null) return;
            lock (_authFailureLock)
            {
                _authFailuresByIp.Remove(remoteIp);
            }
        }

        private bool TryAcquirePendingAuthSlot(IPAddress remoteIp)
        {
            lock (_pendingAuthLock)
            {
                if (_pendingAuthCount >= TunnelProtocol.MaxPendingAuthConnections)
                    return false;
                if (remoteIp != null)
                {
                    _pendingAuthByIp.TryGetValue(remoteIp, out int perIp);
                    if (perIp >= TunnelProtocol.MaxPendingAuthConnectionsPerIp)
                        return false;
                    _pendingAuthByIp[remoteIp] = perIp + 1;
                }
                _pendingAuthCount++;
                return true;
            }
        }

        private void ReleasePendingAuthSlot(IPAddress remoteIp)
        {
            lock (_pendingAuthLock)
            {
                if (_pendingAuthCount > 0)
                    _pendingAuthCount--;
                if (remoteIp != null && _pendingAuthByIp.TryGetValue(remoteIp, out int perIp))
                {
                    if (perIp <= 1)
                        _pendingAuthByIp.Remove(remoteIp);
                    else
                        _pendingAuthByIp[remoteIp] = perIp - 1;
                }
            }
        }

        private async Task RunBootstrapAsync(BootstrapService bootstrap, TcpClient client, System.IO.Stream stream, bool isTls, string remoteEp, IPAddress remoteIp, CancellationToken ct)
        {
            var ipKey = remoteIp?.ToString() ?? remoteEp;
            if (!await bootstrap.TryEnterConnectionAsync(ipKey, ct).ConfigureAwait(false))
            {
                _log("[WARN] Rejected bootstrap connection (too many bootstrap connections): " + remoteEp);
                try { stream.Dispose(); } catch { }
                TunnelProtocol.CloseQuietly(client);
                return;
            }
            int slotReleased = 0;
            Action releaseSlotOnce = () =>
            {
                if (Interlocked.Exchange(ref slotReleased, 1) == 0)
                    bootstrap.ExitConnection(ipKey);
            };
            try
            {
                await bootstrap.HandleConnectionAsync(client, stream, isTls, ipKey, ct, releaseSlotOnce).ConfigureAwait(false);
            }
            finally
            {
                releaseSlotOnce();
            }
        }

        private static async Task DrainRejectFrameAsync(TcpClient client, System.IO.Stream stream, CancellationToken ct)
        {
            try
            {
                var buf = new byte[1];
                await TunnelProtocol.RunSocketIoWithTimeoutAsync(
                    client,
                    80,
                    "Reject drain timed out",
                    ct,
                    async token => await stream.ReadAsync(buf, 0, 1, token).ConfigureAwait(false)).ConfigureAwait(false);
            }
            catch
            {
                // Expected when peer reads reject frame and closes, or 80ms timeout expires.
            }
        }

        private static IPAddress NormalizeIpAddress(IPAddress address)
        {
            if (address == null) return null;
            return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        }

        private struct ReserveSessionResult
        {
            public bool Reserved;
            public string RejectReason;
            public bool ReplacedConnectedSession;
        }

        private async Task<ReserveSessionResult> TryReserveSessionAsync(
            TunnelSession newSession,
            string remoteEp,
            CancellationToken ct)
        {
            TunnelSession verifiedDeadSession = null;

            for (int attempt = 0; attempt < 2; attempt++)
            {
                TunnelSession oldSession;
                string oldRemoteEp;
                bool needProbe = false;
                bool replacedConnected = false;

                lock (_sessionLock)
                {
                    if (Volatile.Read(ref _disposed) != 0 || newSession.Token.IsCancellationRequested)
                        return new ReserveSessionResult { Reserved = false };

                    oldSession = _activeSession;
                    oldRemoteEp = _activeSessionRemoteEp;

                    if (oldSession != null && oldSession.IsConnected && !ReferenceEquals(oldSession, verifiedDeadSession))
                    {
                        if (!oldSession.IsReady || attempt > 0)
                        {
                            return new ReserveSessionResult
                            {
                                Reserved = false,
                                RejectReason = "[WARN] Rejected duplicate client from " + remoteEp + " while active session from " + (oldRemoteEp ?? "unknown") + " is connected."
                            };
                        }
                        needProbe = true;
                    }
                    else
                    {
                        replacedConnected = oldSession != null && oldSession.IsReady;
                        _activeSession = newSession;
                        _activeSessionRemoteEp = remoteEp;
                    }
                }

                if (needProbe)
                {
                    bool alive = await oldSession.ProbeAliveAsync(_sessionProbeTimeoutMs, ct).ConfigureAwait(false);
                    if (alive)
                    {
                        return new ReserveSessionResult
                        {
                            Reserved = false,
                            RejectReason = "[WARN] Rejected duplicate client from " + remoteEp + " while active session from " + (oldRemoteEp ?? "unknown") + " is connected."
                        };
                    }
                    verifiedDeadSession = oldSession;
                    continue;
                }

                if (oldSession != null)
                {
                    _log(ReferenceEquals(oldSession, verifiedDeadSession)
                        ? "[WARN] Replaced unresponsive session: " + (oldRemoteEp ?? "unknown") + " -> " + remoteEp
                        : "[WARN] Session replaced: " + (oldRemoteEp ?? "unknown") + " -> " + remoteEp);
                    oldSession.Abort();
                }

                return new ReserveSessionResult
                {
                    Reserved = true,
                    ReplacedConnectedSession = replacedConnected
                };
            }

            return new ReserveSessionResult
            {
                Reserved = false,
                RejectReason = "[WARN] Rejected duplicate client from " + remoteEp + " while another session is active."
            };
        }

        private bool TryMarkSessionReady(TunnelSession session)
        {
            lock (_sessionLock)
            {
                if (Volatile.Read(ref _disposed) != 0 ||
                    !ReferenceEquals(_activeSession, session) ||
                    session.Token.IsCancellationRequested)
                    return false;

                session.MarkReady();
                return true;
            }
        }

        private void ClearActiveSessionIfMatches(TunnelSession session, bool notifyDisconnect)
        {
            bool cleared = false;
            lock (_sessionLock)
            {
                if (ReferenceEquals(_activeSession, session))
                {
                    _activeSession = null;
                    _activeSessionRemoteEp = null;
                    cleared = true;
                }
            }
            if (cleared && notifyDisconnect)
            {
                _log("Client disconnected (waiting for reconnect)");
                NotifyConnectionStateIfCurrent(null, false, "");
            }
        }

        private void NotifyConnectionStateIfCurrent(TunnelSession expectedSession, bool connected, string remoteEp)
        {
            lock (_notifyLock)
            {
                bool stillMatches;
                lock (_sessionLock)
                {
                    stillMatches = ReferenceEquals(_activeSession, expectedSession);
                }
                if (stillMatches)
                {
                    try { _onConnectionChanged(connected, remoteEp); } catch { }
                }
            }
        }

        private async Task AcceptForwardLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient localClient = null;
                try
                {
                    localClient = await _forwardListener.AcceptTcpClientAsync().ConfigureAwait(false);
                    localClient.NoDelay = true;
                    _ = Task.Run(() => HandleForwardClientAsync(localClient, ct));
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (Exception) when (ct.IsCancellationRequested)
                {
                    TunnelProtocol.CloseQuietly(localClient);
                    break;
                }
                catch (Exception ex)
                {
                    TunnelProtocol.CloseQuietly(localClient);
                    _log("MCP accept error: " + ex.Message);
                }
            }
        }

        private uint NextStreamId()
        {
            uint id;
            do
            {
                id = unchecked((uint)Interlocked.Increment(ref _nextStreamId));
            }
            while (id == 0);
            return id;
        }

        private async Task HandleForwardClientAsync(TcpClient localClient, CancellationToken serverCt)
        {
            TunnelSession session;
            lock (_sessionLock)
            {
                session = _activeSession;
            }

            if (session == null || !session.IsReady || session.Token.IsCancellationRequested)
            {
                _debug.Emit("[stream#0] REJECTED reason=no_client");
                await WriteHttp503AndCloseAsync(localClient, Http503NoClientBytes, serverCt).ConfigureAwait(false);
                return;
            }

            uint streamId = NextStreamId();
            McpStreamInspector inspector = null;
            Stopwatch sw = null;
            Action<byte[], int, int> onTunnelData = null;

            if (_debug.IsEnabled)
            {
                sw = Stopwatch.StartNew();
                inspector = _debug.CreateInspector(streamId);
                onTunnelData = inspector.OnResponseBytes;
            }

            NetworkStream localStream;
            try
            {
                localStream = localClient.GetStream();
            }
            catch
            {
                TunnelProtocol.CloseQuietly(localClient);
                return;
            }

            if (!session.TryRegisterStream(streamId, localClient, out BoundedStreamWriter writer, onTunnelData: onTunnelData, trackRelayLifetime: true))
            {
                bool aborted = session.Token.IsCancellationRequested;
                _debug.Emit("[stream#" + streamId.ToString(CultureInfo.InvariantCulture) + "] REJECTED reason=" + (aborted ? "session_aborted" : "max_streams"));
                await WriteHttp503AndCloseAsync(localClient, aborted ? Http503NoClientBytes : Http503MaxStreamsBytes, serverCt).ConfigureAwait(false);
                return;
            }

            if (_debug.IsEnabled)
            {
                long idleMs = _debug.GetIdleSinceLastActivityMs();
                var openMsg = "[stream#" + streamId.ToString(CultureInfo.InvariantCulture) + "] OPEN";
                if (idleMs >= 0)
                    openMsg += " idle=" + idleMs.ToString(CultureInfo.InvariantCulture) + "ms";
                _debug.Emit(openMsg);
            }

            string closeReason = null;
            try
            {
                await session.WriteFrameAsync(TunnelFrameType.Open, streamId, null, 0, 0).ConfigureAwait(false);
                Action<byte[], int, int> onLocalRead = inspector != null ? (Action<byte[], int, int>)inspector.OnRequestBytes : null;
                await session.RelayLocalToTunnelAsync(streamId, localClient, writer, onLocalRead, localStream).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                closeReason = "relay_error(" + ex.GetType().Name + ")";
            }
            finally
            {
                await session.FinalizeLocalStreamAsync(streamId, writer, inspector, sw, closeReason).ConfigureAwait(false);
            }
        }

        private static byte[] BuildHttp503Bytes(string body)
        {
            var bodyBytes = Encoding.UTF8.GetBytes(body);
            var headers = Encoding.ASCII.GetBytes(
                "HTTP/1.1 503 Service Unavailable\r\n" +
                "Content-Type: text/plain; charset=utf-8\r\n" +
                "Content-Length: " + bodyBytes.Length.ToString(CultureInfo.InvariantCulture) + "\r\n" +
                "Connection: close\r\n\r\n");
            var combined = new byte[headers.Length + bodyBytes.Length];
            Buffer.BlockCopy(headers, 0, combined, 0, headers.Length);
            Buffer.BlockCopy(bodyBytes, 0, combined, headers.Length, bodyBytes.Length);
            return combined;
        }

        private async Task WriteHttp503AndCloseAsync(TcpClient localClient, byte[] responseBytes, CancellationToken ct)
        {
            if (!_http503RejectSlots.Wait(0))
            {
                TunnelProtocol.CloseQuietly(localClient);
                return;
            }

            const int maxDrainBytes = 64 * 1024;
            try
            {
                var stream = localClient.GetStream();
                await TunnelProtocol.WriteWithTimeoutAsync(localClient, stream, responseBytes, 500, ct).ConfigureAwait(false);
                // Wait briefly for the local peer to read the 503 response and close (or up to 250ms) before closing.
                var drainBuf = new byte[1024];
                int drained = 0;
                using (var delayCts = TunnelProtocol.CreateLinkedCtsSafe(ct))
                {
                    var delayTask = Task.Delay(250, delayCts.Token);
                    while (!ct.IsCancellationRequested && drained < maxDrainBytes)
                    {
                        var readTask = stream.ReadAsync(drainBuf, 0, drainBuf.Length);
                        var done = await Task.WhenAny(readTask, delayTask).ConfigureAwait(false);
                        if (done != readTask)
                        {
                            _ = readTask.ContinueWith(t => { var _ = t.Exception; }, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
                            break;
                        }
                        int n = await readTask.ConfigureAwait(false);
                        if (n == 0) break;
                        drained += n;
                    }
                    try { delayCts.Cancel(); } catch { }
                }
            }
            catch
            {
                // Best effort
            }
            finally
            {
                TunnelProtocol.CloseGracefully(localClient);
                _http503RejectSlots.Release();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            var cts = _cts;
            try { cts?.Cancel(); } catch { }
            try { _controlListener?.Stop(); } catch { }
            try { _forwardListener?.Stop(); } catch { }

            TunnelSession oldSession;
            lock (_sessionLock)
            {
                oldSession = _activeSession;
                _activeSession = null;
                _activeSessionRemoteEp = null;
            }
            oldSession?.Abort();
            Array.Clear(_expectedTokenBytes, 0, _expectedTokenBytes.Length);
            try { cts?.Dispose(); } catch { }
        }
    }
}

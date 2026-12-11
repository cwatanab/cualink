using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    /// <summary>
    /// Shared multiplexed control-channel session used by both ReverseTunnelServer and ReverseTunnelClient.
    /// Owns serialized frame writes (with reusable send buffer, write timeout, and fail-fast abort),
    /// per-stream bounded writers, coalesced Pong responses, and local-to-tunnel relay loops.
    /// </summary>
    internal sealed class TunnelSession
    {
        public readonly TcpClient ControlClient;
        public readonly Stream ControlStream;
        public readonly CancellationTokenSource Cts;
        public readonly CancellationToken Token;

        // Do not Dispose _writeLock: concurrent relay tasks may still observe it until socket abort finishes.
        private readonly SemaphoreSlim _writeLock = new SemaphoreSlim(1, 1);
        private readonly ConcurrentDictionary<uint, BoundedStreamWriter> _localStreams = new ConcurrentDictionary<uint, BoundedStreamWriter>();
        private readonly ConcurrentDictionary<BoundedStreamWriter, StreamSlotLease> _streamLeases = new ConcurrentDictionary<BoundedStreamWriter, StreamSlotLease>();
        private readonly object _streamRegLock = new object();
        private readonly object _probeLock = new object();
        private readonly int _controlWriteTimeoutMs;
        private readonly int _maxConcurrentStreams;
        private readonly int _halfCloseIdleTimeoutMs;
        private readonly byte[] _readHeaderBuffer = new byte[TunnelProtocol.FrameHeaderBytes];

        private byte[] _sendBuffer = new byte[TunnelProtocol.FrameHeaderBytes + TunnelProtocol.MaxAuthPayloadBytes];
        private TaskCompletionSource<bool> _probePongTcs;
        private Task<bool> _activeProbeTask;
        private long _totalPendingWriteBytes;
        private long _lastPingSentTicks;
        private int _activeStreamSlots;
        private int _pongPending;
        private int _ready;
        private int _aborted;

        private sealed class StreamSlotLease
        {
            private readonly TunnelSession _owner;
            private BoundedStreamWriter _writer;
            private int _socketReleased;
            private int _relayReleased;
            private int _remaining;

            public StreamSlotLease(TunnelSession owner, bool trackRelayLifetime)
            {
                _owner = owner;
                _remaining = trackRelayLifetime ? 2 : 1;
                if (!trackRelayLifetime)
                    _relayReleased = 1;
            }

            public void BindWriter(BoundedStreamWriter writer)
            {
                _writer = writer;
            }

            public void ReleaseSocket()
            {
                if (Interlocked.Exchange(ref _socketReleased, 1) == 0)
                    Decrement();
            }

            public void ReleaseRelay()
            {
                if (Interlocked.Exchange(ref _relayReleased, 1) == 0)
                    Decrement();
            }

            private void Decrement()
            {
                if (Interlocked.Decrement(ref _remaining) == 0)
                {
                    var w = _writer;
                    if (w != null)
                        _owner._streamLeases.TryRemove(w, out _);
                    Interlocked.Decrement(ref _owner._activeStreamSlots);
                }
            }
        }

        public void MarkPingSent() => Interlocked.Exchange(ref _lastPingSentTicks, Stopwatch.GetTimestamp());

        public long ConsumePingRttMs()
        {
            long sent = Interlocked.Exchange(ref _lastPingSentTicks, 0);
            if (sent <= 0) return -1;
            return (long)Math.Max(0, (Stopwatch.GetTimestamp() - sent) * 1000.0 / Stopwatch.Frequency);
        }

        public bool IsReady => Volatile.Read(ref _ready) != 0;

        public void MarkReady() => Volatile.Write(ref _ready, 1);

        public bool IsConnected
        {
            get
            {
                if (Volatile.Read(ref _aborted) != 0 || Token.IsCancellationRequested)
                    return false;
                try
                {
                    var sock = ControlClient?.Client;
                    return sock != null && sock.Connected;
                }
                catch
                {
                    return false;
                }
            }
        }

        public int ActiveStreamCount => _localStreams.Count;

        public TunnelSession(
            TcpClient controlClient,
            Stream controlStream,
            CancellationTokenSource cts,
            int controlWriteTimeoutMs = TunnelProtocol.DefaultControlWriteTimeoutMs,
            int maxConcurrentStreams = TunnelProtocol.MaxConcurrentStreams,
            int halfCloseIdleTimeoutMs = TunnelProtocol.DefaultReadIdleTimeoutMs,
            bool requireActivation = false)
        {
            ControlClient = controlClient ?? throw new ArgumentNullException(nameof(controlClient));
            ControlStream = controlStream ?? throw new ArgumentNullException(nameof(controlStream));
            Cts = cts ?? throw new ArgumentNullException(nameof(cts));
            Token = cts.Token;
            _controlWriteTimeoutMs = controlWriteTimeoutMs > 0 ? controlWriteTimeoutMs : TunnelProtocol.DefaultControlWriteTimeoutMs;
            _maxConcurrentStreams = maxConcurrentStreams > 0 ? maxConcurrentStreams : TunnelProtocol.MaxConcurrentStreams;
            _halfCloseIdleTimeoutMs = halfCloseIdleTimeoutMs > 0 ? halfCloseIdleTimeoutMs : TunnelProtocol.DefaultReadIdleTimeoutMs;
            _ready = requireActivation ? 0 : 1;
        }

        public Task<TunnelFrame?> ReadFrameAsync(int timeoutMs, int maxPayloadBytes = TunnelProtocol.MaxPayloadBytes)
        {
            return TunnelProtocol.ReadFrameWithTimeoutAsync(ControlClient, ControlStream, timeoutMs, Token, _readHeaderBuffer, maxPayloadBytes);
        }

        /// <summary>
        /// Serializes and writes a single tunnel frame with timeout enforcement.
        /// Any write failure aborts the session immediately so framing can never desynchronize.
        /// </summary>
        public async Task WriteFrameAsync(
            TunnelFrameType type,
            uint streamId,
            byte[] payload,
            int offset,
            int count,
            int? timeoutMsOverride = null)
        {
            TunnelProtocol.ValidateFramePayload(payload, offset, count);
            int timeoutMs = timeoutMsOverride ?? _controlWriteTimeoutMs;

            await _writeLock.WaitAsync(Token).ConfigureAwait(false);
            bool copiedPayload = false;
            try
            {
                Token.ThrowIfCancellationRequested();

                int totalLength = TunnelProtocol.FrameHeaderBytes + count;
                if (_sendBuffer.Length < totalLength)
                {
                    int newLen = Math.Min(
                        TunnelProtocol.FrameHeaderBytes + TunnelProtocol.MaxPayloadBytes,
                        Math.Max(_sendBuffer.Length * 2, totalLength));
                    _sendBuffer = new byte[newLen];
                }

                TunnelProtocol.EncodeHeader(_sendBuffer, type, streamId, count);
                if (count > 0)
                {
                    Buffer.BlockCopy(payload, offset, _sendBuffer, TunnelProtocol.FrameHeaderBytes, count);
                    copiedPayload = true;
                }

                await TunnelProtocol.WriteWithTimeoutAsync(ControlClient, ControlStream, _sendBuffer, 0, totalLength, timeoutMs, Token).ConfigureAwait(false);
            }
            catch
            {
                Abort();
                throw;
            }
            finally
            {
                if (copiedPayload)
                    Array.Clear(_sendBuffer, TunnelProtocol.FrameHeaderBytes, count);
                _writeLock.Release();
            }
        }

        /// <summary>
        /// Writes a Data frame whose payload already resides at frameBuffer[FrameHeaderBytes..],
        /// avoiding an extra 32KB copy on the hot relay path.
        /// </summary>
        private async Task WritePreframedDataAsync(byte[] frameBuffer, uint streamId, int payloadCount)
        {
            TunnelProtocol.EncodeHeader(frameBuffer, TunnelFrameType.Data, streamId, payloadCount);
            int totalLength = TunnelProtocol.FrameHeaderBytes + payloadCount;

            await _writeLock.WaitAsync(Token).ConfigureAwait(false);
            try
            {
                Token.ThrowIfCancellationRequested();
                await TunnelProtocol.WriteWithTimeoutAsync(ControlClient, ControlStream, frameBuffer, 0, totalLength, _controlWriteTimeoutMs, Token).ConfigureAwait(false);
            }
            catch
            {
                Abort();
                throw;
            }
            finally
            {
                _writeLock.Release();
            }
        }

        public void NotifyPongReceived()
        {
            TaskCompletionSource<bool> tcs;
            lock (_probeLock)
            {
                tcs = _probePongTcs;
            }
            tcs?.TrySetResult(true);
        }

        /// <summary>
        /// Actively probes whether the remote peer responds to a Ping with Pong within timeoutMs.
        /// Concurrent probes on the same session coalesce onto one in-flight Ping.
        /// </summary>
        public async Task<bool> ProbeAliveAsync(int timeoutMs, CancellationToken callerCt)
        {
            if (!IsConnected)
                return false;

            int effectiveTimeoutMs = timeoutMs > 0 ? timeoutMs : TunnelProtocol.DefaultSessionProbeTimeoutMs;
            Task<bool> probeTask;
            lock (_probeLock)
            {
                if (!IsConnected)
                    return false;
                if (_activeProbeTask != null && !_activeProbeTask.IsCompleted)
                {
                    probeTask = _activeProbeTask;
                }
                else
                {
                    var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _probePongTcs = tcs;
                    probeTask = RunProbeCoreAsync(tcs, effectiveTimeoutMs);
                    _activeProbeTask = probeTask;
                }
            }

            if (!callerCt.CanBeCanceled)
                return await probeTask.ConfigureAwait(false);

            var callerCancelTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using (TunnelProtocol.SafeRegister(callerCt, () => callerCancelTcs.TrySetResult(true)))
            {
                var done = await Task.WhenAny(probeTask, callerCancelTcs.Task).ConfigureAwait(false);
                if (done != probeTask)
                    callerCt.ThrowIfCancellationRequested();
                return await probeTask.ConfigureAwait(false);
            }
        }

        private async Task<bool> RunProbeCoreAsync(TaskCompletionSource<bool> pongTcs, int timeoutMs)
        {
            try
            {
                await WriteFrameAsync(TunnelFrameType.Ping, 0, null, 0, 0, timeoutMs).ConfigureAwait(false);
                using (var delayCts = TunnelProtocol.CreateLinkedCtsSafe(Token))
                {
                    var delayTask = Task.Delay(timeoutMs, delayCts.Token);
                    var winner = await Task.WhenAny(pongTcs.Task, delayTask).ConfigureAwait(false);
                    try { delayCts.Cancel(); } catch { }
                    return winner == pongTcs.Task && pongTcs.Task.Result;
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                pongTcs.TrySetResult(false);
                lock (_probeLock)
                {
                    if (ReferenceEquals(_probePongTcs, pongTcs))
                    {
                        _probePongTcs = null;
                        _activeProbeTask = null;
                    }
                }
            }
        }

        public void SendPongCoalesced()
        {
            if (Token.IsCancellationRequested) return;
            if (Interlocked.CompareExchange(ref _pongPending, 1, 0) != 0) return;

            _ = Task.Run(async () =>
            {
                try
                {
                    if (!Token.IsCancellationRequested)
                        await WriteFrameAsync(TunnelFrameType.Pong, 0, null, 0, 0).ConfigureAwait(false);
                }
                catch { }
                finally
                {
                    Volatile.Write(ref _pongPending, 0);
                }
            });
        }

        public void SendCloseBestEffort(uint streamId)
        {
            if (Token.IsCancellationRequested) return;
            _ = Task.Run(async () =>
            {
                try
                {
                    await WriteFrameAsync(TunnelFrameType.Close, streamId, null, 0, 0).ConfigureAwait(false);
                }
                catch { }
            });
        }

        private bool TryReserveSessionWriteBytes(int bytes)
        {
            while (true)
            {
                long current = Volatile.Read(ref _totalPendingWriteBytes);
                long next = current + bytes;
                if (next > TunnelProtocol.MaxPendingWriteBytesPerSession)
                    return false;
                if (Interlocked.CompareExchange(ref _totalPendingWriteBytes, next, current) == current)
                    return true;
            }
        }

        private void ReleaseSessionWriteBytes(int bytes)
        {
            if (bytes <= 0) return;
            Interlocked.Add(ref _totalPendingWriteBytes, -bytes);
        }

        public bool TryRegisterStream(
            uint streamId,
            TcpClient attachedClient,
            out BoundedStreamWriter writer,
            bool replaceExisting = false,
            Action<byte[], int, int> onTunnelData = null,
            bool trackRelayLifetime = false)
        {
            writer = null;
            if (streamId == 0 || Token.IsCancellationRequested || Volatile.Read(ref _aborted) != 0)
                return false;

            BoundedStreamWriter created = null;
            BoundedStreamWriter displaced = null;
            lock (_streamRegLock)
            {
                if (Token.IsCancellationRequested || Volatile.Read(ref _aborted) != 0)
                    return false;

                if (!replaceExisting && _localStreams.ContainsKey(streamId))
                {
                    return false;
                }

                // Count both active streams and streams still draining/closing sockets or finishing relay/connect tasks.
                // Check capacity before removing any displaced stream so a rejected Open never orphans an active stream.
                if (_localStreams.Count >= _maxConcurrentStreams || Volatile.Read(ref _activeStreamSlots) >= _maxConcurrentStreams)
                    return false;

                if (replaceExisting)
                {
                    _localStreams.TryRemove(streamId, out displaced);
                }

                var lease = new StreamSlotLease(this, trackRelayLifetime);
                Interlocked.Increment(ref _activeStreamSlots);

                created = new BoundedStreamWriter(
                    attachedClient,
                    () => HandleWriterFailure(streamId, created),
                    Token,
                    TunnelProtocol.MaxPendingWriteBytesPerStream,
                    TunnelProtocol.DefaultLocalWriteTimeoutMs,
                    TryReserveSessionWriteBytes,
                    ReleaseSessionWriteBytes,
                    () => TryRemoveMatchingStream(streamId, created),
                    onTunnelData,
                    onSocketClosed: lease.ReleaseSocket);

                lease.BindWriter(created);
                _streamLeases[created] = lease;
                _localStreams[streamId] = created;
            }

            displaced?.Close();

            writer = created;
            return true;
        }

        private bool TryRemoveMatchingStream(uint streamId, BoundedStreamWriter expected)
        {
            var dict = (ICollection<KeyValuePair<uint, BoundedStreamWriter>>)_localStreams;
            return dict.Remove(new KeyValuePair<uint, BoundedStreamWriter>(streamId, expected));
        }

        private void HandleWriterFailure(uint streamId, BoundedStreamWriter writer)
        {
            if (TryRemoveMatchingStream(streamId, writer))
                SendCloseBestEffort(streamId);
        }

        public bool TryHandleStreamFrame(TunnelFrame frame)
        {
            switch (frame.Type)
            {
                case TunnelFrameType.Data:
                    HandleDataFrame(frame.StreamId, frame.Payload);
                    return true;

                case TunnelFrameType.HalfClose:
                    HalfCloseLocalStream(frame.StreamId);
                    return true;

                case TunnelFrameType.Close:
                    GracefulCloseLocalStream(frame.StreamId);
                    return true;

                default:
                    return false;
            }
        }

        public async Task FinalizeLocalStreamAsync(
            uint streamId,
            BoundedStreamWriter writer,
            McpStreamInspector inspector,
            Stopwatch sw,
            string closeReason,
            bool preserveExplicitReason = false,
            Action cleanupBeforeRemoteClose = null)
        {
            try
            {
                bool closedByUs = CloseLocalStream(streamId, writer);
                if (inspector != null)
                {
                    if (!closedByUs && !preserveExplicitReason)
                        closeReason = Token.IsCancellationRequested ? "session_aborted" : "remote_close";
                    else if (closeReason == null)
                        closeReason = "local_eof";
                    inspector.OnClosed(closeReason, sw != null ? sw.ElapsedMilliseconds : 0);
                }
                cleanupBeforeRemoteClose?.Invoke();
                // If closedByUs is false, GracefulCloseLocalStream or HandleWriterFailure already took ownership;
                // do not call writer.Close() here or Winsock may emit TCP RST before queued bytes flush.
                if (closedByUs && !Token.IsCancellationRequested)
                {
                    try
                    {
                        await WriteFrameAsync(TunnelFrameType.Close, streamId, null, 0, 0).ConfigureAwait(false);
                    }
                    catch { }
                }
            }
            finally
            {
                if (writer != null && _streamLeases.TryGetValue(writer, out StreamSlotLease lease))
                    lease.ReleaseRelay();
            }
        }

        public void HandleDataFrame(uint streamId, byte[] payload)
        {
            if (_localStreams.TryGetValue(streamId, out BoundedStreamWriter writer))
            {
                if (payload != null && payload.Length > 0)
                    writer.NotifyDataObserver(payload, 0, payload.Length);

                if (!writer.TryEnqueue(payload))
                {
                    if (CloseLocalStream(streamId, writer))
                        SendCloseBestEffort(streamId);
                }
            }
        }

        public void HalfCloseLocalStream(uint streamId)
        {
            if (_localStreams.TryGetValue(streamId, out BoundedStreamWriter writer))
                writer.CompleteWriteHalf(() => SendCloseBestEffort(streamId), _halfCloseIdleTimeoutMs);
        }

        public void GracefulCloseLocalStream(uint streamId)
        {
            if (_localStreams.TryRemove(streamId, out BoundedStreamWriter writer))
                writer.CompleteAndClose();
        }

        public bool CloseLocalStream(uint streamId, BoundedStreamWriter expected = null)
        {
            if (expected != null)
            {
                return TryRemoveMatchingStream(streamId, expected) && expected.Close();
            }

            if (_localStreams.TryRemove(streamId, out BoundedStreamWriter writer))
                return writer.Close();
            return false;
        }

        public void CloseAllLocalStreams()
        {
            foreach (var kv in _localStreams)
            {
                if (_localStreams.TryRemove(kv.Key, out BoundedStreamWriter writer))
                    writer.Close();
            }
        }

        public async Task RelayLocalToTunnelAsync(
            uint streamId,
            TcpClient localClient,
            BoundedStreamWriter writer,
            Action<byte[], int, int> onLocalRead = null,
            NetworkStream preAcquiredStream = null)
        {
            using (TunnelProtocol.SafeRegister(Token, () => CloseLocalStream(streamId, writer)))
            {
                var localStream = preAcquiredStream ?? localClient.GetStream();
                var buffer = TunnelProtocol.RentReadBuffer();
                try
                {
                    bool normalEof = false;
                    while (!Token.IsCancellationRequested)
                    {
                        int read = await localStream.ReadAsync(buffer, TunnelProtocol.FrameHeaderBytes, TunnelProtocol.ReadChunkBytes, Token).ConfigureAwait(false);
                        if (read == 0)
                        {
                            normalEof = true;
                            break;
                        }
                        if (onLocalRead != null)
                        {
                            try { onLocalRead(buffer, TunnelProtocol.FrameHeaderBytes, read); } catch { }
                        }
                        await WritePreframedDataAsync(buffer, streamId, read).ConfigureAwait(false);
                    }

                    // TCP half-close: local peer closed its send half (EOF) while remote may still send response bytes.
                    // Always notify remote with HalfClose, then wait until remote finishes sending if not already closed.
                    if (normalEof && !Token.IsCancellationRequested)
                    {
                        bool bothDirectionsDone = writer.MarkLocalReadEnded();
                        if (!Token.IsCancellationRequested)
                        {
                            try
                            {
                                await WriteFrameAsync(TunnelFrameType.HalfClose, streamId, null, 0, 0).ConfigureAwait(false);
                            }
                            catch { }
                        }
                        if (!bothDirectionsDone)
                        {
                            var waitTask = writer.WaitFinishedAsync();
                            using (var reg = TunnelProtocol.SafeRegister(Token, () => writer.Close()))
                            {
                                await waitTask.ConfigureAwait(false);
                            }
                        }
                    }
                }
                finally
                {
                    TunnelProtocol.ReturnReadBuffer(buffer);
                }
            }
        }

        public void Abort()
        {
            if (Interlocked.Exchange(ref _aborted, 1) != 0)
                return;

            TaskCompletionSource<bool> probeTcs;
            lock (_probeLock)
            {
                probeTcs = _probePongTcs;
            }
            probeTcs?.TrySetResult(false);

            try { Cts.Cancel(); } catch { }
            TunnelProtocol.CloseQuietly(ControlClient);
            try { ControlStream.Dispose(); } catch { }
            // Barrier with TryRegisterStream so no new stream can enter _localStreams after sweep begins.
            lock (_streamRegLock) { }
            CloseAllLocalStreams();
        }
    }
}

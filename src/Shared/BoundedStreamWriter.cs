using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    /// <summary>
    /// Decouples local socket writes from the multiplexed tunnel reader loop so one stalled
    /// local peer cannot head-of-line block other streams or keepalive frames, while supporting
    /// TCP half-close and graceful flush-before-close semantics.
    /// </summary>
    internal sealed class BoundedStreamWriter
    {
        private readonly object _lock = new object();
        private readonly Queue<byte[]> _queue = new Queue<byte[]>();
        private readonly TaskCompletionSource<TcpClient> _clientReady = new TaskCompletionSource<TcpClient>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _finished = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _localReadDoneTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly int _maxPendingBytes;
        private readonly int _writeTimeoutMs;
        private readonly Action _onWriteFailed;
        private readonly Func<int, bool> _tryReserveSessionBytes;
        private readonly Action<int> _releaseSessionBytes;
        private readonly Action _onFullyClosed;
        private readonly Action _onSocketClosed;
        private readonly Action<byte[], int, int> _onDataReceived;
        private readonly CancellationToken _ct;
        private int _socketClosedNotified;
        private Action _onCloseRequested;

        private TcpClient _client;
        private NetworkStream _stream;
        private int _queuedBytes;
        private bool _closed;
        private bool _closeAfterDrain;
        private bool _halfCloseAfterDrain;
        private bool _localReadEnded;
        private bool _draining;
        private bool _wroteAnyData;

        public BoundedStreamWriter(
            TcpClient attachedClient,
            Action onWriteFailed,
            CancellationToken ct,
            int maxPendingBytes = TunnelProtocol.MaxPendingWriteBytesPerStream,
            int writeTimeoutMs = TunnelProtocol.DefaultLocalWriteTimeoutMs,
            Func<int, bool> tryReserveSessionBytes = null,
            Action<int> releaseSessionBytes = null,
            Action onFullyClosed = null,
            Action<byte[], int, int> onDataReceived = null,
            Action onSocketClosed = null)
        {
            _onWriteFailed = onWriteFailed ?? (() => { });
            _ct = ct;
            _maxPendingBytes = maxPendingBytes > 0 ? maxPendingBytes : TunnelProtocol.MaxPendingWriteBytesPerStream;
            _writeTimeoutMs = writeTimeoutMs > 0 ? writeTimeoutMs : TunnelProtocol.DefaultLocalWriteTimeoutMs;
            _tryReserveSessionBytes = tryReserveSessionBytes;
            _releaseSessionBytes = releaseSessionBytes;
            _onFullyClosed = onFullyClosed;
            _onSocketClosed = onSocketClosed;
            _onDataReceived = onDataReceived;

            if (attachedClient != null)
            {
                _client = attachedClient;
                _clientReady.TrySetResult(attachedClient);
            }
        }

        public void NotifyDataObserver(byte[] buffer, int offset, int count)
        {
            if (_onDataReceived == null || buffer == null || count <= 0)
                return;
            try { _onDataReceived(buffer, offset, count); } catch { }
        }

        public bool IsClosed
        {
            get
            {
                lock (_lock) { return _closed; }
            }
        }

        public Task WaitFinishedAsync() => _finished.Task;

        /// <summary>
        /// Registers a callback invoked immediately if the writer transitions to closed before a local connect attaches.
        /// Used to cancel in-flight local connect attempts promptly when a remote Close frame arrives.
        /// </summary>
        public void SetCloseRequestedCallback(Action callback)
        {
            bool alreadyClosed;
            lock (_lock)
            {
                alreadyClosed = _closed;
                if (!alreadyClosed)
                    _onCloseRequested = callback;
            }
            if (alreadyClosed && callback != null)
            {
                try { callback(); } catch { }
            }
        }

        private void NotifySocketClosedOnce()
        {
            if (Interlocked.Exchange(ref _socketClosedNotified, 1) == 0)
            {
                try { _onSocketClosed?.Invoke(); } catch { }
            }
        }

        private void InvokeCloseRequestedCallback()
        {
            Action cb;
            lock (_lock)
            {
                cb = _onCloseRequested;
                _onCloseRequested = null;
            }
            if (cb != null)
            {
                try { cb(); } catch { }
            }
        }

        public bool TryAttachClient(TcpClient client)
        {
            if (client == null) return false;
            lock (_lock)
            {
                if (_closed || _client != null) return false;
                _client = client;
            }
            _clientReady.TrySetResult(client);
            return true;
        }

        public bool TryEnqueue(byte[] data)
        {
            if (data == null || data.Length == 0)
            {
                lock (_lock)
                {
                    return !_closed && !_closeAfterDrain && !_halfCloseAfterDrain;
                }
            }

            bool startDrain = false;
            int len = data.Length;
            lock (_lock)
            {
                if (_closed || _closeAfterDrain || _halfCloseAfterDrain)
                    return false;
                if (len > _maxPendingBytes - _queuedBytes)
                    return false;
                if (_tryReserveSessionBytes != null && !_tryReserveSessionBytes(len))
                    return false;

                _queue.Enqueue(data);
                _queuedBytes += len;
                if (!_draining)
                {
                    _draining = true;
                    startDrain = true;
                }
            }

            if (startDrain)
            {
                _ = Task.Run(() => DrainLoopAsync());
            }
            return true;
        }

        private async Task DrainLoopAsync()
        {
            try
            {
                TcpClient client;
                if (_clientReady.Task.IsCompleted)
                {
                    client = _clientReady.Task.Result;
                }
                else
                {
                    using (TunnelProtocol.SafeRegister(_ct, () => _clientReady.TrySetResult(null)))
                    {
                        client = await _clientReady.Task.ConfigureAwait(false);
                    }
                }
                if (client == null)
                {
                    Close();
                    return;
                }
                var stream = _stream ?? (_stream = client.GetStream());

                while (true)
                {
                    byte[] next = null;
                    TcpClient toCloseGracefully = null;
                    bool hadData = false;
                    bool localReadDone = false;

                    lock (_lock)
                    {
                        if (_closed)
                        {
                            _draining = false;
                            return;
                        }
                        if (_queue.Count == 0)
                        {
                            _draining = false;
                            if (_closeAfterDrain || (_halfCloseAfterDrain && _localReadEnded))
                            {
                                _closed = true;
                                toCloseGracefully = _client;
                                _client = null;
                                hadData = _wroteAnyData;
                                localReadDone = _localReadEnded;
                            }
                            else
                            {
                                return;
                            }
                        }
                        else
                        {
                            next = _queue.Dequeue();
                            _queuedBytes -= next.Length;
                            if (next.Length > 0)
                                _wroteAnyData = true;
                        }
                    }

                    if (toCloseGracefully != null)
                    {
                        FinishGracefulClose(toCloseGracefully, hadData, localReadDone);
                        return;
                    }

                    _releaseSessionBytes?.Invoke(next.Length);
                    try
                    {
                        await TunnelProtocol.WriteWithTimeoutAsync(client, stream, next, 0, next.Length, _writeTimeoutMs, _ct).ConfigureAwait(false);
                    }
                    finally
                    {
                        Array.Clear(next, 0, next.Length);
                    }
                }
            }
            catch
            {
                bool cancelled = _ct.IsCancellationRequested;
                bool closedByDrain = Close();
                if (closedByDrain && !cancelled)
                {
                    try { _onWriteFailed(); } catch { }
                }
            }
        }

        /// <summary>
        /// Signals that the remote peer closed its send half (HalfClose frame).
        /// Finishes draining queued bytes while keeping the receive half open briefly so a delayed
        /// response can still arrive, then closes cleanly if the local peer stays idle (e.g. HTTP Keep-Alive).
        /// </summary>
        public void CompleteWriteHalf(Action onIdleClose = null, int idleCloseTimeoutMs = TunnelProtocol.DefaultReadIdleTimeoutMs)
        {
            TcpClient toCloseNow = null;
            bool hadData = false;
            bool scheduleIdleClose = false;

            lock (_lock)
            {
                if (_closed || _closeAfterDrain || _halfCloseAfterDrain) return;
                _halfCloseAfterDrain = true;

                if (!_draining && _queue.Count == 0)
                {
                    if (_localReadEnded)
                    {
                        _closed = true;
                        toCloseNow = _client;
                        _client = null;
                        hadData = _wroteAnyData;
                    }
                    else
                    {
                        scheduleIdleClose = true;
                    }
                }
                else if (!_localReadEnded)
                {
                    scheduleIdleClose = true;
                }
            }

            if (toCloseNow != null)
            {
                FinishGracefulClose(toCloseNow, hadData, localReadEnded: true);
            }
            else if (scheduleIdleClose)
            {
                int effectiveIdleMs = idleCloseTimeoutMs > 0 ? idleCloseTimeoutMs : TunnelProtocol.DefaultReadIdleTimeoutMs;
                _ = Task.Run(async () =>
                {
                    bool timedOut = false;
                    try
                    {
                        using (var delayCts = TunnelProtocol.CreateLinkedCtsSafe(_ct))
                        {
                            var delayTask = Task.Delay(effectiveIdleMs, delayCts.Token);
                            var winner = await Task.WhenAny(_localReadDoneTcs.Task, _finished.Task, delayTask).ConfigureAwait(false);
                            try { delayCts.Cancel(); } catch { }
                            timedOut = winner == delayTask && !_ct.IsCancellationRequested;
                        }
                    }
                    catch { }

                    if (!timedOut)
                        return;

                    if (CompleteAndClose() && onIdleClose != null)
                    {
                        try { onIdleClose(); } catch { }
                    }
                });
            }
        }

        /// <summary>
        /// Marks that the local socket reached normal EOF on its read half.
        /// If the remote write half is already finished and drained, closes the socket cleanly.
        /// Returns true if the stream is now completely closed (both directions done).
        /// </summary>
        public bool MarkLocalReadEnded()
        {
            TcpClient toCloseNow = null;
            bool hadData = false;

            _localReadDoneTcs.TrySetResult(true);

            lock (_lock)
            {
                _localReadEnded = true;
                if (_closed) return true;

                if ((_halfCloseAfterDrain || _closeAfterDrain) && !_draining && _queue.Count == 0)
                {
                    _closed = true;
                    toCloseNow = _client;
                    _client = null;
                    hadData = _wroteAnyData;
                }
                else
                {
                    return false;
                }
            }

            FinishGracefulClose(toCloseNow, hadData, localReadEnded: true);
            return true;
        }

        /// <summary>
        /// Gracefully finishes writing any already-queued data frames, then closes the socket cleanly.
        /// Used when the remote peer sends TunnelFrameType.Close (e.g. HTTP Connection: close).
        /// Returns true if this call transitioned the writer into closing state.
        /// </summary>
        public bool CompleteAndClose()
        {
            TcpClient toCloseNow = null;
            bool finishedNow = false;
            bool hadData = false;
            bool localReadDone = false;
            lock (_lock)
            {
                if (_closed || _closeAfterDrain) return false;
                _closeAfterDrain = true;
                if (!_draining && _queue.Count == 0)
                {
                    _closed = true;
                    toCloseNow = _client;
                    _client = null;
                    hadData = _wroteAnyData;
                    localReadDone = _localReadEnded;
                    finishedNow = true;
                }
            }
            if (finishedNow)
            {
                InvokeCloseRequestedCallback();
                FinishGracefulClose(toCloseNow, hadData, localReadDone);
            }
            return true;
        }

        private void FinishGracefulClose(TcpClient client, bool hadData, bool localReadEnded)
        {
            _clientReady.TrySetResult(null);
            _finished.TrySetResult(true);
            try { _onFullyClosed?.Invoke(); } catch { }

            if (client == null)
            {
                NotifySocketClosedOnce();
                return;
            }
            if (!hadData)
            {
                TunnelProtocol.CloseGracefully(client);
                NotifySocketClosedOnce();
                return;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    if (!localReadEnded)
                    {
                        if (!_localReadDoneTcs.Task.IsCompleted)
                        {
                            using (var delayCts = TunnelProtocol.CreateLinkedCtsSafe(_ct))
                            {
                                await Task.WhenAny(_localReadDoneTcs.Task, Task.Delay(120, delayCts.Token)).ConfigureAwait(false);
                                try { delayCts.Cancel(); } catch { }
                            }
                        }
                    }
                    else
                    {
                        await Task.Delay(50, _ct).ConfigureAwait(false);
                    }
                }
                catch { }
                finally
                {
                    TunnelProtocol.CloseGracefully(client);
                    NotifySocketClosedOnce();
                }
            });
        }

        /// <summary>
        /// Immediately aborts pending writes and closes the socket.
        /// </summary>
        public bool Close()
        {
            TcpClient toClose;
            int droppedBytes;
            byte[][] droppedBuffers = null;
            lock (_lock)
            {
                if (_closed) return false;
                _closed = true;
                _closeAfterDrain = true;
                _halfCloseAfterDrain = true;
                droppedBytes = _queuedBytes;
                _queuedBytes = 0;
                if (_queue.Count > 0)
                {
                    droppedBuffers = _queue.ToArray();
                    _queue.Clear();
                }
                _draining = false;
                toClose = _client;
                _client = null;
            }
            if (droppedBytes > 0)
                _releaseSessionBytes?.Invoke(droppedBytes);
            if (droppedBuffers != null)
            {
                for (int i = 0; i < droppedBuffers.Length; i++)
                    Array.Clear(droppedBuffers[i], 0, droppedBuffers[i].Length);
            }
            _clientReady.TrySetResult(null);
            _finished.TrySetResult(true);
            InvokeCloseRequestedCallback();
            TunnelProtocol.CloseQuietly(toClose);
            NotifySocketClosedOnce();
            return true;
        }
    }
}

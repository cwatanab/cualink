using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    internal enum TunnelFrameType : byte
    {
        Auth = 1,
        AuthOk = 2,
        Open = 3,
        Data = 4,
        Close = 5,
        Ping = 6,
        Pong = 7,
        AuthFailed = 8,
        HalfClose = 9,
        Busy = 10
    }

    internal struct TunnelFrame
    {
        public readonly TunnelFrameType Type;
        public readonly uint StreamId;
        public readonly byte[] Payload;

        public TunnelFrame(TunnelFrameType type, uint streamId, byte[] payload)
        {
            Type = type;
            StreamId = streamId;
            Payload = payload ?? Array.Empty<byte>();
        }
    }

    internal static class TunnelProtocol
    {
        public const int FrameHeaderBytes = 9;
        public const int MaxPayloadBytes = 64 * 1024;
        public const int MaxAuthPayloadBytes = 256;
        public const int MaxPendingAuthConnections = 16;
        public const int MaxPendingAuthConnectionsPerIp = 4;
        public const int ReadChunkBytes = 32 * 1024;
        public const int ReadBufferSize = FrameHeaderBytes + ReadChunkBytes;
        public const int DefaultAuthTimeoutMs = 5000;
        public const int DefaultConnectTimeoutMs = 5000;
        public const int DefaultKeepaliveIntervalMs = 20000;
        public const int DefaultReadIdleTimeoutMs = 60000;
        public const int DefaultSessionProbeTimeoutMs = 1500;
        public const int DefaultReconnectDelayMs = 2500;
        public const int DefaultLocalWriteTimeoutMs = 10000;
        public const int DefaultControlWriteTimeoutMs = 15000;
        public const int MaxPendingWriteBytesPerStream = 16 * 1024 * 1024;
        public const int MaxPendingWriteBytesPerSession = 64 * 1024 * 1024;
        public const int MaxConcurrentStreams = 256;

        private const int MaxPooledReadBuffers = 32;
        private static readonly ConcurrentStack<byte[]> ReadBufferPool = new ConcurrentStack<byte[]>();
        private static int _pooledReadBufferCount;
        private static readonly byte[] TcpKeepAliveValues = BuildTcpKeepAliveValues(20000, 3000);

        private static byte[] BuildTcpKeepAliveValues(uint timeMs, uint intervalMs)
        {
            var values = new byte[12];
            BitConverter.GetBytes((uint)1).CopyTo(values, 0);
            BitConverter.GetBytes(timeMs).CopyTo(values, 4);
            BitConverter.GetBytes(intervalMs).CopyTo(values, 8);
            return values;
        }

        public static byte[] RentReadBuffer()
        {
            if (ReadBufferPool.TryPop(out var buf))
            {
                Interlocked.Decrement(ref _pooledReadBufferCount);
                return buf;
            }
            return new byte[ReadBufferSize];
        }

        public static void ReturnReadBuffer(byte[] buffer)
        {
            if (buffer == null || buffer.Length != ReadBufferSize)
                return;

            // Scrub sensitive plaintext payload (e.g. Bearer tokens, GUI input) before reuse.
            Array.Clear(buffer, 0, buffer.Length);

            if (Interlocked.Increment(ref _pooledReadBufferCount) <= MaxPooledReadBuffers)
            {
                ReadBufferPool.Push(buffer);
            }
            else
            {
                Interlocked.Decrement(ref _pooledReadBufferCount);
            }
        }

        public static void ConfigureSocket(TcpClient client)
        {
            if (client == null) return;
            client.NoDelay = true;
            try
            {
                // Enable OS-level TCP keepalive (on=1, time=20000ms, interval=3000ms)
                client.Client.IOControl(IOControlCode.KeepAliveValues, TcpKeepAliveValues, null);
            }
            catch
            {
                // Best effort on platforms/sockets where IOControl is unsupported
            }
        }

        /// <summary>
        /// Safely registers a cancellation callback on .NET Framework 4.8 where registering
        /// against a token whose source has been disposed throws ObjectDisposedException.
        /// </summary>
        public static CancellationTokenRegistration SafeRegister(CancellationToken ct, Action callback)
        {
            if (ct.IsCancellationRequested)
            {
                callback();
                return default(CancellationTokenRegistration);
            }
            try
            {
                return ct.Register(callback);
            }
            catch (ObjectDisposedException)
            {
                callback();
                return default(CancellationTokenRegistration);
            }
        }

        /// <summary>
        /// Safely creates a linked CancellationTokenSource even if the parent source was concurrently disposed.
        /// </summary>
        public static CancellationTokenSource CreateLinkedCtsSafe(CancellationToken ct)
        {
            if (ct.IsCancellationRequested)
            {
                var canceled = new CancellationTokenSource();
                canceled.Cancel();
                return canceled;
            }
            try
            {
                return CancellationTokenSource.CreateLinkedTokenSource(ct);
            }
            catch (ObjectDisposedException)
            {
                var canceled = new CancellationTokenSource();
                canceled.Cancel();
                return canceled;
            }
        }

        public static Task ConnectWithTimeoutAsync(TcpClient client, string host, int port, int timeoutMs, CancellationToken ct)
        {
            if (IPAddress.TryParse(host, out IPAddress ip))
                return ConnectWithTimeoutAsync(client, ip, port, timeoutMs, ct);
            return ConnectCoreWithTimeoutAsync(client, c => c.ConnectAsync(host, port), timeoutMs, ct);
        }

        public static Task ConnectWithTimeoutAsync(TcpClient client, IPAddress address, int port, int timeoutMs, CancellationToken ct)
        {
            if (address == null) throw new ArgumentNullException(nameof(address));
            return ConnectCoreWithTimeoutAsync(client, c => c.ConnectAsync(address, port), timeoutMs, ct);
        }

        private static async Task ConnectCoreWithTimeoutAsync(TcpClient client, Func<TcpClient, Task> startConnect, int timeoutMs, CancellationToken ct)
        {
            if (client == null) throw new ArgumentNullException(nameof(client));

            using (var timeoutCts = CreateLinkedCtsSafe(ct))
            {
                if (timeoutMs > 0)
                    timeoutCts.CancelAfter(timeoutMs);

                var cancelTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                using (SafeRegister(timeoutCts.Token, () =>
                {
                    CloseQuietly(client);
                    cancelTcs.TrySetResult(true);
                }))
                {
                    if (timeoutCts.IsCancellationRequested)
                        ThrowCancelOrTimeout(ct, BuildConnectTimeoutMessage(timeoutMs));

                    Task connectTask;
                    try
                    {
                        connectTask = startConnect(client);
                    }
                    catch (Exception ex) when (IsAbortException(ex) && timeoutCts.IsCancellationRequested)
                    {
                        ThrowCancelOrTimeout(ct, BuildConnectTimeoutMessage(timeoutMs));
                        return;
                    }

                    // Race against cancelTcs so stalled DNS/mDNS resolution on .NET Framework 4.8
                    // cannot hang past timeoutMs or ignore Ctrl+C cancellation.
                    var completed = await Task.WhenAny(connectTask, cancelTcs.Task).ConfigureAwait(false);
                    if (completed != connectTask)
                    {
                        CloseQuietly(client);
                        _ = connectTask.ContinueWith(t =>
                        {
                            var _ = t.Exception;
                            CloseQuietly(client);
                        }, TaskContinuationOptions.ExecuteSynchronously);
                        ThrowCancelOrTimeout(ct, BuildConnectTimeoutMessage(timeoutMs));
                    }

                    try
                    {
                        await connectTask.ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsAbortException(ex) && timeoutCts.IsCancellationRequested)
                    {
                        ThrowCancelOrTimeout(ct, BuildConnectTimeoutMessage(timeoutMs));
                    }
                }
            }
        }

        public static void EncodeHeader(byte[] buffer, TunnelFrameType type, uint streamId, int count)
        {
            buffer[0] = (byte)type;
            buffer[1] = (byte)(streamId >> 24);
            buffer[2] = (byte)(streamId >> 16);
            buffer[3] = (byte)(streamId >> 8);
            buffer[4] = (byte)streamId;
            buffer[5] = (byte)(count >> 24);
            buffer[6] = (byte)(count >> 16);
            buffer[7] = (byte)(count >> 8);
            buffer[8] = (byte)count;
        }

        public static void ValidateFramePayload(byte[] payload, int offset, int count)
        {
            if (count < 0 || count > MaxPayloadBytes)
                throw new ArgumentOutOfRangeException(nameof(count), "Invalid frame size: " + count);
            if (count > 0 && (payload == null || offset < 0 || offset > payload.Length - count))
                throw new ArgumentException("Payload buffer range is invalid.", nameof(payload));
        }

        public static async Task WriteFrameAsync(Stream stream, SemaphoreSlim writeLock, TunnelFrameType type, uint streamId, byte[] payload, int offset, int count, CancellationToken ct)
        {
            ValidateFramePayload(payload, offset, count);

            int totalLength = FrameHeaderBytes + count;
            var frameBytes = new byte[totalLength];
            EncodeHeader(frameBytes, type, streamId, count);
            if (count > 0)
                Buffer.BlockCopy(payload, offset, frameBytes, FrameHeaderBytes, count);

            await writeLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await stream.WriteAsync(frameBytes, 0, totalLength, ct).ConfigureAwait(false);
                if (!(stream is NetworkStream) && !(stream is SslStream))
                    await stream.FlushAsync(ct).ConfigureAwait(false);
            }
            finally
            {
                if (type == TunnelFrameType.Auth && count > 0)
                    Array.Clear(frameBytes, FrameHeaderBytes, count);
                writeLock.Release();
            }
        }

        /// <summary>
        /// Reads one frame while enforcing timeout/cancellation on .NET Framework 4.8,
        /// where NetworkStream.ReadAsync does not abort on CancellationToken alone.
        /// </summary>
        public static async Task<TunnelFrame?> ReadFrameWithTimeoutAsync(
            TcpClient client,
            Stream stream,
            int timeoutMs,
            CancellationToken ct,
            byte[] headerBuffer = null,
            int maxPayloadBytes = MaxPayloadBytes)
        {
            return await RunSocketIoWithTimeoutAsync(
                client,
                timeoutMs,
                "Read timed out",
                ct,
                async token =>
                {
                    var frame = await ReadFrameAsync(stream, token, headerBuffer, maxPayloadBytes).ConfigureAwait(false);
                    // Winsock Shutdown(Both) on abort can complete ReadAsync with 0 bytes instead of throwing.
                    if (!frame.HasValue && token.IsCancellationRequested)
                        ThrowCancelOrTimeout(ct, "Read timed out");
                    return frame;
                }).ConfigureAwait(false);
        }

        public static async Task<TunnelFrame?> ReadFrameAsync(
            Stream stream,
            CancellationToken ct,
            byte[] headerBuffer = null,
            int maxPayloadBytes = MaxPayloadBytes)
        {
            var header = (headerBuffer != null && headerBuffer.Length >= FrameHeaderBytes)
                ? headerBuffer
                : new byte[FrameHeaderBytes];

            if (!await ReadExactAsync(stream, header, 0, FrameHeaderBytes, ct).ConfigureAwait(false))
                return null;

            byte rawType = header[0];
            if (rawType < (byte)TunnelFrameType.Auth || rawType > (byte)TunnelFrameType.Busy)
                throw new InvalidDataException("Invalid tunnel frame type: " + rawType);

            var type = (TunnelFrameType)rawType;
            uint streamId = ((uint)header[1] << 24) | ((uint)header[2] << 16) | ((uint)header[3] << 8) | header[4];
            int length = (header[5] << 24) | (header[6] << 16) | (header[7] << 8) | header[8];
            int effectiveLimit = maxPayloadBytes > 0 && maxPayloadBytes < MaxPayloadBytes ? maxPayloadBytes : MaxPayloadBytes;
            if (type != TunnelFrameType.Data && effectiveLimit > MaxAuthPayloadBytes)
                effectiveLimit = MaxAuthPayloadBytes;
            if (length < 0 || length > effectiveLimit)
                throw new InvalidDataException("Invalid tunnel frame length: " + length);

            byte[] payload = length > 0 ? new byte[length] : Array.Empty<byte>();
            if (length > 0)
            {
                if (!await ReadExactAsync(stream, payload, 0, length, ct).ConfigureAwait(false))
                    return null;
            }
            return new TunnelFrame(type, streamId, payload);
        }

        private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken ct)
        {
            int total = 0;
            while (total < count)
            {
                int read = await stream.ReadAsync(buffer, offset + total, count - total, ct).ConfigureAwait(false);
                if (read == 0) return false;
                total += read;
            }
            return true;
        }

        public static Task WriteWithTimeoutAsync(TcpClient client, Stream stream, byte[] data, int timeoutMs, CancellationToken ct)
        {
            return WriteWithTimeoutAsync(client, stream, data, 0, data.Length, timeoutMs, ct);
        }

        public static Task WriteWithTimeoutAsync(TcpClient client, Stream stream, byte[] data, int offset, int count, int timeoutMs, CancellationToken ct)
        {
            return RunSocketIoWithTimeoutAsync(
                client,
                timeoutMs,
                "Write timed out",
                ct,
                async token =>
                {
                    await stream.WriteAsync(data, offset, count, token).ConfigureAwait(false);
                    if (!(stream is NetworkStream) && !(stream is SslStream))
                        await stream.FlushAsync(token).ConfigureAwait(false);
                    return true;
                });
        }

        internal static async Task<T> RunSocketIoWithTimeoutAsync<T>(
            TcpClient client,
            int timeoutMs,
            string timeoutMessage,
            CancellationToken ct,
            Func<CancellationToken, Task<T>> operation)
        {
            using (var timeoutCts = CreateLinkedCtsSafe(ct))
            {
                if (timeoutMs > 0)
                    timeoutCts.CancelAfter(timeoutMs);

                using (SafeRegister(timeoutCts.Token, () => CloseQuietly(client)))
                {
                    try
                    {
                        if (timeoutCts.IsCancellationRequested)
                            ThrowCancelOrTimeout(ct, timeoutMessage);

                        return await operation(timeoutCts.Token).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsAbortException(ex) && timeoutCts.IsCancellationRequested)
                    {
                        ThrowCancelOrTimeout(ct, timeoutMessage);
                        return default(T);
                    }
                }
            }
        }

        private static bool IsAbortException(Exception ex)
        {
            return ex is OperationCanceledException ||
                   ex is ObjectDisposedException ||
                   ex is IOException ||
                   ex is SocketException;
        }

        private static string BuildConnectTimeoutMessage(int timeoutMs)
        {
            return "Connection timed out (" + (timeoutMs / 1000.0).ToString("0.#", CultureInfo.InvariantCulture) + "s)";
        }

        internal static void ThrowCancelOrTimeout(CancellationToken ct, string timeoutMessage)
        {
            if (ct.IsCancellationRequested)
                throw new OperationCanceledException(ct);
            throw new TimeoutException(timeoutMessage);
        }

        [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
        public static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            if (a == null || b == null) return false;
            if (b.Length == 0) return a.Length == 0;
            int diff = a.Length ^ b.Length;
            int aLen = a.Length;
            int idx = 0;
            for (int i = 0; i < b.Length; i++)
            {
                byte av = 0;
                if (aLen > 0)
                {
                    av = a[idx];
                    idx++;
                    if (idx == aLen) idx = 0;
                }
                diff |= av ^ b[i];
            }
            return diff == 0;
        }

        public static void CloseGracefully(TcpClient client)
        {
            if (client == null) return;
            // Default Winsock linger (l_onoff=0) flushes the kernel send buffer and delivers TCP FIN
            // cleanly on async/non-blocking sockets without blocking the caller or triggering Shutdown RST.
            try { client.Close(); } catch { }
        }

        public static void CloseQuietly(TcpClient client)
        {
            if (client == null) return;
            try
            {
                var sock = client.Client;
                if (sock != null && sock.Connected)
                    sock.Shutdown(SocketShutdown.Both);
            }
            catch { }
            try { client.Close(); } catch { }
        }
    }
}

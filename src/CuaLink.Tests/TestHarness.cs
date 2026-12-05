using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using CuaLink.Shared;

namespace CuaLink.Tests
{
    internal sealed class TestCase
    {
        public readonly string Name;
        public readonly Func<Task> Run;

        public TestCase(string name, Func<Task> run)
        {
            Name = name;
            Run = run;
        }

        public static TestCase Sync(string name, Action action)
        {
            return new TestCase(name, () =>
            {
                action();
                return Task.CompletedTask;
            });
        }

        public static TestCase Async(string name, Func<Task> action)
        {
            return new TestCase(name, action);
        }
    }

    internal static class TestUtil
    {
        private static readonly object _certLock = new object();
        private static X509Certificate2 _sharedTestCert;
        private static string _sharedTestCertSha256;

        public static X509Certificate2 TestCert
        {
            get
            {
                EnsureTestCert();
                return _sharedTestCert;
            }
        }

        public static string TestCertSha256
        {
            get
            {
                EnsureTestCert();
                return _sharedTestCertSha256;
            }
        }

        private static void EnsureTestCert()
        {
            if (_sharedTestCert != null) return;
            lock (_certLock)
            {
                if (_sharedTestCert == null)
                {
                    _sharedTestCert = TunnelTls.CreateEphemeralTestCertificate(out _sharedTestCertSha256);
                }
            }
        }

        public static void Assert(bool condition, string message)
        {
            if (!condition)
                throw new InvalidOperationException("Assertion failed: " + message);
        }

        public static void AssertThrows<TException>(Action action, string message) where TException : Exception
        {
            try
            {
                action();
            }
            catch (TException)
            {
                return;
            }
            throw new InvalidOperationException("Expected " + typeof(TException).Name + ": " + message);
        }

        public static string CreateTempDir()
        {
            var dir = Path.Combine(Path.GetTempPath(), "cualink-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        public static async Task WaitUntilAsync(Func<bool> predicate, int timeoutMs, string description)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                if (predicate()) return;
                await Task.Delay(25).ConfigureAwait(false);
            }
            if (predicate()) return;
            throw new TimeoutException("Timed out waiting for: " + description);
        }

        public static async Task<byte[]> EchoRoundTripAsync(int forwardPort, byte[] payload)
        {
            using (var cli = new TcpClient { NoDelay = true })
            {
                await cli.ConnectAsync(IPAddress.Loopback, forwardPort).ConfigureAwait(false);
                var s = cli.GetStream();
                await s.WriteAsync(payload, 0, payload.Length).ConfigureAwait(false);
                await s.FlushAsync(CancellationToken.None).ConfigureAwait(false);

                var received = new byte[payload.Length];
                int offset = 0;
                while (offset < received.Length)
                {
                    int n = await s.ReadAsync(received, offset, received.Length - offset).ConfigureAwait(false);
                    if (n == 0) throw new EndOfStreamException("Unexpected EOF at " + offset + "/" + received.Length);
                    offset += n;
                }
                return received;
            }
        }

        public static async Task AssertSocketClosesPromptlyAsync(NetworkStream stream, int timeoutMs, string message)
        {
            var buf = new byte[64];
            var readTask = stream.ReadAsync(buf, 0, buf.Length);
            var done = await Task.WhenAny(readTask, Task.Delay(timeoutMs)).ConfigureAwait(false);
            Assert(done == readTask, message);
            try
            {
                int n = await readTask.ConfigureAwait(false);
                Assert(n == 0, "Expected EOF (0 bytes), got " + n);
            }
            catch (IOException)
            {
                // TCP RST on immediate peer close is also a valid prompt disconnect on Winsock
            }
        }
    }

    internal sealed class MockEchoServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        public int Port { get; }

        public MockEchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _ = Task.Run(() => AcceptLoopAsync(_cts.Token));
        }

        private async Task AcceptLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    var cli = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                    _ = Task.Run(() => HandleClientAsync(cli, ct));
                }
                catch
                {
                    break;
                }
            }
        }

        private async Task HandleClientAsync(TcpClient cli, CancellationToken ct)
        {
            using (cli)
            {
                try
                {
                    using (ct.Register(() => { try { cli.Close(); } catch { } }))
                    {
                        var stream = cli.GetStream();
                        var buf = new byte[16384];
                        while (!ct.IsCancellationRequested)
                        {
                            int n = await stream.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false);
                            if (n == 0) break;
                            await stream.WriteAsync(buf, 0, n, ct).ConfigureAwait(false);
                            await stream.FlushAsync(ct).ConfigureAwait(false);
                        }
                    }
                }
                catch { }
            }
        }

        public void Dispose()
        {
            try { _cts.Cancel(); } catch { }
            try { _listener.Stop(); } catch { }
            try { _cts.Dispose(); } catch { }
        }
    }
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CuaLink.Shared;
using CuaLinkClient;

namespace CuaLink.Tests
{
    internal static class BootstrapTests
    {
        public static IEnumerable<TestCase> GetTests()
        {
            yield return TestCase.Async("Bootstrap_Disabled_HttpRejected_TunnelStillWorks", Bootstrap_Disabled_HttpRejected_TunnelStillWorks);
            yield return TestCase.Async("Bootstrap_Stage1_ReturnsScriptWithoutSecrets", Bootstrap_Stage1_ReturnsScriptWithoutSecrets);
            yield return TestCase.Async("Bootstrap_Stage2_BundleOnlyOverPinnedTls", Bootstrap_Stage2_BundleOnlyOverPinnedTls);
            yield return TestCase.Async("Bootstrap_Stage3_ConfigOnceOverPinnedTls", Bootstrap_Stage3_ConfigOnceOverPinnedTls);
            yield return TestCase.Async("Bootstrap_FullFlow_ThenTunnel_DisablesBootstrap", Bootstrap_FullFlow_ThenTunnel_DisablesBootstrap);
            yield return TestCase.Async("Bootstrap_BeforeAuth_Stage1And2Repeatable", Bootstrap_BeforeAuth_Stage1And2Repeatable);
            yield return TestCase.Async("Bootstrap_PinLockout_AndNonPinPathsNotCounted", Bootstrap_PinLockout_AndNonPinPathsNotCounted);
            yield return TestCase.Async("Bootstrap_PoolSaturated_TunnelStillConnects", Bootstrap_PoolSaturated_TunnelStillConnects);
            yield return TestCase.Async("Bootstrap_PrependByteStreamTunnel_LargePayloadAndDisconnect", Bootstrap_PrependByteStreamTunnel_LargePayloadAndDisconnect);
            yield return TestCase.Sync("Bootstrap_PrependByteStream_YieldsPrefixThenInner", Bootstrap_PrependByteStream_YieldsPrefixThenInner);
            yield return TestCase.Sync("Bootstrap_Guard_AcceptsValidAndShortPath_RejectsUnsafe", Bootstrap_Guard_AcceptsValidAndShortPath_RejectsUnsafe);
            yield return TestCase.Sync("Bootstrap_StaleCleanup_RemovesOnlyStale", Bootstrap_StaleCleanup_RemovesOnlyStale);
            yield return TestCase.Sync("Bootstrap_ClientCli_EphemeralCombinations", Bootstrap_ClientCli_EphemeralCombinations);
            yield return TestCase.Sync("Bootstrap_ClientCli_EphemeralConfigMerge", Bootstrap_ClientCli_EphemeralConfigMerge);
            yield return TestCase.Sync("Bootstrap_Scope_SelfDeleteUsesLauncher_AndRebootOnSessionEnd", Bootstrap_Scope_SelfDeleteUsesLauncher_AndRebootOnSessionEnd);
            yield return TestCase.Sync("Bootstrap_DeleteCommandLine_Shape", Bootstrap_DeleteCommandLine_Shape);
            yield return TestCase.Async("Bootstrap_EphemeralClient_ConfigFetchFailure_SelfDeletes", Bootstrap_EphemeralClient_ConfigFetchFailure_SelfDeletes);
            yield return TestCase.Async("Bootstrap_EphemeralClient_DriverMissing_SelfDeletes", Bootstrap_EphemeralClient_DriverMissing_SelfDeletes);
            yield return TestCase.Async("Bootstrap_EphemeralClient_PortInUse_SelfDeletes", Bootstrap_EphemeralClient_PortInUse_SelfDeletes);
            yield return TestCase.Async("Bootstrap_Stage1Script_PowerShell_DownloadsVerifiesExtracts", Bootstrap_Stage1Script_PowerShell_DownloadsVerifiesExtracts);
            yield return TestCase.Async("Bootstrap_Stage1Script_PowerShell_RollsBackOnLaunchFailure", Bootstrap_Stage1Script_PowerShell_RollsBackOnLaunchFailure);
            yield return TestCase.Async("Bootstrap_Stage1Script_PowerShell_RejectsZipTraversalEntry", Bootstrap_Stage1Script_PowerShell_RejectsZipTraversalEntry);
            yield return TestCase.Async("Bootstrap_RapidSequentialRequests_DoNotTriggerSlotRace", Bootstrap_RapidSequentialRequests_DoNotTriggerSlotRace);
            yield return TestCase.Sync("Security_Bootstrap_Stage1ProductionScript_ElevatesPowerShellAndUsesProgramData", Security_Bootstrap_Stage1ProductionScript_ElevatesPowerShellAndUsesProgramData);
            yield return TestCase.Async("Security_Bootstrap_ConfigIncludesDriverHashes_AndPlaintextCannotSaturate", Security_Bootstrap_ConfigIncludesDriverHashes_AndPlaintextCannotSaturate);
            yield return TestCase.Async("Security_Bootstrap_EnvPinAndHostHeaderCrlfGuard", Security_Bootstrap_EnvPinAndHostHeaderCrlfGuard);
            yield return TestCase.Sync("Security_AuditHardening_DllSearchPathAndPinEviction", Security_AuditHardening_DllSearchPathAndPinEviction);
        }

        // ---------- helpers ----------

        private sealed class Fixture : IDisposable
        {
            public string BundleDir;
            public CuaLinkConfig Config;
            public BootstrapService Service;
            public ReverseTunnelServer Server;
            public MockEchoServer Echo;
            public int Port => Server.BoundControlPort;

            public void Dispose()
            {
                try { Server?.Dispose(); } catch { }
                try { Echo?.Dispose(); } catch { }
                if (BundleDir != null) CuaLinkUtil.TryDeleteDirectoryForcefully(BundleDir, out _);
            }
        }

        private static int GetFreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            int port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        private static string CreateBundleSourceDir()
        {
            var dir = TestUtil.CreateTempDir();
            var rnd = new Random(1234);
            foreach (var name in BootstrapService.BundleFileNames)
            {
                var data = new byte[4096 + rnd.Next(4096)];
                rnd.NextBytes(data);
                File.WriteAllBytes(Path.Combine(dir, name), data);
            }
            // Secrets next to the exes must never be bundled.
            File.WriteAllText(Path.Combine(dir, CuaLinkConfig.ConfigFileName), "Token=secret");
            File.WriteAllText(Path.Combine(dir, "cualink-host.pfx"), "pfx");
            return dir;
        }

        private static Fixture StartFixture(bool withEcho = false)
        {
            var f = new Fixture();
            try
            {
                f.BundleDir = CreateBundleSourceDir();
                int port = GetFreePort();
                f.Config = new CuaLinkConfig
                {
                    HostAddress = "127.0.0.1",
                    TunnelPort = port,
                    Token = CuaLinkUtil.GenerateToken(),
                    TunnelToken = CuaLinkUtil.GenerateToken(),
                    HostCertSha256 = TestUtil.TestCertSha256
                };
                f.Service = BootstrapService.Create(f.BundleDir, f.Config, TestUtil.TestCertSha256, null);
                if (withEcho) f.Echo = new MockEchoServer();
                f.Server = new ReverseTunnelServer(port, 0, f.Config.TunnelToken, TestUtil.TestCert, null, null, bootstrap: f.Service);
                f.Server.Start();
                return f;
            }
            catch
            {
                f.Dispose();
                throw;
            }
        }

        private static async Task<BootstrapService.HttpResult> HttpGetAsync(int port, string path)
        {
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, port).ConfigureAwait(false);
                var stream = client.GetStream();
                return await BootstrapService.SendGetAsync(client, stream, "127.0.0.1", port, path, 64 * 1024 * 1024, 5000, CancellationToken.None).ConfigureAwait(false);
            }
        }

        private static Task<BootstrapService.HttpResult> HttpsGetAsync(int port, string path)
        {
            return BootstrapService.PinnedHttpsGetAsync("127.0.0.1", port, TestUtil.TestCertSha256, path, 64 * 1024 * 1024, 5000, CancellationToken.None);
        }

        private const string SamplePin = "0123456789abcdef0123456789abcdef";
        private const string SamplePinAlt = "fedcba9876543210fedcba9876543210";

        private static string WrongPin(string pin)
        {
            char flipped = pin[0] == '0' ? '1' : '0';
            return flipped + pin.Substring(1);
        }

        private static string Sha256Hex(byte[] data)
        {
            using (var sha = SHA256.Create())
                return CuaLinkUtil.ToLowerHex(sha.ComputeHash(data));
        }

        private static string NewBootDir(string root, string idOverride = null, bool marker = true)
        {
            var id = idOverride ?? CuaLinkUtil.GenerateRandomHex(8);
            var dir = Path.Combine(root, BootDirectoryManager.DirectoryPrefix + id);
            Directory.CreateDirectory(dir);
            if (marker) File.WriteAllText(Path.Combine(dir, BootDirectoryManager.MarkerFileName), id, Encoding.ASCII);
            return dir;
        }

        // ---------- §8-1 ----------

        private static async Task Bootstrap_Disabled_HttpRejected_TunnelStillWorks()
        {
            var token = CuaLinkUtil.GenerateToken();
            using (var echo = new MockEchoServer())
            using (var server = new ReverseTunnelServer(0, 0, token, TestUtil.TestCert, null, null))
            {
                server.Start();
                using (var raw = new TcpClient())
                {
                    await raw.ConnectAsync(IPAddress.Loopback, server.BoundControlPort);
                    var s = raw.GetStream();
                    var req = Encoding.ASCII.GetBytes("GET /123456 HTTP/1.1\r\nHost: x\r\n\r\n");
                    await s.WriteAsync(req, 0, req.Length);
                    var buf = new byte[256];
                    var readTask = s.ReadAsync(buf, 0, buf.Length);
                    var done = await Task.WhenAny(readTask, Task.Delay(5000));
                    TestUtil.Assert(done == readTask, "Connection should be closed promptly");
                    int n = 0;
                    try { n = await readTask; } catch (IOException) { n = 0; }
                    var text = Encoding.ASCII.GetString(buf, 0, n);
                    TestUtil.Assert(!text.StartsWith("HTTP/", StringComparison.Ordinal), "No HTTP response without --bootstrap");
                }

                using (var client = new ReverseTunnelClient("127.0.0.1", server.BoundControlPort, echo.Port, token, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => server.IsClientConnected, 5000, "tunnel connect");
                    var payload = Encoding.UTF8.GetBytes("still works");
                    var echoed = await TestUtil.EchoRoundTripAsync(server.BoundForwardPort, payload);
                    TestUtil.Assert(payload.SequenceEqual(echoed), "Echo mismatch");
                }
            }
        }

        // ---------- §8-2 ----------

        private static async Task Bootstrap_Stage1_ReturnsScriptWithoutSecrets()
        {
            using (var f = StartFixture())
            {
                var plain = await HttpGetAsync(f.Port, "/" + f.Service.Pin);
                TestUtil.Assert(plain.Status == 400, "Plain HTTP Stage 1 must be rejected with 400, got " + plain.Status);

                var r = await HttpsGetAsync(f.Port, "/" + f.Service.Pin);
                TestUtil.Assert(r.Status == 200, "Stage 1 over TLS should be 200, got " + r.Status);
                var script = Encoding.UTF8.GetString(r.Body);
                TestUtil.Assert(script.Contains("$pin='" + f.Service.Pin + "'"), "Script should embed the PIN");
                TestUtil.Assert(script.Contains(f.Service.BundleSha256), "Script should embed BundleSha256");
                TestUtil.Assert(script.Contains(TestUtil.TestCertSha256), "Script should embed cert fingerprint");
                TestUtil.Assert(script.Contains("$h='127.0.0.1'"), "Script should embed resolved host");
                TestUtil.Assert(!script.Contains(f.Config.Token), "Script must not contain Token");
                TestUtil.Assert(!script.Contains(f.Config.TunnelToken), "Script must not contain TunnelToken");

                var r2 = await HttpsGetAsync(f.Port, "/" + f.Service.Pin + "/");
                TestUtil.Assert(r2.Status == 200, "Stage 1 over TLS with trailing slash should be 200");

                var oneLiner = BootstrapService.BuildOneLiner("127.0.0.1", f.Port, f.Service.Pin, TestUtil.TestCertSha256);
                TestUtil.Assert(oneLiner.Contains(TestUtil.TestCertSha256), "One-liner should pin host cert SHA-256");
                TestUtil.Assert(!oneLiner.Contains("\""), "One-liner must not contain double quotes");
                TestUtil.Assert(!oneLiner.Contains("http://"), "One-liner must not use plaintext http://");

                TestUtil.Assert(BootstrapService.ResolveHost("evil';calc;'", IPAddress.Parse("10.1.2.3")) == "10.1.2.3", "Unsafe Host header falls back to local address");
                TestUtil.Assert(BootstrapService.ResolveHost("my-host.local:9000", null) == "my-host.local", "Port is stripped from Host header");
            }
        }

        // ---------- §8-3 ----------

        private static async Task Bootstrap_Stage2_BundleOnlyOverPinnedTls()
        {
            using (var f = StartFixture())
            {
                var plain = await HttpGetAsync(f.Port, "/" + f.Service.Pin + "/bundle.zip");
                TestUtil.Assert(plain.Status == 400, "Plain HTTP bundle should be 400, got " + plain.Status);

                var r = await HttpsGetAsync(f.Port, "/" + f.Service.Pin + "/bundle.zip");
                TestUtil.Assert(r.Status == 200, "Bundle over TLS should be 200, got " + r.Status);
                TestUtil.Assert(Sha256Hex(r.Body) == f.Service.BundleSha256, "BundleSha256 mismatch");

                using (var zip = new ZipArchive(new MemoryStream(r.Body), ZipArchiveMode.Read))
                {
                    var names = zip.Entries.Select(e => e.FullName).OrderBy(n => n, StringComparer.Ordinal).ToArray();
                    var expected = BootstrapService.BundleFileNames.OrderBy(n => n, StringComparer.Ordinal).ToArray();
                    TestUtil.Assert(names.SequenceEqual(expected), "Bundle must contain exactly the 3 executables: " + string.Join(",", names));
                    foreach (var e in zip.Entries)
                    {
                        using (var es = e.Open())
                        using (var ms = new MemoryStream())
                        {
                            es.CopyTo(ms);
                            var src = File.ReadAllBytes(Path.Combine(f.BundleDir, e.FullName));
                            TestUtil.Assert(src.SequenceEqual(ms.ToArray()), "Bundle entry differs: " + e.FullName);
                        }
                    }
                }

                bool rejected = false;
                try
                {
                    await BootstrapService.PinnedHttpsGetAsync("127.0.0.1", f.Port, new string('0', 64), "/" + f.Service.Pin + "/bundle.zip", 1024, 3000, CancellationToken.None);
                }
                catch (Exception)
                {
                    rejected = true;
                }
                TestUtil.Assert(rejected, "Wrong fingerprint must be rejected");
            }
        }

        // ---------- §8-4 ----------

        private static async Task Bootstrap_Stage3_ConfigOnceOverPinnedTls()
        {
            using (var f = StartFixture())
            {
                var plain = await HttpGetAsync(f.Port, "/" + f.Service.Pin + "/config");
                TestUtil.Assert(plain.Status == 400, "Plain HTTP config should be 400");
                TestUtil.Assert(!f.Service.ConfigDelivered, "Plain request must not consume the config");

                var cfg = await BootstrapService.FetchConfigAsync("127.0.0.1", f.Port, TestUtil.TestCertSha256, f.Service.Pin, 5000, CancellationToken.None);
                TestUtil.Assert(cfg.Token == f.Config.Token, "Token mismatch");
                TestUtil.Assert(cfg.TunnelToken == f.Config.TunnelToken, "TunnelToken mismatch");
                TestUtil.Assert(TunnelTls.NormalizeFingerprint(cfg.HostCertSha256) == TestUtil.TestCertSha256, "HostCertSha256 mismatch");
                TestUtil.Assert(cfg.TunnelPort == f.Config.TunnelPort, "TunnelPort mismatch");
                TestUtil.Assert(cfg.McpForwardPort == f.Config.McpForwardPort && cfg.LocalDriverPort == f.Config.LocalDriverPort, "Port mismatch");
                TestUtil.Assert(cfg.HostAddress == f.Config.HostAddress, "HostAddress mismatch");

                var second = await HttpsGetAsync(f.Port, "/" + f.Service.Pin + "/config");
                TestUtil.Assert(second.Status == 410, "Second config request should be 410, got " + second.Status);

                bool msgOk = false;
                try
                {
                    await BootstrapService.FetchConfigAsync("127.0.0.1", f.Port, TestUtil.TestCertSha256, f.Service.Pin, 5000, CancellationToken.None);
                }
                catch (InvalidOperationException ex)
                {
                    msgOk = ex.Message.Contains("already retrieved by another client");
                }
                TestUtil.Assert(msgOk, "410 should surface the interception message");
            }
        }

        // ---------- §8-5 ----------

        private static async Task Bootstrap_FullFlow_ThenTunnel_DisablesBootstrap()
        {
            using (var f = StartFixture(withEcho: true))
            {
                var pin = f.Service.Pin;
                TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + pin)).Status == 200, "Stage 1");
                TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + pin + "/bundle.zip")).Status == 200, "Stage 2");
                var cfg = await BootstrapService.FetchConfigAsync("127.0.0.1", f.Port, TestUtil.TestCertSha256, pin, 5000, CancellationToken.None);

                using (var client = new ReverseTunnelClient("127.0.0.1", f.Port, f.Echo.Port, cfg.TunnelToken, cfg.HostCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => f.Server.IsClientConnected, 5000, "tunnel connect");
                    var payload = Encoding.UTF8.GetBytes("bootstrap tunnel");
                    var echoed = await TestUtil.EchoRoundTripAsync(f.Server.BoundForwardPort, payload);
                    TestUtil.Assert(payload.SequenceEqual(echoed), "Echo mismatch");

                    TestUtil.Assert(f.Service.State == BootstrapState.Disabled, "Bootstrap should be disabled after tunnel auth");
                    TestUtil.Assert((await HttpGetAsync(f.Port, "/" + pin)).Status == 410, "Stage 1 after auth should be 410");
                    TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + pin + "/bundle.zip")).Status == 410, "Stage 2 after auth should be 410");
                    TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + pin + "/config")).Status == 410, "Stage 3 after auth should be 410");
                    TestUtil.Assert((await HttpGetAsync(f.Port, "/favicon.ico")).Status == 410, "Any request after auth should be 410");
                    TestUtil.Assert(f.Server.IsClientConnected, "Tunnel must stay connected");
                }
            }
        }

        // ---------- §8-6 ----------

        private static async Task Bootstrap_BeforeAuth_Stage1And2Repeatable()
        {
            using (var f = StartFixture())
            {
                for (int i = 0; i < 3; i++)
                {
                    TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + f.Service.Pin)).Status == 200, "Stage 1 repeat " + i);
                    var b = await HttpsGetAsync(f.Port, "/" + f.Service.Pin + "/bundle.zip");
                    TestUtil.Assert(b.Status == 200 && Sha256Hex(b.Body) == f.Service.BundleSha256, "Stage 2 repeat " + i);
                }
                TestUtil.Assert(f.Service.State == BootstrapState.Active, "Should remain active");
            }
        }

        // ---------- §8-7 ----------

        private static async Task Bootstrap_PinLockout_AndNonPinPathsNotCounted()
        {
            using (var f = StartFixture())
            {
                var pin = f.Service.Pin;
                var wrong = WrongPin(pin);
                // Plaintext HTTP requests are rejected with 400 and do not consume PIN attempts.
                TestUtil.Assert((await HttpGetAsync(f.Port, "/" + wrong)).Status == 400, "Plaintext wrong PIN should return 400");
                TestUtil.Assert(f.Service.State == BootstrapState.Active, "Plaintext 400 must not count toward lockout");

                foreach (var p in new[] { "/favicon.ico", "/", "/abc", "/123456", "/" + pin.Substring(0, 31), "/" + pin + "0", "/robots.txt" })
                {
                    var r = await HttpsGetAsync(f.Port, p);
                    TestUtil.Assert(r.Status == 404, "Non-PIN path " + p + " should be 404, got " + r.Status);
                }
                var unknownSub = await HttpsGetAsync(f.Port, "/" + pin + "/nope");
                TestUtil.Assert(unknownSub.Status == 404, "Unknown sub-path with valid PIN should be 404");
                TestUtil.Assert(f.Service.State == BootstrapState.Active, "404s must not count toward lockout");

                for (int i = 0; i < BootstrapService.MaxPinFailures; i++)
                {
                    var r = await HttpsGetAsync(f.Port, "/" + wrong + (i % 2 == 0 ? "" : "/config"));
                    TestUtil.Assert(r.Status == 403, "Wrong PIN should be 403");
                }
                // Offending IP (127.0.0.1) is now rate-limited with 403, but global state stays Active so other IPs are not DoS'd.
                TestUtil.Assert(f.Service.State == BootstrapState.Active, "Per-IP backoff must not globally lock out bootstrap");
                TestUtil.Assert(f.Service.IsIpPinBlocked("127.0.0.1", out long rem) && rem > 0, "Offending IP must be blocked");
                TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + pin)).Status == 403, "Correct PIN from blocked IP should be 403");
                TestUtil.Assert((await HttpsGetAsync(f.Port, "/" + pin + "/config")).Status == 403, "Config from blocked IP should be 403");

                // Another IP must still succeed (no single-attacker global DoS).
                var otherIpResp = f.Service.ProcessRequest("GET /" + pin + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", isTls: true, IPAddress.Loopback, "10.0.0.99");
                TestUtil.Assert(otherIpResp.Status == 200, "Other IP must not be DoS'd by offending IP, got " + otherIpResp.Status);
            }
        }

        // ---------- §8-8 ----------

        private static async Task Bootstrap_PoolSaturated_TunnelStillConnects()
        {
            using (var f = StartFixture(withEcho: true))
            {
                var holders = new List<IDisposable>();
                try
                {
                    // Plaintext 'G' must be rejected immediately with 400 without consuming bootstrap slots.
                    var plain = await HttpGetAsync(f.Port, "/" + f.Service.Pin);
                    TestUtil.Assert(plain.Status == 400, "Plaintext bootstrap request must immediately return 400, got " + plain.Status);

                    // Saturate per-IP TLS bootstrap slots from 127.0.0.1.
                    for (int i = 0; i < BootstrapService.MaxBootstrapConnectionsPerIp; i++)
                    {
                        var c = new TcpClient();
                        await c.ConnectAsync(IPAddress.Loopback, f.Port);
                        var ssl = await TunnelTls.AuthenticateClientAsync(c, "127.0.0.1", TestUtil.TestCertSha256, 3000, CancellationToken.None);
                        await ssl.WriteAsync(new[] { (byte)'G' }, 0, 1);
                        await ssl.FlushAsync();
                        holders.Add(ssl);
                        holders.Add(c);
                    }
                    await Task.Delay(300);

                    using (var extra = new TcpClient())
                    {
                        await extra.ConnectAsync(IPAddress.Loopback, f.Port);
                        using (var extraSsl = await TunnelTls.AuthenticateClientAsync(extra, "127.0.0.1", TestUtil.TestCertSha256, 3000, CancellationToken.None))
                        {
                            var req = Encoding.ASCII.GetBytes("GET /" + f.Service.Pin + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
                            await extraSsl.WriteAsync(req, 0, req.Length);
                            await extraSsl.FlushAsync();
                            var buf = new byte[64];
                            bool closedPromptly = false;
                            try
                            {
                                var readTask = extraSsl.ReadAsync(buf, 0, buf.Length);
                                var done = await Task.WhenAny(readTask, Task.Delay(3000));
                                closedPromptly = done == readTask && (await readTask) == 0;
                            }
                            catch (IOException)
                            {
                                closedPromptly = true;
                            }
                            TestUtil.Assert(closedPromptly, "Bootstrap request beyond the per-IP pool limit should be closed promptly");
                        }
                    }

                    using (var client = new ReverseTunnelClient("127.0.0.1", f.Port, f.Echo.Port, f.Config.TunnelToken, TestUtil.TestCertSha256, null, null))
                    {
                        client.Start();
                        await TestUtil.WaitUntilAsync(() => f.Server.IsClientConnected, 4000, "tunnel connect while bootstrap pool is saturated");
                    }
                }
                finally
                {
                    foreach (var h in holders) { try { h.Dispose(); } catch { } }
                }
            }
        }

        // ---------- §8-9 ----------

        private static async Task Bootstrap_PrependByteStreamTunnel_LargePayloadAndDisconnect()
        {
            using (var f = StartFixture(withEcho: true))
            {
                using (var client = new ReverseTunnelClient("127.0.0.1", f.Port, f.Echo.Port, f.Config.TunnelToken, TestUtil.TestCertSha256, null, null))
                {
                    client.Start();
                    await TestUtil.WaitUntilAsync(() => f.Server.IsClientConnected, 5000, "tunnel connect");

                    var big = new byte[1024 * 1024];
                    new Random(7).NextBytes(big);
                    var echoed = await TestUtil.EchoRoundTripAsync(f.Server.BoundForwardPort, big);
                    TestUtil.Assert(big.SequenceEqual(echoed), "1MB payload mismatch");

                    var tasks = Enumerable.Range(0, 8).Select(async i =>
                    {
                        var d = new byte[64 * 1024];
                        new Random(i + 100).NextBytes(d);
                        var e = await TestUtil.EchoRoundTripAsync(f.Server.BoundForwardPort, d);
                        TestUtil.Assert(d.SequenceEqual(e), "Concurrent stream " + i + " mismatch");
                    }).ToArray();
                    await Task.WhenAll(tasks);
                }
                await TestUtil.WaitUntilAsync(() => !f.Server.IsClientConnected, 5000, "server notices client disconnect");
            }
        }

        private static void Bootstrap_PrependByteStream_YieldsPrefixThenInner()
        {
            var inner = new MemoryStream(); inner.Write(Encoding.ASCII.GetBytes("BCDEF"), 0, 5); inner.Position = 0;
            using (var s = new PrependByteStream(inner, new[] { (byte)'A' }))
            {
                var buf = new byte[10];
                int n1 = s.Read(buf, 0, 10);
                TestUtil.Assert(n1 == 1 && buf[0] == (byte)'A', "First read should return only the prefix");
                int n2 = s.ReadAsync(buf, 0, 10).GetAwaiter().GetResult();
                TestUtil.Assert(n2 == 5 && Encoding.ASCII.GetString(buf, 0, 5) == "BCDEF", "Then the inner stream");
                TestUtil.Assert(s.Read(buf, 0, 10) == 0, "EOF passes through");
                s.Write(new byte[] { 1, 2 }, 0, 2);
                TestUtil.Assert(inner.Length == 7, "Writes are delegated to inner");
            }
            TestUtil.AssertThrows<ObjectDisposedException>(() => inner.ReadByte(), "Dispose closes the inner stream");
        }

        // ---------- §8-10 ----------

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetShortPathName(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);

        private static void Bootstrap_Guard_AcceptsValidAndShortPath_RejectsUnsafe()
        {
            var root = Path.Combine(TestUtil.CreateTempDir(), "long folder name with spaces");
            Directory.CreateDirectory(root);
            try
            {
                var good = NewBootDir(root);
                File.WriteAllBytes(Path.Combine(good, "CuaLinkClient.exe"), new byte[1]);
                File.WriteAllBytes(Path.Combine(good, BootDirectoryManager.LockFileName), new byte[0]);
                Directory.CreateDirectory(Path.Combine(good, RuntimeDirectoryManager.DirectoryPrefix + "abcd"));
                TestUtil.Assert(BootDirectoryManager.IsDeletableBootDirectory(good, out string norm, out string reason), "Valid folder should be accepted: " + reason);
                TestUtil.Assert(string.Equals(norm, good, StringComparison.OrdinalIgnoreCase), "Normalized path should equal long path");
                TestUtil.Assert(BootDirectoryManager.IsDeletableBootDirectory(good.ToUpperInvariant(), out _, out _) || !Directory.Exists(good.ToUpperInvariant()), "Case-insensitive name");

                var sb = new StringBuilder(1024);
                uint n = GetShortPathName(good, sb, (uint)sb.Capacity);
                var shortPath = n > 0 ? sb.ToString() : null;
                if (shortPath != null && !string.Equals(shortPath, good, StringComparison.OrdinalIgnoreCase))
                {
                    TestUtil.Assert(BootDirectoryManager.IsDeletableBootDirectory(shortPath, out string normShort, out string r2), "8.3 path should be accepted: " + r2);
                    TestUtil.Assert(string.Equals(normShort, good, StringComparison.OrdinalIgnoreCase), "8.3 path should normalize to long path, got " + normShort);
                }
                else
                {
                    Console.WriteLine("  (8.3 short names unavailable on this volume; short-path check skipped)");
                }

                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(good + "\\", out _, out _) ||
                    BootDirectoryManager.IsDeletableBootDirectory(good, out _, out _), "Trailing slash input is trimmed, never yields trailing slash");

                var badName = Path.Combine(root, "cualink-boot-xyz");
                Directory.CreateDirectory(badName);
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(badName, out _, out _), "Bad folder name rejected");

                var noMarker = NewBootDir(root, marker: false);
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(noMarker, out _, out _), "Missing marker rejected");

                var mismatch = NewBootDir(root);
                File.WriteAllText(Path.Combine(mismatch, BootDirectoryManager.MarkerFileName), "0000000000000000", Encoding.ASCII);
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(mismatch, out _, out _), "Marker mismatch rejected");

                var extraFile = NewBootDir(root);
                File.WriteAllText(Path.Combine(extraFile, "notes.txt"), "user data");
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(extraFile, out _, out _), "Unexpected file rejected");

                var extraDir = NewBootDir(root);
                Directory.CreateDirectory(Path.Combine(extraDir, "Documents"));
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(extraDir, out _, out _), "Unexpected directory rejected");

                var target = TestUtil.CreateTempDir();
                try
                {
                    var junctionInside = NewBootDir(root);
                    var j1 = Path.Combine(junctionInside, RuntimeDirectoryManager.DirectoryPrefix + "j");
                    TestUtil.Assert(CreateJunction(j1, target), "mklink /J failed");
                    TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(junctionInside, out _, out _), "Junction entry rejected");

                    var jTarget = NewBootDir(target);
                    var junctionBoot = Path.Combine(root, Path.GetFileName(jTarget));
                    TestUtil.Assert(CreateJunction(junctionBoot, jTarget), "mklink /J failed");
                    TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(junctionBoot, out _, out _), "Junction boot folder rejected");
                    Directory.Delete(junctionBoot);
                    Directory.Delete(j1);
                }
                finally
                {
                    CuaLinkUtil.TryDeleteDirectoryForcefully(target, out _);
                }

                var metaRoot = Path.Combine(root, "a&b");
                Directory.CreateDirectory(metaRoot);
                var meta = NewBootDir(metaRoot);
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(meta, out _, out string mr) && mr.Contains("metacharacters"), "Shell metacharacter path rejected");
                var pctRoot = Path.Combine(root, "x%TEMP%");
                Directory.CreateDirectory(pctRoot);
                TestUtil.Assert(!BootDirectoryManager.IsDeletableBootDirectory(NewBootDir(pctRoot), out _, out _), "% path rejected");
            }
            finally
            {
                CuaLinkUtil.TryDeleteDirectoryForcefully(Path.GetDirectoryName(root), out _);
            }
        }

        private static bool CreateJunction(string link, string target)
        {
            var psi = new ProcessStartInfo("cmd.exe", "/d /c mklink /J \"" + link + "\" \"" + target + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (var p = Process.Start(psi))
            {
                p.StandardOutput.ReadToEnd();
                p.StandardError.ReadToEnd();
                p.WaitForExit(5000);
                return p.ExitCode == 0 && Directory.Exists(link);
            }
        }

        // ---------- §8-11 ----------

        private static void Bootstrap_StaleCleanup_RemovesOnlyStale()
        {
            var root = TestUtil.CreateTempDir();
            FileStream held = null;
            try
            {
                var self = NewBootDir(root);
                File.WriteAllBytes(Path.Combine(self, BootDirectoryManager.LockFileName), new byte[0]);

                var released = NewBootDir(root);
                File.WriteAllBytes(Path.Combine(released, BootDirectoryManager.LockFileName), new byte[0]);
                File.WriteAllBytes(Path.Combine(released, "cua-driver.exe"), new byte[8]);

                var locked = NewBootDir(root);
                held = BootDirectoryManager.AcquireLock(locked);

                var oldNoLock = NewBootDir(root);
                Directory.SetCreationTimeUtc(oldNoLock, DateTime.UtcNow.AddMinutes(-11));

                var newNoLock = NewBootDir(root);

                var unsafeOld = NewBootDir(root);
                File.WriteAllText(Path.Combine(unsafeOld, "user.txt"), "keep");
                Directory.SetCreationTimeUtc(unsafeOld, DateTime.UtcNow.AddMinutes(-60));

                int removed = BootDirectoryManager.CleanupStaleDirectories(new[] { root, root + "\\" }, self, DateTime.UtcNow, null);

                TestUtil.Assert(removed == 2, "Expected 2 removals, got " + removed);
                TestUtil.Assert(!Directory.Exists(released), "Released-lock folder should be removed");
                TestUtil.Assert(!Directory.Exists(oldNoLock), "Old lockless folder should be removed");
                TestUtil.Assert(Directory.Exists(locked), "Locked folder must remain");
                TestUtil.Assert(Directory.Exists(newNoLock), "Recent lockless folder must remain");
                TestUtil.Assert(Directory.Exists(self), "Self folder must remain");
                TestUtil.Assert(Directory.Exists(unsafeOld), "Folder failing the guard must remain");
            }
            finally
            {
                held?.Dispose();
                CuaLinkUtil.TryDeleteDirectoryForcefully(root, out _);
            }
        }

        // ---------- §8-12 ----------

        private static void Bootstrap_ClientCli_EphemeralCombinations()
        {
            var fp = TestUtil.TestCertSha256;
            var full = new[] { "--ephemeral", "--host", "10.0.0.1", "--tunnel-port", "9000", "--cert-sha256", fp, "--bootstrap-pin", SamplePin };
            TestUtil.Assert(ClientCliOptions.TryParse(full, "C:\\x", out ClientCliOptions ok, out string err), "Full ephemeral args should parse: " + err);
            TestUtil.Assert(ok.Ephemeral && ok.BootstrapPin == SamplePin && ok.BootstrapPinFromCli, "Ephemeral flags");
            TestUtil.Assert(ClientCliOptions.TryParse(full.Concat(new[] { "--driver-port", "8181", "--debug" }).ToArray(), "C:\\x", out _, out err), "--driver-port/--debug allowed: " + err);

            Action<string[], string> expectFail = (args, why) =>
                TestUtil.Assert(!ClientCliOptions.TryParse(args, "C:\\x", out _, out _), why);

            for (int drop = 1; drop < full.Length; drop += 2)
            {
                var args = full.Where((_, i) => i != drop && i != drop + 1).ToArray();
                expectFail(args, "Missing " + full[drop] + " should fail");
            }
            expectFail(full.Concat(new[] { "-c", "C:\\x\\cualink.ini" }).ToArray(), "--ephemeral + -c should fail");
            expectFail(full.Concat(new[] { "--config", "C:\\x\\cualink.ini" }).ToArray(), "--ephemeral + --config should fail");
            expectFail(full.Concat(new[] { "--allow-insecure-config" }).ToArray(), "--ephemeral + --allow-insecure-config should fail");
            expectFail(full.Concat(new[] { "--token", CuaLinkUtil.GenerateToken() }).ToArray(), "--ephemeral + --token should fail");
            expectFail(full.Concat(new[] { "--tunnel-token", CuaLinkUtil.GenerateToken() }).ToArray(), "--ephemeral + --tunnel-token should fail");
            expectFail(new[] { "--ephemeral", "--host", "h", "--tunnel-port", "9000", "--cert-sha256", fp, "--bootstrap-pin", "123456" }, "Weak 6-digit PIN must be rejected");
            expectFail(new[] { "--ephemeral", "--host", "h", "--tunnel-port", "9000", "--cert-sha256", fp, "--bootstrap-pin", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" }, "Non-hex 32-char token should fail");
            expectFail(new[] { "--ephemeral", "--host", "h", "--tunnel-port", "9000", "--cert-sha256", "abc", "--bootstrap-pin", SamplePin }, "Bad fingerprint should fail");
            expectFail(new[] { "--bootstrap-pin", SamplePin }, "--bootstrap-pin without --ephemeral should fail");
        }

        private static void Bootstrap_ClientCli_EphemeralConfigMerge()
        {
            var fp = TestUtil.TestCertSha256;
            ClientCliOptions.TryParse(new[] { "--ephemeral", "--host", "10.9.8.7", "--tunnel-port", "9100", "--cert-sha256", fp, "--bootstrap-pin", SamplePin, "--driver-port", "8181" },
                "C:\\x", out ClientCliOptions o, out _);
            var fetched = new CuaLinkConfig
            {
                HostAddress = "other-name",
                TunnelPort = 9000,
                Token = CuaLinkUtil.GenerateToken(),
                TunnelToken = CuaLinkUtil.GenerateToken(),
                HostCertSha256 = fp
            };
            TestUtil.Assert(o.TryBuildEphemeralConfig(fetched, out CuaLinkConfig c, out string err), "Merge should succeed: " + err);
            TestUtil.Assert(c.HostAddress == "10.9.8.7" && c.TunnelPort == 9100 && c.LocalDriverPort == 8181, "CLI values override fetched host/port");

            var mismatched = new CuaLinkConfig { Token = fetched.Token, TunnelToken = fetched.TunnelToken, HostCertSha256 = new string('a', 64) };
            TestUtil.Assert(!o.TryBuildEphemeralConfig(mismatched, out _, out _), "Fingerprint mismatch should fail");

            var noToken = new CuaLinkConfig { Token = "", TunnelToken = fetched.TunnelToken, HostCertSha256 = fp };
            TestUtil.Assert(!o.TryBuildEphemeralConfig(noToken, out _, out _), "Missing Token should fail validation");
        }

        // ---------- §8-13 ----------

        private static void Bootstrap_Scope_SelfDeleteUsesLauncher_AndRebootOnSessionEnd()
        {
            var origLauncher = BootDirectoryManager.SelfDeleteLauncher;
            var origReboot = BootDirectoryManager.RebootDeleteRegistrar;
            var root = TestUtil.CreateTempDir();
            try
            {
                var launched = new List<string>();
                var rebooted = new List<string>();
                BootDirectoryManager.SelfDeleteLauncher = d => { launched.Add(d); return true; };
                BootDirectoryManager.RebootDeleteRegistrar = d => { rebooted.Add(d); return true; };

                var dir = NewBootDir(root);
                var scope = EphemeralBootScope.Begin(dir, null);
                TestUtil.Assert(scope.IsEligible, "Scope should be eligible: " + scope.IneligibleReason);
                TestUtil.Assert(File.Exists(Path.Combine(dir, BootDirectoryManager.LockFileName)), ".bootlock should be created");
                TestUtil.AssertThrows<IOException>(() => BootDirectoryManager.AcquireLock(dir).Dispose(), ".bootlock should be held exclusively");
                scope.Complete(false);
                scope.Complete(false);
                TestUtil.Assert(launched.Count == 1 && string.Equals(launched[0], dir, StringComparison.OrdinalIgnoreCase), "Launcher called exactly once with the folder");
                TestUtil.Assert(rebooted.Count == 0, "Normal exit must not register delete-on-reboot");
                BootDirectoryManager.AcquireLock(dir).Dispose();

                launched.Clear();
                var dir2 = NewBootDir(root);
                EphemeralBootScope.Begin(dir2, null).Complete(true);
                TestUtil.Assert(launched.Count == 0 && rebooted.Count == 1, "Session end uses delete-on-reboot only");

                rebooted.Clear();
                BootDirectoryManager.SelfDeleteLauncher = d => false;
                var dir3 = NewBootDir(root);
                EphemeralBootScope.Begin(dir3, null).Complete(false);
                TestUtil.Assert(rebooted.Count == 1, "Helper start failure falls back to delete-on-reboot");

                rebooted.Clear();
                var notBoot = Path.Combine(root, "plain-folder");
                Directory.CreateDirectory(notBoot);
                var s4 = EphemeralBootScope.Begin(notBoot, null);
                TestUtil.Assert(!s4.IsEligible, "Non-boot folder is not eligible");
                s4.Complete(false);
                TestUtil.Assert(rebooted.Count == 0 && Directory.Exists(notBoot), "Non-boot folder untouched");
            }
            finally
            {
                BootDirectoryManager.SelfDeleteLauncher = origLauncher;
                BootDirectoryManager.RebootDeleteRegistrar = origReboot;
                CuaLinkUtil.TryDeleteDirectoryForcefully(root, out _);
            }
        }

        private static void Bootstrap_DeleteCommandLine_Shape()
        {
            var cmd = BootDirectoryManager.BuildDeleteCommandLine(@"C:\Temp\cualink-boot-0123456789abcdef");
            TestUtil.Assert(cmd.StartsWith("/d /v:off /c ", StringComparison.Ordinal), "cmd.exe disables AutoRun and delayed expansion");
            TestUtil.Assert(cmd.Contains("rmdir /s /q \"C:\\Temp\\cualink-boot-0123456789abcdef\""), "rmdir quoted path");
            TestUtil.Assert(cmd.Contains("(1,1,15)"), "15 retries");
            TestUtil.Assert(cmd.Contains("ping.exe\" -n 2 127.0.0.1 >nul"), "full-path ping wait");
            TestUtil.Assert(!cmd.Contains("timeout"), "No timeout command");
        }

        private static string FindClientExe()
        {
            var baseDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            var config = Path.GetFileName(baseDir);
            var candidate = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "CuaLinkClient", "bin", config, "CuaLinkClient.exe"));
            if (!File.Exists(candidate))
                throw new FileNotFoundException("Build CuaLinkClient first: " + candidate);
            return candidate;
        }

        private static string PrepareBootClient(string root, bool withDriver)
        {
            var dir = NewBootDir(root);
            File.Copy(FindClientExe(), Path.Combine(dir, "CuaLinkClient.exe"));
            if (withDriver) File.WriteAllBytes(Path.Combine(dir, "cua-driver.exe"), new byte[16]);
            return dir;
        }

        private static async Task<int> RunEphemeralClientAsync(string bootDir, int port, string pin, int? driverPort, StringBuilder output)
        {
            var args = "--ephemeral --host 127.0.0.1 --tunnel-port " + port + " --cert-sha256 " + TestUtil.TestCertSha256 + " --bootstrap-pin " + pin;
            if (driverPort.HasValue) args += " --driver-port " + driverPort.Value;
            var psi = new ProcessStartInfo(Path.Combine(bootDir, "CuaLinkClient.exe"), args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            // The client manifest requires elevation; run it as invoker for tests.
            psi.EnvironmentVariables["__COMPAT_LAYER"] = "RunAsInvoker";
            using (var p = new Process { StartInfo = psi })
            {
                p.OutputDataReceived += (s, e) => { if (e.Data != null) lock (output) output.AppendLine(e.Data); };
                p.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (output) output.AppendLine(e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                var exited = await Task.Run(() => p.WaitForExit(12000));
                if (!exited)
                {
                    try { p.Kill(); } catch { }
                    throw new TimeoutException("Ephemeral client did not exit");
                }
                return p.ExitCode;
            }
        }

        private static async Task AssertEphemeralSelfDeletes(string bootDir, int exitCode, StringBuilder output, string expectInOutput)
        {
            TestUtil.Assert(exitCode == 1, "Expected exit code 1, got " + exitCode + "\n" + output);
            if (expectInOutput != null)
                TestUtil.Assert(output.ToString().Contains(expectInOutput), "Expected '" + expectInOutput + "' in output:\n" + output);
            await TestUtil.WaitUntilAsync(() => !Directory.Exists(bootDir), 6000, "bootstrap folder self-delete");
        }

        private static async Task Bootstrap_EphemeralClient_ConfigFetchFailure_SelfDeletes()
        {
            var root = TestUtil.CreateTempDir();
            try
            {
                var dir = PrepareBootClient(root, withDriver: true);
                var output = new StringBuilder();
                int code = await RunEphemeralClientAsync(dir, GetFreePort(), SamplePin, null, output);
                await AssertEphemeralSelfDeletes(dir, code, output, "Error:");
            }
            finally
            {
                CuaLinkUtil.TryDeleteDirectoryForcefully(root, out _);
            }
        }

        private static async Task Bootstrap_EphemeralClient_DriverMissing_SelfDeletes()
        {
            var root = TestUtil.CreateTempDir();
            try
            {
                using (var f = StartFixture())
                {
                    var dir = PrepareBootClient(root, withDriver: false);
                    var output = new StringBuilder();
                    int code = await RunEphemeralClientAsync(dir, f.Port, f.Service.Pin, null, output);
                    TestUtil.Assert(f.Service.ConfigDelivered, "Config should have been fetched before the driver check");
                    await AssertEphemeralSelfDeletes(dir, code, output, "cua-driver.exe not found");
                    TestUtil.Assert(!output.ToString().Contains(f.Config.Token), "Token must not be logged");
                }
            }
            finally
            {
                CuaLinkUtil.TryDeleteDirectoryForcefully(root, out _);
            }
        }

        private static async Task Bootstrap_EphemeralClient_PortInUse_SelfDeletes()
        {
            var root = TestUtil.CreateTempDir();
            var busy = new TcpListener(IPAddress.Loopback, 0);
            busy.Start();
            try
            {
                using (var f = StartFixture())
                {
                    var dir = PrepareBootClient(root, withDriver: true);
                    var output = new StringBuilder();
                    int code = await RunEphemeralClientAsync(dir, f.Port, f.Service.Pin, ((IPEndPoint)busy.LocalEndpoint).Port, output);
                    await AssertEphemeralSelfDeletes(dir, code, output, "already in use");
                }
            }
            finally
            {
                busy.Stop();
                CuaLinkUtil.TryDeleteDirectoryForcefully(root, out _);
            }
        }

        // ---------- §8-14 ----------

        private static async Task<string> RunStage1Async(int port, string pin, string certSha256, string tempDir)
        {
            var oneLiner = BootstrapService.BuildOneLiner("127.0.0.1", port, pin, certSha256);
            var psi = new ProcessStartInfo(
                Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + oneLiner + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true
            };
            // A pwsh 7 parent leaks its PSModulePath, which makes Windows PowerShell 5.1 hang at startup.
            psi.EnvironmentVariables.Remove("PSModulePath");
            psi.EnvironmentVariables["TEMP"] = tempDir;
            psi.EnvironmentVariables["TMP"] = tempDir;
            using (var p = Process.Start(psi))
            {
                p.StandardInput.Close();
                var outTask = p.StandardOutput.ReadToEndAsync();
                var errTask = p.StandardError.ReadToEndAsync();
                var exited = await Task.Run(() => p.WaitForExit(13000));
                if (!exited)
                {
                    try { p.Kill(); } catch { }
                    string partial = "";
                    try { partial = await outTask + await errTask; } catch { }
                    throw new TimeoutException("powershell.exe did not exit. Output:\n" + partial);
                }
                return await outTask + await errTask;
            }
        }

        private static async Task Bootstrap_Stage1Script_PowerShell_DownloadsVerifiesExtracts()
        {
            var temp = TestUtil.CreateTempDir();
            try
            {
                using (var f = StartFixture())
                {
                    f.Service.LaunchCommandOverride = "[IO.File]::WriteAllText((Join-Path $dir 'launched.txt'),(($al -join ' ') + '|PIN=' + $env:CUALINK_BOOTSTRAP_PIN))";
                    var output = await RunStage1Async(f.Port, f.Service.Pin, TestUtil.TestCertSha256, temp);

                    var dirs = Directory.GetDirectories(temp, "cualink-boot-*");
                    TestUtil.Assert(dirs.Length == 1, "Expected one extracted folder. Output:\n" + output);
                    var dir = dirs[0];
                    var id = Path.GetFileName(dir).Substring(BootDirectoryManager.DirectoryPrefix.Length);
                    TestUtil.Assert(System.Text.RegularExpressions.Regex.IsMatch(id, "^[0-9a-f]{16}$"), "Folder id should be 16 hex: " + id);
                    TestUtil.Assert(File.ReadAllText(Path.Combine(dir, BootDirectoryManager.MarkerFileName)) == id, "Marker content");
                    TestUtil.Assert(!File.Exists(Path.Combine(dir, "bundle.zip")), "bundle.zip should be removed after extraction");
                    TestUtil.Assert(!File.Exists(Path.Combine(dir, CuaLinkConfig.ConfigFileName)), "cualink.ini must never be written");
                    foreach (var name in BootstrapService.BundleFileNames)
                    {
                        var extracted = Path.Combine(dir, name);
                        TestUtil.Assert(File.Exists(extracted), "Missing extracted " + name);
                        TestUtil.Assert(File.ReadAllBytes(extracted).SequenceEqual(File.ReadAllBytes(Path.Combine(f.BundleDir, name))), "Extracted file differs: " + name);
                    }
                    var launched = File.ReadAllText(Path.Combine(dir, "launched.txt"));
                    var expectedArgs = "--ephemeral --host 127.0.0.1 --tunnel-port " + f.Port + " --cert-sha256 " + TestUtil.TestCertSha256;
                    TestUtil.Assert(!launched.Contains("--bootstrap-pin"), "Stage 1 must pass PIN via CUALINK_BOOTSTRAP_PIN env var, not CLI args: " + launched);
                    TestUtil.Assert(launched == expectedArgs + "|PIN=" + f.Service.Pin, "Launch args/env mismatch: " + launched);
                    TestUtil.Assert(!f.Service.ConfigDelivered, "Stage 1 script must not fetch the config");
                }
            }
            finally
            {
                CuaLinkUtil.TryDeleteDirectoryForcefully(temp, out _);
            }
        }

        private static async Task Bootstrap_Stage1Script_PowerShell_RollsBackOnLaunchFailure()
        {
            var temp = TestUtil.CreateTempDir();
            try
            {
                using (var f = StartFixture())
                {
                    f.Service.LaunchCommandOverride = "throw 'simulated UAC cancel'";
                    var output = await RunStage1Async(f.Port, f.Service.Pin, TestUtil.TestCertSha256, temp);
                    TestUtil.Assert(output.Contains("simulated UAC cancel"), "Error should be shown. Output:\n" + output);
                    TestUtil.Assert(Directory.GetDirectories(temp, "cualink-boot-*").Length == 0, "Folder should be rolled back");

                    // Wrong certificate pin at Stage 1: pinned TLS handshake must reject before executing any script.
                    int otherPort = GetFreePort();
                    var otherCfg = new CuaLinkConfig
                    {
                        HostAddress = "127.0.0.1",
                        TunnelPort = otherPort,
                        Token = CuaLinkUtil.GenerateToken(),
                        TunnelToken = CuaLinkUtil.GenerateToken(),
                        HostCertSha256 = TestUtil.TestCertSha256
                    };
                    // One-liner pins TestCertSha256, but this server presents a different certificate.
                    var otherSvc = BootstrapService.Create(f.BundleDir, otherCfg, TestUtil.TestCertSha256, null);
                    otherSvc.LaunchCommandOverride = "[IO.File]::WriteAllText((Join-Path $dir 'launched.txt'),'x')";
                    using (var other = new ReverseTunnelServer(otherPort, 0, otherCfg.TunnelToken, TunnelTls.CreateEphemeralTestCertificate(out _), null, null, bootstrap: otherSvc))
                    {
                        other.Start();
                        var out2 = await RunStage1Async(otherPort, otherSvc.Pin, TestUtil.TestCertSha256, temp);
                        TestUtil.Assert(out2.Length > 0, "Pin mismatch should emit an error. Output:\n" + out2);
                        TestUtil.Assert(Directory.GetDirectories(temp, "cualink-boot-*").Length == 0, "No boot folder should exist after Stage 1 pin mismatch");
                    }
                }
            }
            finally
            {
                CuaLinkUtil.TryDeleteDirectoryForcefully(temp, out _);
            }
        }

        private static async Task Bootstrap_Stage1Script_PowerShell_RejectsZipTraversalEntry()
        {
            var temp = TestUtil.CreateTempDir();
            try
            {
                byte[] evilZip;
                using (var ms = new MemoryStream())
                {
                    using (var za = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                    {
                        foreach (var name in BootstrapService.BundleFileNames)
                        {
                            var entry = za.CreateEntry(name);
                            using (var sw = new StreamWriter(entry.Open(), Encoding.ASCII))
                                sw.Write("dummy-" + name);
                        }
                        var escapeEntry = za.CreateEntry(@"..\escape.txt");
                        using (var sw = new StreamWriter(escapeEntry.Open(), Encoding.ASCII))
                            sw.Write("escaped");
                    }
                    evilZip = ms.ToArray();
                }

                int port = GetFreePort();
                var cfg = new CuaLinkConfig
                {
                    HostAddress = "127.0.0.1",
                    TunnelPort = port,
                    Token = CuaLinkUtil.GenerateToken(),
                    TunnelToken = CuaLinkUtil.GenerateToken(),
                    HostCertSha256 = TestUtil.TestCertSha256
                };
                var svc = new BootstrapService(SamplePin, evilZip, cfg.Serialize(), TestUtil.TestCertSha256, port, null);
                var launchMarker = Path.Combine(temp, "launched-marker.txt");
                svc.LaunchCommandOverride = "[IO.File]::WriteAllText('" + launchMarker.Replace("'", "''") + "','launched')";

                using (var server = new ReverseTunnelServer(port, 0, cfg.TunnelToken, TestUtil.TestCert, null, null, bootstrap: svc))
                {
                    server.Start();
                    var output = await RunStage1Async(port, svc.Pin, TestUtil.TestCertSha256, temp);
                    TestUtil.Assert(output.Contains("Unexpected bundle entry"), "Traversal entry should be rejected. Output:\n" + output);
                    TestUtil.Assert(!File.Exists(Path.Combine(temp, "escape.txt")), "Traversal entry must not write outside the boot directory");
                    TestUtil.Assert(!File.Exists(launchMarker), "Client must not launch after rejected bundle");
                    TestUtil.Assert(Directory.GetDirectories(temp, "cualink-boot-*").Length == 0, "Boot directory should be rolled back on rejection");
                }
            }
            finally
            {
                CuaLinkUtil.TryDeleteDirectoryForcefully(temp, out _);
            }
        }

        private static async Task Bootstrap_RapidSequentialRequests_DoNotTriggerSlotRace()
        {
            using (var f = StartFixture())
            {
                for (int i = 0; i < 20; i++)
                {
                    var r = await HttpsGetAsync(f.Port, "/favicon.ico");
                    TestUtil.Assert(r.Status == 404, "Rapid sequential TLS request #" + i + " should return 404, got " + r.Status);
                }
                var stage1 = await HttpsGetAsync(f.Port, "/" + f.Service.Pin);
                TestUtil.Assert(stage1.Status == 200, "Stage 1 should succeed after rapid sequential requests");
            }
        }

        private static void Security_Bootstrap_Stage1ProductionScript_ElevatesPowerShellAndUsesProgramData()
        {
            using (var f = StartFixture())
            {
                TestUtil.Assert(f.Service.Pin.Length == BootstrapService.PinHexLength && BootstrapService.IsValidPin(f.Service.Pin),
                    "Generated bootstrap token must be 32 hex chars (128-bit)");

                var script = f.Service.BuildStage1Script("127.0.0.1");
                TestUtil.Assert(script.Contains("WindowsBuiltInRole]::Administrator"), "Production Stage 1 must check admin elevation first");
                TestUtil.Assert(script.Contains(@"System32\WindowsPowerShell\v1.0\powershell.exe"), "Production Stage 1 must elevate System32 PowerShell");
                TestUtil.Assert(script.Contains("-EncodedCommand"), "Production Stage 1 must pass encoded re-fetch script to elevated PowerShell");
                TestUtil.Assert(script.Contains("CommonApplicationData"), "Production Stage 1 must stage under ProgramData");
                TestUtil.Assert(script.Contains(@"System32\config\systemprofile\AppData\Local\CuaLink"), "Production Stage 1 must include systemprofile fallback against ProgramData squatting");
                TestUtil.Assert(script.Contains("S-1-5-32-544") && script.Contains("S-1-5-18"), "Production Stage 1 must set Administrators/SYSTEM-only ACL");
                TestUtil.Assert(!script.Contains("-FilePath $exe -Verb RunAs"), "Production Stage 1 must not UAC-elevate an exe from a temp dir");

                // Verify the elevated Stage 1 Base64 payload never embeds the bootstrap token in the command line (SEC-03).
                var m = System.Text.RegularExpressions.Regex.Match(script, @"FromBase64String\('([A-Za-z0-9+/=]+)'\)");
                TestUtil.Assert(m.Success, "Production Stage 1 must embed Base64 elevated re-fetch body");
                var decodedElv = Encoding.UTF8.GetString(Convert.FromBase64String(m.Groups[1].Value));
                TestUtil.Assert(!decodedElv.Contains(f.Service.Pin), "Elevated PowerShell command line must never embed the bootstrap token");
                TestUtil.Assert(decodedElv.Contains(TestUtil.TestCertSha256), "Elevated re-fetch body must pin the host certificate SHA-256");
                TestUtil.Assert(decodedElv.Contains("Remove-Item -LiteralPath $pf -Force"), "Elevated re-fetch body must scrub and delete the temp token file");
                TestUtil.Assert(decodedElv.Contains("$safePf=$false") && decodedElv.Contains("if($safePf -and "), "Elevated re-fetch finally block must guard scrub/delete against reparse points");
                TestUtil.Assert(decodedElv.Contains("NotBefore.ToUniversalTime()") && decodedElv.Contains("NotAfter.ToUniversalTime()"), "Elevated re-fetch TLS callback must check certificate validity period");
                TestUtil.Assert(script.Contains("NotBefore.ToUniversalTime()") && script.Contains("NotAfter.ToUniversalTime()"), "Stage 1 TLS callback must check certificate validity period");
            }
        }

        private static async Task Security_Bootstrap_ConfigIncludesDriverHashes_AndPlaintextCannotSaturate()
        {
            using (var f = StartFixture())
            {
                // Plaintext 'G' requests up to per-IP cap must return 400 promptly without saturating TLS bootstrap slots.
                for (int round = 0; round < 2; round++)
                {
                    if (round > 0)
                        await Task.Delay(150);
                    var plainTasks = Enumerable.Range(0, TunnelProtocol.MaxPendingAuthConnectionsPerIp)
                        .Select(_ => HttpGetAsync(f.Port, "/" + f.Service.Pin))
                        .ToArray();
                    var plainResults = await Task.WhenAll(plainTasks);
                    foreach (var r in plainResults)
                        TestUtil.Assert(r.Status == 400, "Plaintext 'G' must return 400, got " + r.Status);
                }

                var cfg = await BootstrapService.FetchConfigAsync("127.0.0.1", f.Port, TestUtil.TestCertSha256, f.Service.Pin, 5000, CancellationToken.None);
                var expectedDriverHash = SafeFileOps.ComputeFileSha256Hex(Path.Combine(f.BundleDir, "cua-driver.exe"));
                var expectedUiaHash = SafeFileOps.ComputeFileSha256Hex(Path.Combine(f.BundleDir, "cua-driver-uia.exe"));
                TestUtil.Assert(cfg.ExpectedDriverSha256 == expectedDriverHash, "Stage 3 config must carry cua-driver.exe SHA-256");
                TestUtil.Assert(cfg.ExpectedDriverUiaSha256 == expectedUiaHash, "Stage 3 config must carry cua-driver-uia.exe SHA-256");
            }
        }

        private static async Task Security_Bootstrap_EnvPinAndHostHeaderCrlfGuard()
        {
            var fp = TestUtil.TestCertSha256;
            // CUALINK_BOOTSTRAP_PIN env var satisfies --ephemeral without exposing token on CLI
            var noPinArgs = new[] { "--ephemeral", "--host", "10.0.0.1", "--tunnel-port", "9000", "--cert-sha256", fp };
            TestUtil.Assert(ClientCliOptions.TryParse(noPinArgs, @"C:\x", k => k == "CUALINK_BOOTSTRAP_PIN" ? SamplePinAlt : null, out var opts, out var err),
                "Ephemeral env token must parse: " + err);
            TestUtil.Assert(opts.BootstrapPin == SamplePinAlt && !opts.BootstrapPinFromCli, "Env token value and CLI flag");

            // Host with CRLF or space must be rejected by both ClientCliOptions and BootstrapService.PinnedHttpsGetAsync
            var badHostArgs = new[] { "--ephemeral", "--host", "127.0.0.1\r\nX-Injected: 1", "--tunnel-port", "9000", "--cert-sha256", fp, "--bootstrap-pin", SamplePin };
            TestUtil.Assert(!ClientCliOptions.TryParse(badHostArgs, @"C:\x", _ => null, out _, out _), "Unsafe CRLF host must be rejected by CLI parser");

            bool threwHost = false;
            try
            {
                await BootstrapService.PinnedHttpsGetAsync("127.0.0.1\r\nX-Test: 1", 9000, fp, "/" + SamplePin + "/config", 1024, 1000, CancellationToken.None);
            }
            catch (ArgumentException) { threwHost = true; }
            TestUtil.Assert(threwHost, "PinnedHttpsGetAsync must reject unsafe host with CRLF");

            bool threwPath = false;
            try
            {
                await BootstrapService.PinnedHttpsGetAsync("127.0.0.1", 9000, fp, "/" + SamplePin + " HTTP/1.1\r\n", 1024, 1000, CancellationToken.None);
            }
            catch (ArgumentException) { threwPath = true; }
            TestUtil.Assert(threwPath, "PinnedHttpsGetAsync must reject unsafe HTTP path");
        }

        private static void Security_AuditHardening_DllSearchPathAndPinEviction()
        {
            // Verify assembly-level System32-only P/Invoke search path attribute is present.
            var attrs = typeof(SafeFileOps).Assembly.GetCustomAttributes(typeof(DefaultDllImportSearchPathsAttribute), false);
            TestUtil.Assert(attrs.Length == 1 && ((DefaultDllImportSearchPathsAttribute)attrs[0]).Paths == DllImportSearchPath.System32,
                "Assembly must restrict DllImport search paths to System32");

            // Verify one-liner also checks certificate validity window.
            var oneLiner = BootstrapService.BuildOneLiner("127.0.0.1", 9000, SamplePin, TestUtil.TestCertSha256);
            TestUtil.Assert(oneLiner.Contains("NotBefore.ToUniversalTime()") && oneLiner.Contains("NotAfter.ToUniversalTime()"),
                "One-liner TLS callback must check certificate validity period");

            // Verify PIN failure rate-limit table evicts oldest entry instead of failing open at capacity (>1024 IPs).
            using (var f = StartFixture())
            {
                var wrongReq = "GET /" + WrongPin(f.Service.Pin) + " HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
                for (int i = 0; i < 1024; i++)
                {
                    var ip = "10.1." + (i / 256) + "." + (i % 256);
                    var r = f.Service.ProcessRequest(wrongReq, isTls: true, IPAddress.Loopback, ip);
                    TestUtil.Assert(r.Status == 403, "Wrong PIN must return 403");
                }

                // 1025th IP must still be tracked and blocked after MaxPinFailures attempts (must not fail open).
                const string extraIp = "10.2.0.1";
                for (int i = 0; i < BootstrapService.MaxPinFailures; i++)
                {
                    var r = f.Service.ProcessRequest(wrongReq, isTls: true, IPAddress.Loopback, extraIp);
                    TestUtil.Assert(r.Status == 403, "Wrong PIN from 1025th IP must return 403");
                }
                TestUtil.Assert(f.Service.IsIpPinBlocked(extraIp, out long rem) && rem > 0,
                    "1025th IP must be rate-limited after eviction, not fail open");
            }
        }
    }
}

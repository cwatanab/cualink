using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    public enum BootstrapState
    {
        Active = 0,
        Disabled = 1,
        LockedOut = 2
    }

    internal sealed class BootstrapResponse
    {
        public int Status;
        public string ContentType = "text/plain; charset=utf-8";
        public byte[] Body;
        public Action OnSent;
        public Action OnFailed;
    }

    /// <summary>
    /// Bootstrap delivery multiplexed on the tunnel port: Stage 1 loader (HTTPS only),
    /// Stage 2 bundle (HTTPS only) and Stage 3 one-time config (HTTPS only).
    /// </summary>
    public sealed class BootstrapService
    {
        public const int MaxBootstrapConnections = 4;
        public const int MaxBootstrapConnectionsPerIp = 2;
        public const int MaxBootstrapDrainConnections = 8;
        public const int BootstrapSlotWaitMs = 100;
        public const int MaxBootstrapWaiters = 8;
        public const int MaxPinFailures = 5;
        public const int PeekTimeoutMs = 5000;
        public const int HeaderReadTimeoutMs = 5000;
        public const int MaxHeaderBytes = 8192;
        public const int WriteChunkBytes = 64 * 1024;
        public const int WriteTimeoutMs = 10000;
        public const int DrainTimeoutMs = 2000;
        public const int MaxHostNameLength = 253;

        public static readonly string[] BundleFileNames = { "CuaLinkClient.exe", "cua-driver.exe", "cua-driver-uia.exe" };

        internal const string DefaultLaunchCommand = "Start-Process -FilePath $exe -ArgumentList $al | Out-Null";

        private static readonly Regex PinPathRegex = new Regex("^/([0-9]{6})(/.*)?$", RegexOptions.CultureInvariant);
        private static readonly Regex HostNameRegex = new Regex("^[A-Za-z0-9.\\-]+$", RegexOptions.CultureInvariant);

        private readonly byte[] _pinBytes;
        private readonly byte[] _bundle;
        private byte[] _configBytes;
        private readonly int _tunnelPort;
        private readonly string _certSha256;
        private readonly Action<string> _log;
        private readonly object _stateLock = new object();
        private readonly object _ipSlotLock = new object();
        private readonly Dictionary<string, int> _activeByIp = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly SemaphoreSlim _connectionSlots = new SemaphoreSlim(MaxBootstrapConnections, MaxBootstrapConnections);
        private readonly SemaphoreSlim _drainSlots = new SemaphoreSlim(MaxBootstrapDrainConnections, MaxBootstrapDrainConnections);
        private int _state;
        private int _pinFailures;
        private int _configDelivered;
        private int _waitingConnections;

        public string Pin { get; }
        public string BundleSha256 { get; }
        public int BundleLength => _bundle.Length;
        public int TunnelPort => _tunnelPort;
        public string CertSha256 => _certSha256;
        public BootstrapState State => (BootstrapState)Volatile.Read(ref _state);
        public bool ConfigDelivered => Volatile.Read(ref _configDelivered) != 0;

        /// <summary>Test hook: replaces the elevated launch line of the Stage 1 script.</summary>
        internal string LaunchCommandOverride { get; set; }

        public BootstrapService(string pin, byte[] bundle, string configText, string certSha256, int tunnelPort, Action<string> log)
        {
            if (!IsValidPin(pin)) throw new ArgumentException("PIN must be 6 digits.", nameof(pin));
            if (bundle == null || bundle.Length == 0) throw new ArgumentException("Bundle must not be empty.", nameof(bundle));
            if (string.IsNullOrEmpty(configText)) throw new ArgumentException("Config text must not be empty.", nameof(configText));
            var fp = TunnelTls.NormalizeFingerprint(certSha256);
            if (!TunnelTls.IsValidFingerprint(fp)) throw new ArgumentException("Invalid certificate fingerprint.", nameof(certSha256));
            if (!CuaLinkConfig.IsValidPort(tunnelPort)) throw new ArgumentOutOfRangeException(nameof(tunnelPort));

            Pin = pin;
            _pinBytes = Encoding.ASCII.GetBytes(pin);
            _bundle = bundle;
            var enrichedConfig = AppendBundleDriverHashes(configText, bundle);
            _configBytes = new UTF8Encoding(false).GetBytes(enrichedConfig);
            _certSha256 = fp;
            _tunnelPort = tunnelPort;
            _log = log ?? (_ => { });
            using (var sha = SHA256.Create())
            {
                BundleSha256 = CuaLinkUtil.ToLowerHex(sha.ComputeHash(bundle));
            }
        }

        private static string AppendBundleDriverHashes(string configText, byte[] bundleBytes)
        {
            string driverHash = null;
            string driverUiaHash = null;
            try
            {
                using (var ms = new MemoryStream(bundleBytes, writable: false))
                using (var za = new ZipArchive(ms, ZipArchiveMode.Read))
                {
                    foreach (var entry in za.Entries)
                    {
                        if (string.Equals(entry.FullName, "cua-driver.exe", StringComparison.OrdinalIgnoreCase))
                            driverHash = ComputeZipEntrySha256(entry);
                        else if (string.Equals(entry.FullName, "cua-driver-uia.exe", StringComparison.OrdinalIgnoreCase))
                            driverUiaHash = ComputeZipEntrySha256(entry);
                    }
                }
            }
            catch
            {
                // Bundle may be a synthetic non-zip byte array in low-level unit tests.
            }

            if (string.IsNullOrEmpty(driverHash) && string.IsNullOrEmpty(driverUiaHash))
                return configText;

            var sb = new StringBuilder(configText);
            if (!configText.EndsWith("\n", StringComparison.Ordinal))
                sb.AppendLine();
            if (!string.IsNullOrEmpty(driverHash))
                sb.AppendLine("DriverSha256=" + driverHash);
            if (!string.IsNullOrEmpty(driverUiaHash))
                sb.AppendLine("DriverUiaSha256=" + driverUiaHash);
            return sb.ToString();
        }

        private static string ComputeZipEntrySha256(ZipArchiveEntry entry)
        {
            using (var stream = entry.Open())
            using (var sha = SHA256.Create())
            {
                return CuaLinkUtil.ToLowerHex(sha.ComputeHash(stream));
            }
        }

        public static BootstrapService Create(string bundleSourceDir, CuaLinkConfig effectiveConfig, string certSha256, Action<string> log)
        {
            if (effectiveConfig == null) throw new ArgumentNullException(nameof(effectiveConfig));
            var bundle = BuildBundle(bundleSourceDir);
            return new BootstrapService(GeneratePin(), bundle, effectiveConfig.Serialize(), certSha256, effectiveConfig.TunnelPort, log);
        }

        public static List<string> FindMissingBundleFiles(string dir)
        {
            var missing = new List<string>();
            foreach (var name in BundleFileNames)
            {
                if (!File.Exists(Path.Combine(dir ?? "", name)))
                    missing.Add(name);
            }
            return missing;
        }

        public static byte[] BuildBundle(string dir)
        {
            var missing = FindMissingBundleFiles(dir);
            if (missing.Count > 0)
                throw new FileNotFoundException("Bootstrap bundle file(s) not found: " + string.Join(", ", missing));

            using (var ms = new MemoryStream())
            {
                using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
                {
                    foreach (var name in BundleFileNames)
                    {
                        var entry = zip.CreateEntry(name, CompressionLevel.Fastest);
                        using (var src = new FileStream(Path.Combine(dir, name), FileMode.Open, FileAccess.Read, FileShare.Read))
                        using (var dst = entry.Open())
                        {
                            src.CopyTo(dst, 81920);
                        }
                    }
                }
                return ms.ToArray();
            }
        }

        public static string GeneratePin()
        {
            const uint range = 1000000;
            uint limit = uint.MaxValue - (uint.MaxValue % range) - 1;
            var buf = new byte[4];
            using (var rng = RandomNumberGenerator.Create())
            {
                while (true)
                {
                    rng.GetBytes(buf);
                    uint v = BitConverter.ToUInt32(buf, 0);
                    if (v <= limit)
                        return (v % range).ToString("D6", CultureInfo.InvariantCulture);
                }
            }
        }

        public static bool IsValidPin(string pin)
        {
            if (pin == null || pin.Length != 6) return false;
            for (int i = 0; i < pin.Length; i++)
            {
                if (pin[i] < '0' || pin[i] > '9') return false;
            }
            return true;
        }

        public static bool IsSafeHostName(string host)
        {
            return !string.IsNullOrEmpty(host) && host.Length <= MaxHostNameLength && HostNameRegex.IsMatch(host);
        }

        public static string BuildOneLiner(string host, int port, string pin, string certSha256)
        {
            if (!IsSafeHostName(host))
                throw new ArgumentException("Unsafe host name.", nameof(host));
            if (!CuaLinkConfig.IsValidPort(port))
                throw new ArgumentOutOfRangeException(nameof(port), "Port must be between 1 and 65535.");
            if (!IsValidPin(pin))
                throw new ArgumentException("PIN must be 6 digits.", nameof(pin));
            var fp = TunnelTls.NormalizeFingerprint(certSha256);
            if (!TunnelTls.IsValidFingerprint(fp))
                throw new ArgumentException("Invalid certificate fingerprint.", nameof(certSha256));

            return "&{$h='" + host + "';$p=" + port.ToString(CultureInfo.InvariantCulture) +
                ";$n=[string][char]13+[string][char]10;" +
                "$t=New-Object Net.Sockets.TcpClient;$t.ReceiveTimeout=15000;$t.SendTimeout=15000;$s=$null;" +
                "try{$t.Connect($h,$p);" +
                "$c=[Net.Security.RemoteCertificateValidationCallback]{param($a,$b)if($null -eq $b){return $false};$d=[Security.Cryptography.SHA256]::Create();try{[BitConverter]::ToString($d.ComputeHash($b.GetRawCertData())).Replace('-','') -ieq '" + fp + "'}finally{$d.Dispose()}};" +
                "$s=New-Object Net.Security.SslStream($t.GetStream(),$false,$c);" +
                "$s.AuthenticateAsClient($h,$null,[Security.Authentication.SslProtocols]::Tls12,$false);" +
                "$q=[Text.Encoding]::ASCII.GetBytes('GET /" + pin + " HTTP/1.1'+$n+'Host: '+$h+':'+$p+$n+'Connection: close'+$n+$n);" +
                "$s.Write($q,0,$q.Length);$s.Flush();" +
                "$r=New-Object IO.StreamReader($s,[Text.Encoding]::ASCII);" +
                "$st=$r.ReadLine();if($st -notlike 'HTTP/1.1 200 *'){throw $st};" +
                "$l=-1;while($k=$r.ReadLine()){if($k -match '^Content-Length:\\s*(\\d+)$'){$l=[int]$matches[1]}};" +
                "if($l -lt 0){throw 'Missing Content-Length'};" +
                "$b=New-Object char[] $l;$o=0;while($o -lt $l){$m=$r.Read($b,$o,$l-$o);if($m -le 0){throw 'EOF'};$o+=$m};" +
                "$x=-join $b}" +
                "finally{if($s){$s.Dispose()};$t.Close()};" +
                "iex $x}";
        }

        public static List<KeyValuePair<string, string>> GetLocalIPv4Addresses()
        {
            var result = new List<KeyValuePair<string, string>>();
            NetworkInterface[] nics;
            try
            {
                nics = NetworkInterface.GetAllNetworkInterfaces();
            }
            catch
            {
                return result;
            }
            foreach (var nic in nics)
            {
                try
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback || nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    foreach (var addr in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (addr.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(addr.Address))
                            result.Add(new KeyValuePair<string, string>(nic.Name, addr.Address.ToString()));
                    }
                }
                catch { }
            }
            return result;
        }

        public void DisableAfterTunnelAuth()
        {
            lock (_stateLock)
            {
                if (_state != (int)BootstrapState.Active) return;
                Volatile.Write(ref _state, (int)BootstrapState.Disabled);
                ClearConfigBytes();
            }
            _log("Bootstrap disabled (tunnel authenticated)");
        }

        internal async Task<bool> TryEnterConnectionAsync(string remoteIp, CancellationToken ct, int waitMs = BootstrapSlotWaitMs)
        {
            var ipKey = string.IsNullOrWhiteSpace(remoteIp) ? "unknown" : remoteIp;
            if (!TryIncrementIpSlot(ipKey))
                return false;

            if (_connectionSlots.Wait(0))
                return true;

            if (waitMs <= 0)
            {
                DecrementIpSlot(ipKey);
                return false;
            }

            if (Interlocked.Increment(ref _waitingConnections) > MaxBootstrapWaiters)
            {
                Interlocked.Decrement(ref _waitingConnections);
                DecrementIpSlot(ipKey);
                return false;
            }
            try
            {
                bool acquired = await _connectionSlots.WaitAsync(waitMs, ct).ConfigureAwait(false);
                if (!acquired)
                    DecrementIpSlot(ipKey);
                return acquired;
            }
            catch (OperationCanceledException)
            {
                DecrementIpSlot(ipKey);
                return false;
            }
            finally
            {
                Interlocked.Decrement(ref _waitingConnections);
            }
        }

        internal void ExitConnection(string remoteIp)
        {
            var ipKey = string.IsNullOrWhiteSpace(remoteIp) ? "unknown" : remoteIp;
            DecrementIpSlot(ipKey);
            _connectionSlots.Release();
        }

        private bool TryIncrementIpSlot(string ipKey)
        {
            lock (_ipSlotLock)
            {
                _activeByIp.TryGetValue(ipKey, out int current);
                if (current >= MaxBootstrapConnectionsPerIp)
                    return false;
                _activeByIp[ipKey] = current + 1;
                return true;
            }
        }

        private void DecrementIpSlot(string ipKey)
        {
            lock (_ipSlotLock)
            {
                if (_activeByIp.TryGetValue(ipKey, out int current))
                {
                    if (current <= 1)
                        _activeByIp.Remove(ipKey);
                    else
                        _activeByIp[ipKey] = current - 1;
                }
            }
        }

        /// <summary>
        /// Immediately rejects a plaintext HTTP ('G') request on TunnelPort without acquiring a bootstrap slot
        /// or waiting for headers or draining, keeping the connection bounded by ReverseTunnelServer's pending-auth cap.
        /// </summary>
        internal async Task WriteImmediatePlaintextRejectAsync(TcpClient client, Stream stream, CancellationToken ct)
        {
            bool completedNormally = false;
            bool drainSlotHeld = false;
            try
            {
                var state = State;
                int status = state == BootstrapState.LockedOut ? 403 : (state == BootstrapState.Disabled ? 410 : 400);
                var response = FixedResponse(status);
                using (var quickCts = TunnelProtocol.CreateLinkedCtsSafe(ct))
                {
                    quickCts.CancelAfter(500);
                    await WriteResponseAsync(client, stream, response, quickCts.Token).ConfigureAwait(false);
                }
                completedNormally = true;
                // Briefly drain unread request bytes under _drainSlots cap so Winsock does not emit TCP RST
                // before the peer reads the 400/403/410 response.
                if (_drainSlots.Wait(0))
                {
                    drainSlotHeld = true;
                    await DrainAsync(client, stream, ct, timeoutMs: 100).ConfigureAwait(false);
                }
            }
            catch
            {
            }
            finally
            {
                if (drainSlotHeld)
                    _drainSlots.Release();
                try { stream.Dispose(); } catch { }
                if (completedNormally)
                    TunnelProtocol.CloseGracefully(client);
                else
                    TunnelProtocol.CloseQuietly(client);
            }
        }

        private void ClearConfigBytes()
        {
            var cfg = _configBytes;
            _configBytes = null;
            if (cfg != null) Array.Clear(cfg, 0, cfg.Length);
        }

        /// <summary>Handles one HTTP request whose first byte is already known to be 'G'.</summary>
        internal async Task HandleConnectionAsync(TcpClient client, Stream stream, bool isTls, string remoteIp, CancellationToken ct, Action onBeforeDrain = null)
        {
            BootstrapResponse response = null;
            bool completedNormally = false;
            bool drainSlotHeld = false;
            try
            {
                using (var requestDeadlineCts = TunnelProtocol.CreateLinkedCtsSafe(ct))
                {
                    requestDeadlineCts.CancelAfter(HeaderReadTimeoutMs + WriteTimeoutMs);
                    var reqCt = requestDeadlineCts.Token;

                    var state = State;
                    if (state != BootstrapState.Active)
                    {
                        response = FixedResponse(state == BootstrapState.LockedOut ? 403 : 410);
                    }
                    else if (!isTls)
                    {
                        response = FixedResponse(400);
                    }
                    else
                    {
                        byte[] head = await ReadRequestHeadAsync(client, stream, MaxHeaderBytes, HeaderReadTimeoutMs, reqCt).ConfigureAwait(false);
                        if (head == null)
                        {
                            response = FixedResponse(400);
                        }
                        else
                        {
                            IPAddress local = null;
                            try { local = (client.Client.LocalEndPoint as IPEndPoint)?.Address; } catch { }
                            response = ProcessRequest(Encoding.ASCII.GetString(head), isTls, local, remoteIp);
                        }
                    }

                    await WriteResponseAsync(client, stream, response, reqCt).ConfigureAwait(false);
                    completedNormally = true;
                    var onSent = response.OnSent;
                    response.OnSent = null;
                    response.OnFailed = null;
                    onSent?.Invoke();
                }

                // Bound all draining connections with _drainSlots before releasing _connectionSlots so unauthenticated
                // error/plaintext floods can never accumulate unbounded sockets outside concurrency limits.
                bool isActiveTls200 = isTls && response.Status == 200 && State == BootstrapState.Active;
                int drainMs = isActiveTls200 ? DrainTimeoutMs : 100;
                drainSlotHeld = _drainSlots.Wait(0);

                // Release the bootstrap concurrency slot before waiting for client FIN drain
                // so rapid sequential requests are not rejected by a previous connection's drain window.
                onBeforeDrain?.Invoke();
                if (drainSlotHeld)
                    await DrainAsync(client, stream, ct, drainMs).ConfigureAwait(false);
            }
            catch (Exception)
            {
                var onFailed = response?.OnFailed;
                if (onFailed != null)
                {
                    try { onFailed(); } catch { }
                }
            }
            finally
            {
                if (drainSlotHeld)
                    _drainSlots.Release();
                try { stream.Dispose(); } catch { }
                if (completedNormally)
                    TunnelProtocol.CloseGracefully(client);
                else
                    TunnelProtocol.CloseQuietly(client);
            }
        }

        internal BootstrapResponse ProcessRequest(string requestHead, bool isTls, IPAddress localAddress, string remoteIp)
        {
            var state = State;
            if (state == BootstrapState.LockedOut) return FixedResponse(403);
            if (state == BootstrapState.Disabled) return FixedResponse(410);
            if (!isTls) return FixedResponse(400);

            if (!TryParseRequest(requestHead, out string method, out string path, out string hostHeader))
                return FixedResponse(400);
            if (!string.Equals(method, "GET", StringComparison.Ordinal))
                return FixedResponse(405);

            int q = path.IndexOf('?');
            if (q >= 0) path = path.Substring(0, q);

            var m = PinPathRegex.Match(path);
            if (!m.Success)
                return FixedResponse(404);

            var candidate = Encoding.ASCII.GetBytes(m.Groups[1].Value);
            if (!TunnelProtocol.FixedTimeEquals(candidate, _pinBytes))
            {
                RecordPinFailure(remoteIp);
                return FixedResponse(403);
            }

            string sub = m.Groups[2].Success ? m.Groups[2].Value : "";
            if (sub.Length == 0 || sub == "/")
            {
                var host = ResolveHost(hostHeader, localAddress);
                return new BootstrapResponse
                {
                    Status = 200,
                    Body = Encoding.ASCII.GetBytes(BuildStage1Script(host))
                };
            }

            if (sub == "/bundle.zip")
            {
                return new BootstrapResponse
                {
                    Status = 200,
                    ContentType = "application/zip",
                    Body = _bundle
                };
            }

            if (sub == "/config")
            {
                byte[] cfg;
                lock (_stateLock)
                {
                    if (_state != (int)BootstrapState.Active)
                        return FixedResponse(_state == (int)BootstrapState.LockedOut ? 403 : 410);
                    if (_configDelivered != 0 || _configBytes == null)
                    {
                        _log("[WARN] Bootstrap config was already delivered; rejected request from " + (remoteIp ?? "unknown"));
                        return FixedResponse(410);
                    }
                    Volatile.Write(ref _configDelivered, 1);
                    cfg = (byte[])_configBytes.Clone();
                    ClearConfigBytes();
                }
                return new BootstrapResponse
                {
                    Status = 200,
                    Body = cfg,
                    OnSent = () =>
                    {
                        Array.Clear(cfg, 0, cfg.Length);
                        _log("Bootstrap config delivered to " + (remoteIp ?? "unknown"));
                    },
                    OnFailed = () =>
                    {
                        Array.Clear(cfg, 0, cfg.Length);
                        _log("[WARN] Bootstrap config delivery to " + (remoteIp ?? "unknown") + " failed; config will not be delivered again (restart CuaLinkHost to retry).");
                    }
                };
            }

            return FixedResponse(404);
        }

        private void RecordPinFailure(string remoteIp)
        {
            bool lockedNow = false;
            int failures;
            lock (_stateLock)
            {
                failures = ++_pinFailures;
                if (failures >= MaxPinFailures && _state == (int)BootstrapState.Active)
                {
                    Volatile.Write(ref _state, (int)BootstrapState.LockedOut);
                    ClearConfigBytes();
                    lockedNow = true;
                }
            }
            _log("[WARN] Bootstrap PIN mismatch from " + (remoteIp ?? "unknown") + " (" + failures.ToString(CultureInfo.InvariantCulture) + "/" + MaxPinFailures.ToString(CultureInfo.InvariantCulture) + ")");
            if (lockedNow)
                _log("[WARN] Bootstrap locked out (too many PIN failures)");
        }

        internal static string ResolveHost(string hostHeader, IPAddress localAddress)
        {
            var host = ExtractHostPart(hostHeader);
            if (IsSafeHostName(host))
                return host;

            if (localAddress != null)
            {
                if (localAddress.IsIPv4MappedToIPv6) localAddress = localAddress.MapToIPv4();
                if (localAddress.AddressFamily == AddressFamily.InterNetwork)
                    return localAddress.ToString();
            }
            return "127.0.0.1";
        }

        private static string ExtractHostPart(string hostHeader)
        {
            if (string.IsNullOrWhiteSpace(hostHeader)) return null;
            var h = hostHeader.Trim();
            if (h.StartsWith("[", StringComparison.Ordinal)) return null;
            int colon = h.IndexOf(':');
            if (colon >= 0)
            {
                if (h.IndexOf(':', colon + 1) >= 0) return null;
                h = h.Substring(0, colon);
            }
            return h;
        }

        internal static bool TryParseRequest(string head, out string method, out string path, out string hostHeader)
        {
            method = null;
            path = null;
            hostHeader = null;
            if (string.IsNullOrEmpty(head)) return false;

            var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
            var parts = lines[0].Split(' ');
            if (parts.Length != 3) return false;
            if (parts[0].Length == 0 || parts[1].Length == 0 || !parts[1].StartsWith("/", StringComparison.Ordinal)) return false;
            if (!parts[2].StartsWith("HTTP/1.", StringComparison.Ordinal)) return false;
            for (int i = 0; i < parts[0].Length; i++)
            {
                char c = parts[0][i];
                if (c < 'A' || c > 'Z') return false;
            }

            for (int i = 1; i < lines.Length; i++)
            {
                var line = lines[i];
                if (line.Length == 0) break;
                int colon = line.IndexOf(':');
                if (colon <= 0) return false;
                var name = line.Substring(0, colon).Trim();
                if (string.Equals(name, "Host", StringComparison.OrdinalIgnoreCase))
                {
                    if (hostHeader != null) return false;
                    hostHeader = line.Substring(colon + 1).Trim();
                }
            }

            method = parts[0];
            path = parts[1];
            return true;
        }

        internal string BuildStage1Script(string resolvedHost)
        {
            if (!IsSafeHostName(resolvedHost))
                throw new ArgumentException("Unsafe host name.", nameof(resolvedHost));

            bool isTestOverride = LaunchCommandOverride != null;
            string elevatedCmdB64 = isTestOverride
                ? ""
                : Convert.ToBase64String(Encoding.Unicode.GetBytes(BuildOneLiner(resolvedHost, _tunnelPort, Pin, _certSha256)));
            string dirSetup = isTestOverride ? Stage1TestDirSetup : Stage1AdminDirSetup;
            string elevatePreamble = isTestOverride ? "" : Stage1ElevatePreamble.Replace("@@ENC@@", elevatedCmdB64);

            var sb = new StringBuilder(6144);
            sb.Append("& {\n");
            sb.Append("$ErrorActionPreference='Stop'\n");
            sb.Append("$h='").Append(resolvedHost).Append("';$port=").Append(_tunnelPort.ToString(CultureInfo.InvariantCulture));
            sb.Append(";$pin='").Append(Pin).Append("';$fp='").Append(_certSha256).Append("';$bs='").Append(BundleSha256).Append("'\n");
            sb.Append(elevatePreamble);
            sb.Append(Stage1Body
                .Replace("@@DIRSETUP@@", dirSetup)
                .Replace("@@FP@@", _certSha256)
                .Replace("@@LAUNCH@@", LaunchCommandOverride ?? DefaultLaunchCommand));
            sb.Append("}\n");
            return sb.ToString();
        }

        private const string Stage1ElevatePreamble =
@"$isAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $isAdmin){
$ps=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
Write-Host '[CuaLink] Elevating bootstrap in Administrator PowerShell ...'
Start-Process -FilePath $ps -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','@@ENC@@') | Out-Null
return
}
";

        private const string Stage1AdminDirSetup =
@"$admSid=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
$sysSid=New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$sec=New-Object Security.AccessControl.DirectorySecurity
$sec.SetAccessRuleProtection($true,$false)
$inh=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
$prop=[Security.AccessControl.PropagationFlags]::None
$alw=[Security.AccessControl.AccessControlType]::Allow
$fc=[Security.AccessControl.FileSystemRights]::FullControl
$sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($admSid,$fc,$inh,$prop,$alw)))
$sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sysSid,$fc,$inh,$prop,$alw)))
$pd=[Environment]::GetFolderPath('CommonApplicationData')
$fb=Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\CuaLink'
$r2=$null
foreach($base in @((Join-Path $pd 'CuaLink'),$fb)){
try{
$b=Join-Path $base 'boot'
foreach($r in @($base,$b)){
if(-not [IO.Directory]::Exists($r)){[void][IO.Directory]::CreateDirectory($r,$sec)}
if(([IO.File]::GetAttributes($r) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw ('Refusing reparse point: '+$r)}
$own=[IO.Directory]::GetAccessControl($r,[Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier])
if($own -ne $admSid -and $own -ne $sysSid){throw ('Unsafe owner on admin bootstrap directory: '+$r)}
[IO.Directory]::SetAccessControl($r,$sec)
}
$r2=$b;break
}catch{}
}
if(-not $r2){throw 'Failed to prepare Administrators/SYSTEM-only bootstrap directory.'}
$dir=Join-Path $r2 ('cualink-boot-'+$id)
[void][IO.Directory]::CreateDirectory($dir,$sec)";

        private const string Stage1TestDirSetup =
@"$dir=Join-Path ([IO.Path]::GetTempPath()) ('cualink-boot-'+$id)
[void](New-Item -ItemType Directory -Path $dir)";

        private const string Stage1Body =
@"$dir=$null;$tc=$null;$ss=$null;$fs=$null
$crlf=[string][char]13+[string][char]10
try{
Add-Type -AssemblyName System.IO.Compression.FileSystem
$rb=New-Object byte[] 8
$rng=New-Object Security.Cryptography.RNGCryptoServiceProvider
$rng.GetBytes($rb);$rng.Dispose()
$id=-join($rb|ForEach-Object{$_.ToString('x2')})
@@DIRSETUP@@
[IO.File]::WriteAllText((Join-Path $dir '.cualink-boot'),$id,[Text.Encoding]::ASCII)
$zip=Join-Path $dir 'bundle.zip'
Write-Host ('[CuaLink] Downloading bundle from '+$h+':'+$port+' ...')
$tc=New-Object Net.Sockets.TcpClient
$tc.ReceiveTimeout=30000;$tc.SendTimeout=30000
$tc.Connect($h,$port)
$cb=[Net.Security.RemoteCertificateValidationCallback]{param($s,$c,$ch,$e) if($null -eq $c){return $false};$sh=[Security.Cryptography.SHA256]::Create();try{$x=-join($sh.ComputeHash($c.GetRawCertData())|ForEach-Object{$_.ToString('x2')})}finally{$sh.Dispose()};return ($x -eq '@@FP@@')}
$ss=New-Object Net.Security.SslStream($tc.GetStream(),$false,$cb)
$ss.AuthenticateAsClient($h,$null,[Security.Authentication.SslProtocols]::Tls12,$false)
$req=[Text.Encoding]::ASCII.GetBytes('GET /'+$pin+'/bundle.zip HTTP/1.1'+$crlf+'Host: '+$h+':'+$port+$crlf+'Connection: close'+$crlf+$crlf)
$ss.Write($req,0,$req.Length);$ss.Flush()
$hb=New-Object IO.MemoryStream
while($true){$b=$ss.ReadByte();if($b -lt 0){throw 'Connection closed while reading response headers.'};$hb.WriteByte([byte]$b);if($hb.Length -gt 8192){throw 'Response headers too large.'};$n=[int]$hb.Length;if($n -ge 4){$a=$hb.GetBuffer();if($a[$n-4] -eq 13 -and $a[$n-3] -eq 10 -and $a[$n-2] -eq 13 -and $a[$n-1] -eq 10){break}}}
$lines=[Text.Encoding]::ASCII.GetString($hb.ToArray()) -split $crlf
$code=($lines[0] -split ' ')[1]
if($code -eq '410'){throw 'Bootstrap delivery has ended (410). Restart CuaLinkHost and retry.'}
if($code -ne '200'){throw ('Bundle download failed: '+$lines[0])}
$len=[long]-1
foreach($l in $lines){if($l -match '^Content-Length:\s*([0-9]+)\s*$'){$len=[long]$matches[1]}}
if($len -lt 0){throw 'Missing Content-Length.'}
$fs=[IO.File]::Open($zip,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
$buf=New-Object byte[] 65536;$rem=$len
while($rem -gt 0){$want=[int][Math]::Min([long]$buf.Length,$rem);$n=$ss.Read($buf,0,$want);if($n -le 0){throw 'Bundle download truncated.'};$fs.Write($buf,0,$n);$rem-=$n}
$fs.Dispose();$fs=$null
$ss.Dispose();$ss=$null;$tc.Close();$tc=$null
$sh=[Security.Cryptography.SHA256]::Create();$zs=[IO.File]::OpenRead($zip)
try{$hash=-join($sh.ComputeHash($zs)|ForEach-Object{$_.ToString('x2')})}finally{$zs.Dispose();$sh.Dispose()}
if($hash -ne $bs){throw 'Bundle SHA-256 mismatch.'}
$allow=@('CuaLinkClient.exe','cua-driver.exe','cua-driver-uia.exe')
$za=[IO.Compression.ZipFile]::OpenRead($zip)
try{foreach($e in $za.Entries){if($allow -notcontains $e.FullName){throw ('Unexpected bundle entry: '+$e.FullName)}};foreach($e in $za.Entries){[IO.Compression.ZipFileExtensions]::ExtractToFile($e,(Join-Path $dir $e.FullName),$false)}}finally{$za.Dispose()}
Remove-Item -LiteralPath $zip -Force
$exe=Join-Path $dir 'CuaLinkClient.exe'
$al=@('--ephemeral','--host',$h,'--tunnel-port',[string]$port,'--cert-sha256',$fp,'--bootstrap-pin',$pin)
@@LAUNCH@@
Write-Host '[CuaLink] CuaLinkClient started (elevated).'
}catch{
Write-Host ('[CuaLink] Error: '+$_.Exception.Message) -ForegroundColor Red
if($fs){try{$fs.Dispose()}catch{}}
if($ss){try{$ss.Dispose()}catch{}}
if($tc){try{$tc.Close()}catch{}}
if($dir -and (Test-Path -LiteralPath $dir)){Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue}
}
";

        private static BootstrapResponse FixedResponse(int status)
        {
            return new BootstrapResponse
            {
                Status = status,
                Body = Encoding.ASCII.GetBytes(GetReason(status) + "\r\n")
            };
        }

        internal static string GetReason(int status)
        {
            switch (status)
            {
                case 200: return "OK";
                case 400: return "Bad Request";
                case 403: return "Forbidden";
                case 404: return "Not Found";
                case 405: return "Method Not Allowed";
                case 410: return "Gone";
                default: return "Error";
            }
        }

        private static async Task WriteResponseAsync(TcpClient client, Stream stream, BootstrapResponse response, CancellationToken ct)
        {
            var body = response.Body ?? new byte[0];
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(response.Status.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(GetReason(response.Status)).Append("\r\n");
            sb.Append("Content-Type: ").Append(response.ContentType).Append("\r\n");
            sb.Append("Content-Length: ").Append(body.Length.ToString(CultureInfo.InvariantCulture)).Append("\r\n");
            sb.Append("Cache-Control: no-store\r\n");
            if (response.Status == 405) sb.Append("Allow: GET\r\n");
            sb.Append("Connection: close\r\n\r\n");
            var headerBytes = Encoding.ASCII.GetBytes(sb.ToString());

            await TunnelProtocol.WriteWithTimeoutAsync(client, stream, headerBytes, 0, headerBytes.Length, WriteTimeoutMs, ct).ConfigureAwait(false);
            int offset = 0;
            while (offset < body.Length)
            {
                int count = Math.Min(WriteChunkBytes, body.Length - offset);
                await TunnelProtocol.WriteWithTimeoutAsync(client, stream, body, offset, count, WriteTimeoutMs, ct).ConfigureAwait(false);
                offset += count;
            }
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }

        private static async Task DrainAsync(TcpClient client, Stream stream, CancellationToken ct, int timeoutMs = DrainTimeoutMs)
        {
            try
            {
                var buf = new byte[1024];
                await TunnelProtocol.RunSocketIoWithTimeoutAsync(
                    client,
                    timeoutMs,
                    "Drain timed out",
                    ct,
                    async token =>
                    {
                        int total = 0;
                        while (total < 64 * 1024)
                        {
                            int n = await stream.ReadAsync(buf, 0, buf.Length, token).ConfigureAwait(false);
                            if (n <= 0) break;
                            total += n;
                        }
                        return true;
                    }).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        /// <summary>Reads up to the blank line ending the request head. Returns null if it exceeds maxBytes.</summary>
        internal static Task<byte[]> ReadRequestHeadAsync(TcpClient client, Stream stream, int maxBytes, int timeoutMs, CancellationToken ct)
        {
            return TunnelProtocol.RunSocketIoWithTimeoutAsync(
                client,
                timeoutMs,
                "HTTP header read timed out",
                ct,
                token => ReadHeadCoreAsync(stream, maxBytes, token));
        }

        private sealed class HeadReadResult
        {
            public byte[] Head;
            public byte[] Leftover;
        }

        private static async Task<byte[]> ReadHeadCoreAsync(Stream stream, int maxBytes, CancellationToken ct)
        {
            var r = await ReadHeadWithLeftoverAsync(stream, maxBytes, ct).ConfigureAwait(false);
            return r?.Head;
        }

        private static async Task<HeadReadResult> ReadHeadWithLeftoverAsync(Stream stream, int maxBytes, CancellationToken ct)
        {
            var buffer = new byte[maxBytes];
            int length = 0;
            while (length < maxBytes)
            {
                int n = await stream.ReadAsync(buffer, length, maxBytes - length, ct).ConfigureAwait(false);
                if (n <= 0) throw new EndOfStreamException("Connection closed before HTTP headers completed.");
                int searchFrom = Math.Max(0, length - 3);
                length += n;
                int end = IndexOfHeaderEnd(buffer, searchFrom, length);
                if (end >= 0)
                {
                    var head = new byte[end];
                    Buffer.BlockCopy(buffer, 0, head, 0, end);
                    var left = new byte[length - end];
                    Buffer.BlockCopy(buffer, end, left, 0, left.Length);
                    Array.Clear(buffer, 0, buffer.Length);
                    return new HeadReadResult { Head = head, Leftover = left };
                }
            }
            return null;
        }

        private static int IndexOfHeaderEnd(byte[] buf, int from, int length)
        {
            for (int i = from; i + 3 < length; i++)
            {
                if (buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10)
                    return i + 4;
            }
            return -1;
        }

        // ---- Client side ----

        public sealed class HttpResult
        {
            public int Status;
            public byte[] Body;
        }

        /// <summary>
        /// GET over TLS 1.2 pinned to <paramref name="certSha256"/>. Used by the ephemeral client for /config.
        /// </summary>
        public static async Task<HttpResult> PinnedHttpsGetAsync(string host, int port, string certSha256, string path, int maxBodyBytes, int timeoutMs, CancellationToken ct)
        {
            using (var timeoutCts = TunnelProtocol.CreateLinkedCtsSafe(ct))
            {
                timeoutCts.CancelAfter(timeoutMs);
                var client = new TcpClient();
                try
                {
                    TunnelProtocol.ConfigureSocket(client);
                    await TunnelProtocol.ConnectWithTimeoutAsync(client, host, port, timeoutMs, timeoutCts.Token).ConfigureAwait(false);
                    using (var ssl = await TunnelTls.AuthenticateClientAsync(client, host, certSha256, timeoutMs, timeoutCts.Token).ConfigureAwait(false))
                    {
                        return await SendGetAsync(client, ssl, host, port, path, maxBodyBytes, timeoutMs, timeoutCts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new TimeoutException("Request timed out (" + timeoutMs.ToString(CultureInfo.InvariantCulture) + "ms).");
                }
                finally
                {
                    TunnelProtocol.CloseQuietly(client);
                }
            }
        }

        internal static Task<HttpResult> SendGetAsync(TcpClient client, Stream stream, string host, int port, string path, int maxBodyBytes, int timeoutMs, CancellationToken ct)
        {
            return TunnelProtocol.RunSocketIoWithTimeoutAsync(
                client,
                timeoutMs,
                "HTTP request timed out",
                ct,
                async token =>
                {
                    var req = Encoding.ASCII.GetBytes(
                        "GET " + path + " HTTP/1.1\r\nHost: " + host + ":" + port.ToString(CultureInfo.InvariantCulture) +
                        "\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(req, 0, req.Length, token).ConfigureAwait(false);
                    await stream.FlushAsync(token).ConfigureAwait(false);
                    return await ReadResponseAsync(stream, maxBodyBytes, token).ConfigureAwait(false);
                });
        }

        internal static async Task<HttpResult> ReadResponseAsync(Stream stream, int maxBodyBytes, CancellationToken ct)
        {
            var r = await ReadHeadWithLeftoverAsync(stream, MaxHeaderBytes, ct).ConfigureAwait(false);
            if (r == null) throw new InvalidDataException("HTTP response headers too large.");
            var lines = Encoding.ASCII.GetString(r.Head).Split(new[] { "\r\n" }, StringSplitOptions.None);
            var statusParts = lines[0].Split(' ');
            if (statusParts.Length < 2 || !statusParts[0].StartsWith("HTTP/1.", StringComparison.Ordinal) ||
                !int.TryParse(statusParts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int status))
                throw new InvalidDataException("Malformed HTTP status line.");

            long contentLength = -1;
            for (int i = 1; i < lines.Length; i++)
            {
                var line = lines[i];
                int colon = line.IndexOf(':');
                if (colon <= 0) continue;
                if (string.Equals(line.Substring(0, colon).Trim(), "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    if (!long.TryParse(line.Substring(colon + 1).Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out contentLength))
                        throw new InvalidDataException("Invalid Content-Length.");
                }
            }
            if (contentLength < 0) throw new InvalidDataException("Missing Content-Length.");
            if (contentLength > maxBodyBytes) throw new InvalidDataException("HTTP response body too large.");

            var body = new byte[contentLength];
            int got = Math.Min(r.Leftover.Length, body.Length);
            Buffer.BlockCopy(r.Leftover, 0, body, 0, got);
            Array.Clear(r.Leftover, 0, r.Leftover.Length);
            while (got < body.Length)
            {
                int n = await stream.ReadAsync(body, got, body.Length - got, ct).ConfigureAwait(false);
                if (n <= 0) throw new EndOfStreamException("HTTP response body truncated.");
                got += n;
            }
            return new HttpResult { Status = status, Body = body };
        }

        /// <summary>Stage 3: fetches the one-time config over pinned TLS and parses it in memory.</summary>
        public static async Task<CuaLinkConfig> FetchConfigAsync(string host, int port, string certSha256, string pin, int timeoutMs, CancellationToken ct)
        {
            if (!IsValidPin(pin)) throw new ArgumentException("Invalid bootstrap PIN.", nameof(pin));
            var result = await PinnedHttpsGetAsync(host, port, certSha256, "/" + pin + "/config", 64 * 1024, timeoutMs, ct).ConfigureAwait(false);
            try
            {
                if (result.Status == 410)
                    throw new InvalidOperationException("Connection settings were already retrieved by another client. Possible interception: restart CuaLinkHost and retry on a trusted network.");
                if (result.Status == 403)
                    throw new InvalidOperationException("Bootstrap PIN rejected or locked out (403).");
                if (result.Status != 200)
                    throw new InvalidOperationException("Bootstrap config request failed (HTTP " + result.Status.ToString(CultureInfo.InvariantCulture) + ").");
                var text = new UTF8Encoding(false).GetString(result.Body);
                if (!CuaLinkConfig.TryParseText(text, out CuaLinkConfig cfg, out string err))
                    throw new InvalidDataException("Bootstrap config is invalid: " + err);
                return cfg;
            }
            finally
            {
                if (result.Body != null) Array.Clear(result.Body, 0, result.Body.Length);
            }
        }
    }

    /// <summary>Stream that yields already-consumed prefix bytes before reading from the inner stream.</summary>
    internal sealed class PrependByteStream : Stream
    {
        private readonly Stream _inner;
        private readonly byte[] _prefix;
        private int _pos;

        public PrependByteStream(Stream inner, byte[] prefix)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
            _prefix = prefix ?? new byte[0];
        }

        public Stream Inner => _inner;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => _inner.CanWrite;
        public override bool CanTimeout => _inner.CanTimeout;
        public override int ReadTimeout { get => _inner.ReadTimeout; set => _inner.ReadTimeout = value; }
        public override int WriteTimeout { get => _inner.WriteTimeout; set => _inner.WriteTimeout = value; }
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { _inner.Flush(); }
        public override Task FlushAsync(CancellationToken cancellationToken) { return _inner.FlushAsync(cancellationToken); }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }

        private int TakePrefix(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(count, _prefix.Length - _pos);
            Buffer.BlockCopy(_prefix, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count > 0 && _pos < _prefix.Length) return TakePrefix(buffer, offset, count);
            return _inner.Read(buffer, offset, count);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (count > 0 && _pos < _prefix.Length) return Task.FromResult(TakePrefix(buffer, offset, count));
            return _inner.ReadAsync(buffer, offset, count, cancellationToken);
        }

        public override IAsyncResult BeginRead(byte[] buffer, int offset, int count, AsyncCallback callback, object state)
        {
            if (count > 0 && _pos < _prefix.Length)
            {
                var ar = new CompletedReadAsyncResult(TakePrefix(buffer, offset, count), state);
                callback?.Invoke(ar);
                return ar;
            }
            return _inner.BeginRead(buffer, offset, count, callback, state);
        }

        public override int EndRead(IAsyncResult asyncResult)
        {
            if (asyncResult is CompletedReadAsyncResult completed)
            {
                completed.DisposeWaitHandle();
                return completed.BytesRead;
            }
            return _inner.EndRead(asyncResult);
        }

        public override void Write(byte[] buffer, int offset, int count) { _inner.Write(buffer, offset, count); }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return _inner.WriteAsync(buffer, offset, count, cancellationToken);
        }

        public override IAsyncResult BeginWrite(byte[] buffer, int offset, int count, AsyncCallback callback, object state)
        {
            return _inner.BeginWrite(buffer, offset, count, callback, state);
        }

        public override void EndWrite(IAsyncResult asyncResult)
        {
            _inner.EndWrite(asyncResult);
        }

        private sealed class CompletedReadAsyncResult : IAsyncResult
        {
            private ManualResetEvent _waitHandle;
            public readonly int BytesRead;
            public object AsyncState { get; }
            public bool CompletedSynchronously => true;
            public bool IsCompleted => true;

            public WaitHandle AsyncWaitHandle
            {
                get
                {
                    if (_waitHandle == null)
                        Interlocked.CompareExchange(ref _waitHandle, new ManualResetEvent(true), null);
                    return _waitHandle;
                }
            }

            public CompletedReadAsyncResult(int bytesRead, object state)
            {
                BytesRead = bytesRead;
                AsyncState = state;
            }

            public void DisposeWaitHandle()
            {
                var wh = Interlocked.Exchange(ref _waitHandle, null);
                wh?.Dispose();
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _inner.Dispose();
            base.Dispose(disposing);
        }
    }
}

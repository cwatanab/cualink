using System;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CuaLink.Shared
{
    /// <summary>
    /// TLS 1.2 + SHA-256 certificate pinning helpers for the reverse tunnel control channel.
    /// Uses .NET Framework 4.8 built-in CertificateRequest and SslStream without external dependencies.
    /// </summary>
    public static class TunnelTls
    {
        public const int FingerprintHexLength = 64;
        private const string DefaultPfxPassword = "";

        public static string NormalizeFingerprint(string fingerprint)
        {
            if (string.IsNullOrWhiteSpace(fingerprint)) return "";
            var sb = new StringBuilder(FingerprintHexLength);
            for (int i = 0; i < fingerprint.Length; i++)
            {
                char c = fingerprint[i];
                if (c == ':' || c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n')
                    continue;
                sb.Append(char.ToLowerInvariant(c));
            }
            return sb.ToString();
        }

        public static bool IsValidFingerprint(string fingerprint)
        {
            return IsNormalizedHexFingerprint(NormalizeFingerprint(fingerprint));
        }

        private static bool IsNormalizedHexFingerprint(string norm)
        {
            if (string.IsNullOrEmpty(norm) || norm.Length != FingerprintHexLength) return false;
            for (int i = 0; i < norm.Length; i++)
            {
                char c = norm[i];
                bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                if (!isHex) return false;
            }
            return true;
        }

        public static string ComputeSha256Fingerprint(X509Certificate cert)
        {
            if (cert == null) throw new ArgumentNullException(nameof(cert));
            byte[] raw = cert.GetRawCertData();
            using (var sha = SHA256.Create())
            {
                return CuaLinkUtil.ToLowerHex(sha.ComputeHash(raw));
            }
        }

        public static X509Certificate2 LoadOrCreateHostCertificate(string pfxPath, bool regenerate, out bool created, out string fingerprint)
        {
            if (string.IsNullOrWhiteSpace(pfxPath))
                throw new ArgumentException("PFX path must not be empty.", nameof(pfxPath));

            created = false;
            if (!regenerate && File.Exists(pfxPath))
            {
                var loaded = LoadPfxCertificate(pfxPath);
                fingerprint = ComputeSha256Fingerprint(loaded);
                return loaded;
            }

            byte[] pfxBytes = CreateSelfSignedPfxBytes("CN=CuaLinkHost");
            try
            {
                CuaLinkUtil.WriteAllBytesAtomic(pfxPath, pfxBytes, p => CuaLinkUtil.RestrictOwnerOnlyAcl(p, isDirectory: false));
            }
            finally
            {
                Array.Clear(pfxBytes, 0, pfxBytes.Length);
            }
            CuaLinkUtil.RestrictOwnerOnlyAcl(pfxPath, isDirectory: false);
            created = true;
            var cert = LoadPfxCertificate(pfxPath);
            fingerprint = ComputeSha256Fingerprint(cert);
            return cert;
        }

        /// <summary>
        /// Creates a SChannel-compatible self-signed server certificate for in-process tests.
        /// Round-trips through PFX with UserKeySet so Windows SChannel can access the private key.
        /// </summary>
        public static X509Certificate2 CreateEphemeralTestCertificate(out string fingerprint)
        {
            byte[] pfxBytes = CreateSelfSignedPfxBytes("CN=CuaLinkTestHost");
            try
            {
                var cert = new X509Certificate2(
                    pfxBytes,
                    DefaultPfxPassword,
                    X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
                fingerprint = ComputeSha256Fingerprint(cert);
                return cert;
            }
            finally
            {
                Array.Clear(pfxBytes, 0, pfxBytes.Length);
            }
        }

        public static X509Certificate2 LoadPfxCertificate(string pfxPath)
        {
            if (string.IsNullOrWhiteSpace(pfxPath))
                throw new ArgumentException("PFX path must not be empty.", nameof(pfxPath));

            byte[] pfxBytes;
            using (var fs = new FileStream(pfxPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (fs.Length > CuaLinkConfig.MaxConfigFileBytes)
                    throw new CryptographicException("Host certificate PFX exceeds maximum allowed size: " + pfxPath);
                if (fs.Length == 0)
                    throw new CryptographicException("Host certificate PFX is empty: " + pfxPath);

                int len = (int)fs.Length;
                pfxBytes = new byte[len];
                int offset = 0;
                while (offset < len)
                {
                    int read = fs.Read(pfxBytes, offset, len - offset);
                    if (read == 0)
                        throw new CryptographicException("Host certificate PFX was truncated while reading: " + pfxPath);
                    offset += read;
                }
            }

            try
            {
                var cert = new X509Certificate2(
                    pfxBytes,
                    DefaultPfxPassword,
                    X509KeyStorageFlags.UserKeySet);
                if (!cert.HasPrivateKey)
                {
                    cert.Dispose();
                    throw new CryptographicException("Host certificate PFX does not contain a private key: " + pfxPath);
                }
                return cert;
            }
            finally
            {
                Array.Clear(pfxBytes, 0, pfxBytes.Length);
            }
        }

        private static byte[] CreateSelfSignedPfxBytes(string subjectName)
        {
            using (var rsa = RSA.Create(2048))
            {
                var req = new CertificateRequest(subjectName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                    new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, // Server Authentication
                    false));

                var now = DateTimeOffset.UtcNow;
                using (var cert = req.CreateSelfSigned(now.AddDays(-1), now.AddYears(10)))
                {
                    return cert.Export(X509ContentType.Pfx, DefaultPfxPassword);
                }
            }
        }

        internal static Task<SslStream> AuthenticateServerAsync(
            TcpClient client,
            X509Certificate2 serverCert,
            int timeoutMs,
            CancellationToken ct)
        {
            return AuthenticateServerAsync(client, client.GetStream(), serverCert, timeoutMs, ct);
        }

        /// <summary>
        /// Server handshake over an explicit inner stream; timeouts still close <paramref name="client"/>.
        /// </summary>
        internal static async Task<SslStream> AuthenticateServerAsync(
            TcpClient client,
            Stream innerStream,
            X509Certificate2 serverCert,
            int timeoutMs,
            CancellationToken ct)
        {
            if (innerStream == null) throw new ArgumentNullException(nameof(innerStream));
            var ssl = new SslStream(innerStream, leaveInnerStreamOpen: false);
            try
            {
                await TunnelProtocol.RunSocketIoWithTimeoutAsync(
                    client,
                    timeoutMs,
                    "TLS server handshake timed out",
                    ct,
                    async token =>
                    {
                        try
                        {
                            await ssl.AuthenticateAsServerAsync(
                                serverCert,
                                clientCertificateRequired: false,
                                enabledSslProtocols: SslProtocols.Tls12,
                                checkCertificateRevocation: false).ConfigureAwait(false);
                            return true;
                        }
                        catch (AuthenticationException) when (token.IsCancellationRequested)
                        {
                            TunnelProtocol.ThrowCancelOrTimeout(ct, "TLS server handshake timed out");
                            return false;
                        }
                    }).ConfigureAwait(false);
                return ssl;
            }
            catch
            {
                try { ssl.Dispose(); } catch { }
                throw;
            }
        }

        internal static async Task<SslStream> AuthenticateClientAsync(
            TcpClient client,
            string targetHost,
            string expectedSha256Fingerprint,
            int timeoutMs,
            CancellationToken ct)
        {
            string normalizedExpected = NormalizeFingerprint(expectedSha256Fingerprint);
            if (!IsNormalizedHexFingerprint(normalizedExpected))
                throw new AuthenticationException("Invalid pinned host certificate SHA-256 fingerprint.");

            byte[] expectedBytes = Encoding.ASCII.GetBytes(normalizedExpected);
            string actualObserved = null;
            bool fingerprintMismatch = false;

            RemoteCertificateValidationCallback callback = (sender, certificate, chain, sslPolicyErrors) =>
            {
                if (certificate == null)
                    return false;
                try
                {
                    actualObserved = ComputeSha256Fingerprint(certificate);
                    byte[] actualBytes = Encoding.ASCII.GetBytes(actualObserved);
                    bool matched = TunnelProtocol.FixedTimeEquals(actualBytes, expectedBytes);
                    if (!matched)
                        fingerprintMismatch = true;
                    return matched;
                }
                catch
                {
                    return false;
                }
            };

            var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false, callback);
            try
            {
                await TunnelProtocol.RunSocketIoWithTimeoutAsync(
                    client,
                    timeoutMs,
                    "TLS client handshake timed out",
                    ct,
                    async token =>
                    {
                        try
                        {
                            await ssl.AuthenticateAsClientAsync(
                                targetHost ?? "cualink-host",
                                null,
                                SslProtocols.Tls12,
                                checkCertificateRevocation: false).ConfigureAwait(false);
                            return true;
                        }
                        catch (AuthenticationException) when (!fingerprintMismatch && token.IsCancellationRequested)
                        {
                            TunnelProtocol.ThrowCancelOrTimeout(ct, "TLS client handshake timed out");
                            return false;
                        }
                    }).ConfigureAwait(false);
                return ssl;
            }
            catch (AuthenticationException ex)
            {
                try { ssl.Dispose(); } catch { }
                string detail = actualObserved != null
                    ? "Host certificate fingerprint mismatch (expected " + normalizedExpected.Substring(0, 12) + "..., got " + actualObserved.Substring(0, Math.Min(12, actualObserved.Length)) + "...)."
                    : "TLS certificate verification failed: " + ex.Message;
                throw new AuthenticationException(detail, ex);
            }
            catch
            {
                try { ssl.Dispose(); } catch { }
                throw;
            }
        }
    }
}

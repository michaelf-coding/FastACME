// Modified by the FastACME project from simple-acme.
using FluentFTP;
using FluentFTP.Exceptions;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients
{
    internal class FtpClient(
        NetworkCredentialOptions? options,
        string? serverCertificateThumbprint,
        ISettings settings,
        ILogService log,
        SecretServiceManager secretService)
    {
        private NetworkCredential? _credential;
        private async Task<NetworkCredential?> GetNetworkCredential()
        {
            _credential ??= options != null ? await options.GetCredential(secretService) : null;
            return _credential;
        }

        private AsyncFtpClient? _cacheClient;
        private async Task<AsyncFtpClient> CreateClient(Uri uri)
        {
            if (_cacheClient == null || 
                !_cacheClient.IsConnected || 
                !_cacheClient.IsAuthenticated)
            {
                var port = uri.Port == -1 ? 21 : uri.Port;
                var allowInsecure = settings.Validation.AllowInsecureTransport;
                var client = await BuildClient(uri, port, EncryptionMode(uri.Scheme, port), allowInsecure);
                try
                {
                    await client.Connect();
                }
                catch (FtpSecurityNotAvailableException) when (uri.Scheme == "ftp")
                {
                    client.Dispose();
                    if (!allowInsecure)
                    {
                        log.Error("The FTP server at {host}:{port} does not support TLS. Use a server that supports FTPS, or set Validation.AllowInsecureTransport to connect without encryption.", uri.Host, port);
                        throw;
                    }
                    log.Warning("The FTP server at {host}:{port} does not support TLS. Connecting without encryption because Validation.AllowInsecureTransport is enabled.", uri.Host, port);
                    client = await BuildClient(uri, port, FtpEncryptionMode.None, allowInsecure);
                    await client.Connect();
                }
                _cacheClient = client;
                log.Information("Established connection with ftp server at {host}:{port}, encrypted: {enc}", uri.Host, port, _cacheClient.IsEncrypted);
            }
            return _cacheClient;
        }

        internal static FtpConfig CreateConfig(FtpEncryptionMode mode, bool useGnuTls, ILogService log)
        {
            if (useGnuTls)
            {
                log.Warning("Validation.Http.Ftp.UseGnuTls is no longer supported. FTPS uses .NET TLS. Remove this setting to stop the warning.");
            }
            return new FtpConfig
            {
                EncryptionMode = mode,
                DataConnectionEncryption = true
            };
        }

        private async Task<AsyncFtpClient> BuildClient(Uri uri, int port, FtpEncryptionMode mode, bool allowInsecure)
        {
            var config = CreateConfig(mode, settings.Validation.Http.Ftp.UseGnuTls, log);
            var client = new AsyncFtpClient(uri.Host, port, config)
            {
                Credentials = await GetNetworkCredential()
            };
            client.ValidateCertificate += (_, e) => ValidateCertificate(e, allowInsecure);
            client.LegacyLogger += (level, message) =>
            {
                switch (level)
                {
                    case FtpTraceLevel.Verbose:
                        log.Verbose("FTP: {message}", message);
                        break;
                    case FtpTraceLevel.Info:
                        log.Information("FTP: {message}", message);
                        break;
                    case FtpTraceLevel.Warn:
                        log.Warning("FTP: {message}", message);
                        break;
                    case FtpTraceLevel.Error:
                        log.Error("FTP: {message}", message);
                        break;
                }
            };
            return client;
        }

        private void ValidateCertificate(FtpSslValidationEventArgs e, bool allowInsecure)
        {
            var thumbprint = e.Certificate?.GetCertHashString(HashAlgorithmName.SHA256);
            if (AcceptCertificate(e.PolicyErrors, thumbprint, serverCertificateThumbprint))
            {
                e.Accept = true;
                return;
            }
            var errors = string.IsNullOrEmpty(e.PolicyErrorMessage) ? e.PolicyErrors.ToString() : e.PolicyErrorMessage;
            if (allowInsecure)
            {
                log.Warning("The FTPS server certificate with SHA-256 thumbprint {thumbprint} did not pass validation ({errors}). Continuing because Validation.AllowInsecureTransport is enabled.", thumbprint, errors);
                e.Accept = true;
                return;
            }
            log.Error("The FTPS server certificate with SHA-256 thumbprint {thumbprint} did not pass validation ({errors}). To accept this certificate, set its thumbprint with --ftp-thumbprint.", thumbprint, errors);
            e.Accept = false;
        }

        /// <summary>
        /// FTPS on port 990 uses implicit TLS, every other
        /// connection starts with an explicit AUTH TLS command.
        /// </summary>
        internal static FtpEncryptionMode EncryptionMode(string scheme, int port) =>
            scheme == "ftps" && port == 990 ? FtpEncryptionMode.Implicit : FtpEncryptionMode.Explicit;

        /// <summary>
        /// Accept a certificate that passes standard validation, or 
        /// one that matches the configured SHA-256 thumbprint.
        /// </summary>
        internal static bool AcceptCertificate(SslPolicyErrors errors, string? thumbprint, string? expectedThumbprint)
        {
            if (errors == SslPolicyErrors.None)
            {
                return true;
            }
            var actual = NormalizeThumbprint(thumbprint);
            var expected = NormalizeThumbprint(expectedThumbprint);
            return actual != null && expected != null && string.Equals(actual, expected, StringComparison.Ordinal);
        }

        /// <summary>
        /// Upper case hexadecimal SHA-256 thumbprint without separators,
        /// or null when the value is empty or not a SHA-256 thumbprint.
        /// </summary>
        internal static string? NormalizeThumbprint(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }
            var hex = new string([.. value.Where(c => c != ':' && c != '-' && !char.IsWhiteSpace(c))]).ToUpperInvariant();
            return hex.Length == 64 && hex.All(Uri.IsHexDigit) ? hex : null;
        }

        public async Task<bool> Upload(string ftpPath, string content, bool createOnly = false)
        {
            using var stream = new MemoryStream(Encoding.UTF8.GetBytes(content));
            var mode = createOnly ? FtpRemoteExists.Skip : FtpRemoteExists.Overwrite;
            var status = await UploadStream(new Uri(ftpPath), stream, mode);
            if (createOnly && status == FtpStatus.Skipped)
            {
                return false;
            }
            if (status != FtpStatus.Success)
            {
                throw new IOException($"FTP upload did not succeed (status {status}).");
            }
            log.Debug("Upload {ftpPath} status {StatusDescription}", ftpPath, status);
            return true;
        }

        internal virtual async Task<FtpStatus> UploadStream(Uri uri, Stream stream, FtpRemoteExists mode)
        {
            var client = await CreateClient(uri);
            return await client.UploadStream(stream, uri.PathAndQuery, mode, true);
        }

        public async Task<bool> CreateFolder(string ftpPath)
        {
            var uri = new Uri(ftpPath);
            var client = await CreateClient(uri);
            return await client.CreateDirectory(uri.PathAndQuery, true);
        }

        public async Task<IEnumerable<string>> GetFiles(string ftpPath)
        {
            var uri = new Uri(ftpPath);
            var client = await CreateClient(uri);
            var list = await client.GetListing(uri.PathAndQuery);
            if (list == null)
            {
                return [];
            }
            return list.Select(x => x.Name);
        }

        public async Task DeleteFolder(string ftpPath)
        {
            var uri = new Uri(ftpPath);
            var client = await CreateClient(uri);
            // DeleteDirectory is recursive. RMD fails if another file arrived after the listing.
            var result = await client.Execute($"RMD {uri.PathAndQuery}");
            if (!result.Success)
            {
                throw new IOException($"FTP folder deletion failed ({result.Code}).");
            }
            log.Debug("Delete folder {ftpPath}", ftpPath);
        }

        public async Task DeleteFile(string ftpPath)
        {
            var uri = new Uri(ftpPath);
            var client = await CreateClient(uri);
            await client.DeleteFile(uri.PathAndQuery);
            log.Debug("Delete file {ftpPath}", ftpPath);
        }
    }
}

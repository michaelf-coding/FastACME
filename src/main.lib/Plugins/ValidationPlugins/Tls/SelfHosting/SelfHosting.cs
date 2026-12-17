// Modified by the FastACME project from simple-acme.
using ACMESharp.Authorizations;
using Org.BouncyCastle.Asn1;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Tls
{
    [IPlugin.Plugin1<
        SelfHostingOptions, SelfHostingOptionsFactory, 
        SelfHostingCapability, WacsJsonPlugins, SelfHostingArguments>
        ("a1565064-b208-4467-8ca1-1bd3c08aa500", 
        "SelfHosting", $"Let {VersionService.DefaultClientName} answer TLS validation request", 
        Name = "Self-hosting")]
    internal class SelfHosting(ILogService log, ISettings settings, SelfHostingOptions options) : Validation<TlsAlpn01ChallengeValidationDetails>
    {
        internal const int DefaultValidationPort = 443;
        private TcpListener? _listener;
        private CancellationTokenSource? _tokenSource;
        private X509Certificate2? _certificate;

        /// <summary>
        /// Maximum time that a single client gets to complete the TLS handshake
        /// </summary>
        internal static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Pause after a failure to accept a connection
        /// </summary>
        private static readonly TimeSpan AcceptRetryDelay = TimeSpan.FromMilliseconds(100);

        public async Task RecieveRequests()
        {
            if (_tokenSource == null || _listener == null)
            {
                throw new InvalidOperationException();
            }
            var listener = _listener;
            var cancellationToken = _tokenSource.Token;
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(cancellationToken);
                }
                catch (SocketException ex) when (!cancellationToken.IsCancellationRequested)
                {
                    // A connection that is reset before it is accepted is not a
                    // reason to stop listening for the request of the ACME server.
                    log.Verbose("TLS-ALPN listener failed to accept a connection: {message}", ex.Message);
                    try
                    {
                        await Task.Delay(AcceptRetryDelay, cancellationToken);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    continue;
                }
                catch (Exception ex)
                {
                    if (!cancellationToken.IsCancellationRequested)
                    {
                        log.Verbose("TLS-ALPN listener stopped: {message}", ex.Message);
                    }
                    return;
                }
                // The port is reachable by anyone, so a slow or malformed connection
                // is handled on its own and can never keep the listener from
                // accepting the request of the ACME server.
                _ = HandleClient(client, _certificate, HandshakeTimeout, log, cancellationToken);
            }
        }

        /// <summary>
        /// Perform the TLS handshake that presents the validation certificate
        /// </summary>
        /// <param name="client"></param>
        /// <param name="certificate"></param>
        /// <param name="handshakeTimeout"></param>
        /// <param name="log"></param>
        /// <param name="cancellationToken"></param>
        /// <returns></returns>
        internal static async Task HandleClient(TcpClient client, X509Certificate2? certificate, TimeSpan handshakeTimeout, ILogService log, CancellationToken cancellationToken)
        {
            try
            {
                using (client)
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    timeout.CancelAfter(handshakeTimeout);
                    using var sslStream = new SslStream(client.GetStream());
                    var sslOptions = new SslServerAuthenticationOptions
                    {
                        ApplicationProtocols = [new("acme-tls/1")],
                        ServerCertificate = certificate
                    };
                    await sslStream.AuthenticateAsServerAsync(sslOptions, timeout.Token);
                    await sslStream.FlushAsync(timeout.Token);
                }
            }
            catch (Exception ex)
            {
                // Port scans and clients that do not offer the acme-tls/1 protocol end up here
                log.Verbose("TLS-ALPN connection closed: {message}", ex.Message);
            }
        }

        public override Task Commit() => Task.CompletedTask;

        public override Task CleanUp()
        {
            _tokenSource?.Cancel();
            _listener?.Stop();
            _listener = null;
            _certificate?.Dispose();
            return Task.CompletedTask;
        }

        public static (TcpListener, int) CreateListener(ISettings settings, int? userPort)
        {
            var port = userPort ?? settings.Validation.Tls.SelfHosting.Port ?? DefaultValidationPort;
            TcpListener testListener;
            if (Socket.OSSupportsIPv6)
            {
                testListener = new TcpListener(IPAddress.IPv6Any, port);
                testListener.Server.DualMode = true;
            }
            else
            {
                testListener = new TcpListener(IPAddress.Any, port);
            }
            if (OperatingSystem.IsWindows())
            {
                testListener.AllowNatTraversal(true);
            }
            return (testListener, port);
        }

        public override Task<bool> PrepareChallenge(ValidationContext context, TlsAlpn01ChallengeValidationDetails challenge)
        {
            var port = DefaultValidationPort;
            try
            {
                using var rsa = RSA.Create(2048);
                var name = new X500DistinguishedName($"CN={context.Identifier}");

                var request = new CertificateRequest(
                    name,
                    rsa,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1);
                var hash = SHA256.HashData(Encoding.UTF8.GetBytes(challenge.TokenValue));
                request.CertificateExtensions.Add(
                    new X509Extension(
                        new AsnEncodedData("1.3.6.1.5.5.7.1.31",
                            new DerOctetString(hash).GetDerEncoded()),
                            true));

                var sanBuilder = new SubjectAlternativeNameBuilder();
                if (context.AuthorizationContext.Identifier.Type == IdentifierType.DnsName)
                {
                    sanBuilder.AddDnsName(context.Identifier);
                }
                else if(context.AuthorizationContext.Identifier.Type == IdentifierType.IpAddress)
                {
                    sanBuilder.AddIpAddress(IPAddress.Parse(context.Identifier));
                }
                else
                {
                    throw new InvalidOperationException($"Unsupported identifier type {context.AuthorizationContext.Identifier.Type}");
                }
                request.CertificateExtensions.Add(sanBuilder.Build());

                _certificate = request.CreateSelfSigned(
                    new DateTimeOffset(DateTime.UtcNow.AddDays(-1)),
                    new DateTimeOffset(DateTime.UtcNow.AddDays(1)));

                var password = PasswordGenerator.Generate();
                _certificate = X509CertificateLoader.LoadPkcs12(
                    _certificate.Export(X509ContentType.Pfx, password),
                    password,
                    X509KeyStorageFlags.MachineKeySet);

                _tokenSource = new();

                var (newListener, newPort) = CreateListener(settings, options.Port);
                port = newPort;
                newListener.Start();
                _listener = newListener;
                Task.Run(RecieveRequests);
            }
            catch
            {
                log.Error("Unable to activate TcpClient for port {port}", port);
                throw;
            }
            return Task.FromResult(true);
        }
    }
}

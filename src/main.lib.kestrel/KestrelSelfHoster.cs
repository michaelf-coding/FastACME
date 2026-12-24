using ACMESharp.Authorizations;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    public class KestrelSelfHoster : ISelfHoster
    {
        /// <summary>
        /// Time allowed for a connection to send a request
        /// </summary>
        internal static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);

        /// <summary>
        /// Kestrel closes additional connections instead of queueing them, so this leaves room
        /// for a batch of names that is validated from several locations at the same time
        /// </summary>
        internal const int MaxConcurrentConnections = 1000;

        private readonly WebApplication _app;
        private readonly ILogService _log;

        public KestrelSelfHoster(ISelfHosterOptions options, ISettings settings, ILogService log)
        {
            _log = log;
            var https = options.Https == true;
            Port = options.Port ?? settings.Validation.Http.SelfHosting.Port ?? (https ? 443 : 80);
            // The empty builder reads no settings from the current folder or the environment
            var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
            // This project is only referenced by the Linux builds, so Kestrel
            // is the only server. HTTP.sys is not part of every .NET SDK
            // distribution and must not be required to compile.
            builder.WebHost.UseKestrelCore().ConfigureKestrel(options => {
                Limit(options);
                options.ListenAnyIP(Port, listenOptions =>
                {
                    listenOptions.Protocols = HttpProtocols.Http1;
                    if (https)
                    {
                        using var rsa = RSA.Create(2048);
                        var name = new X500DistinguishedName($"CN=www.example.com");
                        var request = new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        var now = DateTime.UtcNow;
                        var certificate = request.CreateSelfSigned(new DateTimeOffset(now.AddDays(-1)), new DateTimeOffset(now.AddDays(1)));
                        listenOptions.UseHttps(certificate);
                    }
                });
            });
            _app = builder.Build();
            _app.Run(ReceiveRequest);
        }

        /// <summary>
        /// Challenge requests are short and have no body
        /// </summary>
        private static void Limit(KestrelServerOptions options)
        {
            options.AddServerHeader = false;
            options.Limits.MaxConcurrentConnections = MaxConcurrentConnections;
            options.Limits.MaxRequestLineSize = 2048;
            options.Limits.MaxRequestHeadersTotalSize = 16384;
            options.Limits.MaxRequestBodySize = 0;
            options.Limits.RequestHeadersTimeout = RequestTimeout;
            options.Limits.KeepAliveTimeout = RequestTimeout;
        }

        private async Task ReceiveRequest(HttpContext context)
        {
            var path = context.Request.Path.StartsWithSegments($"/{Http01ChallengeValidationDetails.HttpPathPrefix}", out var name) ?
                name.Value?.TrimStart('/') ?? "" :
                "";
            if (!HttpMethods.IsGet(context.Request.Method))
            {
                context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            }
            else if (context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true)
            {
                context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            }
            else if (Challenges.TryGetValue(path, out var response))
            {
                _log.Verbose("Serving file {name} to {ip}", path, context.Connection.RemoteIpAddress);
                await context.Response.WriteAsync(response);
            }
            else
            {
                if (ExternalValue.IsAcmeToken(path))
                {
                    _log.Verbose("Couldn't serve file {name}", path);
                }
                else
                {
                    _log.Verbose("Couldn't serve unknown path");
                }
                context.Response.StatusCode = StatusCodes.Status404NotFound;
            }
        }

        public ConcurrentDictionary<string, string> Challenges { get; set; } = new();
        public int Port { get; }
        public bool Started { get; private set; }

        public async Task Start()
        {
            await _app.StartAsync();
            Started = true;
        }

        public async Task Stop()
        {
            if (Started)
            {
                await _app.StopAsync();
            }
            await _app.DisposeAsync();
        }
    }
}

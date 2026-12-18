using ACMESharp.Authorizations;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    internal class HttpListenerWrapper : ISelfHoster
    {
        /// <summary>
        /// Maximum number of requests that are handled at the same time
        /// </summary>
        internal const int MaxConcurrentRequests = 16;

        /// <summary>
        /// Default time allowed for writing a single response
        /// </summary>
        internal static readonly TimeSpan DefaultResponseTimeout = TimeSpan.FromSeconds(5);

        private readonly HttpListener _listener;
        private readonly ILogService _log;
        private readonly CancellationTokenSource _cancellationTokenSource = new();
        private readonly SemaphoreSlim _requestSlots = new(MaxConcurrentRequests, MaxConcurrentRequests);

        public HttpListenerWrapper(ISelfHosterOptions options, ISettings settings, ILogService log, string host = "+")
        {
            _log = log;
            var https = options.Https == true;
            var protocol = https ? "https" : "http";
            Port = options.Port ?? settings.Validation.Http.SelfHosting.Port ?? (https ? 443 : 80);
            var prefix = $"{protocol}://{host}:{Port}/.well-known/acme-challenge/";
            _listener = new HttpListener();
            _listener.Prefixes.Add(prefix);
        }

        public ConcurrentDictionary<string, string> Challenges { get; } = [];
        public int Port { get; }
        public bool Started { get; private set; }

        /// <summary>
        /// Time allowed for writing a single response
        /// </summary>
        internal TimeSpan ResponseTimeout { get; init; } = DefaultResponseTimeout;

        public Task Start() {
            _listener.Start();
            Started = true;
            Task.Run(ReceiveRequests);
            return Task.CompletedTask;
        }

        public Task Stop() {
            _cancellationTokenSource.Cancel();
            if (Started)
            {
                _listener.Close();
            }
            return Task.CompletedTask;
        }

        private async Task ReceiveRequests()
        {
            var token = _cancellationTokenSource.Token;
            while (_listener != null && _listener.IsListening && !token.IsCancellationRequested)
            {
                try
                {
                    await _requestSlots.WaitAsync(token);
                }
                catch
                {
                    break;
                }
                HttpListenerContext ctx;
                try
                {
                    ctx = await _listener.GetContextAsync().WaitAsync(token);
                } 
                catch
                {
                    _requestSlots.Release();
                    break;
                }
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await HandleRequest(ctx, token);
                    }
                    finally
                    {
                        _requestSlots.Release();
                    }
                });
            }
        }

        private async Task HandleRequest(HttpListenerContext ctx, CancellationToken token)
        {
            var completed = false;
            try
            {
                var path = ctx.Request.Url?.LocalPath ?? "";
                var prefix = $"/{Http01ChallengeValidationDetails.HttpPathPrefix}/";
                if (path.StartsWith(prefix))
                {
                    path = path[prefix.Length..];
                }
                if (Challenges.TryGetValue(path, out var response))
                {
                    _log.Verbose("Serving file {name} to {ip}", path, ctx.Request.RemoteEndPoint.Address);
                    var content = Encoding.UTF8.GetBytes(response);
                    ctx.Response.ContentLength64 = content.Length;
                    await ctx.Response.OutputStream.WriteAsync(content, token).AsTask().WaitAsync(ResponseTimeout, token);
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
                    ctx.Response.StatusCode = 404;
                }
                completed = true;
            }
            catch (Exception ex)
            {
                _log.Verbose("Response not completed: {message}", ex.Message);
            }
            finally
            {
                try
                {
                    if (completed)
                    {
                        ctx.Response.Close();
                    }
                    else
                    {
                        ctx.Response.Abort();
                    }
                }
                catch (Exception ex)
                {
                    _log.Verbose("Unable to close response: {message}", ex.Message);
                }
            }
        }
    }
}

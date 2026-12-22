using ACMESharp.Authorizations;
using PKISharp.WACS.Context;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    [IPlugin.Plugin1<
        RestOptions, RestOptionsFactory, 
        HttpValidationCapability, RestJson, RestArguments>
        ("11ba2994-ea59-4f2f-b9eb-0eaa2fa3cbfa", 
        "REST", "Send verification files to the server by issuing an http(s) request", 
        Name = "REST request", External = true)]
    internal sealed class Rest(
        IProxyService proxyService,
        ILogService log,
        SecretServiceManager ssm,
        RestOptions options) : Validation<Http01ChallengeValidationDetails>
    {
        private ConcurrentBag<(string url, string challengeValue)> _pending = [];
        private ConcurrentBag<string> _published = [];
        private async Task<string?> GetSecurityToken() => await ssm.EvaluateSecret(options.SecurityToken);

        private readonly bool _useHttps = options.UseHttps == true;

        /// <summary>
        /// A security token may only be sent over HTTP when explicitly allowed
        /// </summary>
        internal static bool TransportAccepted(string? securityToken, bool? useHttps, bool allowInsecure) =>
            string.IsNullOrEmpty(securityToken) || useHttps == true || allowInsecure;

        public override ParallelOperations Parallelism => ParallelOperations.Prepare | ParallelOperations.Answer;

        public override Task<bool> PrepareChallenge(ValidationContext context, Http01ChallengeValidationDetails challenge)
        {
            var resourceUrl = challenge.HttpResourceUrl;
            if (_useHttps)
            {
                resourceUrl = resourceUrl.Replace("http://", "https://");
            }
            _pending.Add((resourceUrl, challenge.HttpResourceValue));
            return Task.FromResult(true);
        }

        public override async Task Commit()
        {
            var batch = _pending;
            _pending = [];
            if (batch.IsEmpty)
            {
                return;
            }
            if (!TransportAccepted(options.SecurityToken?.Value, options.UseHttps, false))
            {
                log.Warning("The REST security token is sent over HTTP. Recreate this renewal with --rest-usehttps to send it over HTTPS.");
            }
            log.Information("Sending verification files to the server(s)");

            using var client = await GetClient();

            var published = _published;
            var results = await Task.WhenAll(batch.Distinct().Select(async item =>
            {
                using var content = new StringContent(item.challengeValue);
                try
                {
                    using var response = await client.PutAsync(item.url, content);
                    if (Confirmed(response, HttpMethod.Put))
                    {
                        // Record each completed write even if another request fails.
                        published.Add(item.url);
                        return true;
                    }
                    log.Warning("REST did not confirm PUT for {url} ({status}). Check the file manually. Automatic deletion was skipped.", item.url, response.StatusCode);
                    return false;
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
                {
                    log.Warning(ex, "REST did not confirm PUT for {url}. Check the file manually. Automatic deletion was skipped.", item.url);
                    throw;
                }
            }));
            if (results.Contains(false))
            {
                throw new Exception("Failure sending verification files to one or more servers");
            }
        }

        // A queued operation (202) or a GET following a 303 does not confirm a write.
        private static bool Confirmed(HttpResponseMessage response, HttpMethod method) =>
            response.IsSuccessStatusCode && response.StatusCode != HttpStatusCode.Accepted &&
            response.RequestMessage?.Method == method;

        public override async Task CleanUp()
        {
            // Commit may have been skipped. Detach both collections before any cleanup I/O.
            _pending = [];
            var batch = _published;
            _published = [];
            if (batch.IsEmpty)
            {
                return;
            }
            log.Information("Removing verification files from the server(s)");

            using var client = await GetClient();
            await Task.WhenAll(batch.Distinct().Select(async url =>
            {
                try
                {
                    using var response = await client.DeleteAsync(url);
                    if (!Confirmed(response, HttpMethod.Delete))
                    {
                        log.Warning("REST did not confirm DELETE for {url} ({status}). Check the file manually.", url, response.StatusCode);
                    }
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
                {
                    log.Warning(ex, "REST did not confirm DELETE for {url}. Check the file manually.", url);
                    throw;
                }
            }));
        }

        private async Task<HttpClient> GetClient()
        {
            var token = await GetSecurityToken();
            var client = await proxyService.GetSensitiveHttpClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            return client;
        }
    }
}

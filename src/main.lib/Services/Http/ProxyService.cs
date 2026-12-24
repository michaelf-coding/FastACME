// Modified by the FastACME project from simple-acme.
using System;
using System.Net;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    public partial class ProxyService(ILogService log, ISettings settings, SecretServiceManager secretService) : IProxyService
    {
        /// <summary>
        /// Largest response body that clients created here will buffer
        /// </summary>
        internal const int MaxResponseContentBufferSize = 16 * 1024 * 1024;

        private IWebProxy? _proxy;
        private bool _enabled = true;
        public SslProtocols SslProtocols { get; set; } = SslProtocols.None;

        /// <summary>
        /// Is the user requesting the system proxy
        /// </summary>
        [SupportedOSPlatform("windows")]
        public WindowsProxyUsePolicy ProxyType => 
            settings.Proxy.Url?.ToLowerInvariant().Trim() switch
            {
                "[winhttp]" => WindowsProxyUsePolicy.UseWinHttpProxy,
                "[wininet]" => WindowsProxyUsePolicy.UseWinInetProxy,
                "[system]" => WindowsProxyUsePolicy.UseWinInetProxy,
                "" => WindowsProxyUsePolicy.DoNotUseProxy,
                null => WindowsProxyUsePolicy.DoNotUseProxy,
                _ => WindowsProxyUsePolicy.UseCustomProxy
        };

        /// <summary>
        /// Is the user requesting the system proxy
        /// </summary>
        private bool CustomProxy =>
            settings.Proxy.Url?.ToLowerInvariant().Trim() switch
            {
                "[winhttp]" => false,
                "[wininet]" => false,
                "[system]" => false,
                "" => false,
                null => false,
                _ => true
            };

        /// <summary>
        /// Is the proxy turned off. Without a configured proxy the basic handler uses
        /// the one from the system or the environment, unless it is told not to. This
        /// remains the default outside of Windows, where the setting is left out of
        /// the default configuration. An empty value turns the proxy off.
        /// </summary>
        private bool BypassProxy => !_enabled || settings.Proxy.Url?.Trim() == "";

        public async Task<HttpMessageHandler> GetHttpMessageHandler() => await GetHttpMessageHandler(true);
        internal virtual async Task<HttpMessageHandler> GetHttpMessageHandler(bool checkSsl, bool sensitive = false)
        {
            var logger = new RequestLogger(log);
            var handler = default(HttpMessageHandler);
            if (OperatingSystem.IsWindows() && _enabled)
            {
                var winHandler = new WindowsHandler(logger)
                {
                    AutomaticRedirection = !sensitive,
                    Proxy = await GetWebProxy(),
                    SslProtocols = SslProtocols,
                };
                if (!checkSsl)
                {
                    winHandler.ServerCertificateValidationCallback = (a, b, c, d) => true;
                }
                winHandler.WindowsProxyUsePolicy = ProxyType;
                if (ProxyType == WindowsProxyUsePolicy.UseWinInetProxy)
                {
                    winHandler.DefaultProxyCredentials = CredentialCache.DefaultCredentials;
                }
                handler = winHandler;
            }
            else
            {
                var basicHandler = new BasicHandler(logger)
                {
                    AllowAutoRedirect = !sensitive,
                    UseProxy = !BypassProxy,
                    Proxy = await GetWebProxy(),
                    SslProtocols = SslProtocols
                }; 
                if (!checkSsl)
                {
                    basicHandler.ServerCertificateCustomValidationCallback = (a, b, c, d) => true;
                }
                handler = basicHandler;
            }
            return handler;
        }

        /// <summary>
        /// Get prepared HttpClient with correct system proxy settings
        /// </summary>
        /// <returns></returns>
        public Task<HttpClient> GetHttpClient(bool checkSsl = true) => CreateClient(checkSsl, sensitive: false);

        public Task<HttpClient> GetSensitiveHttpClient() => CreateClient(checkSsl: true, sensitive: true);

        public async Task<HttpMessageHandler> GetSensitiveHttpMessageHandler() =>
            new SameHostRedirectHandler(await GetHttpMessageHandler(checkSsl: true, sensitive: true));

        public Task<HttpClient> GetHttpsOnlyHttpClient(bool checkSsl = true) => CreateClient(checkSsl, sensitive: false, httpsOnly: true);

        Task<HttpClient> IProxyService.GetAcmeHttpClient(bool checkSsl, bool httpsOnly) =>
            CreateClient(checkSsl, sensitive: false, httpsOnly, acme: true);

        private async Task<HttpClient> CreateClient(bool checkSsl, bool sensitive, bool httpsOnly = false, bool acme = false)
        {
            var httpClientHandler = await GetHttpMessageHandler(checkSsl, sensitive);
            if (sensitive)
            {
                httpClientHandler = new SameHostRedirectHandler(httpClientHandler);
            }
            if (httpsOnly)
            {
                httpClientHandler = new HttpsOnlyHandler(httpClientHandler);
            }
            if (acme)
            {
                httpClientHandler = new AcmeLocationHandler(httpClientHandler);
            }
            var httpClient = new HttpClient(httpClientHandler)
            {
                MaxResponseContentBufferSize = MaxResponseContentBufferSize
            };
            httpClient.DefaultRequestHeaders.Add("User-Agent", $"{VersionService.DefaultClientName}/{VersionService.SoftwareVersion} (+{VersionService.RepositoryUrl})");
            return httpClient;
        }


        /// <summary>
        /// Get proxy server to use for web requests
        /// </summary>
        /// <returns></returns>
        
        public async Task<IWebProxy?> GetWebProxy()
        {
            if (!_enabled)
            {
                return null;
            }
            if (_proxy == null)
            {
                var proxy = CustomProxy ? new WebProxy(settings.Proxy.Url) : null;
                if (proxy != null)
                {
                    if (!string.IsNullOrWhiteSpace(settings.Proxy.Username))
                    {
                        var password = await secretService.EvaluateSecret(settings.Proxy.Password);
                        proxy.Credentials = new NetworkCredential(settings.Proxy.Username, password);
                    }
                    log.Warning("Proxying via {proxy}:{port}", proxy.Address?.Host, proxy.Address?.Port);
                }
                _proxy = proxy;
            }
            return _proxy;
        }

        /// <summary>
        /// Disable proxy detection and (on Windows) fallback to basic HttpMessageHandler 
        /// instead of the WinHttpHandler, which sometimes fails especially in AWS VMs
        /// for some unknown reason.
        /// </summary>
        public void Disable()
        {
            _enabled = false;
            _proxy = null;
        }
    }
}

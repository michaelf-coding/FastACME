// Modified by the FastACME project from simple-acme.
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    public interface IProxyService
    {
        SslProtocols SslProtocols { get; set; }
        WindowsProxyUsePolicy ProxyType { get; }
        Task<HttpMessageHandler> GetHttpMessageHandler();
        Task<HttpClient> GetHttpClient(bool checkSsl = true);
        /// <summary>Use TLS validation and only follow redirects to https on the same host and port.</summary>
        Task<HttpClient> GetSensitiveHttpClient() => throw new System.NotSupportedException();
        /// <summary>Message handler with the redirect rules of <see cref="GetSensitiveHttpClient"/>, for libraries that create their own client.</summary>
        Task<HttpMessageHandler> GetSensitiveHttpMessageHandler() => throw new System.NotSupportedException();
        /// <summary>Same as <see cref="GetHttpClient"/>, but every request that does not use https is refused.</summary>
        Task<HttpClient> GetHttpsOnlyHttpClient(bool checkSsl = true) => throw new System.NotSupportedException();
        internal Task<HttpClient> GetAcmeHttpClient(bool checkSsl, bool httpsOnly) =>
            httpsOnly ? GetHttpsOnlyHttpClient(checkSsl) : GetHttpClient(checkSsl);
        Task<IWebProxy?> GetWebProxy();
        void Disable();
    }
}

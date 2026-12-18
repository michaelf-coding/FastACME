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
        /// <summary>Use TLS validation, skip HTTP payload logging and disable automatic redirects.</summary>
        Task<HttpClient> GetSensitiveHttpClient() => throw new System.NotSupportedException();
        /// <summary>Same as <see cref="GetHttpClient"/>, but every request that does not use https is refused.</summary>
        Task<HttpClient> GetHttpsOnlyHttpClient(bool checkSsl = true) => throw new System.NotSupportedException();
        Task<IWebProxy?> GetWebProxy();
        void Disable();
    }
}

// Modified by the FastACME project from simple-acme.
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    internal class BasicHandler(RequestLogger? log) : HttpClientHandler
    {
        /// <summary>
        /// Asynchronous request
        /// </summary>
        /// <param name="request"></param>
        /// <param name="cancellationToken"></param>
        /// <returns></returns>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            log?.PreSend(request);
            var response = await base.SendAsync(request, cancellationToken);
            log?.PostSend(response);
            return response;
        }
    }
}

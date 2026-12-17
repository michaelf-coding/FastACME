// Modified by the FastACME project from simple-acme.
using System;
using System.Net.Http;

namespace PKISharp.WACS.Services
{
    internal class RequestLogger(ILogService log)
    {
        // Plugin URLs and payloads may contain reusable API credentials.
        public void PreSend(HttpRequestMessage request)
        {
            var host = request.RequestUri is { IsAbsoluteUri: true } uri ? uri.IdnHost : null;
            log.Debug("[HTTP] Send {method} to {host}", request.Method, host);
        }

        public void PostSend(HttpResponseMessage response)
        {
            const string message = "[HTTP] Request completed with status {status}";
            if (response.IsSuccessStatusCode)
            {
                log.Verbose(message, response.StatusCode);
            }
            else
            {
                log.Debug(message, response.StatusCode);
            }
        }
    }
}

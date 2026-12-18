using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Follows a redirect only when the new location uses https on the same
    /// host and port as the request that received it. Any other redirect
    /// ends the request with an error. The inner handler must not follow
    /// redirects itself.
    /// </summary>
    internal sealed class SameHostRedirectHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        internal const int MaxRedirects = 5;

        /// <summary>
        /// Test if a redirect from <paramref name="from"/> to <paramref name="to"/> may be followed
        /// </summary>
        internal static bool IsAllowed(Uri from, Uri to) =>
            from.IsAbsoluteUri &&
            to.IsAbsoluteUri &&
            to.Scheme == Uri.UriSchemeHttps &&
            string.Equals(from.IdnHost, to.IdnHost, StringComparison.OrdinalIgnoreCase) &&
            from.Port == to.Port;

        private static bool IsRedirect(HttpStatusCode status) => status is
            HttpStatusCode.MovedPermanently or
            HttpStatusCode.Found or
            HttpStatusCode.SeeOther or
            HttpStatusCode.TemporaryRedirect or
            HttpStatusCode.PermanentRedirect;

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            SendAsync(request, cancellationToken).GetAwaiter().GetResult();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // Keep the request body so that it can be sent again after a redirect
            byte[]? body = null;
            List<KeyValuePair<string, IEnumerable<string>>>? contentHeaders = null;
            if (request.Content != null)
            {
                body = await request.Content.ReadAsByteArrayAsync(cancellationToken);
                contentHeaders = [.. request.Content.Headers];
                request.Content = CreateContent(body, contentHeaders);
            }

            var current = request;
            for (var redirects = 0; ; redirects++)
            {
                var response = await base.SendAsync(current, cancellationToken);
                if (!IsRedirect(response.StatusCode) || response.Headers.Location == null)
                {
                    return response;
                }
                var from = current.RequestUri!;
                var location = response.Headers.Location;
                var to = location.IsAbsoluteUri ? location : new Uri(from, location);
                if (!IsAllowed(from, to))
                {
                    response.Dispose();
                    throw new HttpRequestException(
                        $"Refused redirect from {from.GetLeftPart(UriPartial.Authority)} to {to.GetLeftPart(UriPartial.Authority)}: " +
                        "redirects are only followed to https on the same host and port.");
                }
                if (redirects >= MaxRedirects)
                {
                    response.Dispose();
                    throw new HttpRequestException($"Too many redirects for {request.RequestUri?.GetLeftPart(UriPartial.Authority)}");
                }

                // Same rules for the method as the platform handlers: 303 always
                // continues with GET, 301 and 302 change POST to GET.
                var method = current.Method;
                var keepBody = true;
                if ((response.StatusCode == HttpStatusCode.SeeOther && method != HttpMethod.Head) ||
                    (response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found && method == HttpMethod.Post))
                {
                    method = HttpMethod.Get;
                    keepBody = false;
                }
                response.Dispose();

                var next = new HttpRequestMessage(method, to)
                {
                    Version = current.Version,
                    VersionPolicy = current.VersionPolicy
                };
                foreach (var header in current.Headers)
                {
                    next.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }
                foreach (var option in current.Options)
                {
                    ((IDictionary<string, object?>)next.Options)[option.Key] = option.Value;
                }
                if (keepBody && body != null)
                {
                    next.Content = CreateContent(body, contentHeaders!);
                }
                current = next;
            }
        }

        private static ByteArrayContent CreateContent(byte[] body, List<KeyValuePair<string, IEnumerable<string>>> headers)
        {
            var content = new ByteArrayContent(body);
            foreach (var header in headers)
            {
                if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
            return content;
        }
    }
}

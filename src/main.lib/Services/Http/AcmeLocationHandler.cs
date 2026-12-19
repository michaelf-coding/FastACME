using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services;

/// <summary>
/// ACMESharpCore fc5c1e04 reads account and order identifiers using Location.ToString().
/// Preserve the exact value for subsequent signed requests until both decoders use OriginalString.
/// </summary>
internal sealed class AcmeLocationHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(request, cancellationToken);
        if (response.StatusCode is HttpStatusCode.OK or HttpStatusCode.Created &&
            response.Headers.Location is { IsAbsoluteUri: true } location &&
            location.ToString() != location.OriginalString)
        {
            response.Headers.Location = new ResourceLocation(location.OriginalString);
        }
        return response;
    }

    private sealed class ResourceLocation(string value) : Uri(value, UriKind.Absolute)
    {
        public override string ToString() => OriginalString;
    }
}

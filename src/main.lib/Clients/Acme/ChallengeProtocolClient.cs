using ACMESharp;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using System;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.Acme
{
    /// <summary>
    /// Protocol client that can answer a challenge with a payload
    /// other than the empty object.
    /// </summary>
    internal class ChallengeProtocolClient(HttpClient http, IAcmeLogger logger, bool usePostAsGet) :
        AcmeProtocolClient(http, logger, usePostAsGet)
    {
        private readonly HttpClient _httpClient = http;

        internal async Task<AcmeChallenge> AnswerChallengeAsync(string url, string payload)
        {
            var uri = new Uri(_httpClient.BaseAddress!, url);
            using var content = new StringContent(ComputeAcmeSigned(payload, uri.OriginalString));
            content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");
            var response = await _httpClient.PostAsync(uri, content);
            _ = ExtractNextNonce(response, skipThrow: true);
            var body = await response.Content.ReadAsStringAsync();
            if (!response.IsSuccessStatusCode)
            {
                Problem? problem = null;
                if (response.Content.Headers.ContentType?.MediaType == "application/problem+json")
                {
                    problem = JsonSerializer.Deserialize(body, AcmeClientJson.Insensitive.Problem);
                }
                throw new AcmeProtocolException(response,
                    problem?.Detail ?? $"Unexpected response status code [{response.StatusCode}] for the challenge answer", problem);
            }
            return JsonSerializer.Deserialize(body, AcmeClientJson.Insensitive.AcmeChallenge) ??
                throw new InvalidDataException("Invalid response to the challenge answer");
        }
    }
}

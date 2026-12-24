using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// The domain calls of the DigitalOcean API that the plugin needs
    /// https://docs.digitalocean.com/reference/api/reference/domain-records/
    /// </summary>
    internal sealed class DigitalOceanClient(HttpClient http, string token)
    {
        private const string Domains = "https://api.digitalocean.com/v2/domains";
        private const int PageSize = 200;

        internal sealed record Domain(string? Name);
        internal sealed record DomainRecord(long Id, string? Type, string? Name, string? Data);
        private sealed record Meta(int Total);
        private sealed record DomainList(List<Domain>? Domains, Meta? Meta);
        private sealed record RecordResult([property: JsonPropertyName("domain_record")] DomainRecord? Record);
        private sealed record Error(string? Id, string? Message);

        /// <summary>
        /// Read every page of the domain list
        /// </summary>
        internal async Task<Dictionary<string, string>> GetDomains()
        {
            var domains = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var page = 1; ; page++)
            {
                var list = await Send<DomainList>(HttpMethod.Get, $"{Domains}?per_page={PageSize}&page={page}");
                if (list is not { Domains: { } found, Meta: { } meta } || (found.Count == 0 && domains.Count < meta.Total))
                {
                    throw new InvalidDataException("DigitalOcean returned an incomplete domain list.");
                }
                foreach (var domain in found)
                {
                    if (string.IsNullOrWhiteSpace(domain.Name) || !domains.TryAdd(domain.Name, domain.Name))
                    {
                        throw new InvalidDataException("DigitalOcean returned an invalid or ambiguous domain.");
                    }
                }
                if (domains.Count >= meta.Total)
                {
                    return domains;
                }
            }
        }

        internal async Task<DomainRecord?> CreateTxtRecord(string domain, string name, string value) =>
            (await Send<RecordResult>(HttpMethod.Post, Records(domain), new { type = "TXT", name, data = value, ttl = 300 }))?.Record;

        internal async Task<DomainRecord?> GetRecord(string domain, long id) =>
            (await Send<RecordResult>(HttpMethod.Get, $"{Records(domain)}/{id}"))?.Record;

        internal async Task DeleteRecord(string domain, long id)
        {
            using var response = await Send(HttpMethod.Delete, $"{Records(domain)}/{id}");
        }

        private static string Records(string domain) => $"{Domains}/{Uri.EscapeDataString(domain)}/records";

        private async Task<T?> Send<T>(HttpMethod method, string uri, object? body = null)
        {
            using var response = await Send(method, uri, body);
            return await response.Content.ReadFromJsonAsync<T>();
        }

        private async Task<HttpResponseMessage> Send(HttpMethod method, string uri, object? body = null)
        {
            using var request = new HttpRequestMessage(method, uri);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (body != null)
            {
                request.Content = JsonContent.Create(body);
            }
            var response = await http.SendAsync(request);
            if (response.IsSuccessStatusCode)
            {
                return response;
            }
            using (response)
            {
                throw new HttpRequestException(
                    $"DigitalOcean refused the request with status {(int)response.StatusCode}. {await ReadError(response)}".TrimEnd(),
                    null, response.StatusCode);
            }
        }

        private static async Task<string?> ReadError(HttpResponseMessage response)
        {
            try
            {
                return (await response.Content.ReadFromJsonAsync<Error>())?.Message;
            }
            catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
            {
                // A proxy or gateway can answer with something else than JSON.
                return null;
            }
        }
    }
}

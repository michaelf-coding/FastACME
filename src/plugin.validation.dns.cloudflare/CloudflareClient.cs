using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// The zone and record calls of the Cloudflare API that the plugin needs
    /// https://developers.cloudflare.com/api/resources/dns/subresources/records/
    /// </summary>
    internal sealed class CloudflareClient(HttpClient http, string token)
    {
        private const string Zones = "https://api.cloudflare.com/client/v4/zones";
        private const int PageSize = 50;

        internal sealed record Zone(string? Id, string? Name);
        internal sealed record DnsRecord(string? Id, string? Type, string? Name, string? Content);
        internal sealed record PageInfo(int Page, int Count, [property: JsonPropertyName("total_count")] int Total);
        internal sealed record Error(int Code, string? Message);
        internal sealed record Reply<T>(bool Success, T? Result, List<Error>? Errors, [property: JsonPropertyName("result_info")] PageInfo? Info);

        internal async Task<(List<Zone>? Zones, PageInfo? Info)> GetZones(int page)
        {
            var reply = await Send<List<Zone>>(HttpMethod.Get, $"{Zones}?per_page={PageSize}&page={page}");
            return (reply.Result, reply.Info);
        }

        internal async Task<DnsRecord?> CreateTxtRecord(string zoneId, string name, string value) =>
            (await Send<DnsRecord>(HttpMethod.Post, Records(zoneId), new { type = "TXT", name, content = $"\"{value}\"", ttl = 60 })).Result;

        internal async Task<DnsRecord?> GetRecord(string zoneId, string id) =>
            (await Send<DnsRecord>(HttpMethod.Get, Record(zoneId, id))).Result;

        /// <summary>
        /// Delete a record and return the identifier that Cloudflare confirms
        /// </summary>
        internal async Task<string?> DeleteRecord(string zoneId, string id) =>
            (await Send<DnsRecord>(HttpMethod.Delete, Record(zoneId, id))).Result?.Id;

        private static string Records(string zoneId) => $"{Zones}/{Uri.EscapeDataString(zoneId)}/dns_records";
        private static string Record(string zoneId, string id) => $"{Records(zoneId)}/{Uri.EscapeDataString(id)}";

        private async Task<Reply<T>> Send<T>(HttpMethod method, string uri, object? body = null)
        {
            using var request = new HttpRequestMessage(method, uri);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (body != null)
            {
                request.Content = JsonContent.Create(body);
            }
            using var response = await http.SendAsync(request);
            Reply<T>? reply = null;
            try
            {
                reply = await response.Content.ReadFromJsonAsync<Reply<T>>();
            }
            catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
            {
                // A proxy or gateway can answer an error with something else than JSON.
                if (response.IsSuccessStatusCode)
                {
                    throw new InvalidDataException("Cloudflare returned an unreadable response.", ex);
                }
            }
            if (!response.IsSuccessStatusCode || reply is not { Success: true })
            {
                var errors = string.Join(", ", (reply?.Errors ?? []).Select(e => $"{e.Message} ({e.Code})"));
                throw new HttpRequestException(
                    $"Cloudflare refused the request with status {(int)response.StatusCode}. {errors}".TrimEnd(),
                    null, response.StatusCode);
            }
            return reply;
        }
    }
}

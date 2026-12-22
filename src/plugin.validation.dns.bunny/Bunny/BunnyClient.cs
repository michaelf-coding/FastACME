// Modified by the FastACME project from simple-acme.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    class BunnyClient
    {
        private readonly HttpClient _httpClient;

        /// <summary>
        /// Bunny.net API endpoint, as per https://docs.bunny.net/api-reference/core.
        /// </summary>
        private readonly string _bunnyEndpoint = "https://api.bunny.net/";

        /// <summary>
        /// Create a HttpClient with the Bunny.net API endpoint and the API key in the header, as per https://docs.bunny.net/api-reference/authentication.
        /// </summary>
        /// <param name="httpClient"></param>
        /// <param name="APIKey"></param>
        public BunnyClient(HttpClient httpClient, string APIKey)
        {
            httpClient.BaseAddress = new Uri(_bunnyEndpoint);
            httpClient.DefaultRequestHeaders.Add("AccessKey", APIKey);
            _httpClient = httpClient;
        }

        internal async Task<Dictionary<string, BunnyZone>> GetZones()
        {
            var zones = new Dictionary<string, BunnyZone>(StringComparer.OrdinalIgnoreCase);
            int? total = null;
            for (var page = 1; ; page++)
            {
                // Lite responses omit records. Cleanup reads only the confirmed zone.
                var list = await _httpClient.GetFromJsonAsync<BunnyZoneList>($"dnszone?page={page}&perPage=1000&view=1");
                if (list == null || list.CurrentPage != page || list.Items is not { Count: > 0 } ||
                    (total ??= list.TotalItems) != list.TotalItems)
                {
                    throw new InvalidDataException("Bunny returned an incomplete zone list.");
                }
                foreach (var zone in list.Items)
                {
                    if (zone.Id <= 0 || string.IsNullOrWhiteSpace(zone.Domain) || !zones.TryAdd(zone.Domain.TrimEnd('.'), zone))
                    {
                        throw new InvalidDataException("Bunny returned an invalid or ambiguous zone.");
                    }
                }
                if (zones.Count > total || list.HasMoreItems != (zones.Count < total))
                {
                    throw new InvalidDataException("Inconsistent Bunny zone pagination.");
                }
                if (!list.HasMoreItems)
                {
                    return zones;
                }
            }
        }

        internal async Task<long> CreateTxtRecord(long zoneId, string host, string value)
        {
            using var response = await _httpClient.PutAsJsonAsync($"dnszone/{zoneId}/records",
                new { Type = 3, Name = host, Value = value, Ttl = 60 }, JsonSerializerOptions.Default);
            response.EnsureSuccessStatusCode();
            var created = await response.Content.ReadFromJsonAsync<BunnyRecords>();
            if (created == null || created.Id <= 0 || !Matches(created, host, value))
            {
                throw new InvalidDataException("Bunny did not confirm the new TXT record.");
            }
            return created.Id;
        }

        private static bool Matches(BunnyRecords record, string host, string value) =>
            record.Type == 3 && record.Value == value &&
            string.Equals(record.Name == "" ? "@" : record.Name, host, StringComparison.OrdinalIgnoreCase);

        internal async Task DeleteTxtRecord(long zoneId, long recordId, string host, string value)
        {
            var zone = await _httpClient.GetFromJsonAsync<BunnyZone>($"dnszone/{zoneId}");
            var current = zone?.Records?.SingleOrDefault(r => r.Id == recordId);
            if (zone?.Id != zoneId || current == null || !Matches(current, host, value))
            {
                throw new InvalidOperationException("The confirmed Bunny TXT record is missing or changed.");
            }
            using var response = await _httpClient.DeleteAsync($"dnszone/{zoneId}/records/{recordId}");
            response.EnsureSuccessStatusCode();
        }
    }
}

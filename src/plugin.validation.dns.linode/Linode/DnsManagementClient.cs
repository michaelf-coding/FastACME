// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Services;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Linode
{
    public class DnsManagementClient
    {
        private readonly ILogService _log;
        private readonly HttpClient _httpClient;
        private readonly string uri = "https://api.linode.com/";

        public DnsManagementClient(string apiToken, ILogService logService, HttpClient httpClient)
        {
            _log = logService;
            _httpClient = httpClient;
            _httpClient.BaseAddress = new Uri(uri);
            _httpClient.DefaultRequestHeaders.Add("Authorization", $"Bearer {apiToken}");
            _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        }

        internal async Task<Dictionary<string, DomainItem>> GetDomains()
        {
            var zones = new Dictionary<string, DomainItem>(StringComparer.OrdinalIgnoreCase);
            int? pages = null, results = null;
            for (var page = 1; ; page++)
            {
                var list = await _httpClient.GetFromJsonAsync<DomainListResponse>($"v4/domains?page={page}");
                if (list == null || list.Page != page || list.Pages < page || list.Data is not { Count: > 0 } ||
                    (pages ??= list.Pages) != list.Pages || (results ??= list.Results) != list.Results)
                {
                    throw new InvalidDataException("Linode returned an incomplete domain list.");
                }
                foreach (var zone in list.Data)
                {
                    if (zone.Id <= 0 || string.IsNullOrWhiteSpace(zone.Domain) || !zones.TryAdd(zone.Domain.TrimEnd('.'), zone))
                    {
                        throw new InvalidDataException("Linode returned an invalid or ambiguous domain.");
                    }
                }
                if (zones.Count > results || (page == pages) != (zones.Count == results))
                {
                    throw new InvalidDataException("Inconsistent Linode domain pagination.");
                }
                if (page == pages)
                {
                    return zones;
                }
            }
        }

        public async Task<int> CreateRecord(int domainId, string identifier, string value)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(domainId);
            using var response = await _httpClient.PostAsJsonAsync($"v4/domains/{domainId}/records",
                new { type = "TXT", name = identifier, target = value, ttl_sec = 1 });
            response.EnsureSuccessStatusCode();
            var record = await response.Content.ReadFromJsonAsync<DomainRecordCreateResponse>();
            if (record is not { Id: > 0, Errors: null })
            {
                throw new InvalidDataException("Linode did not confirm the new TXT record.");
            }
            _log.Information("Linode created TXT record {id}.", record.Id);
            return record.Id;
        }

        internal async Task DeleteRecord(int domainId, int recordId, string host, string value)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(domainId);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(recordId);
            var path = $"v4/domains/{domainId}/records/{recordId}";
            var record = await _httpClient.GetFromJsonAsync<DomainRecordCreateResponse>(path);
            if (record?.Id != recordId || record.Type != "TXT" || record.Target != value ||
                !string.Equals(record.Name, host, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The confirmed Linode TXT record is missing or changed.");
            }
            using var response = await _httpClient.DeleteAsync(path);
            response.EnsureSuccessStatusCode();
        }
    }
}

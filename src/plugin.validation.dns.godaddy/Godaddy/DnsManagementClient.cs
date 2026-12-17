// Modified by the FastACME project from simple-acme.
using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Godaddy
{
    internal sealed class DnsManagementClient
    {
        private readonly HttpClient _client;
        private readonly bool _legacy;

        public DnsManagementClient(string apiKey, string apiSecret, HttpClient client)
            : this(client, new AuthenticationHeaderValue("sso-key",
                string.IsNullOrWhiteSpace(apiSecret) ? apiKey : $"{apiKey}:{apiSecret}")) { }

        internal DnsManagementClient(string token, HttpClient client)
            : this(client, new AuthenticationHeaderValue("Bearer", token)) { }

        private DnsManagementClient(HttpClient client, AuthenticationHeaderValue authorization)
        {
            client.BaseAddress = new Uri("https://api.godaddy.com/");
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            client.DefaultRequestHeaders.Authorization = authorization;
            _client = client;
            _legacy = authorization.Scheme == "sso-key";
        }

        private string RecordsPath(string domain) => _legacy
            ? $"v1/domains/{Uri.EscapeDataString(domain)}/records"
            : $"v3/domains/zones/{Uri.EscapeDataString(domain)}/dns-records";

        private sealed record DnsRecord(string Name, string Type, string Data, int Ttl, string? RecordId);
        private sealed record Page(DnsRecord[] Items, int? TotalPages);
        internal sealed record CreatedRecord(string Domain, string Name, string Type, string Data, int Ttl, string? RecordId);

        private static void CheckStatus(HttpResponseMessage response, params HttpStatusCode[] expected)
        {
            if (!expected.Contains(response.StatusCode))
            {
                throw new HttpRequestException($"Unexpected GoDaddy status {(int)response.StatusCode}", null, response.StatusCode);
            }
        }

        private async Task<List<DnsRecord>> GetRecords(string domain, string name, string type)
        {
            const int pageSize = 100;
            var records = new List<DnsRecord>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var path = RecordsPath(domain);
            var escapedName = Uri.EscapeDataString(name);
            int? totalPages = null;
            for (var page = 1; ; page++)
            {
                var url = _legacy
                    ? $"{path}/{type}/{escapedName}?offset={records.Count}&limit={pageSize}"
                    : $"{path}?type={type}&name={escapedName}&page={page}&pageSize={pageSize}&totalRequired=true";
                using var response = await _client.GetAsync(url);
                CheckStatus(response, HttpStatusCode.OK);
                var content = await response.Content.ReadAsStringAsync();
                var result = _legacy ? null : JsonConvert.DeserializeObject<Page>(content);
                var items = _legacy ? JsonConvert.DeserializeObject<DnsRecord[]>(content) : result?.Items;
                if (items == null || items.Any(x => x == null || !string.Equals(x.Name, name, StringComparison.OrdinalIgnoreCase) ||
                    x.Type != type || x.Data == null || x.Ttl <= 0 || (!_legacy && string.IsNullOrWhiteSpace(x.RecordId))))
                {
                    throw new InvalidOperationException("Unexpected GoDaddy DNS record list");
                }
                if (!_legacy)
                {
                    // The v3 API omits totalItems and totalPages when nothing matches,
                    // so a first page without items and without a count is a complete answer.
                    if (page == 1 && items.Length == 0 && result?.TotalPages is null)
                    {
                        return records;
                    }
                    // An incomplete listing cannot establish that a value or record ID is absent.
                    if (result?.TotalPages is not int count || count < 0 ||
                        (totalPages.HasValue && count != totalPages) ||
                        (items.Length == 0 ? page != 1 || count > 1 : count < page))
                    {
                        throw new InvalidOperationException("Incomplete or inconsistent GoDaddy DNS record pagination");
                    }
                    totalPages = count;
                }
                if (items.Any(x => !seen.Add(_legacy ? x.Data : x.RecordId!)))
                {
                    throw new InvalidOperationException("GoDaddy DNS records changed during pagination");
                }
                records.AddRange(items);
                if (items.Length == 0 || (_legacy ? items.Length < pageSize : page == totalPages))
                {
                    return records;
                }
            }
        }

        internal async Task<CreatedRecord?> CreateRecord(string domain, string identifier, RecordType type, string value)
        {
            var recordType = type.ToString();
            var records = await GetRecords(domain, identifier, recordType);
            if (records.Any(r => r.Data == value))
            {
                return null;
            }

            var ttl = records.FirstOrDefault()?.Ttl ?? 600;
            var record = new { name = identifier, type = recordType, data = value, ttl };
            var path = RecordsPath(domain);
            if (_legacy)
            {
                // The v1 PATCH appends to the zone. PUT and DELETE by name affect every value.
                using var body = new StringContent(JsonConvert.SerializeObject(new[] { record }), Encoding.UTF8, "application/json");
                using var response = await _client.PatchAsync(path, body);
                CheckStatus(response, HttpStatusCode.OK, HttpStatusCode.NoContent);
                return new(domain, identifier, recordType, value, ttl, null);
            }

            using var content = new StringContent(JsonConvert.SerializeObject(record), Encoding.UTF8, "application/json");
            using var created = await _client.PostAsync(path, content);
            CheckStatus(created, HttpStatusCode.Created);
            var saved = JsonConvert.DeserializeObject<DnsRecord>(await created.Content.ReadAsStringAsync());
            // The provider may normalize the TTL. Cleanup compares against the value it
            // reported, so a different TTL must not leave the new record without an owner.
            if (saved == null || !string.Equals(saved.Name, identifier, StringComparison.OrdinalIgnoreCase) ||
                saved.Type != recordType || saved.Data != value || saved.Ttl <= 0 ||
                string.IsNullOrWhiteSpace(saved.RecordId) || saved.RecordId is "." or ".." ||
                records.Any(r => r.RecordId == saved.RecordId) ||
                (created.Headers.Location is { } location && !IdentifiesRecord(location, saved.RecordId)))
            {
                throw new InvalidOperationException("Could not verify the new GoDaddy record. Check the TXT record manually.");
            }
            return new(domain, saved.Name, recordType, value, saved.Ttl, saved.RecordId);
        }

        // The Location header names the new record. Only its final path segment is
        // compared, because the service may address the same zone by another path.
        private bool IdentifiesRecord(Uri location, string recordId)
        {
            var absolute = new Uri(_client.BaseAddress!, location);
            var segment = absolute.AbsolutePath.TrimEnd('/');
            segment = segment[(segment.LastIndexOf('/') + 1)..];
            return Uri.UnescapeDataString(segment) == recordId;
        }

        /// <summary>
        /// Remove a record that this client created. Returns false when the legacy API
        /// cannot remove the value without also removing values that belong to others.
        /// </summary>
        internal async Task<bool> DeleteRecord(CreatedRecord created)
        {
            if (_legacy)
            {
                return await DeleteLegacyRecord(created);
            }
            if (created.RecordId == null)
            {
                throw new InvalidOperationException("GoDaddy cleanup requires an individual record ID");
            }
            await DeleteRecordById(created);
            return true;
        }

        // The v1 API can only delete every value of a type at a name. That is equivalent
        // to removing our value when a fresh read shows that it is the only one there.
        private async Task<bool> DeleteLegacyRecord(CreatedRecord created)
        {
            var records = await GetRecords(created.Domain, created.Name, created.Type);
            if (!records.Any(r => r.Data == created.Data))
            {
                return true;
            }
            if (records.Count != 1)
            {
                return false;
            }
            var path = $"{RecordsPath(created.Domain)}/{created.Type}/{Uri.EscapeDataString(created.Name)}";
            using var response = await _client.DeleteAsync(path);
            CheckStatus(response, HttpStatusCode.OK, HttpStatusCode.NoContent);
            return true;
        }

        private async Task DeleteRecordById(CreatedRecord created)
        {
            var records = await GetRecords(created.Domain, created.Name, created.Type);
            var current = records.SingleOrDefault(r => r.RecordId == created.RecordId);
            if (current == null)
            {
                return;
            }
            if (current.Data != created.Data || current.Ttl != created.Ttl)
            {
                throw new InvalidOperationException("GoDaddy record changed since publication. Skipping cleanup.");
            }

            // v3 deletes by stable ID. There is no conditional delete for in-place edits to this ID.
            var path = $"{RecordsPath(created.Domain)}/{Uri.EscapeDataString(created.RecordId!)}";
            using var response = await _client.DeleteAsync(path);
            if (response.StatusCode == HttpStatusCode.NotFound &&
                !(await GetRecords(created.Domain, created.Name, created.Type)).Any(r => r.RecordId == created.RecordId))
            {
                return;
            }
            CheckStatus(response, HttpStatusCode.NoContent);
        }
    }
}

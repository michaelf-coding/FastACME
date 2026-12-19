// Modified by the FastACME project from simple-acme.
using Newtonsoft.Json;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.DnsMadeEasy
{
    internal sealed class DnsManagementClient : IDisposable
    {
        private readonly HttpClient _httpClient;
        private const string Managed = "V2.0/dns/managed";
        private sealed record Domain(long Id, string Name);
        private sealed record Record(long Id, string Name, string Type, string Value);
        private sealed record Page(Record[] Data, int? TotalRecords, int? TotalPages);
        internal sealed record CreatedRecord(long DomainId, long Id, string Name, string Type, string Value);

        public DnsManagementClient(string apiKey, string apiSecret, HttpClient client)
        {
            client.BaseAddress = new Uri("https://api.dnsmadeeasy.com/");
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            var currentDate = DateTime.UtcNow.ToString("r");
            client.DefaultRequestHeaders.Add("x-dnsme-apiKey", apiKey);
            client.DefaultRequestHeaders.Add("x-dnsme-requestDate", currentDate);
            client.DefaultRequestHeaders.Add("x-dnsme-hmac", HMACSHA1(currentDate, apiSecret));
            _httpClient = client;
        }

        private static string HMACSHA1(string text, string key)
        {
            using var hmacsha256 = new HMACSHA1(Encoding.UTF8.GetBytes(key));
            var hash = hmacsha256.ComputeHash(Encoding.UTF8.GetBytes(text));
            return Convert.ToHexStringLower(hash);
        }

        private static void CheckStatus(HttpResponseMessage response, HttpStatusCode expected)
        {
            if (response.StatusCode != expected)
            {
                throw new HttpRequestException($"Unexpected DNS Made Easy status {(int)response.StatusCode}", null, response.StatusCode);
            }
        }

        private async Task<long> LookupDomainId(string domain)
        {
            using var response = await _httpClient.GetAsync($"{Managed}/name?domainname={Uri.EscapeDataString(domain)}");
            CheckStatus(response, HttpStatusCode.OK);
            var result = JsonConvert.DeserializeObject<Domain>(await response.Content.ReadAsStringAsync());
            if (result is not { Id: > 0 } || !string.Equals(result.Name, domain, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("Unexpected DNS Made Easy domain response");
            }
            return result.Id;
        }

        private async Task<Record[]> GetRecords(long domainId, string name, string type)
        {
            var path = $"{Managed}/{domainId}/records?recordName={Uri.EscapeDataString(name)}&type={type}";
            using var response = await _httpClient.GetAsync(path);
            CheckStatus(response, HttpStatusCode.OK);
            var page = JsonConvert.DeserializeObject<Page>(await response.Content.ReadAsStringAsync());
            // A partial list cannot establish that a value or ID was absent before the POST.
            if (page?.Data == null || page.TotalPages is > 1 or < 0 ||
                (page.TotalRecords is int count && count != page.Data.Length) ||
                page.Data.Any(r => r is not { Id: > 0, Value: not null } || !MatchesName(r, name, type)))
            {
                throw new InvalidDataException("Incomplete or unexpected DNS Made Easy record list");
            }
            return page.Data;
        }

        private static bool MatchesName(Record record, string name, string type) =>
            string.Equals(record.Name, name, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(record.Type, type, StringComparison.OrdinalIgnoreCase);

        private static bool MatchesValue(Record record, string value) =>
            record.Value == value || record.Value == $"\"{value}\"";

        internal async Task<CreatedRecord?> CreateRecord(string domain, string recordName, RecordType type, string value)
        {
            var domainId = await LookupDomainId(domain);
            var recordType = type.ToString();
            var existing = await GetRecords(domainId, recordName, recordType);
            if (existing.Any(r => MatchesValue(r, value)))
            {
                return null;
            }

            var record = new { name = recordName, type = recordType, value, ttl = 600, gtdLocation = "DEFAULT" };
            using var body = new StringContent(JsonConvert.SerializeObject(record), Encoding.UTF8, "application/json");
            using var response = await _httpClient.PostAsync($"{Managed}/{domainId}/records/", body);
            CheckStatus(response, HttpStatusCode.Created);
            var saved = JsonConvert.DeserializeObject<Record>(await response.Content.ReadAsStringAsync());
            if (saved is not { Id: > 0 } || existing.Any(r => r.Id == saved.Id) ||
                !MatchesName(saved, recordName, recordType) || !MatchesValue(saved, value))
            {
                throw new InvalidDataException("DNS Made Easy did not confirm the new TXT record. Check the record manually.");
            }
            return new(domainId, saved.Id, recordName, recordType, value);
        }

        internal async Task DeleteRecord(CreatedRecord created)
        {
            var records = await GetRecords(created.DomainId, created.Name, created.Type);
            var current = records.SingleOrDefault(r => r.Id == created.Id);
            if (current == null)
            {
                return;
            }
            if (!MatchesValue(current, created.Value))
            {
                throw new InvalidOperationException("DNS Made Easy record changed since publication. Skipping cleanup.");
            }
            using var response = await _httpClient.DeleteAsync($"{Managed}/{created.DomainId}/records/{created.Id}");
            if (response.StatusCode == HttpStatusCode.NotFound &&
                !(await GetRecords(created.DomainId, created.Name, created.Type)).Any(r => r.Id == created.Id))
            {
                return;
            }
            CheckStatus(response, HttpStatusCode.OK);
        }

        public void Dispose() => _httpClient.Dispose();
    }
}

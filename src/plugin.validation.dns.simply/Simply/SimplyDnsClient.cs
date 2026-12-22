// Modified by the FastACME project from simple-acme.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Simply
{
    public class SimplyDnsClient
    {
        private readonly HttpClient _httpClient;
        private readonly string _baseUrl = "https://api.simply.com/2";

        public SimplyDnsClient(string apiKey, HttpClient httpClient)
        {
            _httpClient = httpClient;
            _httpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        }

        public async Task<List<Product>> GetAllProducts()
        {
            return await GetProductsAsync();
        }

        public async Task<int> CreateRecordAsync(string objectId, string domain, string value)
        {
            return await CreateRecordAsync(objectId, new DnsRecord
            {
                Type = "TXT",
                Name = domain.TrimEnd('.'),
                Data = value,
                Ttl = 3600,
            });
        }

        internal async Task DeleteRecordAsync(string objectId, string zone, int id, string domain, string value)
        {
            var records = await GetRecordsAsync(objectId);
            var record = records.SingleOrDefault(x => x.RecordId == id);
            zone = zone.TrimEnd('.');
            domain = domain.TrimEnd('.');
            var name = record?.Name?.TrimEnd('.');
            var owner = name is "" or "@" ? zone : $"{name}.{zone}";
            if (id <= 0 || record?.Type != "TXT" || record.Data != value || name == null ||
                !(owner.Equals(domain, StringComparison.OrdinalIgnoreCase) || name.Equals(domain, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException("The confirmed Simply TXT record is missing or changed.");
            }
            await DeleteRecordAsync(objectId, id);
        }

        private async Task<List<Product>> GetProductsAsync()
        {
            using var response = await _httpClient.GetAsync(_baseUrl + "/my/products/");
            response.EnsureSuccessStatusCode();
            await using var stream = await response.Content.ReadAsStreamAsync();
            var products = await JsonSerializer.DeserializeAsync<ProductList>(stream);
            if (products == null || products.Products == null)
            {
                throw new Exception("Unable to retrieve products");
            }
            return products.Products;
        }

        private async Task<int> CreateRecordAsync(string objectId, DnsRecord record)
        {
            using var content = new StringContent(JsonSerializer.Serialize(record), Encoding.UTF8, "application/json");
            using var response = await _httpClient.PostAsync(_baseUrl + $"/my/products/{WebUtility.UrlEncode(objectId)}/dns/records/", content);
            response.EnsureSuccessStatusCode();
            using var body = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
            var id = body.RootElement.GetProperty("record").GetProperty("id").GetInt32();
            return id > 0 ? id : throw new InvalidOperationException("Simply did not confirm a new record ID.");
        }

        private async Task DeleteRecordAsync(string objectId, int recordId)
        {
            using var response = await _httpClient.DeleteAsync(_baseUrl + $"/my/products/{WebUtility.UrlEncode(objectId)}/dns/records/{recordId}/");
            _ = response.EnsureSuccessStatusCode();
        }

        private async Task<List<DnsRecord>> GetRecordsAsync(string objectId)
        {
            using var response = await _httpClient.GetAsync(_baseUrl + $"/my/products/{WebUtility.UrlEncode(objectId)}/dns/records/");
            _ = response.EnsureSuccessStatusCode();
            await using var stream = await response.Content.ReadAsStreamAsync();
            var records = await JsonSerializer.DeserializeAsync<DnsRecordList>(stream);
            if (records == null || records.Records == null)
            {
                throw new InvalidOperationException();
            }
            return records.Records;
        }
    }
}

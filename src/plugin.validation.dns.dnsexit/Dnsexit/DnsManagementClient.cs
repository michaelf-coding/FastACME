// Modified by the FastACME project from simple-acme.
using System.Net.Http.Json;
using System.Net.Http.Headers;
using System.Text.Json;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dnsexit
{

    public class DnsManagementClient
    {
        private readonly string uri = "https://api.dnsexit.com/dns/";
        private readonly string apiKey;
        private readonly HttpClient httpClient;

        public DnsManagementClient(string apiKey, HttpClient httpClient)
        {
            this.apiKey = apiKey;
            this.httpClient = httpClient;
            httpClient.BaseAddress = new Uri(uri);
            httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        }

        public async Task CreateRecord(string domain, string identifier, RecordType type, string value)
        {
            var postData = new
            {
                apikey = apiKey,
                domain,
                add = new
                {
                    type = type.ToString(),
                    name = identifier,
                    content = value,
                    ttl = 0,
                    overwrite = false
                }
            };

            using var response = await httpClient.PostAsJsonAsync("", postData);
            response.EnsureSuccessStatusCode();
            var result = await response.Content.ReadFromJsonAsync<JsonElement>();
            if (result.GetProperty("code").GetInt32() != 0)
            {
                throw new InvalidOperationException("DNSExit did not confirm the TXT addition.");
            }
        }
    }
}

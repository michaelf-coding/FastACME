// Modified by the FastACME project from simple-acme.
using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns.NS1
{
    public class DnsManagementClient
    {
        private readonly HttpClient _httpClient;

        public DnsManagementClient(string apiKey, HttpClient client)
        {
            client.BaseAddress = new Uri("https://api.nsone.net/v1/");
            client.DefaultRequestHeaders.Add("X-NSONE-Key", apiKey);
            _httpClient = client;
        }

        private sealed record ZoneInfo(string Zone);
        private sealed record TxtAnswer(string[] Answer);
        private sealed record TxtRecord(string Id, string Zone, string Domain, string Type, TxtAnswer[] Answers);
        internal sealed record CreatedRecord(string Id, string Zone, string Name, string Value);

        public async Task<string[]> GetZones()
        {
            var zones = await _httpClient.GetFromJsonAsync<ZoneInfo[]>("zones")
                ?? throw new InvalidOperationException("NS1 did not return a zone list.");
            return zones.Select(z => z.Zone.TrimEnd('.')).ToArray();
        }

        private static string Path(string zone, string name) =>
            $"zones/{Uri.EscapeDataString(zone)}/{Uri.EscapeDataString(name)}/TXT";

        private async Task<TxtRecord?> Read(string zone, string name)
        {
            using var response = await _httpClient.GetAsync(Path(zone, name));
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return null;
            }
            response.EnsureSuccessStatusCode();
            return await response.Content.ReadFromJsonAsync<TxtRecord>()
                ?? throw new InvalidOperationException("NS1 did not return the requested record.");
        }

        internal async Task<CreatedRecord> CreateRecord(string zone, string domain, string value)
        {
            // NS1 PUT creates a new record. POST would replace the answers with
            // no precondition to protect intervening edits.
            if (await Read(zone, domain) != null)
            {
                throw new InvalidOperationException("NS1 already has a TXT record at this owner. Use a dedicated challenge name.");
            }

            var body = new { zone, domain, type = "TXT", ttl = 0, answers = new[] { new TxtAnswer([value]) } };
            using var response = await _httpClient.PutAsJsonAsync(Path(zone, domain), body);
            response.EnsureSuccessStatusCode();
            var created = await response.Content.ReadFromJsonAsync<TxtRecord>();
            if (created == null || string.IsNullOrWhiteSpace(created.Id) ||
                !string.Equals(created.Zone, zone, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(created.Domain, domain, StringComparison.OrdinalIgnoreCase) ||
                created.Type != "TXT" || created.Answers is not [{ Answer: [var answer] }] || answer != value)
            {
                throw new InvalidOperationException("NS1 did not confirm the new TXT answer.");
            }
            return new(created.Id, zone, domain, value);
        }

        internal async Task CheckCleanup(CreatedRecord created)
        {
            var current = await Read(created.Zone, created.Name);
            if (current == null)
            {
                return;
            }
            if (current.Id != created.Id || current.Type != "TXT" || current.Answers == null ||
                !string.Equals(current.Zone, created.Zone, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(current.Domain, created.Name, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"NS1 record identity changed. Review the TXT answers at {created.Name} (original record {created.Id}).");
            }
            if (!current.Answers.Any(a => a.Answer is [var value] && value == created.Value))
            {
                return;
            }
            // Even a singleton could acquire another answer before DELETE.
            throw new InvalidOperationException(
                $"NS1 deletes all answers at once. Manually remove only the challenge answer at {created.Name} (record {created.Id}).");
        }
    }
}

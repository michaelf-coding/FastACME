// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dreamhost
{
    public class DnsManagementClient
    {
        private readonly HttpClient _http;
        private readonly ILogService _log;
        private readonly ConcurrentDictionary<(string Owner, string Value), (string Zone, string Name)> _created = new();
        internal TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(15);
        internal TimeSpan TaskTimeout { get; init; } = TimeSpan.FromMinutes(15);

        public DnsManagementClient(string apiKey, ILogService logService, HttpClient httpClient)
        {
            _log = logService;
            _http = httpClient;
            _http.BaseAddress = new Uri("https://api.dreamhost.com/v1/");
            _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
        }

        private sealed record DnsRecord(string Name, string Type, string Value, string? Domain);
        private sealed record Page(int? Offset, int? Total);
        private sealed record Listing(DnsRecord[]? Data, Page? Meta);
        private sealed record Operation(string? TaskId, string? Status);

        private async Task<DnsRecord[]?> ListRecords(string zone, string name)
        {
            var url = $"dns/{Uri.EscapeDataString(zone)}?type=TXT&name={Uri.EscapeDataString(name)}";
            using var response = await _http.GetAsync(url);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return null;
            }
            response.EnsureSuccessStatusCode();
            var list = await response.Content.ReadFromJsonAsync<Listing>();
            var records = list?.Data;
            if (response.StatusCode != HttpStatusCode.OK || records == null ||
                (list?.Meta is { } meta && (meta.Offset != 0 || records.Length != meta.Total)) ||
                records.Any(r => r == null || string.IsNullOrWhiteSpace(r.Name) || r.Type != "TXT" || r.Value == null ||
                    (r.Domain != null && !r.Domain.TrimEnd('.').Equals(zone, StringComparison.OrdinalIgnoreCase))))
            {
                throw new InvalidDataException("DreamHost did not return a complete record list.");
            }
            return records;
        }

        private static bool Matches(DnsRecord item, string name, string value) =>
            item.Type == "TXT" && item.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
            (item.Value == value || item.Value == $"\"{value}\"");

        public async Task CreateRecord(string record, RecordType type, string value)
        {
            if (type != RecordType.TXT)
            {
                throw new NotSupportedException("DreamHost validation supports TXT records only.");
            }
            var owner = record.TrimEnd('.').ToLowerInvariant();
            // DreamHost requires a zone in the URL and a zone-relative owner in the body.
            for (var dot = owner.IndexOf('.'); dot > 0; dot = owner.IndexOf('.', dot + 1))
            {
                var name = owner[..dot];
                var zone = owner[(dot + 1)..];
                if (!zone.Contains('.'))
                {
                    break;
                }
                var records = await ListRecords(zone, name);
                if (records == null)
                {
                    continue;
                }
                if (records.Any(item => Matches(item, name, value)))
                {
                    // An existing value is usable, but this client does not own it.
                    return;
                }
                await Change(HttpMethod.Post, zone, new
                {
                    records = new[] { new { name, type = "TXT", fields = new { content = value } } }
                });
                _created[(owner, value)] = (zone, name);
                return;
            }
            throw new InvalidOperationException("DreamHost did not identify a DNS zone for the challenge.");
        }

        public async Task DeleteRecord(string record, RecordType type, string value)
        {
            var owner = record.TrimEnd('.').ToLowerInvariant();
            if (type != RecordType.TXT || !_created.TryRemove((owner, value), out var created))
            {
                return;
            }
            var records = await ListRecords(created.Zone, created.Name) ??
                throw new InvalidOperationException("The confirmed DreamHost zone is unavailable.");
            var current = records.SingleOrDefault(item => Matches(item, created.Name, value));
            if (current != null)
            {
                // Send the exact record criteria returned by DreamHost, including TXT quoting.
                await Change(HttpMethod.Delete, created.Zone, new { record = new { current.Name, current.Type, current.Value } });
            }
        }

        private async Task Change(HttpMethod method, string zone, object change)
        {
            using var request = new HttpRequestMessage(method, $"dns/{Uri.EscapeDataString(zone)}")
            {
                Content = JsonContent.Create(change)
            };
            request.Headers.Add("Idempotency-Key", Guid.NewGuid().ToString());
            using var response = await _http.SendAsync(request);
            response.EnsureSuccessStatusCode();
            var accepted = await response.Content.ReadFromJsonAsync<Operation>();
            var id = accepted?.TaskId;
            if (response.StatusCode != HttpStatusCode.Accepted || string.IsNullOrEmpty(id) || !id.All(char.IsAsciiDigit) ||
                accepted?.Status is not (null or "scheduled" or "running"))
            {
                throw new InvalidDataException("DreamHost did not confirm a DNS task.");
            }

            _log.Information("Waiting for DreamHost to complete the DNS change.");
            using var deadline = new CancellationTokenSource(TaskTimeout);
            try
            {
                while (true)
                {
                    var task = await _http.GetFromJsonAsync<Operation>($"tasks/{id}", deadline.Token);
                    deadline.Token.ThrowIfCancellationRequested();
                    if (task?.TaskId != null && task.TaskId != id)
                    {
                        throw new InvalidDataException("DreamHost returned a different DNS task.");
                    }
                    switch (task?.Status)
                    {
                        case "success":
                            return;
                        case "scheduled":
                        case "running":
                            await Task.Delay(PollInterval, deadline.Token);
                            break;
                        default:
                            throw new InvalidOperationException("DreamHost failed to confirm DNS task completion.");
                    }
                }
            }
            catch (OperationCanceledException ex) when (deadline.IsCancellationRequested)
            {
                throw new TimeoutException("DreamHost did not confirm the DNS change before the deadline.", ex);
            }
        }
    }
}

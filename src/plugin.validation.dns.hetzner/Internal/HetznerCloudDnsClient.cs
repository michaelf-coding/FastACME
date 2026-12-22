// Modified by the FastACME project from simple-acme.
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading;
using System.Threading.Tasks;

using PKISharp.WACS.Services;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal.Models;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal.Models.Dto;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal;

internal sealed class HetznerCloudDnsClient : IDisposable
{
    private static readonly Uri BASE_ADDRESS = new Uri("https://api.hetzner.cloud/v1/");

    private readonly ILogService log;

    private readonly HttpClient httpClient;

    public HetznerCloudDnsClient(string apiToken, ILogService logService, HttpClient httpClient)
    {
        this.log = logService;

        this.httpClient = httpClient;
        this.httpClient.BaseAddress = BASE_ADDRESS;
        this.httpClient.DefaultRequestHeaders.Add("Authorization", $"Bearer {apiToken}");
    }

    public void Dispose()
    {
        this.httpClient.Dispose();
    }

    public async Task<IReadOnlyCollection<HetznerZone>> GetAllActiveZonesAsync()
    {
        var zones = new List<HetznerZone>();
        var ids = new HashSet<long>();
        for (var page = 1; ; page++)
        {
            var response = await httpClient.GetFromJsonAsync<ZonesResponse>(page == 1 ? "zones" : $"zones?page={page}");
            var pagination = response?.Meta?.Pagination;
            if (response?.Zones is not { Length: > 0 } entries || pagination?.Page != page ||
                pagination.LastPage < page || pagination.NextPage is int next && next != page + 1)
            {
                throw new InvalidOperationException("Hetzner returned an incomplete zone list.");
            }
            foreach (var zone in entries)
            {
                if (zone.Id <= 0 || !ids.Add(zone.Id))
                {
                    throw new InvalidOperationException("Hetzner returned an invalid or repeated zone ID.");
                }
                zones.Add(new HetznerZone(zone.Id, zone.Name));
            }
            if (pagination.NextPage == null)
            {
                if (pagination.LastPage > page || pagination.TotalEntries is int total && total != zones.Count)
                {
                    throw new InvalidOperationException("Hetzner returned a partial zone list.");
                }
                return zones;
            }
            if (pagination.LastPage == page || pagination.TotalEntries <= zones.Count)
            {
                throw new InvalidOperationException("Hetzner returned inconsistent zone pagination.");
            }
        }
    }

    public async Task<HetznerZone?> GetZoneAsync(string zoneId)
    {
        var zoneResponse = await this.httpClient.GetFromJsonAsync<ZoneResponse>($"zones/{Uri.EscapeDataString(zoneId)}").ConfigureAwait(false);
        if (zoneResponse is null)
        {
            this.log.Warning($"Zone with zone id {zoneId} not found in Hetzner DNS");
            return null;
        }

        return new HetznerZone(zoneResponse.Zone.Id, zoneResponse.Zone.Name);
    }

    private sealed record RRSetResponse(RRSet RRSet);
    private sealed record ActionResponse(ZoneAction Action);
    private sealed record ZoneAction(long Id, string Status);

    private async Task<RRSet.RecordValue?> FindValue(HetznerRecord record)
    {
        using var response = await httpClient.GetAsync(record.Path);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
        response.EnsureSuccessStatusCode();
        var set = (await response.Content.ReadFromJsonAsync<RRSetResponse>())?.RRSet;
        if (set?.Type != "TXT" || !string.Equals(set.Name, record.Name, StringComparison.OrdinalIgnoreCase) ||
            set.Records == null || set.Records.Any(r => string.IsNullOrEmpty(r.Value)))
        {
            throw new InvalidOperationException("Hetzner did not return the requested TXT record set.");
        }
        return set.Records.SingleOrDefault(r => r.Value == record.Value);
    }

    public async Task<bool> CreateRecordAsync(HetznerRecord record)
    {
        if (await FindValue(record) != null)
        {
            // An existing value is not ours to delete.
            return false;
        }
        await ChangeRecords(record, "add_records", new { value = record.Value, comment = record.Comment });
        return true;
    }

    public async Task DeleteRecordAsync(HetznerRecord record)
    {
        var current = await FindValue(record);
        if (current == null)
        {
            return;
        }
        if (current.Comment != record.Comment)
        {
            throw new InvalidOperationException("Hetzner TXT ownership changed. Review the challenge value manually.");
        }
        await ChangeRecords(record, "remove_records", new { value = record.Value });
    }

    // These operations change individual values, preserving peer values and TTL.
    private async Task ChangeRecords(HetznerRecord record, string operation, object change)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        using var response = await httpClient.PostAsJsonAsync($"{record.Path}/actions/{operation}",
            new { records = new[] { change } }, timeout.Token);
        response.EnsureSuccessStatusCode();
        var action = (await response.Content.ReadFromJsonAsync<ActionResponse>(timeout.Token))?.Action;
        if (action == null || action.Id <= 0)
        {
            throw new InvalidOperationException("Hetzner did not return an action ID.");
        }
        var id = action.Id;
        while (action?.Id == id && action.Status == "running")
        {
            await Task.Delay(TimeSpan.FromSeconds(1), timeout.Token);
            action = (await httpClient.GetFromJsonAsync<ActionResponse>($"zones/actions/{id}", timeout.Token))?.Action;
        }
        if (action?.Id != id || action.Status != "success")
        {
            throw new InvalidOperationException($"Hetzner did not confirm {operation}. Check zone action {id}.");
        }
    }
}

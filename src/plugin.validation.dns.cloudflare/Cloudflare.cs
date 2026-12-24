// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        CloudflareOptions, CloudflareOptionsFactory,
        DnsValidationCapability, CloudflareJson, CloudflareArguments>
        ("73af2c2e-4cf1-4198-a4c8-1129003cfb75", 
        "Cloudflare", "Create verification records in Cloudflare DNS",
        External = true)]
    internal class Cloudflare(
        CloudflareOptions options,
        IProxyService proxyService,
        LookupClientProvider dnsClient,
        SecretServiceManager ssm,
        ILogService log,
        ISettings settings) : DnsValidation<Cloudflare, CloudflareClient>(dnsClient, log, settings, proxyService)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, (string ZoneId, string Id)> _created = new();
        protected override bool RetryAtParent => false;

        protected override async Task<CloudflareClient> CreateClient(HttpClient client) =>
            new(client, await ssm.EvaluateSecret(options.ApiToken) ?? "");

        private static string Normalize(string name) => name.TrimEnd('.').ConvertPunycode();

        private async Task<string?> GetHostedZone(CloudflareClient client, string recordName)
        {
            var zones = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            int? total = null;
            for (var page = 1; ; page++)
            {
                var (found, info) = await client.GetZones(page);
                if (info == null || info.Page != page || info.Count <= 0 || found?.Count != info.Count ||
                    (total ??= info.Total) != info.Total)
                {
                    throw new InvalidDataException("Cloudflare returned an incomplete zone list.");
                }
                foreach (var zone in found)
                {
                    if (string.IsNullOrWhiteSpace(zone.Id) || string.IsNullOrWhiteSpace(zone.Name) ||
                        !zones.TryAdd(Normalize(zone.Name), zone.Id))
                    {
                        throw new InvalidDataException("Cloudflare returned an invalid or ambiguous zone.");
                    }
                }
                if (zones.Count > total)
                {
                    throw new InvalidDataException("Inconsistent Cloudflare zone pagination.");
                }
                if (zones.Count == total)
                {
                    return FindBestMatch(zones, Normalize(recordName));
                }
            }
        }

        private static bool Matches(CloudflareClient.DnsRecord? entry, DnsValidationRecord record) =>
            entry?.Type == "TXT" && !string.IsNullOrWhiteSpace(entry.Name) &&
            Normalize(entry.Name).Equals(Normalize(record.Authority.Domain), StringComparison.OrdinalIgnoreCase) &&
            (entry.Content == record.Value || entry.Content == $"\"{record.Value}\"");

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                var zoneId = await GetHostedZone(client, record.Authority.Domain);
                if (zoneId == null)
                {
                    _log.Error("No Cloudflare zone matched {name}. Check Zone:Read and DNS:Edit access.", record.Authority.Domain);
                    return false;
                }
                var created = await client.CreateTxtRecord(zoneId, record.Authority.Domain.TrimEnd('.'), record.Value);
                if (string.IsNullOrWhiteSpace(created?.Id) || !Matches(created, record))
                {
                    throw new InvalidDataException("Cloudflare did not confirm the new TXT record.");
                }
                _created[record] = (zoneId, created.Id);
                return true;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Unable to create TXT record at Cloudflare.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var created))
            {
                var client = await GetClient();
                var current = await client.GetRecord(created.ZoneId, created.Id);
                if (current?.Id != created.Id || !Matches(current, record))
                {
                    throw new InvalidOperationException("The confirmed Cloudflare TXT record is missing or changed.");
                }
                if (await client.DeleteRecord(created.ZoneId, created.Id) != created.Id)
                {
                    throw new InvalidDataException("Cloudflare did not confirm TXT record cleanup.");
                }
            }
        }
    }
}

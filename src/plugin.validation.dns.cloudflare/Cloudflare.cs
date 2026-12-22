// Modified by the FastACME project from simple-acme.
using FluentCloudflare.Abstractions.Builders;
using FluentCloudflare.Api;
using FluentCloudflare.Api.Entities;
using FluentCloudflare.Extensions;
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
    public class Cloudflare(
        CloudflareOptions options,
        IProxyService proxyService,
        LookupClientProvider dnsClient,
        SecretServiceManager ssm,
        ILogService log,
        ISettings settings) : DnsValidation<Cloudflare, IAuthorizedSyntax>(dnsClient, log, settings, proxyService)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, (Zone Zone, string Id)> _created = new();
        protected override bool RetryAtParent => false;

        protected override async Task<IAuthorizedSyntax> CreateClient(HttpClient client) =>
            FluentCloudflare.Cloudflare.WithToken(await ssm.EvaluateSecret(options.ApiToken));

        private static string Normalize(string name) => name.TrimEnd('.').ConvertPunycode();

        private async Task<Zone?> GetHostedZone(IAuthorizedSyntax context, HttpClient http, string recordName)
        {
            var zones = new Dictionary<string, Zone>(StringComparer.OrdinalIgnoreCase);
            int? total = null;
            for (var page = 1; ; page++)
            {
                var response = await context.Zones.List().PerPage(50).Page(page).ParseAsync(http);
                var info = response.ResultInfo;
                if (!response.Success || (int)response.StatusCode is < 200 or >= 300 ||
                    info == null || info.Page != page || info.Count <= 0 || response.Result?.Count != info.Count ||
                    (total ??= info.TotalCount) != info.TotalCount)
                {
                    throw new InvalidDataException("Cloudflare returned an incomplete zone list.");
                }
                foreach (var zone in response.Result)
                {
                    if (string.IsNullOrWhiteSpace(zone.Id) || string.IsNullOrWhiteSpace(zone.Name) ||
                        !zones.TryAdd(Normalize(zone.Name), zone))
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

        private static bool Matches(DnsRecord? entry, DnsValidationRecord record) =>
            entry?.Type == DnsRecordType.TXT && !string.IsNullOrWhiteSpace(entry.Name) &&
            Normalize(entry.Name).Equals(Normalize(record.Authority.Domain), StringComparison.OrdinalIgnoreCase) &&
            (entry.Content == record.Value || entry.Content == $"\"{record.Value}\"");

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var ctx = await GetClient();
                var http = await GetHttpClient();
                var zone = await GetHostedZone(ctx, http, record.Authority.Domain);
                if (zone == null)
                {
                    _log.Error("No Cloudflare zone matched {name}. Check Zone:Read and DNS:Edit access.", record.Authority.Domain);
                    return false;
                }
                var created = await ctx.Zone(zone).Dns.Create(DnsRecordType.TXT, record.Authority.Domain.TrimEnd('.'), record.Value)
                    .Ttl(60)
                    .CallAsync(http);
                if (string.IsNullOrWhiteSpace(created?.Id) || !Matches(created, record))
                {
                    throw new InvalidDataException("Cloudflare did not confirm the new TXT record.");
                }
                _created[record] = (zone, created.Id);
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
                var ctx = await GetClient();
                var http = await GetHttpClient();
                var dns = ctx.Zone(created.Zone).Dns;
                var current = await dns.Get(created.Id).CallAsync(http);
                if (current?.Id != created.Id || !Matches(current, record))
                {
                    throw new InvalidOperationException("The confirmed Cloudflare TXT record is missing or changed.");
                }
                var deleted = await dns.Delete(created.Id).CallAsync(http);
                if (deleted?.Id != created.Id)
                {
                    throw new InvalidDataException("Cloudflare did not confirm TXT record cleanup.");
                }
            }
        }
    }
}

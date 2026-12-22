// Modified by the FastACME project from simple-acme.
using HuaweiCloud.SDK.Core;
using HuaweiCloud.SDK.Core.Auth;
using HuaweiCloud.SDK.Dns.V2;
using HuaweiCloud.SDK.Dns.V2.Model;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

//Api Key: https://console.huaweicloud.com/iam/#/mine/accessKey
//Api Doc: https://console.huaweicloud.com/apiexplorer/#/openapi/DNS/debug
//DNS Region: https://console.huaweicloud.com/apiexplorer/#/endpoint/DNS
namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<HuaWeiCloudOptions, HuaWeiCloudOptionsFactory, DnsValidationCapability, HuaWeiCloudJson, HuaWeiCloudArguments>
        ("ec5a5198-7224-447e-aac5-99c2ccda78a1",
        "HuaWeiCloud", "Create verification records in HuaWeiCloud DNS",
        External = true, Provider = "HuaWeiCloud", Page = "huaweicloud")]
    public class HuaWeiCloud(HuaWeiCloudOptions options, SecretServiceManager ssm,
        IProxyService proxyService, LookupClientProvider dnsClient, ILogService log,
        ISettings settings) : DnsValidation<HuaWeiCloud, DnsAsyncClient>(dnsClient, log, settings, proxyService)
    {

        protected override async Task<DnsAsyncClient> CreateClient(HttpClient httpClient)
        {
            var dnsRegion = await ssm.EvaluateSecret(options.DnsRegion);
            var keyID = await ssm.EvaluateSecret(options.KeyID);
            var keySecret = await ssm.EvaluateSecret(options.KeySecret);
            var auth = new BasicCredentials(keyID, keySecret);
            var config = HttpConfig.GetDefaultConfig();
            config.IgnoreSslVerification = false;
            return DnsAsyncClient.NewBuilder()
                    .WithCredential(auth)
                    .WithRegion(DnsRegion.ValueOf(dnsRegion))
                    .WithHttpConfig(config)
                    .Build();
        }

        private sealed record CreatedSet(string ZoneId, string Name, string Id);
        private readonly ConcurrentDictionary<DnsValidationRecord, CreatedSet> _created = new();
        protected override bool RetryAtParent => false;
        internal TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var name = record.Authority.Domain.TrimEnd('.') + ".";
                var zoneId = await GetZoneId(name);
                var sets = await ListSets(new()
                {
                    ZoneId = zoneId,
                    Type = "TXT",
                    Name = name,
                    SearchMode = "equal"
                });
                if (sets.Recordsets is not { Count: 0 } || sets.Metadata?.TotalCount != 0)
                {
                    // UpdateRecordSets and BatchUpdateRecordSetWithLine replace all
                    // values without comparing the previous version.
                    throw new InvalidOperationException("Huawei Cloud requires an empty TXT owner. Check the delegated record.");
                }

                var value = $"\"{record.Value}\"";
                var added = await Add(new()
                {
                    ZoneId = zoneId,
                    Body = new() { Name = name, Type = "TXT", Records = [value] }
                });
                if (string.IsNullOrWhiteSpace(added.Id) || added.ZoneId != zoneId || added.Type != "TXT" ||
                    !string.Equals(added.Name, name, StringComparison.OrdinalIgnoreCase) ||
                    added.Records is not [var answer] || answer != value)
                {
                    throw new InvalidOperationException("Huawei Cloud did not confirm the new TXT record set.");
                }

                var created = new CreatedSet(zoneId, name, added.Id);
                var status = added.Status;
                for (var attempt = 0; status == "PENDING_CREATE" && attempt < 20; attempt++)
                {
                    await Task.Delay(PollInterval);
                    var current = await ReadCreatedSet(created);
                    if (!current.Records.Contains(value))
                    {
                        throw new InvalidOperationException("The Huawei Cloud challenge value was removed.");
                    }
                    status = current.Status;
                }
                if (status != "ACTIVE")
                {
                    throw new InvalidOperationException($"Check Huawei Cloud TXT record set {created.Id}. Creation did not become active.");
                }
                _created[record] = created;
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Huawei Cloud did not confirm the TXT addition. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (!_created.TryRemove(record, out var created))
            {
                return;
            }

            var current = await ReadCreatedSet(created);
            if (current.Records.Contains($"\"{record.Value}\""))
            {
                // A confirmed ID identifies the set, not this one value. The set
                // could acquire a peer even after the last read.
                throw new InvalidOperationException(
                    $"Huawei Cloud deletes the entire record set. Manually remove only the challenge value at {created.Name} (set {created.Id}).");
            }
        }

        private async Task<ShowRecordSetWithLineResponse> ReadCreatedSet(CreatedSet created)
        {
            var current = await Read(new() { ZoneId = created.ZoneId, RecordsetId = created.Id });
            if (current.Id != created.Id || current.ZoneId != created.ZoneId || current.Type != "TXT" ||
                !string.Equals(current.Name, created.Name, StringComparison.OrdinalIgnoreCase) || current.Records == null)
            {
                throw new InvalidOperationException("Huawei Cloud could not verify the created record set. Review it manually.");
            }
            return current;
        }

        private async Task<string> GetZoneId(string name)
        {
            var zones = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            while (true)
            {
                var page = await ListZones(new() { Offset = zones.Count, Limit = 100 });
                if (page.Metadata?.TotalCount == null || page.Zones is not { Count: > 0 })
                {
                    throw new InvalidOperationException("Huawei Cloud returned an incomplete zone list.");
                }
                foreach (var zone in page.Zones)
                {
                    zones.Add(zone.Name.TrimEnd('.'), zone.Id);
                }
                if (zones.Count == page.Metadata.TotalCount)
                {
                    return FindBestMatch(zones, name)
                        ?? throw new InvalidOperationException("No matching Huawei Cloud public zone found.");
                }
                if (zones.Count > page.Metadata.TotalCount)
                {
                    throw new InvalidOperationException("Huawei Cloud returned an inconsistent zone count.");
                }
            }
        }

        internal virtual async Task<ListPublicZonesResponse> ListZones(ListPublicZonesRequest request) =>
            await (await GetClient()).ListPublicZonesAsync(request);

        internal virtual async Task<ListRecordSetsWithLineResponse> ListSets(ListRecordSetsWithLineRequest request) =>
            await (await GetClient()).ListRecordSetsWithLineAsync(request);

        internal virtual async Task<CreateRecordSetWithLineResponse> Add(CreateRecordSetWithLineRequest request) =>
            await (await GetClient()).CreateRecordSetWithLineAsync(request);

        internal virtual async Task<ShowRecordSetWithLineResponse> Read(ShowRecordSetWithLineRequest request) =>
            await (await GetClient()).ShowRecordSetWithLineAsync(request);
    }
}

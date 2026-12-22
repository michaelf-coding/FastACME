// Modified by the FastACME project from simple-acme.
using AlibabaCloud.OpenApiClient.Models;
using AlibabaCloud.SDK.Alidns20150109;
using AlibabaCloud.SDK.Alidns20150109.Models;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;

//Api Key: http://ram.console.aliyun.com/manage/ak
//Api Doc: https://api.aliyun.com/api/Alidns/2015-01-09/AddDomainRecord
//Api Server: https://api.aliyun.com/product/Alidns
namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<ALiYunOptions, ALiYunOptionsFactory, DnsValidationCapability, ALiYunJson, ALiYunArguments>
        ("1d4db2ea-ce7c-46ce-b86f-40b356fcf999",
        "Aliyun", "Create verification records in ALiYun DNS",
        External = true, Provider = "Alibaba", Page = "alibaba")]
    public class ALiYun(SecretServiceManager ssm,
        LookupClientProvider dnsClient, ILogService log, ISettings settings, IProxyService proxy,
        ALiYunOptions options) : DnsValidation<ALiYun, Client>(dnsClient, log, settings, proxy)
    {
        protected override async Task<Client> CreateClient(HttpClient client)
        {
            return new Client(new Config()
            {
                AccessKeyId = await ssm.EvaluateSecret(options.ApiID),
                AccessKeySecret = await ssm.EvaluateSecret(options.ApiSecret),
                Endpoint = await ssm.EvaluateSecret(options.ApiServer),
            });
        }

        private sealed record CreatedRecord(string Zone, string Name, string Id);
        private readonly ConcurrentDictionary<DnsValidationRecord, CreatedRecord> _created = new();
        protected override bool RetryAtParent => false;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var zone = await GetDomain(record.Authority.Domain);
                var name = RelativeRecordName(zone, record.Authority.Domain);
                var added = await Add(new()
                {
                    DomainName = zone,
                    RR = name,
                    Type = "TXT",
                    Value = record.Value
                });
                if (string.IsNullOrWhiteSpace(added?.RecordId) || added.RecordId == "0")
                {
                    throw new InvalidOperationException("Aliyun returned no record ID.");
                }
                _created[record] = new(zone, name, added.RecordId);
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Aliyun did not confirm the TXT addition. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (!_created.TryRemove(record, out var created))
            {
                return;
            }

            var current = await Read(new() { RecordId = created.Id });
            if (current?.RecordId != created.Id || current.Type != "TXT" || current.Value != record.Value ||
                !string.Equals(current.DomainName?.TrimEnd('.'), created.Zone, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(current.RR, created.Name, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Aliyun record details changed. Review the TXT record manually.");
            }

            var deleted = await Delete(new() { RecordId = created.Id });
            if (deleted?.RecordId != created.Id)
            {
                throw new InvalidOperationException("Aliyun did not confirm deletion of the created TXT record.");
            }
        }

        private async Task<string> GetDomain(string name)
        {
            var zones = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var page = 1; ; page++)
            {
                var result = await ListZones(new() { PageNumber = page, PageSize = 100 });
                if (result.PageNumber != page || result.TotalCount == null ||
                    result.Domains?.Domain is not { Count: > 0 } domains)
                {
                    throw new InvalidOperationException("Aliyun returned an incomplete zone list.");
                }
                foreach (var domain in domains)
                {
                    var zone = domain.DomainName.TrimEnd('.');
                    zones.Add(zone, zone);
                }
                if (zones.Count == result.TotalCount)
                {
                    return FindBestMatch(zones, name)
                        ?? throw new InvalidOperationException("No matching zone found in the Aliyun account.");
                }
                if (zones.Count > result.TotalCount)
                {
                    throw new InvalidOperationException("Aliyun returned an inconsistent zone count.");
                }
            }
        }

        internal virtual async Task<DescribeDomainsResponseBody> ListZones(DescribeDomainsRequest request) =>
            (await (await GetClient()).DescribeDomainsAsync(request)).Body;

        internal virtual async Task<AddDomainRecordResponseBody> Add(AddDomainRecordRequest request) =>
            (await (await GetClient()).AddDomainRecordAsync(request)).Body;

        internal virtual async Task<DescribeDomainRecordInfoResponseBody> Read(DescribeDomainRecordInfoRequest request) =>
            (await (await GetClient()).DescribeDomainRecordInfoAsync(request)).Body;

        internal virtual async Task<DeleteDomainRecordResponseBody> Delete(DeleteDomainRecordRequest request) =>
            (await (await GetClient()).DeleteDomainRecordAsync(request)).Body;
    }
}

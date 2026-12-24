// Modified by the FastACME project from simple-acme.
using Newtonsoft.Json.Linq;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
using TencentCloud.Common;
using TencentCloud.Common.Profile;

//Api Key: http://console.cloud.tencent.com/cam/capi
//Api Doc: https://cloud.tencent.com/document/api/1427/56180
namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<TencentOptions, TencentOptionsFactory, DnsValidationCapability, TencentJson, TencentArguments>
        ("6ea628c3-0f74-68bb-cf17-4fdd3d53f3af",
        "Tencent", "Create verification records in Tencent DNS",
        Name = "Tencent Cloud", External = true)]
    public class Tencent(SecretServiceManager ssm,
        LookupClientProvider dnsClient, ILogService log, ISettings settings, IProxyService proxy,
        TencentOptions options) : DnsValidation<Tencent, CommonClient>(dnsClient, log, settings, proxy)
    {
        private sealed record CreatedRecord(string Domain, string Name, long Id);
        private readonly ConcurrentDictionary<DnsValidationRecord, CreatedRecord> _created = new();
        protected override bool RetryAtParent => false;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var domain = await GetDomain(record.Authority.Domain);
                var name = RelativeRecordName(domain, record.Authority.Domain);
                var added = await Request("CreateRecord", new
                {
                    Domain = domain,
                    SubDomain = name,
                    RecordType = "TXT",
                    RecordLine = "默认",
                    Value = record.Value
                });
                if (added["RecordId"]?.Type != JTokenType.Integer || (long)added["RecordId"]! <= 0)
                {
                    throw new InvalidOperationException("Tencent returned no valid record ID.");
                }
                _created[record] = new(domain, name, (long)added["RecordId"]!);
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Tencent did not confirm the TXT addition. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (!_created.TryRemove(record, out var created))
            {
                return;
            }
            var parameters = new { created.Domain, RecordId = created.Id };
            var response = await Request("DescribeRecord", parameters);
            var current = response["RecordInfo"];
            if (current?["Id"]?.Type != JTokenType.Integer || (long)current["Id"]! != created.Id ||
                (string?)current["RecordType"] != "TXT" || (string?)current["Value"] != record.Value ||
                !string.Equals((string?)current["SubDomain"], created.Name, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Tencent record details changed. Review the TXT record manually.");
            }
            await Request("DeleteRecord", parameters);
        }

        private async Task<string> GetDomain(string name)
        {
            var zones = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            while (true)
            {
                var page = await Request("DescribeDomainList", new { Offset = zones.Count, Limit = 100 });
                if (page["DomainList"] is not JArray { Count: > 0 } domains ||
                    page["DomainCountInfo"]?["DomainTotal"] is not { Type: JTokenType.Integer } total)
                {
                    throw new InvalidOperationException("Tencent returned an incomplete zone list.");
                }
                foreach (var domain in domains)
                {
                    var zone = (string?)domain["Name"] ?? throw new InvalidOperationException("Tencent returned an unnamed zone.");
                    zone = zone.TrimEnd('.');
                    zones.Add(zone, zone);
                }
                if (zones.Count == (long)total)
                {
                    return FindBestMatch(zones, name)
                        ?? throw new InvalidOperationException("No matching zone found in the Tencent account.");
                }
                if (zones.Count > (long)total)
                {
                    throw new InvalidOperationException("Tencent returned an inconsistent zone count.");
                }
            }
        }

        private async Task<JObject> Request(string action, object parameters)
        {
            var json = await Call(action, parameters);
            if (JObject.Parse(json)["Response"] is not JObject response || response["Error"] != null ||
                string.IsNullOrWhiteSpace((string?)response["RequestId"]))
            {
                throw new InvalidOperationException($"Tencent did not confirm {action}.");
            }
            return response;
        }

        internal virtual async Task<string> Call(string action, object parameters) =>
            await (await GetClient()).CallAsync(new CommonRequest(parameters), action);

        private const string DnsPodServer = "dnspod.tencentcloudapi.com";

        protected override async Task<CommonClient> CreateClient(HttpClient http)
        {
            var mod = "dnspod";
            var ver = "2021-03-23";
            var region = "";
            var hpf = new HttpProfile
            {
                ReqMethod = "POST",
                Endpoint = DnsPodServer,
            };
            var cpf = new ClientProfile(ClientProfile.SIGN_TC3SHA256, hpf);
            var cred = new Credential()
            {
                SecretId = await ssm.EvaluateSecret(options.ApiID),
                SecretKey = await ssm.EvaluateSecret(options.ApiKey)
            };
            return new CommonClient(mod, ver, cred, region, cpf) { HttpClient = http };
        }
    }
}

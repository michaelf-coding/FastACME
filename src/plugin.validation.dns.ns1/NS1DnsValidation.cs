// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns.NS1;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        NS1Options, NS1OptionsFactory,
        DnsValidationCapability, NS1Json, NS1Arguments>
        ("C66CC8BE-3046-46C2-A0BA-EC4EC3E7FE96", 
        "NS1", "Create verification records in NS1 DNS", 
        Name = "NS1/NSONE", External = true, Provider = "IBM")]
    internal class NS1DnsValidation(
        LookupClientProvider dnsClient,
        ILogService logService,
        ISettings settings,
        IProxyService proxy,
        NS1Options options,
        SecretServiceManager ssm) : DnsValidation<NS1DnsValidation, DnsManagementClient>(dnsClient, logService, settings, proxy)
    {
        protected override async Task<DnsManagementClient> CreateClient(HttpClient httpClient) => new(
            await ssm.EvaluateSecret(options.ApiKey) ?? "",
            httpClient);

        private readonly ConcurrentDictionary<DnsValidationRecord, DnsManagementClient.CreatedRecord> _created = new();
        protected override bool RetryAtParent => false;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                var name = record.Authority.Domain.TrimEnd('.');
                var zones = await client.GetZones();
                var zone = FindBestMatch(zones.ToDictionary(x => x), name)
                    ?? throw new InvalidOperationException("No matching zone found in the NS1 account.");
                _created[record] = await client.CreateRecord(zone, name, record.Value);
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "NS1 did not confirm the TXT addition. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var created))
            {
                await (await GetClient()).CheckCleanup(created);
            }
        }
    }
}

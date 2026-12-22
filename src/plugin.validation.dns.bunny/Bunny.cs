// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    [IPlugin.Plugin1<
        BunnyOptions, BunnyOptionsFactory,
        DnsValidationCapability, BunnyJson, BunnyArguments>
        ("86feb060-ac79-49d0-85c3-ef55687c2660",
        "Bunny", "Create verification records in Bunny.net DNS",
        External = true)]
    internal class BunnyValidation(
        BunnyOptions options,
        LookupClientProvider dnsClient,
        ILogService log,
        ISettings settings,
        IProxyService proxy,
        SecretServiceManager ssm) : DnsValidation<BunnyValidation, BunnyClient>(dnsClient, log, settings, proxy)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, (long ZoneId, long RecordId, string Host)> _created = new();
        protected override bool RetryAtParent => false;

        protected override async Task<BunnyClient> CreateClient(HttpClient httpClient)
        {
            var APIKey = await ssm.EvaluateSecret(options.APIKey) ?? "";
            return new BunnyClient(httpClient, APIKey);
        }

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                var zone = FindBestMatch(await client.GetZones(), record.Authority.Domain);
                if (zone == null)
                {
                    return false;
                }
                var host = RelativeRecordName(zone.Domain, record.Authority.Domain);
                var id = await client.CreateTxtRecord(zone.Id, host, record.Value);
                _created[record] = (zone.Id, id, host);
                return true;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Unable to create TXT record at Bunny.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var created))
            {
                var client = await GetClient();
                await client.DeleteTxtRecord(created.ZoneId, created.RecordId, created.Host, record.Value);
            }
        }
    }
}

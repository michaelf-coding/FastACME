// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Linode;
using PKISharp.WACS.Services;
using System.Collections.Concurrent;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    [IPlugin.Plugin1<
        LinodeOptions, LinodeOptionsFactory,
        DnsValidationCapability, LinodeJson, LinodeArguments>
        ("12fdc54c-be30-4458-8066-2c1c565fe2d9",
        "Linode", "Create verification records in Linode DNS",
        External = true, Provider = "Akamai")]
    internal class LinodeDnsValidation(
        LookupClientProvider dnsClient,
        ILogService logService,
        ISettings settings,
        LinodeOptions options,
        SecretServiceManager ssm,
        IProxyService proxyService) : DnsValidation<LinodeDnsValidation, DnsManagementClient>(dnsClient, logService, settings, proxyService)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, (int ZoneId, int RecordId, string Host)> _created = new();
        protected override bool RetryAtParent => false;

        protected override async Task<DnsManagementClient> CreateClient(HttpClient client) =>
            new(await ssm.EvaluateSecret(options.ApiToken) ?? "", _log, client);

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                var zone = FindBestMatch(await client.GetDomains(), record.Authority.Domain);
                if (zone?.Domain == null)
                {
                    return false;
                }
                var name = RelativeRecordName(zone.Domain, record.Authority.Domain);
                var host = name == "@" ? "" : name;
                var recordId = await client.CreateRecord(zone.Id, host, record.Value);
                _created[record] = (zone.Id, recordId, host);
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Unable to create TXT record at Linode.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var created))
            {
                var client = await GetClient();
                await client.DeleteRecord(created.ZoneId, created.RecordId, created.Host, record.Value);
            }
        }
    }
}

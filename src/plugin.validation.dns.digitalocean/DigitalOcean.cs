// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        DigitalOceanOptions, DigitalOceanOptionsFactory,
        DnsValidationCapability, DigitalOceanJson, DigitalOceanArguments>
        ("1a87d670-3fa3-4a2a-bb10-491d48feb5db",
        "DigitalOcean", "Create verification records on DigitalOcean",
        External = true)]
    internal class DigitalOcean(
        DigitalOceanOptions options, LookupClientProvider dnsClient,
        SecretServiceManager ssm, ILogService log, IProxyService proxy,
        ISettings settings) : DnsValidation<DigitalOcean, DigitalOceanClient>(dnsClient, log, settings, proxy)
    {
        private sealed record CreatedRecord(string Zone, string Name, long Id);
        private readonly ConcurrentDictionary<DnsValidationRecord, CreatedRecord> _created = new();

        protected override async Task<DigitalOceanClient> CreateClient(HttpClient client) =>
            new(client, await ssm.EvaluateSecret(options.ApiToken) ?? "");

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                var zone = FindBestMatch(await client.GetDomains(), record.Authority.Domain);
                if (zone == null)
                {
                    _log.Error("Unable to find a zone on DigitalOcean for {domain}.", record.Authority.Domain);
                    return false;
                }
                var name = RelativeRecordName(zone, record.Authority.Domain);
                var created = await client.CreateTxtRecord(zone, name, record.Value);
                if (created is not { Id: > 0 })
                {
                    throw new InvalidDataException("DigitalOcean did not confirm the new TXT record.");
                }
                _created[record] = new(zone, name, created.Id);
                return true;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Failed to create DNS record on DigitalOcean.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (!_created.TryRemove(record, out var created))
            {
                return;
            }
            var client = await GetClient();
            var current = await client.GetRecord(created.Zone, created.Id);
            if (current?.Id != created.Id || current.Type != "TXT" || current.Data != record.Value ||
                !string.Equals(current.Name, created.Name, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("The confirmed DigitalOcean TXT record is missing or changed.");
            }
            await client.DeleteRecord(created.Zone, created.Id);
        }
    }
}

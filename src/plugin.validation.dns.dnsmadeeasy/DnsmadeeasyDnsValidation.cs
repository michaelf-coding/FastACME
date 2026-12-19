// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.DnsMadeEasy;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{

    [IPlugin.Plugin1<
        DnsMadeEasyOptions, DnsMadeEasyOptionsFactory,
        DnsValidationCapability, DnsMadeEasyJson, DnsMadeEasyArguments>
        ("13993334-2d74-4ff6-801b-833b99bf231d",
        "DnsMadeEasy", "Create verification records in DnsMadeEasy DNS", 
        Name = "DNS Made Easy", External = true, Provider = "DigiCert")]
    internal class DnsMadeEasyDnsValidation(
        LookupClientProvider dnsClient,
        ILogService logService,
        ISettings settings,
        DomainParseService domainParser,
        DnsMadeEasyOptions options,
        SecretServiceManager ssm,
        IProxyService proxyService) : DnsValidation<DnsMadeEasyDnsValidation, DnsManagementClient>(dnsClient, logService, settings, proxyService)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, DnsManagementClient.CreatedRecord> _created = new();

        // An unconfirmed POST may have succeeded at the delegated name.
        protected override bool RetryAtParent => false;

        protected override async Task<DnsManagementClient> CreateClient(HttpClient client)
        {
            return new(
                await ssm.EvaluateSecret(options.ApiKey) ?? "",
                await ssm.EvaluateSecret(options.ApiSecret) ?? "",
                client);
        }

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                // Bypass cache to avoid default headers going stale over time
                using var client = await CreateClient(await _proxy.GetSensitiveHttpClient());
                var name = record.Authority.Domain.TrimEnd('.').ToLowerInvariant();
                var domain = domainParser.GetRegisterableDomain(name);
                var created = await client.CreateRecord(domain, RelativeRecordName(domain, name), RecordType.TXT, record.Value);
                if (created != null)
                {
                    _created[record] = created;
                }
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "DNS Made Easy did not confirm the TXT change. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var created))
            {
                // Bypass cache to avoid default headers going stale over time
                using var client = await CreateClient(await _proxy.GetSensitiveHttpClient());
                await client.DeleteRecord(created);
            }
        }
    }
}

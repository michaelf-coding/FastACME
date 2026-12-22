// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Dnsexit;
using PKISharp.WACS.Services;
using System.Collections.Concurrent;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    [IPlugin.Plugin1<
        DnsexitOptions, DnsexitOptionsFactory, 
        DnsValidationCapability, DnsexitJson, DnsexitArguments>
        ("C9017182-1000-4257-A8DA-0553CD1490EC", 
        "DNSExit", "Create verification records in DNSExit DNS",
        External = true)]
    internal class DnsExitDnsValidation(
        LookupClientProvider dnsClient,
        ILogService logService,
        ISettings settings,
        DomainParseService domainParser,
        DnsexitOptions options,
        SecretServiceManager ssm,
        IProxyService proxyService) : DnsValidation<DnsExitDnsValidation, DnsManagementClient>(dnsClient, logService, settings, proxyService)
    {
        protected override async Task<DnsManagementClient> CreateClient(HttpClient httpClient)
        {
            return new DnsManagementClient(
                await ssm.EvaluateSecret(options.ApiKey) ?? "",
                httpClient);
        }

        private readonly ConcurrentDictionary<DnsValidationRecord, string> _created = new();
        protected override bool RetryAtParent => false;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                // DNSExit appends the zone to relative names unless they already end
                // in that suffix. A full name avoids ambiguity for repeated labels.
                var name = record.Authority.Domain.TrimEnd('.').ToLowerInvariant();
                var domain = domainParser.GetRegisterableDomain(name);
                await client.CreateRecord(domain, name, RecordType.TXT, record.Value);
                _created[record] = name;
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "DNSExit did not confirm the TXT addition. Check the delegated record before retrying.");
                return false;
            }
        }

        public override Task DeleteRecord(DnsValidationRecord record)
        {
            // DNSExit documents deletion by name and type only.
            if (_created.TryRemove(record, out var name))
            {
                throw new InvalidOperationException(
                    $"DNSExit cannot delete one TXT value. Manually remove only the challenge value at {name} and preserve any other values.");
            }
            return Task.CompletedTask;
        }
    }
}

// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Godaddy;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    [IPlugin.Plugin1<
        GodaddyOptions, GodaddyOptionsFactory, 
        DnsValidationCapability, GodaddyJson, GodaddyArguments>
        ("966c4c3d-1572-44c7-9134-5e2bc8fa021d", 
        "GoDaddy", "Create verification records in GoDaddy DNS",
        External = true)]
    internal class GodaddyDnsValidation(
        LookupClientProvider dnsClient,
        ILogService logService,
        ISettings settings,
        DomainParseService domainParser,
        GodaddyOptions options,
        SecretServiceManager ssm,
        IProxyService proxyService) : DnsValidation<GodaddyDnsValidation, DnsManagementClient>(dnsClient, logService, settings, proxyService)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, DnsManagementClient.CreatedRecord> _created = new();

        protected override async Task<DnsManagementClient> CreateClient(HttpClient httpClient)
        {
            async Task<string> Resolve(ProtectedString? credential)
            {
                var value = await ssm.EvaluateSecret(credential);
                if (credential?.Error != false || string.IsNullOrWhiteSpace(value) ||
                    value.StartsWith(SecretServiceManager.VaultPrefix, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("Missing or unreadable GoDaddy credentials");
                }
                return value;
            }

            if (options.Token is not null)
            {
                if (options.ApiKey is not null || options.ApiSecret is not null)
                {
                    throw new InvalidOperationException("Conflicting GoDaddy credentials");
                }
                return new(await Resolve(options.Token), httpClient);
            }
            var key = await Resolve(options.ApiKey);
            // Older renewals may store the complete key:secret pair in the protected key field.
            var secret = options.ApiSecret is null && key.Contains(':') ? "" : await Resolve(options.ApiSecret);
            return new(key, secret, httpClient);
        }

        protected override bool RetryAtParent => false;
        protected override bool RetryFailedDeletes => true;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var name = record.Authority.Domain.TrimEnd('.').ToLowerInvariant();
                var domain = domainParser.GetRegisterableDomain(name);
                var client = await GetClient();
                var created = await client.CreateRecord(domain, RelativeRecordName(domain, name), RecordType.TXT, record.Value);
                if (created != null)
                {
                    _created[record] = created;
                }
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "GoDaddy did not confirm the TXT change. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryGetValue(record, out var created))
            {
                var client = await GetClient();
                var removed = await client.DeleteRecord(created);
                _created.TryRemove(record, out _);
                if (!removed)
                {
                    // The legacy API cannot delete one value among several at the same name.
                    _log.Warning("GoDaddy's legacy API requires manual cleanup here. Remove only TXT value {value} at {name}. " +
                        "Use --godaddytoken for automatic cleanup.", created.Data, $"{created.Name}.{created.Domain}");
                }
            }
        }
    }
}

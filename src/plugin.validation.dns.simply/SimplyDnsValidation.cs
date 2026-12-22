// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Simply;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    [IPlugin.Plugin1<
        SimplyOptions, SimplyOptionsFactory,
        DnsValidationCapability, SimplyJson, SimplyArguments>
        ("3693c40c-7c2f-4b70-aead-27869d8cbdf3", 
        "Simply", "Create verification records in Simply.com DNS", 
        Name = "Simply.com", External = true)]
    internal class SimplyDnsValidation(
        LookupClientProvider dnsClient,
        ILogService logService,
        ISettings settings,
        IProxyService proxyService,
        SecretServiceManager ssm,
        SimplyOptions options) : DnsValidation<SimplyDnsValidation, SimplyDnsClient>(dnsClient, logService, settings, proxyService)
    {
        private readonly ConcurrentDictionary<DnsValidationRecord, (string Object, string Zone, int Id)> _created = new();
        protected override bool RetryAtParent => false;

        protected override async Task<SimplyDnsClient> CreateClient(HttpClient httpClient) =>
            new (await ssm.EvaluateSecret(options.ApiKey) ?? "",
                httpClient);

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var recordName = record.Authority.Domain;
                var product = await GetProductAsync(recordName);
                if (string.IsNullOrWhiteSpace(product.Object) || string.IsNullOrWhiteSpace(product.Domain?.NameIdn))
                {
                    throw new InvalidOperationException("Simply did not identify a product and zone.");
                }
                var client = await GetClient();
                var id = await client.CreateRecordAsync(product.Object, recordName, record.Value);
                _created[record] = (product.Object, product.Domain.NameIdn, id);
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, $"Unable to create record at Simply");
            }
            return false;
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var created))
            {
                var client = await GetClient();
                await client.DeleteRecordAsync(created.Object, created.Zone, created.Id, record.Authority.Domain, record.Value);
            }
        }

        private async Task<Product> GetProductAsync(string recordName)
        {
            var client = await GetClient();
            var products = await client.GetAllProducts();
            var byIdn = products
                .Where(p => !string.IsNullOrEmpty(p.Domain?.NameIdn))
                .ToDictionary(p => p.Domain!.NameIdn!.TrimEnd('.'), StringComparer.OrdinalIgnoreCase);
            var product = FindBestMatch(byIdn, recordName);
            return product is null ? throw new Exception($"Unable to find product for record '{recordName}'") : product;
        }
    }
}

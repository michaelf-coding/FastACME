// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    /// <summary>
    /// Creates and deletes validation records for domains hosted at Arsys (https://www.arsys.es/)
    /// </summary>
    [IPlugin.Plugin1<
        ArsysOptions, ArsysOptionsFactory,
        DnsValidationCapability, ArsysJson, ArsysArguments>
        ("2472d0c3-d3de-4bbc-806d-f36786ae94ed",
        "Arsys", "Create verification records in Arsys DNS",
        External = true)]
    internal class Arsys(
        ArsysOptions options,
        LookupClientProvider dnsClient,
        ILogService log,
        ISettings settings,
        IProxyService proxy,
        SecretServiceManager ssm,
        DomainParseService domainParser) : DnsValidation<Arsys, ArsysClient>(dnsClient, log, settings, proxy)
    {
        protected override async Task<ArsysClient> CreateClient(HttpClient client) =>
            new(client, await ssm.EvaluateSecret(options.DNSApiKey) ?? "");

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClient();
                await client.CreateTxtRecord(Domain(record), record.Authority.Domain, record.Value);
                return true;
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Unable to create TXT record at Arsys.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            var client = await GetClient();
            await client.DeleteTxtRecord(Domain(record), record.Authority.Domain, record.Value);
        }

        private string Domain(DnsValidationRecord record) =>
            domainParser.GetRegisterableDomain(record.Authority.Domain);
    }
}

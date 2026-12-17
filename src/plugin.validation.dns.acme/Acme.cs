// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        AcmeOptions, AcmeOptionsFactory, 
        DnsValidationCapability, AcmeJson, AcmeArguments>
        ("c13acc1b-7571-432b-9652-7a68a5f506c5", 
        "acme-dns", "Create verification records with acme-dns (https://github.com/joohoi/acme-dns)")]
    public class Acme(
        LookupClientProvider dnsClient,
        ILogService log,
        ISettings settings,
        IInputService input,
        IProxyService proxy,
        SecretServiceManager secretService,
        AcmeOptions options,
        ProtectedStringFactory protection) : DnsValidation<Acme>(dnsClient, log, settings)
    {
        // acme-dns always updates the registration for the original identifier.
        protected override bool RetryAtParent => false;

        /// <summary>
        /// Send API call to the acme-dns server
        /// </summary>
        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            var client = new AcmeDnsClient(_dnsClient, proxy, _log, _settings, input, options, secretService, protection);
            return await client.Update(record.Context.Identifier, record.Value);
        }
    }
}

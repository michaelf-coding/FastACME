using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.IO;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns;

/// <summary>
/// Handle creation of DNS records in Infomaniak
/// </summary>
[IPlugin.Plugin1<
    InfomaniakOptions, InfomaniakOptionsFactory,
    DnsValidationCapability, InfomaniakJson, InfomaniakArguments>
        ("d1401d1e-b925-407d-a38b-924d67b2d1b5",
        "Infomaniak", "Create verification records in Infomaniak DNS",
        External = true)]
internal class InfomaniakDnsValidation(
    LookupClientProvider dnsClient,
    ILogService logService,
    IProxyService proxy,
    ISettings settings,
    DomainParseService domainParser,
    InfomaniakOptions options,
    SecretServiceManager ssm) : DnsValidation<InfomaniakDnsValidation, InfomaniakClient>(dnsClient, logService, settings, proxy)
{
    private readonly ConcurrentDictionary<DnsValidationRecord, (int DomainId, int RecordId)> _created = new();

    protected override async Task<InfomaniakClient> CreateClient(HttpClient client)
    {
        return new(await ssm.EvaluateSecret(options.ApiToken) ?? "", _log, client);
    }
    public override async Task<bool> CreateRecord(DnsValidationRecord record)
    {
        try
        {
            var client = await GetClient();
            var domain = domainParser.GetRegisterableDomain(record.Authority.Domain);
            var domainId = await client.GetDomainId(domain);
            if (domainId == 0)
            {
                throw new InvalidDataException("Infomaniak did not return a valid domain id.");
            }

            var recordName = RelativeRecordName(domain, record.Authority.Domain);
            var recordId = await client.CreateRecord(domainId, recordName, record.Value);
            if (recordId == 0)
            {
                throw new InvalidDataException("Infomaniak did not return a valid domain record id.");
            }
            _created[record] = (domainId, recordId);
            return true;
        }
        catch (Exception ex)
        {
            _log.Warning(ex, $"Unable to create record at Infomaniak");
            return false;
        }
    }

    public override async Task DeleteRecord(DnsValidationRecord record)
    {
        if (!_created.TryRemove(record, out var created))
        {
            return;
        }
        try
        {
            var client = await GetClient();
            await client.DeleteRecord(created.DomainId, created.RecordId);
        }
        catch (Exception ex)
        {
            _log.Warning(ex, "Unable to delete record {recordId} from Infomaniak domain {domainId}", created.RecordId, created.DomainId);
        }
    }

}

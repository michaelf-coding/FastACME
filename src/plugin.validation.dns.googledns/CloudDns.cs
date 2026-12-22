// Modified by the FastACME project from simple-acme.
using Google.Apis.Auth.OAuth2;
using Google.Apis.Dns.v1;
using Google.Apis.Dns.v1.Data;
using Google.Apis.Http;
using Google.Apis.Services;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        CloudDnsOptions, CloudDnsOptionsFactory,
        DnsValidationCapability, CloudDnsJson, CloudDnsArguments>
        ("B61505E9-1709-43FD-996F-C74C3686286C",
        "GCPDns", "Create verification records in Google Cloud DNS",
        Name = "Cloud DNS", Provider = "Google", Download = "googledns", External = true, Page = "clouddns")]
    internal class CloudDns(
        LookupClientProvider dnsClient,
        ILogService log,
        IProxyService proxy,
        ISettings settings,
        CloudDnsOptions options) : DnsValidation<CloudDns, CloudDnsService>(dnsClient, log, settings, proxy)
    {
        private readonly CloudDnsOptions _options = options;
        private readonly ConcurrentDictionary<DnsValidationRecord, CloudDnsService.TxtRecord> _created = new();

        protected override async Task<CloudDnsService> CreateClient(HttpClient httpClient)
        {
            GoogleCredential credential;
            if (!_options.ServiceAccountKeyPath.ValidFile(_log))
            {
                throw new Exception("Configuration error");
            }
            var sa = await CredentialFactory.FromFileAsync<ServiceAccountCredential>(_options.ServiceAccountKeyPath, CancellationToken.None);
            credential = sa.ToGoogleCredential();
            var handler = await _proxy.GetSensitiveHttpMessageHandler();
            var dnsService = new DnsService(new BaseClientService.Initializer()
            {
                HttpClientInitializer = credential,
                HttpClientFactory = new ProxyFactory(handler),
                ApplicationName = $"{VersionService.DefaultClientName} {VersionService.SoftwareVersion}",
            });
            dnsService.HttpClient.MessageHandler.FollowRedirect = false;
            return new CloudDnsService(dnsService);
        }

        private class ProxyFactory(HttpMessageHandler handler) : HttpClientFactory
        {
            protected override HttpMessageHandler CreateHandler(CreateHttpClientArgs args)
            {
                return handler;
            }
        }

        protected override bool RetryAtParent => false;
        protected override bool CanRetryDelete(Exception error) =>
            error is not CloudDnsService.UnconfirmedChangeException;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            var client = await GetClient();
            var project = _options.ProjectId ?? throw new InvalidOperationException("Missing Google Cloud project ID");
            var recordName = record.Authority.Domain.TrimEnd('.').ToLowerInvariant() + ".";
            var zones = await client.GetManagedZones(project);
            var publicZones = zones.Where(x => x.Visibility == "public")
                .GroupBy(x => x.DnsName.TrimEnd('.'), StringComparer.OrdinalIgnoreCase);
            var matches = FindBestMatch(publicZones.ToDictionary(x => x.Key), recordName);
            if (matches?.Count() != 1 || matches.Single().Id is not { } zoneId)
            {
                _log.Error("Could not identify a unique public Google Cloud DNS zone for {name}", recordName);
                return false;
            }

            try
            {
                // Pin cleanup to the original zone even if the delegation or hosted zones change.
                var txt = new CloudDnsService.TxtRecord(project, zoneId.ToString(CultureInfo.InvariantCulture), recordName, record.Value);
                if (await client.ChangeTxtRecord(txt, add: true))
                {
                    _created[record] = txt;
                }
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Google Cloud DNS did not confirm the TXT change. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var txt))
            {
                try
                {
                    var client = await GetClient();
                    await client.ChangeTxtRecord(txt, add: false);
                }
                catch (Exception ex) when (CanRetryDelete(ex))
                {
                    // A failed read or rejected change is safe to retry. An unconfirmed
                    // deletion could have succeeded and the same value been recreated.
                    _created.TryAdd(record, txt);
                    throw;
                }
            }
        }
    }
}

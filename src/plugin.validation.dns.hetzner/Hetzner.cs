// Modified by the FastACME project from simple-acme.
using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Threading.Tasks;

using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;

using PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns.Internal.Models;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        HetznerOptions, HetznerOptionsFactory,
        DnsValidationCapability, HetznerJson, HetznerArguments>
        ("7176cc8f-ba08-4b07-aa39-2f5d012c1d5a",
        "Hetzner", "Create verification records in Hetzner DNS",
        External = true)]
    public class Hetzner : DnsValidation<Hetzner>, IDisposable
    {
        private readonly HetznerOptions _options;

        private readonly IProxyService _proxyService;

        private readonly SecretServiceManager _secretServiceManager;

        private readonly ILogService _logService;

        private HetznerCloudDnsClient? _client;

        public Hetzner(
            HetznerOptions options,
            IProxyService proxyService,
            LookupClientProvider dnsClient,
            SecretServiceManager ssm,
            ILogService logService,
            ISettings settings) : base(dnsClient, logService, settings)
        {
            _options = options;
            _proxyService = proxyService;
            _secretServiceManager = ssm;
            _logService = logService;
        }

        private readonly ConcurrentDictionary<DnsValidationRecord, HetznerRecord> _created = new();
        protected override bool RetryAtParent => false;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var client = await GetClientAsync();
                var zone = await GetHostedZone(client, record.Authority.Domain)
                    ?? throw new InvalidOperationException("No matching Hetzner zone was found.");
                var name = RelativeRecordName(zone.Name, record.Authority.Domain);
                var txt = new HetznerRecord(zone.Id, name, $"\"{record.Value}\"");
                if (await client.CreateRecordAsync(txt))
                {
                    _created[record] = txt;
                }
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Hetzner did not confirm the TXT addition. Check the delegated record before retrying.");
                return false;
            }
        }

        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            if (_created.TryRemove(record, out var txt))
            {
                var client = await GetClientAsync();
                await client.DeleteRecordAsync(txt);
            }
        }

        public void Dispose() => _client?.Dispose();

        private async Task<HetznerZone?> GetHostedZone(HetznerCloudDnsClient client, string recordName)
        {
            if (String.IsNullOrWhiteSpace(_options.ZoneId) is false)
            {
                _log.Debug("Using Zone Id specified by input arguments to get zone information.");

                return await client.GetZoneAsync(_options.ZoneId).ConfigureAwait(false);
            }

            _log.Debug($"Try getting best matching zone for record '{recordName}'.");

            var zones = await client.GetAllActiveZonesAsync().ConfigureAwait(false);
            if (zones.Count == 0)
            {
                _log.Error("No zones could be found using the Hetzner DNS API. " +
                    "Maybe you entered a wrong API Token?");
                throw new InvalidOperationException("No zones could be found using the Hetzner DNS API. Maybe you entered a wrong API Token?");
            }

            var zonesByName = zones.GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase);
            var bestZones = FindBestMatch(zonesByName.ToDictionary(x => x.Key), recordName);
            if (bestZones == null)
            {
                _log.Error($"No zone could be found that matches with record {recordName} and is not paused. " +
                    $"Maybe the API Token does not allow access to your domain?");
                throw new Exception();
            }
            if (bestZones.Count() > 1)
            {
                throw new InvalidOperationException($"More than one Hetzner zone is named {bestZones.Key}. Configure the zone ID to choose between them.");
            }

            var bestZone = bestZones.Single();
            _log.Information($"Best matching zone found: {bestZone.Name}");

            return bestZone;
        }

        private async Task<HetznerCloudDnsClient> GetClientAsync()
        {
            if (_client is not null)
            {
                return _client;
            }

            var apiToken = await _secretServiceManager.EvaluateSecret(_options.ApiToken)
                ?? throw new InvalidOperationException("API Token cannot be null");

            var httpClient = await _proxyService.GetSensitiveHttpClient();

            _client = new HetznerCloudDnsClient(apiToken, _logService, httpClient);

            return _client;
        }
    }
}

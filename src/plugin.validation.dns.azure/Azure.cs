// Modified by the FastACME project from simple-acme.
using Azure.ResourceManager;
using Azure.ResourceManager.Dns;
using Azure.ResourceManager.Resources;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Azure.Common;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;

[assembly: InternalsVisibleTo("wacs.test")]

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Handle creation of DNS records in Azure
    /// </summary>
    [IPlugin.Plugin1<
        AzureOptions, AzureOptionsFactory, 
        DnsValidationCapability, AzureJson, AzureArguments>
        ("aa57b028-45fb-4aca-9cac-a63d94c76b4a",
        "Azure", "Create verification records in Azure DNS", 
        Name = "Azure DNS", External = true, Provider = "Microsoft")]
    internal class Azure(AzureOptions options,
        LookupClientProvider dnsClient,
        SecretServiceManager ssm,
        IProxyService proxyService,
        ILogService log,
        ISettings settings) : DnsValidation<Azure, ArmClient>(dnsClient, log, settings, proxyService)
    {
        private SubscriptionResource? _subscriptionResource;
        private readonly AzureHelpers _helpers = new(options, ssm);
        private readonly Dictionary<(DnsZoneResource Zone, string Name), AzureTxtRecordSet> _recordSets = [];
        private IEnumerable<DnsZoneResource>? _hostedZones;

        // Preparation is serial. All challenges at an owner share one conditional write.
        public override ParallelOperations Parallelism => ParallelOperations.Answer;

        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            var zone = await GetHostedZone(record.Authority.Domain);
            if (zone == null)
            {
                return false;
            }
            var name = RelativeRecordName(zone.Data.Name, record.Authority.Domain).ToLowerInvariant();
            if (!_recordSets.TryGetValue((zone, name), out var set))
            {
                set = new AzureTxtRecordSet(zone.GetDnsTxtRecords(), name);
                _recordSets.Add((zone, name), set);
            }
            set.Requested.Add(record.Value);
            return true;
        }

        public override Task SaveChanges() =>
            Task.WhenAll(_recordSets.Values.Select(set => set.Commit()));

        // The DNS base class calls Finalize once per batch, including after a partial commit.
        // Only the sets with acknowledged additions have anything to remove.
        public override Task Finalize()
        {
            var batch = _recordSets.Values.ToArray();
            _recordSets.Clear();
            return Task.WhenAll(batch.Select(set => set.CleanUp()));
        }

        protected override async Task<ArmClient> CreateClient(HttpClient client)
        {
            return new ArmClient(
                await _helpers.GetTokenCredential(client),
                options.SubscriptionId,
                _helpers.ArmOptions(client));
        }

        /// <summary>
        /// Get the subscription
        /// </summary>
        /// <returns></returns>
        private async Task<SubscriptionResource> Subscription()
        {
            var client = await GetClient();
            _subscriptionResource ??= await client.GetDefaultSubscriptionAsync();
            if (_subscriptionResource == null)
            {
                throw new Exception($"Unable to find subscription {options.SubscriptionId ?? "default"}");
            }
            return _subscriptionResource;
        }

        /// <summary>
        /// Find the appropriate hosting zone to use for record updates
        /// </summary>
        /// <param name="recordName"></param>
        /// <returns></returns>
        private async Task<DnsZoneResource?> GetHostedZone(string recordName)
        {
            var subscription = await Subscription();
          
            if (_hostedZones == null)
            {
                // Cache so we don't have to repeat this more than once for each renewal
                var cachedZones = new List<DnsZoneResource>();
                var zones = subscription.GetDnsZonesAsync();
                await foreach (var zone in zones)
                {
                    cachedZones.Add(zone);
                }
                _hostedZones = cachedZones;
            }

            // Option to bypass the best match finder
            if (!string.IsNullOrEmpty(options.HostedZone))
            {
                var match = _hostedZones.FirstOrDefault(h => string.Equals(h.Data.Name, options.HostedZone, StringComparison.OrdinalIgnoreCase));
                if (match == null)
                {
                    _log.Error("Unable to find hosted zone {name}", options.HostedZone);
                }
                return match;
            }

            var hostedZone = FindBestMatch(_hostedZones.ToDictionary(x => x.Data.Name), recordName);
            if (hostedZone != null)
            {
                return hostedZone;
            }
            _log.Error(
                "Can't find hosted zone for {recordName} in subscription {subscription}",
                recordName,
                options.SubscriptionId);
            return null;
        }
    }
}

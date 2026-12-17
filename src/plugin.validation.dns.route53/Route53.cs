// Modified by the FastACME project from simple-acme.
using Amazon;
using Amazon.Route53;
using Amazon.Route53.Model;
using Amazon.Runtime;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        Route53Options, Route53OptionsFactory, 
        DnsValidationCapability, Route53Json, Route53Arguments>
        ("4e5dc595-45c7-4461-929a-8f96a0c96b3d", 
        "Route53", "Create verification records in Route 53 DNS", 
        Name = "Route 53", External = true, Provider = "Amazon AWS")]
    internal sealed class Route53(
        LookupClientProvider dnsClient,
        ILogService log,
        IProxyService proxy,
        ISettings settings,
        SecretServiceManager ssm,
        Route53Options options) : DnsValidation<Route53, AmazonRoute53Client>(dnsClient, log, settings, proxy)
    {
        internal const string DefaultRegion = "us-east-1";

        private readonly Dictionary<string, Route53ZoneChanges> _zones = [];
        public override ParallelOperations Parallelism => ParallelOperations.Answer;

        private async Task<AWSCredentials?> GetCredentials()
        {
            var baseCredential = default(AWSCredentials);
            var proxy = await _proxy.GetWebProxy();
            if (!string.IsNullOrWhiteSpace(options.IAMRole))
            {
                baseCredential = new InstanceProfileAWSCredentials(options.IAMRole, proxy);
            }
            if (!string.IsNullOrWhiteSpace(options.AccessKeyId))
            {
                var accessKey = await ssm.EvaluateSecret(options.SecretAccessKey);
                baseCredential = new BasicAWSCredentials(options.AccessKeyId, accessKey);
            }
            baseCredential ??= new InstanceProfileAWSCredentials(proxy);
            if (!string.IsNullOrWhiteSpace(options.ARNRole))
            {
                baseCredential = new AssumeRoleAWSCredentials(
                    baseCredential, 
                    options.ARNRole, 
                    _settings.Client.ClientName, 
                    new AssumeRoleAWSCredentialsOptions() { ProxySettings = proxy });
            }
            return baseCredential;
        }

        protected override async Task<AmazonRoute53Client> CreateClient(HttpClient httpClient)
        {
            var credential = await GetCredentials();
            var regionName = string.IsNullOrWhiteSpace(options.Region) ? DefaultRegion : options.Region;
            var region = RegionEndpoint.GetBySystemName(regionName); 
            _log.Information("Using AWS region {region}", region.DisplayName);
            var config = new AmazonRoute53Config() { RegionEndpoint = region };
            config.SetWebProxy(await _proxy.GetWebProxy());
            return new AmazonRoute53Client(credential, config);
        }

        /// <summary>
        /// Collect all tokens for a zone before publishing its changes together.
        /// </summary>
        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            try
            {
                var recordName = record.Authority.Domain;
                var client = await GetClient();
                var hostedZoneIds = await GetHostedZoneIds(client, recordName);
                if (hostedZoneIds == null)
                {
                    return false;
                }
                _log.Information("Preparing TXT record {recordName}", recordName);
                foreach (var zone in hostedZoneIds)
                {
                    QueueRecord(client, zone, recordName, record.Value);
                }
                return true;
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Error preparing TXT record");
                return false;
            }
        }

        internal void QueueRecord(IAmazonRoute53 client, string zone, string name, string token)
        {
            lock (_zones)
            {
                if (!_zones.TryGetValue(zone, out var changes))
                {
                    changes = new Route53ZoneChanges(client, _log, zone);
                    _zones.Add(zone, changes);
                }
                changes.Add(name, token);
            }
        }

        public override Task SaveChanges() =>
            Task.WhenAll(_zones.Values.Select(zone => zone.SaveChanges()));

        public override async Task Finalize()
        {
            await Task.WhenAll(_zones.Values.Select(zone => zone.CleanUp()));
            _zones.Clear();
        }

        /// <summary>
        /// Find matching hosted zones
        /// </summary>
        private async Task<IEnumerable<string>?> GetHostedZoneIds(IAmazonRoute53 client, string recordName)
        {
            var hostedZones = new List<HostedZone>();
            var response = await client.ListHostedZonesAsync();
            hostedZones.AddRange(response.HostedZones);
            while (response.IsTruncated == true)
            {
                response = await client.ListHostedZonesAsync(
                    new ListHostedZonesRequest() {
                        Marker = response.NextMarker
                    });
                hostedZones.AddRange(response.HostedZones);
            }
            _log.Debug("Found {count} hosted zones in AWS", hostedZones.Count);

            hostedZones = [.. hostedZones.Where(x => !x.Config.PrivateZone == true)];
            var hostedZoneSets = hostedZones.GroupBy(x => x.Name);
            var hostedZone = FindBestMatch(hostedZoneSets.ToDictionary(x => x.Key), recordName);
            if (hostedZone != null)
            {
                return hostedZone.Select(x => x.Id);
            }
            _log.Error($"Can't find hosted zone for domain {recordName}");
            return null;
        }
    }
}

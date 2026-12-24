using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    [IPlugin.Plugin1<
        Rfc2136Options, Rfc2136OptionsFactory, 
        DnsValidationCapability, Rfc2136Json, Rfc2136Arguments>
        ("ed5dc9d1-739c-4f6a-854f-238bf65b63ee",
        "RFC2136",
        "Create verification records using dynamic updates",
        External = true)]
    internal sealed class Rfc2136(
        LookupClientProvider dnsClient,
        ILogService log,
        ISettings settings,
        SecretServiceManager ssm,
        LookupClientProvider lcp,
        DomainParseService domainParser,
        Rfc2136Options options) : DnsValidation<Rfc2136>(dnsClient, log, settings)
    {
        private readonly ConcurrentDictionary<string, string> _zoneMap = [];
        private bool _legacyWarning;

        /// <summary>
        /// Allow multiple validation at once when DisableMultiThreading = false
        /// </summary>
        public override ParallelOperations Parallelism => ParallelOperations.Answer | ParallelOperations.Reuse;

        /// <summary>
        /// Create record using AddRecordUpdate message
        /// </summary>
        /// <param name="record"></param>
        /// <returns></returns>
        public override async Task<bool> CreateRecord(DnsValidationRecord record)
        {
            var domain = record.Authority.Domain;
            var topZone = _zoneMap.TryGetValue(domain, out string? value) ? value : domainParser.GetRegisterableDomain(domain);
            var subDomains = domain.
                Split(".").
                SkipLast(topZone.Split(".").Length).
                ToList();

            var currentZone = topZone;
            DnsUpdateClient client;
            TsigKey key;
            try
            {
                (client, key) = await Connect();
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Unable to create {domain}", domain);
                return false;
            }
            var reasons = new List<string>();
            while (true)
            {
                try
                {
                    _log.Verbose("Attempt to create {domain} in zone {zone}", domain, currentZone);
                    await client.Send(new DnsUpdateMessage(currentZone, domain, record.Value, false, key, DateTimeOffset.UtcNow));

                    // Cache successful zone result after successful
                    // update so that we don't have to retry again
                    // for subsequent adds and deletes.
                    _zoneMap.TryAdd(domain, currentZone);
                    return true;
                }
                catch (Exception ex)
                {
                    _log.Debug("Error creating {domain} in zone {zone}: {ex}", domain, currentZone, ex.Message);
                    reasons.Add($"{currentZone}: {ex.Message}");
                }

                if (subDomains.Count != 0)
                {
                    currentZone = $"{subDomains.Last()}.{currentZone}";
                    subDomains.RemoveAt(subDomains.Count - 1);
                }
                else
                {
                    _log.Error("Unable to create {domain}. {reasons}", domain, string.Join("; ", reasons));
                    return false;
                }
            }       
        }

        /// <summary>
        /// Delete record using DeleteRecordUpdate
        /// </summary>
        /// <param name="record"></param>
        /// <returns></returns>
        public override async Task DeleteRecord(DnsValidationRecord record)
        {
            var domain = record.Authority.Domain;
            var topZone = _zoneMap.TryGetValue(domain, out string? value) ? value : domainParser.GetRegisterableDomain(domain);
            try
            {
                _log.Verbose("Deleting record {name} in zone {zone}", record.Authority.Domain, topZone);
                var (client, key) = await Connect();
                await client.Send(new DnsUpdateMessage(topZone, domain, record.Value, true, key, DateTimeOffset.UtcNow));
            }
            catch (Exception ex)
            {
                _log.Error(ex, "Error deleting DNS record");
            }
        }

        /// <summary>
        /// Find the server and the key to sign with
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException">The settings are incomplete or not valid</exception>
        private async Task<(DnsUpdateClient, TsigKey)> Connect()
        {
            var key = await GetKey();
            var port = options.ServerPort ?? 53;
            if (!IPAddress.TryParse(options.ServerHost, out var ipAddress))
            {
                if (string.IsNullOrEmpty(options.ServerHost))
                {
                    throw new InvalidOperationException("Missing ServerHost");
                }
                var lookup = await lcp.
                    GetSystemClient().
                    GetIps(options.ServerHost);
                ipAddress = lookup.FirstOrDefault() ??
                    throw new InvalidOperationException($"Unable to find IP for {options.ServerHost}");
            }
            _log.Verbose("Connecting to DNS server at {ipAddress}:{port} using key {key}/{algorithm}", ipAddress, port, key.Name, key.Algorithm.Name);
            return (new DnsUpdateClient(new IPEndPoint(ipAddress, port), TimeSpan.FromSeconds(10)), key);
        }

        /// <summary>
        /// Read the key from the settings
        /// </summary>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException">The settings are incomplete or not valid</exception>
        internal async Task<TsigKey> GetKey()
        {
            TsigAlgorithm? algorithm;
            if (string.IsNullOrWhiteSpace(options.TsigKeyAlgorithm))
            {
                // Earlier versions stored no algorithm and used this one
                algorithm = TsigAlgorithm.Md5;
            }
            else if (!TsigAlgorithm.TryParse(options.TsigKeyAlgorithm, out algorithm))
            {
                throw new InvalidOperationException(
                    $"Unsupported TsigKeyAlgorithm {options.TsigKeyAlgorithm}, use one of {string.Join(", ", TsigAlgorithm.Recommended)}");
            }
            if (algorithm.Legacy && !_legacyWarning)
            {
                _legacyWarning = true;
                _log.Warning("This renewal signs DNS updates with {algorithm}, which is outdated. " +
                    "Create a key for {recommended} on the DNS server and edit the renewal to use it.",
                    algorithm.DnsName, TsigAlgorithm.Sha256.DnsName);
            }
            if (string.IsNullOrWhiteSpace(options.TsigKeyName))
            {
                throw new InvalidOperationException("Missing TsigKeyName");
            }
            var secret = await ssm.EvaluateSecret(options.TsigKeySecret);
            if (string.IsNullOrEmpty(secret))
            {
                throw new InvalidOperationException("Missing TsigKeySecret");
            }
            try
            {
                return new TsigKey(options.TsigKeyName.Trim(), algorithm, Convert.FromBase64String(secret));
            }
            catch (FormatException)
            {
                throw new InvalidOperationException("TsigKeySecret is not valid Base64");
            }
        }
    }
}

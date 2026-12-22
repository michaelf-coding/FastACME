// Modified by the FastACME project from simple-acme.
using DnsClient;
using DnsClient.Protocol;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.DNS
{
    public class LookupClientWrapper
    {
        private readonly ILogService _log;
        private readonly LookupClientWrapper _system;
        private readonly IPAddress? _ipAddress;
        internal delegate Task<IDnsQueryResponse> DnsQuery(string host, QueryType type, CancellationToken cancellationToken = default);
        internal DnsQuery QueryAsync { get; set; }

        public string IpAddress => _ipAddress?.ToString() ?? "[System]";

        /// <summary>
        /// Construct system DNS
        /// </summary>
        /// <param name="logService"></param>
        /// <param name="ipAddress"></param>
        /// <param name="system"></param>
        public LookupClientWrapper(ILogService logService, IEnumerable<IPAddress>? ipAddress)
        {
            _ipAddress = ipAddress?.FirstOrDefault();
            var clientOptions = ipAddress != null && ipAddress.Any() ?
                new LookupClientOptions(ipAddress.ToArray()) :
                new LookupClientOptions();
            clientOptions.UseCache = false;
            QueryAsync = CreateQuery(clientOptions);
            _log = logService;
            _system = this;
        }

        /// <summary>
        /// Regular wrapper for specific name server
        /// </summary>
        /// <param name="logService"></param>
        /// <param name="ipAddress"></param>
        /// <param name="system"></param>
        public LookupClientWrapper(ILogService logService, IPAddress ipAddress, LookupClientWrapper system)
        {
            _ipAddress = ipAddress;
            var clientOptions = new LookupClientOptions(new[] { _ipAddress })
            {
                Recursion = false,
                UseCache = false
            };
            QueryAsync = CreateQuery(clientOptions);
            _log = logService;
            _system = system;
        }

        private static DnsQuery CreateQuery(LookupClientOptions options)
        {
            var client = new LookupClient(options);
            return (host, type, cancellationToken) => client.QueryAsync(host, type, cancellationToken: cancellationToken);
        }

        private bool IsAuthoritativeWhenRequired(IDnsQueryResponse response) =>
            ReferenceEquals(this, _system) || response.Header.HasAuthorityAnswer;

        private static bool MatchesOwner(DnsResourceRecord record, string host) =>
            record.DomainName.Value.TrimEnd('.').Equals(host.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

        public async Task<IEnumerable<IPAddress>> GetNameServers(string host) =>
            await GetDelegatedNameServers(host) ?? [];

        // Only a confirmed absence of delegation (null) allows the caller to keep
        // using the parent. An empty list routes lookup to the recursive resolver.
        internal async Task<IEnumerable<IPAddress>?> GetDelegatedNameServers(string host)
        {
            host = host.TrimEnd('.');
            _log.Debug("Querying name servers for {part} at {server}", host, IpAddress);
            var nsResponse = await QueryAsync(host, QueryType.NS);
            if (nsResponse.HasError)
            {
                _log.Verbose("Error from {server}: {message}", IpAddress, nsResponse.ErrorMessage);
                if (nsResponse.Header.ResponseCode != DnsHeaderResponseCode.NotExistentDomain)
                {
                    return [];
                }
            }
            // A recursive response may include the NS set of a CNAME target.
            // Only an exact delegation applies to this name.
            var nsRecords = nsResponse.Answers.NsRecords().Where(ns => MatchesOwner(ns, host));
            var cnameRecords = nsResponse.Answers.CnameRecords();
            if (!nsRecords.Any() && !cnameRecords.Any())
            {
                nsRecords = nsResponse.Authorities.OfType<NsRecord>().Where(ns => MatchesOwner(ns, host));
            }
            var nsHosts = nsRecords.Select(n => n.NSDName.Value).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (nsHosts.Count == 0)
            {
                return IsAuthoritativeWhenRequired(nsResponse) ? null : [];
            }

            var addresses = new List<IPAddress>();
            foreach (var nsHost in nsHosts)
            {
                _log.Verbose("Querying IPs for name server {nsRecord}", nsHost);
                addresses.AddRange(await _system.GetIps(nsHost, exactOwner: true));
            }
            return addresses;
        }

        /// <summary>
        /// Verify that we can connect to the main server
        /// </summary>
        /// <returns></returns>
        public Task<bool> Connect() => Connect(".");

        internal async Task<bool> Connect(string domain)
        {
            // Reachability is zone-specific, even when zones share a server IP.
            // LookupClientProvider caches the verified servers for each zone.
            try
            {
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                var response = await QueryAsync(domain, QueryType.SOA, deadline.Token);
                return !response.HasError && IsAuthoritativeWhenRequired(response);
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Unable to contact name server {ip}", IpAddress);
                return false;
            }
        }

        public async Task<IEnumerable<string>> GetTxtRecords(string host)
        {
            var txtResult = await QueryAsync(host, QueryType.TXT);
            if (txtResult.HasError || !IsAuthoritativeWhenRequired(txtResult))
            {
                _log.Verbose("No usable TXT response from {server}: {message}", IpAddress, txtResult.ErrorMessage);
                return [];
            }
            // Recursive resolvers may return both the alias chain and the final TXT set.
            // Avoid accepting unrelated owners or individual fragments of a longer value.
            var aliases = txtResult.Answers.CnameRecords().ToList();
            for (var depth = 0; ; depth++)
            {
                var alias = aliases.FirstOrDefault(record => MatchesOwner(record, host));
                if (alias == null)
                {
                    return txtResult.Answers.TxtRecords().Where(record => MatchesOwner(record, host))
                        .Select(record => string.Concat(record.Text)).ToList();
                }
                if (depth >= LookupClientProvider.MaxAliases)
                {
                    return [];
                }
                host = alias.CanonicalName.Value;
            }
        }

        public Task<IEnumerable<IPAddress>> GetIps(string host) => GetIps(host, exactOwner: false);

        private async Task<IEnumerable<IPAddress>> GetIps(string host, bool exactOwner)
        {
            // Keep usable addresses if only one family is available.
            async Task<IEnumerable<IPAddress>> QueryAddresses(QueryType type)
            {
                try
                {
                    var response = await QueryAsync(host, type);
                    if (response.HasError)
                    {
                        _log.Verbose("Error from {server}: {message}", IpAddress, response.ErrorMessage);
                        return [];
                    }
                    var answers = response.Answers.Where(record => !exactOwner || MatchesOwner(record, host));
                    return type == QueryType.A
                        ? answers.OfType<ARecord>().Select(record => record.Address)
                        : answers.OfType<AaaaRecord>().Select(record => record.Address);
                }
                catch (Exception ex) when (ex is DnsResponseException or SocketException or TimeoutException or OperationCanceledException)
                {
                    _log.Verbose("Failed to resolve {type} for {host} at {server}: {message}", type, host, IpAddress, ex.Message);
                    return [];
                }
            }

            var addresses = await Task.WhenAll(QueryAddresses(QueryType.A), QueryAddresses(QueryType.AAAA));
            return addresses.SelectMany(family => family).Distinct().ToList();
        }

        public async Task<string?> GetCname(string host)
        {
            var cnames = await QueryAsync(host, QueryType.CNAME);
            // An unpublished challenge name may legitimately return NXDOMAIN. Other DNS
            // failures cannot establish that it is safe to publish at the original owner.
            if ((cnames.HasError && cnames.Header.ResponseCode != DnsHeaderResponseCode.NotExistentDomain) ||
                !IsAuthoritativeWhenRequired(cnames))
            {
                throw new InvalidOperationException($"Unable to determine CNAME for {host} at {IpAddress} ({cnames.Header.ResponseCode}).");
            }
            var alias = cnames.Answers.CnameRecords().FirstOrDefault(record => MatchesOwner(record, host));
            if (alias != null)
            {
                var canonicalName = alias.CanonicalName.Value;
                var idn = new IdnMapping();
                canonicalName = canonicalName.ToLowerInvariant().Trim().TrimEnd('.');
                canonicalName = idn.GetAscii(canonicalName);
                // Only accept targets that are regular DNS names.
                if (!ExternalValue.IsDnsName(canonicalName))
                {
                    throw new InvalidOperationException($"CNAME for {host} at {IpAddress} does not point to a valid DNS name.");
                }
                return canonicalName;
            }
            return null;
        }
    }
}

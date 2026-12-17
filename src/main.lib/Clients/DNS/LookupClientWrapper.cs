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
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.DNS
{
    public class LookupClientWrapper
    {
        private readonly ILogService _log;
        private readonly LookupClientWrapper _system;
        private readonly IPAddress? _ipAddress;
        private readonly LookupClient _lookupClient;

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
            _lookupClient = new LookupClient(clientOptions);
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
            _lookupClient = new LookupClient(clientOptions);
            _log = logService;
            _system = system;
        }

        internal virtual Task<IDnsQueryResponse> QueryAsync(string host, QueryType type,
            CancellationToken cancellationToken = default) =>
            _lookupClient.QueryAsync(host, type, cancellationToken: cancellationToken);

        private bool IsAuthoritativeWhenRequired(IDnsQueryResponse response) =>
            ReferenceEquals(this, _system) || response.Header.HasAuthorityAnswer;

        private static bool MatchesOwner(DnsResourceRecord record, string host) =>
            record.DomainName.Value.TrimEnd('.').Equals(host.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);

        public async Task<IEnumerable<IPAddress>> GetNameServers(string host)
        {
            host = host.TrimEnd('.');
            _log.Debug("Querying name servers for {part} at {server}", host, IpAddress);
            var nsResponse = await QueryAsync(host, QueryType.NS);
            if (nsResponse.HasError)
            {
                _log.Verbose("Error from {server}: {message}", IpAddress, nsResponse.ErrorMessage);
            }
            // A recursive response may include the NS set of a CNAME target.
            // Only an exact delegation applies to this name.
            var nsRecords = nsResponse.Answers.NsRecords().Where(ns => MatchesOwner(ns, host));
            var cnameRecords = nsResponse.Answers.CnameRecords();
            if (!nsRecords.Any() && !cnameRecords.Any())
            {
                nsRecords = nsResponse.Authorities.OfType<NsRecord>().Where(ns => MatchesOwner(ns, host));
            }
            if (nsRecords.Any())
            {
                var nsHosts = nsRecords.Select(n => n.NSDName.Value);
                _log.Verbose("Found nsRecords: {nsRecord}", nsHosts);
                return GetIpAddresses(nsHosts);
            }
            return [];
        }

        private List<IPAddress> GetIpAddresses(IEnumerable<string> hosts)
        {
            var ret = new List<IPAddress>();    
            foreach (var nsRecord in hosts)
            {
                _log.Verbose("Querying IP for name server {nsRecord}", nsRecord);
                var aResponse = _system._lookupClient.Query(nsRecord, QueryType.A);
                var nameServerIp = aResponse.Answers.ARecords().FirstOrDefault()?.Address;
                if (nameServerIp != null)
                {
                    ret.Add(nameServerIp);
                    _log.Verbose("Name server IP {NameServerIpAddress} identified", nameServerIp);
                }
            }
            return ret;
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

        public async Task<IEnumerable<IPAddress>> GetIps(string host)
        {
            var ret = new List<IPAddress>();
            var ipv4 = await _lookupClient.QueryAsync(host, QueryType.A);
            if (ipv4.HasError)
            {
                _log.Verbose("Error from {server}: {message}", IpAddress, ipv4.ErrorMessage);
            }
            ret.AddRange(ipv4.Answers.ARecords().
                Where(aRecord => aRecord != null).
                Select(aRecord => aRecord.Address).
                Where(ip => ip != null).
                OfType<IPAddress>());
            var ipv6 = await _lookupClient.QueryAsync(host, QueryType.AAAA);
            if (ipv6.HasError)
            {
                _log.Verbose("Error from {server}: {message}", IpAddress, ipv6.ErrorMessage);
            }
            ret.AddRange(ipv6.Answers.AaaaRecords().
                Where(aRecord => aRecord != null).
                Select(aRecord => aRecord.Address).
                Where(ip => ip != null).
                OfType<IPAddress>());
            return ret;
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
                // The target is handed to validation plugins and scripts, so only
                // accept names that consist of regular host name characters.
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

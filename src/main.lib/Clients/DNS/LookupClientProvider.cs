// Modified by the FastACME project from simple-acme.
using DnsClient;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

namespace PKISharp.WACS.Clients.DNS
{
    public class LookupClientProvider
    {
        internal const int MaxAliases = 16;
        private readonly ConcurrentDictionary<string, IEnumerable<IPAddress>> _authoritativeNs;
        private readonly ConcurrentDictionary<string, string?> _cnames;
        private readonly ConcurrentDictionary<IPAddress, LookupClientWrapper> _lookupClients;
        private readonly LookupClientWrapper _systemClient;

        private readonly ILogService _log;
        private readonly ISettings _settings;
        private readonly DomainParseService _domainParser;

        public LookupClientProvider(
            DomainParseService domainParser,
            ILogService logService,
            ISettings settings)
        {
            _log = logService;
            _settings = settings;
            _domainParser = domainParser;
            _authoritativeNs = new ConcurrentDictionary<string, IEnumerable<IPAddress>>(StringComparer.OrdinalIgnoreCase);
            _cnames = new ConcurrentDictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            _lookupClients = new ConcurrentDictionary<IPAddress, LookupClientWrapper>();
            _systemClient = new LookupClientWrapper(_log, ParseDefaultClients());
        }

        /// <summary>
        /// Convert configured servers to a list of IP addresses
        /// </summary>
        /// <returns></returns>
        private List<IPAddress>? ParseDefaultClients()
        {
            var ret = new List<IPAddress>();
            var items = _settings.Validation.Dns.Servers;
            foreach (var item in items)
            {
                if (IPAddress.TryParse(item, out var ip))
                {
                    _log.Verbose("Adding {ip} as DNS server", ip);
                    ret.Add(ip);
                }
                else if (!string.IsNullOrEmpty(item))
                {
                    if (item.Equals("[System]", StringComparison.OrdinalIgnoreCase))
                    {
                        _log.Debug("Adding local system default as DNS server");
                        return null;
                    }
                    else
                    {
                        var tempClient = new LookupClient();
                        var queryResult = tempClient.GetHostEntry(item);
                        var address = queryResult.AddressList.FirstOrDefault();
                        if (address != null)
                        {
                            _log.Verbose("Adding {item} ({ip}) as DNS server", item, address);
                            ret.Add(address);
                        }
                        else
                        {
                            _log.Warning("IP for DNS server {item} could not be resolved", item);
                        }
                    }
                }
            }
            if (ret.Count == 0)
            {
                _log.Debug("Adding local system default as DNS server");
                return null;
            }
            return ret;
        }

        /// <summary>
        /// Get client for the default DNS servers
        /// </summary>
        /// <returns></returns>
        public LookupClientWrapper GetSystemClient() => _systemClient;

        public async Task<DnsLookupResult> GetAuthority(string domainName, bool followCnames = true, DnsLookupResult? from = null)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            while (true)
            {
                if (!seen.Add(domainName.TrimEnd('.')))
                {
                    throw new InvalidOperationException($"CNAME loop at {domainName}");
                }
                if (seen.Count > MaxAliases + 1)
                {
                    throw new InvalidOperationException($"CNAME chain exceeds {MaxAliases} aliases");
                }

                var result = await Produce(domainName, from);
                if (!followCnames)
                {
                    return result;
                }
                if (!_cnames.TryGetValue(domainName, out var cname))
                {
                    cname = await QueryCname(result);
                    _cnames.TryAdd(domainName, cname);
                }
                if (cname == null)
                {
                    return result;
                }
                if (!ExternalValue.IsDnsName(cname))
                {
                    throw new InvalidOperationException($"CNAME for {domainName} does not point to a valid DNS name");
                }
                _log.Verbose("Following CNAME from {domainName} to {cname}", domainName, cname);
                from = result;
                domainName = cname;
            }
        }

        /// <summary>
        /// Ask the name servers in turn until one of them gives a usable
        /// answer. A single unreachable or misconfigured server should not
        /// fail validation while another one can answer authoritatively.
        /// </summary>
        internal virtual async Task<string?> QueryCname(DnsLookupResult result)
        {
            Exception? failure = null;
            foreach (var server in result.Nameservers)
            {
                _log.Verbose("Query CNAME for {domainName} at {pickNs}", result.Domain, server.IpAddress);
                try
                {
                    return await server.GetCname(result.Domain);
                }
                catch (Exception ex) when (ex is InvalidOperationException or DnsResponseException)
                {
                    _log.Debug("Unable to determine CNAME for {domainName} at {pickNs}: {message}", result.Domain, server.IpAddress, ex.Message);
                    failure = ex;
                }
            }
            throw new InvalidOperationException($"Unable to determine CNAME for {result.Domain} at any of its name servers.", failure);
        }

        private async Task<IEnumerable<IPAddress>> GetNameServers(string domainName)
        {
            IEnumerable<IPAddress>? backup = null;
            try
            {
                // Example: _acme-challenge.sub.example.co.uk
                domainName = domainName.TrimEnd('.');

                // Subresult cache
                if (_authoritativeNs.TryGetValue(domainName, out var cached))
                {
                    return cached;
                }

                // Root domain is queried from the system client
                await _domainParser.Initialize();
                var rootDomain = _domainParser.GetRegisterableDomain(domainName);

                IEnumerable<IPAddress>? unverified;
                if (domainName.Equals(rootDomain, StringComparison.OrdinalIgnoreCase) || !domainName.Contains('.'))
                {
                    unverified = await _systemClient.GetNameServers(domainName);
                    if (!unverified.Any())
                    {
                        _log.Warning("Unable to find any name servers for {domainName}", domainName);
                        return unverified;
                    }
                }
                else
                {
                    // Get name servers from one level up, e.g. 
                    // if we are asked about a.b.c.d, we should
                    // get the name servers for b.c.d
                    var levelUp = string.Join('.', domainName.Split('.').Skip(1));
                    backup = await GetNameServers(levelUp);
                    var specifiedClient = !backup.Any() ? 
                        _systemClient : 
                        Produce(backup.First());
                    unverified = await specifiedClient.GetNameServers(domainName);
                }

                var verified = await ReachableServers(unverified, ip => Produce(ip).Connect(domainName));
                if (verified.Count == 0)
                {
                    if (unverified.Any())
                    {
                        // A delegated child has its own servers. Its parent cannot answer
                        // authoritatively, so leave this empty to use the configured resolver.
                        _log.Warning("Unable to contact name servers for {domainName}", domainName);
                    }
                    else
                    {
                        _log.Verbose("No specific name servers identified for {domainName}", domainName);
                        verified = backup?.ToList() ?? [];
                    }
                }
                _authoritativeNs.TryAdd(domainName, verified);
            }
            catch (Exception ex)
            {
                _log.Warning(ex, "Unexpected DNS error while checking {domainName}", domainName);
                _authoritativeNs.TryAdd(domainName, []);
            }
            return _authoritativeNs[domainName];
        }

        // Probe in parallel without letting a large delegation create unbounded work.
        // Preserve DNS order because the first reachable server handles CNAME lookups.
        internal static async Task<List<IPAddress>> ReachableServers(
            IEnumerable<IPAddress> candidates, Func<IPAddress, Task<bool>> probe)
        {
            var result = new List<IPAddress>();
            foreach (var batch in candidates.Distinct().Chunk(8))
            {
                var reachable = await Task.WhenAll(batch.Select(probe));
                result.AddRange(batch.Where((_, index) => reachable[index]));
            }
            return result;
        }

        /// <summary>
        /// Produce a new LookupClientWrapper or take a previously 
        /// cached one from the dictionary
        /// </summary>
        /// <param name="ip"></param>
        /// <returns></returns>
        private LookupClientWrapper Produce(IPAddress ip) => _lookupClients.GetOrAdd(ip, (ip) => new LookupClientWrapper(_log, ip, _systemClient));

        /// <summary>
        /// Produce a DnsLookupResult
        /// </summary>
        /// <param name="key"></param>
        /// <param name="parent"></param>
        /// <returns></returns>
        private async Task<DnsLookupResult> Produce(string key, DnsLookupResult? parent = null)
        {
            var clients = new List<LookupClientWrapper>();
            if (_settings.Validation.Dns.TryAuthoritativeServers)
            {
                var nameServers = await GetNameServers(key);
                clients.AddRange(nameServers.Select(Produce));
            }
            if (clients.Count == 0)
            {
                clients.Add(_systemClient);
            }
            return new(key, clients, parent);
        }
    }
}

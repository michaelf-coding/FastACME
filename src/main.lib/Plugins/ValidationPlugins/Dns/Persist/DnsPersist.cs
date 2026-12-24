using ACMESharp.Protocol.Resources;
using DnsClient;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Base.Factories;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Validate with a permanent TXT record that is bound to the ACME account.
    /// The record is published once by the user, so that renewals do not
    /// need access to the DNS zone.
    /// </summary>
    [IPlugin.Plugin<
        DnsPersistOptions, PluginOptionsFactory<DnsPersistOptions>,
        DnsPersistValidationCapability, WacsJsonPlugins>
        ("43b1c0c7-5b3c-4a2f-9a5e-0d6f4d1b7e92",
        "dns-persist", "Verify with a permanent TXT record that you create once",
        Name = "Persistent record")]
    internal class DnsPersist(
        LookupClientProvider dnsClient,
        DomainParseService domainParser,
        IInputService input,
        ILogService log,
        ISettings settings) : IValidationPlugin
    {
        /// <summary>
        /// Warn when a record expires within this period, because
        /// it may not outlive the next renewal.
        /// </summary>
        internal static readonly TimeSpan ExpiryWarning = TimeSpan.FromDays(90);

        private readonly ConcurrentBag<Pending> _pending = [];

        private sealed record Pending(ValidationContext Context, DnsPersistChallenge Challenge);

        public ParallelOperations Parallelism => ParallelOperations.Prepare | ParallelOperations.Answer | ParallelOperations.Reuse;

        public Task<AcmeChallenge?> SelectChallenge(List<AcmeChallenge> supportedChallenges) =>
            Task.FromResult(supportedChallenges.FirstOrDefault());

        public Task<bool> PrepareChallenge(ValidationContext context)
        {
            if (context.ChallengeDetails is not DnsPersistChallenge challenge)
            {
                throw new InvalidOperationException("Unexpected challenge type");
            }
            _pending.Add(new(context, challenge));
            return Task.FromResult(true);
        }

        /// <summary>
        /// Look for the records of the entire batch and have
        /// the user create all of the missing ones at once.
        /// </summary>
        public async Task Commit()
        {
            var policy = settings.Validation.Dns.PreValidation;
            var pending = _pending.ToList();
            if (pending.Count == 0)
            {
                return;
            }
            var interactive = pending.Any(p => p.Context.AuthorizationContext.Order.RunLevel.HasFlag(RunLevel.Interactive));
            if (!policy.Enabled)
            {
                if (interactive)
                {
                    await RequestRecords(pending);
                    await DnsValidation<DnsPersist>.WaitForPropagation(log, settings);
                }
                return;
            }

            var missing = await FindMissing(pending);
            if (missing.Count == 0)
            {
                return;
            }
            if (interactive)
            {
                await RequestRecords(missing);
                while ((missing = await FindMissing(missing)).Count > 0)
                {
                    input.CreateSpace();
                    input.Show(null, $"No valid record has been found yet for {Names(missing)}. Your DNS provider may need more time to publish the changes.");
                    var proceed = await input.ChooseFromMenu("How would you like to proceed?", [
                        Choice.Create<bool?>(null, "Retry check"),
                        Choice.Create<bool?>(true, "Ignore and continue"),
                        Choice.Create<bool?>(false, "Abort")
                    ]);
                    if (proceed == true)
                    {
                        break;
                    }
                    if (proceed == false)
                    {
                        throw new OperationCanceledException("Validation canceled.");
                    }
                }
                await DnsValidation<DnsPersist>.WaitForPropagation(log, settings);
                return;
            }

            for (var retry = 1; missing.Count > 0 && retry <= policy.RetryCount; retry++)
            {
                log.Information("Will retry in {s} seconds (retry {i}/{j})...", policy.RetryInterval, retry, policy.RetryCount);
                await Task.Delay(TimeSpan.FromSeconds(policy.RetryInterval));
                missing = await FindMissing(missing);
            }
            if (missing.Count == 0)
            {
                return;
            }
            foreach (var (name, value, _) in Records(missing))
            {
                log.Warning("Create a permanent TXT record {name} with content {value}", name, value);
            }
            if (policy.RequireSuccess)
            {
                throw new DnsPreValidationException([.. missing.Select(m =>
                    (m.Context, DnsPersistChallenge.RecordName(m.Challenge.Domain)))]);
            }
            log.Warning("DNS pre-validation failed. Proceeding because RequireSuccess is disabled.");
        }

        /// <summary>
        /// The records are supposed to stay in place
        /// </summary>
        public Task CleanUp()
        {
            _pending.Clear();
            return Task.CompletedTask;
        }

        /// <summary>
        /// Show the records to create and wait for confirmation
        /// </summary>
        private async Task RequestRecords(List<Pending> pending)
        {
            foreach (var (name, value, label) in Records(pending))
            {
                input.CreateSpace();
                input.Show("Domain", label);
                input.Show("Record", name);
                input.Show("Type", "TXT");
                input.Show("Content", $"\"{value}\"");
            }
            input.CreateSpace();
            input.Show("Note", "Keep these records in place, because every renewal needs them. Some DNS managers add quotes automatically. A single set is needed.");
            if (!await input.Wait("Please press <Enter> after you've created and verified the records"))
            {
                throw new OperationCanceledException("Record creation canceled.");
            }
        }

        /// <summary>
        /// A domain and its wildcard share one record
        /// </summary>
        private static IEnumerable<(string Name, string Value, string Label)> Records(List<Pending> pending) =>
            pending.GroupBy(p => p.Challenge.Domain).OrderBy(g => g.Key, StringComparer.Ordinal).Select(group =>
            {
                var challenge = group.First().Challenge;
                var wildcard = group.Any(p => p.Challenge.Wildcard || HasWildcard(p));
                return (DnsPersistChallenge.RecordName(challenge.Domain),
                    challenge.RecordValue(challenge.Domain, wildcard),
                    group.First().Context.Label);
            });

        // The wildcard may be handled separately from the domain itself.
        private static bool HasWildcard(Pending pending) =>
            pending.Context.AuthorizationContext.Order.Target.GetIdentifiers().OfType<DnsIdentifier>().Any(i =>
                i.Host.Punycode.Equals("*." + pending.Challenge.Domain, StringComparison.OrdinalIgnoreCase));

        private static string Names(IEnumerable<Pending> pending) =>
            string.Join(", ", pending.Select(p => p.Context.Label).Distinct());

        private async Task<List<Pending>> FindMissing(List<Pending> pending)
        {
            var results = await Task.WhenAll(pending.Select(async p => (Item: p, Found: await FindRecord(p))));
            return [.. results.Where(r => !r.Found).Select(r => r.Item)];
        }

        /// <summary>
        /// Look for a usable record at the domain itself first. After that look for
        /// a wildcard record at its parents, but not above the registrable domain.
        /// </summary>
        private async Task<bool> FindRecord(Pending pending)
        {
            var (context, challenge) = pending;
            challenge.AncestorDomain = null;
            await domainParser.Initialize();
            var root = domainParser.GetRegisterableDomain(challenge.Domain);
            var domain = challenge.Domain;
            while (true)
            {
                if (await HasRecord(context, challenge, domain))
                {
                    if (domain == challenge.Domain)
                    {
                        log.Information("[{identifier}] Found persistent validation record", context.Label);
                        return true;
                    }
                    challenge.AncestorDomain = domain;
                    log.Information("[{identifier}] Found persistent validation record at parent domain {domain}", context.Label, domain);
                    if (challenge.Format == DnsPersistFormat.AccountUri)
                    {
                        log.Information("[{identifier}] If the server does not accept the record of the parent domain, create {name} with content {value}",
                            context.Label, DnsPersistChallenge.RecordName(challenge.Domain), challenge.RecordValue(challenge.Domain, challenge.Wildcard));
                    }
                    return true;
                }
                var parent = domain[(domain.IndexOf('.') + 1)..];
                if (!parent.Contains('.') || domain.Equals(root, StringComparison.OrdinalIgnoreCase))
                {
                    log.Warning("[{identifier}] No valid persistent validation record found", context.Label);
                    return false;
                }
                domain = parent;
            }
        }

        /// <summary>
        /// Every name server that is consulted has to provide a usable record
        /// </summary>
        private async Task<bool> HasRecord(ValidationContext context, DnsPersistChallenge challenge, string domain)
        {
            var name = DnsPersistChallenge.RecordName(domain);
            if (!ExternalValue.IsDnsName(name))
            {
                return false;
            }
            try
            {
                // Servers follow aliases, regardless of our own substitution settings.
                dnsClient.ForgetAlias(name);
                var authority = await dnsClient.GetAuthority(name);
                var clients = new List<LookupClientWrapper>();
                if (settings.Validation.Dns.TryAuthoritativeServers)
                {
                    clients.AddRange(authority.Nameservers);
                }
                if (!settings.Validation.Dns.TryAuthoritativeServers || settings.Validation.Dns.PreValidation.CheckLocal)
                {
                    clients.Add(dnsClient.GetSystemClient());
                }
                var expiry = default(DateTimeOffset?);
                foreach (var client in clients.Distinct())
                {
                    var records = await client.GetTxtRecords(authority.Domain);
                    if (!Evaluate(context, challenge, domain, [.. records], out var until))
                    {
                        log.Debug("[{identifier}] [{ip}] No usable record at {name}", context.Label, client.IpAddress, name);
                        return false;
                    }
                    expiry = until < (expiry ?? DateTimeOffset.MaxValue) ? until : expiry;
                }
                if (expiry is { } date && date - DateTimeOffset.UtcNow < ExpiryWarning)
                {
                    log.Warning("[{identifier}] The record {name} expires on {date} and may not be valid for the next renewal", context.Label, name, input.FormatDate(date.LocalDateTime));
                }
                return clients.Count > 0;
            }
            catch (Exception ex) when (ex is InvalidOperationException or DnsResponseException or
                SocketException or TimeoutException or OperationCanceledException)
            {
                log.Warning("[{identifier}] Unable to look up {name}: {message}", context.Label, name, ex.Message);
                return false;
            }
        }

        /// <summary>
        /// Servers may rely on any of the valid records, so the one that lasts longest counts
        /// </summary>
        private bool Evaluate(ValidationContext context, DnsPersistChallenge challenge, string domain, List<string> records, out DateTimeOffset? persistUntil)
        {
            persistUntil = null;
            var found = false;
            var problems = new List<string>();
            foreach (var record in records)
            {
                var match = challenge.Match(record, domain, DateTimeOffset.UtcNow, out var until);
                if (match == DnsPersistMatch.Valid)
                {
                    persistUntil = !found || (persistUntil != null && (until == null || until > persistUntil)) ? until : persistUntil;
                    found = true;
                }
                else if (match != DnsPersistMatch.OtherIssuer)
                {
                    problems.Add(match switch
                    {
                        DnsPersistMatch.Malformed => "is not in the format that the server expects",
                        DnsPersistMatch.OtherAccount => "belongs to a different ACME account or account key",
                        DnsPersistMatch.MissingWildcardPolicy => "does not include policy=wildcard",
                        _ => "has passed its persistUntil date"
                    });
                }
            }
            if (!found)
            {
                foreach (var problem in problems.Distinct())
                {
                    log.Warning("[{identifier}] A record at {name} cannot be used because it {problem}", context.Label, DnsPersistChallenge.RecordName(domain), problem);
                }
            }
            return found;
        }
    }
}

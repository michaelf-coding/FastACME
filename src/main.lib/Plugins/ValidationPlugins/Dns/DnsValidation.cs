// Modified by the FastACME project from simple-acme.
using ACMESharp.Authorizations;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Context;
using PKISharp.WACS.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins
{
    // The provider committed its changes, but these individual TXT values did not propagate.
    internal sealed class DnsPreValidationException(IReadOnlyList<(ValidationContext Context, string Domain)> failures)
        : InvalidOperationException($"DNS pre-validation failed for {string.Join(", ", failures.Select(x => x.Domain))}.")
    {
        internal IReadOnlyList<(ValidationContext Context, string Domain)> Failures { get; } = failures;
    }

    /// <summary>
    /// Base implementation for DNS-01 validation plugins
    /// </summary>
    public abstract class DnsValidation<TPlugin>(
        LookupClientProvider dnsClient,
        ILogService log,
        ISettings settings) : Validation<Dns01ChallengeValidationDetails>
    {
        protected readonly LookupClientProvider _dnsClient = dnsClient;
        protected readonly ILogService _log = log;
        protected readonly ISettings _settings = settings;
        private readonly ConcurrentBag<DnsValidationRecord> _recordsCreated = new();
        private readonly List<DnsValidationRecord> _pendingDeletes = [];

        // Only providers that recheck ownership and guard against replay can retry a delete.
        protected virtual bool RetryFailedDeletes => false;
        protected virtual bool CanRetryDelete(Exception error) => RetryFailedDeletes;

        // Pause before the second attempt, so that a transient provider error can pass.
        internal TimeSpan DeleteRetryDelay { get; set; } = TimeSpan.FromSeconds(2);

        // Some providers update by identifier, independent of the resolved TXT owner.
        protected virtual bool RetryAtParent => true;

        /// <summary>
        /// Prepare to add a new DNS record
        /// </summary>
        /// <param name="context"></param>
        /// <param name="challenge"></param>
        /// <returns></returns>
        public override async Task<bool> PrepareChallenge(ValidationContext context, Dns01ChallengeValidationDetails challenge)
        {
            // Check for substitute domains
            var authority = await _dnsClient.GetAuthority(
                challenge.DnsRecordName,
                followCnames: _settings.Validation.Dns.Substitution.Enabled);

            var success = false;
            while (!success)
            {
                _log.Debug("[{identifier}] Attempting to create DNS record under {authority}...", context.Label, authority.Domain);
                var record = new DnsValidationRecord(context, authority, challenge.DnsRecordValue);
                success = await CreateRecord(record);
                if (!success)
                {
                    _log.Debug("[{identifier}] Failed to create record under {authority}", context.Label, authority.Domain);
                    if (!RetryAtParent || authority.From == null)
                    {
                        throw new InvalidOperationException($"[{context.Label}] Unable to prepare for challenge answer");
                    }
                    authority = authority.From;
                } 
                else
                {
                    _log.Information("[{identifier}] Prepared TXT record for {domain}", context.Label, record.Authority.Domain);
                    _recordsCreated.Add(record);
                }
            }
            return true;
        }

        /// <summary>
        /// Save pending changes and wait for DNS propagation.
        /// </summary>
        /// <returns></returns>
        public override sealed async Task Commit()
        {
            // Wait for changes to be saved
            await SaveChanges();

            // Verify that the record was created successfully and wait for possible
            // propagation/caching/TTL issues to resolve themselves naturally
            if (_recordsCreated.IsEmpty)
            {
                return;
            }
            if (_settings.Validation.Dns.PreValidation.Enabled)
            {
                var checks = await Task.WhenAll(_recordsCreated.Select(async record =>
                    (Record: record, Passed: await ValidateRecord(record))));
                var failed = checks.Where(x => !x.Passed).Select(x =>
                    (x.Record.Context, x.Record.Authority.Domain)).ToArray();
                if (failed.Length > 0)
                {
                    if (failed.Length < checks.Length)
                    {
                        await WaitForPropagation(_log, _settings);
                    }
                    throw new DnsPreValidationException(failed);
                }
            }
            await WaitForPropagation(_log, _settings);
        }

        internal static Task WaitForPropagation(ILogService log, ISettings settings)
        {
            var seconds = settings.Validation.Dns.PropagationDelay;
            if (seconds <= 0)
            {
                return Task.CompletedTask;
            }
            log.Information("Waiting {n} seconds for global DNS propagation...", seconds);
            return Task.Delay(TimeSpan.FromSeconds(seconds));
        }

        /// <summary>
        /// Typically the changes will already be saved by 
        /// PrepareChallenge, but for those plugins that support
        /// parallel operation, this may be overridden to handle
        /// persistance
        /// </summary>
        /// <returns></returns>
        public virtual Task SaveChanges() => Task.CompletedTask;

        /// <summary>
        /// Check the TXT value from all known authoritative DNS servers
        /// </summary>
        /// <param name="record"></param>
        /// <returns></returns>
        protected async Task<bool> PreValidate(DnsValidationRecord record)
        {
            var success = 0;
            var testClients = new List<LookupClientWrapper>();
            try
            {
                _log.Debug("[{identifier}] Checking DNS propagation...", record.Context.Label);
                    
                if (_settings.Validation.Dns.TryAuthoritativeServers)
                {
                    testClients.AddRange(record.Authority.Nameservers);
                }
                if (!_settings.Validation.Dns.TryAuthoritativeServers ||_settings.Validation.Dns.PreValidation.CheckLocal)
                {
                    testClients.Add(_dnsClient.GetSystemClient());
                }
                // De-duplicate the list of clients, because the Nameservers property may
                // also contain the system client, if we were not allowed or able to connect
                // to the authoritative servers.
                testClients = [.. testClients.Distinct()];

                foreach (var client in testClients)
                {
                    _log.Debug("[{identifier}] [{ip}] Getting TXT records...", record.Context.Label, client.IpAddress);
                    var answers = await QueryTxt(client, record.Authority.Domain);
                    if (!answers.Any())
                    {
                        _log.Warning("[{identifier}] [{ip}] No TXT records found", record.Context.Label, client.IpAddress);
                        continue;
                    }
                    if (!answers.Contains(record.Value))
                    {
                        _log.Warning("[{identifier}] [{ip}] Incorrect TXT record(s) found", record.Context.Label, client.IpAddress);
                        continue;
                    }
                    _log.Debug("[{identifier}] [{ip}] looks good", record.Context.Label, client.IpAddress);
                    success++;
                }
            }
            catch (Exception ex)
            {
                _log.Error(ex, "[{identifier}] Preliminary validation failed", record.Context.Label);
                return false;
            }
            if (success > 0 && success == testClients.Count)
            {
                _log.Information("[{identifier}] Preliminary validation succeeded", record.Context.Label);
                return true;
            }
            if (success >= 1)
            {
                _log.Information("[{identifier}] Preliminary validation failed on {n}/{m} nameservers", record.Context.Label, testClients.Count - success, testClients.Count);
            } 
            else
            {
                _log.Information("[{identifier}] Preliminary validation failed on all nameservers", record.Context.Label);
            }
            return false;
        }

        internal virtual Task<IEnumerable<string>> QueryTxt(LookupClientWrapper client, string domain) =>
            client.GetTxtRecords(domain);

        public override sealed async Task CleanUp()
        {
            var failures = new List<Exception>();
            var failedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // Failed deletes belong to cleanup only. A later batch must not pre-validate them.
            var records = _pendingDeletes.Concat(_recordsCreated).ToArray();
            _pendingDeletes.Clear();
            _recordsCreated.Clear();
            var retries = new List<DnsValidationRecord>();
            foreach (var record in records)
            {
                try
                {
                    await DeleteRecord(record);
                    _log.Debug("[{identifier}] Completed DNS cleanup step for {domain}", record.Context.Label, record.Authority.Domain);
                }
                catch (Exception ex) when (CanRetryDelete(ex))
                {
                    _log.Debug("[{identifier}] DNS cleanup for {domain} will be retried: {message}", record.Context.Label, record.Authority.Domain, ex.Message);
                    retries.Add(record);
                }
                catch (Exception ex)
                {
                    failedNames.Add(record.Authority.Domain);
                    failures.Add(ex);
                }
            }
            if (retries.Count > 0)
            {
                // Most plugins are created once per authorization, so a later
                // cleanup call on this instance cannot be relied upon. Retry here
                // and keep the record pending only for instances that are reused.
                await Task.Delay(DeleteRetryDelay);
                foreach (var record in retries)
                {
                    try
                    {
                        await DeleteRecord(record);
                        _log.Debug("[{identifier}] Completed DNS cleanup step for {domain}", record.Context.Label, record.Authority.Domain);
                    }
                    catch (Exception ex)
                    {
                        if (CanRetryDelete(ex))
                        {
                            _pendingDeletes.Add(record);
                        }
                        failedNames.Add(record.Authority.Domain);
                        failures.Add(ex);
                    }
                }
            }
            try
            {
                await Finalize();
            }
            catch (Exception ex)
            {
                failures.Add(ex);
            }
            if (failures.Count != 0)
            {
                // RenewalValidator logs the aggregate once, including the provider's instructions.
                var names = failedNames.Count == 0 ? "the affected TXT records" : string.Join(", ", failedNames);
                throw new AggregateException($"DNS cleanup was incomplete. Check {names}.", failures);
            }
            _log.Debug("DNS cleanup finished");
        }

        /// <summary>
        /// Typically the changes will already be undone by 
        /// Finalize, but for those plugins that support
        /// parallel operation, this may be overridden 
        /// </summary>
        /// <returns></returns>
        public virtual Task Finalize() => Task.CompletedTask;

        /// <summary>
        /// Return false only when strict TXT validation has exhausted its retries.
        /// </summary>
        /// <param name="record"></param>
        /// <returns></returns>
        private async Task<bool> ValidateRecord(DnsValidationRecord record)
        {
            var policy = _settings.Validation.Dns.PreValidation;
            for (var retry = 0; ; retry++)
            {
                if (await PreValidate(record))
                {
                    return true;
                }
                if (retry >= policy.RetryCount)
                {
                    if (policy.RequireSuccess)
                    {
                        return false;
                    }
                    _log.Warning("[{identifier}] DNS pre-validation failed. Proceeding because RequireSuccess is disabled.", record.Context.Label);
                    return true;
                }
                _log.Information("[{identifier}] Will retry in {s} seconds (retry {i}/{j})...", record.Context.Label, policy.RetryInterval, retry + 1, policy.RetryCount);
                await Task.Delay(TimeSpan.FromSeconds(policy.RetryInterval));
            }
        }

        /// <summary>
        /// Delete validation record
        /// </summary>
        /// <param name="recordName">Name of the record</param>
        public virtual Task DeleteRecord(DnsValidationRecord record) => Task.CompletedTask;

        /// <summary>
        /// Create validation record
        /// </summary>
        /// <param name="recordName">Name of the record</param>
        /// <param name="token">Contents of the record</param>
        public abstract Task<bool> CreateRecord(DnsValidationRecord record);

        /// <summary>
        /// Match DNS zone to use from a list of all zones
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="candidates"></param>
        /// <param name="recordName"></param>
        /// <returns></returns>
        public T? FindBestMatch<T>(Dictionary<string, T> candidates, string recordName) where T: class
        {
            recordName = recordName.TrimEnd('.');
            // Matching zones are suffixes of the same name, so the longest is most specific.
            var best = candidates.Keys
                .Where(key => InZone(key.TrimEnd('.'), recordName))
                .MaxBy(key => key.TrimEnd('.').Length);
            if (best == null)
            {
                _log.Error("No match found");
                return null;
            }
            _log.Debug("Picked {name} as best match", best);
            return candidates[best];
        }

        private static bool InZone(string zone, string name) =>
            zone.Length > 0 && (name.Equals(zone, StringComparison.OrdinalIgnoreCase) ||
                name.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase));

        /// <summary>
        /// Translate full host name to zone relative name
        /// 
        /// recordName: _acme-challenge.sub.domain.com
        /// zone: domain.com
        /// return: _acme-challenge.sub
        /// 
        /// recordName: domain.com
        /// zone: domain.com
        /// return: @
        /// </summary>
        /// <param name="zone"></param>
        /// <param name="recordName"></param>
        /// <returns></returns>
        public static string RelativeRecordName(string zone, string recordName)
        {
            zone = zone.TrimEnd('.');
            recordName = recordName.TrimEnd('.');
            if (!InZone(zone, recordName))
            {
                throw new InvalidOperationException($"Cannot create {recordName} in zone {zone}");
            }
            return recordName.Length == zone.Length ? "@" : recordName[..^(zone.Length + 1)];
        }

        /// <summary>
        /// Keep track of which records are created, so that they can be deleted later
        /// </summary>
        public class DnsValidationRecord(ValidationContext context, DnsLookupResult authority, string value)
        {
            public ValidationContext Context { get; } = context;
            public DnsLookupResult Authority { get; } = authority;
            public string Value { get; } = value;
        }
    }

    public abstract class DnsValidation<TPlugin, TClient>(LookupClientProvider dnsClient, ILogService log, ISettings settings, IProxyService proxy) : 
        DnsValidation<TPlugin>(dnsClient, log, settings), IDisposable 
        where TClient: class
    {
        protected IProxyService _proxy = proxy;

        private readonly object _clientLock = new();
        private Task<HttpClient>? _httpClient;

        protected Task<HttpClient> GetHttpClient()
        {
            lock (_clientLock)
            {
                if (_httpClient == null || _httpClient.IsFaulted || _httpClient.IsCanceled)
                {
                    _httpClient = _proxy.GetSensitiveHttpClient();
                }
                return _httpClient;
            }
        }

        private Task<TClient>? _cachedClient;
        protected Task<TClient> GetClient()
        {
            // Parallel challenges must share one provider's pending changes and ownership.
            lock (_clientLock)
            {
                if (_cachedClient == null || _cachedClient.IsFaulted || _cachedClient.IsCanceled)
                {
                    _cachedClient = InitializeClient();
                }
                return _cachedClient;
            }
        }

        private async Task<TClient> InitializeClient()
        {
            var client = await CreateClient(await GetHttpClient());
            _log.Debug("Client of type {x} created", typeof(TClient).Name);
            return client;
        }

        protected internal abstract Task<TClient> CreateClient(HttpClient httpClient);

        public void Dispose()
        {
            if (_cachedClient is { IsCompletedSuccessfully: true } && _cachedClient.Result is IDisposable disposable)
            {
                _log.Debug("Client of type {x} disposed", typeof(TClient).Name);
                disposable?.Dispose();
            }
            if (_httpClient is { IsCompletedSuccessfully: true })
            {
                _httpClient.Result.Dispose();
            }
            GC.SuppressFinalize(this);
        }
    }
}

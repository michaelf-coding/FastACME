using Amazon.Route53;
using Amazon.Route53.Model;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    internal sealed class Route53ZoneChanges(IAmazonRoute53 client, ILogService log, string zone)
    {
        private readonly Dictionary<string, HashSet<string>> _pending = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, HashSet<string>> _added = new(StringComparer.OrdinalIgnoreCase);

        // Route 53 normally reports INSYNC within a minute. A change that stays
        // PENDING must not block the renewal run indefinitely.
        internal TimeSpan PropagationTimeout { get; init; } = TimeSpan.FromMinutes(5);
        internal TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(2);

        internal void Add(string name, string token) =>
            ValuesFor(_pending, name.TrimEnd('.')).Add($"\"{token}\"");

        private static HashSet<string> ValuesFor(Dictionary<string, HashSet<string>> records, string name)
        {
            if (!records.TryGetValue(name, out var values))
            {
                values = [];
                records.Add(name, values);
            }
            return values;
        }

        internal async Task SaveChanges()
        {
            var change = await Update(_pending, remove: false);
            _pending.Clear();
            if (change == null || change.Status == ChangeStatus.INSYNC)
            {
                return;
            }

            log.Information("Waiting for DNS changes propagation");
            var request = new GetChangeRequest(change.Id);
            var waited = Stopwatch.StartNew();
            using var deadline = new CancellationTokenSource(PropagationTimeout);
            try
            {
                while (change.Status == ChangeStatus.PENDING)
                {
                    // A delayed timer or a non-cooperative SDK must not turn a late response into success.
                    if (waited.Elapsed >= PropagationTimeout)
                    {
                        throw Timeout();
                    }
                    var result = await client.GetChangeAsync(request, deadline.Token).WaitAsync(deadline.Token);
                    if (waited.Elapsed >= PropagationTimeout || deadline.IsCancellationRequested)
                    {
                        throw Timeout();
                    }
                    change = result.ChangeInfo;
                    if (change.Status == ChangeStatus.PENDING)
                    {
                        await Task.Delay(PollInterval, deadline.Token);
                    }
                }
            }
            catch (OperationCanceledException ex) when (deadline.IsCancellationRequested)
            {
                throw Timeout(ex);
            }
            if (change.Status != ChangeStatus.INSYNC)
            {
                throw new InvalidOperationException($"Could not confirm propagation in Route 53 zone {zone}.");
            }

            TimeoutException Timeout(Exception? inner = null) =>
                new($"Route 53 did not confirm propagation in zone {zone} within {PropagationTimeout.TotalSeconds:0.###} seconds.", inner);
        }

        internal async Task CleanUp()
        {
            _pending.Clear();
            if (_added.Count > 1)
            {
                try
                {
                    await Update(_added, remove: true);
                    _added.Clear();
                    return;
                }
                catch (Exception ex) when (ex is InvalidChangeBatchException or InvalidOperationException)
                {
                    log.Warning("Retrying Route 53 cleanup individually for records in zone {zone}", zone);
                }
            }

            // A name that has switched to a routing policy or become protected should
            // not prevent cleanup of the other names in this zone.
            var errors = new List<Exception>();
            foreach (var record in _added.ToArray())
            {
                try
                {
                    await Update([record], remove: true);
                    _added.Remove(record.Key);
                }
                catch (Exception ex)
                {
                    errors.Add(ex);
                }
            }
            if (errors.Count > 0)
            {
                throw new AggregateException($"Failed to clean up TXT records in Route 53 zone {zone}", errors);
            }
        }

        private async Task<ChangeInfo?> Update(IEnumerable<KeyValuePair<string, HashSet<string>>> records, bool remove)
        {
            for (var attempt = 0; ; attempt++)
            {
                var changes = new List<Change>();
                var additions = new Dictionary<string, List<string>>();
                foreach (var (name, values) in records)
                {
                    var current = await FindRecordSet(name);
                    var replacement = current?.ResourceRecords?.ToList() ?? [];
                    if (remove)
                    {
                        if (replacement.RemoveAll(record => values.Contains(record.Value)) == 0)
                        {
                            continue;
                        }
                    }
                    else
                    {
                        var missing = values.Except(replacement.Select(record => record.Value)).ToList();
                        if (missing.Count == 0)
                        {
                            continue;
                        }
                        additions.Add(name, missing);
                        replacement.AddRange(missing.Select(value => new ResourceRecord(value)));
                    }

                    // Route 53 requires an exact match for DELETE and applies the
                    // entire batch atomically. CREATE also fails if a set appeared.
                    if (current != null)
                    {
                        changes.Add(new Change(ChangeAction.DELETE, current));
                    }
                    if (replacement.Count > 0)
                    {
                        changes.Add(new Change(ChangeAction.CREATE, new ResourceRecordSet
                        {
                            Name = current?.Name ?? name,
                            Type = RRType.TXT,
                            TTL = current?.TTL ?? 1L,
                            ResourceRecords = replacement
                        }));
                    }
                }

                if (changes.Count == 0)
                {
                    return null;
                }
                try
                {
                    var result = await client.ChangeResourceRecordSetsAsync(
                        new ChangeResourceRecordSetsRequest(zone, new ChangeBatch(changes)));
                    var change = result.ChangeInfo;
                    if (string.IsNullOrWhiteSpace(change?.Id) ||
                        (change.Status != ChangeStatus.PENDING && change.Status != ChangeStatus.INSYNC))
                    {
                        throw new InvalidDataException("Missing or invalid Route 53 change confirmation.");
                    }
                    // Track ownership as soon as the batch is accepted, even if
                    // propagation or another hosted zone subsequently fails.
                    foreach (var (name, values) in additions)
                    {
                        ValuesFor(_added, name).UnionWith(values);
                    }
                    return change;
                }
                catch (Exception ex) when (attempt < 2 && ex is InvalidChangeBatchException or PriorRequestNotCompleteException)
                {
                    // Another writer may have changed a set. Re-read every name
                    // and recompute which values are ours on the next attempt.
                    await Task.Delay(250 << attempt);
                }
                catch (AmazonRoute53Exception ex) when (ex is InvalidChangeBatchException or PriorRequestNotCompleteException ||
                    ((int)ex.StatusCode is >= 400 and < 500 && ex.StatusCode != HttpStatusCode.RequestTimeout))
                {
                    throw;
                }
                catch (Exception ex) when (remove)
                {
                    // The deletion may have completed. Never replay it against a
                    // later writer's identical value, even in per-owner fallback.
                    foreach (var record in records.ToArray())
                    {
                        _added.Remove(record.Key);
                    }
                    throw new IOException($"Route 53 did not confirm cleanup in zone {zone}. Check the TXT records manually.", ex);
                }
            }
        }

        private async Task<ResourceRecordSet?> FindRecordSet(string name)
        {
            var response = await client.ListResourceRecordSetsAsync(new ListResourceRecordSetsRequest
            {
                HostedZoneId = zone,
                StartRecordName = name,
                StartRecordType = RRType.TXT,
                MaxItems = "2"
            });
            // The API returns the next record in sort order if this name or type is absent.
            var matches = (response.ResourceRecordSets ?? []).Where(set =>
                set.Type == RRType.TXT && name.Equals(set.Name.TrimEnd('.'), StringComparison.OrdinalIgnoreCase)).ToList();
            if (matches.Count == 0)
            {
                return null;
            }
            var current = matches[0];
            if (matches.Count > 1 || current.SetIdentifier != null || current.AliasTarget != null ||
                current.HealthCheckId != null || current.TrafficPolicyInstanceId != null ||
                current.MultiValueAnswer == true || current.Weight != null || current.Region != null ||
                current.Failover != null || current.GeoLocation != null || current.GeoProximityLocation != null ||
                current.CidrRoutingConfig != null || current.AZAffinity != null ||
                current.TTL is null or < 0 || current.ResourceRecords is not { Count: > 0 } ||
                current.ResourceRecords.Any(record => string.IsNullOrEmpty(record.Value)))
            {
                throw new InvalidOperationException($"Route 53 requires a simple TXT record set at {name}.");
            }
            return current;
        }
    }
}

using System;
using System.Collections.Generic;
using System.Linq;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Host limits for remote renewals, per renewal ID: one attempt per 10 minutes, six
/// attempts per 24 hours and one forced renewal per 24 hours. An attempt that never
/// started is released and does not count. Updates and rollbacks have an empty renewal ID and
/// share the same attempt limits.
/// </summary>
internal static class RenewalLimits
{
    internal static readonly TimeSpan ForcedInterval = TimeSpan.FromHours(24);
    internal static readonly TimeSpan AttemptSpacing = TimeSpan.FromMinutes(10);
    internal static readonly TimeSpan AttemptWindow = TimeSpan.FromHours(24);
    internal const int MaxAttemptsPerWindow = 6;
    internal const int MaxEntries = 4096;

    /// <summary>
    /// Drop expired entries and record the attempt when the limits allow it. Returns false
    /// when the command is rate limited. The returned maps are new copies in both cases.
    /// </summary>
    internal static bool TryStart(ManagedCommand command, DateTimeOffset now,
        IReadOnlyDictionary<string, DateTimeOffset[]> attempts, IReadOnlyDictionary<string, DateTimeOffset> forced,
        out Dictionary<string, DateTimeOffset[]> nextAttempts, out Dictionary<string, DateTimeOffset> nextForced)
    {
        nextAttempts = attempts
            .Select(a => (a.Key, Times: a.Value.Where(t => (now - t).Duration() < AttemptWindow).ToArray()))
            .Where(a => a.Times.Length > 0)
            .ToDictionary(a => a.Key, a => a.Times, StringComparer.Ordinal);
        nextForced = forced.Where(f => (now - f.Value).Duration() < ForcedInterval)
            .ToDictionary(f => f.Key, f => f.Value, StringComparer.Ordinal);
        var previous = nextAttempts.GetValueOrDefault(command.RenewalId) ?? [];
        bool limited = previous.Length >= MaxAttemptsPerWindow ||
            previous.Any(t => (now - t).Duration() < AttemptSpacing) ||
            (previous.Length == 0 && nextAttempts.Count >= MaxEntries);
        if (command.Force)
        {
            limited |= nextForced.ContainsKey(command.RenewalId) || nextForced.Count >= MaxEntries;
        }
        if (limited)
        {
            return false;
        }
        nextAttempts[command.RenewalId] = [.. previous, now];
        if (command.Force)
        {
            nextForced[command.RenewalId] = now;
        }
        return true;
    }

    /// <summary>Remove the attempt that started at <paramref name="started"/>, because nothing ran.</summary>
    internal static void Release(ManagedCommand command, DateTimeOffset started,
        Dictionary<string, DateTimeOffset[]> attempts, Dictionary<string, DateTimeOffset> forced)
    {
        var remaining = (attempts.GetValueOrDefault(command.RenewalId) ?? []).Where(t => t != started).ToArray();
        if (remaining.Length == 0)
        {
            attempts.Remove(command.RenewalId);
        }
        else
        {
            attempts[command.RenewalId] = remaining;
        }
        if (command.Force)
        {
            forced.Remove(command.RenewalId);
        }
    }
}

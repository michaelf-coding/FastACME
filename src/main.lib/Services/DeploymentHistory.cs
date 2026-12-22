using PKISharp.WACS.DomainObjects;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PKISharp.WACS.Services;

/// <summary>Fold successful deployments and removals independently of cache age and file names.</summary>
internal sealed class DeploymentHistory(bool forInstallation = false)
{
    private readonly Dictionary<string, string?[]> _installed = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _revoked = new(StringComparer.OrdinalIgnoreCase);

    private static DeploymentHistory Read(IEnumerable<RenewResult> history, bool forInstallation = false)
    {
        var state = new DeploymentHistory(forInstallation);
        foreach (var entry in history.OrderBy(h => DueDateRuntimeService.Utc(h.Date)))
        {
            state.Apply(entry);
        }
        return state;
    }

    internal static string? Current(IEnumerable<RenewResult> history, string orderKey, bool forInstallation = false) =>
        Read(history, forInstallation)._installed.TryGetValue(orderKey, out var leaves) && leaves.Length == 1 ? leaves[0] : null;

    internal static bool WasRevoked(IEnumerable<RenewResult> history, string thumbprint) =>
        history.Any(h => h.OrderResultsJson?.Any(o => o.Revoked == true) == true) &&
        Read(history)._revoked.Contains(thumbprint);

    internal HashSet<string> Thumbprints() => new(_installed.Values.SelectMany(x => x).Select(x =>
        !string.IsNullOrWhiteSpace(x) ? x : throw new InvalidDataException("A successful order has no fingerprint.")),
        StringComparer.OrdinalIgnoreCase);

    internal void Apply(RenewResult entry)
    {
        if (entry.OrderResultsJson == null)
        {
            if (entry.Success == true)
            {
                // Legacy successes replaced all orders. Multiple additional leaves
                // cannot be attributed to individual order names for revocation.
                _installed.Clear();
                _installed.Add("main", [entry.Thumbprints.FirstOrDefault()]);
                if (entry.Thumbprints.Count > 1)
                {
                    _installed.Add("legacy", [.. entry.Thumbprints.Skip(1)]);
                }
            }
            return;
        }

        foreach (var order in entry.OrderResultsJson)
        {
            if (string.IsNullOrWhiteSpace(order.Name))
            {
                throw new InvalidDataException("Missing order name.");
            }
            if (order.Missing == true)
            {
                _installed.Remove(order.Name);
            }
            else if (order.Revoked == true)
            {
                // Revocation does not change live bindings. Only a successful
                // replacement or missing order retires the installer's reference.
                if (forInstallation) { continue; }
                if (!string.IsNullOrWhiteSpace(order.Thumbprint))
                {
                    _revoked.Add(order.Thumbprint);
                    if (_installed.TryGetValue(order.Name, out var leaves))
                    {
                        _installed[order.Name] = [.. leaves.Where(leaf =>
                            !string.Equals(leaf, order.Thumbprint, StringComparison.OrdinalIgnoreCase))];
                    }
                }
                else if (_installed.Remove(order.Name, out var previous))
                {
                    // Older revocations recorded just the order name.
                    _revoked.UnionWith(previous.OfType<string>());
                }
            }
            else if (order.Success == true)
            {
                // A sibling may fail even though this order was installed.
                _installed[order.Name] = [order.Thumbprint];
            }
            else if (entry.Success == true)
            {
                throw new InvalidDataException("Incomplete order history.");
            }
        }
    }
}

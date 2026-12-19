// Modified by the FastACME project from simple-acme.
using Azure;
using Azure.ResourceManager.Dns;
using Azure.ResourceManager.Dns.Models;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns;

/// <summary>
/// Tracks one batch of changes at a single TXT owner. Never replay a snapshot of the set.
/// </summary>
internal sealed class AzureTxtRecordSet(DnsTxtRecordCollection records, string name)
{
    public HashSet<string> Requested { get; } = [];
    private readonly HashSet<string> _created = [];
    private bool _createdSet;

    public async Task Commit()
    {
        try
        {
            await Change(Requested, add: true);
        }
        finally
        {
            Requested.Clear();
        }
    }

    public Task CleanUp() => Change(_created, add: false);

    private async Task<DnsTxtRecordResource?> Read()
    {
        try
        {
            var response = await records.GetAsync(name);
            Validate(response.Value.Data);
            return response.Value;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
    }

    private void Validate(DnsTxtRecordData data)
    {
        if (!string.Equals(data.Name, name, StringComparison.OrdinalIgnoreCase) ||
            data.TtlInSeconds is null or < 0 || string.IsNullOrWhiteSpace(data.ETag?.ToString()) || data.ETag == ETag.All ||
            data.DnsTxtRecords.Any(txt => txt.Values.Count == 0 || txt.Values.Any(v => v == null)))
        {
            throw new InvalidOperationException($"Incomplete Azure DNS TXT record set for {name}");
        }
    }

    private static IEnumerable<string> Values(DnsTxtRecordData data) =>
        data.DnsTxtRecords.Select(txt => string.Concat(txt.Values));

    private async Task Change(HashSet<string> values, bool add)
    {
        if (values.Count == 0)
        {
            return;
        }

        for (var attempt = 1; ; attempt++)
        {
            var current = await Read();
            var data = current?.Data ?? new DnsTxtRecordData { TtlInSeconds = 60 };
            var changes = add ? values.Except(Values(data)).ToArray() : values.Intersect(Values(data)).ToArray();
            if (changes.Length == 0)
            {
                return;
            }
            if (add)
            {
                foreach (var value in changes)
                {
                    data.DnsTxtRecords.Add(new DnsTxtRecordInfo { Values = { value } });
                }
            }
            else
            {
                foreach (var value in changes)
                {
                    var txt = data.DnsTxtRecords.First(t => string.Concat(t.Values) == value);
                    data.DnsTxtRecords.Remove(txt);
                }
            }

            try
            {
                if (!add && current != null && _createdSet && data.DnsTxtRecords.Count == 0 && data.Metadata.Count == 0)
                {
                    await current.DeleteAsync(WaitUntil.Completed, ifMatch: data.ETag);
                    return;
                }

                var saved = await records.CreateOrUpdateAsync(WaitUntil.Completed, name, data,
                    ifMatch: data.ETag, ifNoneMatch: current == null ? "*" : null);
                var result = saved.Value.Data;
                Validate(result);
                if (!Values(result).ToHashSet().SetEquals(Values(data)))
                {
                    throw new InvalidOperationException($"Azure DNS did not confirm the TXT changes for {name}");
                }
                if (add)
                {
                    _created.UnionWith(changes);
                    _createdSet = current == null;
                }
                return;
            }
            catch (RequestFailedException ex) when (attempt < 3 && ex.Status is 409 or 412)
            {
                // A concurrent writer won. Recalculate both the change and ownership from a fresh GET.
            }
        }
    }
}

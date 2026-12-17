// Modified by the FastACME project from simple-acme.
using Google;
using Google.Apis.Dns.v1;
using Google.Apis.Dns.v1.Data;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    internal sealed class CloudDnsService(DnsService client) : IDisposable
    {
        internal sealed record TxtRecord(string Project, string ZoneId, string Name, string Value);
        internal sealed class UnconfirmedChangeException(Exception? inner = null) :
            InvalidOperationException("Google Cloud DNS did not confirm the change. Check the TXT record manually.", inner) { }

        public void Dispose() => client.Dispose();

        public async Task<IList<ManagedZone>> GetManagedZones(string projectId)
        {
            var allZones = new List<ManagedZone>();
            string? pageToken = null;
            do
            {
                var request = client.ManagedZones.List(projectId);
                request.PageToken = pageToken;
                var response = await request.ExecuteAsync();
                if (response.ManagedZones != null)
                {
                    allZones.AddRange(response.ManagedZones);
                }
                pageToken = response.NextPageToken;
            } while (!string.IsNullOrEmpty(pageToken));
            return allZones;
        }

        private async Task<ResourceRecordSet?> GetTxtRecord(TxtRecord record)
        {
            try
            {
                var current = await client.ResourceRecordSets.Get(record.Project, record.ZoneId, record.Name, "TXT").ExecuteAsync();
                if (current?.Type != "TXT" || !string.Equals(current.Name, record.Name, StringComparison.OrdinalIgnoreCase) ||
                    current.RoutingPolicy != null || current.Ttl is null or < 0 ||
                    current.Rrdatas is not { Count: > 0 } || current.Rrdatas.Any(string.IsNullOrWhiteSpace))
                {
                    throw new InvalidOperationException("Expected a static Google Cloud DNS TXT record set");
                }
                return current;
            }
            catch (GoogleApiException ex) when (ex.HttpStatusCode == HttpStatusCode.NotFound)
            {
                return null;
            }
        }

        // Cloud DNS applies the change atomically only if the deletion matches the complete current set.
        // Return true only for an acknowledged change, never for a value already present on a read.
        internal async Task<bool> ChangeTxtRecord(TxtRecord record, bool add)
        {
            var quoted = $"\"{record.Value}\"";
            for (var attempt = 1; ; attempt++)
            {
                var current = await GetTxtRecord(record);
                var values = current?.Rrdatas.ToList() ?? [];
                if (add)
                {
                    if (values.Contains(quoted) || values.Contains(record.Value))
                    {
                        return false;
                    }
                    values.Add(quoted);
                }
                else if (!values.Remove(quoted))
                {
                    return false;
                }

                var change = new Change
                {
                    Deletions = current == null ? [] : [current],
                    Additions = values.Count == 0 ? [] : [new ResourceRecordSet
                    {
                        Name = record.Name,
                        Type = "TXT",
                        Ttl = current?.Ttl ?? 0,
                        Rrdatas = values
                    }]
                };
                Change result;
                try
                {
                    result = await client.Changes.Create(change, record.Project, record.ZoneId).ExecuteAsync();
                }
                catch (GoogleApiException ex) when (attempt < 3 &&
                    ex.HttpStatusCode is HttpStatusCode.Conflict or HttpStatusCode.PreconditionFailed)
                {
                    // A concurrent writer changed or created the set. Rebuild from a fresh read.
                    continue;
                }
                catch (GoogleApiException ex) when ((int)ex.HttpStatusCode is >= 400 and < 500 &&
                    ex.HttpStatusCode != HttpStatusCode.RequestTimeout)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    throw new UnconfirmedChangeException(ex);
                }
                if (string.IsNullOrWhiteSpace(result?.Id) || result.Status is not ("pending" or "done"))
                {
                    throw new UnconfirmedChangeException();
                }
                return true;
            }
        }
    }
}

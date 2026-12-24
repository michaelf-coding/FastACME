// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.DomainObjects;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    internal interface IRenewalStoreBackend
    {
        // Backends that keep an in-memory snapshot must discard it after another process may have written.
        void InvalidateCache() { }
        // IDs reserved by duplicate or unreadable files in the latest snapshot.
        IReadOnlyCollection<string> UnavailableIds => [];
        // Used to disambiguate overlapping renewal and order names in the cache.
        IReadOnlyCollection<Renewal> LoadedRenewals => [];
        Task<IEnumerable<Renewal>> Read();
        // Detect known conflicts before a remote operation that cannot be rolled back.
        Task EnsureCanWrite(Renewal renewal) => Task.CompletedTask;
        Task Write(IEnumerable<Renewal> renewals);
    }

    internal interface IRenewalStore
    {
        void InvalidateCache();
        IReadOnlySet<string> UnavailableIds { get; }
        Task<IEnumerable<Renewal>> FindByArguments(string? id, string? friendlyName);
        Task EnsureCanSave(Renewal renewal);
        Task Save(Renewal renewal, RenewResult result);
        Task<bool> Cancel(Renewal renewal);
        Task Clear();
        Task Import(Renewal renewal);
        Task Encrypt();
        Task<List<Renewal>> List();
    }
}

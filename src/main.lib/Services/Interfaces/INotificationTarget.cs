using PKISharp.WACS.Clients;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.Interfaces;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services.Interfaces
{
    internal interface INotificationTarget
    {
        string Label { get; }
        State State { get; }
        bool NotifyOnSuccess { get; }
        bool NotifyOnUpdate { get; }
        internal Task SendCreated(Renewal renewal, IEnumerable<MemoryEntry> log);
        internal Task SendSuccess(Renewal renewal, IEnumerable<MemoryEntry> log);
        internal Task SendFailure(Renewal renewal, IEnumerable<MemoryEntry> log, IEnumerable<string> errors);
        internal Task SendCancel(Renewal renewal);
        internal Task<bool> SendUpdate(AvailableUpdate update);
        internal Task SendTest();
    }
}

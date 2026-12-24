using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    internal sealed class RenewalPersistenceException(string id, Exception inner) : Exception(
        $"Could not save the result for renewal {id}. Check the installed certificate and reconcile the renewal history before retrying.", inner);

    /// <summary>
    /// Manage the collection of renewals. The actual 
    /// implementations handle persistance of the objects
    /// </summary>
    internal class RenewalStore : IRenewalStore
    {
        internal ISettings _settings;
        internal ILogService _log;
        internal IInputService _inputService;
        internal DueDateStaticService _dueDateService;
        internal IRenewalStoreBackend _backend;
        private readonly Lazy<ICacheService> _cache;

        public RenewalStore(
            IRenewalStoreBackend backend,
            ISettings settings,
            ILogService log,
            IInputService input,
            DueDateStaticService dueDateService,
            Lazy<ICacheService> cache)
        {
            _backend = backend;
            _log = log;
            _inputService = input;
            _settings = settings;
            _dueDateService = dueDateService;
            _cache = cache;
        }

        public IReadOnlySet<string> UnavailableIds { get; private set; } = new HashSet<string>();

        public void InvalidateCache()
        {
            _backend.InvalidateCache();
            UnavailableIds = new HashSet<string>();
        }

        public async Task<IEnumerable<Renewal>> FindByArguments(string? id, string? friendlyName)
        {
            // AND filtering by input parameters
            IEnumerable<Renewal> ret = await List();
            if (!string.IsNullOrEmpty(friendlyName))
            {
                var regex = new Regex(friendlyName.ToLower().PatternToRegex());
                ret = ret.Where(x => !string.IsNullOrEmpty(x.LastFriendlyName) && regex.IsMatch(x.LastFriendlyName.ToLower()));
            }
            if (!string.IsNullOrEmpty(id))
            {
                ret = ret.Where(x => string.Equals(id, x.Id, StringComparison.OrdinalIgnoreCase));
            }
            return ret;
        }

        public async Task Save(Renewal renewal, RenewResult result)
        {
            try
            {
                await SaveResult(renewal, result);
            }
            catch (Exception ex)
            {
                InvalidateCache();
                throw new RenewalPersistenceException(renewal.Id, ex);
            }

            // A discarded edit or failed write must leave all previously reported
            // certificates available. Cleanup errors cannot undo a committed save.
            foreach (var order in result.OrderResults.Where(o => o.Missing == true))
            {
                try
                {
                    if (DeploymentHistory.Current(renewal.History, order.Name) == null)
                    {
                        _cache.Value.Delete(renewal, order.Name);
                    }
                }
                catch (Exception ex)
                {
                    _log.Warning(ex, "Could not clean up the cache for missing order {order}", order.Name);
                }
            }

            if (result.Success == true && _dueDateService.DueDate(renewal) is { } date)
            {
                _log.Information(LogType.All, "Next renewal due after {date}", _inputService.FormatDate(date.Start));
            }
        }

        public async Task EnsureCanSave(Renewal renewal)
        {
            await CheckedList(renewal);
            await _backend.EnsureCanWrite(renewal);
        }

        private async Task<List<Renewal>> CheckedList(Renewal renewal)
        {
            var renewalList = await List();
            if (UnavailableIds.Contains(renewal.Id) ||
                (renewal.New ? renewalList.Any(r => string.Equals(r.Id, renewal.Id, StringComparison.OrdinalIgnoreCase))
                             : !renewalList.Contains(renewal)))
            {
                throw new InvalidOperationException($"Renewal {renewal.Id} is unavailable or has changed. Reload it before saving.");
            }
            return renewalList;
        }

        private async Task SaveResult(Renewal renewal, RenewResult result)
        {
            var renewalList = await CheckedList(renewal);
            if (renewal.New)
            {
                renewal.History = [];
                renewalList.Add(renewal);
                _log.Information(LogType.All, "Adding renewal for {friendlyName}", renewal.LastFriendlyName);
            }

            result.Operation ??= RenewalOperation.Renewal;
            renewal.History.Add(result);
            renewal.Updated = true;
            await _backend.Write(renewalList);
        }

        /// <summary>
        /// Import from v1.9.x (obsolete)
        /// </summary>
        /// <param name="renewal"></param>
        /// <returns></returns>
        public async Task Import(Renewal renewal)
        {
            var renewalList = await List();
            if (UnavailableIds.Contains(renewal.Id) || renewalList.Any(r => string.Equals(r.Id, renewal.Id, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException($"A renewal file already exists for {renewal.Id}.");
            }
            renewal.New = true;
            renewalList.Add(renewal);
            _log.Information(LogType.All, "Importing renewal {renewal}", renewal);
            await _backend.Write(renewalList);
        }

        /// <summary>
        /// Re-save everything to apply new encrption setting
        /// </summary>
        /// <returns></returns>
        public async Task Encrypt()
        {
            _log.Information("Updating files in: {settings}", _settings.Client.ConfigurationPath);
            var renewals = await AllForUpdate();
            foreach (var r in renewals)
            {
                r.Updated = true;
                _log.Information("Re-writing secrets for {renewal}", r);
            }
            await _backend.Write(renewals);
        }

        private async Task<List<Renewal>> AllForUpdate()
        {
            var renewals = await List();
            if (UnavailableIds.Count != 0)
            {
                throw new InvalidOperationException("Cannot update all renewals. Check unreadable files and reconcile duplicate histories first.");
            }
            return renewals;
        }

        /// <summary>
        /// Get a list of current renewals
        /// </summary>
        public async Task<List<Renewal>> List()
        {
            var renewals = await _backend.Read();
            var unavailable = new HashSet<string>(_backend.UnavailableIds, StringComparer.OrdinalIgnoreCase);
            var unique = new List<Renewal>();
            foreach (var group in renewals.GroupBy(r => r.Id, StringComparer.OrdinalIgnoreCase))
            {
                if (group.Count() > 1)
                {
                    unavailable.Add(group.Key);
                }
                else if (!unavailable.Contains(group.Key))
                {
                    unique.Add(group.Single());
                }
            }
            UnavailableIds = unavailable;
            return unique;
        }

        /// <summary>
        /// Cancel specific renewal
        /// </summary>
        /// <param name="renewal"></param>
        /// <returns>False when the renewal does not exist (anymore)</returns>
        public async Task<bool> Cancel(Renewal renewal)
        {
            var renewals = await List();
            if (UnavailableIds.Contains(renewal.Id))
            {
                throw new InvalidOperationException($"Cannot cancel renewal {renewal.Id}. Check its files and reconcile any duplicate histories.");
            }
            var found = renewals.FirstOrDefault(x => x.Id == renewal.Id);
            if (found == null)
            {
                _log.Warning("Renewal {renewal} not found", renewal.Id);
                return false;
            }
            found.Deleted = true;
            await _backend.Write(renewals);
            _log.Warning("Renewal {renewal} cancelled", renewal);
            return true;
        }

        /// <summary>
        /// Cancel everything
        /// </summary>
        public async Task Clear()
        {
            var renewals = await AllForUpdate();
            _ = renewals.All(x => x.Deleted = true);
            await _backend.Write(renewals);
            _log.Warning("All renewals cancelled");
        }
    }

}
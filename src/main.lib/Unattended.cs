// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS
{
    internal class Unattended(
        MainArguments args,
        IRenewalStore renewalStore,
        ISettings settings,
        ExceptionHandler exceptionHandler,
        IInputService input,
        ILogService log,
        DueDateStaticService dueDate,
        IRenewalRevoker renewalRevoker,
        AccountArguments accountArguments,
        AcmeClientManager clientManager)
    {

        /// <summary>
        /// For command line --list
        /// </summary>
        /// <returns></returns>
        internal async Task List()
        {
            var renewals = await renewalStore.List();
            await input.WritePagedList(
                 renewals.Select(x => Choice.Create<Renewal?>(x,
                    description: x.ToString(dueDate, input),
                    color: x.History.LastOrDefault()?.Success != false ?
                            dueDate.IsDue(x) ?
                                ConsoleColor.DarkYellow :
                                ConsoleColor.Green :
                            ConsoleColor.Red)));
            if (renewalStore.UnavailableIds.Count > 0)
            {
                exceptionHandler.HandleException(message: "The renewal list is incomplete. Check for unreadable files and duplicate renewal histories.");
            }
        }

        /// <summary>
        /// Cancel certificate from the command line
        /// </summary>
        /// <returns></returns>
        internal Task Cancel(TimeSpan? lockWait = null) =>
            WithSelection("cancel", renewalRevoker.CancelRenewals, lockWait);

        /// <summary>
        /// Revoke certificate from the command line
        /// </summary>
        /// <returns></returns>
        internal Task Revoke(TimeSpan? lockWait = null)
        {
            log.Warning($"Certificates should only be revoked in case of a (suspected) security breach. Cancel the renewal if you simply don't need the certificate anymore.");
            return WithSelection("revoke", renewalRevoker.RevokeCertificates, lockWait);
        }

        /// <summary>
        /// Register new ACME account from the command line
        /// </summary>
        /// <returns></returns>
        internal async Task Register()
        {
            try
            {
                var client = await clientManager.GetClient(RunLevel.Unattended, accountArguments.Account);
                log.Information("Registration successful: {kid}", client.Account.Details.Kid);
            }
            catch (Exception ex)
            {
                log.Error(ex, "Registration failed");
                throw;
            }
        }

        private async Task WithSelection(string command, Func<IEnumerable<Renewal>, Task> action, TimeSpan? lockWait)
        {
            if (!args.HasFilter)
            {
                exceptionHandler.HandleException(message: $"Specify which renewal to {command} using --id or --friendlyname.");
                return;
            }
            using var guard = await RenewalLock.AcquireForRun(settings, log, exceptionHandler, lockWait ?? TimeSpan.FromHours(2));
            if (guard == null)
            {
                return;
            }

            // A managed renewal may have changed the configuration while we waited.
            renewalStore.InvalidateCache();
            var targets = (await renewalStore.FindByArguments(args.Id, args.FriendlyName)).ToList();
            if (targets.Count == 0)
            {
                exceptionHandler.HandleException(message: "No renewals matched.");
                return;
            }
            if (string.IsNullOrEmpty(args.Id) && renewalStore.UnavailableIds.Count > 0)
            {
                exceptionHandler.HandleException(message: "Skipped unavailable renewals. Check the files and reconcile any duplicate histories.");
            }
            await action(targets);
        }
    }
}

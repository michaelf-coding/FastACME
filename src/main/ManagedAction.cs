using Autofac;
using FastACME.Updates;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Services;
using System;
using System.Threading.Tasks;

namespace PKISharp.WACS.Host
{
    /// <summary>
    /// Runs one action for the collector reporter's action process. The process
    /// is started for a single verified command and exits when the action ends.
    /// </summary>
    internal static class ManagedAction
    {
        // Longer than a typical scheduled run, shorter than the reporter's limit for the action.
        private static readonly TimeSpan LockWait = TimeSpan.FromMinutes(15);

        internal static async Task<ManagedOutcome> RunAsync(ManagedActionRequest request)
        {
            // Collector commands bypass the normal startup recovery gate. Wait for the
            // updater to finish before dispatching work against this installation.
            if (UpdateInstaller.Pending(VersionService.ResourcePath))
            {
                return new(CommandResult.Failed, "busy");
            }
            if (request.Action != ManagementState.Renew)
            {
                using var program = Autofac.Container(["--update"], false, false);
                return program.Resolve<ISettings>().Valid
                    ? await program.Resolve<UpdateService>().RunManaged(request)
                    : new(CommandResult.Failed, "unavailable");
            }

            // The --renew switch selects the unattended behavior of the scheduled
            // run: a step that needs input fails instead of waiting for a person.
            using var container = Autofac.Container(["--renew"], false, false);
            if (!container.Resolve<ISettings>().Valid || !container.Resolve<ArgumentsParser>().Validate())
            {
                return new(CommandResult.Failed, "unavailable");
            }
            await container.Resolve<DomainParseService>().Initialize();
            return await container.Resolve<RenewalManager>().RenewManaged(request.RenewalId, request.Force, LockWait);
        }
    }
}

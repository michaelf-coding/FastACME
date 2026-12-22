using Autofac;
using FastACME.Updates;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Services;
using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Host
{
    /// <summary>
    /// Entry points of the updater that run before the regular program starts
    /// </summary>
    internal static class InstallationTest
    {
        /// <summary>
        /// Load the settings, plugins and renewals, and print what was found.
        /// Nothing is renewed and no message is sent.
        /// </summary>
        internal static async Task<int> RunAsync(string[] settingsArguments)
        {
            var result = Console.Out;
            Console.SetOut(TextWriter.Null);
            try
            {
                using var container = Autofac.Container(settingsArguments, false, false);
                if (!container.Resolve<ISettings>().Valid || !container.Resolve<ArgumentsParser>().Validate())
                {
                    return 1;
                }
                var health = await UpdateService.Health(container.Resolve<IPluginService>(), container.Resolve<IRenewalStore>());
                result.WriteLine(JsonSerializer.Serialize(health, UpdateJournalJson.Default.InstallationHealth));
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                return 1;
            }
        }

        /// <summary>Only a privileged standalone process can complete an interrupted update.</summary>
        internal static async Task<RecoveryResult> RecoverAsync()
        {
            if (!Environment.IsPrivilegedProcess || VersionService.DotNetTool)
            {
                return RecoveryResult.None;
            }
            var folder = VersionService.ResourcePath;
            if (!UpdateInstaller.Pending(folder))
            {
                UpdateInstaller.DeleteReplacedFiles(folder);
                return RecoveryResult.None;
            }
            UpdateHost.LoadLibraries();
            ILifetimeScope? container = null;
            try
            {
                return await UpdateInstaller.Recover(folder, journal =>
                {
                    container = Autofac.Container(["--baseuri", journal.BaseUri.AbsoluteUri], false, false);
                    return UpdateService.RecoveryInstaller(container.Resolve<ISettings>(), container.Resolve<ILogService>());
                });
            }
            finally
            {
                container?.Dispose();
            }
        }

        /// <summary>
        /// Run the recovered version with the same arguments and return its exit code
        /// </summary>
        internal static async Task<int> RestartAsync(string executable, string[] args)
        {
            Console.WriteLine(" An interrupted update was recovered. Restarting FastACME.");
            using var process = Process.Start(new ProcessStartInfo(executable, args) { UseShellExecute = false });
            if (process == null)
            {
                return -1;
            }
            await process.WaitForExitAsync();
            return process.ExitCode;
        }
    }
}

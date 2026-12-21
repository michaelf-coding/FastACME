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
        internal static async Task<int> RunAsync()
        {
            var result = Console.Out;
            Console.SetOut(TextWriter.Null);
            try
            {
                using var container = Autofac.Container([], false, false);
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

        /// <summary>
        /// Returns the restored executable when an update was interrupted, otherwise null.
        /// A limited user cannot restore files and continues with the current ones.
        /// </summary>
        internal static async Task<string?> RecoverAsync()
        {
            if (!Environment.IsPrivilegedProcess || VersionService.DotNetTool)
            {
                return null;
            }
            var executable = VersionService.ExePath;
            try
            {
                UpdateInstaller.DeleteReplacedFiles(VersionService.ResourcePath);
                if (!File.Exists(Path.Combine(VersionService.ResourcePath, UpdateInstaller.JournalFile)))
                {
                    return null;
                }
                UpdateHost.LoadLibraries();
                using var container = Autofac.Container([], false, false);
                return await UpdateService.Recover(container.Resolve<ILogService>()) ? executable : null;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($" An interrupted update could not be undone: {ex.Message}");
                return null;
            }
        }

        /// <summary>
        /// Run the restored version with the same arguments and return its exit code
        /// </summary>
        internal static async Task<int> RestartAsync(string executable, string[] args)
        {
            Console.WriteLine(" An interrupted update was undone and the previous version was restored.");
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

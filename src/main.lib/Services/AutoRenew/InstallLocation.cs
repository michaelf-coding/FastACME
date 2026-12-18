using System;
using System.IO;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Checks the location of the executable before a scheduled task or
    /// cron job is created for it
    /// </summary>
    internal static class InstallLocation
    {
        private const string Troubleshooting = "docs/troubleshooting.md";

        /// <summary>
        /// Test the install location before the task is created or updated.
        /// In interactive mode on Windows the user can choose to restrict the
        /// permissions of the program folder.
        /// </summary>
        /// <returns>True when the task may be created</returns>
        internal static async Task<bool> VerifyForSetup(ILogService log, ISettings settings, IInputService? input, RunLevel runLevel)
        {
            var executable = VersionService.ExePath;
            if (PathTrust.TrustedInstallLocation(executable, out var failing))
            {
                return true;
            }
            var folder = Path.GetDirectoryName(executable);
            if (OperatingSystem.IsWindows() &&
                input != null &&
                folder != null &&
                runLevel.HasFlag(RunLevel.Interactive) &&
                failing != null &&
                InFolder(failing.FullName, folder))
            {
                log.Warning("The program folder {folder} fails the ownership and permission check.", folder);
                if (await input.PromptYesNo($"Restrict the permissions of {folder}?", false))
                {
                    try
                    {
                        PathTrust.Repair(new DirectoryInfo(folder));
                        var file = new FileInfo(executable);
                        if (!PathTrust.IsTrusted(file))
                        {
                            PathTrust.Repair(file);
                        }
                    }
                    catch (Exception ex)
                    {
                        log.Error(ex, "Unable to restrict the permissions of {folder}", folder);
                    }
                    if (PathTrust.TrustedInstallLocation(executable, out failing))
                    {
                        log.Information("Restricted the permissions of {folder}", folder);
                        return true;
                    }
                }
            }
            var path = failing?.FullName ?? executable;
            if (settings.ScheduledTask.AllowUnprotectedInstallPath)
            {
                log.Warning("{path} fails the ownership and permission check. Continuing because ScheduledTask.AllowUnprotectedInstallPath is set. See {link}.", path, Troubleshooting);
                return true;
            }
            log.Error("Automatic renewal not configured: {path} fails the ownership and permission check. Install the program in a protected folder, " +
                "such as Program Files on Windows or a root-owned folder on Linux, or restrict the permissions of the folder. See {link}.", path, Troubleshooting);
            return false;
        }

        /// <summary>
        /// Warn when the install location of an existing task fails the check
        /// </summary>
        internal static void WarnForExistingTask(ILogService log)
        {
            if (!PathTrust.TrustedInstallLocation(VersionService.ExePath, out var failing))
            {
                log.Warning("Automatic renewal runs {exe}, but {path} fails the ownership and permission check. Install the program in a protected folder " +
                    "or restrict the permissions of the folder. See {link}.", VersionService.ExePath, failing?.FullName ?? VersionService.ExePath, Troubleshooting);
            }
        }

        private static bool InFolder(string path, string folder)
        {
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var trimmed = Path.TrimEndingDirectorySeparator(folder);
            return string.Equals(Path.TrimEndingDirectorySeparator(path), trimmed, comparison) ||
                path.StartsWith(trimmed + Path.DirectorySeparatorChar, comparison);
        }
    }
}

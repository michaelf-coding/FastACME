// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Extensions;
using System;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services.AutoRenew
{
    internal static class CronJob
    {
        private static bool Allowed(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '_';

        internal static string FileName(ISettings settings)
        {
            // run-parts accepts only ASCII letters, digits, underscores and hyphens.
            // Distinguish the full client and endpoint even when the label is truncated.
            var client = settings.Client.ClientName;
            var label = $"{client}-{settings.BaseUri.Host}";
            var prefix = string.Concat(label.Take(160).Select(c => Allowed(c) ? c : '_'));
            var identity = Encoding.UTF8.GetBytes($"{client}\0{settings.BaseUri.AbsoluteUri}");
            return $"{prefix}-{Convert.ToHexString(SHA256.HashData(identity))}";
        }

        internal static string ResolvePath(string directory, ISettings settings)
        {
            var path = Path.Combine(directory, FileName(settings));
            var previous = $"{settings.Client.ClientName.CleanPath()}-{settings.BaseUri.CleanUri().Replace(".", "_")}";
            if (!previous.All(Allowed) || File.Exists(path))
            {
                return path;
            }
            // Reuse a schedulable legacy job for updates. Its old name alone
            // cannot identify the endpoint because it stripped separators.
            var legacy = Path.Combine(directory, previous);
            if (File.Exists(legacy))
            {
                var script = File.ReadAllText(legacy);
                if (script.Contains($" --baseuri {settings.BaseUri.ToString().ShellQuote()}", StringComparison.Ordinal) ||
                    script.Contains($" --baseuri {settings.BaseUri.AbsoluteUri.ShellQuote()}", StringComparison.Ordinal))
                {
                    return legacy;
                }
            }
            return path;
        }

        private const string Header =
            "#!/bin/sh\n" +
            $"# Automatically created by {VersionService.DefaultClientName} ({VersionService.RepositoryUrl})\n";

        internal static string Script(string exePath, Uri baseUri, bool test) =>
            Header + $"cd {(Path.GetDirectoryName(exePath) ?? ".").ShellQuote()} || exit 1\n" +
            $"exec {exePath.ShellQuote()} {ScheduledRenewal.Arguments(baseUri, test, StringExtensions.ShellQuote)}\n";

        internal static bool IsCurrent(string path, string exePath, Uri baseUri, bool test, Func<string, UnixFileMode> mode)
        {
            if (!File.Exists(path) || !mode(path).HasFlag(UnixFileMode.UserRead | UnixFileMode.UserExecute))
            {
                return false;
            }
            var actual = File.ReadAllBytes(path).AsSpan();
            if (actual.SequenceEqual(Encoding.UTF8.GetBytes(Script(exePath, baseUri, test))))
            {
                return true;
            }
            // Older jobs always ran ./wacs without test flags. A matching
            // production job need not be replaced just to update formatting.
            var previous = Header + $"cd {(Path.GetDirectoryName(exePath) ?? ".").ShellQuote()}\n" +
                $"./wacs --renew --baseuri {baseUri.ToString().ShellQuote()}";
            return !test && Path.GetFileName(exePath) == "wacs" && actual.SequenceEqual(Encoding.UTF8.GetBytes(previous));
        }

        internal static async Task Write(string path, string script, Action<string, UnixFileMode> setMode)
        {
            // A dot keeps the staged script out of run-parts even after chmod.
            var temporary = Path.Combine(Path.GetDirectoryName(path)!, Path.GetRandomFileName());
            var stream = File.Open(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            try
            {
                using (stream)
                {
                    await stream.WriteAsync(Encoding.UTF8.GetBytes(script));
                    stream.Flush(flushToDisk: true);
                }
                setMode(temporary,
                    UnixFileMode.OtherRead | UnixFileMode.OtherExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                File.Move(temporary, path, overwrite: true);
            }
            finally
            {
                File.Delete(temporary);
            }
        }
    }

    [SupportedOSPlatform("linux")]
    internal class CronJobService(ILogService log, ISettings settings, MainArguments arguments, IInputService input) : IAutoRenewService
    {
        private string CronFile => CronJob.ResolvePath("/etc/cron.daily", settings);
        private bool _installLocationChecked;
        private bool IsCurrent(string path) => CronJob.IsCurrent(path, VersionService.ExePath, settings.BaseUri, arguments.Test, File.GetUnixFileMode);

        public bool ConfirmAutoRenew()
        {
            try
            {
                var path = CronFile;
                if (!File.Exists(path))
                {
                    log.Warning("Cron job not configured yet");
                }
                else if (IsCurrent(path))
                {
                    log.Debug("Cron job configured");
                    return true;
                }
                else
                {
                    log.Warning("Cron job {path} has an unexpected command or file mode. Check the job and run --setuptaskscheduler to replace it.", path);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log.Warning(ex, "Unable to check the cron job");
            }
            return false;
        }

        public async Task EnsureAutoRenew(RunLevel runLevel)
        {
            var path = CronFile;
            var create = runLevel.HasFlag(RunLevel.ForceTaskScheduler) || !File.Exists(path);
            if (!create && !IsCurrent(path))
            {
                if (runLevel.HasFlag(RunLevel.Interactive))
                {
                    create = await input.PromptYesNo("Do you want to replace the existing cron job?", false);
                }
                else
                {
                    log.Warning("Cron job {path} needs attention. Check the job and run --setuptaskscheduler to replace it.", path);
                }
            }
            if (create)
            {
                await SetupAutoRenew(runLevel);
            }
            else
            {
                CheckInstallLocation();
            }
        }

        public void CheckInstallLocation()
        {
            if (_installLocationChecked)
            {
                return;
            }
            try
            {
                if (File.Exists(CronFile))
                {
                    _installLocationChecked = true;
                    InstallLocation.WarnForExistingTask(log);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log.Warning(ex, "Unable to check the cron job location");
            }
        }

        public async Task SetupAutoRenew(RunLevel runLevel)
        {
            if (!Environment.IsPrivilegedProcess)
            {
                if (runLevel.HasFlag(RunLevel.ForceTaskScheduler))
                {
                    throw new UnauthorizedAccessException("Run as a superuser to configure the cron job.");
                }
                log.Warning("Unable to configure cron job without superuser privileges.");
                return;
            }
            await InstallLocation.VerifyForSetup(log, settings, null, runLevel);
            var path = CronFile;
            await CronJob.Write(path, CronJob.Script(VersionService.ExePath, settings.BaseUri, arguments.Test), File.SetUnixFileMode);
            log.Information("Created or updated {file}", path);
        }
    }
}

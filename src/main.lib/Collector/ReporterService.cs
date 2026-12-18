using Microsoft.Win32;
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector
{
    internal static class ReporterService
    {
        internal const string Name = "FastACMEReporter";
        private const string Unit = "fastacme-reporter.service";
        private const string UnitPath = "/etc/systemd/system/" + Unit;
        private const string Systemctl = "/usr/bin/systemctl";

        /// <param name="remoteActions">The local opt-in allows the reporter to run renewals.</param>
        internal static int Manage(string command, bool remoteActions = false)
        {
            if (command is "install" or "enable" && !TrustedExecutable())
            {
                return CollectorCommand.Error("Install the standalone wacs executable in a protected directory under Program Files or a root-owned Linux directory.");
            }
            if (OperatingSystem.IsWindows())
            {
                // The Windows service is the same with and without remote actions.
                if (command != "refresh")
                {
                    ManageWindows(command);
                }
            }
            else if (OperatingSystem.IsLinux())
            {
                ManageLinux(command, remoteActions);
            }
            else if (command == "refresh")
            {
                return 0;
            }
            else
            {
                return CollectorCommand.Error("Service management requires Windows or Linux with systemd.");
            }
            return 0;
        }

        private static bool TrustedExecutable()
        {
            var path = Environment.ProcessPath;
            if (path == null || !Path.IsPathFullyQualified(path))
            {
                return false;
            }
            FileSystemInfo entry = new FileInfo(path);
            if (OperatingSystem.IsWindows())
            {
                var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                if (!entry.Name.Equals("wacs.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrEmpty(programs) || !path.StartsWith(programs + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
                while (!entry.FullName.Equals(programs, StringComparison.OrdinalIgnoreCase))
                {
                    if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || !TrustedWindowsPermissions(entry))
                    {
                        return false;
                    }
                    entry = new DirectoryInfo(Path.GetDirectoryName(entry.FullName)!);
                }
                return true;
            }
            if (!OperatingSystem.IsLinux() || entry.Name != "wacs" || !ValidLinuxPath(path))
            {
                return false;
            }
            while (entry.FullName != "/")
            {
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
                    (File.GetUnixFileMode(entry.FullName) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0 ||
                    !IsRootOwned(entry.FullName))
                {
                    return false;
                }
                entry = new DirectoryInfo(Path.GetDirectoryName(entry.FullName)!);
            }
            return true;
        }

        internal static bool IsRootOwned(string path) =>
            Execute("/usr/bin/stat", "-c", "%u", path) is (true, "0");

        [SupportedOSPlatform("windows")]
        private static bool TrustedWindowsPermissions(FileSystemInfo entry)
        {
            static bool Trusted(IdentityReference? account) => account is SecurityIdentifier sid &&
                (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                 sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                 sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"); // TrustedInstaller

            FileSystemSecurity acl = entry is FileInfo file
                ? file.GetAccessControl() : ((DirectoryInfo)entry).GetAccessControl();
            if (!Trusted(acl.GetOwner(typeof(SecurityIdentifier))))
            {
                return false;
            }
            const FileSystemRights writes = FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType == AccessControlType.Allow &&
                    !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
                    (rule.FileSystemRights & writes) != 0 && !Trusted(rule.IdentityReference))
                {
                    return false;
                }
            }
            return true;
        }

        [SupportedOSPlatform("windows")]
        private static void ManageWindows(string command)
        {
            using var registration = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name);
            using var service = new ServiceController(Name);
            var sc = Path.Combine(Environment.SystemDirectory, "sc.exe");
            var timeout = TimeSpan.FromSeconds(30);
            if (command == "status")
            {
                Console.WriteLine(registration == null
                    ? "Reporter service not installed."
                    : $"Reporter service {service.Status}, start type {service.StartType}.");
                return;
            }
            var binary = $"\"{Environment.ProcessPath}\" --collector service";
            if (registration != null &&
                !binary.Equals(registration.GetValue("ImagePath") as string, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException();
            }
            if (command is "install" or "enable")
            {
                if (registration == null)
                {
                    Require(sc, "create", Name, "binPath=", binary, "start=", "auto",
                        "DisplayName=", "FastACME Reporter");
                }
                else
                {
                    Require(sc, "config", Name, "start=", "auto");
                }
                if (service.Status == ServiceControllerStatus.Stopped)
                {
                    service.Start();
                }
                service.WaitForStatus(ServiceControllerStatus.Running, timeout);
                Console.WriteLine("Reporter service enabled and running.");
                return;
            }
            if (registration != null)
            {
                Require(sc, "config", Name, "start=", "disabled");
                if (service.Status != ServiceControllerStatus.Stopped)
                {
                    service.Stop(stopDependentServices: false);
                    service.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
                }
                if (command == "uninstall")
                {
                    Require(sc, "delete", Name);
                }
            }
            Console.WriteLine(command == "uninstall" ? "Reporter service removed." : "Reporter service disabled.");
        }

        private static bool ValidLinuxPath(string path) => path.StartsWith("/", StringComparison.Ordinal)
            && path.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '.' or '-' or '_');

        /// <summary>
        /// The reporting-only unit can write nothing but its own state. A reporter that
        /// may run renewals needs the access of the scheduled renewal job: certificate
        /// stores, web server configuration and installation scripts. That variant
        /// therefore drops the file system and privilege restrictions.
        /// </summary>
        internal static string LinuxUnit(string executable, bool remoteActions = false)
        {
            if (!ValidLinuxPath(executable))
            {
                throw new ArgumentException(nameof(executable));
            }
            var restrictions = remoteActions ? "" : """
                UMask=0077
                NoNewPrivileges=true
                PrivateTmp=true
                ProtectSystem=strict
                ReadWritePaths=/var/lib/fastacme-reporter

                """;
            return $"""
                [Unit]
                Description=FastACME Reporter
                After=network-online.target
                Wants=network-online.target

                [Service]
                Type=simple
                WorkingDirectory={Path.GetDirectoryName(executable)}
                ExecStart={executable} --collector run
                Restart=on-failure
                RestartSec=60
                {restrictions}
                [Install]
                WantedBy=multi-user.target
                """ + "\n";
        }

        private static void ManageLinux(string command, bool remoteActions)
        {
            var installed = File.Exists(UnitPath);
            if (!installed && command == "refresh")
            {
                return;
            }
            if (command == "status")
            {
                if (!installed)
                {
                    Console.WriteLine("Reporter service not installed.");
                    return;
                }
                var enabled = Execute(Systemctl, "is-enabled", "--quiet", Unit).Success;
                var active = Execute(Systemctl, "is-active", "--quiet", Unit).Success;
                Console.WriteLine($"Reporter service enabled={enabled}, active={active}.");
                return;
            }
            var unit = LinuxUnit(Environment.ProcessPath!, remoteActions);
            var current = installed ? File.ReadAllText(UnitPath) : null;
            if (installed && (File.GetAttributes(UnitPath).HasFlag(FileAttributes.ReparsePoint) ||
                !IsRootOwned(UnitPath) || (current != unit && current != LinuxUnit(Environment.ProcessPath!, !remoteActions))))
            {
                throw new InvalidOperationException();
            }
            if (command == "refresh")
            {
                // Apply a changed opt-in to an installed service. Leave a stopped service stopped.
                if (installed && current != unit)
                {
                    File.WriteAllText(UnitPath, unit);
                    Require(Systemctl, "daemon-reload");
                    Require(Systemctl, "try-restart", Unit);
                    Console.WriteLine(remoteActions
                        ? "Reporter service updated. It now runs with the access of the scheduled renewal job."
                        : "Reporter service updated. It can write only its own state again.");
                }
                return;
            }
            if (command is "install" or "enable")
            {
                if (!installed)
                {
                    using var output = new StreamWriter(new FileStream(UnitPath, FileMode.CreateNew, FileAccess.Write));
                    output.Write(unit);
                }
                else if (current != unit)
                {
                    File.WriteAllText(UnitPath, unit);
                }
                Require(Systemctl, "daemon-reload");
                Require(Systemctl, "enable", "--now", Unit);
                if (installed && current != unit)
                {
                    Require(Systemctl, "try-restart", Unit);
                }
                Console.WriteLine("Reporter service enabled and running.");
                return;
            }
            if (installed)
            {
                Require(Systemctl, "disable", "--now", Unit);
                if (command == "uninstall")
                {
                    File.Delete(UnitPath);
                    Require(Systemctl, "daemon-reload");
                }
            }
            Console.WriteLine(command == "uninstall" ? "Reporter service removed." : "Reporter service disabled.");
        }

        private static void Require(string executable, params string[] arguments)
        {
            if (!Execute(executable, arguments).Success)
            {
                throw new InvalidOperationException();
            }
        }

        private static (bool Success, string Output) Execute(string executable, params string[] arguments)
        {
            var options = new ProcessStartInfo(executable)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            foreach (var argument in arguments)
            {
                options.ArgumentList.Add(argument);
            }
            using var process = Process.Start(options) ?? throw new InvalidOperationException();
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(60000))
            {
                process.Kill();
                throw new System.TimeoutException();
            }
            Task.WaitAll(output, error);
            return (process.ExitCode == 0, output.Result.Trim());
        }
    }

    [SupportedOSPlatform("windows")]
    internal sealed class WindowsReporter : ServiceBase
    {
        private readonly Reporter _reporter;
        private readonly CancellationTokenSource _stop = new();
        private Task? _worker;

        private WindowsReporter(Reporter reporter)
        {
            ServiceName = ReporterService.Name;
            AutoLog = false;
            CanShutdown = true;
            _reporter = reporter;
        }

        internal static void RunService(Reporter reporter)
        {
            using var service = new WindowsReporter(reporter);
            Run(service);
        }

        protected override void OnStart(string[] args)
        {
            Directory.SetCurrentDirectory(AppContext.BaseDirectory);
            _worker = Task.Run(() => _reporter.RunAsync(_stop.Token));
        }

        protected override void OnShutdown() => OnStop();

        protected override void OnStop()
        {
            _stop.Cancel();
            try
            {
                _worker?.GetAwaiter().GetResult();
            }
            catch (OperationCanceledException) { }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _stop.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}

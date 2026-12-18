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
                ManageWindows(command, remoteActions);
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
        /// <summary>
        /// Privileges of the Windows service. Reporting needs none beyond traversal. Renewals
        /// keep the privileges that certificate store, IIS and file installation steps use.
        /// </summary>
        internal static string[] WindowsPrivileges(bool remoteActions) => remoteActions
            ? ["SeChangeNotifyPrivilege", "SeImpersonatePrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
               "SeSecurityPrivilege", "SeTakeOwnershipPrivilege"]
            : ["SeChangeNotifyPrivilege"];

        /// <summary>
        /// Give the service its own SID and the privilege list for the opt-in. Returns true
        /// when the configuration changed.
        /// </summary>
        [SupportedOSPlatform("windows")]
        private static bool RestrictWindowsService(string sc, bool remoteActions)
        {
            var privileges = WindowsPrivileges(remoteActions);
            using var registration = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name);
            if (registration?.GetValue("ServiceSidType") is 1 &&
                registration.GetValue("RequiredPrivileges") is string[] current &&
                current.Order(StringComparer.OrdinalIgnoreCase).SequenceEqual(privileges.Order(StringComparer.OrdinalIgnoreCase),
                    StringComparer.OrdinalIgnoreCase))
            {
                return false;
            }
            Require(sc, "sidtype", Name, "unrestricted");
            Require(sc, "privs", Name, string.Join('/', privileges));
            return true;
        }

        [SupportedOSPlatform("windows")]
        private static void ManageWindows(string command, bool remoteActions)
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
            if (command == "refresh")
            {
                // Apply a changed opt-in to an installed service. Leave a stopped service stopped.
                if (registration != null && RestrictWindowsService(sc, remoteActions) &&
                    service.Status != ServiceControllerStatus.Stopped)
                {
                    service.Stop(stopDependentServices: false);
                    service.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
                    service.Start();
                    service.WaitForStatus(ServiceControllerStatus.Running, timeout);
                }
                return;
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
                bool changed = RestrictWindowsService(sc, remoteActions);
                if (changed && service.Status != ServiceControllerStatus.Stopped)
                {
                    service.Stop(stopDependentServices: false);
                    service.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
                }
                service.Refresh();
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
        /// therefore keeps only the restrictions that do not affect renewal plugins.
        /// </summary>
        internal static string LinuxUnit(string executable, bool remoteActions = false)
        {
            if (!ValidLinuxPath(executable))
            {
                throw new ArgumentException(nameof(executable));
            }
            var restrictions = remoteActions ? Hardening : """
                UMask=0077
                NoNewPrivileges=true
                PrivateTmp=true
                ProtectSystem=strict
                ReadWritePaths=/var/lib/fastacme-reporter
                ProtectHome=true
                PrivateDevices=true
                ProtectProc=invisible
                ProcSubset=pid
                SystemCallFilter=@system-service
                CapabilityBoundingSet=CAP_DAC_READ_SEARCH

                """.TrimEnd('\r', '\n') + "\n" + Hardening;
            return UnitText(executable, restrictions);
        }

        // Restrictions that installation scripts and renewal plugins do not depend on.
        // MemoryDenyWriteExecute is never set: the .NET runtime cannot start with it.
        private const string Hardening = """
            ProtectKernelTunables=true
            ProtectKernelModules=true
            ProtectKernelLogs=true
            ProtectControlGroups=true
            ProtectClock=true
            ProtectHostname=true
            RestrictRealtime=true
            RestrictSUIDSGID=true
            LockPersonality=true
            RestrictNamespaces=true
            SystemCallArchitectures=native
            RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK

            """;

        // Raw string literals inherit the checkout's line endings, even in a Linux cross-build.
        private static string UnitText(string executable, string restrictions) => ($"""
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
            """ + "\n").Replace("\r\n", "\n", StringComparison.Ordinal);

        /// <summary>The two unit forms of FastACME 2.6, accepted so that refresh can replace them.</summary>
        internal static string[] PreviousLinuxUnits(string executable) =>
        [
            UnitText(executable, """
                UMask=0077
                NoNewPrivileges=true
                PrivateTmp=true
                ProtectSystem=strict
                ReadWritePaths=/var/lib/fastacme-reporter

                """),
            UnitText(executable, "")
        ];

        /// <summary>True when the installed unit is one this version may replace.</summary>
        internal static bool KnownLinuxUnit(string? current, string executable)
        {
            if (current == LinuxUnit(executable, false) || current == LinuxUnit(executable, true))
            {
                return true;
            }
            // A 2.6 build from a CRLF checkout still appended one final LF.
            return PreviousLinuxUnits(executable).Any(unit => current == unit ||
                current == unit[..^1].Replace("\n", "\r\n", StringComparison.Ordinal) + "\n");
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
                !IsRootOwned(UnitPath) || !KnownLinuxUnit(current, Environment.ProcessPath!)))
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

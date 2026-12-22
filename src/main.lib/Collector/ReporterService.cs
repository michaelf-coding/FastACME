using FastACME.Updates;
using Microsoft.Win32;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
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
    internal enum ActionRoute { Direct, Queued, Unavailable }

    internal static class ReporterService
    {
        internal const string Name = "FastACMEReporter";
        private const string Unit = "fastacme-reporter.service";
        private const string Systemctl = "/usr/bin/systemctl";

        /// <param name="pin">The local opt-in when it allows an action, otherwise null.</param>
        /// <param name="updating">The updater will restore the saved startup and running states.</param>
        internal static int Manage(string command, ActionPin? pin = null, bool updating = false)
        {
            bool remoteActions = pin != null;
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
                ManageLinux(command, pin, Linux, updating);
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
                    if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || !PathTrust.IsTrusted(entry, trustCurrentUser: false))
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
                    !PathTrust.IsTrusted(entry, trustCurrentUser: false))
                {
                    return false;
                }
                entry = new DirectoryInfo(Path.GetDirectoryName(entry.FullName)!);
            }
            return true;
        }

        internal static bool IsRootOwned(string path) => PathTrust.OwnerId(path) == 0;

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
        /// The reporter unit can write nothing but its own state, whether or not remote
        /// renewal is allowed. Renewals run in the separate action service.
        /// </summary>
        internal static string LinuxUnit(string executable)
        {
            if (!ValidLinuxPath(executable))
            {
                throw new ArgumentException(nameof(executable));
            }
            return UnitText(executable, """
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

                """.TrimEnd('\r', '\n') + "\n" + Hardening);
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
            if (current == LinuxUnit(executable))
            {
                return true;
            }
            // A 2.6 build from a CRLF checkout still appended one final LF.
            return PreviousLinuxUnits(executable).Any(unit => current == unit ||
                current == unit[..^1].Replace("\n", "\r\n", StringComparison.Ordinal) + "\n");
        }

        /// <summary>
        /// Starts the action service when the reporter places a command in its spool.
        /// </summary>
        internal static string ActionPathUnit() => ($"""
            [Unit]
            Description=FastACME remote renewal queue

            [Path]
            PathExists={ActionSpool.MachineSpool}/{ActionSpool.CommandFile}
            Unit={ActionUnit}

            [Install]
            WantedBy=multi-user.target
            """ + "\n").Replace("\r\n", "\n", StringComparison.Ordinal);

        /// <summary>
        /// Runs one spooled command with the access of the scheduled renewal job. It keeps
        /// only the restrictions that renewal plugins and installation scripts do not depend on.
        /// </summary>
        internal static string ActionServiceUnit(string executable)
        {
            if (!ValidLinuxPath(executable))
            {
                throw new ArgumentException(nameof(executable));
            }
            return ($"""
                [Unit]
                Description=FastACME remote renewal
                After=network-online.target
                Wants=network-online.target

                [Service]
                Type=oneshot
                WorkingDirectory={Path.GetDirectoryName(executable)}
                ExecStart={executable} --collector {ActionProcess.Command} --spool
                TimeoutStartSec={(int)ActionProcess.Timeout.TotalMinutes}min
                {Hardening}
                """ + "\n").Replace("\r\n", "\n", StringComparison.Ordinal);
        }

        private const string ActionUnit = "fastacme-action.service";
        private const string ActionPath = "fastacme-action.path";

        /// <summary>True when commands go to the action service instead of a child process.</summary>
        private static bool ActionServiceInstalled => OperatingSystem.IsLinux() && File.Exists(Linux.UnitFile(ActionPath));

        internal sealed record Systemd(
            string Directory, string Executable, Func<string, bool> RootOwned, Action<ActionPin?> SavePin,
            Func<bool> HasPin, Func<string[], (bool Success, string Output)> Run)
        {
            internal string UnitFile(string name) => Path.Combine(Directory, name);

            // A failed systemctl invocation must not be journaled as a disabled or stopped unit.
            internal bool Enabled(string name) => Run(["is-enabled", name]) switch
            {
                (true, "enabled" or "enabled-runtime") => true,
                (false, "disabled") => false,
                _ => throw new InvalidOperationException($"Could not determine whether {name} is enabled.")
            };

            internal bool Active(string name) => Run(["is-active", name]) switch
            {
                (true, "active" or "reloading") => true,
                (false, "inactive" or "failed") => false,
                _ => throw new InvalidOperationException($"Could not determine a stable running state for {name}.")
            };

            internal void Require(params string[] arguments)
            {
                if (!Run(arguments).Success)
                {
                    throw new InvalidOperationException($"systemctl {string.Join(' ', arguments)} failed.");
                }
            }
        }

        private static Systemd Linux => new("/etc/systemd/system", Environment.ProcessPath!, IsRootOwned,
            ActionSpool.Machine.SavePin, () => File.Exists(ActionSpool.MachinePin), args => Execute(Systemctl, args));

        internal static ActionRoute GetActionRoute()
        {
            if (!ActionServiceInstalled)
            {
                return ActionRoute.Direct;
            }
            // A disabled service retains its unit files. Do not submit work to a stopped watcher.
            try
            {
                return Execute(Systemctl, "is-active", "--quiet", ActionPath).Success
                    ? ActionRoute.Queued
                    : ActionRoute.Unavailable;
            }
            catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or System.TimeoutException)
            {
                return ActionRoute.Unavailable;
            }
        }

        internal static void ManageLinux(string command, ActionPin? pin, Systemd systemd, bool updating = false)
        {
            var unitPath = systemd.UnitFile(Unit);
            var installed = File.Exists(unitPath);
            if (!installed && command == "refresh")
            {
                // Without a reporter service, an earlier opt-in has nothing to keep.
                SyncActionService(null, systemd);
                return;
            }
            if (command == "status")
            {
                if (!installed)
                {
                    Console.WriteLine("Reporter service not installed.");
                    return;
                }
                var enabled = systemd.Enabled(Unit);
                var active = systemd.Active(Unit);
                Console.WriteLine($"Reporter service enabled={enabled}, active={active}.");
                if (File.Exists(systemd.UnitFile(ActionPath)))
                {
                    var queue = systemd.Active(ActionPath);
                    Console.WriteLine($"Remote action service installed, queue active={queue}.");
                }
                return;
            }
            var executable = systemd.Executable;
            var unit = LinuxUnit(executable);
            var current = installed ? File.ReadAllText(unitPath) : null;
            if (installed && (File.GetAttributes(unitPath).HasFlag(FileAttributes.ReparsePoint) ||
                !systemd.RootOwned(unitPath) || !KnownLinuxUnit(current, executable)))
            {
                throw new InvalidOperationException();
            }
            if (command == "refresh")
            {
                if (SyncActionService(pin, systemd))
                {
                    // Only a new opt-in inherits the reporter's state. The updater restores
                    // the two units independently from its journal after refreshing the files.
                    if (pin != null && !updating)
                    {
                        if (systemd.Enabled(Unit))
                        {
                            systemd.Require("enable", ActionPath);
                        }
                        if (systemd.Active(Unit))
                        {
                            systemd.Require("start", ActionPath);
                        }
                    }
                    Console.WriteLine(pin != null
                        ? "Remote action service installed. Allowed actions run in fastacme-action.service."
                        : "Remote action service removed.");
                }
                if (current != unit)
                {
                    File.WriteAllText(unitPath, unit);
                    systemd.Require("daemon-reload");
                    if (!updating)
                    {
                        systemd.Require("try-restart", Unit);
                    }
                    Console.WriteLine("Reporter service updated. It can write only its own state.");
                }
                return;
            }
            if (command is "install" or "enable")
            {
                SyncActionService(pin, systemd);
                if (!installed)
                {
                    using var output = new StreamWriter(new FileStream(unitPath, FileMode.CreateNew, FileAccess.Write));
                    output.Write(unit);
                }
                else if (current != unit)
                {
                    File.WriteAllText(unitPath, unit);
                }
                systemd.Require("daemon-reload");
                if (pin != null)
                {
                    systemd.Require("enable", "--now", ActionPath);
                }
                systemd.Require("enable", "--now", Unit);
                if (installed && current != unit)
                {
                    systemd.Require("try-restart", Unit);
                }
                Console.WriteLine("Reporter service enabled and running.");
                return;
            }
            if (installed)
            {
                systemd.Require("disable", "--now", Unit);
                if (command == "uninstall")
                {
                    File.Delete(unitPath);
                    systemd.Require("daemon-reload");
                }
            }
            if (command == "uninstall")
            {
                SyncActionService(null, systemd);
            }
            else if (File.Exists(systemd.UnitFile(ActionPath)))
            {
                systemd.Require("disable", "--now", ActionPath);
            }
            Console.WriteLine(command == "uninstall" ? "Reporter service removed." : "Reporter service disabled.");
        }

        /// <summary>
        /// Install the action service and save the opt-in it verifies commands against, or
        /// remove both when renewals are not allowed. Returns true when units were added or removed.
        /// </summary>
        internal static bool SyncActionService(ActionPin? pin, Systemd systemd)
        {
            var pathFile = systemd.UnitFile(ActionPath);
            var units = new[] { (pathFile, ActionPathUnit()), (systemd.UnitFile(ActionUnit), ActionServiceUnit(systemd.Executable)) };
            foreach (var (path, _) in units)
            {
                if (File.Exists(path) && (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint) || !systemd.RootOwned(path)))
                {
                    throw new InvalidOperationException();
                }
            }
            if (pin == null)
            {
                systemd.SavePin(null);
                if (!units.Any(u => File.Exists(u.Item1)))
                {
                    return false;
                }
                if (File.Exists(pathFile))
                {
                    systemd.Require("disable", "--now", ActionPath);
                }
                foreach (var (path, _) in units)
                {
                    File.Delete(path);
                }
                systemd.Require("daemon-reload");
                return true;
            }
            systemd.SavePin(pin);
            bool added = !File.Exists(pathFile);
            foreach (var (path, text) in units)
            {
                if (!File.Exists(path) || File.ReadAllText(path) != text)
                {
                    var temporary = path + ".new";
                    File.Delete(temporary);
                    File.WriteAllText(temporary, text);
                    File.Move(temporary, path, overwrite: true);
                }
            }
            systemd.Require("daemon-reload");
            return added;
        }

        /// <summary>Capture restart intent without changing any service before the journal is durable.</summary>
        internal static ServiceSnapshot CaptureForUpdate(string executable)
        {
            if (OperatingSystem.IsWindows())
            {
                if (!RegisteredOnWindows(executable))
                {
                    return ServiceSnapshot.None;
                }
                using var service = new ServiceController(Name);
                return new(service.Status is ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending
                    ? [] : [Name], new Dictionary<string, string>());
            }
            return OperatingSystem.IsLinux() ? CaptureForUpdate(Linux with { Executable = executable }) : ServiceSnapshot.None;
        }

        [SupportedOSPlatform("windows")]
        private static bool RegisteredOnWindows(string executable)
        {
            using var registration = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name);
            return registration?.GetValue("ImagePath") is string image &&
                image.Equals($"\"{executable}\" --collector service", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Do not overwrite or start a registration another installation has taken over during recovery.</summary>
        internal static void RequireRegistration(string executable, ServiceSnapshot services)
        {
            if (!services.Installed)
            {
                return;
            }
            if (OperatingSystem.IsWindows() && RegisteredOnWindows(executable))
            {
                return;
            }
            if (OperatingSystem.IsLinux())
            {
                RequireRegistration(Linux with { Executable = executable });
                return;
            }
            throw new InvalidOperationException("The reporter is no longer registered for this installation.");
        }

        internal static void RequireRegistration(Systemd systemd)
        {
            if (!RunsHere(systemd))
            {
                throw new InvalidOperationException("The reporter is no longer registered for this installation.");
            }
        }

        // The one-shot action service can itself be running this update. Only the path that
        // launches it and the long-running reporter are controlled by the updater.
        private static string[] ManagedUnits(Systemd systemd) =>
            File.Exists(systemd.UnitFile(ActionPath)) ? [ActionPath, Unit] : [Unit];

        private static bool RunsHere(Systemd systemd)
        {
            var path = systemd.UnitFile(Unit);
            return File.Exists(path) &&
                File.ReadAllText(path).Contains($"ExecStart={systemd.Executable} ", StringComparison.Ordinal);
        }

        internal static ServiceSnapshot CaptureForUpdate(Systemd systemd)
        {
            if (!RunsHere(systemd))
            {
                return ServiceSnapshot.None;
            }
            var units = new[] { Unit, ActionPath, ActionUnit }.Select(systemd.UnitFile).Where(File.Exists)
                .ToDictionary(path => path, File.ReadAllText);
            var managed = ManagedUnits(systemd);
            return new(managed.Where(systemd.Active).ToArray(), units, Enabled: managed.Where(systemd.Enabled).ToArray());
        }

        /// <summary>Stop the current services, even if recovery is starting with a different version running.</summary>
        internal static void StopForUpdate(string executable)
        {
            if (OperatingSystem.IsWindows() && RegisteredOnWindows(executable))
            {
                using var service = new ServiceController(Name);
                if (service.Status is not (ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending))
                {
                    service.Stop(stopDependentServices: false);
                }
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
            }
            else if (OperatingSystem.IsLinux())
            {
                StopForUpdate(Linux with { Executable = executable });
            }
        }

        internal static void StopForUpdate(Systemd systemd)
        {
            if (!RunsHere(systemd))
            {
                return;
            }
            foreach (var name in ManagedUnits(systemd))
            {
                // Also cancel pending auto-restarts and wait for any stop already in progress.
                systemd.Require("stop", name);
                if (systemd.Active(name))
                {
                    throw new InvalidOperationException($"The service {name} did not stop.");
                }
            }
        }

        /// <summary>Start the saved services and verify that they keep running.</summary>
        internal static async Task StartAfterUpdate(ServiceSnapshot services, TimeSpan observe)
        {
            if (!services.Installed)
            {
                return;
            }
            if (OperatingSystem.IsLinux())
            {
                await StartAfterUpdate(services, observe, Linux);
            }
            else if (OperatingSystem.IsWindows())
            {
                using var service = new ServiceController(Name);
                if (service.Status != ServiceControllerStatus.Stopped)
                {
                    throw new InvalidOperationException($"The service {Name} was already running.");
                }
                if (services.Running.Contains(Name))
                {
                    service.Start();
                    service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                    await Task.Delay(observe);
                    service.Refresh();
                    if (service.Status != ServiceControllerStatus.Running)
                    {
                        throw new InvalidOperationException($"The service {Name} stopped after it was started.");
                    }
                }
            }
        }

        internal static async Task StartAfterUpdate(ServiceSnapshot services, TimeSpan observe, Systemd systemd)
        {
            var managed = ManagedUnits(systemd);
            // Management can be revoked while the update runs. A removed pin and both
            // removed action units supersede the saved queue state, never the reporter state.
            var watcher = managed.Contains(ActionPath);
            if (!File.Exists(systemd.UnitFile(Unit)) || watcher != File.Exists(systemd.UnitFile(ActionUnit)) ||
                (!watcher && systemd.HasPin()))
            {
                throw new InvalidOperationException("A reporter unit is missing.");
            }
            foreach (var name in managed)
            {
                if (systemd.Active(name))
                {
                    throw new InvalidOperationException($"The service {name} was already running.");
                }
                if (services.Enabled is { } enabled && systemd.Enabled(name) != enabled.Contains(name))
                {
                    systemd.Require(enabled.Contains(name) ? "enable" : "disable", name);
                }
            }
            if (services.Running.Count != 0)
            {
                foreach (var name in managed.Where(services.Running.Contains))
                {
                    systemd.Require("start", name);
                }
                await Task.Delay(observe);
            }
            foreach (var name in managed)
            {
                if (systemd.Active(name) != services.Running.Contains(name) ||
                    (services.Enabled is { } enabled && systemd.Enabled(name) != enabled.Contains(name)))
                {
                    throw new InvalidOperationException($"The service {name} did not return to its previous state.");
                }
            }
        }

        /// <summary>Restore the unit files that the previous version knows, where they are still in use.</summary>
        internal static void RestoreUnits(ServiceSnapshot services)
        {
            if (OperatingSystem.IsLinux() && services.Installed)
            {
                RestoreUnits(services, Linux);
            }
        }

        internal static void RestoreUnits(ServiceSnapshot services, Systemd systemd)
        {
            foreach (var path in new[] { Unit, ActionPath, ActionUnit }.Select(systemd.UnitFile))
            {
                if (services.Units.TryGetValue(path, out var text) && File.Exists(path) && File.ReadAllText(path) != text)
                {
                    File.WriteAllText(path, text);
                }
            }
            // A previous restore may have stopped after writing a file but before reloading.
            systemd.Require("daemon-reload");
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

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector
{
    internal static class CollectorCommand
    {
        /// <summary>Applies the service configuration of this version to an installed service.</summary>
        internal const string Refresh = "refresh";

        private const string Usage = """
            wacs --collector setup|once|run|status [--data <absolute directory>]
            wacs --collector manage [--off] [--data <absolute directory>]
            wacs --collector install|enable|disable|uninstall
            Setup sends a report. Acknowledgment saves a new pairing and clears
            any previous permission to renew. Keep the pairing during upgrades.
            Once sends now. Run follows the saved schedule in the foreground.
            During reporting key rotation the reporter adopts the new key.
            Before retiring the old key, check that the collector's status
            no longer marks this client as using the previous reporting key.
            Manage pins the management key and asks whether to allow signed
            requests to run existing renewals and to update FastACME.
            Manage --off revokes permission.
            Install or enable starts the background service. Disable stops it.
            Uninstall removes the service and retains the pairing.
            Use --data to isolate renewals and state from the machine installation.
            """;

        // The Linux action service can be installed or removed while the reporter stays running.
        internal static RunAction RouteActions(Func<ActionRoute> route, RunAction queued, RunAction direct) =>
            (command, signed, cancellationToken) => route() switch
            {
                ActionRoute.Direct => direct(command, signed, cancellationToken),
                ActionRoute.Queued => queued(command, signed, cancellationToken),
                _ => Task.FromResult(new ManagedOutcome(CommandResult.Failed, "unavailable"))
            };

        internal static async Task<int> ExecuteAsync(string[] args, ManagedActionHandler? actions = null)
        {
            try
            {
                if (args.Length == 0 || !args[0].Equals("--collector", StringComparison.OrdinalIgnoreCase))
                {
                    return Error(Usage);
                }
                if (args.Length == 1 || args is [_, "help" or "--help"])
                {
                    Console.WriteLine(Usage);
                    return 0;
                }
                var command = args[1].ToLowerInvariant();
                var rest = args[2..].ToList();
                var off = command == "manage" && rest.Remove("--off");
                var spool = command == ActionProcess.Command && rest.Remove("--spool");
                var detached = command == ActionProcess.Command && rest.Remove(DetachedHostUpdates.Switch);
                string? dataRoot = null;
                if (rest is ["--data", var path] && Path.IsPathFullyQualified(path)
                    && command is "setup" or "once" or "run" or "status" or "manage")
                {
                    dataRoot = Path.GetFullPath(path);
                    if (!Directory.Exists(dataRoot))
                    {
                        return Error("Create the isolated data directory before use.");
                    }
                }
                else if (rest.Count != 0 || command is not ("setup" or "once" or "run" or "status" or "manage"
                    or "install" or "enable" or "disable" or "uninstall" or "service" or Refresh or ActionProcess.Command))
                {
                    return Error(Usage);
                }
                if ((spool && !OperatingSystem.IsLinux()) || (detached && !OperatingSystem.IsWindows()))
                {
                    return Error(Usage);
                }
                if (dataRoot == null && !Environment.IsPrivilegedProcess)
                {
                    return Error("Machine reporting requires an elevated administrator or root.");
                }
                if (command == ActionProcess.Command)
                {
                    // Started by the reporter for one verified command, or on Linux by the
                    // action service for a spooled command. Keep standard output for the
                    // outcome and send everything else to the logs.
                    var result = Console.Out;
                    Console.SetOut(TextWriter.Null);
                    if (detached)
                    {
                        return await new DetachedHostUpdates(new ReporterStore(null).Root, TimeProvider.System)
                            .ServeAsync(actions, Console.In);
                    }
                    return spool
                        ? await ActionSpool.Machine.ServeAsync(actions, Console.Error)
                        : await ActionProcess.ServeAsync(actions, Console.In, result);
                }

                var store = new ReporterStore(dataRoot);
                var log = new ReporterLog(store.Root, TimeProvider.System, echo: command == "run");
                // Remote actions use the machine installation. An isolated data directory has none.
                var reporter = new Reporter(store, () => CertificateSnapshot.Read(dataRoot, command == "setup" && !store.Configured),
                    CollectorTransport.ReportAsync, TimeProvider.System, CollectorTransport.ExchangeAsync,
                    dataRoot != null ? null : RouteActions(ReporterService.GetActionRoute,
                        ActionSpool.Machine.RunAsync, ActionProcess.RunAsync), log,
                    dataRoot != null ? null
                        : OperatingSystem.IsWindows() ? new DetachedHostUpdates(store.Root, TimeProvider.System)
                        : new QueuedHostUpdates(ActionSpool.Machine, ReporterService.GetActionRoute));

                if (command == Refresh)
                {
                    // Started by the updater after the program files were replaced
                    return ReporterService.Manage(command, store.Configured ? Pin(store) : null, updating: true);
                }
                if (command is "disable" or "uninstall")
                {
                    return ReporterService.Manage(command);
                }
                if (command == "status")
                {
                    if (store.Configured)
                    {
                        using var lease = store.Acquire();
                        using var state = store.Read();
                        Console.WriteLine($"Client ID {state.Target.ClientId}");
                        Console.WriteLine($"Last acknowledgment {state.LastSuccess:u}");
                        Console.WriteLine($"Next full report {state.NextAttempt:u}");
                        Console.WriteLine(Describe(state.Management));
                        if (state.Management?.RunningUpdate is { } update)
                        {
                            Console.WriteLine($"Running since {update.StartedAt:u}: {update.Action} to version {update.Version}");
                        }
                    }
                    else
                    {
                        Console.WriteLine("No pairing configured.");
                    }
                    return dataRoot == null ? ReporterService.Manage(command) : 0;
                }
                if (command != "setup" && !store.Configured)
                {
                    return Error("No pairing configured. Run wacs --collector setup.");
                }
                if (command == "manage")
                {
                    var code = Manage(store, off, TimeProvider.System, Console.In, Console.Out);
                    // The Linux service unit depends on whether remote actions are allowed.
                    return code == 0 && dataRoot == null ? ReporterService.Manage("refresh", Pin(store)) : code;
                }
                if (command is "install" or "enable")
                {
                    // Validate access before registering an automatic service.
                    return ReporterService.Manage(command, Pin(store));
                }
                if (command == "service")
                {
                    if (!OperatingSystem.IsWindows())
                    {
                        return Error(Usage);
                    }
                    WindowsReporter.RunService(reporter);
                    return 0;
                }

                using var stop = new CancellationTokenSource();
                void Cancel(object? sender, ConsoleCancelEventArgs e)
                {
                    e.Cancel = true;
                    stop.Cancel();
                }
                using var termination = OperatingSystem.IsLinux()
                    ? PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx => { ctx.Cancel = true; stop.Cancel(); })
                    : null;
                Console.CancelKeyPress += Cancel;
                try
                {
                    if (command == "setup")
                    {
                        return await SetupAsync(reporter, dataRoot == null, stop.Token);
                    }
                    if (command == "once")
                    {
                        if ((await reporter.CheckAsync(true, stop.Token)).Sent != true)
                        {
                            return Error("Report failed. See reporter.log beside the reporter state. The next scheduled attempt follows within one hour.");
                        }
                        Console.WriteLine("OK");
                        return 0;
                    }
                    await reporter.RunAsync(stop.Token);
                    return 0;
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested)
                {
                    return command == "run" ? 0 : 1;
                }
                finally
                {
                    Console.CancelKeyPress -= Cancel;
                }
            }
            catch (Exception)
            {
                return Error("Collector command failed. Check reporter state, permissions and service configuration.");
            }
        }

        // The saved opt-in when it lets the reporter run renewals, otherwise null.
        private static ActionPin? Pin(ReporterStore store)
        {
            using var lease = store.Acquire();
            using var state = store.Read();
            return state.Management is { Enabled: true, Capabilities.Length: > 0 } management
                ? new ActionPin(management.Key!, management.Capabilities, state.Target.ClientId)
                : null;
        }

        private static string Describe(ManagementState? management)
        {
            if (management is not { Enabled: true })
            {
                return "Remote management off.";
            }
            var text = new StringBuilder("Remote management on.").AppendLine()
                .AppendLine($"Management key SHA-256 {ManagementKey.Fingerprint(management.Key!)}")
                .AppendLine($"Allowed actions: {(management.Capabilities.Length == 0 ? "none" : string.Join(", ", management.Capabilities))}")
                .AppendLine($"Poll interval {management.PollInterval.TotalMinutes:0} minutes")
                .Append($"Last consumed sequence {management.LastSequence}");
            if (management.FallingBack)
            {
                text.AppendLine().Append("The collector does not answer version 2 messages. Commands are not received. " +
                    $"Next version 2 attempt after {management.RetryAt:u}");
            }
            else if (management.Capabilities.Length > 0 && management.RunningUpdate == null)
            {
                text.AppendLine().Append($"Next management poll {management.NextPoll:u}");
            }
            return text.ToString();
        }

        /// <summary>
        /// Local opt-in. Nothing the collector sends can change what is stored here.
        /// </summary>
        internal static int Manage(ReporterStore store, bool off, TimeProvider clock, TextReader input, TextWriter output)
        {
            using var lease = store.Acquire();
            using var state = store.Read();
            var current = state.Management ?? new ManagementState();
            if (off)
            {
                // Keep the sequence and any in-flight outcome for the same key.
                store.Save(state with { Management = current with { Key = null, Capabilities = [] } });
                output.WriteLine("Remote management is off. The management key was discarded.");
                return 0;
            }

            output.WriteLine("Remote management lets the holder of the collector's management key");
            output.WriteLine("start the actions you allow below on this host. Reporting works without it.");
            output.Write("Management key: ");
            string key;
            try
            {
                key = ManagementKey.Parse((input.ReadLine() ?? "").Trim());
            }
            catch (ArgumentException)
            {
                return Error("Invalid management key. Remote management unchanged.");
            }
            var fingerprint = ManagementKey.Fingerprint(key);
            output.WriteLine($"SHA-256 fingerprint: {fingerprint}");
            output.Write("Does this match the fingerprint that the collector shows? [y/N] ");
            if (!Confirmed(input))
            {
                return Error("Remote management unchanged.");
            }
            output.Write("Allow signed requests to run existing renewals, including forced runs? [y/N] ");
            var capabilities = new List<string>();
            if (Confirmed(input))
            {
                capabilities.Add(ManagementState.Renew);
            }
            output.Write("Allow signed requests to install signed FastACME releases on this host and to restore the previous version? [y/N] ");
            if (Confirmed(input))
            {
                capabilities.Add(ManagementState.Update);
                output.Write("Allow this for releases with a new major version too? [y/N] ");
                if (Confirmed(input))
                {
                    capabilities.Add(ManagementState.UpdateMajor);
                }
            }
            output.Write($"Minutes between polls, {ManagementState.MinPollMinutes} to {ManagementState.MaxPollMinutes} [{current.PollMinutes}]: ");
            var interval = current.PollMinutes;
            var answer = input.ReadLine()?.Trim() ?? "";
            if (answer.Length != 0 && (!int.TryParse(answer, NumberStyles.None, CultureInfo.InvariantCulture, out interval)
                || interval is < ManagementState.MinPollMinutes or > ManagementState.MaxPollMinutes))
            {
                return Error("Invalid poll interval. Remote management unchanged.");
            }

            // The sequence counter belongs to one management key.
            var sameKey = current.SequenceKey == fingerprint;
            store.Save(state with
            {
                // The first managed request is a full report. It tells the collector what is allowed.
                NextAttempt = clock.GetUtcNow(),
                Management = current with
                {
                    Key = key,
                    Capabilities = [.. capabilities],
                    PollMinutes = interval,
                    SequenceKey = fingerprint,
                    LastSequence = sameKey ? current.LastSequence : 0,
                    Results = sameKey ? current.Results : [],
                    RunningUpdate = sameKey ? current.RunningUpdate : null,
                    NextPoll = clock.GetUtcNow(),
                    SilentExchanges = 0,
                    RetryAt = default
                }
            });
            output.WriteLine(capabilities.Count == 0
                ? "Remote management is on. No action is allowed. Commands will be rejected."
                : "Remote management is on. Allowed actions: " + string.Join(", ", capabilities) + ".");
            output.WriteLine("A running reporter applies the change within five minutes.");
            return 0;
        }

        private static bool Confirmed(TextReader input) => input.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes";

        private static async Task<int> SetupAsync(Reporter reporter, bool machine, CancellationToken cancellationToken)
        {
            Console.Write("Collector IP address: ");
            var address = Console.ReadLine()?.Trim() ?? "";
            Console.Write("UDP port: ");
            if (!int.TryParse(Console.ReadLine()?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port)
                || port is < 1 or > 65535)
            {
                return Error("Choose a UDP port between 1 and 65535.");
            }
            Console.Write("Remote key: ");
            CollectorTarget target;
            string token;
            try
            {
                (target, token) = CollectorTransport.Parse(address, port, ReadKey().Trim());
            }
            catch (ArgumentException)
            {
                return Error("Invalid collector IP address, port or remote key.");
            }
            if (!await reporter.EnrollAsync(target, token, cancellationToken))
            {
                return Error("Pairing failed. Check local renewals, the remote key and UDP connectivity. Pairing unchanged.");
            }
            Console.WriteLine("OK");
            return FinishPairing(machine, Console.IsInputRedirected ? null : Console.In, Console.Out,
                command => ReporterService.Manage(command, pin: null));
        }

        internal static int FinishPairing(bool machine, TextReader? input, TextWriter output, Func<string, int> service)
        {
            if (!machine)
            {
                return 0;
            }
            // A new pairing clears management consent even when the user skips installation.
            const string refreshError = "Pairing saved. Could not refresh the installed reporter. Check service permissions.";
            try
            {
                if (service("refresh") != 0)
                {
                    return Error(refreshError);
                }
            }
            catch (Exception)
            {
                return Error(refreshError);
            }
            if (input != null)
            {
                output.Write("Install and start the reporting service? [y/N] ");
                if (input.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes")
                {
                    return service("install");
                }
            }
            return 0;
        }

        private static string ReadKey()
        {
            if (Console.IsInputRedirected)
            {
                var value = Console.ReadLine() ?? "";
                Console.WriteLine();
                return value;
            }
            var key = new StringBuilder();
            while (true)
            {
                var input = Console.ReadKey(intercept: true);
                if (input.Key == ConsoleKey.Enter)
                {
                    Console.WriteLine();
                    return key.ToString();
                }
                if (input.Key == ConsoleKey.Backspace && key.Length > 0)
                {
                    key.Length--;
                    Console.Write("\b \b");
                }
                else if (!char.IsControl(input.KeyChar))
                {
                    key.Append(input.KeyChar);
                    Console.Write('*');
                }
            }
        }

        internal static int Error(string message)
        {
            Console.Error.WriteLine(message);
            return 1;
        }
    }
}

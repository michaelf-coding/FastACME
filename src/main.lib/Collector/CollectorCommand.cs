using System;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector
{
    internal static class CollectorCommand
    {
        private const string Usage = """
            wacs --collector setup|once|run|status [--data <absolute directory>]
            wacs --collector install|enable|disable|uninstall
            Setup sends one report and saves the pairing after acknowledgment.
            Once sends now. Run follows the saved schedule in the foreground.
            Install or enable starts the background service. Disable stops it.
            Uninstall removes the service and retains the pairing.
            Use --data to isolate renewals and state from the machine installation.
            """;

        internal static async Task<int> ExecuteAsync(string[] args)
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
                string? dataRoot = null;
                if (args is [_, _, "--data", var path] && Path.IsPathFullyQualified(path)
                    && command is "setup" or "once" or "run" or "status")
                {
                    dataRoot = Path.GetFullPath(path);
                    if (!Directory.Exists(dataRoot))
                    {
                        return Error("Create the isolated data directory before use.");
                    }
                }
                else if (args.Length != 2 || command is not ("setup" or "once" or "run" or "status"
                    or "install" or "enable" or "disable" or "uninstall" or "service"))
                {
                    return Error(Usage);
                }
                if (dataRoot == null && !Environment.IsPrivilegedProcess)
                {
                    return Error("Machine reporting requires an elevated administrator or root.");
                }

                var store = new ReporterStore(dataRoot);
                var reporter = new Reporter(store, () => CertificateSnapshot.Read(dataRoot, command == "setup" && !store.Configured),
                    CollectorTransport.SendBurstAsync, TimeProvider.System);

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
                        Console.WriteLine($"Last acknowledgment {state.LastSuccess:u}");
                        Console.WriteLine($"Next scheduled attempt {state.NextAttempt:u}");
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
                if (command is "install" or "enable")
                {
                    // Validate access before registering an automatic service.
                    using (store.Acquire())
                    using (store.Read()) { }
                    return ReporterService.Manage(command);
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
                            return Error("Report failed. The next scheduled attempt is in one hour.");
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
            if (machine && !Console.IsInputRedirected)
            {
                Console.Write("Install and start the reporting service? [y/N] ");
                if (Console.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes")
                {
                    return ReporterService.Manage("install");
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

// Modified by the FastACME project from simple-acme.
using Autofac;
using FastACME.Updates;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Services;
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Host
{
    /// <summary>
    /// This class serves as bootstrapper to call the main library
    /// </summary>
    internal class Program
    {
        /// <summary>
        /// Prevent starting program twice at the same time
        /// </summary>
        private static Mutex? _globalMutex;

        private async static Task Main(string[] args)
        {
            // Reports run independently of renewals, their mutex and their logs.
            if (args.Contains("--collector", StringComparer.OrdinalIgnoreCase))
            {
                Environment.ExitCode = await CollectorCommand.ExecuteAsync(args, ManagedAction.RunAsync).ConfigureAwait(false);
                return;
            }

            // Started by the updater of the previous version, which holds the lock of this program
            if (args is [UpdateHost.TestArgument] or [UpdateHost.TestArgument, "--baseuri", _])
            {
                Environment.ExitCode = await InstallationTest.RunAsync(args[1..]).ConfigureAwait(false);
                return;
            }

            // Never dispatch a scheduled renewal against a partially recovered installation.
            try
            {
                switch (await InstallationTest.RecoverAsync().ConfigureAwait(false))
                {
                    case RecoveryResult.Busy:
                        Console.Error.WriteLine(" An update or renewal is still running. Try again later.");
                        Environment.ExitCode = 1;
                        return;
                    case RecoveryResult.Restored:
                    case RecoveryResult.Resumed:
                        Environment.ExitCode = await InstallationTest.RestartAsync(VersionService.ExePath, args).ConfigureAwait(false);
                        return;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($" An interrupted update could not be recovered. {ex.Message}");
                Environment.ExitCode = 1;
                return;
            }

            // Error handling
            AppDomain.CurrentDomain.UnhandledException += 
                new UnhandledExceptionEventHandler(OnUnhandledException);

            // Are we running in verbose mode?
            var verbose = args.Contains("--verbose") || args.Contains("/verbose");

            // Are we running in config mode?
            var config = args.Contains("--config") || args.Contains("/config");

            // The main class might change the character encoding
            // save the original setting so that it can be restored
            // after the run.
            var originalOut = Console.OutputEncoding;
            var originalIn = Console.InputEncoding;
            try
            {
                // Setup IOC container
                var container = Autofac.Container(args, verbose, config);
                AllowInstanceToRun(container);
                var wacs = container.Resolve<Wacs>();
                Environment.ExitCode = await wacs.Start().ConfigureAwait(false);
            } 
            catch (Exception ex)
            {
                Console.WriteLine(" Error in main function: " + ex.Message);
                if (verbose)
                {
                    Console.WriteLine(ex.StackTrace);
                    while (ex.InnerException != null) {
                        ex = ex.InnerException;
                        Console.WriteLine(ex.Message);
                        Console.WriteLine(ex.StackTrace);
                    }
                }
                FriendlyClose();
            } 
            finally
            {
                // Restore original code page
                Console.OutputEncoding = originalOut;
                Console.InputEncoding = originalIn;
                _globalMutex?.Dispose();
            }
        }

        /// <summary>
        /// Block multiple instances from running at the same time
        /// on the same configuration path, because they might 
        /// overwrite eachothers stuff
        /// </summary>
        /// <returns></returns>
        private static void AllowInstanceToRun(ILifetimeScope container)
        {
            var logger = container.Resolve<ILogService>();
            _globalMutex = new Mutex(true, "wacs.exe", out var created);
            if (!created)
            {
                logger.Warning("Another instance of wacs.exe is already running, waiting for that to close...");
                try
                {
                    _ = _globalMutex.WaitOne();
                } 
                catch (AbandonedMutexException)
                {
                    return;
                }
            }
        }

        /// <summary>
        /// Close in a friendly way
        /// </summary>
        private static void FriendlyClose()
        {
            try
            {
                _globalMutex?.ReleaseMutex();
            } 
            catch
            {

            }
            Environment.ExitCode = -1;
            if (Environment.UserInteractive)
            {
                Console.WriteLine(" Press <Enter> to close");
                _ = Console.ReadLine();
            }
        }

        /// <summary>
        /// Final resort to catch unhandled exceptions and log something
        /// before the runtime explodes.
        /// </summary>
        /// <param name="sender"></param>
        /// <param name="args"></param>
        private static void OnUnhandledException(object sender, UnhandledExceptionEventArgs args)
        {
            var ex = (Exception)args.ExceptionObject;
            Console.WriteLine(" Unhandled exception caught: " + ex.Message);
        }
    }
}

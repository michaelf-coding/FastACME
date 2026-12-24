using Microsoft.Win32;
using PKISharp.WACS.Collector;
using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FastACME.Updates;

/// <summary>Starts the installed executable and controls the collector reporter during an update.</summary>
internal sealed class UpdateHost(string executable, Uri endpoint) : IUpdateHost
{
    /// <summary>Starts the program only to print an <see cref="InstallationHealth"/>.</summary>
    internal const string TestArgument = "--update-verify";

    // Written by the Windows installer, see build/installer/fastacme.iss
    private const string InstallerKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E4D2B6C8-93A1-4F57-8C0E-2B7A61F5D309}_is1";

    private static readonly TimeSpan TestTimeout = TimeSpan.FromMinutes(3), Observe = TimeSpan.FromSeconds(10);

    public ServiceSnapshot CaptureServices() => ReporterService.CaptureForUpdate(executable);

    public void StopServices() => ReporterService.StopForUpdate(executable);

    public async Task StartServices(ServiceSnapshot services)
    {
        ReporterService.RequireRegistration(executable, services);
        await Refresh(services);
        await ReporterService.StartAfterUpdate(services, Observe);
    }

    public async Task RestoreServices(ServiceSnapshot services)
    {
        ReporterService.RequireRegistration(executable, services);
        ReporterService.RestoreUnits(services);
        await ReporterService.StartAfterUpdate(services, Observe);
    }

    /// <summary>Package managers compare the listed version with their own to offer an upgrade.</summary>
    public void RecordVersion(string version)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        try
        {
            using var view = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = view.OpenSubKey(InstallerKey, writable: true);
            if (key?.GetValue("InstallLocation") is string { Length: > 0 } location &&
                string.Equals(Path.TrimEndingDirectorySeparator(location), Path.GetDirectoryName(executable), StringComparison.OrdinalIgnoreCase))
            {
                key.SetValue("DisplayVersion", version);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // The program works without it. The next update writes the version again.
        }
    }

    internal Func<string[], Task<(int ExitCode, string Output)>>? RunTest { get; init; }

    public async Task<InstallationHealth> TestInstallation()
    {
        var (exitCode, output) = await (RunTest ?? Run)([TestArgument, "--baseuri", endpoint.AbsoluteUri]);
        try
        {
            if (exitCode == 0 && JsonSerializer.Deserialize(output, UpdateJournalJson.Default.InstallationHealth) is { } health)
            {
                return health;
            }
        }
        catch (JsonException) { }
        throw new UpdateException($"FastACME did not start correctly (exit code {exitCode}).");
    }

    /// <summary>
    /// Load every library of this program. They are read from the executable when they are first
    /// used, which is no longer possible after the executable was replaced.
    /// </summary>
    [UnconditionalSuppressMessage("Trimming", "IL2026", Justification = "Libraries that were trimmed are not used by this program.")]
    internal static void LoadLibraries()
    {
        var known = new HashSet<string>(StringComparer.Ordinal);
        var pending = new Queue<Assembly>(AppDomain.CurrentDomain.GetAssemblies());
        while (pending.TryDequeue(out var assembly))
        {
            foreach (var reference in assembly.GetReferencedAssemblies().Where(r => known.Add(r.FullName)))
            {
                try
                {
                    pending.Enqueue(Assembly.Load(reference));
                }
                catch (Exception ex) when (ex is IOException or BadImageFormatException)
                {
                    // Not part of this build
                }
            }
        }
    }

    // The installed version knows which service configuration it needs
    private async Task Refresh(ServiceSnapshot services)
    {
        if (!services.Installed)
        {
            return;
        }
        var (exitCode, _) = await Run("--collector", CollectorCommand.Refresh);
        if (exitCode != 0)
        {
            throw new UpdateException("The reporter service could not be updated.");
        }
    }

    private async Task<(int ExitCode, string Output)> Run(params string[] arguments)
    {
        var options = new ProcessStartInfo(executable, arguments)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        try
        {
            using var process = Process.Start(options) ?? throw new UpdateException("FastACME did not start.");
            using var timeout = new CancellationTokenSource(TestTimeout);
            process.StandardInput.Close();
            var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var error = process.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token);
                await error;
                return (process.ExitCode, await output);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw new UpdateException("FastACME did not respond.");
            }
        }
        catch (Win32Exception ex)
        {
            throw new UpdateException($"FastACME did not start. {ex.Message}", ex);
        }
    }
}

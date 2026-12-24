using PKISharp.WACS.Clients;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FastACME.Updates;

/// <summary>Updates this installation, or restores the previous version, after confirmation.</summary>
internal sealed class UpdateService(
    ILogService log,
    ISettings settings,
    IInputService input,
    IProxyService proxy,
    IPluginService plugins,
    UpdateClient client)
{
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(30);

    // The action service stops after 45 minutes, of which waiting for renewals can take 15.
    private static readonly TimeSpan ManagedDownloadTimeout = TimeSpan.FromMinutes(20);

    private static string ProgramFolder => VersionService.ResourcePath;
    private static string Executable => Path.Combine(ProgramFolder, OperatingSystem.IsWindows() ? "wacs.exe" : "wacs");

    /// <summary>A newer release found by an earlier check, or null.</summary>
    internal AvailableUpdate? Available() => client.Known();

    /// <summary>Handles --update and --rollback. Returns true when the program files were replaced.</summary>
    internal async Task<bool> Run(MainArguments arguments)
    {
        if (arguments.Update && arguments.Rollback)
        {
            throw new UpdateException("Use either --update or --rollback.");
        }
        return arguments.Rollback
            ? await Rollback(arguments.Yes)
            : await Update(arguments.Yes, arguments.Check, arguments.FromFolder);
    }

    /// <summary>Install the latest release. Returns true when it was installed.</summary>
    internal async Task<bool> Update(bool confirmed = false, bool checkOnly = false, string? folder = null)
    {
        CheckInstallation(checkOnly);
        var manifest = await GetManifest(folder);
        var host = new UpdateHost(Executable, settings.BaseUri);
        var installer = new UpdateInstaller(Installation(), host, log);
        var plan = installer.Plan(manifest);
        if (plan == null)
        {
            log.Information("FastACME {version} is the latest release.", VersionService.DisplayVersion);
            return false;
        }

        input.CreateSpace();
        input.Show("Installed version", VersionService.DisplayVersion);
        input.Show("New version", $"{manifest.Version}{(manifest.Security ? " (security release)" : "")}");
        input.Show("Release notes", manifest.Notes);
        input.Show("Program folder", ProgramFolder);
        input.Show("Download", string.Join(", ", plan.Archives.Select(a => a.File.Name)) + $" ({Math.Max(1, plan.Size / 1048576)} MB)");
        if (manifest.Requires.TryGetValue(UpdateManifest.Collector, out var collector))
        {
            input.Show("Collector", $"A paired collector needs version {collector} or later. Update it first.");
        }
        input.Show("Before installing", "Back up this installation and its configuration. The reporter will pause during the update.");
        if (!manifest.RollbackSafe)
        {
            input.Show("Rollback", "Automatic rollback is unavailable. Keep the previous binaries and matching backup.");
        }
        if (checkOnly)
        {
            log.Information("FastACME {version} can be installed with wacs --update.", manifest.Version);
            return false;
        }
        if (!confirmed && !await Confirm($"Install FastACME {manifest.Version}?"))
        {
            return false;
        }

        using var timeout = new CancellationTokenSource(DownloadTimeout);
        using var http = folder == null ? await proxy.GetHttpsOnlyHttpClient() : null;
        log.Information("Downloading FastACME {version}...", manifest.Version);
        await installer.Download(plan, (file, cancellationToken) => Open(http, folder, manifest, file, cancellationToken), timeout.Token);
        log.Information("Installing FastACME {version}...", manifest.Version);
        var before = await host.TestInstallation();
        UpdateHost.LoadLibraries();
        await installer.Install(plan, before);
        log.Information(LogType.All, "FastACME was updated from {old} to {new}. Start the program again to use the new version.",
            VersionService.DisplayVersion, manifest.Version);
        return true;
    }

    /// <summary>
    /// Runs an update or a rollback for a signed command of the collector. Nobody is present to
    /// read a message, so the details go to the log and the collector receives the reason only.
    /// </summary>
    internal async Task<ManagedOutcome> RunManaged(ManagedActionRequest request)
    {
        var rollback = request.Action == ManagementState.Rollback;
        log.Information(LogType.All, "Collector command: {action} to version {version}", request.Action, request.Version);
        ManagedOutcome Rejected(string reason, Exception? ex = null) => Stopped(CommandResult.Rejected, reason, ex);
        ManagedOutcome Failed(string reason, Exception? ex = null) => Stopped(CommandResult.Failed, reason, ex);
        ManagedOutcome Stopped(string status, string reason, Exception? ex)
        {
            log.Error("Collector command not completed: {reason}. {message}", reason, ex?.Message ?? ManagedOutcome.Describe(reason));
            return new(status, reason);
        }

        try
        {
            CheckInstallation(false);
        }
        catch (UpdateException ex)
        {
            return Rejected("update-unavailable", ex);
        }
        var host = new UpdateHost(Executable, settings.BaseUri);
        var installer = new UpdateInstaller(Installation(), host, log);
        UpdatePlan? plan = null;
        if (rollback)
        {
            UpdateJournal? previous;
            try
            {
                previous = installer.Previous();
            }
            catch (UpdateException ex)
            {
                return Rejected("no-previous", ex);
            }
            if (previous == null || previous.From != request.Version)
            {
                return Rejected("no-previous");
            }
            if (!previous.RollbackSafe)
            {
                return Rejected("manual-update");
            }
        }
        else
        {
            using var timeout = new CancellationTokenSource(ManagedDownloadTimeout);
            try
            {
                var manifest = await GetManifest(null);
                if (manifest.Version.ToString() != request.Version)
                {
                    return Rejected("not-latest");
                }
                try
                {
                    plan = installer.Plan(manifest);
                }
                catch (UpdateException ex)
                {
                    return Rejected("manual-update", ex);
                }
                if (plan == null)
                {
                    return Rejected("not-newer");
                }
                using var http = await proxy.GetHttpsOnlyHttpClient();
                await installer.Download(plan, (file, cancellationToken) => Open(http, null, manifest, file, cancellationToken), timeout.Token);
            }
            catch (Exception ex) when (ex is UpdateException or UpdateManifestException or HttpRequestException or IOException or OperationCanceledException)
            {
                return Failed("download-failed", ex);
            }
        }

        try
        {
            if (plan == null)
            {
                UpdateHost.LoadLibraries();
                await installer.Rollback();
                return new(CommandResult.Applied, "restored");
            }
            var before = await host.TestInstallation();
            UpdateHost.LoadLibraries();
            await installer.Install(plan, before);
            return new(CommandResult.Applied, "updated");
        }
        catch (Exception ex)
        {
            return Failed(ex switch
            {
                UpdateException { Busy: true } => "busy",
                UpdateException { ServiceFailure: true } => "service-failed",
                UpdateException { Incomplete: true } => "update-incomplete",
                _ => "update-failed"
            }, ex);
        }
    }

    /// <summary>Restore the version that the last update replaced. Returns true when it was restored.</summary>
    internal async Task<bool> Rollback(bool confirmed = false)
    {
        CheckInstallation(false);
        var installer = new UpdateInstaller(Installation(), new UpdateHost(Executable, settings.BaseUri), log);
        var previous = installer.Previous() ?? throw new UpdateException("There is no previous version to restore.");
        if (!confirmed && !await Confirm($"Restore FastACME {previous.From} and remove {previous.To}?"))
        {
            return false;
        }
        UpdateHost.LoadLibraries();
        await installer.Rollback();
        log.Information(LogType.All, "FastACME {version} was restored. Start the program again to use it.", previous.From);
        return true;
    }

    /// <summary>What this installation reports. Compared before and after an update.</summary>
    internal static async Task<InstallationHealth> Health(IPluginService plugins, IRenewalStore renewals) =>
        new(VersionService.DisplayVersion, (await renewals.List()).Count, ExternalPlugins(plugins).Length);

    internal static UpdateInstaller RecoveryInstaller(ISettings settings, ILogService log) =>
        settings.Valid ? new(Describe(settings), new UpdateHost(Executable, settings.BaseUri), log)
            : throw new UpdateException("Unable to load the settings for the interrupted update.");

    // Libraries on disk that contain a plugin. The built-in plugins have no location.
    private static string[] ExternalPlugins(IPluginService plugins) =>
        [.. plugins.GetPlugins().Select(p => p.Backend)
            .Concat(plugins.GetSecretServices().Select(p => p.Backend))
            .Concat(plugins.GetNotificationTargets().Select(p => p.Backend))
            .Select(type => type.Assembly.Location).Where(path => path.Length > 0).Distinct()];

    private Installation Installation() => Describe(settings) with
    {
        OtherPlugins = [.. ExternalPlugins(plugins).Select(path => Path.GetFileName(path)!)
            .Where(file => !UpdateInstaller.IsPluginLibrary(file))]
    };

    private static Installation Describe(ISettings settings) => new()
    {
        BaseUri = settings.BaseUri,
        ProgramFolder = ProgramFolder,
        PluginFolder = settings.Client.PluginPath,
        UpdateFolder = Path.Combine(settings.Client.ConfigRoot, "updates"),
        ConfigurationRoot = settings.Client.ConfigRoot,
        Version = VersionService.SoftwareVersion,
        DisplayVersion = VersionService.DisplayVersion,
        Pluggable = VersionService.Pluggable,
        CheckPluginFolder = !settings.ScheduledTask.AllowUnprotectedInstallPath && settings.Security.FolderTrust != FolderTrustMode.Warn
    };

    private void CheckInstallation(bool checkOnly)
    {
        if (VersionService.DotNetTool)
        {
            throw new UpdateException("This copy was installed as a .NET tool. Update it with the dotnet tool update command.");
        }
        if (!File.Exists(Executable))
        {
            throw new UpdateException($"{Executable} was not found. Installations with a renamed executable cannot be updated automatically.");
        }
        if (checkOnly)
        {
            return;
        }
        if (!Environment.IsPrivilegedProcess)
        {
            throw new UpdateException(OperatingSystem.IsWindows()
                ? "Run FastACME as administrator to replace the program files."
                : "Run FastACME as root to replace the program files.");
        }
        if (!settings.ScheduledTask.AllowUnprotectedInstallPath && !PathTrust.TrustedInstallLocation(Executable, out var failing))
        {
            throw new UpdateException($"{failing?.FullName ?? Executable} fails the ownership and permission check. See docs/troubleshooting.md.");
        }
        Describe(settings).RequireTrustedPluginFolder();
    }

    private async Task<bool> Confirm(string question)
    {
        if (Console.IsInputRedirected)
        {
            throw new UpdateException("Add --yes to continue without a prompt.");
        }
        return await input.PromptYesNo(question, false);
    }

    private async Task<UpdateManifest> GetManifest(string? folder)
    {
        try
        {
            return folder == null ? await client.FetchLatest() : client.Verify(
                await File.ReadAllBytesAsync(Path.Combine(folder, UpdateManifest.FileName)),
                await File.ReadAllBytesAsync(Path.Combine(folder, UpdateManifest.SignatureName)));
        }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            throw new UpdateException("The latest release cannot be installed automatically. See " +
                UpdateManifest.Releases(UpdateManifest.FastAcme));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            throw new UpdateException("Unable to download the update information.", ex);
        }
    }

    private static async Task<Stream> Open(HttpClient? http, string? folder, UpdateManifest manifest, UpdateFile file,
        CancellationToken cancellationToken)
    {
        if (http == null)
        {
            var path = Path.Combine(folder!, file.Name);
            return File.Exists(path) ? File.OpenRead(path) : throw new UpdateException($"{path} was not found.");
        }
        var address = $"{UpdateManifest.Releases(UpdateManifest.FastAcme)}/download/v{manifest.Version}/{file.Name}";
        var response = await http.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStreamAsync(cancellationToken);
    }
}

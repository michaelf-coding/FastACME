using Microsoft.Win32.SafeHandles;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FastACME.Updates;

/// <summary>An update that was not installed. The message is for the user.</summary>
internal sealed class UpdateException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>Files were replaced and could not be restored.</summary>
    internal bool Incomplete { get; init; }

    internal bool ServiceFailure { get; init; }

    /// <summary>Another update or a renewal was running. Nothing was changed.</summary>
    internal bool Busy { get; init; }
}

internal enum RecoveryResult { None, Busy, Restored, Resumed }

/// <summary>The parts of the system that the updater controls. Replaceable for tests.</summary>
internal interface IUpdateHost
{
    /// <summary>Capture restart intent without stopping anything.</summary>
    ServiceSnapshot CaptureServices();
    void StopServices();

    /// <summary>Let the installed version update the service configuration, then start the services.</summary>
    Task StartServices(ServiceSnapshot services);

    /// <summary>Restore the service configuration of the previous version and start the services.</summary>
    Task RestoreServices(ServiceSnapshot services);

    /// <summary>Record the installed version where the operating system lists programs.</summary>
    void RecordVersion(string version);

    /// <summary>Start the installed executable and return what it reports.</summary>
    Task<InstallationHealth> TestInstallation();
}

/// <summary>The copy of the program that is updated.</summary>
internal sealed record Installation
{
    /// <summary>Folder with the executable.</summary>
    public required string ProgramFolder { get; init; }

    /// <summary>Second folder that plugins are loaded from.</summary>
    public required string PluginFolder { get; init; }

    /// <summary>Shared updater lock and per-installation folders.</summary>
    public required string UpdateFolder { get; init; }

    /// <summary>Folder whose subfolders hold the renewals of each ACME endpoint.</summary>
    public required string ConfigurationRoot { get; init; }
    public required Uri BaseUri { get; init; }
    public required Version Version { get; init; }
    public required string DisplayVersion { get; init; }
    public required bool Pluggable { get; init; }

    /// <summary>Plugin libraries that are loaded but do not follow the names of the published plugins.</summary>
    public IReadOnlyList<string> OtherPlugins { get; init; } = [];

    /// <summary>Change a separate plugin folder only when it passes the ownership and permission check.</summary>
    public bool CheckPluginFolder { get; init; }
    public string Rid { get; init; } = CurrentRid;
    public string Executable => Rid.StartsWith("win-", StringComparison.Ordinal) ? "wacs.exe" : "wacs";
    public string Kind => Pluggable ? "pluggable" : "trimmed";

    /// <summary>
    /// Apply the check that plugins have to pass to be loaded to the plugin folder and everything below it.
    /// The program folder has its own check.
    /// </summary>
    internal void RequireTrustedPluginFolder()
    {
        var folder = new DirectoryInfo(PluginFolder);
        if (!CheckPluginFolder || !folder.Exists || UpdateInstaller.SamePath(folder.FullName, ProgramFolder))
        {
            return;
        }
        // The folder itself is tested before its content is listed.
        foreach (var entry in new[] { folder }.Concat(folder.EnumerateDirectories("*", SearchOption.AllDirectories)))
        {
            if (!PathTrust.IsTrusted(entry))
            {
                throw new UpdateException($"{entry.FullName} fails the ownership and permission check. See docs/troubleshooting.md.");
            }
        }
    }

    internal static string CurrentRid => (OperatingSystem.IsWindows() ? "win-" : OperatingSystem.IsLinux() ? "linux-" : "other-") +
        RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant();
}

/// <summary>The archives to install, with the folder that each of them is extracted to.</summary>
internal sealed record UpdatePlan(UpdateManifest Manifest, IReadOnlyList<(UpdateFile File, string Folder)> Archives)
{
    internal long Size => Archives.Sum(a => a.File.Size);
}

/// <summary>
/// Replaces the files of an installation with those of a newer release and restores them when the
/// new version does not work. Only accepts files that a verified manifest lists.
/// </summary>
internal sealed partial class UpdateInstaller(Installation installation, IUpdateHost host, ILogService log)
{
    internal const string JournalFile = "update-in-progress.json";
    private const string BackupFolder = "previous", OlderFolder = "older", DownloadFolder = "download";
    private const string BackupJournal = "update.json", NewSuffix = ".fastacme-new", OldSuffix = ".fastacme-old";
    private const long MaxExtractedBytes = 1024L * 1024 * 1024;

    /// <summary>How long to wait for renewals that are running.</summary>
    internal TimeSpan LockWait { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Opens a release file by name.</summary>
    internal delegate Task<Stream> OpenFile(UpdateFile file, CancellationToken cancellationToken);

    // Two program folders can share a configuration root. The lock serializes changes, but
    // each program must keep its own downloads and backups even after a process exits.
    internal string StateFolder { get; } = Path.Combine(installation.UpdateFolder, InstallationId(installation.ProgramFolder));
    private string Backup => Path.Combine(StateFolder, BackupFolder);
    private string Older => Path.Combine(StateFolder, OlderFolder);
    private string Downloads => Path.Combine(StateFolder, DownloadFolder);
    private string InProgress => Path.Combine(installation.ProgramFolder, JournalFile);

    private static string InstallationId(string programFolder)
    {
        var path = Canonical(programFolder);
        if (OperatingSystem.IsWindows())
        {
            path = path.ToUpperInvariant();
        }
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(path)))[..32];
    }

    /// <summary>
    /// Select the files to install. Throws when the update needs a person to do more than confirm it.
    /// Returns null when the release is not newer than the installed version.
    /// </summary>
    internal UpdatePlan? Plan(UpdateManifest manifest)
    {
        var installed = new Version(installation.Version.Major, installation.Version.Minor, Math.Max(0, installation.Version.Build));
        if (manifest.Version < installed || (manifest.Version == installed && !installation.DisplayVersion.Contains('-')))
        {
            return null;
        }
        if (!manifest.OneClick)
        {
            throw new UpdateException($"FastACME {manifest.Version} needs manual steps and cannot be installed automatically. See {manifest.Notes}");
        }
        if (installed < manifest.MinUpdateFrom)
        {
            throw new UpdateException($"FastACME {manifest.Version} can only be installed automatically from version " +
                $"{manifest.MinUpdateFrom} or later. Update to {manifest.MinUpdateFrom} first. See {UpdateManifest.Releases(UpdateManifest.FastAcme)}");
        }
        var client = manifest.Files.SingleOrDefault(f => f.Kind == installation.Kind && f.Rid == installation.Rid)
            ?? throw new UpdateException($"FastACME {manifest.Version} has no {installation.Kind} build for {installation.Rid}.");
        if (!File.Exists(Path.Combine(installation.ProgramFolder, installation.Executable)))
        {
            throw new UpdateException($"{installation.Executable} was not found in {installation.ProgramFolder}. " +
                "Installations with a renamed executable cannot be updated automatically.");
        }
        var archives = new List<(UpdateFile, string)> { (client, installation.ProgramFolder) };
        archives.AddRange(Plugins(manifest));
        return new(manifest, archives);
    }

    /// <summary>Find the published archive for each installed plugin.</summary>
    private IEnumerable<(UpdateFile, string)> Plugins(UpdateManifest manifest)
    {
        if (!installation.Pluggable)
        {
            yield break;
        }
        if (installation.OtherPlugins.Count > 0)
        {
            throw new UpdateException($"{string.Join(", ", installation.OtherPlugins)} is not a published FastACME plugin. " +
                "Check that it works with the new version and update manually.");
        }
        var found = new HashSet<string>(StringComparer.Ordinal);
        foreach (var library in PluginLibraries())
        {
            var name = Path.GetFileName(library);
            var archive = manifest.Files.SingleOrDefault(f => f.Kind == "plugin" && f.Plugin != null && IsPlugin(name, f.Plugin))
                ?? throw new UpdateException($"FastACME {manifest.Version} does not include the installed plugin {name}. " +
                    "Remove the plugin or update manually.");
            if (!found.Add(archive.Name))
            {
                throw new UpdateException($"The plugin {name} is installed more than once. Remove the copy that is not used.");
            }
            yield return (archive, Path.GetDirectoryName(library)!);
        }
    }

    private IEnumerable<string> PluginLibraries()
    {
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        return new[] { installation.ProgramFolder, installation.PluginFolder }
            .Where(Directory.Exists)
            .SelectMany(folder => Directory.EnumerateFiles(folder, "*.dll", SearchOption.AllDirectories))
            .Where(path => IsPluginLibrary(Path.GetFileName(path)))
            .Select(Path.GetFullPath).Distinct(comparer).Order(comparer);
    }

    /// <summary>True for the main library of a plugin, for example PKISharp.WACS.Plugins.StorePlugins.KeyVault.dll.</summary>
    internal static bool IsPluginLibrary(string file) => PluginParts(file) != null;

    /// <summary>True when a library belongs to a published plugin, for example plugin.store.keyvault.</summary>
    internal static bool IsPlugin(string file, string plugin)
    {
        var published = plugin.Split('.');
        return PluginParts(file) is { } parts && published.Length > 2 && published[1] == parts.Category && published[^1] == parts.Name;
    }

    private static (string Category, string Name)? PluginParts(string file)
    {
        const string suffix = "plugins";
        return file.ToLowerInvariant().Split('.') is ["pkisharp", "wacs", suffix, var category, var name, "dll"] &&
            category.Length > suffix.Length && category.EndsWith(suffix, StringComparison.Ordinal)
            ? (category[..^suffix.Length], name) : null;
    }

    /// <summary>Download the archives to the update folder and compare them with the manifest.</summary>
    internal async Task Download(UpdatePlan plan, OpenFile open, CancellationToken cancellationToken = default)
    {
        PrepareFolder();
        DeleteFolder(Downloads);
        PathTrust.CreateProtectedDirectory(Downloads);
        foreach (var (file, _) in plan.Archives)
        {
            using var target = new FileStream(Path.Combine(Downloads, file.Name), FileMode.CreateNew, FileAccess.ReadWrite);
            using var source = await open(file, cancellationToken);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = await source.ReadAsync(buffer, cancellationToken)) > 0)
            {
                total += read;
                if (total > file.Size)
                {
                    break;
                }
                hash.AppendData(buffer, 0, read);
                await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }
            if (total != file.Size || Convert.ToHexStringLower(hash.GetHashAndReset()) != file.Sha256)
            {
                throw new UpdateException($"{file.Name} does not match the signed update information.");
            }
        }
    }

    /// <summary>
    /// Install the downloaded archives. The journal remains until service startup succeeds.
    /// </summary>
    internal async Task Install(UpdatePlan plan, InstallationHealth before)
    {
        using var locks = await AcquireLocks();
        RequireNoPendingUpdate();
        installation.RequireTrustedPluginFolder();
        DeleteReplacedFiles(installation.ProgramFolder, installation.PluginFolder);
        var staged = new List<(string New, string Target)>();
        try
        {
            foreach (var (file, folder) in plan.Archives)
            {
                Extract(plan.Manifest, file, folder, staged);
            }
        }
        catch (Exception)
        {
            staged.ForEach(s => File.Delete(s.New));
            throw;
        }

        UpdateJournal journal;
        var rotated = false;
        try
        {
            var services = host.CaptureServices();
            KeepOlder();
            rotated = true;
            journal = new UpdateJournal
            {
                From = installation.DisplayVersion,
                To = plan.Manifest.Version.ToString(),
                RollbackSafe = plan.Manifest.RollbackSafe,
                Folder = Canonical(StateFolder),
                ProgramFolder = Canonical(installation.ProgramFolder),
                PluginFolder = Canonical(installation.PluginFolder),
                BaseUri = installation.BaseUri,
                Transaction = Guid.NewGuid(),
                StartingServices = false,
                Files = CopyToBackup(staged),
                Services = services
            };
            Write(Path.Combine(Backup, BackupJournal), journal);
            Write(InProgress, journal);
        }
        catch
        {
            staged.ForEach(s => TryDelete(s.New));
            if (rotated)
            {
                DiscardBackup();
            }
            throw;
        }

        try
        {
            host.StopServices();
            foreach (var (source, target) in staged.OrderBy(s => IsExecutable(s.Target)))
            {
                Replace(source, target);
            }
            var after = await VerifyVersion(journal.To);
            if (after.Renewals < before.Renewals || after.Plugins < before.Plugins)
            {
                throw new UpdateException($"FastACME {after.Version} started with {after.Renewals} of {before.Renewals} renewals " +
                    $"and {after.Plugins} of {before.Plugins} plugins.");
            }

            // After this point the reporter may have migrated its data, even if startup throws.
            var starting = journal with { StartingServices = true };
            Write(Path.Combine(Backup, BackupJournal), starting);
            Write(InProgress, starting);
            journal = starting;
            await RestartServices(journal, restoring: false);
        }
        catch (Exception ex) when (!journal.StartingServices || journal.RollbackSafe)
        {
            await Restore(journal);
            throw new UpdateException($"The update to FastACME {journal.To} failed. Version {journal.From} was restored. {ex.Message}",
                ex is UpdateException ? null : ex) { ServiceFailure = ex is UpdateException { ServiceFailure: true } };
        }
        Complete(journal, restoring: false);
    }

    private async Task<InstallationHealth> VerifyVersion(string expected)
    {
        var health = await host.TestInstallation();
        return health.Version == expected ? health
            : throw new UpdateException($"The program reports version {health.Version}. Expected {expected}.");
    }

    private void RequireNoPendingUpdate()
    {
        if (Pending(installation.ProgramFolder))
        {
            throw new UpdateException("An earlier update was interrupted. Start FastACME again as administrator or root to finish recovery.")
                { Incomplete = true };
        }
    }

    /// <summary>The version that a rollback restores, or null when there is none for this installation.</summary>
    internal UpdateJournal? Previous()
    {
        var path = Path.Combine(Backup, BackupJournal);
        if (!File.Exists(path))
        {
            return null;
        }
        var journal = Read(path);
        if (journal.To != installation.DisplayVersion || !BelongsHere(journal))
        {
            return null;
        }
        // Refuse a new rollback before creating a pending transaction on a working installation.
        RequireBackupFiles(journal);
        return journal;
    }

    private void RequireBackupFiles(UpdateJournal journal)
    {
        if (journal.Files.Any(f => f.Backup != null && !File.Exists(Path.Combine(Backup, f.Backup))))
        {
            throw new UpdateException($"The backup in {Backup} is incomplete.");
        }
    }

    private static string Canonical(string folder) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder));

    internal static bool SamePath(string path, string expected) => Path.IsPathFullyQualified(path) &&
        string.Equals(Canonical(path), Canonical(expected), OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    private static bool Within(string path, string folder)
    {
        var relative = Path.GetRelativePath(folder, path);
        return !Path.IsPathRooted(relative) && relative is not (".." or ".") &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }

    private bool BelongsHere(UpdateJournal journal) =>
        SamePath(journal.ProgramFolder, installation.ProgramFolder) &&
        SamePath(journal.PluginFolder, installation.PluginFolder) &&
        SamePath(journal.Folder, StateFolder) &&
        journal.Files.Any(f => f.Backup != null && SamePath(f.Path, Path.Combine(installation.ProgramFolder, installation.Executable))) &&
        journal.Files.All(f => Path.IsPathFullyQualified(f.Path) &&
            (Within(f.Path, installation.ProgramFolder) || Within(f.Path, installation.PluginFolder)) &&
            (f.Backup == null || (f.Backup.Length > 0 && f.Backup == Path.GetFileName(f.Backup))));

    /// <summary>Restore the version that the last update replaced.</summary>
    internal async Task<UpdateJournal> Rollback()
    {
        using var locks = await AcquireLocks();
        RequireNoPendingUpdate();
        installation.RequireTrustedPluginFolder();
        var journal = Previous() ?? throw new UpdateException("There is no previous version to restore for this installation.");
        if (!journal.RollbackSafe)
        {
            throw new UpdateException($"FastACME {journal.From} cannot read data written by {journal.To}. Restore a backup of the " +
                "configuration together with the previous version.");
        }
        // Preserve the operator's current choices and roll back only unit files still installed.
        var services = host.CaptureServices();
        journal = journal with
        {
            BaseUri = installation.BaseUri,
            Services = services with
            {
                Units = services.Units.ToDictionary(p => p.Key, p => journal.Services.Units.GetValueOrDefault(p.Key, p.Value))
            }
        };
        Write(InProgress, journal);
        await Restore(journal);
        return journal;
    }

    internal static bool Pending(string programFolder)
    {
        try
        {
            _ = File.GetAttributes(Path.Combine(programFolder, JournalFile));
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }

    /// <summary>Only an absent journal permits normal startup. Failures propagate to the startup gate.</summary>
    internal static async Task<RecoveryResult> Recover(string programFolder, Func<UpdateJournal, UpdateInstaller> installer)
    {
        if (!Pending(programFolder))
        {
            return RecoveryResult.None;
        }
        var path = Path.Combine(programFolder, JournalFile);
        var journal = Read(path);
        var updater = installer(journal);
        if (!SamePath(journal.ProgramFolder, programFolder) || !updater.BelongsHere(journal))
        {
            throw new UpdateException("The interrupted update belongs to a different installation. Check the program and plugin folders.")
                { Incomplete = true };
        }
        try
        {
            using var locks = await updater.AcquireLocks();
            if (!Pending(programFolder))
            {
                // Another process finished while this executable was loading. Do not dispatch it.
                return RecoveryResult.Busy;
            }
            var current = Read(path);
            if (current.Transaction != journal.Transaction || !updater.BelongsHere(current))
            {
                return RecoveryResult.Busy;
            }
            if (current.StartingServices && !current.RollbackSafe)
            {
                await updater.Resume(current);
                return RecoveryResult.Resumed;
            }
            await updater.Restore(current);
            return RecoveryResult.Restored;
        }
        catch (UpdateException ex) when (ex.Busy)
        {
            return RecoveryResult.Busy;
        }
    }

    /// <summary>Remove files that could not be deleted while they were in use.</summary>
    internal static void DeleteReplacedFiles(params string[] folders)
    {
        foreach (var file in folders.Where(Directory.Exists)
            .SelectMany(folder => Directory.EnumerateFiles(folder, "*" + OldSuffix, SearchOption.AllDirectories)))
        {
            TryDelete(file);
        }
    }

    private async Task Resume(UpdateJournal journal)
    {
        host.StopServices();
        await VerifyVersion(journal.To);
        await RestartServices(journal, restoring: false);
        Complete(journal, restoring: false);
    }

    private async Task Restore(UpdateJournal journal)
    {
        try
        {
            var backup = Read(Path.Combine(Backup, BackupJournal));
            if (backup.Transaction != journal.Transaction || !BelongsHere(backup) ||
                !backup.Files.SequenceEqual(journal.Files) || backup.From != journal.From || backup.To != journal.To ||
                backup.RollbackSafe != journal.RollbackSafe)
            {
                throw new UpdateException("The backup is incomplete or belongs to a different update.");
            }
            RequireBackupFiles(journal);
            host.StopServices();
            foreach (var file in journal.Files.OrderBy(f => IsExecutable(f.Path)))
            {
                var source = file.Path + NewSuffix;
                if (file.Backup == null)
                {
                    TryDelete(source);
                    if (File.Exists(file.Path))
                    {
                        Remove(file.Path);
                    }
                    continue;
                }
                File.Copy(Path.Combine(Backup, file.Backup), source, overwrite: true);
                Replace(source, file.Path);
            }
            await VerifyVersion(journal.From);
        }
        catch (Exception ex)
        {
            throw new UpdateException($"FastACME {journal.From} could not be restored. Keep the backup in {Backup} and follow " +
                $"the recovery steps in docs/updates.md. {ex.Message}", ex) { Incomplete = true };
        }
        await RestartServices(journal, restoring: true);
        Complete(journal, restoring: true);
    }

    private async Task RestartServices(UpdateJournal journal, bool restoring)
    {
        try
        {
            if (restoring)
            {
                await host.RestoreServices(journal.Services);
            }
            else
            {
                await host.StartServices(journal.Services);
            }
        }
        catch (Exception ex)
        {
            throw new UpdateException($"The reporter service for FastACME {(restoring ? journal.From : journal.To)} " +
                "could not be restarted. Check wacs --collector status.", ex) { Incomplete = true, ServiceFailure = true };
        }
    }

    private void Complete(UpdateJournal journal, bool restoring)
    {
        // Until the journal is gone a retry must still have a complete backup and restart intent.
        try
        {
            File.Delete(InProgress);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UpdateException("FastACME restarted but the update journal could not be removed.", ex) { Incomplete = true };
        }
        host.RecordVersion(restoring ? journal.From : journal.To);
        try
        {
            if (restoring)
            {
                DiscardBackup();
            }
            else
            {
                DeleteFolder(Older);
            }
            DeleteFolder(Downloads);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warning(ex, "FastACME restarted but some temporary update files could not be removed.");
        }
    }

    private void Extract(UpdateManifest manifest, UpdateFile file, string folder, List<(string New, string Target)> staged)
    {
        // The file stays open from the check until the last byte is extracted
        using var stream = new FileStream(Path.Combine(Downloads, file.Name), FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length != file.Size || Convert.ToHexStringLower(SHA256.HashData(stream)) != file.Sha256)
        {
            throw new UpdateException($"{file.Name} changed after the download.");
        }
        stream.Position = 0;
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        if (file.Kind != "plugin")
        {
            CheckVersion(manifest, archive);
        }
        var root = Path.GetFullPath(folder) is var full && Path.EndsInDirectorySeparator(full) ? full : full + Path.DirectorySeparatorChar;
        long total = 0;
        foreach (var entry in archive.Entries.Where(e => !e.FullName.EndsWith('/')))
        {
            var target = Path.GetFullPath(Path.Combine(root, entry.FullName));
            total += entry.Length;
            if (!target.StartsWith(root, StringComparison.Ordinal) || total > MaxExtractedBytes)
            {
                throw new UpdateException($"{file.Name} contains an invalid entry.");
            }
            // Shared dependencies must produce the same installation in either order.
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var existing = staged.FirstOrDefault(s => string.Equals(s.Target, target, comparison));
            if (existing.New != null)
            {
                using var previous = File.OpenRead(existing.New);
                using var incoming = entry.Open();
                if (entry.Length != previous.Length || !SHA256.HashData(previous).AsSpan().SequenceEqual(SHA256.HashData(incoming)))
                {
                    throw new UpdateException($"Conflicting copies of {entry.FullName} in the update archives.");
                }
                continue;
            }
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            var source = target + NewSuffix;
            staged.Add((source, target));
            using (var input = entry.Open())
            using (var output = new FileStream(source, FileMode.Create, FileAccess.Write))
            {
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(source, IsExecutable(target)
                    ? (UnixFileMode)Convert.ToInt32("755", 8) : (UnixFileMode)Convert.ToInt32("644", 8));
            }
        }
    }

    // The version file names the build, so an archive cannot be mistaken for another one
    private void CheckVersion(UpdateManifest manifest, ZipArchive archive)
    {
        using var reader = new StreamReader(archive.GetEntry("version.txt")?.Open()
            ?? throw new UpdateException("The archive has no version.txt."));
        var configuration = installation.Pluggable ? "Release" : "ReleaseTrimmed";
        var expected = string.Create(CultureInfo.InvariantCulture, $"FastACME v{manifest.Version} ({installation.Rid}, {configuration},");
        if (!reader.ReadToEnd().StartsWith(expected, StringComparison.Ordinal) || archive.GetEntry(installation.Executable) == null)
        {
            throw new UpdateException($"The archive does not contain {expected.TrimEnd(',')}).");
        }
    }

    private List<UpdatedFile> CopyToBackup(List<(string New, string Target)> staged)
    {
        PathTrust.CreateProtectedDirectory(Backup);
        var files = new List<UpdatedFile>();
        foreach (var (_, target) in staged)
        {
            string? name = null;
            if (File.Exists(target))
            {
                name = string.Create(CultureInfo.InvariantCulture, $"{files.Count:000}-{Path.GetFileName(target)}");
                File.Copy(target, Path.Combine(Backup, name));
            }
            files.Add(new(target, name));
        }
        return files;
    }

    // Keep the current backup until the update has succeeded
    private void KeepOlder()
    {
        DeleteFolder(Older);
        if (Directory.Exists(Backup))
        {
            Directory.Move(Backup, Older);
        }
    }

    private void DiscardBackup()
    {
        DeleteFolder(Backup);
        if (Directory.Exists(Older))
        {
            Directory.Move(Older, Backup);
        }
    }

    private bool IsExecutable(string path) => Path.GetFileName(path) == installation.Executable;

    private static void Replace(string source, string target)
    {
        try
        {
            File.Move(source, target, overwrite: true);
        }
        catch (Exception ex) when (OperatingSystem.IsWindows() && (ex is IOException or UnauthorizedAccessException) && File.Exists(target))
        {
            // Keep another link to the running image until it exits. Single-file .NET builds
            // can keep the executable mapped, so a second ordinary Move still fails.
            var old = LinkRunningFile(target);
            try
            {
                ReplaceOpenFile(source, target);
            }
            finally
            {
                TryDelete(old);
            }
        }
    }

    // Rename the staged file in one operation. Existing readers keep the old image
    // and new processes see the new one. Never move the executable out of the way.
    private static void ReplaceOpenFile(string source, string target)
    {
        const uint deleteAccess = 0x10000, shareAll = 7, openExisting = 3;
        const int fileRenameInfoEx = 22, replaceIfExists = 1, posixSemantics = 2;
        using var handle = CreateFileW(source, deleteAccess, shareAll, 0, openExisting, 0, 0);
        if (handle.IsInvalid)
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        }
        // FILE_RENAME_INFO contains flags, an aligned null directory handle,
        // the byte length of the absolute UTF-16 path, then the path itself.
        int offset = 2 * IntPtr.Size;
        int length = Encoding.Unicode.GetByteCount(target);
        var info = new byte[offset + sizeof(int) + length + sizeof(char)];
        BitConverter.TryWriteBytes(info, replaceIfExists | posixSemantics);
        BitConverter.TryWriteBytes(info.AsSpan(offset), length);
        Encoding.Unicode.GetBytes(target, info.AsSpan(offset + sizeof(int)));
        if (!SetFileInformationByHandle(handle, fileRenameInfoEx, info, (uint)info.Length))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFileW(string path, uint access, uint sharing, nint security,
        uint creation, uint flags, nint template);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] info, uint size);

    internal static string LinkRunningFile(string target)
    {
        var old = Displaced(target);
        if (!CreateHardLinkW(old, target, 0))
        {
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastPInvokeError());
        }
        return old;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateHardLinkW(string link, string existing, nint security);

    private static void Remove(string path)
    {
        var old = Displaced(path);
        File.Move(path, old);
        TryDelete(old);
    }

    private static string Displaced(string path) => $"{path}.{Path.GetRandomFileName()}{OldSuffix}";

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Still in use. The next start tries again.
        }
    }

    private void PrepareFolder()
    {
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var folder = Path.GetFullPath(installation.UpdateFolder);
        foreach (var plugins in new[] { installation.ProgramFolder, installation.PluginFolder })
        {
            // Libraries in the backup would be loaded as plugins
            if ((folder + Path.DirectorySeparatorChar).StartsWith(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(plugins)) + Path.DirectorySeparatorChar, comparison))
            {
                throw new UpdateException($"The configuration folder is inside {plugins}. Move it to another folder or update manually.");
            }
        }
        foreach (var path in new[] { folder, StateFolder })
        {
            if (!Directory.Exists(path))
            {
                PathTrust.CreateProtectedDirectory(path);
            }
            if (!PathTrust.IsTrusted(new DirectoryInfo(path)))
            {
                throw new UpdateException($"{path} fails the ownership and permission check. See docs/troubleshooting.md.");
            }
        }
    }

    // One updater at a time, and no renewals for any ACME endpoint
    private async Task<Locks> AcquireLocks()
    {
        PrepareFolder();
        var locks = new Locks();
        try
        {
            locks.Add(await RenewalLock.AcquireAsync(installation.UpdateFolder, TimeSpan.Zero)
                ?? throw new UpdateException("Another update is running.") { Busy = true });
            foreach (var folder in Directory.EnumerateDirectories(installation.ConfigurationRoot)
                .Where(folder => File.Exists(Path.Combine(folder, RenewalLock.FileName)))
                .Where(folder => !SamePath(Path.GetFullPath(folder), installation.UpdateFolder)))
            {
                locks.Add(await RenewalLock.AcquireAsync(folder, LockWait, () => log.Information("Waiting for running renewals to finish..."))
                    ?? throw new UpdateException("Renewals are still running. Try again later.") { Busy = true });
            }
            return locks;
        }
        catch (Exception)
        {
            locks.Dispose();
            throw;
        }
    }

    private sealed class Locks : List<RenewalLock>, IDisposable
    {
        public void Dispose() => ForEach(l => l.Dispose());
    }

    private static void DeleteFolder(string folder)
    {
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private static UpdateJournal Read(string path)
    {
        try
        {
            if (!PathTrust.IsTrusted(new FileInfo(path)))
            {
                throw new UpdateException($"The update journal at {path} fails the ownership and permission check.") { Incomplete = true };
            }
            if (JsonSerializer.Deserialize(File.ReadAllBytes(path), UpdateJournalJson.Default.UpdateJournal) is
                {
                    Transaction: var id, ProgramFolder.Length: > 0, PluginFolder.Length: > 0, Folder.Length: > 0,
                    From.Length: > 0, To.Length: > 0, BaseUri.IsAbsoluteUri: true,
                    Files.Count: > 0, Services: { Running: not null, Units: not null }
                } journal && id != Guid.Empty && journal.Files.All(f => f is { Path.Length: > 0 }))
            {
                return journal;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new UpdateException($"Unable to read the update journal at {path}.", ex) { Incomplete = true };
        }
        throw new UpdateException($"Invalid update journal at {path}.") { Incomplete = true };
    }

    private static void Write(string path, UpdateJournal journal)
    {
        var temporary = path + ".tmp";
        // A permissive process umask must not make our own recovery journal untrusted.
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }
        File.Delete(temporary);
        using (var stream = new FileStream(temporary, options))
        {
            JsonSerializer.Serialize(stream, journal, UpdateJournalJson.Default.UpdateJournal);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temporary, path, overwrite: true);
    }
}

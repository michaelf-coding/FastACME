using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FastACME.Updates;

/// <summary>An update that was not installed. The message is for the user.</summary>
internal sealed class UpdateException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>Files were replaced and could not be restored.</summary>
    internal bool Incomplete { get; init; }

    /// <summary>Another update or a renewal was running. Nothing was changed.</summary>
    internal bool Busy { get; init; }
}

/// <summary>The parts of the system that the updater controls. Replaceable for tests.</summary>
internal interface IUpdateHost
{
    /// <summary>Stop the services that run this installation and describe how to restore them.</summary>
    ServiceSnapshot StopServices();

    /// <summary>Let the installed version update the service configuration, then start the services.</summary>
    Task StartServices(ServiceSnapshot services);

    /// <summary>Restore the service configuration of the previous version and start the services.</summary>
    Task RestoreServices(ServiceSnapshot services);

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

    /// <summary>Folder for downloads and the backup.</summary>
    public required string UpdateFolder { get; init; }

    /// <summary>Folder whose subfolders hold the renewals of each ACME endpoint.</summary>
    public required string ConfigurationRoot { get; init; }
    public required Version Version { get; init; }
    public required string DisplayVersion { get; init; }
    public required bool Pluggable { get; init; }

    /// <summary>Plugin libraries that are loaded but do not follow the names of the published plugins.</summary>
    public IReadOnlyList<string> OtherPlugins { get; init; } = [];
    public string Rid { get; init; } = CurrentRid;
    public string Executable => Rid.StartsWith("win-", StringComparison.Ordinal) ? "wacs.exe" : "wacs";
    public string Kind => Pluggable ? "pluggable" : "trimmed";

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
internal sealed class UpdateInstaller(Installation installation, IUpdateHost host, ILogService log)
{
    internal const string JournalFile = "update-in-progress.json";
    private const string BackupFolder = "previous", OlderFolder = "older", DownloadFolder = "download";
    private const string BackupJournal = "update.json", NewSuffix = ".fastacme-new", OldSuffix = ".fastacme-old";
    private const long MaxExtractedBytes = 1024L * 1024 * 1024;

    /// <summary>How long to wait for renewals that are running.</summary>
    internal TimeSpan LockWait { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>Opens a release file by name.</summary>
    internal delegate Task<Stream> OpenFile(UpdateFile file, CancellationToken cancellationToken);

    private string Backup => Path.Combine(installation.UpdateFolder, BackupFolder);
    private string Older => Path.Combine(installation.UpdateFolder, OlderFolder);
    private string Downloads => Path.Combine(installation.UpdateFolder, DownloadFolder);
    private string InProgress => Path.Combine(installation.ProgramFolder, JournalFile);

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
    /// Install the downloaded archives. When this method throws, the previous version is in place
    /// again unless the exception says otherwise.
    /// </summary>
    internal async Task Install(UpdatePlan plan, InstallationHealth before)
    {
        using var locks = await AcquireLocks();
        if (File.Exists(InProgress))
        {
            throw new UpdateException("An earlier update was interrupted. Start FastACME again as administrator or root to restore the previous version.");
        }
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

        var journal = new UpdateJournal
        {
            From = installation.DisplayVersion,
            To = plan.Manifest.Version.ToString(),
            RollbackSafe = plan.Manifest.RollbackSafe,
            Folder = installation.UpdateFolder,
            Files = [],
            Services = ServiceSnapshot.None
        };
        try
        {
            KeepOlder();
            journal = journal with { Files = CopyToBackup(staged) };
            journal = journal with { Services = host.StopServices() };
            Write(Path.Combine(Backup, BackupJournal), journal);
            Write(InProgress, journal);
        }
        catch (Exception)
        {
            // Nothing was replaced yet
            staged.ForEach(s => File.Delete(s.New));
            File.Delete(InProgress);
            await host.RestoreServices(journal.Services);
            DiscardBackup();
            throw;
        }

        try
        {
            // The executable is last, so an interrupted update leaves a version that can restore the files
            foreach (var (source, target) in staged.OrderBy(s => IsExecutable(s.Target)))
            {
                Replace(source, target);
            }
            var after = await host.TestInstallation();
            if (after.Version != journal.To)
            {
                throw new UpdateException($"The new program reports version {after.Version}.");
            }
            if (after.Renewals < before.Renewals || after.Plugins < before.Plugins)
            {
                throw new UpdateException($"FastACME {after.Version} started with {after.Renewals} of {before.Renewals} renewals " +
                    $"and {after.Plugins} of {before.Plugins} plugins.");
            }
            try
            {
                await host.StartServices(journal.Services);
            }
            catch (Exception ex) when (!journal.RollbackSafe)
            {
                // The service may already have converted its data
                log.Error(ex, "FastACME {version} is installed, but the reporter service did not start. Check wacs --collector status.", journal.To);
            }
        }
        catch (Exception ex)
        {
            staged.ForEach(s => File.Delete(s.New));
            await Restore(journal, ex);
            throw new UpdateException($"The update to FastACME {journal.To} failed. Version {journal.From} was restored. {ex.Message}",
                ex is UpdateException ? null : ex);
        }
        File.Delete(InProgress);
        DeleteFolder(Older);
        DeleteFolder(Downloads);
    }

    /// <summary>The version that a rollback restores, or null when there is none.</summary>
    internal UpdateJournal? Previous()
    {
        var journal = Read(Path.Combine(Backup, BackupJournal));
        return journal != null && journal.To == installation.DisplayVersion ? journal : null;
    }

    /// <summary>Restore the version that the last update replaced.</summary>
    internal async Task<UpdateJournal> Rollback()
    {
        using var locks = await AcquireLocks();
        var journal = Previous() ?? throw new UpdateException("There is no previous version to restore.");
        if (!journal.RollbackSafe)
        {
            throw new UpdateException($"FastACME {journal.From} cannot read data written by {journal.To}. Restore a backup of the " +
                "configuration together with the previous version.");
        }
        // The service setup may have changed since the update
        var services = host.StopServices();
        journal = journal with { Services = journal.Services with { Running = services.Running } };
        Write(InProgress, journal);
        await Restore(journal, null);
        return journal;
    }

    /// <summary>
    /// Restore the previous version when an update was interrupted. Returns false when there is
    /// nothing to restore or the updater is still running.
    /// </summary>
    internal static async Task<bool> Recover(string programFolder, Func<UpdateJournal, UpdateInstaller> installer)
    {
        var path = Path.Combine(programFolder, JournalFile);
        if (!File.Exists(path) || !PathTrust.IsTrusted(new FileInfo(path)) || Read(path) is not { } journal)
        {
            return false;
        }
        using var active = await RenewalLock.AcquireAsync(journal.Folder, TimeSpan.Zero);
        if (active == null || !File.Exists(path))
        {
            return false;
        }
        await installer(journal).Restore(journal, null);
        return true;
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

    private async Task Restore(UpdateJournal journal, Exception? cause)
    {
        try
        {
            foreach (var file in journal.Files.OrderBy(f => IsExecutable(f.Path)))
            {
                if (file.Backup == null)
                {
                    if (File.Exists(file.Path))
                    {
                        Remove(file.Path);
                    }
                    continue;
                }
                var source = file.Path + NewSuffix;
                File.Copy(Path.Combine(Backup, file.Backup), source, overwrite: true);
                Replace(source, file.Path);
            }
        }
        catch (Exception ex)
        {
            throw new UpdateException($"FastACME {journal.From} could not be restored. Copy the files from {Backup} to " +
                $"{installation.ProgramFolder} manually. {ex.Message}", cause ?? ex) { Incomplete = true };
        }
        foreach (var file in journal.Files)
        {
            TryDelete(file.Path + NewSuffix);
        }
        File.Delete(InProgress);
        DiscardBackup();
        DeleteFolder(Downloads);
        try
        {
            await host.RestoreServices(journal.Services);
        }
        catch (Exception ex)
        {
            log.Error(ex, "FastACME {version} was restored, but the reporter service did not start. Check wacs --collector status.", journal.From);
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
            // Plugins can share libraries
            if (staged.Any(s => s.Target == target))
            {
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
        // Windows refuses to overwrite a file that is in use, but allows to rename it
        if (OperatingSystem.IsWindows() && File.Exists(target))
        {
            var old = Displaced(target);
            File.Move(target, old);
            try
            {
                File.Move(source, target);
            }
            catch (Exception)
            {
                File.Move(old, target);
                throw;
            }
            TryDelete(old);
            return;
        }
        File.Move(source, target, overwrite: true);
    }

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
        if (!Directory.Exists(folder))
        {
            PathTrust.CreateProtectedDirectory(folder);
        }
        if (!PathTrust.IsTrusted(new DirectoryInfo(folder)))
        {
            throw new UpdateException($"{folder} fails the ownership and permission check. See docs/troubleshooting.md.");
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
                .Where(folder => Path.GetFullPath(folder) != Path.GetFullPath(installation.UpdateFolder)))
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

    private static UpdateJournal? Read(string path)
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllBytes(path), UpdateJournalJson.Default.UpdateJournal) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void Write(string path, UpdateJournal journal)
    {
        var temporary = path + ".tmp";
        using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write))
        {
            JsonSerializer.Serialize(stream, journal, UpdateJournalJson.Default.UpdateJournal);
            stream.Flush(flushToDisk: true);
        }
        File.Move(temporary, path, overwrite: true);
    }
}

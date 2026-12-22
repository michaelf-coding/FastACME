// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.Services
{
    internal class RenewalStoreDisk(
        ISettings settings,
        DueDateStaticService dueDate,
        ILogService log,
        WacsJson wacsJson) : object(), IRenewalStoreBackend
    {

        private const string Suffix = ".renewal.json";
        private readonly Dictionary<string, (FileInfo File, byte[] Version)> _locations = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _unavailable = new(StringComparer.OrdinalIgnoreCase);
        private List<Renewal>? _renewalsCache;

        public IReadOnlyCollection<string> UnavailableIds => _unavailable;
        public IReadOnlyCollection<Renewal> LoadedRenewals => _renewalsCache ?? [];

        public void InvalidateCache()
        {
            _renewalsCache = null;
            _locations.Clear();
            _unavailable.Clear();
        }

        private ILookup<string, FileInfo> RenewalFiles() =>
            new DirectoryInfo(settings.Client.ConfigurationPath)
                .EnumerateFiles("*" + Suffix, new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    MatchCasing = MatchCasing.CaseInsensitive,
                    AttributesToSkip = 0,
                    IgnoreInaccessible = false
                })
                .ToLookup(file => file.Name[..^Suffix.Length], StringComparer.OrdinalIgnoreCase);

        private static byte[] Version(string text) => SHA256.HashData(Encoding.UTF8.GetBytes(text));

        /// <summary>
        /// Test the ownership and permissions of a renewal file and of the
        /// folders between it and the configuration path
        /// </summary>
        private bool TrustedRenewalFile(FileInfo file)
        {
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(settings.Client.ConfigurationPath));
            var trusted = PathTrust.IsTrusted(file);
            var folder = file.Directory;
            while (trusted && folder != null && !string.Equals(Path.TrimEndingDirectorySeparator(folder.FullName), root, comparison))
            {
                trusted = PathTrust.IsTrusted(folder);
                folder = folder.Parent;
            }
            if (trusted)
            {
                return true;
            }
            if (settings.Security.FolderTrust == FolderTrustMode.Warn)
            {
                log.Warning("Renewal file {file} fails the ownership and permission check. Loading it because Security.FolderTrust is set to Warn.", file.FullName);
                return true;
            }
            log.Error("Skipped renewal file {file}: it fails the ownership and permission check. See docs/troubleshooting.md.", file.FullName);
            return false;
        }

        /// <summary>
        /// Parse renewals from store
        /// </summary>
        public async Task<IEnumerable<Renewal>> Read()
        {
            if (_renewalsCache == null)
            {
                var list = new List<Renewal>();
                InvalidateCache();
                foreach (var files in RenewalFiles())
                {
                    if (files.Count() != 1)
                    {
                        _unavailable.Add(files.Key);
                        log.Error("Duplicate renewal ID {id} in {files}. Back up the files and reconcile their histories before keeping a single copy.",
                            files.Key, string.Join(", ", files.Select(f => f.FullName)));
                        continue;
                    }

                    var rj = files.Single();
                    if (!TrustedRenewalFile(rj))
                    {
                        _unavailable.Add(files.Key);
                        continue;
                    }
                    try
                    {
                        var text = await File.ReadAllTextAsync(rj.FullName);
                        var result = JsonSerializer.Deserialize(text, wacsJson.Renewal) ?? throw new Exception("result is empty");
                        if (string.IsNullOrWhiteSpace(result.Id) || result.Id != rj.Name[..^Suffix.Length])
                        {
                            if (!string.IsNullOrWhiteSpace(result.Id))
                            {
                                _unavailable.Add(result.Id);
                            }
                            throw new Exception($"mismatch between filename and id {result.Id}");
                        }
                        if (result.TargetPluginOptions == null || result.TargetPluginOptions.Plugin == null)
                        {
                            throw new Exception("missing source plugin options");
                        }
                        if (result.ValidationPluginOptions == null || result.ValidationPluginOptions.Plugin == null)
                        {
                            throw new Exception("missing validation plugin options");
                        }
                        if (result.StorePluginOptions == null)
                        {
                            throw new Exception("missing store plugin options");
                        }
                        if (result.CsrPluginOptions == null && result.TargetPluginOptions is not CsrOptions)
                        {
                            throw new Exception("missing csr plugin options");
                        }
                        if (result.InstallationPluginOptions == null)
                        {
                            throw new Exception("missing installation plugin options");
                        }
                        if (string.IsNullOrEmpty(result.LastFriendlyName))
                        {
                            result.LastFriendlyName = result.FriendlyName;
                        }
                        result.History ??= [];
                        result.EndPoint ??= settings.BaseUri.ToString();
                        _locations.Add(result.Id, (rj, Version(text)));
                        list.Add(result);
                    }
                    catch (Exception ex)
                    {
                        _unavailable.Add(files.Key);
                        log.Error("Unable to read renewal {renewal}: {reason}", rj.Name, ex.Message);
                    }
                }
                _renewalsCache = [.. list.Where(r => !_unavailable.Contains(r.Id)).OrderBy(x => dueDate.DueDate(x)?.Start)];
            }
            return _renewalsCache;
        }

        public async Task EnsureCanWrite(Renewal renewal)
        {
            // Write will repeat the checks after the authority responds.
            var file = await Destination(renewal, RenewalFiles()[renewal.Id].SingleOrDefault());
            file.EnsureWriteAvailable();
        }

        /// <summary>
        /// Save only the files read for this snapshot. A new renewal starts at the root.
        /// </summary>
        public async Task Write(IEnumerable<Renewal> renewals)
        {
            var list = renewals.ToList();
            try
            {
                var files = RenewalFiles();
                var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var renewal in list)
                {
                    if (!ids.Add(renewal.Id) || _unavailable.Contains(renewal.Id) || files[renewal.Id].Count() > 1)
                    {
                        throw new InvalidOperationException($"Conflicting files for renewal {renewal.Id}. Back up and reconcile their histories before retrying.");
                    }
                }

                foreach (var renewal in list.Where(r => r.Deleted || r.Updated || r.New))
                {
                    var file = await Destination(renewal, files[renewal.Id].SingleOrDefault());
                    if (renewal.Deleted)
                    {
                        file.Delete();
                        _locations.Remove(renewal.Id);
                        continue;
                    }

                    var content = JsonSerializer.Serialize(renewal, wacsJson.Renewal);
                    await file.SafeWrite(content, ownerOnly: true);
                    _locations[renewal.Id] = (file, Version(content));
                    renewal.New = false;
                    renewal.Updated = false;
                }
                _renewalsCache = [.. list.Where(x => !x.Deleted).OrderBy(x => dueDate.DueDate(x)?.Start)];
            }
            catch
            {
                // Callers mutate cached objects before writing. Never present a failed
                // update as persisted or flush it as part of a later, unrelated save.
                InvalidateCache();
                throw;
            }
        }

        private async Task<FileInfo> Destination(Renewal renewal, FileInfo? current)
        {
            if (renewal.New && !renewal.Deleted && current == null && !_locations.ContainsKey(renewal.Id))
            {
                return new FileInfo(Path.Combine(settings.Client.ConfigurationPath, renewal.Id + Suffix));
            }
            if (!renewal.New && current != null && _locations.TryGetValue(renewal.Id, out var loaded) &&
                current.FullName == loaded.File.FullName && _renewalsCache?.Contains(renewal) == true)
            {
                var text = await File.ReadAllTextAsync(current.FullName);
                if (loaded.Version.SequenceEqual(Version(text)))
                {
                    return loaded.File;
                }
            }
            throw new InvalidOperationException($"Renewal {renewal.Id} has changed on disk. Reload it and reconcile its history before retrying.");
        }
    }
}

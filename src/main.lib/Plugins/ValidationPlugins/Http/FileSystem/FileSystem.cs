using PKISharp.WACS.Clients.IIS;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Http
{
    [IPlugin.Plugin1<
        FileSystemOptions, FileSystemOptionsFactory, 
        HttpValidationCapability, WacsJsonPlugins, FileSystemArguments>
        ("1c77b3a4-5310-4c46-92c6-00d866e84d6b", 
        "Filesystem", "Save verification files on (network) path")]
    internal class FileSystem(FileSystemOptions options, IIISClient iisClient, HttpValidationParameters pars) : HttpValidation<FileSystemOptions>(options, pars)
    {
        protected IIISClient _iisClient = iisClient;

        /// <summary>
        /// Files written by this instance
        /// </summary>
        private readonly HashSet<string> _writtenFiles = new(PathComparer);

        protected override string FolderKey(string path) => Path.GetFullPath(path);

        /// <summary>
        /// Test applied to links below the root folder. Replaceable for unit tests.
        /// </summary>
        internal Func<FileSystemInfo, bool> LinkTrusted { get; init; } = entry => PathTrust.IsTrusted(entry);

        private static StringComparer PathComparer =>
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

        private static StringComparison PathComparison =>
            OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        /// <summary>
        /// Full path of the configured root folder
        /// </summary>
        private string RootPath()
        {
            if (string.IsNullOrEmpty(_path))
            {
                throw new InvalidOperationException("No path specified");
            }
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(Environment.ExpandEnvironmentVariables(_path)));
        }

        /// <summary>
        /// Full path of a file or folder below the root folder
        /// </summary>
        private string FullPathBelowRoot(string root, string path)
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            if (!full.StartsWith(root + Path.DirectorySeparatorChar, PathComparison))
            {
                throw new InvalidOperationException($"The path {path} is not located below {root}");
            }
            return full;
        }

        /// <summary>
        /// Refuse links between the root folder and the target that do not
        /// pass the trust test, and create missing folders one at a time
        /// </summary>
        private void PrepareFolders(string root, string target)
        {
            var relative = Path.GetRelativePath(root, target);
            var parts = relative.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
            var current = root;
            for (var i = 0; i < parts.Length - 1; i++)
            {
                current = Path.Combine(current, parts[i]);
                var folder = new DirectoryInfo(current);
                if (folder.Exists || folder.LinkTarget != null)
                {
                    if ((folder.Attributes.HasFlag(FileAttributes.ReparsePoint) || folder.LinkTarget != null) && !LinkTrusted(folder))
                    {
                        throw new InvalidOperationException($"The link {folder.FullName} is not accepted for validation files");
                    }
                    continue;
                }
                if (File.Exists(current))
                {
                    throw new InvalidOperationException($"The path {current} is not a folder");
                }
                log.Verbose("Creating folder {path}", current);
                folder.Create();
                RecordCreatedFolder(current);
            }
        }

        protected override Task DeleteFile(string path)
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            if (!_writtenFiles.Contains(full))
            {
                log.Verbose("Not deleting {path} because it was not written by this validation", path);
                return Task.CompletedTask;
            }
            var fi = new FileInfo(full);
            if (fi.Exists || fi.LinkTarget != null)
            {
                log.Verbose("Deleting file {path}", path);
                fi.Delete();
            }
            else
            {
                log.Warning("File {path} already deleted", path);
            }
            _writtenFiles.Remove(full);
            return Task.CompletedTask;
        }

        protected override Task DeleteFolder(string path)
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            if (!CreatedFolder(full))
            {
                log.Verbose("Not deleting {path} because it was not created by this validation", path);
                return Task.CompletedTask;
            }
            var di = new DirectoryInfo(full);
            if (di.LinkTarget != null || (di.Exists && di.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            {
                log.Verbose("Not deleting {path} because it is a link", path);
                return Task.CompletedTask;
            }
            if (di.Exists)
            {
                if (di.EnumerateFileSystemInfos().Any())
                {
                    log.Verbose("Not deleting {path} because it is not empty", path);
                    return Task.CompletedTask;
                }
                log.Verbose("Deleting folder {path}", path);
                di.Delete();
            }
            else
            {
                log.Warning("Folder {path} already deleted", path);
            }
            return Task.CompletedTask;
        }

        protected override Task<bool> IsEmpty(string path)
        {
            var x = new DirectoryInfo(path);
            return Task.FromResult(x.Exists && !x.EnumerateFileSystemInfos().Any());
        }

        private FileInfo PrepareFile(string path)
        {
            var root = RootPath();
            var full = FullPathBelowRoot(root, path);
            PrepareFolders(root, full);
            var fi = new FileInfo(full);
            if (fi.LinkTarget != null || (fi.Exists && fi.Attributes.HasFlag(FileAttributes.ReparsePoint)))
            {
                throw new InvalidOperationException($"The file {full} is a link");
            }
            return fi;
        }

        protected override async Task WriteFile(string path, string content)
        {
            var fi = PrepareFile(path);
            log.Verbose("Writing file to {path}", fi.FullName);
            await fi.SafeWrite(content);
            _writtenFiles.Add(fi.FullName);
        }

        protected override async Task<bool> TryCreateWebConfig(string path, string content)
        {
            var fi = PrepareFile(path);
            if (fi.Exists)
            {
                return false;
            }
            // CreateNew also protects a template installed after the existence check.
            await using (var writer = new StreamWriter(fi.Open(FileMode.CreateNew, FileAccess.Write, FileShare.None)))
            {
                await writer.WriteAsync(content);
            }
            _writtenFiles.Add(fi.FullName);
            return true;
        }

        /// <summary>
        /// Update webroot 
        /// </summary>
        /// <param name="scheduled"></param>
        protected override void Refresh(TargetPart targetPart)
        {
            if (string.IsNullOrEmpty(_options.Path))
            {
                // Update web root path
                var siteId = _options.SiteId ?? targetPart.SiteId;
                _path = siteId > 0 ? 
                    _iisClient.GetSite(siteId.Value, IISSiteType.Web).Path : 
                    throw new Exception("No path specified");
            }
            else
            {
                _path = _options.Path;
            }
        }
    }
}

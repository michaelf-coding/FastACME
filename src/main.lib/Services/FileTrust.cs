using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Extensions;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// A file fails the ownership and permission check. The message names the file.
    /// </summary>
    public sealed class FileTrustException(string message) : InvalidOperationException(message);

    /// <summary>
    /// Applies the ownership and permission check to a file before it is read.
    /// The folders between the file and the configuration or cache folder are
    /// tested as well. Those folders themselves are tested at startup. For a file
    /// in another location its own folder is tested. With Security.FolderTrust
    /// set to Warn, a file that fails is used after a warning.
    /// </summary>
    public static class FileTrust
    {
        /// <summary>
        /// Test an existing file that the program can do without
        /// </summary>
        /// <returns>False when the file must not be used. The reason has been logged.</returns>
        public static bool Accept(FileInfo file, ISettings settings, ILogService log)
        {
            if (Accepted(file, settings, log))
            {
                return true;
            }
            log.Error("Skipped {file}: it fails the ownership and permission check. See {link}.", file.FullName, Troubleshooting);
            return false;
        }

        /// <summary>
        /// Test an existing file that the program cannot do without
        /// </summary>
        /// <exception cref="FileTrustException">The file must not be used</exception>
        public static void Require(FileInfo file, ISettings settings, ILogService log)
        {
            if (!Accepted(file, settings, log))
            {
                throw new FileTrustException($"{file.FullName} fails the ownership and permission check. See {Troubleshooting}.");
            }
        }

        /// <summary>
        /// Call before writing a file that the program can do without. An existing
        /// file in the configuration or cache folder that fails the check is deleted,
        /// because on Windows the content of a replaced file changes, but not its
        /// permissions. The new file gets the permissions of its folder.
        /// </summary>
        public static void PrepareWrite(FileInfo file, ISettings settings, ILogService log)
        {
            file.Refresh();
            if (!file.Exists || settings.Security.FolderTrust == FolderTrustMode.Warn ||
                FoldersBelowRoot(file, settings) == null || PathTrust.IsTrusted(file))
            {
                return;
            }
            file.Delete();
            log.Warning("Deleted {file} to create it again: it fails the ownership and permission check. See {link}.", file.FullName, Troubleshooting);
        }

        private const string Troubleshooting = Configuration.Settings.FolderHelpers.Troubleshooting;

        private static bool Accepted(FileInfo file, ISettings settings, ILogService log)
        {
            if (Trusted(file, settings))
            {
                return true;
            }
            if (settings.Security.FolderTrust != FolderTrustMode.Warn)
            {
                return false;
            }
            log.Warning("{file} fails the ownership and permission check. Using it because Security.FolderTrust is set to Warn.", file.FullName);
            return true;
        }

        private static bool Trusted(FileInfo file, ISettings settings)
        {
            if (file.Directory == null || !PathTrust.IsTrusted(file))
            {
                return false;
            }
            var folders = FoldersBelowRoot(file, settings) ?? [file.Directory];
            return folders.All(folder => PathTrust.IsTrusted(folder));
        }

        /// <summary>
        /// Folders between the file and the configuration or cache folder
        /// </summary>
        /// <returns>Null for a file in another location</returns>
        private static List<DirectoryInfo>? FoldersBelowRoot(FileInfo file, ISettings settings)
        {
            var roots = new[] { settings.Client.ConfigurationPath, settings.Client.ConfigRoot, settings.Cache.CachePath }
                .Where(root => !string.IsNullOrWhiteSpace(root))
                .Select(root => Normalize(Path.GetFullPath(root)))
                .ToHashSet(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
            var folders = new List<DirectoryInfo>();
            for (var folder = file.Directory; folder != null; folder = folder.Parent)
            {
                if (roots.Contains(Normalize(folder.FullName)))
                {
                    return folders;
                }
                folders.Add(folder);
            }
            return null;
        }

        private static string Normalize(string path) => Path.TrimEndingDirectorySeparator(path);
    }
}

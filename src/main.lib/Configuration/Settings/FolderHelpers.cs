// Modified by the FastACME project from simple-acme.
using PKISharp.WACS.Services;
using System;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace PKISharp.WACS.Configuration.Settings
{
    internal class FolderHelpers(ILogService log)
    {
        internal const string Troubleshooting = "docs/troubleshooting.md";

        /// <summary>
        /// Create folder if needed, or verify the ownership and permissions of
        /// an existing folder
        /// </summary>
        /// <param name="path"></param>
        /// <param name="label"></param>
        /// <param name="checkAcl">Remove read access for regular users from the folder</param>
        /// <param name="warnOnly">Log a warning instead of stopping when the folder fails the check</param>
        /// <exception cref="InvalidOperationException">The folder fails the check</exception>
        /// <exception cref="Exception">The folder cannot be created</exception>
        public void EnsureFolderExists(string path, string label, bool checkAcl, bool warnOnly = false)
        {
            var di = new DirectoryInfo(path);
            if (!di.Exists)
            {
                try
                {
                    PathTrust.CreateProtectedDirectory(path);
                    log.Debug($"Created {label} folder {{path}}", path);
                }
                catch (Exception ex)
                {
                    throw new Exception($"Unable to create {label} {path}", ex);
                }
                return;
            }
            log.Debug($"Use existing {label} folder {{path}}", path);
            EnsureTrusted(di, label, checkAcl, warnOnly);
        }

        /// <summary>
        /// Verify the ownership and permissions of an existing file, and
        /// repair the permissions when the owner is trusted
        /// </summary>
        /// <exception cref="InvalidOperationException">The file fails the check</exception>
        public void EnsureTrustedFile(FileInfo file, string label, bool warnOnly = false) =>
            EnsureTrusted(file, label, false, warnOnly);

        private void EnsureTrusted(FileSystemInfo entry, string label, bool checkAcl, bool warnOnly)
        {
            var kind = entry is DirectoryInfo ? "folder" : "file";
            if (!PathTrust.OwnerIsTrusted(entry))
            {
                Fail($"The {label} {kind} {entry.FullName} is owned by {DescribeOwner(entry)}. " +
                    $"See {Troubleshooting} for the accepted owners.", warnOnly);
                return;
            }
            if (entry is DirectoryInfo di && OperatingSystem.IsWindows())
            {
                TransferOwnership(di, label);
            }
            var trusted = PathTrust.IsTrusted(entry);
            var readable = checkAcl && ReadableByAllUsers(entry);
            if (trusted && !readable)
            {
                return;
            }
            if (!trusted)
            {
                log.Warning("Other accounts can change {path}, restricting its permissions", entry.FullName);
            }
            else
            {
                log.Warning("All users currently have access to {path}, restricting its permissions", entry.FullName);
            }
            Exception? error = null;
            try
            {
                PathTrust.Repair(entry, checkAcl);
            }
            catch (Exception ex)
            {
                error = ex;
            }
            if (!PathTrust.IsTrusted(entry))
            {
                Fail($"Unable to restrict the permissions of the {label} {kind} {entry.FullName}" +
                    $"{(error != null ? $" ({error.Message})" : "")}. See {Troubleshooting}.", warnOnly);
            }
            else if (error != null)
            {
                log.Error(error, "Unable to remove access for all users from {path}, please take this step manually.", entry.FullName);
            }
        }

        private void Fail(string message, bool warnOnly)
        {
            if (warnOnly)
            {
                log.Warning("{message} Continuing because Security.FolderTrust is set to Warn.", message);
                return;
            }
            throw new InvalidOperationException(message);
        }

        private static bool ReadableByAllUsers(FileSystemInfo entry)
        {
            try
            {
                return PathTrust.ReadableByAllUsers(entry);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static string DescribeOwner(FileSystemInfo entry)
        {
            if (OperatingSystem.IsWindows())
            {
                try
                {
                    return DescribeAccount(PathTrust.WindowsOwnerLookup(entry));
                }
                catch
                {
                    return "an unknown account";
                }
            }
            var uid = PathTrust.OwnerId(entry.FullName);
            return uid == null ? "an unknown account" : $"uid {uid}";
        }

        /// <summary>
        /// Require that an existing folder is owned by the current user or by an
        /// administrative principal.
        /// </summary>
        /// <param name="di"></param>
        /// <param name="label"></param>
        /// <exception cref="InvalidOperationException"></exception>
        public void EnsureTrustedOwner(DirectoryInfo di, string label)
        {
            if (!PathTrust.OwnerIsTrusted(di))
            {
                throw new InvalidOperationException(
                    $"The {label} folder {di.FullName} is owned by {DescribeOwner(di)}. " +
                    $"See {Troubleshooting} for the accepted owners.");
            }
            if (OperatingSystem.IsWindows())
            {
                TransferOwnership(di, label);
            }
        }

        /// <summary>
        /// A folder that an administrator created without elevation is owned by
        /// the personal account. Hand it over to the Administrators group, so
        /// that scheduled runs under another administrative account accept it.
        /// </summary>
        [SupportedOSPlatform("windows")]
        private void TransferOwnership(DirectoryInfo di, string label)
        {
            try
            {
                var acl = di.GetAccessControl(AccessControlSections.Owner);
                var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                using var identity = WindowsIdentity.GetCurrent();
                if (owner == identity.User && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                {
                    acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
                    di.SetAccessControl(acl);
                    log.Debug($"Changed owner of {label} folder {{path}} to the Administrators group", di.FullName);
                }
            }
            catch (Exception ex)
            {
                log.Debug($"Unable to change owner of {label} folder {{path}}: {{message}}", di.FullName, ex.Message);
            }
        }

        /// <summary>
        /// Test if the owner of a folder is the current user or one of the
        /// principals that already have full control over the system
        /// </summary>
        /// <param name="owner"></param>
        /// <param name="currentUser"></param>
        /// <returns></returns>
        [SupportedOSPlatform("windows")]
        internal static bool IsTrustedOwner(SecurityIdentifier? owner, SecurityIdentifier? currentUser) =>
            PathTrust.IsTrustedSid(owner, currentUser);

        [SupportedOSPlatform("windows")]
        private static string DescribeAccount(SecurityIdentifier? sid)
        {
            if (sid == null)
            {
                return "an unknown account";
            }
            try
            {
                return sid.Translate(typeof(NTAccount)).Value;
            }
            catch
            {
                return sid.Value;
            }
        }
    }
}

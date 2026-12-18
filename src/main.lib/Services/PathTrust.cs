using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Tests whether a file or folder can only be changed by trusted accounts.
    /// Windows: the owner is the current user, SYSTEM, the Administrators group or
    /// TrustedInstaller, and no allow rule that applies to the entry itself grants
    /// write, delete, change permissions or take ownership rights to another principal.
    /// Linux: the owner is root or the effective user, and the mode has neither
    /// group-write nor other-write. A link is trusted when the link and its final
    /// target are both trusted.
    /// </summary>
    internal static partial class PathTrust
    {
        /// <summary>
        /// NT SERVICE\TrustedInstaller
        /// </summary>
        internal const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        /// <summary>
        /// Rights that allow a principal to change the content, attributes,
        /// existence or access rules of an entry. Includes the generic
        /// write and all bits, which can occur in explicit rules.
        /// </summary>
        [SupportedOSPlatform("windows")]
        internal const FileSystemRights WriteRights =
            FileSystemRights.WriteData | FileSystemRights.AppendData |
            FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership |
            (FileSystemRights)0x40000000 | // GENERIC_WRITE
            (FileSystemRights)0x10000000;  // GENERIC_ALL

        /// <summary>
        /// Rights that Windows grants to authenticated users on the root folder
        /// of a volume by default. They allow new entries to be created, but not
        /// existing entries to be changed.
        /// </summary>
        [SupportedOSPlatform("windows")]
        internal const FileSystemRights CreateRights = FileSystemRights.WriteData | FileSystemRights.AppendData;

        private const UnixFileMode SharedWriteModes = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        private const UnixFileMode RepairModes = UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

        /// <summary>
        /// Owner lookup for Unix platforms, returns null when the owner cannot be
        /// determined. Replaceable for unit tests.
        /// </summary>
        internal static Func<string, uint?> UnixOwnerLookup { get; set; } = ReadUnixOwner;

        /// <summary>
        /// Owner lookup for Windows, returns null when the owner cannot be
        /// determined. Replaceable for unit tests.
        /// </summary>
        [SupportedOSPlatform("windows")]
        internal static Func<FileSystemInfo, SecurityIdentifier?> WindowsOwnerLookup { get; set; } = ReadWindowsOwner;

        /// <summary>
        /// Test if an entry can only be changed by trusted accounts
        /// </summary>
        /// <param name="entry">File or folder</param>
        /// <param name="trustCurrentUser">Accept the current (Windows) or effective (Linux) user as owner and in access rules</param>
        public static bool IsTrusted(FileSystemInfo entry, bool trustCurrentUser = true)
        {
            try
            {
                entry.Refresh();
                if (entry.LinkTarget != null)
                {
                    if (!EntryTrusted(entry, trustCurrentUser))
                    {
                        return false;
                    }
                    var target = entry.ResolveLinkTarget(true);
                    return target != null && target.Exists && EntryTrusted(target, trustCurrentUser);
                }
                return entry.Exists && EntryTrusted(entry, trustCurrentUser);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return false;
            }
        }

        /// <summary>
        /// Test if the owner of an entry is trusted, regardless of its access rules
        /// </summary>
        public static bool OwnerIsTrusted(FileSystemInfo entry, bool trustCurrentUser = true)
        {
            try
            {
                if (OperatingSystem.IsWindows())
                {
                    return IsTrustedSid(WindowsOwnerLookup(entry), trustCurrentUser ? CurrentUser() : null);
                }
                return IsTrustedUid(UnixOwnerLookup(entry.FullName), trustCurrentUser);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return false;
            }
        }

        /// <summary>
        /// Test the executable and every folder above it, up to and including the
        /// root of the volume (Windows) or the file system (Linux). Every entry has
        /// to be trusted and none of them may be a link or other reparse point.
        /// </summary>
        /// <param name="executablePath">Full path of the executable</param>
        /// <param name="failing">The first entry that does not pass</param>
        public static bool TrustedInstallLocation(string executablePath, out FileSystemInfo? failing) =>
            TrustedInstallLocation(executablePath, null, out failing);

        /// <summary>
        /// Test the executable and every folder above it, up to and including
        /// <paramref name="top"/>, or the root when that is not specified
        /// </summary>
        internal static bool TrustedInstallLocation(string executablePath, string? top, out FileSystemInfo? failing)
        {
            failing = null;
            if (string.IsNullOrEmpty(executablePath) || !Path.IsPathFullyQualified(executablePath))
            {
                return false;
            }
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var root = Path.GetPathRoot(executablePath);
            var stop = top == null ? null : Path.TrimEndingDirectorySeparator(Path.GetFullPath(top));
            FileSystemInfo entry = new FileInfo(Path.GetFullPath(executablePath));
            while (true)
            {
                var isRoot = root != null && string.Equals(
                    Path.TrimEndingDirectorySeparator(entry.FullName),
                    Path.TrimEndingDirectorySeparator(root), comparison);
                if (!InstallEntryTrusted(entry, isRoot))
                {
                    failing = entry;
                    return false;
                }
                if (isRoot || (stop != null && string.Equals(Path.TrimEndingDirectorySeparator(entry.FullName), stop, comparison)))
                {
                    return true;
                }
                var parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(entry.FullName));
                if (string.IsNullOrEmpty(parent))
                {
                    return true;
                }
                entry = new DirectoryInfo(parent);
            }
        }

        private static bool InstallEntryTrusted(FileSystemInfo entry, bool isRoot)
        {
            try
            {
                entry.Refresh();
                if (!entry.Exists || entry.Attributes.HasFlag(FileAttributes.ReparsePoint) || entry.LinkTarget != null)
                {
                    return false;
                }
                if (OperatingSystem.IsWindows())
                {
                    return TrustedWindows(entry, CurrentUser(), isRoot ? WriteRights & ~CreateRights : WriteRights);
                }
                return TrustedUnix(entry, true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return false;
            }
        }

        /// <summary>
        /// Remove access that fails the rules of <see cref="IsTrusted"/>, without
        /// changing the owner. On Windows inherited rules are converted to explicit
        /// rules, every allow rule that grants write access to an untrusted
        /// principal is removed and the current user keeps access. On Linux
        /// group-write and all access for others is removed.
        /// </summary>
        /// <param name="entry">File or folder</param>
        /// <param name="removeUsers">Also remove allow rules for the built-in Users group (Windows)</param>
        public static void Repair(FileSystemInfo entry, bool removeUsers = false)
        {
            if (OperatingSystem.IsWindows())
            {
                RepairWindows(entry, removeUsers);
            }
            else
            {
                var mode = File.GetUnixFileMode(entry.FullName);
                File.SetUnixFileMode(entry.FullName, mode & ~RepairModes);
            }
        }

        /// <summary>
        /// Test if all users can read an entry (Unix: any access for others,
        /// Windows: an allow rule for the built-in Users group)
        /// </summary>
        public static bool ReadableByAllUsers(FileSystemInfo entry)
        {
            if (OperatingSystem.IsWindows())
            {
                var sid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                foreach (FileSystemAccessRule rule in GetSecurity(entry).GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType == AccessControlType.Allow && sid.Equals(rule.IdentityReference))
                    {
                        return true;
                    }
                }
                return false;
            }
            var mode = File.GetUnixFileMode(entry.FullName);
            return (mode & (UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0;
        }

        /// <summary>
        /// Create a folder (and missing parents) that is only accessible to SYSTEM,
        /// the Administrators group and the current user (Windows, with the
        /// Administrators group as owner when the process is elevated) or only to
        /// the owner (Linux, mode 0700).
        /// </summary>
        public static DirectoryInfo CreateProtectedDirectory(string path)
        {
            if (OperatingSystem.IsWindows())
            {
                var di = new DirectoryInfo(path);
                di.Create(ProtectedDirectorySecurity());
                di.Refresh();
                return di;
            }
            return Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        /// <summary>
        /// Access rules for a new folder: protected from inheritance, full control
        /// for SYSTEM, the Administrators group and the current user
        /// </summary>
        [SupportedOSPlatform("windows")]
        internal static DirectorySecurity ProtectedDirectorySecurity()
        {
            using var identity = WindowsIdentity.GetCurrent();
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            var principals = new[] { new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), administrators, identity.User };
            foreach (var principal in principals)
            {
                if (principal != null)
                {
                    security.AddAccessRule(new FileSystemAccessRule(principal, FileSystemRights.FullControl,
                        InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                        PropagationFlags.None, AccessControlType.Allow));
                }
            }
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                security.SetOwner(administrators);
            }
            return security;
        }

        /// <summary>
        /// Owner of an entry on Unix platforms, without following links
        /// </summary>
        public static uint? OwnerId(string path) => UnixOwnerLookup(path);

        private static bool EntryTrusted(FileSystemInfo entry, bool trustCurrentUser)
        {
            if (OperatingSystem.IsWindows())
            {
                return TrustedWindows(entry, trustCurrentUser ? CurrentUser() : null, WriteRights);
            }
            return TrustedUnix(entry, trustCurrentUser);
        }

        [UnsupportedOSPlatform("windows")]
        private static bool TrustedUnix(FileSystemInfo entry, bool trustCurrentUser)
        {
            if (!IsTrustedUid(UnixOwnerLookup(entry.FullName), trustCurrentUser))
            {
                return false;
            }
            // The mode of a link is not used for access checks
            return entry.LinkTarget != null || (File.GetUnixFileMode(entry.FullName) & SharedWriteModes) == 0;
        }

        private static bool IsTrustedUid(uint? owner, bool trustCurrentUser) =>
            owner == 0 || (trustCurrentUser && owner != null && owner == EffectiveUserId());

        [SupportedOSPlatform("windows")]
        private static bool TrustedWindows(FileSystemInfo entry, SecurityIdentifier? currentUser, FileSystemRights rights)
        {
            if (!IsTrustedSid(WindowsOwnerLookup(entry), currentUser))
            {
                return false;
            }
            return !HasUntrustedWriteRule(GetSecurity(entry), currentUser, rights);
        }

        /// <summary>
        /// Test if any allow rule that applies to the entry itself grants one of
        /// <paramref name="rights"/> to a principal that is not trusted
        /// </summary>
        [SupportedOSPlatform("windows")]
        internal static bool HasUntrustedWriteRule(FileSystemSecurity security, SecurityIdentifier? currentUser, FileSystemRights rights = WriteRights)
        {
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (FailsWriteRule(rule, currentUser, rights))
                {
                    return true;
                }
            }
            return false;
        }

        [SupportedOSPlatform("windows")]
        private static bool FailsWriteRule(FileSystemAccessRule rule, SecurityIdentifier? currentUser, FileSystemRights rights) =>
            rule.AccessControlType == AccessControlType.Allow &&
            !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
            (rule.FileSystemRights & rights) != 0 &&
            !IsTrustedSid(rule.IdentityReference as SecurityIdentifier, currentUser);

        /// <summary>
        /// Test if a principal is SYSTEM, the Administrators group, TrustedInstaller
        /// or the specified current user
        /// </summary>
        [SupportedOSPlatform("windows")]
        internal static bool IsTrustedSid(SecurityIdentifier? sid, SecurityIdentifier? currentUser)
        {
            if (sid == null)
            {
                return false;
            }
            return (currentUser != null && sid == currentUser) ||
                sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                sid.Value == TrustedInstallerSid;
        }

        [SupportedOSPlatform("windows")]
        private static SecurityIdentifier? CurrentUser()
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User;
        }

        [SupportedOSPlatform("windows")]
        private static FileSystemSecurity GetSecurity(FileSystemInfo entry, AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner) =>
            entry is FileInfo file ? file.GetAccessControl(sections) : ((DirectoryInfo)entry).GetAccessControl(sections);

        [SupportedOSPlatform("windows")]
        private static void SetSecurity(FileSystemInfo entry, FileSystemSecurity security)
        {
            if (entry is FileInfo file)
            {
                file.SetAccessControl((FileSecurity)security);
            }
            else
            {
                ((DirectoryInfo)entry).SetAccessControl((DirectorySecurity)security);
            }
        }

        [SupportedOSPlatform("windows")]
        private static SecurityIdentifier? ReadWindowsOwner(FileSystemInfo entry) =>
            GetSecurity(entry, AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;

        [SupportedOSPlatform("windows")]
        private static void RepairWindows(FileSystemInfo entry, bool removeUsers)
        {
            var currentUser = CurrentUser();
            var security = GetSecurity(entry, AccessControlSections.Access);
            if (!security.AreAccessRulesProtected)
            {
                // Convert inherited rules to explicit rules
                security.SetAccessRuleProtection(true, true);
                SetSecurity(entry, security);
                security = GetSecurity(entry, AccessControlSections.Access);
            }
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (FailsWriteRule(rule, currentUser, WriteRights) ||
                    (removeUsers && rule.AccessControlType == AccessControlType.Allow && users.Equals(rule.IdentityReference)))
                {
                    security.RemoveAccessRuleSpecific(rule);
                }
            }
            if (currentUser != null)
            {
                var inheritance = entry is DirectoryInfo ?
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit :
                    InheritanceFlags.None;
                security.AddAccessRule(new FileSystemAccessRule(currentUser,
                    FileSystemRights.Read | FileSystemRights.Delete | FileSystemRights.Modify,
                    inheritance, PropagationFlags.None, AccessControlType.Allow));
            }
            SetSecurity(entry, security);
        }

        private static uint? ReadUnixOwner(string path)
        {
            if (OperatingSystem.IsWindows())
            {
                return null;
            }
            try
            {
                return StatxOwner(path);
            }
            catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
            {
                return StatOwner(path);
            }
        }

        private const int AT_FDCWD = -100;
        private const int AT_SYMLINK_NOFOLLOW = 0x100;
        private const uint STATX_UID = 0x8;
        private const int StatxBufferSize = 256;
        private const int StatxUidOffset = 20;
        private const int ENOENT = 2;
        private const int EACCES = 13;
        private const int ENOTDIR = 20;
        private const int ENAMETOOLONG = 36;
        private const int ELOOP = 40;

        private static unsafe uint? StatxOwner(string path)
        {
            var buffer = stackalloc byte[StatxBufferSize];
            new Span<byte>(buffer, StatxBufferSize).Clear();
            if (Statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_UID, buffer) != 0)
            {
                var error = Marshal.GetLastPInvokeError();
                if (error is ENOENT or ENOTDIR or EACCES or ENAMETOOLONG or ELOOP)
                {
                    return null;
                }
                // Kernels or sandboxes without statx support
                return StatOwner(path);
            }
            var mask = *(uint*)buffer;
            if ((mask & STATX_UID) == 0)
            {
                return null;
            }
            return *(uint*)(buffer + StatxUidOffset);
        }

        private static uint? StatOwner(string path)
        {
            var options = new ProcessStartInfo("/usr/bin/stat")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            options.ArgumentList.Add("-c");
            options.ArgumentList.Add("%u");
            options.ArgumentList.Add("--");
            options.ArgumentList.Add(path);
            try
            {
                using var process = Process.Start(options);
                if (process == null)
                {
                    return null;
                }
                var output = process.StandardOutput.ReadToEndAsync();
                var error = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(60000))
                {
                    process.Kill();
                    return null;
                }
                output.Wait();
                error.Wait();
                return process.ExitCode == 0 && uint.TryParse(output.Result.Trim(), out var uid) ? uid : null;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
            {
                return null;
            }
        }

        private static uint EffectiveUserId() => OperatingSystem.IsWindows() ? uint.MaxValue : GetEffectiveUserId();

        [LibraryImport("libc", EntryPoint = "statx", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
        private static unsafe partial int Statx(int dirfd, string path, int flags, uint mask, byte* buffer);

        [LibraryImport("libc", EntryPoint = "geteuid")]
        private static partial uint GetEffectiveUserId();
    }
}

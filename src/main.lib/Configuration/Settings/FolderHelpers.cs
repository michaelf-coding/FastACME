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
        /// <summary>
        /// Create folder if needed
        /// </summary>
        /// <param name="path"></param>
        /// <param name="label"></param>
        /// <param name="checkAcl">Remove access for regular users from the folder</param>
        /// <param name="checkOwner">Refuse to use an existing folder in a shared location that is controlled by another account</param>
        /// <exception cref="Exception"></exception>
        public void EnsureFolderExists(string path, string label, bool checkAcl, bool checkOwner = false)
        {
            var created = false;
            var di = new DirectoryInfo(path);
            if (di.Exists && checkOwner && IsSharedLocation(di.FullName))
            {
                EnsureTrustedOwner(di, label);
            }
            if (!di.Exists)
            {
                try
                {
                    di = Directory.CreateDirectory(path);
                    log.Debug($"Created {label} folder {{path}}", path);
                    created = true;
                }
                catch (Exception ex)
                {
                    throw new Exception($"Unable to create {label} {path}", ex);
                }
            }
            else
            {
                log.Debug($"Use existing {label} folder {{path}}", path);
            }
            if (checkAcl)
            {
                if (OperatingSystem.IsWindows())
                {
                    EnsureFolderAcl(di, label, created);
                }
                else if (OperatingSystem.IsLinux())
                {
                    EnsureFolderAclLinux(di, label, created);
                }

            }
        }

        /// <summary>
        /// Test if a path is located under the folder for application data that is
        /// shared by all users. On Windows any local account can create folders there.
        /// </summary>
        /// <param name="path"></param>
        /// <returns></returns>
        internal static bool IsSharedLocation(string path)
        {
            var shared = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData, Environment.SpecialFolderOption.DoNotVerify);
            if (string.IsNullOrEmpty(shared))
            {
                return false;
            }
            var prefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(shared)) + Path.DirectorySeparatorChar;
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            return Path.GetFullPath(path).StartsWith(prefix, comparison);
        }

        /// <summary>
        /// The owner of a folder can always change its access rules. A folder in a
        /// shared location, such as the default one under ProgramData, may have been
        /// created by any local account before the program ran for the first time.
        /// Configuration, keys and plugins may only be used from such a folder when
        /// it is owned by the current user or by an administrative principal.
        /// </summary>
        /// <param name="di"></param>
        /// <param name="label"></param>
        /// <exception cref="InvalidOperationException"></exception>
        public void EnsureTrustedOwner(DirectoryInfo di, string label)
        {
            if (!OperatingSystem.IsWindows())
            {
                return;
            }
            var acl = di.GetAccessControl(AccessControlSections.Owner);
            var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            using var identity = WindowsIdentity.GetCurrent();
            if (!IsTrustedOwner(owner, identity.User))
            {
                throw new InvalidOperationException(
                    $"The {label} folder {di.FullName} is owned by {DescribeAccount(owner)}, which is not the current user, " +
                    $"SYSTEM or the Administrators group. The folder may have been created by another account to control " +
                    $"the configuration of this program. Review its contents and change the owner, or remove the folder, " +
                    $"before running the program again.");
            }

            // A folder that an administrator created without elevation is owned by
            // the personal account. Hand it over to the Administrators group, so
            // that scheduled runs under another administrative account accept it.
            if (owner == identity.User && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                try
                {
                    acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
                    di.SetAccessControl(acl);
                    log.Debug($"Changed owner of {label} folder {{path}} to the Administrators group", di.FullName);
                }
                catch (Exception ex)
                {
                    log.Debug($"Unable to change owner of {label} folder {{path}}: {{message}}", di.FullName, ex.Message);
                }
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
        internal static bool IsTrustedOwner(SecurityIdentifier? owner, SecurityIdentifier? currentUser)
        {
            if (owner == null)
            {
                return false;
            }
            return owner == currentUser ||
                owner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                owner.Value == TrustedInstallerSid;
        }

        /// <summary>
        /// NT SERVICE\TrustedInstaller, the owner of folders created by Windows setup
        /// </summary>
        private const string TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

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

        [SupportedOSPlatform("linux")]
        private void EnsureFolderAclLinux(DirectoryInfo di, string label, bool created)
        {
            var currentMode = File.GetUnixFileMode(di.FullName);
            if (currentMode.HasFlag(UnixFileMode.OtherRead) ||
                currentMode.HasFlag(UnixFileMode.OtherExecute) ||
                currentMode.HasFlag(UnixFileMode.OtherWrite))
            {
                if (!created)
                {
                    log.Warning("All users currently have access to {path}.", di.FullName);
                    log.Warning("We will now try to limit access to improve security...", label, di.FullName);
                }
                var newMode = currentMode & ~(UnixFileMode.OtherRead | UnixFileMode.OtherExecute | UnixFileMode.OtherWrite);
                log.Warning("Change file mode in {label} to {newMode}", label, newMode);
                File.SetUnixFileMode(di.FullName, newMode);
            }
        }

        /// <summary>
        /// Ensure proper access rights to a folder
        /// </summary>
        [SupportedOSPlatform("windows")]
        private void EnsureFolderAcl(DirectoryInfo di, string label, bool created)
        {
            // Test access control rules
            var (access, inherited) = UsersHaveAccess(di);
            if (!access)
            {
                return;
            }

            if (!created)
            {
                log.Warning("All users currently have access to {path}.", di.FullName);
                log.Warning("We will now try to limit access to improve security...", label, di.FullName);
            }
            try
            {
                var acl = di.GetAccessControl();
                if (inherited)
                {
                    // Disable access rule inheritance
                    acl.SetAccessRuleProtection(true, true);
                    di.SetAccessControl(acl);
                    acl = di.GetAccessControl();
                }

                var sid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier));
                foreach (FileSystemAccessRule rule in rules)
                {
                    if (rule.IdentityReference == sid &&
                        rule.AccessControlType == AccessControlType.Allow)
                    {
                        acl.RemoveAccessRule(rule);
                    }
                }
                var user = WindowsIdentity.GetCurrent().User;
                if (user != null)
                {
                    // Allow user access from non-privilegdes perspective 
                    // as well.
                    acl.AddAccessRule(
                        new FileSystemAccessRule(
                            user,
                            FileSystemRights.Read | FileSystemRights.Delete | FileSystemRights.Modify,
                            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                            PropagationFlags.None,
                            AccessControlType.Allow));
                }
                di.SetAccessControl(acl);
                if (!created)
                {
                    log.Warning($"...done. You may manually add specific trusted accounts to the ACL.");
                }          
            }
            catch (Exception ex)
            {
                if (!created)
                {
                    log.Error(ex, $"...failed, please take this step manually.");
                }
                else
                {
                    log.Error(ex, $"Error setting up folder ACL, please review the ACL manually.");
                }

            }
        }

        /// <summary>
        /// Test if users have access through inherited or direct rules
        /// </summary>
        /// <param name="di"></param>
        /// <returns></returns>
        [SupportedOSPlatform("windows")]
        private static (bool, bool) UsersHaveAccess(DirectoryInfo di)
        {
            var acl = di.GetAccessControl();
            var sid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier));
            var hit = false;
            var inherited = false;
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.IdentityReference == sid &&
                    rule.AccessControlType == AccessControlType.Allow)
                {
                    hit = true;
                    inherited = inherited || rule.IsInherited;
                }
            }
            return (hit, inherited);
        }
    }
}

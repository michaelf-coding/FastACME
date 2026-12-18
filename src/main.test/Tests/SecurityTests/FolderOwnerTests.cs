using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.UnitTests.Mock.Services;
using PathTrust = PKISharp.WACS.Services.PathTrust;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    [OSCondition(OperatingSystems.Windows)]
    [SupportedOSPlatform("windows")]
    public class FolderOwnerTests
    {
        private static readonly SecurityIdentifier CurrentUser = new("S-1-5-21-1004336348-1177238915-682003330-1001");
        private static readonly SecurityIdentifier OtherUser = new("S-1-5-21-1004336348-1177238915-682003330-1002");

        private DirectoryInfo _folder = null!;

        [TestInitialize]
        public void Init() => _folder = Directory.CreateTempSubdirectory("fastacme-owner-");

        [TestCleanup]
        public void Cleanup() => _folder.Delete(true);

        [TestMethod]
        [DataRow(WellKnownSidType.LocalSystemSid)]
        [DataRow(WellKnownSidType.BuiltinAdministratorsSid)]
        public void AdministrativePrincipalsAreTrusted(WellKnownSidType type) =>
            Assert.IsTrue(FolderHelpers.IsTrustedOwner(new SecurityIdentifier(type, null), CurrentUser));

        [TestMethod]
        public void TrustedInstallerIsTrusted() =>
            Assert.IsTrue(FolderHelpers.IsTrustedOwner(
                new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"), CurrentUser));

        [TestMethod]
        public void TheCurrentUserIsTrusted() =>
            Assert.IsTrue(FolderHelpers.IsTrustedOwner(new SecurityIdentifier(CurrentUser.Value), CurrentUser));

        [TestMethod]
        public void AnotherUserIsNotTrusted() =>
            Assert.IsFalse(FolderHelpers.IsTrustedOwner(OtherUser, CurrentUser));

        [TestMethod]
        [DataRow(WellKnownSidType.BuiltinUsersSid)]
        [DataRow(WellKnownSidType.WorldSid)]
        [DataRow(WellKnownSidType.AuthenticatedUserSid)]
        [DataRow(WellKnownSidType.LocalServiceSid)]
        [DataRow(WellKnownSidType.NetworkServiceSid)]
        public void UnprivilegedPrincipalsAreNotTrusted(WellKnownSidType type) =>
            Assert.IsFalse(FolderHelpers.IsTrustedOwner(new SecurityIdentifier(type, null), CurrentUser));

        [TestMethod]
        public void MissingOwnerIsNotTrusted() =>
            Assert.IsFalse(FolderHelpers.IsTrustedOwner(null, CurrentUser));

        [TestMethod]
        public void FolderCreatedByTheCurrentUserIsAccepted()
        {
            var helpers = new FolderHelpers(new LogService(false));
            helpers.EnsureTrustedOwner(_folder, "test");

            using var identity = WindowsIdentity.GetCurrent();
            var owner = _folder.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            Assert.IsTrue(FolderHelpers.IsTrustedOwner(owner, identity.User));
        }

        [TestMethod]
        public void FolderOwnedByAnotherAccountIsRefused()
        {
            var requestedOwner = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            try
            {
                var acl = _folder.GetAccessControl(AccessControlSections.Owner);
                acl.SetOwner(requestedOwner);
                _folder.SetAccessControl(acl);
            }
            catch (Exception ex)
            {
                Assert.Inconclusive($"Unable to assign another owner in this environment: {ex.Message}");
            }

            var owner = _folder.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
            if (!requestedOwner.Equals(owner))
            {
                Assert.Inconclusive("The file system did not apply the requested test owner.");
            }
            var helpers = new FolderHelpers(new LogService(false));
            var error = Assert.ThrowsExactly<InvalidOperationException>(() => helpers.EnsureTrustedOwner(_folder, "test"));
            StringAssert.Contains(error.Message, _folder.FullName);

            // The owner is checked wherever the folder is located
            error = Assert.ThrowsExactly<InvalidOperationException>(() => helpers.EnsureFolderExists(_folder.FullName, "test", checkAcl: false));
            StringAssert.Contains(error.Message, _folder.FullName);
        }

        [TestMethod]
        public void MissingFolderIsCreatedWithoutOwnerCheck()
        {
            var path = Path.Combine(_folder.FullName, "new");
            new FolderHelpers(new LogService(false)).EnsureFolderExists(path, "test", checkAcl: false);
            Assert.IsTrue(Directory.Exists(path));
        }

        [TestMethod]
        public void CreatedFolderIsProtectedAndOnlyGrantsAccessToTheExpectedPrincipals()
        {
            var path = Path.Combine(_folder.FullName, "created");
            new FolderHelpers(new LogService(false)).EnsureFolderExists(path, "test", checkAcl: true);

            using var identity = WindowsIdentity.GetCurrent();
            var expected = new[]
            {
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                identity.User!
            };
            var acl = new DirectoryInfo(path).GetAccessControl();
            Assert.IsTrue(acl.AreAccessRulesProtected);
            var found = new HashSet<SecurityIdentifier>();
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                Assert.AreEqual(AccessControlType.Allow, rule.AccessControlType);
                Assert.IsFalse(rule.IsInherited);
                Assert.Contains(sid, expected);
                Assert.AreEqual(FileSystemRights.FullControl, rule.FileSystemRights & FileSystemRights.FullControl);
                Assert.AreEqual(InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, rule.InheritanceFlags);
                found.Add(sid);
            }
            Assert.HasCount(expected.Distinct().Count(), found);
            Assert.IsTrue(PathTrust.IsTrusted(new DirectoryInfo(path)));
        }

        [TestMethod]
        public void FolderWithWriteAccessForAnotherPrincipalIsRepaired()
        {
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var acl = _folder.GetAccessControl();
            acl.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            _folder.SetAccessControl(acl);
            Assert.IsFalse(PathTrust.IsTrusted(_folder));

            new FolderHelpers(new LogService(false)).EnsureFolderExists(_folder.FullName, "test", checkAcl: false);

            Assert.IsTrue(PathTrust.IsTrusted(_folder));
            using var identity = WindowsIdentity.GetCurrent();
            acl = _folder.GetAccessControl();
            Assert.IsTrue(acl.AreAccessRulesProtected);
            Assert.IsFalse(PathTrust.HasUntrustedWriteRule(acl, identity.User));
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (users.Equals(rule.IdentityReference) && rule.AccessControlType == AccessControlType.Allow)
                {
                    Assert.AreEqual(0, (int)(rule.FileSystemRights & PathTrust.WriteRights));
                }
            }
        }

        [TestMethod]
        public void FolderWithUntrustedOwnerIsRefusedUnlessSetToWarn()
        {
            var original = PathTrust.WindowsOwnerLookup;
            PathTrust.WindowsOwnerLookup = entry => entry.FullName == _folder.FullName ? OtherUser : original(entry);
            try
            {
                Assert.IsFalse(PathTrust.IsTrusted(_folder));
                var helpers = new FolderHelpers(new LogService(false));
                var error = Assert.ThrowsExactly<InvalidOperationException>(() => helpers.EnsureFolderExists(_folder.FullName, "test", checkAcl: false));
                StringAssert.Contains(error.Message, _folder.FullName);
                StringAssert.Contains(error.Message, FolderHelpers.Troubleshooting);
                helpers.EnsureFolderExists(_folder.FullName, "test", checkAcl: false, warnOnly: true);
            }
            finally
            {
                PathTrust.WindowsOwnerLookup = original;
            }
        }

        [TestMethod]
        public void InheritOnlyAndReadRulesForOtherPrincipalsAreAccepted()
        {
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var security = new DirectorySecurity();
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(OtherUser, FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(OtherUser, FileSystemRights.Write, AccessControlType.Deny));
            Assert.IsFalse(PathTrust.HasUntrustedWriteRule(security, CurrentUser));
        }

        [TestMethod]
        [DataRow(FileSystemRights.WriteData)]
        [DataRow(FileSystemRights.AppendData)]
        [DataRow(FileSystemRights.WriteAttributes)]
        [DataRow(FileSystemRights.WriteExtendedAttributes)]
        [DataRow(FileSystemRights.Delete)]
        [DataRow(FileSystemRights.DeleteSubdirectoriesAndFiles)]
        [DataRow(FileSystemRights.ChangePermissions)]
        [DataRow(FileSystemRights.TakeOwnership)]
        public void WriteRightsForAnotherPrincipalAreRejected(FileSystemRights rights)
        {
            var security = new DirectorySecurity();
            security.AddAccessRule(new FileSystemAccessRule(OtherUser, rights | FileSystemRights.Synchronize, AccessControlType.Allow));
            Assert.IsTrue(PathTrust.HasUntrustedWriteRule(security, CurrentUser));
        }

        [TestMethod]
        public void WriteRightsForTheCurrentUserDependOnTheCaller()
        {
            var security = new DirectorySecurity();
            security.AddAccessRule(new FileSystemAccessRule(CurrentUser, FileSystemRights.Modify, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(PathTrust.TrustedInstallerSid), FileSystemRights.FullControl, AccessControlType.Allow));
            Assert.IsFalse(PathTrust.HasUntrustedWriteRule(security, CurrentUser));
            Assert.IsTrue(PathTrust.HasUntrustedWriteRule(security, null));
        }
    }

    [TestClass]
    [OSCondition(OperatingSystems.Linux)]
    [UnsupportedOSPlatform("windows")]
    public class LinuxFolderOwnerTests
    {
        private const UnixFileMode OwnerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        private DirectoryInfo _folder = null!;

        [TestInitialize]
        public void Init() => _folder = Directory.CreateTempSubdirectory("fastacme-owner-");

        [TestCleanup]
        public void Cleanup() => _folder.Delete(true);

        [TestMethod]
        public void CreatedFolderIsOnlyAccessibleToTheOwner()
        {
            var path = Path.Combine(_folder.FullName, "created", "child");
            new FolderHelpers(new LogService(false)).EnsureFolderExists(path, "test", checkAcl: true);
            Assert.AreEqual(OwnerOnly, File.GetUnixFileMode(path));
            Assert.IsTrue(PathTrust.IsTrusted(new DirectoryInfo(path)));
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void GroupWritableFolderIsRepaired(bool checkAcl)
        {
            File.SetUnixFileMode(_folder.FullName, OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
                UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            Assert.IsFalse(PathTrust.IsTrusted(_folder));

            new FolderHelpers(new LogService(false)).EnsureFolderExists(_folder.FullName, "test", checkAcl);

            Assert.AreEqual(OwnerOnly | UnixFileMode.GroupRead | UnixFileMode.GroupExecute, File.GetUnixFileMode(_folder.FullName));
            Assert.IsTrue(PathTrust.IsTrusted(_folder));
        }

        [TestMethod]
        public void FolderReadableByOthersLosesThatAccessWhenAclIsChecked()
        {
            File.SetUnixFileMode(_folder.FullName, OwnerOnly | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            new FolderHelpers(new LogService(false)).EnsureFolderExists(_folder.FullName, "test", checkAcl: true);
            Assert.AreEqual(OwnerOnly, File.GetUnixFileMode(_folder.FullName));
        }

        [TestMethod]
        public void FolderOwnedByAnotherUserIsRefusedUnlessSetToWarn()
        {
            var original = PathTrust.UnixOwnerLookup;
            PathTrust.UnixOwnerLookup = path => path == _folder.FullName ? 4321u : original(path);
            try
            {
                var helpers = new FolderHelpers(new LogService(false));
                var error = Assert.ThrowsExactly<InvalidOperationException>(() => helpers.EnsureFolderExists(_folder.FullName, "test", checkAcl: false));
                StringAssert.Contains(error.Message, _folder.FullName);
                StringAssert.Contains(error.Message, FolderHelpers.Troubleshooting);
                helpers.EnsureFolderExists(_folder.FullName, "test", checkAcl: false, warnOnly: true);
                Assert.ThrowsExactly<InvalidOperationException>(() => helpers.EnsureTrustedOwner(_folder, "test"));
            }
            finally
            {
                PathTrust.UnixOwnerLookup = original;
            }
        }

        [TestMethod]
        public void SettingsFileWritableByOthersIsRepaired()
        {
            var file = new FileInfo(Path.Combine(_folder.FullName, "settings.json"));
            File.WriteAllText(file.FullName, "{}");
            File.SetUnixFileMode(file.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead |
                UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite);
            new FolderHelpers(new LogService(false)).EnsureTrustedFile(file, "settings");
            Assert.AreEqual(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(file.FullName));
        }
    }
}

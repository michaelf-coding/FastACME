using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.IO;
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

            // Outside of the shared application data folder the location is the choice of the operator
            Assert.IsFalse(FolderHelpers.IsSharedLocation(_folder.FullName));
            helpers.EnsureFolderExists(_folder.FullName, "test", checkAcl: false, checkOwner: true);
        }

        [TestMethod]
        public void OnlyFoldersBelowSharedApplicationDataAreSharedLocations()
        {
            var shared = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            Assert.IsTrue(FolderHelpers.IsSharedLocation(Path.Combine(shared, "FastACME")));
            Assert.IsTrue(FolderHelpers.IsSharedLocation(Path.Combine(shared.ToUpperInvariant(), "FastACME", "child")));
            Assert.IsTrue(FolderHelpers.IsSharedLocation(Path.Combine(shared, "Other", "..", "FastACME")));
            Assert.IsFalse(FolderHelpers.IsSharedLocation(shared));
            Assert.IsFalse(FolderHelpers.IsSharedLocation(shared + "Other"));
            Assert.IsFalse(FolderHelpers.IsSharedLocation(Path.Combine(shared, "..", "FastACME")));
        }

        [TestMethod]
        public void MissingFolderIsCreatedWithoutOwnerCheck()
        {
            var path = Path.Combine(_folder.FullName, "new");
            new FolderHelpers(new LogService(false)).EnsureFolderExists(path, "test", checkAcl: false, checkOwner: true);
            Assert.IsTrue(Directory.Exists(path));
        }
    }
}

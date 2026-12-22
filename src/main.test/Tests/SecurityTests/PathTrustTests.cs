using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using PathTrust = PKISharp.WACS.Services.PathTrust;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    [OSCondition(OperatingSystems.Linux)]
    [UnsupportedOSPlatform("windows")]
    public class PathTrustLinuxTests
    {
        private const UnixFileMode Regular = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        private DirectoryInfo _folder = null!;

        [TestInitialize]
        public void Init() => _folder = Directory.CreateTempSubdirectory("fastacme-trust-");

        [TestCleanup]
        public void Cleanup() => _folder.Delete(true);

        private FileInfo CreateFile(string name, UnixFileMode mode = Regular)
        {
            var path = Path.Combine(_folder.FullName, name);
            File.WriteAllText(path, "content");
            File.SetUnixFileMode(path, mode);
            return new FileInfo(path);
        }

        private static string StatOwner(string path)
        {
            var start = new ProcessStartInfo("/usr/bin/stat") { RedirectStandardOutput = true, UseShellExecute = false };
            start.ArgumentList.Add("-c");
            start.ArgumentList.Add("%u");
            start.ArgumentList.Add(path);
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEnd().Trim();
            process.WaitForExit();
            return output;
        }

        [TestMethod]
        public void OwnerMatchesTheFileSystem()
        {
            var file = CreateFile("owned.txt");
            Assert.AreEqual(StatOwner(file.FullName), PathTrust.OwnerId(file.FullName)?.ToString());
            Assert.AreEqual(StatOwner(_folder.FullName), PathTrust.OwnerId(_folder.FullName)?.ToString());
        }

        [TestMethod]
        public void OwnerOfALinkIsReadFromTheLinkItself()
        {
            var file = CreateFile("target.txt");
            var link = new FileInfo(Path.Combine(_folder.FullName, "link"));
            link.CreateAsSymbolicLink(file.FullName);
            if (Environment.IsPrivilegedProcess)
            {
                using var chown = Process.Start("/bin/chown", ["-h", "4321", link.FullName]);
                chown.WaitForExit();
                Assert.AreEqual(0, chown.ExitCode);
                Assert.AreEqual(4321u, PathTrust.OwnerId(link.FullName));
                Assert.IsFalse(PathTrust.IsTrusted(link));
            }
            Assert.AreEqual(StatOwner(link.FullName), PathTrust.OwnerId(link.FullName)?.ToString());
            Assert.AreEqual(StatOwner(file.FullName), PathTrust.OwnerId(file.FullName)?.ToString());
        }

        [TestMethod]
        public void MissingEntryHasNoOwnerAndIsNotTrusted()
        {
            var path = Path.Combine(_folder.FullName, "missing.txt");
            Assert.IsNull(PathTrust.OwnerId(path));
            Assert.IsFalse(PathTrust.IsTrusted(new FileInfo(path)));
        }

        [TestMethod]
        public void FileOfTheEffectiveUserWithoutSharedWriteAccessIsTrusted() =>
            Assert.IsTrue(PathTrust.IsTrusted(CreateFile("trusted.txt")));

        [TestMethod]
        [DataRow(UnixFileMode.GroupWrite)]
        [DataRow(UnixFileMode.OtherWrite)]
        public void FileWritableByGroupOrOthersIsNotTrusted(UnixFileMode extra) =>
            Assert.IsFalse(PathTrust.IsTrusted(CreateFile("shared.txt", Regular | extra)));

        [TestMethod]
        public void FileOwnedByAnotherUserIsNotTrusted()
        {
            var file = CreateFile("other.txt");
            var original = PathTrust.UnixOwnerLookup;
            PathTrust.UnixOwnerLookup = path => path == file.FullName ? 4321u : original(path);
            try
            {
                Assert.IsFalse(PathTrust.IsTrusted(file));
                Assert.IsFalse(PathTrust.OwnerIsTrusted(file));
            }
            finally
            {
                PathTrust.UnixOwnerLookup = original;
            }
        }

        [TestMethod]
        public void OnlyRootIsTrustedWhenTheCurrentUserIsExcluded()
        {
            var file = CreateFile("root.txt");
            var original = PathTrust.UnixOwnerLookup;
            try
            {
                PathTrust.UnixOwnerLookup = path => path == file.FullName ? 0u : original(path);
                Assert.IsTrue(PathTrust.IsTrusted(file, trustCurrentUser: false));
                PathTrust.UnixOwnerLookup = path => path == file.FullName ? 4321u : original(path);
                Assert.IsFalse(PathTrust.IsTrusted(file, trustCurrentUser: false));
            }
            finally
            {
                PathTrust.UnixOwnerLookup = original;
            }
        }

        [TestMethod]
        public void LinkIsTrustedOnlyWhenItsTargetIsTrusted()
        {
            var trusted = CreateFile("trusted.txt");
            var shared = CreateFile("shared.txt", Regular | UnixFileMode.OtherWrite);
            var toTrusted = new FileInfo(Path.Combine(_folder.FullName, "link-trusted"));
            toTrusted.CreateAsSymbolicLink(trusted.FullName);
            var toShared = new FileInfo(Path.Combine(_folder.FullName, "link-shared"));
            toShared.CreateAsSymbolicLink(shared.FullName);

            Assert.IsTrue(PathTrust.IsTrusted(toTrusted));
            Assert.IsFalse(PathTrust.IsTrusted(toShared));
        }

        [TestMethod]
        public void RepairRemovesGroupWriteAndAllAccessForOthers()
        {
            var file = CreateFile("repair.txt", Regular | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute);
            PathTrust.Repair(file);
            Assert.AreEqual(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(file.FullName));
            Assert.IsTrue(PathTrust.IsTrusted(file));
        }
    }

    [TestClass]
    public class TrustedInstallLocationTests
    {
        private DirectoryInfo _folder = null!;

        [TestInitialize]
        public void Init() => _folder = Directory.CreateTempSubdirectory("fastacme-install-");

        [TestCleanup]
        public void Cleanup() => _folder.Delete(true);

        private string CreateTree(string folder = "program")
        {
            var directory = Directory.CreateDirectory(Path.Combine(_folder.FullName, folder, "bin"));
            var path = Path.Combine(directory.FullName, OperatingSystem.IsWindows() ? "wacs.exe" : "wacs");
            File.WriteAllText(path, "content");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(Path.Combine(_folder.FullName, folder), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                File.SetUnixFileMode(directory.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            return path;
        }

        private static void AllowWriteByOthers(string folder)
        {
            if (OperatingSystem.IsWindows())
            {
                var info = new DirectoryInfo(folder);
                var acl = info.GetAccessControl();
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.Modify, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
                info.SetAccessControl(acl);
            }
            else
            {
                File.SetUnixFileMode(folder, File.GetUnixFileMode(folder) | UnixFileMode.GroupWrite);
            }
        }

        [TestMethod]
        public void TreeOfTrustedEntriesPasses()
        {
            var path = CreateTree();
            Assert.IsTrue(PathTrust.TrustedInstallLocation(path, _folder.FullName, out var failing));
            Assert.IsNull(failing);
        }

        [TestMethod]
        public void FolderWritableByAnotherPrincipalFails()
        {
            var path = CreateTree();
            var program = Path.Combine(_folder.FullName, "program");
            AllowWriteByOthers(program);
            Assert.IsFalse(PathTrust.TrustedInstallLocation(path, _folder.FullName, out var failing));
            Assert.AreEqual(program, failing?.FullName);
        }

        [TestMethod]
        public void LinkInThePathFails()
        {
            CreateTree();
            var link = Path.Combine(_folder.FullName, "linked");
            try
            {
                Directory.CreateSymbolicLink(link, Path.Combine(_folder.FullName, "program"));
            }
            catch (IOException ex) when (OperatingSystem.IsWindows() && ex.HResult == unchecked((int)0x80070522))
            {
                // ERROR_PRIVILEGE_NOT_HELD is a fixture limitation on non-developer Windows hosts.
                Assert.Inconclusive("This account cannot create a Windows symbolic link.");
            }
            var path = Path.Combine(link, "bin", OperatingSystem.IsWindows() ? "wacs.exe" : "wacs");
            Assert.IsTrue(File.Exists(path));
            Assert.IsFalse(PathTrust.TrustedInstallLocation(path, _folder.FullName, out var failing));
            Assert.AreEqual(link, failing?.FullName);
        }

        [TestMethod]
        public void MissingOrRelativePathFails()
        {
            Assert.IsFalse(PathTrust.TrustedInstallLocation(Path.Combine(_folder.FullName, "missing", "wacs"), _folder.FullName, out var failing));
            Assert.IsNotNull(failing);
            Assert.IsFalse(PathTrust.TrustedInstallLocation(Path.Combine("relative", "wacs"), out _));
            Assert.IsFalse(PathTrust.TrustedInstallLocation("", out _));
        }

        [TestMethod]
        [OSCondition(OperatingSystems.Linux)]
        public void SystemFileIsCheckedUpToTheRoot()
        {
            const string path = "/etc/passwd";
            Assert.IsTrue(PathTrust.TrustedInstallLocation(path, out _));
            var original = PathTrust.UnixOwnerLookup;
            PathTrust.UnixOwnerLookup = entry => entry == "/" ? 4321u : original(entry);
            try
            {
                Assert.IsFalse(PathTrust.TrustedInstallLocation(path, out var failing));
                Assert.AreEqual("/", failing?.FullName);
            }
            finally
            {
                PathTrust.UnixOwnerLookup = original;
            }
        }

        [TestMethod]
        [OSCondition(OperatingSystems.Windows)]
        [SupportedOSPlatform("windows")]
        public void VolumeRootAcceptsCreateRightsForOtherPrincipals()
        {
            var security = new DirectorySecurity();
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                FileSystemRights.AppendData, InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
            Assert.IsTrue(PathTrust.HasUntrustedWriteRule(security, null));
            Assert.IsFalse(PathTrust.HasUntrustedWriteRule(security, null, PathTrust.WriteRights & ~PathTrust.CreateRights));
        }
    }
}

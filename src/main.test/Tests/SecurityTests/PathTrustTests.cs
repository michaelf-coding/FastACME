using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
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
}

using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Extensions;
using System;
using System.IO;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class FilePermissionTests
    {
        private DirectoryInfo _folder = null!;

        [TestInitialize]
        public void Init() => _folder = Directory.CreateTempSubdirectory("fastacme-permissions-");

        [TestCleanup]
        public void Cleanup() => _folder.Delete(true);

        private string PathFor(string name) => Path.Combine(_folder.FullName, name);

        /// <summary>
        /// Windows relies on the access rules of the parent folder, so the mode
        /// is only asserted on platforms that use Unix permissions
        /// </summary>
        /// <param name="path"></param>
        private static void AssertOwnerOnly(string path)
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.AreEqual(FileInfoExtensions.OwnerOnlyMode, File.GetUnixFileMode(path));
            }
        }

        [TestMethod]
        public async Task NewSecretFilesAreOnlyAccessibleToTheOwner()
        {
            var path = PathFor("key.pem");
            await FileInfoExtensions.SafeWrite(path, "secret", ownerOnly: true);
            Assert.AreEqual("secret", await File.ReadAllTextAsync(path));
            AssertOwnerOnly(path);
        }

        [TestMethod]
        public async Task ReplacedSecretFilesLoseBroaderPermissions()
        {
            var path = PathFor("key.pem");
            await File.WriteAllTextAsync(path, "old");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, FileInfoExtensions.OwnerOnlyMode | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }
            await FileInfoExtensions.SafeWrite(path, "new", ownerOnly: true);
            Assert.AreEqual("new", await File.ReadAllTextAsync(path));
            Assert.IsFalse(File.Exists(path + ".new"));
            Assert.IsFalse(File.Exists(path + ".previous"));
            AssertOwnerOnly(path);
        }

        [TestMethod]
        public async Task TruncatedSecretFilesLoseBroaderPermissions()
        {
            var path = PathFor("archive.pfx");
            await File.WriteAllTextAsync(path, "old");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, FileInfoExtensions.OwnerOnlyMode | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }
            await using (var stream = FileInfoExtensions.CreateFile(path, ownerOnly: true))
            {
                stream.WriteByte(1);
            }
            Assert.AreEqual(1, new FileInfo(path).Length);
            AssertOwnerOnly(path);
        }

        [TestMethod]
        public async Task RegularFilesKeepThePermissionsOfTheirFolder()
        {
            var reference = PathFor("reference.txt");
            await File.WriteAllTextAsync(reference, "content");
            var path = PathFor("challenge.txt");
            await FileInfoExtensions.SafeWrite(path, "content");
            Assert.AreEqual("content", await File.ReadAllTextAsync(path));
            if (!OperatingSystem.IsWindows())
            {
                Assert.AreEqual(File.GetUnixFileMode(reference), File.GetUnixFileMode(path));
            }
        }
    }
}

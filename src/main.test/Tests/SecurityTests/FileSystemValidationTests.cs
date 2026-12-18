using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class FileSystemValidationTests
    {
        private DirectoryInfo _root = null!;

        [TestInitialize]
        public void Setup()
        {
            _root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "wacs-fs-" + Guid.NewGuid().ToString("N")));
        }

        [TestCleanup]
        public void Cleanup()
        {
            if (_root.Exists)
            {
                _root.Delete(true);
            }
        }

        private sealed class TestFileSystem(FileSystemOptions options) : FileSystem(options, null!, new HttpValidationParameters(
            new LogService(false), new InputService([]), new MockSettingsService(), new ProxyService(), new Renewal(), RunLevel.Unattended))
        {
            public Task Write(string path, string content) => WriteFile(path, content);
            public Task Remove(string path) => DeleteFile(path);
            public Task RemoveFolder(string path) => DeleteFolder(path);
        }

        private TestFileSystem Plugin(Func<FileSystemInfo, bool>? linkTrusted = null) =>
            new(new FileSystemOptions { Path = _root.FullName })
            {
                LinkTrusted = linkTrusted ?? (_ => true)
            };

        private string Below(params string[] parts) => Path.Combine([_root.FullName, .. parts]);

        [TestMethod]
        public async Task WriteAndCleanupLeaveTheRootAsItWas()
        {
            var plugin = Plugin();
            var file = Below(".well-known", "acme-challenge", "token");
            await plugin.Write(file, "content");
            Assert.AreEqual("content", File.ReadAllText(file));

            await plugin.Remove(file);
            await plugin.RemoveFolder(Below(".well-known", "acme-challenge"));
            await plugin.RemoveFolder(Below(".well-known"));
            Assert.IsFalse(_root.EnumerateFileSystemInfos().Any());
        }

        [TestMethod]
        public async Task FolderThatExistedBeforeTheRunIsKept()
        {
            Directory.CreateDirectory(Below(".well-known"));
            var plugin = Plugin();
            var file = Below(".well-known", "acme-challenge", "token");
            await plugin.Write(file, "content");

            await plugin.Remove(file);
            await plugin.RemoveFolder(Below(".well-known", "acme-challenge"));
            await plugin.RemoveFolder(Below(".well-known"));
            Assert.IsTrue(Directory.Exists(Below(".well-known")));
            Assert.IsFalse(Directory.Exists(Below(".well-known", "acme-challenge")));
        }

        [TestMethod]
        public async Task FilesThatWereNotWrittenAreKept()
        {
            var existing = Below("existing.txt");
            File.WriteAllText(existing, "content");
            await Plugin().Remove(existing);
            Assert.IsTrue(File.Exists(existing));
        }

        [TestMethod]
        public async Task PathsOutsideTheRootAreRefused()
        {
            var plugin = Plugin();
            var outside = Path.Combine(_root.Parent!.FullName, "wacs-fs-other-" + Guid.NewGuid().ToString("N"));
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.Write(outside, "content"));
            Assert.IsFalse(File.Exists(outside));
        }

        [TestMethod]
        public async Task LinkBelowTheRootIsUsedWhenTrusted()
        {
            var target = Directory.CreateDirectory(Path.Combine(_root.FullName, "shared"));
            if (!TryCreateLink(Below(".well-known"), target.FullName))
            {
                Assert.Inconclusive("Creating a symbolic link is not permitted for this account");
            }
            var plugin = Plugin();
            await plugin.Write(Below(".well-known", "token"), "content");
            Assert.IsTrue(File.Exists(Path.Combine(target.FullName, "token")));
        }

        [TestMethod]
        public async Task LinkBelowTheRootIsRefusedWhenNotTrusted()
        {
            var target = Directory.CreateDirectory(Path.Combine(_root.FullName, "shared"));
            if (!TryCreateLink(Below(".well-known"), target.FullName))
            {
                Assert.Inconclusive("Creating a symbolic link is not permitted for this account");
            }
            var plugin = Plugin(_ => false);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.Write(Below(".well-known", "token"), "content"));
            Assert.IsFalse(target.EnumerateFileSystemInfos().Any());
        }

        [TestMethod]
        public async Task FileThatIsALinkIsNotWrittenThrough()
        {
            var target = Below("target.txt");
            File.WriteAllText(target, "original");
            var link = Below("token");
            try
            {
                File.CreateSymbolicLink(link, target);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                Assert.Inconclusive("Creating a symbolic link is not permitted for this account");
            }
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => Plugin().Write(link, "content"));
            Assert.AreEqual("original", File.ReadAllText(target));
        }

        private static bool TryCreateLink(string path, string target)
        {
            try
            {
                Directory.CreateSymbolicLink(path, target);
                return true;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                return false;
            }
        }
    }
}

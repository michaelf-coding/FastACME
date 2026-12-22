using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.IO;
using System.Security.AccessControl;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

[TestClass]
public sealed class StorageTransactionTests
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-transactions-");
    private FileInfo RenewalFile => new(Path.Combine(_root.FullName, "example.renewal.json"));

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    [TestMethod]
    public async Task SnapshotHandleAllowsTwoConsecutiveSaves()
    {
        var file = RenewalFile;
        const string initial = """{"Id":"example","History":[]}""";
        await file.SafeWrite(initial, ownerOnly: true);
        using var snapshot = CertificateSnapshot.OpenSnapshot(file);
        await file.SafeWrite(initial + " ", ownerOnly: true);
        await file.SafeWrite(initial + "  ", ownerOnly: true);
        using var reader = new StreamReader(snapshot);
        Assert.AreEqual(initial, reader.ReadToEnd());
        Assert.AreEqual(initial + "  ", File.ReadAllText(file.FullName));
        Assert.HasCount(1, _root.GetFiles());
    }

    [TestMethod]
    public async Task SnapshotDefersWhileHistoryAndCacheAreBeingUpdated()
    {
        var file = RenewalFile;
        await file.SafeWrite("""{"Id":"example","History":[]}""", ownerOnly: true);
        using (var writer = await RenewalLock.AcquireAsync(_root.FullName, TimeSpan.Zero))
        {
            Assert.IsNotNull(writer);
            Assert.Throws<IOException>(() => CertificateSnapshot.Read(_root.FullName));
        }
        Assert.IsEmpty(CertificateSnapshot.Read(_root.FullName));
        using var nextWriter = await RenewalLock.AcquireAsync(_root.FullName, TimeSpan.Zero);
        Assert.IsNotNull(nextWriter);
    }

    [TestMethod]
    public async Task SharingViolationDoesNotBlockLaterSave()
    {
        if (!OperatingSystem.IsWindows()) { return; }
        var file = RenewalFile;
        await file.SafeWrite("original");
        using (file.OpenRead())
        {
            await Assert.ThrowsAsync<IOException>(() => file.SafeWrite("blocked"));
        }
        Assert.AreEqual("original", File.ReadAllText(file.FullName));
        await file.SafeWrite("retry");
        Assert.AreEqual("retry", File.ReadAllText(file.FullName));
    }

    [TestMethod]
    [DataRow(".previous")]
    [DataRow(".new")]
    public async Task UnknownTransactionIsLeftForRecovery(string suffix)
    {
        var file = RenewalFile;
        await file.SafeWrite("original");
        File.WriteAllText(file.FullName + suffix, "pending");
        await Assert.ThrowsAsync<InvalidOperationException>(() => file.SafeWrite("replacement"));
        Assert.AreEqual("original", File.ReadAllText(file.FullName));
        Assert.AreEqual("pending", File.ReadAllText(file.FullName + suffix));
    }

    private sealed class InterruptedCopy : MemoryStream
    {
        public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
        {
            await destination.WriteAsync(new byte[] { 3, 4 }, cancellationToken);
            await destination.FlushAsync(cancellationToken);
            throw new IOException("Simulated failure after partial export.");
        }
    }

    [TestMethod]
    [DataRow("example.pfx", true)]
    [DataRow("example.p7b", false)]
    public async Task InterruptedExportPreservesPreviousBytes(string name, bool ownerOnly)
    {
        var file = new FileInfo(Path.Combine(_root.FullName, name));
        byte[] original = [1, 2, 3];
        File.WriteAllBytes(file.FullName, original);
        string? originalAcl = null;
        if (OperatingSystem.IsWindows())
        {
            // Make the file's rules distinct from a newly created sibling.
            var acl = file.GetAccessControl();
            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: true);
            file.SetAccessControl(acl);
            originalAcl = file.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        }
        else
        {
            File.SetUnixFileMode(file.FullName, UnixFileMode.UserRead);
        }
        using var interrupted = new InterruptedCopy();
        await Assert.ThrowsAsync<IOException>(() => file.WriteBinary(interrupted, ownerOnly));
        CollectionAssert.AreEqual(original, File.ReadAllBytes(file.FullName));
        Assert.HasCount(1, _root.GetFiles());

        byte[] updated = [4, 5];
        using var retry = new MemoryStream(updated);
        await file.WriteBinary(retry, ownerOnly);
        CollectionAssert.AreEqual(updated, File.ReadAllBytes(file.FullName));
        if (OperatingSystem.IsWindows())
        {
            Assert.AreEqual(originalAcl, file.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access));
        }
        else
        {
            Assert.AreEqual(ownerOnly ? FileInfoExtensions.OwnerOnlyMode : UnixFileMode.UserRead, File.GetUnixFileMode(file.FullName));
        }
        Assert.HasCount(1, _root.GetFiles());
    }

    [TestMethod]
    public void DifferentRevokedLeafDoesNotRemoveInstalledCertificate()
    {
        var installed = new RenewResult { Success = true, OrderResults = [new("main") { Success = true, Thumbprint = "A" }] };
        var revoked = new RenewResult { OrderResults = [new("MAIN") { Revoked = true, Thumbprint = "B" }] };
        var renewal = new Renewal { History = [installed, revoked] };
        Assert.IsTrue(CertificateSnapshot.CurrentThumbprints(renewal.History).SetEquals(["A"]));
        var log = new Mock.Services.LogService();
        var runtime = new DueDateRuntimeService(new Mock.Services.MockSettingsService(), log, new Mock.Services.InputService([]));
        var schedule = new DueDateStaticService(runtime, log);
        Assert.IsFalse(schedule.CurrentOrders(renewal)[0].Revoked);
        revoked.OrderResults[0].Thumbprint = "a";
        Assert.IsEmpty(CertificateSnapshot.CurrentThumbprints(renewal.History));
        Assert.IsTrue(schedule.CurrentOrders(renewal)[0].Revoked);
    }
}

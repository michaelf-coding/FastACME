using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

/// <summary>
/// The lock that keeps a collector command and the scheduled renewal run apart.
/// </summary>
[TestClass]
public sealed class RenewalLockTests
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    [TestMethod]
    public async Task SecondHolderWaitsUntilTheFirstReleases()
    {
        var held = await RenewalLock.AcquireAsync(_root.FullName, TimeSpan.Zero);
        Assert.IsNotNull(held);
        int announced = 0;
        Assert.IsNull(await RenewalLock.AcquireAsync(_root.FullName, TimeSpan.FromMilliseconds(100), () => announced++));
        Assert.AreEqual(1, announced);

        var watch = Stopwatch.StartNew();
        var waiting = RenewalLock.AcquireAsync(_root.FullName, TimeSpan.FromSeconds(30), () => announced++);
        await Task.Delay(700);
        Assert.IsFalse(waiting.IsCompleted);
        held.Dispose();
        using var second = await waiting;
        Assert.IsNotNull(second);
        Assert.IsTrue(watch.Elapsed >= TimeSpan.FromMilliseconds(600));
        Assert.AreEqual(2, announced);
    }

    [TestMethod]
    public async Task MissingDirectoryIsAnErrorAndNotAHeldLock()
    {
        var missing = Path.Combine(_root.FullName, "missing");
        await Assert.ThrowsAsync<DirectoryNotFoundException>(() =>
            RenewalLock.AcquireAsync(missing, TimeSpan.FromSeconds(30)));
    }

    [TestMethod]
    public async Task CollectorCommandWaitsForARunningRenewalAndFindsOnlyExistingRenewals()
    {
        var container = MockContainer.TestScope(settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName }
        });
        var manager = container.Resolve<RenewalManager>();
        var directory = container.Resolve<ISettings>().Client.ConfigurationPath;
        // The configuration folder of the test endpoint lies below the configured root.
        StringAssert.StartsWith(directory, _root.FullName);
        Directory.CreateDirectory(directory);

        // Another process holds the lock, as the scheduled run does while it works.
        var scheduled = await RenewalLock.AcquireAsync(directory, TimeSpan.Zero);
        Assert.IsNotNull(scheduled);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "busy"),
            await manager.RenewManaged("1", false, TimeSpan.FromMilliseconds(100)));

        var command = manager.RenewManaged("missing", true, TimeSpan.FromSeconds(30));
        await Task.Delay(700);
        Assert.IsFalse(command.IsCompleted);
        scheduled.Dispose();
        // The command names a renewal the host does not have. Nothing runs.
        Assert.AreEqual(new ManagedOutcome(CommandResult.Rejected, "unknown-renewal"), await command);
        // Renewal identifiers are compared exactly.
        Assert.AreEqual("unknown-renewal", (await manager.RenewManaged("1 ", false, TimeSpan.FromSeconds(5))).Reason);
        Assert.AreEqual("unknown-renewal", (await manager.RenewManaged("", false, TimeSpan.FromSeconds(5))).Reason);
        // An identifier is a key for the list of renewals and never a path.
        var before = Directory.GetFileSystemEntries(_root.FullName, "*", SearchOption.AllDirectories);
        foreach (var id in new[] { "../1", "..", Path.Combine(directory, "1"), "1.renewal.json", "*" })
        {
            Assert.AreEqual("unknown-renewal", (await manager.RenewManaged(id, true, TimeSpan.FromSeconds(5))).Reason, id);
        }
        CollectionAssert.AreEqual(before, Directory.GetFileSystemEntries(_root.FullName, "*", SearchOption.AllDirectories));

        // The command released the lock when it finished.
        using var free = await RenewalLock.AcquireAsync(directory, TimeSpan.Zero);
        Assert.IsNotNull(free);
    }
}

using Autofac;
using Autofac.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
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

    // Exercise the real menus, lock and store without starting certificate issuance.
    private sealed class RecordingManager(ILifetimeScope scope) : RenewalManager(
        scope.Resolve<ArgumentsParser>(), scope.Resolve<MainArguments>(),
        scope.Resolve<IRenewalStore>(), scope.Resolve<ISharingLifetimeScope>(),
        scope.Resolve<IInputService>(), scope.Resolve<ILogService>(),
        scope.Resolve<ISettings>(), scope.Resolve<DueDateStaticService>(),
        scope.Resolve<IAutofacBuilder>(), scope.Resolve<ExceptionHandler>(),
        scope.Resolve<RenewalCreator>(), scope.Resolve<RenewalExecutor>(),
        scope.Resolve<AccountManager>(), scope.Resolve<RenewalDescriber>(),
        scope.Resolve<IRenewalRevoker>(), scope.Resolve<AcmeClientManager>())
    {
        public List<Renewal> Dispatched { get; } = [];
        public bool Redirected { get; init; }
        public Func<Renewal, Task>? OnDispatch { get; init; }
        internal override bool IsRedirected => Redirected;

        internal override async Task<bool?> ProcessRenewal(Renewal renewal, RunLevel runLevel)
        {
            Dispatched.Add(renewal);
            using var other = await RenewalLock.AcquireAsync(scope.Resolve<ISettings>().Client.ConfigurationPath, TimeSpan.Zero);
            Assert.IsNull(other, "The lock was released before dispatch.");
            if (OnDispatch != null)
            {
                await OnDispatch(renewal);
            }
            return true;
        }
    }

    private ILifetimeScope TestScope(List<string> input) => MockContainer.TestScope(input, settings: new Settings
    {
        Client = new ClientSettings { ConfigurationPath = _root.FullName }
    });

    [TestMethod]
    [DataRow(RunLevel.Interactive, true)]
    [DataRow(RunLevel.Interactive, false)]
    [DataRow(RunLevel.Unattended, true)]
    [DataRow(RunLevel.Unattended, false)]
    public async Task FailedLockPreventsDispatchAndReportsFailure(RunLevel mode, bool busy)
    {
        using var scope = TestScope(["S", "Q"]);
        var manager = new RecordingManager(scope);
        var directory = scope.Resolve<ISettings>().Client.ConfigurationPath;
        Directory.CreateDirectory(directory);
        using var held = busy ? await RenewalLock.AcquireAsync(directory, TimeSpan.Zero) : null;
        if (!busy)
        {
            // Opening a directory as a writable file fails even for a privileged user.
            Directory.CreateDirectory(Path.Combine(directory, RenewalLock.FileName));
        }

        if (mode == RunLevel.Interactive)
        {
            await manager.ManageRenewals(TimeSpan.Zero);
        }
        else
        {
            await manager.CheckRenewals(mode, TimeSpan.Zero);
        }

        Assert.IsEmpty(manager.Dispatched);
        Assert.AreNotEqual(0, scope.Resolve<ExceptionHandler>().ExitCode);
        var log = (Mock.Services.LogService)scope.Resolve<ILogService>();
        // Some platforms also log an outer exception for a failed file open.
        var failure = log.ErrorMessages.Single(message => message.Contains("No renewals were run", StringComparison.Ordinal));
        Assert.Contains(busy ? "Another process" : "Renewal lock unavailable", failure);
    }

    [TestMethod]
    [DataRow(RunLevel.Interactive)]
    [DataRow(RunLevel.Unattended)]
    public async Task WaitingRunUsesThePreviousHoldersChanges(RunLevel mode)
    {
        using var container = TestScope(["R", "Q"]);
        using var scope = container.BeginLifetimeScope(builder =>
        {
            builder.RegisterType<RenewalStoreDisk>().As<IRenewalStoreBackend>().SingleInstance();
            builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
        });
        var manager = new RecordingManager(scope);
        var directory = scope.Resolve<ISettings>().Client.ConfigurationPath;
        Directory.CreateDirectory(directory);
        var metadata = scope.Resolve<WacsJson>().Renewal;
        void Save(string id, string name)
        {
            var renewal = new Renewal
            {
                Id = id,
                LastFriendlyName = name,
                TargetPluginOptions = new CsrOptions(),
                ValidationPluginOptions = new SelfHostingOptions()
            };
            File.WriteAllText(Path.Combine(directory, $"{id}.renewal.json"), JsonSerializer.Serialize(renewal, metadata));
        }

        Save("1", "old");
        Assert.AreEqual("old", (await scope.Resolve<IRenewalStore>().List()).Single().LastFriendlyName);
        Task run;
        using (var held = await RenewalLock.AcquireAsync(directory, TimeSpan.Zero))
        {
            Assert.IsNotNull(held);
            run = mode == RunLevel.Interactive
                ? manager.ManageRenewals(TimeSpan.FromSeconds(10))
                : manager.CheckRenewals(mode, TimeSpan.FromSeconds(10));
            Assert.IsFalse(run.IsCompleted);
            Save("1", "updated");
            Save("2", "added");
        }
        await run;

        var expected = mode == RunLevel.Interactive ? new[] { "updated" } : new[] { "updated", "added" };
        CollectionAssert.AreEquivalent(expected, manager.Dispatched.Select(r => r.LastFriendlyName).ToList());
        Assert.AreEqual(0, scope.Resolve<ExceptionHandler>().ExitCode);
        using var free = await RenewalLock.AcquireAsync(directory, TimeSpan.Zero);
        Assert.IsNotNull(free);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task InteractiveRunSkipsMissingOrAmbiguousSelection(bool ambiguous)
    {
        using var scope = TestScope(["S", "Q"]);
        var manager = new RecordingManager(scope);
        var directory = scope.Resolve<ISettings>().Client.ConfigurationPath;
        Directory.CreateDirectory(directory);
        var backend = (Mock.Services.MockRenewalStore)scope.Resolve<IRenewalStoreBackend>();
        Task run;
        using (var held = await RenewalLock.AcquireAsync(directory, TimeSpan.Zero))
        {
            Assert.IsNotNull(held);
            run = manager.ManageRenewals(TimeSpan.FromSeconds(10));
            Assert.IsFalse(run.IsCompleted);
            await backend.Write(ambiguous ? [new() { Id = "1" }, new() { Id = "1" }] : [new() { Id = "2" }]);
        }
        await run;

        Assert.IsEmpty(manager.Dispatched);
        Assert.AreNotEqual(0, scope.Resolve<ExceptionHandler>().ExitCode);
        var log = (Mock.Services.LogService)scope.Resolve<ILogService>();
        Assert.Contains("Skipping selected renewal", log.ErrorMessages.Single());
    }

    private sealed class ProgressInput() : Mock.Services.InputService(["R", "Q"]), IInputService
    {
        public List<string> Messages { get; } = [];
        public new void Show(string? label, string? value = null, int level = 0)
        {
            if (label?.StartsWith("Renewal ", StringComparison.Ordinal) == true)
            {
                Messages.Add($"{label} {value}");
            }
        }
    }

    [TestMethod]
    [DataRow(RunLevel.Interactive, false, 1)]
    [DataRow(RunLevel.Interactive, true, 2)]
    [DataRow(RunLevel.Unattended, false, 2)]
    public async Task SingleRedirectedAndUnattendedRunsOmitProgress(RunLevel mode, bool redirected, int count)
    {
        using var container = TestScope([]);
        var input = new ProgressInput();
        using var scope = container.BeginLifetimeScope(b => b.RegisterInstance(input).As<IInputService>());
        Directory.CreateDirectory(scope.Resolve<ISettings>().Client.ConfigurationPath);
        await scope.Resolve<IRenewalStoreBackend>().Write(Enumerable.Range(1, count).Select(i => new Renewal { Id = i.ToString() }));
        var manager = new RecordingManager(scope) { Redirected = redirected };
        await manager.CheckRenewals(mode, TimeSpan.Zero);
        Assert.HasCount(count, manager.Dispatched);
        Assert.IsEmpty(input.Messages);
        Assert.AreEqual(0, scope.Resolve<ExceptionHandler>().ExitCode);
    }

    [TestMethod]
    public async Task InteractiveProgressUsesSelectionOrderAndRefreshesAfterFailedSave()
    {
        using var container = TestScope([]);
        var input = new ProgressInput();
        using var scope = container.BeginLifetimeScope(b => b.RegisterInstance(input).As<IInputService>());
        var directory = Directory.CreateDirectory(scope.Resolve<ISettings>().Client.ConfigurationPath);
        var backend = scope.Resolve<IRenewalStoreBackend>();
        await backend.Write([
            new() { Id = "1", LastFriendlyName = "B" },
            new() { Id = "2", LastFriendlyName = "A" },
            new() { Id = "3", LastFriendlyName = "C" },
            new() { Id = "4", LastFriendlyName = "D" }]);
        var manager = new RecordingManager(scope)
        {
            OnDispatch = async renewal =>
            {
                if (renewal.Id == "2")
                {
                    await backend.Write([new() { Id = "1", LastFriendlyName = "refreshed" }]);
                    throw new RenewalPersistenceException("2", new IOException("Write failed"));
                }
            }
        };

        Task run;
        using (var held = await RenewalLock.AcquireAsync(directory.FullName, TimeSpan.Zero))
        {
            Assert.IsNotNull(held);
            run = manager.ManageRenewals(TimeSpan.FromSeconds(10));
            Assert.IsFalse(run.IsCompleted);
            await backend.Write([
                new() { Id = "1", LastFriendlyName = "B" },
                new() { Id = "2", LastFriendlyName = "updated" },
                new() { Id = "3", LastFriendlyName = "C" }]);
        }
        await run;
        CollectionAssert.AreEqual(new[] { "2", "1" }, manager.Dispatched.Select(r => r.Id).ToList());
        CollectionAssert.AreEqual(new[] { "Renewal 1/3 updated", "Renewal 2/2 refreshed" }, input.Messages);
        Assert.AreNotEqual(0, scope.Resolve<ExceptionHandler>().ExitCode);
    }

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

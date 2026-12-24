using Autofac;
using Autofac.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

[TestClass]
public sealed class RenewalPersistenceTests
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private ILifetimeScope _container = null!;
    private ILifetimeScope _scope = null!;
    private string _directory = null!;
    private IRenewalStore Store => _scope.Resolve<IRenewalStore>();
    private RenewalManager Manager => _scope.Resolve<RenewalManager>();
    private LocalExecutor Executor => _scope.Resolve<LocalExecutor>();

    [TestInitialize]
    public void Initialize()
    {
        _container = MockContainer.TestScope(settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName }
        });
        _scope = DiskScope();
        _directory = _scope.Resolve<ISettings>().Client.ConfigurationPath;
        Directory.CreateDirectory(_directory);
    }

    private ILifetimeScope DiskScope() => _container.BeginLifetimeScope(builder =>
    {
        builder.RegisterType<RenewalStoreDisk>().As<IRenewalStoreBackend>().SingleInstance();
        builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
        builder.RegisterType<LocalExecutor>().AsSelf().As<RenewalExecutor>().SingleInstance();
        builder.RegisterType<RenewalCreator>().SingleInstance();
        builder.RegisterType<RenewalManager>().SingleInstance();
    });

    [TestCleanup]
    public void Cleanup()
    {
        _scope.Dispose();
        _container.Dispose();
        _root.Delete(true);
    }

    // Run the real setup, manager, notification and persistence paths without a CA.
    private sealed class LocalExecutor(ILifetimeScope scope) : RenewalExecutor(
        scope.Resolve<MainArguments>(), scope.Resolve<IAutofacBuilder>(), scope.Resolve<ILogService>(),
        scope.Resolve<IInputService>(), scope.Resolve<ISettings>(), scope.Resolve<TargetValidator>(),
        scope.Resolve<DueDateStaticService>(), scope.Resolve<DueDateRuntimeService>(), scope.Resolve<ExceptionHandler>(),
        scope.Resolve<IAutoRenewService>(), scope.Resolve<AcmeClientManager>(), scope.Resolve<ISharingLifetimeScope>())
    {
        internal List<Renewal> Calls { get; } = [];
        internal bool Abort { get; set; }

        public override async Task<RenewResult> HandleRenewal(Renewal renewal, RunLevel runLevel)
        {
            using var other = await RenewalLock.AcquireAsync(scope.Resolve<ISettings>().Client.ConfigurationPath, TimeSpan.Zero);
            Assert.IsNull(other, "The executor must run while the renewal lock is held.");
            Calls.Add(renewal);
            return new RenewResult { Abort = Abort, Success = !Abort };
        }
    }

    private static Renewal Record(string id) => new()
    {
        Id = id,
        LastFriendlyName = id,
        TargetPluginOptions = new ManualOptions { AlternativeNames = ["site.example"] },
        ValidationPluginOptions = new SelfHostingOptions(),
        CsrPluginOptions = new RsaOptions()
    };

    private string Seed(string id, string folder = "")
    {
        var directory = Directory.CreateDirectory(Path.Combine(_directory, folder));
        var path = Path.Combine(directory.FullName, id + ".renewal.json");
        File.WriteAllText(path, JsonSerializer.Serialize(Record(id), _scope.Resolve<WacsJson>().Renewal));
        return path;
    }

    internal static void AllowWriteByOthers(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            if (File.Exists(path))
            {
                var file = new FileInfo(path);
                var acl = file.GetAccessControl();
                acl.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify, AccessControlType.Allow));
                file.SetAccessControl(acl);
            }
            else
            {
                var folder = new DirectoryInfo(path);
                var acl = folder.GetAccessControl();
                acl.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify, AccessControlType.Allow));
                folder.SetAccessControl(acl);
            }
        }
        else
        {
            File.SetUnixFileMode(path, File.GetUnixFileMode(path) | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        }
    }

    private Task Edit(Renewal selected, TimeSpan? wait = null) =>
        _scope.Resolve<RenewalCreator>().SetupRenewal(
            RunLevel.Interactive | RunLevel.Advanced | RunLevel.Force | RunLevel.NoTaskScheduler,
            Steps.Account, selected, wait ?? TimeSpan.Zero);

    private sealed class ProfileDirectory : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage
            {
                Content = new StringContent("""{"newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account","meta":{"profiles":{"short":"Short","default":"Default"}}}""")
            });
    }

    private sealed class ProfileProxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
    }

    [TestMethod]
    [DataRow(RunLevel.Interactive | RunLevel.Advanced, null)]
    [DataRow(RunLevel.Unattended, "short")]
    public async Task ProfileEditDistinguishesUnspecifiedFromSkipped(RunLevel mode, string? expected)
    {
        var path = Seed("site");
        var record = Record("site");
        record.Settings = new Settings { Acme = new AcmeSettings { CertificateProfile = "short", RetryCount = 8 } };
        File.WriteAllText(path, JsonSerializer.Serialize(record, _scope.Resolve<WacsJson>().Renewal));
        var settings = _scope.Resolve<ISettings>().Merge(
            new Settings { Acme = new AcmeSettings { CertificateProfile = "default" } }, null);
        using var directory = new ProfileDirectory();
        using var scope = _scope.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(settings).As<ISettings>();
            builder.RegisterInstance(new ProfileProxy(directory)).As<IProxyService>();
            builder.RegisterInstance(new Mock.Services.InputService(["1"])).As<IInputService>();
            builder.RegisterType<AcmeClientManager>().SingleInstance();
            builder.RegisterType<RenewalCreator>();
        });
        await scope.Resolve<RenewalCreator>().SetupRenewal(mode | RunLevel.NoTaskScheduler, Steps.Profile,
            (await Store.List()).Single(), TimeSpan.Zero);
        Assert.HasCount(1, Executor.Calls);
        using var reloaded = DiskScope();
        var saved = (await reloaded.Resolve<IRenewalStore>().List()).Single().Settings;
        Assert.IsNotNull(saved);
        Assert.IsNotNull(saved.Acme);
        Assert.AreEqual(8, saved.Acme.RetryCount);
        Assert.AreEqual(expected, saved.Acme.CertificateProfile);
        Assert.AreEqual(expected ?? "default", settings.Merge(saved, null).Acme.CertificateProfile);
    }

    [TestMethod]
    [DataRow("short", "short")]
    [DataRow(null, null)]
    public async Task ProfileOfTheRenewalIsTheDefaultChoice(string? own, string? expected)
    {
        var path = Seed("site");
        var record = Record("site");
        record.Settings = new Settings { Acme = new AcmeSettings { CertificateProfile = own } };
        File.WriteAllText(path, JsonSerializer.Serialize(record, _scope.Resolve<WacsJson>().Renewal));
        var settings = _scope.Resolve<ISettings>().Merge(
            new Settings { Acme = new AcmeSettings { CertificateProfile = "default" } }, null);
        using var directory = new ProfileDirectory();
        using var scope = _scope.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(settings).As<ISettings>();
            builder.RegisterInstance(new ProfileProxy(directory)).As<IProxyService>();
            builder.RegisterInstance(new Mock.Services.InputService([""])).As<IInputService>();
            builder.RegisterType<AcmeClientManager>().SingleInstance();
            builder.RegisterType<RenewalCreator>();
        });
        await scope.Resolve<RenewalCreator>().SetupRenewal(
            RunLevel.Interactive | RunLevel.Advanced | RunLevel.NoTaskScheduler, Steps.Profile,
            (await Store.List()).Single(), TimeSpan.Zero);
        Assert.AreEqual(expected, Executor.Calls.Single().Settings?.Acme?.CertificateProfile);
    }

    [TestMethod]
    [DataRow("own", new[] { "", "other", "own" }, true)]
    [DataRow(null, new[] { "other", "" }, true)]
    [DataRow(null, new[] { "other" }, true)]
    [DataRow("own", new[] { "other" }, true)]
    [DataRow("own", new[] { "own" }, false)]
    [DataRow(null, new[] { "" }, false)]
    [DataRow(null, new string[0], false)]
    public async Task AccountOfTheRenewalIsTheDefaultChoice(string? own, string[] accounts, bool asks)
    {
        foreach (var account in accounts)
        {
            File.WriteAllText(Path.Combine(_directory, (account == "" ? "" : account + ".") + "Registration_v2"), "{}");
        }
        var path = Seed("site");
        var record = Record("site");
        record.Account = own;
        File.WriteAllText(path, JsonSerializer.Serialize(record, _scope.Resolve<WacsJson>().Renewal));
        using var scope = _scope.BeginLifetimeScope(builder =>
        {
            // The queue is empty when the user should not be asked
            builder.RegisterInstance(new Mock.Services.InputService(asks ? [""] : [])).As<IInputService>();
            builder.RegisterType<RenewalCreator>();
        });
        await scope.Resolve<RenewalCreator>().SetupRenewal(
            RunLevel.Interactive | RunLevel.Advanced | RunLevel.NoTaskScheduler, Steps.Account,
            (await Store.List()).Single(), TimeSpan.Zero);
        Assert.AreEqual(own ?? "", Executor.Calls.Single().Account ?? "");
    }

    [TestMethod]
    public async Task WaitingEditPreservesManagedHistoryAndLatestConfiguration()
    {
        var path = Seed("site", "nested");
        var selected = (await Store.List()).Single();
        Task edit;
        using (var guard = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero))
        {
            Assert.IsNotNull(guard);
            edit = Edit(selected, TimeSpan.FromSeconds(10));
            Assert.IsFalse(edit.IsCompleted);
            using var other = DiskScope();
            var store = other.Resolve<IRenewalStore>();
            var current = (await store.List()).Single();
            current.FriendlyName = "updated";
            await store.Save(current, new RenewResult("managed result"));
        }
        await edit;

        Assert.AreEqual("updated", Executor.Calls.Single().FriendlyName);
        Assert.IsEmpty(selected.History);
        var saved = (await Store.List()).Single();
        Assert.AreEqual("updated", saved.FriendlyName);
        Assert.HasCount(2, saved.History);
        Assert.AreEqual("managed result", saved.History[0].ErrorMessages!.Single());
        Assert.IsTrue(saved.History[1].Success);
        Assert.AreEqual(path, Directory.GetFiles(_directory, "*.renewal.json", SearchOption.AllDirectories).Single());
        using var free = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero);
        Assert.IsNotNull(free);
    }

    [TestMethod]
    [DataRow("busy")]
    [DataRow("missing")]
    [DataRow("duplicate")]
    [DataRow("renamed")]
    public async Task EditRefusesUnavailableSelection(string scenario)
    {
        var path = Seed("site");
        var selected = (await Store.List()).Single();
        using var guard = scenario == "busy" ? await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero) : null;
        if (scenario is "missing" or "renamed")
        {
            File.Delete(path);
        }
        if (scenario is "duplicate" or "renamed")
        {
            Seed("SITE", "nested");
        }

        await Edit(selected);

        Assert.IsEmpty(Executor.Calls);
        Assert.AreNotEqual(0, _scope.Resolve<ExceptionHandler>().ExitCode);
        Assert.AreEqual(scenario is "busy" or "duplicate", File.Exists(path));
    }

    [TestMethod]
    public async Task AbortedEditDoesNotLeakIntoTheNextSave()
    {
        var path = Seed("site");
        var contents = File.ReadAllText(path);
        Executor.Abort = true;
        await Edit((await Store.List()).Single());
        Assert.HasCount(1, Executor.Calls);
        var next = Record("next");
        next.New = true;
        await Store.Save(next, new RenewResult("next"));

        Assert.AreEqual(contents, File.ReadAllText(path));
        Assert.IsTrue(File.Exists(Path.Combine(_directory, "next.renewal.json")));
    }

    [TestMethod]
    public async Task NestedFileStaysInPlaceAcrossSavesRewriteAndCancellation()
    {
        var path = Seed("site", Path.Combine("group", "subgroup"));
        var renewal = (await Store.List()).Single();
        await Store.Save(renewal, new RenewResult("one"));
        await Store.Save(renewal, new RenewResult("two"));
        await Store.Encrypt();
        Store.InvalidateCache();
        var saved = (await Store.List()).Single();
        Assert.HasCount(2, saved.History);
        Assert.AreEqual(path, Directory.GetFiles(_directory, "*.renewal.json", SearchOption.AllDirectories).Single());
        Assert.IsEmpty(CertificateSnapshot.Read(_directory));

        await Store.Cancel(saved);
        Assert.IsFalse(File.Exists(path));
        Store.InvalidateCache();
        Assert.IsEmpty(await Store.List());
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task StaleWriteOrDeletionCannotEraseAnotherStoresResult(bool delete)
    {
        var path = Seed("site", "nested");
        var stale = (await Store.List()).Single();
        using var other = DiskScope();
        var current = other.Resolve<IRenewalStore>();
        await current.Save((await current.List()).Single(), new RenewResult("newer"));
        var contents = File.ReadAllText(path);

        if (delete)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => Store.Cancel(stale));
        }
        else
        {
            await Assert.ThrowsAsync<RenewalPersistenceException>(() => Store.Save(stale, new RenewResult("stale")));
        }
        Assert.AreEqual(contents, File.ReadAllText(path));
        Assert.AreEqual("newer", (await Store.List()).Single().History.Single().ErrorMessages!.Single());
    }

    [TestMethod]
    [DataRow("site")]
    [DataRow("SITE")]
    public async Task DuplicatesAreQuarantinedBeforeExecutionOrModification(string duplicate)
    {
        var path = Seed("site");
        var nested = Seed(duplicate, "group");
        var original = File.ReadAllText(path);
        var copy = File.ReadAllText(nested);
        Seed("unique");

        await Manager.CheckRenewals(RunLevel.Unattended, TimeSpan.Zero);
        Assert.AreEqual("unique", Executor.Calls.Single().Id);
        Assert.AreNotEqual(0, _scope.Resolve<ExceptionHandler>().ExitCode);
        var outcome = await Manager.RenewManaged("site", true, TimeSpan.Zero);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Rejected, "renewal-unavailable"), outcome.Checked());
        Assert.IsFalse(outcome.Started);
        Assert.HasCount(1, Executor.Calls);
        var conflict = Record("site");
        conflict.New = true;
        await Assert.ThrowsAsync<RenewalPersistenceException>(() => Store.Save(conflict, new RenewResult()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Store.Cancel(conflict));
        await Assert.ThrowsAsync<InvalidOperationException>(() => Store.Import(conflict));
        await Assert.ThrowsAsync<InvalidOperationException>(Store.Clear);
        await Assert.ThrowsAsync<InvalidOperationException>(Store.Encrypt);
        Assert.AreEqual(original, File.ReadAllText(path));
        Assert.AreEqual(copy, File.ReadAllText(nested));
    }

    [TestMethod]
    public async Task UnreadableFileCannotBeOverwrittenAsNew()
    {
        var path = Seed("site", "group");
        File.WriteAllText(path, "incomplete");
        var replacement = Record("site");
        replacement.New = true;
        await Assert.ThrowsAsync<RenewalPersistenceException>(() => Store.Save(replacement, new RenewResult()));
        Assert.AreEqual("incomplete", File.ReadAllText(path));
        Assert.IsFalse(File.Exists(Path.Combine(_directory, "site.renewal.json")));
    }

    [TestMethod]
    public async Task EditSaveFailureDoesNotAnnounceCreation()
    {
        var path = Seed("site", "group");
        File.WriteAllText(path + ".previous", "preserve");
        await Edit((await Store.List()).Single());

        Assert.AreNotEqual(0, _scope.Resolve<ExceptionHandler>().ExitCode);
        Assert.IsTrue(Executor.Calls.Single().Updated);
        Assert.IsEmpty((await Store.List()).Single().History);
        var log = (Mock.Services.LogService)_scope.Resolve<ILogService>();
        Assert.IsFalse(log.InfoMessages.Any(message => message.Contains("Certificate {friendlyName} created")));
    }

    [TestMethod]
    public async Task ManagedSuccessIsPersistedInTheNestedFile()
    {
        var path = Seed("site", "group");
        Assert.AreEqual(new ManagedOutcome(CommandResult.Applied, "renewed"),
            await Manager.RenewManaged("site", true, TimeSpan.Zero));
        Store.InvalidateCache();
        Assert.IsTrue((await Store.List()).Single().History.Single().Success);
        Assert.AreEqual(path, Directory.GetFiles(_directory, "*.renewal.json", SearchOption.AllDirectories).Single());
    }

    [TestMethod]
    [DataRow(".new")]
    [DataRow(".previous")]
    public async Task InterruptedWriteReportsReconciliationInsteadOfSuccess(string suffix)
    {
        var path = Seed("site", "nested");
        var original = File.ReadAllText(path);
        File.WriteAllText(path + suffix, "preserve");

        var outcome = await Manager.RenewManaged("site", true, TimeSpan.Zero);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "persistence-failed"), outcome);
        Assert.AreEqual(outcome, ActionProcess.Parse(JsonSerializer.Serialize(outcome, ManagedActionJson.Default.ManagedOutcome)));
        Assert.IsTrue(outcome.Started);
        Assert.Contains("installed certificate", ManagedOutcome.Describe(outcome.Reason));
        Assert.IsTrue(Executor.Calls.Single().Updated);
        Assert.AreNotEqual(0, _scope.Resolve<ExceptionHandler>().ExitCode);
        Assert.IsEmpty((await Store.List()).Single().History);
        Assert.AreEqual(original, File.ReadAllText(path));
        Assert.AreEqual("preserve", File.ReadAllText(path + suffix));
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RenewalThatFailsTheOwnershipCheckIsSkipped(bool folder)
    {
        var path = Seed("site", "nested");
        Seed("other");
        AllowWriteByOthers(folder ? Path.GetDirectoryName(path)! : path);

        Assert.AreEqual("other", (await Store.List()).Single().Id);
        Assert.Contains("site", _scope.Resolve<IRenewalStoreBackend>().UnavailableIds);
        await Manager.CheckRenewals(RunLevel.Unattended, TimeSpan.Zero);
        Assert.AreEqual("other", Executor.Calls.Single().Id);
        Assert.AreNotEqual(0, _scope.Resolve<ExceptionHandler>().ExitCode);
    }

    [TestMethod]
    public async Task RenewalThatFailsTheOwnershipCheckIsLoadedWhenSetToWarn()
    {
        using var container = MockContainer.TestScope(settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName },
            Security = new SecuritySettings { FolderTrust = "Warn" }
        });
        using var scope = container.BeginLifetimeScope(builder =>
        {
            builder.RegisterType<RenewalStoreDisk>().As<IRenewalStoreBackend>().SingleInstance();
            builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
        });
        AllowWriteByOthers(Seed("site"));

        Assert.AreEqual("site", (await scope.Resolve<IRenewalStore>().List()).Single().Id);
        Assert.IsEmpty(scope.Resolve<IRenewalStoreBackend>().UnavailableIds);
    }

    [TestMethod]
    public async Task FailedNewWriteRetainsPendingFlagsAndLeavesCacheEmpty()
    {
        var renewal = Record("site");
        renewal.New = true;
        File.WriteAllText(Path.Combine(_directory, "site.renewal.json.previous"), "preserve");
        await Assert.ThrowsAsync<RenewalPersistenceException>(() => Store.Save(renewal, new RenewResult { Success = true }));
        Assert.IsTrue(renewal.New);
        Assert.IsTrue(renewal.Updated);
        Assert.IsEmpty(await Store.List());
    }

    [TestMethod]
    public async Task FailedSaveDoesNotPoisonTheNextRenewal()
    {
        Seed("site");
        Seed("other");
        var first = (await Store.List()).First();
        File.WriteAllText(Path.Combine(_directory, first.Id + ".renewal.json.previous"), "preserve");
        await Manager.CheckRenewals(RunLevel.Unattended, TimeSpan.Zero);

        Assert.AreEqual(first.Id, Executor.Calls.First().Id);
        Assert.HasCount(2, Executor.Calls);
        Assert.AreNotEqual(0, _scope.Resolve<ExceptionHandler>().ExitCode);
        Store.InvalidateCache();
        var current = await Store.List();
        Assert.IsEmpty(current.Single(r => r.Id == first.Id).History);
        Assert.IsTrue(current.Single(r => r.Id != first.Id).History.Single().Success);
    }
}

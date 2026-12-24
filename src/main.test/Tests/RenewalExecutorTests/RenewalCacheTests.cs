using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.IIS;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Base;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Tests.RenewalTests;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.RenewalExecutorTests;

[TestClass]
public sealed class RenewalCacheTests
{
    private const string Host = "foo.example.test";
    private const string Other = "bar-foo.example.test";
    private const string Hash = "0123456789abcdef0123456789abcdef01234567";
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-cache-");
    private readonly Mock.Services.LogService _log = new();
    private readonly Mock.Services.MockSettingsService _settings;
    private readonly ProtectedStringFactory _factory;
    private readonly ICacheService _cache;
    private readonly Renewal _renewal;

    public RenewalCacheTests()
    {
        _settings = new(new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName },
            Cache = new CacheSettings { Path = _root.FullName, ReuseDays = 30 },
            Acme = new AcmeSettings { RetryInterval = 0 }
        });
        _factory = new(new Mock.Services.MockProtector(), _log);
        _cache = new CacheService(_log, _settings, _factory);
        _renewal = new Renewal { Id = "web", PfxPassword = _factory.Create("test") };
    }

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    private string FilePath(string name) => Path.Combine(_root.FullName, name);
    private Order Order(string? part = null) => new(_renewal, new Target(new DnsIdentifier(part ?? Host)), part);

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void CancelAndRevokeOnlyRemoveOwnedCacheFiles(bool revoke)
    {
        _renewal.History.Add(new RenewResult { OrderResults = [new(Host), new(Other)] });
        string[] owned = ["web.keys", $"web-{Hash}.keys", $"web-main-{Hash}.keys", $"web-{Host}-{Hash}.keys",
            "web-cache.pfx", $"web-{Hash}-temp.pfx", $"web-{Other}-{Hash}-temp.pfx", $"web-{Hash}-snapshot.cer",
            $"web-{Host}-{Hash}-csr.pem", $"web-{Hash}-csr.pem"];
        string[] unrelated = ["web2.keys", "web-prod.keys", "web-prod-cache.pfx", $"web-prod-{Hash}.keys",
            $"web2-main-{Hash}-temp.pfx", $"web-prod-{Host}-{Hash}.keys", $"web-prod-{Hash}-snapshot.cer",
            $"web-prod-{Host}-{Hash}-csr.pem", $"web-{Host}-other.keys", $"web-main-{Hash}-temp.pfx.previous",
            $"web-{new string('x', 40)}-temp.pfx", "web.notes", "web.keys.new"];
        foreach (var file in owned.Concat(unrelated)) { File.WriteAllText(FilePath(file), "sentinel"); }

        if (revoke) { _cache.Revoke(_renewal); }
        else { _cache.Delete(_renewal); }

        var expected = unrelated.Concat(owned.Where(x => revoke && !x.EndsWith(".keys", StringComparison.Ordinal)));
        CollectionAssert.AreEquivalent(expected.ToArray(), _root.GetFiles().Select(f => f.Name).ToArray());
    }

    [TestMethod]
    public void AmbiguousFilesAreLeftAloneForBothOwners()
    {
        _renewal.History.Add(new RenewResult { OrderResults = [new("prod-main"), new("prod")] });
        var longer = new Renewal { Id = "web-prod" };
        var store = new LoadedStore(_renewal, longer);
        ICacheService cache = new CacheService(_log, _settings, _factory, store);
        string[] ambiguous = [$"web-prod-main-{Hash}.keys", $"web-prod-{Hash}-temp.pfx", $"web-prod-main-{Hash}-csr.pem"];
        foreach (var file in ambiguous) { File.WriteAllText(FilePath(file), "sentinel"); }

        cache.Revoke(_renewal);
        cache.Delete(_renewal, "prod");
        cache.Delete(_renewal);
        cache.Delete(longer);
        CollectionAssert.AreEquivalent(ambiguous, _root.GetFiles().Select(f => f.Name).ToArray());
    }

    private sealed class LoadedStore(params Renewal[] renewals) : IRenewalStoreBackend
    {
        public IReadOnlyCollection<Renewal> LoadedRenewals => renewals;
        public Task<IEnumerable<Renewal>> Read() => throw new NotSupportedException();
        public Task Write(IEnumerable<Renewal> renewals) => throw new NotSupportedException();
    }

    [TestMethod]
    public async Task RemovingMissingOrderLeavesLongerNamesAndAdjacentFilesAlone()
    {
        string[] owned = [$"web-foo-{Hash}.keys", $"web-foo-{Hash}-temp.pfx", $"web-foo-{Hash}-csr.pem"];
        string[] other = [$"web-foo-prod-{Hash}.keys", $"web-foo-prod-{Hash}-temp.pfx",
            $"web-foo-prod-{Hash}-csr.pem", "web-foo-notes", $"web-{Hash}.keys"];
        foreach (var file in owned.Concat(other)) { File.WriteAllText(FilePath(file), "sentinel"); }

        await _cache.StoreCsr(Order("foo"), "new request");
        Assert.IsFalse(File.Exists(FilePath(owned[2])));
        _cache.Delete(_renewal, "foo");
        CollectionAssert.AreEquivalent(other, _root.GetFiles().Select(f => f.Name).ToArray());
    }

    private static ILifetimeScope DiskScope(ILifetimeScope container, LifecycleCommandTests.Authority authority) =>
        container.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(new LifecycleCommandTests.Proxy(authority)).As<IProxyService>();
            builder.RegisterType<AcmeClientManager>().SingleInstance();
            builder.RegisterType<RenewalCreator>();
            builder.RegisterType<RenewalExecutor>();
            builder.RegisterType<CertificatePicker>();
            builder.RegisterType<RenewalStoreDisk>().As<IRenewalStoreBackend>().SingleInstance();
            builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
            builder.RegisterType<CacheService>().As<ICacheService>().SingleInstance();
        });

    [TestMethod]
    public async Task PostExecutionScriptRunsAfterUnexpectedFailure()
    {
        var windows = OperatingSystem.IsWindows();
        string Script(string name)
        {
            var path = FilePath(name + (windows ? ".cmd" : ".sh"));
            File.WriteAllText(path, windows ? $"@echo %1>\"%~dp0{name}\"\r\n" : $"echo $1 > \"$(dirname \"$0\")/{name}\"\n");
            return path;
        }
        using var authority = new LifecycleCommandTests.Authority();
        using var container = Mock.MockContainer.TestScope(commandLine: "--emailaddress test@example.test", settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName },
            Security = new SecuritySettings { EncryptConfig = false },
            Execution = new ExecutionSettings
            {
                DefaultPreExecutionScript = Script("before"),
                DefaultPostExecutionScript = Script("after")
            }
        });
        using var scope = DiskScope(container, authority).BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(new UnavailableKeyCache(_cache)).As<ICacheService>();
            builder.RegisterType<RenewalExecutor>();
        });
        var settings = (Mock.Services.MockSettingsService)scope.Resolve<ISettings>();
        settings.BaseUri = new Uri("https://ca.example/directory");
        Directory.CreateDirectory(settings.Cache.CachePath);
        _renewal.New = true;
        _renewal.TargetPluginOptions = new Plugins.TargetPlugins.ManualOptions { CommonName = Host, AlternativeNames = [Host] };
        _renewal.ValidationPluginOptions = new Plugins.ValidationPlugins.Http.SelfHostingOptions();
        _renewal.OrderPluginOptions = new Plugins.OrderPlugins.SingleOptions();
        _renewal.CsrPluginOptions = new EcOptions { ReusePrivateKey = true };

        await Assert.ThrowsExactlyAsync<IOException>(() =>
            scope.Resolve<RenewalExecutor>().HandleRenewal(_renewal, RunLevel.Unattended | RunLevel.NoTaskScheduler));
        Assert.AreEqual("web", File.ReadAllText(FilePath("before")).Trim());
        Assert.AreEqual("web", File.ReadAllText(FilePath("after")).Trim());
    }

    private sealed class UnavailableKeyCache(ICacheService inner) : ICacheService
    {
        public FileInfo Key(Order order) => throw new IOException("Simulated key failure.");
        public CertificateInfoCache? CachedInfo(Order order) => inner.CachedInfo(order);
        public CertificateInfoCache? PreviousInfo(Renewal renewal, string order) => inner.PreviousInfo(renewal, order);
        public Task StoreCsr(Order order, string csr) => inner.StoreCsr(order, csr);
        public Task<ICertificateInfo> StorePfx(Order order, CertificateOption option) => inner.StorePfx(order, option);
        public Task Encrypt() => inner.Encrypt();
        public void Delete(Renewal renewal) => inner.Delete(renewal);
        public void Delete(Renewal renewal, string order) => inner.Delete(renewal, order);
        public void Revoke(Renewal renewal) => inner.Revoke(renewal);
    }

    [TestMethod]
    [DataRow("short", "default", "1", "default", false)]
    [DataRow("short", "default", "1", "default", true)]
    [DataRow("short", null, "1", null, true)]
    [DataRow("default", "default", "1", "default", false)]
    [DataRow(null, "default", "3", "short", true)]
    public async Task ProfileEditOnlyReusesPfxForSameEffectiveProfile(
        string? original, string? inherited, string selection, string? expected, bool saveFailure)
    {
        using var authority = new LifecycleCommandTests.Authority();
        using var container = Mock.MockContainer.TestScope([selection, "n", saveFailure ? "y" : "n"], "--emailaddress test@example.test", new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName },
            Security = new SecuritySettings { EncryptConfig = false },
            Acme = new AcmeSettings { CertificateProfile = inherited }
        });
        using var scope = DiskScope(container, authority);
        var settings = (Mock.Services.MockSettingsService)scope.Resolve<ISettings>();
        settings.BaseUri = new Uri("https://ca.example/directory");
        Directory.CreateDirectory(settings.Cache.CachePath);
        var cache = scope.Resolve<ICacheService>();
        var store = scope.Resolve<IRenewalStore>();
        _renewal.TargetPluginOptions = new Plugins.TargetPlugins.ManualOptions { CommonName = Host, AlternativeNames = [Host] };
        _renewal.ValidationPluginOptions = new Plugins.ValidationPlugins.Http.SelfHostingOptions();
        _renewal.CsrPluginOptions = new EcOptions();
        _renewal.Settings = new Settings { Acme = new AcmeSettings { CertificateProfile = original } };
        await store.Import(_renewal);
        var old = await cache.StorePfx(Order(), Certificate(Host, -1, 90));
        await store.Save(_renewal, new RenewResult
        {
            Success = true,
            OrderResults = [new("main") { Success = true, Thumbprint = old.Thumbprint }]
        });
        Assert.AreEqual(old.Thumbprint, cache.CachedInfo(Order())?.Thumbprint);

        await scope.Resolve<RenewalCreator>().SetupRenewal(
            RunLevel.Interactive | RunLevel.Advanced | RunLevel.Force | RunLevel.NoTaskScheduler,
            Steps.Profile, _renewal, TimeSpan.Zero);
        store.InvalidateCache();
        var saved = (await store.List()).Single();
        var reopened = new Order(saved, Order().Target);
        Assert.AreEqual(old.Thumbprint, cache.PreviousInfo(saved, "main")?.Thumbprint);
        if ((original ?? inherited) == expected)
        {
            Assert.IsEmpty(authority.OrderProfiles);
            Assert.HasCount(2, saved.History);
            Assert.AreEqual(old.Thumbprint, saved.History.Last().Thumbprints.Single());
            Assert.IsNull(saved.Settings?.Acme?.CertificateProfile);
            Assert.IsFalse(saved.UseProfileSpecificPfxCache);
            return;
        }
        Assert.HasCount(1, authority.OrderProfiles);
        Assert.AreEqual(expected, authority.OrderProfiles.Single());
        if (!saveFailure)
        {
            Assert.HasCount(1, saved.History);
            Assert.AreEqual(original, saved.Settings?.Acme?.CertificateProfile);
            Assert.AreEqual(old.Thumbprint, cache.CachedInfo(reopened)?.Thumbprint);
            return;
        }

        // The fake CA rejected the order. A later scheduled run must
        // retry issuance even though the original PFX is still fresh.
        Assert.HasCount(2, saved.History);
        Assert.IsFalse(saved.History.Last().Success);
        Assert.AreEqual(expected, saved.EffectiveProfile(settings));
        Assert.IsNull(cache.CachedInfo(reopened));
        var replacement = await cache.StorePfx(reopened, Certificate(Host, -1, 90));
        Assert.AreEqual(replacement.Thumbprint, cache.CachedInfo(reopened)?.Thumbprint);
        Assert.AreEqual(old.Thumbprint, cache.PreviousInfo(saved, "main")?.Thumbprint);
        saved.Settings!.Acme!.CertificateProfile = "another";
        Assert.IsNull(cache.CachedInfo(reopened));
    }

    [TestMethod]
    public async Task MissingOrderCleanupWaitsForDurableHistory()
    {
        using var authority = new LifecycleCommandTests.Authority();
        using var container = Mock.MockContainer.TestScope(commandLine: "--emailaddress test@example.test", settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName },
            Security = new SecuritySettings { EncryptConfig = false }
        });
        using var scope = DiskScope(container, authority);
        var settings = (Mock.Services.MockSettingsService)scope.Resolve<ISettings>();
        settings.BaseUri = new Uri("https://ca.example/directory");
        Directory.CreateDirectory(settings.Cache.CachePath);
        var cache = scope.Resolve<ICacheService>();
        var store = scope.Resolve<IRenewalStore>();
        _renewal.TargetPluginOptions = new Plugins.TargetPlugins.ManualOptions { AlternativeNames = [Host, Other] };
        _renewal.OrderPluginOptions = new Plugins.OrderPlugins.HostOptions();
        _renewal.ValidationPluginOptions = new Plugins.ValidationPlugins.Http.SelfHostingOptions();
        _renewal.CsrPluginOptions = new EcOptions();
        // The first save assigns the plugin IDs used to compute the cache key.
        await store.Import(_renewal);
        var a = await cache.StorePfx(Order(Host), Certificate(Host, -1, 90));
        var b = await cache.StorePfx(Order(Other), Certificate(Other, -1, 90));
        await store.Save(_renewal, new RenewResult
        {
            Success = true,
            OrderResults = [new(Host) { Success = true, Thumbprint = a.Thumbprint }, new(Other) { Success = true, Thumbprint = b.Thumbprint }]
        });
        var root = settings.Client.ConfigurationPath;
        Assert.HasCount(2, CertificateSnapshot.Read(root));

        // Drop B, then fail A locally by selecting an unavailable installer.
        _renewal.Updated = true;
        _renewal.TargetPluginOptions = new Plugins.TargetPlugins.ManualOptions { AlternativeNames = [Host] };
        _renewal.InstallationPluginOptions.Add(new InstallationPluginOptions());
        var edit = await scope.Resolve<RenewalExecutor>().HandleRenewal(_renewal, RunLevel.Unattended | RunLevel.NoTaskScheduler);
        Assert.IsFalse(edit.Success);
        Assert.AreEqual(a.Thumbprint, edit.OrderResults.Single(r => r.Name == Host).Thumbprint);
        Assert.IsTrue(edit.OrderResults.Single(r => r.Name == Other).Missing);
        Assert.HasCount(2, CertificateSnapshot.Read(root), "Discarding the edit must leave both deployed leaves available.");

        var pending = Path.Combine(root, "web.renewal.json.previous");
        File.WriteAllText(pending, "pending");
        _renewal.InstallationPluginOptions.Clear();
        await Assert.ThrowsAsync<RenewalPersistenceException>(() => store.Save(_renewal, edit));
        Assert.HasCount(2, CertificateSnapshot.Read(root), "A failed save must leave both deployed leaves available.");
        File.Delete(pending);

        var current = (await store.List()).Single();
        current.TargetPluginOptions = _renewal.TargetPluginOptions;
        await store.Save(current, edit);
        Assert.AreEqual(Host, CertificateSnapshot.Read(root).Single().Website);
        Assert.AreEqual(a.Thumbprint, cache.CachedInfo(Order(Host))?.Thumbprint);
        Assert.IsNull(cache.CachedInfo(Order(Other)));
    }

    [TestMethod]
    [DataRow(false, true)]
    [DataRow(true, true)]
    [DataRow(true, false)]
    public async Task RemovingAnOrderRetiresOnlyItsUnsharedLeaf(bool shared, bool pendingReplacement)
    {
        var b = await _cache.StorePfx(Order(Other), Certificate(Other, -2, 90));
        var a = shared ? b : await _cache.StorePfx(Order(Host), Certificate(Host, -2, 90));
        _renewal.History.Add(new RenewResult
        {
            Success = true,
            OrderResults = [new(Host) { Success = true, Thumbprint = a.Thumbprint }, new(Other) { Success = true, Thumbprint = b.Thumbprint }]
        });
        if (pendingReplacement)
        {
            await _cache.StorePfx(Order(Other), Certificate(Other, -1, 90));
            Assert.HasCount(1, _root.GetFiles("*-snapshot.cer"));
        }

        _renewal.History.Add(new RenewResult { OrderResults = [new(Other) { Missing = true }] });
        _cache.Delete(_renewal, Other);
        Assert.IsNull(_cache.CachedInfo(Order(Other)));
        Assert.AreEqual(a.Thumbprint, _cache.PreviousInfo(_renewal, Host)?.Thumbprint);
        Assert.HasCount(shared ? 1 : 0, _root.GetFiles("*-snapshot.cer"));
    }

    [TestMethod]
    [DataRow("reusable")]
    [DataRow("stale")]
    [DataRow("public")]
    public async Task ReturnToPreviousTargetRunsInstallationAndChecksCacheEligibility(string condition)
    {
        var a = (CertificateInfoCache)await _cache.StorePfx(Order(), Certificate(Host, -2, 90, includeKey: condition != "public"));
        if (condition == "stale") { File.SetLastWriteTimeUtc(a.CacheFile.FullName, DateTime.UtcNow.AddDays(-31)); }
        _renewal.History.Add(new RenewResult { OrderResults = [new("main") { Success = true, Thumbprint = a.Thumbprint }] });
        var switched = new Order(_renewal, new Target(new DnsIdentifier(Other)));
        var b = await _cache.StorePfx(switched, Certificate(Other, -1, 90));
        _renewal.History.Add(new RenewResult { OrderResults = [new("main") { Success = true, Thumbprint = b.Thumbprint }] });

        using var server = new OrderHandler(AcmeClient.OrderValid);
        using var http = new HttpClient(server);
        var client = Client(http);
        var input = new Mock.Services.InputService([]);
        var runtime = new DueDateRuntimeService(_settings, _log, input);
        var validator = new RenewalValidator(null!, _settings, _log, null!, client, null!, new(_log));
        var fresh = Certificate(Host, -1, 90).WithPrivateKey;
        var processor = new OrderProcessor(null!, _log, input, _settings, new Issuer(fresh), _cache, validator, runtime, new(_log), client);
        using var scope = IssuerScope();
        var context = new OrderContext(scope, Order(), RunLevel.Unattended);
        await processor.PrepareOrders([context], []);
        Assert.AreEqual(a.Thumbprint, context.CachedCertificate?.Thumbprint);
        Assert.AreEqual(b.Thumbprint, context.PreviousCertificate?.Thumbprint);
        Assert.IsTrue(runtime.ShouldRun(context));
        Assert.IsFalse(context.ReplaceCertificate);
        await processor.ExecuteOrders([context], RunLevel.Unattended);
        await processor.ProcessOrders([context], new RenewResult());
        Assert.IsTrue(context.OrderResult.Success);
        Assert.AreEqual(condition == "reusable" ? a.Thumbprint : fresh.Thumbprint, context.OrderResult.Thumbprint);
        Assert.HasCount(condition == "reusable" ? 0 : 1, server.Requests);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RemovedOrRevokedLeafDoesNotSuppressDeployment(bool revoked)
    {
        var a = (CertificateInfoCache)await _cache.StorePfx(Order(), Certificate(Host, -1, 90));
        _renewal.History.Add(new RenewResult { OrderResults = [new("main") { Success = true, Thumbprint = a.Thumbprint }] });
        _renewal.History.Add(new RenewResult { OrderResults = [new("main") { Missing = !revoked, Revoked = revoked }] });
        var runtime = new DueDateRuntimeService(_settings, _log, new Mock.Services.InputService([]));
        using var scope = new ContainerBuilder().Build();
        var context = new OrderContext(scope, Order(), RunLevel.Unattended) { CachedCertificate = a };
        Assert.IsTrue(runtime.ShouldRun(context));
        Assert.AreEqual(revoked, context.ReplaceCertificate);
        Assert.IsNull(_cache.PreviousInfo(_renewal, "main"));
        if (revoked)
        {
            Assert.IsNull(_cache.CachedInfo(Order()));
        }
        else
        {
            Assert.IsNull(_cache.PreviousForInstallation(_renewal, "main"));
        }
    }

    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public async Task RevokedLeafStillIdentifiesBindingsForReplacement(bool legacy, bool retry)
    {
        var order = Order();
        var a = await _cache.StorePfx(order, Certificate(Host, -2, 90));
        _renewal.History.Add(new RenewResult { Success = true, OrderResults = [new("main") { Success = true, Thumbprint = a.Thumbprint }] });
        _renewal.History.Add(new RenewResult { OrderResults = [new("main") { Revoked = true, Thumbprint = legacy ? null : a.Thumbprint }] });
        var b = Certificate(Host, -1, 90);
        if (retry)
        {
            await _cache.StorePfx(order, b);
            _renewal.History.Add(new RenewResult { Success = false, OrderResults = [new("main") { Success = false, Thumbprint = b.WithPrivateKey.Thumbprint }] });
        }

        var input = new Mock.Services.InputService([]);
        var runtime = new DueDateRuntimeService(_settings, _log, input);
        var schedule = new DueDateStaticService(runtime, _log);
        var processor = new OrderProcessor(null!, _log, input, _settings, null!, _cache, null!, runtime, new(_log), null!);
        using var scope = new ContainerBuilder().Build();
        var context = new OrderContext(scope, order, RunLevel.Unattended);
        await processor.PrepareOrders([context], schedule.CurrentOrders(_renewal));
        Assert.IsTrue(context.ShouldRun);
        Assert.IsNull(context.CachedCertificate);
        Assert.IsNull(_cache.PreviousInfo(_renewal, "main"));
        Assert.IsEmpty(CertificateSnapshot.CurrentThumbprints(_renewal.History));

        // With no destination and no host on the existing binding, the old
        // thumbprint is the only way the installer can identify its target.
        var iis = new Mock.Clients.MockIISClient(_log);
        iis.GetSite(1).Bindings.Add(new Mock.Clients.MockBinding(new BindingOptions(thumbprint: a.GetHash(), store: "WebHosting")));
        IInstallationPlugin installer = new Plugins.InstallationPlugins.IIS(new(), iis, _settings, _log, order.Target);
        Assert.IsTrue(await installer.Install(new() { [typeof(Plugins.StorePlugins.CertificateStore)] = new() { Path = "WebHosting" } },
            b.WithPrivateKey, context.PreviousCertificate));
        var binding = iis.GetSite(1).Bindings.Single(b => b.Secure);
        CollectionAssert.AreEqual(b.WithPrivateKey.GetHash(), binding.CertificateHash!.ToArray());
        Assert.AreEqual(a.Thumbprint, context.PreviousCertificate?.Thumbprint);
    }

    [TestMethod]
    public async Task FailedReplacementRetainsTheDeployedLeafAsPrevious()
    {
        var order = Order(Host);
        var installed = await _cache.StorePfx(order, Certificate(Host, -2, 90));
        _renewal.History.Add(new RenewResult { OrderResults = [new(Host) { Success = true, Thumbprint = installed.Thumbprint }] });
        var pending = await _cache.StorePfx(order, Certificate(Host, -1, 90));
        _renewal.History.Add(new RenewResult { OrderResults = [new(Host) { Success = false, Thumbprint = pending.Thumbprint }] });

        Assert.AreEqual(pending.Thumbprint, _cache.CachedInfo(order)?.Thumbprint);
        var previous = _cache.PreviousInfo(_renewal, Host);
        Assert.AreEqual(installed.Thumbprint, previous?.Thumbprint);
        Assert.IsNull(previous!.PrivateKey);
        Assert.AreEqual(string.Empty, previous.FriendlyName);
        File.Delete(previous.CacheFile.FullName);
        Assert.IsNull(_cache.PreviousInfo(_renewal, Host));
    }

    [TestMethod]
    public async Task HostSplitRoundTripsApexWildcardAndIPv6ThroughAllCacheFiles()
    {
        var split = new Plugins.OrderPlugins.Host();
        var target = new Target([new DnsIdentifier("example.test"), new DnsIdentifier("*.example.test"), new IpIdentifier("2001:db8::1")]);
        var orders = split.Split(_renewal, target);
        CollectionAssert.AreEquivalent(new[] { "example.test", "*.example.test", "2001:db8::1" }, orders.Select(o => o.CacheKeyPart).ToArray());
        var issued = new RenewResult { OrderResults = [] };
        foreach (var order in orders)
        {
            var name = order.CacheKeyPart!;
            await _cache.StoreCsr(order, name);
            File.WriteAllText(_cache.Key(order).FullName, name);
            var info = await _cache.StorePfx(order, Certificate(name, -1, 90));
            issued.OrderResults.Add(new(name) { Success = true, Thumbprint = info.Thumbprint });
        }
        _renewal.History.Add(issued);
        Assert.HasCount(9, _root.GetFiles());
        Assert.IsTrue(_root.GetFiles().All(file => file.Name.IndexOfAny(['*', ':']) == -1));
        foreach (var order in split.Split(_renewal, target))
        {
            var name = order.CacheKeyPart!;
            Assert.AreEqual(name, File.ReadAllText(CacheService.CsrPath(_settings, order)));
            Assert.AreEqual(name, File.ReadAllText(_cache.Key(order).FullName));
            var expected = issued.OrderResults.Single(r => r.Name == name).Thumbprint;
            Assert.AreEqual(expected, _cache.CachedInfo(order)?.Thumbprint);
            Assert.AreEqual(expected, _cache.PreviousInfo(_renewal, name)?.Thumbprint);
            _renewal.History.Add(new RenewResult { OrderResults = [new(name) { Missing = true }] });
            _cache.Delete(_renewal, name);
            Assert.IsNull(_cache.CachedInfo(order));
        }
        Assert.IsEmpty(_root.GetFiles());
    }

    [TestMethod]
    public async Task LegacyLiteralOrderNamesRemainReadableAndCanBeRetired()
    {
        // Spaces are valid in legacy paths on Windows as well as Unix.
        const string name = "site west";
        var order = new Order(_renewal, new Target(new DnsIdentifier(Host)), name);
        await _cache.StoreCsr(order, "request");
        File.WriteAllText(_cache.Key(order).FullName, "key");
        var original = await _cache.StorePfx(order, Certificate(Host, -1, 90));
        foreach (var file in _root.GetFiles())
        {
            var legacyName = $"web-{name}" + file.Name[file.Name.IndexOf('-', "web-".Length)..];
            Assert.AreNotEqual(legacyName, file.Name);
            file.MoveTo(FilePath(legacyName));
        }

        Assert.AreEqual("request", File.ReadAllText(CacheService.CsrPath(_settings, order)));
        Assert.AreEqual("key", File.ReadAllText(_cache.Key(order).FullName));
        Assert.AreEqual(original.Thumbprint, _cache.CachedInfo(order)?.Thumbprint);
        await _cache.StoreCsr(order, "updated");
        var updated = await _cache.StorePfx(order, Certificate(Host, -1, 90));
        Assert.AreEqual("updated", File.ReadAllText(CacheService.CsrPath(_settings, order)));
        Assert.AreEqual(updated.Thumbprint, _cache.CachedInfo(order)?.Thumbprint);
        Assert.HasCount(3, _root.GetFiles());
        _cache.Delete(_renewal, name);
        Assert.IsEmpty(_root.GetFiles());
    }

    [TestMethod]
    public async Task PreviousCertificateUsesTheEntireOrderName()
    {
        var first = await _cache.StorePfx(Order(Host), Certificate(Host, -8, 30));
        var second = await _cache.StorePfx(Order(Other), Certificate(Other, -1, 30));
        Assert.AreEqual(first.Thumbprint, _cache.PreviousInfo(_renewal, Host)?.Thumbprint);
        Assert.AreEqual(second.Thumbprint, _cache.PreviousInfo(_renewal, Other)?.Thumbprint);
        Assert.IsNull(_cache.PreviousInfo(_renewal, "foo"));
    }

    [TestMethod]
    public async Task LegacyCertificatesNeedAnUnambiguousMatchForTheOrder()
    {
        var original = (CertificateInfoCache)await _cache.StorePfx(Order(), Certificate(Host, -8, 30));
        File.Move(original.CacheFile.FullName, FilePath($"web-{Hash}-temp.pfx"));
        Assert.AreEqual(original.Thumbprint, _cache.PreviousInfo(_renewal, "main")?.Thumbprint);
        Assert.IsNull(_cache.PreviousInfo(_renewal, Other));
        _renewal.History.Add(new RenewResult { OrderResults = [new(Host) { Success = true, Thumbprint = original.Thumbprint }] });
        Assert.AreEqual(original.Thumbprint, _cache.PreviousInfo(_renewal, Host)?.Thumbprint);
        Assert.IsNull(_cache.PreviousInfo(_renewal, Other));
    }

    [TestMethod]
    public async Task SplitOrdersCompleteInParallelAndReadBackTheirOwnLeaf()
    {
        var orders = Enumerable.Range(0, 12).Select(i => Order($"host-{i}.example.test")).ToList();
        var options = orders.Select(o => Certificate(o.CacheKeyPart!, -8, 30)).ToList();
        await Task.WhenAll(orders.Select((o, index) => Task.Run(async () =>
        {
            var stored = await _cache.StorePfx(o, options[index]);
            Assert.AreEqual(options[index].WithPrivateKey.Thumbprint, stored.Thumbprint);
        })));
        foreach (var order in orders)
        {
            Assert.AreEqual(order.CacheKeyPart, _cache.CachedInfo(order)?.CommonName?.Value);
        }
    }

    [TestMethod]
    public void OffsetWindowAcrossMidnightUsesUtcForBothBounds()
    {
        var info = JsonSerializer.Deserialize<AcmeRenewalInfo>(
            """{"suggestedWindow":{"start":"2026-01-05T23:30:00-05:00","end":"2026-01-06T00:30:00-05:00"}}""");
        var start = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var runtime = new DueDateRuntimeService(_settings, _log, new Mock.Services.InputService([]));
        var range = runtime.ComputeDueDate(start, start.AddDays(90), info);
        Assert.AreEqual(DateTimeKind.Utc, range.Start.Kind);
        Assert.AreEqual(DateTimeKind.Utc, range.End.Kind);
        Assert.AreEqual(start.AddDays(5).AddHours(4.5), range.Start);
        Assert.AreEqual(range.Start.AddHours(1), range.End);
        Assert.AreEqual("ri-ri", range.Source);
    }

    [TestMethod]
    public void StaticScheduleComparesPersistedOffsetsAndUtcAsInstants()
    {
        var runtime = new DueDateRuntimeService(_settings, _log, new Mock.Services.InputService([]));
        var schedule = new DueDateStaticService(runtime, _log);
        var now = DateTime.UtcNow;
        var due = new DueDate { Start = now.AddMinutes(-10), End = now };
        var later = new DueDate { Start = now.AddMinutes(10).ToLocalTime(), End = now.AddHours(1).ToLocalTime() };
        _renewal.History.Add(new RenewResult
        {
            OrderResults = [new(Host) { Success = true, DueDate = due }, new(Other) { Success = true, DueDate = later }]
        });
        Assert.AreSame(due, schedule.DueDate(_renewal));
        Assert.IsTrue(schedule.IsDue(_renewal));
    }

    [TestMethod]
    [DataRow(-1, true, false, true)]
    [DataRow(-1, false, false, true)]
    [DataRow(3, true, false, true)]
    [DataRow(60, true, true, true)]
    [DataRow(60, false, false, false)]
    [DataRow(60, true, false, false)]
    public async Task ReplacementSkipsBothCachesButRetriesCanReuseTheLeaf(int daysLeft, bool installed, bool ari, bool replace)
    {
        using var server = new OrderHandler(AcmeClient.OrderValid);
        using var http = new HttpClient(server);
        var client = Client(http);
        var old = await CreateCachedOrder(client);
        var cached = (CertificateInfoCache)await _cache.StorePfx(old, Certificate(Host, -8, daysLeft));
        File.SetLastWriteTimeUtc(cached.CacheFile.FullName, DateTime.UtcNow.AddDays(-8));
        _renewal.History.Add(new RenewResult
        {
            OrderResults = [new("main") { Success = installed, Thumbprint = cached.Thumbprint }]
        });

        var input = new Mock.Services.InputService([]);
        var runtime = new DueDateRuntimeService(_settings, _log, input);
        using var scope = IssuerScope();
        var context = new OrderContext(scope, Order(), RunLevel.Unattended);
        var validator = new RenewalValidator(null!, _settings, _log, null!, client, null!, new(_log));
        var fresh = Certificate(Host, -1, 90).WithPrivateKey;
        var processor = new OrderProcessor(null!, _log, input, _settings, new Issuer(fresh), _cache, validator, runtime, new(_log), client);
        await processor.PrepareOrders([context], []);
        if (ari)
        {
            context.RenewalInfo = new AcmeRenewalInfo
            {
                SuggestedWindow = new() { Start = DateTime.UtcNow.AddHours(-2), End = DateTime.UtcNow.AddHours(-1) }
            };
        }
        Assert.AreEqual(replace || !installed, runtime.ShouldRun(context));
        await processor.ExecuteOrders([context], RunLevel.Unattended);

        Assert.AreEqual(replace ? fresh.Thumbprint : cached.Thumbprint, context.NewCertificate?.Thumbprint);
        CollectionAssert.AreEqual(replace ? new[] { "/new", "/new" } : ["/new"], server.Requests);
        if (replace) { Assert.AreNotEqual(old.KeyPath, context.Order.KeyPath); }
    }

    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    public async Task ValidOrderRequiresUnexpiredOrderAndCertificate(bool orderExpired, bool certificateExpired)
    {
        using var server = new OrderHandler(AcmeClient.OrderValid, orderExpired, certificateExpired);
        using var http = new HttpClient(server);
        var client = Client(http);
        await CreateCachedOrder(client);
        var manager = new OrderManager(_log, _settings, _factory);
        var result = await manager.GetOrCreate(Order(), client, null, RunLevel.Unattended);
        Assert.AreEqual(orderExpired || certificateExpired ? "/order/2" : "/order/1", result?.OrderUrl);
    }

    [TestMethod]
    [DataRow(AcmeClient.OrderReady)]
    [DataRow(AcmeClient.OrderProcessing)]
    [DataRow(AcmeClient.OrderValid)]
    public async Task OrderForSuppliedRequestIsReused(string status)
    {
        using var server = new OrderHandler(status);
        using var http = new HttpClient(server);
        var client = Client(http);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] Request() => new CertificateRequest($"CN={Host}", key, HashAlgorithmName.SHA256).CreateSigningRequest();
        var request = Request();

        async Task<string?> Place(byte[] csr)
        {
            var order = new Order(_renewal, new Target(new DnsIdentifier(Host)) { UserCsrBytes = csr });
            return (await new OrderManager(_log, _settings, _factory).GetOrCreate(order, client, null, RunLevel.Unattended))?.OrderUrl;
        }
        Assert.AreEqual("/order/1", await Place(request));
        Assert.AreEqual("/order/1", await Place(request));
        Assert.AreEqual("/order/2", await Place(Request()), "Another request needs its own order.");
    }

    [TestMethod]
    [DataRow("match", false)]
    [DataRow("missing", false)]
    [DataRow("different", false)]
    [DataRow("match", true)]
    [DataRow("different", true)]
    public async Task ProcessingOrderOnlyResumesWithTheSubmittedKey(string key, bool mlDsa)
    {
        using var server = new OrderHandler(AcmeClient.OrderProcessing);
        using var http = new HttpClient(server);
        var client = Client(http);
        ICsrPlugin Plugin() => mlDsa ? new MlDsa(_log, _settings, _factory, new()) : new Ec(_log, _settings, _factory, new());
        var initial = await CreateCachedOrder(client, Plugin());
        if (key == "missing") { File.Delete(initial.KeyPath!); }
        if (key == "different")
        {
            File.Delete(initial.KeyPath!);
            var other = Plugin();
            await other.GenerateCsr(initial.Target, initial.KeyPath);
        }

        var manager = new OrderManager(_log, _settings, _factory);
        var result = await manager.GetOrCreate(Order(), client, null, RunLevel.Unattended);
        Assert.IsNotNull(result);
        if (key == "match")
        {
            Assert.AreEqual(AcmeClient.OrderProcessing, result.Payload.Status);
            var valid = await client.SubmitCsr(result, [1, 2, 3]);
            Assert.AreEqual(AcmeClient.OrderValid, valid.Payload.Status);
            CollectionAssert.AreEqual(new[] { "/new", "/order/1", "/order/1" }, server.Requests);
        }
        else
        {
            Assert.AreEqual("/order/2", result.OrderUrl);
        }
    }

    /// <summary>
    /// An order that still needs a request can continue without a local key
    /// </summary>
    [TestMethod]
    [DataRow(AcmeClient.OrderReady, "/order/1")]
    [DataRow(AcmeClient.OrderProcessing, "/order/2")]
    [DataRow(AcmeClient.OrderValid, "/order/2")]
    public async Task ExternalKeyOnlyResumesOrdersWithoutRequest(string status, string expected)
    {
        _renewal.CsrPluginOptions = new ExternalKeyOptions();
        using var server = new OrderHandler(status);
        using var http = new HttpClient(server);
        var client = Client(http);
        var manager = new OrderManager(_log, _settings, _factory);
        Assert.AreEqual("/order/1", (await manager.GetOrCreate(Order(), client, null, RunLevel.Unattended))?.OrderUrl);
        Assert.AreEqual(expected, (await manager.GetOrCreate(Order(), client, null, RunLevel.Unattended))?.OrderUrl);
    }

    /// <summary>
    /// The store must be able to finish a certificate after an interruption
    /// </summary>
    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task CachedCertificateWithoutKeyIsOnlyUsedForExternalKeys(bool external)
    {
        _renewal.CsrPluginOptions = external ? new ExternalKeyOptions() : new EcOptions();
        var cached = await _cache.StorePfx(Order(), Certificate(Host, -1, 90, includeKey: false));
        using var server = new OrderHandler(AcmeClient.OrderValid);
        using var http = new HttpClient(server);
        var client = Client(http);
        var input = new Mock.Services.InputService([]);
        using var scope = IssuerScope();
        var context = new OrderContext(scope, Order(), RunLevel.Unattended);
        var validator = new RenewalValidator(null!, _settings, _log, null!, client, null!, new(_log));
        var fresh = Certificate(Host, -1, 90).WithPrivateKey;
        var processor = new OrderProcessor(null!, _log, input, _settings, new Issuer(fresh), _cache, validator,
            new DueDateRuntimeService(_settings, _log, input), new(_log), client);
        await processor.PrepareOrders([context], []);
        await processor.ExecuteOrders([context], RunLevel.Unattended);
        Assert.AreEqual(external ? cached.Thumbprint : fresh.Thumbprint, context.NewCertificate?.Thumbprint);
    }

    private sealed class ExternalKeyOptions : CsrPluginOptions
    {
        public override bool ExternalKey => true;
    }

    [TestMethod]
    [DataRow("order")]
    [DataRow("key")]
    [DataRow("request")]
    public async Task CachedOrderIsReplacedWhenAFileFailsTheOwnershipCheck(string kind)
    {
        using var server = new OrderHandler(AcmeClient.OrderProcessing);
        using var http = new HttpClient(server);
        var client = Client(http);
        var initial = await CreateCachedOrder(client);
        var path = kind switch
        {
            "order" => _root.GetFiles("*.order.json", SearchOption.AllDirectories).Single().FullName,
            "key" => initial.KeyPath!,
            _ => CacheService.CsrPath(_settings, initial)
        };
        RenewalPersistenceTests.AllowWriteByOthers(path);

        var result = await new OrderManager(_log, _settings, _factory).GetOrCreate(Order(), client, null, RunLevel.Unattended);
        Assert.AreEqual("/order/2", result?.OrderUrl);
        Assert.IsFalse(File.Exists(initial.KeyPath));
        Assert.Contains(message => message.StartsWith("Skipped {file}", StringComparison.Ordinal), _log.ErrorMessages);
        Assert.IsTrue(PathTrust.IsTrusted(_root.GetFiles("*.order.json", SearchOption.AllDirectories).Single()));
    }

    [TestMethod]
    public async Task ReusedKeyThatFailsTheOwnershipCheckStopsTheOrderAndIsKept()
    {
        var path = FilePath("web.keys");
        ICsrPlugin first = new Ec(_log, _settings, _factory, new());
        await first.GenerateCsr(Order().Target, path);
        var content = File.ReadAllText(path);
        RenewalPersistenceTests.AllowWriteByOthers(path);

        ICsrPlugin second = new Ec(_log, _settings, _factory, new());
        await Assert.ThrowsExactlyAsync<FileTrustException>(() => second.GenerateCsr(Order().Target, path));
        await _cache.Encrypt();
        Assert.AreEqual(content, File.ReadAllText(path));
        Assert.IsFalse(PathTrust.IsTrusted(new FileInfo(path)));
    }

    [TestMethod]
    public async Task CachedCertificateThatFailsTheOwnershipCheckIsNotUsed()
    {
        await _cache.StorePfx(Order(), Certificate(Host, -1, 90));
        Assert.IsNotNull(_cache.CachedInfo(Order()));
        RenewalPersistenceTests.AllowWriteByOthers(_root.GetFiles("*.pfx").Single().FullName);
        Assert.IsNull(_cache.CachedInfo(Order()));
        Assert.Contains(message => message.StartsWith("Skipped {file}", StringComparison.Ordinal), _log.ErrorMessages);
    }

    [TestMethod]
    public async Task CachedFileThatFailsTheOwnershipCheckIsCreatedAgain()
    {
        await _cache.StoreCsr(Order(), "request");
        await _cache.StorePfx(Order(), Certificate(Host, -1, 90));
        var files = _root.GetFiles();
        Assert.HasCount(2, files);
        foreach (var file in files) { RenewalPersistenceTests.AllowWriteByOthers(file.FullName); }

        await _cache.StoreCsr(Order(), "updated");
        var updated = await _cache.StorePfx(Order(), Certificate(Host, -1, 90));
        Assert.HasCount(2, _log.WarningMessages.Where(message => message.StartsWith("Deleted {file}", StringComparison.Ordinal)));
        CollectionAssert.AreEquivalent(files.Select(f => f.Name).ToArray(), _root.GetFiles().Select(f => f.Name).ToArray());
        foreach (var file in files) { Assert.IsTrue(FileTrust.Accept(file, _settings, _log)); }
        Assert.AreEqual("updated", File.ReadAllText(CacheService.CsrPath(_settings, Order())));
        Assert.AreEqual(updated.Thumbprint, _cache.CachedInfo(Order())?.Thumbprint);
    }

    private IContainer IssuerScope()
    {
        var builder = new ContainerBuilder();
        builder.RegisterInstance(new OrderManager(_log, _settings, _factory));
        builder.RegisterInstance(new PluginBackend<ICsrPlugin, IPluginCapability, CsrPluginOptions>(
            null!, new Ec(_log, _settings, _factory, new()), new DefaultCapability(), new EcOptions()));
        return builder.Build();
    }

    private AcmeClient Client(HttpClient http) => new(http, _log, _log, _settings,
        new ServiceDirectory { NewNonce = "/nonce", NewOrder = "/new" },
        new(new AccountDetails { Kid = "https://example.test/account/1", Payload = new() }, new AccountSigner("ES256")));

    private async Task<Order> CreateCachedOrder(AcmeClient client, ICsrPlugin? plugin = null)
    {
        var order = Order();
        var manager = new OrderManager(_log, _settings, _factory);
        var details = await manager.GetOrCreate(order, client, null, RunLevel.Unattended);
        Assert.AreEqual("/order/1", details?.OrderUrl);
        plugin ??= new Ec(_log, _settings, _factory, new());
        var csr = await plugin.GenerateCsr(order.Target, order.KeyPath);
        await _cache.StoreCsr(order, PemService.GetPem("CERTIFICATE REQUEST", csr.GetDerEncoded()));
        return order;
    }

    private sealed class Issuer(ICertificateInfo certificate) : ICertificateService
    {
        public Task<ICertificateInfo> RequestCertificate(ICsrPlugin? csrPlugin, Order order) => Task.FromResult(certificate);
    }

    private sealed class OrderHandler(string status, bool expired = false, bool certificateExpired = false) : HttpMessageHandler
    {
        private int _created;
        private int _polls;
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            var result = new HttpResponseMessage(HttpStatusCode.OK);
            result.Headers.Add("Replay-Nonce", "bm9uY2U");
            if (path == "/nonce") { result.StatusCode = HttpStatusCode.NoContent; }
            else
            {
                Requests.Add(path);
                if (path == "/new")
                {
                    result.StatusCode = HttpStatusCode.Created;
                    result.Headers.Location = new Uri($"/order/{++_created}", UriKind.Relative);
                    result.Content = new StringContent("""{"status":"ready","authorizations":["/auth"]}""");
                }
                else
                {
                    Assert.AreEqual("/order/1", path);
                    result.Content = new StringContent(JsonSerializer.Serialize(new
                    {
                        status = ++_polls == 1 ? status : "valid",
                        expires = DateTime.UtcNow.AddDays(expired ? -1 : 1),
                        notAfter = DateTime.UtcNow.AddDays(certificateExpired ? -1 : 30)
                    }));
                }
            }
            return Task.FromResult(result);
        }
    }

    private static CertificateOption Certificate(string host, int start, int end, bool includeKey = true)
    {
        using var key = ECDsa.Create();
        var ip = IPAddress.TryParse(host, out var address);
        var request = new CertificateRequest(ip ? "O=FastACME" : $"CN={host}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        if (ip) { names.AddIpAddress(address!); }
        else { names.AddDnsName(host); }
        request.CertificateExtensions.Add(names.Build());
        var now = DateTimeOffset.UtcNow;
        using var cert = request.CreateSelfSigned(now.AddDays(start), now.AddDays(end));
        var pfx = PfxService.GetPfx(PfxProtectionMode.Aes256);
        if (includeKey)
        {
            using var stream = new MemoryStream(cert.Export(X509ContentType.Pfx, "test"));
            pfx.Store.Load(stream, "test".ToCharArray());
        }
        else
        {
            pfx.Store.SetCertificateEntry(host, new(new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(cert.RawData)));
        }
        var leaf = new CertificateInfo(pfx);
        return new(leaf, leaf);
    }
}

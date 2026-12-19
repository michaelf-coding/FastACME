using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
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
        var builder = new ContainerBuilder();
        builder.RegisterInstance(new OrderManager(_log, _settings, _factory));
        builder.RegisterInstance(new PluginBackend<ICsrPlugin, IPluginCapability, CsrPluginOptions>(
            null!, new Ec(_log, _settings, _factory, new()), new DefaultCapability(), new EcOptions()));
        using var scope = builder.Build();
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
    [DataRow("match")]
    [DataRow("missing")]
    [DataRow("different")]
    public async Task ProcessingOrderOnlyResumesWithTheSubmittedKey(string key)
    {
        using var server = new OrderHandler(AcmeClient.OrderProcessing);
        using var http = new HttpClient(server);
        var client = Client(http);
        var initial = await CreateCachedOrder(client);
        if (key == "missing") { File.Delete(initial.KeyPath!); }
        if (key == "different")
        {
            File.Delete(initial.KeyPath!);
            ICsrPlugin other = new Ec(_log, _settings, _factory, new());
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

    private AcmeClient Client(HttpClient http) => new(http, _log, _log, _settings,
        new ServiceDirectory { NewNonce = "/nonce", NewOrder = "/new" },
        new(new AccountDetails { Kid = "https://example.test/account/1", Payload = new() }, new AccountSigner("ES256")));

    private async Task<Order> CreateCachedOrder(AcmeClient client)
    {
        var order = Order();
        var manager = new OrderManager(_log, _settings, _factory);
        var details = await manager.GetOrCreate(order, client, null, RunLevel.Unattended);
        Assert.AreEqual("/order/1", details?.OrderUrl);
        ICsrPlugin plugin = new Ec(_log, _settings, _factory, new());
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

    private static CertificateOption Certificate(string host, int start, int end)
    {
        using var key = ECDsa.Create();
        var request = new CertificateRequest($"CN={host}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        var now = DateTimeOffset.UtcNow;
        using var cert = request.CreateSelfSigned(now.AddDays(start), now.AddDays(end));
        using var stream = new MemoryStream(cert.Export(X509ContentType.Pfx, "test"));
        var pfx = PfxService.GetPfx(PfxProtectionMode.Aes256);
        pfx.Store.Load(stream, "test".ToCharArray());
        var leaf = new CertificateInfo(pfx);
        return new(leaf, leaf);
    }
}

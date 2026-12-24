using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Buffers.Text;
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

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

[TestClass]
public sealed class LifecycleCommandTests
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private readonly Authority _authority = new();
    private readonly Cache _cache = new();
    private ILifetimeScope _container = null!;
    private ILifetimeScope _scope = null!;
    private string _directory = null!;
    private MainArguments Args => _scope.Resolve<MainArguments>();
    private IRenewalStore Store => _scope.Resolve<IRenewalStore>();
    private int ExitCode => _scope.Resolve<ExceptionHandler>().ExitCode;
    private string Orders => Path.Combine(_directory, "Orders");

    [TestInitialize]
    public void Initialize()
    {
        _container = MockContainer.TestScope(commandLine: "--emailaddress test@example.org", settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName },
            Cache = new CacheSettings { ReuseDays = 0 },
            Security = new SecuritySettings { EncryptConfig = false }
        });
        _scope = _container.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(new Proxy(_authority)).As<IProxyService>();
            builder.RegisterType<AcmeClientManager>().SingleInstance();
            builder.RegisterType<RenewalCreator>();
            builder.RegisterType<Unattended>();
            builder.RegisterType<RenewalRevoker>().As<IRenewalRevoker>();
            builder.RegisterInstance(_cache).As<ICacheService>();
        });
        var settings = (Mock.Services.MockSettingsService)_scope.Resolve<ISettings>();
        settings.BaseUri = new Uri("https://ca.example/directory");
        _directory = Directory.CreateDirectory(settings.Client.ConfigurationPath).FullName;
    }

    [TestCleanup]
    public void Cleanup()
    {
        _scope.Dispose();
        _container.Dispose();
        _authority.Dispose();
        _root.Delete(true);
    }

    private string SeedOrder()
    {
        Directory.CreateDirectory(Orders);
        var path = Path.Combine(Orders, "unrelated.order.json");
        File.WriteAllText(path, "unchanged");
        return path;
    }

    [TestMethod]
    [DataRow(RunLevel.Interactive)]
    [DataRow(RunLevel.Unattended)]
    public void NoCacheBypassesReuseWithoutEnablingTestMode(RunLevel mode)
    {
        Args.NoCache = true;
        Assert.AreEqual(mode | RunLevel.NoCache, Host.Wacs.GetRunLevel(Args, mode));
        Args.Test = true;
        Assert.AreEqual(mode | RunLevel.NoCache | RunLevel.Test | RunLevel.ForceValidation, Host.Wacs.GetRunLevel(Args, mode));
        Args.NoCache = false;
        Assert.AreEqual(mode | RunLevel.Test, Host.Wacs.GetRunLevel(Args, mode));
        Args.Test = false;
        Args.Force = true;
        var forced = mode == RunLevel.Unattended ? mode | RunLevel.Force | RunLevel.NoCache : mode;
        Assert.AreEqual(forced, Host.Wacs.GetRunLevel(Args, mode));
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task MutationRequiresLockAndSelectsFromRefreshedStore(bool revoke)
    {
        var backend = new Snapshot();
        var recorder = new Recorder(_directory);
        using var scope = _scope.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(backend).As<IRenewalStoreBackend>();
            builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
            builder.RegisterInstance(recorder).As<IRenewalRevoker>();
            builder.RegisterType<Unattended>();
        });
        Args.FriendlyName = "updated";
        var command = scope.Resolve<Unattended>();
        Task Run(TimeSpan wait) => revoke ? command.Revoke(wait) : command.Cancel(wait);
        Assert.AreEqual("old", (await scope.Resolve<IRenewalStore>().List()).Single().LastFriendlyName);
        Task waiting;
        using (var held = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero))
        {
            Assert.IsNotNull(held);
            await Run(TimeSpan.Zero);
            Assert.IsNull(recorder.Selected);
            Assert.AreNotEqual(0, ExitCode);
            _scope.Resolve<ExceptionHandler>().ClearError();

            waiting = Run(TimeSpan.FromSeconds(10));
            Assert.IsFalse(waiting.IsCompleted);
            backend.Latest = "updated";
        }
        await waiting;
        Assert.AreEqual(0, ExitCode);
        Assert.AreEqual("updated", recorder.Selected);
        Assert.AreEqual(revoke, recorder.Revoked);
        using var free = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero);
        Assert.IsNotNull(free);
    }

    [TestMethod]
    public async Task EncryptRequiresLockAndRewritesRefreshedStore()
    {
        Directory.CreateDirectory(Path.Combine(_directory, "Certificates"));
        var backend = new Snapshot { Writable = true };
        using var scope = _scope.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(backend).As<IRenewalStoreBackend>();
            builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
            builder.RegisterType<ValidationOptionsService>().AsSelf().As<IValidationOptionsService>().SingleInstance();
            builder.RegisterType<CacheService>().As<ICacheService>().SingleInstance();
            builder.RegisterType<RenewalManager>();
            builder.RegisterType<Host.MainMenu>();
        });
        var menu = scope.Resolve<Host.MainMenu>();
        Assert.AreEqual("old", (await scope.Resolve<IRenewalStore>().List()).Single().LastFriendlyName);
        Task waiting;
        using (var held = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero))
        {
            Assert.IsNotNull(held);
            await menu.Encrypt(RunLevel.Unattended, TimeSpan.Zero);
            Assert.IsNull(backend.Written);
            Assert.AreNotEqual(0, ExitCode);
            _scope.Resolve<ExceptionHandler>().ClearError();

            waiting = menu.Encrypt(RunLevel.Unattended, TimeSpan.FromSeconds(10));
            Assert.IsFalse(waiting.IsCompleted);
            backend.Latest = "updated";
        }
        await waiting;
        Assert.AreEqual(0, ExitCode);
        Assert.AreEqual("updated", backend.Written);
        using var free = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero);
        Assert.IsNotNull(free);
    }

    private sealed class Snapshot : IRenewalStoreBackend
    {
        public bool Writable { get; set; }
        public string? Written { get; private set; }
        public string Latest { get; set; } = "old";
        private Renewal? _snapshot;
        public void InvalidateCache() => _snapshot = null;
        public Task<IEnumerable<Renewal>> Read() =>
            Task.FromResult<IEnumerable<Renewal>>([_snapshot ??= new() { Id = "1", LastFriendlyName = Latest }]);
        public Task Write(IEnumerable<Renewal> renewals)
        {
            if (!Writable) { throw new NotSupportedException(); }
            Written = renewals.Single().LastFriendlyName;
            return Task.CompletedTask;
        }
    }

    private sealed class Recorder(string directory) : IRenewalRevoker
    {
        public string? Selected { get; private set; }
        public bool Revoked { get; private set; }
        public async Task CancelRenewals(IEnumerable<Renewal> renewals)
        {
            using var other = await RenewalLock.AcquireAsync(directory, TimeSpan.Zero);
            Assert.IsNull(other, "Mutation ran without the lock.");
            Selected = renewals.Single().LastFriendlyName;
        }
        public Task RevokeCertificates(IEnumerable<Renewal> renewals)
        {
            Revoked = true;
            return CancelRenewals(renewals);
        }
    }

    [TestMethod]
    [DataRow("cancel", null)]
    [DataRow("revoke", null)]
    [DataRow("cancel", "unknown")]
    [DataRow("revoke", "unknown")]
    [DataRow("renew", "unknown")]
    public async Task MissingSelectionFailsWithoutSideEffects(string command, string? id)
    {
        var path = SeedOrder();
        Args.Id = id;
        var unattended = _scope.Resolve<Unattended>();
        await (command switch
        {
            "cancel" => unattended.Cancel(),
            "revoke" => unattended.Revoke(),
            _ => _scope.Resolve<RenewalManager>().CheckRenewals(RunLevel.Unattended)
        });
        Assert.AreNotEqual(0, ExitCode);
        Assert.AreEqual("unchanged", File.ReadAllText(path));
        Assert.AreEqual("1", (await Store.List()).Single().Id);
        Assert.AreEqual(0, _authority.Requests);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task OnlyExistingRenewalIsCleanedUpAfterCancellation(bool exists)
    {
        var renewal = exists
            ? (await Store.List()).Single()
            : new Renewal { Id = "gone", LastFriendlyName = "gone" };
        await _scope.Resolve<IRenewalRevoker>().CancelRenewals([renewal]);
        CollectionAssert.AreEqual(exists ? new[] { renewal.Id } : [], _cache.Deleted);
        Assert.AreEqual(0, ExitCode);
        Assert.HasCount(exists ? 0 : 1, await Store.List());
    }

    [TestMethod]
    public async Task EmptyRevocationLeavesOrderCacheIntact()
    {
        var path = SeedOrder();
        await _scope.Resolve<IRenewalRevoker>().RevokeCertificates([]);
        Assert.AreEqual("unchanged", File.ReadAllText(path));
    }

    [TestMethod]
    public async Task DisabledOrderCacheNeedsNoDirectory()
    {
        var manager = _scope.Resolve<OrderManager>();
        manager.ClearCache();
        await manager.Encrypt();
        Assert.IsFalse(Directory.Exists(Orders));
    }

    private CertificateInfoCache Certificate(string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName($"{name}.example");
        request.CertificateExtensions.Add(san.Build());
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
        var path = Path.Combine(_directory, name + ".pfx");
        File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx, "test"));
        return new CertificateInfoCache(new FileInfo(path), "test");
    }

    [TestMethod]
    [DataRow("missing")]
    [DataRow("unidentified")]
    [DataRow("rejected")]
    [DataRow("revoked")]
    public async Task OnlyConfirmedRevocationChangesTheDueDate(string outcome)
    {
        _authority.Accept = outcome == "revoked";
        var record = (await Store.List()).Single();
        if (outcome != "missing")
        {
            _cache.ById[record.Id] = Certificate("site");
        }
        var due = new DueDate { Start = DateTime.UtcNow.AddDays(2), End = DateTime.UtcNow.AddDays(10) };
        var thumbprint = outcome == "unidentified" ? null : _cache.ById.GetValueOrDefault(record.Id)?.Thumbprint ?? "missing";
        record.History.Add(new RenewResult
        {
            Success = true,
            OrderResults = [new("site") { Success = true, DueDate = due, Thumbprint = thumbprint }]
        });
        var orderFile = SeedOrder();
        var unrelated = Path.Combine(Orders, "keep.txt");
        File.WriteAllText(unrelated, "unchanged");
        Args.Id = record.Id;
        await _scope.Resolve<Unattended>().Revoke();
        var submitted = outcome is "rejected" or "revoked";
        Assert.AreEqual(submitted ? 1 : 0, _authority.Revocations);
        Assert.AreEqual(!submitted, File.Exists(orderFile));
        Assert.IsTrue(File.Exists(unrelated));
        Assert.HasCount(2, record.History);
        var result = record.History.Last();
        var order = result.OrderResults.Single();
        var current = _scope.Resolve<DueDateStaticService>().DueDate(record);
        if (_authority.Accept)
        {
            Assert.IsTrue(order.Revoked);
            Assert.IsNull(current);
            Assert.AreEqual(0, ExitCode);
            return;
        }
        Assert.IsFalse(order.Success);
        Assert.IsFalse(result.Success);
        Assert.AreNotEqual(0, ExitCode);
        Assert.AreEqual(due.Start, current?.Start);
    }

    private ILifetimeScope DiskScope(bool realCache = false) => _scope.BeginLifetimeScope(builder =>
    {
        builder.RegisterType<RenewalStoreDisk>().As<IRenewalStoreBackend>().SingleInstance();
        builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
        builder.RegisterType<RenewalRevoker>().As<IRenewalRevoker>();
        if (realCache) { builder.RegisterType<CacheService>().As<ICacheService>().SingleInstance(); }
    });

    private async Task<Renewal> Deploy(IRenewalStore store, string id)
    {
        var certificate = _cache.ById[id] = Certificate(id);
        var cache = Directory.CreateDirectory(Path.Combine(_directory, "Certificates"));
        File.WriteAllBytes(Path.Combine(cache.FullName, id + "-deployed" + CertificateSnapshot.PublicLeafSuffix), certificate.Leaf.GetEncoded());
        var renewal = new Renewal
        {
            Id = id,
            LastFriendlyName = id,
            TargetPluginOptions = new ManualOptions { AlternativeNames = [id + ".example"] },
            ValidationPluginOptions = new SelfHostingOptions(),
            CsrPluginOptions = new RsaOptions(),
            History = [new RenewResult
            {
                Date = DateTime.UtcNow.AddDays(-2),
                Success = true,
                OrderResults = [new("site") { Success = true, Thumbprint = certificate.Thumbprint }]
            }]
        };
        await store.Import(renewal);
        return renewal;
    }

    [TestMethod]
    [DataRow("none", 2)]
    [DataRow("before", 0)]
    [DataRow("during", 1)]
    public async Task BatchRevocationStopsWhenFirstResultCannotBeSaved(string interrupt, int expectedRequests)
    {
        using var scope = DiskScope();
        var store = scope.Resolve<IRenewalStore>();
        var first = await Deploy(store, "first");
        var second = await Deploy(store, "second");
        var orders = SeedOrder();
        var pending = Path.Combine(_directory, "first.renewal.json.previous");
        _authority.Accept = true;
        if (interrupt == "before") { File.WriteAllText(pending, "pending"); }
        if (interrupt == "during") { _authority.OnRevoke = () => File.WriteAllText(pending, "pending"); }

        await scope.Resolve<IRenewalRevoker>().RevokeCertificates([first, second]);

        Assert.AreEqual(expectedRequests, _authority.Revocations);
        Assert.AreEqual(expectedRequests == 0, File.Exists(orders));
        store.InvalidateCache();
        var reloaded = await store.List();
        Assert.HasCount(2, reloaded);
        if (interrupt == "none")
        {
            Assert.AreEqual(0, ExitCode);
            foreach (var renewal in reloaded)
            {
                var result = renewal.History.Last().OrderResults.Single();
                Assert.IsTrue(result.Revoked);
                Assert.AreEqual(_cache.ById[renewal.Id].Thumbprint, result.Thumbprint);
            }
            return;
        }
        Assert.AreNotEqual(0, ExitCode);
        Assert.AreEqual("pending", File.ReadAllText(pending));
        Assert.IsTrue(reloaded.All(r => r.History.Count == 1));
        if (interrupt == "during")
        {
            Assert.AreEqual(Base64Url.EncodeToString(_cache.ById["first"].Leaf.GetEncoded()), _authority.Certificates.Single());
            var log = (Mock.Services.LogService)scope.Resolve<ILogService>();
            Assert.IsTrue(log.ErrorMessages.Any(message => message.Contains("confirmed revocation", StringComparison.OrdinalIgnoreCase)));
        }
    }

    [TestMethod]
    public async Task FailedKeyCleanupPreservesTheConfirmedRevocation()
    {
        using var scope = DiskScope();
        var store = scope.Resolve<IRenewalStore>();
        var renewal = await Deploy(store, "first");
        _authority.Accept = true;
        _cache.FailKeyCleanup = true;

        await scope.Resolve<IRenewalRevoker>().RevokeCertificates([renewal]);

        Assert.AreEqual(1, _authority.Revocations);
        Assert.AreNotEqual(0, ExitCode);
        store.InvalidateCache();
        var confirmation = (await store.List()).Single().History.Last().OrderResults.Single();
        Assert.IsTrue(confirmation.Revoked);
        Assert.AreEqual(_cache.ById[renewal.Id].Thumbprint, confirmation.Thumbprint);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task RevocationOnlySubmitsTheLastSuccessfulLeaf(bool matching)
    {
        using var scope = DiskScope();
        var store = scope.Resolve<IRenewalStore>();
        var renewal = await Deploy(store, "installed");
        var installed = _cache.ById[renewal.Id];
        var replacement = Certificate("replacement");
        await store.Save(renewal, new RenewResult
        {
            Date = DateTime.UtcNow.AddDays(-1),
            Success = false,
            OrderResults = [new("site") { Success = false, Thumbprint = replacement.Thumbprint }]
        });
        if (!matching) { _cache.ById[renewal.Id] = replacement; }
        _authority.Accept = true;

        await scope.Resolve<IRenewalRevoker>().RevokeCertificates([renewal]);

        store.InvalidateCache();
        var history = (await store.List()).Single().History;
        var result = history.Last().OrderResults.Single();
        if (matching)
        {
            Assert.AreEqual(Base64Url.EncodeToString(installed.Leaf.GetEncoded()), _authority.Certificates.Single());
            Assert.IsTrue(result.Revoked);
            Assert.AreEqual(installed.Thumbprint, result.Thumbprint);
            Assert.IsEmpty(CertificateSnapshot.Read(_directory));
            return;
        }
        Assert.AreEqual(0, _authority.Requests);
        Assert.AreNotEqual(0, ExitCode);
        Assert.IsFalse(result.Success);
        var error = result.ErrorMessages!.Single();
        Assert.Contains(installed.Thumbprint, error);
        Assert.Contains(replacement.Thumbprint, error);
        Assert.AreEqual("installed.example", CertificateSnapshot.Read(_directory).Single().Website);
    }

    [TestMethod]
    public async Task RevocationUsesPreservedPublicLeafAfterInterruptedInstallation()
    {
        Directory.CreateDirectory(Path.Combine(_directory, "Certificates"));
        using var scope = DiskScope(realCache: true);
        var store = scope.Resolve<IRenewalStore>();
        var cache = scope.Resolve<ICacheService>();
        var renewal = new Renewal
        {
            Id = "site",
            PfxPassword = scope.Resolve<ProtectedStringFactory>().Create("fixture"),
            TargetPluginOptions = new ManualOptions { AlternativeNames = ["site.example"] },
            ValidationPluginOptions = new SelfHostingOptions(),
            CsrPluginOptions = new RsaOptions()
        };
        await store.Import(renewal);
        var order = new Order(renewal, new Target(new DnsIdentifier("site.example")), "site");
        var installed = Certificate("installed");
        var pending = Certificate("pending");
        foreach (var leaf in new[] { installed, pending })
        {
            await cache.StorePfx(order, new CertificateOption(leaf, leaf));
            var success = leaf == installed;
            await store.Save(renewal, new RenewResult
            {
                Success = success,
                OrderResults = [new("site") { Success = success, Thumbprint = leaf.Thumbprint }]
            });
        }
        Assert.AreEqual(pending.Thumbprint, cache.CachedInfo(order)?.Thumbprint);
        Assert.AreEqual("installed.example", CertificateSnapshot.Read(_directory).Single().Website);

        _authority.Accept = true;
        await scope.Resolve<IRenewalRevoker>().RevokeCertificates([renewal]);
        Assert.AreEqual(Base64Url.EncodeToString(installed.Leaf.GetEncoded()), _authority.Certificates.Single());
        Assert.IsEmpty(CertificateSnapshot.Read(_directory));
        Assert.AreEqual(pending.Thumbprint, cache.CachedInfo(order)?.Thumbprint);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task RefusedRevocationPreservesRenewalStatistics(bool previousFailure)
    {
        using var scope = DiskScope();
        var store = scope.Resolve<IRenewalStore>();
        var renewal = await Deploy(store, "site");
        if (previousFailure)
        {
            await store.Save(renewal, new RenewResult("Failed renewal") { Date = DateTime.UtcNow.AddDays(-1) });
        }
        var before = CertificateSnapshot.Read(_directory).Single().LastRenewal;
        Assert.AreEqual(previousFailure ? 1 : 0, before!.Failures);
        var summary = renewal.ToString();
        _authority.Accept = false;

        await scope.Resolve<IRenewalRevoker>().RevokeCertificates([renewal]);

        Assert.AreEqual(1, _authority.Revocations);
        Assert.AreNotEqual(0, ExitCode);
        Assert.AreEqual(before, CertificateSnapshot.Read(_directory).Single().LastRenewal);
        store.InvalidateCache();
        var reloaded = (await store.List()).Single();
        Assert.AreEqual(summary, reloaded.ToString());
        var result = reloaded.History.Last();
        Assert.IsFalse(result.Success);
        Assert.Contains("revoking", result.OrderResults.Single().ErrorMessages!.Single());
        using var document = JsonDocument.Parse(File.ReadAllText(Path.Combine(_directory, "site.renewal.json")));
        var history = document.RootElement.GetProperty("History").EnumerateArray().ToArray();
        Assert.IsFalse(history[0].TryGetProperty("Operation", out _), "Leave imported entries unmarked.");
        if (previousFailure) { Assert.AreEqual("Renewal", history[1].GetProperty("Operation").GetString()); }
        Assert.AreEqual("Revocation", history[^1].GetProperty("Operation").GetString());
    }

    [TestMethod]
    public void LegacyRevocationEntriesPreserveGenuineMixedRenewalFailures()
    {
        const string json = """
            {"History":[
              {"Date":"2026-01-01T00:00:00Z","Success":true,"Thumbprints":["first"]},
              {"Date":"2026-01-02T00:00:00Z","Success":false,"OrderResults":[
                {"Name":"a","Revoked":true},{"Name":"b","Success":false,"ErrorMessages":["Store failed"]}]},
              {"Date":"2026-01-03T00:00:00Z","OrderResults":[{"Name":"b","Revoked":true}]}
            ]}
            """;
        var history = JsonSerializer.Deserialize(json, SnapshotJson.Default.SnapshotRenewal)!.History!;
        var renewal = new Renewal { LastFriendlyName = "site", History = history };
        Assert.AreEqual("site - 1 renewal, 1 error", renewal.ToString());
        var expected = new LastRenewal(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero), LastRenewal.Failed, 1);
        Assert.AreEqual(expected, CertificateSnapshot.LatestResult(history));
    }

    [TestMethod]
    public async Task UnknownProfileFailsBeforeIssuance()
    {
        Args.Profile = "missing";
        var renewal = new Renewal
        {
            New = true,
            Id = "site",
            TargetPluginOptions = new ManualOptions { AlternativeNames = ["site.example"] }
        };
        await _scope.Resolve<RenewalCreator>().SetupRenewal(RunLevel.Unattended, Steps.Profile, renewal);
        Assert.AreEqual(1, _authority.Requests);
        Assert.AreNotEqual(0, ExitCode);
        Assert.IsEmpty(renewal.History);
    }

    private sealed class Cache : Mock.Services.CacheService, ICacheService
    {
        public Dictionary<string, CertificateInfoCache> ById { get; } = [];
        public new CertificateInfoCache? PreviousInfo(Renewal renewal, string order) => ById.GetValueOrDefault(renewal.Id);
        public List<string> Deleted { get; } = [];
        public new void Delete(Renewal renewal) => Deleted.Add(renewal.Id);
        public bool FailKeyCleanup { get; set; }
        public new void Revoke(Renewal renewal)
        {
            if (FailKeyCleanup) { throw new IOException("Simulated key cleanup failure."); }
        }
    }

    internal sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
    }

    internal sealed class Authority : HttpMessageHandler
    {
        public bool Accept { get; set; }
        public int Requests { get; private set; }
        public int Revocations => Certificates.Count;
        public List<string> Certificates { get; } = [];
        public List<string?> OrderProfiles { get; } = [];
        public Action? OnRevoke { get; set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            if (request.RequestUri!.AbsolutePath is "/new" or "/revoke")
            {
                using var body = JsonDocument.Parse(await request.Content!.ReadAsByteArrayAsync(cancellationToken));
                using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(body.RootElement.GetProperty("payload").GetString()!));
                if (request.RequestUri.AbsolutePath == "/new")
                {
                    OrderProfiles.Add(payload.RootElement.TryGetProperty("profile", out var profile) ? profile.GetString() : null);
                    // Stop before validation. The test only needs to observe the requested profile.
                    return new(HttpStatusCode.Created)
                    {
                        Headers = { { "Location", "https://ca.example/order/1" }, { "Replay-Nonce", "after-order" } },
                        Content = new StringContent("""{"status":"invalid"}""")
                    };
                }
                Certificates.Add(payload.RootElement.GetProperty("certificate").GetString()!);
                OnRevoke?.Invoke();
                var response = new HttpResponseMessage(Accept ? HttpStatusCode.OK : HttpStatusCode.BadRequest);
                response.Headers.Add("Replay-Nonce", "after-revoke");
                if (!Accept)
                {
                    response.Content = new StringContent(
                        """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"Revocation rejected"}""",
                        System.Text.Encoding.UTF8, "application/problem+json");
                }
                return response;
            }
            return request.RequestUri!.AbsolutePath switch
            {
                "/directory" => new HttpResponseMessage
                {
                    Content = new StringContent("""{"newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account","newOrder":"https://ca.example/new","revokeCert":"https://ca.example/revoke","meta":{"profiles":{"default":"Default","short":"Short"}}}""")
                },
                "/nonce" => new() { Headers = { { "Replay-Nonce", "nonce" } } },
                "/account" => new(HttpStatusCode.Created)
                {
                    Headers = { { "Location", "https://ca.example/account/1" }, { "Replay-Nonce", "next" } },
                    Content = new StringContent("""{"status":"valid"}""")
                },
                _ => throw new InvalidOperationException("Unexpected request")
            };
        }
    }
}

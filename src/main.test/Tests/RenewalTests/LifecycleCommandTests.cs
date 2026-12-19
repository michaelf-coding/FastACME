using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
            Cache = new CacheSettings { ReuseDays = 0 }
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

    private sealed class Snapshot : IRenewalStoreBackend
    {
        public string Latest { get; set; } = "old";
        private Renewal? _snapshot;
        public void InvalidateCache() => _snapshot = null;
        public Task<IEnumerable<Renewal>> Read() =>
            Task.FromResult<IEnumerable<Renewal>>([_snapshot ??= new() { Id = "1", LastFriendlyName = Latest }]);
        public Task Write(IEnumerable<Renewal> renewals) => throw new NotSupportedException();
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

    [TestMethod]
    [DataRow("missing")]
    [DataRow("rejected")]
    [DataRow("revoked")]
    public async Task OnlyConfirmedRevocationChangesTheDueDate(string outcome)
    {
        _authority.Accept = outcome == "revoked";
        if (outcome != "missing")
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=site.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName("site.example");
            request.CertificateExtensions.Add(san.Build());
            using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
            var path = Path.Combine(_directory, "site.pfx");
            File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx, "test"));
            _cache.Certificate = new CertificateInfoCache(new FileInfo(path), "test");
        }
        var record = (await Store.List()).Single();
        var due = new DueDate { Start = DateTime.UtcNow.AddDays(2), End = DateTime.UtcNow.AddDays(10) };
        record.History.Add(new RenewResult
        {
            Success = true,
            OrderResults = [new("site") { Success = true, DueDate = due }]
        });
        var orderFile = SeedOrder();
        var unrelated = Path.Combine(Orders, "keep.txt");
        File.WriteAllText(unrelated, "unchanged");
        Args.Id = record.Id;
        await _scope.Resolve<Unattended>().Revoke();
        Assert.AreEqual(outcome == "missing" ? 0 : 1, _authority.Revocations);
        Assert.AreEqual(outcome == "missing", File.Exists(orderFile));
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
        public CertificateInfoCache? Certificate { get; set; }
        public new CertificateInfoCache? PreviousInfo(Renewal renewal, string order) => Certificate;
        public new void Revoke(Renewal renewal) { }
    }

    private sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
    }

    private sealed class Authority : HttpMessageHandler
    {
        public bool Accept { get; set; }
        public int Requests { get; private set; }
        public int Revocations { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            if (request.RequestUri!.AbsolutePath == "/revoke")
            {
                Revocations++;
                var response = new HttpResponseMessage(Accept ? HttpStatusCode.OK : HttpStatusCode.BadRequest);
                response.Headers.Add("Replay-Nonce", "after-revoke");
                if (!Accept)
                {
                    response.Content = new StringContent(
                        """{"type":"urn:ietf:params:acme:error:unauthorized","detail":"Revocation rejected"}""",
                        System.Text.Encoding.UTF8, "application/problem+json");
                }
                return Task.FromResult(response);
            }
            return Task.FromResult(request.RequestUri!.AbsolutePath switch
            {
                "/directory" => new HttpResponseMessage
                {
                    Content = new StringContent("""{"newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account","revokeCert":"https://ca.example/revoke","meta":{"profiles":{"default":"Default"}}}""")
                },
                "/nonce" => new() { Headers = { { "Replay-Nonce", "nonce" } } },
                "/account" => new(HttpStatusCode.Created)
                {
                    Headers = { { "Location", "https://ca.example/account/1" }, { "Replay-Nonce", "next" } },
                    Content = new StringContent("""{"status":"valid"}""")
                },
                _ => throw new InvalidOperationException("Unexpected request")
            });
        }
    }
}

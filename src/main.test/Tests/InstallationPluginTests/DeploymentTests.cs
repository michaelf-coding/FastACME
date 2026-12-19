using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.InstallationPlugins;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.InstallationPluginTests;

[TestClass]
public sealed class DeploymentTests
{
    private const string Host = "example.test";
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-deployment-");
    private readonly Mock.Services.LogService _log = new();
    private readonly MockSettingsService _settings = new();

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    private CertificateInfoCache Certificate(string fileName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={Host}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(Host);
        names.AddDnsName("second.example.test");
        request.CertificateExtensions.Add(names.Build());
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(90));
        var path = Path.Combine(_root.FullName, fileName);
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, "test"));
        return new CertificateInfoCache(new FileInfo(path), "test");
    }

    [TestMethod]
    [DataRow(false, true, false)]
    [DataRow(true, false, false)]
    [DataRow(true, true, false)]
    [DataRow(true, true, true)]
    public async Task OnlyCompleteInstallationAllowsCleanup(bool first, bool second, bool keepExisting)
    {
        var steps = new Steps(first, second);
        var context = await Deploy(steps, keepExisting);

        Assert.AreEqual(2, steps.Installations);
        Assert.AreEqual(first && second, context.OrderResult.Success);
        if (!first || !second)
        {
            StringAssert.Contains(context.OrderResult.ErrorMessages![0], "Installation plugin");
        }
        Assert.AreSame(first && second && !keepExisting ? context.PreviousCertificate : null, steps.Deleted);
    }

    [TestMethod]
    public async Task FailedSecondStoreSkipsInstallationAndCleanup()
    {
        _root.CreateSubdirectory($"{Host}.p7b");
        var steps = new Steps(true, true);
        var context = await Deploy(steps, keepExisting: false, secondStore: true);

        Assert.IsFalse(context.OrderResult.Success);
        StringAssert.Contains(context.OrderResult.ErrorMessages![0], "Store failed");
        Assert.AreEqual(0, steps.Installations);
        Assert.IsNull(steps.Deleted);
    }

    private async Task<OrderContext> Deploy(Steps steps, bool keepExisting, bool secondStore = false)
    {
        using var scope = MockContainer.TestScope();
        var plugins = scope.Resolve<IPluginService>();
        plugins.GetPlugin(new PfxFileOptions()).Backend = typeof(RecordingPlugin);
        plugins.GetPlugin(new ScriptOptions()).Backend = typeof(RecordingPlugin);
        var renewal = new Renewal
        {
            StorePluginOptions = [new PfxFileOptions { KeepExisting = keepExisting }],
            InstallationPluginOptions = [new ScriptOptions(), new ScriptOptions()]
        };
        if (secondStore)
        {
            renewal.StorePluginOptions.Add(new P7bFileOptions { Path = _root.FullName });
        }

        using var http = new HttpClient(new RejectRequests());
        var account = new Clients.Acme.Account(new AccountDetails { Kid = "https://ca.example.test/account/1", Payload = new() },
            new AccountSigner("ES256"));
        var acme = new AcmeClient(http, _log, _log, _settings, new ServiceDirectory(), account);
        using var execution = scope.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(steps);
            builder.RegisterInstance(acme);
            builder.RegisterType<RenewalValidator>();
            builder.RegisterType<OrderProcessor>();
        });
        var order = new Order(renewal, new Target(new DnsIdentifier(Host)));
        var context = new OrderContext(execution, order, RunLevel.Unattended)
        {
            PreviousCertificate = Certificate("previous.pfx"),
            NewCertificate = Certificate("replacement.pfx")
        };
        Assert.AreNotEqual(context.PreviousCertificate.Thumbprint, context.NewCertificate.Thumbprint);
        var result = new RenewResult { OrderResults = [context.OrderResult] };
        await execution.Resolve<OrderProcessor>().ProcessOrders([context], result);
        Assert.IsFalse(result.Abort);
        return context;
    }

    private sealed class Steps(params bool[] outcomes)
    {
        public int Installations { get; private set; }
        public ICertificateInfo? Deleted { get; set; }
        public bool Install() => outcomes[Installations++];
    }

    private sealed class RecordingPlugin(Steps steps) : IStorePlugin, IInstallationPlugin
    {
        // Third-party stores can succeed without providing installation metadata.
        public Task<StoreInfo?> Save(ICertificateInfo certificate, IFriendlyNameInfo name) =>
            Task.FromResult<StoreInfo?>(null);

        public Task Delete(ICertificateInfo certificate, IFriendlyNameInfo name)
        {
            steps.Deleted = certificate;
            return Task.CompletedTask;
        }

        public Task<bool> Install(Dictionary<Type, StoreInfo> stores, ICertificateInfo current, ICertificateInfo? previous) =>
            Task.FromResult(steps.Install());
    }

    [TestMethod]
    [DataRow(PfxFile.Trigger, ".pfx")]
    [DataRow(P7bFile.Trigger, ".p7b")]
    [DataRow(PemFiles.Trigger, "-key.pem")]
    [DataRow(CentralSsl.Trigger, ".pfx")]
    public async Task FileStoreReportsWriteFailureAndSuccessfulRetry(string name, string suffix)
    {
        using var scope = MockContainer.TestScope();
        var secrets = scope.Resolve<SecretServiceManager>();
        var path = _root.FullName;
        IStorePlugin store = name switch
        {
            PfxFile.Trigger => new PfxFile(_log, _settings, new() { Path = path }, secrets),
            P7bFile.Trigger => new P7bFile(_log, _settings, new() { Path = path }),
            PemFiles.Trigger => new PemFiles(_log, _settings, new() { Path = path }, secrets),
            CentralSsl.Trigger => new CentralSsl(_log, _settings, new() { Path = path }, secrets),
            _ => throw new ArgumentException(name)
        };
        var certificate = Certificate("source.pfx");
        var order = new Order(new Renewal(), new Target(new DnsIdentifier(Host)));
        var blocked = _root.CreateSubdirectory(Host + suffix);

        var error = await Assert.ThrowsAsync<Exception>(() => store.Save(certificate, order));
        if (name == CentralSsl.Trigger)
        {
            Assert.IsInstanceOfType<AggregateException>(error);
            error = error.InnerException!;
            Assert.IsTrue(File.Exists(Path.Combine(path, "second.example.test.pfx")));
        }
        Assert.IsTrue(error is IOException or UnauthorizedAccessException, error.Message);

        blocked.Delete();
        var info = await store.Save(certificate, order);
        Assert.IsNotNull(info);
        Assert.AreEqual(name, info.Name);
        Assert.AreEqual(path, info.Path);
        Assert.IsGreaterThan(0L, new FileInfo(blocked.FullName).Length);
    }

    [TestMethod]
    public async Task KeyVaultPropagatesRejectedImport()
    {
        using var scope = MockContainer.TestScope();
        using var http = new HttpClient(new RejectRequests());
        var options = new KeyVaultOptions { UseMsi = true, VaultName = "vault", CertificateName = "certificate" };
        var store = new KeyVault(options, scope.Resolve<SecretServiceManager>(), new StubProxy(http), _log);
        var order = new Order(new Renewal(), new Target(new DnsIdentifier(Host)));

        var error = await Assert.ThrowsAsync<Azure.RequestFailedException>(() => store.Save(Certificate("source.pfx"), order));
        Assert.AreEqual(400, error.Status);
    }

    private sealed class StubProxy(HttpClient client) : Mock.Services.ProxyService, IProxyService
    {
        Task<HttpClient> IProxyService.GetSensitiveHttpClient() => Task.FromResult(client);
    }

    private sealed class RejectRequests : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest) { RequestMessage = request, Content = new StringContent("{}") });
    }
}

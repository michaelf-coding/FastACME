using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Csr;
using PKISharp.WACS.Configuration.Settings.Types.Store;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.CsrPluginTests;

[TestClass]
public sealed class MlDsaTests
{
    private const string Host = "mtc.example.test";
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-mldsa-");
    private readonly Mock.Services.LogService _log = new();

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    private MockSettingsService Settings(string? parameterSet = null, string? keyFormat = null) => new(new Settings
    {
        Cache = new CacheSettings { Path = _root.FullName },
        Csr = new CsrSettings { MlDsa = new MlDsaSettings { ParameterSet = parameterSet } },
        Store = new StoreSettings { PemFiles = new PemFilesSettings { KeyFormat = keyFormat } }
    });

    private MlDsa Plugin(string? parameterSet = null) =>
        new(_log, Settings(parameterSet), new ProtectedStringFactory(new MockProtector(), _log), new());

    private static Target Target() => new(new DnsIdentifier(Host));

    /// <summary>
    /// Private key that belongs to merkle-tree.pem
    /// </summary>
    private static MLDsaPrivateKeyParameters FixtureKey() => MLDsaPrivateKeyParameters.FromSeed(
        MLDsaParameters.ml_dsa_44, [.. Enumerable.Range(0, 32).Select(x => (byte)x)],
        MLDsaPrivateKeyParameters.Format.SeedOnly);

    /// <summary>
    /// Standalone certificate with a certificate property list, created by the
    /// generator in the repository of draft-ietf-plants-merkle-tree-certs
    /// </summary>
    private static string FixtureCertificate()
    {
        using var stream = typeof(MlDsaTests).Assembly.GetManifestResourceStream("merkle-tree.pem")!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    [TestMethod]
    [DataRow(null, "2.16.840.1.101.3.4.3.17")]
    [DataRow("ML-DSA-44", "2.16.840.1.101.3.4.3.17")]
    [DataRow("ml-dsa-65", "2.16.840.1.101.3.4.3.18")]
    [DataRow("ML-DSA-87", "2.16.840.1.101.3.4.3.19")]
    public async Task CreatesSignedRequest(string? parameterSet, string oid)
    {
        ICsrPlugin plugin = Plugin(parameterSet);

        var request = await plugin.GenerateCsr(Target(), null);

        Assert.IsTrue(request.Verify());
        Assert.AreEqual(oid, request.GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm.Algorithm.Id);
        Assert.AreEqual(oid, request.SignatureAlgorithm.Algorithm.Id);
    }

    [TestMethod]
    public async Task RejectsUnknownParameterSet()
    {
        ICsrPlugin plugin = Plugin("ML-DSA-45");
        var error = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.GenerateCsr(Target(), null));
        StringAssert.Contains(error.Message, "Csr.MlDsa.ParameterSet");
    }

    [TestMethod]
    public async Task ReusesStoredKeyAfterParameterSetChange()
    {
        var path = Path.Combine(_root.FullName, "web.keys");
        ICsrPlugin first = Plugin();
        var original = await first.GenerateCsr(Target(), path);

        ICsrPlugin second = Plugin("ML-DSA-65");
        var renewed = await second.GenerateCsr(Target(), path);

        Assert.IsTrue(renewed.Verify());
        Assert.IsTrue(PemService.PublicKeyEquals(original.GetPublicKey(), renewed.GetPublicKey()));
    }

    [TestMethod]
    [DataRow(null, null)]
    [DataRow("PKCS#1", null)]
    [DataRow("PKCS#8", null)]
    [DataRow(null, "secret")]
    [DataRow("PKCS#1", "secret")]
    [DataRow("PKCS#8", "secret")]
    public async Task PemFilesContainReadableKey(string? format, string? password)
    {
        var key = FixtureKey();
        await SavePem(Certificate(key), format, password);

        var pem = File.ReadAllText(Path.Combine(_root.FullName, $"{Host}-key.pem"));
        StringAssert.StartsWith(pem, password == null ? "-----BEGIN PRIVATE KEY-----" : "-----BEGIN ENCRYPTED PRIVATE KEY-----");
        using var reader = new PemReader(new StringReader(pem), new Password(password ?? ""));
        var parsed = (MLDsaPrivateKeyParameters)reader.ReadObject();
        Assert.IsTrue(PemService.PublicKeyEquals(key.GetPublicKey(), parsed.GetPublicKey()));
        Assert.AreEqual(MLDsaPrivateKeyParameters.Format.SeedOnly, parsed.PreferredFormat);
    }

    [TestMethod]
    [DataRow(PfxProtectionMode.Legacy)]
    [DataRow(PfxProtectionMode.Aes256)]
    public void PfxRoundTripKeepsSeed(PfxProtectionMode mode)
    {
        var key = FixtureKey();
        var path = Path.Combine(_root.FullName, "cache.pfx");
        File.WriteAllBytes(path, Certificate(key, mode).PfxBytes("test"));

        var cached = new CertificateInfoCache(new FileInfo(path), "test");

        Assert.AreEqual(MLDsaPrivateKeyParameters.Format.SeedOnly, ((MLDsaPrivateKeyParameters)cached.PrivateKey!).PreferredFormat);
        CollectionAssert.AreEqual(key.GetSeed(), ((MLDsaPrivateKeyParameters)cached.PrivateKey).GetSeed());
    }

    [TestMethod]
    public async Task IssuesMerkleTreeCertificate()
    {
        var settings = Settings();
        using var handler = new Authority(FixtureCertificate());
        using var http = new HttpClient(handler);
        var client = Client(http, settings);
        var key = FixtureKey();
        var renewal = new Renewal { PfxPassword = new ProtectedStringFactory(new MockProtector(), _log).Create("test") };
        var order = new Order(renewal, new Target(new DnsIdentifier(Host)) { UserCsrBytes = [1, 2, 3], PrivateKey = key })
        {
            Details = new(new() { Status = AcmeClient.OrderReady, Finalize = "/finalize" }) { OrderUrl = "/order/1" }
        };
        var service = new Services.CertificateService(_log, settings, client, new Mock.Services.InputService([]),
            new Services.CacheService(_log, settings, new ProtectedStringFactory(new MockProtector(), _log)), new CertificatePicker(_log, settings));

        var certificate = await service.RequestCertificate(null, order);

        Assert.AreEqual("1.3.6.1.5.5.7.6.67", certificate.Leaf.CertificateStructure.SignatureAlgorithm.Algorithm.Id);
        Assert.AreEqual(Host, certificate.SanNames.Single().Value);
        Assert.IsFalse(certificate.Intermediates.Any());
        Assert.IsTrue(PemService.PublicKeyEquals(key.GetPublicKey(), ((MLDsaPrivateKeyParameters)certificate.PrivateKey!).GetPublicKey()));
        Assert.IsTrue(PemService.PublicKeyEquals(key.GetPublicKey(), certificate.Leaf.GetPublicKey()));
        // The optional landmark-relative certificate is left alone
        CollectionAssert.AreEqual(new[] { "/finalize", "/certificate" }, handler.Requests);

        await SavePem(certificate, null, null);
        var chain = File.ReadAllText(Path.Combine(_root.FullName, $"{Host}-chain.pem"));
        Assert.AreEqual(1, chain.Split("BEGIN CERTIFICATE").Length - 1);
        using var saved = X509Certificate2.CreateFromPem(chain);
        Assert.AreEqual(certificate.Thumbprint, saved.Thumbprint);
        Assert.AreEqual("ML-DSA-44", CertificateSnapshot.CertificateType(saved));
    }

    [TestMethod]
    public async Task CertificateWithoutAuthorityKeyIdentifierCanBeRenewed()
    {
        using var handler = new Authority("");
        using var http = new HttpClient(handler);
        var client = Client(http, Settings());
        var previous = Certificate(FixtureKey());

        Assert.IsNull(await client.GetRenewalInfo(previous));
        await client.CreateOrder([new DnsIdentifier(Host)], new() { Replaces = previous });

        CollectionAssert.AreEqual(new[] { "/new" }, handler.Requests);
        Assert.DoesNotContain("replaces", handler.LastPayload!);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    [SupportedOSPlatform("windows")]
    public void WindowsStoreKeepsPrivateKey(bool exportable)
    {
        // Same location as the store plugin, because the lookup of key files is limited to it
        if (!OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess)
        {
            Assert.Inconclusive("Requires Windows and administrator rights");
        }
        var settings = new MockSettingsService(new Settings
        {
            Store = new() { CertificateStore = new() { PrivateKeyExportable = exportable } }
        });
        var certificate = Certificate(FixtureKey());
        using var client = new CertificateStoreClient("My", StoreLocation.LocalMachine, _log, settings);
        if (!MLDsa.IsSupported)
        {
            Assert.ThrowsExactly<PlatformNotSupportedException>(() => client.InstallCertificate(certificate, X509KeyStorageFlags.MachineKeySet));
            Assert.IsNull(client.FindByThumbprint(certificate.Thumbprint));
            return;
        }
        var keyFile = default(FileInfo);
        try
        {
            client.InstallCertificate(certificate, X509KeyStorageFlags.MachineKeySet);
            using var stored = client.FindByThumbprint(certificate.Thumbprint);
            Assert.IsNotNull(stored);
            Assert.IsTrue(stored.HasPrivateKey);
#pragma warning disable SYSLIB5006 // The certificate extensions for ML-DSA are marked as experimental
            using var privateKey = stored.GetMLDsaPrivateKey();
            using var publicKey = stored.GetMLDsaPublicKey();
#pragma warning restore SYSLIB5006
            byte[] data = [1, 2, 3];
            Assert.IsTrue(publicKey!.VerifyData(data, privateKey!.SignData(data)));
            keyFile = new FindPrivateKey(_log).Find(stored);
            Assert.IsNotNull(keyFile);
        }
        finally
        {
            client.UninstallCertificate(certificate.Thumbprint);
            keyFile?.Delete();
        }
    }

    private static CertificateInfo Certificate(AsymmetricKeyParameter key, PfxProtectionMode mode = PfxProtectionMode.Default)
    {
        var pfx = PfxService.GetPfx(mode);
        using var certificate = X509Certificate2.CreateFromPem(FixtureCertificate());
        var entry = new X509CertificateEntry(new X509CertificateParser().ReadCertificate(certificate.RawData));
        pfx.Store.SetKeyEntry(Host, new AsymmetricKeyEntry(key), [entry]);
        return new CertificateInfo(pfx);
    }

    private async Task SavePem(ICertificateInfo certificate, string? format, string? password)
    {
        using var scope = MockContainer.TestScope();
        IStorePlugin store = new PemFiles(_log, Settings(keyFormat: format), new()
        {
            Path = _root.FullName,
            PemPassword = password == null ? null : new ProtectedStringFactory(new MockProtector(), _log).Create(password)
        }, scope.Resolve<SecretServiceManager>());
        await store.Save(certificate, new Order(new Renewal(), Target()));
    }

    private AcmeClient Client(HttpClient http, MockSettingsService settings) => new(http, _log, _log, settings,
        new ServiceDirectory { NewNonce = "/nonce", NewOrder = "/new", RenewalInfo = "/renewal-info" },
        new(new AccountDetails { Kid = "https://example.test/account/1", Payload = new() }, new AccountSigner("ES256")));

    private sealed class Password(string value) : IPasswordFinder
    {
        public char[] GetPassword() => value.ToCharArray();
    }

    private sealed class Authority(string certificate) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public string? LastPayload { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.AbsolutePath;
            var result = new HttpResponseMessage(HttpStatusCode.OK);
            result.Headers.Add("Replay-Nonce", "bm9uY2U");
            if (path == "/nonce")
            {
                result.StatusCode = HttpStatusCode.NoContent;
                return result;
            }
            Requests.Add(path);
            var body = await request.Content!.ReadAsStringAsync(cancellationToken);
            var payload = System.Text.Json.JsonDocument.Parse(body).RootElement.GetProperty("payload").GetString()!;
            LastPayload = System.Text.Encoding.UTF8.GetString(ACMESharp.Crypto.Base64Tool.UrlDecode(payload));
            switch (path)
            {
                case "/new":
                    result.StatusCode = HttpStatusCode.Created;
                    result.Headers.Location = new Uri("https://example.test/order/1");
                    result.Content = new StringContent("""{"status":"pending"}""");
                    break;
                case "/finalize":
                    result.Content = new StringContent("""{"status":"valid","certificate":"/certificate"}""");
                    break;
                case "/certificate":
                    result.Headers.Add("Link", "<https://example.test/landmark>;rel=\"acme-optional-alternate\"");
                    result.Content = new StringContent(certificate);
                    break;
                default:
                    Assert.Fail($"Unexpected request {path}");
                    break;
            }
            return result;
        }
    }
}

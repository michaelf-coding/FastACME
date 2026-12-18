using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

[TestClass]
public sealed class CertificateSnapshotTests
{
    private static readonly DateTimeOffset Expired = new(2020, 1, 3, 17, 10, 19, TimeSpan.Zero);
    private static readonly DateTimeOffset Future = new(2099, 7, 5, 6, 7, 8, TimeSpan.Zero);
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-snapshot-");
    private string Root => _root.FullName;
    private string Cache => Path.Combine(Root, "Certificates");

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    [TestMethod]
    public void EmptyAndNeverIssuedRenewalsReportNothingWithoutCreatingCache()
    {
        Assert.IsEmpty(CertificateSnapshot.Read(Root));
        WriteRenewal("test", """
            [{"Date":"2025-01-01T00:00:00Z","Success":false,"ErrorMessages":["synthetic failure"]}]
            """);
        Assert.IsEmpty(CertificateSnapshot.Read(Root));
        Assert.IsFalse(Directory.Exists(Cache));
    }

    [TestMethod]
    public void OnlyFirstEnrollmentMayReportMissingDefaultDirectoryAsEmpty()
    {
        var settings = new Settings
        {
            Client = new ClientSettings { ConfigurationPath = Root },
            Acme = new AcmeSettings { DefaultBaseUri = new Uri("https://ca.example.test/") }
        };
        Assert.IsEmpty(CertificateSnapshot.ReadConfigured(settings, allowMissing: true));
        Assert.Throws<IOException>(() => CertificateSnapshot.ReadConfigured(settings));
        Assert.Throws<IOException>(() => CertificateSnapshot.Read(Path.Combine(Root, "missing"), allowMissing: true));
        Assert.IsEmpty(_root.GetFileSystemInfos());
    }

    [TestMethod]
    public void IsolatedDirectoryNeverReadsConfigurationOrFollowsCacheOverrides()
    {
        File.WriteAllText(Path.Combine(Root, "settings.json"), "{");
        Assert.IsEmpty(CertificateSnapshot.Read(Root));
        WriteRenewal("test", "[{}]");
        Assert.ThrowsExactly<InvalidDataException>(() => CertificateSnapshot.Read(Root));
    }

    [TestMethod]
    public void MatchesCurrentSuccessfulOrdersByFingerprintAfterFailedRetry()
    {
        using var one = CreateCertificate(Expired, false, "*.Example.test", "a.example.test", "A.EXAMPLE.TEST");
        using var two = CreateCertificate(Future, true, "b.example.test", "192.0.2.1");
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        WritePfx(Cache, "test-main-old-temp.pfx", one, password, includeKey: true);
        WritePfx(Cache, "test-secondary-latest-temp.pfx", two, password);
        File.WriteAllText(Path.Combine(Cache, "unrelated-main-other-temp.pfx"), "not a certificate");
        WriteRenewal("test", $$"""
            [
              {"Date":"2026-02-03T00:00:00Z","Success":false,"OrderResults":[
                {"Name":"main","Success":false,"Thumbprint":"failed-install"},
                {"Name":"removed","Missing":true},{"Name":"revoked","Revoked":true}]},
              {"Date":"2026-02-02T00:00:00Z","Success":false,"OrderResults":[
                {"Name":"SECONDARY","Success":true,"Thumbprint":"{{two.Thumbprint}}"}]},
              {"Date":"2026-02-01T00:00:00Z","Success":true,"OrderResults":[
                {"Name":"main","Success":true,"Thumbprint":"{{one.Thumbprint.ToLowerInvariant()}}"},
                {"Name":"secondary","Success":true,"Thumbprint":"superseded"},
                {"Name":"removed","Success":true,"Thumbprint":"removed"},
                {"Name":"revoked","Success":true,"Thumbprint":"revoked"}]}
            ]
            """, Convert.ToBase64String(Encoding.UTF8.GetBytes(password)));
        File.WriteAllText(Path.Combine(Root, "validation.json"), """
            {"Options":[
              {"Priority":2,"Regex":"^b[.]example[.]test$","ValidationPluginOptions":{"ChallengeType":"http-01"}},
              {"Priority":1,"Pattern":"b.example.test","ValidationPluginOptions":{"Plugin":"a1565064-b208-4467-8ca1-1bd3c08aa500"}}
            ]}
            """);
        var before = Directory.GetFiles(Root, "*", SearchOption.AllDirectories).ToDictionary(p => p, File.GetLastWriteTimeUtc);

        var snapshot = CertificateSnapshot.Read(Root);

        Assert.HasCount(4, snapshot);
        Assert.Contains(new CertificateStatus("*.example.test", Expired, "RSA 2048", "dns-01") { RenewalId = "test" }, snapshot);
        Assert.Contains(new CertificateStatus("a.example.test", Expired, "RSA 2048", "dns-01") { RenewalId = "test" }, snapshot);
        Assert.Contains(new CertificateStatus("b.example.test", Future, "ECDSA P-256", "tls-alpn-01") { RenewalId = "test" }, snapshot);
        Assert.Contains(new CertificateStatus("192.0.2.1", Future, "ECDSA P-256", "dns-01") { RenewalId = "test" }, snapshot);
        Assert.IsTrue(snapshot.All(x => x.ExpiresAt.Offset == TimeSpan.Zero));
        foreach (var (path, timestamp) in before)
        {
            Assert.AreEqual(timestamp, File.GetLastWriteTimeUtc(path));
        }
    }

    [TestMethod]
    public void ReadsLegacyHistoryInNestedDirectoryAndServerCacheOverride()
    {
        var endpoint = new Uri("https://ca.example.test/directory");
        var server = _root.CreateSubdirectory(endpoint.CleanUri());
        var cache = Path.Combine(Root, "server-cache");
        var nested = server.CreateSubdirectory("nested");
        File.WriteAllText(Path.Combine(server.FullName, "settings.json"),
            JsonSerializer.Serialize(new { Cache = new { Path = cache, DeleteStaleFiles = true } }));
        using var cert = CreateCertificate(Expired, true, "example.test");
        WritePfx(cache, "legacy-cache.pfx", cert, "");
        File.WriteAllText(Path.Combine(nested.FullName, "legacy.renewal.json"), $$"""
            {"Id":"legacy","ValidationPluginOptions":{"Plugin":"c7d5e050-9363-4ba1-b3a8-931b31c618b7"},
             "History":[{"Success":true,"Date":"2019-12-10T10:00:00Z","Thumbprints":["{{cert.Thumbprint}}"]}]}
            """);

        var snapshot = CertificateSnapshot.ReadConfigured(new Settings
        {
            Client = new ClientSettings { ConfigurationPath = Root },
            Acme = new AcmeSettings { DefaultBaseUri = endpoint }
        });

        Assert.AreEqual(new CertificateStatus("example.test", Expired, "ECDSA P-256", "http-01") { RenewalId = "legacy" },
            snapshot.Single());
        Assert.IsFalse(Directory.Exists(Path.Combine(server.FullName, "Log")));
    }

    [TestMethod]
    public void RejectsTooManyHostsWithoutTruncatingTheSnapshot()
    {
        using var cert = CreateCertificate(Future, true,
            [.. Enumerable.Range(1, 4097).Select(i => $"a{i}.test")]);
        WritePfx(Cache, "test-main-synthetic-temp.pfx", cert, "");
        WriteRenewal("test", $$"""[{"Success":true,"Thumbprints":["{{cert.Thumbprint}}"]}]""");
        Assert.ThrowsExactly<InvalidDataException>(() => CertificateSnapshot.Read(Root));
    }

    [TestMethod]
    public void PartialOrUnreadableDataCannotProduceAnEmptySnapshot()
    {
        Assert.Throws<IOException>(() => CertificateSnapshot.Read(Path.Combine(Root, "missing")));
        WriteRenewal("test", """[{"Success":true,"Thumbprints":["missing"]}]""");
        Directory.CreateDirectory(Cache);
        Assert.ThrowsExactly<InvalidDataException>(() => CertificateSnapshot.Read(Root));
        File.WriteAllText(Path.Combine(Cache, "test-main-other-temp.pfx"), "broken");
        Assert.Throws<CryptographicException>(() => CertificateSnapshot.Read(Root));
        File.WriteAllText(Path.Combine(Root, "test.renewal.json"), """{"Id":"different","History":[]}""");
        Assert.ThrowsExactly<InvalidDataException>(() => CertificateSnapshot.Read(Root));
        File.WriteAllText(Path.Combine(Root, "test.renewal.json"), "{");
        Assert.Throws<JsonException>(() => CertificateSnapshot.Read(Root));
    }

    [TestMethod]
    [DataRow("unknown-plugin", "sensitive-field", "unknown")]
    [DataRow("e45d62b9-f9a8-441e-b95f-c5ee0dcd8040", null, "unknown")]
    [DataRow("8f1da72e-f727-49f0-8546-ef69e5ecec32", null, "dns-01")]
    [DataRow("8f1da72e-f727-49f0-8546-ef69e5ecec32", "HTTP-01", "http-01")]
    public void ConfiguredChallengeNeverExposesUnknownFields(string plugin, string? method, string expected)
    {
        Assert.AreEqual(expected, new SnapshotValidation(plugin, method).Challenge());
    }

    private void WriteRenewal(string id, string history, string encoded = "") =>
        File.WriteAllText(Path.Combine(Root, $"{id}.renewal.json"), $$"""
            {"Id":"{{id}}","PfxPasswordProtected":"{{encoded}}","FriendlyName":"private description",
             "ValidationPluginOptions":{"Plugin":"73af2c2e-4cf1-4198-a4c8-1129003cfb75","ApiKey":"unused"},
             "History":{{history}}}
            """);

    private static X509Certificate2 CreateCertificate(DateTimeOffset expiry, bool elliptic, params string[] names)
    {
        const string subject = "CN=unused.example.test";
        using var ec = elliptic ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        using var rsa = elliptic ? null : RSA.Create(2048);
        var request = ec != null ? new CertificateRequest(subject, ec, HashAlgorithmName.SHA256)
            : new CertificateRequest(subject, rsa!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
        {
            if (IPAddress.TryParse(name, out var ip)) { san.AddIpAddress(ip); }
            else { san.AddDnsName(name); }
        }
        request.CertificateExtensions.Add(san.Build());
        return request.CreateSelfSigned(expiry.AddDays(-60), expiry);
    }

    private static void WritePfx(string directory, string name, X509Certificate2 cert, string password, bool includeKey = false)
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, name);
        if (includeKey)
        {
            File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx, password));
            return;
        }
        // Mirror FastACME's public-only cache format for Cache.ReuseDays = 0.
        var pfx = PfxService.GetPfx(PfxProtectionMode.Aes256);
        pfx.Store.SetCertificateEntry("leaf", new X509CertificateEntry(new X509CertificateParser().ReadCertificate(cert.RawData)));
        using var stream = File.Create(path);
        pfx.Store.Save(stream, password.ToCharArray(), new SecureRandom());
    }
}

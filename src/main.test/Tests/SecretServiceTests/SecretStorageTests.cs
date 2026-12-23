using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Secrets;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.SecretPlugins;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
using LogService = PKISharp.WACS.UnitTests.Mock.Services.LogService;

namespace PKISharp.WACS.UnitTests.Tests.SecretServiceTests;

[TestClass]
public sealed class SecretStorageTests
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("wacs-secrets-");
    private readonly LogService _log = new();

    private string FilePath => Path.Combine(_root.FullName, "secrets.json");

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    // Each call returns a new instance, like a new start of the program.
    private JsonSecretService Open()
    {
        var scope = MockContainer.TestScope();
        var settings = new MockSettingsService(new Settings
        {
            Secrets = new SecretsSettings { Json = new JsonSettings { FilePath = FilePath } }
        });
        return new(settings, _log, scope.Resolve<ProtectedStringFactory>(), scope.Resolve<WacsJson>());
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ChangeKeepsUnreadableFile(bool delete)
    {
        await Open().PutSecret("first", "1");
        await Open().PutSecret("second", "2");
        var valid = File.ReadAllText(FilePath);
        var damaged = valid.TrimEnd().TrimEnd('}');
        File.WriteAllText(FilePath, damaged);

        var service = Open();
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            delete ? service.DeleteSecret("first") : service.PutSecret("third", "3"));
        await service.Encrypt();
        Assert.AreEqual(damaged, File.ReadAllText(FilePath));
        Assert.IsFalse(_log.ErrorMessages.IsEmpty);

        // The same instance continues after the file is repaired.
        File.WriteAllText(FilePath, valid);
        await service.PutSecret("third", "3");
        Assert.AreEqual("first,second,third", string.Join(',', await Open().ListKeys()));
        Assert.AreEqual("1", await Open().GetSecret("first"));
    }

    [TestMethod]
    public async Task ChangesFindKeysInAnyCase()
    {
        await Open().PutSecret("MyKey", "old");
        await Open().PutSecret("mykey", "new");
        Assert.AreEqual("MyKey", string.Join(',', await Open().ListKeys()));
        Assert.AreEqual("new", await Open().GetSecret("MYKEY"));

        await Open().DeleteSecret("mykey");
        Assert.IsNull(await Open().GetSecret("MyKey"));
        Assert.IsTrue(_log.ErrorMessages.IsEmpty);
    }

    [TestMethod]
    public async Task ExactKeyIsPreferredInExistingFiles()
    {
        await Open().PutSecret("MyKey", "first");
        await Open().PutSecret("other", "second");
        File.WriteAllText(FilePath, File.ReadAllText(FilePath).Replace("other", "mykey"));

        Assert.AreEqual("first", await Open().GetSecret("MyKey"));
        Assert.AreEqual("second", await Open().GetSecret("mykey"));
        await Open().DeleteSecret("mykey");
        Assert.AreEqual("MyKey", string.Join(',', await Open().ListKeys()));
    }

    [TestMethod]
    [DataRow(0, "value")]
    [DataRow(3, null)]
    public async Task ScriptValueRequiresSuccess(int exitCode, string? expected)
    {
        var windows = OperatingSystem.IsWindows();
        var scope = MockContainer.TestScope();
        var settings = new MockSettingsService(new Settings
        {
            Secrets = new SecretsSettings
            {
                Script = new ScriptSecretsSettings
                {
                    Get = windows ? Path.Combine(Environment.SystemDirectory, "cmd.exe") : "/bin/sh",
                    GetArguments = windows ? $"/d /c echo value&exit /b {exitCode}" : $"-c \"echo value; exit {exitCode}\""
                }
            }
        });
        var service = new ScriptSecretService(_log, settings, new ScriptClient(_log, settings), scope.Resolve<SecretServiceManager>());
        Assert.AreEqual(expected, await service.GetSecret("key"));
        Assert.AreEqual(exitCode == 0, _log.ErrorMessages.IsEmpty);
    }

    [TestMethod]
    public async Task FailedDeletionIsReported()
    {
        var scope = MockContainer.TestScope(["D"]);
        var manager = scope.Resolve<SecretServiceManager>();
        var log = (LogService)scope.Resolve<ILogService>();
        await Assert.ThrowsExactlyAsync<IOException>(() => manager.EditSecret(new ReadOnlyStore(), "key"));
        Assert.DoesNotContain(message => message.Contains("deleted"), log.WarningMessages);
    }

    [TestMethod]
    [DataRow(PfxFile.Trigger)]
    [DataRow(PemFiles.Trigger)]
    [DataRow(CentralSsl.Trigger)]
    public async Task StoreRequiresConfiguredPassword(string name)
    {
        using var scope = MockContainer.TestScope();
        var secrets = scope.Resolve<SecretServiceManager>();
        var settings = new MockSettingsService();
        var password = scope.Resolve<ProtectedStringFactory>().Create("vault://mock/missing");
        var path = _root.FullName;
        IStorePlugin store = name switch
        {
            PfxFile.Trigger => new PfxFile(_log, settings, new() { Path = path, PfxPassword = password }, secrets),
            PemFiles.Trigger => new PemFiles(_log, settings, new() { Path = path, PemPassword = password }, secrets),
            CentralSsl.Trigger => new CentralSsl(_log, settings, new() { Path = path, PfxPassword = password }, secrets),
            _ => throw new ArgumentException(name)
        };
        var certificate = Certificate();
        var order = new Order(new Renewal(), new Target(new DnsIdentifier("example.test")));

        await Assert.ThrowsAsync<Exception>(() => store.Save(certificate, order));
        Assert.IsEmpty(_root.GetFiles());

        await scope.Resolve<ISecretService>().PutSecret("missing", "value");
        Assert.IsNotNull(await store.Save(certificate, order));
        Assert.IsNotEmpty(_root.GetFiles());
    }

    private CertificateInfoCache Certificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=example.test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("example.test");
        request.CertificateExtensions.Add(names.Build());
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(90));
        var path = Path.Combine(_root.CreateSubdirectory("source").FullName, "source.pfx");
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, "test"));
        return new CertificateInfoCache(new FileInfo(path), "test");
    }

    private sealed class ReadOnlyStore : ISecretService
    {
        public string Prefix => "readonly";
        public Task<string?> GetSecret(string? key) => Task.FromResult<string?>("value");
        public Task<IEnumerable<string>> ListKeys() => Task.FromResult<IEnumerable<string>>(["key"]);
        public Task PutSecret(string key, string secret) => throw new NotSupportedException();
        public Task Encrypt() => Task.CompletedTask;
        public async Task DeleteSecret(string key)
        {
            await Task.Yield();
            throw new IOException("The store is read-only.");
        }
    }
}

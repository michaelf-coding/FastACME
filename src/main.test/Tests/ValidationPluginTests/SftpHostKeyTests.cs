using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

/// <summary>
/// The host key of an SFTP server is stored with the validation options
/// </summary>
[TestClass]
public class SftpHostKeyTests
{
    private const string Folder = "sftp://files.example.test/site/";
    private static readonly string FirstKey = Fingerprint("first");
    private static readonly string SecondKey = Fingerprint("second");
    private static readonly DnsIdentifier Name = new("www.example.test");

    private readonly Mock.Services.LogService _log = new();
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("fastacme-sftp-");
    private readonly List<IDisposable> _scopes = [];

    private static string Fingerprint(string key) =>
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(key))).TrimEnd('=');

    [TestCleanup]
    public void Cleanup()
    {
        _scopes.ForEach(x => x.Dispose());
        _folder.Delete(true);
    }

    private static Settings Settings(bool required = false) => new()
    {
        Validation = new ValidationSettings { RequirePinnedHostKey = required }
    };

    private SftpOptionsFactory Factory(string? argument, string? presented, bool required, List<string>? read = null)
    {
        var parser = new ArgumentsParser(_log, new Assemblies(),
            ["--webroot", Folder, "--username", "user", "--password", "fixture", .. argument == null ? Array.Empty<string>() : ["--sftp-hostkey", argument]]);
        var protection = new ProtectedStringFactory(new Mock.Services.MockProtector(), _log);
        var arguments = new ArgumentsInputService(_log, parser, new Mock.Services.InputService([]), null!, protection);
        return new SftpOptionsFactory(_log, new Mock.Services.MockSettingsService(Settings(required)), new Target(Name), arguments)
        {
            ReadHostKey = (uri, user, _) =>
            {
                read?.Add($"{user}@{uri.Host}:{uri.Port}");
                return presented;
            }
        };
    }

    [TestMethod]
    public async Task UnattendedOptionsStoreTheKeyOfTheServer()
    {
        var read = new List<string>();
        var options = await Factory(null, FirstKey, false, read).Default();
        Assert.AreEqual(FirstKey, options?.HostKeyFingerprint);
        CollectionAssert.AreEqual(new[] { "user@files.example.test:22" }, read);
        Assert.HasCount(1, _log.WarningMessages);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ProvidedKeyIsUsedWithoutAConnection(bool required)
    {
        var read = new List<string>();
        var options = await Factory($"SHA256:{SecondKey}", FirstKey, required, read).Default();
        Assert.AreEqual(SecondKey, options?.HostKeyFingerprint);
        Assert.IsEmpty(read);
        Assert.IsEmpty(_log.WarningMessages);
    }

    [TestMethod]
    public async Task UnreadableKeyIsLeftForTheFirstConnection()
    {
        var options = await Factory(null, null, false).Default();
        Assert.IsNotNull(options);
        Assert.IsNull(options.HostKeyFingerprint);
        Assert.HasCount(1, _log.WarningMessages);
    }

    [TestMethod]
    public async Task UnattendedOptionsNeedAKeyWhenItIsRequired()
    {
        var read = new List<string>();
        Assert.IsNull(await Factory(null, FirstKey, true, read).Default());
        Assert.IsEmpty(read);
        Assert.Contains("--sftp-hostkey", _log.ErrorMessages.Single());
    }

    [TestMethod]
    public async Task ExistingOptionsNeedAKeyWhenItIsRequired()
    {
        var plugin = Plugin(new SftpOptions(), new Renewal(), null!, required: true);
        var error = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.GetClient());
        Assert.AreEqual(Sftp.HostKeyRequired, error.Message);
    }

    [TestMethod]
    public void RenewalKeepsTheKeyOfTheFirstConnection()
    {
        var options = new SftpOptions();
        Plugin(options, new Renewal { ValidationPluginOptions = options }, null!).RecordHostKey(FirstKey);
        AssertOnlyAccepts(FirstKey, options);
    }

    [TestMethod]
    public async Task GlobalOptionsKeepTheKeyOfTheFirstConnection()
    {
        Write(new SftpOptions { Path = Folder });
        var service = Service();
        var options = (SftpOptions)(await service.GetValidationOptions(Name))!;
        Plugin(options, new Renewal(), service).RecordHostKey(FirstKey);
        AssertOnlyAccepts(FirstKey, options);

        // A later run reads the file again
        AssertOnlyAccepts(FirstKey, (SftpOptions)(await Service().GetValidationOptions(Name))!);
        Assert.Contains("global validation options", _log.WarningMessages.Single());
    }

    [TestMethod]
    public async Task ValidationStopsWhenTheKeyCannotBeSaved()
    {
        Write(new SftpOptions { Path = Folder }, new GlobalValidationPluginOptions { Pattern = "other.example.test" });
        var before = File.ReadAllText(Store);
        var service = Service();
        var options = (SftpOptions)(await service.GetValidationOptions(Name))!;
        foreach (var instance in new[] { options, new SftpOptions() })
        {
            var error = Assert.ThrowsExactly<InvalidOperationException>(() => Plugin(instance, new Renewal(), service).RecordHostKey(FirstKey));
            Assert.Contains("--sftp-hostkey", error.Message);
            Assert.IsNull(instance.HostKeyFingerprint);
        }
        Assert.AreEqual(before, File.ReadAllText(Store));
    }

    private static void AssertOnlyAccepts(string expected, SftpOptions options)
    {
        Assert.AreEqual(expected, options.HostKeyFingerprint);
        Assert.IsTrue(SshFtpClient.HostKeyAccepted(options.HostKeyFingerprint, expected));
        Assert.IsFalse(SshFtpClient.HostKeyAccepted(options.HostKeyFingerprint, SecondKey));
    }

    private Sftp Plugin(SftpOptions options, Renewal renewal, IValidationOptionsService service, bool required = false) =>
        new(options, new HttpValidationParameters(_log, new Mock.Services.InputService([]), new Mock.Services.MockSettingsService(Settings(required)),
            new Mock.Services.ProxyService(), renewal, RunLevel.Unattended), null!, service);

    private ILifetimeScope Scope()
    {
        var container = MockContainer.TestScope(settings: new Settings { Client = new ClientSettings { ConfigurationPath = _folder.FullName } });
        var scope = container.BeginLifetimeScope(builder =>
        {
            builder.RegisterType<SftpJson>();
            builder.Register(c => (Autofac.Core.ISharingLifetimeScope)c.Resolve<ILifetimeScope>()).ExternallyOwned();
            WacsJson.Configure(builder);
            builder.RegisterType<ValidationOptionsService>();
        });
        _scopes.AddRange([scope, container]);
        return scope;
    }

    private ValidationOptionsService Service() => Scope().Resolve<ValidationOptionsService>();

    private string Store { get; set; } = "";

    private void Write(SftpOptions options, params GlobalValidationPluginOptions[] others)
    {
        var scope = Scope();
        Store = Path.Combine(Directory.CreateDirectory(scope.Resolve<ISettings>().Client.ConfigurationPath).FullName, "validation.json");
        options.Plugin = "048aa2e7-2bce-4d3e-b731-6e0ed8b8170d";
        File.WriteAllText(Store, JsonSerializer.Serialize(new GlobalValidationPluginOptionsCollection
        {
            Options = [new GlobalValidationPluginOptions { Pattern = Name.Value, Priority = 1, ValidationPluginOptions = options }, .. others]
        }, scope.Resolve<WacsJson>().GlobalValidationPluginOptionsCollection));
    }

    private sealed class Assemblies : AssemblyService
    {
        public Assemblies() : base(new Mock.Services.LogService())
        {
            _allTypes.Clear();
            _allTypes.Add(new(typeof(SftpArguments)));
        }
    }
}

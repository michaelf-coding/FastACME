using ACMESharp.Protocol;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Secrets;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.SecretPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using static PKISharp.WACS.UnitTests.Tests.RenewalTests.RenewalPersistenceTests;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public sealed class FileTrustTests : IDisposable
    {
        private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-files-");
        private readonly DirectoryInfo _configuration;
        private readonly string _server;
        private ILifetimeScope _scope;

        public FileTrustTests()
        {
            _configuration = _root.CreateSubdirectory("configuration");
            _scope = Scope();
            _server = Directory.CreateDirectory(Settings.Client.ConfigurationPath).FullName;
        }

        public void Dispose()
        {
            _scope.Dispose();
            _root.Delete(true);
        }

        private ILifetimeScope Scope(string? folderTrust = null, string? secrets = null) => MockContainer.TestScope(settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _configuration.FullName },
            Security = new SecuritySettings { FolderTrust = folderTrust },
            Secrets = new SecretsSettings { Json = new JsonSettings { FilePath = secrets } }
        });

        private ISettings Settings => _scope.Resolve<ISettings>();
        private Mock.Services.LogService Log => (Mock.Services.LogService)_scope.Resolve<ILogService>();

        private void Restart(string? folderTrust = null, string? secrets = null)
        {
            _scope.Dispose();
            _scope = Scope(folderTrust, secrets);
        }

        private static FileInfo Create(string folder, string name)
        {
            Directory.CreateDirectory(folder);
            var file = new FileInfo(Path.Combine(folder, name));
            File.WriteAllText(file.FullName, "content");
            return file;
        }

        [TestMethod]
        public void FileAndFoldersBelowTheConfigurationFolderAreTested()
        {
            var folder = Path.Combine(_server, "one", "two");
            var file = Create(folder, "file.json");
            Assert.IsTrue(FileTrust.Accept(file, Settings, Log));

            AllowWriteByOthers(Path.Combine(_server, "one"));
            Assert.IsFalse(FileTrust.Accept(file, Settings, Log));
            var error = Assert.ThrowsExactly<FileTrustException>(() => FileTrust.Require(file, Settings, Log));
            StringAssert.Contains(error.Message, file.FullName);
            StringAssert.Contains(error.Message, FolderHelpers.Troubleshooting);
            Assert.IsTrue(FileTrust.Accept(Create(_server, "file.json"), Settings, Log));
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void FileInAnotherLocationIsTestedWithItsOwnFolder(bool folder)
        {
            var file = Create(Path.Combine(_root.FullName, "other"), "file.json");
            Assert.IsTrue(FileTrust.Accept(file, Settings, Log));
            AllowWriteByOthers(folder ? file.DirectoryName! : file.FullName);
            Assert.IsFalse(FileTrust.Accept(file, Settings, Log));
        }

        [TestMethod]
        public void FileIsUsedAfterAWarningWhenSetToWarn()
        {
            Restart("Warn");
            var file = Create(_server, "file.json");
            AllowWriteByOthers(file.FullName);
            Assert.IsTrue(FileTrust.Accept(file, Settings, Log));
            FileTrust.Require(file, Settings, Log);
            Assert.HasCount(2, Log.WarningMessages.Where(message => message.StartsWith("{file} fails", StringComparison.Ordinal)));
            Assert.IsEmpty(Log.ErrorMessages);
        }

        private async Task StoreAccount()
        {
            var account = new Clients.Acme.Account(new AccountDetails { Kid = "https://ca.example/account/1", Payload = new() }, new AccountSigner("ES256"));
            await _scope.Resolve<AccountManager>().StoreAccount(account);
        }

        [TestMethod]
        public async Task AccountWithAnUntrustedSignerIsNotLoadedOrReplaced()
        {
            await StoreAccount();
            var signer = Path.Combine(_server, "Signer_v2");
            var content = File.ReadAllText(signer);
            Assert.IsNotNull(_scope.Resolve<AccountManager>().LoadAccount());

            AllowWriteByOthers(signer);
            Assert.ThrowsExactly<FileTrustException>(() => _scope.Resolve<AccountManager>().LoadAccount());
            await _scope.Resolve<AccountManager>().Encrypt();
            Assert.AreEqual(content, File.ReadAllText(signer));
            Assert.IsFalse(PathTrust.IsTrusted(new FileInfo(signer)));

            Restart("Warn");
            Assert.IsNotNull(_scope.Resolve<AccountManager>().LoadAccount());
        }

        [TestMethod]
        public async Task PermissionsOfTheAccountDetailsAreRestricted()
        {
            await StoreAccount();
            var details = new FileInfo(Path.Combine(_server, "Registration_v2"));
            Assert.IsTrue(PathTrust.IsTrusted(details));
            AllowWriteByOthers(details.FullName);
            Assert.IsNotNull(_scope.Resolve<AccountManager>().LoadAccount());
            Assert.IsTrue(PathTrust.IsTrusted(details));
        }

        [TestMethod]
        [OSCondition(OperatingSystems.Linux)]
        [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
        [DataRow("Signer_v2")]
        [DataRow("Registration_v2")]
        public async Task AccountFileOfAnotherUserStopsTheRun(string name)
        {
            await StoreAccount();
            var path = Path.Combine(_server, name);
            var original = PathTrust.UnixOwnerLookup;
            PathTrust.UnixOwnerLookup = entry => entry == path ? 4321u : original(entry);
            try
            {
                var error = Assert.Throws<InvalidOperationException>(() => _scope.Resolve<AccountManager>().LoadAccount());
                StringAssert.Contains(error.Message, path);
            }
            finally
            {
                PathTrust.UnixOwnerLookup = original;
            }
        }

        [TestMethod]
        public async Task GlobalValidationOptionsThatFailTheCheckAreNotUsedOrReplaced()
        {
            var path = Path.Combine(_server, "validation.json");
            var options = new GlobalValidationPluginOptions { Pattern = "*.example.com", ValidationPluginOptions = new SelfHostingOptions() };
            var content = JsonSerializer.Serialize([options], _scope.Resolve<WacsJson>().ListGlobalValidationPluginOptions);
            File.WriteAllText(path, content);
            var name = new DnsIdentifier("www.example.com");
            Assert.IsNotNull(await _scope.Resolve<IValidationOptionsService>().GetValidationOptions(name));

            AllowWriteByOthers(path);
            Restart();
            var service = _scope.Resolve<IValidationOptionsService>();
            Assert.IsNull(await service.GetValidationOptions(name));
            Assert.IsNotEmpty(Log.ErrorMessages);
            await Assert.ThrowsAsync<InvalidDataException>(service.Encrypt);
            Assert.AreEqual(content, File.ReadAllText(path));

            Restart("Warn");
            Assert.IsNotNull(await _scope.Resolve<IValidationOptionsService>().GetValidationOptions(name));
        }

        private JsonSecretService Secrets => new(Settings, Log, _scope.Resolve<ProtectedStringFactory>(), _scope.Resolve<WacsJson>());

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task SecretsThatFailTheCheckAreNotUsedOrReplaced(bool custom)
        {
            var path = custom
                ? Path.Combine(_root.CreateSubdirectory("secrets").FullName, "custom.json")
                : Path.Combine(_server, "secrets.json");
            Restart(secrets: custom ? path : null);
            await Secrets.PutSecret("name", "value");
            Assert.AreEqual("value", await Secrets.GetSecret("name"));
            var content = File.ReadAllText(path);

            AllowWriteByOthers(path);
            await Assert.ThrowsExactlyAsync<FileTrustException>(() => Secrets.GetSecret("name"));
            await Assert.ThrowsExactlyAsync<FileTrustException>(() => Secrets.PutSecret("other", "value"));
            await Assert.ThrowsExactlyAsync<FileTrustException>(Secrets.Encrypt);
            Assert.AreEqual(content, File.ReadAllText(path));

            Restart("Warn", custom ? path : null);
            Assert.AreEqual("value", await Secrets.GetSecret("name"));
        }
    }
}

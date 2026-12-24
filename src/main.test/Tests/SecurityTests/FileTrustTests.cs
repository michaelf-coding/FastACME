using ACMESharp.Protocol;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Secrets;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.SecretPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Tests.RenewalTests;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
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

        [TestMethod]
        [DataRow(true, null, false, false)]
        [DataRow(false, null, false, true)]
        [DataRow(false, "Warn", false, false)]
        [DataRow(false, null, true, false)]
        public async Task FileThatFailsTheCheckIsDeletedBeforeAWrite(bool trusted, string? folderTrust, bool elsewhere, bool deleted)
        {
            Restart(folderTrust);
            var file = Create(elsewhere ? Path.Combine(_root.FullName, "other") : _server, "file.dat");
            if (!trusted) { AllowWriteByOthers(file.FullName); }

            FileTrust.PrepareWrite(file, Settings, Log);
            Assert.AreEqual(!deleted, File.Exists(file.FullName));
            Assert.HasCount(deleted ? 1 : 0, Log.WarningMessages.Where(message => message.StartsWith("Deleted {file}", StringComparison.Ordinal)));

            await file.SafeWrite("updated", ownerOnly: true);
            Assert.AreEqual("updated", File.ReadAllText(file.FullName));
            if (trusted || deleted) { Assert.IsTrue(FileTrust.Accept(file, Settings, Log)); }
            FileTrust.PrepareWrite(new FileInfo(Path.Combine(_server, "missing.dat")), Settings, Log);
        }

        [TestMethod]
        [OSCondition(OperatingSystems.Windows)]
        [SupportedOSPlatform("windows")]
        [DataRow(FileSystemRights.Read, 1)]
        [DataRow(FileSystemRights.Modify, 0)]
        public async Task PermissionsOfAFileThatPassesTheCheckAreKept(FileSystemRights rights, int expected)
        {
            var file = Create(_server, "file.dat");
            var security = file.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), rights, AccessControlType.Allow));
            file.SetAccessControl(security);

            FileTrust.PrepareWrite(file, Settings, Log);
            await file.SafeWrite("updated", ownerOnly: true);
            Assert.HasCount(expected, file.GetAccessControl().GetAccessRules(true, false, typeof(SecurityIdentifier)));
        }

        private sealed class ListHandler : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n") });
        }

        [TestMethod]
        public async Task PublicSuffixListThatFailsTheCheckIsCreatedAgain()
        {
            var file = Create(_server, "public_suffix_list.dat");
            AllowWriteByOthers(file.FullName);
            using var handler = new ListHandler();
            await new DomainParseService(Log, new LifecycleCommandTests.Proxy(handler), Settings).Initialize();
            Assert.HasCount(1, Log.WarningMessages.Where(message => message.StartsWith("Deleted {file}", StringComparison.Ordinal)));
            StringAssert.Contains(File.ReadAllText(file.FullName), "ICANN");
            Assert.IsTrue(FileTrust.Accept(file, Settings, Log));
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
        [UnsupportedOSPlatform("windows")]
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

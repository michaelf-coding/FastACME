using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class OwnerOnlyFileTests
    {
        private const UnixFileMode Wide = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
        private DirectoryInfo _folder = null!;
        private ILifetimeScope _container = null!;
        private ILifetimeScope _scope = null!;
        private string _directory = null!;

        [TestInitialize]
        public void Init()
        {
            _folder = Directory.CreateTempSubdirectory("fastacme-owner-only-");
            _container = MockContainer.TestScope(settings: new Settings
            {
                Client = new ClientSettings { ConfigurationPath = _folder.FullName }
            });
            _scope = _container.BeginLifetimeScope(builder =>
            {
                builder.RegisterType<RenewalStoreDisk>().As<IRenewalStoreBackend>().SingleInstance();
                builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
            });
            _directory = Directory.CreateDirectory(_scope.Resolve<ISettings>().Client.ConfigurationPath).FullName;
        }

        [TestCleanup]
        public void Cleanup()
        {
            _scope.Dispose();
            _container.Dispose();
            _folder.Delete(true);
        }

        private static void Widen(string path)
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, Wide);
            }
        }

        /// <summary>
        /// Windows relies on the access rules of the parent folder, so the mode
        /// is only asserted on platforms that use Unix permissions
        /// </summary>
        private static void AssertOwnerOnly(string path)
        {
            Assert.IsTrue(File.Exists(path));
            if (!OperatingSystem.IsWindows())
            {
                Assert.AreEqual(FileInfoExtensions.OwnerOnlyMode, File.GetUnixFileMode(path));
            }
        }

        private static Renewal Record(string id) => new()
        {
            Id = id,
            LastFriendlyName = id,
            TargetPluginOptions = new ManualOptions { AlternativeNames = ["site.example"] },
            ValidationPluginOptions = new SelfHostingOptions(),
            CsrPluginOptions = new RsaOptions()
        };

        [TestMethod]
        public async Task NewRenewalFileIsOnlyAccessibleToTheOwner()
        {
            var renewal = Record("new");
            renewal.New = true;
            await _scope.Resolve<IRenewalStore>().Save(renewal, new RenewResult { Success = true });
            AssertOwnerOnly(Path.Combine(_directory, "new.renewal.json"));
        }

        [TestMethod]
        public async Task ExistingRenewalFileIsRestrictedOnItsNextWrite()
        {
            var path = Path.Combine(_directory, "existing.renewal.json");
            File.WriteAllText(path, JsonSerializer.Serialize(Record("existing"), _scope.Resolve<WacsJson>().Renewal));
            Widen(path);
            var store = _scope.Resolve<IRenewalStore>();
            await store.Save((await store.List()).Single(), new RenewResult { Success = true });
            AssertOwnerOnly(path);
        }

        [TestMethod]
        [DataRow("")]
        [DataRow(" ")]
        [DataRow("\r\n\t")]
        public async Task ValidationMigrationRecognizesLegacyList(string prefix)
        {
            var path = Path.Combine(_directory, "validation.json");
            var json = _scope.Resolve<WacsJson>();
            var options = new GlobalValidationPluginOptions
            {
                Pattern = "*.example.test", Priority = 1, ValidationPluginOptions = new SelfHostingOptions { Port = 8080 }
            };
            File.WriteAllText(path, prefix + JsonSerializer.Serialize([options], json.ListGlobalValidationPluginOptions));
            await _scope.Resolve<IValidationOptionsService>().Encrypt();
            AssertOwnerOnly(path);
            var migrated = JsonSerializer.Deserialize(File.ReadAllText(path), json.GlobalValidationPluginOptionsCollection)!.Options!.Single();
            Assert.AreEqual(options.Pattern, migrated.Pattern);
            Assert.AreEqual(8080, ((SelfHostingOptions)migrated.ValidationPluginOptions!).Port);
        }

        [TestMethod]
        [DataRow("{")]
        [DataRow("null")]
        [DataRow("""{"Other":[]}""")]
        [DataRow("""{"Options":[null]}""")]
        [DataRow("""[{"ValidationPluginOptions":{"Plugin":"00000000-0000-0000-0000-000000000001","Data":"fixture"}}]""")]
        public async Task ValidationMigrationPreservesUnreadableOrUnknownRecords(string content)
        {
            var path = Path.Combine(_directory, "validation.json");
            var service = _scope.Resolve<IValidationOptionsService>();
            File.WriteAllText(path, content, System.Text.Encoding.UTF8);
            var before = File.ReadAllBytes(path);
            await Assert.ThrowsAsync<InvalidDataException>(service.Encrypt);
            CollectionAssert.AreEqual(before, File.ReadAllBytes(path));
        }

        [TestMethod]
        [DataRow("clear-fixture", true)]
        [DataRow("invalid encoding", false)]
        public async Task ValidationMigrationRequiresReadablePluginSettings(string password, bool readable)
        {
            using var scope = _scope.BeginLifetimeScope(builder =>
            {
                builder.RegisterType<WebDavJson>();
                builder.Register(c => (Autofac.Core.ISharingLifetimeScope)c.Resolve<ILifetimeScope>()).ExternallyOwned();
                WacsJson.Configure(builder);
                builder.RegisterType<ValidationOptionsService>();
            });
            var path = Path.Combine(_directory, "validation.json");
            File.WriteAllText(path, $$$"""
                [{"Pattern":"example.test","ValidationPluginOptions":{
                    "Plugin":"7e191d0e-30d1-47b3-ae2e-442499d33e16",
                    "Credential":{"UserName":"fixture","PasswordSafe":"{{{password}}}"}
                }}]
                """);
            var service = scope.Resolve<ValidationOptionsService>();
            if (readable)
            {
                await service.Encrypt();
                var migrated = JsonSerializer.Deserialize(File.ReadAllText(path),
                    scope.Resolve<WacsJson>().GlobalValidationPluginOptionsCollection);
                var options = (WebDavOptions)migrated!.Options!.Single().ValidationPluginOptions!;
                Assert.AreEqual("fixture", options.Credential!.Password!.Value);
                Assert.DoesNotContain(password, File.ReadAllText(path));
            }
            else
            {
                var before = File.ReadAllBytes(path);
                await Assert.ThrowsAsync<InvalidDataException>(service.Encrypt);
                CollectionAssert.AreEqual(before, File.ReadAllBytes(path));
            }
        }

        [TestMethod]
        [DataRow("[]")]
        [DataRow("""{"Options":[]}""")]
        public async Task ValidationMigrationLeavesEmptyCollectionsIntact(string content)
        {
            var path = Path.Combine(_directory, "validation.json");
            File.WriteAllText(path, content);
            await _scope.Resolve<IValidationOptionsService>().Encrypt();
            Assert.AreEqual(content, File.ReadAllText(path));
        }

        [TestMethod]
        public async Task ValidationMigrationPreservesTheWholeFileIfOnePluginIsMissing()
        {
            var path = Path.Combine(_directory, "validation.json");
            var json = _scope.Resolve<WacsJson>();
            var known = JsonSerializer.Serialize(new GlobalValidationPluginOptions
            {
                Pattern = "*.example.test", ValidationPluginOptions = new SelfHostingOptions()
            }, json.GlobalValidationPluginOptions);
            File.WriteAllText(path, $$$"""
                {"Options":[{{{known}}},{"Pattern":"other.test","ValidationPluginOptions":{
                    "Plugin":"00000000-0000-0000-0000-000000000002","Unrecognized":42
                }}]}
                """);
            var before = File.ReadAllBytes(path);
            await Assert.ThrowsAsync<InvalidDataException>(_scope.Resolve<IValidationOptionsService>().Encrypt);
            CollectionAssert.AreEqual(before, File.ReadAllBytes(path));
        }

        [TestMethod]
        public async Task ValidationMigrationDoesNotReusePreviouslyLoadedData()
        {
            var path = Path.Combine(_directory, "validation.json");
            var service = _scope.Resolve<IValidationOptionsService>();
            File.WriteAllText(path, JsonSerializer.Serialize(
                [new GlobalValidationPluginOptions { ValidationPluginOptions = new SelfHostingOptions() }],
                _scope.Resolve<WacsJson>().ListGlobalValidationPluginOptions));
            await service.Encrypt();
            var before = File.ReadAllBytes(path);
            using (File.Open(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                await Assert.ThrowsAsync<InvalidDataException>(service.Encrypt);
            }
            CollectionAssert.AreEqual(before, File.ReadAllBytes(path));
            File.WriteAllText(path, "[");
            await Assert.ThrowsAsync<InvalidDataException>(service.Encrypt);
            Assert.AreEqual("[", File.ReadAllText(path));
            File.Delete(path);
            await service.Encrypt();
            Assert.IsFalse(File.Exists(path));
        }

        [TestMethod]
        public async Task ValidationSettingsFileIsRestrictedOnItsNextWrite()
        {
            var path = Path.Combine(_directory, "validation.json");
            var data = new GlobalValidationPluginOptionsCollection
            {
                Options = [new GlobalValidationPluginOptions { Priority = 1, Pattern = "*.example.com", ValidationPluginOptions = new SelfHostingOptions() }]
            };
            var content = JsonSerializer.Serialize(data, _scope.Resolve<WacsJson>().GlobalValidationPluginOptionsCollection);
            File.WriteAllText(path, content);
            Widen(path);
            await _scope.Resolve<IValidationOptionsService>().Encrypt();
            AssertOwnerOnly(path);
            Assert.AreEqual(1, JsonSerializer.Deserialize(File.ReadAllText(path), _scope.Resolve<WacsJson>().GlobalValidationPluginOptionsCollection)!.Options!.Count);
        }

        [TestMethod]
        public async Task CachedOrderIsOnlyAccessibleToTheOwner()
        {
            var manager = _scope.Resolve<OrderManager>();
            await manager.SaveOrder(new AcmeOrderDetails(new AcmeOrder()), "fresh");
            AssertOwnerOnly(Path.Combine(_directory, "Orders", "fresh.order.json"));

            var existing = Path.Combine(_directory, "Orders", "existing.order.json");
            File.WriteAllText(existing, "{}");
            Widen(existing);
            await manager.SaveOrder(new AcmeOrderDetails(new AcmeOrder()), "existing");
            AssertOwnerOnly(existing);
        }

        [TestMethod]
        public async Task RenewalLockFileIsOnlyAccessibleToTheOwner()
        {
            using (var guard = await RenewalLock.AcquireAsync(_directory, TimeSpan.Zero))
            {
                Assert.IsNotNull(guard);
            }
            AssertOwnerOnly(Path.Combine(_directory, RenewalLock.FileName));
        }
    }
}

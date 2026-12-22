// Modified by the FastACME project from simple-acme.
using Autofac;
using Autofac.Core;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using PKISharp.WACS.Clients.IIS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Installation;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.InstallationPlugins;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Encryption;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Mock.Clients;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Tasks;
using Net = System.Security.Cryptography.X509Certificates;

namespace PKISharp.WACS.UnitTests.Tests.InstallationPluginTests
{
    [OSCondition(OperatingSystems.Windows)]
    [SupportedOSPlatform("windows")]
    [TestClass]
    public class IISTests
    {
        private readonly Mock.Services.LogService log;
        private readonly MockIISClient iis;
        private readonly PluginService plugins;

        public IISTests()
        {
            log = new Mock.Services.LogService(false);
            iis = new MockIISClient(log);
            plugins = new PluginService(log, new MockAssemblyService(log));
        }

        private IISOptionsFactory CreateFactory(params string[] args)
        {
            var parser = new ArgumentsParser(log, new MockAssemblyService(log), args);
            var input = new Mock.Services.InputService([]);
            var secretService = new SecretServiceManager(MockContainer.TestScope(), input, plugins, log);
            var psFactory = new ProtectedStringFactory(new MockProtector(), log);
            var argsInput = new ArgumentsInputService(log, parser, input, secretService, psFactory);
            var target = new Target(new DnsIdentifier("test.example.com")) { Parts = { new TargetPart([new DnsIdentifier("test.example.com")]) { SiteId = 1, SiteType = IISSiteType.Web } } };
            return new IISOptionsFactory(iis, target, argsInput);
        }

        [TestMethod]
        public async Task BindingFlagsOmitted()
        {
            var factory = CreateFactory();
            var options = await factory.Default();
            Assert.IsNotNull(options);
            Assert.IsNull(options.BindingFlags);
        }

        [TestMethod]
        [DataRow("DisableHTTP2", new[] { "disablehttp2" })]
        [DataRow("disablehttp2", new[] { "disablehttp2" })]
        [DataRow("DisableHTTP2,DisableTLS13", new[] { "disablehttp2", "disabletls13" })]
        [DataRow("DisableHTTP2, DisableTLS13, NegotiateClientCert", new[] { "disablehttp2", "disabletls13", "negotiateclientcert" })]
        [DataRow("None", new[] { "none" })]
        public async Task BindingFlagsValid(string flagArg, string[] expected)
        {
            var factory = CreateFactory("--iisbindingflags", flagArg);
            var options = await factory.Default();
            Assert.IsNotNull(options);
            Assert.IsNotNull(options.BindingFlags);
            CollectionAssert.AreEqual(expected, options.BindingFlags);
        }

        [TestMethod]
        [DataRow("NotAFlag")]
        [DataRow("Sni")]
        [DataRow("CentralCertStore")]
        [DataRow("OptionalFlags")]
        [DataRow("IIS10_Flags")]
        [DataRow("4")]
        [DataRow(",")]
        [DataRow("DisableHTTP2,NotAFlag")]
        public async Task BindingFlagsInvalid(string flagArg)
        {
            var factory = CreateFactory("--iisbindingflags", flagArg);
            _ = await Assert.ThrowsAsync<Exception>(factory.Default);
        }

        [TestMethod]
        public void DescribeBindingFlags()
        {
            var factory = CreateFactory();
            var withFlags = new IISOptions
            {
                BindingFlags = ["disablehttp2", "disabletls13"]
            };
            var described = factory.Describe(withFlags).ToList();
            Assert.IsTrue(described.Any(d => d.Item1.ArgumentName == "iisbindingflags" && d.Item2 is List<string> l && l.SequenceEqual(["disablehttp2", "disabletls13"])));

            var withoutFlags = new IISOptions();
            var describedEmpty = factory.Describe(withoutFlags).ToList();
            Assert.IsTrue(describedEmpty.Any(d => d.Item1.ArgumentName == "iisbindingflags" && d.Item2 == null));
        }

        [TestMethod]
        public void JsonRoundTrip()
        {
            var builder = new ContainerBuilder();
            var assembly = new AssemblyService(log);
            var plugin = new PluginService(log, assembly);
            _ = builder.RegisterType<MockSettingsService>().As<ISettings>().SingleInstance();
            _ = builder.RegisterInstance(assembly).As<AssemblyService>().SingleInstance();
            _ = builder.RegisterInstance(log).As<ILogService>().SingleInstance();
            _ = builder.RegisterType<FtpJson>();
            _ = builder.RegisterType<AcmeJson>();
            _ = builder.RegisterType<ProtectedStringFactory>().SingleInstance();
            _ = builder.RegisterType<MockProtector>().As<IProtector>().SingleInstance();
            _ = builder.RegisterInstance(plugin).As<IPluginService>().SingleInstance();
            _ = builder.Register(c => (ISharingLifetimeScope)c.Resolve<ILifetimeScope>()).As<ISharingLifetimeScope>().ExternallyOwned();
            WacsJson.Configure(builder);
            using var scope = builder.Build();
            var wacsJson = scope.Resolve<WacsJson>();
            var original = new Renewal
            {
                Id = "test-iis-flags",
                TargetPluginOptions = new Plugins.TargetPlugins.ManualOptions { CommonName = "test.example.com", AlternativeNames = ["test.example.com"] },
                ValidationPluginOptions = new Plugins.ValidationPlugins.Any.NullOptions(),
                InstallationPluginOptions =
                [
                    new IISOptions
                    {
                        SiteId = 1,
                        BindingFlags = ["disablehttp2", "disablequic"]
                    }
                ]
            };
            var json = JsonSerializer.Serialize(original, wacsJson.Renewal);
            var roundTripped = JsonSerializer.Deserialize(json, wacsJson.Renewal);
            Assert.IsNotNull(roundTripped);
            var parsedOptions = roundTripped.InstallationPluginOptions.FirstOrDefault() as IISOptions;
            Assert.IsNotNull(parsedOptions);
            Assert.IsNotNull(parsedOptions.BindingFlags);
            CollectionAssert.AreEqual(new[] { "disablehttp2", "disablequic" }, parsedOptions.BindingFlags);
        }

        [TestMethod]
        public async Task InstallAppliesPerRenewalBindingFlags()
        {
            var settings = new MockSettingsService(new Settings
            {
                Installation = new InstallationSettings
                {
                    IIS = new IISSettings { BindingFlags = ["DisableLegacyTLS"] }
                }
            });
            var target = new Target(new DnsIdentifier("test.example.com"))
            {
                Parts =
                {
                    new TargetPart([new DnsIdentifier("test.example.com")])
                    {
                        SiteId = 1,
                        SiteType = IISSiteType.Web
                    }
                }
            };
            var options = new IISOptions
            {
                SiteId = 1,
                BindingFlags = ["disablehttp2", "disabletls13"]
            };
            IInstallationPlugin installer = new IIS(options, iis, settings, log, target);
            var storeInfo = new Dictionary<Type, StoreInfo>
            {
                { typeof(CertificateStore), new StoreInfo { Path = "WebHosting" } }
            };
            var cert = new MockCertificateInfo([0x01, 0x02], [new DnsIdentifier("test.example.com")]);
            var result = await installer.Install(storeInfo, cert, null);
            Assert.IsTrue(result);

            var site = iis.GetSite(1);
            var httpsBinding = site.Bindings.FirstOrDefault(b => b.Protocol == "https" && b.Host == HostName.Parse("test.example.com"));
            Assert.IsNotNull(httpsBinding);
            Assert.AreEqual(SSLFlags.Sni | SSLFlags.DisableHTTP2 | SSLFlags.DisableTLS13, httpsBinding.SSLFlags);
        }

        [TestMethod]
        public async Task InstallNoneOverridesSettingsBindingFlags()
        {
            var settings = new MockSettingsService(new Settings
            {
                Installation = new InstallationSettings
                {
                    IIS = new IISSettings { BindingFlags = ["DisableHTTP2"] }
                }
            });
            var target = new Target(new DnsIdentifier("test.example.com"))
            {
                Parts =
                {
                    new TargetPart([new DnsIdentifier("test.example.com")])
                    {
                        SiteId = 1,
                        SiteType = IISSiteType.Web
                    }
                }
            };
            var options = new IISOptions
            {
                SiteId = 1,
                BindingFlags = ["none"]
            };
            IInstallationPlugin installer = new IIS(options, iis, settings, log, target);
            var storeInfo = new Dictionary<Type, StoreInfo>
            {
                { typeof(CertificateStore), new StoreInfo { Path = "WebHosting" } }
            };
            var cert = new MockCertificateInfo([0x01, 0x02], [new DnsIdentifier("test.example.com")]);
            var result = await installer.Install(storeInfo, cert, null);
            Assert.IsTrue(result);

            var site = iis.GetSite(1);
            var httpsBinding = site.Bindings.FirstOrDefault(b => b.Protocol == "https" && b.Host == HostName.Parse("test.example.com"));
            Assert.IsNotNull(httpsBinding);
            Assert.AreEqual(SSLFlags.Sni, httpsBinding.SSLFlags);
        }

        [TestMethod]
        public async Task InstallFallsBackToSettingsWhenOptionOmitted()
        {
            var settings = new MockSettingsService(new Settings
            {
                Installation = new InstallationSettings
                {
                    IIS = new IISSettings { BindingFlags = ["DisableHTTP2"] }
                }
            });
            var target = new Target(new DnsIdentifier("test.example.com"))
            {
                Parts =
                {
                    new TargetPart([new DnsIdentifier("test.example.com")])
                    {
                        SiteId = 1,
                        SiteType = IISSiteType.Web
                    }
                }
            };
            var options = new IISOptions { SiteId = 1 };
            IInstallationPlugin installer = new IIS(options, iis, settings, log, target);
            var storeInfo = new Dictionary<Type, StoreInfo>
            {
                { typeof(CertificateStore), new StoreInfo { Path = "WebHosting" } }
            };
            var cert = new MockCertificateInfo([0x01, 0x02], [new DnsIdentifier("test.example.com")]);
            var result = await installer.Install(storeInfo, cert, null);
            Assert.IsTrue(result);

            var site = iis.GetSite(1);
            var httpsBinding = site.Bindings.FirstOrDefault(b => b.Protocol == "https" && b.Host == HostName.Parse("test.example.com"));
            Assert.IsNotNull(httpsBinding);
            Assert.AreEqual(SSLFlags.Sni | SSLFlags.DisableHTTP2, httpsBinding.SSLFlags);
        }

        [TestMethod]
        public async Task FailedBindingFailsInstallationButLaterBindingsAreAttempted()
        {
            var client = new FailingIISClient(log);
            var first = new DnsIdentifier("test.example.com");
            var second = new DnsIdentifier("alt.example.com");
            var target = new Target(first)
            {
                Parts = { new TargetPart([first, second]) { SiteId = 1, SiteType = IISSiteType.Web } }
            };
            IInstallationPlugin installer = new IIS(new IISOptions(), client, new MockSettingsService(), log, target);
            var stores = new Dictionary<Type, StoreInfo> { [typeof(CertificateStore)] = new() { Path = "WebHosting" } };

            var result = await installer.Install(stores, new MockCertificateInfo([1], [first, second]), null);

            Assert.IsTrue(client.GetSite(1).Bindings.Any(b => b.Secure && b.Host == second.Host));
            Assert.IsFalse(result);
        }

        private static Dictionary<Type, StoreInfo> Stores => new()
        {
            [typeof(CertificateStore)] = new() { Path = "WebHosting" }
        };

        [TestMethod]
        public async Task MissingExplicitDestinationFailsBeforeUpdatingUnrelatedSites()
        {
            var name = new DnsIdentifier("test.example.com");
            var previous = new MockCertificateInfo([1], [name]);
            iis.MockSites = [iis.GetSite(1)];
            iis.GetSite(1).Bindings.Add(new MockBinding(new BindingOptions(
                host: name.Host, thumbprint: previous.GetHash(), store: "WebHosting")));
            IInstallationPlugin installer = new IIS(new() { SiteId = 2 }, iis,
                new MockSettingsService(), log, new Target(name));

            Assert.IsFalse(await installer.Install(Stores, new MockCertificateInfo([2], [name]), previous));
            CollectionAssert.AreEqual(previous.GetHash(), iis.GetSite(1).Bindings.Single(b => b.Secure).CertificateHash!.ToArray());
        }

        [TestMethod]
        public async Task DuplicateOnAnotherSiteDoesNotConfirmExplicitDestination()
        {
            var name = new DnsIdentifier("test.example.com");
            var cert = new MockCertificateInfo([2], [name]);
            iis.GetSite(1).Bindings.Add(new MockBinding(new BindingOptions(
                host: name.Host, thumbprint: cert.GetHash(), store: "WebHosting")));
            IInstallationPlugin installer = new IIS(new() { SiteId = 2 }, iis,
                new MockSettingsService(), log, new Target(name));

            Assert.IsFalse(await installer.Install(Stores, cert, null));
            Assert.IsFalse(iis.GetSite(2).Bindings.Any(b => b.Secure));
        }

        [TestMethod]
        public async Task ExplicitDestinationCreatesBindingWithoutChangingSourceMetadata()
        {
            var name = new DnsIdentifier("test.example.com");
            var target = new Target(name);
            target.Parts[0].SiteId = 1;
            target.Parts[0].SiteType = IISSiteType.Web;
            var cert = new MockCertificateInfo([2], [name]);
            IInstallationPlugin installer = new IIS(new() { SiteId = 2 }, iis, new MockSettingsService(), log, target);

            Assert.IsTrue(await installer.Install(Stores, cert, null));
            Assert.IsFalse(iis.GetSite(1).Bindings.Any(b => b.Secure));
            var binding = iis.GetSite(2).Bindings.Single(b => b.Secure);
            Assert.AreEqual(name.Host, binding.Host);
            CollectionAssert.AreEqual(cert.GetHash(), binding.CertificateHash!.ToArray());
            Assert.AreEqual(1L, target.Parts[0].SiteId);
            Assert.IsTrue(await installer.Install(Stores, cert, cert));
            Assert.AreEqual(1, iis.GetSite(2).Bindings.Count(b => b.Secure));
        }

        [TestMethod]
        public async Task ExplicitDestinationStillUpdatesLinkedBindingsOnOtherSites()
        {
            var name = new DnsIdentifier("test.example.com");
            var target = new Target(name);
            target.Parts[0].SiteId = 1;
            target.Parts[0].SiteType = IISSiteType.Web;
            var previous = new MockCertificateInfo([1], [name]);
            var current = new MockCertificateInfo([2], [name]);
            iis.GetSite(1).Bindings.Add(new MockBinding(new BindingOptions(
                host: name.Host, port: 8443, thumbprint: previous.GetHash(), store: "WebHosting")));
            IInstallationPlugin installer = new IIS(new() { SiteId = 2 }, iis, new MockSettingsService(), log, target);

            Assert.IsTrue(await installer.Install(Stores, current, previous));
            foreach (var site in iis.Sites)
            {
                var binding = site.Bindings.Single(b => b.Secure);
                Assert.AreEqual(site.Id == 1 ? 8443 : 443, binding.Port);
                CollectionAssert.AreEqual(current.GetHash(), binding.CertificateHash!.ToArray());
            }
        }

        [TestMethod]
        public async Task NewBindingDestinationDoesNotRedirectExistingNameMatches()
        {
            var name = new DnsIdentifier("test.example.com");
            var target = new Target(name);
            target.Parts[0].SiteId = 1;
            target.Parts[0].SiteType = IISSiteType.Web;
            var current = new MockCertificateInfo([2], [name]);
            iis.GetSite(1).Bindings.Add(new MockBinding(new BindingOptions(
                host: name.Host, port: 8443, thumbprint: new byte[] { 1 }, store: "WebHosting")));
            iis.GetSite(2).Bindings.Add(new MockBinding(new BindingOptions(
                host: name.Host, port: 9443, thumbprint: new byte[] { 3 }, store: "WebHosting")));
            IInstallationPlugin installer = new IIS(new() { SiteId = 2 }, iis, new MockSettingsService(), log, target);

            Assert.IsTrue(await installer.Install(Stores, current, null));
            CollectionAssert.AreEqual(current.GetHash(), iis.GetSite(1).Bindings.Single(b => b.Port == 8443).CertificateHash!.ToArray());
            CollectionAssert.AreEqual(current.GetHash(), iis.GetSite(2).Bindings.Single(b => b.Port == 443).CertificateHash!.ToArray());
            CollectionAssert.AreEqual(new byte[] { 3 }, iis.GetSite(2).Bindings.Single(b => b.Port == 9443).CertificateHash!.ToArray());
        }

        [TestMethod]
        public async Task LostBindingAfterCommitFailsInstallation()
        {
            var name = new DnsIdentifier("test.example.com");
            IInstallationPlugin installer = new IIS(new() { SiteId = 1 }, new LostBindingClient(log),
                new MockSettingsService(), log, new Target(name));

            Assert.IsFalse(await installer.Install(Stores, new MockCertificateInfo([2], [name]), null));
        }

        private sealed class LostBindingClient(ILogService log) : MockIISClient(log), IIISClient
        {
            void IIISClient.Refresh() => GetSite(1).Bindings.RemoveAll(b => b.Secure);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public void CleanupChecksConfiguredCertificatesEvenWhenSiteIsStopped(bool anotherSiteRunning)
        {
            var client = new StoppedSiteClient(log);
            client.MockSites = anotherSiteRunning ? [client.GetSite(1)] : [];
            Assert.IsFalse(client.Sites.Any(s => s.Bindings.Any(b => b.Secure)));
            Assert.IsTrue(CertificateStore.IsBoundInIIS(client, "AB", "WebHosting"));
            Assert.IsTrue(CertificateStore.IsBoundInIIS(client, "cd", "My"));
            Assert.IsFalse(CertificateStore.IsBoundInIIS(client, "AB", "My"));
            Assert.IsFalse(CertificateStore.IsBoundInIIS(client, "EF", "WebHosting"));
        }

        private sealed class StoppedSiteClient(ILogService log) : MockIISClient(log), IIISClient
        {
            IEnumerable<IISCertificateBinding> IIISClient.GetConfiguredCertificates() =>
                [new("ab", "webhosting"), new("CD", null)];
        }

        [TestMethod]
        [DataRow("192.0.2.10")]
        [DataRow("2001:db8::1")]
        public async Task ManualIpCreatesHttpsBindingOnSelectedSite(string value)
        {
            var ip = new IpIdentifier(value);
            var target = new Target(ip);
            var cert = new MockCertificateInfo([2], [ip]);
            IInstallationPlugin installer = new IIS(new() { SiteId = 1 }, iis, new MockSettingsService(), log, target);

            Assert.IsTrue(await installer.Install(Stores, cert, null));
            var binding = iis.GetSite(1).Bindings.Single(b => b.Secure);
            Assert.AreEqual(value, binding.IP);
            Assert.AreEqual(443, binding.Port);
            Assert.IsTrue(binding.Host.IsEmpty);
            Assert.AreEqual(SSLFlags.None, binding.SSLFlags);
            CollectionAssert.AreEqual(cert.GetHash(), binding.CertificateHash!.ToArray());
            Assert.IsNull(target.Parts[0].SiteId);
        }

        [TestMethod]
        public async Task CentralSslRejectsCertificateWithoutDnsNames()
        {
            var root = Directory.CreateTempSubdirectory("fastacme-central-");
            try
            {
                using var scope = MockContainer.TestScope();
                var store = new CentralSsl(log, new MockSettingsService(), new() { Path = root.FullName }, scope.Resolve<SecretServiceManager>());
                var ip = new IpIdentifier("192.0.2.10");
                var input = Certificate(root, ip);
                var order = new Order(new Renewal(), new Target(ip));

                var error = await Assert.ThrowsAsync<InvalidOperationException>(() => store.Save(input, order));
                StringAssert.Contains(error.Message, "DNS");
                Assert.AreEqual(1, root.GetFiles().Length);
            }
            finally
            {
                root.Delete(true);
            }
        }

        private static CertificateInfoCache Certificate(DirectoryInfo root, Identifier identifier)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new Net.CertificateRequest($"CN={identifier.Value}", key, HashAlgorithmName.SHA256);
            var names = new Net.SubjectAlternativeNameBuilder();
            if (identifier is IpIdentifier)
            {
                names.AddIpAddress(IPAddress.Parse(identifier.Value));
            }
            else
            {
                names.AddDnsName(identifier.Value);
            }
            request.CertificateExtensions.Add(names.Build());
            var now = DateTimeOffset.UtcNow;
            using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            var path = Path.Combine(root.FullName, "source.pfx");
            File.WriteAllBytes(path, certificate.Export(Net.X509ContentType.Pfx, "test"));
            return new CertificateInfoCache(new FileInfo(path), "test");
        }

        [TestMethod]
        public async Task FailedSecondStoreRetryReconcilesFtpWithCachedLeaf()
        {
            var root = Directory.CreateTempSubdirectory("fastacme-ftp-");
            try
            {
                using var scope = MockContainer.TestScope();
                var settings = new MockSettingsService();
                var name = new DnsIdentifier("ftp.example.test");
                var order = new Order(new Renewal(), new Target(name));
                var next = Certificate(root, name);
                var first = new PfxFile(log, settings, new() { Path = root.FullName }, scope.Resolve<SecretServiceManager>());
                var second = new P7bFile(log, settings, new() { Path = root.FullName });
                var blocked = root.CreateSubdirectory(name.Value + ".p7b");
                var live = new IISCertificateBinding("01", "WebHosting");
                var pending = live;
                var changes = new IISFtpBindingUpdater(log,
                    () => [new(3, "ftp", live, binding => pending = binding)],
                    () => live = pending);

                Assert.IsNotNull(await first.Save(next, order));
                var error = await Assert.ThrowsAsync<Exception>(() => second.Save(next, order));
                Assert.IsTrue(error is IOException or UnauthorizedAccessException);
                Assert.AreEqual("01", live.Thumbprint);

                blocked.Delete();
                var cached = new CertificateInfoCache(next.CacheFile, "test");
                Assert.IsNotNull(await first.Save(cached, order));
                Assert.IsNotNull(await second.Save(cached, order));
                var desired = new IISCertificateBinding(cached.Thumbprint, "WebHosting");
                var retry = changes.Update(3, desired, cached.Thumbprint);
                Assert.IsFalse(retry.Failed);
                Assert.AreEqual(1, retry.TouchedBindings);
                Assert.AreEqual(desired, live);
                Assert.AreEqual(0, changes.Update(3, desired, cached.Thumbprint).TouchedBindings);
            }
            finally
            {
                root.Delete(true);
            }
        }

        [TestMethod]
        public void FtpRetryChecksStoreAndReadsBackCommittedState()
        {
            var live = new IISCertificateBinding("02", "My");
            var desired = new IISCertificateBinding("02", "WebHosting");
            var changes = new IISFtpBindingUpdater(log,
                () => [new(3, "ftp", live, _ => { }), new(null, "default", live, _ => Assert.Fail("Touched default"))],
                () => { });

            var result = changes.Update(3, desired, "02");
            Assert.IsTrue(result.Failed);
            Assert.AreEqual(1, result.TouchedBindings);
            Assert.IsTrue(changes.Update(4, desired, "02").Failed);
        }

        [TestMethod]
        public async Task UnconfirmedFtpRetryFailsInstallation()
        {
            var name = new DnsIdentifier("ftp.example.test");
            var target = new Target(name);
            target.Parts[0].SiteId = 3;
            target.Parts[0].SiteType = IISSiteType.Ftp;
            var retry = new MockCertificateInfo([2], [name]);
            IInstallationPlugin installer = new IIS(new(), new FailingFtpClient(log), new MockSettingsService(), log, target);

            Assert.IsFalse(await installer.Install(Stores, retry, retry));
        }

        private sealed class FailingFtpClient(ILogService log) : MockIISClient(log), IIISClient
        {
            IISBindingUpdaterContext IIISClient.UpdateFtpSite(long? id, string? store, ICertificateInfo current, ICertificateInfo? previous) =>
                new() { Failed = true };
        }

        private sealed class FailingIISClient(ILogService log) : MockIISClient(log), IIISClient<MockSite, MockBinding>
        {
            IIISBinding IIISClient<MockSite, MockBinding>.AddBinding(MockSite site, BindingOptions options) =>
                options.Host == HostName.Parse("test.example.com")
                    ? throw new InvalidOperationException("Binding rejected")
                    : AddBinding(site, options);
        }

        private sealed class MockCertificateInfo(byte[] hash, IEnumerable<Identifier> sanNames) : ICertificateInfo
        {
            public PfxWrapper Collection => throw new NotImplementedException();
            public X509Certificate Leaf => throw new NotImplementedException();
            public IEnumerable<X509Certificate> Intermediates => [];
            public X509Certificate? Root => null;
            public AsymmetricKeyParameter? PrivateKey => null;
            public DnsIdentifier? CommonName => sanNames.OfType<DnsIdentifier>().FirstOrDefault();
            public IEnumerable<Identifier> SanNames => sanNames;
            public string FriendlyName => "Mock";
            public byte[] GetHash() => hash;
            public string Thumbprint => Convert.ToHexString(hash);
        }
    }
}

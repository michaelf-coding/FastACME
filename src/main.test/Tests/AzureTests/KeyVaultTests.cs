using Autofac;
using Azure;
using Azure.Identity;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Csr;
using PKISharp.WACS.Configuration.Settings.Types.Secrets;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Azure.Common;
using PKISharp.WACS.Plugins.Base;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.SecretPlugins;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.AzureTests
{
    [TestClass]
    public sealed class KeyVaultTests
    {
        private readonly Mock.Services.LogService _log = new();
        private readonly Vault _vault = new();
        private readonly KeyVaultOptions _store = new() { TenantId = "tenant", ClientId = "client", VaultName = "vault" };

        [TestInitialize]
        public void Initialize() =>
            _store.Secret = new ProtectedStringFactory(new Mock.Services.MockProtector(), _log).Protect("secret");

        [TestCleanup]
        public void Cleanup() => _vault.Dispose();

        private static Target Names(params string[] names) =>
            new([.. names.Select(Identifier (x) => IPAddress.TryParse(x, out var ip) ? new IpIdentifier(ip) : new DnsIdentifier(x))]);

        private Order Order(Target target, KeyVaultCsrOptions? csr = null) => new(new Renewal
        {
            CsrPluginOptions = csr ?? new(),
            StorePluginOptions = [_store],
            FriendlyName = "[Manual] *.example.test"
        }, target);

        private async Task<byte[]> Request(Order order, Settings? settings = null)
        {
            using var scope = MockContainer.TestScope(settings: settings);
            using var execution = scope.BeginLifetimeScope(builder =>
            {
                builder.RegisterInstance(new Proxy(_vault)).As<IProxyService>();
                builder.RegisterInstance(order.Renewal);
            });
            // Same scope as used for a renewal
            using var orderScope = execution.Resolve<IAutofacBuilder>().Order(execution, order);
            var plugin = orderScope.Resolve<PluginBackend<ICsrPlugin, IPluginCapability, CsrPluginOptions>>().Backend;
            var csr = await plugin.GenerateCsr(order.Target, null);
            Assert.IsNull(await plugin.GetKeys());
            return csr.GetDerEncoded();
        }

        private async Task<StoreInfo?> Save(ICertificateInfo certificate, Order order)
        {
            using var scope = MockContainer.TestScope();
            return await new KeyVault(_store, scope.Resolve<SecretServiceManager>(), new Proxy(_vault), _log).Save(certificate, order);
        }

        [TestMethod]
        [DataRow(null, "RSA", 3072)]
        [DataRow("rsa-hsm", "RSA-HSM", 3072)]
        [DataRow("ec", "EC", 384)]
        [DataRow("ec-hsm", "EC-HSM", 384)]
        public async Task KeyStaysInTheVault(string? keyType, string expectedType, int size)
        {
            var order = Order(Names("www.example.test", "münchen.example.test", "192.0.2.1", "2001:db8::1"), new() { KeyType = keyType });
            var csr = await Request(order);

            var policy = _vault.Policy!;
            Assert.AreEqual(expectedType, (string?)policy["key_props"]!["kty"]);
            Assert.IsFalse((bool?)policy["key_props"]!["exportable"]);
            Assert.IsFalse((bool?)policy["key_props"]!["reuse_key"]);
            Assert.AreEqual("Unknown", (string?)policy["issuer"]!["name"]);
            Assert.AreEqual("CN=www.example.test", (string?)policy["x509_props"]!["subject"]);
            Assert.AreEqual(size, _vault.KeySize);

            // Complete the certificate and repeat, as after a failed installation
            var certificate = Issue(csr);
            Assert.IsNull(certificate.PrivateKey);
            var info = await Save(certificate, order);
            Assert.AreEqual("Manual-wildcard-example-test", info?.Name);
            Assert.AreEqual(2, _vault.Merged.Count);
            CollectionAssert.AreEqual(certificate.Leaf.GetEncoded(), _vault.Merged[0]);
            await Save(certificate, order);
            Assert.AreEqual(1, _vault.Requests.Count(x => x.EndsWith("/merge", StringComparison.Ordinal)));
        }

        [TestMethod]
        public async Task PassesKeyOptions()
        {
            var order = Order(Names("www.example.test"), new() { Exportable = true, ReusePrivateKey = true });
            await Request(order, new Settings { Csr = new CsrSettings { Rsa = new RsaSettings { KeyBits = 2048 } } });
            Assert.IsTrue((bool?)_vault.Policy!["key_props"]!["exportable"]);
            Assert.IsTrue((bool?)_vault.Policy!["key_props"]!["reuse_key"]);
            Assert.AreEqual(2048, _vault.KeySize);
        }

        [TestMethod]
        public async Task ContinuesOwnPendingRequest()
        {
            var first = await Request(Order(Names("www.example.test", "example.test", "192.0.2.1")));
            var second = await Request(Order(Names("www.example.test", "example.test", "192.0.2.1")));
            CollectionAssert.AreEqual(first, second);
            Assert.AreEqual(1, _vault.Requests.Count(x => x.EndsWith("/create", StringComparison.Ordinal)));

            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => Request(Order(Names("other.example.test"))));
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
                Request(Order(Names("www.example.test", "example.test", "192.0.2.1"), new() { KeyType = "ec" })));
            Assert.AreEqual(1, _vault.Requests.Count(x => x.EndsWith("/create", StringComparison.Ordinal)));
        }

        [TestMethod]
        public async Task RequiresTheStoreAndSupportedKeys()
        {
            var order = Order(Names("www.example.test"));
            order.Renewal.StorePluginOptions = [new PfxFileOptions()];
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => Request(order));

            order = Order(Names("www.example.test"));
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
                Request(order, new Settings { Csr = new CsrSettings { Rsa = new RsaSettings { KeyBits = 1024 } } }));
            order = Order(Names("www.example.test"), new() { KeyType = "ec" });
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
                Request(order, new Settings { Csr = new CsrSettings { Ec = new EcSettings { CurveName = "brainpoolP256r1" } } }));
            Assert.IsEmpty(_vault.Requests);
        }

        [TestMethod]
        public async Task MergeWithoutPendingRequestFails()
        {
            using var key = ECDsa.Create();
            var request = new CertificateRequest("CN=www.example.test", key, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("www.example.test");
            request.CertificateExtensions.Add(names.Build());
            await Assert.ThrowsAsync<RequestFailedException>(() => Save(Issue(request.CreateSigningRequest()), Order(Names("www.example.test"))));
        }

        [TestMethod]
        public void OptionsSurviveSerialization()
        {
            using var container = MockContainer.TestScope();
            using var scope = container.BeginLifetimeScope(builder =>
            {
                WacsJson.Configure(builder);
                builder.RegisterType<KeyVaultCsrJson>();
            });
            var plugin = scope.Resolve<IPluginService>().GetPlugin(new KeyVaultCsrOptions());
            Assert.AreEqual(typeof(KeyVaultCsr), plugin.Backend);
            var json = JsonSerializer.Serialize<CsrPluginOptions>(
                new KeyVaultCsrOptions { Plugin = plugin.Id.ToString(), KeyType = "ec", Exportable = true, ReusePrivateKey = true },
                scope.Resolve<WacsJson>().CsrPluginOptions);
            Assert.DoesNotContain("ExternalKey", json);
            var read = JsonSerializer.Deserialize(json, scope.Resolve<WacsJson>().CsrPluginOptions) as KeyVaultCsrOptions;
            Assert.AreEqual("ec", read?.KeyType);
            Assert.IsTrue(read?.Exportable);
            Assert.IsTrue(read?.ReusePrivateKey);
            Assert.IsTrue(read?.ExternalKey);
        }

        [TestMethod]
        [DataRow("--keyvaultkeytype EC --keyvaultexportable --reuse-privatekey", "ec", true)]
        [DataRow("--verbose", null, null)]
        [DataRow("--keyvaultkeytype rsa", null, null)]
        public async Task ReadsArguments(string commandLine, string? keyType, bool? exportable)
        {
            using var scope = MockContainer.TestScope(commandLine: commandLine);
            var options = await new KeyVaultCsrOptionsFactory(scope.Resolve<ArgumentsInputService>()).Default();
            Assert.AreEqual(keyType, options?.KeyType);
            Assert.AreEqual(exportable, options?.Exportable);
            Assert.AreEqual(exportable, options?.ReusePrivateKey);
        }

        [TestMethod]
        [DataRow("--keyvaultkeytype dsa")]
        [DataRow("--ocsp-must-staple")]
        public async Task RejectsUnsupportedArguments(string commandLine)
        {
            using var scope = MockContainer.TestScope(commandLine: commandLine);
            var factory = new KeyVaultCsrOptionsFactory(scope.Resolve<ArgumentsInputService>());
            await Assert.ThrowsAsync<Exception>(factory.Default);
        }

        [TestMethod]
        [DataRow("vault", null, "https://vault.vault.azure.net/")]
        [DataRow("vault", "AzureCloud", "https://vault.vault.azure.net/")]
        [DataRow("vault", "AzureChinaCloud", "https://vault.vault.azure.cn/")]
        [DataRow("vault", "AzureUSGovernment", "https://vault.vault.usgovcloudapi.net/")]
        [DataRow("https://vault.vault.azure.net/secrets/", null, "https://vault.vault.azure.net/")]
        public void FindsTheVault(string vault, string? environment, string expected) =>
            Assert.AreEqual(new Uri(expected), AzureEnvironments.VaultUri(vault, environment));

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow("evil.example.test/")]
        [DataRow("http://vault.vault.azure.net")]
        [DataRow("https://user@vault.vault.azure.net")]
        public void RejectsInvalidVault(string? vault) =>
            Assert.ThrowsExactly<InvalidOperationException>(() => AzureEnvironments.VaultUri(vault, null));

        [TestMethod]
        [DataRow("my-certificate", "my-certificate")]
        [DataRow("[Manual] *.example.test", "Manual-wildcard-example-test")]
        [DataRow("--a..b--", "--a-b")]
        public void CertificateNameIsValid(string configured, string expected)
        {
            _store.CertificateName = configured;
            Assert.AreEqual(expected, KeyVaultHelpers.CertificateName(_store, Order(Names("www.example.test"))));
            _store.CertificateName = new string('a', 200);
            Assert.AreEqual(127, KeyVaultHelpers.CertificateName(_store, Order(Names("www.example.test"))).Length);
            _store.CertificateName = "[...]";
            Assert.ThrowsExactly<InvalidOperationException>(() => KeyVaultHelpers.CertificateName(_store, Order(Names("www.example.test"))));
        }

        private (KeyVaultSecretProvider Provider, ILifetimeScope Scope) Secrets(KeyVaultSecretsSettings settings, Func<KeyVaultSecretProvider, Task>? beforeClient = null)
        {
            var scope = MockContainer.TestScope();
            KeyVaultSecretProvider? provider = null;
            provider = new KeyVaultSecretProvider(_log,
                new Mock.Services.MockSettingsService(new Settings { Secrets = new SecretsSettings { KeyVault = settings } }),
                new Proxy(_vault, () => beforeClient?.Invoke(provider!) ?? Task.CompletedTask),
                scope.Resolve<ProtectedStringFactory>(),
                scope.Resolve<SecretServiceManager>());
            return (provider, scope);
        }

        [TestMethod]
        public async Task ReadsSecrets()
        {
            var (provider, scope) = Secrets(new() { VaultName = "vault", TenantId = "tenant", ClientId = "client", ClientSecret = "secret" });
            using (scope)
            {
                Assert.AreEqual("keyvault", provider.Prefix);
                Assert.AreEqual("value", await provider.GetSecret("known"));
                Assert.IsNull(await provider.GetSecret("missing"));
                Assert.IsNull(await provider.GetSecret(""));
                await Assert.ThrowsAsync<RequestFailedException>(() => provider.GetSecret("forbidden"));
            }
        }

        [TestMethod]
        public async Task SecretsRequireCompleteSettings()
        {
            KeyVaultSecretsSettings[] incomplete = [new(), new() { UseManagedIdentity = true }, new() { VaultName = "vault" },
                new() { VaultName = "vault", TenantId = "tenant", ClientId = "client" }];
            foreach (var settings in incomplete)
            {
                var (provider, scope) = Secrets(settings);
                using (scope)
                {
                    await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetSecret("known"));
                }
            }
            Assert.IsEmpty(_vault.Requests);
        }

        [TestMethod]
        public async Task SecretNeededToReachTheVaultIsNotReadFromIt()
        {
            // Like a proxy password that refers to the same vault
            var (provider, scope) = Secrets(new() { VaultName = "vault", UseManagedIdentity = true }, x => x.GetSecret("proxy"));
            using (scope)
            {
                await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => provider.GetSecret("known"));
            }
            Assert.IsEmpty(_vault.Requests);
        }

        [TestMethod]
        [DataRow("pfx")]
        [DataRow("pem")]
        [DataRow("encrypted")]
        public async Task SignsInWithCertificate(string kind)
        {
            var root = Directory.CreateTempSubdirectory();
            try
            {
                using var key = RSA.Create(2048);
                using var certificate = new CertificateRequest("CN=client", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).
                    CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
                var path = Path.Combine(root.FullName, kind);
                switch (kind)
                {
                    case "pfx":
                        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, "password"));
                        break;
                    case "pem":
                        File.WriteAllText(path, $"{certificate.ExportCertificatePem()}\n{key.ExportPkcs8PrivateKeyPem()}");
                        break;
                    default:
                        File.WriteAllText(path, $"{certificate.ExportCertificatePem()}\n" + key.ExportEncryptedPkcs8PrivateKeyPem("password",
                            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));
                        break;
                }
                var password = kind == "pem" ? null : "password";
                using (var loaded = AzureClientCertificate.Load(path, password))
                {
                    Assert.AreEqual(certificate.Thumbprint, loaded.Thumbprint);
                    Assert.IsTrue(loaded.HasPrivateKey);
                }

                using var scope = MockContainer.TestScope(commandLine:
                    $"--azuretenantid tenant --azureclientid client --azurecertificate {path}{(password == null ? "" : $" --azurecertificatepassword {password}")} --vaultname vault");
                var options = await new KeyVaultOptionsFactory(scope.Resolve<ArgumentsInputService>()).Default();
                Assert.AreEqual(path, options?.ClientCertificate);
                Assert.IsNull(options?.Secret);
                using var http = new HttpClient();
                Assert.IsInstanceOfType<ClientCertificateCredential>(
                    await new AzureHelpers(options!, scope.Resolve<SecretServiceManager>()).GetTokenCredential(http));

                File.WriteAllText(path, certificate.ExportCertificatePem());
                Assert.Throws<Exception>(() => AzureClientCertificate.Load(path, null));
            }
            finally
            {
                root.Delete(true);
            }
        }

        [TestMethod]
        public void MissingClientCertificateIsReported() =>
            Assert.ThrowsExactly<InvalidOperationException>(() => AzureClientCertificate.Load("0123456789abcdef0123456789abcdef01234567", null));

        /// <summary>
        /// Issue a certificate for a request with an intermediate
        /// </summary>
        private static CertificateInfo Issue(byte[] csr)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var authority = new CertificateRequest("CN=Authority", key, HashAlgorithmName.SHA256);
            authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            var now = DateTimeOffset.UtcNow;
            using var issuer = authority.Create(new X500DistinguishedName("CN=Root"), X509SignatureGenerator.CreateForECDsa(key), now.AddDays(-2), now.AddDays(100), [1]);
            var request = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions, RSASignaturePadding.Pkcs1);
            using var leaf = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(key), now.AddDays(-1), now.AddDays(90), [2]);
            var pfx = PfxService.GetPfx(PfxProtectionMode.Aes256);
            var parser = new Org.BouncyCastle.X509.X509CertificateParser();
            pfx.Store.SetCertificateEntry("leaf", new(parser.ReadCertificate(leaf.RawData)));
            pfx.Store.SetCertificateEntry("issuer", new(parser.ReadCertificate(issuer.RawData)));
            return new CertificateInfo(pfx);
        }

        private sealed class Proxy(HttpMessageHandler handler, Func<Task>? before = null) : Mock.Services.ProxyService, IProxyService
        {
            async Task<HttpClient> IProxyService.GetSensitiveHttpClient()
            {
                await (before?.Invoke() ?? Task.CompletedTask);
                return new HttpClient(handler, disposeHandler: false);
            }
        }

        /// <summary>
        /// The part of the Key Vault service used by the plugins
        /// </summary>
        private sealed class Vault : HttpMessageHandler
        {
            private const string Root = "/certificates/Manual-wildcard-example-test";
            private byte[]? _pending;
            public JsonNode? Policy { get; private set; }
            public int KeySize { get; private set; }
            public List<byte[]> Merged { get; } = [];
            public List<string> Requests { get; } = [];

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var path = request.RequestUri!.AbsolutePath.TrimEnd('/');
                var text = request.Content == null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
                if (request.RequestUri.Host == "login.microsoftonline.com")
                {
                    return SignIn(request, path, text);
                }
                Assert.AreEqual("vault.vault.azure.net", request.RequestUri.Host);
                if (request.Headers.Authorization?.Parameter != "token")
                {
                    var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized) { RequestMessage = request };
                    challenge.Headers.Add("WWW-Authenticate",
                        "Bearer authorization=\"https://login.microsoftonline.com/tenant\", resource=\"https://vault.azure.net\"");
                    return challenge;
                }
                Requests.Add(path);
                var body = text.Length == 0 ? null : JsonNode.Parse(text);
                var (status, content) = (request.Method.Method, path) switch
                {
                    ("GET", "/secrets/known") => (HttpStatusCode.OK, """{"id":"https://vault.vault.azure.net/secrets/known/1","value":"value"}"""),
                    ("GET", "/secrets/forbidden") => (HttpStatusCode.Forbidden, Error("Forbidden")),
                    ("GET", Root + "/pending") when _pending != null => (HttpStatusCode.OK, Operation()),
                    ("POST", Root + "/create") => (HttpStatusCode.Accepted, Create(body!["policy"]!)),
                    ("POST", Root + "/pending/merge") when _pending != null => (HttpStatusCode.Created, Merge(body!["x5c"]!)),
                    ("GET", Root) when Merged.Count > 0 => (HttpStatusCode.OK, Current()),
                    ("GET", _) => (HttpStatusCode.NotFound, Error("NotFound")),
                    _ => (HttpStatusCode.BadRequest, Error("BadParameter"))
                };
                return new HttpResponseMessage(status)
                {
                    RequestMessage = request,
                    Content = new StringContent(content, Encoding.UTF8, "application/json")
                };
            }

            /// <summary>
            /// The requests to Entra ID use the client of FastACME as well
            /// </summary>
            private static HttpResponseMessage SignIn(HttpRequestMessage request, string path, string body)
            {
                const string Authority = "https://login.microsoftonline.com/tenant";
                var content = "";
                if (path.EndsWith("/token", StringComparison.Ordinal))
                {
                    Assert.Contains("client_id=client", body);
                    content = """{"token_type":"Bearer","expires_in":3600,"access_token":"token"}""";
                }
                else if (path.Contains("openid-configuration", StringComparison.Ordinal))
                {
                    content = $$"""{"token_endpoint":"{{Authority}}/oauth2/v2.0/token","authorization_endpoint":"{{Authority}}/oauth2/v2.0/authorize","issuer":"{{Authority}}/v2.0"}""";
                }
                else
                {
                    content = $$"""{"tenant_discovery_endpoint":"{{Authority}}/v2.0/.well-known/openid-configuration","metadata":[]}""";
                }
                return new HttpResponseMessage(HttpStatusCode.OK)
                {
                    RequestMessage = request,
                    Content = new StringContent(content, Encoding.UTF8, "application/json")
                };
            }

            private static string Error(string code) => new JsonObject
            {
                ["error"] = new JsonObject { ["code"] = code, ["message"] = code }
            }.ToJsonString();

            private string Operation() => new JsonObject
            {
                ["id"] = $"https://vault.vault.azure.net{Root}/pending",
                ["issuer"] = new JsonObject { ["name"] = "Unknown" },
                ["csr"] = Convert.ToBase64String(_pending!),
                ["cancellation_requested"] = false,
                ["status"] = "inProgress"
            }.ToJsonString();

            private string Create(JsonNode policy)
            {
                Policy = policy;
                var type = (string)policy["key_props"]!["kty"]!;
                var subject = new X500DistinguishedName((string)policy["x509_props"]!["subject"]!);
                using var rsa = type.StartsWith("RSA", StringComparison.Ordinal) ? RSA.Create((int)policy["key_props"]!["key_size"]!) : null;
                using var ec = rsa == null ? ECDsa.Create((string?)policy["key_props"]!["crv"] == "P-384" ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP256) : null;
                KeySize = rsa?.KeySize ?? ec!.KeySize;
                var request = rsa != null ?
                    new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1) :
                    new CertificateRequest(subject, ec!, HashAlgorithmName.SHA256);
                var names = new SubjectAlternativeNameBuilder();
                var san = policy["x509_props"]!["sans"]!;
                foreach (var name in san["dns_names"]!.AsArray())
                {
                    names.AddDnsName((string)name!);
                }
                foreach (var name in san["ipAddresses"]?.AsArray() ?? [])
                {
                    names.AddIpAddress(IPAddress.Parse((string)name!));
                }
                request.CertificateExtensions.Add(names.Build());
                _pending = request.CreateSigningRequest();
                return Operation();
            }

            private string Merge(JsonNode chain)
            {
                Merged.AddRange(chain.AsArray().Select(x => Base64Url((string)x!)));
                _pending = null;
                return Current();
            }

            private static byte[] Base64Url(string value) =>
                Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/').TrimEnd('=').PadRight((value.TrimEnd('=').Length + 3) / 4 * 4, '='));

            private string Current() => new JsonObject
            {
                ["id"] = $"https://vault.vault.azure.net{Root}/1",
                ["cer"] = Convert.ToBase64String(Merged[0])
            }.ToJsonString();
        }
    }
}

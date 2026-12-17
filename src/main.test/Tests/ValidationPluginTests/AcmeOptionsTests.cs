// Modified by the FastACME project from simple-acme.
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using System;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class AcmeOptionsTests
    {
        private const string Server = "https://acme-dns.example/";

        [TestMethod]
        public void LegacyLiteralPasswordCannotBecomeAVaultReference()
        {
            using var context = new AcmeDnsTestContext();
            var uri = new Uri("https://user:vault%3A%2F%2Fmock%2Fkey1@acme-dns.example/");
            Assert.ThrowsExactly<JsonException>(() => context.Client(uri));
            Assert.IsNull(context.Handler.RequestUri);
        }

        [TestMethod]
        public async Task BasicAuthStaysOnConfiguredServicePath()
        {
            using var context = new AcmeDnsTestContext();
            var endpoint = new Uri("https://user:private@acme-dns.example:8443/reverse-proxy");
            await context.Client(endpoint).EnsureRegistration("example.com", true);
            Assert.AreEqual(new Uri("https://acme-dns.example:8443/reverse-proxy/register"), context.Handler.RequestUri);
            Assert.AreEqual("", context.Handler.RequestUri?.UserInfo);
            AcmeDnsTests.AssertAuthorization(context.Handler, "user:private");
        }

        [TestMethod]
        public void CorruptBasicPasswordDoesNotReappearInRenewalJson()
        {
            using var context = new AcmeDnsTestContext();
            var metadata = context.Json.AcmeOptions;
            const string data = """{"BaseUri":"https://acme-dns.example/","Credential":{"UserName":"user","PasswordSafe":"bad-value!"}}""";
            var loaded = JsonSerializer.Deserialize(data, metadata);
            Assert.IsTrue(loaded?.Credential?.Password?.Error);
            Assert.ThrowsExactly<JsonException>(() => JsonSerializer.Serialize(loaded, metadata));
        }

        [TestMethod]
        [DataRow("http://user:private@acme-dns.example/")]
        [DataRow("ftp://acme-dns.example/")]
        [DataRow("https://acme-dns.example/?token=private")]
        [DataRow("https://acme-dns.example/#private")]
        public async Task RejectsUnsafeEndpointsBeforeAnyRequest(string endpoint)
        {
            using var context = new AcmeDnsTestContext();
            var factory = context.Factory(["--acmednsserver", endpoint]);
            var error = await Assert.ThrowsAsync<Exception>(() => factory.Default());
            Assert.Contains("HTTPS", error.Message);
            Assert.DoesNotContain("private", error.Message);
            Assert.ThrowsExactly<ArgumentException>(() => context.Client(new Uri(endpoint)));
            Assert.IsNull(context.Handler.RequestUri);
        }

        [TestMethod]
        public async Task InteractiveHttpEndpointIsRejectedAndReprompted()
        {
            using var context = new AcmeDnsTestContext(["http://user:private@acme-dns.example/", Server, "n"]);
            var options = await context.Factory([]).Aquire(context.Input, RunLevel.Interactive);
            Assert.AreEqual(Server, options?.BaseUri);
            Assert.IsNull(options?.Credential);
            Assert.DoesNotContain("private", context.Log.Errors.Single());
        }

        [TestMethod]
        [DataRow("https")]
        [DataRow("http")]
        public void LegacyRenewalsMigrateBasicCredentialsOnResave(string scheme)
        {
            using var context = new AcmeDnsTestContext();
            var metadata = context.RenewalJson.Renewal;
            const string plugin = "c13acc1b-7571-432b-9652-7a68a5f506c5";
            var json = $$"""
                {
                  "TargetPluginOptions": { "Plugin": "e239db3b-b42f-48aa-b64f-46d4f3e9941b" },
                  "ValidationPluginOptions": {
                    "Plugin": "{{plugin}}",
                    "BaseUri": "{{scheme}}://user:private%2Bword%3A%40@acme-dns.example/"
                  }
                }
                """;
            var renewal = JsonSerializer.Deserialize(json, metadata);
            var loaded = renewal?.ValidationPluginOptions as AcmeOptions;
            Assert.IsNotNull(loaded);
            Assert.AreEqual($"{scheme}://acme-dns.example/", loaded.BaseUri);
            Assert.AreEqual("private+word:@", loaded.Credential?.Password?.Value);
            var saved = JsonSerializer.Serialize(renewal, metadata);
            Assert.DoesNotContain("private", saved);
            Assert.Contains("PasswordSafe", saved);
            var restored = JsonSerializer.Deserialize(saved, metadata)?.ValidationPluginOptions as AcmeOptions;
            Assert.AreEqual(plugin, restored?.Plugin);
            Assert.AreEqual("user", restored?.Credential?.UserName);
            Assert.AreEqual("private+word:@", restored?.Credential?.Password?.Value);
        }

        [TestMethod]
        public async Task ExplicitCredentialsWinAndLegacyPasswordIsNeverSerialized()
        {
            using var context = new AcmeDnsTestContext();
            const string url = "https://old:private@acme-dns.example/";
            var factory = context.Factory(["--acmednsserver", url, "--username", "new", "--password", "new-secret"]);
            var options = await factory.Default();
            Assert.IsNotNull(options);
            Assert.AreEqual(Server, options.BaseUri);
            Assert.AreEqual("new-secret", options.Credential?.Password?.Value);
            options.BaseUri = url;
            Assert.AreEqual(Server, factory.Describe(options).First().Item2);
            var saved = JsonSerializer.Serialize(options, context.Json.AcmeOptions);
            Assert.DoesNotContain("private", saved);
            Assert.DoesNotContain("new-secret", saved);
            Assert.ThrowsExactly<JsonException>(() => JsonSerializer.Serialize(options, AcmeJson.Default.AcmeOptions));
        }

        [TestMethod]
        [DataRow("user", "abc+/xyz")]
        [DataRow("user", "literal%2F")]
        [DataRow("user", "vault://mock/key1")]
        [DataRow("user", null)]
        public async Task DefaultReadsOptionalCredentials(string userName, string? password)
        {
            using var context = new AcmeDnsTestContext();
            var args = new[] { "--acmednsserver", Server, "--username", userName };
            if (password != null)
            {
                args = [.. args, "--password", password];
            }
            var options = await context.Factory(args).Default();
            Assert.IsNotNull(options);
            Assert.IsNotNull(options.Credential);
            Assert.AreEqual(userName, options.Credential.UserName);
            Assert.AreEqual(password, options.Credential.Password?.Value);
        }

        [TestMethod]
        public async Task DefaultWithoutCredentialsKeepsLegacyConfiguration()
        {
            using var context = new AcmeDnsTestContext();
            var options = await context.Factory(["--acmednsserver", Server]).Default();
            Assert.IsNotNull(options);
            Assert.AreEqual(Server, options.BaseUri);
            Assert.IsNull(options.Credential);
        }

        [TestMethod]
        [DataRow("", "password")]
        [DataRow("user:invalid", "password")]
        public async Task InvalidCredentialsAreRejected(string userName, string password)
        {
            using var context = new AcmeDnsTestContext();
            var factory = context.Factory(["--acmednsserver", Server, "--username", userName, "--password", password]);
            await Assert.ThrowsAsync<ArgumentException>(() => factory.Default());
        }

        [TestMethod]
        public async Task InteractiveAuthenticationIsOptional()
        {
            using var context = new AcmeDnsTestContext([Server, "n"]);
            var options = await context.Factory([]).Aquire(context.Input, RunLevel.Interactive);
            Assert.IsNotNull(options);
            Assert.IsNull(options.Credential);
            Assert.HasCount(1, context.Input.Questions);
            Assert.IsFalse(context.Input.Questions[0].Default);
        }

        [TestMethod]
        public async Task InteractiveAuthenticationUsesSharedSecretInput()
        {
            using var context = new AcmeDnsTestContext([Server, "y", "user", "abc+/xyz", "n"]);
            var options = await context.Factory([]).Aquire(context.Input, RunLevel.Interactive);
            Assert.IsNotNull(options);
            Assert.IsNotNull(options.Credential);
            Assert.AreEqual("user", options.Credential.UserName);
            Assert.AreEqual("abc+/xyz", options.Credential.Password?.Value);
        }

        [TestMethod]
        public async Task InteractiveLegacyUrlDoesNotPromptForSeparateCredentials()
        {
            const string legacyServer = "https://user:abc%2B%2Fxyz@acme-dns.example/";
            using var context = new AcmeDnsTestContext([legacyServer]);
            var options = await context.Factory([]).Aquire(context.Input, RunLevel.Interactive);
            Assert.IsNotNull(options);
            Assert.AreEqual(Server, options.BaseUri);
            Assert.AreEqual("user", options.Credential?.UserName);
            Assert.AreEqual("abc+/xyz", options.Credential?.Password?.Value);
            Assert.IsEmpty(context.Input.Questions);
        }

        [TestMethod]
        public async Task FactoryUsesCliCredentialsForRegistration()
        {
            using var context = new AcmeDnsTestContext([""]);
            var factory = context.Factory(["--acmednsserver", Server, "--username", "user", "--password", "abc+/xyz"],
                new Target(new DnsIdentifier("example.com")));
            // The fake server returns null after capturing the registration request.
            Assert.IsNull(await factory.Aquire(context.Input, RunLevel.Interactive));
            Assert.AreEqual("/register", context.Handler.RequestUri?.AbsolutePath);
            AcmeDnsTests.AssertAuthorization(context.Handler, "user:abc+/xyz");
            Assert.IsEmpty(context.Input.Questions);
        }

        [TestMethod]
        [DataRow("abc+/xyz")]
        [DataRow("vault://mock/key1")]
        public async Task CredentialsSurviveReloadAndAreUsedForUpdates(string password)
        {
            using var context = new AcmeDnsTestContext();
            var options = await context.Factory(["--acmednsserver", Server, "--username", "user", "--password", password]).Default();
            Assert.IsNotNull(options);
            var jsonContext = context.Json;
            var json = JsonSerializer.Serialize(options, jsonContext.AcmeOptions);
            Assert.Contains("\"PasswordSafe\"", json);
            if (!password.StartsWith(SecretServiceManager.VaultPrefix))
            {
                Assert.DoesNotContain(password, json);
            }
            var restored = JsonSerializer.Deserialize(json, jsonContext.AcmeOptions);
            Assert.IsNotNull(restored);
            Assert.IsNotNull(restored.Credential);
            Assert.AreEqual(password, restored.Credential.Password?.Value);
            var uri = new Uri(restored.BaseUri!);
            await context.WriteRegistration(uri);
            Assert.IsTrue(await context.Client(uri, restored.Credential).Update("example.com", "token"));
            AcmeDnsTests.AssertAuthorization(context.Handler, password.StartsWith(SecretServiceManager.VaultPrefix)
                ? "user:secret1" : $"user:{password}");
        }

        [TestMethod]
        public void OldOptionsWithoutCredentialStillDeserialize()
        {
            var options = JsonSerializer.Deserialize("""{"BaseUri":"https://acme-dns.example/"}""", AcmeJson.Default.AcmeOptions);
            Assert.IsNotNull(options);
            Assert.AreEqual(Server, options.BaseUri);
            Assert.IsNull(options.Credential);
        }

        [TestMethod]
        public async Task PasswordIsMarkedSecretAndMaskedInDescriptions()
        {
            using var context = new AcmeDnsTestContext();
            var factory = context.Factory(["--acmednsserver", Server, "--username", "user", "--password", "abc+/xyz"]);
            var options = await factory.Default();
            Assert.IsNotNull(options);
            Assert.IsTrue(factory.Describe(options).Single(item => item.Item1.ArgumentName == "acmednsserver").Item1.Secret);
            var description = factory.Describe(options).Single(item => item.Item1.ArgumentName == "password");
            Assert.IsTrue(description.Item1.Secret);
            Assert.IsInstanceOfType<ProtectedString>(description.Item2);
            Assert.AreEqual("********", ((ProtectedString)description.Item2).DisplayValue);
            options.Show(context.Input);
            Assert.Contains("user", context.Input.ShownValues);
            Assert.Contains("********", context.Input.ShownValues);
            Assert.DoesNotContain("abc+/xyz", context.Input.ShownValues);
        }
    }
}

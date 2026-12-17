// Modified by the FastACME project from simple-acme.
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Services.Encryption;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class AcmeDnsTests
    {
        [TestMethod]
        [DataRow("user:password", "user:password")]
        [DataRow("user:abc%2B%2Fxyz", "user:abc+/xyz")]
        [DataRow("user:abc+%2Fxyz", "user:abc+/xyz")]
        [DataRow("user:with%20space", "user:with space")]
        [DataRow("user:literal%252F", "user:literal%2F")]
        [DataRow("user%40example.com:p%40ss%3Aword%3F%23%25", "user@example.com:p@ss:word?#%")]
        public Task BasicAuthDecodesUrlCredentials(string userInfo, string expectedCredentials) =>
            AssertRequests(new Uri($"https://{userInfo}@acme-dns.example/"), null, expectedCredentials);

        [TestMethod]
        [DataRow("https://acme-dns.example/", "user", "abc+/xyz", "user:abc+/xyz")]
        [DataRow("https://acme-dns.example/", "user", "literal%2F", "user:literal%2F")]
        [DataRow("https://acme-dns.example/", "user@example.com", "p@ss:word?#%", "user@example.com:p@ss:word?#%")]
        [DataRow("https://acme-dns.example/", "gebruiker", "café☃", "gebruiker:café☃")]
        [DataRow("https://acme-dns.example/", "user", null, "user:")]
        [DataRow("https://old:old-password@acme-dns.example/", "new", "new-password", "new:new-password")]
        [DataRow("https://old:old-password@acme-dns.example/", "new", null, "new:")]
        [DataRow("https://acme-dns.example/", "user", "vault://mock/key1", "user:secret1")]
        public Task BasicAuthUsesSeparateCredentials(string url, string userName, string? password, string expectedCredentials) {
            var psFactory = new ProtectedStringFactory(new MockProtector(), new LogService());
            return AssertRequests(new Uri(url), new NetworkCredentialOptions(userName, psFactory.Create(password)), expectedCredentials);
        }

        [TestMethod]
        public Task NoCredentialsOmitsAuthorization() =>
            AssertRequests(new Uri("https://acme-dns.example/"), null, null);

        [TestMethod]
        public async Task VaultPasswordIsResolvedForEachRequest()
        {
            using var context = new AcmeDnsTestContext();
            var uri = new Uri("https://acme-dns.example/");
            await context.WriteRegistration(uri);
            var psFactory = new ProtectedStringFactory(new MockProtector(), new LogService());
            var client = context.Client(uri, new NetworkCredentialOptions("user", psFactory.Create("vault://mock/key1")));
            Assert.IsTrue(await client.Update("example.com", "token"));
            AssertAuthorization(context.Handler, "user:secret1");
            await context.SecretStore.PutSecret("key1", "changed+/password");
            Assert.IsTrue(await client.Update("example.com", "another-token"));
            AssertAuthorization(context.Handler, "user:changed+/password");
        }

        [TestMethod]
        [DataRow(HttpStatusCode.OK)]
        [DataRow(HttpStatusCode.Unauthorized)]
        public void HttpDiagnosticsOmitCredentialsAndPayloads(HttpStatusCode status)
        {
            var log = new AcmeDnsTestContext.RecordingLogService();
            var logger = new Services.RequestLogger(log);
            using var request = new HttpRequestMessage(HttpMethod.Post,
                "https://user:private-password@acme-dns.example/private-path?token=private-token")
            {
                Content = new StringContent("""{"txt":"private-proof"}""", Encoding.UTF8, "application/json")
            };
            request.Headers.Add("X-Api-Key", "private-header");
            using var response = new HttpResponseMessage(status)
            {
                RequestMessage = request,
                ReasonPhrase = "private-reason",
                Content = new StringContent(AcmeDnsTestContext.Registration, Encoding.UTF8, "application/json")
            };
            logger.PreSend(request);
            logger.PostSend(response);

            var diagnostics = string.Join(" ", log.Diagnostics);
            Assert.Contains("acme-dns.example", diagnostics);
            Assert.Contains(status.ToString(), diagnostics);
            Assert.DoesNotContain("private", diagnostics);
            Assert.DoesNotContain("api-key", diagnostics);
        }

        [TestMethod]
        public async Task SensitiveHandlersDisableRedirects()
        {
            using var context = new AcmeDnsTestContext();
            var proxy = new Services.ProxyService(context.Log, context.Settings, context.Secrets);
            if (OperatingSystem.IsWindows())
            {
                using var windows = await proxy.GetHttpMessageHandler(true, sensitive: true);
                Assert.IsFalse(((WinHttpHandler)windows).AutomaticRedirection);
                proxy.Disable();
            }
            using var basic = await proxy.GetHttpMessageHandler(true, sensitive: true);
            Assert.IsFalse(((HttpClientHandler)basic).AllowAutoRedirect);
        }

        [TestMethod]
        [DataRow(HttpStatusCode.Unauthorized)]
        [DataRow(HttpStatusCode.Forbidden)]
        [DataRow(HttpStatusCode.TooManyRequests)]
        [DataRow(HttpStatusCode.InternalServerError)]
        public async Task RejectedUpdateFails(HttpStatusCode status)
        {
            using var context = new AcmeDnsTestContext();
            var uri = new Uri("https://acme-dns.example/");
            await context.WriteRegistration(uri);
            context.Handler.Status = status;
            Assert.IsFalse(await context.Client(uri).Update("example.com", "token"));
            Assert.AreEqual("/update", context.Handler.RequestUri?.AbsolutePath);
        }

        [TestMethod]
        [DataRow(HttpStatusCode.BadRequest)]
        [DataRow(HttpStatusCode.OK)]
        public async Task RegistrationErrorsDoNotPromptForDnsChanges(HttpStatusCode status)
        {
            using var context = new AcmeDnsTestContext();
            context.Handler.Status = status;
            context.Handler.Body = """{"error":"registration disabled"}""";
            var client = context.Client(new Uri("https://acme-dns.example/"));
            Assert.IsFalse(await client.EnsureRegistration("example.com", true));
            Assert.AreEqual("/register", context.Handler.RequestUri?.AbsolutePath);
            Assert.IsEmpty(context.Input.ShownValues);
        }

        [TestMethod]
        public async Task LegacyCredentialsStayOutOfRequestUri()
        {
            using var context = new AcmeDnsTestContext();
            var uri = new Uri("https://user:password@acme-dns.example/");
            await context.WriteRegistration(uri);
            Assert.IsTrue(await context.Client(uri).Update("example.com", "token"));
            AssertAuthorization(context.Handler, "user:password");
            Assert.AreEqual("", context.Handler.RequestUri?.UserInfo);
        }

        private static async Task AssertRequests(Uri uri, NetworkCredentialOptions? credential, string? expectedCredentials)
        {
            foreach (var endpoint in new[] { "register", "update" })
            {
                using var context = new AcmeDnsTestContext();
                if (endpoint == "update")
                {
                    await context.WriteRegistration(uri);
                }
                var client = context.Client(uri, credential);
                if (endpoint == "register")
                {
                    await client.EnsureRegistration("example.com", true);
                }
                else
                {
                    Assert.IsTrue(await client.Update("example.com", "token"));
                    Assert.AreEqual("api-user", context.Handler.ApiUser);
                    Assert.AreEqual("api-key", context.Handler.ApiKey);
                }
                Assert.AreEqual(HttpMethod.Post, context.Handler.Method);
                Assert.AreEqual($"/{endpoint}", context.Handler.RequestUri?.AbsolutePath);
                AssertAuthorization(context.Handler, expectedCredentials);
            }
        }

        internal static void AssertAuthorization(AcmeDnsTestContext.RecordingHandler handler, string? expectedCredentials)
        {
            if (expectedCredentials == null)
            {
                Assert.IsNull(handler.Authorization);
                return;
            }
            Assert.IsNotNull(handler.Authorization);
            Assert.AreEqual("Basic", handler.Authorization.Scheme);
            Assert.IsNotNull(handler.Authorization.Parameter);
            Assert.AreEqual(expectedCredentials,
                Encoding.UTF8.GetString(Convert.FromBase64String(handler.Authorization.Parameter)));
        }
    }
}

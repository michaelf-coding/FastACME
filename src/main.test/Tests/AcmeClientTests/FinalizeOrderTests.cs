using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Services = PKISharp.WACS.Services;

namespace PKISharp.WACS.UnitTests.Tests.AcmeClientTests
{
    [TestClass]
    public class FinalizeOrderTests
    {
        private const string OrderPath = "/order/1";
        private const string FinalizePath = OrderPath + "/finalize";
        private const string CertificatePath = "/certificate/1";
        private const string OrderReady = """{"status":"ready","finalize":"/order/1/finalize"}""";
        private const string OrderValid = """{"status":"valid","certificate":"/certificate/1"}""";

        [TestMethod]
        public async Task SubmitsCsrBeforePollingAnAuthorizedOrder()
        {
            using var handler = new ScriptedHandler(
                (FinalizePath, HttpStatusCode.OK, OrderValid));
            using var http = new HttpClient(handler);

            var result = await CreateClient(http).SubmitCsr(PendingOrder(), [1, 2, 3]);

            Assert.AreEqual(AcmeClient.OrderValid, result.Payload.Status);
            Assert.AreEqual(CertificatePath, result.Payload.Certificate);
            Assert.AreEqual(0, handler.RemainingResponses);
        }

        [TestMethod]
        public async Task PollsAndRetriesWhenTheServerReportsOrderNotReady()
        {
            using var handler = new ScriptedHandler(
                (FinalizePath, HttpStatusCode.Forbidden, """{"type":"urn:ietf:params:acme:error:orderNotReady"}"""),
                (OrderPath, HttpStatusCode.OK, """{"status":"pending","finalize":"/order/1/finalize"}"""),
                (OrderPath, HttpStatusCode.OK, OrderReady),
                (FinalizePath, HttpStatusCode.OK, """{"status":"processing","finalize":"/order/1/finalize"}"""),
                (OrderPath, HttpStatusCode.OK, OrderValid));
            using var http = new HttpClient(handler);

            var result = await CreateClient(http).SubmitCsr(PendingOrder(), [1, 2, 3]);

            Assert.AreEqual(AcmeClient.OrderValid, result.Payload.Status);
            Assert.AreEqual(0, handler.RemainingResponses);
        }
        [TestMethod]
        public async Task SubmitsOnceAfterReceivingMissingFinalizeEndpoint()
        {
            using var handler = new ScriptedHandler(
                (OrderPath, HttpStatusCode.OK, OrderReady),
                (FinalizePath, HttpStatusCode.OK, OrderValid));
            using var http = new HttpClient(handler);
            var order = new AcmeOrderDetails(new AcmeOrder { Status = AcmeClient.OrderPending }) { OrderUrl = OrderPath };

            var result = await CreateClient(http).SubmitCsr(order, [1, 2, 3]);

            Assert.AreEqual(AcmeClient.OrderValid, result.Payload.Status);
            Assert.AreEqual(0, handler.RemainingResponses);
        }

        [TestMethod]
        public async Task PollsProcessingOrderWithoutResubmittingCsr()
        {
            using var handler = new ScriptedHandler((OrderPath, HttpStatusCode.OK, OrderValid));
            using var http = new HttpClient(handler);
            var order = PendingOrder();
            order.Payload.Status = AcmeClient.OrderProcessing;

            var result = await CreateClient(http).SubmitCsr(order, [1, 2, 3]);

            Assert.AreEqual(AcmeClient.OrderValid, result.Payload.Status);
            Assert.AreEqual(0, handler.RemainingResponses);
        }

        [TestMethod]
        public async Task DoesNotFinalizeWhenOrderBecomesInvalidWhileWaitingForEndpoint()
        {
            using var handler = new ScriptedHandler(
                (OrderPath, HttpStatusCode.OK, """{"status":"invalid","finalize":"/order/1/finalize"}"""));
            using var http = new HttpClient(handler);
            var order = new AcmeOrderDetails(new AcmeOrder { Status = AcmeClient.OrderPending }) { OrderUrl = OrderPath };

            var result = await CreateClient(http).SubmitCsr(order, [1, 2, 3]);

            Assert.AreEqual(AcmeClient.OrderInvalid, result.Payload.Status);
            Assert.AreEqual(0, handler.RemainingResponses);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task StoresOnlyUnexpiredCertificates(bool expired)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("example.test");
            request.CertificateExtensions.Add(names.Build());
            var now = DateTimeOffset.UtcNow;
            using var certificate = request.CreateSelfSigned(now.AddDays(-2), now.AddDays(expired ? -1 : 1));
            using var handler = new ScriptedHandler((CertificatePath, HttpStatusCode.OK, certificate.ExportCertificatePem()));
            using var http = new HttpClient(handler);
            var cache = new RecordingCacheService();
            var log = new LogService();
            var settings = new MockSettingsService();
            var service = new Services.CertificateService(log, settings, CreateClient(http), new InputService([]),
                cache, new Services.CertificatePicker(log, settings));
            var order = new Order(new Renewal(), new Target(new DnsIdentifier("example.test")) { UserCsrBytes = [1, 2, 3] })
            {
                Details = new AcmeOrderDetails(new AcmeOrder { Status = AcmeClient.OrderValid, Certificate = CertificatePath })
            };

            if (expired)
            {
                var error = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => service.RequestCertificate(null, order));
                StringAssert.Contains(error.Message, "expired");
            }
            else
            {
                await service.RequestCertificate(null, order);
            }
            Assert.AreEqual(!expired, cache.CertificateStored);
            Assert.AreEqual(0, handler.RemainingResponses);
        }

        [TestMethod]
        public void KeepsEveryCertificateOfAChainWithEqualNames()
        {
            var now = DateTimeOffset.UtcNow;
            using var rootKey = ECDsa.Create();
            using var upperKey = ECDsa.Create();
            using var lowerKey = ECDsa.Create();
            using var leafKey = ECDsa.Create();
            static CertificateRequest Request(string name, ECDsa key, bool authority)
            {
                var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(authority, false, 0, true));
                return request;
            }
            using var root = Request("CN=Example Root", rootKey, true).CreateSelfSigned(now.AddDays(-1), now.AddDays(9));
            using var upper = Request("CN=Example CA, O=Upper", upperKey, true).
                Create(root, now.AddDays(-1), now.AddDays(8), [1]).CopyWithPrivateKey(upperKey);
            using var lower = Request("CN=Example CA, O=Lower", lowerKey, true).
                Create(upper, now.AddDays(-1), now.AddDays(7), [2]).CopyWithPrivateKey(lowerKey);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("example.test");
            var leafRequest = Request("CN=example.test", leafKey, false);
            leafRequest.CertificateExtensions.Add(names.Build());
            using var leaf = leafRequest.Create(lower, now.AddDays(-1), now.AddDays(6), [3]);
            var chain = string.Join("\n", new[] { leaf, lower, upper }.Select(x => x.ExportCertificatePem()));

            using var http = new HttpClient();
            var log = new LogService();
            var settings = new MockSettingsService();
            var service = new Services.CertificateService(log, settings, CreateClient(http), new InputService([]),
                new RecordingCacheService(), new Services.CertificatePicker(log, settings));
            var key = Services.PemService.ParsePem<Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair>(leafKey.ExportECPrivateKeyPem())!.Private;

            // The friendly name can be equal to the name of an issuer as well
            foreach (var friendlyName in new[] { "example.test", "Example CA" })
            {
                var info = new CertificateInfo(service.ParseData(Encoding.UTF8.GetBytes(chain), friendlyName, key));
                Assert.AreEqual(leaf.Thumbprint, info.Thumbprint);
                Assert.AreEqual(friendlyName, info.FriendlyName);
                Assert.IsNotNull(info.PrivateKey);
                CollectionAssert.AreEqual(
                    new[] { lower.RawData, upper.RawData }.Select(Convert.ToHexString).ToArray(),
                    info.Intermediates.Select(x => Convert.ToHexString(x.GetEncoded())).ToArray());
            }
        }

        private static AcmeClient CreateClient(HttpClient http)
        {
            var log = new LogService();
            var settings = new MockSettingsService(new Settings
            {
                Acme = new AcmeSettings { RetryInterval = 0 }
            });
            var account = new PKISharp.WACS.Clients.Acme.Account(
                new AccountDetails { Kid = "https://www.simple-acme.com/account/1", Payload = new() },
                new AccountSigner("ES256"));
            return new AcmeClient(http, log, log, settings, new ServiceDirectory { NewNonce = "/nonce" }, account);
        }

        private static AcmeOrderDetails PendingOrder() =>
            new(new AcmeOrder { Status = AcmeClient.OrderPending, Finalize = FinalizePath }) { OrderUrl = OrderPath };

        private sealed class RecordingCacheService : CacheService, Services.ICacheService
        {
            public bool CertificateStored { get; private set; }
            public new Task StoreCsr(Order order, string csr) => Task.CompletedTask;
            public new Task<ICertificateInfo> StorePfx(Order order, CertificateOption option)
            {
                CertificateStored = true;
                return Task.FromResult(option.WithoutPrivateKey);
            }
        }

        private sealed class ScriptedHandler(params (string Path, HttpStatusCode Status, string Body)[] responses)
            : HttpMessageHandler
        {
            private readonly Queue<(string Path, HttpStatusCode Status, string Body)> _responses = new(responses);
            public int RemainingResponses => _responses.Count;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var path = request.RequestUri!.AbsolutePath;
                if (path == "/nonce")
                {
                    var nonceResponse = new HttpResponseMessage(HttpStatusCode.NoContent);
                    nonceResponse.Headers.Add("Replay-Nonce", "bm9uY2U");
                    return Task.FromResult(nonceResponse);
                }

                Assert.AreEqual(HttpMethod.Post, request.Method);
                Assert.IsTrue(_responses.TryDequeue(out var response), $"Unexpected request to {path}");
                Assert.AreEqual(response.Path, path);
                var mediaType = path == CertificatePath ? "application/pem-certificate-chain" :
                    response.Status == HttpStatusCode.OK ? "application/json" : "application/problem+json";
                var result = new HttpResponseMessage(response.Status)
                {
                    Content = new StringContent(response.Body, Encoding.UTF8)
                };
                result.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
                result.Headers.Add("Replay-Nonce", "bm9uY2U");
                return Task.FromResult(result);
            }
        }
    }
}

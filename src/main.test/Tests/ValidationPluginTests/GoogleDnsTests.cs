using Google.Apis.Dns.v1;
using Google.Apis.Dns.v1.Data;
using Google.Apis.Http;
using Google.Apis.Services;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class GoogleDnsTests
    {
        private const string Owner = "_acme-challenge.example.org.";
        private static CloudDns.DnsValidationRecord Record(string value) =>
            new(null!, new DnsLookupResult(Owner.ToUpperInvariant(), []), value);

        private sealed class Plugin(Provider provider) : CloudDns(null!, new LogService(), new ProxyService(), null!,
            new CloudDnsOptions { ProjectId = "test" })
        {
            protected override Task<CloudDnsService> CreateClient(HttpClient httpClient) =>
                Task.FromResult(new CloudDnsService(new DnsService(new BaseClientService.Initializer
                {
                    HttpClientFactory = new Factory(provider),
                    GZipEnabled = false
                })));
        }

        private sealed class Factory(Provider provider) : HttpClientFactory
        {
            protected override HttpMessageHandler CreateHandler(CreateHttpClientArgs args) => provider;
        }

        private static ResourceRecordSet Set(int ttl, params string[] values) =>
            new() { Name = Owner, Type = "TXT", Ttl = ttl, Rrdatas = values };

        private sealed class Provider : HttpMessageHandler
        {
            public ResourceRecordSet? Current { get; set; }
            public int Attempts { get; private set; }
            public int ZoneLookups { get; private set; }
            public Action? BeforeChange { get; set; }
            public bool Reject { get; set; }
            public bool FailRead { get; set; }
            public bool OmitAcknowledgment { get; set; }

            private static HttpResponseMessage Reply(object body, HttpStatusCode status = HttpStatusCode.OK) =>
                new(status) { Content = new StringContent(JsonConvert.SerializeObject(body), Encoding.UTF8, "application/json") };

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                const string zones = "/dns/v1/projects/test/managedZones";
                var path = request.RequestUri!.AbsolutePath;
                if (request.Method == HttpMethod.Get && path == zones)
                {
                    ZoneLookups++;
                    return Reply(new { managedZones = new[] { new { id = "123", dnsName = "example.org.", visibility = "public" } } });
                }
                if (request.Method == HttpMethod.Get && path == $"{zones}/123/rrsets/{Owner}/TXT")
                {
                    if (FailRead)
                    {
                        return Reply(new { error = new { code = 403 } }, HttpStatusCode.Forbidden);
                    }
                    return Current == null
                        ? Reply(new { error = new { code = 404 } }, HttpStatusCode.NotFound)
                        : Reply(Current);
                }
                Assert.AreEqual(HttpMethod.Post, request.Method);
                Assert.AreEqual(zones + "/123/changes", path);
                var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                var change = JsonConvert.DeserializeObject<Change>(body)!;
                Attempts++;
                BeforeChange?.Invoke();
                if (Reject)
                {
                    return Reply(new { error = new { code = 403 } }, HttpStatusCode.Forbidden);
                }
                var expected = change.Deletions?.SingleOrDefault();
                if (JsonConvert.SerializeObject(expected) != JsonConvert.SerializeObject(Current))
                {
                    var status = expected == null ? HttpStatusCode.Conflict : HttpStatusCode.PreconditionFailed;
                    return Reply(new { error = new { code = (int)status } }, status);
                }
                Current = change.Additions?.SingleOrDefault();
                return OmitAcknowledgment ? Reply(new { }) : Reply(new { id = "1", status = "pending" });
            }
        }

        [TestMethod]
        public async Task PreservesUnrelatedValuesAndLatestTtlAcrossMultipleChallenges()
        {
            using var provider = new Provider { Current = Set(900, "\"keep\" \"both\"", "\"Token\"") };
            using var plugin = new Plugin(provider);
            var first = Record("token");
            var second = Record("other");
            Assert.IsTrue(await plugin.CreateRecord(first));
            Assert.IsTrue(await plugin.CreateRecord(second));
            Assert.AreEqual(900, provider.Current!.Ttl);
            Assert.IsTrue(provider.Current.Rrdatas.SequenceEqual(["\"keep\" \"both\"", "\"Token\"", "\"token\"", "\"other\""]));

            provider.Current = Set(1200, "\"added\"", "\"token\"", "\"other\"");
            await plugin.DeleteRecord(first);
            Assert.IsTrue(provider.Current.Rrdatas.SequenceEqual(["\"added\"", "\"other\""]));
            await plugin.DeleteRecord(second);
            Assert.AreEqual(1200, provider.Current.Ttl);
            Assert.AreEqual("\"added\"", provider.Current.Rrdatas.Single());
            Assert.AreEqual(2, provider.ZoneLookups);
        }

        [TestMethod]
        public async Task NewSetIsDeletedOnlyWhenEmpty()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            Assert.AreEqual("\"mine\"", provider.Current!.Rrdatas.Single());
            await plugin.DeleteRecord(record);
            Assert.IsNull(provider.Current);
            Assert.AreEqual(2, provider.Attempts);
        }

        [TestMethod]
        public async Task ConcurrentEditsTriggerFreshReadsOnCreateAndCleanup()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            provider.BeforeChange = () => provider.Current = Set(100, "\"other\"");
            Assert.IsTrue(await plugin.CreateRecord(record));
            Assert.IsTrue(provider.Current!.Rrdatas.SequenceEqual(["\"other\"", "\"mine\""]));
            provider.BeforeChange = () => provider.Current = Set(200, "\"mine\"", "\"new\"");
            await plugin.DeleteRecord(record);
            Assert.AreEqual(200, provider.Current.Ttl);
            Assert.AreEqual("\"new\"", provider.Current.Rrdatas.Single());
            Assert.AreEqual(4, provider.Attempts);
        }

        [TestMethod]
        public async Task ConcurrentCreationOfSameTokenDoesNotAuthorizeCleanup()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            provider.BeforeChange = () => provider.Current = Set(600, "\"mine\"");
            Assert.IsTrue(await plugin.CreateRecord(record));
            await plugin.DeleteRecord(record);
            Assert.AreEqual(1, provider.Attempts);
            Assert.AreEqual("\"mine\"", provider.Current!.Rrdatas.Single());
        }

        [TestMethod]
        public async Task ExternallyRemovedTokenLeavesCurrentSetUntouched()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            provider.Current = Set(1200, "\"other\"");
            await plugin.DeleteRecord(record);
            Assert.AreEqual(1, provider.Attempts);
        }

        [TestMethod]
        [DataRow("\"mine\"")]
        [DataRow("mine")]
        public async Task AlreadyPresentValueIsNeverOwned(string original)
        {
            using var provider = new Provider { Current = Set(1200, original) };
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            await plugin.DeleteRecord(record);
            Assert.AreEqual(0, provider.Attempts);
        }

        [TestMethod]
        public async Task FailedOrUnacknowledgedWritesDoNotAuthorizeDeletion()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var first = Record("first");
            var rejected = Record("rejected");
            var uncertain = Record("uncertain");
            Assert.IsTrue(await plugin.CreateRecord(first));
            provider.Reject = true;
            Assert.IsFalse(await plugin.CreateRecord(rejected));
            provider.Reject = false;
            provider.OmitAcknowledgment = true;
            Assert.IsFalse(await plugin.CreateRecord(uncertain));
            provider.OmitAcknowledgment = false;
            await plugin.DeleteRecord(rejected);
            await plugin.DeleteRecord(uncertain);
            await plugin.DeleteRecord(first);
            Assert.AreEqual("\"uncertain\"", provider.Current!.Rrdatas.Single());
            Assert.AreEqual(4, provider.Attempts);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task FailedReadOrRejectedCleanupCanRetryAgainstLatestSet(bool failRead)
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            provider.FailRead = failRead;
            provider.Reject = !failRead;
            await Assert.ThrowsAsync<Google.GoogleApiException>(() => plugin.DeleteRecord(record));

            provider.FailRead = provider.Reject = false;
            provider.Current = Set(1200, "\"mine\"", "\"other\"");
            await plugin.DeleteRecord(record);
            Assert.AreEqual("\"other\"", provider.Current!.Rrdatas.Single());
            Assert.AreEqual(1200, provider.Current.Ttl);
        }

        [TestMethod]
        public async Task UnconfirmedCleanupDoesNotDeleteRecreatedToken()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            provider.OmitAcknowledgment = true;
            await Assert.ThrowsExactlyAsync<CloudDnsService.UnconfirmedChangeException>(() => plugin.DeleteRecord(record));
            Assert.IsNull(provider.Current);

            provider.OmitAcknowledgment = false;
            provider.Current = Set(600, "\"mine\"");
            await plugin.DeleteRecord(record);
            Assert.AreEqual(2, provider.Attempts);
            Assert.AreEqual("\"mine\"", provider.Current!.Rrdatas.Single());
        }

        [TestMethod]
        public async Task PersistentConflictsStopWithoutOverwritingOtherWriter()
        {
            using var provider = new Provider();
            using var plugin = new Plugin(provider);
            provider.BeforeChange = () => provider.Current = Set(provider.Attempts, "\"other\"");
            Assert.IsFalse(await plugin.CreateRecord(Record("mine")));
            Assert.AreEqual(3, provider.Attempts);
            Assert.AreEqual("\"other\"", provider.Current!.Rrdatas.Single());
        }

        [TestMethod]
        public async Task NonStaticRecordSetIsNeverReplaced()
        {
            using var provider = new Provider { Current = Set(100, "\"other\"") };
            provider.Current.RoutingPolicy = new();
            using var plugin = new Plugin(provider);
            Assert.IsFalse(await plugin.CreateRecord(Record("mine")));
            Assert.AreEqual(0, provider.Attempts);
        }
    }
}

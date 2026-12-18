using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class GoDaddyTests
    {
        private const string Owner = "_acme-challenge";
        private static GodaddyDnsValidation.DnsValidationRecord Record(string value) =>
            new(null!, new DnsLookupResult("_ACME-challenge.example.org.", []), value);

        private sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
        {
            public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
            public new Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, false));
        }

        private sealed class Assemblies : AssemblyService
        {
            public Assemblies() : base(new Mock.Services.LogService())
            {
                _allTypes.Clear();
                _allTypes.Add(new(typeof(GodaddyArguments)));
            }
        }

        private static GodaddyOptionsFactory Factory(params string[] args)
        {
            var log = new Mock.Services.LogService();
            var parser = new ArgumentsParser(log, new Assemblies(), args);
            var protection = new ProtectedStringFactory(new MockProtector(), log);
            return new(new ArgumentsInputService(log, parser, new Mock.Services.InputService([]), null!, protection));
        }

        private static async Task<GodaddyDnsValidation> Plugin(Provider provider, GodaddyOptions? options = null)
        {
            var proxy = new Proxy(provider);
            var settings = new MockSettingsService(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });
            var parser = new DomainParseService(provider.Log, proxy, settings);
            await parser.Initialize();
            var secrets = new SecretServiceManager(null!, null!, null!, provider.Log);
            var protection = new ProtectedStringFactory(new MockProtector(), provider.Log);
            options ??= provider.Legacy
                ? new GodaddyOptions { ApiKey = protection.Protect("key"), ApiSecret = protection.Protect("secret") }
                : new GodaddyOptions { Token = protection.Protect("test-token") };
            return new(null!, provider.Log, settings, parser, options, secrets, proxy);
        }

        private sealed record Txt(string? RecordId, string Data, int Ttl, string Name = Owner, string Type = "TXT");

        private sealed class Provider(bool legacy = false) : HttpMessageHandler
        {
            public bool Legacy { get; } = legacy;
            public Mock.Services.LogService Log { get; } = new();
            public List<Txt> Records { get; } = [];
            public List<HttpMethod> Requests { get; } = [];
            public bool OmitId { get; set; }
            public bool Reject { get; set; }
            public bool FailRead { get; set; }
            public bool OmitSecondPage { get; set; }
            public bool ConcurrentRemoval { get; set; }
            public bool ConflictingLocation { get; set; }
            public bool AlternateLocationPath { get; set; }
            public int? NormalizedTtl { get; set; }
            public Action? BeforeAdd { get; set; }

            private static HttpResponseMessage Reply(object body, HttpStatusCode status = HttpStatusCode.OK) =>
                new(status) { Content = new StringContent(JsonConvert.SerializeObject(body), Encoding.UTF8, "application/json") };

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Requests.Add(request.Method);
                Assert.AreEqual(Legacy ? "sso-key key:secret" : "Bearer test-token", request.Headers.Authorization?.ToString());
                const string v1 = "/v1/domains/example.org/records";
                const string v3 = "/v3/domains/zones/example.org/dns-records";
                var path = request.RequestUri!.AbsolutePath;
                if (request.Method == HttpMethod.Get)
                {
                    if (FailRead)
                    {
                        return new(HttpStatusCode.Forbidden);
                    }
                    if (Legacy)
                    {
                        Assert.AreEqual(v1 + "/TXT/" + Owner, path);
                        return Reply(Records);
                    }
                    Assert.AreEqual(v3, path);
                    Assert.Contains("type=TXT&name=" + Owner, request.RequestUri.Query);
                    // Deliberately paginate at one record to exercise ownership checks beyond the first page.
                    var page = int.Parse(request.RequestUri.Query.Split("&page=")[1].Split('&')[0]);
                    if (page == 2 && OmitSecondPage)
                    {
                        return Reply(new { items = Array.Empty<Txt>(), totalPages = Records.Count });
                    }
                    if (Records.Count == 0)
                    {
                        // The service omits the count fields when nothing matches.
                        return Reply(new { items = Array.Empty<Txt>() });
                    }
                    return Reply(new { items = Records.Skip(page - 1).Take(1), totalPages = Records.Count });
                }
                if (request.Method == HttpMethod.Delete && Legacy)
                {
                    // The v1 API removes every value of this type at the name.
                    Assert.AreEqual(v1 + "/TXT/" + Owner, path);
                    Records.Clear();
                    return new(HttpStatusCode.NoContent);
                }
                if (request.Method == HttpMethod.Delete)
                {
                    Assert.AreEqual(1, Records.RemoveAll(r => path == $"{v3}/{r.RecordId}"));
                    return new(ConcurrentRemoval ? HttpStatusCode.NotFound : HttpStatusCode.NoContent);
                }
                Assert.AreEqual(Legacy ? HttpMethod.Patch : HttpMethod.Post, request.Method);
                Assert.AreEqual(Legacy ? v1 : v3, path);
                var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                var supplied = Legacy ? JsonConvert.DeserializeObject<Txt[]>(body)!.Single() : JsonConvert.DeserializeObject<Txt>(body)!;
                Assert.AreEqual(Owner, supplied.Name);
                Assert.AreEqual("TXT", supplied.Type);
                Assert.IsNull(supplied.RecordId);
                if (Reject)
                {
                    return new(HttpStatusCode.Forbidden);
                }
                BeforeAdd?.Invoke();
                var added = supplied with { RecordId = Legacy ? null : "id-" + supplied.Data };
                Records.Add(added);
                if (Legacy)
                {
                    return new(HttpStatusCode.NoContent);
                }
                if (NormalizedTtl is int normalized)
                {
                    added = added with { Ttl = normalized };
                    Records[^1] = added;
                }
                var response = Reply(OmitId ? supplied : added, HttpStatusCode.Created);
                var locationPath = AlternateLocationPath ? "/v3/domains/zones/zone-id/dns-records" : v3;
                response.Headers.Location = new Uri(request.RequestUri, $"{locationPath}/{(ConflictingLocation ? "wrong" : added.RecordId)}");
                return response;
            }
        }

        [TestMethod]
        public async Task EmptyListingWithoutCountsAllowsCreationAndCleanup()
        {
            using var provider = new Provider();
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            Assert.AreEqual("mine", provider.Records.Single().Data);
            await plugin.DeleteRecord(record);
            Assert.IsEmpty(provider.Records);
            Assert.IsTrue(provider.Requests.SequenceEqual([HttpMethod.Get, HttpMethod.Post, HttpMethod.Get, HttpMethod.Delete]));
        }

        [TestMethod]
        public async Task NormalizedTtlAndAlternateLocationPathKeepOwnership()
        {
            using var provider = new Provider { NormalizedTtl = 3600, AlternateLocationPath = true };
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            Assert.AreEqual(3600, provider.Records.Single().Ttl);
            await plugin.DeleteRecord(record);
            Assert.IsEmpty(provider.Records);
            Assert.AreEqual(HttpMethod.Delete, provider.Requests.Last());
        }

        [TestMethod]
        public async Task LegacyApiAppendsAndWarnsWithoutBulkCleanup()
        {
            using var provider = new Provider(legacy: true);
            provider.Records.Add(new(null, "original", 1800));
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            Assert.IsEmpty(provider.Log.WarningMessages);
            await plugin.DeleteRecord(record);
            Assert.IsTrue(provider.Records.SequenceEqual([new(null, "original", 1800), new(null, "mine", 1800)]));
            Assert.IsTrue(provider.Requests.SequenceEqual([HttpMethod.Get, HttpMethod.Patch, HttpMethod.Get]));
            Assert.Contains("manual cleanup", provider.Log.WarningMessages.Single());
        }

        [TestMethod]
        public async Task LegacyApiRemovesItsValueOnlyWhenNoOtherValueExists()
        {
            using var provider = new Provider(legacy: true);
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            await plugin.DeleteRecord(record);
            Assert.IsEmpty(provider.Records);
            Assert.IsTrue(provider.Requests.SequenceEqual([HttpMethod.Get, HttpMethod.Patch, HttpMethod.Get, HttpMethod.Delete]));
            Assert.IsEmpty(provider.Log.WarningMessages);

            // A value that someone else already removed needs no request and no warning.
            Assert.IsTrue(await plugin.CreateRecord(record));
            provider.Records.Clear();
            await plugin.DeleteRecord(record);
            Assert.AreEqual(HttpMethod.Get, provider.Requests.Last());
            Assert.IsEmpty(provider.Log.WarningMessages);
        }

        [TestMethod]
        public async Task CleanupRemovesOnlyNewIdsAndPreservesConcurrentEdits()
        {
            using var provider = new Provider();
            provider.Records.Add(new("old", "original", 1800));
            using var plugin = await Plugin(provider);
            var first = Record("mine");
            var second = Record("Mine");
            provider.BeforeAdd = () => provider.Records.Add(new("other-id", "other", 1800));
            Assert.IsTrue(await plugin.CreateRecord(first));
            provider.BeforeAdd = null;
            Assert.IsTrue(await plugin.CreateRecord(second));
            Assert.IsTrue(provider.Records.All(r => r.Ttl == 1800));
            await plugin.DeleteRecord(first);
            Assert.AreEqual("Mine", provider.Records.Last().Data);
            await plugin.DeleteRecord(second);
            Assert.IsTrue(provider.Records.SequenceEqual([new("old", "original", 1800), new("other-id", "other", 1800)]));
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task ExistingTokenNeverAuthorizesCleanup(bool legacy)
        {
            using var provider = new Provider(legacy);
            provider.Records.AddRange([new("old", "original", 600), new("existing", "mine", 600)]);
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            await plugin.DeleteRecord(record);
            Assert.IsTrue(provider.Requests.All(m => m == HttpMethod.Get));
            Assert.IsEmpty(provider.Log.WarningMessages);
        }

        [TestMethod]
        public async Task ChangedOrRecreatedRecordIsLeftAlone()
        {
            using var provider = new Provider();
            using var plugin = await Plugin(provider);
            var edited = Record("mine");
            var replaced = Record("second");
            Assert.IsTrue(await plugin.CreateRecord(edited));
            Assert.IsTrue(await plugin.CreateRecord(replaced));
            provider.Records[0] = provider.Records[0] with { Data = "replaced" };
            provider.Records[1] = provider.Records[1] with { RecordId = "different-id" };
            await Assert.ThrowsAsync<InvalidOperationException>(() => plugin.DeleteRecord(edited));
            await plugin.DeleteRecord(replaced);
            Assert.DoesNotContain(HttpMethod.Delete, provider.Requests);
        }

        [TestMethod]
        public async Task CleanupCanRetryFailedReadAndConfirmsRacingRemoval()
        {
            using var provider = new Provider();
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            provider.FailRead = true;
            await Assert.ThrowsAsync<HttpRequestException>(() => plugin.DeleteRecord(record));
            Assert.DoesNotContain(HttpMethod.Delete, provider.Requests);
            provider.FailRead = false;
            provider.ConcurrentRemoval = true;
            await plugin.DeleteRecord(record);
            Assert.IsEmpty(provider.Records);
            Assert.AreEqual(HttpMethod.Get, provider.Requests.Last());
        }

        [TestMethod]
        public async Task IncompleteListingCannotAuthorizeCreationOrForgetCleanup()
        {
            using var provider = new Provider();
            provider.Records.Add(new("old", "original", 600));
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsTrue(await plugin.CreateRecord(record));
            provider.OmitSecondPage = true;
            Assert.IsFalse(await plugin.CreateRecord(Record("mine")));
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
            Assert.AreEqual(1, provider.Requests.Count(method => method == HttpMethod.Post));
            Assert.DoesNotContain(HttpMethod.Delete, provider.Requests);

            provider.OmitSecondPage = false;
            await plugin.DeleteRecord(record);
            Assert.AreEqual("original", provider.Records.Single().Data);
        }

        [TestMethod]
        public async Task ConflictingResponseIdsDoNotAuthorizeCleanup()
        {
            using var provider = new Provider { ConflictingLocation = true };
            using var plugin = await Plugin(provider);
            var record = Record("mine");
            Assert.IsFalse(await plugin.CreateRecord(record));
            await plugin.DeleteRecord(record);
            Assert.AreEqual("mine", provider.Records.Single().Data);
            Assert.DoesNotContain(HttpMethod.Delete, provider.Requests);
        }

        [TestMethod]
        public async Task FailedReadsAndAmbiguousOrRejectedWritesNeverAuthorizeCleanup()
        {
            using var provider = new Provider { FailRead = true };
            using var plugin = await Plugin(provider);
            Assert.IsFalse(await plugin.CreateRecord(Record("fail")));
            Assert.HasCount(1, provider.Requests);
            provider.FailRead = false;
            provider.Reject = true;
            var rejected = Record("rejected");
            Assert.IsFalse(await plugin.CreateRecord(rejected));
            provider.Reject = false;
            provider.OmitId = true;
            var ambiguous = Record("ambiguous");
            Assert.IsFalse(await plugin.CreateRecord(ambiguous));
            await plugin.DeleteRecord(rejected);
            await plugin.DeleteRecord(ambiguous);
            Assert.AreEqual("ambiguous", provider.Records.Single().Data);
            Assert.DoesNotContain(HttpMethod.Delete, provider.Requests);
        }

        [TestMethod]
        public async Task AcceptsProtectedTokenOrLegacyCredentialsExclusively()
        {
            var factory = Factory("--godaddytoken", "test-token");
            var options = await factory.Default();
            Assert.IsNotNull(options);
            Assert.AreEqual("test-token", options.Token?.Value);
            Assert.AreEqual("********", options.Token?.DisplayValue);
            Assert.IsTrue(factory.Describe(options).Single(x => x.Item1.ArgumentName == "godaddytoken").Item1.Secret);
            Assert.IsNull(options.ApiKey);
            var protection = new ProtectedStringFactory(new MockProtector(), new Mock.Services.LogService());
            var settings = new MockSettingsService(new Settings { Security = new SecuritySettings { EncryptConfig = true } });
            var json = new GodaddyJson(new WacsJsonPluginsOptionsFactory(settings, protection));
            var serialized = System.Text.Json.JsonSerializer.Serialize(options, json.GodaddyOptions);
            Assert.DoesNotContain("test-token", serialized);
            var restored = System.Text.Json.JsonSerializer.Deserialize(serialized, json.GodaddyOptions);
            Assert.AreEqual("test-token", restored?.Token?.Value);
            var legacy = await Factory("--apikey", "key", "--apisecret", "secret").Default();
            Assert.AreEqual("key", legacy?.ApiKey?.Value);
            Assert.AreEqual("secret", legacy?.ApiSecret?.Value);
            var mixed = Factory("--godaddytoken", "test-token", "--apikey", "key");
            await Assert.ThrowsAsync<ArgumentException>(() => mixed.Default());
            await Assert.ThrowsAsync<ArgumentException>(() => mixed.Aquire(new Mock.Services.InputService([]), RunLevel.Interactive));
            using var provider = new Provider();
            using var plugin = await Plugin(provider, new GodaddyOptions());
            Assert.IsFalse(await plugin.CreateRecord(Record("mine")));
            Assert.IsEmpty(provider.Requests);
        }
    }
}

using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Dreamhost;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public class ProviderCorrectnessTests
{
    private const string Owner = "_acme-challenge.child.example.org";
    private readonly Mock.Services.LogService _log = new();
    private readonly MockSettingsService _settings = new(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });
    private SecretServiceManager Secrets => new(null!, null!, null!, _log);
    private ProtectedString Key => new ProtectedStringFactory(new MockProtector(), _log).Create("fixture");
    private static DnsValidation<T>.DnsValidationRecord Record<T>() => new(null!, new DnsLookupResult(Owner, []), "Token");

    private sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => throw new NotSupportedException();
        public new Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, false));
    }

    private sealed record Request(HttpMethod Method, Uri Uri, string? Body, string? Authorization);

    private sealed class Provider : HttpMessageHandler
    {
        private readonly Queue<(string Json, HttpStatusCode Status)> _responses = [];
        public List<Request> Requests { get; } = [];
        public void Reply(string json, HttpStatusCode status = HttpStatusCode.OK) => _responses.Enqueue((json, status));

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content == null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add(new(request.Method, request.RequestUri!, body, request.Headers.Authorization?.ToString()));
            var (json, status) = _responses.Dequeue();
            return new HttpResponseMessage(status)
            {
                RequestMessage = request,
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        }
    }

    [TestMethod]
    public async Task DreamHostConfirmsBothChangesOnTheSameClient()
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        var client = new DnsManagementClient("fixture", _log, http) { PollInterval = TimeSpan.Zero };
        provider.Reply("""{"data":[]}""");
        provider.Reply("""{"taskId":"17"}""", HttpStatusCode.Accepted);
        provider.Reply("""{"taskId":"17","status":"scheduled"}""");
        provider.Reply("""{"status":"success"}""");
        provider.Reply("""{"data":[{"name":"_acme-challenge","type":"TXT","value":"token"},{"name":"_acme-challenge","type":"TXT","value":"Token"}]}""");
        provider.Reply("""{"taskId":"18"}""", HttpStatusCode.Accepted);
        provider.Reply("""{"status":"success"}""");

        await client.CreateRecord(Owner, RecordType.TXT, "Token");
        await client.DeleteRecord(Owner, RecordType.TXT, "Token");

        Assert.IsTrue(provider.Requests.All(r => r.Authorization == "Bearer fixture" && !r.Uri.Query.Contains("fixture")));
        var add = provider.Requests.Single(r => r.Method == HttpMethod.Post);
        var delete = provider.Requests.Single(r => r.Method == HttpMethod.Delete);
        Assert.AreEqual("/v1/dns/child.example.org", add.Uri.AbsolutePath);
        Assert.AreEqual(add.Uri.AbsolutePath, delete.Uri.AbsolutePath);
        var created = JsonSerializer.Deserialize<JsonElement>(add.Body!).GetProperty("records")[0];
        var removed = JsonSerializer.Deserialize<JsonElement>(delete.Body!).GetProperty("record");
        Assert.AreEqual("_acme-challenge", created.GetProperty("name").GetString());
        Assert.AreEqual("_acme-challenge", removed.GetProperty("name").GetString());
        Assert.AreEqual("Token", created.GetProperty("fields").GetProperty("content").GetString());
        Assert.AreEqual("Token", removed.GetProperty("value").GetString());
        Assert.AreEqual("/v1/tasks/18", provider.Requests.Last().Uri.AbsolutePath);
    }

    [TestMethod]
    [DataRow(HttpStatusCode.Forbidden, """{"taskId":"17"}""", null)]
    [DataRow(HttpStatusCode.Accepted, "{}", null)]
    [DataRow(HttpStatusCode.Accepted, """{"taskId":"17"}""", "{}")]
    [DataRow(HttpStatusCode.Accepted, """{"taskId":"17"}""", """{"status":"failure"}""")]
    [DataRow(HttpStatusCode.Accepted, """{"taskId":"17"}""", """{"status":"success","taskId":"18"}""")]
    public async Task DreamHostRejectedOrUnconfirmedAddFailsPreparation(HttpStatusCode status, string reply, string? task)
    {
        using var provider = new Provider();
        using var plugin = new DreamhostDnsValidation(null!, _log, _settings, new Proxy(provider), Secrets, new DreamhostOptions { ApiKey = Key });
        provider.Reply("""{"data":[]}""");
        provider.Reply(reply, status);
        if (task != null)
        {
            provider.Reply(task);
        }
        var record = Record<DreamhostDnsValidation>();
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(task == null ? 2 : 3, provider.Requests.Count);
        Assert.IsFalse(provider.Requests.Any(r => r.Method == HttpMethod.Delete));
    }

    [TestMethod]
    [DataRow("""{"data":[],"meta":{"offset":0,"total":1}}""")]
    [DataRow("""{"data":[{"name":"_acme-challenge","type":"TXT","value":"other","domain":"other.org"}]}""")]
    [DataRow("""{"unexpected":[]}""")]
    public async Task DreamHostRejectsIncompleteOrUnknownListings(string body)
    {
        using var provider = new Provider();
        using var plugin = new DreamhostDnsValidation(null!, _log, _settings, new Proxy(provider), Secrets, new DreamhostOptions { ApiKey = Key });
        provider.Reply(body);
        Assert.IsFalse(await plugin.CreateRecord(Record<DreamhostDnsValidation>()));
        Assert.AreEqual(1, provider.Requests.Count);
    }

    [TestMethod]
    public async Task DreamHostPreservesPreexistingValueAndDoesNotFallBackOnAccessDenied()
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        var client = new DnsManagementClient("fixture", _log, http);
        provider.Reply("""{"data":[{"name":"_acme-challenge","type":"TXT","value":"Token"}],"meta":{"offset":0,"total":1}}""");
        await client.CreateRecord(Owner, RecordType.TXT, "Token");
        await client.DeleteRecord(Owner, RecordType.TXT, "Token");
        provider.Reply("{}", HttpStatusCode.Forbidden);
        await Assert.ThrowsExactlyAsync<HttpRequestException>(() => client.CreateRecord(Owner, RecordType.TXT, "Other"));
        Assert.AreEqual(2, provider.Requests.Count);
        Assert.IsTrue(provider.Requests.All(r => r.Method == HttpMethod.Get));
    }

    [TestMethod]
    public async Task DreamHostUsesConfirmedParentZoneAndRejectsFailedDelete()
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        var client = new DnsManagementClient("fixture", _log, http);
        provider.Reply("{}", HttpStatusCode.NotFound);
        provider.Reply("""{"data":[]}""");
        provider.Reply("""{"taskId":"17"}""", HttpStatusCode.Accepted);
        provider.Reply("""{"status":"success"}""");
        provider.Reply("""{"data":[{"name":"_acme-challenge.child","type":"TXT","value":"\"Token\""}]}""");
        provider.Reply("""{"taskId":"18"}""", HttpStatusCode.Accepted);
        provider.Reply("""{"status":"failure"}""");
        await client.CreateRecord(Owner, RecordType.TXT, "Token");
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => client.DeleteRecord(Owner, RecordType.TXT, "Token"));
        await client.DeleteRecord(Owner, RecordType.TXT, "Token");
        var deletion = provider.Requests.Single(r => r.Method == HttpMethod.Delete);
        Assert.AreEqual("/v1/dns/example.org", deletion.Uri.AbsolutePath);
        Assert.AreEqual("\"Token\"", JsonSerializer.Deserialize<JsonElement>(deletion.Body!).GetProperty("record").GetProperty("value").GetString());
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("@")]
    [DataRow("_Acme-Challenge")]
    public async Task SimplyRemovesOnlyTheExactToken(string relativeName)
    {
        using var provider = new Provider();
        using var plugin = new SimplyDnsValidation(null!, _log, _settings, new Proxy(provider), Secrets, new SimplyOptions { ApiKey = Key });
        provider.Reply("""{"products":[{"object":"example","domain":{"name_idn":"CHILD.example.org."}}]}""");
        provider.Reply("""{"record":{"id":2}}""");
        provider.Reply($$"""
            {"records":[
                {"record_id":1,"type":"TXT","name":"{{relativeName}}","data":"token"},
                {"record_id":2,"type":"TXT","name":"{{relativeName}}","data":"Token"},
                {"record_id":3,"type":"TXT","name":"other","data":"Token"}
            ]}
            """);
        provider.Reply("{}");
        var target = relativeName is "" or "@" ? "child.example.org" : Owner + ".";
        var record = new SimplyDnsValidation.DnsValidationRecord(null!, new DnsLookupResult(target, []), "Token");
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        var deleted = provider.Requests.Single(r => r.Method == HttpMethod.Delete);
        Assert.AreEqual("/2/my/products/example/dns/records/2/", deleted.Uri.AbsolutePath);
    }

    [TestMethod]
    public async Task SimplyRejectsReassignedIdEvenWhenAnotherIdHasTheSameValue()
    {
        using var provider = new Provider();
        using var plugin = new SimplyDnsValidation(null!, _log, _settings, new Proxy(provider), Secrets, new SimplyOptions { ApiKey = Key });
        provider.Reply("""{"products":[{"object":"example","domain":{"name_idn":"child.example.org"}}]}""");
        provider.Reply("""{"record":{"id":2}}""");
        provider.Reply("""
            {"records":[
                {"record_id":1,"type":"TXT","name":"_acme-challenge","data":"Token"},
                {"record_id":2,"type":"TXT","name":"_acme-challenge","data":"token"}
            ]}
            """);
        var record = Record<SimplyDnsValidation>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        Assert.IsFalse(provider.Requests.Any(r => r.Method == HttpMethod.Delete));
    }

    [TestMethod]
    [DataRow("Webnames")]
    [DataRow("IPProjects")]
    public async Task RejectedCleanupReachesTheCaller(string name)
    {
        using var provider = new Provider();
        var proxy = new Proxy(provider);
        var parser = new DomainParseService(_log, proxy, _settings);
        await parser.Initialize();
        provider.Reply("{}");
        provider.Reply("{}", HttpStatusCode.Forbidden);
        if (name == "Webnames")
        {
            using var plugin = new Webnames(new WebnamesOptions { APIUsername = "user", APIKey = Key }, null!, _log, _settings, proxy, Secrets, parser);
            var record = Record<Webnames>();
            Assert.IsTrue(await plugin.CreateRecord(record));
            await Assert.ThrowsExactlyAsync<HttpRequestException>(() => plugin.DeleteRecord(record));
            Assert.Contains("txt=Token", provider.Requests.Last().Uri.Query);
        }
        else
        {
            using var plugin = new IPProjects(new IPProjectsOptions { ApiKey = Key }, null!, _log, _settings, proxy, Secrets, parser);
            var record = Record<IPProjects>();
            Assert.IsTrue(await plugin.CreateRecord(record));
            await Assert.ThrowsExactlyAsync<HttpRequestException>(() => plugin.DeleteRecord(record));
            Assert.AreEqual(provider.Requests.First().Body, provider.Requests.Last().Body);
        }
        Assert.AreEqual(2, provider.Requests.Count);
    }

    [TestMethod]
    public async Task LinodeCleansEachConfirmedRecordOnceAndDeclinesAChangedToken()
    {
        using var provider = new Provider();
        using var plugin = new LinodeDnsValidation(null!, _log, _settings, new LinodeOptions { ApiToken = Key }, Secrets, new Proxy(provider));
        const string zones = """{"page":1,"pages":1,"results":2,"data":[{"id":1,"domain":"example.org"},{"id":2,"domain":"hild.example.org"}]}""";
        provider.Reply(zones);
        provider.Reply("""{"id":4}""");
        provider.Reply(zones);
        provider.Reply("""{"id":5}""");
        provider.Reply("""{"id":5,"name":"_acme-challenge.child","type":"TXT","target":"token"}""");
        provider.Reply("{}");
        provider.Reply("""{"id":4,"name":"_acme-challenge.child","type":"TXT","target":"other"}""");
        var first = Record<LinodeDnsValidation>();
        var second = new LinodeDnsValidation.DnsValidationRecord(null!, first.Authority, "token");
        Assert.IsTrue(await plugin.CreateRecord(first));
        Assert.IsTrue(await plugin.CreateRecord(second));
        await plugin.DeleteRecord(second);
        await plugin.DeleteRecord(second);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(first));
        Assert.AreEqual("/v4/domains/1/records/5", provider.Requests.Single(r => r.Method == HttpMethod.Delete).Uri.AbsolutePath);
    }

    [TestMethod]
    public async Task CloudflareDoesNotUseAParentWhenTheFinalPageIsEmpty()
    {
        using var provider = new Provider();
        using var plugin = new Cloudflare(new CloudflareOptions { ApiToken = Key }, new Proxy(provider), null!, Secrets, _log, _settings);
        provider.Reply("""{"success":true,"result_info":{"page":1,"count":1,"total_count":2},"result":[{"id":"parent","name":"example.org"}]}""");
        provider.Reply("""{"success":true,"result_info":{"page":2,"count":0,"total_count":2},"result":[]}""");
        Assert.IsFalse(await plugin.CreateRecord(Record<Cloudflare>()));
        Assert.AreEqual(2, provider.Requests.Count);
    }

    [TestMethod]
    [DataRow("Bunny", false)]
    [DataRow("Bunny", true)]
    [DataRow("Linode", false)]
    [DataRow("Linode", true)]
    [DataRow("Cloudflare", false)]
    [DataRow("Cloudflare", true)]
    public async Task DelegatedZoneRequiresAllPagesAndCleanupUsesConfirmedIds(string name, bool failedPage)
    {
        using var provider = new Provider();
        var proxy = new Proxy(provider);
        switch (name)
        {
            case "Bunny":
                provider.Reply("""{"CurrentPage":1,"TotalItems":2,"HasMoreItems":true,"Items":[{"Id":1,"Domain":"example.org"}]}""");
                provider.Reply("""{"CurrentPage":2,"TotalItems":2,"HasMoreItems":false,"Items":[{"Id":2,"Domain":"Child.Example.org."}]}""",
                    failedPage ? HttpStatusCode.Forbidden : HttpStatusCode.OK);
                provider.Reply("""{"Id":3,"Name":"_acme-challenge","Type":3,"Value":"Token"}""");
                provider.Reply("""
                    {"Id":2,"Domain":"child.example.org","Records":[
                        {"Id":1,"Name":"_acme-challenge","Type":3,"Value":"other"},
                        {"Id":3,"Name":"_acme-challenge","Type":3,"Value":"Token"}
                    ]}
                    """);
                provider.Reply("{}");
                using (var bunny = new BunnyValidation(new BunnyOptions { APIKey = Key }, null!, _log, _settings, proxy, Secrets))
                {
                    await Exercise(bunny, "/dnszone/2/records", "/dnszone/2/records/3");
                }
                break;
            case "Linode":
                provider.Reply("""{"page":1,"pages":2,"results":2,"data":[{"id":1,"domain":"example.org"}]}""");
                provider.Reply("""{"page":2,"pages":2,"results":2,"data":[{"id":2,"domain":"Child.Example.org."}]}""",
                    failedPage ? HttpStatusCode.Forbidden : HttpStatusCode.OK);
                provider.Reply("""{"id":3}""");
                provider.Reply("""{"id":3,"name":"_acme-challenge","type":"TXT","target":"Token"}""");
                provider.Reply("{}");
                using (var linode = new LinodeDnsValidation(null!, _log, _settings, new LinodeOptions { ApiToken = Key }, Secrets, proxy))
                {
                    await Exercise(linode, "/v4/domains/2/records", "/v4/domains/2/records/3");
                }
                break;
            default:
                provider.Reply("""{"success":true,"result_info":{"page":1,"count":1,"total_count":2},"result":[{"id":"parent","name":"example.org"}]}""");
                provider.Reply(failedPage
                    ? """{"success":false,"result":[],"errors":[{"code":1,"message":"Rejected"}]}"""
                    : """{"success":true,"result_info":{"page":2,"count":1,"total_count":2},"result":[{"id":"child","name":"Child.Example.org."}]}""");
                const string reply = """{"success":true,"result":{"id":"created","type":"TXT","name":"_acme-challenge.child.example.org","content":"Token"}}""";
                provider.Reply(reply.Replace("\"Token\"", "\"\\\"Token\\\"\""));
                provider.Reply(reply);
                provider.Reply("""{"success":true,"result":{"id":"created"}}""");
                using (var cloudflare = new Cloudflare(new CloudflareOptions { ApiToken = Key }, proxy, null!, Secrets, _log, _settings))
                {
                    await Exercise(cloudflare, "/zones/child/dns_records", "/zones/child/dns_records/created");
                }
                break;
        }

        async Task Exercise<T>(DnsValidation<T> plugin, string addPath, string deletePath)
        {
            var record = Record<T>();
            Assert.AreEqual(!failedPage, await plugin.CreateRecord(record));
            Assert.Contains("page=2", provider.Requests[1].Uri.Query);
            if (failedPage)
            {
                Assert.AreEqual(2, provider.Requests.Count);
                Assert.IsTrue(provider.Requests.All(r => r.Method == HttpMethod.Get));
                return;
            }
            await plugin.DeleteRecord(record);
            await plugin.DeleteRecord(record);
            var add = provider.Requests.Single(r => r.Method == HttpMethod.Post || r.Method == HttpMethod.Put);
            StringAssert.EndsWith(add.Uri.AbsolutePath, addPath);
            if (name != "Cloudflare")
            {
                var field = name == "Bunny" ? "Name" : "name";
                Assert.AreEqual("_acme-challenge", JsonSerializer.Deserialize<JsonElement>(add.Body!).GetProperty(field).GetString());
            }
            var remove = provider.Requests.Single(r => r.Method == HttpMethod.Delete);
            StringAssert.EndsWith(remove.Uri.AbsolutePath, deletePath);
            Assert.AreEqual(5, provider.Requests.Count);
        }
    }
}

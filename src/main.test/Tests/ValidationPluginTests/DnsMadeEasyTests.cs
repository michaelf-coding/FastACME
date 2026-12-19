using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Plugins.ValidationPlugins;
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

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public class DnsMadeEasyTests
{
    private const string Owner = "_acme-challenge";

    private static DnsMadeEasyDnsValidation.DnsValidationRecord Record(string value) =>
        new(null!, new DnsLookupResult(Owner + ".example.org", []), value);

    private sealed class Proxy(Provider provider) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(provider, false));
        public new Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(provider, false));
    }

    private static async Task<DnsMadeEasyDnsValidation> Plugin(Provider provider)
    {
        var log = new Mock.Services.LogService();
        var proxy = new Proxy(provider);
        var settings = new MockSettingsService(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });
        var parser = new DomainParseService(log, proxy, settings);
        await parser.Initialize();
        var protection = new ProtectedStringFactory(new MockProtector(), log);
        var options = new DnsMadeEasyOptions { ApiKey = protection.Protect("key"), ApiSecret = protection.Protect("secret") };
        return new(null!, log, settings, parser, options, new SecretServiceManager(null!, null!, null!, log), proxy);
    }

    private sealed record Txt(long Id, string Value, string Name = Owner, string Type = "TXT");

    private sealed class Provider : HttpMessageHandler
    {
        public List<Txt> Records { get; } = [new(11, "peer"), new(12, "\"existing\"")];
        public List<long> Deleted { get; } = [];
        public int Posts { get; private set; }
        public bool Reject { get; set; }
        public bool FailRead { get; set; }
        public bool ConcurrentRemoval { get; set; }
        public bool Incomplete { get; set; }
        public Func<Txt, object> Acknowledge { get; set; } = record => record;

        private static HttpResponseMessage Reply(object body, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(JsonConvert.SerializeObject(body), Encoding.UTF8, "application/json") };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            const string path = "/V2.0/dns/managed/1/records";
            var uri = request.RequestUri!;
            if (request.Method == HttpMethod.Get)
            {
                if (uri.AbsolutePath == "/V2.0/dns/managed/name")
                {
                    return Reply(new { id = 1, name = "example.org" });
                }
                Assert.AreEqual(path, uri.AbsolutePath);
                Assert.Contains("recordName=" + Owner, uri.Query);
                Assert.Contains("type=TXT", uri.Query);
                if (FailRead)
                {
                    return new(HttpStatusCode.Forbidden);
                }
                return Reply(new { data = Records, totalRecords = Records.Count, totalPages = Incomplete ? 2 : 1 });
            }
            if (request.Method == HttpMethod.Delete)
            {
                var id = long.Parse(uri.Segments.Last());
                Assert.AreEqual($"{path}/{id}", uri.AbsolutePath);
                Deleted.Add(id);
                if (Reject)
                {
                    return new(HttpStatusCode.Forbidden);
                }
                Records.RemoveAll(r => r.Id == id);
                return new(ConcurrentRemoval ? HttpStatusCode.NotFound : HttpStatusCode.OK);
            }
            Assert.AreEqual(HttpMethod.Post, request.Method);
            Assert.AreEqual(path + "/", uri.AbsolutePath);
            Posts++;
            if (Reject)
            {
                return new(HttpStatusCode.Forbidden);
            }
            var supplied = JsonConvert.DeserializeObject<Txt>(await request.Content!.ReadAsStringAsync(token))!;
            Assert.AreEqual(Owner, supplied.Name);
            Assert.AreEqual("TXT", supplied.Type);
            var added = supplied with { Id = 20 + Posts, Value = $"\"{supplied.Value}\"" };
            Records.Add(added);
            return Reply(Acknowledge(added), HttpStatusCode.Created);
        }
    }

    [TestMethod]
    public async Task DeletesOnlyConfirmedIdsOnceAcrossTwoChallengesAndAPeerEdit()
    {
        using var provider = new Provider();
        using var plugin = await Plugin(provider);
        var first = Record("first");
        var second = Record("second");
        Assert.IsTrue(await plugin.CreateRecord(first));
        Assert.IsTrue(await plugin.CreateRecord(second));
        Assert.IsEmpty(provider.Deleted);
        provider.Records.Add(new(31, "another-order"));
        await plugin.DeleteRecord(first);
        await plugin.DeleteRecord(second);
        await plugin.DeleteRecord(first);
        Assert.IsTrue(provider.Deleted.SequenceEqual([21L, 22L]));
        Assert.IsTrue(provider.Records.Select(r => r.Id).SequenceEqual([11L, 12L, 31L]));
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task MissingOrRecreatedRecordIsNeverDeletedByValue(bool duringDelete)
    {
        using var provider = new Provider { ConcurrentRemoval = duringDelete };
        provider.Records.Clear();
        using var plugin = await Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        if (!duringDelete)
        {
            provider.Records.Clear();
        }
        provider.Records.Add(new(22, "mine"));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(22, provider.Records.Single().Id);
        Assert.HasCount(duringDelete ? 1 : 0, provider.Deleted);
    }

    [TestMethod]
    [DataRow("peer")]
    [DataRow("existing")]
    public async Task AlreadyPresentValuesAreNeverOwned(string value)
    {
        using var provider = new Provider();
        using var plugin = await Plugin(provider);
        var record = Record(value);
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(0, provider.Posts);
        Assert.IsEmpty(provider.Deleted);
    }

    [TestMethod]
    [DataRow("read")]
    [DataRow("partial")]
    [DataRow("post")]
    [DataRow("missing")]
    [DataRow("reused")]
    [DataRow("wrong-value")]
    public async Task FailedOrUnconfirmedCreationCannotAuthorizeDeletion(string fault)
    {
        using var provider = new Provider
        {
            FailRead = fault == "read",
            Incomplete = fault == "partial",
            Reject = fault == "post",
            Acknowledge = added => fault switch
            {
                "missing" => new { },
                "reused" => added with { Id = 11 },
                "wrong-value" => added with { Value = "different" },
                _ => added
            }
        };
        using var plugin = await Plugin(provider);
        var record = Record("new");
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(fault is "read" or "partial" ? 0 : 1, provider.Posts);
        Assert.IsEmpty(provider.Deleted);
        Assert.AreEqual("peer", provider.Records.First().Value);
    }

    [TestMethod]
    [DataRow("edited")]
    [DataRow("read")]
    [DataRow("delete")]
    public async Task ChangedRecordsAndCleanupFailuresAreReported(string fault)
    {
        using var provider = new Provider();
        using var plugin = await Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        provider.FailRead = fault == "read";
        provider.Reject = fault == "delete";
        if (fault == "edited")
        {
            provider.Records[^1] = new(21, "different");
        }
        if (fault == "edited")
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        }
        else
        {
            var error = await Assert.ThrowsAsync<HttpRequestException>(() => plugin.DeleteRecord(record));
            Assert.AreEqual(HttpStatusCode.Forbidden, error.StatusCode);
        }
        Assert.AreEqual(fault == "delete" ? 1 : 0, provider.Deleted.Count);
        Assert.HasCount(3, provider.Records);
    }
}

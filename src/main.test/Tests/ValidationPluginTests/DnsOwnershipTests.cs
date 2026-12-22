using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json.Linq;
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

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public partial class DnsOwnershipTests
{
    private const string Zone = "example.org";
    private const string Owner = "_acme-challenge.example.org";
    private readonly Mock.Services.LogService _log = new();
    private readonly MockSettingsService _settings = new(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });
    private ProtectedStringFactory Protection => new(new MockProtector(), _log);
    private SecretServiceManager Secrets => new(null!, null!, null!, _log);

    private static DnsValidation<T>.DnsValidationRecord Record<T>(string name = Owner, string value = "mine") =>
        new(null!, new DnsLookupResult(name, []), value);

    private sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
        public new Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, false));
    }

    private sealed class Provider(Func<string, JObject?, HttpResponseMessage> reply) : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var call = request.Method.Method + " " + request.RequestUri!.PathAndQuery;
            Calls.Add(call);
            var body = request.Content == null ? null : JObject.Parse(await request.Content.ReadAsStringAsync(token));
            return reply(call, body);
        }
    }

    private static HttpResponseMessage Json(object content) => new(HttpStatusCode.OK) { Content = new StringContent(Newtonsoft.Json.JsonConvert.SerializeObject(content), Encoding.UTF8, "application/json") };

    [TestMethod]
    [DataRow("_acme-challenge.example.org.example.org", "_acme-challenge.example.org")]
    [DataRow("EXAMPLE.ORG.", "@")]
    [DataRow("_acme-challenge.Example.ORG.", "_acme-challenge")]
    public async Task HetznerRemovesOnlyItsValueAtTheOriginalZone(string owner, string host)
    {
        var path = $"/v1/zones/31/rrsets/{Uri.EscapeDataString(host)}/TXT";
        var values = new List<JObject> { new() { ["value"] = "\"first\"" } };
        using var provider = new Provider((call, body) =>
        {
            if (call == "GET /v1/zones/31")
            {
                return Json(new { zone = new { id = 31, name = Zone, ttl = 600, status = "ok" } });
            }
            if (call == "GET " + path)
            {
                return Json(new { rrset = new { name = host, type = "TXT", ttl = 600, records = values } });
            }
            if (call == "GET /v1/zones/actions/15")
            {
                return Json(new { action = new { id = 15, status = "success" } });
            }
            Assert.IsNull(body!["ttl"]);
            var change = (JObject)body["records"]!.Single();
            Assert.AreEqual("\"mine\"", (string?)change["value"]);
            if (call == $"POST {path}/actions/add_records")
            {
                values.Add(change);
                return Json(new { action = new { id = 15, status = "running" } });
            }
            Assert.AreEqual($"POST {path}/actions/remove_records", call);
            values.RemoveAll(x => (string?)x["value"] == (string?)change["value"]);
            return Json(new { action = new { id = 16, status = "success" } });
        });
        var options = new HetznerOptions { ApiToken = Protection.Protect("key"), ZoneId = "31" };
        using var plugin = new Hetzner(options, new Proxy(provider), null!, Secrets, _log, _settings);
        var record = Record<Hetzner>(owner);
        Assert.IsTrue(await plugin.CreateRecord(record));
        Assert.Contains("GET /v1/zones/actions/15", provider.Calls);
        values.Add(new() { ["value"] = "\"later\"" });
        options.ZoneId = "99";
        await plugin.DeleteRecord(record);
        await plugin.DeleteRecord(record);
        Assert.IsTrue(values.Select(x => (string?)x["value"]).SequenceEqual(["\"first\"", "\"later\""]));
        Assert.AreEqual(1, provider.Calls.Count(c => c.EndsWith("remove_records")));
    }

    [TestMethod]
    [DataRow(true, false)]
    [DataRow(false, false)]
    [DataRow(false, true)]
    public async Task Ns1NeverReplacesOrDeletesASharedRecord(bool peerBeforeCreate, bool replaced)
    {
        var answers = new List<object>();
        if (peerBeforeCreate)
        {
            answers.Add(new { answer = new[] { "peer" } });
        }
        using var provider = new Provider((call, _) =>
        {
            if (call == "GET /v1/zones")
            {
                return Json(new[] { new { zone = Zone } });
            }
            if (call == $"GET /v1/zones/{Zone}/{Owner}/TXT" && answers.Count == 0)
            {
                return new(HttpStatusCode.NotFound);
            }
            if (call == $"PUT /v1/zones/{Zone}/{Owner}/TXT")
            {
                answers.Add(new { answer = new[] { "mine" } });
            }
            var id = replaced && answers.Count > 1 ? "new" : "created";
            return Json(new { id, zone = Zone, domain = Owner, type = "TXT", answers });
        });
        using var plugin = new NS1DnsValidation(null!, _log, _settings, new Proxy(provider),
            new() { ApiKey = Protection.Protect("key") }, Secrets);
        var record = Record<NS1DnsValidation>();
        Assert.AreEqual(!peerBeforeCreate, await plugin.CreateRecord(record));
        if (!peerBeforeCreate)
        {
            answers.Add(new { answer = new[] { "peer" } });
            var warning = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
            Assert.Contains(Owner, warning.Message);
            Assert.Contains("created", warning.Message);
        }
        Assert.AreEqual(peerBeforeCreate ? 0 : 1, provider.Calls.Count(c => c.StartsWith("PUT")));
        Assert.IsFalse(provider.Calls.Any(c => c.StartsWith("DELETE") || c.StartsWith("POST")));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    public async Task DnsExitRequiresConfirmedAddAndDeclinesBroadDeletion(int code)
    {
        JObject? request = null;
        using var provider = new Provider((_, body) =>
        {
            request = body;
            return Json(new { code });
        });
        var proxy = new Proxy(provider);
        var parser = new DomainParseService(_log, proxy, _settings);
        await parser.Initialize();
        using var plugin = new DnsExitDnsValidation(null!, _log, _settings, parser,
            new() { ApiKey = Protection.Protect("key") }, Secrets, proxy);
        var record = Record<DnsExitDnsValidation>();
        Assert.AreEqual(code == 0, await plugin.CreateRecord(record));
        Assert.AreEqual(false, (bool?)request!["add"]!["overwrite"]);
        Assert.AreEqual("mine", (string?)request["add"]!["content"]);
        if (code == 0)
        {
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        }
        Assert.HasCount(1, provider.Calls);
    }

    [TestMethod]
    [DataRow("null")]
    [DataRow("repeated")]
    [DataRow("partial")]
    [DataRow("complete")]
    public async Task HetznerRequiresTheCompleteZoneListBeforePublishing(string lastPage)
    {
        const string path = "/v1/zones/32/rrsets/_acme-challenge/TXT";
        using var provider = new Provider((call, _) =>
        {
            if (call == "GET /v1/zones")
            {
                return Json(new
                {
                    zones = new[] { new { id = 31, name = "org", ttl = 600, status = "ok" } },
                    meta = new { pagination = new { page = 1, next_page = 2, last_page = 2, total_entries = 2 } }
                });
            }
            if (call == "GET /v1/zones?page=2")
            {
                if (lastPage == "null")
                {
                    return new(HttpStatusCode.OK) { Content = new StringContent("null", Encoding.UTF8, "application/json") };
                }
                var id = lastPage == "repeated" ? 31 : 32;
                return Json(new
                {
                    zones = new[] { new { id, name = Zone, ttl = 600, status = "ok" } },
                    meta = new { pagination = new { page = 2, total_entries = lastPage == "partial" ? 3 : 2 } }
                });
            }
            if (call == $"GET {path}")
            {
                return new(HttpStatusCode.NotFound);
            }
            Assert.AreEqual($"POST {path}/actions/add_records", call);
            return Json(new { action = new { id = 10, status = "success" } });
        });
        var options = new HetznerOptions { ApiToken = Protection.Protect("key") };
        using var plugin = new Hetzner(options, new Proxy(provider), null!, Secrets, _log, _settings);
        Assert.AreEqual(lastPage == "complete", await plugin.CreateRecord(Record<Hetzner>()));
        Assert.HasCount(lastPage == "complete" ? 4 : 2, provider.Calls);
    }

    [TestMethod]
    [DataRow("existing")]
    [DataRow("changed")]
    [DataRow("rejected-add")]
    [DataRow("rejected-delete")]
    public async Task HetznerProtectsExistingAndRecreatedValuesAndChecksAcknowledgments(string scenario)
    {
        JObject? value = scenario == "existing" ? new() { ["value"] = "\"mine\"" } : null;
        using var provider = new Provider((call, body) =>
        {
            if (call == "GET /v1/zones/31")
            {
                return Json(new { zone = new { id = 31, name = Zone, ttl = 600, status = "ok" } });
            }
            if (call.StartsWith("GET"))
            {
                return value == null ? new(HttpStatusCode.NotFound)
                    : Json(new { rrset = new { name = "_acme-challenge", type = "TXT", records = new[] { value } } });
            }
            if (call.EndsWith("add_records"))
            {
                value = (JObject)body!["records"]!.Single();
                var status = scenario == "rejected-add" ? "error" : "success";
                return Json(new { action = new { id = 11, status } });
            }
            return Json(new { action = new { id = 12, status = "error" } });
        });
        var options = new HetznerOptions { ApiToken = Protection.Protect("key"), ZoneId = "31" };
        using var plugin = new Hetzner(options, new Proxy(provider), null!, Secrets, _log, _settings);
        var record = Record<Hetzner>();
        Assert.AreEqual(scenario != "rejected-add", await plugin.CreateRecord(record));
        if (scenario == "changed")
        {
            value!["comment"] = "peer";
        }
        if (scenario is "changed" or "rejected-delete")
        {
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        }
        await plugin.DeleteRecord(record);
        Assert.AreEqual(scenario == "existing" ? 0 : 1, provider.Calls.Count(c => c.EndsWith("add_records")));
        Assert.AreEqual(scenario == "rejected-delete" ? 1 : 0, provider.Calls.Count(c => c.EndsWith("remove_records")));
    }

    [TestMethod]
    public async Task Ns1UnconfirmedCreationCannotAuthorizeCleanup()
    {
        using var provider = new Provider((call, _) => call switch
        {
            "GET /v1/zones" => Json(new[] { new { zone = Zone } }),
            $"GET /v1/zones/{Zone}/{Owner}/TXT" => new(HttpStatusCode.NotFound),
            _ => Json(new { id = "wrong", zone = Zone, domain = Owner, type = "TXT", answers = new[] { new { answer = new[] { "peer" } } } })
        });
        using var plugin = new NS1DnsValidation(null!, _log, _settings, new Proxy(provider),
            new() { ApiKey = Protection.Protect("key") }, Secrets);
        var record = Record<NS1DnsValidation>();
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.HasCount(3, provider.Calls);
        Assert.IsFalse(provider.Calls.Any(c => c.StartsWith("DELETE")));
    }
}

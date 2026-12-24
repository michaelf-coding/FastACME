using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json.Linq;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using TransIp.Library;
using TransIpPlugin = PKISharp.WACS.Plugins.ValidationPlugins.Dns.TransIp;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

public partial class DnsOwnershipTests
{
    private const string OtherZone = "example.net";
    private const string OtherOwner = "_acme-challenge.example.net";

    private async Task<DomainParseService> Parser()
    {
        var parser = new DomainParseService(_log, new Mock.Services.ProxyService(), _settings);
        await parser.Initialize();
        return parser;
    }

    [TestMethod]
    public async Task LuaDnsRemovesEveryValueOfTheSameName()
    {
        var id = 0;
        using var provider = new Provider((call, body) => call switch
        {
            "GET /v1/zones" => Json(new[] { new { id = 7, name = Zone } }),
            "POST /v1/zones/7/records" => Json(new { id = ++id, zone_id = 7, name = body!["name"], content = body["content"] }),
            _ when call.StartsWith("DELETE /v1/zones/7/records/") => Json(new { }),
            _ => throw new InvalidOperationException(call)
        });
        var options = new LuaDnsOptions { Username = "user", APIKey = Protection.Protect("key") };
        using var plugin = new LuaDns(null!, new Proxy(provider), _log, _settings, Secrets, options);
        using var other = new LuaDns(null!, new Proxy(provider), _log, _settings, Secrets, options);
        var first = Record<LuaDns>(value: "first");
        var second = Record<LuaDns>(value: "second");
        Assert.IsTrue(await plugin.CreateRecord(first));
        Assert.IsTrue(await plugin.CreateRecord(second));
        await other.DeleteRecord(first);
        await plugin.DeleteRecord(first);
        await plugin.DeleteRecord(second);
        await plugin.DeleteRecord(second);
        CollectionAssert.AreEqual(
            new[] { "DELETE /v1/zones/7/records/1", "DELETE /v1/zones/7/records/2" },
            provider.Calls.Where(x => x.StartsWith("DELETE")).ToArray());
    }

    [TestMethod]
    public async Task InfomaniakRemovesOnlyTheRequestedRecord()
    {
        var id = 40;
        using var provider = new Provider((call, body) => call switch
        {
            "GET /1/product?service_name=domain&customer_name=example.org" =>
                Json(new { result = "success", data = new[] { new { id = 7, customer_name = Zone } } }),
            "POST /1/domain/7/dns/record" => Json(new { result = "success", data = ++id }),
            _ when call.StartsWith("DELETE /1/domain/7/dns/record/") => Json(new { result = "success", data = true }),
            _ => throw new InvalidOperationException(call)
        });
        var options = new InfomaniakOptions { ApiToken = Protection.Protect("token") };
        using var plugin = new InfomaniakDnsValidation(null!, _log, new Proxy(provider), _settings, await Parser(), options, Secrets);
        var first = Record<InfomaniakDnsValidation>();
        var second = Record<InfomaniakDnsValidation>("_acme-challenge.www.example.org");
        Assert.IsTrue(await plugin.CreateRecord(first));
        Assert.IsTrue(await plugin.CreateRecord(second));
        string[] Deleted() => [.. provider.Calls.Where(x => x.StartsWith("DELETE")).Select(x => x.Split('/').Last())];
        await plugin.DeleteRecord(first);
        CollectionAssert.AreEqual(new[] { "41" }, Deleted());
        await plugin.DeleteRecord(second);
        await plugin.DeleteRecord(second);
        CollectionAssert.AreEqual(new[] { "41", "42" }, Deleted());
    }

    [TestMethod]
    [DataRow(Owner, true)]
    [DataRow(OtherOwner, false)]
    public async Task HetznerOnlyRejectsNamesOfAmbiguousZones(string owner, bool unique)
    {
        using var provider = new Provider((call, _) => call switch
        {
            "GET /v1/zones" => Json(new
            {
                zones = new[] { (31, Zone), (32, OtherZone), (33, OtherZone) }.
                    Select(x => new { id = x.Item1, name = x.Item2, ttl = 600, status = "ok" }),
                meta = new { pagination = new { page = 1, last_page = 1, total_entries = 3 } }
            }),
            "GET /v1/zones/31/rrsets/_acme-challenge/TXT" => new(HttpStatusCode.NotFound),
            "POST /v1/zones/31/rrsets/_acme-challenge/TXT/actions/add_records" => Json(new { action = new { id = 10, status = "success" } }),
            _ => throw new InvalidOperationException(call)
        });
        var options = new HetznerOptions { ApiToken = Protection.Protect("key") };
        using var plugin = new Hetzner(options, new Proxy(provider), null!, Secrets, _log, _settings);
        Assert.AreEqual(unique, await plugin.CreateRecord(Record<Hetzner>(owner)));
        Assert.HasCount(unique ? 3 : 1, provider.Calls);
    }

    [TestMethod]
    [DataRow(Owner, true)]
    [DataRow("_acme-challenge.sub.example.org", false)]
    public async Task Level27OnlyRejectsNamesOfAmbiguousZones(string owner, bool unique)
    {
        using var provider = new Provider((call, _) => call switch
        {
            "GET /v1/domains?filter=example.org" => Json(new
            {
                domains = new[] { (31, Zone), (32, "sub.example.org"), (33, "sub.example.org") }.
                    Select(x => new { id = x.Item1, fullname = x.Item2 })
            }),
            "POST /v1/domains/31/records" => Json(new { record = new { id = 1 } }),
            _ => throw new InvalidOperationException(call)
        });
        var options = new Level27Options { ApiKey = Protection.Protect("key") };
        using var plugin = new Level27Validation(options, null!, _log, _settings, new Proxy(provider), Secrets, await Parser());
        Assert.AreEqual(unique, await plugin.CreateRecord(Record<Level27Validation>(owner)));
        Assert.HasCount(unique ? 2 : 1, provider.Calls);
    }

    [TestMethod]
    public async Task TransIpSignsInOncePerRun()
    {
        using var key = RSA.Create(2048);
        using var provider = new Provider((call, _) => call switch
        {
            "POST /v6/auth" => Json(new { token = "fixture" }),
            "POST /v6/domains/example.org/dns" or "DELETE /v6/domains/example.org/dns" => Json(new { }),
            _ => throw new InvalidOperationException(call)
        });
        var options = new TransIpOptions { Login = "user", PrivateKey = Protection.Protect(key.ExportPkcs8PrivateKeyPem()) };
        using var plugin = new TransIpPlugin(null!, _log, new Proxy(provider), _settings, await Parser(), Secrets, options);
        var record = Record<TransIpPlugin>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        CollectionAssert.AreEqual(
            new[] { "POST /v6/auth", "POST /v6/domains/example.org/dns", "DELETE /v6/domains/example.org/dns" }, provider.Calls);
    }

    [TestMethod]
    public async Task TransIpReportsTheReasonOfAFailedLogin()
    {
        using var key = RSA.Create(2048);
        var accept = false;
        using var provider = new Provider((call, _) => call switch
        {
            "POST /v6/auth" when accept => Json(new { token = "fixture" }),
            "POST /v6/auth" => new(HttpStatusCode.Unauthorized) { Content = new StringContent("""{"error":"Unknown login"}""") },
            "GET /v6/domains" => Json(new { domains = new[] { new { name = Zone } } }),
            _ => throw new InvalidOperationException(call)
        });
        using var http = new HttpClient(provider, false);
        var service = new DnsService(new AuthenticationService("user", key.ExportPkcs8PrivateKeyPem(), http), http);
        var error = await Assert.ThrowsAsync<Exception>(service.ListDomains);
        Assert.Contains("401", error.Message);
        Assert.Contains("Unknown login", error.Message);
        accept = true;
        Assert.AreEqual(Zone, (await service.ListDomains())!.Single().Name);
    }

    /// <summary>
    /// The client that knows the proxy settings has to reach the vendor library
    /// </summary>
    [TestMethod]
    public async Task TencentUsesTheConfiguredClient()
    {
        using var provider = new Provider((call, body) =>
        {
            Assert.AreEqual("POST /", call);
            object result = body!.ContainsKey("Offset")
                ? new { RequestId = "test", DomainList = new[] { new { Name = Zone } }, DomainCountInfo = new { DomainTotal = 1 } }
                : new { RequestId = "test", RecordId = 42 };
            return Json(new { Response = result });
        });
        var options = new TencentOptions { ApiID = Protection.Protect("id"), ApiKey = Protection.Protect("key") };
        using var plugin = new Tencent(Secrets, null!, _log, _settings, new Proxy(provider), options);
        Assert.IsTrue(await plugin.CreateRecord(Record<Tencent>()));
        Assert.HasCount(2, provider.Calls);
    }

    private sealed class DomeneshopApi : HttpMessageHandler
    {
        public List<string> Calls { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Assert.AreEqual("api.domeneshop.no", request.RequestUri!.Host);
            Assert.AreEqual("Basic", request.Headers.Authorization?.Scheme);
            Calls.Add(request.Method + " " + request.RequestUri.AbsolutePath);
            if (request.Method == HttpMethod.Post)
            {
                var body = JObject.Parse(await request.Content!.ReadAsStringAsync(token));
                Assert.AreEqual("mine", (string?)body["data"]);
                return Json(new { id = 5 });
            }
            return request.Method == HttpMethod.Delete ? new(HttpStatusCode.NoContent)
                : Json(request.RequestUri.AbsolutePath.EndsWith("/dns") ? Array.Empty<object>() : new[] { new { id = 7, domain = Zone } });
        }
    }

    [TestMethod]
    public async Task DomeneshopUsesTheConfiguredClient()
    {
        using var provider = new DomeneshopApi();
        var options = new DomeneshopOptions { ClientId = Protection.Protect("id"), ClientSecret = Protection.Protect("secret") };
        using var plugin = new DomeneshopDnsValidation(null!, _log, _settings, new Proxy(provider), await Parser(), options, Secrets);
        var record = Record<DomeneshopDnsValidation>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual("GET /v0/domains", provider.Calls.First());
        Assert.Contains("POST /v0/domains/7/dns", provider.Calls);
        Assert.AreEqual("DELETE /v0/domains/7/dns/5", provider.Calls.Last());
    }
}

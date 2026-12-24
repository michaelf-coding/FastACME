using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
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
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

/// <summary>
/// Requests and replies of the provider clients that are part of the plugins
/// </summary>
[TestClass]
public class DnsApiClientTests
{
    private const string Owner = "_acme-challenge.child.example.org";
    private readonly Mock.Services.LogService _log = new();
    private readonly MockSettingsService _settings = new(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });
    private SecretServiceManager Secrets => new(null!, null!, null!, _log);
    private ProtectedString Secret(string value) => new ProtectedStringFactory(new MockProtector(), _log).Create(value);
    private static DnsValidation<T>.DnsValidationRecord Record<T>(string owner = Owner, string value = "Token") =>
        new(null!, new DnsLookupResult(owner, []), value);

    private sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => throw new NotSupportedException();
        public new Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, false));
    }

    private sealed record Request(string Call, string Body, Dictionary<string, string> Headers);

    private sealed class Provider : HttpMessageHandler
    {
        private readonly Queue<(HttpStatusCode Status, string Body)> _replies = [];
        public List<Request> Requests { get; } = [];
        public IEnumerable<string> Calls => Requests.Select(r => r.Call);
        public void Reply(string body, HttpStatusCode status = HttpStatusCode.OK) => _replies.Enqueue((status, body));

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var body = request.Content == null ? "" : await request.Content.ReadAsStringAsync(token);
            var headers = request.Headers.Concat(request.Content?.Headers.AsEnumerable() ?? [])
                .ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase);
            Requests.Add(new($"{request.Method} {request.RequestUri!.AbsoluteUri}", body, headers));
            var (status, reply) = _replies.Dequeue();
            return new HttpResponseMessage(status) { RequestMessage = request, Content = new StringContent(reply, Encoding.UTF8) };
        }
    }

    // DigitalOcean

    private const string DigitalOceanUrl = "https://api.digitalocean.com/v2/domains";

    private DigitalOcean DigitalOcean(Provider provider) =>
        new(new DigitalOceanOptions { ApiToken = Secret("token") }, null!, Secrets, _log, new Proxy(provider), _settings);

    [TestMethod]
    public async Task DigitalOceanUsesTheMostSpecificZoneAndDeletesItsOwnRecord()
    {
        using var provider = new Provider();
        using var plugin = DigitalOcean(provider);
        provider.Reply("""{"domains":[{"name":"example.org","ttl":1800,"zone_file":"x"}],"links":{},"meta":{"total":2}}""");
        provider.Reply("""{"domains":[{"name":"child.example.org","ttl":1800,"zone_file":"x"}],"links":{},"meta":{"total":2}}""");
        provider.Reply("""{"domain_record":{"id":28448433,"type":"TXT","name":"_acme-challenge","data":"Token","ttl":300,"tag":null}}""", HttpStatusCode.Created);
        var record = Record<DigitalOcean>();
        Assert.IsTrue(await plugin.CreateRecord(record));

        provider.Reply("""{"domain_record":{"id":28448433,"type":"TXT","name":"_acme-challenge","data":"Token","ttl":300,"tag":null}}""");
        provider.Reply("", HttpStatusCode.NoContent);
        await plugin.DeleteRecord(record);
        await plugin.DeleteRecord(record);

        Assert.IsTrue(provider.Calls.SequenceEqual([
            $"GET {DigitalOceanUrl}?per_page=200&page=1",
            $"GET {DigitalOceanUrl}?per_page=200&page=2",
            $"POST {DigitalOceanUrl}/child.example.org/records",
            $"GET {DigitalOceanUrl}/child.example.org/records/28448433",
            $"DELETE {DigitalOceanUrl}/child.example.org/records/28448433"
        ]), string.Join("\n", provider.Calls));
        Assert.IsTrue(provider.Requests.All(r => r.Headers["Authorization"] == "Bearer token"));
        Assert.AreEqual("""{"type":"TXT","name":"_acme-challenge","data":"Token","ttl":300}""", provider.Requests[2].Body);
    }

    [TestMethod]
    [DataRow("""{"domains":[],"meta":{"total":1}}""")]
    [DataRow("""{"domains":[{"name":"example.org"}]}""")]
    [DataRow("""{"domains":[{"name":""}],"meta":{"total":1}}""")]
    [DataRow("{}")]
    public async Task DigitalOceanNeedsACompleteDomainList(string list)
    {
        using var provider = new Provider();
        using var plugin = DigitalOcean(provider);
        provider.Reply(list);
        Assert.IsFalse(await plugin.CreateRecord(Record<DigitalOcean>()));
        Assert.HasCount(1, provider.Requests);
    }

    [TestMethod]
    [DataRow("""{"id":28448433,"type":"TXT","name":"_acme-challenge","data":"other"}""")]
    [DataRow("""{"id":28448433,"type":"TXT","name":"www","data":"Token"}""")]
    [DataRow("""{"id":28448433,"type":"CNAME","name":"_acme-challenge","data":"Token"}""")]
    public async Task DigitalOceanKeepsAChangedRecord(string current)
    {
        using var provider = new Provider();
        using var plugin = DigitalOcean(provider);
        provider.Reply("""{"domains":[{"name":"child.example.org"}],"meta":{"total":1}}""");
        provider.Reply("""{"domain_record":{"id":28448433}}""", HttpStatusCode.Created);
        var record = Record<DigitalOcean>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        provider.Reply($$"""{"domain_record":{{current}}}""");
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        Assert.IsFalse(provider.Calls.Any(c => c.StartsWith("DELETE")));
    }

    [TestMethod]
    [DataRow("""{"id":"Unauthorized","message":"Unable to authenticate you"}""", "status 401. Unable to authenticate you")]
    [DataRow("<html>Blocked</html>", "status 401.")]
    public async Task DigitalOceanReportsARefusal(string reply, string message)
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        provider.Reply(reply, HttpStatusCode.Unauthorized);
        var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => new DigitalOceanClient(http, "token").GetDomains());
        Assert.AreEqual(HttpStatusCode.Unauthorized, error.StatusCode);
        StringAssert.EndsWith(error.Message, message);
    }

    // Cloudflare

    private const string CloudflareUrl = "https://api.cloudflare.com/client/v4/zones";

    [TestMethod]
    public async Task CloudflareSendsTheDocumentedRequests()
    {
        using var provider = new Provider();
        using var plugin = new Cloudflare(new CloudflareOptions { ApiToken = Secret("token") }, new Proxy(provider), null!, Secrets, _log, _settings);
        const string reply = """{"success":true,"errors":[],"messages":[],"result":{"id":"r1","type":"TXT","name":"_acme-challenge.child.example.org","content":"\"Token\""}}""";
        provider.Reply("""{"success":true,"errors":[],"messages":[],"result_info":{"page":1,"per_page":50,"total_pages":1,"count":1,"total_count":1},"result":[{"id":"z1","name":"example.org","status":"active"}]}""");
        provider.Reply(reply);
        provider.Reply(reply);
        provider.Reply("""{"success":true,"errors":[],"messages":[],"result":{"id":"r1"}}""");
        var record = Record<Cloudflare>(Owner + ".");
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);

        Assert.IsTrue(provider.Calls.SequenceEqual([
            $"GET {CloudflareUrl}?per_page=50&page=1",
            $"POST {CloudflareUrl}/z1/dns_records",
            $"GET {CloudflareUrl}/z1/dns_records/r1",
            $"DELETE {CloudflareUrl}/z1/dns_records/r1"
        ]), string.Join("\n", provider.Calls));
        Assert.IsTrue(provider.Requests.All(r => r.Headers["Authorization"] == "Bearer token"));
        var body = JsonSerializer.Deserialize<JsonElement>(provider.Requests[1].Body);
        Assert.AreEqual("TXT", body.GetProperty("type").GetString());
        Assert.AreEqual(Owner, body.GetProperty("name").GetString());
        Assert.AreEqual("\"Token\"", body.GetProperty("content").GetString());
        Assert.AreEqual(60, body.GetProperty("ttl").GetInt32());
    }

    [TestMethod]
    [DataRow("""{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"messages":[],"result":null}""", HttpStatusCode.Forbidden, "status 403. Authentication error (10000)")]
    [DataRow("""{"success":false,"errors":[{"code":81058,"message":"An identical record already exists."}],"result":null}""", HttpStatusCode.OK, "status 200. An identical record already exists. (81058)")]
    [DataRow("<html>Blocked</html>", HttpStatusCode.BadGateway, "status 502.")]
    public async Task CloudflareReportsARefusal(string reply, HttpStatusCode status, string message)
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        provider.Reply(reply, status);
        var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => new CloudflareClient(http, "token").CreateTxtRecord("z1", Owner, "Token"));
        StringAssert.EndsWith(error.Message, message);
    }

    // Aliyun

    private ALiYun Aliyun(Provider provider, string server = "dns.aliyuncs.com") =>
        new(Secrets, null!, _log, _settings, new Proxy(provider),
            new ALiYunOptions { ApiServer = server, ApiID = Secret("testid"), ApiSecret = Secret("testsecret") });

    /// <summary>
    /// The expected values were recorded from version 4.6.0 of the vendor's library
    /// </summary>
    [TestMethod]
    public void AliyunSignatureMatchesTheVendorLibrary()
    {
        using var request = ALiYunClient.CreateRequest(new Uri("https://dns.aliyuncs.com/"), "AddDomainRecord", new()
        {
            ["Value"] = "a+b/c=d&e *~-_",
            ["Type"] = "TXT",
            ["DomainName"] = "example.org",
            ["RR"] = "_acme-challenge.www"
        }, "testid", "testsecret", new DateTimeOffset(2026, 12, 24, 5, 17, 18, TimeSpan.FromHours(1)), "1e82f87e-7af3-4710-8eeb-d5b0a4ee96be");

        Assert.AreEqual(HttpMethod.Post, request.Method);
        Assert.AreEqual("https://dns.aliyuncs.com/?DomainName=example.org&RR=_acme-challenge.www&Type=TXT&Value=a%2Bb%2Fc%3Dd%26e%20%2A~-_", request.RequestUri!.AbsoluteUri);
        Assert.AreEqual("dns.aliyuncs.com", request.Headers.Host);
        Assert.AreEqual("AddDomainRecord", request.Headers.GetValues("x-acs-action").Single());
        Assert.AreEqual("2015-01-09", request.Headers.GetValues("x-acs-version").Single());
        Assert.AreEqual("2026-12-24T04:17:18Z", request.Headers.GetValues("x-acs-date").Single());
        Assert.AreEqual("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", request.Headers.GetValues("x-acs-content-sha256").Single());
        Assert.AreEqual(
            "ACS3-HMAC-SHA256 Credential=testid,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version," +
            "Signature=26132238ed23c14654f1166d44efb83ff2e62117bd464b4f904b506348a3f942",
            request.Headers.GetValues("Authorization").Single());
        Assert.AreEqual(0, request.Content!.Headers.ContentLength);
    }

    private const string AliyunZones = """{"TotalCount":2,"PageNumber":1,"PageSize":100,"RequestId":"x","Domains":{"Domain":[{"DomainName":"org"},{"DomainName":"example.org"}]}}""";

    [TestMethod]
    [DataRow("_acme-challenge.example.org.example.org", "_acme-challenge.example.org")]
    [DataRow("Example.ORG.", "@")]
    [DataRow("_acme-challenge.Example.ORG.", "_acme-challenge")]
    public async Task AliyunDeletesOnlyConfirmedIds(string owner, string host)
    {
        using var provider = new Provider();
        using var plugin = Aliyun(provider);
        provider.Reply("""{"TotalCount":2,"PageNumber":1,"Domains":{"Domain":[{"DomainName":"org"}]}}""");
        provider.Reply("""{"TotalCount":2,"PageNumber":2,"Domains":{"Domain":[{"DomainName":"example.org"}]}}""");
        provider.Reply("""{"RequestId":"x","RecordId":"101"}""");
        provider.Reply($$"""{"RecordId":"101","DomainName":"example.org","RR":"{{host}}","Type":"TXT","Value":"Token","Status":"ENABLE"}""");
        provider.Reply("""{"RequestId":"x","RecordId":"101"}""");
        var record = Record<ALiYun>(owner);
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        await plugin.DeleteRecord(record);
        Assert.IsTrue(provider.Requests.Select(r => r.Headers["x-acs-action"]).SequenceEqual(
            ["DescribeDomains", "DescribeDomains", "AddDomainRecord", "DescribeDomainRecordInfo", "DeleteDomainRecord"]));
        Assert.IsTrue(provider.Calls.SequenceEqual([
            "POST https://dns.aliyuncs.com/?PageNumber=1&PageSize=100",
            "POST https://dns.aliyuncs.com/?PageNumber=2&PageSize=100",
            $"POST https://dns.aliyuncs.com/?DomainName=example.org&RR={Uri.EscapeDataString(host)}&Type=TXT&Value=Token",
            "POST https://dns.aliyuncs.com/?RecordId=101",
            "POST https://dns.aliyuncs.com/?RecordId=101"
        ]), string.Join("\n", provider.Calls));
    }

    [TestMethod]
    public async Task AliyunRejectsAMissingIdAndKeepsAChangedValue()
    {
        using var provider = new Provider();
        using var plugin = Aliyun(provider);
        var record = Record<ALiYun>("_acme-challenge.example.org");
        provider.Reply(AliyunZones);
        provider.Reply("""{"RequestId":"x"}""");
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        provider.Reply(AliyunZones);
        provider.Reply("""{"RecordId":"101"}""");
        Assert.IsTrue(await plugin.CreateRecord(record));
        provider.Reply("""{"RecordId":"101","DomainName":"example.org","RR":"_acme-challenge","Type":"TXT","Value":"TOKEN"}""");
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        Assert.IsFalse(provider.Requests.Any(r => r.Headers["x-acs-action"] == "DeleteDomainRecord"));
    }

    [TestMethod]
    public async Task AliyunDoesNotReplayAnUnconfirmedDelete()
    {
        using var provider = new Provider();
        using var plugin = Aliyun(provider);
        var record = Record<ALiYun>("_acme-challenge.example.org");
        provider.Reply(AliyunZones);
        provider.Reply("""{"RecordId":"101"}""");
        Assert.IsTrue(await plugin.CreateRecord(record));
        provider.Reply("""{"RecordId":"101","DomainName":"example.org","RR":"_acme-challenge","Type":"TXT","Value":"Token"}""");
        provider.Reply("""{"RequestId":"x"}""");
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(1, provider.Requests.Count(r => r.Headers["x-acs-action"] == "DeleteDomainRecord"));
    }

    [TestMethod]
    [DataRow("""{"Code":"InvalidAccessKeyId.NotFound","Message":"Specified access key is not found.","RequestId":"7"}""", "status 404. InvalidAccessKeyId.NotFound: Specified access key is not found. (request 7)")]
    [DataRow("<html>Blocked</html>", "status 404.")]
    public async Task AliyunReportsARefusal(string reply, string message)
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        provider.Reply(reply, HttpStatusCode.NotFound);
        var client = new ALiYunClient(http, "dns.aliyuncs.com", "testid", "testsecret");
        var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => client.GetDomains(1));
        StringAssert.EndsWith(error.Message, message);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("http://dns.aliyuncs.com")]
    [DataRow("dns.aliyuncs.com/path")]
    [DataRow("dns.aliyuncs.com?query")]
    [DataRow("user@dns.aliyuncs.com")]
    public async Task AliyunNeedsAHostName(string server)
    {
        using var provider = new Provider();
        using var plugin = Aliyun(provider, server);
        Assert.IsFalse(await plugin.CreateRecord(Record<ALiYun>()));
        Assert.IsEmpty(provider.Requests);
    }

    // Arsys

    private const string ArsysUrl = "https://api.servidoresdns.net:54321/hosting/api/soap/index.php";

    private static string ArsysReply(string operation, string result) => $"""
        <?xml version="1.0" encoding="ISO-8859-1"?><SOAP-ENV:Envelope SOAP-ENV:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:tns="urn:cloudmail"><SOAP-ENV:Body><ns1:{operation}Response xmlns:ns1="urn:{operation}WSDL"><return xsi:type="tns:{operation}Response">{result}</return></ns1:{operation}Response></SOAP-ENV:Body></SOAP-ENV:Envelope>
        """;

    private const string ArsysSuccess = """<errorCode xsi:type="xsd:int">0</errorCode><errorMsg xsi:type="xsd:string"></errorMsg><res xsi:type="xsd:boolean">true</res>""";

    private async Task<Arsys> Arsys(Provider provider)
    {
        var parser = new DomainParseService(_log, new Mock.Services.ProxyService(), _settings);
        await parser.Initialize();
        return new(new ArsysOptions { DNSApiKey = Secret("key") }, null!, _log, _settings, new Proxy(provider), Secrets, parser);
    }

    [TestMethod]
    public async Task ArsysSendsTheRequestsOfTheServiceDescription()
    {
        using var provider = new Provider();
        using var plugin = await Arsys(provider);
        var record = Record<Arsys>("_acme-challenge.www.example.es", "abc-_DEF");
        provider.Reply(ArsysReply("CreateDNSEntry", ArsysSuccess));
        provider.Reply(ArsysReply("DeleteDNSEntry", ArsysSuccess));
        provider.Reply(ArsysReply("CreateDNSEntry", ArsysSuccess));
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.IsTrue(await plugin.CreateRecord(Record<Arsys>("_acme-challenge.example.net")));

        XNamespace soap = "http://schemas.xmlsoap.org/soap/envelope/";
        foreach (var (request, operation) in provider.Requests.Zip(["CreateDNSEntry", "DeleteDNSEntry"]))
        {
            Assert.AreEqual($"POST {ArsysUrl}", request.Call);
            Assert.AreEqual("Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes("example.es:key")), request.Headers["Authorization"]);
            Assert.AreEqual($"\"urn:{operation}#{operation}\"", request.Headers["SOAPAction"]);
            Assert.AreEqual("text/xml; charset=iso-8859-1", request.Headers["Content-Type"]);
            Assert.StartsWith("<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>", request.Body);
            var call = XDocument.Parse(request.Body).Root!.Element(soap + "Body")!.Element(XName.Get(operation, $"urn:{operation}WSDL"))!;
            Assert.AreEqual("domain=example.es dns=_acme-challenge.www.example.es type=txt value=abc-_DEF",
                string.Join(" ", call.Element("input")!.Elements().Select(e => $"{e.Name}={e.Value}")));
        }
        Assert.AreEqual("Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes("example.net:key")), provider.Requests[2].Headers["Authorization"]);
    }

    [TestMethod]
    [DataRow(ArsysSuccess, true)]
    [DataRow("""<errorCode xsi:type="xsd:int">0</errorCode><errorMsg xsi:type="xsd:string"/><res xsi:nil="true" xsi:type="xsd:boolean"/>""", true)]
    [DataRow("""<errorCode xsi:type="xsd:int">0</errorCode><errorMsg xsi:nil="true" xsi:type="xsd:string"/><res xsi:type="xsd:boolean">true</res>""", true)]
    [DataRow("""<errorCode xsi:type="xsd:int">0</errorCode><errorMsg xsi:type="xsd:string"/><res xsi:type="xsd:boolean">false</res>""", false)]
    [DataRow("""<errorCode xsi:type="xsd:int">-3</errorCode><errorMsg xsi:type="xsd:string"/><res xsi:nil="true"/>""", false)]
    [DataRow("""<errorCode xsi:type="xsd:int">0</errorCode><errorMsg xsi:type="xsd:string">Invalid DNS value</errorMsg><res xsi:nil="true"/>""", false)]
    public async Task ArsysChecksTheResult(string result, bool success)
    {
        using var provider = new Provider();
        using var plugin = await Arsys(provider);
        provider.Reply(ArsysReply("CreateDNSEntry", result));
        Assert.AreEqual(success, await plugin.CreateRecord(Record<Arsys>()));
        provider.Reply(ArsysReply("DeleteDNSEntry", result));
        var delete = plugin.DeleteRecord(Record<Arsys>());
        if (success)
        {
            await delete;
        }
        else
        {
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => delete);
        }
    }

    [TestMethod]
    [DataRow("""<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><e:Fault><faultcode>SERVER</faultcode><faultstring>Not available</faultstring></e:Fault></e:Body></e:Envelope>""", HttpStatusCode.InternalServerError, "Not available")]
    [DataRow("Unauthorized", HttpStatusCode.Unauthorized, "status 401.")]
    [DataRow("Welcome", HttpStatusCode.OK, "unreadable response to CreateDNSEntry.")]
    [DataRow("""<!DOCTYPE e [<!ENTITY x "y">]><e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><r><return><errorMsg/></return></r></e:Body></e:Envelope>""", HttpStatusCode.OK, "unreadable response to CreateDNSEntry.")]
    public async Task ArsysReportsARefusal(string reply, HttpStatusCode status, string message)
    {
        using var provider = new Provider();
        using var http = new HttpClient(provider);
        provider.Reply(reply, status);
        try
        {
            await new ArsysClient(http, "key").CreateTxtRecord("example.es", "a.example.es", "Token");
        }
        catch (Exception ex)
        {
            StringAssert.EndsWith(ex.Message, message);
            return;
        }
        Assert.Fail("The reply was accepted.");
    }
}

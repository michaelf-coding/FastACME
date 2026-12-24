using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Notification;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.NotificationPlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using Serilog.Events;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.NotificationTests;

[TestClass]
public class WebhookTests
{
    private const string Url = "https://hooks.example.test/token";
    private readonly LogService _log = new(false, false);
    private readonly Recorder _server = new();
    private readonly Renewal _renewal = new() { Id = "fixture", LastFriendlyName = "example.test" };

    private NotificationTargetWebhook Target(WebhookNotificationSettings webhook)
    {
        var settings = new InheritSettings(new Settings
        {
            Notification = new NotificationSettings { ComputerName = "server1", Webhook = webhook }
        });
        // The mock vault contains key1 with value secret1
        var secrets = MockContainer.TestScope().Resolve<SecretServiceManager>();
        return new NotificationTargetWebhook(_log, settings, new StubProxy(_server), secrets);
    }

    private static MemoryEntry[] Log(params (LogEventLevel Level, string Message)[] lines) =>
        [.. lines.Select(x => new MemoryEntry(x.Level, x.Message))];

    private bool Logged(string text) => _log.Lines.Any(x => x.Message.Contains(text));

    [TestMethod]
    public async Task DefaultDocumentContainsAllDetails()
    {
        await Target(new() { Url = Url }).SendFailure(_renewal, Log((LogEventLevel.Warning, "Line \"1\"")), ["First", "Second"]);

        Assert.AreEqual(HttpMethod.Post, _server.Request!.Method);
        Assert.AreEqual(Url, _server.Request.RequestUri!.ToString());
        Assert.AreEqual("application/json", _server.ContentType);
        var root = _server.Json;
        Assert.AreEqual("failure", root.GetProperty("event").GetString());
        Assert.AreEqual("server1", root.GetProperty("computerName").GetString());
        Assert.AreEqual("Renewal of certificate example.test failed on server1\nFirst\nSecond", root.GetProperty("message").GetString());
        Assert.AreEqual("fixture", root.GetProperty("renewal").GetProperty("id").GetString());
        Assert.AreEqual("example.test", root.GetProperty("renewal").GetProperty("friendlyName").GetString());
        CollectionAssert.AreEqual(new[] { "First", "Second" }, root.GetProperty("errors").EnumerateArray().Select(x => x.GetString()).ToArray());
        var line = root.GetProperty("log").EnumerateArray().Single();
        Assert.AreEqual("Warning", line.GetProperty("level").GetString());
        Assert.AreEqual("Line \"1\"", line.GetProperty("message").GetString());
        Assert.IsLessThan(TimeSpan.FromMinutes(1), DateTime.UtcNow - root.GetProperty("time").GetDateTime());
    }

    [TestMethod]
    public async Task EventsHaveTheSameNamesAsForScripts()
    {
        var target = Target(new() { Url = Url });
        async Task Check(string expected, Func<Task> send)
        {
            await send();
            Assert.AreEqual(expected, _server.Json.GetProperty("event").GetString());
        }
        await Check("created", () => target.SendCreated(_renewal, []));
        await Check("success", () => target.SendSuccess(_renewal, []));
        await Check("success-with-errors", () => target.SendSuccess(_renewal, Log((LogEventLevel.Error, "Failed"))));
        Assert.AreEqual("Failed", _server.Json.GetProperty("errors")[0].GetString());
        await Check("cancel", () => target.SendCancel(_renewal));
        await Check("test", target.SendTest);
        await Check("update", () => target.SendUpdate(new(new(3, 0, 0), true)));
        var update = _server.Json.GetProperty("update");
        Assert.AreEqual("3.0.0", update.GetProperty("version").GetString());
        Assert.IsTrue(update.GetProperty("security").GetBoolean());
    }

    [TestMethod]
    public async Task ReplacementsCannotChangeTheDocument()
    {
        var target = Target(new() { Url = Url, Body = """{"text":"{message}","key":"{vault://mock/key1}","other":"{Unknown}","empty":{}}""" });
        await target.SendFailure(_renewal, [], ["quote\" \\ \n }, {vault://mock/key2} {FriendlyName}"]);

        var root = _server.Json;
        Assert.AreEqual("Renewal of certificate example.test failed on server1\nquote\" \\ \n }, {vault://mock/key2} {FriendlyName}", root.GetProperty("text").GetString());
        Assert.AreEqual("secret1", root.GetProperty("key").GetString());
        Assert.AreEqual("{Unknown}", root.GetProperty("other").GetString());
        Assert.AreEqual(4, root.EnumerateObject().Count());
    }

    [TestMethod]
    public async Task LongMessagesAreShortened()
    {
        await Target(new() { Url = Url }).SendFailure(_renewal, [], [string.Concat(Enumerable.Repeat("😀", 2000))]);
        var message = _server.Json.GetProperty("message").GetString()!;
        Assert.IsLessThanOrEqualTo(NotificationTargetWebhook.MaxMessageLength, message.Length);
        Assert.EndsWith("😀…", message);
    }

    [TestMethod]
    public async Task HeadersAndAddressMayComeFromTheVault()
    {
        await Target(new() { Url = Url, Headers = ["Authorization: Bearer {vault://mock/key1}", "X-Fixture:a:b", "Content-Type: application/vnd.fixture+json"] }).SendTest();
        Assert.AreEqual("Bearer secret1", _server.Request!.Headers.GetValues("Authorization").Single());
        Assert.AreEqual("a:b", _server.Request.Headers.GetValues("X-Fixture").Single());
        Assert.AreEqual("application/vnd.fixture+json", _server.ContentType);

        // The secret is resolved and then refused, because it is not an address
        _server.Reset();
        var target = Target(new() { Url = "vault://mock/key1" });
        Assert.IsFalse(target.State.Disabled);
        await target.SendTest();
        Assert.IsNull(_server.Request);
        Assert.IsTrue(Logged("not a valid https address"));
        Assert.IsFalse(Logged("secret1"));
    }

    [TestMethod]
    [DataRow("{vault://mock/missing}")]
    [DataRow("{vault://unknown/key1}")]
    public async Task MissingSecretStopsTheRequest(string token)
    {
        await Target(new() { Url = Url, Headers = [$"Authorization: {token}"] }).SendTest();
        await Target(new() { Url = Url, Body = $"{{\"key\":\"{token}\"}}" }).SendTest();
        Assert.IsNull(_server.Request);
        Assert.AreEqual(2, _log.Lines.Count(x => x.Message.Contains("has no value")));
    }

    [TestMethod]
    [DataRow("no separator", null, "must have the form")]
    [DataRow("Bad Name: value1", null, "is not valid")]
    [DataRow("X-Fixture: value1\nX-Other: 1", null, "is not valid")]
    [DataRow(null, "{\"text\":{Message}}", "not a valid JSON document")]
    public async Task InvalidRequestIsNotSent(string? header, string? body, string error)
    {
        await Target(new() { Url = Url, Body = body, Headers = header == null ? null : [header] }).SendTest();
        Assert.IsNull(_server.Request);
        Assert.IsTrue(Logged(error));
        Assert.IsFalse(Logged("value1"));
    }

    [TestMethod]
    [DataRow(null, false, true)]
    [DataRow("", false, true)]
    [DataRow("hooks.example.test", false, true)]
    [DataRow("file:///etc/passwd", true, true)]
    [DataRow("http://hooks.example.test", false, true)]
    [DataRow("http://hooks.example.test", true, false)]
    [DataRow("http://localhost:5678/hook", false, false)]
    [DataRow(Url, false, false)]
    public void AddressMustUseHttps(string? url, bool allowInsecure, bool disabled) =>
        Assert.AreEqual(disabled, Target(new() { Url = url, AllowInsecureUrl = allowInsecure }).State.Disabled);

    [TestMethod]
    public async Task RejectedNotificationIsReportedWithoutTheAddress()
    {
        _server.Status = HttpStatusCode.Forbidden;
        Assert.IsFalse(await Target(new() { Url = Url }).SendUpdate(new(new(3, 0, 0), false)));
        Assert.IsTrue(Logged("403"));
        Assert.IsFalse(Logged("hooks.example.test/token"));
    }

    [TestMethod]
    public void SuccessAndUpdatesAreOptIn()
    {
        var target = Target(new() { Url = Url });
        Assert.IsFalse(target.NotifyOnSuccess);
        Assert.IsFalse(target.NotifyOnUpdate);
    }

    private sealed class StubProxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        Task<HttpClient> IProxyService.GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, disposeHandler: false));
    }

    private sealed class Recorder : HttpMessageHandler
    {
        private string _body = "";
        public HttpRequestMessage? Request { get; private set; }
        public string? ContentType { get; private set; }
        public HttpStatusCode Status { get; set; } = HttpStatusCode.NoContent;
        public JsonElement Json => JsonDocument.Parse(_body).RootElement;
        public void Reset() => Request = null;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Request = request;
            ContentType = request.Content!.Headers.ContentType!.ToString();
            _body = await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(Status) { Content = new StringContent("response") };
        }
    }
}

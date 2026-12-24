using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using DnsClient;
using DnsClient.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Collector;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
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
using InputService = PKISharp.WACS.UnitTests.Mock.Services.InputService;
using LogService = PKISharp.WACS.UnitTests.Mock.Services.LogService;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public class DnsPersistTests
{
    // Values from draft-ietf-acme-dns-persist-04 section 13.2
    private const string DraftThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    private const string DraftAccount = "https://ca.example/acct/123";
    private const string DraftDigest = "accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw";
    private const string AnyDomainDigest = "accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug";

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    private static DnsPersistChallenge Challenge(
        string domain = "example.com", bool wildcard = false,
        DnsPersistFormat format = DnsPersistFormat.AccountDigest, params string[] issuers) =>
        new(domain, wildcard, issuers.Length == 0 ? ["authority.example", "ca.example.net"] : issuers, format, DraftAccount, DraftThumbprint);

    [TestMethod]
    public void RecordsMatchTheExamplesOfTheSpecification()
    {
        Assert.AreEqual($"authority.example; {DraftDigest}", Challenge().RecordValue("example.com", false));
        Assert.AreEqual($"authority.example; {DraftDigest}; policy=wildcard", Challenge().RecordValue("EXAMPLE.com.", true));
        Assert.AreEqual("authority.example; accountdigest=sha-256/dc3zyKBvsc9_vyWQoZSyM4fgcN0d7jnr61730r7ekAw",
            Challenge("XN--FA-HIA.example.").RecordValue("XN--FA-HIA.example.", false));
        Assert.AreEqual($"authority.example; accounturi={DraftAccount}",
            Challenge(format: DnsPersistFormat.AccountUri).RecordValue("example.com", false));
        Assert.AreEqual("_validation-persist.example.com", DnsPersistChallenge.RecordName("Example.com"));
    }

    [TestMethod]
    [DataRow("authority.example; " + DraftDigest, nameof(DnsPersistMatch.Valid))]
    [DataRow(" ca.example.net ;ACCOUNTDIGEST = sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw\t", nameof(DnsPersistMatch.Valid))]
    [DataRow("authority.example; " + AnyDomainDigest, nameof(DnsPersistMatch.Valid))]
    [DataRow("authority.example; " + DraftDigest + "; future=1; future=2", nameof(DnsPersistMatch.Valid))]
    [DataRow("authority.example; " + DraftDigest + "; persistUntil=1800000000", nameof(DnsPersistMatch.Valid))]
    [DataRow("authority.example; " + DraftDigest + "; persistUntil=9223372036854775807", nameof(DnsPersistMatch.Valid))]
    [DataRow("authority.example; " + DraftDigest + "; persistUntil=1799999999", nameof(DnsPersistMatch.Expired))]
    [DataRow("authority.example; " + DraftDigest + "; persistUntil=9223372036854775808", nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; " + DraftDigest + "; persistUntil=+1800000000", nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; " + DraftDigest + "; persistUntil=", nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; " + DraftDigest + "; policy=a; POLICY=b", nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; " + DraftDigest + "; accounturi=" + DraftAccount, nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; accounturi=" + DraftAccount, nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; " + DraftDigest + ";", nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example", nameof(DnsPersistMatch.Malformed))]
    [DataRow("authority.example; accountdigest=sha-256/5sqm7n6tph2-pllbckgnvitxx5z19scn4cpgqhsk-kw", nameof(DnsPersistMatch.OtherAccount))]
    [DataRow("Authority.example; " + DraftDigest, nameof(DnsPersistMatch.OtherIssuer))]
    [DataRow("v=spf1 -all", nameof(DnsPersistMatch.OtherIssuer))]
    [DataRow("", nameof(DnsPersistMatch.OtherIssuer))]
    public void RecordsAreInterpretedStrictly(string record, string expected) =>
        Assert.AreEqual(expected, Challenge().Match(record, "example.com", Now, out _).ToString());

    [TestMethod]
    public void WildcardsAndParentDomainsRequirePolicy()
    {
        var plain = Challenge().RecordValue("example.com", false);
        foreach (var challenge in new[] { Challenge(wildcard: true), Challenge("www.example.com") })
        {
            Assert.AreEqual(DnsPersistMatch.MissingWildcardPolicy, challenge.Match(plain, "example.com", Now, out _));
            Assert.AreEqual(DnsPersistMatch.MissingWildcardPolicy, challenge.Match(plain + "; policy=other", "example.com", Now, out _));
            Assert.AreEqual(DnsPersistMatch.Valid, challenge.Match(plain + "; policy=WildCard", "example.com", Now, out _));
        }
        // The digest is bound to the domain that holds the record.
        Assert.AreEqual(DnsPersistMatch.OtherAccount, Challenge("www.example.com").Match(plain, "www.example.com", Now, out _));
    }

    [TestMethod]
    public void OlderFormatRequiresTheExactAccountUrl()
    {
        var challenge = Challenge(format: DnsPersistFormat.AccountUri);
        Assert.AreEqual(DnsPersistMatch.Valid, challenge.Match($"authority.example; accounturi={DraftAccount}", "example.com", Now, out _));
        Assert.AreEqual(DnsPersistMatch.OtherAccount, challenge.Match($"authority.example; accounturi={DraftAccount}4", "example.com", Now, out _));
        Assert.AreEqual(DnsPersistMatch.Malformed, challenge.Match($"authority.example; {DraftDigest}", "example.com", Now, out _));
    }

    [TestMethod]
    public void InvalidIssuerListsAreRejected()
    {
        foreach (string[] issuers in new string[][] {
            ["Authority.example"], ["authority.example."], ["authority.example; policy=wildcard"], [""],
            [.. Enumerable.Range(0, 11).Select(i => $"ca{i}.example")] })
        {
            Assert.ThrowsExactly<InvalidOperationException>(() => Challenge(issuers: issuers));
        }
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            new DnsPersistChallenge("example.com", false, [], DnsPersistFormat.AccountDigest, DraftAccount, DraftThumbprint));
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            new DnsPersistChallenge("example.com", false, ["ca.example"], DnsPersistFormat.AccountUri, DraftAccount + "; policy=wildcard", DraftThumbprint));
    }

    private static DnsPersistChallenge Parse(string challenge, DirectoryMeta? meta = null, string type = "dns") =>
        DnsPersistChallenge.Parse(
            $$"""{"identifier":{"type":"{{type}}","value":"example.com"},"wildcard":true,"challenges":[{"type":"dns-01","url":"/1"},{"type":"dns-persist-01","url":"/2",{{challenge}}}]}""",
            "/2", meta, new AccountDetails { Kid = DraftAccount }, new AccountSigner("ES256").JwsTool());

    [TestMethod]
    public void ServerRevisionFollowsFromTheChallenge()
    {
        var current = Parse("""
            "issuerDomainNames":["ca.example"]
            """, new DirectoryMeta { CaaIdentities = ["CA.example."] });
        Assert.AreEqual(DnsPersistFormat.AccountDigest, current.Format);
        Assert.IsTrue(current.Wildcard);
        var older = Parse("""
            "issuer-domain-names":["ca.example"],"accounturi":"https://other.example/"
            """);
        Assert.AreEqual(DnsPersistFormat.AccountUri, older.Format);
        Assert.AreEqual($"ca.example; accounturi={DraftAccount}", older.RecordValue("example.com", false));
    }

    [TestMethod]
    public void UnsupportedOrInconsistentServersAreRejected()
    {
        const string names = "\"issuerDomainNames\":[\"ca.example\"]";
        Assert.ThrowsExactly<NotSupportedException>(() => Parse(names, new DirectoryMeta { AccountHashPrefix = "https://ca.example/hash/" }));
        Assert.ThrowsExactly<NotSupportedException>(() => Parse(names, type: "ip"));
        Assert.ThrowsExactly<InvalidOperationException>(() => Parse(names, new DirectoryMeta { CaaIdentities = ["other.example"] }));
        Assert.ThrowsExactly<InvalidOperationException>(() => Parse("\"token\":\"abc\""));
    }

    [TestMethod]
    public void PluginIsSelectedByItsOwnMode()
    {
        var log = new LogService();
        var plugins = new PluginService(log, new MockAssemblyService(log));
        Assert.AreEqual(typeof(DnsPersist), plugins.GetPlugin(Steps.Validation, "dns-persist", "dns-persist-01")?.Backend);
        Assert.IsNull(plugins.GetPlugin(Steps.Validation, "dns-persist", "dns-01"));
        Assert.AreEqual("dns-persist-01", new SnapshotValidation(plugins.GetPlugin(new DnsPersistOptions
        {
            Plugin = plugins.GetPlugin(Steps.Validation, "dns-persist", "dns-persist-01")!.Id.ToString()
        }).Id.ToString(), null).Challenge());
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ExistingRecordIsUsedWithoutInteraction(bool older)
    {
        using var server = new Fixture { Older = older };
        server.Publish("example.org", server.Value("example.org", wildcard: true));

        Assert.IsTrue(await server.Validate(RunLevel.Unattended, "example.org", "*.example.org"));
        Assert.HasCount(2, server.Answers);
        Assert.IsTrue(server.Answers.All(a => a.Payload == "{}"));
        Assert.AreEqual(0, server.Input.Waits);
    }

    [TestMethod]
    public async Task ParentDomainIsSentToTheServer()
    {
        using var server = new Fixture();
        server.Publish("example.org", server.Value("example.org", wildcard: true));

        Assert.IsTrue(await server.Validate(RunLevel.Unattended, "a.b.example.org"));
        Assert.AreEqual("""{"ancestorDomain":"example.org"}""", server.Answers.Single().Payload);
        // The search ends at the registrable domain.
        Assert.IsFalse(server.Queried.Contains("_validation-persist.org"));
    }

    [TestMethod]
    public async Task OlderServersReceiveNoParentDomain()
    {
        using var server = new Fixture { Older = true };
        server.Publish("example.org", server.Value("example.org", wildcard: true));

        Assert.IsTrue(await server.Validate(RunLevel.Unattended, "www.example.org"));
        Assert.AreEqual("{}", server.Answers.Single().Payload);
    }

    [TestMethod]
    public async Task UnattendedRunReportsTheMissingRecord()
    {
        using var server = new Fixture();
        // Without the wildcard policy the parent record does not apply.
        server.Publish("example.org", server.Value("example.org", wildcard: false));

        Assert.IsFalse(await server.Validate(RunLevel.Unattended, "www.example.org"));
        Assert.IsEmpty(server.Answers);
        Assert.AreEqual(0, server.Input.Waits);
        Assert.Contains(m => m.StartsWith("Create a permanent TXT record"), server.Log.WarningMessages);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task InteractiveRunRequestsOneRecordForDomainAndWildcard(bool parallel)
    {
        using var server = new Fixture { Parallel = parallel };
        server.Input.OnWait = () =>
        {
            Assert.AreEqual("_validation-persist.example.org", server.Input.Shown["Record"]);
            server.Publish("example.org", server.Input.Shown["Content"]!.Trim('"'));
        };

        Assert.IsTrue(await server.Validate(RunLevel.Interactive, "example.org", "*.example.org"));
        Assert.AreEqual(1, server.Input.Waits);
        Assert.AreEqual($"\"{server.Value("example.org", wildcard: true)}\"", server.Input.Shown["Content"]);
        Assert.HasCount(2, server.Answers);
    }

    [TestMethod]
    public async Task RetryFindsAnAliasThatWasCreatedInTheMeantime()
    {
        using var server = new Fixture();
        server.Input.OnWait = () =>
        {
            server.Aliases["_validation-persist.example.org"] = "shared.example.net";
            server.Records["shared.example.net"] = [server.Value("*", wildcard: false)];
        };

        Assert.IsTrue(await server.Validate(RunLevel.Interactive, "example.org"));
        Assert.HasCount(1, server.Answers);
    }

    [TestMethod]
    public async Task AbortStopsBeforeTheChallengeIsAnswered()
    {
        using var server = new Fixture();
        server.Input.Choices.Enqueue("1");
        server.Input.Choices.Enqueue("3");

        Assert.IsFalse(await server.Validate(RunLevel.Interactive, "example.org"));
        Assert.IsEmpty(server.Input.Choices);
        Assert.IsEmpty(server.Answers);
    }

    [TestMethod]
    [DataRow(30, true)]
    [DataRow(400, false)]
    public async Task ExpiringRecordCausesWarning(int days, bool expected)
    {
        using var server = new Fixture();
        var until = DateTimeOffset.UtcNow.AddDays(days).ToUnixTimeSeconds();
        server.Publish("example.org", $"{server.Value("example.org", false)}; persistUntil={until}");

        Assert.IsTrue(await server.Validate(RunLevel.Unattended, "example.org"));
        Assert.AreEqual(expected, server.Log.WarningMessages.Any(m => m.Contains("expires on")));
    }

    private sealed class RecordingInput : InputService, IInputService
    {
        internal readonly Dictionary<string, string?> Shown = [];
        internal readonly Queue<string> Choices = [];
        internal Action? OnWait;
        internal int Waits;

        internal RecordingInput() : base([]) { }
        public new void Show(string? label, string? value = null, int level = 0) => Shown[label ?? ""] = value;
        public new Task<bool> Wait(string message = "")
        {
            Waits++;
            OnWait?.Invoke();
            return Task.FromResult(true);
        }
        public new Task<TResult> ChooseFromMenu<TResult>(string what, List<Choice<TResult>> choices, Func<string, Choice<TResult>>? unexpected = null) =>
            Task.FromResult(choices[int.Parse(Choices.Dequeue()) - 1].Item);
    }

    /// <summary>
    /// Runs the validation flow against an in-memory ACME server and DNS zone
    /// </summary>
    private sealed class Fixture : HttpMessageHandler, IValidationOptionsService
    {
        private readonly PKISharp.WACS.Clients.Acme.Account _account =
            new(new AccountDetails { Kid = DraftAccount, Payload = new() }, new AccountSigner("ES256"));

        internal bool Older, Parallel = true;
        internal readonly LogService Log = new();
        internal readonly RecordingInput Input = new();
        internal readonly HashSet<string> Queried = [];
        internal readonly Dictionary<string, List<string>> Records = [];
        internal readonly Dictionary<string, string> Aliases = [];
        internal readonly List<(string Name, string Payload)> Answers = [];

        public Task Encrypt() => throw new NotSupportedException();
        public Task<bool> SaveChanges(ValidationPluginOptions options) => throw new NotSupportedException();
        public Task<ValidationPluginOptions?> GetValidationOptions(Identifier identifier) => Task.FromResult<ValidationPluginOptions?>(null);

        internal void Publish(string domain, string value) => Records["_validation-persist." + domain] = ["v=spf1 -all", value];

        internal string Value(string domain, bool wildcard)
        {
            var thumbprint = ACMESharp.Crypto.JOSE.JwsHelper.ComputeKeyAuthorization(_account.Signer.JwsTool(), "").TrimStart('.');
            var hash = System.Security.Cryptography.SHA256.HashData(Encoding.ASCII.GetBytes((char)domain.Length + domain + thumbprint + DraftAccount));
            var digest = Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            return "ca.example; " + (Older ? $"accounturi={DraftAccount}" : $"accountdigest=sha-256/{digest}") + (wildcard ? "; policy=wildcard" : "");
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var path = request.RequestUri!.AbsolutePath;
            var name = Uri.UnescapeDataString(request.RequestUri.Segments.Last());
            if (path.StartsWith("/answer/"))
            {
                Assert.AreEqual("application/jose+json", request.Content!.Headers.ContentType!.MediaType);
                using var jws = JsonDocument.Parse(await request.Content.ReadAsStringAsync(token));
                var payload = Encoding.UTF8.GetString(ACMESharp.Crypto.Base64Tool.UrlDecode(jws.RootElement.GetProperty("payload").GetString()!));
                lock (Answers) Answers.Add((name, payload));
            }
            var status = Answers.Any(a => a.Name == name) ? "valid" : "pending";
            var issuers = Older ? "issuer-domain-names" : "issuerDomainNames";
            var challenge = $$"""{"type":"dns-persist-01","url":"/answer/{{Uri.EscapeDataString(name)}}","status":"{{status}}","{{issuers}}":["ca.example"]}""";
            var body = path.StartsWith("/auth/") ? $$"""
                {"status":"{{status}}","identifier":{"type":"dns","value":"{{name.Replace("*.", "")}}"},
                 "wildcard":{{(name.StartsWith("*.") ? "true" : "false")}},"challenges":[{{challenge}}]}
                """ : challenge;
            return new HttpResponseMessage
            {
                Headers = { { "Replay-Nonce", "bm9uY2U" } },
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        }

        private Task<IDnsQueryResponse> Query(string host, QueryType type)
        {
            host = host.TrimEnd('.');
            lock (Queried) Queried.Add(host);
            ResourceRecordInfo info(ResourceRecordType t) => new(host, t, QueryClass.IN, 60, 1);
            DnsResourceRecord[] answers =
                type == QueryType.CNAME && Aliases.TryGetValue(host, out var alias) ? [new CNameRecord(info(ResourceRecordType.CNAME), DnsString.Parse(alias))] :
                type == QueryType.TXT && Records.TryGetValue(host, out var values) ? [.. values.Select(v => new TxtRecord(info(ResourceRecordType.TXT), [v], [v]))] : [];
            return Task.FromResult<IDnsQueryResponse>(new Response(answers));
        }

        internal async Task<bool> Validate(RunLevel runLevel, params string[] names)
        {
            var settings = new MockSettingsService(new Settings
            {
                Acme = new AcmeSettings { RetryInterval = 0, PublicSuffixListUri = "" },
                Validation = new ValidationSettings
                {
                    Parallelism = new MultiThreadingSettings { Enabled = Parallel },
                    Dns = new DnsSettings
                    {
                        Servers = ["192.0.2.1"], TryAuthoritativeServers = false,
                        PreValidation = new PreValidationSettings { Enabled = true, RequireSuccess = true, RetryCount = 1, RetryInterval = 0 }
                    }
                }
            });
            using var http = new HttpClient(this, false);
            var client = new AcmeClient(http, Log, Log, settings, new ServiceDirectory { NewNonce = "/nonce" }, _account);
            var plugins = new PluginService(Log, new MockAssemblyService(Log));
            var options = new DnsPersistOptions { Plugin = plugins.GetPlugin(Steps.Validation, "dns-persist", "dns-persist-01")!.Id.ToString() };
            var parser = new DomainParseService(Log, new Mock.Services.ProxyService(), settings);
            var resolver = new LookupClientProvider(parser, Log, settings);
            resolver.GetSystemClient().QueryAsync = (host, type, _) => Query(host, type);
            var builder = new ContainerBuilder();
            builder.RegisterInstance(client);
            builder.RegisterInstance(Log).As<ILogService>();
            builder.RegisterInstance(Input).As<IInputService>();
            builder.RegisterInstance(settings).As<ISettings>();
            builder.RegisterInstance(parser);
            builder.RegisterInstance(resolver);
            using var root = builder.Build();
            var target = new Target(names.Select(n => new DnsIdentifier(n)));
            var order = new Order(new Renewal { ValidationPluginOptions = options }, target)
            {
                Details = new(new() { Status = "pending", Authorizations = [.. names.Select(n => "/auth/" + Uri.EscapeDataString(n))] })
            };
            using var scope = root.BeginLifetimeScope(b => b.RegisterInstance(target));
            var context = new OrderContext(scope, order, runLevel);
            var validator = new RenewalValidator(new AutofacBuilder(plugins), settings, Log, plugins, client, this, new ExceptionHandler(Log));
            await validator.ValidateOrders([context], runLevel);
            return context.OrderResult.Success != false;
        }
    }

    private sealed class Response(DnsResourceRecord[] answers) : IDnsQueryResponse
    {
        public DnsResponseHeader Header => new(1, 0x8400, 1, answers.Length, 0, 0);
        public bool HasError => false;
        public string ErrorMessage => "";
        public IReadOnlyList<DnsResourceRecord> Answers => answers;
        public IReadOnlyList<DnsResourceRecord> Additionals => [];
        public IReadOnlyList<DnsResourceRecord> Authorities => [];
        public IEnumerable<DnsResourceRecord> AllRecords => answers;
        public IReadOnlyList<DnsQuestion> Questions => [];
        public string AuditTrail => "";
        public int MessageSize => 0;
        public NameServer NameServer => throw new NotSupportedException();
        public DnsQuerySettings Settings => throw new NotSupportedException();
    }
}

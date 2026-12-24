using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Any;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using LogService = PKISharp.WACS.UnitTests.Mock.Services.LogService;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public class DnsBatchTests
{
    private sealed class Fixture : HttpMessageHandler, IValidationOptionsService
    {
        internal readonly List<string> Events = [];
        internal readonly List<string> Answers = [];
        internal readonly List<string> AuthorizationRequests = [];
        internal readonly ScriptOptions Local = new() { ChallengeType = "dns-01" };
        internal ScriptOptions? Global;
        internal bool FailWrite, FailPrepare, FailCleanup, OfferHttp;
        internal bool FirstOrderFailed, FailLookup, NoMatchingChallenge;
        internal string? RejectedAnswer;
        internal readonly LogService Log = new();
        internal ParallelOperations Mode = ParallelOperations.Answer;
        internal int Checks;

        public Task Encrypt() => throw new NotSupportedException();
        public Task<bool> SaveChanges(ValidationPluginOptions options) => throw new NotSupportedException();
        public Task<ValidationPluginOptions?> GetValidationOptions(Identifier identifier) =>
            Task.FromResult<ValidationPluginOptions?>(Global);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var path = request.RequestUri!.AbsolutePath;
            var name = request.RequestUri.Segments.Last();
            if (path.StartsWith("/auth/"))
            {
                AuthorizationRequests.Add(name);
                if (FailLookup && name == "a2")
                {
                    throw new HttpRequestException("Synthetic missing authorization", null, System.Net.HttpStatusCode.NotFound);
                }
            }
            if (path.StartsWith("/answer/")) Answers.Add(name);
            var status = !Answers.Contains(name) ? "pending" : name == RejectedAnswer ? "invalid" : "valid";
            var challenges = new List<AcmeChallenge>
            {
                new() { Type = NoMatchingChallenge && name == "a2" ? "http-01" : "dns-01",
                    Url = "/answer/" + name, Token = name, Status = status }
            };
            if (OfferHttp) challenges.Add(new() { Type = "http-01", Url = "/http/" + name, Token = name });
            var body = path.StartsWith("/auth/") ? JsonSerializer.Serialize(new AcmeAuthorization
            {
                Identifier = new() { Type = "dns", Value = name + ".example.test" },
                Wildcard = name == "wild",
                Status = challenges[0].Status,
                Challenges = challenges.ToArray()
            }) : "{}";
            return Task.FromResult(new HttpResponseMessage
            {
                Headers = { { "Replay-Nonce", "bm9uY2U" } },
                Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json")
            });
        }

        internal async Task<OrderResult[]> Validate(params string[][] orders)
        {
            var log = Log;
            var settings = new MockSettingsService(new Settings
            {
                Acme = new AcmeSettings { RetryInterval = 0 },
                Validation = new ValidationSettings
                {
                    Parallelism = new MultiThreadingSettings { Enabled = Mode != ParallelOperations.Reuse },
                    Dns = new DnsSettings
                    {
                        Servers = ["192.0.2.1"], TryAuthoritativeServers = false,
                        Substitution = new SubstitutionSettings { Enabled = false },
                        PreValidation = new PreValidationSettings { Enabled = true, RequireSuccess = true, RetryCount = 0 }
                    }
                }
            });
            using var http = new HttpClient(this, false);
            var client = new AcmeClient(http, log, log, settings, new ServiceDirectory { NewNonce = "/nonce" },
                new(new AccountDetails { Kid = "https://ca.example.test/account", Payload = new() }, new AccountSigner("ES256")));
            var plugins = new PluginService(log, new MockAssemblyService(log));
            // Use the real script capability and option binding. Replace only its external operations.
            var meta = plugins.GetPlugin(Local);
            Local.Plugin = meta.Id.ToString();
            if (Global != null) Global.Plugin = Local.Plugin;
            meta.Backend = typeof(RecordingDns);
            var builder = new ContainerBuilder();
            builder.RegisterInstance(client);
            builder.RegisterInstance(this).ExternallyOwned();
            builder.RegisterInstance(log).As<ILogService>();
            builder.RegisterInstance(settings).As<ISettings>();
            builder.RegisterInstance(new LookupClientProvider(null!, log, settings));
            using var root = builder.Build();
            var renewal = new Renewal { ValidationPluginOptions = Local };
            var contexts = orders.Select(names =>
            {
                var target = new Target(names.Select(n => new DnsIdentifier((n == "wild" ? "*." : "") + n + ".example.test")));
                var order = new Order(renewal, target)
                {
                    Details = new(new() { Status = "pending", Authorizations = names.Select(n => "/auth/" + n).ToArray() })
                };
                return new OrderContext(root.BeginLifetimeScope(b => b.RegisterInstance(target)), order, RunLevel.None);
            }).ToList();
            try
            {
                if (FirstOrderFailed) contexts[0].OrderResult.AddErrorMessage("Synthetic order error");
                var validator = new RenewalValidator(new AutofacBuilder(plugins), settings, log, plugins, client, this, new ExceptionHandler(log));
                await validator.ValidateOrders(contexts, RunLevel.None);
                return contexts.Select(c => c.OrderResult).ToArray();
            }
            finally
            {
                foreach (var context in contexts) context.OrderScope.Dispose();
            }
        }
    }

    private sealed class RecordingDns(Fixture fixture, ScriptOptions options, LookupClientProvider resolver, ILogService log, ISettings settings)
        : DnsValidation<RecordingDns>(resolver, log, settings), IDisposable
    {
        private readonly Dictionary<string, string> _values = [];
        private string? _prepared;
        public override ParallelOperations Parallelism => fixture.Mode;

        public override Task<bool> CreateRecord(DnsValidationRecord record)
        {
            _prepared = record.Context.Identifier.Split('.')[0];
            fixture.Events.Add("start " + _prepared);
            Assert.AreSame(fixture.Local, options);
            _values.Add(record.Authority.Domain, record.Value);
            return Task.FromResult(!fixture.FailPrepare || _prepared != "a");
        }

        public override Task SaveChanges() =>
            fixture.FailWrite ? throw new InvalidOperationException("Batch rejected") : Task.CompletedTask;

        internal override Task<IEnumerable<string>> QueryTxt(LookupClientWrapper client, string domain)
        {
            fixture.Checks++;
            return Task.FromResult<IEnumerable<string>>(domain.Contains(".a.") ? [] : [_values[domain]]);
        }

        public override Task DeleteRecord(DnsValidationRecord record)
        {
            fixture.Events.Add("cleanup " + record.Context.Identifier.Split('.')[0]);
            if (fixture.FailCleanup) throw new InvalidOperationException("Unconfirmed cleanup");
            return Task.CompletedTask;
        }

        public void Dispose()
        {
            if (_prepared != null) fixture.Events.Add("dispose " + _prepared);
        }
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task OnlySharedWriteFailuresBlockBothOrders(bool failWrite)
    {
        using var fixture = new Fixture { FailWrite = failWrite };
        var results = await fixture.Validate(["a"], ["b"]);
        Assert.IsFalse(results[0].Success);
        Assert.AreEqual(failWrite, results[1].Success == false);
        Assert.AreEqual(failWrite ? 0 : 2, fixture.Checks);
        CollectionAssert.AreEqual(failWrite ? Array.Empty<string>() : ["b"], fixture.Answers);
        CollectionAssert.AreEquivalent(new[] { "cleanup a", "cleanup b" }, fixture.Events.Where(e => e.StartsWith("cleanup")).ToArray());
    }

    [TestMethod]
    [DataRow(true, false, false)]
    [DataRow(false, true, false)]
    [DataRow(false, false, true)]
    public async Task IndependentOrderCompletesAfterEarlyFailure(bool failedBeforeValidation, bool lookupFailed, bool missingChallenge)
    {
        using var fixture = new Fixture
        {
            FirstOrderFailed = failedBeforeValidation,
            FailLookup = lookupFailed,
            NoMatchingChallenge = missingChallenge
        };
        var results = await fixture.Validate(["a", "a2"], ["b"]);
        Assert.IsFalse(results[0].Success);
        Assert.AreNotEqual(false, results[1].Success);
        CollectionAssert.AreEqual(new[] { "b" }, fixture.Answers);
        CollectionAssert.AreEqual(new[] { "start b", "cleanup b", "dispose b" }, fixture.Events);
        // No request for the already failed order, no deactivation of skipped siblings.
        Assert.AreEqual(failedBeforeValidation ? 0 : 1, fixture.AuthorizationRequests.Count(n => n == "a"));
        Assert.AreEqual(failedBeforeValidation ? 0 : 1, fixture.AuthorizationRequests.Count(n => n == "a2"));
    }

    [TestMethod]
    public async Task SerialAnswersSkipFailedSiblingsButCleanUpAllConfirmedWrites()
    {
        using var fixture = new Fixture { Mode = ParallelOperations.Prepare, RejectedAnswer = "c" };
        var results = await fixture.Validate(["c", "c2"], ["b"]);
        Assert.IsFalse(results[0].Success);
        Assert.AreNotEqual(false, results[1].Success);
        CollectionAssert.AreEqual(new[] { "c", "b" }, fixture.Answers);
        CollectionAssert.AreEquivalent(new[] { "cleanup c", "cleanup c2", "cleanup b" },
            fixture.Events.Where(e => e.StartsWith("cleanup")).ToArray());
    }

    [TestMethod]
    public async Task AllIdentifiersInTheFailedOrderAreWithheldAndCleanedUp()
    {
        using var fixture = new Fixture();
        await fixture.Validate(["a", "a2"], ["b"]);
        CollectionAssert.AreEqual(new[] { "b" }, fixture.Answers);
        CollectionAssert.AreEquivalent(new[] { "cleanup a", "cleanup a2", "cleanup b" },
            fixture.Events.Where(e => e.StartsWith("cleanup")).ToArray());
    }

    [TestMethod]
    public async Task CleanupFailureProducesOneWarningAndDoesNotFailAnAnsweredOrder()
    {
        using var fixture = new Fixture { FailCleanup = true };
        var results = await fixture.Validate(["b"]);
        CollectionAssert.AreEqual(new[] { "b" }, fixture.Answers);
        Assert.AreNotEqual(false, results.Single().Success);
        Assert.HasCount(1, fixture.Log.WarningMessages.Where(m => m.Contains("cleanup")));
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task WildcardUsesLocalDnsScriptWhenGlobalHttpScriptCannotValidate(bool offerHttp)
    {
        using var fixture = new Fixture { Global = new ScriptOptions { ChallengeType = "http-01" }, OfferHttp = offerHttp };
        await fixture.Validate(["wild"]);
        CollectionAssert.AreEqual(new[] { "wild" }, fixture.Answers);
    }

    [TestMethod]
    [DataRow(ParallelOperations.None)]
    [DataRow(ParallelOperations.Answer)]
    [DataRow(ParallelOperations.Reuse)]
    public async Task SerialPreparationSkipsFailedOrderAndDisposesOwnedScopesAfterCleanup(ParallelOperations mode)
    {
        using var fixture = new Fixture { FailPrepare = true, Mode = mode };
        await fixture.Validate(["a", "a2"], ["b"]);
        CollectionAssert.AreEqual(new[] { "b" }, fixture.Answers);
        CollectionAssert.AreEqual(mode == ParallelOperations.None
            ? new[] { "start a", "dispose a", "start b", "cleanup b", "dispose b" }
            : ["start a", "start b", "cleanup b", "dispose b"], fixture.Events);
    }
}

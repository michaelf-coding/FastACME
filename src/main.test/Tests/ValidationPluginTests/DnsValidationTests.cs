using ACMESharp.Authorizations;
using ACMESharp.Crypto.JOSE.Impl;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins;
using PKISharp.WACS.Plugins.Base;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.Interfaces;
using System.Linq;
using System.Text.Json;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Net;
using System.Net.Http;
using PKISharp.WACS.Configuration;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class DnsValidationTests
    {
        private static readonly MockSettingsService Settings = new(new Settings
        {
            Validation = new ValidationSettings { Dns = new DnsSettings { TryAuthoritativeServers = false } }
        });

        private sealed class Resolver(Func<string, string?> resolve) :
            LookupClientProvider(null!, new LogService(), Settings)
        {
            internal override Task<string?> QueryCname(DnsLookupResult result) =>
                Task.FromResult(resolve(result.Domain));
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task DelegatedChallengeUpdatesRegisteredSubdomain(bool wildcard)
        {
            using var fixture = new AcmeDnsTestContext();
            var server = new Uri("https://acme-dns.example/");
            await fixture.WriteRegistration(server);
            var resolver = new Resolver(name => name == "_acme-challenge.example.com"
                ? "subdomain.acme-dns.example" : null);
            var options = new AcmeOptions { BaseUri = server.AbsoluteUri };
            var plugin = new Acme(resolver, fixture.Log, fixture.Settings, fixture.Input,
                fixture.Proxy, fixture.Secrets, options, fixture.Protection);
            using var scope = CreateContext(plugin, options, wildcard, out var context);
            try
            {
                Assert.IsTrue(await plugin.PrepareChallenge(context));
                await plugin.Commit();
                Assert.AreEqual("/update", fixture.Handler.RequestUri?.AbsolutePath);
                using var json = JsonDocument.Parse(fixture.Handler.RequestBody!);
                Assert.AreEqual("subdomain", json.RootElement.GetProperty("subdomain").GetString());
                var details = (Dns01ChallengeValidationDetails)context.ChallengeDetails!;
                Assert.AreEqual(details.DnsRecordValue, json.RootElement.GetProperty("txt").GetString());
            }
            finally
            {
                await plugin.CleanUp();
            }
        }

        [TestMethod]
        [DataRow(HttpStatusCode.Unauthorized)]
        [DataRow(HttpStatusCode.TooManyRequests)]
        public async Task RejectedDelegatedUpdateIsNotRepeatedAtParent(HttpStatusCode status)
        {
            using var fixture = new AcmeDnsTestContext();
            var server = new Uri("https://acme-dns.example/");
            await fixture.WriteRegistration(server);
            fixture.Handler.Status = status;
            var resolver = new Resolver(name => name == "_acme-challenge.example.com"
                ? "subdomain.acme-dns.example" : null);
            var options = new AcmeOptions { BaseUri = server.AbsoluteUri };
            var plugin = new Acme(resolver, fixture.Log, fixture.Settings, fixture.Input,
                fixture.Proxy, fixture.Secrets, options, fixture.Protection);
            using var scope = CreateContext(plugin, options, false, out var context);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.PrepareChallenge(context));
            Assert.AreEqual(1, fixture.Handler.RequestCount);
        }

        [TestMethod]
        public void EmptyCatalogDescriptorCannotAuthorizeRequests()
        {
            using var fixture = new AcmeDnsTestContext();
            var descriptor = new AcmeOptions().Normalize(fixture.Protection, requireHttps: false);
            Assert.IsNull(descriptor.BaseUri);
            Assert.ThrowsExactly<ArgumentException>(() => descriptor.Normalize(fixture.Protection));
            Assert.AreEqual(0, fixture.Handler.RequestCount);
        }

        internal static IContainer CreateContext(IValidationPlugin plugin, AcmeOptions options,
            bool wildcard, out ValidationContext context)
        {
            var auth = new AcmeAuthorization
            {
                Identifier = new AcmeIdentifier { Type = "dns", Value = "example.com" },
                Wildcard = wildcard
            };
            var target = new Target(Identifier.Parse(auth));
            var meta = new Plugin(typeof(Acme), typeof(Acme).GetCustomAttributes(false)
                .OfType<IPluginMeta>().Single(), Steps.Validation);
            var builder = new ContainerBuilder();
            builder.RegisterInstance(new PluginBackend<IValidationPlugin, IValidationPluginCapability, ValidationPluginOptions>(
                meta, plugin, new DnsValidationCapability(target), options));
            var scope = builder.Build();
            var order = new OrderContext(scope, new Order(new Renewal(), target), RunLevel.Test);
            var authorization = new AuthorizationContext(order, auth, "https://ca.example/auth");
            context = new ValidationContext(scope, new ValidationContextParameters(
                authorization, target.Parts.Single(), options, meta));
            using var key = new ESJwsTool();
            key.Init();
            var challenge = new AcmeChallenge { Type = "dns-01", Token = "test-token" };
            var details = AuthorizationDecoder.ResolveChallengeForDns01(auth, challenge, key);
            context.ChallengeDetails = details;
            return scope;
        }

        private sealed class TestProvider(bool? strict = null, int validOnAttempt = int.MaxValue, bool retryDeletes = false)
            : DnsValidation<TestProvider, object>(new Resolver(_ => null), new LogService(),
                new MockSettingsService(new Settings
                {
                    Validation = new ValidationSettings
                    {
                        Dns = new DnsSettings
                        {
                            TryAuthoritativeServers = false,
                            PreValidation = new PreValidationSettings { RequireSuccess = strict, RetryCount = 1, RetryInterval = 0 }
                        }
                    }
                }), new ProxyService())
        {
            protected override bool RetryFailedDeletes => retryDeletes;
            public int Queries, Creates, Deletes, FailDeletes;
            public bool FailDelete, FailInitialize;
            public string? Token;
            public readonly TaskCompletionSource Ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public Task<object> Client() => GetClient();
            protected internal override async Task<object> CreateClient(HttpClient client)
            {
                Creates++;
                await Ready.Task;
                if (FailInitialize) throw new InvalidOperationException("Test initialization failed");
                return new object();
            }
            public override Task<bool> CreateRecord(DnsValidationRecord record)
            {
                Token = record.Value;
                return Task.FromResult(true);
            }
            public override Task DeleteRecord(DnsValidationRecord record)
            {
                Deletes++;
                if (FailDelete || FailDeletes-- > 0) throw new InvalidOperationException("Test deletion failed");
                return Task.CompletedTask;
            }
            internal override Task<IEnumerable<string>> QueryTxt(LookupClientWrapper client, string domain) =>
                Task.FromResult<IEnumerable<string>>(++Queries >= validOnAttempt ? ["unrelated", Token!] : ["unrelated"]);
        }

        [TestMethod]
        [DataRow(null, 3, true)]
        [DataRow(false, 3, false)]
        [DataRow(true, 2, false)]
        public async Task MissingTxtStopsChallengeUnlessAdvisory(bool? strict, int validOn, bool stop)
        {
            using var provider = new TestProvider(strict, validOn);
            using var scope = CreateContext(provider, new AcmeOptions(), false, out var context);
            Assert.IsTrue(await provider.PrepareChallenge(context));
            if (stop)
            {
                var error = await Assert.ThrowsExactlyAsync<DnsPreValidationException>(provider.Commit);
                Assert.AreSame(context, error.Failures.Single().Context);
            }
            else
            {
                await provider.Commit();
            }
            Assert.AreEqual(2, provider.Queries);
            await provider.CleanUp();
            Assert.AreEqual(1, provider.Deletes);
        }

        [TestMethod]
        public async Task CleanupAttemptsEveryRecordAndReportsFailures()
        {
            using var provider = new TestProvider { FailDelete = true };
            using var scope = CreateContext(provider, new AcmeOptions(), false, out var context);
            Assert.IsTrue(await provider.PrepareChallenge(context));
            Assert.IsTrue(await provider.PrepareChallenge(context));
            var ex = await Assert.ThrowsExactlyAsync<AggregateException>(() => provider.CleanUp());
            Assert.AreEqual(2, ex.InnerExceptions.Count);
            Assert.AreEqual(2, provider.Deletes);
        }

        [TestMethod]
        [DataRow(true, 3)]
        [DataRow(false, 1)]
        public async Task FailedDeletesAreOnlyRetriedByOptedInProviders(bool retry, int deletes)
        {
            using var provider = new TestProvider(retryDeletes: retry) { FailDelete = true, DeleteRetryDelay = TimeSpan.Zero };
            using var scope = CreateContext(provider, new AcmeOptions(), false, out var context);
            Assert.IsTrue(await provider.PrepareChallenge(context));
            await Assert.ThrowsExactlyAsync<AggregateException>(() => provider.CleanUp());
            provider.FailDelete = false;
            await provider.Commit();
            Assert.AreEqual(0, provider.Queries);
            await provider.CleanUp();
            await provider.CleanUp();
            Assert.AreEqual(deletes, provider.Deletes);
        }

        [TestMethod]
        [DataRow(true, 2)]
        [DataRow(false, 1)]
        public async Task TransientDeleteFailureIsRetriedWithinTheSameCleanup(bool retry, int deletes)
        {
            using var provider = new TestProvider(retryDeletes: retry) { FailDeletes = 1, DeleteRetryDelay = TimeSpan.Zero };
            using var scope = CreateContext(provider, new AcmeOptions(), false, out var context);
            Assert.IsTrue(await provider.PrepareChallenge(context));
            if (retry)
            {
                await provider.CleanUp();
            }
            else
            {
                await Assert.ThrowsExactlyAsync<AggregateException>(() => provider.CleanUp());
            }
            await provider.CleanUp();
            Assert.AreEqual(deletes, provider.Deletes);
        }

        [TestMethod]
        public async Task OneInFlightClientPerPluginAndFailedInitializationIsRetryable()
        {
            using var provider = new TestProvider { FailInitialize = true };
            var first = provider.Client();
            var second = provider.Client();
            Assert.AreSame(first, second);
            provider.Ready.SetResult();
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => first);
            provider.FailInitialize = false;
            Assert.AreSame(await provider.Client(), await provider.Client());
            Assert.AreEqual(2, provider.Creates);
        }

        [TestMethod]
        public async Task ReachabilityChecksOverlapAndPreserveResolverOrder()
        {
            var servers = Enumerable.Range(1, 3).Select(i => IPAddress.Parse($"192.0.2.{i}")).ToArray();
            var gates = servers.ToDictionary(ip => ip, _ => new TaskCompletionSource<bool>());
            var seen = new List<IPAddress>();
            var task = LookupClientProvider.ReachableServers(servers.Append(servers[0]), ip =>
            {
                seen.Add(ip);
                return gates[ip].Task;
            });
            CollectionAssert.AreEqual(servers, seen);
            foreach (var ip in servers.Reverse()) gates[ip].SetResult(ip != servers[1]);
            CollectionAssert.AreEqual(new[] { servers[0], servers[2] }, await task);
        }

        [TestMethod]
        public void MasksInlineAndSeparateSecretValues()
        {
            var args = new[] { "--AcmeDnsServer=https://user:pass@host/", "--token:abc", "/TOKEN:def",
                "/token", "secret", "--token", "--token", "secret", "--other", "visible" };
            var redacted = ArgumentsParser.RedactArguments(args, ["acmednsserver", "token"]);
            CollectionAssert.AreEqual(new[] { "--AcmeDnsServer=********", "--token:********", "/TOKEN:********",
                "/token", "********", "--token", "********", "********", "--other", "visible" }, redacted.ToArray());
        }

        [TestMethod]
        public async Task CleanupFailureIsVisibleWithoutLaunchingAScript()
        {
            var log = new LogService();
            var options = new PKISharp.WACS.Plugins.ValidationPlugins.Any.ScriptOptions
                { DeleteScript = System.IO.Path.Combine(System.IO.Path.GetTempPath(), Guid.NewGuid() + ".missing") };
            var script = new PKISharp.WACS.Plugins.ValidationPlugins.Any.Script(options, new Resolver(_ => null),
                log, new PKISharp.WACS.Clients.ScriptClient(log, Settings), null!, null!, null!, Settings);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => script.Delete("example.com", "test.example.com", "value"));
        }

        [TestMethod]
        public async Task DelegatedScriptFailureIsNotRetriedAtTheAlias()
        {
            var settings = new MockSettingsService(new Settings
            {
                Acme = new AcmeSettings { PublicSuffixListUri = "" },
                Validation = new ValidationSettings { Dns = new DnsSettings { TryAuthoritativeServers = false } }
            });
            var log = new LogService();
            var parser = new Services.DomainParseService(log, null!, settings);
            await parser.Initialize();
            const string delegated = "challenge.example.net";
            var resolver = new Resolver(name => name == "_acme-challenge.example.com" ? delegated : null);
            var names = new List<string>();
            var plugin = new Plugins.ValidationPlugins.Any.Script(new() { Script = "fixture" },
                resolver, log, null!, null!, parser, null!, settings)
            {
                ExecuteScript = (_, _, values, _) =>
                {
                    names.Add(values["RecordName"]!);
                    return Task.FromResult(new Clients.ScriptResult { Success = names.Count > 1 });
                }
            };
            using var scope = CreateContext(plugin, new AcmeOptions(), false, out var context);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.PrepareChallenge(context));
            await plugin.CleanUp();
            CollectionAssert.AreEqual(new[] { delegated }, names);
        }

        [TestMethod]
        public async Task FollowAliasesPreservesFallbackOrder()
        {
            var resolver = new Resolver(name => name switch
            {
                "a.example" => "b.example",
                "b.example" => "c.example",
                _ => null
            });
            var last = await resolver.GetAuthority("a.example");
            Assert.AreEqual("c.example", last.Domain);
            Assert.AreEqual("b.example", last.From?.Domain);
            Assert.AreEqual("a.example", last.From?.From?.Domain);
            Assert.AreEqual("a.example", (await resolver.GetAuthority("a.example", false)).Domain);
        }

        [TestMethod]
        public async Task RejectAliasCycles()
        {
            var resolver = new Resolver(name => name == "a.example" ? "b.example" : "A.EXAMPLE.");
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => resolver.GetAuthority("a.example"));
        }

        [TestMethod]
        public async Task AllowsExactlySixteenAliases()
        {
            var calls = 0;
            var resolver = new Resolver(_ => ++calls <= 16 ? $"name{calls}.example" : null);
            var authority = await resolver.GetAuthority("name0.example");
            Assert.AreEqual("name16.example", authority.Domain);
            Assert.AreEqual(17, calls);
        }

        [TestMethod]
        public async Task RejectExcessiveAliasChains()
        {
            var resolver = new Resolver(name => "x." + name);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => resolver.GetAuthority("a.example"));
        }

        [TestMethod]
        public void BestMatchUsesMostSpecificWholeZone()
        {
            var plugin = new Acme(new Resolver(_ => null), new LogService(), Settings,
                null!, null!, null!, new AcmeOptions(), null!);
            var zones = new Dictionary<string, string> { ["example.org"] = "parent", ["SUB.example.org."] = "child" };
            Assert.AreEqual("child", plugin.FindBestMatch(zones, "a.sub.Example.org."));
            Assert.AreEqual("parent", plugin.FindBestMatch(zones, "notsub.example.org"));
            Assert.IsNull(plugin.FindBestMatch(zones, "notexample.org"));
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public void Dns01UsesBaseDomainAndKeyAuthorizationDigest(bool wildcard)
        {
            using var key = new ESJwsTool();
            key.Init();
            var auth = new AcmeAuthorization
            {
                Identifier = new AcmeIdentifier { Type = "dns", Value = "example.org" },
                Wildcard = wildcard
            };
            var challenge = new AcmeChallenge { Type = "dns-01", Token = "test-token" };
            var details = AuthorizationDecoder.ResolveChallengeForDns01(auth, challenge, key);
            static string Digest(string value) =>
                Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

            Assert.AreEqual("TXT", details.DnsRecordType);
            Assert.AreEqual("_acme-challenge.example.org", details.DnsRecordName);
            Assert.AreEqual(Digest($"test-token.{Digest(key.ExportEab())}"), details.DnsRecordValue);
        }

        [TestMethod]
        [DataRow("Example.ORG.", "_acme-challenge.sub.example.org", "_acme-challenge.sub")]
        [DataRow("example.org", "EXAMPLE.org.", "@")]
        [DataRow("example.org", "_acme-challenge.example.org.", "_acme-challenge")]
        public void RelativeNameUsesDnsLabelBoundaries(string zone, string name, string expected) =>
            Assert.AreEqual(expected, DnsValidation<Acme>.RelativeRecordName(zone, name));

        [TestMethod]
        [DataRow("notexample.org")]
        [DataRow("example.org.invalid")]
        public void RejectsNamesOutsideTheZone(string name) =>
            Assert.ThrowsExactly<InvalidOperationException>(() =>
                DnsValidation<Acme>.RelativeRecordName("example.org", name));
    }
}

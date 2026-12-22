using Autofac;
using DnsClient;
using DnsClient.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class DnsResolverTests
    {
        private sealed class Response(bool authoritative, DnsHeaderResponseCode code, params DnsResourceRecord[] answers)
            : IDnsQueryResponse
        {
            public DnsResponseHeader Header { get; } = new(1, (ushort)((authoritative ? 0x8400 : 0x8000) | (int)code),
                1, answers.Length, 0, 0);
            public bool HasError => code != DnsHeaderResponseCode.NoError;
            public string ErrorMessage => code.ToString();
            public IReadOnlyList<DnsResourceRecord> Answers { get; } = answers;
            public IReadOnlyList<DnsResourceRecord> Additionals => [];
            public IReadOnlyList<DnsResourceRecord> Authorities { get; init; } = [];
            public IEnumerable<DnsResourceRecord> AllRecords => Answers;
            public IReadOnlyList<DnsQuestion> Questions => [];
            public string AuditTrail => "";
            public int MessageSize => 0;
            public NameServer NameServer => throw new NotSupportedException();
            public DnsQuerySettings Settings => throw new NotSupportedException();
        }

        private sealed class Authority : LookupClientWrapper
        {
            public readonly List<(string Host, QueryType Type, bool HasDeadline)> Queries = [];
            public Authority(params Response[] responses) : base(
                new LogService(), IPAddress.Parse("192.0.2.1"), new LookupClientWrapper(new LogService(), [IPAddress.Loopback]))
            {
                QueryAsync = (host, type, cancellationToken) =>
                {
                    Queries.Add((host, type, cancellationToken.CanBeCanceled));
                    return Task.FromResult<IDnsQueryResponse>(responses[Queries.Count - 1]);
                };
            }
        }

        private static TxtRecord Txt(string host, params string[] chunks) =>
            new(new ResourceRecordInfo(host, ResourceRecordType.TXT, QueryClass.IN, 60, 1), chunks, chunks);

        private static CNameRecord Alias(string host, string target) =>
            new(new ResourceRecordInfo(host, ResourceRecordType.CNAME, QueryClass.IN, 60, 1), DnsString.Parse(target));

        private static NsRecord Ns(string host, string target) =>
            new(new ResourceRecordInfo(host, ResourceRecordType.NS, QueryClass.IN, 60, 1), DnsString.Parse(target));

        private static Settings OfflineSettings() => new()
        {
            Acme = new AcmeSettings { PublicSuffixListUri = "" },
            Validation = new ValidationSettings { Dns = new DnsSettings { Servers = ["192.0.2.53"] } }
        };

        [TestMethod]
        public async Task RenewalRetryRefreshesCachedNegativeAliasAndDelegation()
        {
            const string owner = "_acme-challenge.example.org";
            const string target = "target.example.org";
            using var root = MockContainer.TestScope(settings: OfflineSettings());
            var scopes = root.Resolve<Services.IAutofacBuilder>();
            var renewal = new Renewal { TargetPluginOptions = new ManualOptions { AlternativeNames = ["example.org"] } };
            // Execution registers the client as an opaque instance. No CA or account is needed here.
            var client = (Clients.Acme.AcmeClient)RuntimeHelpers.GetUninitializedObject(typeof(Clients.Acme.AcmeClient));
            var nsLookups = 0;
            var aliasLookups = 0;
            async Task<DnsLookupResult> Attempt(bool corrected)
            {
                using var execution = scopes.Execution(root, renewal, client, RunLevel.Interactive);
                using var child = execution.BeginLifetimeScope();
                var resolver = execution.Resolve<LookupClientProvider>();
                Assert.AreSame(resolver, child.Resolve<LookupClientProvider>());
                resolver.GetSystemClient().QueryAsync = (host, type, _) =>
                {
                    if (host == owner && type == QueryType.NS) nsLookups++;
                    if (host == owner && type == QueryType.CNAME)
                    {
                        aliasLookups++;
                        if (corrected)
                        {
                            return Task.FromResult<IDnsQueryResponse>(new Response(false, DnsHeaderResponseCode.NoError, Alias(owner, target)));
                        }
                    }
                    return Task.FromResult<IDnsQueryResponse>(new Response(false, DnsHeaderResponseCode.NoError));
                };
                var result = await resolver.GetAuthority(owner);
                Assert.AreEqual(result.Domain, (await child.Resolve<LookupClientProvider>().GetAuthority(owner)).Domain);
                return result;
            }

            Assert.AreEqual(owner, (await Attempt(false)).Domain);
            Assert.AreEqual(target, (await Attempt(true)).Domain);
            Assert.AreEqual(owner, (await Attempt(false)).Domain);
            Assert.AreEqual(3, nsLookups);
            Assert.AreEqual(3, aliasLookups);
        }

        [TestMethod]
        [DataRow(false, false, false, "192.0.2.1")]
        [DataRow(true, false, false, "192.0.2.53")]
        [DataRow(true, true, false, "192.0.2.53")]
        [DataRow(true, true, true, "2001:db8::1")]
        public async Task ChildDelegationUsesReachableIpv6OrRecursiveResolver(
            bool delegated, bool hasAddress, bool reachable, string expectedServer)
        {
            const string zone = "example.org";
            const string child = "child.example.org";
            const string parentHost = "ns.example.org";
            const string childHost = "ns.child.example.org";
            var parentIp = IPAddress.Parse("192.0.2.1");
            var childIp = IPAddress.Parse("2001:db8::1");
            var settings = new MockSettingsService(OfflineSettings());
            var log = new LogService();
            var resolver = new LookupClientProvider(new Services.DomainParseService(log, null!, settings), log, settings);
            var empty = new Response(false, DnsHeaderResponseCode.NoError);
            var success = new Response(true, DnsHeaderResponseCode.NoError);
            var referral = new Response(false, DnsHeaderResponseCode.NoError) { Authorities = [Ns(child, childHost)] };
            var ipv6Queries = 0;
            resolver.GetSystemClient().QueryAsync = (host, type, _) =>
            {
                if (host.TrimEnd('.') == childHost && type == QueryType.AAAA) ipv6Queries++;
                return Task.FromResult<IDnsQueryResponse>((host.TrimEnd('.'), type) switch
                {
                    (zone, QueryType.NS) => new Response(false, DnsHeaderResponseCode.NoError, Ns(zone, parentHost)),
                    (parentHost, QueryType.A) => new Response(false, DnsHeaderResponseCode.NoError,
                        new ARecord(new ResourceRecordInfo(parentHost, ResourceRecordType.A, QueryClass.IN, 60, 4), parentIp)),
                    (childHost, QueryType.AAAA) when hasAddress => new Response(false, DnsHeaderResponseCode.NoError,
                        new AaaaRecord(new ResourceRecordInfo(childHost, ResourceRecordType.AAAA, QueryClass.IN, 60, 16), childIp)),
                    _ => empty
                });
            };
            resolver.Produce(parentIp).QueryAsync = (host, type, _) =>
                Task.FromResult<IDnsQueryResponse>(host == child && type == QueryType.NS && delegated ? referral : success);
            resolver.Produce(childIp).QueryAsync = (_, _, _) => Task.FromResult<IDnsQueryResponse>(reachable ? success : empty);

            var result = await resolver.GetAuthority(child, followCnames: false);
            Assert.AreEqual(expectedServer, result.Nameservers.Single().IpAddress);
            Assert.AreEqual(delegated ? 1 : 0, ipv6Queries);
        }

        [TestMethod]
        public async Task NameServerAddressesSurviveOneFamilyTimeoutAndExcludeUnrelatedOwners()
        {
            const string host = "ns.example.org";
            var resolver = new LookupClientWrapper(new LogService(), [IPAddress.Loopback]);
            static ARecord Address(string owner, string ip) =>
                new(new ResourceRecordInfo(owner, ResourceRecordType.A, QueryClass.IN, 60, 4), IPAddress.Parse(ip));
            resolver.QueryAsync = (name, type, _) => Task.FromResult<IDnsQueryResponse>(type switch
            {
                QueryType.NS => new Response(false, DnsHeaderResponseCode.NoError, Ns(name, host)),
                QueryType.A => new Response(false, DnsHeaderResponseCode.NoError, Address("other.example.org", "192.0.2.1"),
                    Address(host, "192.0.2.2"), Address("NS.EXAMPLE.ORG.", "192.0.2.3")),
                QueryType.AAAA => throw new TimeoutException(),
                _ => throw new InvalidOperationException()
            });

            var addresses = await resolver.GetNameServers("example.org");
            CollectionAssert.AreEqual(new[] { "192.0.2.2", "192.0.2.3" }, addresses.Select(ip => ip.ToString()).ToArray());
        }

        [TestMethod]
        [DataRow(true, DnsHeaderResponseCode.Refused)]
        [DataRow(true, DnsHeaderResponseCode.ServerFailure)]
        [DataRow(false, DnsHeaderResponseCode.NoError)]
        public async Task DirectQueriesRequireAnAuthoritativeResponseForEachZone(bool authoritative, DnsHeaderResponseCode code)
        {
            var invalid = new Response(authoritative, code, Txt("b.example", "token"));
            var server = new Authority(new Response(true, DnsHeaderResponseCode.NoError), invalid, invalid, invalid);
            Assert.IsTrue(await server.Connect("a.example"));
            Assert.IsFalse(await server.Connect("b.example"));
            Assert.AreEqual(("b.example", QueryType.SOA, true), server.Queries[1]);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => server.GetCname("b.example"));
            Assert.IsEmpty(await server.GetTxtRecords("b.example"));
        }

        [TestMethod]
        [DataRow("$(value).example.net.")]
        [DataRow("a\\032b.example.net.")]
        [DataRow("a'b.example.net.")]
        [DataRow("a&b.example.net.")]
        public async Task AliasTargetsMustBeRegularDnsNames(string target)
        {
            var server = new Authority(new Response(true, DnsHeaderResponseCode.NoError,
                Alias("_acme-challenge.example.", target)));
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => server.GetCname("_acme-challenge.example"));
        }

        [TestMethod]
        public async Task AliasTargetsAreNormalised()
        {
            var server = new Authority(new Response(true, DnsHeaderResponseCode.NoError,
                Alias("_acme-challenge.example.", "Validation.Example.NET.")));
            Assert.AreEqual("validation.example.net", await server.GetCname("_acme-challenge.example"));
        }

        [TestMethod]
        public async Task MissingChallengeOwnerIsValidBeforePublication()
        {
            var server = new Authority(new Response(true, DnsHeaderResponseCode.NotExistentDomain));
            Assert.IsNull(await server.GetCname("_acme-challenge.example"));
        }

        private sealed class Provider() : LookupClientProvider(null!, new LogService(),
            new MockSettingsService(new Settings()))
        {
            public Task<string?> Cname(DnsLookupResult result) => QueryCname(result);
        }

        [TestMethod]
        public async Task CnameDiscoveryUsesTheNextNameServerAfterAFailure()
        {
            var failing = new Authority(new Response(true, DnsHeaderResponseCode.ServerFailure));
            var lame = new Authority(new Response(false, DnsHeaderResponseCode.NoError));
            var working = new Authority(new Response(true, DnsHeaderResponseCode.NoError,
                Alias("_acme-challenge.example", "target.example.")));
            var unused = new Authority();
            var result = new DnsLookupResult("_acme-challenge.example", [failing, lame, working, unused]);
            Assert.AreEqual("target.example", await new Provider().Cname(result));
            Assert.IsEmpty(unused.Queries);
        }

        [TestMethod]
        public async Task CnameDiscoveryUsesTheNextNameServerAfterTransportFailures()
        {
            const string owner = "_acme-challenge.example";
            var timeout = new Authority { QueryAsync = (_, _, _) => throw new TimeoutException() };
            var unreachable = new Authority { QueryAsync = (_, _, _) => throw new SocketException() };
            var canceled = new Authority { QueryAsync = (_, _, _) => throw new TaskCanceledException() };
            var working = new Authority(new Response(true, DnsHeaderResponseCode.NoError, Alias(owner, "target.example.")));
            var result = new DnsLookupResult(owner, [timeout, unreachable, canceled, working]);
            Assert.AreEqual("target.example", await new Provider().Cname(result));
            Assert.HasCount(1, working.Queries);
        }

        [TestMethod]
        public async Task CnameDiscoveryFailsClosedWhenNoNameServerAnswers()
        {
            var first = new Authority(new Response(true, DnsHeaderResponseCode.Refused));
            var second = new Authority(new Response(false, DnsHeaderResponseCode.NoError));
            var result = new DnsLookupResult("_acme-challenge.example", [first, second]);
            var error = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => new Provider().Cname(result));
            Assert.IsNotNull(error.InnerException);
            Assert.HasCount(1, first.Queries);
            Assert.HasCount(1, second.Queries);
        }

        [TestMethod]
        public async Task TxtValuesJoinFragmentsWithinEachRecordAndRespectAliasOwners()
        {
            var server = new Authority(new Response(true, DnsHeaderResponseCode.NoError,
                Alias("a.example.", "b.example."), Txt("other.example", "unrelated"),
                Txt("b.example", "tok", "en"), Txt("B.EXAMPLE.", "other", "-value")));
            var values = await server.GetTxtRecords("A.example");
            CollectionAssert.AreEqual(new[] { "token", "other-value" }, values.ToArray());
        }

        [TestMethod]
        public async Task TxtAnswerWithAliasCycleFailsClosed()
        {
            var server = new Authority(new Response(true, DnsHeaderResponseCode.NoError,
                Alias("a.example", "b.example"), Alias("b.example", "A.example."), Txt("b.example", "token")));
            Assert.IsEmpty(await server.GetTxtRecords("a.example"));
        }
    }
}

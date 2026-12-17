using DnsClient;
using DnsClient.Protocol;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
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
            public IReadOnlyList<DnsResourceRecord> Authorities => [];
            public IEnumerable<DnsResourceRecord> AllRecords => Answers;
            public IReadOnlyList<DnsQuestion> Questions => [];
            public string AuditTrail => "";
            public int MessageSize => 0;
            public NameServer NameServer => throw new NotSupportedException();
            public DnsQuerySettings Settings => throw new NotSupportedException();
        }

        private sealed class Authority(params Response[] responses) : LookupClientWrapper(
            new LogService(), IPAddress.Parse("192.0.2.1"), new LookupClientWrapper(new LogService(), [IPAddress.Loopback]))
        {
            public readonly List<(string Host, QueryType Type, bool HasDeadline)> Queries = [];
            internal override Task<IDnsQueryResponse> QueryAsync(string host, QueryType type,
                CancellationToken cancellationToken = default)
            {
                Queries.Add((host, type, cancellationToken.CanBeCanceled));
                return Task.FromResult<IDnsQueryResponse>(responses[Queries.Count - 1]);
            }
        }

        private static TxtRecord Txt(string host, params string[] chunks) =>
            new(new ResourceRecordInfo(host, ResourceRecordType.TXT, QueryClass.IN, 60, 1), chunks, chunks);

        private static CNameRecord Alias(string host, string target) =>
            new(new ResourceRecordInfo(host, ResourceRecordType.CNAME, QueryClass.IN, 60, 1), DnsString.Parse(target));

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

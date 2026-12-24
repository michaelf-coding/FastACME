using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AzureDns = PKISharp.WACS.Plugins.ValidationPlugins.Dns.Azure;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public class AzureDnsTests
{
    private const string Subscription = "11111111-1111-1111-1111-111111111111";
    private const string Zone = "example.org";
    private const string Owner = "_acme-challenge";

    private static AzureDns.DnsValidationRecord Record(string value, string owner = Owner) =>
        new(null!, new DnsLookupResult($"{owner}.{Zone}.", []), value);

    private sealed class Credential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("test", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    private sealed class Plugin(HttpMessageHandler provider) : AzureDns(new(), null!, null!, new ProxyService(), new LogService(),
        new MockSettingsService(new Settings()))
    {
        protected override Task<ArmClient> CreateClient(HttpClient client) =>
            Task.FromResult(new ArmClient(new Credential(), Subscription, new ArmClientOptions
            {
                Transport = new HttpClientTransport(new HttpClient(provider, false)),
                Retry = { MaxRetries = 0 }
            }));
    }

    private sealed record Txt([property: JsonProperty("value")] string[] Value);
    private sealed record Properties(long TTL, Txt[] TXTRecords,
        [property: JsonProperty("metadata")] Dictionary<string, string>? Metadata);
    private sealed record Body(Properties Properties);

    private static Properties Set(long ttl, params string[] values) =>
        new(ttl, [.. values.Select(v => new Txt([v]))], new() { ["keep"] = "metadata" });

    // Exercise the SDK's wire format, including If-Match on both replacement and delete.
    private sealed class Provider : HttpMessageHandler
    {
        private int _version;
        private Properties? _current;
        public Properties? Current
        {
            get => _current;
            set { _current = value; _version++; }
        }
        public IEnumerable<string> Values => Current?.TXTRecords.Select(r => string.Concat(r.Value)) ?? [];
        public List<string> Reads { get; } = [];
        public List<HttpMethod> Writes { get; } = [];
        public Action? BeforeWrite { get; set; }
        public bool FailRead { get; set; }
        public string? DenyOwner { get; set; }
        public bool FailWrite { get; set; }
        public bool OmitETag { get; set; }
        public bool OmitAcknowledgment { get; set; }
        public string ResourceGroup { get; init; } = "test";
        private string ETag => $"\"version-{_version}\"";

        public static HttpResponseMessage Reply(object value, HttpStatusCode status = HttpStatusCode.OK) =>
            new(status) { Content = new StringContent(JsonConvert.SerializeObject(value), Encoding.UTF8, "application/json") };

        private static HttpResponseMessage Error(HttpStatusCode status) =>
            Reply(new { error = new { code = status.ToString(), message = "simulated" } }, status);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            const string subscription = "/subscriptions/" + Subscription;
            var zoneId = $"{subscription}/resourceGroups/{ResourceGroup}/providers/Microsoft.Network/dnsZones/{Zone}";
            var path = request.RequestUri!.AbsolutePath;
            if (path == subscription)
            {
                return Reply(new { id = subscription, subscriptionId = Subscription, state = "Enabled" });
            }
            if (path.Equals(subscription + "/providers/Microsoft.Network/dnsZones", StringComparison.OrdinalIgnoreCase))
            {
                return Reply(new { value = new[] { new { id = zoneId, name = Zone, type = "Microsoft.Network/dnszones", location = "global" } } });
            }
            var owner = request.RequestUri.Segments.Last();
            Assert.IsTrue(path.Equals($"{zoneId}/TXT/{owner}", StringComparison.OrdinalIgnoreCase), path);
            object Resource(Properties properties) => new { id = path, name = owner, type = "Microsoft.Network/dnszones/TXT",
                etag = OmitETag ? null : ETag, properties };
            if (request.Method == HttpMethod.Get)
            {
                Reads.Add(owner);
                if (FailRead || owner == DenyOwner)
                {
                    return Error(HttpStatusCode.Forbidden);
                }
                return Current == null ? Error(HttpStatusCode.NotFound) : Reply(Resource(Current));
            }
            Writes.Add(request.Method);
            BeforeWrite?.Invoke();
            if (FailWrite)
            {
                return Error(HttpStatusCode.Forbidden);
            }
            if (Current == null ? request.Headers.IfNoneMatch.SingleOrDefault()?.ToString() != "*"
                : request.Headers.IfMatch.SingleOrDefault()?.ToString() != ETag)
            {
                return Error(HttpStatusCode.PreconditionFailed);
            }
            if (request.Method == HttpMethod.Delete)
            {
                Current = null;
                return new(HttpStatusCode.NoContent);
            }
            Assert.AreEqual(HttpMethod.Put, request.Method);
            var status = Current == null ? HttpStatusCode.Created : HttpStatusCode.OK;
            var body = await request.Content!.ReadAsStringAsync(token);
            Current = JsonConvert.DeserializeObject<Body>(body)!.Properties;
            return Reply(Resource(OmitAcknowledgment ? Set(600, "keep") : Current), status);
        }
    }

    // Zones with one name in several resource groups, and one that is not involved
    private sealed class EqualNames(params Provider[] zones) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            const string prefix = "/subscriptions/" + Subscription + "/resourceGroups/";
            var path = request.RequestUri!.AbsolutePath;
            if (path.EndsWith("/dnsZones", StringComparison.OrdinalIgnoreCase))
            {
                object Item(string group, string name) => new { id = $"{prefix}{group}/providers/Microsoft.Network/dnsZones/{name}",
                    name, type = "Microsoft.Network/dnszones", location = "global" };
                return Task.FromResult(Provider.Reply(new
                {
                    value = zones.Select(x => Item(x.ResourceGroup, Zone)).Append(Item("test", "example.net"))
                }));
            }
            var zone = zones.FirstOrDefault(x => path.StartsWith(prefix + x.ResourceGroup + "/", StringComparison.OrdinalIgnoreCase)) ?? zones[0];
            return new HttpMessageInvoker(zone, false).SendAsync(request, token);
        }
    }

    [TestMethod]
    public async Task ZonesWithTheSameNameAllReceiveTheRecord()
    {
        using var first = new Provider { ResourceGroup = "first" };
        using var second = new Provider { ResourceGroup = "second", Current = Set(900, "peer") };
        using var provider = new EqualNames(first, second);
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.Commit();
        Assert.IsTrue(first.Values.SequenceEqual(["mine"]));
        Assert.IsTrue(second.Values.SequenceEqual(["peer", "mine"]));
        await plugin.DeleteRecord(record);
        await plugin.Finalize();
        Assert.IsNull(first.Current);
        Assert.IsTrue(second.Values.SequenceEqual(["peer"]));
    }

    [TestMethod]
    public async Task BatchPreservesExistingValuesFragmentsAndLatestMetadata()
    {
        using var provider = new Provider { Current = new(900, [new(["mine", "suffix"]), new(["al", "ready"])], null) };
        using var plugin = new Plugin(provider);
        var first = Record("mine");
        var second = Record("other", Owner.ToUpperInvariant());
        var prior = Record("already");
        Assert.IsTrue(await plugin.CreateRecord(first));
        Assert.IsTrue(await plugin.CreateRecord(second));
        Assert.IsTrue(await plugin.CreateRecord(prior));
        await plugin.Commit();
        Assert.HasCount(1, provider.Writes);
        CollectionAssert.AreEquivalent(new[] { "minesuffix", "already", "mine", "other" }, provider.Values.ToArray());
        Assert.AreEqual(900, provider.Current!.TTL);
        Assert.HasCount(2, provider.Current.TXTRecords[0].Value);
        provider.Current = Set(1200, "mine", "other", "already", "peer");
        await plugin.DeleteRecord(first);
        await plugin.DeleteRecord(second);
        await plugin.DeleteRecord(prior);
        await plugin.Finalize();
        Assert.IsTrue(provider.Values.SequenceEqual(["already", "peer"]));
        Assert.AreEqual(1200, provider.Current!.TTL);
        Assert.AreEqual("metadata", provider.Current.Metadata!["keep"]);
        Assert.HasCount(2, provider.Writes);
    }

    [TestMethod]
    public async Task CreationAndUpdateConflictsRebuildFromCurrentValues()
    {
        using var provider = new Provider();
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        provider.BeforeWrite = () =>
        {
            provider.BeforeWrite = null;
            provider.Current = Set(900, "peer");
        };
        await plugin.Commit();
        Assert.IsTrue(provider.Values.SequenceEqual(["peer", "mine"]));
        Assert.AreEqual(900, provider.Current!.TTL);
        provider.Current = Set(300, "mine");
        provider.BeforeWrite = () =>
        {
            provider.BeforeWrite = null;
            provider.Current = Set(1200, "mine", "later");
        };
        await plugin.DeleteRecord(record);
        await plugin.Finalize();
        Assert.AreEqual("later", provider.Values.Single());
        Assert.AreEqual(1200, provider.Current!.TTL);
        Assert.HasCount(4, provider.Writes);
    }

    [TestMethod]
    public async Task ConditionalDeleteConflictPreservesNewPeer()
    {
        using var provider = new Provider();
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.Commit();
        provider.BeforeWrite = () =>
        {
            provider.BeforeWrite = null;
            provider.Current = Set(1200, "mine", "concurrent");
        };
        await plugin.DeleteRecord(record);
        await plugin.Finalize();
        Assert.AreEqual("concurrent", provider.Values.Single());
        Assert.AreEqual(1200, provider.Current!.TTL);
        Assert.IsTrue(provider.Writes.SequenceEqual([HttpMethod.Put, HttpMethod.Delete, HttpMethod.Put]));
    }

    [TestMethod]
    public async Task PreExistingEmptySetRetainsTtlAndMetadata()
    {
        using var provider = new Provider { Current = Set(600) };
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.Commit();
        await plugin.DeleteRecord(record);
        await plugin.Finalize();
        Assert.IsEmpty(provider.Values);
        Assert.AreEqual(600, provider.Current!.TTL);
        Assert.AreEqual("metadata", provider.Current.Metadata!["keep"]);
        Assert.IsTrue(provider.Writes.SequenceEqual([HttpMethod.Put, HttpMethod.Put]));
    }

    [TestMethod]
    public async Task PartialCommitCleansOnlyAcknowledgedOwner()
    {
        using var provider = new Provider { DenyOwner = "denied" };
        using var plugin = new Plugin(provider);
        var denied = Record("failed", "denied");
        var confirmed = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(denied));
        Assert.IsTrue(await plugin.CreateRecord(confirmed));
        var error = await Assert.ThrowsAsync<RequestFailedException>(() => plugin.Commit());
        Assert.AreEqual(403, error.Status);
        Assert.AreEqual("mine", provider.Values.Single());
        provider.Reads.Clear();
        await plugin.DeleteRecord(denied);
        await plugin.DeleteRecord(confirmed);
        await plugin.CleanUp();
        Assert.AreEqual(Owner, provider.Reads.Single());
        Assert.IsNull(provider.Current);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ExistingOrConcurrentlyCreatedTokenIsNeverOwned(bool present)
    {
        using var provider = new Provider();
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        if (present)
        {
            provider.Current = Set(900, "mine");
        }
        else
        {
            provider.BeforeWrite = () => provider.Current = Set(900, "mine");
        }
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.Commit();
        await plugin.DeleteRecord(record);
        await plugin.Finalize();
        Assert.AreEqual("mine", provider.Values.Single());
        Assert.HasCount(present ? 0 : 1, provider.Writes);
    }

    [TestMethod]
    public async Task NewSetCleanupRechecksPeersAndNeverReplaysPreviousBatch()
    {
        using var provider = new Provider();
        using var plugin = new Plugin(provider);
        var first = Record("first");
        Assert.IsTrue(await plugin.CreateRecord(first));
        await plugin.Commit();
        Assert.AreEqual("first", provider.Values.Single());
        provider.Current = Set(900, "first", "peer");
        await plugin.DeleteRecord(first);
        await plugin.Finalize();
        Assert.AreEqual("peer", provider.Values.Single());

        provider.Reads.Clear();
        provider.Current = null;
        var second = Record("second", "disjoint");
        Assert.IsTrue(await plugin.CreateRecord(second));
        await plugin.Commit();
        await plugin.DeleteRecord(second);
        await plugin.Finalize();
        await plugin.Finalize();
        Assert.IsNull(provider.Current);
        Assert.IsTrue(provider.Reads.SequenceEqual(["disjoint", "disjoint"]));
        Assert.IsTrue(provider.Writes.SequenceEqual([HttpMethod.Put, HttpMethod.Put, HttpMethod.Put, HttpMethod.Delete]));
    }

    [TestMethod]
    [DataRow("read")]
    [DataRow("write")]
    [DataRow("conflict")]
    [DataRow("etag")]
    [DataRow("acknowledgment")]
    public async Task FailedCommitIsReportedAndDoesNotGrantCleanupRights(string fault)
    {
        using var provider = new Provider { Current = Set(600, "keep") };
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        provider.FailRead = fault == "read";
        provider.FailWrite = fault == "write";
        provider.OmitETag = fault == "etag";
        provider.OmitAcknowledgment = fault == "acknowledgment";
        if (fault == "conflict")
        {
            provider.BeforeWrite = () => provider.Current = Set(400, "concurrent");
        }
        if (fault is "etag" or "acknowledgment")
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => plugin.Commit());
        }
        else
        {
            var error = await Assert.ThrowsAsync<RequestFailedException>(() => plugin.Commit());
            Assert.AreEqual(fault == "conflict" ? 412 : 403, error.Status);
        }
        Assert.HasCount(fault switch { "read" or "etag" => 0, "conflict" => 3, _ => 1 }, provider.Writes);
        var count = provider.Reads.Count;
        await plugin.DeleteRecord(record);
        await plugin.Finalize();
        Assert.HasCount(count, provider.Reads);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task CleanupFailureIsReportedOnce(bool failRead)
    {
        using var provider = new Provider();
        using var plugin = new Plugin(provider);
        var record = Record("mine");
        Assert.IsTrue(await plugin.CreateRecord(record));
        await plugin.Commit();
        provider.FailRead = failRead;
        provider.FailWrite = !failRead;
        await plugin.DeleteRecord(record);
        var failure = await Assert.ThrowsAsync<AggregateException>(() => plugin.CleanUp());
        Assert.AreEqual(403, ((RequestFailedException)failure.InnerExceptions.Single()).Status);
        await plugin.CleanUp();
        Assert.AreEqual("mine", provider.Values.Single());
        Assert.HasCount(2, provider.Reads);
    }
}

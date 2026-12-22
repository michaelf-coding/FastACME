using Microsoft.VisualStudio.TestTools.UnitTesting;
using Newtonsoft.Json.Linq;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;
using Ali = AlibabaCloud.SDK.Alidns20150109.Models;
using Huawei = HuaweiCloud.SDK.Dns.V2.Model;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

public partial class DnsOwnershipTests
{
    private sealed class NoSdkProxy : Mock.Services.ProxyService, IProxyService
    {
        public int Attempts { get; private set; }
        public new Task<HttpClient> GetSensitiveHttpClient()
        {
            Attempts++;
            throw new InvalidOperationException("No provider calls permitted.");
        }
    }

    [TestMethod]
    [DataRow("Aliyun")]
    [DataRow("Huawei")]
    [DataRow("Tencent")]
    public async Task SdkCleanupNeverLooksUpAnUnownedRecord(string provider)
    {
        var proxy = new NoSdkProxy();
        using var aliyun = new ALiYun(Secrets, null!, _log, _settings, proxy, new());
        using var huawei = new HuaWeiCloud(new(), Secrets, proxy, null!, _log, _settings);
        using var tencent = new Tencent(Secrets, null!, _log, _settings, proxy, new());
        await (provider switch
        {
            "Aliyun" => aliyun.DeleteRecord(Record<ALiYun>()),
            "Huawei" => huawei.DeleteRecord(Record<HuaWeiCloud>()),
            "Tencent" => tencent.DeleteRecord(Record<Tencent>()),
            _ => throw new ArgumentException(nameof(provider))
        });
        Assert.AreEqual(0, proxy.Attempts);
    }

    private sealed class AliyunApi() : ALiYun(null!, null!, new Mock.Services.LogService(), null!, new NoSdkProxy(), new())
    {
        public Dictionary<string, (string Host, string Value)> Records { get; } = new() { ["peer"] = ("_acme-challenge", "keep") };
        public bool Reject { get; set; }
        public bool LostAck { get; set; }
        public List<string> Deletes { get; } = [];

        internal override Task<Ali.DescribeDomainsResponseBody> ListZones(Ali.DescribeDomainsRequest request) =>
            Task.FromResult(new Ali.DescribeDomainsResponseBody
            {
                TotalCount = 2,
                PageNumber = request.PageNumber,
                Domains = new() { Domain = [new() { DomainName = request.PageNumber == 1 ? "org" : Zone }] }
            });

        internal override Task<Ali.AddDomainRecordResponseBody> Add(Ali.AddDomainRecordRequest request)
        {
            Assert.AreEqual(Zone, request.DomainName);
            Assert.AreEqual("TXT", request.Type);
            if (Reject)
            {
                return Task.FromResult(new Ali.AddDomainRecordResponseBody());
            }
            var id = (Records.Count + 100).ToString();
            Records.Add(id, (request.RR, request.Value));
            return Task.FromResult(new Ali.AddDomainRecordResponseBody { RecordId = id });
        }

        internal override Task<Ali.DescribeDomainRecordInfoResponseBody> Read(Ali.DescribeDomainRecordInfoRequest request)
        {
            var (host, value) = Records[request.RecordId];
            return Task.FromResult(new Ali.DescribeDomainRecordInfoResponseBody
            {
                RecordId = request.RecordId, DomainName = Zone, RR = host, Type = "TXT", Value = value
            });
        }

        internal override Task<Ali.DeleteDomainRecordResponseBody> Delete(Ali.DeleteDomainRecordRequest request)
        {
            Deletes.Add(request.RecordId);
            Records.Remove(request.RecordId);
            return Task.FromResult(new Ali.DeleteDomainRecordResponseBody { RecordId = LostAck ? "" : request.RecordId });
        }
    }

    [TestMethod]
    [DataRow("_acme-challenge.example.org.example.org", "_acme-challenge.example.org")]
    [DataRow("Example.ORG.", "@")]
    [DataRow("_acme-challenge.Example.ORG.", "_acme-challenge")]
    public async Task AliyunDeletesOnlyConfirmedIdsInReverseOrder(string owner, string host)
    {
        using var plugin = new AliyunApi();
        var first = Record<ALiYun>(owner);
        var second = Record<ALiYun>(owner, "later");
        Assert.IsTrue(await plugin.CreateRecord(first));
        Assert.IsTrue(await plugin.CreateRecord(second));
        Assert.AreEqual((host, "mine"), plugin.Records["101"]);
        Assert.IsEmpty(plugin.Deletes);
        await plugin.DeleteRecord(second);
        await plugin.DeleteRecord(first);
        await plugin.DeleteRecord(first);
        Assert.IsTrue(plugin.Deletes.SequenceEqual(["102", "101"]));
        Assert.AreEqual("keep", plugin.Records.Single().Value.Value);
    }

    [TestMethod]
    public async Task AliyunRejectsMissingIdAndSkipsChangedValue()
    {
        using var plugin = new AliyunApi { Reject = true };
        var record = Record<ALiYun>();
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        plugin.Reject = false;
        Assert.IsTrue(await plugin.CreateRecord(record));
        plugin.Records["101"] = ("_acme-challenge", "MINE");
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        Assert.IsEmpty(plugin.Deletes);
        Assert.AreEqual("keep", plugin.Records["peer"].Value);
    }

    [TestMethod]
    public async Task AliyunDoesNotReplayAnUnconfirmedDelete()
    {
        using var plugin = new AliyunApi { LostAck = true };
        var record = Record<ALiYun>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        await plugin.DeleteRecord(record);
        Assert.HasCount(1, plugin.Deletes);
    }

    private sealed class TencentApi() : Tencent(null!, null!, new Mock.Services.LogService(), null!, new NoSdkProxy(), new())
    {
        public List<(string Action, JObject Body)> Calls { get; } = [];
        public object? Id { get; set; } = 42L;
        public string CurrentValue { get; set; } = "mine";
        public TaskCompletionSource<string> DeleteReply { get; } = new();

        internal override Task<string> Call(string action, object parameters)
        {
            var body = JObject.FromObject(parameters);
            Calls.Add((action, body));
            if (action == "DeleteRecord")
            {
                return DeleteReply.Task;
            }
            object result = action switch
            {
                "DescribeDomainList" => new
                {
                    DomainList = new[] { new { Name = Zone } },
                    DomainCountInfo = new { DomainTotal = 1 }
                },
                "CreateRecord" => new { RecordId = Id },
                "DescribeRecord" => new
                {
                    RecordInfo = new { Id, SubDomain = Calls[1].Body["SubDomain"], RecordType = "TXT", Value = CurrentValue }
                },
                _ => throw new InvalidOperationException(action)
            };
            var response = JObject.FromObject(result);
            response["RequestId"] = "test";
            return Task.FromResult(new JObject { ["Response"] = response }.ToString());
        }
    }

    [TestMethod]
    [DataRow("_acme-challenge.example.org.example.org", "_acme-challenge.example.org", false)]
    [DataRow("EXAMPLE.ORG.", "@", false)]
    [DataRow("_acme-challenge.Example.ORG.", "_acme-challenge", true)]
    public async Task TencentAwaitsDeletionOfTheConfirmedNumericId(string owner, string host, bool reject)
    {
        using var plugin = new TencentApi();
        var record = Record<Tencent>(owner);
        Assert.IsTrue(await plugin.CreateRecord(record));
        Assert.AreEqual(host, (string?)plugin.Calls[1].Body["SubDomain"]);
        var cleanup = plugin.DeleteRecord(record);
        Assert.IsFalse(cleanup.IsCompleted);
        Assert.IsTrue(plugin.Calls.Select(c => c.Action).SequenceEqual(
            ["DescribeDomainList", "CreateRecord", "DescribeRecord", "DeleteRecord"]));
        foreach (var (_, request) in plugin.Calls.Skip(2))
        {
            Assert.AreEqual(Zone, (string?)request["Domain"]);
            Assert.AreEqual(JTokenType.Integer, request["RecordId"]!.Type);
            Assert.AreEqual(42L, (long)request["RecordId"]!);
        }
        if (reject)
        {
            plugin.DeleteReply.SetResult("{\"Response\":{\"RequestId\":\"test\",\"Error\":{\"Code\":\"denied\"}}}");
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => cleanup);
        }
        else
        {
            plugin.DeleteReply.SetResult("{\"Response\":{\"RequestId\":\"test\"}}");
            await cleanup;
        }
        await plugin.DeleteRecord(record);
        Assert.HasCount(4, plugin.Calls);
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow("42")]
    [DataRow(-1)]
    public async Task TencentDeclinesInvalidIds(object id)
    {
        using var plugin = new TencentApi { Id = id };
        var record = Record<Tencent>();
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.HasCount(2, plugin.Calls);
    }

    [TestMethod]
    public async Task TencentDeclinesChangedValue()
    {
        using var plugin = new TencentApi { CurrentValue = "MINE" };
        var record = Record<Tencent>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        Assert.HasCount(3, plugin.Calls);
    }

    private sealed class HuaweiApi() : HuaWeiCloud(new(), null!, new NoSdkProxy(), null!, new Mock.Services.LogService(), null!)
    {
        public List<string> Values { get; } = [];
        public int Creates { get; private set; }
        public int Reads { get; private set; }
        public string Status { get; set; } = "ACTIVE";
        public bool MissingId { get; set; }

        internal override Task<Huawei.ListPublicZonesResponse> ListZones(Huawei.ListPublicZonesRequest request) =>
            Task.FromResult(new Huawei.ListPublicZonesResponse
            {
                Zones = [new() { Name = Zone + ".", Id = "zone" }],
                Metadata = new() { TotalCount = 1 }
            });

        internal override Task<Huawei.ListRecordSetsWithLineResponse> ListSets(Huawei.ListRecordSetsWithLineRequest request)
        {
            Assert.AreEqual("zone", request.ZoneId);
            Assert.AreEqual("equal", request.SearchMode);
            Assert.AreEqual(Owner + ".", request.Name);
            return Task.FromResult(new Huawei.ListRecordSetsWithLineResponse
            {
                Recordsets = Values.Count == 0 ? [] : [new() { Name = request.Name, Ttl = 123, Records = Values }],
                Metadata = new() { TotalCount = Values.Count == 0 ? 0 : 1 }
            });
        }

        internal override Task<Huawei.CreateRecordSetWithLineResponse> Add(Huawei.CreateRecordSetWithLineRequest request)
        {
            Creates++;
            Values.AddRange(request.Body.Records);
            return Task.FromResult(new Huawei.CreateRecordSetWithLineResponse
            {
                Id = MissingId ? "" : "created", ZoneId = request.ZoneId, Name = request.Body.Name,
                Type = request.Body.Type, Records = Values, Status = "PENDING_CREATE"
            });
        }

        internal override Task<Huawei.ShowRecordSetWithLineResponse> Read(Huawei.ShowRecordSetWithLineRequest request)
        {
            Reads++;
            return Task.FromResult(new Huawei.ShowRecordSetWithLineResponse
            {
                Id = request.RecordsetId, ZoneId = request.ZoneId, Name = Owner + ".",
                Type = "TXT", Records = Values, Status = Status
            });
        }
    }

    [TestMethod]
    public async Task HuaweiDeclinesExistingOwnerWithoutReplacingItsSet()
    {
        using var plugin = new HuaweiApi { PollInterval = TimeSpan.Zero };
        plugin.Values.Add("\"peer\"");
        var record = Record<HuaWeiCloud>();
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(0, plugin.Creates);
        Assert.AreEqual("\"peer\"", plugin.Values.Single());
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task HuaweiWaitsForActiveAndNeverDeletesAnEntireSet(bool addPeer)
    {
        using var plugin = new HuaweiApi { PollInterval = TimeSpan.Zero };
        var record = Record<HuaWeiCloud>();
        Assert.IsTrue(await plugin.CreateRecord(record));
        Assert.AreEqual("\"mine\"", plugin.Values.Single());
        if (addPeer)
        {
            plugin.Values.Add("\"later\"");
        }
        var warning = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.DeleteRecord(record));
        Assert.Contains("Manually", warning.Message);
        Assert.AreEqual(2, plugin.Reads);
        Assert.AreEqual(addPeer ? 2 : 1, plugin.Values.Count);
    }

    [TestMethod]
    [DataRow("PENDING_CREATE", false, 20)]
    [DataRow("ERROR", false, 1)]
    [DataRow("ACTIVE", true, 0)]
    public async Task HuaweiRequiresConfirmedCreationAndBoundsPendingPolls(string status, bool missingId, int expectedReads)
    {
        using var plugin = new HuaweiApi { PollInterval = TimeSpan.Zero, Status = status, MissingId = missingId };
        var record = Record<HuaWeiCloud>();
        Assert.IsFalse(await plugin.CreateRecord(record));
        await plugin.DeleteRecord(record);
        Assert.AreEqual(1, plugin.Creates);
        Assert.AreEqual(expectedReads, plugin.Reads);
    }
}

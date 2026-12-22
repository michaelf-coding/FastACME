using Amazon.Route53;
using Amazon.Route53.Model;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public class Route53Tests
    {
        private const string Name = "_acme-challenge.example.org";
        private const string Other = "_acme-challenge.sub.example.org";

        private static ResourceRecordSet Txt(string name, long ttl, params string[] values) => new()
        {
            Name = name,
            Type = RRType.TXT,
            TTL = ttl,
            ResourceRecords = [.. values.Select(value => new ResourceRecord(value))]
        };

        private static void AssertSet(Change change, ChangeAction action, string name, long ttl, params string[] values)
        {
            Assert.AreEqual(action, change.Action);
            var set = change.ResourceRecordSet;
            Assert.AreEqual(name, set.Name);
            Assert.AreEqual(RRType.TXT, set.Type);
            Assert.AreEqual(ttl, set.TTL);
            CollectionAssert.AreEquivalent(values, set.ResourceRecords.Select(record => record.Value).ToArray());
        }

        // Only these three SDK calls are supported. No AWS client or credential provider is constructed.
        public class FakeRoute53 : DispatchProxy
        {
            internal readonly Queue<List<ResourceRecordSet>?> Reads = [];
            internal readonly List<List<Change>> Writes = [];
            internal readonly List<string> Names = [];
            internal string ZoneId { get; set; } = "zone";
            internal Action? BeforeWrite { get; set; }
            internal bool FailPropagation { get; set; }
            internal bool StayPending { get; set; }
            internal Func<CancellationToken, Task<GetChangeResponse>>? Poll { get; set; }
            internal int Polls { get; private set; }
            internal bool OmitId { get; set; }
            internal Route53ZoneChanges Zone => new((IAmazonRoute53)this, new LogService(), ZoneId);

            internal static FakeRoute53 Create() => (FakeRoute53)Create<IAmazonRoute53, FakeRoute53>();

            protected override object? Invoke(MethodInfo? method, object?[]? args)
            {
                switch (args?[0])
                {
                    case ListResourceRecordSetsRequest read:
                        Assert.AreEqual(ZoneId, read.HostedZoneId);
                        Assert.AreEqual(RRType.TXT, read.StartRecordType);
                        Names.Add(read.StartRecordName);
                        return Task.FromResult(new ListResourceRecordSetsResponse { ResourceRecordSets = Reads.Dequeue() });
                    case ChangeResourceRecordSetsRequest write:
                        Assert.AreEqual(ZoneId, write.HostedZoneId);
                        Writes.Add(write.ChangeBatch.Changes);
                        BeforeWrite?.Invoke();
                        return Task.FromResult(new ChangeResourceRecordSetsResponse
                        {
                            ChangeInfo = new ChangeInfo
                            {
                                Id = OmitId ? null : "change",
                                Status = FailPropagation ? ChangeStatus.PENDING : ChangeStatus.INSYNC
                            }
                        });
                    case GetChangeRequest change:
                        Assert.AreEqual("change", change.Id);
                        if (Poll != null)
                        {
                            return Poll((CancellationToken)args[1]!);
                        }
                        if (StayPending)
                        {
                            Polls++;
                            return Task.FromResult(new GetChangeResponse
                            {
                                ChangeInfo = new ChangeInfo { Id = "change", Status = ChangeStatus.PENDING }
                            });
                        }
                        throw new TimeoutException();
                    default:
                        throw new NotSupportedException(method?.Name);
                }
            }
        }

        [TestMethod]
        public async Task PreservesExistingValuesAndRemovesOnlyPublishedTokensAfterExternalEdits()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            var canonical = Name.ToUpperInvariant() + ".";
            var old = Txt(canonical, 3600, "\"part one\" \"part two\"", "\"existing\"");
            client.Reads.Enqueue([old]);
            zone.Add(Name, "existing");
            zone.Add(canonical, "new");
            zone.Add(Name, "new");
            zone.Add(Name, "NEW");
            await zone.SaveChanges();

            var publish = client.Writes.Single();
            Assert.AreEqual(2, publish.Count);
            AssertSet(publish[0], ChangeAction.DELETE, canonical, 3600, "\"part one\" \"part two\"", "\"existing\"");
            AssertSet(publish[1], ChangeAction.CREATE, canonical, 3600, "\"part one\" \"part two\"", "\"existing\"", "\"new\"", "\"NEW\"");

            client.Reads.Enqueue([Txt(Name, 90, "\"external\"", "\"existing\"", "\"new\"", "\"NEW\"")]);
            await zone.CleanUp();
            await zone.CleanUp();

            Assert.AreEqual(2, client.Writes.Count);
            var cleanup = client.Writes[1];
            Assert.AreEqual(2, cleanup.Count);
            AssertSet(cleanup[0], ChangeAction.DELETE, Name, 90, "\"external\"", "\"existing\"", "\"new\"", "\"NEW\"");
            AssertSet(cleanup[1], ChangeAction.CREATE, Name, 90, "\"external\"", "\"existing\"");
            CollectionAssert.AreEqual(new[] { Name, Name }, client.Names);
        }

        [TestMethod]
        public async Task CreatesMissingSetAndDeletesItWhenNoValuesRemain()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue([new ResourceRecordSet { Name = Name, Type = RRType.AAAA }, Txt(Other, 30, "\"other\"")]);
            zone.Add(Name, "token");
            await zone.SaveChanges();
            AssertSet(client.Writes.Single().Single(), ChangeAction.CREATE, Name, 1, "\"token\"");

            client.Reads.Enqueue([Txt(Name, 1, "\"token\"")]);
            await zone.CleanUp();
            AssertSet(client.Writes[1].Single(), ChangeAction.DELETE, Name, 1, "\"token\"");
        }

        [TestMethod]
        public async Task LeavesPreexistingTokenAlone()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue([Txt(Name, 0, "\"token\"")]);
            zone.Add(Name, "token");
            await zone.SaveChanges();
            await zone.CleanUp();
            Assert.AreEqual(0, client.Writes.Count);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task NoCleanupWriteWhenTokenDisappeared(bool setDeleted)
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            zone.Add(Name, "token");
            await zone.SaveChanges();

            client.Reads.Enqueue(setDeleted ? null : [Txt(Name, 300, "\"other\"")]);
            await zone.CleanUp();
            await zone.CleanUp();
            Assert.AreEqual(1, client.Writes.Count);
        }

        [TestMethod]
        public async Task RecomputesOwnershipAfterConcurrentCreateAndRetriesCleanupAgainstLatestSet()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            client.Reads.Enqueue([Txt(Name, 60, "\"their-token\"")]);
            client.BeforeWrite = () =>
            {
                client.BeforeWrite = null;
                throw new InvalidChangeBatchException("Concurrent CREATE");
            };
            zone.Add(Name, "their-token");
            zone.Add(Name, "our-token");
            await zone.SaveChanges();
            AssertSet(client.Writes[0].Single(), ChangeAction.CREATE, Name, 1, "\"their-token\"", "\"our-token\"");
            AssertSet(client.Writes[1][0], ChangeAction.DELETE, Name, 60, "\"their-token\"");
            AssertSet(client.Writes[1][1], ChangeAction.CREATE, Name, 60, "\"their-token\"", "\"our-token\"");

            client.Reads.Enqueue([Txt(Name, 60, "\"their-token\"", "\"our-token\"")]);
            client.Reads.Enqueue([Txt(Name, 120, "\"their-token\"", "\"other\"", "\"our-token\"")]);
            client.BeforeWrite = () =>
            {
                client.BeforeWrite = null;
                throw new InvalidChangeBatchException("Concurrent update");
            };
            await zone.CleanUp();
            Assert.AreEqual(4, client.Writes.Count);
            AssertSet(client.Writes[3][0], ChangeAction.DELETE, Name, 120, "\"their-token\"", "\"other\"", "\"our-token\"");
            AssertSet(client.Writes[3][1], ChangeAction.CREATE, Name, 120, "\"their-token\"", "\"other\"");
        }

        [TestMethod]
        public async Task PersistentConflictsFailWithoutClaimingOwnership()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            for (var i = 0; i < 3; i++)
            {
                client.Reads.Enqueue([Txt(Name, 60, "\"other\"")]);
            }
            client.BeforeWrite = () => throw new InvalidChangeBatchException("Conflict");
            zone.Add(Name, "token");
            await Assert.ThrowsExactlyAsync<InvalidChangeBatchException>(zone.SaveChanges);
            await zone.CleanUp();
            await zone.SaveChanges();
            Assert.AreEqual(3, client.Writes.Count);
        }

        [TestMethod]
        public async Task MissingChangeIdDoesNotAuthorizeCleanup()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            client.OmitId = true;
            zone.Add(Name, "mine");
            await Assert.ThrowsExactlyAsync<InvalidDataException>(zone.SaveChanges);
            await zone.CleanUp();
            Assert.AreEqual(1, client.Writes.Count);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task UnconfirmedBatchCleanupNeverReplaysAgainstRecreatedTokens(bool timeout)
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            client.Reads.Enqueue(null);
            zone.Add(Name, "first");
            zone.Add(Other, "second");
            await zone.SaveChanges();

            client.Reads.Enqueue([Txt(Name, 60, "\"first\"")]);
            client.Reads.Enqueue([Txt(Other, 60, "\"second\"")]);
            client.OmitId = !timeout;
            if (timeout)
            {
                client.BeforeWrite = () => throw new TimeoutException();
            }
            await Assert.ThrowsExactlyAsync<IOException>(zone.CleanUp);
            client.OmitId = false;
            client.BeforeWrite = null;
            client.Reads.Enqueue([Txt(Name, 300, "\"first\"")]);
            client.Reads.Enqueue([Txt(Other, 300, "\"second\"")]);
            await zone.CleanUp();
            Assert.AreEqual(2, client.Writes.Count);
            Assert.AreEqual(4, client.Names.Count);
        }

        [TestMethod]
        public async Task CleansUpAcceptedChangesAfterPropagationFailure()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            client.FailPropagation = true;
            zone.Add(Name, "token");
            await Assert.ThrowsExactlyAsync<TimeoutException>(zone.SaveChanges);

            client.Reads.Enqueue([Txt(Name, 1, "\"token\"")]);
            await zone.CleanUp();
            AssertSet(client.Writes[1].Single(), ChangeAction.DELETE, Name, 1, "\"token\"");
        }

        [TestMethod]
        public async Task PropagationWaitIsBoundedAndLeavesTheRecordOwnedForCleanup()
        {
            var client = FakeRoute53.Create();
            client.FailPropagation = true;
            client.StayPending = true;
            var zone = new Route53ZoneChanges((IAmazonRoute53)client, new LogService(), client.ZoneId)
            {
                PropagationTimeout = TimeSpan.FromMilliseconds(50),
                PollInterval = TimeSpan.FromMilliseconds(5)
            };
            client.Reads.Enqueue(null);
            zone.Add(Name, "token");
            var error = await Assert.ThrowsExactlyAsync<TimeoutException>(zone.SaveChanges);
            StringAssert.Contains(error.Message, client.ZoneId);
            Assert.IsGreaterThan(1, client.Polls);

            client.Reads.Enqueue([Txt(Name, 1, "\"token\"")]);
            await zone.CleanUp();
            AssertSet(client.Writes[1].Single(), ChangeAction.DELETE, Name, 1, "\"token\"");
        }

        [TestMethod]
        public async Task LatePropagationConfirmationCannotSucceed()
        {
            var client = FakeRoute53.Create();
            client.FailPropagation = true;
            var zone = new Route53ZoneChanges((IAmazonRoute53)client, new LogService(), client.ZoneId)
            {
                PropagationTimeout = TimeSpan.FromMilliseconds(50)
            };
            // A poll may ignore cancellation and still return INSYNC after the deadline.
            CancellationToken received = default;
            client.Poll = async token =>
            {
                received = token;
                await Task.Delay(150);
                return new GetChangeResponse { ChangeInfo = new ChangeInfo { Id = "change", Status = ChangeStatus.INSYNC } };
            };
            client.Reads.Enqueue(null);
            zone.Add(Name, "token");
            await Assert.ThrowsExactlyAsync<TimeoutException>(zone.SaveChanges);
            Assert.IsTrue(received.IsCancellationRequested);

            client.Reads.Enqueue([Txt(Name, 1, "\"token\"")]);
            await zone.CleanUp();
            AssertSet(client.Writes[1].Single(), ChangeAction.DELETE, Name, 1, "\"token\"");
        }

        [TestMethod]
        public async Task PartialCommitCleansOnlyAcknowledgedZonesAndDoesNotResubmitOldTokens()
        {
            using var plugin = new Route53(null!, new LogService(), null!, null!, null!, new Route53Options());
            var first = FakeRoute53.Create();
            var second = FakeRoute53.Create();
            second.ZoneId = "other-zone";
            second.BeforeWrite = () => throw new TimeoutException();
            foreach (var client in new[] { first, second })
            {
                client.Reads.Enqueue(null);
                plugin.QueueRecord((IAmazonRoute53)client, client.ZoneId, Name, "token");
            }
            await Assert.ThrowsExactlyAsync<TimeoutException>(plugin.SaveChanges);
            first.Reads.Enqueue([Txt(Name, 1, "\"token\"")]);
            await plugin.Finalize();
            await plugin.Finalize();
            await plugin.SaveChanges();
            Assert.AreEqual(2, first.Writes.Count);
            AssertSet(first.Writes[1].Single(), ChangeAction.DELETE, Name, 1, "\"token\"");
            Assert.AreEqual(1, second.Names.Count);
            Assert.AreEqual(1, second.Writes.Count);
        }

        [TestMethod]
        public async Task GroupsDistinctOwnersInOneAtomicBatchPerZone()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            client.Reads.Enqueue(null);
            zone.Add(Name, "first");
            zone.Add(Other, "second");
            await zone.SaveChanges();
            var publish = client.Writes.Single();
            Assert.AreEqual(2, publish.Count);
            AssertSet(publish[0], ChangeAction.CREATE, Name, 1, "\"first\"");
            AssertSet(publish[1], ChangeAction.CREATE, Other, 1, "\"second\"");

            client.Reads.Enqueue([Txt(Name, 1, "\"first\"")]);
            client.Reads.Enqueue([Txt(Other, 1, "\"second\"")]);
            await zone.CleanUp();
            Assert.AreEqual(2, client.Writes.Count);
            Assert.AreEqual(2, client.Writes[1].Count);
            AssertSet(client.Writes[1][0], ChangeAction.DELETE, Name, 1, "\"first\"");
            AssertSet(client.Writes[1][1], ChangeAction.DELETE, Other, 1, "\"second\"");
        }

        [TestMethod]
        public async Task CleanupContinuesPastUnsupportedOwnerAndRetriesOnlyFailedOwner()
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            client.Reads.Enqueue(null);
            client.Reads.Enqueue(null);
            zone.Add(Name, "first");
            zone.Add(Other, "second");
            await zone.SaveChanges();
            Assert.AreEqual(2, client.Writes.Single().Count);

            var changed = Txt(Name, 60, "\"first\"");
            changed.HealthCheckId = "health-check";
            client.Reads.Enqueue([changed]);
            client.Reads.Enqueue([changed]);
            client.Reads.Enqueue([Txt(Other, 1, "\"second\"")]);
            var error = await Assert.ThrowsExactlyAsync<AggregateException>(zone.CleanUp);
            Assert.IsInstanceOfType<InvalidOperationException>(error.InnerException);
            AssertSet(client.Writes[1].Single(), ChangeAction.DELETE, Other, 1, "\"second\"");

            client.Reads.Enqueue([Txt(Name, 30, "\"first\"")]);
            await zone.CleanUp();
            AssertSet(client.Writes[2].Single(), ChangeAction.DELETE, Name, 30, "\"first\"");
            CollectionAssert.AreEqual(new[] { Name, Other, Name, Name, Other, Name }, client.Names);
        }

        [TestMethod]
        [DataRow("alias")]
        [DataRow("weighted")]
        [DataRow("multivalue")]
        [DataRow("policy")]
        [DataRow("missing-ttl")]
        [DataRow("missing-values")]
        [DataRow("multiple-sets")]
        public async Task RejectsUnsupportedSetsWithoutWriting(string kind)
        {
            var client = FakeRoute53.Create();
            var zone = client.Zone;
            var set = Txt(Name, 60, "\"other\"");
            switch (kind)
            {
                case "alias": set.AliasTarget = new AliasTarget(); break;
                case "weighted": set.Weight = 0; break;
                case "multivalue": set.MultiValueAnswer = true; break;
                case "policy": set.SetIdentifier = "policy"; break;
                case "missing-ttl": set.TTL = null; break;
                case "missing-values": set.ResourceRecords = null; break;
            }
            client.Reads.Enqueue(kind == "multiple-sets" ? [set, set] : [set]);
            zone.Add(Name, "token");
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(zone.SaveChanges);
            await zone.CleanUp();
            Assert.AreEqual(0, client.Writes.Count);
        }
    }
}

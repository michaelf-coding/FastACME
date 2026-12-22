using FastACME.Reporting;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

/// <summary>
/// The local opt-in, the host rules for commands and the managed report schedule,
/// without a network.
/// </summary>
[TestClass]
public sealed class ManagementTests
{
    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = new(2026, 12, 18, 3, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static readonly string ClientId = Base64Url.EncodeToString(new byte[16]);
    private readonly Clock _clock = new();
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private readonly ECDsa _management = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly CollectorTarget _target = new("192.0.2.1", 5050, "pin", ClientId, "private-test-key");

    // What the fake collector and the fake renewal code observe and return.
    private readonly List<ManagedRequest> _requests = [];
    private readonly List<ManagedCommand> _actions = [];
    private readonly Queue<CollectorReply?> _replies = new();
    private Func<ManagedCommand, ManagedOutcome> _outcome = _ => new(CommandResult.Applied, "renewed");
    private int _legacyReports;
    private bool _legacyAcknowledged = true;

    private ReporterStore Store => new(_root.FullName);
    private string PinnedKey => Base64Url.EncodeToString(_management.ExportSubjectPublicKeyInfo());

    [TestCleanup]
    public void Cleanup()
    {
        _management.Dispose();
        _root.Delete(true);
    }

    private static readonly CertificateStatus Row = new("www.example.com",
        new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero), "ECDSA P-256", "http-01") { RenewalId = "renewal-1" };

    private Reporter NewReporter(bool actions = true, Func<IReadOnlyList<CertificateStatus>>? snapshot = null) =>
        new(Store, snapshot ?? (() => [Row]),
        (_, _, _, _, _, _) =>
        {
            _legacyReports++;
            return Task.FromResult(new ReportOutcome(_legacyAcknowledged));
        },
        _clock,
        (_, _, _, request, _) =>
        {
            _requests.Add(request);
            return Task.FromResult(_replies.Count > 0 ? _replies.Dequeue() : Reply());
        },
        actions ? (command, _, _) =>
        {
            _actions.Add(command);
            return Task.FromResult(_outcome(command));
        } : null,
        new ReporterLog(Store.Root, _clock), _updates);

    /// <summary>Stands in for the process that replaces the program files.</summary>
    private sealed class FakeUpdates : IHostUpdates
    {
        public readonly List<(string Id, ManagedCommand Command)> Started = [];
        public Func<bool> Available = () => true;
        public ManagedOutcome? Outcome;

        public bool Start(string id, ManagedCommand command, SignedCommand signed)
        {
            if (!Available())
            {
                return false;
            }
            Started.Add((id, command));
            return true;
        }

        public ManagedOutcome? Collect(string id, DateTimeOffset started)
        {
            Assert.AreEqual(Started[^1].Id, id);
            return Outcome;
        }
    }

    private readonly FakeUpdates _updates = new();

    private void Pair(ManagementState? management)
    {
        using var lease = Store.Acquire();
        using var state = new ReporterState(_target, CollectorTransport.GenerateKey(), _clock.Now, _clock.Now.AddHours(24))
        {
            Management = management
        };
        Store.Save(state);
    }

    private ManagementState Managed(params string[] capabilities) => new()
    {
        Key = PinnedKey,
        Capabilities = capabilities,
        SequenceKey = ManagementKey.Fingerprint(PinnedKey),
        NextPoll = _clock.Now
    };

    private ManagementState Saved()
    {
        using var state = Store.Read();
        return state.Management!;
    }

    private static CollectorReply Reply(params SignedCommand[] commands) => new(commands);

    private SignedCommand Sign(string payload, ECDsa? key = null)
    {
        var bytes = Encoding.UTF8.GetBytes(payload);
        return new(bytes, ReportCommand.Sign(key ?? _management, bytes));
    }

    private string Payload(ulong sequence, string extra = "\"action\":\"renew\",\"renewalId\":\"renewal-1\"",
        string? client = null, int issuedHours = -1, int expiresHours = 47) =>
        $"{{\"v\":1,\"clientId\":\"{client ?? ClientId}\",\"sequence\":{sequence}," +
        $"\"issuedAt\":\"{_clock.Now.AddHours(issuedHours):yyyy-MM-ddTHH:mm:ssZ}\"," +
        $"\"expiresAt\":\"{_clock.Now.AddHours(expiresHours):yyyy-MM-ddTHH:mm:ssZ}\",{extra}}}";

    private SignedCommand Renew(ulong sequence, bool force = false, string renewalId = "renewal-1") =>
        Sign(Payload(sequence, $"\"action\":\"renew\",\"renewalId\":\"{renewalId}\",\"force\":{(force ? "true" : "false")}"));

    private SignedCommand Program(ulong sequence, string version, string action = "update") =>
        Sign(Payload(sequence, $"\"action\":\"{action}\",\"version\":\"{version}\""));

    private CommandDecision Verify(SignedCommand command, ManagementState? management = null) =>
        CommandVerifier.Verify(command, management ?? Managed(ManagementState.Renew), ClientId, _clock.Now, new Version(2, 9, 0));

    [TestMethod]
    public void ValidCommandIsAcceptedWithItsFields()
    {
        var decision = Verify(Renew(3, force: true));
        Assert.AreEqual(CommandVerdict.Accepted, decision.Verdict);
        Assert.AreEqual(new ManagedCommand(3, "renew", "renewal-1", true), decision.Command);
        Assert.IsFalse(Verify(Sign(Payload(4))).Command!.Force);
    }

    [TestMethod]
    public void CommandFromAnotherSignerOrWithChangedBytesIsDiscarded()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.AreEqual(new CommandDecision(CommandVerdict.Ignored, 0, "signature"), Verify(Sign(Payload(1), other)));

        var changed = Renew(1);
        changed.Payload[^2] ^= 1;
        Assert.AreEqual(CommandVerdict.Ignored, Verify(changed).Verdict);

        // A signature over the bare payload, without the command label, is not a command signature.
        var bare = Encoding.UTF8.GetBytes(Payload(1));
        var unlabeled = new SignedCommand(bare, _management.SignData(bare, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.AreEqual("signature", Verify(unlabeled).Reason);
        Assert.AreEqual(CommandVerdict.Ignored, Verify(new SignedCommand(bare, new byte[64])).Verdict);
        Assert.AreEqual(CommandVerdict.Ignored, Verify(new SignedCommand(bare, new byte[63])).Verdict);
        Assert.AreEqual(CommandVerdict.Ignored, Verify(new SignedCommand([], new byte[64])).Verdict);

        // A pinned value that is not a P-256 key verifies nothing.
        Assert.AreEqual(CommandVerdict.Ignored,
            Verify(Renew(1), Managed(ManagementState.Renew) with { Key = "not base64url!" }).Verdict);
        Assert.AreEqual(CommandVerdict.Ignored,
            Verify(Renew(1), Managed(ManagementState.Renew) with { Key = Base64Url.EncodeToString(new byte[91]) }).Verdict);
    }

    [TestMethod]
    public void WithoutPinnedKeyEveryCommandIsIgnored()
    {
        var command = Renew(1);
        Assert.AreEqual("management-off", CommandVerifier.Verify(command, null, ClientId, _clock.Now).Reason);
        Assert.AreEqual("management-off", Verify(command, new ManagementState()).Reason);
        // Turning management off discards the key but keeps the enabled list empty.
        Assert.AreEqual(CommandVerdict.Ignored,
            Verify(command, Managed(ManagementState.Renew) with { Key = null }).Verdict);
    }

    [TestMethod]
    public void CommandForAnotherClientIsDiscarded()
    {
        var other = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        Assert.AreEqual(new CommandDecision(CommandVerdict.Ignored, 0, "client"), Verify(Sign(Payload(1, client: other))));
    }

    [TestMethod]
    public void PayloadOutsideTheCommandFormatIsDiscarded()
    {
        const string renew = "\"action\":\"renew\",\"renewalId\":\"renewal-1\"";
        foreach (var payload in new[]
        {
            "[]", "\"renew\"", "{", Payload(1) + "{}", Payload(1) + " x",
            // Duplicate property: two readers could disagree about its value.
            Payload(1, "\"action\":\"renew\",\"renewalId\":\"a\",\"renewalId\":\"renewal-1\""),
            Payload(1).Replace("\"sequence\":1", "\"sequence\":\"1\""),
            Payload(1).Replace("\"sequence\":1", "\"sequence\":1.5"),
            Payload(1).Replace("\"sequence\":1", "\"sequence\":-1"),
            Payload(1).Replace("\"sequence\":1", "\"sequence\":0"),
            Payload(ManagementState.MaxSequence + 1),
            Payload(1).Replace($"\"clientId\":\"{ClientId}\"", "\"clientId\":7"),
            Payload(1).Replace("\"sequence\":1,", ""),
            // Another payload version.
            Payload(1).Replace("\"v\":1", "\"v\":2"),
            Payload(1).Replace("\"v\":1", "\"v\":\"1\""),
            Payload(1).Replace("\"v\":1,", ""),
            // A command never carries a path, a program or any other unknown property.
            Payload(1, renew + ",\"script\":\"/bin/sh\""),
            Payload(1, renew + ",\"path\":\"C:\\\\Windows\""),
            Payload(1, renew + ",\"arguments\":[\"--force\"]"),
            Payload(1, renew + ",\"Force\":true"),
            Payload(1, renew + ",\"force\":\"true\""),
            Payload(1, renew + ",\"force\":1"),
            Payload(1, renew + ",\"force\":null"),
            // Properties of other actions do not belong to a renewal.
            Payload(1, renew + ",\"profile\":\"dns\""),
            Payload(1, renew + ",\"certificateChain\":\"-----BEGIN CERTIFICATE-----\""),
            Payload(1, "\"action\":\"renew\""),
            Payload(1, "\"renewalId\":\"renewal-1\""),
            Payload(1, "\"action\":7,\"renewalId\":\"renewal-1\""),
            Payload(1, "\"action\":\"renew\",\"renewalId\":\"\""),
            Payload(1, "\"action\":\"renew\",\"renewalId\":\" \""),
            Payload(1, "\"action\":\"renew\",\"renewalId\":7"),
            Payload(1, "\"action\":\"renew\",\"renewalId\":\"line\\nbreak\""),
            Payload(1, $"\"action\":\"renew\",\"renewalId\":\"{new string('a', 129)}\""),
            Payload(1, renew + ",\"version\":\"2.9.0\""),
            // An update or a rollback names a release version and nothing else.
            Payload(1, "\"action\":\"update\""),
            Payload(1, "\"action\":\"rollback\""),
            Payload(1, "\"action\":\"update\",\"version\":\"\""),
            Payload(1, "\"action\":\"update\",\"version\":\"2.9\""),
            Payload(1, "\"action\":\"update\",\"version\":\"latest\""),
            Payload(1, "\"action\":\"update\",\"version\":\"v2.9.0\""),
            Payload(1, "\"action\":\"update\",\"version\":\"../2.9.0\""),
            Payload(1, "\"action\":\"update\",\"version\":2.9"),
            Payload(1, "\"action\":\"update\",\"version\":\"2.9.0\",\"renewalId\":\"renewal-1\""),
            Payload(1, "\"action\":\"update\",\"version\":\"2.9.0\",\"force\":true"),
            Payload(1, "\"action\":\"rollback\",\"version\":\"2.9.0\",\"url\":\"https://example.com\""),
            // A timestamp without a zone would depend on local time.
            Payload(1).Replace("Z\",\"expiresAt", "\",\"expiresAt"),
            Payload(1).Replace("Z\",\"action", "\",\"action"),
            Payload(1).Replace("\"issuedAt\":\"", "\"issuedAt\":\"x"),
        })
        {
            Assert.AreEqual(new CommandDecision(CommandVerdict.Ignored, 0, "format"), Verify(Sign(payload)), payload);
        }
        Assert.AreEqual(CommandVerdict.Accepted,
            Verify(Sign(Payload(1, $"\"action\":\"renew\",\"renewalId\":\"{new string('a', 128)}\""))).Verdict);
    }

    [TestMethod]
    public void ActionWithoutAnEnabledCapabilityIsRejected()
    {
        // Renewal is not enabled on this host.
        Assert.AreEqual(new CommandDecision(CommandVerdict.Rejected, 1, "capability"), Verify(Renew(1), Managed()));
        Assert.AreEqual("capability", Verify(Renew(1), Managed("certificate")).Reason);

        // This version cannot enable the capability of any other action, known or unknown.
        var all = Managed(ManagementState.Renew, "challenge-profile", "certificate");
        foreach (var extra in new[]
        {
            "\"action\":\"setChallengeProfile\",\"renewalId\":\"renewal-1\",\"profile\":\"dns\"",
            "\"action\":\"requestCsr\",\"renewalId\":\"renewal-1\"",
            "\"action\":\"installCertificate\",\"renewalId\":\"renewal-1\",\"certificateChain\":\"-----BEGIN CERTIFICATE-----\"",
            "\"action\":\"run-script\",\"renewalId\":\"renewal-1\"",
            "\"action\":\"Renew\",\"renewalId\":\"renewal-1\"",
        })
        {
            var decision = Verify(Sign(Payload(2, extra)), all);
            Assert.AreEqual(new CommandDecision(CommandVerdict.Rejected, 2, "capability"), decision, extra);
        }
    }


    [TestMethod]
    public void ExpiryAllowsFiveMinutesOfClockDifference()
    {
        Assert.AreEqual(new CommandDecision(CommandVerdict.Rejected, 1, "expired"),
            Verify(Sign(Payload(1, issuedHours: -50, expiresHours: -2))));
        var command = Sign(Payload(1, issuedHours: -1, expiresHours: 0));
        var management = Managed(ManagementState.Renew);
        Assert.AreEqual(CommandVerdict.Accepted,
            CommandVerifier.Verify(command, management, ClientId, _clock.Now.AddMinutes(5)).Verdict);
        Assert.AreEqual("expired",
            CommandVerifier.Verify(command, management, ClientId, _clock.Now.AddMinutes(5).AddSeconds(1)).Reason);
        // Expiry is checked before the capability.
        Assert.AreEqual("expired",
            CommandVerifier.Verify(command, Managed(), ClientId, _clock.Now.AddMinutes(6)).Reason);
        // The host clock may be up to five minutes behind the collector clock.
        Assert.AreEqual(CommandVerdict.Accepted, CommandVerifier.Verify(Sign(Payload(1, issuedHours: 1, expiresHours: 49)),
            management, ClientId, _clock.Now.AddMinutes(55)).Verdict);
    }

    [TestMethod]
    public void SequenceMustExceedLastConsumedSequence()
    {
        var management = Managed(ManagementState.Renew) with { LastSequence = 5 };
        Assert.AreEqual(new CommandDecision(CommandVerdict.Ignored, 5, "sequence"), Verify(Renew(5), management));
        Assert.AreEqual(CommandVerdict.Ignored, Verify(Renew(1), management).Verdict);
        Assert.AreEqual(CommandVerdict.Accepted, Verify(Renew(6), management).Verdict);
        Assert.AreEqual(CommandVerdict.Accepted, Verify(Sign(Payload(ManagementState.MaxSequence)), management).Verdict);
        // An expired or disabled command with a consumed sequence is discarded too.
        Assert.AreEqual(CommandVerdict.Ignored, Verify(Sign(Payload(5, expiresHours: -2)), management).Verdict);
        Assert.AreEqual(CommandVerdict.Ignored, Verify(Renew(5), management with { Capabilities = [] }).Verdict);
    }

    [TestMethod]
    public void ManagementKeyStringIsParsedStrictly()
    {
        var key = ManagementKey.Parse("fam1." + PinnedKey);
        Assert.AreEqual(PinnedKey, key);
        Assert.AreEqual(Convert.ToHexString(SHA256.HashData(_management.ExportSubjectPublicKeyInfo())),
            ManagementKey.Fingerprint(key));
        using var wrongCurve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        foreach (var invalid in new[]
        {
            "", PinnedKey, "fac1." + PinnedKey, "fam2." + PinnedKey, "fam1." + PinnedKey + "A", "fam1." + PinnedKey[..^1],
            "fam1." + PinnedKey[..^1] + "=", "fam1." + Base64Url.EncodeToString(new byte[91]),
            "fam1." + Base64Url.EncodeToString(wrongCurve.ExportSubjectPublicKeyInfo()),
            "fam1." + PinnedKey + "." + PinnedKey
        })
        {
            Assert.ThrowsExactly<ArgumentException>(() => ManagementKey.Parse(invalid), invalid);
        }
    }

    private int Manage(bool off, params string[] answers) => CollectorCommand.Manage(Store, off, _clock,
        new StringReader(string.Join('\n', answers)), new StringWriter());

    [TestMethod]
    public async Task OptInPinsTheKeyOnlyAfterTheFingerprintIsConfirmed()
    {
        Pair(null);
        string key = "fam1." + PinnedKey;
        // An unconfirmed fingerprint, an invalid key or an invalid interval changes nothing.
        Assert.AreEqual(1, Manage(false, key, "n"));
        Assert.AreEqual(1, Manage(false, key));
        Assert.AreEqual(1, Manage(false, key, "", "y", "n", "30"));
        Assert.AreEqual(1, Manage(false, "fam1.invalid", "y", "y", "n", "30"));
        Assert.AreEqual(1, Manage(false, PinnedKey, "y", "y", "n", "30"));
        Assert.AreEqual(1, Manage(false, key, "y", "y", "n", "4"));
        Assert.AreEqual(1, Manage(false, key, "y", "y", "n", "1441"));
        using (var state = Store.Read())
        {
            Assert.IsNull(state.Management);
        }

        // Each capability is a separate decision. Declining it pins the key and allows nothing.
        Assert.AreEqual(0, Manage(false, key, "y", "n", "n", ""));
        Assert.IsTrue(Saved().Enabled);
        Assert.AreEqual(0, Saved().Capabilities.Length);
        Assert.AreEqual("capability", Verify(Renew(1), Saved()).Reason);

        Assert.AreEqual(0, Manage(false, key, "y", "n", "y", "n", ""));
        CollectionAssert.AreEqual(new[] { ManagementState.Update }, Saved().Capabilities);
        Assert.AreEqual(0, Manage(false, key, "y", "y", "y", "y", "20"));
        CollectionAssert.AreEqual(new[] { ManagementState.Renew, ManagementState.Update, ManagementState.UpdateMajor }, Saved().Capabilities);
        Assert.AreEqual(TimeSpan.FromMinutes(20), Saved().PollInterval);

        _clock.Now = _clock.Now.AddHours(1);
        Assert.AreEqual(0, Manage(false, key, "yes", "Y", "", "30"));
        var saved = Saved();
        Assert.AreEqual(PinnedKey, saved.Key);
        CollectionAssert.AreEqual(new[] { ManagementState.Renew }, saved.Capabilities);
        Assert.AreEqual(TimeSpan.FromMinutes(30), saved.PollInterval);

        // The first managed request is a full report, although the daily report was not due.
        var result = await NewReporter().CheckAsync(false, default);
        Assert.IsTrue(result.Sent);
        Assert.AreEqual(ManagedRequest.Report, _requests.Single().Kind);
        CollectionAssert.AreEqual(new[] { ManagementState.Renew }, _requests[0].Capabilities.ToArray());
        Assert.AreEqual(0, _legacyReports);
        Assert.AreEqual(_clock.Now.AddMinutes(30), result.Next);
    }

    [TestMethod]
    public void TurningManagementOffDiscardsTheKeyAndKeepsTheSequence()
    {
        Pair(Managed(ManagementState.Renew) with { LastSequence = 9 });
        Assert.AreEqual(0, Manage(true));
        var off = Saved();
        Assert.IsFalse(off.Enabled);
        Assert.IsNull(off.Key);
        Assert.AreEqual(0, off.Capabilities.Length);
        Assert.AreEqual(CommandVerdict.Ignored, Verify(Renew(10), off).Verdict);

        // Pinning the same key again continues after the last consumed sequence.
        Assert.AreEqual(0, Manage(false, "fam1." + PinnedKey, "y", "y", "n", ""));
        Assert.AreEqual(9UL, Saved().LastSequence);
        Assert.AreEqual(CommandVerdict.Ignored, Verify(Renew(9), Saved()).Verdict);
        Assert.AreEqual(CommandVerdict.Accepted, Verify(Renew(10), Saved()).Verdict);

        // Another management key starts its own sequence, and commands of the first key no longer verify.
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.AreEqual(0, Manage(false, "fam1." + Base64Url.EncodeToString(other.ExportSubjectPublicKeyInfo()), "y", "y", "n", ""));
        Assert.AreEqual(0UL, Saved().LastSequence);
        Assert.AreEqual("signature", Verify(Renew(10), Saved()).Reason);
        Assert.AreEqual(CommandVerdict.Accepted, Verify(Sign(Payload(1), other), Saved()).Verdict);
    }

    [TestMethod]
    public async Task WithoutOptInOnlyVersionOneIsUsed()
    {
        Pair(null);
        _clock.Now = _clock.Now.AddHours(24);
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        // Turned off again: the key is gone, the sequence stays.
        Pair(Managed(ManagementState.Renew) with { Key = null, Capabilities = [], LastSequence = 9 });
        Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(2, _legacyReports);
        Assert.AreEqual(0, _requests.Count);
        Assert.AreEqual(0, _actions.Count);
    }

    [TestMethod]
    public async Task StateWrittenBeforeManagementLoadsWithManagementOff()
    {
        Pair(null);
        var legacy = Encoding.UTF8.GetBytes("{\"Target\":{\"Address\":\"192.0.2.1\",\"Port\":5050,\"Pin\":\"pin\"," +
            $"\"ClientId\":\"{ClientId}\",\"PreSharedKey\":\"private-test-key\"}},\"PrivateKey\":\"AQID\"," +
            "\"LastSuccess\":\"2026-02-01T03:00:00+00:00\",\"NextAttempt\":\"2026-02-02T03:00:00+00:00\"}");
        File.WriteAllBytes(Store.StatePath, OperatingSystem.IsWindows()
            ? ProtectedData.Protect(legacy, null, DataProtectionScope.LocalMachine) : legacy);
        using (var state = Store.Read())
        {
            Assert.IsNull(state.Management);
            Assert.AreEqual(_target, state.Target);
            CollectionAssert.AreEqual(new byte[] { 1, 2, 3 }, state.PrivateKey);
            using var lease = Store.Acquire();
            Store.Save(state);
        }
        // Saving without an opt-in writes the same document that older versions wrote.
        var saved = File.ReadAllBytes(Store.StatePath);
        if (!OperatingSystem.IsWindows())
        {
            CollectionAssert.AreEqual(legacy, saved);
        }
    }

    [TestMethod]
    public async Task RenewCommandRunsOnceAndItsResultFollowsInTheNextReport()
    {
        Pair(Managed(ManagementState.Renew));
        _replies.Enqueue(Reply(Renew(7)));
        ManagementState? duringAction = null;
        _outcome = _ =>
        {
            duringAction = Saved();
            return new(CommandResult.Applied, "renewed");
        };
        var result = await NewReporter().CheckAsync(false, default);

        // The first request is a poll. The command in its reply runs, then a report carries the result.
        Assert.AreEqual(2, _requests.Count);
        Assert.AreEqual(ManagedRequest.Poll, _requests[0].Kind);
        Assert.IsNull(_requests[0].Certificates);
        Assert.AreEqual(0UL, _requests[0].LastSequence);
        CollectionAssert.AreEqual(new[] { ManagementState.Renew }, _requests[0].Capabilities.ToArray());
        CollectionAssert.AreEqual(new[] { new ManagedCommand(7, "renew", "renewal-1", false) }, _actions);

        // The sequence and a provisional result were stored before the action started.
        Assert.IsNotNull(duringAction);
        Assert.AreEqual(7UL, duringAction.LastSequence);
        Assert.AreEqual(new CommandResult(7, CommandResult.Failed, "interrupted",
            ManagedOutcome.Describe("interrupted")), duringAction.Results.Single());

        Assert.AreEqual(ManagedRequest.Report, _requests[1].Kind);
        Assert.AreEqual("renewal-1", _requests[1].Certificates!.Single().RenewalId);
        Assert.AreEqual(7UL, _requests[1].LastSequence);
        Assert.AreEqual(new CommandResult(7, CommandResult.Applied, "renewed", "The certificate was renewed."),
            _requests[1].Results.Single());
        Assert.IsTrue(result.Sent);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(_clock.Now.AddMinutes(15), result.Next);

        // The reply to the report confirmed the result, so the next poll carries none.
        _clock.Now = result.Next;
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(ManagedRequest.Poll, _requests[2].Kind);
        Assert.AreEqual(0, _requests[2].Results.Count);
        Assert.AreEqual(1, _actions.Count);
    }

    [TestMethod]
    public async Task RepeatedOrOlderCommandNeverRunsAndChangesNothing()
    {
        Pair(Managed(ManagementState.Renew));
        var command = Renew(7);
        _replies.Enqueue(Reply(command, command));
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(1, _actions.Count);
        Assert.AreEqual(1, _requests[^1].Results.Count);

        // The collector delivers the same command again and an older one that never ran.
        _clock.Now = _clock.Now.AddMinutes(15);
        _replies.Enqueue(Reply(command, Renew(3)));
        var before = Saved();
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(1, _actions.Count);
        Assert.AreEqual(7UL, Saved().LastSequence);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(before.ForcedRenewals.Count, Saved().ForcedRenewals.Count);
        // Nothing was handled, so no additional report follows the poll.
        Assert.AreEqual(ManagedRequest.Poll, _requests[^1].Kind);
        StringAssert.Contains(File.ReadAllText(Path.Combine(Store.Root, ReporterLog.FileName)), "command discarded reason=sequence");
    }

    [TestMethod]
    public async Task CommandsOfOneReplyRunInSequenceOrder()
    {
        Pair(Managed(ManagementState.Renew));
        _replies.Enqueue(Reply(Renew(9, renewalId: "renewal-9"), Renew(4, renewalId: "renewal-4"),
            Renew(6, renewalId: "renewal-6")));
        await NewReporter().CheckAsync(false, default);
        CollectionAssert.AreEqual(new ulong[] { 4, 6, 9 }, _actions.Select(a => a.Sequence).ToArray());
        CollectionAssert.AreEqual(new ulong[] { 4, 6, 9 }, _requests[1].Results.Select(r => r.Sequence).ToArray());
    }

    [TestMethod]
    public async Task FourthActionRequiresAFullReportAfterRestart()
    {
        Pair(Managed(ManagementState.Renew));
        for (ulong i = 1; i <= 4; i++)
        {
            _replies.Enqueue(Reply(Renew(i, renewalId: $"renewal-{i}")));
        }
        Reporter Create() => NewReporter(snapshot: () => [Row with { RenewalId = $"renewal-{_actions.Count}" }]);

        var first = await Create().CheckAsync(false, default);
        Assert.AreEqual(4, _requests.Count);
        Assert.AreEqual(4, _actions.Count);
        Assert.AreEqual(4UL, Saved().Results.Single().Sequence);
        Assert.AreEqual(_clock.Now, first.Next);

        Assert.IsTrue((await Create().CheckAsync(false, default)).Sent);
        Assert.AreEqual(5, _requests.Count);
        var refresh = _requests[^1];
        Assert.AreEqual(ManagedRequest.Report, refresh.Kind);
        Assert.AreEqual(4UL, refresh.Results.Single().Sequence);
        Assert.AreEqual("renewal-4", refresh.Certificates!.Single().RenewalId);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(4, _actions.Count);
    }

    [TestMethod]
    public async Task InterruptedActionIsNotRepeatedAfterRestart()
    {
        Pair(Managed(ManagementState.Renew));
        var command = Renew(7);
        _replies.Enqueue(Reply(command));
        using var stop = new CancellationTokenSource();
        _outcome = _ =>
        {
            stop.Cancel();
            throw new OperationCanceledException(stop.Token);
        };
        await Assert.ThrowsAsync<OperationCanceledException>(() => NewReporter().CheckAsync(false, stop.Token));
        Assert.AreEqual(1, _actions.Count);
        Assert.AreEqual(7UL, Saved().LastSequence);

        CollectionAssert.AreEqual(new[] { _clock.Now }, Saved().RenewalAttempts["renewal-1"]);
        // After a restart the next report carries the provisional result, and the
        // collector delivers the command once more because it had no result yet.
        _outcome = _ => new(CommandResult.Applied, "renewed");
        _replies.Enqueue(Reply(command));
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(1, _actions.Count);
        Assert.AreEqual(ManagedRequest.Report, _requests[^1].Kind);
        Assert.AreEqual(new CommandResult(7, CommandResult.Failed, "interrupted", ManagedOutcome.Describe("interrupted")),
            _requests[^1].Results.Single());
    }

    [TestMethod]
    public async Task RejectedCommandsAreReportedAndNeverRun()
    {
        Pair(Managed());
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var foreign = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        _replies.Enqueue(Reply(
            Sign(Payload(1), other),                 // wrong signer
            Sign(Payload(2, client: foreign)),       // wrong client
            Renew(3)));                              // capability not enabled
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(0, _actions.Count);
        // Only the command that the pinned key signed for this client has a result.
        Assert.AreEqual(new CommandResult(3, CommandResult.Rejected, "capability", ManagedOutcome.Describe("capability")),
            _requests[^1].Results.Single());
        Assert.AreEqual(3UL, Saved().LastSequence);

        // Enabling the capability later does not revive the rejected command.
        Pair(Saved() with { Capabilities = [ManagementState.Renew] });
        _replies.Enqueue(Reply(Renew(3), Sign(Payload(4, expiresHours: -1))));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(0, _actions.Count);
        Assert.AreEqual(new CommandResult(4, CommandResult.Rejected, "expired", ManagedOutcome.Describe("expired")),
            _requests[^1].Results.Single());
        Assert.AreEqual(4UL, Saved().LastSequence);
    }

    [TestMethod]
    public async Task OnlyCommandsWithWrongSignatureChangeNothing()
    {
        Pair(Managed(ManagementState.Renew));
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _replies.Enqueue(Reply(Sign(Payload(1), other), Sign(Payload(2), other)));
        var before = File.ReadAllBytes(Store.StatePath);
        var result = await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(1, _requests.Count);
        Assert.AreEqual(0, _actions.Count);
        Assert.AreEqual(0UL, Saved().LastSequence);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.IsNull(result.Sent);
        StringAssert.Contains(File.ReadAllText(Path.Combine(Store.Root, ReporterLog.FileName)), "command discarded reason=signature");
        Assert.AreNotEqual(0, before.Length);
    }

    [TestMethod]
    public async Task ForcedRenewalIsLimitedToOnePerDayAndCertificate()
    {
        Pair(Managed(ManagementState.Renew));
        _replies.Enqueue(Reply(Renew(1, force: true), Renew(2, force: true)));
        await NewReporter().CheckAsync(false, default);
        // The second forced renewal is refused.
        CollectionAssert.AreEqual(new ulong[] { 1 }, _actions.Select(a => a.Sequence).ToArray());
        Assert.IsTrue(_actions[0].Force);
        Assert.AreEqual(new CommandResult(2, CommandResult.Rejected, "rate-limited", ManagedOutcome.Describe("rate-limited")),
            _requests[^1].Results.Single(r => r.Sequence == 2));

        // A renewal that only runs when due is not subject to the forced renewal limit.
        _clock.Now = _clock.Now.AddMinutes(10);
        _replies.Enqueue(Reply(Renew(3)));
        await NewReporter().CheckAsync(true, default);
        CollectionAssert.AreEqual(new ulong[] { 1, 3 }, _actions.Select(a => a.Sequence).ToArray());

        _clock.Now = _clock.Now.AddHours(23).AddMinutes(49);
        _replies.Enqueue(Reply(Renew(4, force: true),
            Sign(Payload(5, "\"action\":\"renew\",\"renewalId\":\"renewal-2\",\"force\":true"))));
        await NewReporter().CheckAsync(true, default);
        CollectionAssert.AreEqual(new ulong[] { 1, 3, 5 }, _actions.Select(a => a.Sequence).ToArray());
        Assert.AreEqual("rate-limited", _requests[^1].Results.Single(r => r.Sequence == 4).Reason);

        _clock.Now = _clock.Now.AddMinutes(2);
        _replies.Enqueue(Reply(Renew(6, force: true)));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(6UL, _actions[^1].Sequence);
    }

    [TestMethod]
    public async Task ForcedRenewalThatNeverStartedDoesNotCountAgainstTheLimit()
    {
        Pair(Managed(ManagementState.Renew));
        _outcome = _ => new(CommandResult.Failed, "busy");
        _replies.Enqueue(Reply(Renew(1, force: true)));
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(0, Saved().ForcedRenewals.Count);
        _outcome = _ => new(CommandResult.Failed, "renewal-failed");
        _replies.Enqueue(Reply(Renew(2, force: true)));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(2, _actions.Count);
        // A renewal that ran and failed may have reached the certificate authority.
        Assert.AreEqual(_clock.Now, Saved().ForcedRenewals["renewal-1"]);
    }

    [TestMethod]
    public async Task RenewalAttemptsAreSpacedAndLimitedPerDay()
    {
        Pair(Managed(ManagementState.Renew));
        _replies.Enqueue(Reply(Renew(1), Renew(2),
            Sign(Payload(3, "\"action\":\"renew\",\"renewalId\":\"renewal-2\""))));
        await NewReporter().CheckAsync(false, default);
        // A second attempt for the same certificate within 10 minutes is refused. Other certificates are not affected.
        CollectionAssert.AreEqual(new ulong[] { 1, 3 }, _actions.Select(a => a.Sequence).ToArray());
        Assert.AreEqual(new CommandResult(2, CommandResult.Rejected, "rate-limited", ManagedOutcome.Describe("rate-limited")),
            _requests[^1].Results.Single(r => r.Sequence == 2));

        // Five more attempts, each 10 minutes apart, reach the daily limit of six.
        ulong sequence = 3;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            _clock.Now = _clock.Now.AddMinutes(10);
            _replies.Enqueue(Reply(Renew(++sequence)));
            await NewReporter().CheckAsync(true, default);
            Assert.AreEqual(sequence, _actions[^1].Sequence);
        }
        Assert.AreEqual(6, Saved().RenewalAttempts["renewal-1"].Length);
        _clock.Now = _clock.Now.AddHours(1);
        _replies.Enqueue(Reply(Renew(++sequence)));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(7, _actions.Count);
        Assert.AreEqual("rate-limited", _requests[^1].Results.Single(r => r.Sequence == sequence).Reason);

        // Once the first attempt is 24 hours old, one more is allowed.
        _clock.Now = _clock.Now.AddHours(22).AddMinutes(10);
        _replies.Enqueue(Reply(Renew(++sequence)));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(sequence, _actions[^1].Sequence);
    }

    [TestMethod]
    public async Task RenewalAttemptThatNeverStartedDoesNotCountAgainstTheLimit()
    {
        Pair(Managed(ManagementState.Renew));
        _outcome = _ => new(CommandResult.Failed, "busy");
        _replies.Enqueue(Reply(Renew(1)));
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(0, Saved().RenewalAttempts.Count);
        _outcome = _ => new(CommandResult.Failed, "renewal-failed");
        _replies.Enqueue(Reply(Renew(2)));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual(2, _actions.Count);
        CollectionAssert.AreEqual(new[] { _clock.Now }, Saved().RenewalAttempts["renewal-1"]);
    }

    [TestMethod]
    public void CommandTimesOutsideTheBoundsAreRejected()
    {
        // Issued more than the allowed clock difference in the future.
        Assert.AreEqual(new CommandDecision(CommandVerdict.Rejected, 1, CommandVerifier.Expired),
            Verify(Sign(Payload(1, issuedHours: 1))));
        // Expiring at or before the time it was issued.
        Assert.AreEqual(CommandVerifier.Expired, Verify(Sign(Payload(1, issuedHours: 2, expiresHours: 2))).Reason);
        Assert.AreEqual(CommandVerifier.Expired, Verify(Sign(Payload(1, issuedHours: -2, expiresHours: -3))).Reason);
        // Valid for more than 30 days.
        Assert.AreEqual(CommandVerifier.Expired, Verify(Sign(Payload(1, issuedHours: -1, expiresHours: 30 * 24))).Reason);

        // Exactly at each limit the command is accepted.
        Assert.AreEqual(CommandVerdict.Accepted, Verify(Sign(Payload(1, issuedHours: 0, expiresHours: 30 * 24))).Verdict);
        var now = _clock.Now;
        Assert.IsTrue(CommandVerifier.ValidTimes(now + CommandVerifier.ClockSkew, now.AddHours(1), now));
        Assert.IsFalse(CommandVerifier.ValidTimes(now + CommandVerifier.ClockSkew + TimeSpan.FromSeconds(1), now.AddHours(1), now));
        Assert.IsTrue(CommandVerifier.ValidTimes(now, now + CommandVerifier.MaxLifetime, now));
        Assert.IsFalse(CommandVerifier.ValidTimes(now, now + CommandVerifier.MaxLifetime + TimeSpan.FromSeconds(1), now));
        Assert.IsFalse(CommandVerifier.ValidTimes(now, now, now));
    }

    [TestMethod]
    public async Task ActionOutcomeIsReducedToKnownCodesAndFixedText()
    {
        Pair(Managed(ManagementState.Renew));
        _outcome = c => c.Sequence switch
        {
            1 => new("applied", "password=hunter2"),
            2 => new("applied", "renewal-failed"),
            3 => throw new InvalidOperationException("DNS token abc123 was refused"),
            _ => new(CommandResult.Applied, "not-due")
        };
        _replies.Enqueue(Reply(Renew(1), Renew(2, renewalId: "renewal-2"), Renew(3, renewalId: "renewal-3"),
            Renew(4, renewalId: "renewal-4")));
        await NewReporter().CheckAsync(false, default);
        var results = _requests[^1].Results;
        Assert.AreEqual((CommandResult.Failed, "interrupted"), (results[0].Status, results[0].Reason));
        Assert.AreEqual((CommandResult.Failed, "interrupted"), (results[1].Status, results[1].Reason));
        Assert.AreEqual((CommandResult.Failed, "renewal-failed"), (results[2].Status, results[2].Reason));
        Assert.AreEqual((CommandResult.Applied, "not-due"), (results[3].Status, results[3].Reason));
        foreach (var result in results)
        {
            Assert.IsTrue(result.Message.Length is > 0 and <= CommandResult.MaxMessage);
            Assert.IsFalse(result.Message.Contains("hunter2") || result.Message.Contains("abc123"));
        }
        var log = File.ReadAllText(Path.Combine(Store.Root, ReporterLog.FileName));
        Assert.IsFalse(log.Contains("hunter2") || log.Contains("abc123") || log.Contains("private-test-key"));
        StringAssert.Contains(log, "command sequence=4 status=applied reason=not-due");
    }

    [TestMethod]
    public async Task WithoutActionRunnerCommandFailsAsUnavailable()
    {
        Pair(Managed(ManagementState.Renew));
        _replies.Enqueue(Reply(Renew(1, force: true)));
        await NewReporter(actions: false).CheckAsync(false, default);
        var result = _requests[^1].Results.Single();
        Assert.AreEqual((CommandResult.Failed, "unavailable"), (result.Status, result.Reason));
        Assert.AreEqual(1UL, Saved().LastSequence);
        Assert.AreEqual(0, Saved().ForcedRenewals.Count);
    }

    [TestMethod]
    public async Task ResultsAreSentUntilAReplyConfirmsThem()
    {
        Pair(Managed(ManagementState.Renew));
        _replies.Enqueue(Reply(Renew(1)));
        _replies.Enqueue(null);                                                   // report with the result is lost
        var first = await NewReporter().CheckAsync(false, default);
        Assert.IsFalse(first.Sent);
        Assert.AreEqual(1, _requests[1].Results.Count);
        Assert.AreEqual(1, Saved().Results.Length);
        Assert.AreEqual(_clock.Now.AddMinutes(15), first.Next);

        _clock.Now = first.Next;
        _replies.Enqueue(null);
        var second = await NewReporter().CheckAsync(false, default);
        Assert.IsFalse(second.Sent);
        Assert.AreEqual(ManagedRequest.Report, _requests[2].Kind);
        Assert.AreEqual(1, _requests[2].Results.Count);
        Assert.AreEqual(1, Saved().Results.Length);

        _clock.Now = second.Next;
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(1, _requests[3].Results.Count);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(1, _actions.Count);
        Assert.AreEqual(1UL, _requests[3].LastSequence);
    }

    [TestMethod]
    public async Task OversizedReportPollsWithPendingResultAndKeepsTheInventoryDue()
    {
        var pending = new CommandResult(7, CommandResult.Applied, "renewed", ManagedOutcome.Describe("renewed"));
        Pair(Managed(ManagementState.Renew) with
        {
            LastSequence = 7, Results = [pending], SilentExchanges = 2, NextPoll = _clock.Now.AddMinutes(15)
        });
        var previous = _clock.Now;
        _clock.Now = _clock.Now.AddMinutes(1);
        var reporter = new Reporter(Store, () => Enumerable.Repeat(Row, 4097).ToArray(),
            (_, _, _, _, _, _) => { _legacyReports++; return Task.FromResult(new ReportOutcome(true)); },
            _clock, (target, key, version, request, ct) =>
            {
                if (request.Kind == ManagedRequest.Report)
                {
                    // The row limit is checked locally before any network activity.
                    return CollectorTransport.ExchangeAsync(target, key, version, request, ct);
                }
                _requests.Add(request);
                return Task.FromResult<CollectorReply?>(Reply());
            }, log: new ReporterLog(Store.Root, _clock));

        var result = await reporter.CheckAsync(true, default);
        Assert.IsFalse(result.Sent);
        Assert.AreEqual(0, _legacyReports);
        var poll = _requests.Single();
        Assert.AreEqual(ManagedRequest.Poll, poll.Kind);
        Assert.IsNull(poll.Certificates);
        Assert.AreEqual(pending, poll.Results.Single());
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(0, Saved().SilentExchanges);
        Assert.AreEqual(_clock.Now.AddMinutes(15), result.Next);
        using (var state = Store.Read())
        {
            Assert.AreEqual(previous, state.LastSuccess);
            Assert.AreEqual(result.Next, state.NextAttempt);
        }
        StringAssert.Contains(File.ReadAllText(Path.Combine(Store.Root, ReporterLog.FileName)),
            "report failed protocol=2 reason=report-too-large");

        _clock.Now = result.Next;
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(ManagedRequest.Report, _requests[^1].Kind);
        Assert.AreEqual(0, _requests[^1].Results.Count);
    }

    [TestMethod]
    public async Task MissingPostActionSnapshotSendsResultAsPollAndReportsIncompleteRefresh()
    {
        Pair(Managed(ManagementState.Renew) with { PollMinutes = 1440 });
        _replies.Enqueue(Reply(Renew(7)));
        var reporter = NewReporter(snapshot: () => _actions.Count == 0 ? [Row] : throw new IOException());
        var check = await reporter.CheckAsync(true, default);
        Assert.IsFalse(check.Sent);
        Assert.AreEqual(2, _requests.Count);
        Assert.AreEqual(ManagedRequest.Poll, _requests[1].Kind);
        Assert.IsNull(_requests[1].Certificates);
        Assert.AreEqual(7UL, _requests[1].Results.Single().Sequence);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(_clock.Now.AddHours(1), check.Next);
        Assert.AreEqual(1, _actions.Count);
    }

    [TestMethod]
    public async Task FallbackFromPollRetainsDailyRecoveryAcrossAnEarlierLegacyReport()
    {
        Pair(Managed(ManagementState.Renew));
        var daily = _clock.Now.AddHours(24);
        for (int i = 0; i < 3; i++)
        {
            _replies.Enqueue(null);
            var poll = await NewReporter().CheckAsync(false, default);
            Assert.IsNull(poll.Sent);
            if (i < 2) _clock.Now = poll.Next;
        }
        var recovery = _clock.Now.AddHours(24);
        Assert.IsTrue(Saved().FallingBack);
        _clock.Now = daily;
        var legacy = await NewReporter().CheckAsync(false, default);
        Assert.IsTrue(legacy.Sent);
        Assert.AreEqual(1, _legacyReports);
        Assert.AreEqual(recovery, legacy.Next);
        _clock.Now = legacy.Next;
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.IsFalse(Saved().FallingBack);
        Assert.AreEqual(4, _requests.Count);
        Assert.AreEqual(1, _legacyReports);
    }

    [TestMethod]
    public async Task RejectedReplyKeepsResultsAndDoesNotFallBack()
    {
        var pending = new CommandResult(7, CommandResult.Applied, "renewed", ManagedOutcome.Describe("renewed"));
        Pair(Managed(ManagementState.Renew) with { SilentExchanges = 2, Results = [pending] });
        _replies.Enqueue(new CollectorReply([]) { Reason = "clock" });
        var result = await NewReporter().CheckAsync(true, default);
        Assert.IsFalse(result.Sent);
        Assert.AreEqual(0, _legacyReports);
        var saved = Saved();
        Assert.AreEqual(0, saved.SilentExchanges);
        CollectionAssert.AreEqual(new[] { pending }, saved.Results.ToArray());
        Assert.AreEqual(_clock.Now.AddMinutes(15), saved.NextPoll);
        StringAssert.Contains(File.ReadAllText(Path.Combine(Store.Root, ReporterLog.FileName)),
            "report sent protocol=2 results=1 reply=rejected reason=clock");

        // The results go out again with the next request and are confirmed by its reply.
        _clock.Now = result.Next;
        _replies.Enqueue(Reply());
        Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(7UL, _requests[^1].Results.Single().Sequence);
        Assert.AreEqual(0, Saved().Results.Length);
    }

    [TestMethod]
    public async Task ReplyWithReportingKeyUpdatesThePin()
    {
        Pair(Managed(ManagementState.Renew));
        using var rotated = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string announced = Base64Url.EncodeToString(rotated.ExportSubjectPublicKeyInfo());
        _replies.Enqueue(Reply() with { ReportingKey = announced });
        Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
        using var state = Store.Read();
        Assert.AreEqual(announced, state.Target.Pin);
        Assert.AreEqual(_target.ClientId, state.Target.ClientId);
        Assert.AreEqual(_target.PreSharedKey, state.Target.PreSharedKey);
    }

    [TestMethod]
    public async Task ThreeSilentExchangesFallBackToVersionOneAndRetryDaily()
    {
        Pair(Managed(ManagementState.Renew));
        for (int i = 0; i < 2; i++)
        {
            _replies.Enqueue(null);
            var poll = await NewReporter().CheckAsync(false, default);
            Assert.IsNull(poll.Sent);
            Assert.AreEqual(0, _legacyReports);
            _clock.Now = poll.Next;
        }
        // The third silent exchange is a report: it falls back and is sent as version 1 at once.
        _replies.Enqueue(null);
        var fallback = await NewReporter().CheckAsync(true, default);
        Assert.IsTrue(fallback.Sent);
        Assert.AreEqual(3, _requests.Count);
        Assert.AreEqual(1, _legacyReports);
        Assert.IsTrue(Saved().FallingBack);
        Assert.AreEqual(_clock.Now.AddHours(24), fallback.Next);

        // No polls while falling back.
        _clock.Now = _clock.Now.AddHours(12);
        Assert.IsNull((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(3, _requests.Count);

        // The next daily report tries version 2 once, then reports with version 1.
        _clock.Now = fallback.Next;
        _replies.Enqueue(null);
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(4, _requests.Count);
        Assert.AreEqual(2, _legacyReports);

        // A version 2 reply ends the fallback, and polling resumes.
        _clock.Now = _clock.Now.AddHours(24);
        var recovered = await NewReporter().CheckAsync(false, default);
        Assert.IsTrue(recovered.Sent);
        Assert.AreEqual(5, _requests.Count);
        Assert.AreEqual(2, _legacyReports);
        Assert.IsFalse(Saved().FallingBack);
        Assert.AreEqual(_clock.Now.AddMinutes(15), recovered.Next);
    }

    [TestMethod]
    [DoNotParallelize]
    public async Task StatusShowsSeparateFullReportAndPollDeadlines()
    {
        Pair(Managed(ManagementState.Renew) with { NextPoll = _clock.Now.AddMinutes(15) });
        var original = Console.Out;
        using var output = new StringWriter();
        try
        {
            Console.SetOut(output);
            Assert.AreEqual(0, await CollectorCommand.ExecuteAsync(["--collector", "status", "--data", _root.FullName]));
        }
        finally
        {
            Console.SetOut(original);
        }
        StringAssert.Contains(output.ToString(), $"Next full report {_clock.Now.AddDays(1):u}");
        StringAssert.Contains(output.ToString(), $"Next management poll {_clock.Now.AddMinutes(15):u}");
    }

    [TestMethod]
    public async Task PollsFollowTheConfiguredIntervalAndReportsStayDaily()
    {
        Pair(Managed(ManagementState.Renew) with { PollMinutes = 5 });
        var start = _clock.Now;
        var first = await NewReporter().CheckAsync(false, default);
        Assert.IsNull(first.Sent);
        Assert.AreEqual(start.AddMinutes(5), first.Next);
        _clock.Now = start.AddMinutes(4);
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(1, _requests.Count);
        _clock.Now = start.AddHours(24);
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(ManagedRequest.Report, _requests[1].Kind);

        // Without an enabled capability there is nothing to poll for.
        Pair(Managed());
        _requests.Clear();
        var idle = await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(0, _requests.Count);
        Assert.AreEqual(_clock.Now.AddHours(24), idle.Next);
        Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(ManagedRequest.Report, _requests.Single().Kind);
    }

    [TestMethod]
    public void StoredResultsAreBoundedAndOrdered()
    {
        var management = Managed(ManagementState.Renew);
        for (ulong i = 80; i >= 1; i--)
        {
            management = management.WithResult(new(i, CommandResult.Applied, "renewed", "text"));
        }
        Assert.AreEqual(ManagementState.MaxResults, management.Results.Length);
        Assert.AreEqual(17UL, management.Results[0].Sequence);
        Assert.AreEqual(80UL, management.Results[^1].Sequence);
        // A later result for the same sequence replaces the provisional one.
        management = management.WithResult(new(80, CommandResult.Failed, "timeout", "text"));
        Assert.AreEqual(ManagementState.MaxResults, management.Results.Length);
        Assert.AreEqual("timeout", management.Results.Single(r => r.Sequence == 80).Reason);
    }

    [TestMethod]
    public void UpdateNeedsItsOwnCapabilityAndAnotherForANewMajorVersion()
    {
        var update = Managed(ManagementState.Update);
        Assert.AreEqual(new ManagedCommand(1, "update", "", false, "2.10.0"), Verify(Program(1, "2.10.0"), update).Command);
        Assert.AreEqual(new ManagedCommand(1, "rollback", "", false, "2.8.0"), Verify(Program(1, "2.8.0", "rollback"), update).Command);

        // Neither renewals nor updates include the other.
        Assert.AreEqual("capability", Verify(Program(1, "2.10.0")).Reason);
        Assert.AreEqual("capability", Verify(Program(1, "2.8.0", "rollback")).Reason);
        Assert.AreEqual("capability", Verify(Renew(1), update).Reason);

        Assert.AreEqual(new CommandDecision(CommandVerdict.Rejected, 1, "capability"), Verify(Program(1, "3.0.0"), update));
        Assert.AreEqual("capability", Verify(Program(1, "3.0.0"), Managed(ManagementState.UpdateMajor)).Reason);
        Assert.AreEqual(CommandVerdict.Accepted,
            Verify(Program(1, "3.0.0"), Managed(ManagementState.Update, ManagementState.UpdateMajor)).Verdict);
    }

    [TestMethod]
    public async Task UpdateRunsOutsideTheReporterAndItsResultFollowsAfterTheRestart()
    {
        Pair(Managed(ManagementState.Renew, ManagementState.Update));
        _replies.Enqueue(Reply(Program(1, "2.10.0"), Renew(2)));
        var start = _clock.Now;
        var result = await NewReporter().CheckAsync(false, default);
        Assert.AreEqual("2.10.0", _updates.Started.Single().Command.Version);
        Assert.AreEqual(0, _actions.Count);
        Assert.AreEqual(1, _requests.Count);
        Assert.AreEqual(start.AddSeconds(5), result.Next);
        Assert.AreEqual(1UL, Saved().LastSequence);

        // The restarted reporter waits for the outcome. It sends nothing, because the
        // collector would take the consumed sequence without a result for a lost command.
        _clock.Now = result.Next;
        result = await NewReporter().CheckAsync(false, default);
        Assert.IsNull(result.Sent);
        Assert.AreEqual(_clock.Now.AddSeconds(5), result.Next);
        Assert.IsFalse((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(1, _requests.Count);
        Assert.AreEqual(1, _updates.Started.Count);

        _updates.Outcome = new(CommandResult.Applied, "updated");
        _clock.Now = result.Next;
        // The collector offers the later command again.
        _replies.Enqueue(Reply(Renew(2)));
        result = await NewReporter().CheckAsync(false, default);
        Assert.IsTrue(result.Sent);
        Assert.AreEqual(ManagedRequest.Report, _requests[1].Kind);
        Assert.AreEqual(new CommandResult(1, CommandResult.Applied, "updated", ManagedOutcome.Describe("updated")), _requests[1].Results.Single());
        Assert.AreEqual(2UL, _actions.Single().Sequence);
        Assert.IsNull(Saved().RunningUpdate);
    }

    [TestMethod]
    public async Task ManagementOffPreservesInFlightUpdateForTheSameKey()
    {
        Pair(Managed(ManagementState.Update));
        _replies.Enqueue(Reply(Program(1, "2.10.0")));
        var first = await NewReporter().CheckAsync(false, default);
        var running = Saved().RunningUpdate;
        Assert.IsNotNull(running);
        Assert.AreEqual(0, Manage(true));
        Assert.IsFalse(Saved().Enabled);
        Assert.AreEqual(running, Saved().RunningUpdate);

        _clock.Now = first.Next;
        var waiting = await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(_clock.Now.AddSeconds(5), waiting.Next);
        _clock.Now = waiting.Next;
        _updates.Outcome = new(CommandResult.Applied, "updated");
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(1, _requests.Count);
        Assert.IsNull(Saved().RunningUpdate);
        var result = new CommandResult(1, CommandResult.Applied, "updated", ManagedOutcome.Describe("updated"));
        Assert.AreEqual(result, Saved().Results.Single());
        Assert.AreEqual(0, Manage(false, "fam1." + PinnedKey, "y", "n", "y", "n", ""));

        _replies.Enqueue(Reply(Program(1, "2.10.0")));
        Assert.IsTrue((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(result, _requests[1].Results.Single());
        Assert.AreEqual(1UL, _requests[1].LastSequence);
        Assert.AreEqual(0, Saved().Results.Length);
        Assert.AreEqual(1, _updates.Started.Count);
        _clock.Now = Saved().NextPoll;
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual(0, _requests[^1].Results.Count);
    }

    [TestMethod]
    public async Task UpdateThatCannotStartFailsAndDoesNotCountAgainstTheLimit()
    {
        Pair(Managed(ManagementState.Update));
        _updates.Available = () => false;
        _replies.Enqueue(Reply(Program(1, "2.10.0")));
        await NewReporter().CheckAsync(false, default);
        Assert.AreEqual("unavailable", _requests[^1].Results.Single().Reason);
        Assert.IsNull(Saved().RunningUpdate);

        _updates.Available = () => throw new IOException();
        _replies.Enqueue(Reply(Program(2, "2.10.0")));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual("unavailable", _requests[^1].Results.Single(r => r.Sequence == 2).Reason);

        // The attempt that ran counts. Its rollback needs to wait for 10 minutes.
        _updates.Available = () => true;
        _updates.Outcome = new(CommandResult.Applied, "updated");
        _replies.Enqueue(Reply(Program(3, "2.10.0")));
        await NewReporter().CheckAsync(true, default);
        _replies.Enqueue(Reply(Program(4, "2.9.0", "rollback")));
        await NewReporter().CheckAsync(true, default);
        Assert.AreEqual("updated", _requests[^2].Results.Single(r => r.Sequence == 3).Reason);
        Assert.AreEqual("rate-limited", _requests[^1].Results.Single(r => r.Sequence == 4).Reason);
        _clock.Now = _clock.Now.AddMinutes(10);
        _replies.Enqueue(Reply(Program(5, "2.9.0", "rollback")));
        await NewReporter().CheckAsync(true, default);
        CollectionAssert.AreEqual(new[] { "update", "rollback" }, _updates.Started.Select(u => u.Command.Action).ToArray());
    }

    [TestMethod]
    public async Task DetachedUpdateLeavesItsOutcomeForTheReporter()
    {
        var updates = new DetachedHostUpdates(_root.FullName, _clock);
        var started = _clock.Now;
        Assert.IsNull(updates.Collect("id-1", started));
        ManagedActionRequest? seen = null;
        await updates.ServeAsync(request =>
        {
            seen = request;
            return Task.FromResult(new ManagedOutcome(CommandResult.Applied, "updated"));
        }, new StringReader("id-1\n{\"action\":\"update\",\"renewalId\":\"\",\"force\":false,\"version\":\"2.10.0\"}\n"));
        Assert.AreEqual(new ManagedActionRequest("update", "", false, "2.10.0"), seen);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Applied, "updated"), updates.Collect("id-1", started));

        // The outcome of another command, a damaged file and a process that never ends.
        Assert.IsNull(updates.Collect("id-2", started));
        File.WriteAllText(Path.Combine(_root.FullName, "update-outcome.json"), "{");
        Assert.IsNull(updates.Collect("id-1", started));
        _clock.Now = _clock.Now.AddHours(2);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "timeout"), updates.Collect("id-1", started));
        Assert.AreEqual(1, await updates.ServeAsync(null, new StringReader("")));
    }

    [TestMethod]
    public void ReporterUnitStaysRestrictedAndActionUnitKeepsHardening()
    {
        var restricted = Lines(ReporterService.LinuxUnit("/opt/fastacme/wacs"));
        var open = Lines(ReporterService.ActionServiceUnit("/opt/fastacme/wacs"));
        CollectionAssert.Contains(restricted, "ExecStart=/opt/fastacme/wacs --collector run");
        CollectionAssert.Contains(open, "ExecStart=/opt/fastacme/wacs --collector act --spool");
        CollectionAssert.Contains(open, "Type=oneshot");
        CollectionAssert.Contains(open, "TimeoutStartSec=45min");
        string[] common =
        [
            "ProtectKernelTunables=true", "ProtectKernelModules=true",
            "ProtectKernelLogs=true", "ProtectControlGroups=true", "ProtectClock=true", "ProtectHostname=true",
            "RestrictRealtime=true", "RestrictSUIDSGID=true", "LockPersonality=true", "RestrictNamespaces=true",
            "SystemCallArchitectures=native", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK"
        ];
        string[] reportingOnly =
        [
            "UMask=0077", "NoNewPrivileges=true", "PrivateTmp=true", "ProtectSystem=strict",
            "ReadWritePaths=/var/lib/fastacme-reporter", "ProtectHome=true", "PrivateDevices=true",
            "ProtectProc=invisible", "ProcSubset=pid", "SystemCallFilter=@system-service",
            "CapabilityBoundingSet=CAP_DAC_READ_SEARCH"
        ];
        foreach (var line in common)
        {
            CollectionAssert.Contains(restricted, line);
            CollectionAssert.Contains(open, line);
        }
        foreach (var line in reportingOnly)
        {
            CollectionAssert.Contains(restricted, line);
            CollectionAssert.DoesNotContain(open, line);
        }
        Assert.IsFalse(restricted.Concat(open).Any(line => line.StartsWith("MemoryDenyWriteExecute", StringComparison.Ordinal)));
        // No directive appears twice.
        foreach (var unit in new[] { restricted, open })
        {
            var directives = unit.Where(line => line.Contains('=')).ToArray();
            Assert.AreEqual(directives.Length, directives.Distinct().Count());
        }
        Assert.ThrowsExactly<ArgumentException>(() => ReporterService.ActionServiceUnit("/opt/evil\nExecStart=/bin/true"));

        // The path unit watches the spool file that the reporter writes.
        var path = Lines(ReporterService.ActionPathUnit());
        CollectionAssert.Contains(path, "PathExists=/var/lib/fastacme-reporter/spool/command.json");
        CollectionAssert.Contains(path, "Unit=fastacme-action.service");
    }

    [TestMethod]
    public void ServiceUnitsOfThePreviousReleaseCanBeReplaced()
    {
        const string executable = "/opt/fastacme/wacs";
        var directory = Path.GetDirectoryName(executable);
        var previous = $"""
            [Unit]
            Description=FastACME Reporter
            After=network-online.target
            Wants=network-online.target

            [Service]
            Type=simple
            WorkingDirectory={directory}
            ExecStart=/opt/fastacme/wacs --collector run
            Restart=on-failure
            RestartSec=60
            UMask=0077
            NoNewPrivileges=true
            PrivateTmp=true
            ProtectSystem=strict
            ReadWritePaths=/var/lib/fastacme-reporter

            [Install]
            WantedBy=multi-user.target

            """.ReplaceLineEndings("\n");
        var previousOpen = string.Join('\n', previous.Split('\n').Where(line => line is not ("UMask=0077" or
            "NoNewPrivileges=true" or "PrivateTmp=true" or "ProtectSystem=strict" or "ReadWritePaths=/var/lib/fastacme-reporter")));
        Assert.IsTrue(ReporterService.KnownLinuxUnit(previous, executable));
        Assert.IsTrue(ReporterService.KnownLinuxUnit(previousOpen, executable));
        foreach (var legacy in new[] { previous, previousOpen })
        {
            var crossBuilt = legacy[..^1].Replace("\n", "\r\n", StringComparison.Ordinal) + "\n";
            Assert.IsTrue(ReporterService.KnownLinuxUnit(crossBuilt, executable));
            Assert.IsFalse(ReporterService.KnownLinuxUnit(crossBuilt.Replace("RestartSec=60", "RestartSec=5"), executable));
        }
        Assert.IsFalse(ReporterService.LinuxUnit(executable).Contains('\r'));
        Assert.IsFalse(ReporterService.ActionServiceUnit(executable).Contains('\r'));
        Assert.IsFalse(ReporterService.ActionPathUnit().Contains('\r'));
        Assert.IsTrue(ReporterService.KnownLinuxUnit(ReporterService.LinuxUnit(executable), executable));
        Assert.IsFalse(ReporterService.KnownLinuxUnit(ReporterService.ActionServiceUnit(executable), executable));
        // A unit changed by someone else is left alone.
        Assert.IsFalse(ReporterService.KnownLinuxUnit(previous.Replace("RestartSec=60", "RestartSec=5"), executable));
        Assert.IsFalse(ReporterService.KnownLinuxUnit(previous, "/usr/local/bin/wacs"));
        Assert.IsFalse(ReporterService.KnownLinuxUnit(null, executable));
    }

    [TestMethod]
    public void WindowsServiceHoldsOnlyThePrivilegesOfItsOptIn()
    {
        CollectionAssert.AreEqual(new[] { "SeChangeNotifyPrivilege" }, ReporterService.WindowsPrivileges(false));
        var renewal = ReporterService.WindowsPrivileges(true);
        CollectionAssert.IsSubsetOf(ReporterService.WindowsPrivileges(false), renewal);
        CollectionAssert.AreEquivalent(new[] { "SeChangeNotifyPrivilege", "SeImpersonatePrivilege", "SeBackupPrivilege",
            "SeRestorePrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege" }, renewal);
        Assert.IsFalse(renewal.Contains("SeDebugPrivilege") || renewal.Contains("SeTcbPrivilege"));
    }

    private static string[] Lines(string unit) => unit.ReplaceLineEndings("\n").Split('\n');

    [TestMethod]
    public async Task ManageCommandNeedsAPairingAndRejectsUnknownArguments()
    {
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "manage", "--data", _root.FullName]));
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "manage", "--key", "fam1.x"]));
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "once", "--off", "--data", _root.FullName]));
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "act", "--data", _root.FullName]));
        Assert.IsFalse(Store.Configured);
    }

    [TestMethod]
    public async Task ActionProcessExchangesOnlyKnownCodes()
    {
        Assert.AreEqual(new ManagedOutcome(CommandResult.Applied, "renewed"),
            ActionProcess.Parse("log line\n{\"status\":\"applied\",\"reason\":\"renewed\"}\n"));
        foreach (var output in new[] { "", "renewed", "{\"status\":\"applied\",\"reason\":\"renewal-failed\"}",
            "{\"status\":\"applied\",\"reason\":\"anything\"}", "{\"status\":\"applied\"}",
            "{\"status\":\"applied\",\"reason\":\"renewed\"}\ntrailing" })
        {
            Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "interrupted"), ActionProcess.Parse(output), output);
        }

        // The action process is this executable with constant arguments, whatever the command says.
        var path = Path.Combine(Path.GetTempPath(), OperatingSystem.IsWindows() ? "wacs.exe" : "wacs");
        var start = ActionProcess.StartInfo(path)!;
        Assert.AreEqual(path, start.FileName);
        CollectionAssert.AreEqual(new[] { "--collector", "act" }, start.ArgumentList.ToArray());
        Assert.IsFalse(start.UseShellExecute);
        Assert.IsNull(ActionProcess.StartInfo(null));
        Assert.IsNull(ActionProcess.StartInfo("wacs"));
        Assert.IsNull(ActionProcess.StartInfo(Path.Combine(Path.GetTempPath(), "dotnet")));

        ManagedActionRequest? seen = null;
        var output1 = new StringWriter();
        var code = await ActionProcess.ServeAsync(request =>
        {
            seen = request;
            return Task.FromResult(new ManagedOutcome(CommandResult.Applied, "not-due"));
        }, new StringReader("{\"action\":\"renew\",\"renewalId\":\"renewal-1\",\"force\":true}\n"), output1);
        Assert.AreEqual(0, code);
        Assert.AreEqual(new ManagedActionRequest("renew", "renewal-1", true), seen);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Applied, "not-due"), ActionProcess.Parse(output1.ToString()));

        // Errors from the renewal code never reach the output.
        var failed = new StringWriter();
        Assert.AreEqual(1, await ActionProcess.ServeAsync(_ => throw new InvalidOperationException("secret-detail"),
            new StringReader("{\"action\":\"renew\",\"renewalId\":\"renewal-1\",\"force\":false}"), failed));
        Assert.IsFalse(failed.ToString().Contains("secret-detail"));
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "renewal-failed"), ActionProcess.Parse(failed.ToString()));

        // Anything but a renewal with an ID or an update with a version is refused before the handler runs.
        foreach (var input in new[] { "", "{\"action\":\"shell\",\"renewalId\":\"x\",\"force\":false}",
            "{\"action\":\"renew\",\"renewalId\":\"\",\"force\":false}", "{\"action\":\"update\",\"renewalId\":\"\",\"force\":false}" })
        {
            var refused = new StringWriter();
            await ActionProcess.ServeAsync(_ => throw new AssertFailedException("handler must not run"),
                new StringReader(input), refused);
            Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "unavailable"), ActionProcess.Parse(refused.ToString()), input);
        }
    }

    [TestMethod]
    public void ReplyBodyIsParsedWithFixedLimits()
    {
        static CollectorReply? Parse(string json) => CollectorReply.Parse(Encoding.UTF8.GetBytes(json));
        var payload = Base64Url.EncodeToString("{}"u8);
        var signature = Base64Url.EncodeToString(new byte[64]);
        var command = $"{{\"payload\":\"{payload}\",\"signature\":\"{signature}\"}}";

        // Properties that this version does not know are ignored.
        var reply = Parse($"{{\"status\":\"ok\",\"commands\":[{command}],\"later\":{{\"added\":true}}}}");
        Assert.IsNotNull(reply);
        Assert.AreEqual(1, reply.Commands.Count);
        Assert.AreEqual(0, Parse("{\"status\":\"ok\"}")!.Commands.Count);

        foreach (var invalid in new[]
        {
            "", "[]", "{}", "{\"status\":\"accepted\"}", "{\"status\":\"OK\"}", "{\"status\":7}", "{\"status\":\"ok\"} {}",
            "{\"status\":\"ok\",\"status\":\"ok\"}",
            "{\"status\":\"ok\",\"commands\":{}}",
            "{\"status\":\"ok\",\"commands\":[7]}",
            $"{{\"commands\":[{command}]}}",
            $"{{\"status\":\"ok\",\"commands\":[{{\"payload\":\"{payload}\"}}]}}",
            $"{{\"status\":\"ok\",\"commands\":[{{\"payload\":\"{payload}=\",\"signature\":\"{signature}\"}}]}}",
            $"{{\"status\":\"ok\",\"commands\":[{{\"payload\":\"{payload}\",\"signature\":\"{signature[..^2]}\"}}]}}",
            $"{{\"status\":\"ok\",\"commands\":[{{\"payload\":\"\",\"signature\":\"{signature}\"}}]}}",
            $"{{\"status\":\"ok\",\"commands\":[{string.Join(",", Enumerable.Repeat(command, CollectorReply.MaxCommands + 1))}]}}",
            $"{{\"status\":\"ok\",\"commands\":[{{\"payload\":\"{Base64Url.EncodeToString(new byte[CollectorReply.MaxPayload + 1])}\",\"signature\":\"{signature}\"}}]}}",
        })
        {
            Assert.IsNull(Parse(invalid), invalid);
        }
        Assert.AreEqual(CollectorReply.MaxCommands,
            Parse($"{{\"status\":\"ok\",\"commands\":[{string.Join(",", Enumerable.Repeat(command, CollectorReply.MaxCommands))}]}}")!.Commands.Count);

        // A refusal carries a reason code and no commands. Codes this version does not know stay visible.
        Assert.AreEqual("clock", Parse("{\"status\":\"rejected\",\"commands\":[],\"reason\":\"clock\"}")!.Reason);
        Assert.AreEqual("later-code", Parse("{\"status\":\"rejected\",\"reason\":\"later-code\"}")!.Reason);
        Assert.AreEqual("unknown", Parse("{\"status\":\"rejected\",\"reason\":\"Not a code\"}")!.Reason);
        Assert.AreEqual("unknown", Parse("{\"status\":\"rejected\"}")!.Reason);
        Assert.IsFalse(reply.Rejected);
        Assert.AreEqual("key", Parse("{\"status\":\"ok\",\"reportingKey\":\"key\"}")!.ReportingKey);
        foreach (var invalid in new[]
        {
            $"{{\"status\":\"rejected\",\"commands\":[{command}],\"reason\":\"clock\"}}",
            "{\"status\":\"rejected\",\"reason\":7}",
            "{\"status\":\"rejected\",\"reason\":\"clock\",\"reason\":\"stale\"}",
            "{\"status\":\"rejected\",\"reason\":\"clock\",\"reportingKey\":\"key\"}",
            "{\"status\":\"ok\",\"reportingKey\":7}",
        })
        {
            Assert.IsNull(Parse(invalid), invalid);
        }
    }
}

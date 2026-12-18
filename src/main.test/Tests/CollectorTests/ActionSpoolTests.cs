using FastACME.Reporting;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

/// <summary>
/// The hand-over of signed commands from the reporter to the separate action service,
/// with temporary folders in place of the machine paths.
/// </summary>
[TestClass]
public sealed class ActionSpoolTests
{
    private static readonly string ClientId = Base64Url.EncodeToString(new byte[16]);
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private readonly ECDsa _management = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly List<ManagedActionRequest> _requests = [];
    private readonly StringWriter _log = new();
    private ManagedOutcome _outcome = new(CommandResult.Applied, "renewed");

    [TestCleanup]
    public void Cleanup()
    {
        _management.Dispose();
        _root.Delete(true);
    }

    private string Spool => Path.Combine(_root.FullName, "reporter", "spool");
    private string PinPath => Path.Combine(_root.FullName, "etc", "management.json");
    private string StateFolder => Path.Combine(_root.FullName, "action");

    private ActionSpool NewSpool(TimeSpan? claim = null) =>
        new(Spool, PinPath, StateFolder, TimeProvider.System, _ => true)
        {
            PollDelay = TimeSpan.FromMilliseconds(20),
            ClaimTimeout = claim ?? TimeSpan.FromSeconds(30),
            OutcomeTimeout = TimeSpan.FromSeconds(30)
        };

    private string PinnedKey => Base64Url.EncodeToString(_management.ExportSubjectPublicKeyInfo());

    private void Pin(params string[] capabilities) =>
        NewSpool().SavePin(new ActionPin(PinnedKey, capabilities.Length == 0 ? [ManagementState.Renew] : capabilities, ClientId));

    private SignedCommand Renew(ulong sequence, string renewalId = "renewal-1", ECDsa? key = null)
    {
        var now = DateTimeOffset.UtcNow;
        var payload = Encoding.UTF8.GetBytes(
            $"{{\"v\":1,\"clientId\":\"{ClientId}\",\"sequence\":{sequence}," +
            $"\"issuedAt\":\"{now.AddMinutes(-1):yyyy-MM-ddTHH:mm:ssZ}\"," +
            $"\"expiresAt\":\"{now.AddHours(1):yyyy-MM-ddTHH:mm:ssZ}\"," +
            $"\"action\":\"renew\",\"renewalId\":\"{renewalId}\",\"force\":false}}");
        return new(payload, ReportCommand.Sign(key ?? _management, payload));
    }

    private Task<ManagedOutcome> Handler(ManagedActionRequest request)
    {
        _requests.Add(request);
        return Task.FromResult(_outcome);
    }

    // The reporter spools the command. The action service takes it once the file appears.
    private async Task<ManagedOutcome> ExchangeAsync(SignedCommand signed)
    {
        var spool = NewSpool();
        var reporter = spool.RunAsync(new ManagedCommand(1, ManagementState.Renew, "renewal-1", false), signed, default);
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (!File.Exists(spool.PendingPath) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(10);
        }
        await NewSpool().ServeAsync(Handler, _log);
        return await reporter;
    }

    [TestMethod]
    public async Task RunningReporterFollowsChangesToTheActionService()
    {
        var route = ActionRoute.Direct;
        var calls = new List<string>();
        var run = CollectorCommand.RouteActions(() => route,
            (_, _, _) => { calls.Add("queue"); return Task.FromResult(_outcome); },
            (_, _, _) => { calls.Add("direct"); return Task.FromResult(_outcome); });

        var command = new ManagedCommand(1, ManagementState.Renew, "renewal-1", false);
        var signed = Renew(1);
        await run(command, signed, default);
        route = ActionRoute.Queued;
        await run(command, signed, default);
        route = ActionRoute.Unavailable;
        var unavailable = await run(command, signed, default);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "unavailable"), unavailable);
        Assert.IsFalse(unavailable.Started);
        route = ActionRoute.Direct;
        await run(command, signed, default);

        CollectionAssert.AreEqual(new[] { "direct", "queue", "direct" }, calls);
    }

    [TestMethod]
    public async Task SpooledCommandRunsInTheActionServiceAndReturnsItsOutcome()
    {
        Pin();
        var outcome = await ExchangeAsync(Renew(1));
        Assert.AreEqual(new ManagedOutcome(CommandResult.Applied, "renewed"), outcome);
        Assert.AreEqual(new ManagedActionRequest(ManagementState.Renew, "renewal-1", false), _requests[0]);
        Assert.IsFalse(Directory.EnumerateFiles(Spool).GetEnumerator().MoveNext());
    }

    [TestMethod]
    public async Task ActionServiceRejectsACommandThatDoesNotMatchThePin()
    {
        Pin();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "unavailable"), await ExchangeAsync(Renew(1, key: other)));
        var changed = Renew(2);
        changed.Payload[^3] ^= 1;
        Assert.AreEqual("unavailable", (await ExchangeAsync(changed)).Reason);
        Assert.AreEqual(0, _requests.Count);
        StringAssert.Contains(_log.ToString(), "action command discarded reason=signature");
    }

    [TestMethod]
    public async Task ActionServiceRunsNothingWithoutAPinOrTheCapability()
    {
        // Removing a pin that was never saved changes nothing.
        NewSpool().SavePin(null);
        Assert.AreEqual("unavailable", (await ExchangeAsync(Renew(1))).Reason);
        Pin("none");
        Assert.AreEqual(new ManagedOutcome(CommandResult.Rejected, CommandVerifier.Capability), await ExchangeAsync(Renew(2)));
        NewSpool().SavePin(null);
        Assert.IsFalse(File.Exists(PinPath));
        Assert.AreEqual("unavailable", (await ExchangeAsync(Renew(3))).Reason);
        Assert.AreEqual(0, _requests.Count);
    }

    [TestMethod]
    public async Task ActionServiceKeepsItsOwnSequenceAndAttemptLimits()
    {
        Pin();
        Assert.AreEqual("renewed", (await ExchangeAsync(Renew(5))).Reason);
        // A command the reporter offers again, or an older one, is discarded.
        Assert.AreEqual("unavailable", (await ExchangeAsync(Renew(5))).Reason);
        Assert.AreEqual("unavailable", (await ExchangeAsync(Renew(4, "renewal-2"))).Reason);
        StringAssert.Contains(_log.ToString(), "reason=sequence");
        // The attempt limit applies in the action service, whatever the reporter decided.
        Assert.AreEqual("rate-limited", (await ExchangeAsync(Renew(6))).Reason);
        Assert.AreEqual("renewed", (await ExchangeAsync(Renew(7, "renewal-2"))).Reason);
        Assert.AreEqual(2, _requests.Count);

        // A busy renewal never started and does not count.
        _outcome = new(CommandResult.Failed, "busy");
        Assert.AreEqual("busy", (await ExchangeAsync(Renew(8, "renewal-3"))).Reason);
        _outcome = new(CommandResult.Applied, "renewed");
        Assert.AreEqual("renewed", (await ExchangeAsync(Renew(9, "renewal-3"))).Reason);
    }

    [TestMethod]
    public async Task CommandThatNobodyTakesFailsAsUnavailable()
    {
        Pin();
        var spool = NewSpool(TimeSpan.FromMilliseconds(200));
        var outcome = await spool.RunAsync(new ManagedCommand(1, ManagementState.Renew, "renewal-1", false), Renew(1), default);
        Assert.AreEqual(new ManagedOutcome(CommandResult.Failed, "unavailable"), outcome);
        Assert.IsFalse(File.Exists(spool.PendingPath));
        // With nothing in the spool, the action service does nothing.
        Assert.AreEqual(0, await NewSpool().ServeAsync(Handler, _log));
        Assert.AreEqual(0, _requests.Count);
    }

    [TestMethod]
    public void PinThatOthersCanChangeIsIgnored()
    {
        Pin();
        Assert.IsNotNull(NewSpool().ReadPin());
        if (!OperatingSystem.IsWindows())
        {
            // Owned by another account.
            Assert.IsNull(new ActionSpool(Spool, PinPath, StateFolder, TimeProvider.System, _ => false).ReadPin());
            // Writable by the group.
            File.SetUnixFileMode(PinPath, File.GetUnixFileMode(PinPath) | UnixFileMode.GroupWrite);
            Assert.IsNull(NewSpool().ReadPin());
        }
        File.WriteAllText(PinPath, "{}");
        Assert.IsNull(NewSpool().ReadPin());
    }
}

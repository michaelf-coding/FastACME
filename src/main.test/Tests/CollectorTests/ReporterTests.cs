using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Buffers.Text;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

[TestClass]
public sealed class ReporterTests
{
    [TestMethod]
    [DataRow(true, null, "refresh")]
    [DataRow(true, "", "refresh")]
    [DataRow(true, "n", "refresh")]
    [DataRow(true, "yes", "refresh,install")]
    [DataRow(false, "yes", "")]
    public void PairingRefreshesOnlyMachineServicesAndRequiresConsentToInstall(bool machine, string? input, string expected)
    {
        var calls = new System.Collections.Generic.List<string>();
        using var reader = input == null ? null : new StringReader(input);
        Assert.AreEqual(0, CollectorCommand.FinishPairing(machine, reader, TextWriter.Null, command =>
        {
            calls.Add(command);
            return 0;
        }));
        Assert.AreEqual(expected, string.Join(",", calls));
    }

    [TestMethod]
    public void RefreshFailureDoesNotStartTheService()
    {
        using var reader = new StringReader("yes");
        string? last = null;
        Assert.AreEqual(1, CollectorCommand.FinishPairing(true, reader, TextWriter.Null, command =>
        {
            last = command;
            throw new IOException();
        }));
        Assert.AreEqual("refresh", last);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = new(2026, 2, 1, 3, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private readonly Clock _clock = new();
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private readonly CollectorTarget _target = new("192.0.2.1", 5050, "pin", "synthetic", "private-test-key");
    private bool _ack;
    private string? _reason, _announced;
    private string? _token;
    private int _calls;
    private int _count;
    private byte[]? _key;

    private ReporterStore Store => new(_root.FullName);

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    private Reporter NewReporter() => new(Store, () => [], (target, key, token, version, snapshot, ct) =>
    {
        _calls++;
        _count = snapshot.Count;
        _token = token;
        _key = (byte[])key.Clone();
        return Task.FromResult(new ReportOutcome(_ack, _ack ? null : _reason, _ack ? _announced : null));
    }, _clock, log: new ReporterLog(Store.Root, _clock));

    [TestMethod]
    public async Task InitialEmptyReportRequiresAcknowledgmentAndNeverPersistsEnrollmentToken()
    {
        Assert.IsFalse(await NewReporter().EnrollAsync(_target, "one-time-value", default));
        Assert.IsFalse(Store.Configured);
        _ack = true;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "one-time-value", default));
        Assert.AreEqual(2, _calls);
        Assert.AreEqual(0, _count);
        Assert.AreEqual("one-time-value", _token);
        using var state = Store.Read();
        using var key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(state.PrivateKey, out var consumed);
        Assert.AreEqual(256, key.KeySize);
        Assert.AreEqual(state.PrivateKey.Length, consumed);
        Assert.AreEqual(_target, state.Target);
        var raw = File.ReadAllBytes(Store.StatePath);
        Assert.IsTrue(raw.AsSpan().IndexOf("one-time-value"u8) < 0);
        if (OperatingSystem.IsWindows())
        {
            Assert.IsTrue(new DirectoryInfo(Store.Root).GetAccessControl().AreAccessRulesProtected);
            Assert.IsTrue(raw.AsSpan().IndexOf("private-test-key"u8) < 0);
            Assert.IsTrue(raw.AsSpan().IndexOf(state.PrivateKey) < 0);
        }
        else
        {
            const UnixFileMode file = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            Assert.AreEqual(file | UnixFileMode.UserExecute, File.GetUnixFileMode(Store.Root));
            Assert.AreEqual(file, File.GetUnixFileMode(Store.StatePath));
        }
    }

    [TestMethod]
    public async Task UnansweredReportWithRenewalResultsIsRepeatedWithoutThem()
    {
        var row = new CertificateStatus("example.com", _clock.Now.AddDays(20), "RSA 2048", "http-01")
        {
            RenewalId = "renewal-1",
            LastRenewal = new(_clock.Now.AddHours(-1), "failed", 2)
        };
        var sent = new System.Collections.Generic.List<bool>();
        bool acceptResults = false;
        Reporter Create() => new(Store, () => [row], (target, key, token, version, snapshot, ct) =>
        {
            bool carried = snapshot.Any(r => r.LastRenewal != null);
            sent.Add(carried);
            return Task.FromResult(new ReportOutcome(token != null || !carried || acceptResults));
        }, _clock, log: new ReporterLog(Store.Root, _clock));

        Assert.IsTrue(await Create().EnrollAsync(_target, "one-time-value", default));
        Assert.IsFalse(sent[^1], "pairing sends no renewal results");

        sent.Clear();
        Assert.IsTrue((await Create().CheckAsync(true, default)).Sent);
        CollectionAssert.AreEqual(new[] { true, false }, sent);
        using (var state = Store.Read())
        {
            Assert.AreEqual(_clock.Now.AddDays(7), state.RenewalResultsRetryAt);
        }
        StringAssert.Contains(Log, "renewal results left out for 7 days reason=not-accepted");

        sent.Clear();
        Assert.IsTrue((await Create().CheckAsync(true, default)).Sent);
        CollectionAssert.AreEqual(new[] { false }, sent);

        _clock.Now = _clock.Now.AddDays(7);
        acceptResults = true;
        sent.Clear();
        Assert.IsTrue((await Create().CheckAsync(true, default)).Sent);
        CollectionAssert.AreEqual(new[] { true }, sent);
        using (var state = Store.Read())
        {
            Assert.IsNull(state.RenewalResultsRetryAt);
        }
    }

    private string Log => File.ReadAllText(Path.Combine(Store.Root, ReporterLog.FileName));

    private string Pin()
    {
        using var state = Store.Read();
        return state.Target.Pin;
    }

    [TestMethod]
    public async Task RefusalReasonIsLoggedAndCountsAsNoAcknowledgement()
    {
        _reason = "expired";
        Assert.IsFalse(await NewReporter().EnrollAsync(_target, "one-time-value", default));
        Assert.IsFalse(Store.Configured);
        StringAssert.Contains(Log, "pairing failed protocol=1 reason=expired");

        _ack = true;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "one-time-value", default));
        _ack = false;
        _reason = "stale";
        var result = await NewReporter().CheckAsync(true, default);
        Assert.IsFalse(result.Sent);
        Assert.AreEqual(_clock.Now.AddHours(1), result.Next);
        StringAssert.Contains(Log, "report sent protocol=1 result=rejected reason=stale");
    }

    [TestMethod]
    public async Task AnnouncedReportingKeyIsPinnedOnlyWhenValid()
    {
        using var rotated = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        string announced = Base64Url.EncodeToString(rotated.ExportSubjectPublicKeyInfo());
        _ack = true;
        _announced = announced;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "one-time-value", default));
        Assert.AreEqual(announced, Pin());
        StringAssert.Contains(Log, "reporting key updated sha256=");

        // A key that is not a P-256 public key is ignored and the pin stays.
        foreach (var invalid in new[] { "pin", Base64Url.EncodeToString(new byte[91]), announced + "A" })
        {
            _announced = invalid;
            Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
            Assert.AreEqual(announced, Pin());
        }
        StringAssert.Contains(Log, "reporting key ignored reason=invalid");

        // An announcement without an acknowledgement changes nothing.
        using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        _announced = Base64Url.EncodeToString(other.ExportSubjectPublicKeyInfo());
        _ack = false;
        Assert.IsFalse((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(announced, Pin());
    }

    [TestMethod]
    public async Task FailedReplacementKeepsExistingIdentityAndSchedule()
    {
        _ack = true;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "original", default));
        var saved = File.ReadAllBytes(Store.StatePath);
        _ack = false;
        Assert.IsFalse(await NewReporter().EnrollAsync(_target with { Port = 9999 }, "replacement", default));
        CollectionAssert.AreEqual(saved, File.ReadAllBytes(Store.StatePath));
    }

    [TestMethod]
    public async Task FreshWorkerHonorsDailyAndHourlyDeadlinesAndReusesEnrolledKey()
    {
        _ack = true;
        var original = _clock.Now;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "single-use", default));
        var enrolled = _key;
        _clock.Now = original.AddHours(24).AddSeconds(-1);
        Assert.IsNull((await NewReporter().CheckAsync(false, default)).Sent);
        Assert.AreEqual(1, _calls);
        _clock.Now = original.AddHours(24);
        _ack = false;
        var failure = await NewReporter().CheckAsync(false, default);
        Assert.IsFalse(failure.Sent);
        Assert.AreEqual(_clock.Now.AddHours(1), failure.Next);
        Assert.IsNull(_token);
        CollectionAssert.AreEqual(enrolled, _key);
        using var state = Store.Read();
        Assert.AreEqual(original, state.LastSuccess);
        Assert.IsNull((await NewReporter().CheckAsync(false, default)).Sent);
        _clock.Now = failure.Next;
        _ack = true;
        var recovery = await NewReporter().CheckAsync(false, default);
        Assert.IsTrue(recovery.Sent);
        Assert.AreEqual(_clock.Now.AddHours(24), recovery.Next);
        Assert.AreEqual(3, _calls);
        Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(4, _calls);
    }

    [TestMethod]
    public async Task CompetingReportCannotReplaceOrBypassExistingLease()
    {
        _ack = true;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "secret", default));
        using (Store.Acquire())
        {
            await Assert.ThrowsAsync<IOException>(() => NewReporter().CheckAsync(true, default));
        }
        Assert.AreEqual(1, _calls);
        Assert.IsTrue((await NewReporter().CheckAsync(true, default)).Sent);
        Assert.AreEqual(2, _calls);
    }

    [TestMethod]
    public async Task CanceledAttemptAndUnreadableSnapshotDoNotSend()
    {
        var canceled = new CancellationToken(canceled: true);
        await Assert.ThrowsExactlyAsync<OperationCanceledException>(() =>
            NewReporter().EnrollAsync(_target, "secret", canceled));
        Assert.IsFalse(Store.Configured);
        var reporter = new Reporter(Store, () => throw new IOException(),
            (_, _, _, _, _, _) => { _calls++; return Task.FromResult(new ReportOutcome(true)); }, _clock);
        Assert.IsFalse(await reporter.EnrollAsync(_target, "secret", default));
        Assert.AreEqual(0, _calls);
        Assert.IsFalse(Store.Configured);
    }

    [TestMethod]
    public async Task SnapshotFailureIsLoggedWithoutClaimingAnUnansweredReport()
    {
        _ack = true;
        Assert.IsTrue(await NewReporter().EnrollAsync(_target, "one-time-value", default));
        _calls = 0;
        var reporter = new Reporter(Store, () => throw new IOException("private fixture detail"),
            (_, _, _, _, _, _) => { _calls++; return Task.FromResult(new ReportOutcome(true)); },
            _clock, log: new ReporterLog(Store.Root, _clock));

        var result = await reporter.CheckAsync(true, default);
        Assert.IsFalse(result.Sent);
        Assert.AreEqual(_clock.Now.AddHours(1), result.Next);
        Assert.AreEqual(0, _calls);
        StringAssert.Contains(Log, "report failed protocol=1 reason=snapshot-unavailable");
        Assert.IsFalse(Log.Contains("report sent", StringComparison.Ordinal));
        Assert.IsFalse(Log.Contains("no-acknowledgement", StringComparison.Ordinal));
        Assert.IsFalse(Log.Contains("private fixture detail", StringComparison.Ordinal));
    }

    [TestMethod]
    public void SystemdUnitDoesNotEmbedSecretsOrAcceptInjectedOptions()
    {
        var unit = ReporterService.LinuxUnit("/opt/fastacme/wacs");
        StringAssert.Contains(unit, "ExecStart=/opt/fastacme/wacs --collector run");
        StringAssert.Contains(unit, "ProtectSystem=strict");
        StringAssert.Contains(unit, "ReadWritePaths=/var/lib/fastacme-reporter");
        Assert.ThrowsExactly<ArgumentException>(() => ReporterService.LinuxUnit("/opt/%n/wacs"));
        Assert.ThrowsExactly<ArgumentException>(() => ReporterService.LinuxUnit("/opt/evil\nExecStart=/bin/true"));
    }

    [TestMethod]
    public async Task IsolatedCommandsCannotManageMachineServiceOrAcceptSecretArguments()
    {
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "install", "--data", _root.FullName]));
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "setup", "--key", "fake"]));
        Assert.AreEqual(1, await CollectorCommand.ExecuteAsync(["--collector", "once", "--data", _root.FullName]));
        Assert.IsFalse(Directory.Exists(Store.Root));
    }
}

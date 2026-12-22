using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

[TestClass]
public sealed class ReporterServiceUpdateTests
{
    private const string Executable = "/opt/fastacme/wacs";
    private const string Reporter = "fastacme-reporter.service";
    private const string Watcher = "fastacme-action.path";
    private const string Action = "fastacme-action.service";
    private static readonly ActionPin Pin = new("synthetic", ["renew"], "client");
    private readonly DirectoryInfo _units = Directory.CreateTempSubdirectory();
    private readonly List<string> _calls = [];
    private readonly HashSet<string> _enabled = [];
    private readonly HashSet<string> _active = [];

    [TestCleanup]
    public void Cleanup() => _units.Delete(true);

    private ActionPin? _pin;
    private ReporterService.Systemd Systemd => new(_units.FullName, Executable, _ => true, pin => _pin = pin, () => _pin != null, Run);

    private (bool Success, string Output) Run(string[] args)
    {
        _calls.Add(string.Join(' ', args));
        var name = args[^1];
        switch (args[0])
        {
            case "is-active": return _active.Contains(name) ? (true, "active") : (false, "inactive");
            case "is-enabled": return _enabled.Contains(name) ? (true, "enabled") : (false, "disabled");
            case "enable":
                _enabled.Add(name);
                if (args.Contains("--now"))
                {
                    _active.Add(name);
                }
                break;
            case "disable":
                _enabled.Remove(name);
                if (args.Contains("--now"))
                {
                    _active.Remove(name);
                }
                break;
            case "stop": _active.Remove(name); break;
            case "start": _active.Add(name); break;
            case "daemon-reload": break;
            default: throw new InvalidOperationException(_calls[^1]);
        }
        return (true, "");
    }

    [TestMethod]
    public void RefreshingDisabledActionUnitsDoesNotEnableOrStartTheQueue()
    {
        var systemd = Systemd;
        File.WriteAllText(systemd.UnitFile(Watcher), ReporterService.ActionPathUnit());
        File.WriteAllText(systemd.UnitFile(Action), "previous unit");

        Assert.IsFalse(ReporterService.SyncActionService(Pin, systemd));

        Assert.AreEqual(ReporterService.ActionServiceUnit(Executable), File.ReadAllText(systemd.UnitFile(Action)));
        CollectionAssert.AreEqual(new[] { "daemon-reload" }, _calls);
    }

    [TestMethod]
    [DataRow(false, false, false, false)]
    [DataRow(true, true, true, true)]
    [DataRow(true, false, false, true)]
    [DataRow(false, true, true, false)]
    public async Task UpdateAndRestoreKeepEnabledAndActiveIndependent(
        bool enableReporter, bool runReporter, bool enableWatcher, bool runWatcher)
    {
        var systemd = Systemd;
        var previous = ReporterService.PreviousLinuxUnits(Executable)[0];
        File.WriteAllText(systemd.UnitFile(Reporter), previous);
        File.WriteAllText(systemd.UnitFile(Watcher), ReporterService.ActionPathUnit());
        File.WriteAllText(systemd.UnitFile(Action), "previous action");
        if (enableReporter) _enabled.Add(Reporter);
        if (runReporter) _active.Add(Reporter);
        if (enableWatcher) _enabled.Add(Watcher);
        if (runWatcher) _active.Add(Watcher);
        var enabled = _enabled.ToArray();
        var active = _active.ToArray();

        var saved = ReporterService.CaptureForUpdate(systemd);
        CollectionAssert.AreEquivalent(active, saved.Running.ToArray());
        CollectionAssert.AreEquivalent(enabled, saved.Enabled!.ToArray());
        Assert.IsTrue(_calls.All(c => c.StartsWith("is-", StringComparison.Ordinal)));
        ReporterService.StopForUpdate(systemd);
        Assert.IsEmpty(_active);
        ReporterService.ManageLinux("refresh", Pin, systemd, updating: true);
        Assert.AreEqual(ReporterService.LinuxUnit(Executable), File.ReadAllText(systemd.UnitFile(Reporter)));
        Assert.IsEmpty(_active);
        Assert.IsTrue(_enabled.SetEquals(enabled));
        await ReporterService.StartAfterUpdate(saved, TimeSpan.Zero, systemd);
        Assert.IsTrue(_active.SetEquals(active));
        Assert.IsTrue(_enabled.SetEquals(enabled));

        // Recovery must stop whatever is running now, even if the saved list was empty.
        _active.UnionWith([Watcher, Reporter]);
        _enabled.SymmetricExceptWith([Watcher, Reporter]);
        ReporterService.StopForUpdate(systemd);
        Assert.IsEmpty(_active);
        ReporterService.RestoreUnits(saved, systemd);
        await ReporterService.StartAfterUpdate(saved, TimeSpan.Zero, systemd);
        Assert.AreEqual(previous, File.ReadAllText(systemd.UnitFile(Reporter)));
        Assert.AreEqual("previous action", File.ReadAllText(systemd.UnitFile(Action)));
        Assert.IsTrue(_active.SetEquals(active));
        Assert.IsTrue(_enabled.SetEquals(enabled));
        Assert.IsFalse(_calls.Any(c => c.EndsWith(Action, StringComparison.Ordinal)));
        Assert.IsFalse(_calls.Any(c => c.Contains("--now", StringComparison.Ordinal)));
    }

    [TestMethod]
    public async Task RevokingActionsDuringAnUpdateStillRestartsTheReporter()
    {
        var systemd = Systemd;
        ReporterService.ManageLinux("enable", Pin, systemd);
        var saved = ReporterService.CaptureForUpdate(systemd);
        ReporterService.StopForUpdate(systemd);
        ReporterService.ManageLinux("refresh", null, systemd, updating: true);
        await ReporterService.StartAfterUpdate(saved, TimeSpan.Zero, systemd);

        Assert.IsTrue(_active.SetEquals([Reporter]));
        Assert.IsTrue(_enabled.SetEquals([Reporter]));
        Assert.IsFalse(File.Exists(systemd.UnitFile(Watcher)));
        Assert.IsFalse(File.Exists(systemd.UnitFile(Action)));
    }

    [TestMethod]
    public async Task MissingQueueWithAnActiveOptInStillRequiresRepair()
    {
        var systemd = Systemd;
        ReporterService.ManageLinux("enable", Pin, systemd);
        var saved = ReporterService.CaptureForUpdate(systemd);
        ReporterService.StopForUpdate(systemd);
        File.Delete(systemd.UnitFile(Watcher));
        File.Delete(systemd.UnitFile(Action));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            ReporterService.StartAfterUpdate(saved, TimeSpan.Zero, systemd));
        Assert.IsEmpty(_active);
    }

    [TestMethod]
    public void ExplicitEnableStartsBothUnitsAndDisableSurvivesRefresh()
    {
        var systemd = Systemd;
        ReporterService.ManageLinux("enable", Pin, systemd);
        Assert.IsTrue(_active.SetEquals([Watcher, Reporter]));
        Assert.IsTrue(_enabled.SetEquals([Watcher, Reporter]));
        ReporterService.ManageLinux("disable", null, systemd);
        ReporterService.ManageLinux("refresh", Pin, systemd, updating: true);
        Assert.IsEmpty(_active);
        Assert.IsEmpty(_enabled);
    }

    [TestMethod]
    [DataRow(true, true)]
    [DataRow(false, false)]
    [DataRow(true, false)]
    public void NewManagementOptInFollowsTheReporter(bool enabled, bool active)
    {
        var systemd = Systemd;
        File.WriteAllText(systemd.UnitFile(Reporter), ReporterService.LinuxUnit(Executable));
        if (enabled) _enabled.Add(Reporter);
        if (active) _active.Add(Reporter);
        ReporterService.ManageLinux("refresh", Pin, systemd);
        Assert.AreEqual(enabled, _enabled.Contains(Watcher));
        Assert.AreEqual(active, _active.Contains(Watcher));
    }

    [TestMethod]
    public void CannotTreatAnUnavailableServiceManagerAsDisabled()
    {
        var systemd = Systemd with { Run = _ => (false, "") };
        File.WriteAllText(systemd.UnitFile(Reporter), ReporterService.LinuxUnit(Executable));
        Assert.ThrowsExactly<InvalidOperationException>(() => ReporterService.CaptureForUpdate(systemd));
    }

    [TestMethod]
    public void RecoveryRefusesAReporterThatChangedInstallations()
    {
        var systemd = Systemd;
        File.WriteAllText(systemd.UnitFile(Reporter), ReporterService.LinuxUnit(Executable));
        ReporterService.RequireRegistration(systemd);
        var other = ReporterService.LinuxUnit("/opt/other/wacs");
        File.WriteAllText(systemd.UnitFile(Reporter), other);

        Assert.IsFalse(ReporterService.CaptureForUpdate(systemd).Installed);
        ReporterService.StopForUpdate(systemd);
        Assert.ThrowsExactly<InvalidOperationException>(() => ReporterService.RequireRegistration(systemd));
        Assert.AreEqual(other, File.ReadAllText(systemd.UnitFile(Reporter)));
        Assert.IsEmpty(_calls);
    }

    [TestMethod]
    public async Task RestartRequiresAFreshRunningService()
    {
        var systemd = Systemd;
        File.WriteAllText(systemd.UnitFile(Reporter), ReporterService.LinuxUnit(Executable));
        _active.Add(Reporter);
        var saved = ReporterService.CaptureForUpdate(systemd);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            ReporterService.StartAfterUpdate(saved, TimeSpan.Zero, systemd));

        ReporterService.StopForUpdate(systemd);
        var failed = systemd with { Run = args => args[0] == "start" ? (true, "") : Run(args) };
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
            ReporterService.StartAfterUpdate(saved, TimeSpan.Zero, failed));
    }
}

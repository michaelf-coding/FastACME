using FastACME.Updates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.UpdateTests;

[TestClass]
public sealed class UpdateInstallerTests
{
    private const string KeyVault = "PKISharp.WACS.Plugins.StorePlugins.KeyVault.dll";

    [TestMethod]
    [DataRow("2.8.0", "2.8.0", false)]
    [DataRow("2.9.0", "2.9.0", false)]
    [DataRow("2.7.9", "2.7.9", true)]
    [DataRow("2.8.0", "2.8.0-rc.1", true)]
    public void PlansOnlyNewerReleases(string version, string display, bool expected)
    {
        using var test = new Fixture(version, display);
        Assert.AreEqual(expected, test.Installer().Plan(test.Release("2.8.0")) != null);
    }

    [TestMethod]
    public void RefusesReleasesThatNeedAPerson()
    {
        using var test = new Fixture();
        Assert.Contains("manual steps", Refused(test, test.Release(oneClick: false)));
        Assert.Contains("Update to 2.8.1 first", Refused(test, test.Release(minUpdateFrom: "2.8.1")));
        Assert.Contains("no pluggable build", Refused(test, test.Release(rid: "other-x64")));
        File.Move(test.Program("wacs"), test.Program("renamed"));
        Assert.Contains("renamed executable", Refused(test, test.Release()));
    }

    [TestMethod]
    [DataRow(null, true, null)]
    [DataRow("", true, "")]
    [DataRow("azure", true, "azure")]
    [DataRow("azure", false, null)]
    public async Task ChecksThePluginFolderBeforeChangingFiles(string? shared, bool check, string? failing)
    {
        using var test = new Fixture();
        var library = Path.Combine(test.Plugins, "azure", "PKISharp.WACS.Plugins.ValidationPlugins.azure.dll");
        var replaced = Path.Combine(test.Plugins, "azure", "earlier.dll.fastacme-old");
        test.Write(library, "old plugin");
        test.Write(replaced, "earlier");
        Restrict(test.Plugins);
        Restrict(Path.GetDirectoryName(library)!);
        if (shared != null)
        {
            Share(Path.Combine(test.Plugins, shared));
        }
        var installer = test.Installer(checkPluginFolder: check);
        var plan = installer.Plan(test.Release(plugins: ["plugin.validation.dns.azure"]))!;
        test.Host.Version = "2.9.0";
        await installer.Download(plan, test.Open);

        if (failing == null)
        {
            await installer.Install(plan, Fixture.Before);
            Assert.AreEqual("new plugin.validation.dns.azure", File.ReadAllText(library));
            Assert.IsFalse(File.Exists(replaced));
            return;
        }
        var folder = Path.TrimEndingDirectorySeparator(Path.Combine(test.Plugins, failing));
        Assert.AreEqual($"{folder} fails the ownership and permission check. See docs/troubleshooting.md.",
            (await Assert.ThrowsExactlyAsync<UpdateException>(() => installer.Install(plan, Fixture.Before))).Message);
        Assert.AreEqual("old plugin", File.ReadAllText(library));
        Assert.AreEqual("old", File.ReadAllText(test.Program("wacs")));
        Assert.IsTrue(File.Exists(replaced));
        Assert.IsEmpty(test.Host.Calls);
        await Assert.ThrowsExactlyAsync<UpdateException>(installer.Rollback);
    }

    [TestMethod]
    public void SkipsPluginFoldersWithoutASeparateLocation()
    {
        using var test = new Fixture();
        Share(test.ProgramFolder);
        foreach (var folder in new[] { test.ProgramFolder, Path.Combine(test.Root, "missing") })
        {
            var installation = new Installation
            {
                ProgramFolder = test.ProgramFolder,
                PluginFolder = folder,
                UpdateFolder = test.Updates,
                ConfigurationRoot = test.Root,
                BaseUri = new Uri("https://selected.example.test/directory"),
                Version = new Version("2.8.0"),
                DisplayVersion = "2.8.0",
                Pluggable = true,
                CheckPluginFolder = true
            };
            installation.RequireTrustedPluginFolder();
        }
    }

    [TestMethod]
    public void MatchesInstalledPlugins()
    {
        using var test = new Fixture();
        test.Write(test.Program(KeyVault), "old plugin");
        test.Write(Path.Combine(test.Plugins, "azure", "PKISharp.WACS.Plugins.ValidationPlugins.Azure.dll"), "old plugin");
        test.Write(test.Program("PKISharp.WACS.Plugins.Azure.Common.dll"), "library");
        var release = test.Release(plugins: ["plugin.store.keyvault", "plugin.validation.dns.azure", "plugin.validation.dns.acme"]);

        var plan = test.Installer().Plan(release)!;
        CollectionAssert.AreEquivalent(new[] { "client.zip", "plugin.store.keyvault.zip", "plugin.validation.dns.azure.zip" },
            plan.Archives.Select(a => a.File.Name).ToArray());
        Assert.AreEqual(Path.Combine(test.Plugins, "azure"), plan.Archives.Single(a => a.File.Plugin == "plugin.validation.dns.azure").Folder);

        Assert.Contains("does not include the installed plugin " + KeyVault,
            Refused(test, test.Release(plugins: ["plugin.validation.dns.azure"])));
        test.Write(Path.Combine(test.Plugins, KeyVault), "second copy");
        Assert.Contains("installed more than once", Refused(test, release));
        File.Delete(Path.Combine(test.Plugins, KeyVault));
        Assert.Contains("Custom.dll is not a published", Refused(test, release, "Custom.dll"));
    }

    [TestMethod]
    public void EveryPublishedPluginFollowsTheNameRule()
    {
        var source = new DirectoryInfo(Path.GetFullPath(Path.Combine(ThisFile(), "../../../..")));
        var projects = source.EnumerateDirectories("plugin.*")
            .Where(d => !d.Name.Contains(".common.") && !d.Name.EndsWith(".reference")).ToArray();
        Assert.IsGreaterThan(30, projects.Length);
        foreach (var project in projects)
        {
            var text = File.ReadAllText(project.EnumerateFiles("*.csproj").Single().FullName);
            var assembly = text.Split("<AssemblyName>")[1].Split('<')[0] + ".dll";
            Assert.IsTrue(UpdateInstaller.IsPlugin(assembly, project.Name), $"{assembly} is not matched to {project.Name}");
            Assert.AreEqual(1, projects.Count(p => UpdateInstaller.IsPlugin(assembly, p.Name)), assembly);
        }
        Assert.IsFalse(UpdateInstaller.IsPluginLibrary("PKISharp.WACS.Plugins.Azure.Common.dll"));
        Assert.IsFalse(UpdateInstaller.IsPluginLibrary("Azure.Core.dll"));

        static string ThisFile([CallerFilePath] string path = "") => path;
    }

    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public async Task SharedPluginFilesMustAgreeInEitherOrder(bool reverse, bool conflict)
    {
        using var test = new Fixture();
        test.Write(test.Program(KeyVault), "old plugin");
        test.Write(test.Program("PKISharp.WACS.Plugins.ValidationPlugins.azure.dll"), "old plugin");
        test.Write(test.Program("Shared.dll"), "old dependency");
        string[] plugins = ["plugin.store.keyvault", "plugin.validation.dns.azure"];
        if (reverse)
        {
            Array.Reverse(plugins);
        }
        var release = test.Release(plugins: plugins, dependency: plugin =>
            conflict && plugin == plugins[0] ? "different" : "same-data");
        if (conflict)
        {
            var error = await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(release));
            Assert.Contains("Shared.dll", error.Message);
            test.AssertProgram("old");
            Assert.AreEqual("old dependency", File.ReadAllText(test.Program("Shared.dll")));
        }
        else
        {
            await test.Install(release);
            test.AssertProgram("new");
            Assert.AreEqual("same-data", File.ReadAllText(test.Program("Shared.dll")));
        }
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task ReplacesFilesAndKeepsThePreviousVersion()
    {
        using var test = new Fixture();
        test.Write(test.Program(KeyVault), "old plugin");
        test.Host.Services = new(["reporter"], new Dictionary<string, string>());
        await test.Install(test.Release(plugins: ["plugin.store.keyvault"]));

        test.AssertProgram("new");
        Assert.AreEqual("new plugin.store.keyvault", File.ReadAllText(test.Program(KeyVault)));
        Assert.AreEqual("my settings", File.ReadAllText(test.Program("settings.json")));
        Assert.AreEqual("new", File.ReadAllText(test.Program("Scripts/added.txt")));
        CollectionAssert.AreEqual(new[] { "stop", "test", "start reporter" }, test.Host.Calls);
        Assert.AreEqual("2.9.0", test.Host.RecordedVersion);
        test.AssertNoTemporaryFiles();
        if (!OperatingSystem.IsWindows())
        {
            Assert.IsTrue(File.GetUnixFileMode(test.Program("wacs")).HasFlag(UnixFileMode.UserExecute));
            Assert.IsFalse(File.GetUnixFileMode(test.Program("version.txt")).HasFlag(UnixFileMode.UserExecute));
        }

        var updated = test.Installer("2.9.0");
        Assert.AreEqual("2.8.0", updated.Previous()!.From);
        Assert.IsNull(test.Installer("3.0.0").Previous(), "a manual update makes the backup unusable");
        test.Host.Calls.Clear();
        await updated.Rollback();
        test.AssertProgram("old");
        Assert.AreEqual("old plugin", File.ReadAllText(test.Program(KeyVault)));
        Assert.IsFalse(File.Exists(test.Program("Scripts/added.txt")));
        CollectionAssert.AreEqual(new[] { "stop", "test", "restore reporter" }, test.Host.Calls);
        Assert.AreEqual("2.8.0", test.Host.RecordedVersion);
        test.AssertNoTemporaryFiles();
        Assert.IsNull(updated.Previous());
        await Assert.ThrowsExactlyAsync<UpdateException>(updated.Rollback);
    }

    [TestMethod]
    [DataRow("2.8.0", 2, 1, "reports version 2.8.0")]
    [DataRow("2.9.0", 1, 1, "1 of 2 renewals")]
    [DataRow("2.9.0", 2, 0, "0 of 1 plugins")]
    [DataRow(null, 2, 1, "does not start")]
    public async Task RestoresThePreviousVersionWhenTheNewOneFails(string? version, int renewals, int plugins, string message)
    {
        using var test = new Fixture();
        await test.Install(test.Release("2.8.1"));
        test.Host.Calls.Clear();
        test.Host.Health = version == null ? null : new(version, renewals, plugins);

        var error = await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release("2.9.0", content: "newer"), "2.8.1"));
        Assert.Contains(message, error.Message);
        Assert.Contains("Version 2.8.1 was restored", error.Message);
        test.AssertProgram("new");
        CollectionAssert.AreEqual(new[] { "stop", "test", "stop", "test", "restore " }, test.Host.Calls);
        test.AssertNoTemporaryFiles();
        Assert.AreEqual("2.8.0", test.Installer("2.8.1").Previous()!.From, "the earlier backup is kept");
    }

    [TestMethod]
    public async Task HandlesAServiceThatDoesNotStart()
    {
        using var test = new Fixture();
        test.Host.FailStart = true;
        await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release()));
        test.AssertProgram("old");

        // The previous version could not read the data, so the new version stays
        var service = await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release(rollbackSafe: false)));
        Assert.IsTrue(service.ServiceFailure);
        Assert.IsTrue(service.Incomplete);
        test.AssertProgram("new");
        test.Host.FailStart = false;
        Assert.AreEqual(RecoveryResult.Resumed, await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer("2.9.0")));
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
        Assert.Contains("cannot read data", error.Message);
        test.AssertProgram("new");
    }

    [TestMethod]
    public async Task BothHealthChecksUseTheSelectedEndpoint()
    {
        using var test = new Fixture();
        var endpoint = new Uri("https://selected.example.test/directory");
        var count = 1;
        var selectedChecks = 0;
        var host = new UpdateHost(test.Program("wacs"), endpoint)
        {
            RunTest = args =>
            {
                var selected = args is [UpdateHost.TestArgument, "--baseuri", var uri] && uri == endpoint.AbsoluteUri;
                if (selected)
                {
                    selectedChecks++;
                }
                return Task.FromResult((0, System.Text.Json.JsonSerializer.Serialize(
                    new InstallationHealth(count == 1 ? "2.8.0" : "2.9.0", selected ? count : 0, 0),
                    UpdateJournalJson.Default.InstallationHealth)));
            }
        };
        var before = await host.TestInstallation();
        count = 0;
        var after = await host.TestInstallation();
        Assert.AreEqual(2, selectedChecks);
        Assert.AreEqual(1, before.Renewals);
        Assert.AreEqual(0, after.Renewals);
        test.Host.Version = after.Version;
        test.Host.Health = after;
        var installer = test.Installer();
        var plan = installer.Plan(test.Release())!;
        await installer.Download(plan, test.Open);
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(() => installer.Install(plan, before));
        Assert.Contains("0 of 1 renewals", error.Message);
        test.AssertProgram("old");
    }

    [TestMethod]
    public async Task RefusesRollbackFromADifferentInstallation()
    {
        using var first = new Fixture();
        await first.Install(first.Release());
        using var second = new Fixture("2.9.0") { Updates = first.Updates };
        await Assert.ThrowsExactlyAsync<UpdateException>(second.Installer().Rollback);
        Assert.IsEmpty(second.Host.Calls);
        first.AssertProgram("new");
        second.AssertProgram("old");
        Assert.AreEqual("2.8.0", first.Installer("2.9.0").Previous()!.From);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task SharedConfigurationPreservesBothBackups(bool interrupted)
    {
        using var first = new Fixture();
        using var second = new Fixture { Updates = first.Updates };
        await first.Install(first.Release(content: "first"));
        if (interrupted)
        {
            // Simulate interruption after the first installation started the new service.
            File.Copy(first.BackupJournal, first.Program(UpdateInstaller.JournalFile));
        }

        await second.Install(second.Release(content: "second"));
        first.AssertProgram("first");
        second.AssertProgram("second");
        if (interrupted)
        {
            Assert.AreEqual(RecoveryResult.Restored,
                await UpdateInstaller.Recover(first.ProgramFolder, _ => first.Installer("2.9.0")));
        }
        else
        {
            await first.Installer("2.9.0").Rollback();
        }
        first.AssertProgram("old");
        second.AssertProgram("second");
        await second.Installer("2.9.0").Rollback();
        second.AssertProgram("old");
        first.AssertNoTemporaryFiles();
        second.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task SharedConfigurationKeepsDownloadsSeparate()
    {
        using var first = new Fixture();
        using var second = new Fixture { Updates = first.Updates };
        var installer = first.Installer();
        var plan = installer.Plan(first.Release(content: "first"))!;
        await installer.Download(plan, first.Open);
        await second.Install(second.Release(content: "second"));
        await installer.Install(plan, Fixture.Before);
        first.AssertProgram("first");
        second.AssertProgram("second");
    }

    [TestMethod]
    public async Task SharedConfigurationKeepsEarlierBackupWhileRecoveryIsPending()
    {
        using var first = new Fixture();
        using var second = new Fixture { Updates = first.Updates };
        await first.Install(first.Release("2.8.1", content: "first"));
        first.Host.FailStart = first.Host.FailRestore = true;
        var failure = await Assert.ThrowsExactlyAsync<UpdateException>(() => first.Install(first.Release(), "2.8.1"));
        Assert.IsTrue(failure.Incomplete);
        Assert.IsTrue(UpdateInstaller.Pending(first.ProgramFolder));

        await second.Install(second.Release(content: "second"));
        first.Host.FailRestore = false;
        Assert.AreEqual(RecoveryResult.Restored,
            await UpdateInstaller.Recover(first.ProgramFolder, _ => first.Installer("2.8.1")));
        first.AssertProgram("first");
        await first.Installer("2.8.1").Rollback();
        first.AssertProgram("old");
        second.AssertProgram("second");
        Assert.IsNotNull(second.Installer("2.9.0").Previous());
    }

    [TestMethod]
    public async Task RejectsChangedPluginRootsOnRollbackAndRecovery()
    {
        using var test = new Fixture();
        test.Write(Path.Combine(test.Plugins, KeyVault), "old plugin");
        await test.Install(test.Release(plugins: ["plugin.store.keyvault"]));
        var other = test.Installer("2.9.0", pluginFolder: Path.Combine(test.Root, "different"));
        test.Host.Calls.Clear();
        await Assert.ThrowsExactlyAsync<UpdateException>(other.Rollback);
        File.Copy(test.BackupJournal, test.Program(UpdateInstaller.JournalFile));
        await Assert.ThrowsExactlyAsync<UpdateException>(() => UpdateInstaller.Recover(test.ProgramFolder, _ => other));
        test.AssertProgram("new");
        Assert.AreEqual("new plugin.store.keyvault", File.ReadAllText(Path.Combine(test.Plugins, KeyVault)));
        Assert.IsTrue(File.Exists(test.Program(UpdateInstaller.JournalFile)));
        Assert.IsEmpty(test.Host.Calls);
        var program = OperatingSystem.IsWindows() ? test.ProgramFolder.ToUpperInvariant() : test.ProgramFolder;
        var equivalent = test.Installer("2.9.0", pluginFolder: Path.Combine(test.Plugins, "."),
            programFolder: Path.Combine(program, "."));
        Assert.AreEqual(RecoveryResult.Restored, await UpdateInstaller.Recover(test.ProgramFolder, _ => equivalent));
        Assert.AreEqual("old plugin", File.ReadAllText(Path.Combine(test.Plugins, KeyVault)));
    }

    [TestMethod]
    public async Task UnsafeReleaseCanBeUndoneBeforeStartingItsServices()
    {
        using var test = new Fixture();
        test.Host.Health = new("2.9.0", 0, 0);
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release(rollbackSafe: false)));
        Assert.Contains("0 of 2 renewals", error.Message);
        test.AssertProgram("old");
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task AFailedVersionCheckLeavesTheRestorePending()
    {
        using var test = new Fixture();
        await test.Install(test.Release());
        test.Host.Calls.Clear();
        test.Host.RestoredVersion = "2.7.0";
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
        Assert.IsTrue(error.Incomplete);
        Assert.Contains("2.7.0", error.Message);
        CollectionAssert.AreEqual(new[] { "stop", "test" }, test.Host.Calls);
        Assert.IsTrue(File.Exists(test.Program(UpdateInstaller.JournalFile)));
        test.Host.RestoredVersion = null;
        Assert.AreEqual(RecoveryResult.Restored, await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task JournalCleanupFailureKeepsBackupUntilRestartIsVerifiedAgain()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var test = new Fixture();
        test.Host.Services = new(["reporter"], new Dictionary<string, string>());
        await test.Install(test.Release());
        test.Host.Calls.Clear();
        var path = test.Program(UpdateInstaller.JournalFile);
        FileStream? held = null;
        test.Host.OnRestore = () => held = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            var error = await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
            Assert.IsTrue(error.Incomplete);
            Assert.IsFalse(error.ServiceFailure);
            Assert.IsTrue(File.Exists(path));
            Assert.IsTrue(File.Exists(test.BackupJournal));
            CollectionAssert.AreEqual(new[] { "stop", "test", "restore reporter" }, test.Host.Calls);
        }
        finally
        {
            held?.Dispose();
            test.Host.OnRestore = null;
        }
        test.Host.Calls.Clear();
        Assert.AreEqual(RecoveryResult.Restored, await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        CollectionAssert.AreEqual(new[] { "stop", "test", "restore reporter" }, test.Host.Calls);
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task StopsReplacementBeforeRecovery()
    {
        using var test = new Fixture();
        test.Host.Services = new(["reporter"], new Dictionary<string, string>());
        await test.Install(test.Release());
        File.Copy(test.BackupJournal, test.Program(UpdateInstaller.JournalFile));
        test.Host.Calls.Clear();
        await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer("2.9.0"));
        CollectionAssert.AreEqual(new[] { "stop", "test", "restore reporter" }, test.Host.Calls);
        test.AssertProgram("old");
    }

    [TestMethod]
    public async Task DoesNotDowngradeAfterStartingAnIncompatibleVersion()
    {
        using var test = new Fixture();
        test.Host.Services = new(["reporter"], new Dictionary<string, string>());
        await test.Install(test.Release(rollbackSafe: false));
        File.Copy(test.BackupJournal, test.Program(UpdateInstaller.JournalFile));
        test.Host.Calls.Clear();
        await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer("2.9.0"));
        test.AssertProgram("new");
        CollectionAssert.AreEqual(new[] { "stop", "test", "start reporter" }, test.Host.Calls);
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task MalformedJournalBlocksStartup()
    {
        using var test = new Fixture();
        test.Write(test.Program(UpdateInstaller.JournalFile), "{");
        await Assert.ThrowsExactlyAsync<UpdateException>(() => UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        Assert.IsTrue(File.Exists(test.Program(UpdateInstaller.JournalFile)));
        Assert.IsEmpty(test.Host.Calls);
    }

    [TestMethod]
    public async Task MissingBackupBlocksStartupBeforeAnyRestore()
    {
        using var test = new Fixture();
        await test.Install(test.Release());
        File.Copy(test.BackupJournal, test.Program(UpdateInstaller.JournalFile));
        File.Delete(Directory.GetFiles(test.Backup, "*-wacs").Single());
        test.Host.Calls.Clear();
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(() => UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        Assert.IsTrue(error.Incomplete);
        Assert.IsTrue(File.Exists(test.Program(UpdateInstaller.JournalFile)));
        Assert.IsEmpty(test.Host.Calls);
        test.AssertProgram("new");
    }

    [TestMethod]
    public async Task MissingBackupRefusesNewRollbackWithoutBlockingStartup()
    {
        using var test = new Fixture();
        await test.Install(test.Release());
        File.Delete(Directory.GetFiles(test.Backup, "*-wacs").Single());
        test.Host.Calls.Clear();
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
        Assert.Contains("incomplete", error.Message);
        Assert.IsFalse(UpdateInstaller.Pending(test.ProgramFolder));
        Assert.IsFalse(error.Incomplete);
        Assert.IsTrue(File.Exists(test.BackupJournal));
        Assert.IsEmpty(test.Host.Calls);
        test.AssertProgram("new");
    }

    [TestMethod]
    public async Task WritesPrivateJournalAndRejectsAnUntrustedBackup()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        using var test = new Fixture();
        await test.Install(test.Release());
        var privateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        Assert.AreEqual(privateMode, File.GetUnixFileMode(test.BackupJournal));
        File.SetUnixFileMode(test.BackupJournal, privateMode | UnixFileMode.GroupWrite);
        await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
        test.AssertProgram("new");
        File.SetUnixFileMode(test.BackupJournal, privateMode);
        await test.Installer("2.9.0").Rollback();
        test.AssertProgram("old");
    }

    [TestMethod]
    public async Task PreservesEarlierUnboundBackupsForManualRecovery()
    {
        using var test = new Fixture();
        PathTrust.CreateProtectedDirectory(test.Updates);
        var legacy = Path.Combine(test.Updates, "previous", "000-wacs");
        test.Write(legacy, "earlier");
        await test.Install(test.Release());
        await test.Installer("2.9.0").Rollback();
        Assert.AreEqual("earlier", File.ReadAllText(legacy));
        test.AssertProgram("old");
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task JournalWriteFailureLeavesServicesAlone(bool rollback)
    {
        using var test = new Fixture();
        if (rollback)
        {
            await test.Install(test.Release());
        }
        test.Host.Calls.Clear();
        Directory.CreateDirectory(test.Program(UpdateInstaller.JournalFile + ".tmp"));
        var error = await Assert.ThrowsAsync<Exception>(() => rollback ? test.Installer("2.9.0").Rollback() : test.Install(test.Release()));
        Assert.IsTrue(error is IOException or UnauthorizedAccessException);
        Assert.IsEmpty(test.Host.Calls);
        test.AssertProgram(rollback ? "new" : "old");
    }

    [TestMethod]
    public async Task FailedServiceRestoreRetainsRestartIntent()
    {
        using var test = new Fixture();
        test.Host.Services = new(["reporter"], new Dictionary<string, string>());
        await test.Install(test.Release());
        test.Host.FailRestore = true;
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
        Assert.IsTrue(error.Incomplete);
        Assert.IsTrue(File.Exists(test.Program(UpdateInstaller.JournalFile)));
        test.AssertProgram("old");
        test.Host.FailRestore = false;
        test.Host.Services = ServiceSnapshot.None;
        test.Host.Calls.Clear();
        await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer());
        CollectionAssert.AreEqual(new[] { "stop", "test", "restore reporter" }, test.Host.Calls);
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task RecoversAnInterruptedUpdate()
    {
        using var test = new Fixture();
        await test.Install(test.Release());
        test.AssertProgram("new");
        // The journal stays in the program folder when the process ends before the update is complete
        File.Copy(test.BackupJournal, test.Program(UpdateInstaller.JournalFile));
        test.Write(test.Program("wacs.fastacme-new"), "partial");
        Assert.Contains("interrupted", (await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release()))).Message);

        using (var active = await RenewalLock.AcquireAsync(test.Updates, TimeSpan.Zero))
        {
            Assert.AreEqual(RecoveryResult.Busy, await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        }
        Assert.AreEqual(RecoveryResult.Restored, await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        test.AssertProgram("old");
        test.AssertNoTemporaryFiles();
        Assert.AreEqual(RecoveryResult.None, await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
    }

    [TestMethod]
    public void InterruptionAfterLinkingLeavesTheScheduledExecutableInPlace()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }
        using var test = new Fixture();
        var path = test.Program("wacs");
        var link = UpdateInstaller.LinkRunningFile(path);
        Assert.AreEqual("old", File.ReadAllText(link));
        test.AssertProgram("old");
        UpdateInstaller.DeleteReplacedFiles(test.ProgramFolder);
        test.AssertProgram("old");
        test.AssertNoTemporaryFiles();
    }

    [TestMethod]
    public async Task ReplacesAnExecutableThatIsRunning()
    {
        using var test = new Fixture();
        // The shell waits for its input. Tools such as sleep can depend on the name of their file.
        var (program, arguments) = OperatingSystem.IsWindows()
            ? (Path.Combine(Environment.SystemDirectory, "cmd.exe"), "/d /q") : ("/bin/sh", "");
        File.Copy(program, test.Program("wacs"), overwrite: true);
        using (var running = Process.Start(new ProcessStartInfo(test.Program("wacs"), arguments)
            { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true })!)
        {
            try
            {
                await test.Install(test.Release());
                test.AssertProgram("new");
                Assert.IsFalse(running.HasExited);
            }
            finally
            {
                running.Kill();
                await running.WaitForExitAsync();
            }
        }
        // Windows can keep the file of a process in use for a moment after the process has ended.
        for (var attempt = 0; attempt < 100; attempt++)
        {
            UpdateInstaller.DeleteReplacedFiles(test.ProgramFolder);
            if (!test.HasReplacedFiles())
            {
                break;
            }
            await Task.Delay(100);
        }
        test.AssertNoTemporaryFiles();
        await test.Installer("2.9.0").Rollback();
        CollectionAssert.AreEqual(File.ReadAllBytes(program), File.ReadAllBytes(test.Program("wacs")));
    }

    [TestMethod]
    public async Task RefusesFilesThatDoNotMatchTheManifest()
    {
        using var test = new Fixture();
        var release = test.Release();
        var installer = test.Installer();
        var plan = installer.Plan(release)!;
        var original = test.Archives["client.zip"];
        foreach (var changed in new[] { original[..^1], [.. original, 0], [.. original[..^1], (byte)(original[^1] ^ 1)] })
        {
            test.Archives["client.zip"] = changed;
            Assert.Contains("does not match", (await Assert.ThrowsExactlyAsync<UpdateException>(
                () => installer.Download(plan, test.Open))).Message);
        }
        test.Archives["client.zip"] = original;
        await installer.Download(plan, test.Open);
        var file = Path.Combine(installer.StateFolder, "download", "client.zip");
        File.WriteAllBytes(file, [.. original[..^1], (byte)(original[^1] ^ 1)]);
        Assert.Contains("changed after", (await Assert.ThrowsExactlyAsync<UpdateException>(
            () => installer.Install(plan, Fixture.Before))).Message);
        test.AssertProgram("old");
        test.AssertNoTemporaryFiles();
        Assert.IsEmpty(test.Host.Calls);
    }

    [TestMethod]
    [DataRow("version.txt", "FastACME v2.9.0 (win-x86, Release, abc)")]
    [DataRow("version.txt", "FastACME v2.8.5 (test-x64, Release, abc)")]
    [DataRow("version.txt", "FastACME v2.9.0 (test-x64, ReleaseTrimmed, abc)")]
    [DataRow("../outside.txt", "x")]
    [DataRow("/outside.txt", "x")]
    public async Task RefusesUnexpectedArchives(string entry, string content)
    {
        using var test = new Fixture();
        var release = test.Release(extra: (entry, content));
        await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(release));
        test.AssertProgram("old");
        test.AssertNoTemporaryFiles();
        Assert.IsFalse(File.Exists(Path.Combine(test.Root, "outside.txt")));
    }

    [TestMethod]
    public async Task WaitsForRenewals()
    {
        using var test = new Fixture();
        var folder = Path.Combine(test.Root, "config", "acme.example.org");
        Directory.CreateDirectory(folder);
        using (var renewal = await RenewalLock.AcquireAsync(folder, TimeSpan.Zero))
        {
            Assert.Contains("still running", (await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release()))).Message);
            test.AssertProgram("old");
        }
        await test.Install(test.Release());
        test.AssertProgram("new");
    }

    [TestMethod]
    public async Task RefusesABackupInAPluginFolder()
    {
        using var test = new Fixture();
        test.Updates = Path.Combine(test.Plugins, "updates");
        Assert.Contains("is inside", (await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release()))).Message);
    }

    private static string Refused(Fixture test, UpdateManifest release, params string[] otherPlugins) =>
        Assert.ThrowsExactly<UpdateException>(() => test.Installer(otherPlugins: otherPlugins).Plan(release)).Message;

    private sealed class FakeHost(string versionFile) : IUpdateHost
    {
        public List<string> Calls { get; } = [];
        public ServiceSnapshot Services { get; set; } = ServiceSnapshot.None;
        public InstallationHealth? Health { get; set; } = new("", 2, 1);
        public string Version { get; set; } = "";
        public bool FailStart { get; set; }
        public bool FailRestore { get; set; }
        public Action? OnRestore { get; set; }
        public string? RestoredVersion { get; set; }
        public string? RecordedVersion { get; private set; }

        public ServiceSnapshot CaptureServices() => Services;

        public void StopServices() => Calls.Add("stop");

        public Task StartServices(ServiceSnapshot services)
        {
            Calls.Add("start " + string.Join(',', services.Running));
            return FailStart ? throw new InvalidOperationException("The service stopped.") : Task.CompletedTask;
        }

        public Task RestoreServices(ServiceSnapshot services)
        {
            Calls.Add("restore " + string.Join(',', services.Running));
            OnRestore?.Invoke();
            return FailRestore ? throw new InvalidOperationException("The restored service stopped.") : Task.CompletedTask;
        }

        public void RecordVersion(string version) => RecordedVersion = version;

        public Task<InstallationHealth> TestInstallation()
        {
            Calls.Add("test");
            var text = File.ReadAllText(versionFile);
            var installed = text == "old" ? "2.8.0" : text.Split(' ')[1][1..];
            if (installed != Version)
            {
                return Task.FromResult(new InstallationHealth(RestoredVersion ?? installed, 2, 1));
            }
            return Task.FromResult(Health is { } health ? health with { Version = health.Version.Length == 0 ? Version : health.Version }
                : throw new UpdateException("The new version does not start."));
        }
    }

    // Everyone may change the entry, but this user still owns it.
    private static void Share(string folder)
    {
        if (OperatingSystem.IsWindows())
        {
            var info = new DirectoryInfo(folder);
            var security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Modify, AccessControlType.Allow));
            info.SetAccessControl(security);
            return;
        }
        File.SetUnixFileMode(folder, File.GetUnixFileMode(folder) | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
    }

    // Only this user, on Windows independent of the rules inherited from the temporary folder.
    private static void Restrict(string folder)
    {
        if (OperatingSystem.IsWindows())
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(folder).SetAccessControl(security);
            return;
        }
        File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    private sealed class Fixture : IDisposable
    {
        private readonly string _version, _display;

        public Fixture(string version = "2.8.0", string? display = null)
        {
            (_version, _display) = (version, display ?? version);
            Root = Directory.CreateTempSubdirectory("fastacme-update-").FullName;
            ProgramFolder = Path.Combine(Root, "program");
            Plugins = Path.Combine(Root, "config", "plugins");
            Updates = Path.Combine(Root, "config", "updates");
            Directory.CreateDirectory(Plugins);
            foreach (var file in new[] { "wacs", "version.txt", "settings_default.json" })
            {
                Write(Program(file), "old");
            }
            Write(Program("settings.json"), "my settings");
            Host = new FakeHost(Program("version.txt"));
        }

        public static InstallationHealth Before { get; } = new("2.8.0", 2, 1);
        public string Root { get; }
        public string ProgramFolder { get; }
        public string Plugins { get; }
        public string Updates { get; set; }
        public string Backup => Path.Combine(Installer().StateFolder, "previous");
        public string BackupJournal => Path.Combine(Backup, "update.json");
        public FakeHost Host { get; }
        public Dictionary<string, byte[]> Archives { get; } = [];

        public string Program(string file) => Path.Combine(ProgramFolder, file);

        public void Write(string path, string content)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content);
        }

        public UpdateInstaller Installer(string? version = null, string[]? otherPlugins = null,
            string? pluginFolder = null, string? programFolder = null, bool checkPluginFolder = false) => new(new Installation
        {
            ProgramFolder = programFolder ?? ProgramFolder,
            PluginFolder = pluginFolder ?? Plugins,
            UpdateFolder = Updates,
            ConfigurationRoot = Path.GetDirectoryName(Updates)!,
            BaseUri = new Uri("https://selected.example.test/directory"),
            Version = new Version(version ?? _version),
            DisplayVersion = version ?? _display,
            Pluggable = true,
            OtherPlugins = otherPlugins ?? [],
            CheckPluginFolder = checkPluginFolder,
            Rid = "test-x64"
        }, Host, new Mock.Services.LogService(false)) { LockWait = TimeSpan.Zero };

        public Task<Stream> Open(UpdateFile file, System.Threading.CancellationToken cancellationToken) =>
            Task.FromResult<Stream>(new MemoryStream(Archives[file.Name]));

        public async Task Install(UpdateManifest release, string? version = null)
        {
            Host.Version = release.Version.ToString();
            var installer = Installer(version);
            var plan = installer.Plan(release)!;
            await installer.Download(plan, Open);
            await installer.Install(plan, Before);
        }

        public UpdateManifest Release(string version = "2.9.0", bool oneClick = true, bool rollbackSafe = true, string minUpdateFrom = "2.0.0",
            string rid = "test-x64", string content = "new", string[]? plugins = null, (string Name, string Content)? extra = null,
            Func<string, string>? dependency = null)
        {
            var client = new Dictionary<string, string>
            {
                ["wacs"] = content,
                ["settings_default.json"] = content,
                ["version.txt"] = $"FastACME v{version} ({rid}, Release, 0123)\n{content}",
                ["Scripts/added.txt"] = content
            };
            if (extra is { } entry)
            {
                client[entry.Name] = entry.Content;
            }
            Archives["client.zip"] = Zip(client);
            foreach (var plugin in plugins ?? [])
            {
                var parts = plugin.Split('.');
                var library = plugin == "plugin.store.keyvault" ? KeyVault : $"PKISharp.WACS.Plugins.ValidationPlugins.{parts[^1]}.dll";
                var files = new Dictionary<string, string> { [library] = $"{content} {plugin}" };
                if (dependency != null)
                {
                    files["Shared.dll"] = dependency(plugin);
                }
                Archives[plugin + ".zip"] = Zip(files);
            }
            return new UpdateManifest
            {
                Product = UpdateManifest.FastAcme,
                Version = new Version(version),
                Published = DateTimeOffset.UnixEpoch,
                Notes = "https://example.org/",
                Security = false,
                OneClick = oneClick,
                RollbackSafe = rollbackSafe,
                MinUpdateFrom = new Version(minUpdateFrom),
                Requires = new Dictionary<string, Version>(),
                Files = [.. new[] { Describe("client.zip", "pluggable", rid, null) }
                    .Concat((plugins ?? []).Select(p => Describe(p + ".zip", "plugin", null, p)))],
                Sha256 = new string('0', 64)
            };
        }

        private UpdateFile Describe(string name, string kind, string? rid, string? plugin) =>
            new(name, kind, rid, plugin, Archives[name].Length, Convert.ToHexStringLower(SHA256.HashData(Archives[name])));

        private static byte[] Zip(Dictionary<string, string> files)
        {
            using var stream = new MemoryStream();
            using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
            {
                foreach (var (name, content) in files)
                {
                    using var writer = new StreamWriter(archive.CreateEntry(name).Open());
                    writer.Write(content);
                }
            }
            return stream.ToArray();
        }

        public void AssertProgram(string content)
        {
            Assert.AreEqual(content, File.ReadAllText(Program("wacs")));
            Assert.AreEqual(content, File.ReadAllText(Program("settings_default.json")));
            Assert.EndsWith(content, File.ReadAllText(Program("version.txt")));
        }

        public bool HasReplacedFiles() => Directory.EnumerateFiles(Root, "*.fastacme-old", SearchOption.AllDirectories).Any();

        public void AssertNoTemporaryFiles()
        {
            var names = Directory.EnumerateFiles(Root, "*fastacme-*", SearchOption.AllDirectories)
                .Where(path => Path.GetFileName(path).Contains("fastacme-"));
            Assert.AreEqual("", string.Join(", ", names));
            Assert.IsFalse(File.Exists(Program(UpdateInstaller.JournalFile)));
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}

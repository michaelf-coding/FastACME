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
using System.Security.Cryptography;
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
        CollectionAssert.AreEqual(new[] { "stop", "restore reporter" }, test.Host.Calls);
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
        CollectionAssert.AreEqual(new[] { "stop", "test", "restore " }, test.Host.Calls);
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
        await test.Install(test.Release(rollbackSafe: false));
        test.AssertProgram("new");
        var error = await Assert.ThrowsExactlyAsync<UpdateException>(test.Installer("2.9.0").Rollback);
        Assert.Contains("cannot read data", error.Message);
        test.AssertProgram("new");
    }

    [TestMethod]
    public async Task RecoversAnInterruptedUpdate()
    {
        using var test = new Fixture();
        await test.Install(test.Release());
        test.AssertProgram("new");
        // The journal stays in the program folder when the process ends before the update is complete
        File.Copy(Path.Combine(test.Updates, "previous", "update.json"), test.Program(UpdateInstaller.JournalFile));
        test.Write(test.Program("wacs.fastacme-new"), "partial");
        Assert.Contains("interrupted", (await Assert.ThrowsExactlyAsync<UpdateException>(() => test.Install(test.Release()))).Message);

        using (var active = await RenewalLock.AcquireAsync(test.Updates, TimeSpan.Zero))
        {
            Assert.IsFalse(await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()), "the updater is still running");
        }
        Assert.IsTrue(await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
        test.AssertProgram("old");
        test.AssertNoTemporaryFiles();
        Assert.IsFalse(await UpdateInstaller.Recover(test.ProgramFolder, _ => test.Installer()));
    }

    [TestMethod]
    public async Task ReplacesAnExecutableThatIsRunning()
    {
        using var test = new Fixture();
        // The shell waits for its input. Tools such as sleep can depend on the name of their file.
        var (program, arguments) = OperatingSystem.IsWindows()
            ? (Path.Combine(Environment.SystemDirectory, "ping.exe"), "-n 60 127.0.0.1") : ("/bin/sh", "");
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
        var file = Path.Combine(test.Updates, "download", "client.zip");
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

    private sealed class FakeHost : IUpdateHost
    {
        public List<string> Calls { get; } = [];
        public ServiceSnapshot Services { get; set; } = ServiceSnapshot.None;
        public InstallationHealth? Health { get; set; } = new("", 2, 1);
        public string Version { get; set; } = "";
        public bool FailStart { get; set; }

        public ServiceSnapshot StopServices()
        {
            Calls.Add("stop");
            return Services;
        }

        public Task StartServices(ServiceSnapshot services)
        {
            Calls.Add("start " + string.Join(',', services.Running));
            return FailStart ? throw new InvalidOperationException("The service stopped.") : Task.CompletedTask;
        }

        public Task RestoreServices(ServiceSnapshot services)
        {
            Calls.Add("restore " + string.Join(',', services.Running));
            return Task.CompletedTask;
        }

        public Task<InstallationHealth> TestInstallation()
        {
            Calls.Add("test");
            return Task.FromResult(Health is { } health ? health with { Version = health.Version.Length == 0 ? Version : health.Version }
                : throw new UpdateException("The new version does not start."));
        }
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
        }

        public static InstallationHealth Before { get; } = new("2.8.0", 2, 1);
        public string Root { get; }
        public string ProgramFolder { get; }
        public string Plugins { get; }
        public string Updates { get; set; }
        public FakeHost Host { get; } = new();
        public Dictionary<string, byte[]> Archives { get; } = [];

        public string Program(string file) => Path.Combine(ProgramFolder, file);

        public void Write(string path, string content)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, content);
        }

        public UpdateInstaller Installer(string? version = null, string[]? otherPlugins = null) => new(new Installation
        {
            ProgramFolder = ProgramFolder,
            PluginFolder = Plugins,
            UpdateFolder = Updates,
            ConfigurationRoot = Path.Combine(Root, "config"),
            Version = new Version(version ?? _version),
            DisplayVersion = version ?? _display,
            Pluggable = true,
            OtherPlugins = otherPlugins ?? [],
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
            string rid = "test-x64", string content = "new", string[]? plugins = null, (string Name, string Content)? extra = null)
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
                Archives[plugin + ".zip"] = Zip(new() { [library] = $"{content} {plugin}" });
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

using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.AutoRenew;
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

[TestClass]
public sealed class ScheduledRenewalTests
{
    private static readonly Uri Endpoint = new("https://ca.example:8443/directory");
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    private static string Name(string url, string client = "FastACME") =>
        CronJob.FileName(new Mock.Services.MockSettingsService(new Settings
        {
            Client = new ClientSettings { ClientName = client }
        }) { BaseUri = new Uri(url) });

    [TestMethod]
    public void DailyJobsHaveDistinctRunPartsNames()
    {
        var names = new[]
        {
            Name("https://ca.example:8443/"),
            Name("https://ca.example8443/"),
            Name("https://ca.example/8443"),
            Name("https://ca.example/"),
            Name("http://ca.example/"),
            Name("https://ca.example/", "Client 2.0"),
            Name("https://ca.example/", "Client_2_0"),
            Name("https://ca.example/" + new string('a', 280))
        };
        foreach (var name in names)
        {
            Assert.IsTrue(name.Length is > 0 and <= 255);
            Assert.IsTrue(name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'), name);
        }
        Assert.HasCount(names.Length, names.Distinct().ToArray());
    }

    [TestMethod]
    public async Task LegacyDailyJobIsReplacedInPlaceOnlyForItsOwnEndpoint()
    {
        var settings = new Mock.Services.MockSettingsService { BaseUri = new Uri("https://ca.example/directory") };
        var legacy = Path.Combine(_root.FullName, "FastACME-ca_exampledirectory");
        var executable = Path.Combine(_root.FullName, "wacs");
        File.WriteAllText(legacy, "#!/bin/sh\n" +
            $"# Automatically created by {VersionService.DefaultClientName} ({VersionService.RepositoryUrl})\n" +
            $"cd '{_root.FullName}'\n./wacs --renew --baseuri 'https://ca.example/directory'");
        Assert.AreEqual(legacy, CronJob.ResolvePath(_root.FullName, settings));
        static UnixFileMode ReadMode(string path) => UnixFileMode.UserRead | UnixFileMode.UserExecute;
        Assert.IsTrue(CronJob.IsCurrent(legacy, executable, settings.BaseUri, false, ReadMode));
        Assert.IsFalse(CronJob.IsCurrent(legacy, executable, settings.BaseUri, true, ReadMode));
        Assert.IsFalse(CronJob.IsCurrent(legacy, "/opt/moved/wacs", settings.BaseUri, false, ReadMode));
        await CronJob.Write(legacy, CronJob.Script("/opt/current/wacs", settings.BaseUri, true), (_, _) => { });
        Assert.AreEqual(legacy, CronJob.ResolvePath(_root.FullName, settings));
        Assert.HasCount(1, _root.GetFiles());
        settings.BaseUri = new Uri("https://ca.exampledirectory/");
        Assert.AreNotEqual(legacy, CronJob.ResolvePath(_root.FullName, settings));
    }

    [TestMethod]
    public void DailyJobRequiresCurrentExecutableModeAndCommand()
    {
        var path = Path.Combine(_root.FullName, "job");
        const string current = "/opt/current/wacs";
        File.WriteAllText(path, CronJob.Script(current, Endpoint, false));
        Assert.IsTrue(CronJob.IsCurrent(path, current, Endpoint, false, _ => UnixFileMode.UserRead | UnixFileMode.UserExecute));
        Assert.IsFalse(CronJob.IsCurrent(path, current, Endpoint, false, _ => UnixFileMode.UserRead));
        File.WriteAllText(path, CronJob.Script("/opt/old/wacs", Endpoint, false));
        Assert.IsFalse(CronJob.IsCurrent(path, current, Endpoint, false, _ => UnixFileMode.UserRead | UnixFileMode.UserExecute));
    }

    [TestMethod]
    public async Task ModeFailureKeepsOriginalJobAndCleansStagingFile()
    {
        var path = Path.Combine(_root.FullName, "job");
        const string original = "#!/bin/sh\nexit 0\n";
        File.WriteAllText(path, original);
        await Assert.ThrowsAsync<IOException>(() => CronJob.Write(path, "#!/bin/sh\nexit 1\n",
            (_, _) => throw new IOException("Unable to set mode")));
        Assert.AreEqual(original, File.ReadAllText(path));
        Assert.HasCount(1, _root.GetFiles());
    }

    [TestMethod]
    public async Task ModeIsAppliedToACompleteSiblingBeforeReplacement()
    {
        var path = Path.Combine(_root.FullName, "job");
        File.WriteAllText(path, "old");
        var script = CronJob.Script("/opt/current/wacs", Endpoint, true);
        var staged = false;
        await CronJob.Write(path, script, (file, mode) =>
        {
            Assert.AreNotEqual(path, file);
            Assert.AreEqual(_root.FullName, Path.GetDirectoryName(file));
            Assert.Contains(".", Path.GetFileName(file));
            Assert.AreEqual(script, File.ReadAllText(file));
            Assert.AreEqual("old", File.ReadAllText(path));
            Assert.IsTrue(mode.HasFlag(UnixFileMode.UserExecute));
            staged = true;
        });
        Assert.IsTrue(staged);
        Assert.AreEqual(script, File.ReadAllText(path));
        Assert.HasCount(1, _root.GetFiles());
    }

    [TestMethod]
    [OSCondition(OperatingSystems.Linux)]
    [SupportedOSPlatform("linux")]
    public async Task RunPartsSelectsTheDailyJob()
    {
        const string runParts = "/usr/bin/run-parts";
        if (!File.Exists(runParts))
        {
            Assert.Inconclusive("run-parts is unavailable on this distribution.");
        }
        var path = Path.Combine(_root.FullName, Name(Endpoint.AbsoluteUri));
        const string executable = "/opt/current/wacs";
        var script = CronJob.Script(executable, Endpoint, true);
        File.WriteAllText(path, script);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.IsFalse(CronJob.IsCurrent(path, executable, Endpoint, true, File.GetUnixFileMode));
        await CronJob.Write(path, script, File.SetUnixFileMode);
        await Assert.ThrowsAsync<IOException>(() => CronJob.Write(path, "replacement",
            (_, _) => throw new IOException("Unable to set mode")));
        Assert.IsTrue(CronJob.IsCurrent(path, executable, Endpoint, true, File.GetUnixFileMode));
        using var process = Process.Start(new ProcessStartInfo(runParts)
        {
            ArgumentList = { "--test", _root.FullName },
            UseShellExecute = false,
            RedirectStandardOutput = true
        })!;
        var selected = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        Assert.AreEqual(0, process.ExitCode);
        Assert.AreEqual(path, selected.Trim());
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void CronPreservesEndpointAndRunLevel(bool test)
    {
        var script = CronJob.Script("/opt/new location/renamed", Endpoint, test);
        Assert.StartsWith("#!/bin/sh\n", script);
        var command = script.TrimEnd().Split('\n').Last();
        Assert.Contains("renamed", command);
        Assert.Contains($"'{Endpoint}'", command);
        CheckArguments(command[command.IndexOf("--renew", StringComparison.Ordinal)..].Replace("'", ""), test);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    [OSCondition(OperatingSystems.Windows)]
    [SupportedOSPlatform("windows")]
    public void WindowsPreservesEndpointAndRunLevel(bool test)
    {
        var scheduler = new TaskSchedulerService(new Mock.Services.MockSettingsService { BaseUri = Endpoint },
            new MainArguments { Test = test }, new Mock.Services.InputService([]), new Mock.Services.LogService());
        var original = $"--renew --baseuri \"{Endpoint}\"";
        Assert.AreEqual(test ? $"{original} --test --closeonfinish" : original, scheduler.Arguments);
        CheckArguments(scheduler.Arguments.Replace("\"", ""), test);
    }

    private static void CheckArguments(string command, bool test)
    {
        var log = new Mock.Services.LogService();
        var parser = new ArgumentsParser(log, new Mock.Services.MockAssemblyService(log), command.Split(' '));
        Assert.IsTrue(parser.ValidateMain());
        Assert.IsTrue(parser.Validate());
        var args = parser.GetArguments<MainArguments>()!;
        Assert.IsTrue(args.Renew);
        Assert.AreEqual(Endpoint, SettingsService.ChooseBaseUri(new Mock.Services.MockSettingsService(), args));
        Assert.AreEqual(test, Host.Wacs.GetRunLevel(args, RunLevel.Unattended).HasFlag(RunLevel.Test));
        if (test)
        {
            Assert.IsTrue(args.CloseOnFinish);
        }
    }
}

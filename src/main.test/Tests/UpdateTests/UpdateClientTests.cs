using Autofac;
using FastACME.Updates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Interfaces;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.UpdateTests;

[TestClass]
public sealed class UpdateClientTests
{
    private static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    [TestMethod]
    public async Task Scheduled_check_notifies_once_for_each_release()
    {
        using var host = new Host();
        await host.Client().CheckScheduled();
        Assert.AreEqual(1, host.Log.WarningMessages.Count);
        CollectionAssert.AreEqual(new[] { "2.9.0" }, host.Target.Updates);
        Assert.AreEqual("https://github.com/michaelf-coding/FastACME/releases/latest/download/update-manifest.json", host.Requests[0]);
        Assert.AreEqual("https://github.com/michaelf-coding/FastACME/releases/latest/download/update-manifest.json.sig", host.Requests[1]);

        host.Now += TimeSpan.FromHours(20);
        await host.Client().CheckScheduled();
        Assert.AreEqual(4, host.Requests.Count);
        Assert.AreEqual(1, host.Target.Updates.Count);

        host.Now += TimeSpan.FromHours(24);
        host.Version = "2.9.1";
        await host.Client().CheckScheduled();
        CollectionAssert.AreEqual(new[] { "2.9.0", "2.9.1" }, host.Target.Updates);
    }

    [TestMethod]
    public async Task Requests_at_most_once_a_day_even_after_a_failure()
    {
        using var host = new Host { Status = HttpStatusCode.InternalServerError };
        await host.Client().CheckScheduled();
        Assert.AreEqual(1, host.Requests.Count);
        Assert.AreEqual(0, host.Log.WarningMessages.Count);

        host.Status = HttpStatusCode.OK;
        host.Now += TimeSpan.FromHours(1);
        await host.Client().CheckScheduled();
        await host.Client().CheckInteractive();
        Assert.AreEqual(1, host.Requests.Count);

        // The clock was set back
        host.Now -= TimeSpan.FromDays(30);
        await host.Client().CheckInteractive();
        Assert.AreEqual(3, host.Requests.Count);
    }

    [TestMethod]
    public async Task Failed_notification_is_sent_again_by_the_next_run()
    {
        using var host = new Host();
        host.Target.Succeeds = false;
        await host.Client().CheckScheduled();
        host.Target.Succeeds = true;
        host.Now += TimeSpan.FromHours(1);
        await host.Client().CheckScheduled();
        await host.Client().CheckScheduled();
        Assert.AreEqual(2, host.Target.Updates.Count);
        Assert.AreEqual(2, host.Requests.Count);
    }

    [TestMethod]
    public async Task Older_manifest_does_not_hide_a_known_release()
    {
        using var host = new Host { Version = "2.9.1", Security = true };
        await host.Client().CheckScheduled();
        host.Version = "2.8.0";
        host.Security = false;
        host.Now += TimeSpan.FromDays(1);
        await host.Client().CheckInteractive();
        Assert.AreEqual(1, host.Log.InfoMessages.Count);
        StringAssert.Contains(File.ReadAllText(host.StatePath), "\"latest\": \"2.9.1\"");
    }

    [TestMethod]
    public async Task Skipped_security_release_marks_the_newer_release()
    {
        using var host = new Host { Security = true };
        await host.Client().CheckScheduled();
        host.Version = "2.10.0";
        host.Security = false;
        host.Now += TimeSpan.FromDays(1);
        await host.Client().CheckScheduled();
        Assert.IsTrue(host.Target.Last!.Security);
        Assert.AreEqual("FastACME 2.10.0 (security release)", host.Target.Last.Title);

        host.Installed = new(2, 9, 0, 0);
        host.Version = "2.10.1";
        host.Now += TimeSpan.FromDays(1);
        await host.Client().CheckScheduled();
        Assert.IsFalse(host.Target.Last.Security);
    }

    [TestMethod]
    public async Task Manifest_with_an_invalid_signature_is_ignored()
    {
        using var host = new Host { Signature = [1, 2, 3] };
        await host.Client().CheckScheduled();
        Assert.AreEqual(0, host.Target.Updates.Count);
        StringAssert.Contains(host.Log.WarningMessages.Single(), "ignored");
        Assert.IsFalse(File.ReadAllText(host.StatePath).Contains("2.9.0"));
    }

    [TestMethod]
    public async Task Oversized_response_is_refused()
    {
        using var host = new Host { Padding = UpdateManifest.MaxManifestBytes };
        await host.Client().CheckScheduled();
        Assert.AreEqual(1, host.Requests.Count);
        Assert.AreEqual(0, host.Target.Updates.Count);
    }

    [TestMethod]
    public async Task Installed_release_is_not_announced()
    {
        using var host = new Host { Installed = new(2, 9, 0, 0) };
        await host.Client().CheckScheduled();
        await host.Client().CheckInteractive();
        Assert.AreEqual(0, host.Log.InfoMessages.Count + host.Log.WarningMessages.Count + host.Target.Updates.Count);
        await host.Client().CheckNow();
        StringAssert.Contains(host.Log.InfoMessages.Single(), "latest release");
    }

    [TestMethod]
    public async Task Setting_turns_off_automatic_checks_only()
    {
        using var host = new Host { Enabled = false };
        await host.Client().CheckScheduled();
        await host.Client().CheckInteractive();
        Assert.AreEqual(0, host.Requests.Count);
        await host.Client().CheckNow();
        Assert.AreEqual(2, host.Requests.Count);
        Assert.AreEqual(1, host.Log.InfoMessages.Count);
    }

    [TestMethod]
    public async Task Requested_check_reports_a_release_without_manifest()
    {
        using var host = new Host { Status = HttpStatusCode.NotFound };
        await host.Client().CheckNow();
        StringAssert.Contains(host.Log.WarningMessages.Single(), "no update information");
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("{")]
    [DataRow("null")]
    [DataRow("{\"latest\":\"../../x\",\"latestSecurity\":\"99\",\"notified\":\"2.9.0\"}")]
    public async Task Damaged_state_is_replaced(string content)
    {
        using var host = new Host();
        File.WriteAllText(host.StatePath, content);
        await host.Client().CheckInteractive();
        Assert.AreEqual(1, host.Log.InfoMessages.Count);
        StringAssert.Contains(File.ReadAllText(host.StatePath), "\"latest\": \"2.9.0\"");
    }

    [TestMethod]
    public void Check_is_on_unless_the_new_setting_turns_it_off()
    {
        static bool Setting(ClientSettings client) => new InheritSettings(new Settings { Client = client }).Client.UpdateCheck;
        Assert.IsTrue(Setting(new()));
        Assert.IsTrue(Setting(new() { VersionCheck = false }));
        Assert.IsFalse(Setting(new() { UpdateCheck = false }));
    }

    /// <summary>
    /// A machine that keeps its state between runs, and the release that GitHub returns
    /// </summary>
    private sealed class Host : HttpMessageHandler, IProxyService
    {
        private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("fastacme-update-");
        private readonly IContainer _container;

        public string Version { get; set; } = "2.9.0";
        public bool Security { get; set; }
        public byte[]? Signature { get; set; }
        public int Padding { get; set; }
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public bool Enabled { get; set; } = true;
        public Version Installed { get; set; } = new(2, 8, 0, 0);
        public DateTimeOffset Now { get; set; } = new(2027, 1, 20, 12, 0, 0, TimeSpan.Zero);
        public List<string> Requests { get; } = [];
        public Mock.Services.LogService Log { get; } = new();
        public RecordingTarget Target { get; } = new();
        public string StatePath => Path.Combine(_root.FullName, "update-check.json");

        public Host()
        {
            var builder = new ContainerBuilder();
            builder.RegisterInstance(Target);
            _container = builder.Build();
        }

        // A new instance for each run of the program
        public UpdateClient Client() => new(Log, this,
            new Mock.Services.MockSettingsService(new Settings
            {
                Client = new ClientSettings { ConfigurationPath = _root.FullName, UpdateCheck = Enabled ? null : false }
            }),
            new NotificationService(_container, Log, new PluginService(Log, new Assemblies())))
        {
            Verify = (manifest, signature) => UpdateManifest.Verify(manifest, signature, UpdateManifest.FastAcme,
                [Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo())]),
            Clock = new FixedClock(Now),
            InstalledVersion = Installed,
            InstalledDisplayVersion = Installed.ToString(3)
        };

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            var manifest = Encoding.UTF8.GetBytes($$"""
                { "v": 1, "product": "fastacme", "version": "{{Version}}", "published": "2027-01-20T12:00:00Z",
                  "notes": "https://github.com/michaelf-coding/FastACME/releases/tag/v{{Version}}",
                  "security": {{(Security ? "true" : "false")}}, "oneClick": true, "rollbackSafe": true,
                  "minUpdateFrom": "2.8.0", "requires": {}, "files": [{ "name": "a.zip", "kind": "pluggable",
                  "rid": "win-x64", "size": 1, "sha256": "{{new string('a', 64)}}" }] }
                """ + new string(' ', Padding));
            var content = request.RequestUri.AbsolutePath.EndsWith(".sig", StringComparison.Ordinal)
                ? Signature ?? Key.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
                : manifest;
            return Task.FromResult(new HttpResponseMessage(Status) { Content = new ByteArrayContent(content) });
        }

        public Task<HttpClient> GetHttpsOnlyHttpClient(bool checkSsl = true)
        {
            Assert.IsTrue(checkSsl);
            return Task.FromResult(new HttpClient(this, disposeHandler: false));
        }

        public SslProtocols SslProtocols { get; set; }
        public WindowsProxyUsePolicy ProxyType => throw new NotSupportedException();
        public Task<HttpMessageHandler> GetHttpMessageHandler() => throw new NotSupportedException();
        public Task<HttpClient> GetHttpClient(bool checkSsl = true) => throw new NotSupportedException();
        public Task<HttpClient> GetSensitiveHttpClient() => throw new NotSupportedException();
        public Task<IWebProxy?> GetWebProxy() => throw new NotSupportedException();
        public void Disable() => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            _container.Dispose();
            _root.Delete(recursive: true);
            base.Dispose(disposing);
        }
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private sealed class Assemblies : AssemblyService
    {
        public Assemblies() : base(new Mock.Services.LogService())
        {
            _allTypes.Clear();
            _allTypes.Add(new(typeof(RecordingTarget)));
        }
    }

    internal sealed class RecordingTarget : INotificationTarget
    {
        public List<string> Updates { get; } = [];
        public AvailableUpdate? Last { get; private set; }
        public bool Succeeds { get; set; } = true;
        public string Label => "Recording";
        public State State => State.EnabledState();
        public bool NotifyOnSuccess => false;
        public bool NotifyOnUpdate => true;

        public Task<bool> SendUpdate(AvailableUpdate update)
        {
            Last = update;
            Updates.Add(update.Version.ToString());
            return Task.FromResult(Succeeds);
        }

        public Task SendCreated(Renewal renewal, IEnumerable<MemoryEntry> log) => throw new NotSupportedException();
        public Task SendSuccess(Renewal renewal, IEnumerable<MemoryEntry> log) => throw new NotSupportedException();
        public Task SendFailure(Renewal renewal, IEnumerable<MemoryEntry> log, IEnumerable<string> errors) => throw new NotSupportedException();
        public Task SendCancel(Renewal renewal) => throw new NotSupportedException();
        public Task SendTest() => throw new NotSupportedException();
    }
}

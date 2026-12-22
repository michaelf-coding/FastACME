using FluentFTP;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Client;
using PKISharp.WACS.Clients.IIS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock.Clients;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using WebDav;
using DavPlugin = PKISharp.WACS.Plugins.ValidationPlugins.Http.WebDav;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

public partial class ValidationLifecycleTests
{
    private sealed class BrowserInput() : Mock.Services.InputService([]), IInputService
    {
        public int Prompts;
        public new Task<bool> PromptYesNo(string message, bool defaultOption)
        {
            Prompts++;
            return Task.FromResult(false);
        }
    }

    [TestMethod]
    [DataRow(RunLevel.Unattended | RunLevel.Test, 0)]
    [DataRow(RunLevel.Interactive | RunLevel.Test, 1)]
    [DataRow(RunLevel.Interactive, 0)]
    public async Task HttpBrowserPromptRequiresAnInteractiveTestRun(RunLevel mode, int prompts)
    {
        using var handler = new Handler(_ => throw new InvalidOperationException("Unexpected warmup"));
        var input = new BrowserInput();
        var pars = new HttpValidationParameters(_log, input, _settings, new Proxy(handler), new Renewal(), mode);
        var plugin = new FileSystem(new FileSystemOptions(), null!, pars);
        await plugin.TestChallenge(new() { HttpResourceUrl = "http://example.test/token" });
        Assert.AreEqual(prompts, input.Prompts);
    }

    private sealed class SiteRoot : IDisposable
    {
        public readonly DirectoryInfo Root = Directory.CreateTempSubdirectory("wacs-site-");
        public string ChallengePath => Path.Combine(Root.FullName, ".well-known", "acme-challenge");
        public void Dispose() => Root.Delete(true);
    }

    [TestMethod]
    [DataRow(true, true)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(false, false)]
    public async Task HttpTemplateOnlyOwnsNewFiles(bool existing, bool cleanup)
    {
        using var site = new SiteRoot();
        using var handler = new Handler(name => $"{name}.answer");
        var options = new FileSystemOptions { Path = site.Root.FullName, CopyWebConfig = true };
        var plugin = new FileSystem(options, null!, Parameters(handler));
        using var scope = Scope(plugin);
        Directory.CreateDirectory(site.ChallengePath);
        var config = Path.Combine(site.ChallengePath, "web.config");
        byte[] custom = [0xff, 0xfe, 0x41, 0x00];
        if (existing) File.WriteAllBytes(config, custom);

        await plugin.PrepareChallenge(Context(scope, "first"));
        await plugin.PrepareChallenge(Context(scope, "second"));
        if (cleanup) await plugin.CleanUp();
        if (existing)
        {
            Assert.IsTrue(File.Exists(config));
            CollectionAssert.AreEqual(custom, File.ReadAllBytes(config));
        }
        else if (cleanup)
        {
            Assert.IsFalse(File.Exists(config));
        }
        else
        {
            Assert.AreEqual(File.ReadAllText(Path.Combine(VersionService.ResourcePath, "Web_Config.xml")), File.ReadAllText(config));
        }
    }

    private sealed class FileSystemAssemblies : AssemblyService
    {
        public FileSystemAssemblies() : base(new Mock.Services.LogService())
        {
            _allTypes.Clear();
            _allTypes.Add(new(typeof(FileSystemArguments)));
        }
    }

    private FileSystemOptionsFactory FileFactory(Target target, MockIISClient iis, Input input, params string[] args)
    {
        var parser = new ArgumentsParser(_log, new FileSystemAssemblies(), args);
        return new(target, iis, _log, new ArgumentsInputService(_log, parser, input, null!, null!));
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    [DataRow(null)]
    public async Task HttpDescribedPathRoundTripsThroughParser(bool? isRoot)
    {
        using var site = new SiteRoot();
        using var handler = new Handler(name => $"{name}.answer");
        var target = new Target(new DnsIdentifier("example.test"));
        var iis = new MockIISClient(_log);
        var original = new FileSystemOptions { Path = site.Root.FullName, IsRootPath = isRoot };
        var (meta, path) = FileFactory(target, iis, new Input()).Describe(original).Single(arg => arg.Item2 is string);
        var parsed = await FileFactory(target, iis, new Input(), $"--{meta.ArgumentName}", (string)path!).Default();
        Assert.IsNotNull(parsed);
        var plugin = new FileSystem(parsed, iis, Parameters(handler));
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "token"));
        var expected = isRoot == false ? site.Root.FullName : site.ChallengePath;
        Assert.AreEqual("token.answer", File.ReadAllText(Path.Combine(expected, "token")));
        await plugin.CleanUp();
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task HttpIisSiteSelectionFollowsMovesAndManualPathsStayFixed(bool chooseSite)
    {
        using var original = new SiteRoot();
        using var moved = new SiteRoot();
        using var handler = new Handler(name => $"{name}.answer");
        var target = new Target(new DnsIdentifier("example.test"));
        target.Parts[0].SiteType = IISSiteType.Web;
        target.Parts[0].SiteId = 1;
        var iis = new MockIISClient(_log);
        iis.GetSite(2).Path = original.Root.FullName;
        var input = chooseSite ? new Input("", "y", "y", "2") : new Input(original.Root.FullName, "y");
        var options = await FileFactory(target, iis, input).Aquire(input, RunLevel.Advanced);
        Assert.IsNotNull(options);
        Assert.AreEqual(chooseSite ? 2L : (long?)null, options.SiteId);
        Assert.AreEqual(chooseSite ? null : original.Root.FullName, options.Path);
        iis.GetSite(2).Path = moved.Root.FullName;
        var plugin = new FileSystem(options, iis, Parameters(handler));
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "token"));
        Assert.AreEqual(chooseSite, File.Exists(Path.Combine(moved.ChallengePath, "token")));
        Assert.AreEqual(!chooseSite, File.Exists(Path.Combine(original.ChallengePath, "token")));
        await plugin.CleanUp();
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public readonly List<string> Requests = [];
        public Func<HttpRequestMessage, Task<HttpStatusCode>> Respond = _ => Task.FromResult(HttpStatusCode.OK);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri!.Segments[^1]}");
            var response = new HttpResponseMessage(await Respond(request)) { RequestMessage = request };
            if (response.StatusCode == HttpStatusCode.SeeOther)
            {
                response.Headers.Location = new Uri("/status", UriKind.Relative);
            }
            return response;
        }
    }

    private sealed class RestProxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(handler, false));
    }

    private Rest RestPlugin(HttpMessageHandler handler, bool https = false) =>
        new(new RestProxy(handler), _log, new SecretServiceManager(null!, null!, null!, _log), new RestOptions { UseHttps = https });

    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    public async Task HttpRestReleasesEveryBatchAfterCleanup(bool failFirstCommit, bool failFirstCleanup)
    {
        using var handler = new RecordingHandler();
        var plugin = RestPlugin(handler);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "first"));
        if (failFirstCommit)
        {
            handler.Respond = _ => Task.FromResult(HttpStatusCode.ServiceUnavailable);
            await Assert.ThrowsExactlyAsync<Exception>(plugin.Commit);
            handler.Respond = _ => Task.FromResult(HttpStatusCode.OK);
        }
        else
        {
            await plugin.Commit();
        }
        if (failFirstCleanup)
        {
            handler.Respond = _ => throw new HttpRequestException("Synthetic cleanup failure");
            await Assert.ThrowsExactlyAsync<HttpRequestException>(plugin.CleanUp);
            Assert.IsTrue(_log.WarningMessages.Any(message => message.Contains("DELETE") && message.Contains("manually")));
            handler.Respond = _ => Task.FromResult(HttpStatusCode.OK);
        }
        else
        {
            await plugin.CleanUp();
        }
        await plugin.PrepareChallenge(Context(scope, "second"));
        await plugin.Commit();
        await plugin.CleanUp();
        await plugin.CleanUp();
        string[] expected = failFirstCommit
            ? ["PUT first", "PUT second", "DELETE second"]
            : ["PUT first", "DELETE first", "PUT second", "DELETE second"];
        CollectionAssert.AreEqual(expected, handler.Requests);
    }

    [TestMethod]
    public async Task HttpRestSkipsCleanupWhenCommitWasSkipped()
    {
        using var handler = new RecordingHandler();
        var plugin = RestPlugin(handler);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "skipped"));
        await plugin.CleanUp();
        await plugin.PrepareChallenge(Context(scope, "next"));
        await plugin.Commit();
        await plugin.CleanUp();
        CollectionAssert.AreEqual(new[] { "PUT next", "DELETE next" }, handler.Requests);
    }

    [TestMethod]
    [DataRow(HttpStatusCode.Conflict)]
    [DataRow(HttpStatusCode.PreconditionFailed)]
    [DataRow(HttpStatusCode.Accepted)]
    [DataRow(null)]
    public async Task HttpRestOnlyDeletesConfirmedUploadsInPartialBatch(HttpStatusCode? unconfirmed)
    {
        using var handler = new RecordingHandler();
        var plugin = RestPlugin(handler);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "confirmed"));
        await plugin.PrepareChallenge(Context(scope, "uncertain"));
        var completed = new TaskCompletionSource<HttpStatusCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Respond = request =>
        {
            if (request.Method == HttpMethod.Delete) return Task.FromResult(HttpStatusCode.NoContent);
            if (request.RequestUri!.AbsolutePath == "/confirmed") return completed.Task;
            return Task.FromResult(unconfirmed ?? throw new HttpRequestException("Synthetic lost response"));
        };
        var commit = plugin.Commit();
        completed.SetResult(HttpStatusCode.Created);
        await Assert.ThrowsAsync<Exception>(() => commit);
        await plugin.CleanUp();
        await plugin.CleanUp();
        CollectionAssert.AreEquivalent(new[] { "PUT uncertain", "PUT confirmed", "DELETE confirmed" }, handler.Requests);
        if (unconfirmed is null or HttpStatusCode.Accepted)
        {
            Assert.IsTrue(_log.WarningMessages.Any(message => message.Contains("manually")));
        }
    }

    [TestMethod]
    public async Task HttpRestRedirectToGetDoesNotConfirmPublication()
    {
        using var handler = new RecordingHandler();
        handler.Respond = request => Task.FromResult(request.Method == HttpMethod.Put
            ? HttpStatusCode.SeeOther : HttpStatusCode.OK);
        using var redirects = new SameHostRedirectHandler(handler);
        var plugin = RestPlugin(redirects, https: true);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "first"));
        await Assert.ThrowsExactlyAsync<Exception>(plugin.Commit);
        await plugin.CleanUp();
        CollectionAssert.AreEqual(new[] { "PUT first", "GET status" }, handler.Requests);
    }

    [TestMethod]
    public async Task HttpRestPublishesAndCleansUpDuplicateChallengeOnce()
    {
        using var handler = new RecordingHandler();
        var plugin = RestPlugin(handler);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "repeat"));
        await plugin.PrepareChallenge(Context(scope, "repeat"));
        await plugin.Commit();
        await plugin.Commit();
        await plugin.CleanUp();
        await plugin.CleanUp();
        CollectionAssert.AreEqual(new[] { "PUT repeat", "DELETE repeat" }, handler.Requests);
    }

    private sealed class RemoteFiles(FileSystemOptions options, HttpValidationParameters pars)
        : HttpValidation<FileSystemOptions>(options, pars)
    {
        public readonly List<string> Deleted = [];
        public bool Empty = true;
        public void Created(string folder) => RecordCreatedFolder(folder);
        protected override char PathSeparator => '/';
        protected override Task WriteFile(string path, string content) => Task.CompletedTask;
        protected override Task DeleteFile(string path) => Task.CompletedTask;
        protected override Task<bool> IsEmpty(string path) => Task.FromResult(Empty);
        protected override Task DeleteFolder(string path)
        {
            Deleted.Add(path);
            return Task.CompletedTask;
        }
    }

    private HttpValidationParameters WithFolderCleanup(Handler handler)
    {
        var settings = new MockSettingsService(new Settings
        {
            Validation = new ValidationSettings { Http = new HttpSettings { CleanupFolders = true } }
        });
        return new HttpValidationParameters(_log, new Input(), settings, new Proxy(handler), new Renewal(), RunLevel.None);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task HttpRemoteCleanupPreservesPreexistingFolders(bool isRoot)
    {
        using var handler = new Handler(name => $"{name}.answer");
        var options = new FileSystemOptions { Path = "sftp://files.example.test/site/root", IsRootPath = isRoot };
        var plugin = new RemoteFiles(options, WithFolderCleanup(handler));
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "first"));
        // Even if the transport created the configured root and its parent, keep both.
        plugin.Created("sftp://files.example.test/site");
        plugin.Created(options.Path);
        await plugin.CleanUp();
        Assert.IsEmpty(plugin.Deleted);
    }

    [TestMethod]
    [DataRow(true, true)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    public async Task HttpRemoteCleanupOnlyRemovesNewEmptyFoldersInThisBatch(bool newParent, bool empty)
    {
        using var handler = new Handler(name => $"{name}.answer");
        const string root = "sftp://files.example.test/site";
        const string parent = root + "/.well-known";
        const string challenge = parent + "/acme-challenge";
        var plugin = new RemoteFiles(new FileSystemOptions { Path = root }, WithFolderCleanup(handler)) { Empty = empty };
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "first"));
        if (newParent) plugin.Created(parent);
        plugin.Created(challenge);
        await plugin.CleanUp();
        string[] expected = !empty ? [] : newParent ? [challenge, parent] : [challenge];
        CollectionAssert.AreEqual(expected, plugin.Deleted);
        plugin.Deleted.Clear();
        plugin.Empty = true;
        await plugin.PrepareChallenge(Context(scope, "second"));
        await plugin.CleanUp();
        Assert.IsEmpty(plugin.Deleted);
    }

    [TestMethod]
    [DataRow(FtpStatus.Skipped, false)]
    [DataRow(FtpStatus.Success, true)]
    public async Task HttpFtpOptionalTemplateSkipsExistingFiles(FtpStatus status, bool created)
    {
        var client = new UploadClient(_log) { Status = status };
        Assert.AreEqual(created, await client.Upload("ftp://files.example.test/web.config", "template", createOnly: true));
        Assert.AreEqual(FtpRemoteExists.Skip, client.Mode);
    }

    [TestMethod]
    [DataRow(HttpStatusCode.Created, true)]
    [DataRow(HttpStatusCode.PreconditionFailed, false)]
    [DataRow(HttpStatusCode.ServiceUnavailable, false)]
    public async Task HttpWebDavTemplateUsesConditionalPutAndOnlyDeletesSuccessfulCreations(HttpStatusCode status, bool created)
    {
        using var warmup = new Handler(name => $"{name}.answer");
        using var handler = new RecordingHandler();
        var conditionalPut = false;
        handler.Respond = request =>
        {
            if (request.Method == HttpMethod.Put && request.RequestUri!.AbsolutePath == "/web.config")
            {
                conditionalPut = request.Headers.IfNoneMatch.Any(header => header.Tag == "*");
                return Task.FromResult(status);
            }
            return Task.FromResult(HttpStatusCode.OK);
        };
        var options = new WebDavOptions { Path = "https://files.example.test", IsRootPath = false, CopyWebConfig = true };
        using var http = new HttpClient(handler, false);
        var wrapper = new WebDavClientWrapper(null, _log, null!, null!, initialClient: new WebDavClient(http));
        using var plugin = new DavPlugin(options, Parameters(warmup), wrapper);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "token"));
        await plugin.CleanUp();
        Assert.IsTrue(conditionalPut);
        Assert.AreEqual(created, handler.Requests.Contains("DELETE web.config"));
        Assert.Contains("DELETE token", handler.Requests);
    }

    [TestMethod]
    public async Task HttpWebDavAwaitsFailureAndRemainsUsableForNextBatch()
    {
        using var warmup = new Handler(name => $"{name}.answer");
        using var handler = new RecordingHandler();
        var failure = new TaskCompletionSource<HttpStatusCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Respond = request => request.Method == HttpMethod.Delete && request.RequestUri!.AbsolutePath == "/first"
            ? failure.Task : Task.FromResult(HttpStatusCode.OK);
        var options = new WebDavOptions { Path = "https://files.example.test", IsRootPath = false };
        using var http = new HttpClient(handler, false);
        var wrapper = new WebDavClientWrapper(null, _log, null!, null!, initialClient: new WebDavClient(http));
        using var plugin = new DavPlugin(options, Parameters(warmup), wrapper);
        using var scope = Scope(plugin);
        await plugin.PrepareChallenge(Context(scope, "first"));
        var cleanup = plugin.CleanUp();
        var waiting = !cleanup.IsCompleted;
        failure.SetResult(HttpStatusCode.Conflict);
        Assert.IsTrue(waiting, "Cleanup returned before the server replied.");
        var report = await Assert.ThrowsExactlyAsync<AggregateException>(() => cleanup);
        Assert.HasCount(1, report.InnerExceptions);
        Assert.Contains("409", report.InnerExceptions[0].Message);
        await plugin.PrepareChallenge(Context(scope, "second"));
        await plugin.CleanUp();
        CollectionAssert.AreEqual(new[] { "PUT first", "DELETE first", "PUT second", "DELETE second" }, handler.Requests);
    }
}

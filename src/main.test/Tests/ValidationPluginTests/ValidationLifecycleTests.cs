using ACMESharp.Authorizations;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using Autofac;
using FluentFTP;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins;
using PKISharp.WACS.Plugins.Base;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins.Any;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using LogService = PKISharp.WACS.UnitTests.Mock.Services.LogService;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests
{
    [TestClass]
    public partial class ValidationLifecycleTests
    {
        private readonly LogService _log = new();
        private readonly MockSettingsService _settings = ManualSettings();
        private static MockSettingsService ManualSettings(int delay = 0, bool preValidate = false) => new(new Settings
        {
            Validation = new ValidationSettings
            {
                Dns = new DnsSettings
                {
                    PropagationDelay = delay,
                    TryAuthoritativeServers = false,
                    Substitution = new SubstitutionSettings { Enabled = false },
                    PreValidation = new PreValidationSettings { Enabled = preValidate }
                }
            }
        });

        private sealed class Handler(Func<string, string> body) : HttpMessageHandler
        {
            public int Requests;
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Interlocked.Increment(ref Requests);
                return Task.FromResult(new HttpResponseMessage { Content = new StringContent(body(request.RequestUri!.Segments[^1])) });
            }
        }

        private sealed class Proxy(Handler handler) : Mock.Services.ProxyService, IProxyService
        {
            public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
        }

        private sealed class Input(params string[] choices) : Mock.Services.InputService([.. choices]), IInputService
        {
            public readonly List<string> Prompts = [];
            public readonly List<string?> Values = [];
            public Func<string, Task<bool>> Respond = _ => Task.FromResult(true);
            public new Task<TResult> ChooseRequired<TSource, TResult>(string what, IEnumerable<TSource> options, Func<TSource, Choice<TResult>> creator)
            {
                var choices = options.Select(creator).ToList();
                Values.AddRange(choices.Select(c => c.Description));
                return Task.FromResult(choices.First().Item);
            }
            public new void Show(string? label, string? value = null, int level = 0) => Values.Add(value);
            public new Task<bool> Wait(string message = "")
            {
                Prompts.Add(message);
                return Respond(message);
            }
        }

        private HttpValidationParameters Parameters(Handler handler, Input? input = null) =>
            new(_log, input ?? new Input(), _settings, new Proxy(handler), new Renewal(), RunLevel.None);

        private Manual ManualPlugin(Handler handler, Input input) =>
            new(new LookupClientProvider(null!, _log, _settings), Parameters(handler, input), input, _log, _settings);

        private static IContainer Scope(IValidationPlugin plugin, ScriptOptions? script = null, AcmeClient? client = null)
        {
            var type = script == null ? typeof(Manual) : typeof(Script);
            var meta = new Plugin(type, type.GetCustomAttributes(false).OfType<IPluginMeta>().First(), Steps.Validation);
            var target = new Target(new DnsIdentifier("example.test"));
            var builder = new ContainerBuilder();
            if (client != null) builder.RegisterInstance(client);
            builder.RegisterInstance(new PluginBackend<IValidationPlugin, IValidationPluginCapability, ValidationPluginOptions>(
                meta, plugin, script == null ? new ManualValidationCapability(target) : new ScriptValidationCapability(target, script),
                script == null ? new ManualOptions() : script));
            return builder.Build();
        }

        private static ValidationContext Context(IContainer scope, string name, bool dns = false, bool valid = false)
        {
            var backend = scope.Resolve<PluginBackend<IValidationPlugin, IValidationPluginCapability, ValidationPluginOptions>>();
            var domain = $"{name}.example.test";
            var auth = new AcmeAuthorization
            {
                Identifier = new AcmeIdentifier { Type = "dns", Value = domain },
                Status = valid ? "valid" : "pending",
                Challenges = [new AcmeChallenge { Type = dns ? "dns-01" : "http-01", Token = name, Url = "/challenge" }]
            };
            var target = new Target(Identifier.Parse(auth));
            var order = new OrderContext(scope, new Order(new Renewal(), target), RunLevel.None);
            var authorization = new AuthorizationContext(order, auth, "https://ca.example.test/auth");
            return new ValidationContext(scope, new ValidationContextParameters(authorization, target.Parts.Single(), backend.Options, backend.Meta))
            {
                ChallengeDetails = dns
                    ? new Dns01ChallengeValidationDetails { DnsRecordName = $"_acme-challenge.{domain}", DnsRecordValue = name }
                    : new Http01ChallengeValidationDetails
                    {
                        HttpResourceName = name,
                        HttpResourceUrl = $"http://{domain}/{name}",
                        HttpResourceValue = $"{name}.answer"
                    }
            };
        }

        [TestMethod]
        public async Task ManualOffersTemporaryDnsFirstRegardlessOfServerOrder()
        {
            using var handler = new Handler(_ => "");
            var input = new Input();
            var plugin = ManualPlugin(handler, input);
            var result = await plugin.SelectChallenge([new() { Type = "http-01" }, new() { Type = "dns-01" }]);
            Assert.AreEqual("dns-01", result?.Type);
            CollectionAssert.AreEqual(new[] { "Create a temporary DNS record", "Upload a file" }, input.Values);
        }

        private sealed class OfflineDns(LookupClientProvider resolver, LogService log, Input input, MockSettingsService settings)
            : ManualDns(resolver, log, input, settings)
        {
            public int Checks;
            internal override Task<IEnumerable<string>> QueryTxt(LookupClientWrapper client, string domain) =>
                Task.FromResult<IEnumerable<string>>(++Checks == 1 ? [] : ["first"]);
        }

        [TestMethod]
        [DataRow("1", true, 2)]
        [DataRow("2", true, 1)]
        [DataRow("3", false, 1)]
        public async Task ManualDnsChecksOnlyOncePerAttemptAndKeepsConfirmedRecordForCleanup(string choice, bool success, int checks)
        {
            var settings = ManualSettings(preValidate: true);
            var input = new Input(choice);
            var dns = new OfflineDns(new LookupClientProvider(null!, _log, settings), _log, input, settings);
            using var scope = Scope(dns);
            Assert.AreEqual(success, await dns.PrepareChallenge(Context(scope, "first", true)));
            await dns.CleanUp();
            Assert.AreEqual(checks, dns.Checks);
            Assert.HasCount(2, input.Prompts);
            Assert.Contains("deleted the record", input.Prompts.Last());
        }

        [TestMethod]
        public async Task ManualDnsCommitRespectsRetryThenIgnore()
        {
            using var handler = new Handler(_ => "");
            var input = new Input("1", "2");
            var settings = ManualSettings(preValidate: true);
            var resolver = new LookupClientProvider(null!, _log, settings);
            var checks = 0;
            resolver.GetSystemClient().QueryAsync = (_, _, _) =>
            {
                checks++;
                throw new TimeoutException("Synthetic TXT timeout");
            };
            var plugin = new Manual(resolver, Parameters(handler, input), input, _log, settings);
            using var scope = Scope(plugin);
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "first", true)));
            await plugin.Commit();
            await plugin.CleanUp();
            Assert.AreEqual(2, checks);
            Assert.HasCount(2, input.Prompts);
        }

        [TestMethod]
        public async Task ManualDnsWaitsOncePerConfirmedBatchWithoutPrevalidation()
        {
            using var handler = new Handler(name => $"{name}.answer");
            var input = new Input();
            var settings = ManualSettings(delay: 1);
            var plugin = new Manual(new LookupClientProvider(null!, _log, settings), Parameters(handler, input), input, _log, settings);
            using var scope = Scope(plugin);
            int Delays() => _log.InfoMessages.Count(message => message.Contains("global DNS propagation"));

            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "first", true)));
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "second", true)));
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "third")));
            Assert.AreEqual(0, Delays());
            await plugin.Commit();
            await plugin.Commit();
            Assert.AreEqual(1, Delays());
            await plugin.CleanUp();

            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "aborted", true)));
            await plugin.CleanUp();
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "fourth")));
            await plugin.Commit();
            await plugin.CleanUp();
            input.Respond = _ => Task.FromResult(false);
            Assert.IsFalse(await plugin.PrepareChallenge(Context(scope, "cancelled", true)));
            await plugin.Commit();
            await plugin.CleanUp();
            Assert.AreEqual(1, Delays());
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task ManualWaitsForAllRecordsAndFilesAcrossMixedBatches(bool dnsFirst)
        {
            using var handler = new Handler(name => $"{name}.answer");
            var input = new Input();
            var plugin = ManualPlugin(handler, input);
            using var scope = Scope(plugin);
            foreach (var dns in new[] { dnsFirst, !dnsFirst })
            {
                Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "first", dns)));
                Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "second", dns)));
            }
            input.Values.Clear();
            var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            input.Respond = message => message.Contains("record") ? ready.Task : Task.FromResult(true);
            var cleanup = plugin.CleanUp();
            Assert.IsFalse(cleanup.IsCompleted);
            ready.SetResult(true);
            await cleanup;
            await plugin.CleanUp();
            Assert.HasCount(8, input.Prompts);
            foreach (var name in new[] { "first", "second" })
            {
                Assert.Contains($"\"{name}\"", input.Values);
                Assert.IsTrue(input.Values.Any(path => Path.GetFileName(path) == name));
            }
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "third")));
            await plugin.CleanUp();
            Assert.HasCount(10, input.Prompts);
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task ManualEscapeSkipsUnconfirmedWriteAndKeepsPreviousCleanup(bool dns)
        {
            using var handler = new Handler(name => $"{name}.answer");
            var input = new Input();
            var plugin = ManualPlugin(handler, input);
            using var scope = Scope(plugin);
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "first")));
            input.Respond = _ => Task.FromResult(false);
            Assert.IsFalse(await plugin.PrepareChallenge(Context(scope, "second", dns)));
            input.Respond = _ => Task.FromResult(true);
            await plugin.CleanUp();
            Assert.AreEqual(1, handler.Requests);
            Assert.HasCount(3, input.Prompts);
            Assert.Contains("deleted the file", input.Prompts.Last());
        }

        [TestMethod]
        [DataRow("1", true, 2)]
        [DataRow("2", true, 1)]
        [DataRow("3", false, 1)]
        public async Task ManualRetriesOnlyTheCheckAndCleansUpEvenAfterAbort(string choice, bool success, int requests)
        {
            var first = true;
            using var handler = new Handler(name =>
            {
                if (!first) return $"{name}.answer";
                first = false;
                return "wrong";
            });
            var input = new Input(choice);
            var plugin = ManualPlugin(handler, input);
            using var scope = Scope(plugin);
            Assert.AreEqual(success, await plugin.PrepareChallenge(Context(scope, "first")));
            await plugin.CleanUp();
            Assert.AreEqual(requests, handler.Requests);
            Assert.HasCount(2, input.Prompts);
        }

        [TestMethod]
        public async Task ManualCleanupContinuesAfterDeclinedRemoval()
        {
            using var handler = new Handler(name => $"{name}.answer");
            var input = new Input();
            var plugin = ManualPlugin(handler, input);
            using var scope = Scope(plugin);
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "first", true)));
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "second")));
            input.Respond = message => Task.FromResult(!message.Contains("record"));
            await Assert.ThrowsExactlyAsync<AggregateException>(plugin.CleanUp);
            await plugin.CleanUp();
            Assert.HasCount(4, input.Prompts);
            Assert.Contains("deleted the file", input.Prompts.Last());
        }

        // Subclasses of Script inherit its plugin registration and interfere with discovery.
        private sealed class RecordingScript
        {
            public readonly ConcurrentQueue<string> Calls = new();
            public readonly TaskCompletionSource Ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public string? Fail;
            public Script Create(ScriptOptions options, HttpValidationParameters pars) =>
                new(options, null!, pars.LogService, null!, null!, null!, pars, pars.Settings) { ExecuteScript = Run };

            private async Task<ScriptResult> Run(string script, string args,
                Dictionary<string, string?> replacements, Dictionary<string, string?> censoredReplacements)
            {
                Assert.AreEqual("***", censoredReplacements["Token"]);
                Assert.AreEqual(Path.GetFileName(replacements["Path"]), replacements["FileName"]);
                var call = await ScriptClient.ReplaceTokens(args, replacements);
                call = call.Replace(replacements["Path"]!, replacements["FileName"]);
                Calls.Enqueue(call);
                await Ready.Task;
                return new ScriptResult { Success = call != Fail };
            }
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(1)]
        [DataRow(2)]
        [DataRow(3)]
        public async Task ScriptKeepsEachFileWithItsOwnDomainAndContent(int mode)
        {
            using var handler = new Handler(name => $"{name}.answer");
            var options = new ScriptOptions { Script = "fake", ChallengeType = "http-01", Parallelism = mode };
            var runner = new RecordingScript();
            var plugin = runner.Create(options, Parameters(handler));
            using var scope = Scope(plugin, options);
            var first = plugin.PrepareChallenge(Context(scope, "first"));
            var parallel = plugin.Parallelism.HasFlag(ParallelOperations.Prepare);
            var second = parallel ? plugin.PrepareChallenge(Context(scope, "second")) : null;
            Assert.HasCount(parallel ? 2 : 1, runner.Calls);
            runner.Ready.SetResult();
            Assert.IsTrue(await first);
            Assert.IsTrue(await (second ?? plugin.PrepareChallenge(Context(scope, "second"))));
            await plugin.Commit();
            runner.Fail = "cleanup first.example.test first first.answer";
            await Assert.ThrowsExactlyAsync<AggregateException>(plugin.CleanUp);
            await plugin.CleanUp();
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "third")));
            await plugin.CleanUp();
            CollectionAssert.AreEqual(new[]
            {
                "prepare first.example.test first first.answer", "prepare second.example.test second second.answer",
                "cleanup first.example.test first first.answer", "cleanup second.example.test second second.answer",
                "prepare third.example.test third third.answer", "cleanup third.example.test third third.answer"
            }, runner.Calls.ToArray());
        }

        [TestMethod]
        public async Task FailedSecondScriptDoesNotWarmUpOrDeleteUnconfirmedFile()
        {
            using var handler = new Handler(name => $"{name}.answer");
            var options = new ScriptOptions { Script = "fake", ChallengeType = "http-01" };
            var runner = new RecordingScript { Fail = "prepare second.example.test second second.answer" };
            var plugin = runner.Create(options, Parameters(handler));
            runner.Ready.SetResult();
            using var scope = Scope(plugin, options);
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "first")));
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.PrepareChallenge(Context(scope, "second")));
            await plugin.CleanUp();
            Assert.AreEqual(1, handler.Requests);
            Assert.HasCount(3, runner.Calls);
            Assert.AreEqual("cleanup first.example.test first first.answer", runner.Calls.Last());
        }

        [TestMethod]
        [DataRow(false, "http-01")]
        [DataRow(true, "http-01")]
        [DataRow(false, null)]
        [DataRow(false, "dns-01")]
        public async Task MissingOrMismatchedScriptNeverSubmitsAnAnswer(bool valid, string? type)
        {
            using var handler = new Handler(_ => throw new InvalidOperationException("Unexpected network request"));
            using var http = new HttpClient(handler);
            var account = new Clients.Acme.Account(new AccountDetails { Kid = "https://ca.example.test/account", Payload = new() }, new AccountSigner("ES256"));
            var client = new AcmeClient(http, _log, _log, _settings, new ServiceDirectory { NewNonce = "/nonce" }, account);
            var options = new ScriptOptions { ChallengeType = type, Script = "missing-validation-script.test" };
            var plugin = new Script(options, null!, _log, new ScriptClient(_log, _settings), null!, null!, Parameters(handler), _settings);
            using var scope = Scope(plugin, options, client);
            var context = Context(scope, "first", valid: valid);
            var validator = new RenewalValidator(null!, _settings, _log, null!, client, null!, new ExceptionHandler(_log));
            await validator.RunBatch(ParallelOperations.None, [context], plugin, valid ? RunLevel.ForceValidation : RunLevel.None);
            Assert.IsNull(context.Challenge);
            Assert.AreEqual(0, handler.Requests);
            Assert.AreEqual(!valid, context.OrderResult.Success == false);
            Assert.Contains(type == "http-01" ? "Error preparing for challenge answer" : "Expected challenge type not available",
                context.OrderResult.ErrorMessages!);
        }

        [TestMethod]
        [DataRow("prepare.ps1", true)]
        [DataRow("PREPARE.PS1", true)]
        [DataRow("prepare.sh", false)]
        public async Task PowerShellReceivesAQuotedToken(string script, bool quoted)
        {
            using var handler = new Handler(_ => "");
            var calls = new List<string>();
            var options = new ScriptOptions { Script = script, ChallengeType = "dns-01" };
            var plugin = new Script(options, null!, _log, null!, null!, null!, Parameters(handler), _settings)
            {
                ExecuteScript = (_, args, _, _) =>
                {
                    calls.Add(args);
                    return Task.FromResult(new ScriptResult { Success = true });
                }
            };
            await plugin.Create("example.test", "_acme-challenge.example.test", "-token");
            await plugin.Delete("example.test", "_acme-challenge.example.test", "-token");
            Assert.HasCount(2, calls);
            Assert.IsTrue(calls.All(args => args.Contains("\"{Token}\"") == quoted));
        }

        private sealed class FailingCommit : IValidationPlugin
        {
            public ParallelOperations Parallelism => ParallelOperations.Answer;
            public Task<AcmeChallenge?> SelectChallenge(List<AcmeChallenge> supportedChallenges) => Task.FromResult(supportedChallenges.FirstOrDefault());
            public Task<bool> PrepareChallenge(ValidationContext context) => Task.FromResult(true);
            public Task Commit() => throw new InvalidOperationException("Test commit failure");
            public Task CleanUp() => Task.CompletedTask;
        }

        [TestMethod]
        [DataRow(true)]
        [DataRow(false)]
        public async Task FailedCommitOnlyFailsOrdersThatStillNeedValidation(bool valid)
        {
            using var http = new HttpClient();
            var account = new Clients.Acme.Account(new AccountDetails { Kid = "https://ca.example.test/account", Payload = new() }, new AccountSigner("ES256"));
            var client = new AcmeClient(http, _log, _log, _settings, new ServiceDirectory(), account);
            var plugin = new FailingCommit();
            using var scope = Scope(plugin, client: client);
            var context = Context(scope, "first", valid: valid);
            var validator = new RenewalValidator(null!, _settings, _log, null!, client, null!, new ExceptionHandler(_log));
            await validator.RunBatch(ParallelOperations.None, [context], plugin, RunLevel.ForceValidation);
            Assert.AreEqual(!valid, context.OrderResult.Success == false);
            Assert.Contains("Validation plugin commit stage failed", context.OrderResult.ErrorMessages!);
        }

        private sealed class UploadClient(LogService log) : Clients.FtpClient(null, null, null!, log, null!)
        {
            public FtpStatus Status;
            public FtpRemoteExists Mode;
            internal override Task<FtpStatus> UploadStream(Uri uri, Stream stream, FtpRemoteExists mode)
            {
                Mode = mode;
                return Task.FromResult(Status);
            }
        }

        private sealed class UploadPlugin(UploadClient client, HttpValidationParameters pars)
            : HttpValidation<ManualOptions>(new ManualOptions { Path = "ftp://files.example.test" }, pars)
        {
            protected override char PathSeparator => '/';
            public readonly List<string> Deleted = [];
            protected override Task WriteFile(string path, string content) => client.Upload(path, content);
            protected override Task DeleteFile(string path)
            {
                Deleted.Add(Path.GetFileName(path));
                if (Deleted.Count == 1) throw new IOException("Test delete failure");
                return Task.CompletedTask;
            }
            protected override Task DeleteFolder(string path) => Task.CompletedTask;
            protected override Task<bool> IsEmpty(string path) => Task.FromResult(false);
        }

        [TestMethod]
        [DataRow(FtpStatus.Failed)]
        [DataRow(FtpStatus.Skipped)]
        public async Task FailedUploadIsNotTrackedAndLaterDeleteFailureDoesNotStopCleanup(FtpStatus status)
        {
            using var handler = new Handler(_ => "advisory mismatch");
            var client = new UploadClient(_log) { Status = status };
            var plugin = new UploadPlugin(client, Parameters(handler));
            using var scope = Scope(plugin);
            var first = Context(scope, "first");
            await Assert.ThrowsExactlyAsync<IOException>(() => plugin.PrepareChallenge(first));
            await plugin.CleanUp();
            Assert.AreEqual(0, handler.Requests);
            Assert.IsEmpty(plugin.Deleted);
            client.Status = FtpStatus.Success;
            Assert.IsTrue(await plugin.PrepareChallenge(first));
            Assert.IsTrue(await plugin.PrepareChallenge(Context(scope, "second")));
            var error = await Assert.ThrowsExactlyAsync<AggregateException>(plugin.CleanUp);
            Assert.HasCount(1, error.InnerExceptions);
            await plugin.CleanUp();
            CollectionAssert.AreEqual(new[] { "first", "second" }, plugin.Deleted);
        }
    }
}

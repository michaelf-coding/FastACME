using ACMESharp.Crypto;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests;

[TestClass]
public sealed class AccountTermsTests
{
    private const string ViewerPrompt = "Open in default application?";
    private const string ConsentPrompt = "Do you agree with the terms?";
    private static int InteractiveQuestionCount => Environment.IsPrivilegedProcess ? 1 : 2;

    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();
    private readonly Authority _authority = new();
    private readonly Input _input = new();

    [TestCleanup]
    public void Cleanup()
    {
        _authority.Dispose();
        _root.Delete(true);
    }

    private async Task Register(RunLevel mode, bool acceptTos = false, bool createFolder = true,
        Action<string>? prepare = null)
    {
        var settings = new Settings { Client = new ClientSettings { ConfigurationPath = _root.FullName } };
        var command = "--emailaddress test@example.org" + (acceptTos ? " --accepttos" : "");
        using var scope = MockContainer.TestScope(commandLine: command, settings: settings);
        var config = (Mock.Services.MockSettingsService)scope.Resolve<ISettings>();
        config.BaseUri = new Uri("https://ca.example/directory");
        if (createFolder)
        {
            Directory.CreateDirectory(config.Client.ConfigurationPath);
        }
        prepare?.Invoke(config.Client.ConfigurationPath);
        var manager = scope.Resolve<AcmeClientManager>(
            new TypedParameter(typeof(IInputService), _input),
            new TypedParameter(typeof(IProxyService), new Proxy(_authority)));
        await manager.CreateAuthorizedClient(mode);
    }

    private async Task AssertRegistrationStopped(RunLevel mode, bool acceptTos = false, bool createFolder = true)
    {
        await Assert.ThrowsExactlyAsync<Exception>(() => Register(mode, acceptTos, createFolder));
        Assert.AreEqual(0, _authority.RegistrationAttempts);
    }

    [TestMethod]
    [DataRow(true, true)]
    [DataRow(true, false)]
    [DataRow(true, null)]
    [DataRow(false, true)]
    [DataRow(false, false)]
    [DataRow(false, null)]
    public async Task OnlyUnprivilegedUsersAreOfferedAViewer(bool isPrivileged, bool? answer)
    {
        var path = Path.Combine(_root.FullName, "terms-of-service.txt");
        _input.Agree = answer;

        var accepted = await AcmeClientManager.PresentTermsOfService(_input, path, isPrivileged);

        Assert.AreEqual(path, _input.TermsPath);
        string[] expectedQuestions = isPrivileged ? [ConsentPrompt] : [ViewerPrompt, ConsentPrompt];
        CollectionAssert.AreEqual(expectedQuestions, _input.Questions);
        Assert.AreEqual(answer == true, accepted);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task SigningFallbackPreservesTheDecision(bool offersTerms)
    {
        _authority.OffersTerms = offersTerms;
        _authority.RejectFirstSigner = true;
        _input.Agree = true;

        await Register(RunLevel.Interactive);

        Assert.AreEqual(offersTerms ? 1 : 0, _authority.Downloads);
        Assert.HasCount(offersTerms ? InteractiveQuestionCount : 0, _input.Questions);
        CollectionAssert.AreEqual(new[] { offersTerms, offersTerms }, _authority.Agreements);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task UnattendedFlagOnlyAcceptsAdvertisedTerms(bool offersTerms)
    {
        _authority.OffersTerms = offersTerms;
        await Register(RunLevel.Unattended, acceptTos: true);

        Assert.AreEqual(offersTerms ? 1 : 0, _authority.Downloads);
        Assert.IsEmpty(_input.Questions);
        CollectionAssert.AreEqual(new[] { offersTerms }, _authority.Agreements);
    }

    [TestMethod]
    [DataRow(RunLevel.Interactive, null)]
    [DataRow(RunLevel.Interactive, false)]
    [DataRow(RunLevel.Unattended, null)]
    public async Task DefaultOrRefusalStopsRegistration(RunLevel mode, bool? answer)
    {
        _input.Agree = answer;
        await AssertRegistrationStopped(mode);

        Assert.HasCount(mode == RunLevel.Interactive ? InteractiveQuestionCount : 0, _input.Questions);
    }

    [TestMethod]
    [DataRow(HttpStatusCode.ServiceUnavailable, "Unavailable", true)]
    [DataRow(HttpStatusCode.PartialContent, "Partial", true)]
    [DataRow(HttpStatusCode.OK, "", true)]
    [DataRow(HttpStatusCode.OK, " \t\r\n", true)]
    [DataRow(HttpStatusCode.OK, null, true)]
    [DataRow(HttpStatusCode.OK, null, false)]
    public async Task FailedDownloadStopsRegistration(HttpStatusCode status, string? body, bool acceptTos)
    {
        _authority.Terms = () => body == null
            ? throw new HttpRequestException("Offline")
            : new HttpResponseMessage(status) { Content = new StringContent(body) };

        await AssertRegistrationStopped(RunLevel.Unattended, acceptTos);

        Assert.AreEqual(1, _authority.Downloads);
    }

    [TestMethod]
    public async Task FailedWriteStopsRegistrationEvenWithFlag()
    {
        await AssertRegistrationStopped(RunLevel.Unattended, acceptTos: true, createFolder: false);
        Assert.AreEqual(1, _authority.Downloads);
    }

    [TestMethod]
    public async Task OversizedDocumentStopsRegistration()
    {
        _authority.Terms = () => new()
        {
            Content = new ByteArrayContent(new byte[AcmeClientManager.MaxTermsOfServiceSize + 1])
        };

        await AssertRegistrationStopped(RunLevel.Unattended, acceptTos: true);

        Assert.AreEqual(1, _authority.Downloads);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ExistingEntryIsReplacedByRegularFile(bool link)
    {
        var other = Path.Combine(_root.FullName, "other.txt");
        File.WriteAllText(other, "Other");
        var stored = "";

        await Register(RunLevel.Unattended, acceptTos: true, prepare: folder =>
        {
            stored = Path.Combine(folder, "terms-of-service.txt");
            if (!link)
            {
                File.WriteAllText(stored, "Previous");
                return;
            }
            try
            {
                File.CreateSymbolicLink(stored, other);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Assert.Inconclusive("This account cannot create symbolic links.");
            }
        });

        Assert.IsNull(new FileInfo(stored).LinkTarget);
        Assert.AreEqual("Terms", File.ReadAllText(stored));
        Assert.AreEqual("Other", File.ReadAllText(other));
    }

    [TestMethod]
    public async Task FailedPromptStopsRegistration()
    {
        _input.FailPrompt = true;
        await AssertRegistrationStopped(RunLevel.Interactive);
        Assert.HasCount(InteractiveQuestionCount, _input.Questions);
    }

    private sealed class Input() : Mock.Services.InputService([]), IInputService
    {
        public List<string> Questions { get; } = [];
        public string? TermsPath { get; private set; }
        public bool? Agree { get; set; }
        public bool FailPrompt { get; set; }

        public new void Show(string? label, string? value = null, int level = 0)
        {
            if (label == "Terms of service")
            {
                TermsPath = value;
            }
        }

        public new Task<bool> PromptYesNo(string message, bool defaultOption)
        {
            Questions.Add(message);
            if (message != ConsentPrompt)
            {
                return Task.FromResult(false); // Never launch a viewer in tests.
            }
            if (FailPrompt)
            {
                throw new IOException("Input unavailable");
            }
            return Task.FromResult(Agree ?? defaultOption);
        }
    }

    private sealed class Proxy(HttpMessageHandler handler) : Mock.Services.ProxyService, IProxyService
    {
        public new Task<HttpClient> GetHttpClient(bool checkSsl = true) => Task.FromResult(new HttpClient(handler, false));
    }

    private sealed class Authority : HttpMessageHandler
    {
        public bool OffersTerms { get; set; } = true;
        public bool RejectFirstSigner { get; set; }
        public int Downloads { get; private set; }
        public int RegistrationAttempts { get; private set; }
        public List<bool> Agreements { get; } = [];
        public Func<HttpResponseMessage> Terms { get; set; } = () => new() { Content = new StringContent("Terms") };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/directory":
                    var directory = new
                    {
                        newNonce = "https://ca.example/nonce",
                        newAccount = "https://ca.example/account",
                        meta = OffersTerms ? new { termsOfService = "https://ca.example/terms.txt" } : null
                    };
                    return new() { Content = new StringContent(JsonSerializer.Serialize(directory)) };
                case "/terms.txt":
                    Downloads++;
                    return Terms();
                case "/nonce":
                    return new() { Headers = { { "Replay-Nonce", "nonce" } } };
                case "/account":
                    RegistrationAttempts++;
                    var signed = JsonElement.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                    var payload = JsonElement.Parse(Base64Tool.UrlDecode(signed.GetProperty("payload").GetString()!));
                    Agreements.Add(payload.GetProperty("termsOfServiceAgreed").GetBoolean());
                    if (RejectFirstSigner && Agreements.Count == 1)
                    {
                        var problem = new StringContent("""{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm"}""");
                        problem.Headers.ContentType = new MediaTypeHeaderValue("application/problem+json");
                        return new(HttpStatusCode.BadRequest) { Content = problem };
                    }
                    return new(HttpStatusCode.Created)
                    {
                        Headers = { { "Location", "https://ca.example/account/1" }, { "Replay-Nonce", "next" } },
                        Content = new StringContent("""{"status":"valid"}""")
                    };
                default:
                    throw new InvalidOperationException("Unexpected request");
            }
        }
    }
}

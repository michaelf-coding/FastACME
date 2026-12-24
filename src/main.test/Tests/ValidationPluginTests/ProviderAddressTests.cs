using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

/// <summary>
/// The base address of a DNS provider uses HTTPS unless Validation.AllowInsecureTransport is set
/// </summary>
[TestClass]
public class ProviderAddressTests
{
    private const string Http = "http://api.example.test/v2";
    private const string Https = "https://api.example.test/v2";

    private readonly Mock.Services.LogService _log = new();
    private readonly RecordingProxy _proxy = new();
    private readonly ProtectedStringFactory _protection;
    private readonly SecretServiceManager _secrets;

    public ProviderAddressTests()
    {
        _protection = new ProtectedStringFactory(new MockProtector(), _log);
        _secrets = new SecretServiceManager(null!, null!, null!, _log);
    }

    public static IEnumerable<object?[]> Addresses =>
        from provider in new[] { "Czechia", "Level27", "Webnames" }
        from item in new (string? Address, bool Allow, bool Accepted)[]
        {
            (null, false, true),
            (Https, false, true),
            (Http, false, false),
            (Http, true, true),
            ("api.example.test/v2", true, false),
            ("ftp://api.example.test/v2", true, false)
        }
        select new object?[] { provider, item.Address, item.Allow, item.Accepted };

    [TestMethod]
    [DynamicData(nameof(Addresses))]
    public async Task IsCheckedWhenOptionsAreCreated(string provider, string? address, bool allow, bool accepted)
    {
        var settings = Settings(allow);
        Func<Task<string?>> create = provider switch
        {
            "Czechia" => async () => (await new CzechiaOptionsFactory(
                Arguments<CzechiaArguments>(address, "--apibaseuri", "--apitoken", "key"), settings).Default())!.ApiBaseUri,
            "Level27" => async () => (await new Level27OptionsFactory(
                Arguments<Level27Arguments>(address, "--apibaseurl", "--apikey", "key"), settings).Default())!.ApiBaseUrl,
            _ => async () => (await new WebnamesOptionsFactory(
                Arguments<WebnamesArguments>(address, "--apioverridebaseurl", "--apiusername", "user", "--apikey", "key"), settings).Default())!.APIOverrideBaseURL
        };
        if (accepted)
        {
            Assert.AreEqual(address, await create());
        }
        else
        {
            var error = await Assert.ThrowsExactlyAsync<Exception>(create);
            Assert.Contains("Validation.AllowInsecureTransport", error.Message);
        }
    }

    [TestMethod]
    [DynamicData(nameof(Addresses))]
    public async Task IsCheckedBeforeARequest(string provider, string? address, bool allow, bool accepted)
    {
        var settings = Settings(allow);
        var domains = new DomainParseService(_log, new Mock.Services.ProxyService(), settings);
        await domains.Initialize();
        var key = _protection.Protect("key");
        switch (provider)
        {
            case "Czechia":
                await Create(new Czechia(new CzechiaOptions { ApiToken = key, ApiBaseUri = address },
                    _proxy, null!, _secrets, _log, settings, domains));
                break;
            case "Level27":
                await Create(new Level27Validation(new Level27Options { ApiKey = key, ApiBaseUrl = address },
                    null!, _log, settings, _proxy, _secrets, domains));
                break;
            default:
                await Create(new Webnames(new WebnamesOptions { APIUsername = "user", APIKey = key, APIOverrideBaseURL = address },
                    null!, _log, settings, _proxy, _secrets, domains));
                break;
        }

        if (accepted)
        {
            Assert.IsNotEmpty(_proxy.Requests);
            Assert.StartsWith((address ?? "https:/") + "/", _proxy.Requests[0]);
        }
        else
        {
            Assert.IsEmpty(_proxy.Requests);
            Assert.HasCount(1, _log.ErrorMessages);
        }
        Assert.HasCount(accepted && address == Http ? 1 : 0, _log.WarningMessages);
    }

    private static async Task Create<T>(DnsValidation<T> plugin) where T : DnsValidation<T> =>
        Assert.IsFalse(await plugin.CreateRecord(new(null!, new DnsLookupResult("_acme-challenge.example.org", []), "value")));

    private static MockSettingsService Settings(bool allowInsecureTransport) => new(new Settings
    {
        Acme = new AcmeSettings { PublicSuffixListUri = "" },
        Validation = new ValidationSettings { AllowInsecureTransport = allowInsecureTransport }
    });

    private ArgumentsInputService Arguments<T>(string? address, string name, params string[] others)
    {
        var parser = new ArgumentsParser(_log, new Assemblies(typeof(T)), address == null ? others : [.. others, name, address]);
        return new(_log, parser, new Mock.Services.InputService([]), null!, _protection);
    }

    private sealed class Assemblies : AssemblyService
    {
        public Assemblies(Type arguments) : base(new Mock.Services.LogService())
        {
            _allTypes.Clear();
            _allTypes.Add(new(arguments));
        }
    }

    /// <summary>
    /// Records the requested addresses and answers each request with an error
    /// </summary>
    private sealed class RecordingProxy : HttpMessageHandler, IProxyService
    {
        public List<string> Requests { get; } = [];

        public SslProtocols SslProtocols { get; set; }
        public WindowsProxyUsePolicy ProxyType => OperatingSystem.IsWindows() ? WindowsProxyUsePolicy.DoNotUseProxy : default;
        public void Disable() { }
        public Task<IWebProxy?> GetWebProxy() => Task.FromResult<IWebProxy?>(null);
        public Task<HttpMessageHandler> GetHttpMessageHandler() => throw new NotSupportedException();
        public Task<HttpClient> GetHttpClient(bool checkSsl = true) => throw new NotSupportedException();
        public Task<HttpClient> GetSensitiveHttpClient() => Task.FromResult(new HttpClient(this, false));

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            {
                RequestMessage = request,
                Content = new StringContent("{}")
            });
        }
    }
}

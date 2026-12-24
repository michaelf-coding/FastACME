using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Net;
using System.Net.Http;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using TransIpPlugin = PKISharp.WACS.Plugins.ValidationPlugins.Dns.TransIp;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

/// <summary>
/// Provider API calls use the HTTP client that only follows redirects on the same host
/// </summary>
[TestClass]
public class ProviderHttpClientTests
{
    private readonly Mock.Services.LogService _log = new();
    private readonly RecordingProxy _proxy = new();
    private readonly ProtectedStringFactory _protection;
    private readonly SecretServiceManager _secrets;
    private readonly MockSettingsService _settings = new(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });

    public ProviderHttpClientTests()
    {
        _protection = new ProtectedStringFactory(new MockProtector(), _log);
        _secrets = new SecretServiceManager(null!, null!, null!, _log);
    }

    private static DnsValidation<T>.DnsValidationRecord Record<T>() where T : DnsValidation<T> =>
        new(null!, new DnsLookupResult("_acme-challenge.example.org.", []), "value");

    private void AssertSensitiveClientOnly()
    {
        Assert.IsGreaterThan(0, _proxy.Sensitive);
        Assert.AreEqual(0, _proxy.Regular);
    }

    private static async Task IgnoreFailure(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch
        {
            // The stub endpoint answers every request with an error.
        }
    }

    [TestMethod]
    public async Task ProvidersBasedOnDnsValidationUseTheSensitiveClient()
    {
        var parser = new DomainParseService(_log, new Mock.Services.ProxyService(), _settings);
        await parser.Initialize();
        var options = new GodaddyOptions { Token = _protection.Protect("token") };
        using var plugin = new GodaddyDnsValidation(null!, _log, _settings, parser, options, _secrets, _proxy);
        await IgnoreFailure(() => plugin.CreateRecord(Record<GodaddyDnsValidation>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task CloudflareUsesTheSensitiveClient()
    {
        var options = new CloudflareOptions { ApiToken = _protection.Protect("token") };
        using var plugin = new Cloudflare(options, _proxy, null!, _secrets, _log, _settings);
        await IgnoreFailure(() => plugin.CreateRecord(Record<Cloudflare>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task DigitalOceanUsesTheSensitiveClient()
    {
        var options = new DigitalOceanOptions { ApiToken = _protection.Protect("token") };
        using var plugin = new DigitalOcean(options, null!, _secrets, _log, _proxy, _settings);
        await IgnoreFailure(() => plugin.CreateRecord(Record<DigitalOcean>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task AliyunUsesTheSensitiveClient()
    {
        var options = new ALiYunOptions { ApiServer = "dns.aliyuncs.com", ApiID = _protection.Protect("id"), ApiSecret = _protection.Protect("secret") };
        using var plugin = new ALiYun(_secrets, null!, _log, _settings, _proxy, options);
        await IgnoreFailure(() => plugin.CreateRecord(Record<ALiYun>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task ArsysUsesTheSensitiveClient()
    {
        var parser = new DomainParseService(_log, new Mock.Services.ProxyService(), _settings);
        await parser.Initialize();
        var options = new ArsysOptions { DNSApiKey = _protection.Protect("key") };
        using var plugin = new Arsys(options, null!, _log, _settings, _proxy, _secrets, parser);
        await IgnoreFailure(() => plugin.CreateRecord(Record<Arsys>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task DnsMadeEasyUsesTheSensitiveClient()
    {
        var options = new DnsMadeEasyOptions { ApiKey = _protection.Protect("key"), ApiSecret = _protection.Protect("secret") };
        using var plugin = new DnsMadeEasyDnsValidation(null!, _log, _settings, null!, options, _secrets, _proxy);
        await IgnoreFailure(() => plugin.CreateRecord(Record<DnsMadeEasyDnsValidation>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task HetznerUsesTheSensitiveClient()
    {
        var options = new HetznerOptions { ApiToken = _protection.Protect("token") };
        using var plugin = new Hetzner(options, _proxy, null!, _secrets, _log, _settings);
        await IgnoreFailure(() => plugin.CreateRecord(Record<Hetzner>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task TransIpUsesTheSensitiveClient()
    {
        var parser = new DomainParseService(_log, _proxy, _settings);
        await parser.Initialize();
        _proxy.Reset();
        var options = new TransIpOptions { Login = "user", PrivateKey = _protection.Protect("key") };
        using var plugin = new TransIpPlugin(null!, _log, _proxy, _settings, parser, _secrets, options);
        await IgnoreFailure(() => plugin.CreateRecord(Record<TransIpPlugin>()));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task TransIpKeyCheckUsesTheSensitiveClient()
    {
        var parser = new ArgumentsParser(_log, new Assemblies(), ["--transip-login", "user", "--transip-privatekey", "key"]);
        var arguments = new ArgumentsInputService(_log, parser, new Mock.Services.InputService([]), null!, _protection);
        var factory = new TransIpOptionsFactory(arguments, _secrets, _protection, _log, _proxy);
        await IgnoreFailure(() => factory.Default());
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task KeyVaultUsesTheSensitiveClient()
    {
        var options = new KeyVaultOptions { UseMsi = true, VaultName = "vault", CertificateName = "certificate" };
        var plugin = new KeyVault(options, _secrets, _proxy, _log);
        await IgnoreFailure(() => plugin.Save(null!, null!));
        AssertSensitiveClientOnly();
    }

    [TestMethod]
    public async Task ZeroSslUsesTheSensitiveClient()
    {
        var client = new ZeroSsl(_proxy, _log);
        Assert.IsNull(await client.Register("user@example.org"));
        Assert.IsNull(await client.Obtain("key"));
        Assert.AreEqual(2, _proxy.Sensitive);
        Assert.AreEqual(0, _proxy.Regular);
    }

    [TestMethod]
    public async Task RestUsesTheSensitiveClient()
    {
        _proxy.Status = HttpStatusCode.OK;
        var options = new RestOptions { SecurityToken = _protection.Protect("token"), UseHttps = true };
        var plugin = new Rest(_proxy, _log, _secrets, options);
        await plugin.PrepareChallenge(null!, new ACMESharp.Authorizations.Http01ChallengeValidationDetails
        {
            HttpResourceUrl = "https://example.test/.well-known/acme-challenge/fixture",
            HttpResourceValue = "fixture"
        });
        await plugin.Commit();
        Assert.AreEqual(1, _proxy.Sensitive);
        await plugin.CleanUp();
        await plugin.CleanUp();
        Assert.AreEqual(2, _proxy.Sensitive);
        Assert.AreEqual(0, _proxy.Regular);
    }

    private sealed class Assemblies : AssemblyService
    {
        public Assemblies() : base(new Mock.Services.LogService())
        {
            _allTypes.Clear();
            _allTypes.Add(new(typeof(TransIpArguments)));
        }
    }

    private sealed class RecordingProxy : IProxyService
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.ServiceUnavailable;
        public int Regular { get; private set; }
        public int Sensitive { get; private set; }

        public void Reset() => Regular = Sensitive = 0;

        public SslProtocols SslProtocols { get; set; }
        public WindowsProxyUsePolicy ProxyType => OperatingSystem.IsWindows() ? WindowsProxyUsePolicy.DoNotUseProxy : default;
        public void Disable() { }
        public Task<IWebProxy?> GetWebProxy() => Task.FromResult<IWebProxy?>(null);
        public Task<HttpMessageHandler> GetHttpMessageHandler() => throw new NotSupportedException();

        public Task<HttpClient> GetHttpClient(bool checkSsl = true)
        {
            Regular++;
            return Task.FromResult(new HttpClient(new Stub(Status)));
        }

        public Task<HttpClient> GetSensitiveHttpClient()
        {
            Sensitive++;
            return Task.FromResult(new HttpClient(new Stub(Status)));
        }
    }

    private sealed class Stub(HttpStatusCode status) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(status)
            {
                RequestMessage = request,
                Content = new StringContent("{}")
            });
    }
}

using ACMESharp.Protocol.Resources;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SettingsTests;

[TestClass]
public class AcmeTransportTests
{
    private static InheritSettings Configuration(string endpoint, bool? allowInsecure = null) =>
        new(new Settings { Acme = new AcmeSettings { DefaultBaseUri = new Uri(endpoint), AllowInsecureBaseUri = allowInsecure } });

    [TestMethod]
    public void HttpEndpointIsRefusedWithoutTheSetting()
    {
        var error = Assert.ThrowsExactly<InvalidOperationException>(() =>
            SettingsService.ChooseBaseUri(Configuration("http://ca.example/directory"), new MainArguments()));
        StringAssert.Contains(error.Message, "Acme.AllowInsecureBaseUri");
    }

    [TestMethod]
    public void HttpArgumentIsRefusedWithoutTheSetting()
    {
        var args = new MainArguments { BaseUri = "http://ca.example/directory" };
        var error = Assert.ThrowsExactly<InvalidOperationException>(() =>
            SettingsService.ChooseBaseUri(Configuration("https://ca.example/directory"), args));
        StringAssert.Contains(error.Message, "--baseuri");
    }

    [TestMethod]
    public void HttpEndpointIsAcceptedWithTheSetting()
    {
        var settings = Configuration("https://ca.example/directory", allowInsecure: true);
        var args = new MainArguments { BaseUri = "http://ca.example/directory" };
        Assert.AreEqual(new Uri(args.BaseUri), SettingsService.ChooseBaseUri(settings, args));
    }

    [TestMethod]
    [DataRow("http://localhost:14000/dir")]
    [DataRow("http://127.0.0.1:14000/dir")]
    [DataRow("http://[::1]:14000/dir")]
    [DataRow("https://ca.example/directory")]
    public void HttpsAndLoopbackEndpointsAreAccepted(string endpoint)
    {
        Assert.AreEqual(new Uri(endpoint), SettingsService.ChooseBaseUri(Configuration(endpoint), new MainArguments()));
        Assert.AreEqual(new Uri(endpoint), SettingsService.ChooseBaseUri(Configuration("https://ca.example/"), new MainArguments { BaseUri = endpoint }));
    }

    private static readonly Uri Base = new("https://ca.example/directory");

    private static ServiceDirectory Directory() => new()
    {
        NewNonce = "https://ca.example/nonce",
        NewAccount = "https://ca.example/account",
        NewOrder = "https://ca.example/order",
        RevokeCert = "https://ca.example/revoke",
        KeyChange = "https://ca.example/key-change",
        RenewalInfo = "https://ca.example/renewal-info",
        Meta = new DirectoryMeta { TermsOfService = "https://ca.example/terms.pdf" }
    };

    [TestMethod]
    public void DirectoryWithHttpsEndpointsIsAccepted()
    {
        Assert.IsNull(AcmeClientManager.FindInsecureDirectoryUrl(Directory(), Base));
        var directory = Directory();
        directory.Meta!.TermsOfService = "data:text/plain,Terms";
        Assert.IsNull(AcmeClientManager.FindInsecureDirectoryUrl(directory, Base));
    }

    [TestMethod]
    [DataRow("http://ca.example/order")]
    [DataRow("/order")]
    [DataRow("order")]
    [DataRow("ftp://ca.example/order")]
    public void DirectoryEndpointThatIsNotAbsoluteHttpsIsReported(string value)
    {
        var directory = Directory();
        directory.NewOrder = value;
        Assert.AreEqual(value, AcmeClientManager.FindInsecureDirectoryUrl(directory, Base));
    }

    [TestMethod]
    public void HttpTermsOfServiceIsReported()
    {
        var directory = Directory();
        directory.Meta!.TermsOfService = "http://ca.example/terms.pdf";
        Assert.AreEqual("http://ca.example/terms.pdf", AcmeClientManager.FindInsecureDirectoryUrl(directory, Base));
    }

    [TestMethod]
    public void DirectoryOfHttpServerIsNotChecked()
    {
        var directory = Directory();
        directory.NewOrder = "http://localhost:14000/order";
        Assert.IsNull(AcmeClientManager.FindInsecureDirectoryUrl(directory, new Uri("http://localhost:14000/dir")));
    }

    [TestMethod]
    public async Task HttpsOnlyHandlerRefusesOtherSchemes()
    {
        var inner = new Counter();
        using var client = new HttpClient(new HttpsOnlyHandler(inner));
        await Assert.ThrowsExactlyAsync<HttpRequestException>(() => client.GetAsync("http://ca.example/order"));
        Assert.AreEqual(0, inner.Requests);
        using var response = await client.GetAsync("https://ca.example/order");
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(1, inner.Requests);
    }

    [TestMethod]
    public async Task HttpsOnlyClientRefusesHttpBeforeConnecting()
    {
        var log = new Mock.Services.LogService();
        var proxy = new Services.ProxyService(log, new MockSettingsService(), new SecretServiceManager(null!, null!, null!, log));
        using var client = await proxy.GetHttpsOnlyHttpClient();
        var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() => client.GetAsync("http://ca.example/order"));
        StringAssert.Contains(error.Message, "only allows https");
    }

    [TestMethod]
    [DataRow(null, true)]
    [DataRow("", false)]
    [DataRow(" ", false)]
    [DataRow("[System]", true)]
    [DataRow("http://proxy.example:8080", true)]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task EmptyProxyUrlTurnsProxyOff(string? url, bool expected)
    {
        using var handler = await ProxyHandler(url, bypass: false);
        Assert.AreEqual(expected, handler.UseProxy);
        Assert.AreEqual(url?.StartsWith("http") == true, handler.Proxy != null);
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("[System]")]
    [DataRow("http://proxy.example:8080")]
    public async Task ProxyBypassTurnsProxyOff(string? url)
    {
        using var handler = await ProxyHandler(url, bypass: true);
        Assert.IsFalse(handler.UseProxy);
        Assert.IsNull(handler.Proxy);
    }

    private static async Task<HttpClientHandler> ProxyHandler(string? url, bool bypass)
    {
        var log = new Mock.Services.LogService();
        var settings = new MockSettingsService(new Settings { Proxy = new ProxySettings { Url = url } });
        var proxy = new Services.ProxyService(log, settings, new SecretServiceManager(null!, null!, null!, log));
        if (bypass)
        {
            proxy.Disable();
        }
        return (HttpClientHandler)await proxy.GetHttpMessageHandler();
    }

    private sealed class Counter : HttpMessageHandler
    {
        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        }
    }
}

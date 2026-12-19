using ACMESharp.Crypto;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.AcmeClientTests;

[TestClass]
public sealed class AcmeLocationTests
{
    private const string AccountUrl = "https://ca.example/account/a%20b/%c3%a9?x=%2F";
    private const string OrderUrl = "https://ca.example/order/%C3%A9%20a?x=%2f";

    [TestMethod]
    [DataRow(false, HttpStatusCode.Created)]
    [DataRow(true, HttpStatusCode.Redirect)]
    public async Task LeavesOrdinaryClientsAndRedirectsUnchanged(bool acme, HttpStatusCode status)
    {
        using var server = new Authority(status);
        using var scope = MockContainer.TestScope();
        IProxyService proxy = new Proxy(scope.Resolve<ILogService>(), scope.Resolve<ISettings>(),
            scope.Resolve<SecretServiceManager>(), server);
        using var client = acme ? await proxy.GetAcmeHttpClient(checkSsl: true, httpsOnly: true) :
            await proxy.GetHttpsOnlyHttpClient();

        using var response = await client.PostAsync("https://ca.example/account", null);

        Assert.AreEqual(status, response.StatusCode);
        Assert.AreEqual(new Uri(AccountUrl).ToString(), response.Headers.Location!.ToString());
    }

    [TestMethod]
    [DataRow(HttpStatusCode.Created)]
    [DataRow(HttpStatusCode.OK)]
    public async Task PreservesLocationsThroughRegistrationAndOrderPolling(HttpStatusCode status)
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var settings = new Settings { Client = new ClientSettings { ConfigurationPath = root.FullName } };
            using var scope = MockContainer.TestScope(commandLine: "--emailaddress test@example.test", settings: settings);
            var config = (Mock.Services.MockSettingsService)scope.Resolve<ISettings>();
            config.BaseUri = new Uri("https://ca.example/directory");
            Directory.CreateDirectory(config.Client.ConfigurationPath);
            using var server = new Authority(status);
            var proxy = new Proxy(scope.Resolve<ILogService>(), config, scope.Resolve<SecretServiceManager>(), server);
            var manager = scope.Resolve<AcmeClientManager>(new TypedParameter(typeof(IProxyService), proxy));

            var client = await manager.CreateAuthorizedClient(RunLevel.Unattended);
            var order = await client.CreateOrder([new DnsIdentifier("example.test")], new());
            var refreshed = await client.GetOrderDetails(order.OrderUrl!);

            Assert.AreEqual((AccountUrl, OrderUrl), (server.PollKid, server.PollUrl));
            Assert.AreEqual(AccountUrl, client.Account.Details.Kid);
            Assert.AreEqual(AccountUrl, scope.Resolve<AccountManager>().LoadAccount()!.Details.Kid);
            Assert.AreEqual(OrderUrl, order.OrderUrl);
            Assert.AreEqual(OrderUrl, refreshed.OrderUrl);
            Assert.AreEqual(OrderUrl, server.PollRequest);
        }
        finally
        {
            root.Delete(true);
        }
    }

    private sealed class Proxy(ILogService log, ISettings settings, SecretServiceManager secrets, HttpMessageHandler server)
        : ProxyService(log, settings, secrets)
    {
        internal override Task<HttpMessageHandler> GetHttpMessageHandler(bool checkSsl, bool sensitive = false) =>
            Task.FromResult(server);
    }

    private sealed class Authority(HttpStatusCode status) : HttpMessageHandler
    {
        public string? PollKid { get; private set; }
        public string? PollUrl { get; private set; }
        public string? PollRequest { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            switch (request.RequestUri!.AbsolutePath)
            {
                case "/directory":
                    return new() { Content = new StringContent("""
                        {"newNonce":"https://ca.example/nonce","newAccount":"https://ca.example/account","newOrder":"https://ca.example/order"}
                        """) };
                case "/nonce":
                    return new() { Headers = { { "Replay-Nonce", "nonce" } } };
                case "/account":
                    return new(status)
                    {
                        Headers = { { "Location", AccountUrl }, { "Replay-Nonce", "nonce" } },
                        Content = new StringContent("""{"status":"valid"}""")
                    };
                case "/order":
                    return new(status)
                    {
                        Headers = { { "Location", OrderUrl }, { "Replay-Nonce", "nonce" } },
                        Content = new StringContent("""{"status":"pending"}""")
                    };
                default:
                    Assert.AreEqual(HttpMethod.Post, request.Method);
                    PollRequest = request.RequestUri.OriginalString;
                    var signed = JsonElement.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
                    var header = JsonElement.Parse(Base64Tool.UrlDecode(signed.GetProperty("protected").GetString()!));
                    PollKid = header.GetProperty("kid").GetString();
                    PollUrl = header.GetProperty("url").GetString();
                    return new()
                    {
                        Headers = { { "Replay-Nonce", "nonce" } },
                        Content = new StringContent("""{"status":"ready"}""")
                    };
            }
        }
    }
}

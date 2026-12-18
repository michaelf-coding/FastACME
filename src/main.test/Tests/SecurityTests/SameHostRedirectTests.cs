using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class SameHostRedirectTests
    {
        private sealed record Seen(HttpMethod Method, Uri Uri, string? Body, string? Header);

        /// <summary>
        /// Answers each request with the next configured response
        /// </summary>
        private sealed class Endpoint(params Func<HttpRequestMessage, HttpResponseMessage>[] responses) : HttpMessageHandler
        {
            public List<Seen> Requests { get; } = [];

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var body = request.Content == null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
                var header = request.Headers.TryGetValues("X-Api-Key", out var values) ? values.Single() : null;
                Requests.Add(new Seen(request.Method, request.RequestUri!, body, header));
                var response = responses[Math.Min(Requests.Count - 1, responses.Length - 1)](request);
                response.RequestMessage = request;
                return response;
            }
        }

        private static Func<HttpRequestMessage, HttpResponseMessage> Redirect(HttpStatusCode status, string location) =>
            _ => new HttpResponseMessage(status) { Headers = { Location = new Uri(location, UriKind.RelativeOrAbsolute) } };

        private static Func<HttpRequestMessage, HttpResponseMessage> Ok() =>
            _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("done") };

        private static HttpClient Client(Endpoint endpoint) => new(new SameHostRedirectHandler(endpoint));

        private static HttpRequestMessage Post(string uri) => new(HttpMethod.Post, uri)
        {
            Content = new StringContent("{\"value\":1}", Encoding.UTF8, "application/json"),
            Headers = { { "X-Api-Key", "key" } }
        };

        [TestMethod]
        [DataRow("https://api.example.com/v2/records")]
        [DataRow("/v2/records")]
        public async Task RedirectOnTheSameHostIsFollowed(string location)
        {
            var endpoint = new Endpoint(Redirect(HttpStatusCode.TemporaryRedirect, location), Ok());
            using var client = Client(endpoint);
            using var response = await client.SendAsync(Post("https://api.example.com/v1/records"));

            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
            Assert.HasCount(2, endpoint.Requests);
            var second = endpoint.Requests[1];
            Assert.AreEqual(new Uri("https://api.example.com/v2/records"), second.Uri);
            Assert.AreEqual(HttpMethod.Post, second.Method);
            Assert.AreEqual("{\"value\":1}", second.Body);
            Assert.AreEqual("key", second.Header);
        }

        [TestMethod]
        [DataRow("https://other.example.com/v1/records")]
        [DataRow("http://api.example.com/v1/records")]
        [DataRow("https://api.example.com:8443/v1/records")]
        public async Task RedirectToAnotherHostSchemeOrPortIsRefused(string location)
        {
            var endpoint = new Endpoint(Redirect(HttpStatusCode.Found, location), Ok());
            using var client = Client(endpoint);
            var error = await Assert.ThrowsExactlyAsync<HttpRequestException>(() =>
                client.SendAsync(Post("https://api.example.com/v1/records")));

            Assert.HasCount(1, endpoint.Requests);
            StringAssert.Contains(error.Message, "https://api.example.com");
        }

        [TestMethod]
        public async Task SeeOtherContinuesWithGet()
        {
            var endpoint = new Endpoint(Redirect(HttpStatusCode.SeeOther, "/v1/status"), Ok());
            using var client = Client(endpoint);
            using var response = await client.SendAsync(Post("https://api.example.com/v1/records"));

            Assert.AreEqual(HttpMethod.Get, endpoint.Requests[1].Method);
            Assert.IsNull(endpoint.Requests[1].Body);
            Assert.AreEqual("key", endpoint.Requests[1].Header);
        }

        [TestMethod]
        public async Task PermanentRedirectKeepsMethodAndBody()
        {
            var endpoint = new Endpoint(Redirect(HttpStatusCode.PermanentRedirect, "/v1/records/"), Ok());
            using var client = Client(endpoint);
            using var response = await client.SendAsync(new HttpRequestMessage(HttpMethod.Put, "https://api.example.com/v1/records")
            {
                Content = new StringContent("payload")
            });

            Assert.AreEqual(HttpMethod.Put, endpoint.Requests[1].Method);
            Assert.AreEqual("payload", endpoint.Requests[1].Body);
        }

        [TestMethod]
        public async Task NumberOfRedirectsIsLimited()
        {
            var endpoint = new Endpoint(Redirect(HttpStatusCode.Found, "/again"));
            using var client = Client(endpoint);
            await Assert.ThrowsExactlyAsync<HttpRequestException>(() =>
                client.GetAsync("https://api.example.com/start"));

            Assert.HasCount(SameHostRedirectHandler.MaxRedirects + 1, endpoint.Requests);
        }

        [TestMethod]
        public async Task ResponsesWithoutRedirectArePassedThrough()
        {
            var endpoint = new Endpoint(_ => new HttpResponseMessage(HttpStatusCode.NotFound));
            using var client = Client(endpoint);
            using var response = await client.GetAsync("https://api.example.com/missing");

            Assert.AreEqual(HttpStatusCode.NotFound, response.StatusCode);
            Assert.HasCount(1, endpoint.Requests);
        }

        [TestMethod]
        public async Task SensitiveClientUsesTheRedirectRules()
        {
            var proxy = new ProxyService(new Mock.Services.LogService(), new Mock.Services.MockSettingsService(), null!);
            using var client = await proxy.GetSensitiveHttpClient();
            var handler = typeof(HttpMessageInvoker)
                .GetField("_handler", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
                .GetValue(client);
            Assert.IsInstanceOfType<SameHostRedirectHandler>(handler);
        }
    }
}

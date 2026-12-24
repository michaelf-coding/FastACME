using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    /// <summary>
    /// The validation listener of the Linux builds
    /// </summary>
    [TestClass]
    [OSCondition(OperatingSystems.Linux)]
    public class KestrelSelfHosterTests
    {
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(60);
        private const string Prefix = "/.well-known/acme-challenge/";

        private sealed class Options(int port, bool https) : ISelfHosterOptions
        {
            public int? Port => port;
            public bool? Https => https;
        }

        private readonly LogService _log = new(false);
        private KestrelSelfHoster? _hoster;

        private async Task<Uri> Start(bool https = false)
        {
            for (var attempt = 1; ; attempt++)
            {
                using var probe = new TcpListener(IPAddress.Loopback, 0);
                probe.Start();
                var port = ((IPEndPoint)probe.LocalEndpoint).Port;
                probe.Stop();
                _hoster = new KestrelSelfHoster(new Options(port, https), new MockSettingsService(), _log);
                _hoster.Challenges["token-1"] = "token-1.value";
                try
                {
                    await _hoster.Start();
                    return new Uri($"{(https ? "https" : "http")}://127.0.0.1:{port}{Prefix}");
                }
                catch (IOException) when (attempt < 5)
                {
                    // Port was taken between probing and binding
                    await _hoster.Stop();
                }
            }
        }

        [TestCleanup]
        public async Task Cleanup()
        {
            if (_hoster != null)
            {
                await _hoster.Stop();
            }
        }

        private static HttpClient Client() => new(new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true }
        }) { Timeout = TestLimit };

        /// <summary>
        /// Send a request as written and return everything that the listener
        /// answers before it closes the connection
        /// </summary>
        private static async Task<string> Send(Uri address, string request)
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, address.Port);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes(request));
            using var received = new MemoryStream();
            try
            {
                await stream.CopyToAsync(received).WaitAsync(TestLimit);
            }
            catch (IOException)
            {
                // A reset is an equally valid way for the connection to end
            }
            return Encoding.ASCII.GetString(received.ToArray());
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task ChallengeIsServed(bool https)
        {
            var address = await Start(https);
            using var client = Client();
            using var response = await client.GetAsync(new Uri(address, "token-1"));
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
            Assert.AreEqual("token-1.value", await response.Content.ReadAsStringAsync());
            Assert.IsFalse(response.Headers.Contains("Server"));
            CollectionAssert.Contains(_log.VerboseMessages.ToList(), "Serving file {name} to {ip}");
        }

        [TestMethod]
        [DataRow(Prefix + "token-3", "Couldn't serve file {name}")]
        [DataRow(Prefix + "readme.txt", "Couldn't serve unknown path")]
        [DataRow(Prefix + "folder/token-1", "Couldn't serve unknown path")]
        [DataRow(Prefix, "Couldn't serve unknown path")]
        [DataRow("/token-1", "Couldn't serve unknown path")]
        public async Task OtherPathsAreNotFound(string path, string message)
        {
            var address = await Start();
            using var client = Client();
            using var response = await client.GetAsync(new Uri(address, path));
            Assert.AreEqual(HttpStatusCode.NotFound, response.StatusCode);
            CollectionAssert.AreEqual(new[] { message }, _log.VerboseMessages.ToList());
            Assert.IsEmpty(_log.WarningMessages);
        }

        [TestMethod]
        public async Task RequestsWithABodyAreRefused()
        {
            var address = await Start();
            using var client = Client();
            using var response = await client.PostAsync(new Uri(address, "token-1"), new StringContent("content"));
            Assert.AreEqual(HttpStatusCode.MethodNotAllowed, response.StatusCode);
            Assert.StartsWith("HTTP/1.1 413", await Send(address, $"GET {Prefix}token-1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n"));
        }

        [TestMethod]
        public async Task LongRequestsAreRefused()
        {
            var address = await Start();
            Assert.StartsWith("HTTP/1.1 414", await Send(address, $"GET {Prefix}{new string('a', 4096)} HTTP/1.1\r\nHost: localhost\r\n\r\n"));
            Assert.StartsWith("HTTP/1.1 431", await Send(address, $"GET {Prefix}token-1 HTTP/1.1\r\nHost: localhost\r\nX-Test: {new string('a', 20000)}\r\n\r\n"));
        }

        [TestMethod]
        public async Task IncompleteRequestsAreClosed()
        {
            var address = await Start();
            var started = DateTime.UtcNow;
            Assert.StartsWith("HTTP/1.1 408", await Send(address, $"GET {Prefix}token-1 HTTP/1.1\r\n"));
            Assert.IsLessThan(KestrelSelfHoster.RequestTimeout * 2, DateTime.UtcNow - started);
        }
    }
}

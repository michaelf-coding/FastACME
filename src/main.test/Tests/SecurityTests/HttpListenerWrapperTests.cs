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
    [TestClass]
    public class HttpListenerWrapperTests
    {
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(60);
        private const string Prefix = "/.well-known/acme-challenge/";
        private const int LargeResponseLength = 32 * 1024 * 1024;

        private sealed class Options(int port) : ISelfHosterOptions
        {
            public int? Port => port;
            public bool? Https => false;
        }

        private static int FreePort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            var port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        /// <summary>
        /// Start a listener on a free loopback port
        /// </summary>
        private static async Task<HttpListenerWrapper> Start(LogService log, TimeSpan? responseTimeout = null)
        {
            for (var attempt = 1; ; attempt++)
            {
                var wrapper = new HttpListenerWrapper(new Options(FreePort()), new MockSettingsService(), log, "localhost")
                {
                    ResponseTimeout = responseTimeout ?? HttpListenerWrapper.DefaultResponseTimeout
                };
                try
                {
                    await wrapper.Start();
                    return wrapper;
                }
                catch (HttpListenerException) when (attempt < 5)
                {
                    // Port was taken between probing and binding
                }
            }
        }

        private static HttpClient Client() => new(new SocketsHttpHandler { UseProxy = false }) { Timeout = TestLimit };

        private static Uri Url(HttpListenerWrapper wrapper, string name) => new($"http://localhost:{wrapper.Port}{Prefix}{name}");

        /// <summary>
        /// Request the large response over a raw connection with a small
        /// receive buffer and read only the start of the response
        /// </summary>
        private static async Task<TcpClient> StartSlowRead(HttpListenerWrapper wrapper)
        {
            var client = default(TcpClient);
            foreach (var address in await Dns.GetHostAddressesAsync("localhost"))
            {
                var candidate = new TcpClient(address.AddressFamily) { ReceiveBufferSize = 4096 };
                try
                {
                    await candidate.ConnectAsync(address, wrapper.Port);
                    client = candidate;
                    break;
                }
                catch (SocketException)
                {
                    candidate.Dispose();
                }
            }
            Assert.IsNotNull(client);
            var stream = client.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET {Prefix}large HTTP/1.1\r\nHost: localhost:{wrapper.Port}\r\n\r\n"));
            const string status = "HTTP/1.1 200";
            var buffer = new byte[status.Length];
            await stream.ReadExactlyAsync(buffer).AsTask().WaitAsync(TestLimit);
            Assert.AreEqual(status, Encoding.ASCII.GetString(buffer));
            return client;
        }

        [TestMethod]
        public async Task ChallengeIsServed()
        {
            var log = new LogService(false);
            var wrapper = await Start(log);
            try
            {
                wrapper.Challenges["token-1"] = "token-1.value";
                using var client = Client();
                Assert.AreEqual("token-1.value", await client.GetStringAsync(Url(wrapper, "token-1")));
            }
            finally
            {
                await wrapper.Stop();
            }
        }

        [TestMethod]
        public async Task RequestsAreAnsweredWhileAnotherClientReadsSlowly()
        {
            var log = new LogService(false);
            var wrapper = await Start(log, TimeSpan.FromMinutes(10));
            try
            {
                wrapper.Challenges["large"] = new string('a', LargeResponseLength);
                wrapper.Challenges["token-1"] = "token-1.value";
                wrapper.Challenges["token-2"] = "token-2.value";
                using var slow = await StartSlowRead(wrapper);
                using var client = Client();
                var first = client.GetStringAsync(Url(wrapper, "token-1"));
                var second = client.GetStringAsync(Url(wrapper, "token-2"));
                Assert.AreEqual("token-1.value", await first.WaitAsync(TestLimit));
                Assert.AreEqual("token-2.value", await second.WaitAsync(TestLimit));
            }
            finally
            {
                await wrapper.Stop();
            }
        }

        [TestMethod]
        public async Task ResponseThatIsNotReadInTimeIsClosed()
        {
            var log = new LogService(false);
            var wrapper = await Start(log, TimeSpan.FromSeconds(1));
            try
            {
                wrapper.Challenges["large"] = new string('a', LargeResponseLength);
                using var slow = await StartSlowRead(wrapper);
                var deadline = DateTime.UtcNow + TestLimit;
                while (!log.VerboseMessages.Contains("Response not completed: {message}"))
                {
                    Assert.IsTrue(DateTime.UtcNow < deadline);
                    await Task.Delay(50);
                }
                var stream = slow.GetStream();
                var buffer = new byte[64 * 1024];
                var total = 0L;
                try
                {
                    int read;
                    while ((read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TestLimit)) > 0)
                    {
                        total += read;
                    }
                }
                catch (IOException)
                {
                    // A reset is an equally valid way for the connection to end
                }
                Assert.IsTrue(total < LargeResponseLength);
            }
            finally
            {
                await wrapper.Stop();
            }
        }

        [TestMethod]
        public async Task UnknownPathIsLoggedWithFixedText()
        {
            var log = new LogService(false);
            var wrapper = await Start(log);
            try
            {
                using var client = Client();
                using var response = await client.GetAsync(Url(wrapper, "readme.txt"));
                Assert.AreEqual(HttpStatusCode.NotFound, response.StatusCode);
                CollectionAssert.Contains(log.VerboseMessages.ToList(), "Couldn't serve unknown path");
                CollectionAssert.DoesNotContain(log.VerboseMessages.ToList(), "Couldn't serve file {name}");
                Assert.IsEmpty(log.WarningMessages);
            }
            finally
            {
                await wrapper.Stop();
            }
        }

        [TestMethod]
        public async Task MissingTokenIsLoggedByName()
        {
            var log = new LogService(false);
            var wrapper = await Start(log);
            try
            {
                using var client = Client();
                using var response = await client.GetAsync(Url(wrapper, "token-3"));
                Assert.AreEqual(HttpStatusCode.NotFound, response.StatusCode);
                CollectionAssert.Contains(log.VerboseMessages.ToList(), "Couldn't serve file {name}");
                CollectionAssert.DoesNotContain(log.VerboseMessages.ToList(), "Couldn't serve unknown path");
                Assert.IsEmpty(log.WarningMessages);
            }
            finally
            {
                await wrapper.Stop();
            }
        }
    }
}

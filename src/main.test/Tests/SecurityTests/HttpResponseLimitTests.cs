using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class HttpResponseLimitTests
    {
        private const int Limit = 16 * 1024 * 1024;
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(60);

        private static PKISharp.WACS.Services.ProxyService Proxy() =>
            new(new LogService(false), new MockSettingsService(), null!);

        /// <summary>
        /// Serve a single response from a loopback socket and return the
        /// body of a GET request made with a client from the ProxyService
        /// </summary>
        private static async Task<int> Download(int bodyLength, bool chunked)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                var server = Serve(listener, bodyLength, chunked);
                try
                {
                    using var client = await Proxy().GetHttpClient();
                    var body = await client.GetByteArrayAsync(new Uri($"http://127.0.0.1:{port}/")).WaitAsync(TestLimit);
                    return body.Length;
                }
                finally
                {
                    await server.WaitAsync(TestLimit);
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        private static async Task Serve(TcpListener listener, int bodyLength, bool chunked)
        {
            using var connection = await listener.AcceptTcpClientAsync();
            var stream = connection.GetStream();
            try
            {
                var received = new StringBuilder();
                var buffer = new byte[4096];
                while (!received.ToString().Contains("\r\n\r\n"))
                {
                    var read = await stream.ReadAsync(buffer);
                    if (read == 0)
                    {
                        return;
                    }
                    received.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }
                var headers = chunked ?
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n" :
                    $"HTTP/1.1 200 OK\r\nContent-Length: {bodyLength}\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(headers));
                var block = new byte[64 * 1024];
                Array.Fill(block, (byte)'a');
                var remaining = bodyLength;
                while (remaining > 0)
                {
                    var size = Math.Min(block.Length, remaining);
                    if (chunked)
                    {
                        await stream.WriteAsync(Encoding.ASCII.GetBytes($"{size:x}\r\n"));
                    }
                    await stream.WriteAsync(block.AsMemory(0, size));
                    if (chunked)
                    {
                        await stream.WriteAsync("\r\n"u8.ToArray());
                    }
                    remaining -= size;
                }
                if (chunked)
                {
                    await stream.WriteAsync("0\r\n\r\n"u8.ToArray());
                }
            }
            catch (IOException)
            {
                // The client may close the connection before the full body is sent
            }
        }

        [TestMethod]
        public async Task ClientsAreCreatedWithAResponseLimit()
        {
            var proxy = Proxy();
            using var regular = await proxy.GetHttpClient();
            using var insecure = await proxy.GetHttpClient(false);
            using var sensitive = await proxy.GetSensitiveHttpClient();
            Assert.AreEqual(Limit, PKISharp.WACS.Services.ProxyService.MaxResponseContentBufferSize);
            Assert.AreEqual(Limit, regular.MaxResponseContentBufferSize);
            Assert.AreEqual(Limit, insecure.MaxResponseContentBufferSize);
            Assert.AreEqual(Limit, sensitive.MaxResponseContentBufferSize);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task ResponseAtTheLimitIsAccepted(bool chunked) =>
            Assert.AreEqual(Limit, await Download(Limit, chunked));

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task ResponseOverTheLimitIsRejected(bool chunked) =>
            await Assert.ThrowsAsync<HttpRequestException>(() => Download(Limit + 1, chunked));
    }
}

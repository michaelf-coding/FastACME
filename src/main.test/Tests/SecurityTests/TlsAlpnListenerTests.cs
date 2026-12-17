using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using SelfHosting = PKISharp.WACS.Plugins.ValidationPlugins.Tls.SelfHosting;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class TlsAlpnListenerTests
    {
        private static readonly TimeSpan TestLimit = TimeSpan.FromSeconds(30);

        private static X509Certificate2 Certificate()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=example.com", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var ephemeral = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx, "test"), "test");
        }

        private static async Task<(TcpClient Client, TcpClient Accepted)> Connect(TcpListener listener)
        {
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
            return (client, await listener.AcceptTcpClientAsync());
        }

        private static async Task AssertClosed(Task handler, TcpClient client)
        {
            Assert.AreSame(handler, await Task.WhenAny(handler, Task.Delay(TestLimit)));
            await handler;
            var buffer = new byte[16];
            var read = 0;
            try
            {
                read = await client.GetStream().ReadAsync(buffer).AsTask().WaitAsync(TestLimit);
            }
            catch (System.IO.IOException)
            {
                // A reset is an equally valid way for the connection to end
            }
            Assert.AreEqual(0, read);
        }

        [TestMethod]
        public async Task ClientThatNeverStartsTheHandshakeIsDisconnected()
        {
            using var certificate = Certificate();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var (client, accepted) = await Connect(listener);
                using (client)
                {
                    var handler = SelfHosting.HandleClient(accepted, certificate,
                        TimeSpan.FromMilliseconds(250), new LogService(false), CancellationToken.None);
                    await AssertClosed(handler, client);
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        [TestMethod]
        public async Task ClientThatSendsInvalidDataIsDisconnected()
        {
            using var certificate = Certificate();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var (client, accepted) = await Connect(listener);
                using (client)
                {
                    var handler = SelfHosting.HandleClient(accepted, certificate,
                        TestLimit, new LogService(false), CancellationToken.None);
                    await client.GetStream().WriteAsync("GET / HTTP/1.1\r\n\r\n"u8.ToArray());
                    await AssertClosed(handler, client);
                }
            }
            finally
            {
                listener.Stop();
            }
        }

        [TestMethod]
        public async Task CancellationEndsPendingHandshakes()
        {
            using var certificate = Certificate();
            using var cancellation = new CancellationTokenSource();
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var (client, accepted) = await Connect(listener);
                using (client)
                {
                    var handler = SelfHosting.HandleClient(accepted, certificate,
                        TestLimit, new LogService(false), cancellation.Token);
                    cancellation.Cancel();
                    await AssertClosed(handler, client);
                }
            }
            finally
            {
                listener.Stop();
            }
        }
    }
}

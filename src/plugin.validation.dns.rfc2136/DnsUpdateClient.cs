using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Send dynamic updates to a DNS server
    /// </summary>
    internal sealed class DnsUpdateClient(IPEndPoint server, TimeSpan timeout)
    {
        /// <summary>
        /// Send the update over UDP, or over TCP when that brings no usable
        /// answer, and check that the server has accepted it. Sending the
        /// same update twice has no further effect.
        /// </summary>
        public async Task Send(DnsUpdateMessage message)
        {
            byte[]? reply = null;
            try
            {
                reply = await SendUdp(message.Data);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                // Continue with TCP
            }

            // Truncated replies have to be requested again
            if (reply == null || reply.Length < 4 || (reply[2] & 0x02) != 0)
            {
                reply = await SendTcp(message.Data);
            }
            message.VerifyReply(reply, DateTimeOffset.UtcNow);
        }

        private async Task<byte[]> SendUdp(byte[] data)
        {
            using var cancel = new CancellationTokenSource(timeout);
            using var client = new UdpClient(server.AddressFamily);
            client.Connect(server);
            await client.SendAsync(data, cancel.Token);
            return (await client.ReceiveAsync(cancel.Token)).Buffer;
        }

        private async Task<byte[]> SendTcp(byte[] data)
        {
            using var cancel = new CancellationTokenSource(timeout);
            try
            {
                using var client = new TcpClient(server.AddressFamily);
                await client.ConnectAsync(server, cancel.Token);
                var stream = client.GetStream();
                var request = new byte[data.Length + 2];
                BinaryPrimitives.WriteUInt16BigEndian(request, (ushort)data.Length);
                data.CopyTo(request, 2);
                await stream.WriteAsync(request, cancel.Token);
                var length = new byte[2];
                await stream.ReadExactlyAsync(length, cancel.Token);
                var reply = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
                await stream.ReadExactlyAsync(reply, cancel.Token);
                return reply;
            }
            catch (OperationCanceledException ex)
            {
                throw new TimeoutException($"No reply from the DNS server at {server}", ex);
            }
            catch (EndOfStreamException ex)
            {
                throw new InvalidDataException($"The DNS server at {server} closed the connection", ex);
            }
        }
    }
}

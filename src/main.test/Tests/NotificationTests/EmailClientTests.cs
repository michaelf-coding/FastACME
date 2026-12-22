using Microsoft.VisualStudio.TestTools.UnitTesting;
using MimeKit;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Notification;
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.NotificationTests;

[TestClass]
public class EmailClientTests
{
    [TestMethod]
    [DataRow("rejected@example.test", false)]
    [DataRow("", false)]
    [DataRow("accepted@example.test", true)]
    public async Task AttemptsEachMailboxAndReportsCombinedResult(string first, bool expectedSuccess)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var settings = new InheritSettings(new Settings
        {
            Notification = new NotificationSettings
            {
                ComputerName = "fixture",
                Email = new EmailSettings
                {
                    SmtpServer = IPAddress.Loopback.ToString(),
                    SmtpPort = ((IPEndPoint)listener.LocalEndpoint).Port,
                    SmtpLocalDomain = "client.example.test",
                    SmtpSecure = false,
                    SenderAddress = "sender@example.test",
                    ReceiverAddresses = [first, "second@example.test"]
                }
            }
        });
        var client = new EmailClient(new Mock.Services.LogService(), settings, null!);
        var deliveries = AcceptMessages(listener, timeout.Token);
        var success = await client.Send("Fixture", "Message", MessagePriority.Normal).WaitAsync(timeout.Token);

        string[] expected = expectedSuccess ? [first, "second@example.test"] : ["second@example.test"];
        CollectionAssert.AreEqual(expected, await deliveries);
        Assert.AreEqual(expectedSuccess, success);
    }

    // Serve one synthetic SMTP session. Only count a delivery after the whole message arrives.
    private static async Task<List<string>> AcceptMessages(TcpListener listener, CancellationToken token)
    {
        using var connection = await listener.AcceptTcpClientAsync(token);
        using var stream = connection.GetStream();
        using var input = new StreamReader(stream, Encoding.ASCII);
        using var output = new StreamWriter(stream, Encoding.ASCII) { AutoFlush = true, NewLine = "\r\n" };
        var delivered = new List<string>();
        var recipient = "";
        await output.WriteLineAsync("220 mail.example.test");
        while (await input.ReadLineAsync(token) is { } line)
        {
            if (line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase))
            {
                recipient = line["RCPT TO:".Length..].Trim(' ', '<', '>');
                if (recipient == "rejected@example.test")
                {
                    await output.WriteLineAsync("550 Mailbox unavailable");
                    continue;
                }
            }
            else if (line == "DATA")
            {
                await output.WriteLineAsync("354 Send message");
                while ((await input.ReadLineAsync(token) ?? throw new EndOfStreamException()) != ".") { }
                delivered.Add(recipient);
            }
            else if (line == "QUIT")
            {
                await output.WriteLineAsync("221 Goodbye");
                break;
            }
            await output.WriteLineAsync("250 OK");
        }
        return delivered;
    }
}

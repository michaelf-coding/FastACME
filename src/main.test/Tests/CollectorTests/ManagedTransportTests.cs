using FastACME.Reporting;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using static System.Convert;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

/// <summary>
/// Version 2 exchanges over UDP on the loopback interface. The collector side of each
/// test is built from the shared protocol code, so requests and replies cross a real socket.
/// </summary>
[TestClass]
public sealed class ManagedTransportTests
{
    private static readonly byte[] Id = FromHexString("000102030405060708090a0b0c0d0e0f");
    private static readonly byte[] Token = FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static readonly byte[] Secret = SHA256.HashData(Token);
    private static readonly string ClientId = Base64Url.EncodeToString(Id);
    private static readonly CertificateStatus Row = new("www.example.com",
        new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero), "ECDSA P-256", "http-01") { RenewalId = "renewal-1" };

    private readonly UdpClient _listener = new(new IPEndPoint(IPAddress.Loopback, 0));
    private readonly ECDiffieHellman _collector = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _management = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly byte[] _signingKey = CollectorTransport.GenerateKey();

    [TestCleanup]
    public void Cleanup()
    {
        _listener.Dispose();
        _collector.Dispose();
        _management.Dispose();
    }

    private CollectorTarget Target => CollectorTransport.Parse("127.0.0.1",
        ((IPEndPoint)_listener.Client.LocalEndPoint!).Port,
        $"fac1.{Base64Url.EncodeToString(_collector.ExportSubjectPublicKeyInfo())}.{ClientId}.{Base64Url.EncodeToString(Token)}").Target;

    /// <summary>One request as the collector sees it after the checks of the protocol.</summary>
    private sealed record Request(byte[] Header, ReportCipher Cipher, JsonElement Body, IPEndPoint Remote,
        byte[][] Datagrams)
    {
        public byte[] ReplyKey => Base64Url.DecodeFromChars(Body.GetProperty("replyKey").GetString()!);
        public string Kind => Body.GetProperty("kind").GetString()!;
    }

    // Receive, authenticate, reassemble, decrypt and verify one version 2 request.
    private async Task<Request> ReceiveAsync(CancellationToken cancellationToken)
    {
        byte[] admission = ReportFrame.AdmissionKey(Secret, 2);
        byte[]? header = null, envelope = null;
        var datagrams = new List<byte[]>();
        IPEndPoint? remote = null;
        int received = 0;
        while (envelope == null || received < envelope.Length)
        {
            var packet = await _listener.ReceiveAsync(cancellationToken);
            byte[] data = packet.Buffer;
            CollectionAssert.AreEqual(HMACSHA256.HashData(admission, data[..^ReportFrame.Mac]), data[^ReportFrame.Mac..]);
            header ??= data[..ReportFrame.Header];
            CollectionAssert.AreEqual(header, data[..ReportFrame.Header]);
            Assert.AreEqual(2, ReportFrame.Version(header));
            CollectionAssert.AreEqual(Id, header[4..20]);
            envelope ??= new byte[BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(36))];
            int index = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(ReportFrame.Header));
            var part = data.AsSpan(ReportFrame.Prefix, data.Length - ReportFrame.Prefix - ReportFrame.Mac);
            part.CopyTo(envelope.AsSpan(index * ReportFrame.Chunk));
            received += part.Length;
            datagrams.Add(data);
            remote = packet.RemoteEndPoint;
        }
        using var peer = P256.Import(envelope.AsSpan(0, 65));
        var cipher = ReportCipher.Create(_collector, peer, false, Secret, Id, header!);
        byte[] clear = cipher.Open(envelope.AsSpan(65), header!);
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(_signingKey, out _);
        CollectionAssert.AreEqual(signer.ExportSubjectPublicKeyInfo(), clear[..91]);
        Assert.IsTrue(signer.VerifyData(clear.AsSpan(155), clear.AsSpan(91, 64), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        using var document = JsonDocument.Parse(clear.AsMemory(155));
        var body = document.RootElement.Clone();
        Assert.AreEqual(2, body.GetProperty("protocol").GetInt32());
        Assert.AreEqual(ClientId, body.GetProperty("clientId").GetString());
        Assert.AreEqual(TimeSpan.Zero, body.GetProperty("reportedAt").GetDateTimeOffset().Offset);
        Assert.AreEqual(16, Base64Url.DecodeFromChars(body.GetProperty("nonce").GetString()!).Length);
        return new(header!, cipher, body, remote!, [.. datagrams]);
    }

    private SignedCommand Command(ulong sequence, string renewalId = "renewal-1")
    {
        var now = DateTimeOffset.UtcNow;
        byte[] payload = Encoding.UTF8.GetBytes($"{{\"v\":1,\"clientId\":\"{ClientId}\",\"sequence\":{sequence}," +
            $"\"issuedAt\":\"{now:yyyy-MM-ddTHH:mm:ss}+00:00\",\"expiresAt\":\"{now.AddHours(48):yyyy-MM-ddTHH:mm:ss}+00:00\"," +
            $"\"action\":\"renew\",\"renewalId\":\"{renewalId}\"}}");
        return new(payload, ReportCommand.Sign(_management, payload));
    }

    private static byte[] ReplyBody(params SignedCommand[] commands) => Encoding.UTF8.GetBytes(
        "{\"status\":\"ok\",\"commands\":[" + string.Join(",", commands.Select(c =>
            $"{{\"payload\":\"{Base64Url.EncodeToString(c.Payload)}\",\"signature\":\"{Base64Url.EncodeToString(c.Signature)}\"}}")) + "]}");

    private async Task SendAsync(IEnumerable<byte[]> datagrams, IPEndPoint remote, CancellationToken cancellationToken)
    {
        foreach (var datagram in datagrams)
        {
            await _listener.SendAsync(datagram, remote, cancellationToken);
        }
    }

    private Task<CollectorReply?> ExchangeAsync(ManagedRequest request, CancellationToken cancellationToken) =>
        CollectorTransport.ExchangeAsync(Target, _signingKey, "2.6.0", request, cancellationToken);

    private static ManagedRequest Poll(params CommandResult[] results) =>
        new(ManagedRequest.Poll, 0, [ManagementState.Renew], results, null);

    [TestMethod]
    public async Task ReportCarriesStateAndTheReplyCarriesCommands()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var results = new[]
        {
            new CommandResult(6, CommandResult.Applied, "renewed", "The certificate was renewed."),
            new CommandResult(7, CommandResult.Failed, "", ""),
        };
        var exchange = ExchangeAsync(new(ManagedRequest.Report, 7, [ManagementState.Renew], results,
            [Row, Row with { RenewalId = new string('a', 129) }, Row with { RenewalId = null },
             Row with { RenewalId = "renewal-2", LastRenewal = new(new DateTimeOffset(2027, 1, 15, 3, 12, 0, TimeSpan.Zero), "failed", 3) }]),
            timeout.Token);
        var request = await ReceiveAsync(timeout.Token);
        using (request.Cipher)
        {
            Assert.AreEqual("report", request.Kind);
            Assert.AreEqual("2.6.0", request.Body.GetProperty("fastAcmeVersion").GetString());
            Assert.AreEqual(7UL, request.Body.GetProperty("lastSequence").GetUInt64());
            Assert.AreEqual("renew", request.Body.GetProperty("capabilities").EnumerateArray().Single().GetString());
            Assert.IsTrue(P256.OnCurve(request.ReplyKey));
            var reported = request.Body.GetProperty("commandResults").EnumerateArray().ToArray();
            Assert.AreEqual("""{"sequence":6,"status":"applied","reason":"renewed","message":"The certificate was renewed."}""",
                reported[0].GetRawText());
            // An empty reason or message is left out.
            Assert.AreEqual("""{"sequence":7,"status":"failed"}""", reported[1].GetRawText());
            var rows = request.Body.GetProperty("certificates").EnumerateArray().ToArray();
            Assert.AreEqual("""{"website":"www.example.com","expiresAt":"2027-03-01T00:00:00+00:00","certificateType":"ECDSA P-256","challengeType":"http-01","renewalId":"renewal-1"}""",
                rows[0].GetRawText());
            // A renewal ID beyond the limit of the protocol is not reported, so no command can name it.
            Assert.IsFalse(rows[1].TryGetProperty("renewalId", out _));
            Assert.IsFalse(rows[2].TryGetProperty("renewalId", out _));
            Assert.AreEqual("""{"at":"2027-01-15T03:12:00+00:00","status":"failed","failures":3}""",
                rows[3].GetProperty("lastRenewal").GetRawText());
            Assert.IsFalse(rows[0].TryGetProperty("lastRenewal", out _));

            var command = Command(8);
            await SendAsync(ReportReply.Seal(request.Cipher, request.Header, request.ReplyKey, Secret, ReplyBody(command)),
                request.Remote, timeout.Token);
            var reply = await exchange;
            Assert.IsNotNull(reply);
            CollectionAssert.AreEqual(command.Payload, reply.Commands.Single().Payload);
            CollectionAssert.AreEqual(command.Signature, reply.Commands.Single().Signature);
        }
        Assert.AreEqual(0, _listener.Available);
    }

    [TestMethod]
    public async Task PollHasNoCertificateListAndAcceptsAnEmptyReply()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var exchange = ExchangeAsync(Poll(), timeout.Token);
        var request = await ReceiveAsync(timeout.Token);
        using (request.Cipher)
        {
            Assert.AreEqual("poll", request.Kind);
            Assert.IsFalse(request.Body.TryGetProperty("certificates", out _));
            Assert.IsFalse(request.Body.TryGetProperty("commandResults", out _));
            Assert.AreEqual(1, request.Datagrams.Length);
            await SendAsync(ReportReply.Seal(request.Cipher, request.Header, request.ReplyKey, Secret, ReplyBody()),
                request.Remote, timeout.Token);
        }
        var reply = await exchange;
        Assert.IsNotNull(reply);
        Assert.AreEqual(0, reply.Commands.Count);
    }

    [TestMethod]
    public async Task RequestsThatBreakALimitOfTheProtocolAreNotSent()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var results = Enumerable.Range(1, ManagementState.MaxResults + 1)
            .Select(i => new CommandResult((ulong)i, CommandResult.Applied, "renewed", "")).ToArray();
        Assert.IsNull(await ExchangeAsync(Poll(results), timeout.Token));
        // A report carries a certificate list and a poll does not.
        Assert.IsNull(await ExchangeAsync(new(ManagedRequest.Report, 0, [], [], null), timeout.Token));
        Assert.IsNull(await ExchangeAsync(new(ManagedRequest.Poll, 0, [], [], [Row]), timeout.Token));
        Assert.AreEqual(0, _listener.Available);
    }

    [TestMethod]
    [DataRow(4096)]
    [DataRow(4097)]
    public async Task OversizedReportIsDistinguishedFromAnUnansweredExchange(int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var row = count > 4096 ? Row : Row with
        {
            RenewalId = new string('a', 48),
            LastRenewal = new(Row.ExpiresAt.AddDays(-90), LastRenewal.Succeeded, 0)
        };
        var request = new ManagedRequest(ManagedRequest.Report, 1, [ManagementState.Renew],
            [new(1, CommandResult.Applied, "renewed", "")], Enumerable.Repeat(row, count).ToArray());
        await Assert.ThrowsExactlyAsync<ReportTooLargeException>(() => ExchangeAsync(request, timeout.Token));
        Assert.AreEqual(0, _listener.Available);
    }

    [TestMethod]
    public void ManagedBodyLimitIncludesThePendingResultAndAllowsExactlyOneMiB()
    {
        var rows = Enumerable.Repeat(new ManagedCertificate(Row.Website, Row.ExpiresAt, Row.CertificateType,
            Row.ChallengeType, ""), 4096).ToArray();
        var report = new ManagedReport(2, ManagedRequest.Report, ClientId, Row.ExpiresAt, ClientId, "2.6.0",
            Base64Url.EncodeToString(ReportCipher.Point(_collector)), 1, [ManagementState.Renew],
            [new(1, CommandResult.Applied, "renewed", null)], rows);
        // Fix the timestamp and distribute the remaining bytes across valid ASCII renewal IDs.
        var remaining = ReportFrame.MaxBody - report.Serialize().Length;
        for (int i = 0; i < rows.Length; i++)
        {
            int length = remaining / rows.Length + (i < remaining % rows.Length ? 1 : 0);
            rows[i] = rows[i] with { RenewalId = new string('a', length) };
        }
        Assert.AreEqual(ReportFrame.MaxBody, report.Serialize().Length);
        rows[0] = rows[0] with { RenewalId = rows[0].RenewalId + "b" };
        Assert.ThrowsExactly<ReportTooLargeException>(() => report.Serialize());
    }

    [TestMethod]
    public async Task RejectedReplyEndsTheExchangeWithItsReason()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var watch = Stopwatch.StartNew();
        var exchange = ExchangeAsync(Poll(), timeout.Token);
        var request = await ReceiveAsync(timeout.Token);
        using (request.Cipher)
        {
            Assert.AreEqual(DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                BinaryPrimitives.ReadInt64BigEndian(request.Header.AsSpan(20, 8)), 2.0);
            var fragments = ReportReply.Seal(request.Cipher, request.Header, request.ReplyKey, Secret,
                "{\"status\":\"rejected\",\"commands\":[],\"reason\":\"no-report\"}"u8.ToArray());
            await SendAsync(fragments, request.Remote, timeout.Token);
            var reply = await exchange;
            Assert.IsNotNull(reply);
            Assert.IsTrue(reply.Rejected);
            Assert.AreEqual("no-report", reply.Reason);
            Assert.AreEqual(0, reply.Commands.Count);
        }
        Assert.IsTrue(watch.Elapsed < TimeSpan.FromSeconds(4), "A refusal must end the exchange.");
        await Task.Delay(500, timeout.Token);
        Assert.AreEqual(0, _listener.Available, "No second attempt after a refusal.");
    }

    [TestMethod]
    public async Task LargeRequestAndReplyAreReassembledFromFragments()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var rows = Enumerable.Range(0, 40).Select(i => Row with { Website = $"host{i}.example.com", RenewalId = $"renewal-{i}" }).ToList();
        var exchange = ExchangeAsync(new(ManagedRequest.Report, 0, [ManagementState.Renew], [], rows), timeout.Token);
        var request = await ReceiveAsync(timeout.Token);
        using (request.Cipher)
        {
            Assert.IsTrue(request.Datagrams.Length > 1);
            Assert.AreEqual(40, request.Body.GetProperty("certificates").GetArrayLength());
            var commands = Enumerable.Range(1, 16).Select(i => Command((ulong)i, $"renewal-{i}")).ToArray();
            var fragments = ReportReply.Seal(request.Cipher, request.Header, request.ReplyKey, Secret, ReplyBody(commands));
            Assert.IsTrue(fragments.Length > 2);
            // Datagrams may arrive in any order and more than once.
            await SendAsync(fragments.Reverse().Append(fragments[1]).Prepend(fragments[0]), request.Remote, timeout.Token);
            var reply = await exchange;
            Assert.IsNotNull(reply);
            Assert.AreEqual(16, reply.Commands.Count);
            for (int i = 0; i < commands.Length; i++)
            {
                CollectionAssert.AreEqual(commands[i].Payload, reply.Commands[i].Payload);
            }
        }
    }

    [TestMethod]
    public async Task RepliesThatDoNotAuthenticateAreIgnoredAndEveryAttemptIsANewRequest()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(14));
        var watch = Stopwatch.StartNew();
        var exchange = ExchangeAsync(Poll(), timeout.Token);
        var first = await ReceiveAsync(timeout.Token);
        using var firstCipher = first.Cipher;
        byte[] replyAdmission = ReportFrame.ReplyAdmissionKey(Secret);
        var valid = ReportReply.Seal(first.Cipher, first.Header, first.ReplyKey, Secret, ReplyBody(Command(1)));

        byte[] Remac(byte[] datagram, byte[] key)
        {
            var copy = (byte[])datagram.Clone();
            HMACSHA256.HashData(key, copy.AsSpan(0, copy.Length - ReportFrame.Mac), copy.AsSpan(copy.Length - ReportFrame.Mac));
            return copy;
        }
        byte[] Change(byte[] datagram, Action<byte[]> change)
        {
            var copy = (byte[])datagram.Clone();
            change(copy);
            return Remac(copy, replyAdmission);
        }
        using var otherKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var forged = new List<byte[]>
        {
            RandomNumberGenerator.GetBytes(100),
            new byte[ReportFrame.Prefix + ReportFrame.Chunk + ReportFrame.Mac + 200],
            "ok"u8.ToArray(),
            // The version 1 acknowledgement is not a version 2 reply.
            first.Cipher.Acknowledge(first.Header),
            // The request reflected to its sender.
            first.Datagrams[0],
            // A reply fragment authenticated with the request fragment key.
            Remac(valid[0], ReportFrame.AdmissionKey(Secret, 2)),
            // Truncated, extended and changed fragments.
            valid[0][..^1],
            valid[0].Append((byte)0).ToArray(),
            valid[0].Select((b, i) => i == 60 ? (byte)(b ^ 1) : b).ToArray(),
            // Authentic framing for another transfer, another client and an impossible length.
            Change(valid[0], d => d[25] ^= 1),
            Change(valid[0], d => d[5] ^= 1),
            Change(valid[0], d => BinaryPrimitives.WriteInt32BigEndian(d.AsSpan(36), ReportFrame.MaxReply + 1)),
            Change(valid[0], d => BinaryPrimitives.WriteInt32BigEndian(d.AsSpan(36), 81)),
            Change(valid[0], d => BinaryPrimitives.WriteUInt16BigEndian(d.AsSpan(40), 1)),
        };
        // Authentic fragments whose envelope does not open: sealed to a key the reporter does not hold.
        forged.AddRange(ReportReply.Seal(first.Cipher, first.Header, ReportCipher.Point(otherKey), Secret, ReplyBody(Command(2))));
        // Authentic fragments with a body that is not a reply.
        forged.AddRange(ReportReply.Seal(first.Cipher, first.Header, first.ReplyKey, Secret, "{\"status\":\"accepted\"}"u8));
        await SendAsync(forged, first.Remote, timeout.Token);

        // No valid reply arrived, so a second request follows after five seconds.
        var second = await ReceiveAsync(timeout.Token);
        using var secondCipher = second.Cipher;
        Assert.AreEqual(5.0, watch.Elapsed.TotalSeconds, 0.95, "Unexpected retry time.");
        CollectionAssert.AreNotEqual(first.Header[20..36], second.Header[20..36]);
        CollectionAssert.AreNotEqual(first.ReplyKey, second.ReplyKey);
        CollectionAssert.AreNotEqual(first.Datagrams[0][42..107], second.Datagrams[0][42..107]);
        Assert.AreNotEqual(first.Body.GetProperty("nonce").GetString(), second.Body.GetProperty("nonce").GetString());
        Assert.IsTrue(second.Body.GetProperty("reportedAt").GetDateTimeOffset() > first.Body.GetProperty("reportedAt").GetDateTimeOffset());

        // The reply to the first request is not a reply to the second one.
        await SendAsync(valid, second.Remote, timeout.Token);
        var expected = Command(3);
        await SendAsync(ReportReply.Seal(second.Cipher, second.Header, second.ReplyKey, Secret, ReplyBody(expected)),
            second.Remote, timeout.Token);
        var reply = await exchange;
        Assert.IsNotNull(reply);
        CollectionAssert.AreEqual(expected.Payload, reply.Commands.Single().Payload);
    }

    [TestMethod]
    public async Task WithoutAReplyTheExchangeEndsAfterTwoRequests()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(14));
        var watch = Stopwatch.StartNew();
        var exchange = ExchangeAsync(Poll(), timeout.Token);
        for (int index = 0; index < 2; index++)
        {
            var request = await ReceiveAsync(timeout.Token);
            // A collector that only knows version 1 would not answer at all. Its acknowledgement is no reply either.
            await _listener.SendAsync(request.Cipher.Acknowledge(request.Header), request.Remote, timeout.Token);
            request.Cipher.Dispose();
        }
        Assert.IsNull(await exchange);
        Assert.AreEqual(10.0, watch.Elapsed.TotalSeconds, 1.0, "The exchange must end at the ten-second deadline.");
        Assert.AreEqual(0, _listener.Available, "More than two requests sent.");
    }

    [TestMethod]
    public async Task ExternalCancellationStopsTheExchangeWhileWaitingForAReply()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var exchange = ExchangeAsync(Poll(), stop.Token);
        (await ReceiveAsync(stop.Token)).Cipher.Dispose();
        stop.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => exchange.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.AreEqual(0, _listener.Available);
    }

    [TestMethod]
    public async Task RenewCommandRunsOnceAndItsResultReachesTheCollector()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var store = new ReporterStore(root.FullName);
            string pinned = Base64Url.EncodeToString(_management.ExportSubjectPublicKeyInfo());
            using (store.Acquire())
            {
                using var state = new ReporterState(Target, (byte[])_signingKey.Clone(), default, DateTimeOffset.UtcNow)
                {
                    Management = new ManagementState { Key = pinned, Capabilities = [ManagementState.Renew] }
                };
                store.Save(state);
            }
            var actions = new List<ManagedCommand>();
            var reporter = new Reporter(store, () => [Row],
                (_, _, _, _, _, _) => throw new AssertFailedException("Version 1 must not be used."),
                TimeProvider.System, CollectorTransport.ExchangeAsync,
                (command, _, _) =>
                {
                    actions.Add(command);
                    return Task.FromResult(new ManagedOutcome(CommandResult.Applied, "renewed"));
                });
            var check = reporter.CheckAsync(false, timeout.Token);

            // The first managed request is a report. The collector answers with one command twice.
            var report = await ReceiveAsync(timeout.Token);
            Assert.AreEqual("report", report.Kind);
            Assert.AreEqual(0UL, report.Body.GetProperty("lastSequence").GetUInt64());
            var command = Command(5);
            // A reply with correct transport encryption does not make a command valid:
            // the third command is signed by a key other than the pinned one.
            using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var forged = Command(9, "renewal-9");
            forged = forged with { Signature = ReportCommand.Sign(otherKey, forged.Payload) };
            await SendAsync(ReportReply.Seal(report.Cipher, report.Header, report.ReplyKey, Secret,
                ReplyBody(command, command, forged)), report.Remote, timeout.Token);
            report.Cipher.Dispose();

            // The command ran once. A second report carries the result and the consumed sequence.
            var result = await ReceiveAsync(timeout.Token);
            Assert.AreEqual("report", result.Kind);
            Assert.AreEqual(5UL, result.Body.GetProperty("lastSequence").GetUInt64());
            Assert.AreEqual("""[{"sequence":5,"status":"applied","reason":"renewed","message":"The certificate was renewed."}]""",
                result.Body.GetProperty("commandResults").GetRawText());
            await SendAsync(ReportReply.Seal(result.Cipher, result.Header, result.ReplyKey, Secret, ReplyBody(command)),
                result.Remote, timeout.Token);
            result.Cipher.Dispose();

            Assert.IsTrue((await check).Sent);
            CollectionAssert.AreEqual(new[] { new ManagedCommand(5, "renew", "renewal-1", false) }, actions);
            using var saved = store.Read();
            Assert.AreEqual(5UL, saved.Management!.LastSequence);
            Assert.AreEqual(0, saved.Management.Results.Length);
            Assert.AreEqual(0, _listener.Available);
        }
        finally
        {
            root.Delete(true);
        }
    }
}

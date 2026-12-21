using FastACME.Reporting;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using static System.Convert;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

[TestClass]
public sealed class CollectorTransportTests
{
    private static ECDiffieHellman Key(string scalar) => ECDiffieHellman.Create(new ECParameters
    {
        Curve = ECCurve.NamedCurves.nistP256,
        D = FromHexString(scalar.PadLeft(64, '0'))
    });

    [TestMethod]
    public void VersionOneReportsCarryOnlyTheLastRenewalResult()
    {
        var row = new CertificateStatus("example.com", new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.Zero), "RSA 2048", "http-01")
        {
            RenewalId = "renewal-1",
            LastRenewal = new(new DateTimeOffset(2027, 1, 15, 3, 12, 0, TimeSpan.Zero), "failed", 1)
        };
        static string Json(CertificateStatus c) => JsonSerializer.Serialize(new StatusReport("id", DateTimeOffset.UnixEpoch,
            "nonce", "2.9.0", [new ReportRow(c.Website, c.ExpiresAt, c.CertificateType, c.ChallengeType, c.LastRenewal)]),
            StatusJson.Default.StatusReport);
        var json = Json(row);
        Assert.IsFalse(json.Contains("renewalId"));
        StringAssert.Contains(json, "\"lastRenewal\":{\"at\":\"2027-01-15T03:12:00+00:00\",\"status\":\"failed\",\"failures\":1}");
        Assert.IsFalse(Json(row with { LastRenewal = null }).Contains("lastRenewal"));
    }

    [TestMethod]
    public void Rfc9180PskP256Aes128GcmEncryptionZero()
    {
        // Public test inputs and expected outputs from RFC 9180 A.3.2 / A.3.2.1.
        // https://www.rfc-editor.org/rfc/rfc9180.html#section-a.3.2
        using var sender = Key("57427244f6cc016cddf1c19c8973b4060aa13579b4c067fd5d93a5d74e32a90f");
        using var receiver = Key("438d8bcef33b89e0e9ae5eb0957c353c25a94584b0dd59c991372a75b43cb661");
        var enc = FromHexString("04305d35563527bce037773d79a13deabed0e8e7cde61eecee403496959e89e4d0" +
            "ca701726696d1485137ccb5341b3c1c7aaee90a4a02449725e744b1193b53b5f");
        var recipient = FromHexString("040d97419ae99f13007a93996648b2674e5260a8ebd2b822e84899cd52d87446ea" +
            "394ca76223b76639eccdf00e1967db10ade37db4e7db476261fcc8df97c5ffd1");
        CollectionAssert.AreEqual(enc, ReportCipher.Point(sender));
        CollectionAssert.AreEqual(recipient, ReportCipher.Point(receiver));
        var raw = sender.DeriveRawSecretAgreement(receiver.PublicKey);
        CollectionAssert.AreEqual(raw, receiver.DeriveRawSecretAgreement(sender.PublicKey));
        // Independently check DHKEM's extract-and-expand against the published shared_secret.
        var shared = HKDF.DeriveKey(HashAlgorithmName.SHA256,
            [.. "HPKE-v1KEM"u8, 0, 16, .. "eae_prk"u8, .. raw], 32, null,
            [0, 32, .. "HPKE-v1KEM"u8, 0, 16, .. "shared_secret"u8, .. enc, .. recipient]);
        CollectionAssert.AreEqual(FromHexString("2e783ad86a1beae03b5749e0f3f5e9bb19cb7eb382f2fb2dd64c99f15ae0661b"), shared);
        using var cipher = new ReportCipher(raw, enc, recipient,
            FromHexString("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"),
            FromHexString("456e6e796e20447572696e206172616e204d6f726961"),
            FromHexString("4f6465206f6e2061204772656369616e2055726e"));
        var clear = FromHexString("4265617574792069732074727574682c20747275746820626561757479");
        var aad = FromHexString("436f756e742d30");
        var expected = FromHexString("90c4deb5b75318530194e4bb62f890b019b1397bbf9d0d6eb918890e1fb2be1ac2603193b60a49c2126b75d0eb");
        CollectionAssert.AreEqual(expected, cipher.Seal(clear, aad));
        CollectionAssert.AreEqual(clear, cipher.Open(expected, aad));
        // The reply is application-specific. Validate it independently with
        // the RFC exporter_secret and the section 5.3 export context.
        var response = HKDF.Expand(HashAlgorithmName.SHA256,
            FromHexString("895a723a1eab809804973a53c0ee18ece29b25a7555a4808277ad2651d66d705"), 28,
            [0, 28, .. "HPKE-v1HPKE"u8, 0, 16, 0, 1, 0, 1, .. "secFastACME/v1/ack"u8]);
        using var aead = new AesGcm(response.AsSpan(0, 16), 16);
        var reply = cipher.Acknowledge(aad);
        var plaintext = new byte[2];
        aead.Decrypt(response.AsSpan(16), reply.AsSpan(0, 2), reply.AsSpan(2), plaintext, aad);
        Assert.IsTrue(plaintext.AsSpan().SequenceEqual("ok"u8));
        aad[0] ^= 1;
        Assert.ThrowsExactly<AuthenticationTagMismatchException>(() => cipher.Open(expected, aad));
    }

    [TestMethod]
    public void RawAgreementRetainsLeadingZero()
    {
        // For the test scalar 1, the raw agreement is the peer's full X coordinate.
        using var sender = Key("1");
        using var receiver = Key("17b");
        var raw = FromHexString("005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a");
        CollectionAssert.AreEqual(raw, receiver.ExportParameters(false).Q.X);
        CollectionAssert.AreEqual(raw, sender.DeriveRawSecretAgreement(receiver.PublicKey));
        CollectionAssert.AreEqual(raw, receiver.DeriveRawSecretAgreement(sender.PublicKey));
        var header = ReportFrame.HeaderFor(Id, 0);
        using var expected = new ReportCipher(raw, ReportCipher.Point(sender), ReportCipher.Point(receiver),
            Secret, Id, [.. "FastACME/v1/report"u8, .. header]);
        using var actual = ReportCipher.Create(sender, receiver, true, Secret, Id, header);
        CollectionAssert.AreEqual(expected.Acknowledge(header), actual.Acknowledge(header));
    }

    private static readonly byte[] Id = FromHexString("000102030405060708090a0b0c0d0e0f");
    private static readonly byte[] Token = FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static readonly byte[] Secret = SHA256.HashData(Token);

    private static string RemoteKey(ECDiffieHellman receiver) =>
        $"fac1.{Base64Url.EncodeToString(receiver.ExportSubjectPublicKeyInfo())}.{Base64Url.EncodeToString(Id)}.{Base64Url.EncodeToString(Token)}";

    [TestMethod]
    public void ParseAcceptsCanonicalKeyAndRejectsInvalidEndpointsAndCredentials()
    {
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var remote = RemoteKey(receiver);
        var (target, token) = CollectorTransport.Parse("::ffff:127.0.0.1", 65535, remote);
        Assert.AreEqual("127.0.0.1", target.Address);
        Assert.AreEqual(65535, target.Port);
        Assert.AreEqual("::1", CollectorTransport.Parse("::1", 1, remote).Target.Address);
        Assert.AreEqual(Base64Url.EncodeToString(Token), token);
        Assert.AreEqual(Base64Url.EncodeToString(Secret), target.PreSharedKey);
        Assert.AreEqual(Base64Url.EncodeToString(Id), target.ClientId);
        Assert.AreEqual(Base64Url.EncodeToString(receiver.ExportSubjectPublicKeyInfo()), target.Pin);
        Assert.IsFalse(target.ToString().Contains(target.PreSharedKey, StringComparison.Ordinal));

        foreach (var ip in new[] { "localhost", "127.1", "010.0.0.1", "2130706433", "0.0.0.0", "::",
            "255.255.255.255", "239.1.2.3", "ff02::1", "[::1]:8000", "::%1" })
            Assert.ThrowsExactly<ArgumentException>(() => CollectorTransport.Parse(ip, 9000, remote));
        foreach (var port in new[] { -1, 0, 65536 })
            Assert.ThrowsExactly<ArgumentException>(() => CollectorTransport.Parse("127.0.0.1", port, remote));
        using var wrongCurve = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        foreach (var invalid in new[] {
            "", remote + "=", remote[..^1], remote + ".extra", remote.Replace("fac1.", "fac2."),
            RemoteKey(wrongCurve), remote.Replace(target.Pin, Base64Url.EncodeToString(new byte[91])),
            remote.Replace("." + target.ClientId + ".", ".short."), remote.Replace(token, "bad"),
            // Same length, non-zero padding bits in the final Base64Url character.
            remote.Replace(target.ClientId, target.ClientId[..^1] + "x")
        })
        {
            var error = Assert.ThrowsExactly<ArgumentException>(() => CollectorTransport.Parse("127.0.0.1", 1, invalid));
            Assert.IsFalse(error.Message.Contains(token, StringComparison.Ordinal));
        }
    }

    private static (CollectorTarget Target, string Token) Pair(UdpClient listener, ECDiffieHellman receiver) =>
        CollectorTransport.Parse("127.0.0.1", ((IPEndPoint)listener.Client.LocalEndPoint!).Port, RemoteKey(receiver));

    [TestMethod]
    public async Task WrongEnrollmentSecretIsRejectedBeforeAnyPacketIsSent()
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var (target, _) = Pair(listener, receiver);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        Assert.IsFalse(await CollectorTransport.SendBurstAsync(target, CollectorTransport.GenerateKey(),
            Base64Url.EncodeToString(new byte[32]), "2.5.0", [], timeout.Token));
        Assert.AreEqual(0, listener.Available);
    }

    // These synthetic empty snapshots fit in a single UDP datagram.
    // Seals a version 1 status body as the collector does.
    private static byte[] Status(ReportCipher cipher, byte[] header, string body)
    {
        byte[] material = cipher.Export("FastACME/v1/status"u8, 28);
        byte[] clear = System.Text.Encoding.UTF8.GetBytes(body);
        var sealedBody = new byte[clear.Length + 16];
        using var aead = new AesGcm(material.AsSpan(0, 16), 16);
        aead.Encrypt(material.AsSpan(16), clear, sealedBody.AsSpan(0, clear.Length), sealedBody.AsSpan(clear.Length), header);
        return sealedBody;
    }

    private static (byte[] Reply, string Transfer, string Ephemeral, string Nonce) Inspect(
        byte[] packet, ECDiffieHellman receiver, byte[] signingKey) => Inspect(packet, receiver, signingKey, []).Frame;

    // Also seals each given status body for the request in the packet.
    private static ((byte[] Reply, string Transfer, string Ephemeral, string Nonce) Frame, byte[][] Statuses) Inspect(
        byte[] packet, ECDiffieHellman receiver, byte[] signingKey, string[] statuses)
    {
        var header = packet[..40];
        Assert.IsTrue(header.AsSpan(0, 4).SequenceEqual("FAC1"u8));
        CollectionAssert.AreEqual(Id, header[4..20]);
        Assert.AreEqual(packet.Length - 42 - 32, BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(36)));
        Assert.AreEqual(0, BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(40)));
        var admission = HKDF.DeriveKey(HashAlgorithmName.SHA256, Secret, 32, null, "FastACME/v1/fragment"u8.ToArray());
        CollectionAssert.AreEqual(HMACSHA256.HashData(admission, packet[..^32]), packet[^32..]);
        var point = packet[42..107];
        Assert.AreEqual(4, point[0]);
        using var peer = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = point[1..33], Y = point[33..] }
        });
        using var cipher = ReportCipher.Create(receiver, peer, false, Secret, Id, header);
        var clear = cipher.Open(packet.AsSpan(107, packet.Length - 107 - 32), header);
        using var expectedSigner = ECDsa.Create();
        expectedSigner.ImportPkcs8PrivateKey(signingKey, out _);
        CollectionAssert.AreEqual(expectedSigner.ExportSubjectPublicKeyInfo(), clear[..91]);
        Assert.IsTrue(expectedSigner.VerifyData(clear.AsSpan(155), clear.AsSpan(91, 64),
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        var report = JsonSerializer.Deserialize(clear.AsSpan(155), StatusJson.Default.StatusReport);
        Assert.IsNotNull(report);
        Assert.AreEqual("2.5.0", report.FastAcmeVersion);
        Assert.AreEqual(Base64Url.EncodeToString(Id), report.ClientId);
        Assert.AreEqual(0, report.Certificates.Count);
        Assert.AreEqual(16, Base64Url.DecodeFromChars(report.Nonce).Length);
        return ((cipher.Acknowledge(header), ToHexString(header[20..36]), ToHexString(point), report.Nonce),
            [.. statuses.Select(body => Status(cipher, header, body))]);
    }

    [TestMethod]
    public async Task TransferIdCarriesSendTimeAndRefusalEndsTheBurst()
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var (target, _) = Pair(listener, receiver);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
        var signingKey = CollectorTransport.GenerateKey();
        var sending = CollectorTransport.ReportAsync(target, signingKey, null, "2.5.0", [], timeout.Token);
        var packet = await listener.ReceiveAsync(timeout.Token);
        Assert.AreEqual(DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            BinaryPrimitives.ReadInt64BigEndian(packet.Buffer.AsSpan(20, 8)), 2.0);
        var (_, statuses) = Inspect(packet.Buffer, receiver, signingKey,
            ["{\"status\":\"rejected\",\"reason\":\"stale\",\"later\":true}", "{\"status\":\"rejected\",\"reason\":7}"]);
        var watch = Stopwatch.StartNew();
        // Datagrams that do not authenticate, and an authentic but invalid status, are ignored.
        var changed = (byte[])statuses[0].Clone();
        changed[0] ^= 1;
        foreach (var datagram in new[] { RandomNumberGenerator.GetBytes(60), changed, statuses[1], statuses[0] })
            await listener.SendAsync(datagram, packet.RemoteEndPoint, timeout.Token);
        Assert.AreEqual(new ReportOutcome(false, "stale"), await sending);
        Assert.IsTrue(watch.Elapsed < TimeSpan.FromSeconds(2), "A refusal must end the burst.");
        await Task.Delay(500, timeout.Token);
        Assert.AreEqual(0, listener.Available, "No further attempt after a refusal.");
    }

    [TestMethod]
    public async Task AnnouncedReportingKeyIsReturnedWithTheAcknowledgement()
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var (target, _) = Pair(listener, receiver);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var signingKey = CollectorTransport.GenerateKey();
        var sending = CollectorTransport.ReportAsync(target, signingKey, null, "2.5.0", [], timeout.Token);
        var packet = await listener.ReceiveAsync(timeout.Token);
        var (frame, statuses) = Inspect(packet.Buffer, receiver, signingKey,
            ["{\"status\":\"ok\",\"reportingKey\":\"next-key\"}"]);
        await listener.SendAsync(statuses[0], packet.RemoteEndPoint, timeout.Token);
        await listener.SendAsync(frame.Reply, packet.RemoteEndPoint, timeout.Token);
        Assert.AreEqual(new ReportOutcome(true, null, "next-key"), await sending);
    }

    [TestMethod]
    public async Task ForgedPlaintextAndStaleRepliesCannotShortenFourAttemptTenSecondBurst()
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var (target, token) = Pair(listener, receiver);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(14));
        var signingKey = CollectorTransport.GenerateKey();
        var transfers = new HashSet<string>();
        var ephemeralKeys = new HashSet<string>();
        var nonces = new HashSet<string>();
        var watch = Stopwatch.StartNew();
        var sending = CollectorTransport.SendBurstAsync(target, signingKey, token, "2.5.0", [], timeout.Token);
        byte[] previousReply = new byte[18];
        for (int index = 0; index < 4; index++)
        {
            var packet = await listener.ReceiveAsync(timeout.Token);
            Assert.AreEqual(index * 2.5, watch.Elapsed.TotalSeconds, 0.95, "Unexpected retry time.");
            var frame = Inspect(packet.Buffer, receiver, signingKey);
            Assert.IsTrue(transfers.Add(frame.Transfer));
            Assert.IsTrue(ephemeralKeys.Add(frame.Ephemeral));
            Assert.IsTrue(nonces.Add(frame.Nonce));
            await listener.SendAsync("ok"u8.ToArray(), packet.RemoteEndPoint, timeout.Token);
            await listener.SendAsync(previousReply, packet.RemoteEndPoint, timeout.Token);
            previousReply = frame.Reply;
        }
        Assert.IsFalse(await sending);
        Assert.AreEqual(10.0, watch.Elapsed.TotalSeconds, 1.0, "Burst must end at the ten-second deadline.");
        Assert.AreEqual(0, listener.Available, "More than four datagrams sent.");
    }

    [TestMethod]
    public async Task OversizedDatagramDoesNotDiscardFollowingAuthenticatedReply()
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var (target, _) = Pair(listener, receiver);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var signingKey = CollectorTransport.GenerateKey();
        var sending = CollectorTransport.SendBurstAsync(target, signingKey, null, "2.5.0", [], timeout.Token);
        var packet = await listener.ReceiveAsync(timeout.Token);
        var frame = Inspect(packet.Buffer, receiver, signingKey);
        // Windows signals MessageSize when a datagram exceeds the receive buffer.
        await listener.SendAsync(new byte[257], packet.RemoteEndPoint, timeout.Token);
        await listener.SendAsync(frame.Reply, packet.RemoteEndPoint, timeout.Token);
        Assert.IsTrue(await sending);
        Assert.AreEqual(0, listener.Available);
    }

    [TestMethod]
    public async Task ExternalCancellationStopsBurstWhileWaitingForReply()
    {
        using var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var receiver = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var (target, token) = Pair(listener, receiver);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var sending = CollectorTransport.SendBurstAsync(target, CollectorTransport.GenerateKey(), token, "2.5.0", [], stop.Token);
        await listener.ReceiveAsync(stop.Token);
        stop.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.AreEqual(0, listener.Available);
    }
}

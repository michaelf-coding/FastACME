using FastACME.Reporting;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Collector;
using System;
using System.Buffers.Text;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using static System.Convert;

namespace PKISharp.WACS.UnitTests.Tests.CollectorTests;

/// <summary>
/// Known-answer tests against protocol-vectors.json, a copy of the vector file that
/// FastACME-Collector publishes with its protocol document. Every derived value is
/// recomputed from the fixed inputs, so both programs agree on each byte of an exchange.
/// </summary>
[TestClass]
public sealed class ProtocolVectorTests
{
    private static readonly JsonElement Vectors = Load();

    private static JsonElement Load()
    {
        using var stream = typeof(ProtocolVectorTests).Assembly.GetManifestResourceStream("protocol-vectors.json")
            ?? throw new InvalidOperationException("Protocol vectors are not embedded.");
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    }

    private static string Text(string name) => Vectors.GetProperty(name).GetString()!;
    private static byte[] Hex(string name) => FromHexString(Text(name));
    private static byte[][] HexList(string name) =>
        [.. Vectors.GetProperty(name).EnumerateArray().Select(f => FromHexString(f.GetString()!))];

    private static ECDiffieHellman Key(string name)
    {
        var key = ECDiffieHellman.Create();
        key.ImportPkcs8PrivateKey(FromBase64String(Text(name)), out _);
        return key;
    }

    private static void AssertSame(byte[][] expected, byte[][] actual)
    {
        Assert.AreEqual(expected.Length, actual.Length);
        for (int index = 0; index < expected.Length; index++)
        {
            CollectionAssert.AreEqual(expected[index], actual[index]);
        }
    }

    // Rebuild a request from the fixed inputs and compare every derived value.
    private static ReportCipher Request(int version, out byte[] header)
    {
        string prefix = $"v{version}";
        byte[] secret = Hex("sharedSecret"), id = Hex("clientId");
        byte[] clear = Hex(prefix + "Cleartext");
        header = Hex(prefix + "Header");
        Assert.AreEqual(version, ReportFrame.Version(header));
        CollectionAssert.AreEqual(id, header[4..20]);

        using var ephemeral = Key("requestEphemeralKey");
        using var collector = Key("collectorKey");
        CollectionAssert.AreEqual(Hex("collectorPublic"), ReportCipher.Point(collector));
        var cipher = ReportCipher.Create(ephemeral, collector, true, secret, id, header);
        byte[] envelope = [.. ReportCipher.Point(ephemeral), .. cipher.Seal(clear, header)];
        CollectionAssert.AreEqual(Hex(prefix + "Envelope"), envelope);
        Assert.AreEqual(envelope.Length, System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(36)));
        Assert.AreEqual(clear.Length - 155 + ReportFrame.Overhead, envelope.Length);

        byte[] admission = ReportFrame.AdmissionKey(secret, version);
        CollectionAssert.AreEqual(Hex(prefix + "FragmentKey"), admission);
        byte[] constant = header;
        AssertSame(HexList(prefix + "Fragments"),
            [.. envelope.Chunk(ReportFrame.Chunk).Select((part, index) => ReportFrame.Pack(constant, index, part, admission))]);

        // The report is signed by the key at the start of the cleartext.
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(clear.AsSpan(0, 91), out _);
        Assert.IsTrue(verifier.VerifyData(clear.AsSpan(155), clear.AsSpan(91, 64), HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

        // The collector's side of the same exchange opens the envelope.
        using var receiver = ReportCipher.Create(collector, ephemeral, false, secret, id, header);
        CollectionAssert.AreEqual(clear, receiver.Open(envelope.AsSpan(65), header));
        return cipher;
    }

    [TestMethod]
    public void VersionOneReportAndAcknowledgement()
    {
        using var cipher = Request(1, out var header);
        CollectionAssert.AreEqual(Hex("v1Acknowledgement"), cipher.Acknowledge(header));
        CollectionAssert.AreEqual(Hex("v1FragmentKey"), ReportFrame.AdmissionKey(Hex("sharedSecret")));
    }

    [TestMethod]
    public void VersionOneStatus()
    {
        using var cipher = Request(1, out var header);
        byte[] datagram = Hex("v1StatusDatagram");
        Assert.AreEqual(new ReportOutcome(false, "stale"), ReportStatus.Open(cipher, header, datagram));
        Assert.AreEqual(new ReportOutcome(false, "stale"), ReportStatus.Parse(Encoding.UTF8.GetBytes(Text("v1StatusBody"))));
        // A status datagram never equals the acknowledgement and does not open with another header.
        CollectionAssert.AreNotEqual(Hex("v1Acknowledgement"), datagram);
        var changed = (byte[])header.Clone();
        changed[39] ^= 1;
        Assert.IsNull(ReportStatus.Open(cipher, changed, datagram));
    }

    [TestMethod]
    public void VersionTwoReportReplyAndCommand()
    {
        byte[] secret = Hex("sharedSecret");
        using var cipher = Request(2, out var header);
        using var replyKey = Key("replyKey");
        CollectionAssert.AreEqual(Hex("replyPublic"), ReportCipher.Point(replyKey));
        StringAssert.Contains(Encoding.UTF8.GetString(Hex("v2Cleartext").AsSpan(155)),
            $"\"replyKey\":\"{Base64Url.EncodeToString(ReportCipher.Point(replyKey))}\"");

        // The collector's reply, rebuilt with its fixed ephemeral key.
        byte[] body = Encoding.UTF8.GetBytes(Text("v2ReplyBody"));
        byte[] replyHeader = Hex("v2ReplyHeader"), envelope = Hex("v2ReplyEnvelope");
        CollectionAssert.AreEqual(replyHeader, ReportFrame.ReplyHeader(header, envelope.Length));
        byte[] replyAdmission = ReportFrame.ReplyAdmissionKey(secret);
        CollectionAssert.AreEqual(Hex("v2ReplyFragmentKey"), replyAdmission);
        using var collectorEphemeral = Key("collectorEphemeralKey");
        var fragments = ReportReply.Seal(cipher, header, Hex("replyPublic"), secret, body, collectorEphemeral);
        AssertSame(HexList("v2ReplyFragments"), fragments);
        CollectionAssert.AreEqual(envelope, fragments.SelectMany(part => part[ReportFrame.Prefix..^ReportFrame.Mac]).ToArray());
        CollectionAssert.AreEqual(body, ReportReply.Open(cipher, replyKey, replyHeader, envelope));

        // A reply fragment is never valid as a request fragment, and the reverse.
        CollectionAssert.AreNotEqual(ReportFrame.AdmissionKey(secret, 2), replyAdmission);
        CollectionAssert.AreNotEqual(ReportFrame.AdmissionKey(secret, 1), ReportFrame.AdmissionKey(secret, 2));

        // The reply does not open with another reply key, a changed header or a changed envelope.
        using var other = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        Assert.Throws<CryptographicException>(() => ReportReply.Open(cipher, other, replyHeader, envelope));
        var changed = (byte[])replyHeader.Clone();
        changed[39] ^= 1;
        Assert.Throws<CryptographicException>(() => ReportReply.Open(cipher, replyKey, changed, envelope));
        changed = (byte[])envelope.Clone();
        changed[^1] ^= 1;
        Assert.Throws<CryptographicException>(() => ReportReply.Open(cipher, replyKey, replyHeader, changed));
        Assert.Throws<CryptographicException>(() => ReportReply.Open(cipher, replyKey, replyHeader, envelope.AsSpan(0, 80)));

        // The command in the reply verifies against the management key and passes the host rules.
        var parsed = CollectorReply.Parse(body);
        Assert.IsNotNull(parsed);
        Assert.AreEqual(1, parsed.Commands.Count);
        Assert.AreEqual(Text("commandPayload"), Encoding.UTF8.GetString(parsed.Commands[0].Payload));
        CollectionAssert.AreEqual(Hex("commandSignature"), parsed.Commands[0].Signature);
        Assert.IsTrue(ReportCommand.Verify(Hex("managementPublic"), parsed.Commands[0].Payload, parsed.Commands[0].Signature));

        var key = ManagementKey.Parse(Text("managementKeyString"));
        Assert.AreEqual(Base64Url.EncodeToString(Hex("managementPublic")), key);
        Assert.AreEqual(Text("managementFingerprint"), ManagementKey.Fingerprint(key));
        var management = new ManagementState { Key = key, Capabilities = [ManagementState.Renew], LastSequence = 6 };
        var decision = CommandVerifier.Verify(parsed.Commands[0], management,
            Base64Url.EncodeToString(Hex("clientId")), new DateTimeOffset(2027, 1, 15, 12, 30, 0, TimeSpan.Zero));
        Assert.AreEqual(CommandVerdict.Accepted, decision.Verdict);
        Assert.AreEqual(new ManagedCommand(7, "renew", "renewal-1", true), decision.Command);

        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var update = Encoding.UTF8.GetBytes(Text("updatePayload"));
        management = new() { Key = Base64Url.EncodeToString(signer.ExportSubjectPublicKeyInfo()), Capabilities = [ManagementState.Update] };
        decision = CommandVerifier.Verify(new(update, ReportCommand.Sign(signer, update)), management,
            Base64Url.EncodeToString(Hex("clientId")), new DateTimeOffset(2027, 1, 15, 12, 30, 0, TimeSpan.Zero), new Version(2, 9, 0));
        Assert.AreEqual(new ManagedCommand(8, "update", "", false, "2.10.0"), decision.Command);
    }

    [TestMethod]
    public void Rfc9180PskP256ExportedValues()
    {
        // Public test inputs and expected outputs from RFC 9180 A.3.2 and A.3.2.2.
        using var sender = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = FromHexString("57427244f6cc016cddf1c19c8973b4060aa13579b4c067fd5d93a5d74e32a90f")
        });
        using var receiver = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = FromHexString("438d8bcef33b89e0e9ae5eb0957c353c25a94584b0dd59c991372a75b43cb661")
        });
        using var cipher = new ReportCipher(sender.DeriveRawSecretAgreement(receiver.PublicKey),
            ReportCipher.Point(sender), ReportCipher.Point(receiver),
            FromHexString("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82"),
            FromHexString("456e6e796e20447572696e206172616e204d6f726961"),
            FromHexString("4f6465206f6e2061204772656369616e2055726e"));
        CollectionAssert.AreEqual(FromHexString("a115a59bf4dd8dc49332d6a0093af8efca1bcbfd3627d850173f5c4a55d0c185"),
            cipher.Export([], 32));
        CollectionAssert.AreEqual(FromHexString("4517eaede0669b16aac7c92d5762dd459c301fa10e02237cd5aeb9be969430c4"),
            cipher.Export([0], 32));
        CollectionAssert.AreEqual(FromHexString("164e02144d44b607a7722e58b0f4156e67c0c2874d74cf71da6ca48a4cbdc5e0"),
            cipher.Export("TestContext"u8, 32));
    }

    [TestMethod]
    public void PointsOffTheCurveAndOtherEncodingsAreRejected()
    {
        var point = Hex("collectorPublic");
        using (P256.Import(point)) { }
        var off = (byte[])point.Clone();
        off[64] ^= 1;
        Assert.Throws<CryptographicException>(() => P256.Import(off));
        var compressed = (byte[])point.Clone();
        compressed[0] = 2;
        Assert.Throws<CryptographicException>(() => P256.Import(compressed));
        Assert.Throws<CryptographicException>(() => P256.Import(point.AsSpan(0, 64)));
        Assert.AreEqual(0, ReportFrame.Version("FAC3"u8));
    }

    [TestMethod]
    public void TextAndWebsiteRulesMatchTheCollector()
    {
        foreach (var text in Strings("textAccept"))
        {
            Assert.IsTrue(ProtocolText.IsValid(text, 100), text);
        }
        foreach (var text in Strings("textReject"))
        {
            Assert.IsFalse(ProtocolText.IsValid(text, 100), text);
        }
        foreach (var website in Strings("websiteAccept"))
        {
            Assert.IsTrue(ProtocolText.IsWebsite(website), website);
        }
        foreach (var website in Strings("websiteReject"))
        {
            Assert.IsFalse(ProtocolText.IsWebsite(website), website);
        }
    }

    [TestMethod]
    public void CommandTimesMatchTheCollector()
    {
        foreach (var entry in Vectors.GetProperty("commandTimes").EnumerateArray())
        {
            var now = entry.GetProperty("now").GetDateTimeOffset();
            var issued = entry.GetProperty("issuedAt").GetDateTimeOffset();
            var expires = entry.GetProperty("expiresAt").GetDateTimeOffset();
            bool accepted = CommandVerifier.ValidTimes(issued, expires, now) && now - expires <= CommandVerifier.ClockSkew;
            Assert.AreEqual(entry.GetProperty("valid").GetBoolean(), accepted, entry.ToString());
        }
    }

    private static string[] Strings(string name) =>
        [.. Vectors.GetProperty(name).EnumerateArray().Select(e => e.GetString()!)];

    [TestMethod]
    public void VersionOneBodyNeverCarriesManagementFields()
    {
        // A version 1 row has no renewal ID, and a report without renewal results has exactly the published form.
        var at = new DateTimeOffset(2027, 1, 15, 12, 0, 0, TimeSpan.Zero);
        var report = new StatusReport("lI_mA_YdwDa1xZbcCf484w", at, "lI_mA_YdwDa1xZbcCf484w", "2.5.0",
            [new ReportRow("example.org", at.AddDays(60), "ECDSA P-256", "http-01")]);
        CollectionAssert.AreEqual(Hex("v1Cleartext")[155..],
            JsonSerializer.SerializeToUtf8Bytes(report, StatusJson.Default.StatusReport));
    }

    [TestMethod]
    public void ManagedRequestBodyUsesTheDocumentedPropertyNames()
    {
        var at = new DateTimeOffset(2027, 1, 15, 12, 1, 0, TimeSpan.Zero);
        var report = new ManagedReport(2, "report", "lI_mA_YdwDa1xZbcCf484w", at, "lI_mA_YdwDa1xZbcCf484w", "2.6.0",
            "BIJW", 6, ["renew"], [new(6, "applied", null, null)],
            [new("example.org", at.AddDays(60), "ECDSA P-256", "http-01", "renewal-1")]);
        Assert.AreEqual("""
            {"protocol":2,"kind":"report","clientId":"lI_mA_YdwDa1xZbcCf484w","reportedAt":"2027-01-15T12:01:00+00:00","nonce":"lI_mA_YdwDa1xZbcCf484w","fastAcmeVersion":"2.6.0","replyKey":"BIJW","lastSequence":6,"capabilities":["renew"],"commandResults":[{"sequence":6,"status":"applied"}],"certificates":[{"website":"example.org","expiresAt":"2027-03-16T12:01:00+00:00","certificateType":"ECDSA P-256","challengeType":"http-01","renewalId":"renewal-1"}]}
            """, JsonSerializer.Serialize(report, ManagedJson.Default.ManagedReport));

        // A poll has no certificate list, and absent results are left out.
        var poll = report with { Kind = "poll", CommandResults = null, Certificates = null };
        string text = JsonSerializer.Serialize(poll, ManagedJson.Default.ManagedReport);
        Assert.IsFalse(text.Contains("certificates") || text.Contains("commandResults"));
    }
}

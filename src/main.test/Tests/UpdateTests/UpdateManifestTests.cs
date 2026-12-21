using FastACME.Updates;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace PKISharp.WACS.UnitTests.Tests.UpdateTests;

[TestClass]
public sealed class UpdateManifestTests
{
    // The shape that .github/scripts/update_manifest.py writes.
    private const string Valid = """
        {
          "v": 1,
          "product": "fastacme",
          "version": "2.9.0",
          "published": "2027-01-20T12:00:00Z",
          "notes": "https://github.com/michaelf-coding/FastACME/releases/tag/v2.9.0",
          "security": false,
          "oneClick": true,
          "rollbackSafe": true,
          "minUpdateFrom": "2.8.0",
          "requires": { "fastacme-collector": "1.4.0" },
          "files": [
            { "name": "FastACME.v2.9.0.win-x64.pluggable.zip", "kind": "pluggable", "rid": "win-x64",
              "size": 38069363, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
            { "name": "plugin.validation.dns.route53.v2.9.0.zip", "kind": "plugin",
              "plugin": "plugin.validation.dns.route53",
              "size": 729375, "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" }
          ]
        }
        """;

    private static readonly ECDsa Current = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly ECDsa Next = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private static readonly string[] Keys = [Public(Current), Public(Next)];

    private static string Public(ECDsa key) => Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

    private static byte[] Sign(ECDsa key, byte[] data) =>
        key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

    private static UpdateManifest Verify(byte[] data, byte[] signature) =>
        UpdateManifest.Verify(data, signature, UpdateManifest.FastAcme, Keys);

    private static byte[] Changed(Action<JsonObject> change)
    {
        var node = JsonNode.Parse(Valid)!.AsObject();
        change(node);
        return Encoding.UTF8.GetBytes(node.ToJsonString());
    }

    [TestMethod]
    public void Reads_a_signed_manifest()
    {
        var data = Encoding.UTF8.GetBytes(Valid);
        var manifest = Verify(data, Sign(Current, data));
        Assert.AreEqual(new Version(2, 9, 0), manifest.Version);
        Assert.AreEqual(new Version(2, 8, 0), manifest.MinUpdateFrom);
        Assert.AreEqual(new Version(1, 4, 0), manifest.Requires[UpdateManifest.Collector]);
        Assert.IsTrue(manifest is { Security: false, OneClick: true, RollbackSafe: true });
        Assert.AreEqual("win-x64", manifest.Files[0].Rid);
        Assert.AreEqual("plugin.validation.dns.route53", manifest.Files[1].Plugin);
        Assert.AreEqual(Convert.ToHexStringLower(SHA256.HashData(data)), manifest.Sha256);
    }

    [TestMethod]
    public void Accepts_the_replacement_key()
    {
        var data = Encoding.UTF8.GetBytes(Valid);
        Assert.AreEqual(new Version(2, 9, 0), Verify(data, Sign(Next, data)).Version);
    }

    [TestMethod]
    public void Refuses_a_manifest_without_a_valid_signature()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var data = Encoding.UTF8.GetBytes(Valid);
        var signature = Sign(Current, data);
        Assert.ThrowsExactly<UpdateManifestException>(() => Verify(data, Sign(other, data)));
        Assert.ThrowsExactly<UpdateManifestException>(() => Verify([.. data, (byte)' '], signature));
        Assert.ThrowsExactly<UpdateManifestException>(() => Verify(data, []));
        Assert.ThrowsExactly<UpdateManifestException>(() => Verify(data, new byte[70]));
        // Only the compiled-in release keys count outside this test.
        Assert.ThrowsExactly<UpdateManifestException>(() =>
            UpdateManifest.Verify(data, signature, UpdateManifest.FastAcme));
    }

    [TestMethod]
    public void Refuses_signed_content_that_does_not_fit()
    {
        Action<JsonObject>[] changes =
        [
            n => n["v"] = 2,
            n => n["product"] = UpdateManifest.Collector,
            n => n["version"] = "2.9.0-rc.1",
            n => n["minUpdateFrom"] = "2.8",
            n => n["notes"] = "https://example.com/",
            n => n["files"] = new JsonArray(),
            n => n.Remove("oneClick"),
            n => n["files"]![0]!["name"] = "../wacs.zip",
            n => n["files"]![0]!["name"] = n["files"]![1]!["name"]!.GetValue<string>(),
            n => n["files"]![0]!["size"] = 0,
            n => n["files"]![0]!["sha256"] = new string('A', 64)
        ];
        foreach (var data in changes.Select(Changed))
        {
            Assert.ThrowsExactly<UpdateManifestException>(() => Verify(data, Sign(Current, data)),
                Encoding.UTF8.GetString(data));
        }
    }
}

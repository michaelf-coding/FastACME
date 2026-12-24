using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.Plugins.ValidationPlugins.Dns;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using LogService = PKISharp.WACS.UnitTests.Mock.Services.LogService;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

/// <summary>
/// The signatures and replies come from dnspython 2, an independent
/// implementation of RFC 2136 and RFC 8945
/// </summary>
[TestClass]
public class DnsUpdateTests
{
    private const string Refused = "1234a8050001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff00000000003d0b686d61632d7368613235360000006b2b4d80012c0020f1303dc97de3cbf134151610f8d141b89d4d69136d18f4e2ed47132ee3f4bd53123400000000";
    private static readonly byte[] Secret = Encoding.ASCII.GetBytes("0123456789abcdef0123456789abcdef");
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1798000000);
    private readonly LogService _log = new(false);

    private static DnsUpdateMessage Message(string algorithm = "Sha256", string value = "value", bool delete = false)
    {
        Assert.IsTrue(TsigAlgorithm.TryParse(algorithm, out var parsed));
        return new("example.com", "_acme-challenge.example.com", value, delete, new TsigKey("Test-Key", parsed, Secret), Now, 4660);
    }

    private static byte[] ValidReply() => Convert.FromHexString(typeof(DnsUpdateTests).
        GetMethod(nameof(SignsRequestsAndAcceptsSignedReplies))!.
        GetCustomAttributes(typeof(DataRowAttribute), false).
        Cast<DataRowAttribute>().
        Single(x => (string)x.Data[0]! == "Sha256").Data[2]!.ToString()!);

    [TestMethod]
    [DataRow("Md5", "4f30137de62df91435ed91e761dde430", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff00000000003a08686d61632d6d6435077369672d616c670372656703696e740000006b2b4d80012c00106c886c5c69f139d38a01f4508c44ba8c123400000000")]
    [DataRow("Sha1", "285f7502392e74f13cf292ddbff68bd668accb50", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff00000000002f09686d61632d736861310000006b2b4d80012c00142b399dcb5be006b6d96a70b2e476c19afea30b3e123400000000")]
    [DataRow("Sha224", "53065423265c58322272778167d8f939e4118ea2fc35a1556ede9cbd", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff0000000000390b686d61632d7368613232340000006b2b4d80012c001c23ff46d41ad5b6758460354a47ae4cc4d9079516a19644afc6ba3413123400000000")]
    [DataRow("Sha256", "e70d1dcd48f88117cc886c6fbf51133ba348bd40986e3b62c78dcd896df1896f", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff00000000003d0b686d61632d7368613235360000006b2b4d80012c00205ee2403ca146937e6c9055f7e1c687928b912b0cdc70d37e969aecd09b48b476123400000000")]
    [DataRow("Sha256_128", "b540937fb1d3c486c53db5b198227a3a", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff0000000000310f686d61632d7368613235362d3132380000006b2b4d80012c0010bfc30c058d22d148bad9c78db80ebb9c123400000000")]
    [DataRow("Sha384", "c1f38553739c1873400d5f0c0133061ddb64492c769530ca318a3eece6e65cc6e9c9df7634d3209feec02cfa3fcbeeb9", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff00000000004d0b686d61632d7368613338340000006b2b4d80012c0030f48ae8e0116a52441ffb3ee252cf31ec15663c61e9af45341252f11b92e806ddca3ec00970ebc2e829506d44b6eeb66a123400000000")]
    [DataRow("Sha384_192", "fe4658736cb458de249d34403b1a2c1609a3a13b2e94b53c", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff0000000000390f686d61632d7368613338342d3139320000006b2b4d80012c00188051c3dda21b6d7cef22b685643c5f0d8e7f15106e10e272123400000000")]
    [DataRow("Sha512", "b32225a3a58def6c5c6d1c552d13be3660a282cfe407ac93651cd4d9f51d4be242a2133e5d6d9710bad73912f982d3f7913dd9e5e31473925dae88423854534d", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff00000000005d0b686d61632d7368613531320000006b2b4d80012c0040c83d98929784b42f01b700b729a8ae320a049764dfcb63e7f22d9815f68a2dd00e67fcd6d2e67548f9e8ec3ce9db84935bd178db37170e9a9e4ed0d7f1378673123400000000")]
    [DataRow("Sha512_256", "09df439855d760f2806c35a5d2aa148acb5d45bb46772335cd803fb2e0506e41", "1234a8000001000000000001076578616d706c6503636f6d000006000108546573742d4b65790000fa00ff0000000000410f686d61632d7368613531322d3235360000006b2b4d80012c0020164ff1f95762fce3bfca43d25b2a165e002cf08e9c2d3bce66ba56035626a46a123400000000")]
    public void SignsRequestsAndAcceptsSignedReplies(string algorithm, string mac, string reply)
    {
        var message = Message(algorithm);
        Assert.Contains(mac, Convert.ToHexStringLower(message.Data));
        message.VerifyReply(Convert.FromHexString(reply), Now);
    }

    [TestMethod]
    public void ReportsTheReasonOfARefusedUpdate()
    {
        var error = Assert.ThrowsExactly<InvalidDataException>(() => Message().VerifyReply(Convert.FromHexString(Refused), Now));
        Assert.Contains("REFUSED", error.Message);
    }

    [TestMethod]
    public void RefusesRepliesWithoutAValidSignature()
    {
        var message = Message();
        var valid = ValidReply();
        message.VerifyReply(valid, Now);

        var unsigned = valid[..29];
        unsigned[11] = 0;
        Assert.ThrowsExactly<InvalidDataException>(() => message.VerifyReply(unsigned, Now));

        // Any changed, missing or added byte
        for (var i = 0; i < valid.Length; i++)
        {
            var changed = valid.ToArray();
            changed[i] ^= 0x01;
            Assert.ThrowsExactly<InvalidDataException>(() => message.VerifyReply(changed, Now), $"Byte {i}");
            Assert.ThrowsExactly<InvalidDataException>(() => message.VerifyReply(valid[..i], Now), $"Length {i}");
        }
        Assert.ThrowsExactly<InvalidDataException>(() => message.VerifyReply([.. valid, 0], Now));

        // Reply to another update, or outside the time window
        Assert.ThrowsExactly<InvalidDataException>(() => Message(value: "other").VerifyReply(valid, Now));
        Assert.ThrowsExactly<InvalidDataException>(() => message.VerifyReply(valid, Now.AddMinutes(6)));
    }

    [TestMethod]
    public void DeletesOnlyTheExactValue()
    {
        var data = Convert.ToHexStringLower(Message(delete: true).Data);
        // TXT, class NONE, TTL 0, six bytes, "value"
        Assert.Contains("001000fe0000000000060576616c7565", data);
    }

    [TestMethod]
    public void SplitsLongValues()
    {
        var data = Convert.ToHexStringLower(Message(value: new string('a', 300)).Data);
        Assert.Contains("012eff" + string.Concat(Enumerable.Repeat("61", 255)) + "2d61", data);
    }

    private async Task<Rfc2136> Plugin(Rfc2136Options options)
    {
        var settings = new MockSettingsService(new Settings { Acme = new AcmeSettings { PublicSuffixListUri = "" } });
        var proxy = new Mock.Services.ProxyService();
        var parser = new DomainParseService(_log, proxy, settings);
        await parser.Initialize();
        var secrets = new SecretServiceManager(null!, null!, null!, _log);
        return new Rfc2136(null!, _log, settings, secrets, null!, parser, options);
    }

    private static Rfc2136Options Options(string? algorithm, int port = 53) => new()
    {
        ServerHost = "127.0.0.1",
        ServerPort = port,
        TsigKeyName = "test-key",
        TsigKeySecret = new ProtectedStringFactory(new MockProtector(), new LogService(false)).Protect(Convert.ToBase64String(Secret)),
        TsigKeyAlgorithm = algorithm
    };

    [TestMethod]
    [DataRow(null, "hmac-md5.sig-alg.reg.int", true)]
    [DataRow("sha1", "hmac-sha1", true)]
    [DataRow("SHA256", "hmac-sha256", false)]
    [DataRow("hmac-sha384", "hmac-sha384", false)]
    public async Task KeepsStoredAlgorithmsAndWarnsAboutOutdatedOnes(string? stored, string expected, bool warning)
    {
        var plugin = await Plugin(Options(stored));
        Assert.AreEqual(expected, (await plugin.GetKey()).Algorithm.DnsName);
        await plugin.GetKey();
        Assert.HasCount(warning ? 1 : 0, _log.WarningMessages);
    }

    [TestMethod]
    public async Task RefusesUnknownAlgorithms()
    {
        var plugin = await Plugin(Options("sha3"));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(plugin.GetKey);
    }

    [TestMethod]
    public async Task UnsignedReplyDoesNotConfirmTheUpdate()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var requests = 0;
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var request = await server.ReceiveAsync();
                requests++;
                byte[] reply = [.. request.Buffer[..2], 0xA8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                await server.SendAsync(reply, request.RemoteEndPoint);
            }
        });
        var plugin = await Plugin(Options("Sha256", ((IPEndPoint)server.Client.LocalEndPoint!).Port));
        var record = new Rfc2136.DnsValidationRecord(null!, new DnsLookupResult("_acme-challenge.example.com", []), "value");
        Assert.IsFalse(await plugin.CreateRecord(record));
        // Both possible zones, without a second attempt over TCP
        Assert.AreEqual(2, requests);
        Assert.IsTrue(_log.ErrorMessages.Any(x => x.Contains("Unable to create")));
    }
}

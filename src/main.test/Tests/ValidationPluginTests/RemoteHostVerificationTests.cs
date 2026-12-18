using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Client;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using System;
using System.Linq;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using FtpEncryptionMode = FluentFTP.FtpEncryptionMode;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public class RemoteHostVerificationTests
{
    private static readonly string First = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("first")));
    private static readonly string Second = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("second")));
    private static readonly string FirstKey = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes("first-key"))).TrimEnd('=');
    private static readonly string SecondKey = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes("second-key"))).TrimEnd('=');

    private static string WithColons(string hex) =>
        string.Join(':', hex.ToLowerInvariant().Chunk(2).Select(c => new string(c)));

    [TestMethod]
    public void CertificateThatPassesValidationIsAccepted()
    {
        Assert.IsTrue(FtpClient.AcceptCertificate(SslPolicyErrors.None, First, null));
        Assert.IsTrue(FtpClient.AcceptCertificate(SslPolicyErrors.None, First, Second));
    }

    [TestMethod]
    [DataRow(SslPolicyErrors.RemoteCertificateChainErrors)]
    [DataRow(SslPolicyErrors.RemoteCertificateNameMismatch)]
    [DataRow(SslPolicyErrors.RemoteCertificateNotAvailable)]
    public void CertificateWithErrorsIsRejectedWithoutThumbprint(SslPolicyErrors errors)
    {
        Assert.IsFalse(FtpClient.AcceptCertificate(errors, First, null));
        Assert.IsFalse(FtpClient.AcceptCertificate(errors, First, ""));
    }

    [TestMethod]
    public void CertificateWithErrorsIsAcceptedWhenThumbprintMatches()
    {
        Assert.IsTrue(FtpClient.AcceptCertificate(SslPolicyErrors.RemoteCertificateChainErrors, First, First));
        Assert.IsTrue(FtpClient.AcceptCertificate(SslPolicyErrors.RemoteCertificateChainErrors, First, WithColons(First)));
    }

    [TestMethod]
    public void CertificateWithErrorsIsRejectedWhenThumbprintDiffers()
    {
        Assert.IsFalse(FtpClient.AcceptCertificate(SslPolicyErrors.RemoteCertificateChainErrors, Second, First));
        Assert.IsFalse(FtpClient.AcceptCertificate(SslPolicyErrors.RemoteCertificateChainErrors, null, First));
        Assert.IsFalse(FtpClient.AcceptCertificate(SslPolicyErrors.RemoteCertificateChainErrors, First, First[..40]));
    }

    [TestMethod]
    public void ThumbprintIsNormalizedToUpperCaseHexadecimal()
    {
        Assert.AreEqual(First, FtpClient.NormalizeThumbprint(WithColons(First)));
        Assert.AreEqual(First, FtpClient.NormalizeThumbprint($" {First.ToLowerInvariant()} "));
        Assert.IsNull(FtpClient.NormalizeThumbprint(null));
        Assert.IsNull(FtpClient.NormalizeThumbprint(First[..40]));
        Assert.IsNull(FtpClient.NormalizeThumbprint(new string('g', 64)));
    }

    [TestMethod]
    [DataRow("ftps", 990, FtpEncryptionMode.Implicit)]
    [DataRow("ftps", 21, FtpEncryptionMode.Explicit)]
    [DataRow("ftps", 2121, FtpEncryptionMode.Explicit)]
    [DataRow("ftp", 21, FtpEncryptionMode.Explicit)]
    [DataRow("ftp", 990, FtpEncryptionMode.Explicit)]
    public void FtpConnectionsAlwaysRequestTls(string scheme, int port, FtpEncryptionMode expected) =>
        Assert.AreEqual(expected, FtpClient.EncryptionMode(scheme, port));

    [TestMethod]
    [DataRow(FtpEncryptionMode.Implicit, true)]
    [DataRow(FtpEncryptionMode.Explicit, true)]
    [DataRow(FtpEncryptionMode.Explicit, false)]
    public void FtpUsesDotNetTlsWithLegacySettings(FtpEncryptionMode mode, bool useGnuTls)
    {
        var legacy = new Settings
        {
            Validation = new ValidationSettings { Ftp = new FtpSettings { UseGnuTls = useGnuTls } }
        };
        var settings = new InheritSettings(Settings.Modernize(legacy));
        var log = new Mock.Services.LogService();
        var config = FtpClient.CreateConfig(mode, settings.Validation.Http.Ftp.UseGnuTls, log);

        Assert.AreEqual(mode, config.EncryptionMode);
        Assert.IsTrue(config.DataConnectionEncryption);
        Assert.IsNull(config.CustomStream);
        Assert.AreEqual(useGnuTls, log.WarningMessages.Any(message => message.Contains("UseGnuTls")));
    }

    [TestMethod]
    public void HostKeyIsAcceptedWhenItMatchesTheStoredFingerprint()
    {
        Assert.IsTrue(SshFtpClient.HostKeyAccepted(FirstKey, FirstKey));
        Assert.IsTrue(SshFtpClient.HostKeyAccepted($"SHA256:{FirstKey}=", FirstKey));
    }

    [TestMethod]
    public void HostKeyIsRejectedWhenItDiffersFromTheStoredFingerprint()
    {
        Assert.IsFalse(SshFtpClient.HostKeyAccepted(FirstKey, SecondKey));
        Assert.IsFalse(SshFtpClient.HostKeyAccepted(FirstKey, null));
        Assert.IsFalse(SshFtpClient.HostKeyAccepted("not a fingerprint", FirstKey));
    }

    [TestMethod]
    public void HostKeyIsAcceptedForRecordingWhenNoneIsStored()
    {
        Assert.IsTrue(SshFtpClient.HostKeyAccepted(null, FirstKey));
        Assert.IsTrue(SshFtpClient.HostKeyAccepted(" ", SecondKey));
    }

    [TestMethod]
    public void HostKeyFingerprintIsNormalized()
    {
        Assert.AreEqual(FirstKey, SshFtpClient.NormalizeFingerprint($"SHA256:{FirstKey}="));
        Assert.AreEqual(FirstKey, SshFtpClient.NormalizeFingerprint(FirstKey));
        Assert.IsNull(SshFtpClient.NormalizeFingerprint(FirstKey[..20]));
        Assert.IsNull(SshFtpClient.NormalizeFingerprint(""));
    }

    [TestMethod]
    [DataRow("token", true, false, true)]
    [DataRow("token", false, false, false)]
    [DataRow("token", null, false, false)]
    [DataRow("token", false, true, true)]
    [DataRow(null, false, false, true)]
    [DataRow("", null, false, true)]
    public void RestTokenRequiresHttpsUnlessAllowed(string? token, bool? useHttps, bool allowInsecure, bool expected) =>
        Assert.AreEqual(expected, Rest.TransportAccepted(token, useHttps, allowInsecure));

    [TestMethod]
    [DataRow("http://files.example/site/", true, false, false)]
    [DataRow("HTTP://files.example/site/", true, false, false)]
    [DataRow("http://files.example/site/", true, true, true)]
    [DataRow("http://files.example/site/", false, false, true)]
    [DataRow("https://files.example/site/", true, false, true)]
    [DataRow("webdav://files.example/site/", true, false, true)]
    [DataRow("dav://files.example/site/", true, false, true)]
    [DataRow("\\\\files.example\\site\\", true, false, true)]
    public void WebDavCredentialsRequireHttpsUnlessAllowed(string path, bool hasCredentials, bool allowInsecure, bool expected) =>
        Assert.AreEqual(expected, WebDavClientWrapper.TransportAccepted(WebDavClientWrapper.NormalizePath(path), hasCredentials, allowInsecure));
}

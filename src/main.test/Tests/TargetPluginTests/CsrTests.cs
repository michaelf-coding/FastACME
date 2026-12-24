using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.TargetPluginTests
{
    [TestClass]
    public class CsrTests
    {
        /// <summary>
        /// Generated using https://certificatetools.com/
        /// </summary>
        private readonly string Csr = @"-----BEGIN CERTIFICATE REQUEST-----
MIIDSzCCAjMCAQAwWzEZMBcGA1UEAwwQd3d3Lndpbi1hY21lLmNvbTELMAkGA1UE
BhMCSFUxHzAdBgNVBAgMFkJvcnNvZC1BYmHDumotWmVtcGzDqW4xEDAOBgNVBAcM
B01pc2tvbGMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDhDFr/lZBY
aew4dayZTDd4J7a0eMkUUQsAI3oNRwp4opaxTLretfJVGjdmEdHa0goKeLUFCUAJ
9aOe4ik0wY79MMaNPt8MPOnZDTLBc9bVqdDZI62GzbyJxgFZ1/QJWN3e0ZOd8TC9
P+UU+3KEJvZPaEs4FcI8MqCdO/Xx31BFuRH63odXPDYF6YMMegdp8ZkLsm3BR8Zl
9A0Rd/XrOJpO8tt19hvr0O11DbSDZ2FSAZzoJ+GOw8hUtKlju/dj0iOJxYNj1aTx
qBLVNnT02tIhHAaEbiHtwfOybGuPDdRt/NB/D6vYjGEVSVwr/mvd95aI+h8SZ/Ra
EgWNyULO0dhnAgMBAAGggaowgacGCSqGSIb3DQEJDjGBmTCBljAOBgNVHQ8BAf8E
BAMCBaAwIAYDVR0lAQH/BBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMGIGA1UdEQRb
MFmHBAEBAQGHBAECAwSHEGhNERECIjMzRERVVQAGAHeCDHdpbi1hY21lLmNvbYIQ
d3d3Lndpbi1hY21lLmNvbYEZd2luLmFjbWUuc2ltcGxlQGdtYWlsLmNvbTANBgkq
hkiG9w0BAQsFAAOCAQEAxZ5EiV6M17v2pW1wJJXbI/1KKMhY05gyPq+pHNal5qRE
rArwt9y/WISNmX+PUsMBEqUqZtNFdP/oMwcqLjfV4stL6mFCmHhy/X2X6VR3G6SC
qfXgA/fJq+14DqnnC1p4Ww/65xAE8br8QHxVZ5G5k9RQ6+Tfs22sVJLjt7UdN7yu
cz+2LLTM86nhWmffpNR+C+C4wmB7Sq9zN3ty5Qn1e7yVKJIn3duQYgMoIEEGdhP9
pT4M4qdY0+SDgKptoHhBEAeeCbBMYewBH/5l1qMd7KWROiNxA5Gt00TSX3xkz/bY
ZkoLUgEWU5OcCkq5AIpmloeaCTC/vKrlS5M3BvjEmQ==
-----END CERTIFICATE REQUEST-----";

        [TestMethod]
        public void Regular()
        {
            var tempFile = Path.GetTempFileName();
            try
            {
                File.WriteAllText(tempFile, Csr);
                var csrOptions = new CsrOptions() { CsrFile = tempFile };
                var log = new Mock.Services.LogService(false);
                var csrPlugin = new Csr(log, csrOptions, new Clients.ScriptClient(log, new MockSettingsService()));
                var target = csrPlugin.Generate().Result;
                Assert.IsNotNull(target);
                Assert.AreEqual(1, target.Parts.Count);
                Assert.AreEqual(3, target.Parts.First().Identifiers.OfType<IpIdentifier>().Count());
                Assert.AreEqual(2, target.Parts.First().Identifiers.OfType<DnsIdentifier>().Count());
                Assert.AreEqual(1, target.Parts.First().Identifiers.OfType<EmailIdentifier>().Count());
                Assert.IsTrue(target.Parts.First().Identifiers.OfType<IpIdentifier>().Any(x => x.Value == "1.1.1.1"));
                Assert.IsTrue(target.Parts.First().Identifiers.OfType<DnsIdentifier>().Any(x => x.Value == "www.win-acme.com"));
                Assert.IsTrue(target.Parts.First().Identifiers.OfType<EmailIdentifier>().Any(x => x.Value == "win.acme.simple@gmail.com"));

            } 
            finally
            {
                File.Delete(tempFile);
            }
        }

        [TestMethod]
        [DataRow("", "one.example.test,192.0.2.1", null, "one.example.test,192.0.2.1")]
        [DataRow("O=Example", "one.example.test", null, "one.example.test")]
        [DataRow("CN=one.example.test", "", "one.example.test", "one.example.test")]
        [DataRow("CN=one.example.test", "two.example.test", "one.example.test", "two.example.test,one.example.test")]
        [DataRow("CN=192.0.2.1", "192.0.2.1", null, "192.0.2.1")]
        [DataRow("CN=192.0.2.1", "one.example.test", null, "one.example.test,192.0.2.1")]
        [DataRow("CN=2001:DB8::1", "2001:db8::1", null, "2001:db8::1")]
        public async Task CommonNameIsOptional(string subject, string names, string? commonName, string expected)
        {
            var target = await Generate(subject, names);
            Assert.IsNotNull(target);
            Assert.AreEqual(commonName, target.CommonName?.Value);
            var identifiers = target.Parts.Single().Identifiers.ToList();
            Assert.AreEqual(expected, string.Join(',', identifiers.Select(x => x.Value)));
            Assert.IsTrue(identifiers.All(x => x is IpIdentifier == IPAddress.TryParse(x.Value, out _)));
        }

        [TestMethod]
        public async Task RequestWithoutNamesIsRejected() => Assert.IsNull(await Generate("O=Example", ""));

        private static async Task<Target?> Generate(string subject, string names)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
            if (names.Length > 0)
            {
                var builder = new SubjectAlternativeNameBuilder();
                foreach (var name in names.Split(','))
                {
                    if (IPAddress.TryParse(name, out var address)) { builder.AddIpAddress(address); }
                    else { builder.AddDnsName(name); }
                }
                request.CertificateExtensions.Add(builder.Build());
            }
            var file = Path.GetTempFileName();
            try
            {
                File.WriteAllText(file, request.CreateSigningRequestPem());
                var log = new Mock.Services.LogService(false);
                return await new Csr(log, new CsrOptions { CsrFile = file }, new Clients.ScriptClient(log, new MockSettingsService())).Generate();
            }
            finally
            {
                File.Delete(file);
            }
        }

        [TestMethod]
        [OSCondition(OperatingSystems.Windows)]
        public void Script()
        {
            var tempFile = Path.GetTempFileName() + ".ps1";
            try
            {
                File.WriteAllText(tempFile, $"return @\"\n{Csr}\n\"@");
                var csrOptions = new CsrOptions() { CsrScript = tempFile };
                var log = new Mock.Services.LogService(false);
                var csrPlugin = new Csr(log, csrOptions, new Clients.ScriptClient(log, new MockSettingsService()));
                var target = csrPlugin.Generate().Result;
                Assert.IsNotNull(target);
                Assert.AreEqual(1, target.Parts.Count);
                Assert.AreEqual(3, target.Parts.First().Identifiers.OfType<IpIdentifier>().Count());
                Assert.AreEqual(2, target.Parts.First().Identifiers.OfType<DnsIdentifier>().Count());
                Assert.AreEqual(1, target.Parts.First().Identifiers.OfType<EmailIdentifier>().Count());
                Assert.IsTrue(target.Parts.First().Identifiers.OfType<IpIdentifier>().Any(x => x.Value == "1.1.1.1"));
                Assert.IsTrue(target.Parts.First().Identifiers.OfType<DnsIdentifier>().Any(x => x.Value == "www.win-acme.com"));
                Assert.IsTrue(target.Parts.First().Identifiers.OfType<EmailIdentifier>().Any(x => x.Value == "win.acme.simple@gmail.com"));

            }
            finally
            {
                File.Delete(tempFile);
            }
        }

    }
}

using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.UnitTests.Mock.Services;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.TargetPluginTests;

[TestClass]
public sealed class CsrPrivateKeyTests
{
    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory();
    private readonly RSA _key = RSA.Create(2048);
    private readonly LogService _log = new();

    [TestCleanup]
    public void Cleanup()
    {
        _key.Dispose();
        _folder.Delete(true);
    }

    private Task<Target?> Generate(string? keyPem = null, bool omitKeyFile = false)
    {
        var request = new CertificateRequest("CN=example.test", _key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var options = new CsrOptions
        {
            CsrFile = Path.Combine(_folder.FullName, "request.csr"),
            PkFile = omitKeyFile ? null : Path.Combine(_folder.FullName, "key.pem")
        };
        File.WriteAllText(options.CsrFile, request.CreateSigningRequestPem());
        if (keyPem != null)
        {
            File.WriteAllText(options.PkFile!, keyPem);
        }
        return new Csr(_log, options, new ScriptClient(_log, new MockSettingsService())).Generate();
    }

    [TestMethod]
    public async Task OmittedKeyFileAllowsKeylessTarget()
    {
        var target = await Generate(omitKeyFile: true);
        Assert.IsNotNull(target);
        Assert.IsNull(target.PrivateKey);
        Assert.IsNotEmpty(target.UserCsrBytes!);
        Assert.IsEmpty(_log.ErrorMessages);
    }

    [TestMethod]
    public async Task MissingKeyFileFails()
    {
        Assert.IsNull(await Generate());
        StringAssert.Contains(_log.ErrorMessages.Single(), "Unable to read private key");
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("invalid input")]
    [DataRow("-----BEGIN PRIVATE KEY-----\ninvalid\n-----END PRIVATE KEY-----")]
    public async Task MalformedKeyFileFails(string pem)
    {
        Assert.IsNull(await Generate(pem));
        StringAssert.Contains(_log.ErrorMessages.Single(), "Unable to parse private key");
    }

    [TestMethod]
    public async Task PublicKeyOnlyFails()
    {
        Assert.IsNull(await Generate(_key.ExportSubjectPublicKeyInfoPem()));
        StringAssert.Contains(_log.ErrorMessages.Single(), "Unable to parse private key");
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task AcceptsPrivateKey(bool pkcs8)
    {
        var target = await Generate(pkcs8 ? _key.ExportPkcs8PrivateKeyPem() : _key.ExportRSAPrivateKeyPem());
        Assert.IsNotNull(target);
        Assert.IsTrue(target.PrivateKey?.IsPrivate);
        Assert.IsEmpty(_log.ErrorMessages);
    }
}

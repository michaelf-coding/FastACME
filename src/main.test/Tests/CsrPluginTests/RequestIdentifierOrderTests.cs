using Microsoft.VisualStudio.TestTools.UnitTesting;
using Org.BouncyCastle.Asn1.X509;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock.Services;
using System.Linq;
using System.Threading.Tasks;
using Target = PKISharp.WACS.DomainObjects.Target;

namespace PKISharp.WACS.UnitTests.Tests.CsrPluginTests;

[TestClass]
public class RequestIdentifierOrderTests
{
    [TestMethod]
    [DataRow("c.example.test", "a.example.test,b.example.test,c.example.test", "c.example.test,a.example.test,b.example.test")]
    [DataRow("C.example.test", "a.example.test,c.example.test", "c.example.test,a.example.test")]
    [DataRow("bücher.example.test", "a.example.test,bücher.example.test", "xn--bcher-kva.example.test,a.example.test")]
    [DataRow("a.example.test", "a.example.test,c.example.test,b.example.test", "a.example.test,c.example.test,b.example.test")]
    [DataRow(null, "b.example.test,a.example.test", "b.example.test,a.example.test")]
    public async Task CommonNameComesFirst(string? commonName, string names, string expected)
    {
        var log = new LogService();
        ICsrPlugin plugin = new Ec(log, new MockSettingsService(), new ProtectedStringFactory(new MockProtector(), log), new EcOptions());
        // Every name is a separate part, like the sites of an IIS source
        var parts = names.Split(',').Select(name => new TargetPart([new DnsIdentifier(name)])).ToList();
        var target = new Target("fixture", commonName == null ? null : new DnsIdentifier(commonName), parts);

        var csr = await plugin.GenerateCsr(target, null);

        var san = GeneralNames.FromExtensions(csr.GetRequestedExtensions(), X509Extensions.SubjectAlternativeName);
        Assert.AreEqual(expected, string.Join(',', san.GetNames().Select(x => x.Name.ToString())));
    }
}

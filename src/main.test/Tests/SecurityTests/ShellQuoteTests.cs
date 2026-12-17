using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Extensions;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class ShellQuoteTests
    {
        [TestMethod]
        [DataRow("/opt/fastacme", "'/opt/fastacme'")]
        [DataRow("/opt/fast acme", "'/opt/fast acme'")]
        [DataRow("https://acme.example/directory", "'https://acme.example/directory'")]
        [DataRow("$(value)`value`\"", "'$(value)`value`\"'")]
        [DataRow("it's", "'it'\\''s'")]
        [DataRow("", "''")]
        public void QuotingProducesASingleLiteralWord(string value, string expected) =>
            Assert.AreEqual(expected, value.ShellQuote());
    }
}

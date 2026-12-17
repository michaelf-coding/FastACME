using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Extensions;
using System;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class ExternalValueTests
    {
        [TestMethod]
        [DataRow("evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA")]
        [DataRow("abc_DEF-123")]
        [DataRow("a")]
        public void TokensFromTheBase64UrlAlphabetAreAccepted(string token) =>
            Assert.IsTrue(ExternalValue.IsAcmeToken(token));

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow("..")]
        [DataRow("../token")]
        [DataRow("..\\token")]
        [DataRow("/absolute")]
        [DataRow("token/child")]
        [DataRow("token value")]
        [DataRow("token\n")]
        [DataRow("token\r\nvalue")]
        [DataRow("token=")]
        [DataRow("token;value")]
        [DataRow("token&value")]
        [DataRow("$(value)")]
        [DataRow("token\"")]
        [DataRow("token'")]
        [DataRow("tokén")]
        public void TokensWithOtherCharactersAreRejected(string? token) =>
            Assert.IsFalse(ExternalValue.IsAcmeToken(token));

        [TestMethod]
        [DataRow("example.com")]
        [DataRow("_acme-challenge.sub.example.com")]
        [DataRow("xn--bcher-kva.example")]
        [DataRow("a1b2c3d4-e5f6-7890-abcd-ef1234567890.auth.example.org")]
        [DataRow("localhost")]
        public void RegularDnsNamesAreAccepted(string name) =>
            Assert.IsTrue(ExternalValue.IsDnsName(name));

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow(".")]
        [DataRow("example.com.")]
        [DataRow(".example.com")]
        [DataRow("example..com")]
        [DataRow("-option.example.com")]
        [DataRow("a b.example.com")]
        [DataRow("$(value).example.com")]
        [DataRow("a;b.example.com")]
        [DataRow("a&b.example.com")]
        [DataRow("a|b.example.com")]
        [DataRow("a'b.example.com")]
        [DataRow("a\"b.example.com")]
        [DataRow("a`b.example.com")]
        [DataRow("a{b}.example.com")]
        [DataRow("a/b.example.com")]
        [DataRow("a\\b.example.com")]
        [DataRow("*.example.com")]
        [DataRow("example.com\n")]
        [DataRow("bücher.example")]
        public void NamesWithOtherCharactersAreRejected(string? name) =>
            Assert.IsFalse(ExternalValue.IsDnsName(name));

        [TestMethod]
        public void DnsNameLengthLimitsAreEnforced()
        {
            var label = new string('a', 63);
            Assert.IsTrue(ExternalValue.IsDnsName($"{label}.example"));
            Assert.IsFalse(ExternalValue.IsDnsName($"{label}a.example"));

            var longest = string.Join('.', label, label, label, new string('a', 61));
            Assert.AreEqual(253, longest.Length);
            Assert.IsTrue(ExternalValue.IsDnsName(longest));
            Assert.IsFalse(ExternalValue.IsDnsName(longest + "a"));
        }

        [TestMethod]
        [DataRow("example.com", "example.com")]
        [DataRow("*.example.com", "_.example.com")]
        [DataRow("../../outside", "....outside")]
        [DataRow("..\\..\\outside", "....outside")]
        [DataRow("/etc/example", "etcexample")]
        [DataRow("name\r\nvalue", "namevalue")]
        [DataRow(" example.com ", "example.com")]
        public void FileNamesNeverContainSeparatorsOrControlCharacters(string value, string expected) =>
            Assert.AreEqual(expected, ExternalValue.ToFileName(value));

        [TestMethod]
        [DataRow(null)]
        [DataRow("")]
        [DataRow(".")]
        [DataRow("..")]
        [DataRow("/")]
        [DataRow("../..")]
        [DataRow("\n")]
        public void ValuesWithoutUsableFileNameAreRejected(string? value) =>
            Assert.ThrowsExactly<InvalidOperationException>(() => ExternalValue.ToFileName(value));

        [TestMethod]
        [DataRow(null, null)]
        [DataRow("example.com", "example.com")]
        [DataRow("*.example.com", "*.example.com")]
        [DataRow("2001:db8::1", "2001:db8::1")]
        [DataRow("192.0.2.1", "192.0.2.1")]
        [DataRow("a b.example.com", "ab.example.com")]
        [DataRow("$(value).example.com", "value.example.com")]
        [DataRow("a;b&c|d.example.com", "abcd.example.com")]
        [DataRow("a'b\"c`d.example.com", "abcd.example.com")]
        [DataRow("-option", "option")]
        [DataRow("name\r\nvalue", "namevalue")]
        public void HostArgumentsOnlyKeepHostNameCharacters(string? value, string? expected) =>
            Assert.AreEqual(expected, ExternalValue.ToHostArgument(value));
    }
}

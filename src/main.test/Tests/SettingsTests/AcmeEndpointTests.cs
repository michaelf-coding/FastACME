using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using System;

namespace PKISharp.WACS.UnitTests.Tests.SettingsTests
{
    [TestClass]
    public class AcmeEndpointTests
    {
        private static readonly Uri Production = new("https://ca.example/");
        private static readonly Uri Staging = new("https://staging.example/");

        private static InheritSettings Configuration(Uri? testEndpoint) =>
            new(new Settings { Acme = new AcmeSettings { DefaultBaseUri = Production, DefaultBaseUriTest = testEndpoint } });

        [TestMethod]
        [DataRow(null)]
        [DataRow("relative/endpoint")]
        [DataRow("file:///local/endpoint")]
        public void InvalidTestEndpointStopsBeforeProductionFallback(string? value)
        {
            var settings = Configuration(value == null ? null : new Uri(value, UriKind.RelativeOrAbsolute));
            var error = Assert.ThrowsExactly<InvalidOperationException>(() =>
                SettingsService.ChooseBaseUri(settings, new MainArguments { Test = true }));
            StringAssert.Contains(error.Message, "Acme.DefaultBaseUriTest");
        }

        [TestMethod]
        public void TestAndNormalRunsUseDifferentConfiguredEndpoints()
        {
            var settings = Configuration(Staging);
            Assert.AreEqual(Staging, SettingsService.ChooseBaseUri(settings, new MainArguments { Test = true }));
            Assert.AreEqual(Production, SettingsService.ChooseBaseUri(settings, new MainArguments()));
        }

        [TestMethod]
        public void ExplicitEndpointTakesPriorityEvenWithNoDefaultTestEndpoint()
        {
            var args = new MainArguments { Test = true, BaseUri = "https://lab.example/directory" };
            Assert.AreEqual(new Uri(args.BaseUri), SettingsService.ChooseBaseUri(Configuration(null), args));
        }

        [TestMethod]
        public void InvalidOverrideNeverFallsBackToAConfiguredEndpoint()
        {
            var args = new MainArguments { Test = true, BaseUri = "relative/endpoint" };
            Assert.ThrowsExactly<InvalidOperationException>(() => SettingsService.ChooseBaseUri(Configuration(Staging), args));
        }
    }
}

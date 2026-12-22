// Modified by the FastACME project from simple-acme.
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Linq;
using System.Threading.Tasks;
using LogService = PKISharp.WACS.UnitTests.Mock.Services.LogService;

namespace PKISharp.WACS.UnitTests.Tests.DnsValidationTests
{
    [TestClass]
    [TestCategory("LiveDns")]
    public class When_resolving_name_servers
    {
        private readonly LookupClientProvider _dnsClient;

        public When_resolving_name_servers()
        {
            var log = new LogService(true);
            var setting = new Settings
            {
                Validation = new ValidationSettings
                {
                    Dns = new DnsSettings()
                    {
                        TryAuthoritativeServers = false
                    }
                }
            };
            var settings = new MockSettingsService(setting);
            var proxy = new Mock.Services.ProxyService();
            var domainParser = new DomainParseService(log, proxy, settings);
            _dnsClient = new LookupClientProvider(domainParser, log, settings);
        }

        [TestInitialize]
        public void RequirePublicDnsOptIn()
        {
            if (Environment.GetEnvironmentVariable("FASTACME_LIVE_DNS") != "1")
            {
                Assert.Inconclusive("Set FASTACME_LIVE_DNS=1 to query public DNS fixtures.");
            }
        }

        [TestMethod]
        [DataRow("_acme-challenge.wouter.tinus.online", "ukWhwTeAHlcIytEuGROKE76beAIxfon8rWUCOYZ56Oo")]
        public async Task Should_recursively_follow_cnames(string challengeUri, string expectedToken)
        {
            var auth = await _dnsClient.GetAuthority(challengeUri);
            Assert.AreEqual(challengeUri, auth.Domain);
            var tokens = await auth.Nameservers.First().GetTxtRecords(challengeUri);
            Assert.Contains(expectedToken, tokens);
        }

        [TestMethod]
        [DataRow("activesync.dynu.net", "dynu.net")]
        [DataRow("tweakers.net", "tweakers.net")]
        public async Task Should_find_nameserver(string domain, string zone)
        {
            var result = await _dnsClient.GetAuthority(domain);
            Assert.AreEqual(domain, result.Domain);
            Assert.IsNotEmpty(result.Nameservers);
            // A host inside a zone need not have its own NS delegation.
            var addresses = await result.Nameservers.First().GetNameServers(zone);
            Assert.IsNotEmpty(addresses, $"No usable name server addresses for {zone}.");
        }

        [TestMethod]
        [DataRow("_acme-challenge.acmedns.wouter.tinus.online")]
        public async Task Should_Find_Txt(string domain)
        {
            var auth = await _dnsClient.GetAuthority(domain);
            Assert.AreEqual("86af4f7c-b82c-4b7d-a75b-3feafbabbb2e.auth.acme-dns.io", auth.Domain);
        }
    }
}

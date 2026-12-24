using ACMESharp.Authorizations;
using ACMESharp.Crypto.JOSE.Impl;
using ACMESharp.Protocol.Resources;
using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.Acme;
using PKISharp.WACS.Clients.DNS;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Validation;
using PKISharp.WACS.Context;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins;
using PKISharp.WACS.Plugins.Base;
using PKISharp.WACS.Plugins.Base.Capabilities;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.ValidationPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Any;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    [TestClass]
    public class ChallengeValueTests
    {
        private const string ValidToken = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";

        private static readonly MockSettingsService Settings = new(new Settings
        {
            Validation = new ValidationSettings { Dns = new DnsSettings { TryAuthoritativeServers = false } }
        });

        private static AcmeAuthorization Authorization(params (string Type, string? Token)[] challenges) => new()
        {
            Identifier = new AcmeIdentifier { Type = "dns", Value = "example.com" },
            Challenges = [.. challenges.Select(c => new AcmeChallenge { Type = c.Type, Token = c.Token })]
        };

        [TestMethod]
        [DataRow("http-01")]
        [DataRow("dns-01")]
        [DataRow("tls-alpn-01")]
        public void WellFormedTokensAreAccepted(string type) =>
            AcmeClient.EnsureValidTokens(Authorization((type, ValidToken)), type);

        [TestMethod]
        [DataRow("http-01", null)]
        [DataRow("http-01", "")]
        [DataRow("http-01", "../../outside")]
        [DataRow("http-01", "..\\..\\outside")]
        [DataRow("http-01", "token\nvalue")]
        [DataRow("http-01", "token value")]
        [DataRow("dns-01", "token;value")]
        [DataRow("tls-alpn-01", "$(value)")]
        public void MalformedTokensAreRejectedBeforeDecoding(string type, string? token) =>
            Assert.ThrowsExactly<InvalidOperationException>(() =>
                AcmeClient.EnsureValidTokens(Authorization((type, token)), type));

        [TestMethod]
        public void EveryChallengeOfTheSelectedTypeIsChecked() =>
            Assert.ThrowsExactly<InvalidOperationException>(() =>
                AcmeClient.EnsureValidTokens(Authorization(("http-01", ValidToken), ("http-01", "../outside")), "http-01"));

        [TestMethod]
        public void ChallengesOfOtherTypesDoNotBlockTheSelectedType() =>
            AcmeClient.EnsureValidTokens(Authorization(("http-01", "../outside"), ("dns-01", ValidToken)), "dns-01");

        private static IChallengeValidationDetails DecodeWithLibrary(string type, string token)
        {
            using var signer = new ESJwsTool();
            signer.Init();
            return AuthorizationDecoder.DecodeChallengeValidation(Authorization((type, token)), type, signer, null, null);
        }

        [TestMethod]
        [DataRow("http-01")]
        [DataRow("dns-01")]
        [DataRow("tls-alpn-01")]
        public void LibraryDecodesWellFormedTokens(string type) =>
            Assert.AreEqual(type, DecodeWithLibrary(type, ValidToken).ChallengeType);

        [TestMethod]
        [DataRow("http-01")]
        [DataRow("dns-01")]
        [DataRow("tls-alpn-01")]
        public void LibraryRejectsMalformedTokens(string type) =>
            Assert.ThrowsExactly<InvalidOperationException>(() => DecodeWithLibrary(type, "token value"));

        private sealed class RecordingHttpValidation(HttpValidationParameters pars) :
            HttpValidation<FileSystemOptions>(new FileSystemOptions { Path = "webroot" }, pars)
        {
            public readonly List<string> Written = [];
            protected override Task DeleteFile(string path) => Task.CompletedTask;
            protected override Task DeleteFolder(string path) => Task.CompletedTask;
            protected override Task<bool> IsEmpty(string path) => Task.FromResult(false);
            protected override Task WriteFile(string path, string content)
            {
                Written.Add(path);
                return Task.CompletedTask;
            }
        }

        [TestMethod]
        [DataRow("../../outside")]
        [DataRow("..\\..\\outside")]
        [DataRow("sub/token")]
        [DataRow("token\nvalue")]
        public async Task HttpValidationDoesNotWriteFilesForMalformedResourceNames(string name)
        {
            var log = new LogService(false);
            var plugin = new RecordingHttpValidation(new HttpValidationParameters(
                log, new InputService([]), Settings, new ProxyService(), new Renewal(), RunLevel.Unattended));
            var auth = Authorization(("http-01", name));
            var target = new Target(Identifier.Parse(auth));
            var options = new FileSystemOptions();
            var meta = new Plugin(typeof(FileSystem), typeof(FileSystem).GetCustomAttributes(false)
                .OfType<IPluginMeta>().Single(), Steps.Validation);
            var builder = new ContainerBuilder();
            builder.RegisterInstance(new PluginBackend<IValidationPlugin, IValidationPluginCapability, ValidationPluginOptions>(
                meta, plugin, new HttpValidationCapability(target), options));
            using var scope = builder.Build();
            var order = new OrderContext(scope, new Order(new Renewal(), target), RunLevel.Unattended);
            var context = new ValidationContext(scope, new ValidationContextParameters(
                new AuthorizationContext(order, auth, "https://ca.example/auth"), target.Parts.Single(), options, meta));
            var details = new Http01ChallengeValidationDetails
            {
                HttpResourceName = name,
                HttpResourceUrl = "http://example.com/.well-known/acme-challenge/token",
                HttpResourceValue = "value"
            };

            var error = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => plugin.PrepareChallenge(context, details));
            StringAssert.Contains(error.Message, "not a valid token");
            Assert.IsEmpty(plugin.Written);
        }

        private sealed class Resolver(Func<string, string?> resolve) :
            LookupClientProvider(null!, new LogService(), Settings)
        {
            internal override Task<string?> QueryCname(DnsLookupResult result) =>
                Task.FromResult(resolve(result.Domain));
        }

        [TestMethod]
        [DataRow("$(value).example.net")]
        [DataRow("a b.example.net")]
        [DataRow("a;b.example.net")]
        [DataRow("a&b.example.net")]
        [DataRow("a'b.example.net")]
        [DataRow("-option.example.net")]
        public async Task AliasTargetsThatAreNotDnsNamesAreNotFollowed(string target)
        {
            var resolver = new Resolver(name => name == "_acme-challenge.example.com" ? target : null);
            await Assert.ThrowsExactlyAsync<InvalidOperationException>(() =>
                resolver.GetAuthority("_acme-challenge.example.com"));
        }

        [TestMethod]
        public async Task RegularAliasTargetsAreFollowed()
        {
            var resolver = new Resolver(name => name == "_acme-challenge.example.com" ? "validation.example.net" : null);
            var authority = await resolver.GetAuthority("_acme-challenge.example.com");
            Assert.AreEqual("validation.example.net", authority.Domain);
        }

        [TestMethod]
        [DataRow("$(value).example.net")]
        [DataRow("a b.example.net")]
        [DataRow("_acme-challenge.example.com; value")]
        public void ScriptArgumentsAreNotBuiltForInvalidRecordNames(string recordName)
        {
            var script = new ScriptDns(null!, new Resolver(_ => null), null!, new LogService(false), Settings);
            Assert.ThrowsExactly<InvalidOperationException>(() =>
                script.ReplaceTokens("example.com", recordName, false, "value"));
        }
    }
}

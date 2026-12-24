using Microsoft.VisualStudio.TestTools.UnitTesting;
using Microsoft.Win32;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Policy;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Csr;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Xml.Linq;

namespace PKISharp.WACS.UnitTests.Tests.SettingsTests
{
    [TestClass]
    public class PolicyTests
    {
        private static PolicyKey Key(string path, params (string Name, object? Value)[] values)
        {
            var ret = new PolicyKey();
            foreach (var (name, value) in values)
            {
                ret.Values[name] = value;
            }
            foreach (var part in path.Split('\\', StringSplitOptions.RemoveEmptyEntries).Reverse())
            {
                var parent = new PolicyKey();
                parent.Keys[part] = ret;
                ret = parent;
            }
            return ret;
        }

        [TestMethod]
        public void ConvertsEveryKindOfValue()
        {
            var acme = PolicySettings.Parse(Key("acme", ("DefaultBaseUri", " https://ca.example.test/directory "), ("postasget", 0)));
            Assert.AreEqual("https://ca.example.test/directory", acme.Settings?.Acme?.DefaultBaseUri?.OriginalString);
            Assert.IsFalse(acme.Settings?.Acme?.PostAsGet);
            CollectionAssert.AreEquivalent(new[] { "Acme.DefaultBaseUri", "Acme.PostAsGet" }, acme.Names);

            var task = PolicySettings.Parse(Key("ScheduledTask", ("StartBoundary", "09:30:00"), ("RenewalDays", 40)));
            Assert.AreEqual(new TimeSpan(9, 30, 0), task.Settings?.ScheduledTask?.StartBoundary);
            Assert.AreEqual(40, task.Settings?.ScheduledTask?.RenewalDays);

            var email = PolicySettings.Parse(Key(@"Notification\Email",
                ("ReceiverAddresses", new[] { "one@example.test", "", "two@example.test" }), ("SmtpPort", "587"), ("NotifyOnSuccess", "true")));
            CollectionAssert.AreEqual(new[] { "one@example.test", "two@example.test" }, email.Settings?.Notification?.Email?.ReceiverAddresses);
            Assert.AreEqual(587, email.Settings?.Notification?.Email?.SmtpPort);
            Assert.IsTrue(email.Settings?.Notification?.Email?.NotifyOnSuccess);
        }

        [TestMethod]
        [DataRow("Acme", "PostAsGet", 2)]
        [DataRow("Acme", "PostAsGet", "yes")]
        [DataRow("Acme", "DefaultBaseUri", "directory")]
        [DataRow("ScheduledTask", "RenewalDays", "many")]
        [DataRow("ScheduledTask", "RenewalDays", 5000000000)]
        [DataRow("ScheduledTask", "StartBoundary", "nine")]
        [DataRow("Proxy", "Password", 123)]
        public void RejectsInvalidValues(string section, string name, object value)
        {
            var ex = Assert.ThrowsExactly<InvalidDataException>(() => PolicySettings.Parse(Key(section, (name, value))));
            StringAssert.Contains(ex.Message, $"{section}.{name}");
            Assert.IsFalse(ex.Message.Contains($"{value}", StringComparison.Ordinal));
        }

        [TestMethod]
        public void ReportsUnknownNames()
        {
            var key = Key("Acme", ("NoSuchValue", 1));
            key.Keys["NoSuchSection"] = new();
            key.Values["Proxy"] = "not a section";
            var policy = PolicySettings.Parse(key);
            Assert.IsNull(policy.Settings);
            CollectionAssert.AreEquivalent(new[] { "Acme.NoSuchValue", "NoSuchSection", "Proxy" }, policy.Unknown);
        }

        [TestMethod]
        public void PolicyWinsOverOtherSettings()
        {
            static Settings Curve(string? name, int? bits = null) => new()
            {
                Csr = new CsrSettings { Ec = new EcSettings { CurveName = name }, Rsa = new RsaSettings { KeyBits = bits } }
            };
            var settings = InheritSettings.Create(Curve("global", 1), Curve("policy"));
            Assert.AreEqual("policy", settings.Csr.Ec.CurveName);
            var server = settings.MergeTyped(Curve("server", 2), null);
            var renewal = server.MergeTyped(Curve("renewal", 3), null);
            Assert.AreEqual("policy", renewal.Csr.Ec.CurveName);
            Assert.AreEqual(2, server.Csr.Rsa.KeyBits);
            Assert.AreEqual(3, renewal.Csr.Rsa.KeyBits);

            var without = InheritSettings.Create(Curve("global"), null).MergeTyped(Curve("renewal"), null);
            Assert.AreEqual("renewal", without.Csr.Ec.CurveName);
        }

        [TestMethod]
        public void ServiceAppliesPolicy()
        {
            var root = Directory.CreateTempSubdirectory();
            try
            {
                var log = new Mock.Services.LogService();
                var parser = new ArgumentsParser(log, new MockAssemblyService(log), []);
                File.WriteAllText(Path.Combine(root.FullName, "settings.json"), JsonSerializer.Serialize(new Settings
                {
                    Client = new ClientSettings { ConfigurationPath = Path.Combine(root.FullName, "data") },
                    Acme = new AcmeSettings { DefaultBaseUri = new Uri("https://file.example.test/directory") }
                }, SettingsJson.Insensitive.Settings));

                var active = new SettingsService(log, parser, root.FullName,
                    () => PolicySettings.Parse(Key("Acme", ("DefaultBaseUri", "https://policy.example.test/directory")))).Current;
                Assert.IsTrue(active.Valid);
                Assert.AreEqual("policy.example.test", active.BaseUri.Host);

                // Do not continue without restrictions set by the administrator
                var damaged = new SettingsService(log, parser, root.FullName,
                    () => PolicySettings.Parse(Key("Acme", ("DefaultBaseUri", "invalid")))).Current;
                Assert.IsFalse(damaged.Valid);
            }
            finally
            {
                root.Delete(true);
            }
        }

        [TestMethod]
        public void ReadsRegistry()
        {
            if (!OperatingSystem.IsWindows())
            {
                Assert.Inconclusive("Requires the Windows registry");
                return;
            }
            var path = $@"Software\FastACME-Test-{Guid.NewGuid():N}";
            using var key = Registry.CurrentUser.CreateSubKey(path);
            try
            {
                using (var webhook = key.CreateSubKey(@"Notification\Webhook"))
                {
                    webhook.SetValue("Url", "https://hooks.example.test/", RegistryValueKind.String);
                    webhook.SetValue("Headers", new[] { "A: 1", "B: 2" }, RegistryValueKind.MultiString);
                    webhook.SetValue("NotifyOnSuccess", 1, RegistryValueKind.DWord);
                }
                var settings = PolicySettings.Parse(PolicyKey.Read(key)).Settings?.Notification?.Webhook;
                Assert.AreEqual("https://hooks.example.test/", settings?.Url);
                CollectionAssert.AreEqual(new[] { "A: 1", "B: 2" }, settings?.Headers);
                Assert.IsTrue(settings?.NotifyOnSuccess);
            }
            finally
            {
                Registry.CurrentUser.DeleteSubKeyTree(path);
            }
        }

        /// <summary>
        /// The templates are part of the release. After a change to the settings
        /// run this test with FASTACME_UPDATE_TEMPLATES=1 to write new files.
        /// </summary>
        [TestMethod]
        public void TemplatesMatchSettings()
        {
            var folder = Path.Combine(Path.GetDirectoryName(SourceFile())!, "..", "..", "..", "..", "dist", "PolicyDefinitions");
            var (definitions, resources) = PolicyTemplateService.Generate();
            foreach (var (file, expected) in new[] {
                (Path.Combine(folder, PolicyTemplateService.DefinitionsFile), definitions),
                (Path.Combine(folder, "en-US", PolicyTemplateService.ResourcesFile), resources) })
            {
                if (Environment.GetEnvironmentVariable("FASTACME_UPDATE_TEMPLATES") == "1")
                {
                    File.WriteAllText(file, expected);
                }
                Assert.AreEqual(expected, File.ReadAllText(file).ReplaceLineEndings("\n"),
                    $"{file} is out of date. Run this test with the environment variable FASTACME_UPDATE_TEMPLATES set to 1.");
            }
        }

        /// <summary>
        /// Every policy must be understood by the program and have its texts
        /// </summary>
        [TestMethod]
        public void TemplatesAreComplete()
        {
            var (definitions, resources) = PolicyTemplateService.Generate();
            var admx = XDocument.Parse(definitions);
            var adml = XDocument.Parse(resources);
            var ns = admx.Root!.Name.Namespace;
            var ids = adml.Descendants(ns + "string").Select(x => $"$(string.{x.Attribute("id")!.Value})").
                Concat(adml.Descendants(ns + "presentation").Select(x => $"$(presentation.{x.Attribute("id")!.Value})")).ToHashSet();
            foreach (var reference in admx.Descendants().Attributes().Where(x => x.Value.StartsWith("$(", StringComparison.Ordinal)))
            {
                Assert.Contains(reference.Value, ids);
            }
            var policies = admx.Descendants(ns + "policy").ToList();
            Assert.IsGreaterThan(100, policies.Count);
            foreach (var policy in policies)
            {
                var section = policy.Attribute("key")!.Value[PolicyKey.Path.Length..];
                var element = policy.Element(ns + "elements")?.Elements().Single();
                var name = (element ?? policy).Attribute("valueName")!.Value;
                object value = element?.Name.LocalName switch
                {
                    null or "decimal" => 1,
                    "multiText" => new[] { "value" },
                    _ => "value"
                };
                var fullName = $"{section.Trim('\\').Replace('\\', '.')}.{name}";
                try
                {
                    var parsed = PolicySettings.Parse(Key(section, (name, value)));
                    CollectionAssert.AreEqual(new List<string> { fullName }, parsed.Names);
                }
                catch (InvalidDataException ex)
                {
                    // Recognized, but needs an address or a time
                    Assert.IsTrue(ex.Message.Contains("address", StringComparison.Ordinal) || ex.Message.Contains("time", StringComparison.Ordinal), ex.Message);
                }
            }
        }

        private static string SourceFile([CallerFilePath] string path = "") => path;
    }
}

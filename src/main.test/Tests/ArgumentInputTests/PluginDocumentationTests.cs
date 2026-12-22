using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Services;
using System;
using System.Linq;
using Validation = PKISharp.WACS.Plugins.ValidationPlugins;

namespace PKISharp.WACS.UnitTests.Tests.ArgumentInputTests;

[TestClass]
public class PluginDocumentationTests
{
    [TestMethod]
    [DataRow(typeof(Validation.Http.SelfHosting), "HTTP validation", "validation.http", "--validation selfhosting")]
    [DataRow(typeof(Validation.Tls.SelfHosting), "TLS validation", "validation.tls-alpn", "--validationmode tls-alpn-01 --validation selfhosting")]
    [DataRow(typeof(Validation.Dns.Acme), "DNS validation", "validation.dns", "--validation acme-dns")]
    [DataRow(typeof(Validation.Any.Script), "Validation", "validation", "--validation script")]
    public void ValidationModesInHelpAndYaml(Type backend, string group, string yamlType, string condition)
    {
        var log = new Mock.Services.LogService();
        var assemblies = new ValidationPlugins(log);
        var plugins = new PluginService(log, assemblies);
        var settings = new InheritSettings(new Settings
        {
            Validation = new ValidationSettings { DefaultValidationMode = "http-01" }
        });
        var help = new HelpService(plugins, settings, new ArgumentsParser(log, assemblies, []));
        var entry = help.GetDocumentations().SelectMany(x => x).Single(x => x.Plugin?.Backend == backend);

        Assert.AreEqual(group, entry.Group);
        Assert.AreEqual(condition, entry.Condition);
        Assert.AreEqual(yamlType, YamlService.GetPluginType(entry.Plugin!));
    }

    private sealed class ValidationPlugins : AssemblyService
    {
        public ValidationPlugins(ILogService log) : base(log)
        {
            _allTypes.Clear();
            _allTypes.AddRange(BuiltInTypes());
            _allTypes.AddRange([new(typeof(Validation.Dns.Acme)), new(typeof(Validation.Dns.AcmeArguments))]);
        }
    }
}

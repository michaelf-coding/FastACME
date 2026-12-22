using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients.IIS;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.Interfaces;
using PKISharp.WACS.Plugins.Resolvers;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System.Linq;
using System.Threading.Tasks;
using Install = PKISharp.WACS.Plugins.InstallationPlugins;
using Manual = PKISharp.WACS.Plugins.TargetPlugins.Manual;

namespace PKISharp.WACS.UnitTests.Tests.InstallationPluginTests;

[TestClass]
public class ResolverEligibilityTests
{
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(true, false)]
    [DataRow(false, true)]
    [DataRow(true, true)]
    public async Task ResolverPreservesFirstReasonForUnavailableInstaller(bool interactive, bool hasSites)
    {
        var log = new LogService(false, false);
        var plugins = new PluginService(log, new ResolverPlugins(log));
        var args = new MainArguments { Source = "manual", Installation = "iis" };
        var settings = new InheritSettings(new Settings { Source = new SourceSettings { DefaultSource = "manual" } });
        var iis = new Mock.Clients.MockIISClient(log);
        if (!hasSites)
        {
            iis.MockSites = [];
        }
        using var parent = MockContainer.TestScope();
        using var scope = parent.BeginLifetimeScope(builder =>
        {
            builder.RegisterInstance(iis).As<IIISClient>();
            builder.RegisterInstance(new Target(new DnsIdentifier("host.example.test")));
        });
        var factory = new AutofacBuilder(plugins);
        IResolver resolver = interactive
            ? new InteractiveResolver(log, new Mock.Services.InputService(["2"]), settings, args, plugins, scope, factory, RunLevel.Simple)
            : new UnattendedResolver(log, settings, factory, scope, args, plugins);

        // Source selection has no extra eligibility check. Installation also checks the selected stores.
        var source = await resolver.GetTargetPlugin();
        Assert.AreEqual(typeof(Manual), source?.Meta.Backend);
        var installer = await resolver.GetInstallationPlugin(source!.Meta, [], []);
        var reason = hasSites ? "Requires CertificateStore or CentralSsl store plugin" : "No IIS sites detected";
        Assert.IsTrue(log.Lines.Any(line => line.Message.Contains(reason)));
        if (interactive)
        {
            Assert.AreEqual(typeof(Install.Null), installer?.Meta.Backend);
        }
        else
        {
            Assert.IsNull(installer);
        }
    }

    private sealed class ResolverPlugins : AssemblyService
    {
        public ResolverPlugins(ILogService log) : base(log)
        {
            _allTypes.Clear();
            _allTypes.AddRange([new(typeof(Manual)), new(typeof(Install.IIS)), new(typeof(Install.Null))]);
        }
    }
}

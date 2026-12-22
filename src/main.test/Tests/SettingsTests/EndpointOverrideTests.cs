using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Host;
using PKISharp.WACS.UnitTests.Mock.Services;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.SettingsTests;

[TestClass]
public class EndpointOverrideTests
{
    [TestMethod]
    public async Task DamagedOverrideStopsScheduledRunBeforeDispatch()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var log = new LogService();
            var parser = new ArgumentsParser(log, new MockAssemblyService(log),
                ["--renew", "--baseuri", "https://ca.example.test/directory", "--closeonfinish"]);
            static string Config(string path) => JsonSerializer.Serialize(new Settings
            {
                Client = new ClientSettings { ConfigurationPath = path }
            }, SettingsJson.Insensitive.Settings);
            File.WriteAllText(Path.Combine(root.FullName, "settings.json"), Config(Path.Combine(root.FullName, "global")));
            var defaults = new SettingsService(log, parser, root.FullName).Current;
            Assert.IsTrue(defaults.Valid);
            var file = Path.Combine(defaults.Client.ConfigurationPath, "settings.json");
            var active = Path.Combine(root.FullName, "active");
            File.WriteAllText(file, Config(active));
            var configured = new SettingsService(log, parser, root.FullName).Current;
            Assert.IsTrue(configured.Valid);
            Assert.AreEqual(active, configured.Client.ConfigRoot);

            File.WriteAllText(file, "{");
            var damaged = new SettingsService(log, parser, root.FullName).Current;
            Assert.IsFalse(damaged.Valid);
            var app = new Wacs(null!, null!, null!, log, null!, damaged, null!, null!, parser, null!,
                null!, null!, null!, null!, null!, null!, null!, null!);
            Assert.AreNotEqual(0, await app.Start());

            File.Delete(file);
            Directory.CreateDirectory(file);
            Assert.IsFalse(new SettingsService(log, parser, root.FullName).Current.Valid);
        }
        finally
        {
            root.Delete(true);
        }
    }
}

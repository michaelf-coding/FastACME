using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects.Identifiers;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ValidationPluginTests;

[TestClass]
public sealed class GlobalValidationTests
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory();

    [TestCleanup]
    public void Cleanup() => _root.Delete(true);

    private ILifetimeScope Scope(List<string>? input, params GlobalValidationPluginOptions[] options)
    {
        var scope = MockContainer.TestScope(input, settings: new Settings
        {
            Client = new ClientSettings { ConfigurationPath = _root.FullName }
        });
        var path = Directory.CreateDirectory(scope.Resolve<ISettings>().Client.ConfigurationPath).FullName;
        if (options.Length > 0)
        {
            File.WriteAllText(Path.Combine(path, "validation.json"), JsonSerializer.Serialize(
                new GlobalValidationPluginOptionsCollection { Options = [.. options] },
                scope.Resolve<WacsJson>().GlobalValidationPluginOptionsCollection));
        }
        return scope;
    }

    private static ValidationOptionsService Service(ILifetimeScope scope) =>
        (ValidationOptionsService)scope.Resolve<IValidationOptionsService>();

    private static GlobalValidationPluginOptions Option(int? priority, int port) => new()
    {
        Pattern = "*.example.com",
        Priority = priority,
        ValidationPluginOptions = new SelfHostingOptions { Port = port }
    };

    private static async Task<int?> Port(ILifetimeScope scope, string host) =>
        ((SelfHostingOptions?)await Service(scope).GetValidationOptions(new DnsIdentifier(host)))?.Port;

    private static GlobalValidationPluginOptionsCollection Saved(ILifetimeScope scope) => JsonSerializer.Deserialize(
        File.ReadAllText(Path.Combine(scope.Resolve<ISettings>().Client.ConfigurationPath, "validation.json")),
        scope.Resolve<WacsJson>().GlobalValidationPluginOptionsCollection)!;

    [TestMethod]
    public async Task OptionWithoutPriorityComesLast()
    {
        using var scope = Scope(null, Option(null, 1), Option(5, 2), Option(3, 3));
        Assert.AreEqual(3, await Port(scope, "www.example.com"));
    }

    [TestMethod]
    public async Task AbortedAdditionLeavesTheOptionsUsable()
    {
        // Pattern, then abort at the plugin menu
        using var scope = Scope(["*.example.net", "Abort"], Option(1, 1));
        var service = Service(scope);
        Assert.AreEqual(1, await Port(scope, "www.example.com"));
        await service.Add(scope);
        Assert.IsNull(await Port(scope, "www.example.net"));
        await service.Encrypt();
        Assert.HasCount(1, Saved(scope).Options!);
    }

    [TestMethod]
    public async Task AbortedChangeKeepsTheCurrentSettings()
    {
        // Pick the first option, change its settings, abort at the plugin menu, save and leave
        using var scope = Scope(["1", "3", "Abort", "Q", "Q"], Option(1, 1));
        await Service(scope).Manage(scope);
        Assert.AreEqual(1, ((SelfHostingOptions)Saved(scope).Options!.Single().ValidationPluginOptions!).Port);
    }
}

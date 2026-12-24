using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.Configuration.Settings.Types.Store;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Plugins.Base.Options;
using PKISharp.WACS.Plugins.CsrPlugins;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Plugins.TargetPlugins;
using PKISharp.WACS.Plugins.ValidationPlugins.Http;
using PKISharp.WACS.Services.Serialization;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

[TestClass]
public sealed class RenewalDescriberTests
{
    private static string Describe(ILifetimeScope scope, StorePluginOptions store) =>
        scope.Resolve<RenewalDescriber>().Describe(new Renewal
        {
            Id = "site",
            TargetPluginOptions = new ManualOptions { CommonName = "site.example", AlternativeNames = ["site.example"] },
            ValidationPluginOptions = new SelfHostingOptions(),
            CsrPluginOptions = new RsaOptions(),
            StorePluginOptions = [store]
        });

    public static IEnumerable<object?[]> Passwords =>
    [
        // Password of the renewal, default password, value on the command line
        [null, null, null],
        ["", null, null],
        ["", "", null],
        ["fixture", null, "*******"],
        ["vault://mock/key1", null, "vault://mock/key1"],
        [null, "fixture", null],
        ["", "fixture", "\"\""]
    ];

    [TestMethod]
    [DynamicData(nameof(Passwords))]
    public void CommandLineOnlyNamesAPasswordThatIsNeeded(string? password, string? defaultPassword, string? expected)
    {
        using var scope = MockContainer.TestScope(settings: new Settings
        {
            Store = new StoreSettings
            {
                PemFiles = new PemFilesSettings { DefaultPassword = defaultPassword },
                PfxFile = new PfxFileSettings { DefaultPassword = defaultPassword },
                CentralSsl = new CentralSslSettings { DefaultPassword = defaultPassword }
            }
        });
        var value = password == null ? null : scope.Resolve<ProtectedStringFactory>().Create(password);
        var stores = new List<(string, StorePluginOptions)>
        {
            ("pempassword", new PemFilesOptions { Path = "folder", PemPassword = value }),
            ("pfxpassword", new PfxFileOptions { Path = "folder", PfxPassword = value })
        };
        if (OperatingSystem.IsWindows())
        {
            stores.Add(("pfxpassword", new CentralSslOptions { Path = "folder", PfxPassword = value }));
        }
        foreach (var (name, store) in stores)
        {
            var command = Describe(scope, store);
            Assert.StartsWith(OperatingSystem.IsWindows() ? "wacs.exe --" : "wacs --", command);
            if (expected == null)
            {
                Assert.DoesNotContain($"--{name}", command);
            }
            else
            {
                Assert.Contains($"--{name} {expected}", command);
            }
        }
    }

    [TestMethod]
    public void UnsetPasswordIsNotDescribed()
    {
        // As created by the options factory, before the renewal is read back from disk
        using var scope = MockContainer.TestScope();
        var value = scope.Resolve<ProtectedStringFactory>().Protect(null, true);
        Assert.IsNotNull(value);
        Assert.DoesNotContain("password", Describe(scope, new PemFilesOptions { Path = "folder", PemPassword = value }));
    }
}

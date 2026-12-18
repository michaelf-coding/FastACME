using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.UnitTests.Mock;
using System.IO;
using System.Threading.Tasks;
using Real = PKISharp.WACS.Services;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests
{
    [TestClass]
    public class RenewalManagerTests
    {
        [TestMethod]
        public async Task Simple()
        {
            var root = Directory.CreateTempSubdirectory();
            try
            {
                using var container = MockContainer.TestScope(
                [
                    "C", // Cancel command
                    "y", // Confirm cancel all
                    "Q" // Quit
                ], settings: new Settings { Client = new ClientSettings { ConfigurationPath = root.FullName } });
                Directory.CreateDirectory(container.Resolve<Real.ISettings>().Client.ConfigurationPath);
                var renewalStore = container.Resolve<Real.IRenewalStore>();
                var renewalManager = container.Resolve<RenewalManager>();

                await renewalManager.ManageRenewals();
                Assert.IsEmpty(await renewalStore.List());
            }
            finally
            {
                root.Delete(true);
            }
        }

    }
}

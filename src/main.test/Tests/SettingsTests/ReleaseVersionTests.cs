using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using System;

namespace PKISharp.WACS.UnitTests.Tests.SettingsTests
{
    [TestClass]
    public class ReleaseVersionTests
    {
        [TestMethod]
        [DataRow("2.5.0", "2.5.0-rc.1", true)]
        [DataRow("2.5.0", "2.5.0", false)]
        [DataRow("2.5.0.0", "2.5.0", false)]
        [DataRow("2.4.2", "2.5.0-rc.1", false)]
        [DataRow("2.5.1", "2.5.0", true)]
        public void ComparePublishedStableRelease(string latest, string display, bool expected)
        {
            Assert.AreEqual(expected, UpdateClient.IsNewerStable(Version.Parse(latest), new Version(2, 5, 0, 0), display));
        }
    }
}

using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;

namespace PKISharp.WACS.UnitTests.Tests.NotificationTests;

[TestClass]
public class SmtpAuthenticationTests
{
    [TestMethod]
    public void LoginIsAllowedOverAnEncryptedConnection() =>
        Assert.IsTrue(EmailClient.MayAuthenticate(isSecure: true, hasUser: true, allowInsecure: false));

    [TestMethod]
    public void LoginIsRefusedOverAnUnencryptedConnection() =>
        Assert.IsFalse(EmailClient.MayAuthenticate(isSecure: false, hasUser: true, allowInsecure: false));

    [TestMethod]
    public void LoginOverAnUnencryptedConnectionIsAllowedWithTheSetting() =>
        Assert.IsTrue(EmailClient.MayAuthenticate(isSecure: false, hasUser: true, allowInsecure: true));

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void SendingWithoutLoginIsNotAffected(bool isSecure) =>
        Assert.IsTrue(EmailClient.MayAuthenticate(isSecure, hasUser: false, allowInsecure: false));
}

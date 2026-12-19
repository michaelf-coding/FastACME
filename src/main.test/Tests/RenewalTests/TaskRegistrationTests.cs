using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Services;
using System;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading.Tasks;
using TaskCreation = Microsoft.Win32.TaskScheduler.TaskCreation;
using TaskLogonType = Microsoft.Win32.TaskScheduler.TaskLogonType;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

// Exercise only account selection and the registration callback. No TaskService is opened.
[TestClass]
[OSCondition(OperatingSystems.Windows)]
[SupportedOSPlatform("windows")]
public sealed class TaskRegistrationTests
{
    private static TaskSchedulerService Scheduler(params string[] answers) =>
        new(new Mock.Services.MockSettingsService(), new MainArguments(),
            new Mock.Services.InputService([.. answers]), new Mock.Services.LogService());

    [TestMethod]
    public async Task RegistrationFailurePropagatesAndKeepsTheExistingPrincipal()
    {
        var service = Scheduler();
        var attempts = 0;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            service.RegisterTask(RunLevel.Unattended, "original", TaskLogonType.S4U, (mode, user, password, logon) =>
            {
                attempts++;
                Assert.AreEqual(TaskCreation.CreateOrUpdate, mode);
                Assert.AreEqual("original", user);
                Assert.IsNull(password);
                Assert.AreEqual(TaskLogonType.S4U, logon);
                throw new UnauthorizedAccessException();
            }));
        Assert.AreEqual(1, attempts);
    }

    [TestMethod]
    public async Task UnattendedPasswordTaskIsLeftAloneWithoutPrompting()
    {
        var service = Scheduler();
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.RegisterTask(RunLevel.Unattended, "original", TaskLogonType.Password,
                (_, _, _, _) => Assert.Fail("Should not replace a password-based task.")));
        Assert.Contains("interactively", error.Message);
    }

    [TestMethod]
    public async Task InteractiveRegistrationRetriesOnlyThePasswordFailure()
    {
        var service = Scheduler("y", "new", "invalid", "n", "correct");
        var attempts = 0;
        await service.RegisterTask(RunLevel.Interactive | RunLevel.Advanced, "original", TaskLogonType.Password,
            (mode, user, password, logon) =>
            {
                Assert.AreEqual(TaskCreation.CreateOrUpdate, mode);
                Assert.AreEqual(TaskLogonType.Password, logon);
                if (++attempts == 1)
                {
                    Assert.AreEqual("new", user);
                    Assert.AreEqual("invalid", password);
                    throw new COMException("Logon failure", -2147023570);
                }
                Assert.AreEqual("original", user);
                Assert.AreEqual("correct", password);
            });
        Assert.AreEqual(2, attempts);
    }
}

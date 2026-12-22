using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Configuration;
using PKISharp.WACS.Configuration.Arguments;
using PKISharp.WACS.Configuration.Settings;
using PKISharp.WACS.Configuration.Settings.Types;
using PKISharp.WACS.DomainObjects;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.RenewalTests;

[TestClass]
[DoNotParallelize]
public sealed class UnattendedRenewalTests
{
    [TestMethod]
    [DataRow("--import")]
    [DataRow("--import --setuptaskscheduler --register")]
    [DataRow("--importbaseuri https://legacy.example/")]
    public void LegacyImportFailsBeforeSettingsOrCommandDispatch(string command)
    {
        var log = new Mock.Services.LogService();
        var parser = new ArgumentsParser(log, new Mock.Services.MockAssemblyService(log), command.Split(' '));
        Assert.IsFalse(parser.ValidateMain());
        Assert.IsTrue(log.ErrorMessages.Any(m => m.Contains("--import") && m.Contains("supported")));
    }

    private sealed class Records(int count, bool partial) : IRenewalStoreBackend
    {
        public Task<IEnumerable<Renewal>> Read()
        {
            var records = Enumerable.Range(1, count).Select(index => new Renewal
            {
                Id = index.ToString(),
                LastFriendlyName = $"site{index}.example"
            });
            if (partial)
            {
                records = records.Append(new Renewal { Id = "duplicate" }).Append(new Renewal { Id = "duplicate" });
            }
            return Task.FromResult(records);
        }

        public IReadOnlyCollection<string> UnavailableIds => partial ? ["unreadable"] : [];
        public Task Write(IEnumerable<Renewal> renewals) => throw new NotSupportedException();
    }

    [TestMethod]
    [DataRow(51, false)]
    [DataRow(2, true)]
    [DataRow(0, true)]
    public async Task RedirectedListPrintsEveryAvailableRenewalAndReportsPartialResults(int count, bool partial)
    {
        var root = Directory.CreateTempSubdirectory();
        var originalInput = Console.In;
        var originalOutput = Console.Out;
        using var output = new StringWriter();
        try
        {
            using var container = MockContainer.TestScope(commandLine: "--list --closeonfinish",
                settings: new Settings { Client = new ClientSettings { ConfigurationPath = root.FullName } });
            using var scope = container.BeginLifetimeScope(builder =>
            {
                builder.RegisterInstance(new Records(count, partial)).As<IRenewalStoreBackend>();
                builder.RegisterType<RenewalStore>().As<IRenewalStore>().SingleInstance();
                builder.RegisterType<InputService>().As<IInputService>().SingleInstance();
                builder.RegisterType<Unattended>();
            });
            // A test runner can still own a console when Console.In has been redirected.
            // Treat any attempted key prompt as an error in that case.
            if (!Console.IsInputRedirected)
            {
                scope.Resolve<MainArguments>().Renew = true;
            }
            Console.SetIn(TextReader.Null);
            Console.SetOut(output);
            await scope.Resolve<Unattended>().List();
            Assert.AreEqual(partial, scope.Resolve<ExceptionHandler>().ExitCode != 0);
            var listing = output.ToString();
            Assert.DoesNotContain("continue", listing);
            for (var index = 1; index <= count; index++)
            {
                Assert.Contains($"site{index}.example", listing);
            }
        }
        finally
        {
            Console.SetOut(originalOutput);
            Console.SetIn(originalInput);
            root.Delete(true);
        }
    }
}

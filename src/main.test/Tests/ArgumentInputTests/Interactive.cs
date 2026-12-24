using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Plugins.StorePlugins;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using System;
using System.Diagnostics.CodeAnalysis;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.ArgumentInputTests
{
    [SuppressMessage("Performance", "CA1861:Avoid constant arrays as arguments", Justification = "Not supported by decorators")]
    [TestClass]
    public class Interactive
    {
        [TestMethod]
        [DataRow("--pfxfilepath I:", new[] { "" }, "I:", DisplayName = "ArgumentDefault")]
        [DataRow("--pfxfilepath I:", new[] { "C:\\" }, "C:\\", DisplayName = "OverrideArgument")]
        [DataRow("", new[] { "C:\\" }, "C:\\", DisplayName = "NoArgument")]
        [DataRow("--pfxfilepath", new[] { "C:\\" }, "C:\\", DisplayName = "EmptyArgument")]
        public void BasicString(
            string argument, 
            string[] userInput, 
            string output)
        {
            var container = MockContainer.TestScope(
                [.. userInput], 
                commandLine: argument);
            var mock = container.Resolve<ArgumentsInputService>();
            var input = container.Resolve<IInputService>();
            var basic = mock.
                GetString<PfxFileArguments>(x => x.PfxFilePath).
                Interactive(input).
                GetValue().
                Result;
            Assert.AreEqual(output, basic);
        }

        [TestMethod]
        [DataRow(null, new[] { "" }, "default", "default", DisplayName = "DefaultWorks")]
        [DataRow(null, new[] { "user" }, "default", "user", DisplayName = "UserBeatsDefault")]
        [DataRow("--pfxfilepath command", new[] { "user" }, "default", "user", DisplayName = "UserBeatsCommandAndDefault")]
        [DataRow("--pfxfilepath command", new[] { "" }, "default", "command", DisplayName = "CommandBeatsDefault")]
        [DataRow("--pfxfilepath command", new[] { "" }, null, "command", DisplayName = "CommandBecomesDefault")]
        public void DefaultValue(string? commandLine, string[] userInput, string @default, string output)
        {
            var container = MockContainer.TestScope([.. userInput], commandLine ?? "");
            var mock = container.Resolve<ArgumentsInputService>();
            var input = container.Resolve<IInputService>(); 
            var result = mock.GetString<PfxFileArguments>(x => x.PfxFilePath).
                Interactive(input).
                WithDefault(@default).
                GetValue().
                Result;
            Assert.AreEqual(output, result);
        }

        [TestMethod]
        [DataRow(null, new[] { "bad", "" }, "default", "default", DisplayName = "BackToDefault")]
        [DataRow("--pfxfilepath command", new[] { "bad", "" }, "default", "command", DisplayName = "BackToArgument")]
        [DataRow(null, new[] { "bad", "", "good" }, null, "good", DisplayName = "StillRequired")]
        [DataRow(null, new[] { "bad", "good" }, "default", "good", DisplayName = "Corrected")]
        public async Task RejectedInputIsForgotten(string? commandLine, string[] userInput, string? @default, string output)
        {
            var container = MockContainer.TestScope([.. userInput], commandLine ?? "");
            var result = await container.Resolve<ArgumentsInputService>().
                GetString<PfxFileArguments>(x => x.PfxFilePath).
                Interactive(container.Resolve<IInputService>()).
                WithDefault(@default).
                Validate(x => Task.FromResult(x != "bad"), "not allowed").
                Required().
                GetValue();
            Assert.AreEqual(output, result);
        }

        [TestMethod]
        [DataRow('a', ConsoleKey.A, true)]
        [DataRow(' ', ConsoleKey.Spacebar, true)]
        [DataRow('\u20ac', ConsoleKey.E, true)]
        [DataRow('\0', ConsoleKey.LeftArrow, false)]
        [DataRow('\0', ConsoleKey.F5, false)]
        [DataRow('\u001b', ConsoleKey.Escape, false)]
        public void OnlyTypedCharactersBelongToThePassword(char character, ConsoleKey key, bool expected) =>
            Assert.AreEqual(expected, InputService.IsPasswordCharacter(new ConsoleKeyInfo(character, key, false, false, false)));
    }
}

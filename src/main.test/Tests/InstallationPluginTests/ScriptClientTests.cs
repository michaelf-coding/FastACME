using Autofac;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Clients;
using PKISharp.WACS.Services;
using PKISharp.WACS.UnitTests.Mock;
using PKISharp.WACS.UnitTests.Mock.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Text;
using System.Threading.Tasks;

namespace PKISharp.WACS.UnitTests.Tests.InstallationPluginTests
{
    [TestClass]
    public class ScriptClientTests
    {
        private readonly Mock.Services.LogService log;
        private FileInfo? psExit;

        public ScriptClientTests()
        {
            log = new Mock.Services.LogService(false);
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        [DataRow(0, true)]
        [DataRow(-1, false)]
        [DataRow(1, false)]
        public void TestEnvironmentExit(int exit, bool expectedSuccess)
        {
            var mock = MockContainer.TestScope();
            var settings = new MockSettingsService();
            var tempPath = Infrastructure.Directory.Temp();
            psExit = new FileInfo(tempPath.FullName + "\\exit.ps1");
            File.WriteAllText(psExit.FullName, $"[Environment]::Exit({exit})");
            var sc = new Clients.ScriptClient(log, settings);
            var success = sc.RunScript(psExit.FullName, "", []).Result.Success;
            Assert.AreEqual(expectedSuccess, success);
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        [DataRow(0, true)]
        [DataRow(-1, false)]
        [DataRow(1, false)]
        public void TestExit(int exit, bool expectedSuccess)
        {
            var mock = MockContainer.TestScope();
            var settings = new MockSettingsService();
            var tempPath = Infrastructure.Directory.Temp();
            psExit = new FileInfo(tempPath.FullName + "\\exit.ps1");
            File.WriteAllText(psExit.FullName, $"exit {exit}");
            var sc = new Clients.ScriptClient(log, settings);
            var success = sc.RunScript(psExit.FullName, "", []).Result.Success;
            Assert.AreEqual(expectedSuccess, success);
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        public void TestException()
        {
            var mock = MockContainer.TestScope();
            var settings = new MockSettingsService();
            var tempPath = Infrastructure.Directory.Temp();
            psExit = new FileInfo(tempPath.FullName + "\\exit.ps1");
            File.WriteAllText(psExit.FullName, $"throw 'error'");
            var sc = new Clients.ScriptClient(log, settings);
            var success = sc.RunScript(psExit.FullName, "", []).Result.Success;
            Assert.IsFalse(success);
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        public void TestExceptionCatch()
        {
            var mock = MockContainer.TestScope();
            var settings = new MockSettingsService();
            var tempPath = Infrastructure.Directory.Temp();
            psExit = new FileInfo(tempPath.FullName + "\\exit.ps1");
            File.WriteAllText(psExit.FullName, $"try {{ throw 'error' }} catch {{ }}");
            var sc = new Clients.ScriptClient(log, settings);
            var success = sc.RunScript(psExit.FullName, "", []).Result.Success;
            Assert.IsTrue(success);
        }

        [TestMethod]
        [DataRow(5, 1, true)]
        [DataRow(2, 2, false)]
        [DataRow(0, 0, false)]
        public async Task ScriptDeadlineIncludesProcessExitAndDrainsOutput(int timeout, int seconds, bool expectedSuccess)
        {
            var settings = new MockSettingsService(new Configuration.Settings.Settings
            {
                Script = new Configuration.Settings.Types.ScriptSettings { Timeout = timeout }
            });
            var client = new ScriptClient(log, settings);
            var windows = OperatingSystem.IsWindows();
            var executable = windows
                ? Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe")
                : "/bin/sh";
            var arguments = windows
                ? $"-NoProfile -NonInteractive -Command \"[Threading.Thread]::Sleep({seconds * 1000 + 250}); [Console]::Write('done')\""
                : $"-c \"sleep {seconds}.25; printf done\"";
            var result = await client.RunScript(executable, arguments, []);
            Assert.AreEqual(expectedSuccess, result.Success);
            if (expectedSuccess)
            {
                Assert.AreEqual("done" + Environment.NewLine, result.Output);
            }
            else
            {
                Assert.IsTrue(log.ErrorMessages.Any(message => message.Contains("timed out")));
                Assert.IsFalse(log.InfoMessages.Contains("Script finished"));
            }
        }

        [TestMethod]
        [DataRow(0)]
        [DataRow(7)]
        public async Task ScriptDeadlinePreservesExitStatusAndFinalOutput(int exitCode)
        {
            var client = new ScriptClient(log, new MockSettingsService());
            var windows = OperatingSystem.IsWindows();
            var executable = windows ? Path.Combine(Environment.SystemDirectory, "cmd.exe") : "/bin/sh";
            var arguments = windows
                ? $"/d /c echo output&echo diagnostic 1>&2&exit /b {exitCode}"
                : $"-c \"printf output; printf diagnostic >&2; exit {exitCode}\"";
            var result = await client.RunScript(executable, arguments, [], hideOutput: true);
            Assert.AreEqual(exitCode == 0, result.Success);
            Assert.AreEqual("output", result.Output?.Trim());
            Assert.IsTrue(log.ErrorMessages.Any(message => message.StartsWith("Script error")));
            Assert.IsFalse(log.InfoMessages.Any(message => message.Contains("output")));
        }

        [TestMethod]
        [DataRow("{aaa}", "bbb")]
        [DataRow("{AAA}", "bbb")]
        [DataRow("{AaA}", "bbb")]
        [DataRow("{aaa}{aaa}{aaa}", "bbbbbbbbb")]
        [DataRow("{a}{a}{a}", "bla\\bla\\blabla\\bla\\blabla\\bla\\bla")]
        [DataRow("{aaa} {aaa}", "bbb bbb")]
        [DataRow(" {aaa} {aaa} ", " bbb bbb ")]
        [DataRow(" {aaaaa} {aaa} ", " {aaaaa} bbb ")]
        [DataRow("{vault://mock/key1}", "secret1")]
        [DataRow("{vault://mock/key2}", "secret2")]
        [DataRow("{vault://mock/key1}", "{vault://mock/key1}", true)]
        [DataRow("--secret={vault://mock/key2}&bla=1", "--secret=secret2&bla=1")]
        [DataRow("{vault://mock/key3}", "{vault://mock/key3}")]
        [DataRow("{vault://mock/MixedCase}", "secret3")]
        [DataRow("{VAULT://Mock/MixedCase}", "secret3")]
        [DataRow("{vault://mock/mixedcase}", "{vault://mock/mixedcase}")]
        public void TestReplace(string original, string expected, bool censor = false)
        {
            var mock = MockContainer.TestScope();
            _ = mock.Resolve<ISecretService>().PutSecret("MixedCase", "secret3");
            var replaced = ScriptClient.ReplaceTokens(original, new Dictionary<string, string?> { { "aaa", "bbb" }, { "a", "bla\\bla\\bla" } }, mock.Resolve<SecretServiceManager>(), censor).Result;
            Assert.AreEqual(expected, replaced);
        }

        [TestMethod]
        [DataRow("vault://mock/MixedCase", true)]
        [DataRow("vault://mock/missing", false)]
        [DataRow("vault://unknown/key1", false)]
        [DataRow("vault://mock/key1/extra", false)]
        public async Task ScriptRequiresValuesForVaultReferences(string reference, bool available)
        {
            var mock = MockContainer.TestScope();
            await mock.Resolve<ISecretService>().PutSecret("MixedCase", "secret3");
            var client = new ScriptClient(log, new MockSettingsService());
            var windows = OperatingSystem.IsWindows();
            var executable = windows ? Path.Combine(Environment.SystemDirectory, "cmd.exe") : "/bin/echo";
            var arguments = (windows ? "/d /c echo " : "") + $"{{{reference}}}";

            var result = await client.RunScript(executable, arguments, [], secretServiceManager: mock.Resolve<SecretServiceManager>());
            Assert.AreEqual(available, result.Success);
            Assert.AreEqual(available ? "secret3" : null, result.Output?.Trim());
            Assert.AreEqual(!available, log.ErrorMessages.Any(message => message.Contains("no value was found")));

            // Callers that do not support vault references pass the text as it is.
            result = await client.RunScript(executable, arguments, []);
            Assert.AreEqual($"{{{reference}}}", result.Output?.Trim());
        }

        private const string MixedText = "Tom's \"draft\" costs $5; see `notes` (draft & final) | 100% <ok> ^ ! # = , {x} \\";
        private const string TypographicText = "\u2018single\u2019 \u201Cdouble\u201D \u201Elow\u201D \u201Alow\u201B";

        /// <summary>
        /// Prints each argument and two environment variables as
        /// hexadecimal UTF-8 so that the output can be compared exactly
        /// </summary>
        private const string ShellEcho =
            "#!/bin/sh\n" +
            "hex() { printf '%s' \"$1\" | od -An -tx1 -v | tr -d ' \\n'; }\n" +
            "for a in \"$@\"; do printf 'arg=%s\\n' \"$(hex \"$a\")\"; done\n" +
            "printf 'value=%s\\n' \"$(hex \"$FASTACME_VALUE\")\"\n" +
            "printf 'errors=%s\\n' \"$(hex \"$FASTACME_ERRORS\")\"\n";

        private const string PowerShellEcho =
            "function hex($s) { [BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes([string]$s)).Replace('-', '').ToLower() }\n" +
            "foreach ($a in $args) { Write-Output ('arg=' + (hex $a)) }\n" +
            "Write-Output ('value=' + (hex $env:FASTACME_VALUE))\n" +
            "Write-Output ('errors=' + (hex $env:FASTACME_ERRORS))\n";

        private const string BatchEcho =
            "@echo off\r\n" +
            "echo line=[%*]\r\n" +
            "set FASTACME_VALUE\r\n";

        private record EchoResult(bool Success, List<string> Arguments, string? Value, string? Errors, string Output);

        private static FileInfo WriteScript(string name, string content)
        {
            var folder = System.IO.Directory.CreateTempSubdirectory("wacs-script-");
            var file = new FileInfo(Path.Combine(folder.FullName, name));
            File.WriteAllText(file.FullName, content);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(file.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            return file;
        }

        /// <summary>
        /// Windows PowerShell is used on Windows, PowerShell 7 elsewhere
        /// </summary>
        private static MockSettingsService PowerShellSettings()
        {
            if (OperatingSystem.IsWindows())
            {
                return new MockSettingsService();
            }
            var path = Environment.GetEnvironmentVariable("WACS_TEST_PWSH");
            if (string.IsNullOrWhiteSpace(path))
            {
                path = (Environment.GetEnvironmentVariable("PATH") ?? "").
                    Split(Path.PathSeparator).
                    Select(p => Path.Combine(p, "pwsh")).
                    FirstOrDefault(File.Exists);
            }
            if (path == null || !File.Exists(path))
            {
                Assert.Inconclusive("PowerShell 7 was not found. Set WACS_TEST_PWSH to its absolute path.");
            }
            return new MockSettingsService(new Configuration.Settings.Settings()
            {
                Script = new Configuration.Settings.Types.ScriptSettings() { PowershellExecutablePath = path }
            });
        }

        [TestMethod]
        public void PowerShellIsStartedByFullPath()
        {
            var folder = Infrastructure.Directory.Temp().FullName;
            var name = OperatingSystem.IsWindows() ? "custom-shell.exe" : "custom-shell";
            var path = Path.Combine(folder, name);
            File.WriteAllText(path, "");
            Assert.AreEqual(path, ScriptClient.FindPowerShell(path));

            var relative = $"custom-shell-{Guid.NewGuid():N}";
            var original = Environment.GetEnvironmentVariable("PATH");
            try
            {
                Environment.SetEnvironmentVariable("PATH", string.Join(Path.PathSeparator, ".", "", folder, original));
                Assert.AreEqual(path, ScriptClient.FindPowerShell("custom-shell"));
                // Relative to the current folder, which may be on another drive than the temporary folder
                Directory.CreateDirectory(relative);
                File.WriteAllText(Path.Combine(relative, name), "");
                Environment.SetEnvironmentVariable("PATH", relative);
                Assert.ThrowsExactly<InvalidOperationException>(() => ScriptClient.FindPowerShell("custom-shell"));
            }
            finally
            {
                Environment.SetEnvironmentVariable("PATH", original);
                if (Directory.Exists(relative))
                {
                    Directory.Delete(relative, true);
                }
            }
            Assert.ThrowsExactly<InvalidOperationException>(() => ScriptClient.FindPowerShell(Path.Combine("tools", name)));
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        [DataRow(null)]
        [DataRow("powershell.exe")]
        [DataRow("PowerShell")]
        public void WindowsPowerShellComesFromTheSystemFolder(string? setting)
        {
            var path = ScriptClient.FindPowerShell(setting);
            Assert.StartsWith(Environment.SystemDirectory, path);
            Assert.IsTrue(File.Exists(path));
        }

        private static string FromHex(string hex) => Encoding.UTF8.GetString(Convert.FromHexString(hex));

        private async Task<EchoResult> Echo(FileInfo script, string template, Dictionary<string, string?> replacements, MockSettingsService? settings = null)
        {
            var sc = new Clients.ScriptClient(log, settings ?? new MockSettingsService());
            var mock = MockContainer.TestScope();
            var result = await sc.RunScript(script.FullName, template, replacements, null, mock.Resolve<SecretServiceManager>());
            var lines = (result.Output ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            string? Line(string prefix) => lines.Where(l => l.StartsWith(prefix)).Select(l => FromHex(l[prefix.Length..])).FirstOrDefault();
            return new EchoResult(
                result.Success,
                [.. lines.Where(l => l.StartsWith("arg=")).Select(l => FromHex(l[4..]))],
                Line("value="),
                Line("errors="),
                result.Output ?? "");
        }

        private static Dictionary<string, string?> Value(string value) => new() { { "Value", value } };

        [TestMethod]
        [DataRow("plain")]
        [DataRow("two words")]
        [DataRow(MixedText)]
        [DataRow(TypographicText)]
        [DataRow("-starts with a dash")]
        [DataRow("ends with a backslash \\")]
        [DataRow("")]
        public async Task PowerShellReceivesEachValueUnchanged(string value)
        {
            var settings = PowerShellSettings();
            var script = WriteScript("echo.ps1", PowerShellEcho);
            var result = await Echo(script, "{Value} '{Value}' \"{Value}\" 'a {Value} b' \"a {Value} b\"", Value(value), settings);
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { value, value, value, $"a {value} b", $"a {value} b" }, result.Arguments);
            Assert.AreEqual(value, result.Value);
        }

        [TestMethod]
        [DataRow(false)]
        [DataRow(true)]
        public async Task PowerShellDistinguishesProgressFromErrors(bool writeError)
        {
            var settings = PowerShellSettings();
            var script = WriteScript("progress.ps1",
                "param([string]$Name)\n" +
                "Write-Progress -Activity 'Checking' -PercentComplete 50\n" +
                "Write-Host \"Hello $Name\"\n" +
                "Write-Output 'Done'\n" +
                (writeError ? "Write-Error 'Sample error'\n" : ""));
            var client = new ScriptClient(log, settings);
            var result = await client.RunScript(script.FullName, "-Name '{Value}'", Value("Example Host"));

            Assert.IsTrue(result.Success, result.Output);
            Assert.AreEqual($"Hello Example Host{Environment.NewLine}Done{Environment.NewLine}", result.Output);
            Assert.AreEqual(writeError, !log.ErrorMessages.IsEmpty);
        }

        [TestMethod]
        public async Task PowerShellReceivesNamedParameters()
        {
            var settings = PowerShellSettings();
            var script = WriteScript("named.ps1",
                "param([string]$First, [string]$Second, [string]$Third)\n" +
                "foreach ($a in @($First, $Second, $Third)) { Write-Output ('arg=' + [BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($a)).Replace('-', '')) }\n");
            var result = await Echo(script, "-First {Value} -Second '{Value}' -Third \"{Value}\"", Value(MixedText), settings);
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { MixedText, MixedText, MixedText }, result.Arguments);
        }

        [TestMethod]
        public async Task PowerShellLeavesEscapedTokensAsText()
        {
            var settings = PowerShellSettings();
            var script = WriteScript("echo.ps1", PowerShellEcho);
            var result = await Echo(script, "\"`{Value}\" '{Value}' # {Value}", Value("text"), settings);
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { "{Value}", "text" }, result.Arguments);
        }

        [TestMethod]
        [DataRow(MixedText)]
        [DataRow(TypographicText)]
        [DataRow("")]
        public async Task PowerShellHereStringsReceiveValuesUnchanged(string value)
        {
            var settings = PowerShellSettings();
            var script = WriteScript("echo.ps1", PowerShellEcho);
            var result = await Echo(script, "@'\n{Value}\n'@ @\"\n{Value}\n\"@", Value(value), settings);
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { value, value }, result.Arguments);
        }

        [TestMethod]
        [DataRow("'{Value}")]
        [DataRow("\"{Value}")]
        [DataRow("\"a $('{Value}')\"")]
        [DataRow("a$(\"{Value}\")")]
        [DataRow("--% {Value}")]
        public async Task PowerShellRefusesTokensThatCannotBeEncoded(string template)
        {
            var settings = PowerShellSettings();
            var script = WriteScript("echo.ps1", PowerShellEcho);
            var result = await Echo(script, template, Value("text"), settings);
            Assert.IsFalse(result.Success);
            Assert.AreEqual("", result.Output);
        }

        [TestMethod]
        [DataRow("-")]
        [DataRow("%")]
        [DataRow("-%")]
        public async Task PowerShellRefusesDashAndPercentValuesInsideWords(string value)
        {
            var settings = PowerShellSettings();
            var script = WriteScript("echo.ps1", PowerShellEcho);
            var result = await Echo(script, "-{Value}", Value(value), settings);
            Assert.IsFalse(result.Success);
            Assert.AreEqual("", result.Output);
            Assert.IsTrue(log.ErrorMessages.Any(m => m.Contains("environment variable")));
        }

        [OSCondition(OperatingSystems.Linux)]
        [TestMethod]
        [DataRow("plain")]
        [DataRow("two words")]
        [DataRow(MixedText)]
        [DataRow(TypographicText)]
        [DataRow("-starts with a dash")]
        [DataRow("ends with a backslash \\")]
        [DataRow("")]
        public async Task ShellScriptReceivesEachValueUnchanged(string value)
        {
            var script = WriteScript("echo.sh", ShellEcho);
            var result = await Echo(script, "{Value} \"{Value}\" '{Value}' a{Value}b \"a b\"", Value(value));
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { value, value, $"'{value}'", $"a{value}b", "a b" }, result.Arguments);
            Assert.AreEqual(value, result.Value);
        }

        [OSCondition(OperatingSystems.Linux)]
        [TestMethod]
        [DataRow("plain")]
        [DataRow(MixedText)]
        [DataRow(TypographicText)]
        [DataRow("")]
        public async Task ExecutableReceivesEachValueUnchanged(string value)
        {
            var script = WriteScript("echo", ShellEcho);
            var result = await Echo(script, "{Value} \"{Value}\" a{Value}b \"a b\" c\\\"d", Value(value));
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { value, value, $"a{value}b", "a b", "c\"d" }, result.Arguments);
            Assert.AreEqual(value, result.Value);
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        [DataRow("plain")]
        [DataRow("two words")]
        [DataRow("C:\\Data\\site-1.example.com")]
        [DataRow("user@example.com a+b=c,d:e/f_g")]
        [DataRow("*.example.com")]
        public async Task BatchFileReceivesSimpleValuesUnchanged(string value)
        {
            var script = WriteScript("echo.bat", BatchEcho);
            var result = await Echo(script, "{Value} \"{Value}\"", Value(value));
            Assert.IsTrue(result.Success, result.Output);
            Assert.Contains($"line=[{value} \"{value}\"]", result.Output);
            Assert.Contains($"FASTACME_VALUE={value}", result.Output);
        }

        [OSCondition(OperatingSystems.Windows)]
        [TestMethod]
        [DataRow("Fish & Chips")]
        [DataRow("100%")]
        [DataRow("\"quoted\"")]
        [DataRow("caf\u00E9")]
        public async Task BatchFileRefusesOtherValues(string value)
        {
            var script = WriteScript("echo.bat", BatchEcho);
            var result = await Echo(script, "{Value}", Value(value));
            Assert.IsFalse(result.Success);
            Assert.AreEqual("", result.Output);
            Assert.IsTrue(log.ErrorMessages.Any(m => m.Contains("environment variable")));
        }

        /// <summary>
        /// Script that runs on the current platform without extra software
        /// </summary>
        private static FileInfo PlatformEcho() => OperatingSystem.IsWindows() ?
            WriteScript("echo.ps1", PowerShellEcho) :
            WriteScript("echo.sh", ShellEcho);

        [TestMethod]
        [DataRow("first\nsecond")]
        [DataRow("tab\tseparated")]
        [DataRow("null\0character")]
        public async Task ValuesWithControlCharactersAreRefused(string value)
        {
            var result = await Echo(PlatformEcho(), "\"{Value}\"", Value(value));
            Assert.IsFalse(result.Success);
            Assert.AreEqual("", result.Output);
            Assert.IsTrue(log.ErrorMessages.Any(m => m.Contains("environment variable")));
        }

        [TestMethod]
        public async Task ErrorsArgumentOnlyContainsBasicCharacters()
        {
            var errors = "Step 1 failed: \"quoted\" <tagged> 'x' & 50%\nnext line; (code 7) " + new string('z', 2000);
            var replacements = new Dictionary<string, string?>() { { "Errors", errors } };
            var result = await Echo(PlatformEcho(), "\"{Errors}\"", replacements);
            Assert.IsTrue(result.Success, result.Output);
            Assert.AreEqual(1, result.Arguments.Count);
            var argument = result.Arguments[0];
            Assert.AreEqual(ScriptParameters.MaxErrorsLength, argument.Length);
            Assert.StartsWith("Step 1 failed: ?quoted? ?tagged? ?x? ? 50??next line; (code 7) zzz", argument);
            Assert.IsTrue(argument.All(c => char.IsAsciiLetterOrDigit(c) || " .,:;-_/()?".Contains(c)));
            Assert.AreEqual(errors, result.Errors);
        }

        [TestMethod]
        [DataRow("plain text", "plain text")]
        [DataRow("a.b,c:d;e-f_g/h(i)", "a.b,c:d;e-f_g/h(i)")]
        [DataRow("it's \"x\" & y", "it?s ?x? ? y")]
        [DataRow("line\r\nbreak", "line??break")]
        [DataRow("caf\u00E9 \u2018q\u2019", "caf? ?q?")]
        [DataRow("", "")]
        public void ErrorsAreReducedToBasicCharacters(string input, string expected) =>
            Assert.AreEqual(expected, ScriptParameters.SanitizeErrors(input));

        [TestMethod]
        public async Task EveryValueIsAvailableAsEnvironmentVariable()
        {
            var replacements = new Dictionary<string, string?>()
            {
                { "Value", MixedText },
                { "Errors", "first\nsecond" },
                { "Other", null }
            };
            var result = await Echo(PlatformEcho(), "", replacements);
            Assert.IsTrue(result.Success, result.Output);
            Assert.AreEqual(0, result.Arguments.Count);
            Assert.AreEqual(MixedText, result.Value);
            Assert.AreEqual("first\nsecond", result.Errors);
        }

        [TestMethod]
        public async Task VaultSecretsArriveAsArguments()
        {
            var result = await Echo(PlatformEcho(), "\"{vault://mock/key1}\" {Value}", Value("plain"));
            Assert.IsTrue(result.Success, result.Output);
            CollectionAssert.AreEqual(new[] { "secret1", "plain" }, result.Arguments);
        }

        [TestMethod]
        [DataRow("create.ps1", ScriptKind.PowerShell)]
        [DataRow("CREATE.PS1", ScriptKind.PowerShell)]
        [DataRow("create.sh", ScriptKind.Shell)]
        [DataRow("create.bat", ScriptKind.Batch)]
        [DataRow("create.CMD", ScriptKind.Batch)]
        [DataRow("create.exe", ScriptKind.Executable)]
        [DataRow("create", ScriptKind.Executable)]
        public void ScriptKindFollowsExtension(string script, ScriptKind expected) =>
            Assert.AreEqual(expected, ScriptParameters.GetKind(script));
    }
}

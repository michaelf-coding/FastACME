using Microsoft.VisualStudio.TestTools.UnitTesting;
using PKISharp.WACS.Extensions;
using PKISharp.WACS.Services;
using System;
using System.IO;
using System.Linq;

namespace PKISharp.WACS.UnitTests.Tests.SecurityTests
{
    /// <summary>
    /// Text from other systems is written to the logs without characters
    /// that a terminal or log viewer interprets
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public class LogTextTests
    {
        private const string Marked = "one\u001b[31mtwo\u0007three\nfour\u202e";
        private const string Cleaned = "onetwo\uFFFDthree\n    four\uFFFD";

        [TestMethod]
        [DataRow(null, null)]
        [DataRow("", "")]
        [DataRow("plain text", "plain text")]
        [DataRow("{\r\n\t\"error\": \"denied\"\r\n}\r\n", "{ \"error\": \"denied\" }")]
        [DataRow("a\u001b[1;31mb\u001bc\u0000\u009b", "ab\uFFFDc\uFFFD\uFFFD")]
        [DataRow("Größe 漢字 🙂", "Größe 漢字 🙂")]
        public void ResponsesAreLoggedOnOneLine(string? value, string? expected) =>
            Assert.AreEqual(expected, ExternalValue.ToLogText(value));

        [TestMethod]
        public void LongResponsesAreCut()
        {
            Assert.AreEqual(new string('a', 500), ExternalValue.ToLogText(new string('a', 500)));
            Assert.AreEqual(new string('a', 500) + "... (501 characters)", ExternalValue.ToLogText(new string('a', 501)));
            Assert.AreEqual("ab... (3 characters)", ExternalValue.ToLogText("abc", 2));
        }

        [TestMethod]
        [DataRow("one\r\ntwo\n\tthree", "one\r\ntwo\n\tthree")]
        [DataRow("one\rtwo", "one\uFFFDtwo")]
        public void LineBreaksArePrintable(string value, string expected) =>
            Assert.AreEqual(expected, ExternalValue.ToPrintable(value));

        [TestMethod]
        public void ConsoleFileAndNotificationsReceiveCleanText()
        {
            var folder = Directory.CreateTempSubdirectory("fastacme-log-");
            var original = Console.Out;
            using var console = new StringWriter();
            try
            {
                Console.SetOut(console);
                var log = new LogService(true, false);
                // Closed before the folder is deleted, because Windows does not delete open files
                using var disk = log.CreateDiskLogger(folder.FullName);
                log.Error("Single: {value}", Marked);
                log.Error("List: {values}", [new[] { Marked }]);
                log.Error("Template: " + Marked);
                log.Error(new InvalidOperationException(Marked), "Exception");

                var file = folder.GetFiles("log-*.txt").Single();
                using var reader = new StreamReader(new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
                var memory = string.Join('\n', log.Lines.Select(x => x.Message));
                foreach (var (text, exceptions) in new[] { (console.ToString(), true), (reader.ReadToEnd(), true), (memory, false) })
                {
                    // The memory sink adds quotation marks
                    Assert.Contains($"Single: {Cleaned}", text.Replace("\"", ""));
                    Assert.Contains($"List: [\"{Cleaned}\"]", text.Replace("\\n", "\n"));
                    Assert.Contains("Template: onetwo\uFFFDthree\nfour\uFFFD", text);
                    Assert.AreEqual(exceptions, text.Contains("System.InvalidOperationException: onetwo\uFFFDthree"));
                    Assert.IsFalse(text.Any(x => x is '\u202e' || (char.IsControl(x) && x is not ('\r' or '\n' or '\t'))));
                }
            }
            finally
            {
                Console.SetOut(original);
                folder.Delete(true);
            }
        }
    }
}

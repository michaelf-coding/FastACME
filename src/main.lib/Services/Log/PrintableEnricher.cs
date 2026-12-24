using PKISharp.WACS.Extensions;
using Serilog.Core;
using Serilog.Events;
using System;
using System.Collections.Generic;
using System.Linq;

namespace PKISharp.WACS.Services
{
    /// <summary>
    /// Removes characters that a terminal or log viewer interprets from the values
    /// in a log message. Line breaks in a value continue on an indented line, so that
    /// each line without indentation is the start of a message.
    /// </summary>
    internal sealed class PrintableEnricher : ILogEventEnricher
    {
        private const string Indentation = "    ";

        public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory)
        {
            foreach (var (name, value) in logEvent.Properties.ToList())
            {
                logEvent.AddOrUpdateProperty(new LogEventProperty(name, Clean(value)));
            }
        }

        private static LogEventPropertyValue Clean(LogEventPropertyValue value) => value switch
        {
            ScalarValue scalar => Clean(scalar),
            SequenceValue sequence => new SequenceValue(sequence.Elements.Select(Clean)),
            StructureValue structure => new StructureValue(
                structure.Properties.Select(x => new LogEventProperty(x.Name, Clean(x.Value))), structure.TypeTag),
            DictionaryValue dictionary => new DictionaryValue(
                dictionary.Elements.Select(x => KeyValuePair.Create(Clean(x.Key), Clean(x.Value)))),
            _ => value
        };

        private static ScalarValue Clean(ScalarValue scalar) => scalar.Value is string or char ?
            new ScalarValue(ExternalValue.ToPrintable(scalar.Value.ToString())?.Replace("\n", "\n" + Indentation)) :
            scalar;
    }

    /// <summary>
    /// Replaces an exception in the log when its text has characters
    /// that a terminal or log viewer interprets
    /// </summary>
    internal sealed class PrintableException : Exception
    {
        private readonly string _text;

        private PrintableException(Exception original, string text) : base(ExternalValue.ToPrintable(original.Message)) => _text = text;

        public static Exception? Create(Exception? original)
        {
            if (original == null)
            {
                return null;
            }
            var text = original.ToString();
            var printable = ExternalValue.ToPrintable(text);
            return printable == text ? original : new PrintableException(original, printable);
        }

        public override string ToString() => _text;
    }
}

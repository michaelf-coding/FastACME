using System;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Text rules of the reporting protocol, shared with the collector. See the protocol
/// specification in the FastACME-Collector repository.
/// </summary>
internal static class ProtocolText
{
    /// <summary>Not blank, within the limit, and only printable characters.</summary>
    internal static bool IsValid(string? text, int limit) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= limit && text.EnumerateRunes().All(Printable);

    /// <summary>
    /// A DNS name of ASCII labels with an optional leading "*.", or an IP address in
    /// canonical form.
    /// </summary>
    internal static bool IsWebsite(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 253)
        {
            return false;
        }
        if (IPAddress.TryParse(text, out var address))
        {
            return address.ToString() == text;
        }
        var name = text.StartsWith("*.", StringComparison.Ordinal) ? text[2..] : text;
        return name.Length > 0 && name[0] != '-' && name.Split('.').All(label =>
            label.Length is > 0 and <= 63 && label.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
    }

    /// <summary>
    /// Rejects control, format, separator, private use and unassigned characters and
    /// U+FFFD, which also stands for ill-formed UTF-16. Zero-width non-joiner and joiner
    /// are allowed.
    /// </summary>
    internal static bool Printable(Rune rune)
    {
        if (rune.Value is 0x200C or 0x200D)
        {
            return true;
        }
        if (rune == Rune.ReplacementChar)
        {
            return false;
        }
        return Rune.GetUnicodeCategory(rune) is not (UnicodeCategory.Control or UnicodeCategory.Format or
            UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse or
            UnicodeCategory.OtherNotAssigned);
    }
}

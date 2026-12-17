using System;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text.RegularExpressions;

namespace PKISharp.WACS.Extensions
{
    /// <summary>
    /// Validation and normalisation for values that originate outside the local
    /// configuration, such as ACME server responses, DNS answers and certificate
    /// contents, before they are used in file paths or on command lines.
    /// </summary>
    public static partial class ExternalValue
    {
        /// <summary>
        /// Maximum length of a DNS name in presentation format without the trailing dot
        /// </summary>
        private const int MaxDnsNameLength = 253;

        /// <summary>
        /// Test if a value is a well-formed ACME challenge token. RFC 8555 section 8
        /// restricts tokens to the base64url alphabet.
        /// </summary>
        /// <param name="value"></param>
        /// <returns></returns>
        public static bool IsAcmeToken([NotNullWhen(true)] string? value) =>
            !string.IsNullOrEmpty(value) && AcmeTokenRegex().IsMatch(value);

        /// <summary>
        /// Test if a value is a DNS name made up exclusively of ASCII letters, digits,
        /// hyphens and underscores, separated by single dots. Internationalised names
        /// are expected in their punycode form.
        /// </summary>
        /// <param name="value"></param>
        /// <returns></returns>
        public static bool IsDnsName([NotNullWhen(true)] string? value) =>
            !string.IsNullOrEmpty(value) &&
            value.Length <= MaxDnsNameLength &&
            value[0] != '-' &&
            DnsNameRegex().IsMatch(value);

        /// <summary>
        /// Convert a value to a string that is safe to use as a single file name
        /// component. Directory separators and control characters are removed, so
        /// the result can never refer to a location outside of the folder that it
        /// is combined with. The wildcard character is replaced by an underscore.
        /// </summary>
        /// <param name="value"></param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public static string ToFileName(string? value)
        {
            var filtered = new string([.. (value ?? "").Where(c => !char.IsControl(c) && c != '/' && c != '\\')]);
            filtered = filtered.Replace('*', '_').CleanPath().Trim();
            if (filtered.Length == 0 || filtered.All(c => c == '.'))
            {
                throw new InvalidOperationException("Unable to derive a valid file name from the certificate");
            }
            return filtered;
        }

        /// <summary>
        /// Reduce a host name taken from a certificate to the characters that can
        /// legitimately occur in a DNS name, wildcard or IP address, so that it
        /// can be passed to a script as a single argument.
        /// </summary>
        /// <param name="value"></param>
        /// <returns></returns>
        [return: NotNullIfNotNull(nameof(value))]
        public static string? ToHostArgument(string? value) =>
            value == null ? null : HostArgumentRegex().Replace(value, "").TrimStart('-');

        [GeneratedRegex(@"^[A-Za-z0-9_-]+\z")]
        private static partial Regex AcmeTokenRegex();

        [GeneratedRegex(@"^[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*\z")]
        private static partial Regex DnsNameRegex();

        [GeneratedRegex(@"[^A-Za-z0-9._:*-]")]
        private static partial Regex HostArgumentRegex();
    }
}

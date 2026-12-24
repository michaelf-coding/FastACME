using ACMESharp.Authorizations;
using ACMESharp.Crypto;
using ACMESharp.Crypto.JOSE;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;
using PKISharp.WACS.Extensions;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace PKISharp.WACS.Clients.Acme
{
    /// <summary>
    /// How a validation record identifies the ACME account. The revisions of the
    /// specification share one challenge type but their records are not interchangeable.
    /// </summary>
    internal enum DnsPersistFormat
    {
        /// <summary>
        /// Account URL in the accounturi parameter (draft-ietf-acme-dns-persist-00 and -01)
        /// </summary>
        AccountUri,

        /// <summary>
        /// Digest of the domain, account key and account URL in the accountdigest
        /// parameter (draft-ietf-acme-dns-persist-04)
        /// </summary>
        AccountDigest
    }

    /// <summary>
    /// Outcome of the comparison between a published record and a challenge
    /// </summary>
    internal enum DnsPersistMatch
    {
        Valid,
        OtherIssuer,
        Malformed,
        OtherAccount,
        MissingWildcardPolicy,
        Expired
    }

    /// <summary>
    /// Challenge for persistent DNS validation
    /// https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/
    /// </summary>
    internal partial class DnsPersistChallenge : IChallengeValidationDetails
    {
        internal const string RecordPrefix = "_validation-persist";
        private const int MaxIssuers = 10;

        private readonly string _accountUrl;
        private readonly string _thumbprint;

        public string ChallengeType => Constants.DnsPersist01ChallengeType;

        /// <summary>
        /// Domain to validate, without the wildcard prefix
        /// </summary>
        internal string Domain { get; }

        /// <summary>
        /// Is this a challenge for a wildcard identifier?
        /// </summary>
        internal bool Wildcard { get; }

        /// <summary>
        /// Names that the server accepts as issuer in the record
        /// </summary>
        internal IReadOnlyList<string> Issuers { get; }

        internal DnsPersistFormat Format { get; }

        /// <summary>
        /// Parent domain of which the record is used to answer the challenge
        /// </summary>
        internal string? AncestorDomain { get; set; }

        internal DnsPersistChallenge(
            string domain, bool wildcard, IReadOnlyList<string> issuers,
            DnsPersistFormat format, string accountUrl, string thumbprint)
        {
            if (issuers.Count is 0 or > MaxIssuers || !issuers.All(IsIssuerName))
            {
                throw new InvalidOperationException("The ACME server provided an invalid list of issuer domain names");
            }
            // The account URL becomes part of the record, where it cannot be escaped.
            if (!ValueRegex().IsMatch(accountUrl))
            {
                throw new InvalidOperationException("The ACME account URL cannot be used in a DNS record");
            }
            Domain = Normalize(domain);
            Wildcard = wildcard;
            Issuers = issuers;
            Format = format;
            _accountUrl = accountUrl;
            _thumbprint = thumbprint;
        }

        /// <summary>
        /// Interpret the authorization as sent by the server. The names of the challenge
        /// properties reveal which revision of the specification the server implements.
        /// </summary>
        internal static DnsPersistChallenge Parse(string authorization, string? challengeUrl, DirectoryMeta? meta, AccountDetails? account, IJwsTool signer)
        {
            var parsed = JsonSerializer.Deserialize(authorization, DnsPersistJson.Default.DnsPersistAuthorization);
            var challenge = parsed?.Challenges?.FirstOrDefault(c =>
                c.Type == Constants.DnsPersist01ChallengeType && c.Url == challengeUrl);
            if (parsed?.Identifier?.Value == null || challenge == null)
            {
                throw new InvalidDataException("The ACME server did not return the expected challenge");
            }
            if (parsed.Identifier.Type != "dns")
            {
                throw new NotSupportedException("Persistent DNS validation is only supported for DNS identifiers");
            }
            if (!string.IsNullOrEmpty(meta?.AccountHashPrefix))
            {
                // Drafts -02 and -03
                throw new NotSupportedException("The ACME server implements a revision of dns-persist-01 that is not supported");
            }
            var current = challenge.IssuerDomainNames != null;
            var issuers = challenge.IssuerDomainNames ?? challenge.LegacyIssuerDomainNames ?? [];
            if (current && meta?.CaaIdentities is { Length: > 0 } identities)
            {
                var known = identities.Select(i => i.TrimEnd('.').ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
                if (!issuers.All(known.Contains))
                {
                    throw new InvalidOperationException("The ACME server provided issuer domain names that are missing from its CAA identities");
                }
            }
            return new DnsPersistChallenge(
                parsed.Identifier.Value,
                parsed.Wildcard == true,
                issuers,
                current ? DnsPersistFormat.AccountDigest : DnsPersistFormat.AccountUri,
                account?.Kid ?? throw new InvalidOperationException("Missing ACME account URL"),
                Base64Tool.UrlEncode(JwsHelper.ComputeThumbprint(signer)));
        }

        /// <summary>
        /// Full name of the record for a domain
        /// </summary>
        internal static string RecordName(string domain) => $"{RecordPrefix}.{Normalize(domain)}";

        /// <summary>
        /// Content of the record to publish for a domain
        /// </summary>
        internal string RecordValue(string domain, bool wildcard) =>
            $"{Issuers[0]}; " +
            (Format == DnsPersistFormat.AccountUri ? $"accounturi={_accountUrl}" : $"accountdigest={Digest(Normalize(domain))}") +
            (wildcard ? "; policy=wildcard" : "");

        /// <summary>
        /// Payload for the answer to the challenge, or null for the default one. Older
        /// revisions have no way to tell the server which parent domain was selected.
        /// </summary>
        internal string? Response() =>
            AncestorDomain == null || Format == DnsPersistFormat.AccountUri ? null :
            JsonSerializer.Serialize(new DnsPersistResponse(AncestorDomain), DnsPersistJson.Default.DnsPersistResponse);

        /// <summary>
        /// Test a published record for use at a domain, which is either
        /// the domain of the challenge itself or one of its parents.
        /// </summary>
        internal DnsPersistMatch Match(string record, string domain, DateTimeOffset now, out DateTimeOffset? persistUntil)
        {
            persistUntil = null;
            var parts = record.Split(';').Select(part => part.Trim(' ', '\t')).ToArray();
            if (!Issuers.Contains(parts[0], StringComparer.Ordinal))
            {
                return DnsPersistMatch.OtherIssuer;
            }

            string? accountUri = null, accountDigest = null, policy = null, until = null;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var part in parts.Skip(1))
            {
                var parameter = ParameterRegex().Match(part);
                if (!parameter.Success)
                {
                    return DnsPersistMatch.Malformed;
                }
                var name = parameter.Groups[1].Value.ToLowerInvariant();
                var value = parameter.Groups[2].Value;
                if (name is not ("accounturi" or "accountdigest" or "policy" or "persistuntil"))
                {
                    continue;
                }
                if (!seen.Add(name))
                {
                    return DnsPersistMatch.Malformed;
                }
                switch (name)
                {
                    case "accounturi": accountUri = value; break;
                    case "accountdigest": accountDigest = value; break;
                    case "policy": policy = value; break;
                    default: until = value; break;
                }
            }

            if (Format == DnsPersistFormat.AccountUri ? accountUri == null : accountUri != null || accountDigest == null)
            {
                return DnsPersistMatch.Malformed;
            }
            var expiry = 0L;
            if (until != null && (!until.All(char.IsAsciiDigit) ||
                !long.TryParse(until, NumberStyles.None, CultureInfo.InvariantCulture, out expiry)))
            {
                return DnsPersistMatch.Malformed;
            }

            domain = Normalize(domain);
            var accountMatch = Format == DnsPersistFormat.AccountUri
                ? accountUri == _accountUrl
                : accountDigest == Digest(domain) || accountDigest == Digest("*");
            if (!accountMatch)
            {
                return DnsPersistMatch.OtherAccount;
            }
            if ((Wildcard || domain != Domain) && !string.Equals(policy, "wildcard", StringComparison.OrdinalIgnoreCase))
            {
                return DnsPersistMatch.MissingWildcardPolicy;
            }
            if (until != null)
            {
                if (now.ToUnixTimeSeconds() > expiry)
                {
                    return DnsPersistMatch.Expired;
                }
                persistUntil = expiry < DateTimeOffset.MaxValue.ToUnixTimeSeconds() ? DateTimeOffset.FromUnixTimeSeconds(expiry) : null;
            }
            return DnsPersistMatch.Valid;
        }

        /// <summary>
        /// Binds the account to the domain. A digest over an asterisk is valid for every domain.
        /// </summary>
        private string Digest(string domain)
        {
            var name = Encoding.ASCII.GetBytes(domain);
            return "sha-256/" + Base64Tool.UrlEncode(SHA256.HashData(
                [(byte)name.Length, .. name, .. Encoding.ASCII.GetBytes(_thumbprint + _accountUrl)]));
        }

        private static string Normalize(string domain)
        {
            domain = domain.TrimEnd('.');
            return ExternalValue.IsDnsName(domain) ? domain.ToLowerInvariant() :
                throw new InvalidOperationException("The ACME server provided an invalid domain name");
        }

        private static bool IsIssuerName(string? name) =>
            ExternalValue.IsDnsName(name) && !name.Any(char.IsAsciiLetterUpper);

        // Characters permitted in a parameter value by RFC 8659 section 4.2
        [GeneratedRegex(@"^[\x21-\x3A\x3C-\x7E]+\z")]
        private static partial Regex ValueRegex();

        [GeneratedRegex(@"^([A-Za-z0-9]+(?:-+[A-Za-z0-9]+)*)[ \t]*=[ \t]*([\x21-\x3A\x3C-\x7E]*)\z")]
        private static partial Regex ParameterRegex();
    }

    internal record DnsPersistAuthorization(
        [property: JsonPropertyName("identifier")] AcmeIdentifier? Identifier,
        [property: JsonPropertyName("wildcard")] bool? Wildcard,
        [property: JsonPropertyName("challenges")] DnsPersistChallengeData[]? Challenges);

    internal record DnsPersistChallengeData(
        [property: JsonPropertyName("type")] string? Type,
        [property: JsonPropertyName("url")] string? Url,
        [property: JsonPropertyName("issuerDomainNames")] string[]? IssuerDomainNames,
        [property: JsonPropertyName("issuer-domain-names")] string[]? LegacyIssuerDomainNames);

    internal record DnsPersistResponse(
        [property: JsonPropertyName("ancestorDomain")] string AncestorDomain);

    [JsonSerializable(typeof(DnsPersistAuthorization))]
    [JsonSerializable(typeof(DnsPersistResponse))]
    internal partial class DnsPersistJson : JsonSerializerContext { }
}

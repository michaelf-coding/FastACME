using FastACME.Reporting;
using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PKISharp.WACS.Collector;

/// <summary>
/// Result of one command. Kept in the reporter state and sent with every request until
/// the collector replies to a request that carried it.
/// </summary>
internal sealed record CommandResult(ulong Sequence, string Status, string Reason, string Message)
{
    internal const string Applied = "applied", Failed = "failed", Rejected = "rejected";
    internal const int MaxReason = 40, MaxMessage = 200;
}

/// <summary>
/// Local opt-in for remote management. Absent or without a key, the reporter speaks
/// protocol version 1 only and executes nothing.
/// </summary>
internal sealed record ManagementState
{
    internal const string Renew = "renew";
    internal const int DefaultPollMinutes = 15, MinPollMinutes = 5, MaxPollMinutes = 1440;
    internal const int MaxResults = 64, FallbackAfter = 3;
    /// <summary>Largest sequence number that every JSON implementation represents exactly.</summary>
    internal const ulong MaxSequence = 9_007_199_254_740_991;

    /// <summary>Pinned management public key: SubjectPublicKeyInfo, base64url.</summary>
    public string? Key { get; init; }
    /// <summary>Actions the administrator of this host has allowed.</summary>
    public string[] Capabilities { get; init; } = [];
    public int PollMinutes { get; init; } = DefaultPollMinutes;
    /// <summary>
    /// Fingerprint of the key that <see cref="LastSequence"/> belongs to. Kept when
    /// management is turned off, so pinning the same key again cannot replay a command.
    /// </summary>
    public string? SequenceKey { get; init; }
    public ulong LastSequence { get; init; }
    public DateTimeOffset NextPoll { get; init; }
    /// <summary>Consecutive version 2 exchanges that drew no reply.</summary>
    public int SilentExchanges { get; init; }
    /// <summary>Earliest time for the next version 2 attempt while falling back to version 1.</summary>
    public DateTimeOffset RetryAt { get; init; }
    /// <summary>Results the collector has not confirmed yet, in ascending sequence order.</summary>
    public CommandResult[] Results { get; init; } = [];
    /// <summary>Time of the last forced renewal per renewal ID.</summary>
    public Dictionary<string, DateTimeOffset> ForcedRenewals { get; init; } = [];
    /// <summary>Start times of recent remote renewal attempts per renewal ID.</summary>
    public Dictionary<string, DateTimeOffset[]> RenewalAttempts { get; init; } = [];

    [JsonIgnore]
    internal bool Enabled => Key != null;
    [JsonIgnore]
    internal bool FallingBack => SilentExchanges >= FallbackAfter;
    [JsonIgnore]
    internal TimeSpan PollInterval => TimeSpan.FromMinutes(Math.Clamp(PollMinutes, MinPollMinutes, MaxPollMinutes));

    internal bool Allows(string capability) => Enabled && Capabilities.Contains(capability, StringComparer.Ordinal);

    /// <summary>Record a result. A later result for the same sequence replaces the earlier one.</summary>
    internal ManagementState WithResult(CommandResult result) => this with
    {
        Results = [.. Results.Where(r => r.Sequence != result.Sequence).Append(result)
            .OrderBy(r => r.Sequence).TakeLast(MaxResults)]
    };
}

/// <summary>The collector's management public key as pinned on this host.</summary>
internal static class ManagementKey
{
    private const string Prefix = "fam1.";

    /// <summary>Parse "fam1.&lt;SubjectPublicKeyInfo, base64url&gt;". Returns the canonical base64url key.</summary>
    internal static string Parse(string text)
    {
        if (text.Length > 256 || !text.StartsWith(Prefix, StringComparison.Ordinal))
            throw new ArgumentException("Invalid management key.");
        var encoded = text[Prefix.Length..];
        using var key = Import(encoded) ?? throw new ArgumentException("Invalid management key.");
        return encoded;
    }

    /// <summary>SHA-256 of the SubjectPublicKeyInfo, uppercase hexadecimal.</summary>
    internal static string Fingerprint(string encoded) =>
        Convert.ToHexString(SHA256.HashData(Base64Url.DecodeFromChars(encoded)));

    internal static ECDsa? Import(string? encoded)
    {
        if (encoded == null || encoded.Length != Base64Url.GetEncodedLength(91) || !Base64Url.IsValid(encoded))
            return null;
        var key = ECDsa.Create();
        try
        {
            var der = Base64Url.DecodeFromChars(encoded);
            key.ImportSubjectPublicKeyInfo(der, out int count);
            if (count == der.Length && Base64Url.EncodeToString(der) == encoded &&
                key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(der) &&
                key.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value)
                return key;
        }
        catch (Exception e) when (e is CryptographicException or FormatException or NotSupportedException) { }
        key.Dispose();
        return null;
    }
}

/// <summary>A verified command. Every field has passed the checks in <see cref="CommandVerifier"/>.</summary>
internal sealed record ManagedCommand(ulong Sequence, string Action, string RenewalId, bool Force);

internal enum CommandVerdict
{
    /// <summary>Discarded without a result and without a change to the sequence. Logged locally.</summary>
    Ignored,
    /// <summary>Consumes the sequence and is reported as rejected.</summary>
    Rejected,
    Accepted
}

internal readonly record struct CommandDecision(CommandVerdict Verdict, ulong Sequence, string Reason,
    ManagedCommand? Command = null);

/// <summary>
/// Host rules of the reporting protocol, checked in this order:
/// 1. management is enabled and the signature verifies against the pinned key,
/// 2. the payload is a version 1 command without unknown properties for this client,
/// 3. the sequence is greater than the last consumed sequence,
/// 4. the command times are within bounds and the command has not expired,
/// 5. the capability of the action is enabled on this host.
/// A command that fails rule 1, 2 or 3 is discarded. A command that fails rule 4 or 5
/// consumes its sequence and is reported as rejected.
/// </summary>
internal static class CommandVerifier
{
    internal const string Expired = "expired", Capability = "capability";
    internal const int MaxRenewalId = 128;
    internal static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);
    internal static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(30);

    /// <summary>
    /// Bounds on the command times: issued at most the allowed clock difference in the
    /// future, expiring after it was issued, and valid for at most 30 days.
    /// </summary>
    internal static bool ValidTimes(DateTimeOffset issued, DateTimeOffset expires, DateTimeOffset now) =>
        issued - now <= ClockSkew && expires > issued && expires - issued <= MaxLifetime;
    private static readonly string[] Known =
    [
        "v", "clientId", "sequence", "issuedAt", "expiresAt", "action", "renewalId",
        "force", "profile", "certificateChain"
    ];

    internal static CommandDecision Verify(SignedCommand signed, ManagementState? management, string clientId,
        DateTimeOffset now)
    {
        if (management?.Key is not { Length: > 0 } pinned || !Base64Url.IsValid(pinned))
            return new(CommandVerdict.Ignored, 0, "management-off");
        if (signed.Payload.Length is 0 or > CollectorReply.MaxPayload ||
            !ReportCommand.Verify(Base64Url.DecodeFromChars(pinned), signed.Payload, signed.Signature))
            return new(CommandVerdict.Ignored, 0, "signature");

        JsonDocument document;
        try
        {
            var reader = new Utf8JsonReader(signed.Payload, new JsonReaderOptions { MaxDepth = 2 });
            document = JsonDocument.ParseValue(ref reader);
            if (reader.Read()) throw new JsonException();
        }
        catch (JsonException) { return new(CommandVerdict.Ignored, 0, "format"); }
        using (document)
        {
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                return new(CommandVerdict.Ignored, 0, "format");
            var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
                if (!Known.Contains(property.Name, StringComparer.Ordinal) || !fields.TryAdd(property.Name, property.Value))
                    return new(CommandVerdict.Ignored, 0, "format");

            if (!fields.TryGetValue("v", out var version) || version.ValueKind != JsonValueKind.Number ||
                !version.TryGetInt32(out int v) || v != 1 ||
                !Text(fields, "clientId", 64, out var client) ||
                !fields.TryGetValue("sequence", out var number) || number.ValueKind != JsonValueKind.Number ||
                !number.TryGetUInt64(out ulong sequence) || sequence is 0 or > ManagementState.MaxSequence ||
                !Timestamp(fields, "issuedAt", out var issued) || !Timestamp(fields, "expiresAt", out var expires) ||
                !Text(fields, "action", 40, out var action) ||
                !Text(fields, "renewalId", MaxRenewalId, out var renewalId))
                return new(CommandVerdict.Ignored, 0, "format");
            bool force = false;
            if (action == ManagementState.Renew)
            {
                // The renew action takes one optional property.
                if (fields.ContainsKey("profile") || fields.ContainsKey("certificateChain"))
                    return new(CommandVerdict.Ignored, 0, "format");
                if (fields.TryGetValue("force", out var flag))
                {
                    if (flag.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
                        return new(CommandVerdict.Ignored, 0, "format");
                    force = flag.GetBoolean();
                }
            }
            // A command signed for another client is not addressed to this host.
            if (!string.Equals(client, clientId, StringComparison.Ordinal))
                return new(CommandVerdict.Ignored, 0, "client");

            if (sequence <= management.LastSequence)
                return new(CommandVerdict.Ignored, sequence, "sequence");
            if (!ValidTimes(issued, expires, now))
                return new(CommandVerdict.Rejected, sequence, Expired);
            if (now - expires > ClockSkew)
                return new(CommandVerdict.Rejected, sequence, Expired);
            // Actions of later protocol phases have no capability that this version can enable.
            if (action != ManagementState.Renew || !management.Allows(ManagementState.Renew))
                return new(CommandVerdict.Rejected, sequence, Capability);
            return new(CommandVerdict.Accepted, sequence, "", new(sequence, action, renewalId, force));
        }
    }

    private static bool Text(Dictionary<string, JsonElement> fields, string name, int limit, out string value)
    {
        value = "";
        if (!fields.TryGetValue(name, out var element) || element.ValueKind != JsonValueKind.String ||
            element.GetString() is not { Length: > 0 } text || !ProtocolText.IsValid(text, limit))
            return false;
        value = text;
        return true;
    }

    // ISO 8601 with an explicit zone. A value without one would depend on local time.
    private static bool Timestamp(Dictionary<string, JsonElement> fields, string name, out DateTimeOffset value)
    {
        value = default;
        return fields.TryGetValue(name, out var element) && element.ValueKind == JsonValueKind.String &&
            element.GetString() is { Length: >= 20 and <= 35 } text && text[10] == 'T' &&
            (text.EndsWith('Z') || (text[^6] is '+' or '-' && text[^3] == ':')) &&
            element.TryGetDateTimeOffset(out value);
    }
}

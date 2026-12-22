using FastACME.Reporting;
using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector;

public sealed record CertificateStatus(string Website, DateTimeOffset ExpiresAt, string CertificateType, string ChallengeType)
{
    // Local renewal that produced the certificate. Version 1 reports never carry it.
    [JsonIgnore]
    public string? RenewalId { get; init; }

    // Result of the latest run of that renewal. Version 1 reports never carry it.
    [JsonIgnore]
    public LastRenewal? LastRenewal { get; init; }
}

/// <summary>
/// Outcome of the latest renewal run that recorded a result. <see cref="Failures"/> counts the
/// consecutive failed runs that end with the latest one and is 0 after a success. It carries no
/// error text, so a report never exposes details from the renewal log.
/// </summary>
public sealed record LastRenewal(DateTimeOffset At, string Status, int Failures)
{
    internal const string Succeeded = "succeeded", Failed = "failed";
    internal const int MaxFailures = 10_000;
}
public sealed record CollectorTarget(string Address, int Port, string Pin, string ClientId, string PreSharedKey = "")
{
    public override string ToString() => "[collector]";
}

internal sealed record StatusReport(string ClientId, DateTimeOffset ReportedAt, string Nonce,
    string FastAcmeVersion, IReadOnlyList<ReportRow> Certificates);

// Version 1 row. LastRenewal is left out when null, because collectors before 1.3.0 reject
// unknown properties in a version 1 body.
internal sealed record ReportRow(string Website, DateTimeOffset ExpiresAt, string CertificateType, string ChallengeType,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] LastRenewal? LastRenewal = null);

[JsonSerializable(typeof(StatusReport))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal partial class StatusJson : JsonSerializerContext { }

// Version 2 request body. The wire format is specified in docs/protocol.md of FastACME-Collector.
internal sealed record ManagedCertificate(string Website, DateTimeOffset ExpiresAt, string CertificateType,
    string ChallengeType, string? RenewalId, LastRenewal? LastRenewal = null);

internal sealed record ReportedResult(ulong Sequence, string Status, string? Reason, string? Message);

internal sealed record ManagedReport(int Protocol, string Kind, string ClientId, DateTimeOffset ReportedAt,
    string Nonce, string FastAcmeVersion, string ReplyKey, ulong LastSequence, IReadOnlyList<string> Capabilities,
    IReadOnlyList<ReportedResult>? CommandResults, IReadOnlyList<ManagedCertificate>? Certificates)
{
    internal byte[] Serialize()
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(this, ManagedJson.Default.ManagedReport);
        return body.Length <= ReportFrame.MaxBody ? body : throw new ReportTooLargeException();
    }
}

/// <summary>A local report limit was exceeded. The reporter can still send a poll.</summary>
internal sealed class ReportTooLargeException() : InvalidOperationException("Managed report exceeds the protocol limit.");

[JsonSerializable(typeof(ManagedReport))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal partial class ManagedJson : JsonSerializerContext { }

/// <summary>What a managed reporter sends besides its identity: a full report or a poll.</summary>
internal sealed record ManagedRequest(string Kind, ulong LastSequence, IReadOnlyList<string> Capabilities,
    IReadOnlyList<CommandResult> Results, IReadOnlyList<CertificateStatus>? Certificates)
{
    internal const string Report = "report", Poll = "poll";
}

/// <summary>A command as received. Nothing in it is trusted until the signature is verified.</summary>
internal sealed record SignedCommand(byte[] Payload, byte[] Signature);

/// <summary>
/// An authenticated version 2 reply. <see cref="Reason"/> is set when the collector refused the
/// request, and <see cref="ReportingKey"/> when it announces a new reporting key.
/// </summary>
internal sealed record CollectorReply(IReadOnlyList<SignedCommand> Commands)
{
    internal const int MaxCommands = 64, MaxPayload = 32_768;

    public string? Reason { get; init; }
    public string? ReportingKey { get; init; }
    internal bool Rejected => Reason != null;

    // Unknown properties are ignored so that later protocol revisions can add fields.
    // Any other deviation makes the whole reply invalid.
    internal static CollectorReply? Parse(ReadOnlySpan<byte> body)
    {
        try
        {
            var reader = new Utf8JsonReader(body, new JsonReaderOptions { MaxDepth = 4 });
            using var document = JsonDocument.ParseValue(ref reader);
            if (reader.Read() || document.RootElement.ValueKind != JsonValueKind.Object)
                return null;
            string? status = null, reason = null, reportingKey = null;
            var commands = new List<SignedCommand>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!seen.Add(property.Name)) return null;
                switch (property.Name)
                {
                    case "status" when property.Value.ValueKind == JsonValueKind.String:
                        status = property.Value.GetString();
                        break;
                    case "commands" when property.Value.ValueKind == JsonValueKind.Array:
                        foreach (var item in property.Value.EnumerateArray())
                        {
                            if (commands.Count == MaxCommands || item.ValueKind != JsonValueKind.Object ||
                                !item.TryGetProperty("payload", out var payload) || payload.ValueKind != JsonValueKind.String ||
                                !item.TryGetProperty("signature", out var signature) || signature.ValueKind != JsonValueKind.String ||
                                Decode(payload.GetString()!, MaxPayload) is not { Length: > 0 } data ||
                                Decode(signature.GetString()!, 64) is not { Length: 64 } mark)
                                return null;
                            commands.Add(new(data, mark));
                        }
                        break;
                    case "reason" when property.Value.ValueKind == JsonValueKind.String:
                        reason = property.Value.GetString();
                        break;
                    case "reportingKey" when property.Value.ValueKind == JsonValueKind.String:
                        reportingKey = property.Value.GetString();
                        break;
                    case "status" or "commands" or "reason" or "reportingKey":
                        return null;
                }
            }
            return status switch
            {
                "ok" => new(commands) { ReportingKey = reportingKey },
                "rejected" when commands.Count == 0 && reportingKey == null =>
                    new([]) { Reason = ReportStatus.Code(reason) },
                _ => null
            };
        }
        catch (JsonException) { return null; }
        catch (InvalidOperationException) { return null; }
    }

    private static byte[]? Decode(string text, int limit)
    {
        if (text.Length > Base64Url.GetEncodedLength(limit) || !Base64Url.IsValid(text)) return null;
        try
        {
            var bytes = Base64Url.DecodeFromChars(text);
            return bytes.Length <= limit && Base64Url.EncodeToString(bytes) == text ? bytes : null;
        }
        catch (FormatException) { return null; }
    }
}

/// <summary>The result of a version 1 report.</summary>
internal sealed record ReportOutcome(bool Acknowledged, string? Reason = null, string? ReportingKey = null)
{
    internal static readonly ReportOutcome None = new(false);
}

/// <summary>
/// Version 1 status datagram: an authenticated notice that the collector refused a report, or
/// that it has a new reporting key. The wire format is specified in docs/protocol.md of FastACME-Collector.
/// </summary>
internal static class ReportStatus
{
    internal const int MaxBody = 512, Tag = 16;
    private const int MaxReason = 32;

    // Returns the status for an authentic datagram, otherwise null.
    internal static ReportOutcome? Open(ReportCipher cipher, byte[] header, ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length <= Tag || datagram.Length > MaxBody + Tag) return null;
        byte[] material = cipher.Export("FastACME/v1/status"u8, 28);
        var body = new byte[datagram.Length - Tag];
        try
        {
            using var aead = new AesGcm(material.AsSpan(0, 16), Tag);
            aead.Decrypt(material.AsSpan(16), datagram[..^Tag], datagram[^Tag..], body, header);
        }
        catch (CryptographicException) { return null; }
        finally { CryptographicOperations.ZeroMemory(material); }
        return Parse(body);
    }

    // Same rules as a reply body: unknown properties are ignored, duplicates make it invalid.
    internal static ReportOutcome? Parse(ReadOnlySpan<byte> body)
    {
        try
        {
            var reader = new Utf8JsonReader(body, new JsonReaderOptions { MaxDepth = 4 });
            using var document = JsonDocument.ParseValue(ref reader);
            if (reader.Read() || document.RootElement.ValueKind != JsonValueKind.Object)
                return null;
            string? status = null, reason = null, reportingKey = null;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (!seen.Add(property.Name)) return null;
                if (property.Name is not ("status" or "reason" or "reportingKey")) continue;
                if (property.Value.ValueKind != JsonValueKind.String) return null;
                var value = property.Value.GetString();
                switch (property.Name)
                {
                    case "status": status = value; break;
                    case "reason": reason = value; break;
                    default: reportingKey = value; break;
                }
            }
            return status switch
            {
                "rejected" when reportingKey == null => new(false, Code(reason)),
                "ok" when reportingKey != null && reason == null => new(false, null, reportingKey),
                _ => null
            };
        }
        catch (JsonException) { return null; }
        catch (InvalidOperationException) { return null; }
    }

    // A reason code from the network, safe to log. Codes this version does not know stay visible.
    internal static string Code(string? reason) =>
        reason != null && ProtocolText.IsValid(reason, MaxReason) && reason.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-')
            ? reason : "unknown";

}

public static class CollectorTransport
{
    public static byte[] GenerateKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return key.ExportPkcs8PrivateKey();
    }

    private static byte[] Decode(string field, int size)
    {
        var bytes = new byte[size];
        if (field.Length != Base64Url.GetEncodedLength(size) ||
            !Base64Url.TryDecodeFromChars(field, bytes, out int count) || count != size ||
            Base64Url.EncodeToString(bytes) != field)
            throw new ArgumentException("Invalid remote key.");
        return bytes;
    }

    private static IPAddress ParseAddress(string address, int port)
    {
        if (port is < 1 or > 65535 || address.Contains('[') || address.Contains(']') ||
            !IPAddress.TryParse(address, out var ip))
            throw new ArgumentException("Invalid collector endpoint.");
        if (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != address)
            throw new ArgumentException("Use a dotted-decimal IPv4 address.");
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.Equals(IPAddress.Any) || new IPAddress(ip.GetAddressBytes()).Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) ||
            ip.IsIPv6Multicast || (ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] >= 224))
            throw new ArgumentException("A unicast address is required.");
        return ip;
    }

    /// <summary>True for a base64url SPKI of a P-256 key, the form of a pinned collector reporting key.</summary>
    internal static bool IsValidPin(string? pin)
    {
        if (pin == null) return false;
        try
        {
            using var peer = ECDiffieHellman.Create();
            LoadPin(peer, pin);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException or NotSupportedException or FormatException)
        {
            return false;
        }
    }

    // The first 8 bytes of a transfer ID carry the send time in Unix seconds, so that the
    // collector can refuse recorded datagrams. The remaining 8 bytes stay random.
    private static byte[] Stamp(byte[] header)
    {
        BinaryPrimitives.WriteInt64BigEndian(header.AsSpan(20, 8), DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        return header;
    }

    private static void LoadPin(ECDiffieHellman peer, string pin)
    {
        var der = Decode(pin, 91);
        peer.ImportSubjectPublicKeyInfo(der, out int count);
        if (count != der.Length || !peer.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(der) ||
            peer.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            throw new ArgumentException("Invalid collector key.");
    }

    public static (CollectorTarget Target, string Token) Parse(string address, int port, string remoteKey)
    {
        var ip = ParseAddress(address, port);
        if (remoteKey.Length > 256 || remoteKey.Split('.') is not ["fac1", var pin, var id, var token])
            throw new ArgumentException("Invalid remote key.");
        try
        {
            using var peer = ECDiffieHellman.Create();
            LoadPin(peer, pin);
            Decode(id, 16);
            var bytes = Decode(token, 32);
            var secret = SHA256.HashData(bytes);
            CryptographicOperations.ZeroMemory(bytes);
            try { return (new(ip.ToString(), port, pin, id, Base64Url.EncodeToString(secret)), token); }
            finally { CryptographicOperations.ZeroMemory(secret); }
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException or FormatException)
        {
            throw new ArgumentException("Invalid collector key.");
        }
    }

    public static async Task<bool> SendBurstAsync(CollectorTarget target, byte[] privateKey, string? enrollmentToken,
        string fastAcmeVersion, IReadOnlyList<CertificateStatus> certificates, CancellationToken cancellationToken) =>
        (await ReportAsync(target, privateKey, enrollmentToken, fastAcmeVersion, certificates, cancellationToken)
            .ConfigureAwait(false)).Acknowledged;

    /// <summary>
    /// Version 1 exchange: up to four attempts of 2.5 seconds each. Stops at the first
    /// acknowledgement, or at an authentic refusal, which a new attempt would not change.
    /// </summary>
    internal static async Task<ReportOutcome> ReportAsync(CollectorTarget target, byte[] privateKey, string? enrollmentToken,
        string fastAcmeVersion, IReadOnlyList<CertificateStatus> certificates, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (certificates.Count > 4096 || string.IsNullOrWhiteSpace(fastAcmeVersion) || fastAcmeVersion.Length > 48)
            return ReportOutcome.None;
        var endpoint = new IPEndPoint(ParseAddress(target.Address, target.Port), target.Port);
        using var peer = ECDiffieHellman.Create();
        LoadPin(peer, target.Pin);
        var id = Decode(target.ClientId, 16);
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(privateKey, out var read);
        if (read != privateKey.Length || signer.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            return ReportOutcome.None;
        var secret = Decode(target.PreSharedKey, 32);
        try
        {
            if (enrollmentToken != null)
            {
                var raw = Decode(enrollmentToken, 32);
                try { if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(raw), secret)) return ReportOutcome.None; }
                finally { CryptographicOperations.ZeroMemory(raw); }
            }
            var watch = Stopwatch.StartNew();
            for (int i = 0; i < 4; i++)
            {
                var begin = TimeSpan.FromMilliseconds(i * 2500);
                var wait = begin - watch.Elapsed;
                if (wait > TimeSpan.Zero) await Task.Delay(wait, cancellationToken).ConfigureAwait(false);
                var budget = begin + TimeSpan.FromMilliseconds(2500) - watch.Elapsed;
                if (budget <= TimeSpan.Zero) continue;
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                attempt.CancelAfter(budget);
                try
                {
                    var report = new StatusReport(target.ClientId, DateTimeOffset.UtcNow,
                        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), fastAcmeVersion,
                        [.. certificates.Select(c => new ReportRow(c.Website, c.ExpiresAt, c.CertificateType,
                            c.ChallengeType, c.LastRenewal))]);
                    byte[] body = JsonSerializer.SerializeToUtf8Bytes(report, StatusJson.Default.StatusReport);
                    if (body.Length > ReportFrame.MaxBody) return ReportOutcome.None;
                    byte[] signature = signer.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    byte[] clear = [.. signer.ExportSubjectPublicKeyInfo(), .. signature, .. body];
                    byte[] header = Stamp(ReportFrame.HeaderFor(id, body.Length + ReportFrame.Overhead));
                    using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                    using var cipher = ReportCipher.Create(ephemeral, peer, true, secret, id, header);
                    byte[] message = [.. ReportCipher.Point(ephemeral), .. cipher.Seal(clear, header)];
                    var outcome = await ExchangeAsync(endpoint, header, message, secret, cipher, attempt.Token)
                        .ConfigureAwait(false);
                    if (outcome.Acknowledged || outcome.Reason != null) return outcome;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
                catch (SocketException) { /* Retry only within the bounded send window. */ }
                cancellationToken.ThrowIfCancellationRequested();
            }
            return ReportOutcome.None;
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    /// <summary>
    /// Version 2 exchange: send a signed report or poll and wait for the authenticated
    /// reply. Two attempts of five seconds each. Every attempt is a new request with its
    /// own timestamp, nonce, transfer ID, ephemeral key and reply key. Returns null when
    /// no complete, authentic reply arrives.
    /// </summary>
    /// <exception cref="ReportTooLargeException">The report exceeds the row or body size limit.</exception>
    internal static async Task<CollectorReply?> ExchangeAsync(CollectorTarget target, byte[] privateKey,
        string fastAcmeVersion, ManagedRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(fastAcmeVersion) || fastAcmeVersion.Length > 48 ||
            request.Results.Count > ManagementState.MaxResults ||
            (request.Kind == ManagedRequest.Report) != (request.Certificates != null))
            return null;
        if (request.Certificates is { Count: > 4096 }) throw new ReportTooLargeException();
        var endpoint = new IPEndPoint(ParseAddress(target.Address, target.Port), target.Port);
        using var peer = ECDiffieHellman.Create();
        LoadPin(peer, target.Pin);
        var id = Decode(target.ClientId, 16);
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(privateKey, out var read);
        if (read != privateKey.Length || signer.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            return null;
        var secret = Decode(target.PreSharedKey, 32);
        try
        {
            var watch = Stopwatch.StartNew();
            for (int i = 0; i < 2; i++)
            {
                var begin = TimeSpan.FromSeconds(i * 5);
                var wait = begin - watch.Elapsed;
                if (wait > TimeSpan.Zero) await Task.Delay(wait, cancellationToken).ConfigureAwait(false);
                var budget = begin + TimeSpan.FromSeconds(5) - watch.Elapsed;
                if (budget <= TimeSpan.Zero) continue;
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                attempt.CancelAfter(budget);
                try
                {
                    using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                    byte[] body = Body(target.ClientId, fastAcmeVersion, ReportCipher.Point(replyKey), request).Serialize();
                    byte[] signature = signer.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    byte[] clear = [.. signer.ExportSubjectPublicKeyInfo(), .. signature, .. body];
                    byte[] header = Stamp(ReportFrame.HeaderFor(id, body.Length + ReportFrame.Overhead, 2));
                    using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                    using var cipher = ReportCipher.Create(ephemeral, peer, true, secret, id, header);
                    byte[] message = [.. ReportCipher.Point(ephemeral), .. cipher.Seal(clear, header)];
                    var reply = await ExchangeAsync(endpoint, header, message, secret, cipher, replyKey, attempt.Token)
                        .ConfigureAwait(false);
                    // A refusal is final for this exchange. A new attempt would carry the same clock and key.
                    if (reply != null) return reply;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
                catch (SocketException) { /* Retry only within the bounded send window. */ }
                cancellationToken.ThrowIfCancellationRequested();
            }
            return null;
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    // A renewal ID outside the limits of the protocol is left out. Its row cannot be addressed by a command.
    private static ManagedReport Body(string clientId, string fastAcmeVersion, byte[] replyKey, ManagedRequest request) =>
        new(2, request.Kind, clientId, DateTimeOffset.UtcNow,
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), fastAcmeVersion,
            Base64Url.EncodeToString(replyKey), request.LastSequence, request.Capabilities,
            request.Results.Count == 0 ? null : [.. request.Results.Select(r => new ReportedResult(r.Sequence, r.Status,
                Limit(r.Reason, CommandResult.MaxReason), Limit(r.Message, CommandResult.MaxMessage)))],
            request.Certificates?.Select(c => new ManagedCertificate(c.Website, c.ExpiresAt, c.CertificateType,
                c.ChallengeType, Limit(c.RenewalId, CommandVerifier.MaxRenewalId), c.LastRenewal)).ToList());

    private static string? Limit(string? text, int limit) => ProtocolText.IsValid(text, limit) ? text : null;

    private static async Task SendAsync(Socket socket, byte[] header, byte[] message, byte[] admission,
        CancellationToken cancellationToken)
    {
        for (int offset = 0; offset < message.Length; offset += ReportFrame.Chunk)
        {
            int index = offset / ReportFrame.Chunk;
            var packet = ReportFrame.Pack(header, index,
                message.AsSpan(offset, Math.Min(ReportFrame.Chunk, message.Length - offset)), admission);
            // Pace large snapshots instead of overflowing a small receive buffer.
            if (index > 0 && index % 12 == 0)
                await Task.Delay(3, cancellationToken).ConfigureAwait(false);
            await socket.SendAsync(packet, SocketFlags.None, cancellationToken).ConfigureAwait(false);
        }
    }

    // Returns the fragment index of an authentic reply datagram for this header, otherwise -1.
    // The header fixes the envelope length, so position and size of every fragment are known.
    private static int ReplyFragment(ReadOnlySpan<byte> datagram, ReadOnlySpan<byte> header, byte[] admission)
    {
        if (datagram.Length <= ReportFrame.Prefix + ReportFrame.Mac ||
            datagram.Length > ReportFrame.Prefix + ReportFrame.Chunk + ReportFrame.Mac ||
            !datagram[..ReportFrame.Header].SequenceEqual(header))
            return -1;
        int length = BinaryPrimitives.ReadInt32BigEndian(header[36..]);
        int index = BinaryPrimitives.ReadUInt16BigEndian(datagram[ReportFrame.Header..]);
        int size = datagram.Length - ReportFrame.Prefix - ReportFrame.Mac;
        long offset = (long)index * ReportFrame.Chunk;
        if (offset >= length || size != Math.Min(ReportFrame.Chunk, length - offset))
            return -1;
        Span<byte> mac = stackalloc byte[ReportFrame.Mac];
        HMACSHA256.HashData(admission, datagram[..^ReportFrame.Mac], mac);
        return CryptographicOperations.FixedTimeEquals(mac, datagram[^ReportFrame.Mac..]) ? index : -1;
    }

    // Send one request and reassemble its reply. The first authentic fragment fixes the
    // reply header. Datagrams that do not belong to it are ignored. Returns only by
    // cancellation when no valid reply arrives, so a partial reply is the same as no reply.
    private static async Task<CollectorReply?> ExchangeAsync(IPEndPoint endpoint, byte[] header, byte[] message,
        byte[] secret, ReportCipher cipher, ECDiffieHellman replyKey, CancellationToken cancellationToken)
    {
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.ReceiveBufferSize = 256 * 1024;
        await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
        byte[] admission = ReportFrame.AdmissionKey(secret, 2);
        try { await SendAsync(socket, header, message, admission, cancellationToken).ConfigureAwait(false); }
        finally { CryptographicOperations.ZeroMemory(admission); }

        admission = ReportFrame.ReplyAdmissionKey(secret);
        try
        {
            // One additional byte lets platforms that truncate UDP reject oversized frames too.
            var buffer = new byte[ReportFrame.Prefix + ReportFrame.Chunk + ReportFrame.Mac + 1];
            byte[]? replyHeader = null, envelope = null;
            bool[]? received = null;
            int count = 0;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int size;
                try { size = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false); }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.MessageSize) { continue; }
                var datagram = buffer.AsMemory(0, size);
                if (replyHeader == null)
                {
                    // Same marker, client ID and transfer ID as the request. Only the length differs.
                    if (size < ReportFrame.Header || !datagram.Span[..36].SequenceEqual(header.AsSpan(0, 36))) continue;
                    int length = BinaryPrimitives.ReadInt32BigEndian(datagram.Span[36..]);
                    if (length <= 65 + 16 || length > ReportFrame.MaxReply) continue;
                    var candidate = datagram.Span[..ReportFrame.Header].ToArray();
                    if (ReplyFragment(datagram.Span, candidate, admission) < 0) continue;
                    replyHeader = candidate;
                    envelope = new byte[length];
                    received = new bool[(length + ReportFrame.Chunk - 1) / ReportFrame.Chunk];
                    count = 0;
                }
                int index = ReplyFragment(datagram.Span, replyHeader, admission);
                if (index < 0 || received![index]) continue;
                datagram.Span[ReportFrame.Prefix..^ReportFrame.Mac].CopyTo(envelope.AsSpan(index * ReportFrame.Chunk));
                received[index] = true;
                if (++count < received.Length) continue;
                try
                {
                    byte[] clear = ReportReply.Open(cipher, replyKey, replyHeader, envelope);
                    if (CollectorReply.Parse(clear) is { } reply) return reply;
                }
                catch (CryptographicException) { }
                // Authentic fragments with an invalid envelope. Wait for another reply.
                replyHeader = null;
            }
        }
        finally { CryptographicOperations.ZeroMemory(admission); }
    }

    // Waits for the acknowledgement. An authentic status datagram either ends the attempt with
    // a reason or announces a reporting key, which counts only together with the acknowledgement.
    private static async Task<ReportOutcome> ExchangeAsync(IPEndPoint endpoint, byte[] header, byte[] message,
        byte[] secret, ReportCipher cipher, CancellationToken cancellationToken)
    {
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
        byte[] admission = ReportFrame.AdmissionKey(secret);
        try
        {
            await SendAsync(socket, header, message, admission, cancellationToken).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(admission); }
        // A fresh ephemeral key makes every valid reply unique. Ignore untrusted bytes.
        byte[] expected = cipher.Acknowledge(header);
        string? reportingKey = null;
        // One additional byte lets platforms that truncate UDP reject oversized datagrams too.
        var buffer = new byte[ReportStatus.MaxBody + ReportStatus.Tag + 1];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count;
            try { count = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false); }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.MessageSize) { continue; }
            if (count == expected.Length && CryptographicOperations.FixedTimeEquals(expected, buffer.AsSpan(0, count)))
                return new(true, null, reportingKey);
            if (ReportStatus.Open(cipher, header, buffer.AsSpan(0, count)) is not { } status) continue;
            if (status.Reason != null) return status;
            reportingKey = status.ReportingKey;
        }
    }
}

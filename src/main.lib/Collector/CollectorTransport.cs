using FastACME.Reporting;
using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace PKISharp.WACS.Collector;

public sealed record CertificateStatus(string Website, DateTimeOffset ExpiresAt, string CertificateType, string ChallengeType);
public sealed record CollectorTarget(string Address, int Port, string Pin, string ClientId, string PreSharedKey = "")
{
    public override string ToString() => "[collector]";
}

internal sealed record StatusReport(string ClientId, DateTimeOffset ReportedAt, string Nonce,
    string FastAcmeVersion, IReadOnlyList<CertificateStatus> Certificates);

[JsonSerializable(typeof(StatusReport))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal partial class StatusJson : JsonSerializerContext { }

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
        string fastAcmeVersion, IReadOnlyList<CertificateStatus> certificates, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (certificates.Count > 4096 || string.IsNullOrWhiteSpace(fastAcmeVersion) || fastAcmeVersion.Length > 48)
            return false;
        var endpoint = new IPEndPoint(ParseAddress(target.Address, target.Port), target.Port);
        using var peer = ECDiffieHellman.Create();
        LoadPin(peer, target.Pin);
        var id = Decode(target.ClientId, 16);
        using var signer = ECDsa.Create();
        signer.ImportPkcs8PrivateKey(privateKey, out var read);
        if (read != privateKey.Length || signer.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            return false;
        var secret = Decode(target.PreSharedKey, 32);
        try
        {
            if (enrollmentToken != null)
            {
                var raw = Decode(enrollmentToken, 32);
                try { if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(raw), secret)) return false; }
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
                        Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), fastAcmeVersion, certificates);
                    byte[] body = JsonSerializer.SerializeToUtf8Bytes(report, StatusJson.Default.StatusReport);
                    if (body.Length > ReportFrame.MaxBody) return false;
                    byte[] signature = signer.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                    byte[] clear = [.. signer.ExportSubjectPublicKeyInfo(), .. signature, .. body];
                    byte[] header = ReportFrame.HeaderFor(id, body.Length + ReportFrame.Overhead);
                    using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
                    using var cipher = ReportCipher.Create(ephemeral, peer, true, secret, id, header);
                    byte[] message = [.. ReportCipher.Point(ephemeral), .. cipher.Seal(clear, header)];
                    if (await ExchangeAsync(endpoint, header, message, secret, cipher.Acknowledge(header), attempt.Token)
                        .ConfigureAwait(false)) return true;
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) { }
                catch (SocketException) { /* Retry only within the bounded send window. */ }
                cancellationToken.ThrowIfCancellationRequested();
            }
            return false;
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }

    private static async Task<bool> ExchangeAsync(IPEndPoint endpoint, byte[] header, byte[] message, byte[] secret,
        byte[] expected, CancellationToken cancellationToken)
    {
        using var socket = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
        byte[] admission = ReportFrame.AdmissionKey(secret);
        try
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
        finally { CryptographicOperations.ZeroMemory(admission); }
        // A fresh ephemeral key makes every valid reply unique. Ignore untrusted bytes.
        var buffer = new byte[256];
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int count;
            try { count = await socket.ReceiveAsync(buffer, SocketFlags.None, cancellationToken).ConfigureAwait(false); }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.MessageSize) { continue; }
            if (count == expected.Length && CryptographicOperations.FixedTimeEquals(expected, buffer.AsSpan(0, count)))
                return true;
        }
    }
}

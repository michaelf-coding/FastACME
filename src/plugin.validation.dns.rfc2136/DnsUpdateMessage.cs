using System;
using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace PKISharp.WACS.Plugins.ValidationPlugins.Dns
{
    /// <summary>
    /// Shared key for signed DNS messages
    /// </summary>
    internal sealed record TsigKey(string Name, TsigAlgorithm Algorithm, byte[] Secret);

    /// <summary>
    /// Dynamic update (RFC 2136) that adds or removes a single TXT value,
    /// signed with a shared key (RFC 8945)
    /// </summary>
    internal sealed class DnsUpdateMessage
    {
        private const ushort TypeSoa = 6;
        private const ushort TypeTxt = 16;
        private const ushort TypeTsig = 250;
        private const ushort ClassIn = 1;
        private const ushort ClassNone = 254;
        private const ushort ClassAny = 255;
        private const int HeaderLength = 12;
        private const ushort FudgeSeconds = 300;

        private readonly TsigKey _key;
        private readonly ushort _id;
        private readonly byte[] _requestMac;

        /// <summary>
        /// Signed message, ready to send
        /// </summary>
        public byte[] Data { get; }

        public DnsUpdateMessage(string zone, string name, string value, bool delete, TsigKey key, DateTimeOffset now, ushort? id = null)
        {
            _key = key;
            _id = id ?? (ushort)RandomNumberGenerator.GetInt32(ushort.MaxValue + 1);
            using var message = new MemoryStream();
            WriteUInt16(message, _id);
            WriteUInt16(message, 5 << 11); // Update request
            WriteUInt16(message, 1); // Zones
            WriteUInt16(message, 0); // Prerequisites
            WriteUInt16(message, 1); // Updates
            WriteUInt16(message, 0); // Additional records

            WriteName(message, zone);
            WriteUInt16(message, TypeSoa);
            WriteUInt16(message, ClassIn);

            // Class NONE removes the record with exactly this value
            WriteName(message, name);
            WriteUInt16(message, TypeTxt);
            WriteUInt16(message, delete ? ClassNone : ClassIn);
            WriteUInt32(message, delete ? 0u : 60u);
            var text = Encoding.UTF8.GetBytes(value).Chunk(byte.MaxValue).ToList();
            WriteUInt16(message, (ushort)text.Sum(x => x.Length + 1));
            foreach (var part in text)
            {
                message.WriteByte((byte)part.Length);
                message.Write(part);
            }

            var time = now.ToUnixTimeSeconds();
            _requestMac = key.Algorithm.Sign(key.Secret, [
                .. message.ToArray(),
                .. TsigVariables(key, time, FudgeSeconds, 0, [])]);

            WriteName(message, key.Name);
            WriteUInt16(message, TypeTsig);
            WriteUInt16(message, ClassAny);
            WriteUInt32(message, 0);
            using var signature = new MemoryStream();
            WriteName(signature, key.Algorithm.DnsName);
            WriteTime(signature, time);
            WriteUInt16(signature, FudgeSeconds);
            WriteUInt16(signature, (ushort)_requestMac.Length);
            signature.Write(_requestMac);
            WriteUInt16(signature, _id);
            WriteUInt16(signature, 0); // Error
            WriteUInt16(signature, 0); // Other data
            WriteUInt16(message, (ushort)signature.Length);
            signature.WriteTo(message);

            var data = message.ToArray();
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(10), 1);
            Data = data;
        }

        /// <summary>
        /// Check that the server has accepted the update. Only a reply
        /// signed with the same key counts as confirmation.
        /// </summary>
        /// <exception cref="InvalidDataException">The update is not confirmed</exception>
        public void VerifyReply(byte[] reply, DateTimeOffset now)
        {
            try
            {
                VerifyReplyCore(reply, now);
            }
            catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException)
            {
                throw new InvalidDataException("The DNS server sent a malformed reply", ex);
            }
        }

        private void VerifyReplyCore(byte[] reply, DateTimeOffset now)
        {
            if (reply.Length < HeaderLength || ReadUInt16(reply, 0) != _id || (reply[2] & 0xF8) != 0xA8)
            {
                throw new InvalidDataException("The DNS server sent a reply that does not belong to the update");
            }
            var result = ResponseCode(reply[3] & 0x0F);
            var additional = ReadUInt16(reply, 10);
            if (additional == 0)
            {
                throw new InvalidDataException($"The DNS server sent an unsigned reply ({result})");
            }

            // Find the last record, which has to be the signature
            var position = HeaderLength;
            for (var i = 0; i < ReadUInt16(reply, 4); i++)
            {
                ReadName(reply, ref position);
                position += 4;
            }
            var records = ReadUInt16(reply, 6) + ReadUInt16(reply, 8) + additional;
            for (var i = 0; i < records - 1; i++)
            {
                ReadName(reply, ref position);
                position += 8;
                position += 2 + ReadUInt16(reply, position);
            }
            var start = position;
            var keyName = ReadName(reply, ref position);
            if (ReadUInt16(reply, position) != TypeTsig)
            {
                throw new InvalidDataException($"The DNS server sent an unsigned reply ({result})");
            }
            var validHeader =
                ReadUInt16(reply, position + 2) == ClassAny &&
                BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(position + 4)) == 0 &&
                position + 10 + ReadUInt16(reply, position + 8) == reply.Length;
            position += 10;
            var algorithm = ReadName(reply, ref position);
            var time = ((long)ReadUInt16(reply, position) << 32) | BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(position + 2));
            var fudge = ReadUInt16(reply, position + 6);
            var macLength = ReadUInt16(reply, position + 8);
            var mac = reply.AsSpan(position + 10, macLength).ToArray();
            position += 10 + macLength;
            var originalId = ReadUInt16(reply, position);
            var error = ReadUInt16(reply, position + 2);
            var otherLength = ReadUInt16(reply, position + 4);
            var other = reply.AsSpan(position + 6, otherLength).ToArray();
            position += 6 + otherLength;

            // Unknown keys and invalid signatures are reported without a signature
            if (macLength == 0 && error != 0)
            {
                throw new InvalidDataException($"The DNS server refused the signature of the update ({ResponseCode(error)})");
            }

            // Signature covers the reply without the signature record
            var unsigned = reply[..start];
            BinaryPrimitives.WriteUInt16BigEndian(unsigned, originalId);
            BinaryPrimitives.WriteUInt16BigEndian(unsigned.AsSpan(10), (ushort)(additional - 1));
            using var prefix = new MemoryStream();
            WriteUInt16(prefix, (ushort)_requestMac.Length);
            prefix.Write(_requestMac);
            var expected = _key.Algorithm.Sign(_key.Secret, [
                .. prefix.ToArray(),
                .. unsigned,
                .. TsigVariables(_key, time, fudge, error, other)]);
            if (!validHeader ||
                position != reply.Length ||
                !SameName(keyName, _key.Name) ||
                !SameName(algorithm, _key.Algorithm.DnsName) ||
                !CryptographicOperations.FixedTimeEquals(expected, mac))
            {
                throw new InvalidDataException("The signature of the reply from the DNS server is not valid");
            }
            if (error != 0)
            {
                throw new InvalidDataException($"The DNS server refused the signature of the update ({ResponseCode(error)})");
            }
            if (Math.Abs(now.ToUnixTimeSeconds() - time) > FudgeSeconds)
            {
                throw new InvalidDataException("The reply from the DNS server is too old or the clocks differ");
            }
            if ((reply[3] & 0x0F) != 0)
            {
                throw new InvalidDataException($"The DNS server refused the update ({result})");
            }
        }

        /// <summary>
        /// Part of the signature record that is covered by the signature
        /// </summary>
        private static byte[] TsigVariables(TsigKey key, long time, ushort fudge, ushort error, byte[] other)
        {
            using var ret = new MemoryStream();
            WriteName(ret, key.Name.ToLowerInvariant());
            WriteUInt16(ret, ClassAny);
            WriteUInt32(ret, 0);
            WriteName(ret, key.Algorithm.DnsName);
            WriteTime(ret, time);
            WriteUInt16(ret, fudge);
            WriteUInt16(ret, error);
            WriteUInt16(ret, (ushort)other.Length);
            ret.Write(other);
            return ret.ToArray();
        }

        private static string ResponseCode(int code) => code switch
        {
            0 => "NOERROR",
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            6 => "YXDOMAIN",
            7 => "YXRRSET",
            8 => "NXRRSET",
            9 => "NOTAUTH",
            10 => "NOTZONE",
            16 => "BADSIG",
            17 => "BADKEY",
            18 => "BADTIME",
            22 => "BADTRUNC",
            _ => $"code {code}"
        };

        private static void WriteUInt16(Stream stream, ushort value) =>
            stream.Write([(byte)(value >> 8), (byte)value]);

        private static void WriteUInt32(Stream stream, uint value)
        {
            WriteUInt16(stream, (ushort)(value >> 16));
            WriteUInt16(stream, (ushort)value);
        }

        private static void WriteTime(Stream stream, long value)
        {
            WriteUInt16(stream, (ushort)(value >> 32));
            WriteUInt32(stream, (uint)value);
        }

        /// <summary>
        /// Write a domain name without compression
        /// </summary>
        /// <exception cref="ArgumentException">The name is not valid</exception>
        private static void WriteName(Stream stream, string name)
        {
            var length = 1;
            var trimmed = name.EndsWith('.') ? name[..^1] : name;
            foreach (var label in trimmed.Split('.'))
            {
                var bytes = Encoding.ASCII.GetBytes(label.All(char.IsAscii) ? label : new IdnMapping().GetAscii(label));
                length += bytes.Length + 1;
                if (bytes.Length is 0 or > 63 || length > 255)
                {
                    throw new ArgumentException($"Invalid DNS name {name}");
                }
                stream.WriteByte((byte)bytes.Length);
                stream.Write(bytes);
            }
            stream.WriteByte(0);
        }

        private static ushort ReadUInt16(byte[] data, int position) =>
            BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(position));

        /// <summary>
        /// Read a domain name and move past it
        /// </summary>
        private static string ReadName(byte[] data, ref int position)
        {
            var ret = new StringBuilder();
            var current = position;
            var jumped = false;
            while (true)
            {
                var length = data[current];
                if (length == 0)
                {
                    position = jumped ? position : current + 1;
                    return ret.ToString();
                }
                if ((length & 0xC0) == 0xC0)
                {
                    // Pointers have to go backwards, so that they cannot form a loop
                    var target = ReadUInt16(data, current) & 0x3FFF;
                    if (target >= current)
                    {
                        throw new ArgumentException("Invalid name compression");
                    }
                    position = jumped ? position : current + 2;
                    jumped = true;
                    current = target;
                    continue;
                }
                if (length > 63 || ret.Length > 255)
                {
                    throw new ArgumentException("Invalid name");
                }
                ret.Append(Encoding.Latin1.GetString(data, current + 1, length)).Append('.');
                current += length + 1;
            }
        }

        private static bool SameName(string left, string right) =>
            string.Equals(left.TrimEnd('.'), right.TrimEnd('.'), StringComparison.OrdinalIgnoreCase);
    }
}
